// Offline ARM/Thumb decoder. Generated execution contains native statements only.
#include <psvn/runtime.hpp>
extern "C" {
#include "decode.h"
}
#include <fstream>
#include <iomanip>
#include <sstream>
#include <iostream>
#include <cctype>
#include <set>
#include <map>
#include <optional>
#include <array>
#include <bit>
#include <cstring>
#include <filesystem>

static std::string emit(const arm_insn&);
static bool decode_instruction(const std::vector<uint8_t>& bytes,uint32_t base,uint32_t pc,arm_mode mode,arm_insn& instruction){
    if(!arm_decode(bytes.data(),base,uint32_t(bytes.size()),pc,mode,&instruction))return false;
    uint32_t raw=instruction.raw;
    // The pinned decoder handles Thumb bitfield extracts but misses their A32 forms.
    if(mode==ARM_A32&&(raw>>28)!=15&&(raw&0x0fa00070u)==0x07a00050u){
        instruction.op=raw&(1u<<22)?OP_UBFX:OP_SBFX;
        instruction.cls=A_ALU;instruction.rd=(raw>>12)&15;instruction.rn=raw&15;
        instruction.bf_lsb=(raw>>7)&31;instruction.bf_width=((raw>>16)&31)+1;
    }
    if(instruction.width==4&&((mode==ARM_T32&&(raw&0xffa00e00u)==0xec800a00u)||
       (mode==ARM_A32&&(raw>>28)!=15&&((raw&0x0f800e00u)==0x0c800a00u||(raw&0x0fa00e00u)==0x0d200a00u)))){
        // The pinned decoder omits increment-after VFP lists without writeback, and the A32 forms with it.
        instruction.op=raw&(1u<<20)?OP_VLDM:OP_VSTM;instruction.cls=raw&(1u<<20)?A_LOADM:A_STOREM;
        instruction.rn=(raw>>16)&15;instruction.vfp_dp=(raw>>8)&1;
        instruction.vd=instruction.vfp_dp?((raw>>12)&15)|((raw>>18)&16):((raw>>11)&30)|((raw>>22)&1);
        instruction.imm=(raw&255)/(instruction.vfp_dp?2:1);instruction.mem_add=(raw>>23)&1;instruction.writeback=(raw>>21)&1;
    }
    if(mode==ARM_A32&&(raw>>28)!=15&&(raw&0x0f200e00u)==0x0d000a00u){
        // It also omits A32 VLDR and VSTR.
        instruction.op=raw&(1u<<20)?OP_VLDR:OP_VSTR;instruction.cls=raw&(1u<<20)?A_LOAD:A_STORE;
        instruction.rn=(raw>>16)&15;instruction.vfp_dp=(raw>>8)&1;
        instruction.vd=instruction.vfp_dp?((raw>>12)&15)|((raw>>18)&16):((raw>>11)&30)|((raw>>22)&1);
        instruction.imm=(raw&255)*4;instruction.has_imm=1;instruction.mem_add=(raw>>23)&1;instruction.writeback=0;
    }
    if(mode==ARM_A32&&(raw>>28)!=15&&(raw&0x0f000e00u)==0x0e000a00u){
        // It decodes scalar VFP only for Thumb, whose encoding is the A32 one with condition AL.
        const uint32_t word=(raw&0x0fffffffu)|0xe0000000u;
        const uint8_t thumb[4]={uint8_t(word>>16),uint8_t(word>>24),uint8_t(word),uint8_t(word>>8)};arm_insn vfp;
        if(arm_decode(thumb,pc,4,pc,ARM_T32,&vfp)&&vfp.width==4){
            instruction.op=vfp.op;instruction.cls=vfp.cls;instruction.rt=vfp.rt;instruction.vfp_dp=vfp.vfp_dp;
            instruction.vd=vfp.vd;instruction.vn=vfp.vn;instruction.vm=vfp.vm;instruction.has_imm=vfp.has_imm;instruction.imm=vfp.imm;
        }
    }
    if(mode==ARM_T32&&instruction.width==4){
        unsigned head=instruction.raw>>16,tail=instruction.raw&65535,condition=(head>>6)&15;
        // The pinned decoder mistakes some negative T3 branches for system instructions.
        if((head&0xf800)==0xf000&&(tail&0xd000)==0x8000&&condition<14){
            uint32_t encoded=(((head>>10)&1)<<20)|(((tail>>11)&1)<<19)|(((tail>>13)&1)<<18)|((head&63)<<12)|((tail&2047)<<1);
            instruction.op=OP_B;instruction.cls=A_BRANCH;instruction.cond=uint8_t(condition);
            instruction.conditional=instruction.has_target=1;instruction.target=pc+4+(encoded^0x100000u)-0x100000u;
        }
    }
    return true;
}
struct Reachability {
    // The mode bit separates ARM and Thumb at the same address. Low bits
    // mark scheduled IT depths 0..4. Only successful decodes set bit 7.
    std::vector<uint8_t> state;
    std::vector<bool> entered; // reached by other means than from the instruction before
    size_t sites=0;
    bool decoded(size_t offset) const {return (state[offset]&0x80)!=0;}
};
// Offline evidence from the module: relocated MOVW/MOVT sites and data slots,
// and, when the module info has an ARM EHABI index, the end of its executable
// text and every indexed function start.
struct Evidence {
    std::map<uint32_t,uint32_t> code,data,functions;
    std::set<uint32_t> stubs; // of the imports: a service stands in for the code there
    std::optional<uint32_t> text_end;
    // A derived site must lie in the text and share its function's ISA.
    bool executable(uint32_t pc) const {
        if(!text_end)return true;
        if((pc&~1u)>=*text_end)return false;
        // Bit 0 or halfword alignment proves Thumb; some Thumb assembly omits
        // bit 0, so a word-aligned even start admits either ISA.
        // Assembly routines linked first have no index row: Thumb code below the first one stays reachable.
        auto it=functions.upper_bound(pc&~1u);
        return (pc&1)||(it!=functions.begin()&&!((--it)->second&3));
    }
};
// A Thumb software divide can jump directly into a descending sequence
// of shifted compares. Prove the index calculation and every 16-byte
// step before exposing any target. Arithmetic still runs as guest code.
static std::optional<uint32_t> thumb_divide_table(const std::vector<uint8_t>& bytes,uint32_t base,
                                                  uint32_t pc,const Reachability& reached,const Evidence& evidence){
    const auto offset=pc-base;
    if(offset<26||uint64_t(offset)+2>bytes.size())return {};
    auto half=[&](size_t pos){return unsigned(bytes[pos])|(unsigned(bytes[pos+1])<<8);};
    const auto start=offset-26;
    for(auto delta:{0,4,8,12,16,18,22})if(!reached.decoded(start+delta+1))return {};
    // CLZ index,dividend / CLZ accumulator,divisor / SUB / RSB #31
    // ADR accumulator,table / ADD index,accumulator,index,LSL #4
    // MOV.W accumulator,#0 / MOV PC,index
    const auto index=(half(offset)>>3)&15,acc=(half(start+16)>>8)&7;
    const auto dividend=half(start)&15,divisor=half(start+4)&15;
    if(index>12||dividend>12||divisor>12||index==acc||index==dividend||index==divisor||
       acc==divisor||acc==dividend||dividend==divisor)return {};
    if(half(start)!=(0xfab0|dividend)||half(start+2)!=(0xf080|index<<8|dividend)||
       half(start+4)!=(0xfab0|divisor)||half(start+6)!=(0xf080|acc<<8|divisor)||
       half(start+8)!=(0xeba0|acc)||half(start+10)!=(index<<8|index)||
       half(start+12)!=(0xf1c0|index)||half(start+14)!=(index<<8|31)||
       (half(start+16)&0xf800)!=0xa000||half(start+18)!=(0xeb00|acc)||
       half(start+20)!=(0x1000|index<<8|index)||half(start+22)!=0xf04f||half(start+24)!=(acc<<8))return {};
    const auto table=uint64_t((pc-6)&~3u)+4*(half(start+16)&255);
    const auto end=table+32*16;
    if(table<uint64_t(pc)+2||end>uint64_t(base)+bytes.size()||end>UINT32_MAX||
       (evidence.text_end&&end>*evidence.text_end))return {};
    auto data=evidence.data.lower_bound(uint32_t(table));
    if(data!=evidence.data.end()&&data->first<end)return {};
    for(unsigned row=0;row<32;row++){
        const size_t at=size_t(table-base)+16*row;
        const auto shift=31-row,operand=(shift>>2)<<12|(shift&3)<<6|divisor;
        // CMP.W / NOP / ADC.W / IT HS / SUBHS.W. Each pair of
        // CMP and SUB must operate on the same shifted divisor.
        if(half(at)!=(0xebb0|dividend)||half(at+2)!=(0xf00|operand)||half(at+4)!=0xbf00||
           half(at+6)!=(0xeb40|acc)||half(at+8)!=(acc<<8|acc)||half(at+10)!=0xbf28||
           half(at+12)!=(0xeba0|dividend)||half(at+14)!=(dividend<<8|operand))return {};
    }
    return uint32_t(table);
}
enum class Origin{seed,flow,pointer,next};
static Reachability discover(const std::vector<uint8_t>& bytes,uint32_t base,const char* entries,std::set<uint32_t>& reads,std::set<uint32_t>& external,const Evidence& evidence) {
    std::ifstream seeds(entries);if(!seeds)throw std::runtime_error("AOT entry manifest missing");
    std::vector<std::pair<uint32_t,unsigned>> pending;
    Reachability reached;
    reached.state.resize(bytes.size()+1); // Last byte may carry the Thumb bit.
    reached.entered.resize(reached.state.size());
    size_t visited=0;
    // Hand-written ARM without its own index row falls inside the previous Thumb function. An explicit
    // ARM entry there starts an ARM range that lasts until the next indexed function.
    std::set<uint32_t> arm_entries;
    const auto executable=[&](uint32_t pc){
        if(evidence.executable(pc))return true;
        if((pc&3)||pc>=*evidence.text_end)return false;
        const auto entry=arm_entries.upper_bound(pc);const auto function=evidence.functions.upper_bound(pc);
        return entry!=arm_entries.begin()&&(function==evidence.functions.begin()||*std::prev(entry)>=(std::prev(function)->first&~1u));
    };
    // Derived flow cannot leave an indexed module's text, so every Thumb
    // halfword and ARM word position in it, plus the bounded seeds, bounds the
    // sites. Without that evidence a fixed budget guards against data runs.
    size_t site_budget=1500000;
    if(evidence.text_end){size_t text=*evidence.text_end-base;site_budget=text/2+text/4+262144;}
    // Direct control flow cannot leave a relocatable module: imports go through
    // stubs. Such a branch, or flow into rodata or the other ISA, is data decoded
    // as code, so it is not followed. Explicit and evidence-backed seeds stay.
    auto push=[&](uint32_t pc,unsigned it,Origin origin=Origin::flow){
        auto address=pc&~1u;
        if(address<base||uint64_t(address)>=uint64_t(base)+bytes.size()){if(origin!=Origin::flow&&origin!=Origin::next)external.insert(pc);return;}
        if(!(pc&1)&&(pc&3))return;
        if(origin!=Origin::seed&&!executable(pc))return;
        if(origin!=Origin::next)reached.entered[pc-base]=true;
        auto& state=reached.state[pc-base];
        if(state&(1u<<it))return;
        if(pending.size()>=2000000)throw std::runtime_error("offline reachability work queue exceeds budget");
        state|=uint8_t(1u<<it);
        pending.emplace_back(pc,it);
    };
    std::string value;while(seeds>>value){size_t used;auto pc=std::stoull(value,&used,0);
        if(used!=value.size()||pc>0xffffffffull||(pc&~1ull)<base||(pc&~1ull)>=uint64_t(base)+bytes.size()||(!(pc&1)&&(pc&3)))throw std::runtime_error("invalid AOT entry/mode");
        if(!(pc&1))arm_entries.insert(uint32_t(pc));
        push(uint32_t(pc),0,Origin::seed);if(pending.size()>262144)throw std::runtime_error("AOT entry manifest exceeds budget");}
    if(!seeds.eof())throw std::runtime_error("invalid AOT entry manifest");
    while(!pending.empty()) {
        auto [pc,it]=pending.back();pending.pop_back();
        if(++visited>2*site_budget)throw std::runtime_error("offline reachability exceeds site budget");
        auto mode=pc&1?ARM_T32:ARM_A32;arm_insn instruction;
        if(!decode_instruction(bytes,base,pc&~1u,mode,instruction))continue;
        if(!reached.decoded(pc-base)){
            if(++reached.sites>site_budget)throw std::runtime_error("offline reachability exceeds site budget");
            reached.state[pc-base]|=0x80;
        }
        bool conditional=mode==ARM_T32?it!=0:((instruction.raw>>28)!=14&&(instruction.raw>>28)!=15);
        unsigned next_it=it?it-1:0;
        if(mode==ARM_T32&&instruction.op==OP_IT&&instruction.it_mask)next_it=4-std::countr_zero(unsigned(instruction.it_mask));
        std::string native;
        try{native=emit(instruction);}catch(const std::runtime_error&){continue;}
        bool writes_pc=native.find("r[15]=")!=std::string::npos;
        bool call=instruction.cls==A_CALL||(writes_pc&&native.find("r[14]=")!=std::string::npos);
        if(instruction.has_target)push(instruction.target|((mode==ARM_T32)^bool(instruction.switches_mode)?1u:0u),0);
        if(instruction.op==OP_BX&&instruction.rm==15)push(instruction.addr+(mode==ARM_T32?4:8),0);
        if(mode==ARM_T32&&instruction.width==2&&(instruction.raw&0xf800)==0xa000)
            reads.insert(((instruction.addr+4)&~3u)+(instruction.raw&255)*4);
        // ADR.W, both directions, and LDR PC,[PC,index,LSL #2] also name a table of relocated targets.
        if(const auto wide=instruction.raw>>16;mode==ARM_T32&&instruction.width==4&&!(instruction.raw&0x8000)&&((wide&0xfbff)==0xf20f||(wide&0xfbff)==0xf2af)){
            const uint32_t from=(instruction.addr+4)&~3u,offset=(wide&0x400)<<1|(instruction.raw>>4&0x700)|(instruction.raw&255);
            reads.insert((wide&0xa0)==0xa0?from-offset:from+offset);
        }
        if(mode==ARM_A32&&(instruction.raw&0x0ffffff0)==0x079ff100)reads.insert(instruction.addr+8);
        if(mode==ARM_T32&&instruction.width==4&&(instruction.raw>>16)==0xe8df&&(instruction.raw&0xffe0)==0xf000){
            unsigned size=instruction.raw&16?2:1;uint64_t table=uint64_t(instruction.addr)+4,limit=uint64_t(base)+bytes.size();
            // PC-relative tables end before their earliest forward destination; other indirect entries remain explicit misses.
            for(unsigned index=0;index<(size==2?65536u:256u)&&table+size<=limit;index++,table+=size){
                unsigned at=unsigned(table-base);uint32_t offset=bytes[at];if(size==2)offset|=uint32_t(bytes[at+1])<<8;
                uint64_t target=uint64_t(instruction.addr)+4+offset*2;push(uint32_t(target)|1u,0);limit=std::min(limit,target);
            }
        }
        if(mode==ARM_T32&&!conditional&&instruction.width==2&&(instruction.raw&0xff87)==0x4687)
            if(auto table=thumb_divide_table(bytes,base,instruction.addr,reached,evidence))
                for(unsigned row=0;row<32;row++)push((*table+16*row)|1u,0);
        uint32_t literal=0;bool load_literal=false,load_pc=false;
        if(mode==ARM_A32&&(instruction.raw&0x0f7f0000)==0x051f0000){literal=instruction.addr+8;literal=instruction.raw&(1u<<23)?literal+(instruction.raw&4095):literal-(instruction.raw&4095);load_literal=true;load_pc=(instruction.raw>>12&15)==15;}
        if(mode==ARM_T32&&instruction.width==4&&(instruction.raw>>16&0xff7f)==0xf85f){literal=(instruction.addr+4)&~3u;literal=instruction.raw&(1u<<23)?literal+(instruction.raw&4095):literal-(instruction.raw&4095);load_literal=true;load_pc=(instruction.raw>>12&15)==15;}
        if(mode==ARM_T32&&instruction.width==2&&(instruction.raw&0xf800)==0x4800){literal=((instruction.addr+4)&~3u)+(instruction.raw&255)*4;load_literal=true;}
        if(load_literal&&literal>=base&&uint64_t(literal)+4<=uint64_t(base)+bytes.size()){
            reads.insert(literal);unsigned at=literal-base;uint32_t target=0;for(unsigned b=0;b<4;b++)target|=uint32_t(bytes[at+b])<<(8*b);if(load_pc)push(target,0,Origin::pointer);
        }
        if(mode==ARM_A32&&instruction.raw==0xe08cf00f&&uint64_t(instruction.addr)+8<=uint64_t(base)+bytes.size()&&instruction.addr>=base+4){
            auto word=[&](uint32_t address){uint32_t value=0;for(unsigned b=0;b<4;b++)value|=uint32_t(bytes[address-base+b])<<(8*b);return value;};
            if(word(instruction.addr-4)==0xe59fc000)push(instruction.addr+8+word(instruction.addr+4),0);
        }
        conditional=conditional||instruction.conditional;
        if(!writes_pc||call||conditional)push((instruction.addr+instruction.width)|(pc&1),next_it,Origin::next);
    }
    return reached;
}

static std::string lit(uint32_t v) {return std::to_string(v)+"u";}
static std::string reg(int n,const arm_insn& i) {
    if(n<0||n>15) throw std::runtime_error("missing operand");
    if(n==15) return lit(i.mode==ARM_T32 ? i.addr+4 : i.addr+8);
    return "r["+std::to_string(n)+"]";
}
static std::string dst(int n,const std::string& v) {
    if(n<0||n>15) throw std::runtime_error("missing destination");
    return "r["+std::to_string(n)+"]="+v+";";
}
static std::string emit_arm(const arm_insn& i) {
    uint32_t w=i.raw;
    auto R=[&](unsigned n){return reg(int(n),i);};
    unsigned rd=(w>>12)&15,rn=(w>>16)&15,rm=w&15;
    if((w>>28)==15){
        if((w&0xfe000000)==0xfa000000)return "r[14]="+lit(i.addr+4)+";r[15]="+lit(i.target|1)+";";
        throw std::runtime_error("unsupported unconditional ARM encoding");
    }
    // BLX LR consumes the old link register before writing the return PC.
    if((w&0x0fffffff)==0x012fff3e)return dst(15,R(rm))+"r[14]="+lit(i.addr+4)+";";
    if((w&0x0ffffff0)==0x012fff10||(w&0x0ffffff0)==0x012fff30)
        return std::string(w&0x20?"r[14]="+lit(i.addr+4)+";":"")+dst(15,R(rm));
    if((w&0x0ff00000)==0x03000000||(w&0x0ff00000)==0x03400000){
        uint32_t imm=((w>>4)&0xf000)|(w&0xfff);
        return dst(rd,(w&0x00400000)?"("+R(rd)+"&65535u)|"+lit(imm<<16):lit(imm));
    }
    if((w&0x0e000000)==0x0a000000){
        std::string s;if(w&0x01000000)s="r[14]="+lit(i.addr+4)+";";
        return s+dst(15,lit(i.target|(i.switches_mode?1:0)));
    }
    if((w&0x0e0000f0)==0x000000b0){
        bool load=w&(1u<<20),pre=w&(1u<<24),up=w&(1u<<23),immediate=w&(1u<<22),write=w&(1u<<21);
        if(!pre&&write)throw std::runtime_error("unprivileged ARM halfword transfer unsupported");
        bool writeback=!pre||write;
        if(rd==15||(writeback&&(rn==15||rn==rd))||(!immediate&&((w&0xf00)||rm==15))||
           (rn==15&&(!load||!immediate)))throw std::runtime_error("unsupported ARM halfword register combination");
        auto offset=immediate?lit(((w>>4)&0xf0)|(w&15)):R(rm);
        auto updated=R(rn)+(up?"+":"-")+offset;
        std::string s="{uint32_t updated="+updated+",address="+(pre?"updated":R(rn))+";";
        s+=load?dst(rd,"m.read(address,2)"):"m.write(address,"+R(rd)+",2);";
        if(writeback)s+=dst(rn,"updated");
        return s+"}";
    }
    if((w&0x0e000090)==0x00000090&&(w&0x60)>=0x40){
        // LDRSB, LDRSH, LDRD and STRD: extra load/store forms with bit 6 set.
        const bool sign=w&(1u<<20),pre=w&(1u<<24),up=w&(1u<<23),immediate=w&(1u<<22),write=w&(1u<<21),wb=!pre||write,half=w&0x20;
        if((!pre&&write)||(wb&&(rn==15||rn==rd||(!sign&&rn==rd+1)))||(!immediate&&((w&0xf00)||rm==15))||
           (sign?rd==15:(rd&1)||rd==14||(!half&&!immediate&&(rm==rd||rm==rd+1))))throw std::runtime_error("unpredictable ARM extra load/store");
        // A PC base reads as the instruction address plus eight.
        std::string s="{uint32_t updated="+R(rn)+(up?"+":"-")+(immediate?lit(((w>>4)&0xf0)|(w&15)):R(rm))+",address="+(pre?"updated":R(rn))+";";
        if(sign)s+=dst(rd,half?"uint32_t(int32_t(int16_t(m.read(address,2))))":"uint32_t(int32_t(int8_t(m.read(address,1))))");
        else if(half)s+="m.write(address,"+R(rd)+",4);m.write(address+4,"+R(rd+1)+",4);";
        else s+="uint32_t second=m.read(address+4,4);"+dst(rd,"m.read(address,4)")+dst(rd+1,"second");
        return s+(wb?dst(rn,"updated"):"")+"}";
    }
    if((w&0x0c000000)==0x04000000){
        bool load=w&(1<<20),pre=w&(1<<24),up=w&(1<<23),wb=w&(1<<21);
        auto offset=lit(w&4095);
        if(w&(1<<25)){
            if(w&16)throw std::runtime_error("undefined load/store");
            unsigned kind=(w>>5)&3,n=(w>>7)&31;
            if(!n&&(kind==1||kind==2))n=32;
            if(!n&&kind==3)offset="((c.cpsr.carry<<31)|("+R(rm)+">>1))";
            else offset="c.shift("+R(rm)+","+lit(kind)+","+lit(n)+",false)";
        }
        auto updated="("+R(rn)+(up?"+":"-")+offset+")";
        std::string s="{uint32_t a="+(pre?updated:R(rn))+",wb="+updated+";";
        unsigned bytes=w&(1<<22)?1:4;
        s+=load?dst(rd,"m.read(a,"+lit(bytes)+")"):"m.write(a,"+R(rd)+","+lit(bytes)+");";
        if(!pre||wb)s+=dst(rn,"wb");return s+"}";
    }
    if((w&0x0e000000)==0x08000000){
        unsigned list=w&65535,n=std::popcount(list);bool up=w&(1<<23),pre=w&(1<<24),load=w&(1<<20),wb=w&(1<<21);
        if(!n||(w&(1<<22))||(load&&wb&&(list&(1u<<rn))))throw std::runtime_error("unsupported banked/unpredictable block transfer");
        auto start=R(rn)+(up?"+":"-")+lit(up?(pre?4:0):4*n-(pre?0:4));
        std::string s="{uint32_t a="+start+",wb="+R(rn)+(up?"+":"-")+lit(4*n)+";";unsigned at=0;
        for(unsigned j=0;j<16;j++)if(list&(1u<<j)){
            s+=load?dst(j,"m.read(a+"+lit(at)+",4)"):"m.write(a+"+lit(at)+","+R(j)+",4);";at+=4;
        }
        if(wb)s+=dst(rn,"wb");return s+"}";
    }
    if((w&0x0fc000f0)==0x00000090){
        unsigned dest=(w>>16)&15,acc=(w>>12)&15,rs=(w>>8)&15;
        auto v="("+R(rm)+"*"+R(rs)+(w&(1<<21)?"+"+R(acc):"")+")";
        return dst(dest,v)+(w&(1<<20)?"c.nz("+R(dest)+");":"");
    }
    if((w&0x0f8000f0)==0x00800090){
        // UMULL, UMLAL, SMULL and SMLAL; bit 22 selects signed operands, bit 21 accumulates RdHi:RdLo.
        const unsigned hi=(w>>16)&15,lo=(w>>12)&15,rs=(w>>8)&15;
        if(hi==15||lo==15||rm==15||rs==15||hi==lo)throw std::runtime_error("unpredictable ARM long multiply");
        auto value=w&(1u<<22)?"uint64_t(int64_t(int32_t("+R(rm)+"))*int64_t(int32_t("+R(rs)+")))":"uint64_t("+R(rm)+")*"+R(rs);
        if(w&(1u<<21))value+="+((uint64_t("+R(hi)+")<<32)|"+R(lo)+")";
        return "{uint64_t product="+value+";"+dst(lo,"uint32_t(product)")+dst(hi,"uint32_t(product>>32)")+
            (w&(1u<<20)?"c.nz(uint32_t(product>>32)|uint32_t(product!=0));":"")+"}";
    }
    if((w&0x0fff0ff0)==0x016f0f10){
        if(rd==15||rm==15)throw std::runtime_error("unpredictable ARM CLZ");
        return dst(rd,"uint32_t(std::countl_zero("+R(rm)+"))");
    }
    if((w&0x0c000000)==0 && ((w&(1<<25))||!(w&0x90)||((w&0x90)!=0x90))){
        unsigned op=(w>>21)&15;bool flags=w&(1<<20);
        if(!flags&&op>=8&&op<=11)throw std::runtime_error("unsupported status instruction");
        std::string b;bool rrx=false;
        if(w&(1<<25)) b="c.shift("+lit(w&255)+",3,"+lit(((w>>8)&15)*2)+","+(flags?"true":"false")+")";
        else {
            unsigned kind=(w>>5)&3,n=(w>>7)&31;
            auto amount=(w&16)?"("+R((w>>8)&15)+"&255u)":lit(!n&&(kind==1||kind==2)?32:n);
            rrx=!(w&16)&&!n&&kind==3;
            if(rrx)b="((oldc<<31)|("+R(rm)+">>1))";
            else b="c.shift("+R(rm)+","+lit(kind)+","+amount+","+(flags?"true":"false")+")";
        }
        std::string s="{uint32_t oldc=c.cpsr.carry,a="+R(rn)+",b="+b+",v=0;";
        std::string f=flags?"true":"false";
        switch(op){case 0:case 8:s+="v=a&b;";break;case 1:case 9:s+="v=a^b;";break;
        case 2:case 10:s+="v=c.add(a,~b,1,"+f+");";break;case 3:s+="v=c.add(b,~a,1,"+f+");";break;
        case 4:case 11:s+="v=c.add(a,b,0,"+f+");";break;case 5:s+="v=c.add(a,b,oldc,"+f+");";break;
        case 6:s+="v=c.add(a,~b,oldc,"+f+");";break;case 7:s+="v=c.add(b,~a,oldc,"+f+");";break;
        case 12:s+="v=a|b;";break;case 13:s+="v=b;";break;case 14:s+="v=a&~b;";break;case 15:s+="v=~b;";break;}
        if(flags&&(op==0||op==1||op==8||op==9||op>=12)){
            if(rrx)s+="c.cpsr.carry="+R(rm)+"&1u;";
            s+="c.nz(v);";
        }
        if(!(op>=8&&op<=11))s+=dst(rd,"v");return s+"}";
    }
    throw std::runtime_error("ARM operand form unsupported");
}
// ARM ARM A8.4.3 DecodeImmShift: a zero LSR or ASR field shifts by 32 and a zero ROR field is RRX. `flags` names the
// condition under which the shifter also sets C, which only logical forms do.
static std::string operand(const arm_insn& i,const std::string& flags="false") {
    if(i.has_imm) return lit(i.imm);
    if(i.shift_is_reg) throw std::runtime_error("unimplemented shifted register operand");
    auto value=reg(i.rm,i);
    if(i.shift_amt||i.shift_type==1||i.shift_type==2)
        return "c.shift("+value+","+lit(i.shift_type)+","+lit(i.shift_amt?i.shift_amt:32)+","+flags+")";
    if(i.shift_type!=3)return value;
    auto rrx="[&]{const uint32_t a="+value+",v=(a>>1)|(c.cpsr.carry<<31);";
    if(flags!="false")rrx+="if("+flags+")c.cpsr.carry=a&1u;";
    return rrx+"return v;}()";
}
// ThumbExpandImm_C: a rotated modified immediate copies its top bit to C in a logical flag-setting form.
static std::string logical_flags(const arm_insn& i,const std::string& result) {
    std::string s;
    if(i.width==4&&i.mode==ARM_T32&&i.has_imm&&((i.raw>>16)&0xfa00)==0xf000&&((i.raw>>16&0x400)||(i.raw&0x4000)))
        s="c.cpsr.carry="+lit(i.imm>>31)+";";
    return s+"c.nz("+result+");";
}
static std::string emit(const arm_insn& i) {
    auto R=[&](int n){return reg(n,i);};
    auto D=[&](int n,const std::string& v){return dst(n,v);};
    if(i.width==4){
        auto w=i.raw;unsigned h=w>>16,tail=w&65535;
        // ARM ARM A8.8.220-A8.8.227/A8.8.271-A8.8.278: extend (Rn==15) and extend-and-add with ROR #0/8/16/24.
        // Lowered before the pinned decoder, whose wide SXTH/UXTH/SXTB/UXTB drop the rotation and which lacks the add forms.
        const bool thumb_extend=i.mode==ARM_T32&&(h&0xff80)==0xfa00&&(tail&0xf0c0)==0xf080&&((h>>4)&7)<6;
        const bool arm_extend=i.mode!=ARM_T32&&(w>>28)!=15&&(w&0x0f8003f0u)==0x06800070u&&((w>>20)&7)!=1&&((w>>20)&7)!=5;
        if(thumb_extend||arm_extend){
            static const unsigned thumb_kind[6]={3,7,0,4,2,6};
            const unsigned kind=thumb_extend?thumb_kind[(h>>4)&7]:(w>>20)&7,
                rn=thumb_extend?h&15:(w>>16)&15,rd=thumb_extend?(tail>>8)&15:(w>>12)&15,
                rm=w&15,rotation=(thumb_extend?(tail>>4)&3:(w>>10)&3)*8;
            if(rd==15||rm==15||(thumb_extend&&(rd==13||rm==13||rn==13)))throw std::runtime_error("unpredictable extend register");
            const bool sign=kind<4;const unsigned width=kind&3;
            auto x=rotation?"std::rotr("+R(rm)+","+std::to_string(rotation)+")":R(rm);
            if(width==0){
                auto lane=[&](unsigned shift){
                    auto byte="(("+x+">>"+lit(shift)+")&255u)";
                    return sign?"uint32_t(int32_t(int8_t("+byte+")))":byte;
                };
                auto lo=lane(0),hi=lane(16);
                if(rn!=15){lo="("+R(rn)+"+"+lo+")";hi="(("+R(rn)+">>16)+"+hi+")";}
                return D(rd,"((("+hi+")&65535u)<<16|(("+lo+")&65535u))");
            }
            auto value=width==2?(sign?"uint32_t(int32_t(int8_t("+x+")))":"("+x+"&255u)")
                               :(sign?"uint32_t(int32_t(int16_t("+x+")))":"("+x+"&65535u)");
            return D(rd,rn==15?value:"("+R(rn)+"+"+value+")");
        }
        // The pinned decoder conflates VNMLA with VNMUL and omits VNMLS.
        // Decode these scalar forms before the generic VMUL lowering.
        const auto product=w&0x0fb00e50u;
        if((i.mode==ARM_T32?w>>28==14:w>>28!=15)&&
           (product==0x0e100a00u||product==0x0e100a40u||product==0x0e200a40u)){
            const bool dp=w&256;
            auto index=[&](unsigned low,unsigned high){
                return lit(dp?low|(high<<4):(low<<1)|high);
            };
            return "c.fp_binary("+lit(product==0x0e200a40u?7:(w&64?26:25))+","+lit(dp)+","+
                index((w>>12)&15,(w>>22)&1)+","+index((w>>16)&15,(w>>7)&1)+","+index(w&15,(w>>5)&1)+");";
        }
        // Cortex-A9 NEON MPE TRM 2.7.2. VMRS to APSR transfers NZCV only.
        if((i.mode==ARM_T32?h==0xeee1||h==0xeef1:(w>>28)!=15&&(h&0x0fef)==0x0ee1)&&(tail&0xfff)==0xa10){
            unsigned rt=tail>>12;
            if(h&16)return rt==15?"c.cpsr.nzcv(c.fpscr);":D(rt,"c.fpscr");
            if(rt==15||(i.mode==ARM_T32&&rt==13))throw std::runtime_error("invalid VMSR register");
            return "c.fpscr="+R(rt)+"&0xfff7009fu;";
        }
        // Copies whole D registers through a byte map: byte j of the outputs is byte from[j] of the inputs. Every
        // input is read before the first output is written.
        const auto byte_map=[&](const std::vector<uint8_t>& from){
            std::string s="static constexpr uint8_t from["+std::to_string(from.size())+"]={";
            for(auto x:from)s+=std::to_string(x)+",";
            return s+"};for(unsigned j=0;j<"+lit(uint32_t(from.size()))+";j++)out[j]=in[from[j]];";
        };
        // VLD2/VST2, VLD3/VST3 and VLD4/VST4 (multiple structures), ARM ARM A8.8.322-A8.8.332 and A8.8.406-A8.8.416.
        // Memory interleaves one element of each vector; the type selects the vector count and register spacing.
        if((w&0xff900000u)==(i.mode==ARM_T32?0xf9000000u:0xf4000000u)&&((w>>8)&15)<10&&((w>>8)&15)!=2&&((w>>8)&15)!=6&&((w>>8)&15)!=7){
            const unsigned type=(w>>8)&15,size=(w>>6)&3,align=(w>>4)&3,first=((w>>12)&15)|((w>>18)&16),base=h&15,offset=tail&15;
            const unsigned vectors=type<2?4:type==4||type==5?3:2,banks=type==3?2:1,spacing=type==3||(type&1)?2:1;
            if(size==3||base==15||first+(vectors-1)*spacing+banks>32||(vectors==3&&align>1)||(align==3&&vectors==2&&type!=3))
                throw std::runtime_error("invalid NEON structure transfer");
            const unsigned bytes=8*vectors*banks,element=1u<<size;const bool load=w&(1u<<21);
            std::vector<unsigned> registers;std::vector<uint8_t> from(bytes);
            for(unsigned bank=0;bank<banks;bank++)for(unsigned v=0;v<vectors;v++){
                const unsigned slot=unsigned(registers.size());registers.push_back(first+v*spacing+bank);
                for(unsigned k=0;k<8;k++){
                    const unsigned memory=(((bank*8+k)/element)*vectors+v)*element+k%element;
                    if(load)from[slot*8+k]=uint8_t(memory);else from[memory]=uint8_t(slot*8+k);
                }
            }
            auto s="{uint32_t a="+R(base)+";uint8_t in["+std::to_string(bytes)+"],out["+std::to_string(bytes)+"];";
            if(align)s+="if(a&"+lit((4u<<align)-1)+")m.fault("+lit(i.addr)+",a,\"unaligned NEON structure transfer\");";
            if(load)s+="for(unsigned j=0;j<"+lit(bytes)+";j+=4){const uint32_t x=m.read(a+j,4);std::memcpy(in+j,&x,4);}";
            else for(unsigned j=0;j<registers.size();j++)s+="std::memcpy(in+"+lit(8*j)+",&c.v["+lit(2*registers[j])+"],8);";
            s+=byte_map(from);
            if(load)for(unsigned j=0;j<registers.size();j++)s+="std::memcpy(&c.v["+lit(2*registers[j])+"],out+"+lit(8*j)+",8);";
            else s+="for(unsigned j=0;j<"+lit(bytes)+";j+=4){uint32_t x;std::memcpy(&x,out+j,4);m.write(a+j,x,4);}";
            if(offset!=15)s+=D(base,"a+"+(offset==13?lit(bytes):R(offset)));
            return s+"}";
        }
        // VLD1-VLD4 and VST1-VST4 of one element per vector, to one lane (A8.8.321-A8.8.415) or replicated to all lanes.
        if((w&0xff900000u)==(i.mode==ARM_T32?0xf9800000u:0xf4800000u)){
            const unsigned vectors=((w>>8)&3)+1,first=((w>>12)&15)|((w>>18)&16),base=h&15,offset=tail&15,lane=(w>>4)&15;
            const bool load=w&(1u<<21),all=((w>>10)&3)==3;
            unsigned size=(w>>10)&3,spacing=1,index=0,count=vectors,align=0;bool valid=true;
            if(all){
                const bool aligned=lane&1;size=lane>>2;
                if(vectors==1)count=lane&2?2:1;else if(lane&2)spacing=2;
                valid=load&&(size!=3||(vectors==4&&aligned))&&!(aligned&&(vectors==3||(vectors==1&&!size)));
                if(aligned)align=size==3?16:vectors==4&&size==2?8:vectors<<size;
                if(size==3)size=2;
            }else{
                // The low bits below the lane index hold the register spacing, then the alignment.
                index=lane>>(size+1);
                const unsigned low=lane&((2u<<size)-1),stated=size==2?low&3:low&1;
                if(size&&vectors>1&&(low>>size))spacing=2;
                if(vectors==1){
                    valid=size==0?!low:size==1?!(low&2):!(low&4)&&(low==0||low==3);
                    if(stated)align=1u<<size;
                }else if(vectors==2){valid=size<2||!(low&2);if(stated)align=2u<<size;}
                else if(vectors==3)valid=!stated;
                else{valid=size<2||stated!=3;if(stated)align=size==2?4u<<stated:4u<<size;}
            }
            const unsigned last=first+(vectors==1?count-1:(vectors-1)*spacing),element=1u<<size;
            if(!valid||base==15||last>31)throw std::runtime_error("invalid NEON element transfer");
            auto s="{uint32_t a="+R(base)+";";
            if(align>1)s+="if(a&"+lit(align-1)+")m.fault("+lit(i.addr)+",a,\"unaligned NEON structure transfer\");";
            // Every element is read before a register changes.
            if(load)for(unsigned v=0;v<vectors;v++){
                const auto name="e"+std::to_string(v);
                s+="uint32_t "+name+"=m.read(a+"+lit(v*element)+","+lit(element)+");";
                if(all&&size<2)s+=name+"*="+lit(size?0x00010001u:0x01010101u)+";";
            }
            for(unsigned v=0;v<count;v++){
                const unsigned d=first+v*spacing,word=2*d+index*element/4,shift=8*(index*element%4);
                if(all){for(unsigned j=0;j<2;j++)s+="c.v["+std::to_string(2*d+j)+"]=e"+std::to_string(vectors==1?0:v)+";";continue;}
                const auto slot="c.v["+std::to_string(word)+"]";
                if(!load)s+="m.write(a+"+lit(v*element)+","+slot+">>"+lit(shift)+(size==2?"":"&"+lit(size?0xffffu:0xffu))+","+lit(element)+");";
                else if(size==2)s+=slot+"=e"+std::to_string(v)+";";
                else s+=slot+"=("+slot+"&"+lit(~((size?0xffffu:0xffu)<<shift))+")|(e"+std::to_string(v)+"<<"+lit(shift)+");";
            }
            if(offset!=15)s+=D(base,"a+"+(offset==13?lit(vectors*element):R(offset)));
            return s+"}";
        }
        // VLD1 and VST1 (multiple elements) are plain word transfers. The pinned decoder reads other words of this
        // space as integer loads and stores, so nothing may pass beyond this block.
        if((w&0xff900000u)==(i.mode==ARM_T32?0xf9000000u:0xf4000000u)){
            unsigned type=(i.raw>>8)&15,count=type==7?1:type==10?2:type==6?3:type==2?4:0;
            unsigned first=(((i.raw>>12)&15)|(((i.raw>>22)&1)<<4))*2,base=h&15,offset=tail&15;
            bool load=i.raw&(1u<<21);
            if(!count||base==15||first+count*2>64)throw std::runtime_error("unsupported NEON structure transfer");
            auto s="{uint32_t a="+R(base)+";";
            for(unsigned j=0;j<count*2;j++)s+=load?"c.v["+std::to_string(first+j)+"]=m.read(a+"+lit(j*4)+",4);":"m.write(a+"+lit(j*4)+",c.v["+std::to_string(first+j)+"],4);";
            if(offset!=15)s+=D(base,"a+"+(offset==13?lit(count*8):R(offset)));return s+"}";
        }
        // VDUP (scalar): the lowest set bit selects element size, upper bits select the lane.
        if((w&0xffb00f90u)==(i.mode==ARM_T32?0xffb00c00u:0xf3b00c00u)){
            unsigned imm=h&15,dest=((w>>12)&15)|((w>>18)&16),source=(w&15)|((w>>1)&16);
            unsigned words=w&64?4:2;
            if(!(imm&7)||(words==4&&(dest&1)))throw std::runtime_error("invalid NEON scalar duplicate");
            unsigned size=std::countr_zero(imm),bits=8u<<size,offset=(imm>>(size+1))*bits;
            unsigned mask=0xffffffffu>>(32-bits);
            return "{uint32_t lane=(c.v["+lit(source*2+offset/32)+"]>>"+lit(offset%32)+")&"+lit(mask)+";"
                   "for(unsigned j=0;j<"+lit(words)+";j++)c.v["+lit(dest*2)+"+j]=lane*"+lit(0xffffffffu/mask)+";}";
        }
        auto misc=w&0xffbf0fd0u;
        bool widen=misc==(i.mode==ARM_T32?0xff880a10u:0xf3880a10u);
        bool half=misc==(i.mode==ARM_T32?0xff900a10u:0xf3900a10u);
        bool signed_half=misc==(i.mode==ARM_T32?0xef900a10u:0xf2900a10u);
        bool high=(w&0xffbf0fd0u)==(i.mode==ARM_T32?0xffb20300u:0xf3b20300u);
        if(widen||high||half||signed_half){
            // VMOVL and VSHLL.I8 #8. Snapshot Dm before writing an overlapping Qd.
            unsigned dest=((w>>12)&15)|((w>>18)&16),source=(w&15)|((w>>1)&16);
            if(dest&1)throw std::runtime_error("invalid NEON widening destination");
            auto expr=signed_half?"uint32_t(int32_t(int16_t(pair)))":half?"pair&65535u":
                "((pair&255u)|((pair&0xff00u)<<8))<<"+lit(high?8:0);
            return "{uint64_t input=c.v["+lit(source*2)+"]|(uint64_t(c.v["+lit(source*2+1)+"])<<32);"
                   "for(unsigned j=0;j<4;j++){uint32_t pair=uint32_t(input>>(j*16));c.v["+lit(dest*2)+"+j]="+expr+";}}";
        }
        // VMOVN, VQMOVUN, VQMOVN.S and VQMOVN.U: two-register misc A=10,
        // B=010<op>. Saturation sets FPSCR.QC. Qm is read before Dd is written.
        if((w&0xffb30f10u)==(i.mode==ARM_T32?0xffb20200u:0xf3b20200u)){
            unsigned dest=((w>>12)&15)|((w>>18)&16),source=(w&15)|((w>>1)&16),size=(w>>18)&3,op=(w>>6)&3;
            if(source&1||size==3)throw std::runtime_error("invalid NEON narrowing operands");
            const unsigned bits=16u<<size,half=64/bits;
            auto u64=[](uint64_t x){return std::to_string(x)+"ull";};
            const uint64_t umax=(1ull<<(bits/2))-1,smax=umax>>1;
            std::string extend=bits==64?"int64_t(x)":"(int64_t(x<<"+std::to_string(64-bits)+")>>"+std::to_string(64-bits)+")";
            std::string lane=op==0?"uint64_t r=x&"+u64(umax)+";":
                op==1?"int64_t s="+extend+";uint64_t r=s<0?0:uint64_t(s)>"+u64(umax)+"?"+u64(umax)+":uint64_t(s);if(uint64_t(s)!=r)c.fpscr|=0x08000000u;":
                op==2?"int64_t s="+extend+",t=s<-"+std::to_string(smax)+"ll-1?-"+std::to_string(smax)+"ll-1:s>"+std::to_string(smax)+"ll?"+std::to_string(smax)+"ll:s;"
                      "if(t!=s)c.fpscr|=0x08000000u;uint64_t r=uint64_t(t)&"+u64(umax)+";":
                "uint64_t r=x>"+u64(umax)+"?"+u64(umax)+":x;if(r!=x)c.fpscr|=0x08000000u;";
            return "{const uint64_t in[2]={c.v["+lit(source*2)+"]|(uint64_t(c.v["+lit(source*2+1)+"])<<32),"
                   "c.v["+lit(source*2+2)+"]|(uint64_t(c.v["+lit(source*2+3)+"])<<32)};uint64_t out=0;"
                   "for(unsigned j=0;j<"+lit(2*half)+";j++){uint64_t x=(in[j/"+lit(half)+"]>>((j%"+lit(half)+")*"+lit(bits)+"))"+
                   (bits==64?"":"&"+u64((1ull<<bits)-1))+";"+lane+"out|=r<<(j*"+lit(bits/2)+");}"
                   "c.v["+lit(dest*2)+"]=uint32_t(out);c.v["+lit(dest*2+1)+"]=uint32_t(out>>32);}";
        }
        // Normalize the two Advanced SIMD opcode prefixes for the shared lane forms.
        const bool thumb=i.mode==ARM_T32;
        const unsigned d=((w>>12)&15)|((w>>18)&16),n=((w>>16)&15)|((w>>3)&16),m=(w&15)|((w>>1)&16);
        const unsigned lanes=w&64?4:2;
        // VPMIN/VPMAX.S32 reduce each D input to one lane. Snapshot
        // both pairs before writing, including when Dd aliases Dm.
        if((w&0xffb00f40u)==(thumb?0xef200a00u:0xf2200a00u)){
            const auto reduce=[&](unsigned reg){
                auto a="c.v["+lit(2*reg)+"]",b="c.v["+lit(2*reg+1)+"]";
                return "int32_t("+a+")"+(w&16?"<":">")+"int32_t("+b+")?"+a+":"+b;
            };
            return "{uint32_t a="+reduce(n)+",b="+reduce(m)+";c.v["+lit(2*d)+"]=a;c.v["+lit(2*d+1)+"]=b;}";
        }
        // VMIN/VMAX.S32 (A1/T1). Signed comparisons leave FPSCR untouched;
        // D and Q forms may overwrite either input independently per lane.
        if((w&0xffb00f00u)==(thumb?0xef200600u:0xf2200600u)){
            if(lanes==4&&((d|n|m)&1))throw std::runtime_error("invalid NEON signed min/max quad group");
            return "{for(unsigned j=0;j<"+lit(lanes)+";j++){uint32_t a=c.v["+lit(2*n)+"+j],b=c.v["+lit(2*m)+"+j];"
                   "c.v["+lit(2*d)+"+j]=int32_t(a)"+(w&16?"<":">")+"int32_t(b)?a:b;}}";
        }
        if((w&0xffb00010u)==(thumb?0xefb00000u:0xf2b00000u)){
            unsigned offset=(w>>8)&15;
            if(offset>=lanes*4||(lanes==4&&((d|n|m)&1)))throw std::runtime_error("invalid VEXT operands");
            // Snapshot both inputs before writing an overlapping destination.
            auto word=[&](unsigned index){return "c.v["+lit(2*(index<lanes?n:m)+index%lanes)+"]";};
            std::string code="{uint32_t x[]={";
            for(unsigned j=0;j<lanes;j++){
                unsigned index=j+offset/4,shift=8*(offset%4);
                code+=word(index);
                if(shift)code+=">>"+lit(shift)+"|"+word(index+1)+"<<"+lit(32-shift);
                code+=",";
            }
            return code+"};for(unsigned j=0;j<"+lit(lanes)+";j++)c.v["+lit(2*d)+"+j]=x[j];}";
        }
        if((w&0xffb00f50u)==(thumb?0xff000d00u:0xf3000d00u))
            return "c.fp_binary(15,false,"+lit(2*d)+","+lit(2*n)+","+lit(2*m)+");";
        unsigned shift_form=w&0xff800f90u;
        bool shr=shift_form==(thumb?0xff800090u:0xf3800090u),shl=shift_form==(thumb?0xef800590u:0xf2800590u);
        bool sri=shift_form==(thumb?0xff800490u:0xf3800490u),sli=shift_form==(thumb?0xff800590u:0xf3800590u);
        if(shr||shl||sri||sli){
            unsigned shift=shr||sri?64-(h&63):h&63;
            if(lanes==4&&((d|m)&1))throw std::runtime_error("invalid NEON shift quad group");
            auto pair=[&](unsigned reg){return "(uint64_t(c.v["+lit(2*reg)+"+j])|(uint64_t(c.v["+lit(2*reg+1)+"+j])<<32))";};
            std::string value=shift==64?"0ull":pair(m)+(shr||sri?">>":"<<")+lit(shift);
            if(sli||sri){
                uint64_t keep=shift==64?~0ull:sli?~(~0ull<<shift):~(~0ull>>shift);
                value+="|("+pair(d)+"&"+std::to_string(keep)+"ull)";
            }
            return "{for(unsigned j=0;j<"+lit(lanes)+";j+=2){uint64_t x="+value+";c.v["+lit(2*d)+"+j]=uint32_t(x);c.v["+lit(2*d+1)+"+j]=uint32_t(x>>32);}}";
        }
        // ARMv7 Advanced SIMD A1/T1. Reverse within halfwords or swap
        // neighbouring halfwords. Each word is independent, even in place.
        const auto permute=w&0xffbf0f90u;
        bool rev16=permute==(thumb?0xffb00100u:0xf3b00100u);
        if(rev16||permute==(thumb?0xffb40080u:0xf3b40080u)){
            if(lanes==4&&((d|m)&1))throw std::runtime_error("invalid VREV quad group");
            return "{for(unsigned j=0;j<"+lit(lanes)+";j++){uint32_t x=c.v["+lit(m*2)+"+j];c.v["+lit(d*2)+"+j]="+
                (rev16?"((x&0x00ff00ffu)<<8)|((x>>8)&0x00ff00ffu)":"(x<<16)|(x>>16)")+";}}";
        }
        // VUZP.16 reads both vectors before separating even and odd lanes.
        if(permute==(thumb?0xffb60100u:0xf3b60100u)){
            if(d==m||(lanes==4&&((d|m)&1)))throw std::runtime_error("invalid VUZP.16 group");
            return "{uint32_t x[8];for(unsigned j=0;j<"+lit(lanes)+";j++){x[j]=c.v["+lit(2*d)+"+j];x[j+"+lit(lanes)+"]=c.v["+lit(2*m)+"+j];}"
                "for(unsigned j=0;j<"+lit(lanes)+";j++){uint32_t a=x[2*j],b=x[2*j+1];"
                "c.v["+lit(2*d)+"+j]=(a&65535u)|(b<<16);c.v["+lit(2*m)+"+j]=(a>>16)|(b&0xffff0000u);}}";
        }
        auto dword=[&](unsigned reg){return "(uint64_t(c.v["+lit(2*reg)+"])|(uint64_t(c.v["+lit(2*reg+1)+"])<<32))";};
        // ARMv7 Advanced SIMD. VCGE.S8 compares the bytes independently.
        if((w&0xffb00f10u)==(thumb?0xef000310u:0xf2000310u)){
            if(lanes==4&&((d|n|m)&1))throw std::runtime_error("invalid VCGE.S8 quad group");
            return "{for(unsigned j=0;j<"+lit(lanes)+";j++){uint32_t a=c.v["+lit(2*n)+"+j]^0x80808080u,b=c.v["+lit(2*m)+"+j]^0x80808080u,out=0;"
                "for(unsigned k=0;k<32;k+=8)if(uint8_t(a>>k)>=uint8_t(b>>k))out|=255u<<k;c.v["+lit(2*d)+"+j]=out;}}";
        }
        // VPADDL.U8/U16 and VPADAL.U16. A byte pair sums to at most 510,
        // so the packed halfwords cannot carry into the adjacent result.
        bool add_pairs8=permute==(thumb?0xffb00280u:0xf3b00280u);
        bool accumulate_pairs16=permute==(thumb?0xffb40680u:0xf3b40680u);
        if(add_pairs8||accumulate_pairs16||permute==(thumb?0xffb40280u:0xf3b40280u)){
            if(lanes==4&&((d|m)&1))throw std::runtime_error("invalid pairwise widening group");
            return "{for(unsigned j=0;j<"+lit(lanes)+";j++){uint32_t x=c.v["+lit(2*m)+"+j];c.v["+lit(2*d)+"+j]"+
                (accumulate_pairs16?"+=":"=")+(add_pairs8?"(x&0x00ff00ffu)+((x>>8)&0x00ff00ffu)":"(x&65535u)+(x>>16)")+";}}";
        }
        // VMULL.U8 and VADDW.U8. Snapshot all narrow sources before
        // writing an overlapping Qd. Each halfword of VADDW wraps separately.
        const auto wide_form=w&0xffb00f50u;
        bool addw=wide_form==(thumb?0xff800100u:0xf3800100u);
        if(addw||wide_form==(thumb?0xff800c00u:0xf3800c00u)){
            if((d&1)||(addw&&(n&1)))throw std::runtime_error("invalid NEON widening group");
            std::string code="{uint64_t x="+dword(m)+";";
            if(!addw)code+="uint64_t y="+dword(n)+";";
            code+="for(unsigned j=0;j<4;j++){uint32_t lo=x&255u,hi=(x>>8)&255u;x>>=16;";
            if(addw)code+="uint32_t a=c.v["+lit(2*n)+"+j];lo=(lo+a)&65535u;hi+=a>>16;";
            else code+="lo*=y&255u;hi*=(y>>8)&255u;y>>=16;";
            return code+"c.v["+lit(2*d)+"+j]=lo|(hi<<16);}}";
        }
        // VMLAL.U16 and VMLSL.U16 accumulate modular 32-bit products.
        bool subtract=wide_form==(thumb?0xff900a00u:0xf3900a00u);
        if(subtract||wide_form==(thumb?0xff900800u:0xf3900800u)){
            if(d&1)throw std::runtime_error("invalid multiply-long destination");
            return "{uint64_t a="+dword(n)+",b="+dword(m)+";for(unsigned j=0;j<4;j++){c.v["+lit(2*d)+"+j]"+
                (subtract?"-=":"+=")+"uint32_t(a&65535u)*uint32_t(b&65535u);a>>=16;b>>=16;}}";
        }
        // VSHRN.I32 narrows four words into Dd without rounding.
        if((w&0xffb00fd0u)==(thumb?0xef900810u:0xf2900810u)){
            if(m&1)throw std::runtime_error("invalid VSHRN.I32 source");
            auto shift=lit(32-(h&31));
            return "{uint32_t out[2];for(unsigned j=0;j<2;j++)out[j]=((c.v["+lit(2*m)+"+2*j]>>"+shift+")&65535u)|"
                "((c.v["+lit(2*m+1)+"+2*j]>>"+shift+")<<16);c.v["+lit(2*d)+"]=out[0];c.v["+lit(2*d+1)+"]=out[1];}";
        }
        if(wide_form==(thumb?0xef200b10u:0xf2200b10u)){
            return "{uint32_t a=c.v["+lit(2*n)+"]+c.v["+lit(2*n+1)+"],b=c.v["+lit(2*m)+"]+c.v["+lit(2*m+1)+"];"
                "c.v["+lit(2*d)+"]=a;c.v["+lit(2*d+1)+"]=b;}";
        }
        // VMULL.P8 widens eight polynomial products with XOR accumulation.
        if((w&0xffb00f50u)==(thumb?0xef800e00u:0xf2800e00u)){
            if(d&1)throw std::runtime_error("invalid VMULL.P8 destination");
            return "{uint64_t a="+dword(n)+",b="+dword(m)+";for(unsigned j=0;j<4;j++){"
                "uint32_t x=(a&255u)|((a&0xff00u)<<8),y=(b&255u)|((b&0xff00u)<<8),out=0;"
                "for(unsigned k=0;k<8;k++){out^=x*((y&1u))&65535u;out^=(x&0xffff0000u)*((y>>16)&1u);x<<=1;y>>=1;}"
                "c.v["+lit(2*d)+"+j]=out;a>>=16;b>>=16;}}";
        }
        // VSHLL.U16/U32 (immediate). The top bit of imm6 selects the input width.
        if((w&0xff800fd0u)==(thumb?0xff800a10u:0xf3800a10u)&&(h&63)>16){
            if(d&1)throw std::runtime_error("invalid VSHLL destination");
            unsigned width=(h&32)?32:16,shift=(h&63)-width;
            std::string code="{uint64_t x="+dword(m)+";";
            if(width==16)return code+"for(unsigned j=0;j<4;j++){c.v["+lit(2*d)+"+j]=uint32_t(x&65535u)<<"+lit(shift)+";x>>=16;}}";
            return code+"for(unsigned j=0;j<4;j+=2){uint64_t t=(x&0xffffffffu)<<"+lit(shift)+";"
                "c.v["+lit(2*d)+"+j]=uint32_t(t);c.v["+lit(2*d+1)+"+j]=uint32_t(t>>32);x>>=32;}}";
        }
        if((w&0xffb00f10u)==(thumb?0xef300800u:0xf2300800u)){
            if(lanes==4&&((d|n|m)&1))throw std::runtime_error("invalid VADD.I64 register group");
            std::string code="{";
            for(unsigned j=0;j<lanes/2;j++)code+="{uint64_t x="+dword(n+j)+"+"+dword(m+j)+";c.v["+lit(2*d+2*j)+"]=uint32_t(x);c.v["+lit(2*d+2*j+1)+"]=uint32_t(x>>32);}";
            return code+"}";
        }
        // VORR/VBIC.I32 (cmode 0xx1), VMVN.I16 (10x0) and VMVN.I32 (110x).
        bool filled=(w&(thumb?0xefb80eb0u:0xfeb80eb0u))==(thumb?0xef800c30u:0xf2800c30u);
        bool invert=filled||(w&(thumb?0xefb80db0u:0xfeb80db0u))==(thumb?0xef800830u:0xf2800830u);
        if(invert||(w&(thumb?0xefb80990u:0xfeb80990u))==(thumb?0xef800110u:0xf2800110u)){
            if(lanes==4&&(d&1))throw std::runtime_error("invalid modified immediate register group");
            uint32_t value=(((w>>(thumb?28:24))&1)<<7)|((h&7)<<4)|(w&15);
            if(filled){
                // AdvSIMDExpandImm fills the low byte or halfword before inversion.
                value=w&0x100?(value<<16)|0xffffu:(value<<8)|0xffu;
            }else{
                value<<=((w>>9)&3)*8;
                if(invert)value|=value<<16;
            }
            return "{for(unsigned j=0;j<"+lit(lanes)+";j++)c.v["+lit(2*d)+"+j]"+(invert?"=":w&32?"&=":"|=")+
                lit(w&32?~value:value)+";}";
        }
        if((w&0xffbf0f90u)==(thumb?0xffb80000u:0xf3b80000u)){
            if(lanes==4&&((d|m)&1))throw std::runtime_error("invalid VREV64.32 quad group");
            return "{for(unsigned j=0;j<"+lit(lanes)+";j+=2){auto low=c.v["+lit(2*m)+"+j];c.v["+lit(2*d)+"+j]=c.v["+lit(2*m+1)+"+j];c.v["+lit(2*d+1)+"+j]=low;}}";
        }
        if((w&0xffbf0f90u)==(thumb?0xffba0080u:0xf3ba0080u)){
            if(d==m||(lanes==4&&((d|m)&1)))throw std::runtime_error("invalid VTRN.32 operands");
            return "{for(unsigned j=0;j<"+lit(lanes)+";j+=2)std::swap(c.v["+lit(2*d+1)+"+j],c.v["+lit(2*m)+"+j]);}";
        }
        unsigned scalar_form=w&(thumb?0xefb00f50u:0xfeb00f50u);
        bool mul=scalar_form==(thumb?0xefa00940u:0xf2a00940u);
        bool mla=scalar_form==(thumb?0xefa00140u:0xf2a00140u);
        bool mls=scalar_form==(thumb?0xefa00540u:0xf2a00540u);
        if(mul||mla||mls){
            // Write the selected source lane last if it aliases Vd.
            unsigned count=w&(1u<<(thumb?28:24))?4:2,scalar=2*(w&15)+((w>>5)&1);
            if(count==4&&((d|n)&1))throw std::runtime_error("invalid VMUL scalar quad group");
            auto lane=[&](unsigned j){return "c.fp_binary("+lit(mul?8:mla?22:23)+",false,"+lit(2*d+j)+","+lit(2*n+j)+","+lit(scalar)+");";};
            std::string code;
            for(unsigned j=0;j<count;j++)if(2*d+j!=scalar)code+=lane(j);
            if(scalar>=2*d&&scalar<2*d+count)code+=lane(scalar-2*d);
            return code;
        }
        unsigned unary=w&0xffbf0f90u;
        bool negative=unary==(thumb?0xffb90780u:0xf3b90780u);
        bool le=unary==(thumb?0xffb90580u:0xf3b90580u),lt=unary==(thumb?0xffb90600u:0xf3b90600u);
        bool equal_zero=unary==(thumb?0xffb90100u:0xf3b90100u);
        bool float_equal_zero=unary==(thumb?0xffb90500u:0xf3b90500u);
        bool absolute=unary==(thumb?0xffb90700u:0xf3b90700u);
        bool greater_zero=unary==(thumb?0xffb90400u:0xf3b90400u);
        bool ge_zero=unary==(thumb?0xffb90480u:0xf3b90480u);
        bool signed_less_zero=unary==(thumb?0xffb90200u:0xf3b90200u);
        if(negative||absolute||le||lt||greater_zero||ge_zero||equal_zero||float_equal_zero||signed_less_zero){
            if(lanes==4&&((d|m)&1))throw std::runtime_error("invalid unary NEON quad group");
            auto operation=equal_zero?"c.v["+lit(2*d)+"+j]=c.v["+lit(2*m)+"+j]?0u:0xffffffffu;":
                signed_less_zero?"c.v["+lit(2*d)+"+j]=0u-(c.v["+lit(2*m)+"+j]>>31);":
                (negative||absolute)?"c.v["+lit(2*d)+"+j]=c.v["+lit(2*m)+"+j]"+(negative?"^0x80000000u;":"&0x7fffffffu;"):
                "c.fp_binary("+lit(float_equal_zero?21:greater_zero?24:ge_zero?29:le?17:18)+",false,"+lit(2*d)+"+j,"+lit(2*m)+"+j,~0u);";
            return "{for(unsigned j=0;j<"+lit(lanes)+";j++)"+operation+"}";
        }
        // VCVT.F16.F32 Dd,Qm, A1/T1. The reverse conversion uses bit 8.
        if((w&0xffbf0fd0u)==(thumb?0xffb60600u:0xf3b60600u)){
            if(m&1)throw std::runtime_error("invalid odd NEON half-conversion source");
            return "c.neon_convert(4,"+lit(2*d)+","+lit(2*m)+");";
        }
        // VCVT between F32 and S32/U32, Advanced SIMD two-register misc.
        if((w&0xffbf0e10u)==(thumb?0xffbb0600u:0xf3bb0600u)){
            if(lanes==4&&((d|m)&1))throw std::runtime_error("invalid VCVT quad group");
            return "{for(unsigned j=0;j<"+lit(lanes)+";j++)c.neon_convert("+lit((w>>7)&3)+","+lit(2*d)+"+j,"+lit(2*m)+"+j);}";
        }
        // VQSHRN, VQSHRUN, VQRSHRN and VQRSHRUN (A8.8.374, A8.8.377): shift right, optionally rounding, then saturate
        // each lane to half its width and record saturation in FPSCR.QC. All lanes are read before D is written.
        const uint32_t narrow=w&(thumb?0xef800e90u:0xfe800e90u);
        if(narrow==(thumb?0xef800810u:0xf2800810u)&&(w&0x00380000u)&&((w&0x100)||(w&(1u<<(thumb?28:24))))){
            const bool u=w&(1u<<(thumb?28:24)),same=w&0x100,round=w&0x40;const unsigned imm=(w>>16)&63,size=imm>=32?4:imm>=16?2:1,shift=16*size-imm;
            if(m&1)throw std::runtime_error("invalid odd NEON narrowing source");
            const std::string wide=same&&u?"uint64_t":"int64_t",from=std::string(same&&u?"uint":"int")+lit(16*size).substr(0,2)+"_t";
            const auto signed_result=same&&!u;const uint64_t span=(1ull<<(8*size))-1;
            const std::string low=signed_result?"-"+std::to_string(span/2+1)+"ll":"0",high=signed_result?std::to_string(span/2)+"ll":std::to_string(span)+"ll";
            return "{"+from+" in["+lit(8/size)+"];uint64_t out=0;std::memcpy(in,&c.v["+lit(2*m)+"],16);for(unsigned j=0;j<"+lit(8/size)+";j++){"
                +wide+" x=in[j];const bool up="+(round?"(x>>"+lit(shift-1)+")&1":"false")+";x=(x>>"+lit(shift)+")+up;"
                "if(x>"+wide+"("+high+")){x="+wide+"("+high+");c.fpscr|=0x08000000u;}"+(same&&u?"":"else if(x<"+low+"){x="+low+";c.fpscr|=0x08000000u;}")+
                "out|=(uint64_t(x)&"+std::to_string(span)+"ull)<<(j*"+lit(8*size)+");}std::memcpy(&c.v["+lit(2*d)+"],&out,8);}";
        }
        // VCVT between F32 and 32-bit fixed point (A8.8.305) with standard rounding: truncation to fixed point, nearest
        // from it. Scaling by a power of two only moves the exponent; what no longer fits saturates like the clamp.
        if((w&0xffa00e90u)==(thumb?0xffa00e10u:0xf3a00e10u)||(w&0xffa00e90u)==(thumb?0xefa00e10u:0xf2a00e10u)){
            if(lanes==4&&((d|m)&1))throw std::runtime_error("invalid VCVT quad group");
            const bool is_unsigned=w&(1u<<(thumb?28:24)),to_fixed=w&256;const unsigned fraction=64-((w>>16)&63);const auto scale=lit(fraction<<23);
            return "{for(unsigned j=0;j<"+lit(lanes)+";j++){"+(to_fixed?
                "uint32_t x=c.v["+lit(2*m)+"+j];const uint32_t e=(x>>23)&255u;if(e&&e!=255u)x=e+"+lit(fraction)+">=255u?(x&0x80000000u)|0x7f7fffffu:x+"+scale+";"
                "c.v["+lit(2*d)+"+j]=x;c.neon_convert("+lit(is_unsigned?3:2)+","+lit(2*d)+"+j,"+lit(2*d)+"+j);":
                "c.neon_convert("+lit(is_unsigned?1:0)+","+lit(2*d)+"+j,"+lit(2*m)+"+j);if(c.v["+lit(2*d)+"+j])c.v["+lit(2*d)+"+j]-="+scale+";")+"}}";
        }
        bool equal32=(w&0xffb00f10u)==(thumb?0xff200810u:0xf3200810u);
        bool add32=(w&0xffb00f10u)==(i.mode==ARM_T32?0xef200800u:0xf2200800u);
        bool sub32=(w&0xffb00f10u)==(thumb?0xff200800u:0xf3200800u);
        bool greater32=(w&0xffb00f10u)==(i.mode==ARM_T32?0xff200300u:0xf3200300u);
        bool signed_greater32=(w&0xffb00f10u)==(thumb?0xef200300u:0xf2200300u);
        if(add32||sub32||greater32||signed_greater32||equal32){
            unsigned dest=((w>>12)&15)|((w>>18)&16),left=((w>>16)&15)|((w>>3)&16),right=(w&15)|((w>>1)&16),words=w&64?4:2;
            if(words==4&&((dest|left|right)&1))throw std::runtime_error("invalid NEON integer quad group");
            return "{for(unsigned j=0;j<"+lit(words)+";j++){uint32_t a=c.v["+lit(left*2)+"+j],b=c.v["+lit(right*2)+"+j];"
                   "c.v["+lit(dest*2)+"+j]="+(add32?"a+b":sub32?"a-b":equal32?"a==b?0xffffffffu:0u":
                   signed_greater32?"(a^0x80000000u)>(b^0x80000000u)?0xffffffffu:0u":"a>b?0xffffffffu:0u")+";}}";
        }
        bool reciprocal=i.mode==ARM_T32?(w&0xffbf0f90u)==0xffbb0500u:(w&0xffbf0f90u)==0xf3bb0500u;
        bool root=unary==(thumb?0xffbb0580u:0xf3bb0580u);
        if(reciprocal||root){
            unsigned dest=((w>>12)&15)|((w>>18)&16),source=(w&15)|((w>>1)&16),words=w&64?4:2;
            if(words==4&&((dest|source)&1))throw std::runtime_error("invalid NEON reciprocal quad group");
            return "{for(unsigned j=0;j<"+lit(words)+";j++)c.fp_binary("+lit(root?19:9)+",false,"+lit(dest*2)+"+j,"+lit(source*2)+"+j,0);}";
        }
        bool step=i.mode==ARM_T32?(w&0xffa00f10u)==0xef000f10u:(w&0xffa00f10u)==0xf2000f10u;
        bool vector_multiply=i.mode==ARM_T32?(w&0xffa00f10u)==0xff000d10u:(w&0xffa00f10u)==0xf3000d10u;
        bool sum=(w&0xff900f10u)==(i.mode==ARM_T32?0xef000d00u:0xf2000d00u);
        bool extreme=(w&0xff900f10u)==(i.mode==ARM_T32?0xef000f00u:0xf2000f00u);
        bool root_step=(w&0xffb00f10u)==(thumb?0xef200f10u:0xf2200f10u);
        bool gt=(w&0xffb00f10u)==(thumb?0xff200e00u:0xf3200e00u);
        bool ge=(w&0xffb00f10u)==(thumb?0xff000e00u:0xf3000e00u);
        bool eq=(w&0xffb00f10u)==(thumb?0xef000e00u:0xf2000e00u);
        bool accumulate=(w&0xff900f10u)==(thumb?0xef000d10u:0xf2000d10u);
        bool magnitude_compare=(w&0xff900f10u)==(thumb?0xff000e10u:0xf3000e10u);
        if(vector_multiply||step||sum||extreme||root_step||gt||eq||accumulate||magnitude_compare||ge){
            unsigned dest=((w>>12)&15)|((w>>18)&16),left=((w>>16)&15)|((w>>3)&16),right=(w&15)|((w>>1)&16),words=w&64?4:2;
            if((w&(1u<<20))||(words==4&&((dest|left|right)&1)))throw std::runtime_error("invalid/unsupported NEON floating multiply encoding");
            bool alternate=w&(1u<<21);
            unsigned op=magnitude_compare?(alternate?28:27):accumulate?(alternate?23:22):sum?(alternate?12:11):extreme?(alternate?13:14):step?10:root_step?20:gt?16:ge?29:eq?21:8;
            return "{for(unsigned j=0;j<"+lit(words)+";j++)c.fp_binary("+lit(op)+",false,"+lit(dest*2)+"+j,"+lit(left*2)+"+j,"+lit(right*2)+"+j);}";
        }
        bool reverse=i.mode==ARM_T32?(h&0xfff0)==0xfa90&&(tail&0xf0f0)==0xf0a0:
            (w>>28)!=15&&(w&0x0fff0ff0u)==0x06ff0f30u;
        if(reverse){
            unsigned source=w&15,dest=(w>>(i.mode==ARM_T32?8:12))&15;
            if(source==15||dest==15||(i.mode==ARM_T32&&(source==13||dest==13||(h&15)!=source)))throw std::runtime_error("invalid RBIT register encoding");
            return "{uint32_t value="+R(source)+",result=0;for(unsigned bit=0;bit<32;bit++)result|=((value>>bit)&1u)<<(31-bit);"+D(dest,"result")+"}";
        }
        // SSAT and USAT with an immediate or arithmetically shifted operand; saturation sets CPSR.Q.
        if(i.mode==ARM_T32?(h&0xff50)==0xf300&&!(tail&0x8020)&&(!(h&32)||(tail&0x70c0)):(w>>28)!=15&&(w&0x0fa00030u)==0x06a00010u){
            const bool is_unsigned=i.mode==ARM_T32?h&128:w&(1u<<22),arithmetic=i.mode==ARM_T32?h&32:w&64;
            const unsigned source=i.mode==ARM_T32?h&15:w&15,dest=(w>>(i.mode==ARM_T32?8:12))&15;
            const unsigned amount=i.mode==ARM_T32?((tail>>10)&28)|((tail>>6)&3):(w>>7)&31,field=i.mode==ARM_T32?tail&31:(w>>16)&31;
            if(source==15||dest==15||(i.mode==ARM_T32&&(source==13||dest==13)))throw std::runtime_error("invalid saturate registers");
            const auto high=std::to_string((1ull<<field)-1)+"ll",low=is_unsigned?std::string("0"):"(-"+high+"-1)";
            const auto operand_value=arithmetic?"int64_t(int32_t("+R(source)+"))>>"+lit(amount?amount:32):"int64_t(int32_t("+R(source)+"<<"+lit(amount)+"))";
            return "{int64_t t="+operand_value+";if(t>"+high+"){t="+high+";c.cpsr.rest|=0x08000000u;}else if(t<"+low+"){t="+low+";c.cpsr.rest|=0x08000000u;}"+D(dest,"uint32_t(t)")+"}";
        }
        // Advanced SIMD VNEG (integer), A1/T1. Unsigned subtraction
        // wraps independently in each lane, including the signed minimum.
        if((w&0xffb30f90u)==(thumb?0xffb10380u:0xf3b10380u)){
            const unsigned dest=((w>>12)&15)|((w>>18)&16),source=(w&15)|((w>>1)&16);
            const unsigned size=(w>>18)&3,words=(w&64)?4:2;
            if(size==3||(words==4&&((dest|source)&1)))throw std::runtime_error("invalid NEON VNEG integer encoding");
            const unsigned width=8u<<size;
            const auto mask=lit(0xffffffffu>>(32-width));
            return "{for(unsigned j=0;j<"+lit(words)+";j++){uint32_t x=c.v["+lit(source*2)+"+j],out=0;"
                "for(unsigned b=0;b<32;b+="+lit(width)+")out|=((0u-(x>>b))&"+mask+")<<b;"
                "c.v["+lit(dest*2)+"+j]=out;}}";
        }
        if((w&(thumb?0xefb80090u:0xfeb80090u))==(thumb?0xef800010u:0xf2800010u)){
            unsigned first=(((w>>12)&15)|(((w>>22)&1)<<4))*2,words=(w&64)?4:2;
            if(first+words>64||(words==4&&(first&3)))throw std::runtime_error("invalid NEON register group");
            unsigned imm=(((w>>(thumb?28:24))&1)<<7)|(((w>>16)&7)<<4)|(w&15),cmode=(w>>8)&15,op=(w>>5)&1;
            uint32_t value=0;uint64_t wide=0;
            if(cmode<8&&!(cmode&1)){value=imm<<((cmode/2)*8);if(op)value=~value;}
            else if((cmode==8||cmode==10)&&!op){value=imm<<((cmode-8)*4);value|=value<<16;}
            else if(cmode==12&&!op)value=(imm<<8)|255;
            else if(cmode==13&&!op)value=(imm<<16)|65535;
            else if(cmode==14&&!op)value=imm*0x01010101u;
            else if(cmode==14&&op){for(unsigned j=0;j<8;j++)if(imm&(1u<<j))wide|=uint64_t(255)<<(j*8);}
            else if(cmode==15&&!op)value=((imm&128)<<24)|((imm&64)?0x3e000000u:0x40000000u)|((imm&63)<<19);
            else throw std::runtime_error("NEON modified-immediate operation unsupported");
            if(cmode!=14||!op)wide=(uint64_t(value)<<32)|value;
            std::string s;for(unsigned j=0;j<words;j++)s+="c.v["+std::to_string(first+j)+"]="+lit(uint32_t(wide>>((j%2)*32)))+";";return s;
        }
        const auto pairs=[&](const char* name,unsigned first,unsigned count){
            std::string s="const uint64_t "+std::string(name)+"["+std::to_string(count)+"]={";
            for(unsigned j=0;j<count;j++)s+="uint64_t(c.v["+lit(2*(first+j))+"])|(uint64_t(c.v["+lit(2*(first+j)+1)+"])<<32),";
            return s+"};";
        };
        const auto ones=[](unsigned width){return std::to_string(width==64?~0ull:(1ull<<width)-1)+"ull";};
        const unsigned banks=lanes/2;
        // VREV, VSWP, VTRN, VUZP and VZIP (two-register miscellaneous, A=x0 and A=10): pure byte movements.
        if((w&0xffb00810u)==(thumb?0xffb00000u:0xf3b00000u)&&!(w&(3u<<16))&&((w>>7)&15)<3){
            const unsigned size=(w>>18)&3,kind=(w>>7)&15,group=8u>>kind,element=1u<<size;
            if(element>=group||(banks==2&&((d|m)&1)))throw std::runtime_error("invalid VREV operands");
            std::vector<uint8_t> from(8*banks);
            for(unsigned j=0;j<from.size();j++)from[j]=uint8_t(j/group*group+(group/element-1-j%group/element)*element+j%element);
            return "{uint8_t in["+std::to_string(8*banks)+"],out["+std::to_string(8*banks)+"];std::memcpy(in,&c.v["+lit(2*m)+"],sizeof in);"+
                byte_map(from)+"std::memcpy(&c.v["+lit(2*d)+"],out,sizeof out);}";
        }
        if((w&0xffb30c10u)==(thumb?0xffb20000u:0xf3b20000u)&&((w>>7)&7)<4){
            const unsigned size=(w>>18)&3,kind=(w>>7)&7,bytes=8*banks,element=1u<<size;
            if(d==m||size==3||(kind==0&&size)||(kind>1&&size==2&&banks==1)||(banks==2&&((d|m)&1)))throw std::runtime_error("invalid NEON permutation operands");
            // Bytes 0..bytes-1 are Vd and the rest Vm, on both sides.
            std::vector<uint8_t> from(2*bytes);const unsigned count=bytes/element;
            for(unsigned j=0;j<2*count;j++){
                const unsigned half=j/count,lane=j%count;
                const unsigned source=kind==0?(1-half)*count+lane:kind==1?(lane&1)*count+(lane&~1u)+half:
                    kind==2?2*lane+half:(j&1)*count+j/2;
                for(unsigned k=0;k<element;k++)from[j*element+k]=uint8_t(source*element+k);
            }
            const auto n8=std::to_string(bytes),n16=std::to_string(2*bytes);
            return "{uint8_t in["+n16+"],out["+n16+"];std::memcpy(in,&c.v["+lit(2*d)+"],"+n8+");std::memcpy(in+"+n8+",&c.v["+lit(2*m)+"],"+n8+");"+
                byte_map(from)+"std::memcpy(&c.v["+lit(2*d)+"],out,"+n8+");std::memcpy(&c.v["+lit(2*m)+"],out+"+n8+","+n8+");}";
        }
        // VTBL and VTBX: indexes past the table give 0 or keep the destination byte.
        if((w&0xffb00c10u)==(thumb?0xffb00800u:0xf3b00800u)){
            const unsigned length=((w>>8)&3)+1;
            if(n+length>32)throw std::runtime_error("invalid VTBL register list");
            return "{uint8_t table["+std::to_string(8*length)+"],index[8],out[8];std::memcpy(table,&c.v["+lit(2*n)+"],sizeof table);"
                "std::memcpy(index,&c.v["+lit(2*m)+"],8);std::memcpy(out,&c.v["+lit(2*d)+"],8);"
                "for(unsigned j=0;j<8;j++)"+(w&64?"if(index[j]<sizeof table)out[j]=table[index[j]];":"out[j]=index[j]<sizeof table?table[index[j]]:uint8_t(0);")+
                "std::memcpy(&c.v["+lit(2*d)+"],out,8);}";
        }
        // VABS.S8/S16/S32: the signed minimum wraps to itself.
        const bool integer_abs=(w&0xffb30f90u)==(thumb?0xffb10300u:0xf3b10300u);
        // Three registers of one length: VCGT, VCGE, VMAX, VMIN, VADD, VSUB, VTST, VCEQ, VMLA, VMLS and VMUL (integer).
        const bool u=w&(thumb?1u<<28:1u<<24);const unsigned form=(w>>8)&15,b4=(w>>4)&1,element=8u<<((w>>20)&3);
        const bool same=(w&(thumb?0xef800000u:0xfe800000u))==(thumb?0xef000000u:0xf2000000u)&&
            (form==3||form==6||form==8||(form==9&&!(b4&&u)))&&(element!=64||(form==8&&!b4));
        if(integer_abs||same){
            const unsigned width=integer_abs?8u<<((w>>18)&3):element;
            if(width>(same?64u:32u)||(banks==2&&((d|m|(same?n:0))&1)))throw std::runtime_error("invalid NEON integer operands");
            const auto top=lit(64-width),all=ones(width);
            const auto key=[&](const char* x){return (u?"(":"int64_t(")+std::string(x)+"<<"+top+")";};
            const std::string value=integer_abs?"y>>"+lit(width-1)+"?0-y:y":
                form==3?key("x")+(b4?">=":">")+key("y")+"?"+all+":0ull":
                form==6?key("x")+(b4?"<":">")+key("y")+"?x:y":
                form==8?(b4?(u?"x==y":"(x&y)!=0")+("?"+all)+":0ull":u?"x-y":"x+y"):b4?"x*y":u?"z-x*y":"z+x*y";
            const auto lane=[&](const char* name,const char* from){return "const uint64_t "+std::string(name)+"=("+from+"[bank]>>lane)&"+all+";";};
            return "{"+pairs("b",m,banks)+(same?pairs("a",n,banks):"")+(form==9&&same&&!b4?pairs("e",d,banks):"")+
                "for(unsigned bank=0;bank<"+lit(banks)+";bank++){uint64_t out=0;for(unsigned lane=0;lane<64;lane+="+lit(width)+"){"+
                lane("y","b")+(same?lane("x","a"):"")+(form==9&&same&&!b4?lane("z","e"):"")+
                "out|=(("+value+")&"+all+")<<lane;}c.v["+lit(2*d)+"+2*bank]=uint32_t(out);c.v["+lit(2*d+1)+"+2*bank]=uint32_t(out>>32);}}";
        }
        // VADDL, VADDW, VSUBL and VSUBW: Dm, and Dn in the long forms, widen before the modular operation.
        if((w&(thumb?0xef800c50u:0xfe800c50u))==(thumb?0xef800000u:0xf2800000u)&&element!=64){
            const bool wide=form&1,subtract_wide=form&2;const unsigned width=2*element;
            if((d&1)||(wide&&(n&1)))throw std::runtime_error("invalid NEON widening group");
            const auto extend=[&](const std::string& x){
                const auto bits="(("+x+">>(j*"+lit(element)+"))&"+ones(element)+")",top=lit(64-element);
                return u?bits:"uint64_t(int64_t("+bits+"<<"+top+")>>"+top+")";
            };
            const auto at="[j*"+lit(width)+"/64]",shift="(j*"+lit(width)+"%64)";
            return "{"+pairs("b",m,1)+pairs("a",n,wide?2:1)+"uint64_t out[2]={};for(unsigned j=0;j<"+lit(64/element)+";j++){"
                "const uint64_t y="+extend("b[0]")+",x="+(wide?"a"+at+">>"+shift:extend("a[0]"))+";out"+at+"|=((x"+(subtract_wide?"-":"+")+"y)&"+ones(width)+")<<"+shift+";}"
                "for(unsigned j=0;j<4;j++)c.v["+lit(2*d)+"+j]=uint32_t(out[j/2]>>(j%2*32));}";
        }
        bool logical=i.mode==ARM_T32?(w&0xef800f10u)==0xef000110u:(w&0xfe800f10u)==0xf2000110u;
        if(logical){
            unsigned dest=((w>>12)&15)|((w>>18)&16),left=((w>>16)&15)|((w>>3)&16),right=(w&15)|((w>>1)&16),words=w&64?4:2;
            if(words==4&&((dest|left|right)&1))throw std::runtime_error("invalid NEON logical quad group");
            unsigned operation=((w>>(i.mode==ARM_T32?28:24))&1)*4+((w>>20)&3);
            static const char* expressions[]={"n&v","n&~v","n|v","n|~v","n^v","(d&n)|(~d&v)","(d&~v)|(n&v)","(d&v)|(n&~v)"};
            return "{for(unsigned j=0;j<"+lit(words)+";j++){uint32_t d=c.v["+lit(dest*2)+"+j],n=c.v["+lit(left*2)+"+j],v=c.v["+lit(right*2)+"+j];c.v["+lit(dest*2)+"+j]="+expressions[operation]+";}}";
        }
        // VSHL (register), ARMv7-AR A8.8.396: each lane of Dm/Qm shifts by the signed low byte of the matching lane of
        // Dn/Qn; negative amounts shift right (arithmetic for .S), and amounts at or beyond the lane width saturate to 0/sign.
        if((w&(i.mode==ARM_T32?0xef800f10u:0xfe800f10u))==(i.mode==ARM_T32?0xef000400u:0xf2000400u)){
            unsigned dest=((w>>12)&15)|((w>>18)&16),value=(w&15)|((w>>1)&16),amount=((w>>16)&15)|((w>>3)&16),count=(w&64)?2:1;
            unsigned width=8u<<((w>>20)&3);bool is_signed=!(w&(i.mode==ARM_T32?1u<<28:1u<<24));
            if(count==2&&((dest|value|amount)&1))throw std::runtime_error("invalid NEON shift register quad group");
            auto mask=width==64?std::string("~uint64_t(0)"):std::to_string((uint64_t(1)<<width)-1)+"ull";
            auto pair=[&](unsigned r){return "uint64_t(c.v["+lit(r*2)+"])|(uint64_t(c.v["+lit(r*2+1)+"])<<32)";};
            std::string s="{uint64_t in[2]={"+pair(value)+","+(count==2?pair(value+1):std::string("0"))+"},by[2]={"+pair(amount)+","+(count==2?pair(amount+1):std::string("0"))+"};"
                "for(unsigned bank=0;bank<"+lit(count)+";bank++){uint64_t out=0;for(unsigned lane=0;lane<64;lane+="+lit(width)+"){"
                "uint64_t e=(in[bank]>>lane)&"+mask+";int s=int8_t(uint8_t(by[bank]>>lane));uint64_t r;"
                "if(s>=0)r=s>="+lit(width)+"?0:(e<<s)&"+mask+";"
                "else{unsigned k=unsigned(-s);"+(is_signed?
                    "int64_t x=int64_t(e<<"+lit(64-width)+")>>"+lit(64-width)+";r=uint64_t(k>="+lit(width)+"?(x<0?-1:0):x>>k)&"+mask+";":
                    "r=k>="+lit(width)+"?0:e>>k;")+"}"
                "out|=r<<lane;}c.v["+lit(dest*2)+"+bank*2]=uint32_t(out);c.v["+lit(dest*2+1)+"+bank*2]=uint32_t(out>>32);}}";
            return s;
        }
        unsigned immediate=((w>>16)&63)|((w>>1)&64);
        bool right=i.mode==ARM_T32?(w&0xef800f10u)==0xef800010u:(w&0xfe800f10u)==0xf2800010u;
        bool vector_shift=right||(i.mode==ARM_T32?(w&0xff800f10u)==0xef800510u:(w&0xff800f10u)==0xf2800510u);
        if(vector_shift&&immediate>=8){
            unsigned width=1u<<(31-std::countl_zero(immediate)),shift=right?2*width-immediate:immediate-width;
            unsigned dest=((w>>12)&15)|((w>>18)&16),source=(w&15)|((w>>1)&16),count=(w&64)?2:1;
            if(count==2&&((dest|source)&1))throw std::runtime_error("invalid NEON quad shift register group");
            auto mask=width==64?"~uint64_t(0)":std::to_string((uint64_t(1)<<width)-1)+"ull";
            std::string shifted="((element<<"+lit(shift)+")&"+mask+")";
            if(right){
                shifted=shift==width?"0ull":"(element>>"+lit(shift)+")";
                bool sign=!(w&(i.mode==ARM_T32?1u<<28:1u<<24));
                if(sign){uint64_t bits=width==64?~uint64_t(0):(uint64_t(1)<<width)-1,fill=shift==width?bits:bits^(bits>>shift);
                    shifted+="|((element&"+std::to_string(uint64_t(1)<<(width-1))+"ull)?"+std::to_string(fill)+"ull:0ull)";}
            }
            std::string s="{uint64_t input[2]={";
            for(unsigned j=0;j<count;j++){if(j)s+=",";s+="uint64_t(c.v["+std::to_string((source+j)*2)+"])|(uint64_t(c.v["+std::to_string((source+j)*2+1)+"])<<32)";}
            s+="};for(unsigned bank=0;bank<"+lit(count)+";bank++){uint64_t value=0;for(unsigned lane=0;lane<64;lane+="+lit(width)+"){uint64_t element=(input[bank]>>lane)&"+mask+";value|=("+shifted+")<<lane;}c.v["+lit(dest*2)+"+bank*2]=uint32_t(value);c.v["+lit(dest*2+1)+"+bank*2]=uint32_t(value>>32);}}";
            return s;
        }
        // The remaining integer lane operations. Every form reads its operands into 64-bit words first and computes one
        // lane r at a time from x (Vn), y (Vm) and z (the previous Vd); X and Y are the lanes as signed or unsigned
        // values. Saturation records FPSCR.QC.
        const auto quad_check=[&](unsigned registers){if(banks==2&&(registers&1))throw std::runtime_error("invalid NEON quad group");};
        const auto value_of=[&](const char* name,unsigned bits,bool is_unsigned){
            return is_unsigned?"int64_t("+std::string(name)+")":"(int64_t("+std::string(name)+"<<"+lit(64-bits)+")>>"+lit(64-bits)+")";};
        const auto clamp=[&](unsigned bits,bool is_unsigned){
            const auto high=std::to_string(is_unsigned?(1ull<<bits)-1:(1ull<<(bits-1))-1)+"ll",low=is_unsigned?std::string("0"):"(-"+high+"-1)";
            return "if(t>"+high+"){t="+high+";c.fpscr|=0x08000000u;}else if(t<"+low+"){t="+low+";c.fpscr|=0x08000000u;}r=uint64_t(t);";};
        const auto lane_loop=[&](unsigned bits,const std::string& body){
            return "{"+pairs("a",n,banks)+pairs("b",m,banks)+pairs("e",d,banks)+
                "for(unsigned bank=0;bank<"+lit(banks)+";bank++){uint64_t out=0;for(unsigned lane=0;lane<64;lane+="+lit(bits)+"){"
                "const uint64_t x=(a[bank]>>lane)&"+ones(bits)+",y=(b[bank]>>lane)&"+ones(bits)+",z=(e[bank]>>lane)&"+ones(bits)+
                ";uint64_t r=0;(void)x;(void)y;(void)z;"+body+"out|=(r&"+ones(bits)+")<<lane;}"
                "c.v["+lit(2*d)+"+2*bank]=uint32_t(out);c.v["+lit(2*d+1)+"+2*bank]=uint32_t(out>>32);}}";};
        const auto doubling=[&](unsigned bits,bool round){
            return "int64_t t=("+value_of("x",bits,false)+"*"+value_of("y",bits,false)+(round?"+"+std::to_string(1ull<<(bits-2))+"ll":"")+")>>"+lit(bits-1)+";"+clamp(bits,false);};
        const uint32_t top_bits=w&(thumb?0xef800000u:0xfe800000u);
        if(top_bits==(thumb?0xef000000u:0xf2000000u)){
            const auto X=value_of("x",element,u),Y=value_of("y",element,u);std::string body;
            if(form==0&&b4&&element==64){
                body=u?"r=x+y;if(r<x){r=~0ull;c.fpscr|=0x08000000u;}":
                    "r=x+y;if(int64_t(~(x^y)&(x^r))<0){r=int64_t(x)<0?1ull<<63:~0ull>>1;c.fpscr|=0x08000000u;}";
            }else if(form==2&&b4&&element==64){
                body=u?"r=x-y;if(x<y){r=0;c.fpscr|=0x08000000u;}":
                    "r=x-y;if(int64_t((x^y)&(x^r))<0){r=int64_t(x)<0?1ull<<63:~0ull>>1;c.fpscr|=0x08000000u;}";
            }else if(element!=64){
                if((form==0||form==2)&&b4)body="int64_t t="+X+(form?"-":"+")+Y+";"+clamp(element,u);      // VQADD, VQSUB
                else if((form==0||form==2)&&!b4)body="r=uint64_t(("+X+(form?"-":"+")+Y+")>>1);";            // VHADD, VHSUB
                else if(form==1&&!b4)body="r=uint64_t(("+X+"+"+Y+"+1)>>1);";                                // VRHADD
                else if(form==7)body="const int64_t t="+X+"-"+Y+";r=uint64_t(t<0?-t:t)"+(b4?"+z;":";");    // VABD, VABA
                else if(form==9&&b4&&u&&element==8)body="for(unsigned k=0;k<8;k++)if((y>>k)&1)r^=x<<k;";  // VMUL.P8
                else if(form==11&&!b4&&element!=8)body=doubling(element,u);                               // VQDMULH, VQRDMULH
            }
            if(!body.empty()){quad_check(d|n|m);return lane_loop(element,body);}
            // VPMAX.F32 and VPMIN.F32 reduce neighbouring lanes of Dn, then of Dm.
            if(form==15&&u&&!b4&&!(w&(1u<<20))){
                if(banks==2)throw std::runtime_error("invalid NEON pairwise group");
                const auto op=lit(w&(1u<<21)?13:14);
                return "{const uint32_t in[4]={c.v["+lit(2*n)+"],c.v["+lit(2*n+1)+"],c.v["+lit(2*m)+"],c.v["+lit(2*m+1)+"]};uint32_t out[2];"
                    "for(unsigned j=0;j<2;j++){c.v["+lit(2*d)+"]=in[2*j];c.v["+lit(2*d+1)+"]=in[2*j+1];c.fp_binary("+op+",false,"+lit(2*d)+","+lit(2*d)+","+lit(2*d+1)+");out[j]=c.v["+lit(2*d)+"];}"
                    "c.v["+lit(2*d)+"]=out[0];c.v["+lit(2*d+1)+"]=out[1];}";
            }
        }
        // VQDMULH and VQRDMULH by a scalar of D0-D7 (16 bits) or D0-D15 (32 bits); the U position holds Q.
        if(top_bits==(thumb?0xef800000u:0xf2800000u)&&(form==12||form==13)&&(w&0x50)==0x40&&(element==16||element==32)){
            const unsigned q=u?2:1,scalar=element==16?(w&7)*64+16*(((w>>4)&2)|((w>>3)&1)):(w&15)*64+32*((w>>5)&1);
            if(q==2&&((d|n)&1))throw std::runtime_error("invalid NEON quad group");
            const auto body=doubling(element,form==13);
            return "{"+pairs("a",n,q)+pairs("b",scalar/64,1)+"for(unsigned bank=0;bank<"+lit(q)+";bank++){uint64_t out=0;for(unsigned lane=0;lane<64;lane+="+lit(element)+"){"
                "const uint64_t x=(a[bank]>>lane)&"+ones(element)+",y=(b[0]>>"+lit(scalar%64)+")&"+ones(element)+";uint64_t r=0;"+body+"out|=(r&"+ones(element)+")<<lane;}"
                "c.v["+lit(2*d)+"+2*bank]=uint32_t(out);c.v["+lit(2*d+1)+"+2*bank]=uint32_t(out>>32);}}";
        }
        // VMLA, VMLS and VMUL (integer), and VMLAL, VMLSL and VMULL, by a scalar of D0-D7 (16 bits) or D0-D15 (32 bits).
        // The U position holds Q in the short forms and the signedness in the long ones.
        if(top_bits==(thumb?0xef800000u:0xf2800000u)&&(w&0x50)==0x40&&(element==16||element==32)&&
           (form==0||form==4||form==8||form==2||form==6||form==10)){
            const bool wide=form&2;const unsigned q=!wide&&u?2:1,width=wide?2*element:element,kind=form&12;
            const unsigned scalar=element==16?(w&7)*64+16*(((w>>4)&2)|((w>>3)&1)):(w&15)*64+32*((w>>5)&1);
            if((wide&&(d&1))||(q==2&&((d|n)&1)))throw std::runtime_error("invalid NEON group for a product by scalar");
            const auto at="[j*"+lit(width)+"/64]",shift="(j*"+lit(width)+"%64)";
            return "{"+pairs("a",n,q)+pairs("b",scalar/64,1)+pairs("e",d,2)+"uint64_t out[2]={};const uint64_t y=(b[0]>>"+lit(scalar%64)+")&"+ones(element)+";"
                "for(unsigned j=0;j<"+lit(q*64/element)+";j++){const uint64_t x=(a[j*"+lit(element)+"/64]>>(j*"+lit(element)+"%64))&"+ones(element)+",z=e"+at+">>"+shift+";(void)z;"
                "const uint64_t r="+(kind==0?"z+":kind==4?"z-":"")+"uint64_t("+value_of("x",element,u)+")*uint64_t("+value_of("y",element,u)+");out"+at+"|=(r&"+ones(width)+")<<"+shift+";}"
                "for(unsigned j=0;j<"+lit(wide||q==2?4:2)+";j++)c.v["+lit(2*d)+"+j]=uint32_t(out[j/2]>>(j%2*32));}";
        }
        // VSHLL: every width by an immediate below it (0 is VMOVL), or by the width itself in the two-register form.
        const bool by_width=(w&0xffb30fd0u)==(thumb?0xffb20300u:0xf3b20300u);
        if(by_width||(top_bits==(thumb?0xef800000u:0xf2800000u)&&(w&0xfd0)==0xa10&&(h&0x38))){
            const unsigned size=by_width?8u<<((w>>18)&3):std::bit_floor(unsigned(h&63)),shift=by_width?size:(h&63)-size,width=2*size;
            if((d&1)||size==64)throw std::runtime_error("invalid VSHLL operands");
            return "{"+pairs("b",m,1)+"uint64_t out[2]={};for(unsigned j=0;j<"+lit(64/size)+";j++){const uint64_t y=(b[0]>>(j*"+lit(size)+"))&"+ones(size)+";"
                "out[j*"+lit(width)+"/64]|=((uint64_t("+value_of("y",size,by_width||u)+")<<"+lit(shift)+")&"+ones(width)+")<<(j*"+lit(width)+"%64);}"
                "for(unsigned j=0;j<4;j++)c.v["+lit(2*d)+"+j]=uint32_t(out[j/2]>>(j%2*32));}";
        }
        // VPADDL and VPADAL: neighbouring lanes add into one of twice the width.
        if((w&0xffb30b10u)==(thumb?0xffb00200u:0xf3b00200u)&&((w>>18)&3)<3){
            const unsigned size=8u<<((w>>18)&3),width=2*size;const bool is_unsigned=w&0x80;
            quad_check(d|m);
            return "{"+pairs("b",m,banks)+pairs("e",d,banks)+"for(unsigned bank=0;bank<"+lit(banks)+";bank++){uint64_t out=0;for(unsigned lane=0;lane<64;lane+="+lit(width)+"){"
                "const uint64_t x=(b[bank]>>lane)&"+ones(size)+",y=(b[bank]>>(lane+"+lit(size)+"))&"+ones(size)+",z=e[bank]>>lane;(void)z;"
                "out|=(("+(w&0x400?"z+":"")+"uint64_t("+value_of("x",size,is_unsigned)+"+"+value_of("y",size,is_unsigned)+"))&"+ones(width)+")<<lane;}"
                "c.v["+lit(2*d)+"+2*bank]=uint32_t(out);c.v["+lit(2*d+1)+"+2*bank]=uint32_t(out>>32);}}";
        }
        // Three registers of different lengths.
        if(top_bits==(thumb?0xef800000u:0xf2800000u)&&!(w&0x50)&&element!=64){
            const unsigned width=2*element;const auto at="[j*"+lit(width)+"/64]",shift="(j*"+lit(width)+"%64)";
            if(form==4||form==6){
                // VADDHN, VRADDHN, VSUBHN and VRSUBHN keep the high half of each modular sum.
                if((n|m)&1)throw std::runtime_error("invalid odd NEON narrowing source");
                return "{"+pairs("a",n,2)+pairs("b",m,2)+"uint64_t out=0;for(unsigned j=0;j<"+lit(64/element)+";j++){"
                    "const uint64_t x=a"+at+">>"+shift+",y=b"+at+">>"+shift+",r=((x"+(form==4?"+":"-")+"y"+(u?"+"+std::to_string(1ull<<(element-1))+"ull":"")+")>>"+lit(element)+")&"+ones(element)+";"
                    "out|=r<<(j*"+lit(element)+");}c.v["+lit(2*d)+"]=uint32_t(out);c.v["+lit(2*d+1)+"]=uint32_t(out>>32);}";
            }
            if(form==5||form==7||form==8||form==10||form==12){
                // VABAL, VABDL, VMLAL, VMLSL and VMULL.
                if(d&1)throw std::runtime_error("invalid NEON widening group");
                const auto X=value_of("x",element,u),Y=value_of("y",element,u);
                const std::string term=form<8?"uint64_t("+X+"<"+Y+"?"+Y+"-"+X+":"+X+"-"+Y+")":"uint64_t("+X+")*uint64_t("+Y+")";
                return "{"+pairs("a",n,1)+pairs("b",m,1)+pairs("e",d,2)+"uint64_t out[2]={};for(unsigned j=0;j<"+lit(64/element)+";j++){"
                    "const uint64_t x=(a[0]>>(j*"+lit(element)+"))&"+ones(element)+",y=(b[0]>>(j*"+lit(element)+"))&"+ones(element)+",z=e"+at+">>"+shift+";(void)z;"
                    "const uint64_t r="+(form==5||form==8?"z+":form==10?"z-":"")+term+";out"+at+"|=(r&"+ones(width)+")<<"+shift+";}"
                    "for(unsigned j=0;j<4;j++)c.v["+lit(2*d)+"+j]=uint32_t(out[j/2]>>(j%2*32));}";
            }
        }
        // VSRA, VRSHR, VRSRA, VSRI and VSLI (immediate) in every lane width.
        if(top_bits==(thumb?0xef800000u:0xf2800000u)&&b4&&immediate>=8&&(form<4||((form==4||form==5)&&u))){
            const unsigned width=1u<<(31-std::countl_zero(immediate)),shift=form==5?immediate-width:2*width-immediate;
            quad_check(d|m);std::string body;
            const auto shifted=shift==64?(u?std::string("0ull"):std::string("(int64_t(y)<0?~0ull:0ull)")):"uint64_t("+(u&&width==64?std::string("y"):value_of("y",width,u))+">>"+lit(shift)+")";
            if(form<4)body="r="+shifted+(form&2?"+((y>>"+lit(shift-1)+")&1)":"")+(form&1?"+z;":";");
            else if(form==4)body=shift==width?"r=z;":"r=(y>>"+lit(shift)+")|(z&~("+ones(width)+">>"+lit(shift)+"));";
            else body="r=(y<<"+lit(shift)+")|(z&((1ull<<"+lit(shift)+")-1));";
            return lane_loop(width,body);
        }
        // VCLZ, VCNT and VMVN (two-register miscellaneous).
        if((w&0xffb30c10u)==(thumb?0xffb00400u:0xf3b00400u)){
            const unsigned kind=(w>>7)&7,width=8u<<((w>>18)&3);quad_check(d|m);
            if(kind==1&&width<64)return lane_loop(width,"r=uint64_t(std::countl_zero(y))-"+lit(64-width)+";");
            if(kind==2&&width==8)return lane_loop(8,"r=uint64_t(std::popcount(y));");
            if(kind==3&&width==8)return lane_loop(32,"r=~y;");
        }
        // VMOV between a core register and an 8- or 16-bit lane; without either opcode bit the lane has 32 bits.
        if((w&0x0f000f1fu)==0x0e000b10u&&(i.mode==ARM_A32?(w>>28)!=15:(w>>28)==14)&&(w&0x00400020u)&&(w&0x00900000u)!=0x00800000u){
            const unsigned rt=(w>>12)&15,lane_d=((w>>16)&15)|((w>>3)&16),low=(w>>5)&3,high=(w>>21)&3;const bool to_core=w&(1u<<20),zero=w&(1u<<23);
            const unsigned bits=high&2?8:16,offset=bits==8?8*((high&1)*4+low):16*((high&1)*2+(low>>1));
            if(rt==15||(thumb&&rt==13))throw std::runtime_error("invalid NEON core lane transfer");
            const auto slot="c.v["+std::to_string(2*lane_d+offset/32)+"]",part=lit(offset%32);const uint32_t mask=(1u<<bits)-1;
            if(!to_core)return slot+"=("+slot+"&"+lit(~(mask<<(offset%32)))+")|(("+R(rt)+"&"+lit(mask)+")<<"+part+");";
            return D(rt,zero?"("+slot+">>"+part+")&"+lit(mask):"uint32_t(int32_t("+slot+"<<"+lit(32-bits-offset%32)+")>>"+lit(32-bits)+")");
        }
        if((i.mode==ARM_T32&&(h&0xfff0)==0xfac0&&(tail&0xf0f0)==0xf050)||
           (i.mode==ARM_A32&&(w>>28)!=15&&(w&0x0ff00ff0u)==0x06600ff0u)){
            unsigned left=i.mode==ARM_T32?h&15:(w>>16)&15,right=w&15,out=(w>>(i.mode==ARM_T32?8:12))&15;
            if(left==15||right==15||out==15||(i.mode==ARM_T32&&(left==13||right==13||out==13)))throw std::runtime_error("invalid UQSUB8 register");
            return "{uint32_t a="+R(left)+",b="+R(right)+",v=0;for(unsigned j=0;j<4;j++){uint32_t x=(a>>(j*8))&255,y=(b>>(j*8))&255;v|=(x>=y?x-y:0)<<(j*8);}"+D(out,"v")+"}";
        }
        if((i.mode==ARM_T32&&(h&0xfff0)==0xfb50&&(tail&0xe0)==0)||(i.mode==ARM_A32&&(w>>28)!=15&&(w&0x0ff000d0u)==0x07500010u)){
            // SMMUL/SMMLA{R}: most significant word of Ra:0 + Rn*Rm, optionally rounded; flags unchanged.
            bool t=i.mode==ARM_T32;unsigned rn=t?h&15:w&15,rm=t?w&15:(w>>8)&15,rd=t?(tail>>8)&15:(w>>16)&15,ra=t?tail>>12:(w>>12)&15;
            if(rn==15||rm==15||rd==15||(t&&(rn==13||rm==13||rd==13||ra==13)))throw std::runtime_error("invalid SMMUL/SMMLA register");
            std::string sum="(uint64_t(int64_t(int32_t("+R(rn)+"))*int64_t(int32_t("+R(rm)+")))"+(ra==15?"":"+(uint64_t("+R(ra)+")<<32)")+((w&(t?16u:32u))?"+0x80000000ull":"")+")";
            return D(rd,"uint32_t("+sum+">>32)");
        }
        if((i.mode==ARM_T32&&w==0xf3bf8f2fu)||(i.mode==ARM_A32&&w==0xf57ff01fu))return "c.exclusive=false;";
        bool barrier=(i.mode==ARM_T32&&(w&0xffffff00u)==0xf3bf8f00u)||(i.mode==ARM_A32&&(w&0xffffff00u)==0xf57ff000u);
        unsigned type=(w>>4)&15,option=w&15;
        if(barrier&&(type==4||type==5||type==6)){
            if(type==6?option!=15:option!=15&&option!=14&&option!=11&&option!=10&&option!=7&&option!=6&&option!=3&&option!=2)throw std::runtime_error("unsupported barrier option");
            return "m.memory_barrier();";
        }
        bool match=false,load=false;unsigned rn=0,rt=0,rt2=16,status=16,bytes=0,offset=0;
        if(i.mode==ARM_A32&&(w>>28)!=15&&((w&0x0f900fffu)==0x01900f9fu||(w&0x0f900ff0u)==0x01800f90u)){
            match=true;load=w&(1u<<20);rn=(w>>16)&15;bytes=std::array<unsigned,4>{4,8,1,2}[(w>>21)&3];
            if(load)rt=(w>>12)&15;else{status=(w>>12)&15;rt=w&15;}
            if(bytes==8){if(rt&1)throw std::runtime_error("invalid ARM exclusive double pair");rt2=rt+1;}
        }
        if(i.mode==ARM_T32){
            rn=h&15;
            if((h&0xfff0)==0xe850&&(tail&0xf00)==0xf00){match=load=true;bytes=4;rt=tail>>12;offset=(tail&255)*4;}
            else if((h&0xfff0)==0xe840){match=true;bytes=4;rt=tail>>12;status=(tail>>8)&15;offset=(tail&255)*4;}
            else if((h&0xfff0)==0xe8d0&&((tail&255)==0x7f||(tail&4095)==0xf4f||(tail&4095)==0xf5f)){
                match=load=true;rt=tail>>12;bytes=(tail&255)==0x7f?8:(tail&0x10)?2:1;if(bytes==8)rt2=(tail>>8)&15;
            }else if((h&0xfff0)==0xe8c0&&((tail&0xf0)==0x70||(tail&0xff0)==0xf40||(tail&0xff0)==0xf50)){
                match=true;rt=tail>>12;status=tail&15;bytes=(tail&0xf0)==0x70?8:(tail&0x10)?2:1;if(bytes==8)rt2=(tail>>8)&15;
            }
        }
        if(match){
            if(rn==15||rt==15||(rt2!=16&&rt2==15)||(load&&rt==rt2)||(!load&&(status==15||status==rn||status==rt||status==rt2)))throw std::runtime_error("invalid exclusive register combination");
            auto address="("+R(rn)+"+"+lit(offset)+")";
            if(load){auto result="{uint64_t value=m.load_exclusive(c,"+address+","+lit(bytes)+");"+D(rt,"uint32_t(value)");if(bytes==8)result+=D(rt2,"uint32_t(value>>32)");return result+"}";}
            auto value=bytes==8?"(uint64_t("+R(rt)+")|(uint64_t("+R(rt2)+")<<32))":R(rt);
            return D(status,"m.store_exclusive(c,"+address+","+lit(bytes)+","+value+")");
        }
    }
    if(i.width==4&&(i.mode==ARM_T32||(i.raw>>28)!=15)){
        auto w=i.raw;
        if((w&0xffff0fff)==0xee1d0f70&&((w>>12)&15)!=15)return D((w>>12)&15,"c.tpidruro");
        // Both directions transfer raw bits. The decoder can classify a
        // core-to-lane transfer as scalar VFP arithmetic.
        if((w&0x0fc00f7fu)==0x0e000b10u&&(i.mode==ARM_A32||(w>>28)==14)){
            unsigned rt=(w>>12)&15,d=((w>>16)&15)|((w>>3)&16);
            if(rt==15||(i.mode==ARM_T32&&rt==13))throw std::runtime_error("invalid VMOV.32 core register");
            auto lane="c.v["+lit(2*d+((w>>21)&1))+"]";
            return w&(1u<<20)?D(rt,lane):lane+"="+R(rt)+";";
        }
        if((w&0x0f900f5fu)==0x0e800b10u){
            unsigned d=((w>>16)&15)|(((w>>7)&1)<<4),rt=(w>>12)&15;
            bool byte=w&(1u<<22),half=w&32,quad=w&(1u<<21);
            if(rt==15||(byte&&half)||(quad&&(d&1)))throw std::runtime_error("invalid NEON core duplicate");
            auto value=byte?"(("+R(rt)+"&255u)*16843009u)":half?"(("+R(rt)+"&65535u)*65537u)":R(rt);
            std::string s="{uint32_t scalar="+value+";";
            for(unsigned j=0;j<(quad?4u:2u);j++)s+="c.v["+std::to_string(d*2+j)+"]=scalar;";
            return s+"}";
        }
        const unsigned h=w>>16,tail=w&65535;
        if((w&0x0fb00000u)==0x0eb00000u&&(i.mode==ARM_A32||(w>>28)==14)&&!(tail&0xf0)&&(((tail>>8)&15)==10||((tail>>8)&15)==11)){
            unsigned imm=((h&15)<<4)|(tail&15),d=((tail>>12)&15),extra=(h>>6)&1;
            if(((tail>>8)&15)==10){d=d*2+extra;uint32_t value=((imm&128)<<24)|((imm&64)?0x3e000000u:0x40000000u)|((imm&63)<<19);return "c.v["+std::to_string(d)+"]="+lit(value)+";";}
            d=(d|(extra<<4))*2;uint64_t value=(uint64_t(imm&128)<<56)|((imm&64)?0x3fc0000000000000ull:0x4000000000000000ull)|(uint64_t(imm&63)<<48);
            return "c.v["+std::to_string(d)+"]="+lit(uint32_t(value))+";c.v["+std::to_string(d+1)+"]="+lit(uint32_t(value>>32))+";";
        }
        if((w&0x0fb00000u)==0x0eb00000u&&(i.mode==ARM_A32||(w>>28)==14)&&((tail>>8)&14)==10){
            unsigned opc=h&15,dp=(tail>>8)&1,d=(tail>>12)&15,D=(h>>6)&1,vm=tail&15,M=(tail>>5)&1;
            // VCVTB and VCVTT.F32.F16 read the low or high half of Sm.
            if(opc==2&&!dp&&(tail&64))return "c.neon_convert("+lit(tail&128?6:5)+","+lit(d*2+D)+","+lit(vm*2+M)+");";
            if(opc==8&&(tail&64))return "c.fp_from_int("+lit(dp)+","+((tail&128)?"false":"true")+","+lit(dp?(d|(D<<4)):(d*2+D))+","+lit(vm*2+M)+");";
            if(opc>=10&&(opc&2)&&(tail&64)&&(tail&128)){
                // VCVT between F32 and 32-bit fixed point, in place. From fixed point rounds to nearest whatever
                // FPSCR selects and the scale is exact; to fixed point truncates the scaled value and saturates.
                if(dp)throw std::runtime_error("double precision fixed-point conversion unsupported");
                const unsigned reg=d*2+D,fraction=32-(vm*2+M);const auto value="c.v["+lit(reg)+"]",scale=lit(fraction<<23);
                if(!(opc&4))return "c.neon_convert("+lit(opc&1)+","+lit(reg)+","+lit(reg)+");if("+value+")"+value+"-="+scale+";";
                return "{const uint32_t e=("+value+">>23)&255u;if(e&&e!=255u)"+value+"=e+"+lit(fraction)+">=255u?("+value+"&0x80000000u)|0x7f7fffffu:"+value+"+"+scale+";"
                    "c.fp_to_int(false,"+(opc&1?"true":"false")+",true,"+lit(reg)+","+lit(reg)+");}";
            }
            if((opc==12||opc==13)&&(tail&64))return "c.fp_to_int("+lit(dp)+","+(opc==12?"true":"false")+","+((tail&128)?"true":"false")+","+lit(d*2+D)+","+lit(dp?(vm|(M<<4)):(vm*2+M))+");";
            if(opc==7&&(tail&0xc0)==0xc0)return "c.fp_convert("+std::string(dp?"false":"true")+","+lit(dp?(d*2+D):(d|(D<<4)))+","+lit(dp?(vm|(M<<4)):(vm*2+M))+");";
        }
        if((w&0x0fe00fd0u)==0x0c400b10u){
            unsigned d=((w&15)|(((w>>5)&1)<<4))*2,rt=(w>>12)&15,rt2=(w>>16)&15;bool to_core=w&(1u<<20);
            if(rt==15||rt2==15||(to_core&&rt==rt2))throw std::runtime_error("invalid VFP double/core transfer");
            if(to_core)return D(rt,"c.v["+std::to_string(d)+"]")+D(rt2,"c.v["+std::to_string(d+1)+"]");
            return "c.v["+std::to_string(d)+"]="+R(rt)+";c.v["+std::to_string(d+1)+"]="+R(rt2)+";";
        }
    }
    if(i.op==OP_VLDM||i.op==OP_VSTM){
        unsigned words=i.imm*(i.vfp_dp?2:1),first=i.vd*(i.vfp_dp?2:1);
        if(i.vd<0||!words||first+words>(i.vfp_dp?64u:32u)||(i.vfp_dp&&(words>32||(i.raw&1)))||
           (i.writeback&&((i.raw>>24)&1)==((i.raw>>23)&1))||
           (i.mode==ARM_A32&&(i.raw>>28)==15)||
           (i.rn==15&&(i.mode==ARM_T32||i.writeback)))throw std::runtime_error("unsupported VFP register-list range/base or legacy odd count");
        auto s="{uint32_t a="+R(i.rn)+(i.mem_add?"":"-"+lit(words*4))+";";
        s+="if(a&3u)m.fault("+lit(i.addr)+",a,\"unaligned VFP register-list transfer\");";
        for(unsigned j=0;j<words;j++)s+=i.op==OP_VLDM?"c.v["+std::to_string(first+j)+"]=m.read(a+"+lit(j*4)+",4);":"m.write(a+"+lit(j*4)+",c.v["+std::to_string(first+j)+"],4);";
        if(i.writeback)s+=D(i.rn,R(i.rn)+(i.mem_add?"+":"-")+lit(words*4));return s+"}";
    }
    if(i.op==OP_UBFX||i.op==OP_SBFX){
        if(i.rd==15||i.rn==15||!i.bf_width||i.bf_lsb+i.bf_width>32)
            throw std::runtime_error("invalid bitfield extract");
        uint32_t mask=i.bf_width==32?~0u:(1u<<i.bf_width)-1;
        auto value="(("+R(i.rn)+">>"+lit(i.bf_lsb)+")&"+lit(mask)+")";
        if(i.op==OP_SBFX&&i.bf_width<32)value="uint32_t(int32_t("+value+"<<"+lit(32-i.bf_width)+")>>"+lit(32-i.bf_width)+")";
        return D(i.rd,value);
    }
    const bool arithmetic=(i.op>=OP_VADD&&i.op<=OP_VMOV)||i.op==OP_VCMP||(i.op>=OP_VMLA&&i.op<=OP_VNMUL);
    // Bit 4 marks a core register transfer; the decoder does not look at it.
    if(arithmetic&&(i.raw&16))throw std::runtime_error("unsupported VFP core transfer");
    if(i.mode==ARM_A32&&!arithmetic&&i.op!=OP_VLDR&&i.op!=OP_VSTR&&i.op!=OP_VMOV_TO_C&&i.op!=OP_VMOV_TO_V)return emit_arm(i);
    auto flags=i.sets_flags?"flags":"false";
    if(i.width==2&&(i.raw&0xffc0)==0xba40){
        auto source=R((i.raw>>3)&7);
        return D(i.raw&7,"(("+source+"&0x00ff00ffu)<<8)|(("+source+">>8)&0x00ff00ffu)");
    }
    if(i.width==2&&(i.raw&0xf000)==0xc000){
        unsigned base=(i.raw>>8)&7,list=i.raw&255,at=0;bool load=i.raw&0x800;
        auto s="{uint32_t a="+R(base)+";";
        for(unsigned j=0;j<8;j++)if(list&(1u<<j)){
            s+=load?D(j,"m.read(a+"+lit(at)+",4)"):"m.write(a+"+lit(at)+","+R(j)+",4);";at+=4;
        }
        if(!load||!(list&(1u<<base)))s+=D(base,"a+"+lit(at));return s+"}";
    }
    if(i.width==4){
        unsigned h=i.raw>>16,form=h&0xffd0;
        unsigned tail=i.raw&65535;
        if(i.raw==0xf3af8000u)return "";
        if((h&0xfff0)==0xe8d0&&(tail&0xffe0)==0xf000){
            unsigned bytes=(tail&16)?2:1;
            return D(15,lit(i.addr+4)+"+2*m.read("+R(h&15)+"+"+R(tail&15)+"*"+lit(bytes)+","+lit(bytes)+")+1u");
        }
        if((h&0xf800)==0xf000&&(tail&0xd000)==0x8000){
            unsigned condition=(h>>6)&15;
            if(condition>=14)throw std::runtime_error("system instruction in conditional branch space");
            uint32_t encoded=(((h>>10)&1)<<20)|(((tail>>11)&1)<<19)|(((tail>>13)&1)<<18)|((h&63)<<12)|((tail&2047)<<1);
            uint32_t delta=(encoded^0x100000u)-0x100000u;
            return "if(c.cond("+lit(condition)+"))r[15]="+lit((i.addr+4+delta)|1)+";";
        }
        if((h&0xfe00)==0xea00&&((h>>5)&15)==3){
            const unsigned base=h&15,target=(tail>>8)&15;
            auto b=operand(i,(h&16)?"true":"false");
            auto s=D(target,(base==15?"~("+b+")":"("+R(base)+"|~("+b+"))"));
            if(h&16)s+="c.nz("+R(target)+");";return s;
        }
        // PLD is an optional architectural cache hint, with no guest memory access.
        if((h&0xfff0)==0xf890&&(tail&0xf000)==0xf000)return "";
        // Thumb PLD [Rn, Rm, LSL #imm2]. Rn=PC selects the literal form.
        if((h&0xfff0)==0xf810&&(h&15)!=15&&(tail&0xffc0)==0xf000&&
           (tail&15)!=13&&(tail&15)!=15)return "";
        // Thumb PLD [Rn, #-imm8].
        if((h&0xfff0)==0xf810&&(h&15)!=15&&(tail&0xff00)==0xfc00)return "";
        if((h&0xfe00)==0xf800&&(!(h&256)||(h&16))){
            unsigned size=(h>>5)&3,base=h&15,target=tail>>12;bool load=h&16,sign=h&256,pre=true,wb=false,up=true;
            if(size>2||(!load&&target==15)||(target==15&&size!=2))throw std::runtime_error("unsupported load/store or hint form");
            std::string offset;
            if(base==15){offset=lit(tail&4095);up=h&128;}
            else if(h&128)offset=lit(tail&4095);
            else if(tail&0x800){pre=tail&0x400;up=tail&0x200;wb=tail&0x100;if(!pre&&!wb)throw std::runtime_error("invalid indexed transfer");offset=lit(tail&255);}
            else if(!(tail&0xfc0))offset="("+R(tail&15)+"<<"+lit((tail>>4)&3)+")";
            else throw std::runtime_error("unsupported register transfer");
            if(wb&&(base==15||(load&&target==base)))throw std::runtime_error("unpredictable transfer writeback");
            auto base_value=base==15?lit((i.addr+4)&~3u):R(base);
            auto updated=base_value+(up?"+":"-")+offset;
            auto s="{uint32_t a="+(pre?updated:base_value)+",wb="+updated+";";
            auto value="m.read(a,"+lit(1u<<size)+")";
            if(sign)value=size==0?"uint32_t(int32_t(int8_t("+value+")))":"uint32_t(int32_t(int16_t("+value+")))";
            s+=load?D(target,value):"m.write(a,"+R(target)+","+lit(1u<<size)+");";
            if(wb)s+=D(base,"wb");return s+"}";
        }
        if((h&0xfff0)==0xfa80&&(tail&0xf0f0)==0xf040){
            auto out=(tail>>8)&15,left=h&15,right=tail&15;
            return "{uint32_t a="+R(left)+",b="+R(right)+",v=0,ge=0;for(unsigned j=0;j<4;j++){uint32_t sum=((a>>(j*8))&255)+((b>>(j*8))&255);v|=(sum&255)<<(j*8);if(sum>255)ge|=1u<<(16+j);}c.cpsr.rest=(c.cpsr.rest&~0x000f0000u)|ge;"+D(out,"v")+"}";
        }
        if((h&0xfff0)==0xfaa0&&(tail&0xf0f0)==0xf080){
            auto out=(tail>>8)&15,left=h&15,right=tail&15;
            return "{uint32_t a="+R(left)+",b="+R(right)+",v=0;for(unsigned j=0;j<4;j++){uint32_t mask=255u<<(j*8);v|=((c.cpsr.rest&(1u<<(16+j)))?a:b)&mask;}"+D(out,"v")+"}";
        }
        if((h&0xfff0)==0xfa90&&((tail&0xf0f0)==0xf080||(tail&0xf0f0)==0xf090)){
            // REV and REV16. Rm is encoded twice.
            const unsigned source=tail&15,target=(tail>>8)&15;
            if((h&15)!=source||source==13||source==15||target==13||target==15)throw std::runtime_error("unpredictable Thumb byte reversal");
            auto halves="(("+R(source)+"&0x00ff00ffu)<<8)|(("+R(source)+">>8)&0x00ff00ffu)";
            return D(target,tail&16?halves:"std::rotr("+halves+",16)");
        }
        if((h&0xfff0)==0xfab0&&(tail&0xf0f0)==0xf080)
            return D((tail>>8)&15,"uint32_t(std::countl_zero("+R(tail&15)+"))");
        if((h&0xfff0)==0xfb00&&!(tail&0xe0)){
            auto value="("+R(h&15)+"*"+R(tail&15)+")";
            unsigned acc=tail>>12;
            if(acc!=15)value=(tail&16)?"("+R(acc)+"-"+value+")":"("+value+"+"+R(acc)+")";
            else if(tail&16)throw std::runtime_error("invalid multiply accumulate");
            return D((tail>>8)&15,value);
        }
        if((h&0xfff0)==0xfb10&&!(tail&0xc0)){
            unsigned acc=tail>>12,rd=(tail>>8)&15;
            auto bad=[](unsigned r){return r==13||r==15;};
            if(bad(h&15)||bad(tail&15)||bad(rd)||acc==13)throw std::runtime_error("invalid Thumb signed halfword multiply");
            auto a="int32_t(int16_t("+R(h&15)+">>"+lit((tail&32)?16:0)+"))";
            auto b="int32_t(int16_t("+R(tail&15)+">>"+lit((tail&16)?16:0)+"))";
            if(acc==15)return D(rd,"uint32_t("+a+"*"+b+")");
            // SMLAxy wraps the sum and sets sticky Q on signed overflow.
            return "{int64_t sum=int64_t(int32_t("+R(acc)+"))+"+a+"*"+b+
                ";if(sum!=int32_t(uint32_t(sum)))c.cpsr.rest|=0x08000000u;"+D(rd,"uint32_t(sum)")+"}";
        }
        if(((h&0xfff0)==0xfb80||(h&0xfff0)==0xfba0||(h&0xfff0)==0xfbc0||(h&0xfff0)==0xfbe0)&&!(tail&0xf0)){
            bool sign=(h&32)==0,acc=h&64;unsigned lo=tail>>12,hi=(tail>>8)&15;
            auto value=sign?"uint64_t(int64_t(int32_t("+R(h&15)+"))*int64_t(int32_t("+R(tail&15)+")))":"(uint64_t("+R(h&15)+")*"+R(tail&15)+")";
            if(acc)value="("+value+"+(uint64_t("+R(hi)+")<<32)+"+R(lo)+")";
            return "{uint64_t product="+value+";"+D(lo,"uint32_t(product)")+D(hi,"uint32_t(product>>32)")+"}";
        }
        if((h&0xff80)==0xfa00&&(tail&0xf0f0)==0xf000){
            auto out=(tail>>8)&15,source=h&15,amount=tail&15,kind=(h>>5)&3;
            return D(out,"c.shift("+R(source)+","+lit(kind)+","+R(amount)+"&255u,"+((h&16)?"true":"false")+")")+((h&16)?"c.nz("+R(out)+");":"");
        }
        if((i.raw&0xff800000u)==0xf9000000u)throw std::runtime_error("unsupported Thumb signed load");
        if(form==0xe880||form==0xe890||form==0xe900||form==0xe910){
            bool load=h&16,down=h&256,wb=h&32;unsigned base=h&15,list=i.raw&65535,n=std::popcount(list),at=0;
            if(base==15||n<2||(load&&wb&&(list&(1u<<base))))throw std::runtime_error("unpredictable Thumb block transfer");
            auto s="{uint32_t a="+R(base)+(down?"-"+lit(4*n):"")+",wb="+R(base)+(down?"-":"+")+lit(4*n)+";";
            for(unsigned j=0;j<16;j++)if(list&(1u<<j)){
                s+=load?D(j,"m.read(a+"+lit(at)+",4)"):"m.write(a+"+lit(at)+","+R(j)+",4);";at+=4;
            }
            if(wb)s+=D(base,"wb");return s+"}";
        }
    }
    auto mem=[&]() {
        auto a=i.rn==15&&i.mode==ARM_T32?lit((i.addr+4)&~3u):R(i.rn);
        if(i.has_imm) a+=" "+std::string(i.mem_add?"+":"-")+" "+lit(i.imm);
        else if(i.rm>=0) a+=" "+std::string(i.mem_add?"+":"-")+" ("+R(i.rm)+" << "+lit(i.shift_amt)+")";
        return a;
    };
    switch(i.op) {
    case OP_MOV:return D(i.rd,operand(i,flags))+(i.sets_flags?"if(flags){"+logical_flags(i,R(i.rd))+"}":"");
    case OP_MOVT:return D(i.rd,"("+R(i.rd)+"&65535u)|"+lit(i.imm<<16));
    case OP_MVN: // The pinned decoder also reports ORN as MVN; only ORN keeps Rn.
        return D(i.rd,(i.width==4&&i.rn>=0&&i.rn<15?R(i.rn)+"|":"")+"~("+operand(i,flags)+")")+(i.sets_flags?"if(flags){"+logical_flags(i,R(i.rd))+"}":"");
    case OP_ADD:case OP_SUB:case OP_ADC:case OP_SBC:case OP_CMP:case OP_CMN: {
        // ARMv7 Thumb ADDW/SUBW (T4/T2 forms 0xf200/0xf2a0) with Rn = PC are ADR T3/T2: the base is Align(PC,4). The
        // decoder reports them as ADD/SUB of r15, whose ordinary read is the unaligned PC.
        if(i.mode==ARM_T32&&i.width==4&&(i.op==OP_ADD||i.op==OP_SUB)&&i.rn==15&&i.has_imm){
            const uint32_t h1=i.raw>>16;
            if((h1&0xfbf0)!=0xf200&&(h1&0xfbf0)!=0xf2a0)throw std::runtime_error("Thumb ADD/SUB of PC outside ADDW/SUBW is unpredictable");
            return D(i.rd,lit(((i.addr+4)&~3u)+(i.op==OP_SUB?0u-i.imm:i.imm)));
        }
        bool sub=i.op==OP_SUB||i.op==OP_SBC||i.op==OP_CMP;
        auto b=operand(i);if(sub)b="~("+b+")";
        auto carry=(i.op==OP_ADC||i.op==OP_SBC)?"c.cpsr.carry":(sub?"1u":"0u");
        auto f=(i.op==OP_CMP||i.op==OP_CMN)?"true":flags;
        auto expr="c.add("+R(i.rn)+","+b+","+carry+","+f+")";
        return (i.op==OP_CMP||i.op==OP_CMN)?"(void)"+expr+";":D(i.rd,expr);
    }
    case OP_RSB:return D(i.rd,"c.add("+operand(i)+",~("+R(i.rn)+"),1,"+flags+")");
    case OP_AND:case OP_ORR:case OP_EOR:case OP_BIC:case OP_TST: {
        // The upstream decoder labels Thumb TEQ as TST; preserve XOR semantics.
        bool teq=i.op==OP_TST&&i.width==4&&((i.raw>>21)&15)==4;
        auto op=i.op==OP_ORR?"|":(i.op==OP_EOR||teq)?"^":"&";
        auto b=operand(i,i.op==OP_TST?"true":flags);if(i.op==OP_BIC)b="~("+b+")";
        auto expr="("+R(i.rn)+op+b+")";
        return i.op==OP_TST ? logical_flags(i,expr):D(i.rd,expr)+(i.sets_flags?"if(flags){"+logical_flags(i,R(i.rd))+"}":"");
    }
    case OP_LSL:case OP_LSR:case OP_ASR:case OP_ROR: {
        unsigned kind=i.op==OP_LSL?0:i.op==OP_LSR?1:i.op==OP_ASR?2:3;
        auto amount=i.has_imm?lit(i.imm):"("+R(i.rm)+"&255u)";
        if(i.has_imm&&i.imm==0&&(kind==1||kind==2))amount="32u";
        auto source=i.has_imm?R(i.rm):R(i.rd);
        return D(i.rd,"c.shift("+source+","+lit(kind)+","+amount+","+flags+")")+(i.sets_flags?"if(flags)c.nz("+R(i.rd)+");":"");
    }
    case OP_MUL:return D(i.rd,R(i.rd)+"*"+R(i.rm))+(i.sets_flags?"if(flags)c.nz("+R(i.rd)+");":"");
    case OP_ADR:return D(i.rd,lit(((i.addr+4)&~3u)+i.imm));
    case OP_LDR:case OP_LDRB:case OP_LDRH:case OP_LDRSB:case OP_LDRSH: {
        unsigned bytes=(i.op==OP_LDR)?4:(i.op==OP_LDRH||i.op==OP_LDRSH)?2:1;
        std::string expr="m.read("+mem()+","+lit(bytes)+")";
        if(i.op==OP_LDRSB)expr="uint32_t(int32_t(int8_t("+expr+")))";
        if(i.op==OP_LDRSH)expr="uint32_t(int32_t(int16_t("+expr+")))";
        return "{uint32_t a="+mem()+";"+D(i.rt,expr)+(i.writeback?D(i.rn,"a"):"")+"}";
    }
    case OP_STR:case OP_STRB:case OP_STRH:
        return "{uint32_t a="+mem()+";m.write(a,"+R(i.rt)+","+lit(i.op==OP_STR?4:i.op==OP_STRH?2:1)+");"+(i.writeback?D(i.rn,"a"):"")+"}";
    case OP_LDRD:case OP_STRD:{
        auto updated=mem();bool pre=(i.raw>>24)&1;
        auto s="{uint32_t a="+(pre?updated:R(i.rn))+",wb="+updated+";";
        if(i.op==OP_LDRD)s+=D(i.rt,"m.read(a,4)")+D(i.rt2,"m.read(a+4,4)");
        else s+="m.write(a,"+R(i.rt)+",4);m.write(a+4,"+R(i.rt2)+",4);";
        return s+((i.raw&(1u<<21))?D(i.rn,"wb"):"")+"}";
    }
    case OP_PUSH:case OP_POP: {
        std::string s="{uint32_t a=r[13]";unsigned n=std::popcount(i.reglist);
        if(i.op==OP_PUSH)s+="-"+lit(4*n);
        s+=";";unsigned at=0;
        for(int j=0;j<16;j++)if(i.reglist&(1u<<j)) {
            s+=i.op==OP_PUSH?"m.write(a+"+lit(at)+","+R(j)+",4);":D(j,"m.read(a+"+lit(at)+",4)");at+=4;
        }
        return s+"r[13]"+(i.op==OP_PUSH?"-=":"+=")+lit(at)+";}";
    }
    case OP_B:return "if(c.cond("+lit(i.cond)+"))r[15]="+lit(i.target|(i.mode==ARM_T32?1:0))+";";
    case OP_BL:break;
    case OP_BX:case OP_BLX:
        if(i.has_target)break;
        // The decoder labels Thumb hi-register MOV/ADD PC,Rm as BX; they are BranchWritePC (no interworking), ADD adds PC.
        if(i.mode==ARM_T32&&i.width==2&&(i.raw&0xfc00)==0x4400&&(i.raw&0x300)!=0x300)return D(15,"(("+std::string((i.raw&0x300)==0?lit(i.addr+4)+"+":"")+R(i.rm)+")|1u)");
        if(i.op==OP_BLX&&i.rm==14)return D(15,R(i.rm))+"r[14]="+lit((i.addr+i.width)|(i.mode==ARM_T32?1:0))+";";
        return std::string(i.op==OP_BLX?"r[14]="+lit((i.addr+i.width)|(i.mode==ARM_T32?1:0))+";":"")+D(15,R(i.rm));
    case OP_CBZ:case OP_CBNZ:return "if("+R(i.rn)+(i.op==OP_CBZ?"==":"!=")+"0)r[15]="+lit(i.target|1)+";";
    case OP_SXTB:case OP_SXTH:case OP_UXTB:case OP_UXTH:
        return D(i.rd,i.op==OP_SXTB?"uint32_t(int32_t(int8_t("+R(i.rm)+")))":i.op==OP_SXTH?"uint32_t(int32_t(int16_t("+R(i.rm)+")))":R(i.rm)+(i.op==OP_UXTB?"&255u":"&65535u"));
    case OP_REV:return D(i.rd,"(("+R(i.rm)+"&255u)<<24)|(("+R(i.rm)+"&65280u)<<8)|(("+R(i.rm)+">>8)&65280u)|("+R(i.rm)+">>24)");
    case OP_VLDR:case OP_VSTR:{
        unsigned first=i.vd*(i.vfp_dp?2:1),words=i.vfp_dp?2:1;
        auto s="{uint32_t a="+mem()+";";
        for(unsigned j=0;j<words;j++)s+=i.op==OP_VLDR?"c.v["+std::to_string(first+j)+"]=m.read(a+"+lit(j*4)+",4);":"m.write(a+"+lit(j*4)+",c.v["+std::to_string(first+j)+"],4);";
        return s+"}";
    }
    case OP_VMOV_TO_C:return D(i.rt,"c.v["+std::to_string(i.vn)+"]");
    case OP_VMOV_TO_V:return "c.v["+std::to_string(i.vn)+"]="+R(i.rt)+";";
    case OP_VMOV:{
        unsigned first=i.vd*(i.vfp_dp?2:1),from=i.vm*(i.vfp_dp?2:1);
        auto s="c.v["+std::to_string(first)+"]=c.v["+std::to_string(from)+"];";
        if(i.vfp_dp)s+="c.v["+std::to_string(first+1)+"]=c.v["+std::to_string(from+1)+"];";
        return s;
    }
    case OP_VADD:case OP_VSUB:case OP_VMUL:case OP_VDIV:case OP_VSQRT:case OP_VMLA:case OP_VMLS:case OP_VNMUL:{
        unsigned op=i.op==OP_VADD?0:i.op==OP_VSUB?1:i.op==OP_VMUL?2:i.op==OP_VDIV?3:i.op==OP_VSQRT?4:i.op==OP_VMLA?5:i.op==OP_VMLS?6:7;
        return "c.fp_binary("+lit(op)+","+lit(i.vfp_dp)+","+lit(i.vd)+","+lit(i.op==OP_VSQRT?i.vm:i.vn)+","+lit(i.vm)+");";
    }
    case OP_VCMP: // bit 7 selects VCMPE, which signals quiet NaNs too
        return "c.fp_compare("+lit(i.vfp_dp)+","+lit(i.vd)+","+std::to_string(!(i.raw&0x80)?i.vm:i.vm<0?-2:i.vm+64)+");";
    case OP_VABS:case OP_VNEG:{
        unsigned from=i.vm*(i.vfp_dp?2:1),to=i.vd*(i.vfp_dp?2:1);std::string s;
        if(i.vfp_dp)s+="c.v["+std::to_string(to)+"]=c.v["+std::to_string(from)+"];";
        unsigned bit=i.vfp_dp?1:0;
        return s+"c.v["+std::to_string(to+bit)+"]=c.v["+std::to_string(from+bit)+"]"+(i.op==OP_VABS?"&0x7fffffffu;":"^0x80000000u;");
    }
    case OP_BFI:case OP_BFC:{
        uint32_t mask=(i.bf_width==32?~0u:(1u<<i.bf_width)-1)<<i.bf_lsb;
        return D(i.rd,"("+R(i.rd)+"&"+lit(~mask)+")|("+(i.op==OP_BFC?"0u":R(i.rn)+"<<"+lit(i.bf_lsb))+"&"+lit(mask)+")");
    }
    case OP_IT:return "c.it="+lit((i.cond<<4)|i.it_mask)+";";
    case OP_NOP:
        if(i.width==2&&i.raw!=0xbf00)throw std::runtime_error("unimplemented wait/event hint");
        return "";
    default:break;
    }
    if(i.cls==A_CALL&&i.has_target)
        return "r[14]="+lit((i.addr+i.width)|(i.mode==ARM_T32?1:0))+";r[15]="+lit(i.target|((i.mode==ARM_T32)^bool(i.switches_mode)?1:0))+";";
    if(i.cls==A_RETURN && i.mode==ARM_T32 && i.width==2 && (i.raw&0xff87)==0x4700)return "r[15]=r[14];";
    throw std::runtime_error(i.mnemonic);
}

// D32: forward value tracking from relocated table references to vtable publication.
// Precisely modeled instructions propagate values; every other translatable
// instruction clobbers exactly the registers its native lowering assigns.
namespace table_trace {
enum Kind:uint8_t{UNKNOWN,CONSTANT,LOW,POINTER,STACK};
// POINTER keeps the relocated reference it derives from: an address point must
// come from a reference to its table symbol, at or before its header.
struct Value{Kind kind=UNKNOWN;uint32_t v=0,origin=0;bool operator==(const Value&) const=default;};
struct PrimaryStore {unsigned reg;uint32_t offset,origin;};
struct Path{
    std::array<Value,16> r{};std::map<uint32_t,Value> stack;uint32_t pc=0;unsigned it=0;
    std::optional<PrimaryStore> primary;
};
using Relocations=Evidence;
struct Limits{unsigned instructions=256,paths=32;};

static uint32_t written(const std::string& s){
    uint32_t mask=0;
    for(size_t at=s.find("r[");at!=std::string::npos;at=s.find("r[",at+2)){
        if(at&&(std::isalnum(static_cast<unsigned char>(s[at-1]))||s[at-1]=='_'||s[at-1]=='.'))continue;
        size_t p=at+2;unsigned n=0;bool digits=false;
        while(p<s.size()&&std::isdigit(static_cast<unsigned char>(s[p]))){n=n*10+unsigned(s[p]-'0');p++;digits=true;}
        if(!digits||n>15||p>=s.size()||s[p]!=']')return 0xffff; // Computed index: assume every register.
        p++;
        bool compound=p+1<s.size()&&std::strchr("+-|&^",s[p])&&s[p+1]=='=';
        bool plain=p<s.size()&&s[p]=='='&&(p+1>=s.size()||s[p+1]!='=');
        if(compound||plain)mask|=1u<<n;
    }
    return mask;
}
static uint32_t thumb_immediate(uint32_t imm12){
    uint32_t imm8=imm12&255;
    if(!(imm12>>10))switch((imm12>>8)&3){case 0:return imm8;case 1:return imm8*0x00010001u;case 2:return imm8*0x01000100u;default:return imm8*0x01010101u;}
    return std::rotr(0x80u|(imm12&127),int((imm12>>7)&31));
}

class Tracer {
public:
    Tracer(const std::vector<uint8_t>& bytes,uint32_t base,const Reachability& reached,const Relocations& relocations,Limits limits={})
        :bytes(bytes),base(base),reached(reached),relocations(relocations),limits(limits){
        for(auto [slot,target]:this->relocations.data)if(!(slot&3)&&inside(slot-8,12)&&!word(slot-4))points.insert(slot);
    }
    std::set<uint32_t> run(){
        std::set<uint32_t> found;
        for(size_t index=0;index<reached.state.size();index++){
            if(!reached.decoded(index)||(reached.state[index]&0x1e))continue; // Skip seeds inside IT blocks.
            uint32_t pc=base+uint32_t(index),reference;
            if(!seed(pc,reference)||!near(reference))continue;
            trace(pc,found);
        }
        return found;
    }
    unsigned traces=0,steps=0;
private:
    const std::vector<uint8_t>& bytes;uint32_t base;const Reachability& reached;const Relocations& relocations;Limits limits;
    std::set<uint32_t> points;
    bool inside(uint32_t address,uint32_t size) const {return address>=base&&uint64_t(address-base)+size<=bytes.size();}
    uint32_t word(uint32_t address) const {uint32_t v=0;for(unsigned b=0;b<4;b++)v|=uint32_t(bytes[address-base+b])<<(8*b);return v;}
    bool near(uint32_t reference) const {auto it=points.lower_bound(reference);return it!=points.end()&&*it-reference<=256;}
    // An address point is a relocated slot after offset-to-top and a null
    // type_info, derived from a reference to the table header. A primary or
    // member vptr has offset-to-top 0; a secondary one matches its displacement.
    bool point(Value v,std::optional<uint32_t> displacement) const {
        if(v.kind!=POINTER||!points.count(v.v)||v.v-v.origin<8||v.v-v.origin>4096)return false;
        uint32_t top=word(v.v-8);
        return !top||(displacement&&top==0u-*displacement);
    }
    bool decode(uint32_t pc,arm_insn& i) const {return decode_instruction(bytes,base,pc&~1u,pc&1?ARM_T32:ARM_A32,i);}
    bool seed(uint32_t pc,uint32_t& reference) const {
        arm_insn i;if(!decode(pc,i))return false;
        auto code=relocations.code.find(pc);
        if(code!=relocations.code.end()){
            bool movw=pc&1?i.width==4&&((i.raw>>16)&0xfbf0)==0xf240:(i.raw>>28)!=15&&(i.raw&0x0ff00000)==0x03000000;
            reference=code->second;return movw;
        }
        uint32_t slot;if(!literal(i,slot))return false;
        auto data=relocations.data.find(slot);if(data==relocations.data.end())return false;
        reference=data->second;return true;
    }
    static bool literal(const arm_insn& i,uint32_t& slot){
        uint32_t w=i.raw;
        if(i.mode==ARM_T32&&i.width==2&&(w&0xf800)==0x4800){slot=((i.addr+4)&~3u)+(w&255)*4;return true;}
        if(i.mode==ARM_T32&&i.width==4&&((w>>16)&0xff7f)==0xf85f){slot=(i.addr+4)&~3u;slot=w&(1u<<23)?slot+(w&4095):slot-(w&4095);return true;}
        if(i.mode==ARM_A32&&(w>>28)!=15&&(w&0x0f7f0000)==0x051f0000){slot=i.addr+8;slot=w&(1u<<23)?slot+(w&4095):slot-(w&4095);return true;}
        return false;
    }
    Value pool(uint32_t slot) const {
        auto data=relocations.data.find(slot);
        if(data!=relocations.data.end())return {POINTER,data->second,data->second};
        return inside(slot,4)?Value{CONSTANT,word(slot)}:Value{};
    }
    static Value plus(Value a,uint32_t k){return a.kind==CONSTANT||a.kind==POINTER||a.kind==STACK?Value{a.kind,a.v+k,a.origin}:Value{};}
    static uint64_t digest(const Path& s){
        uint64_t h=1469598103934665603ull;
        auto mix=[&](uint64_t v){h=(h^v)*1099511628211ull;};
        mix(s.it);
        if(s.primary){mix(s.primary->reg);mix(s.primary->offset);mix(s.primary->origin);}
        for(auto& v:s.r){mix(v.kind);mix(v.v);mix(v.origin);}
        for(auto& [k,v]:s.stack){mix(k);mix(v.kind);mix(v.v);mix(v.origin);}
        return h;
    }
    static bool live(const Path& s){
        for(auto& v:s.r)if(v.kind==POINTER||v.kind==LOW)return true;
        for(auto& [_,v]:s.stack)if(v.kind==POINTER)return true;
        return false;
    }
    struct Step {
        Path& s;bool conditional;std::set<uint32_t>& found;const Tracer& t;std::optional<PrimaryStore> previous;bool contradiction=false;
        void put(unsigned d,Value v){
            if(d==15)return;
            if(conditional&&!(s.r[d]==v))v={};
            if(d==13&&v.kind!=STACK)s.stack.clear();
            s.r[d]=v;
        }
        Value load(unsigned n,uint32_t k){
            auto b=s.r[n];if(b.kind!=STACK)return {};
            auto it=s.stack.find(b.v+k);return it==s.stack.end()?Value{}:it->second;
        }
        void store(unsigned n,uint32_t k,Value v,bool fixed){
            auto b=s.r[n];
            // Code cannot store into its RX image: the interpretation is wrong.
            if(b.kind==POINTER&&t.inside(b.v,1)){contradiction=true;return;}
            if(b.kind==STACK){
                // A local object or a spill slot: no displacement evidence.
                if(t.point(v,std::nullopt))found.insert(v.v);
                auto& slot=s.stack[b.v+k];
                slot=conditional&&!(slot==v)?Value{}:v;
                return;
            }
            // Any other address may alias a tracked frame slot.
            s.stack.clear();
            if(b.kind==CONSTANT||b.kind==LOW)return;
            if(t.point(v,k))found.insert(v.v);
            // An embedded object may publish both vptrs through its owner's
            // register. A pair of unconditional, fixed-offset stores
            // to that base proves the relative displacement. The primary must
            // be the first address point of the same relocated table group.
            if(!fixed||conditional||(k&3)||v.kind!=POINTER)return;
            if(v.v-v.origin==8&&t.point(v,std::nullopt))s.primary=PrimaryStore{n,k,v.origin};
            else if(previous&&previous->reg==n&&previous->origin==v.origin&&k>previous->offset&&
                    v.v-v.origin>=20&&t.point(v,k-previous->offset)){
                for(auto slot=v.origin+8;slot<v.v-8;slot+=4)if(!t.relocations.data.count(slot))return;
                found.insert(v.v);
            }
        }
        bool push(uint32_t list){
            if(conditional||s.r[13].kind!=STACK||(list&0xa000))return false;
            uint32_t at=s.r[13].v-4*uint32_t(std::popcount(list));s.r[13].v=at;
            for(unsigned j=0;j<16;j++)if(list&(1u<<j)){s.stack[at]=s.r[j];at+=4;}
            return true;
        }
        bool pop(uint32_t list){
            if(conditional||(list&0xa000))return false;
            auto b=s.r[13];
            for(unsigned j=0,at=0;j<16;j++)if(list&(1u<<j)){s.r[j]=b.kind==STACK&&s.stack.count(b.v+at)?s.stack[b.v+at]:Value{};at+=4;}
            if(b.kind==STACK)s.r[13].v=b.v+4*uint32_t(std::popcount(list));
            return true;
        }
        bool move16(uint32_t pc,unsigned d,uint32_t imm,bool top){
            if(d==13||d==15)return false;
            auto code=t.relocations.code.find(pc);
            bool relocated=code!=t.relocations.code.end();
            if(!top)put(d,relocated&&(code->second&65535)==imm?Value{LOW,code->second}:Value{CONSTANT,imm});
            else if(relocated&&s.r[d]==Value{LOW,code->second}&&code->second>>16==imm)put(d,{POINTER,code->second,code->second});
            else put(d,s.r[d].kind==CONSTANT?Value{CONSTANT,(s.r[d].v&65535)|(imm<<16)}:Value{});
            return true;
        }
        bool transfer(unsigned n,unsigned rt,uint32_t offset,bool index,bool add,bool writeback,bool load_word){
            if(n==15||rt==15||(writeback&&n==rt))return false;
            uint32_t delta=add?offset:0u-offset;
            if(load_word)put(rt,load(n,index?delta:0));else store(n,index?delta:0,s.r[rt],index&&add&&!writeback);
            if(writeback)put(n,plus(s.r[n],delta));
            return true;
        }
        void add_offset(unsigned d,unsigned n,uint32_t delta){
            // A constructor may compute the next member address between the
            // stores. Only tracked immediate additions that preserve the base
            // keep this evidence. Calls, branches and other writes break it.
            if(previous&&!conditional&&d!=previous->reg&&d<13)s.primary=previous;
            put(d,plus(s.r[n],delta));
        }
        bool thumb16(const arm_insn& i){
            unsigned h=i.raw&65535;
            if((h&0xf800)==0x2000){put((h>>8)&7,{CONSTANT,h&255});return true;}
            if((h&0xff00)==0x4600){unsigned d=(h&7)|((h>>4)&8),m=(h>>3)&15;if(d==15||m==15)return false;put(d,s.r[m]);return true;}
            if((h&0xfc00)==0x1c00){uint32_t k=(h>>6)&7;put(h&7,plus(s.r[(h>>3)&7],h&0x200?0u-k:k));return true;}
            if((h&0xf000)==0x3000){unsigned d=(h>>8)&7;uint32_t k=h&255;add_offset(d,d,h&0x800?0u-k:k);return true;}
            if((h&0xf800)==0xa800){put((h>>8)&7,plus(s.r[13],(h&255)*4));return true;}
            if((h&0xff00)==0xb000){uint32_t k=(h&127)*4;put(13,plus(s.r[13],h&0x80?0u-k:k));return true;}
            if((h&0xf000)==0x6000)return transfer((h>>3)&7,h&7,((h>>6)&31)*4,true,true,false,h&0x800);
            if((h&0xf000)==0x9000)return transfer(13,(h>>8)&7,(h&255)*4,true,true,false,h&0x800);
            if((h&0xf800)==0x4800){put((h>>8)&7,t.pool(((i.addr+4)&~3u)+(h&255)*4));return true;}
            if((h&0xfe00)==0xb400)return push((h&255)|(h&0x100?0x4000u:0u));
            if((h&0xfe00)==0xbc00)return !(h&0x100)&&pop(h&255);
            return false;
        }
        bool thumb32(const arm_insn& i){
            unsigned h=i.raw>>16,w=i.raw&65535,n=h&15,d=(w>>8)&15;
            if((h&0xfb70)==0xf240)return move16(i.addr|1,d,((h&15)<<12)|(((h>>10)&1)<<11)|(((w>>12)&7)<<8)|(w&255),h&0x80);
            if(((h&0xfbe0)==0xf100||(h&0xfbe0)==0xf1a0)&&!(w&0x8000)){
                if(d==15)return true; // CMN/CMP write only flags.
                if(n==15)return false;
                uint32_t k=thumb_immediate((((h>>10)&1)<<11)|(((w>>12)&7)<<8)|(w&255));
                add_offset(d,n,(h&0xfbe0)==0xf1a0?0u-k:k);return true;
            }
            if(((h&0xfbf0)==0xf200||(h&0xfbf0)==0xf2a0)&&!(w&0x8000)&&n!=15&&d!=15){
                uint32_t k=(((h>>10)&1)<<11)|(((w>>12)&7)<<8)|(w&255);
                add_offset(d,n,(h&0xfbf0)==0xf2a0?0u-k:k);return true;
            }
            if((h&0xfff0)==0xf8c0)return transfer(n,w>>12,w&4095,true,true,false,false);
            if((h&0xfff0)==0xf8d0)return transfer(n,w>>12,w&4095,true,true,false,true);
            if((h&0xff7f)==0xf85f){if((w>>12)==15)return false;put(w>>12,t.pool(((i.addr+4)&~3u)+(h&0x80?w&4095:0u-(w&4095))));return true;}
            if(((h&0xfff0)==0xf840||(h&0xfff0)==0xf850)&&(w&0x0800)){
                bool index=w&0x400,add=w&0x200,back=w&0x100;
                if((index&&add&&!back)||(!index&&!back))return false;
                return transfer(n,w>>12,w&255,index,add,back,h&0x10);
            }
            if(h==0xe92d)return push(w);
            if(h==0xe8bd)return pop(w);
            return false;
        }
        bool arm(const arm_insn& i){
            uint32_t w=i.raw;unsigned n=(w>>16)&15,d=(w>>12)&15;
            if((w>>28)==15)return false;
            if((w&0x0fb00000)==0x03000000)return move16(i.addr,d,((w>>4)&0xf000)|(w&0xfff),w&0x400000);
            if((w&0x0fef0ff0)==0x01a00000){if(d==15||(w&15)==15)return false;put(d,s.r[w&15]);return true;}
            if((w&0x0fe00000)==0x02800000||(w&0x0fe00000)==0x02400000){
                if(d==15||n==15)return false;
                uint32_t k=std::rotr(w&255u,int(((w>>8)&15)*2));
                put(d,plus(s.r[n],(w&0x0fe00000)==0x02400000?0u-k:k));return true;
            }
            if((w&0x0e400000)==0x04000000){
                bool index=w&(1u<<24),add=w&(1u<<23),back=w&(1u<<21),load_word=w&(1u<<20);
                if(!index&&back)return false;
                if(n==15){if(!load_word||!index||back||d==15)return false;put(d,t.pool(add?i.addr+8+(w&4095):i.addr+8-(w&4095)));return true;}
                return transfer(n,d,w&4095,index,add,back||!index,load_word);
            }
            if((w&0x0fff0000)==0x092d0000)return push(w&65535);
            if((w&0x0fff0000)==0x08bd0000)return pop(w&65535);
            return false;
        }
    };
    void trace(uint32_t start,std::set<uint32_t>& found){
        traces++;
        // Publication is a property of one path: explore paths, keyed by PC
        // and abstract state, rather than joining states at merge points.
        std::vector<Path> work;std::set<std::pair<uint32_t,uint64_t>> visited;unsigned budget=limits.instructions,forks=0;
        Path first;first.r[13]={STACK,0};first.pc=start;work.push_back(first);
        while(!work.empty()&&budget){
            Path s=std::move(work.back());work.pop_back();
            while(budget){
                if(!inside(s.pc&~1u,2)||!reached.decoded(s.pc-base)||!visited.insert({s.pc,digest(s)}).second)break;
                budget--;steps++;
                bool thumb=s.pc&1;arm_insn i;if(!decode(s.pc,i))break;
                std::string native;try{native=emit(i);}catch(const std::runtime_error&){break;}
                bool conditional=thumb?s.it!=0:(i.raw>>28)<14;
                unsigned next_it=s.it?s.it-1:0;
                if(thumb&&i.op==OP_IT&&i.it_mask)next_it=4-std::countr_zero(unsigned(i.it_mask));
                uint32_t writes=written(native),next=(i.addr+i.width)|(thumb?1u:0u);
                bool call=i.cls==A_CALL||((writes>>15)&1&&(writes>>14)&1);
                Step step{s,conditional,found,*this,s.primary};
                s.primary.reset();
                if(call){
                    // AAPCS: the callee preserves r4-r11 and SP; it may write any memory.
                    for(unsigned r:{0u,1u,2u,3u,12u,14u})s.r[r]={};
                    s.stack.clear();
                }else if(!(thumb?(i.width==2?step.thumb16(i):step.thumb32(i)):step.arm(i))){
                    if(native.find("m.write(")!=std::string::npos||native.find("store_exclusive")!=std::string::npos){
                        if(i.rn>=0&&i.rn<15&&s.r[i.rn].kind==POINTER&&inside(s.r[i.rn].v,1))break;
                        s.stack.clear();
                    }
                    for(unsigned r=0;r<15;r++)if((writes>>r)&1)step.put(r,{});
                }
                if(step.contradiction)break;
                s.it=next_it;
                if(!call&&(writes>>15)&1){
                    bool branch=conditional||i.conditional;
                    if(i.has_target&&i.cls==A_BRANCH){
                        uint32_t target=i.target|((thumb^bool(i.switches_mode))?1u:0u);
                        if(branch&&forks<limits.paths){forks++;Path other=s;other.pc=target;other.it=0;work.push_back(std::move(other));}
                        if(!branch){s.pc=target;s.it=0;continue;}
                    }else if(!branch)break; // Return or computed transfer.
                }
                s.pc=next;
                if(!live(s))break;
            }
        }
    }
};
}

static Evidence load_evidence(const char* path){
    std::ifstream in(path);if(!in)throw std::runtime_error("evidence manifest missing");
    Evidence evidence;std::string kind;uint64_t first;
    while(in>>kind>>first){
        if(first>0xffffffffull)throw std::runtime_error("invalid evidence manifest");
        if(kind=="text"){if(evidence.text_end)throw std::runtime_error("duplicate text extent");evidence.text_end=uint32_t(first);continue;}
        if(kind=="stub"){evidence.stubs.insert(uint32_t(first)&~1u);continue;}
        if(kind=="function"){evidence.functions[uint32_t(first)&~1u]=uint32_t(first);continue;}
        uint64_t target;if(!(in>>target)||target>0xffffffffull||(kind!="code"&&kind!="data"))throw std::runtime_error("invalid evidence manifest");
        (kind=="code"?evidence.code:evidence.data)[uint32_t(first)]=uint32_t(target);
    }
    if(!in.eof()||(evidence.text_end.has_value()==evidence.functions.empty()))throw std::runtime_error("invalid evidence manifest");
    return evidence;
}

int main(int argc,char** argv) {
    try {
        if(argc<4||argc>8)throw std::runtime_error("usage: psvn-aot code.bin base output.cpp [symbol [entries.txt [report.txt [relocations.txt]]]]");
        std::string symbol=argc>=5?argv[4]:"native_code";
        if(symbol.empty()||symbol.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789")!=std::string::npos||std::isdigit(static_cast<unsigned char>(symbol[0])))throw std::runtime_error("invalid native symbol");
        std::ifstream f(argv[1],std::ios::binary|std::ios::ate);
        if(!f||f.tellg()<0||f.tellg()>16*1024*1024)throw std::runtime_error("invalid code input/budget");
        std::vector<uint8_t> bytes(size_t(f.tellg()));f.seekg(0);f.read(reinterpret_cast<char*>(bytes.data()),bytes.size());
        uint32_t base=uint32_t(std::stoul(argv[2],nullptr,0));
        if(uint64_t(base)+bytes.size()>0x100000000ull)throw std::runtime_error("code address overflow");
        std::set<uint32_t> reads,external;
        auto evidence=argc==8?load_evidence(argv[7]):Evidence{};
        auto reached=argc>=6?discover(bytes,base,argv[5],reads,external,evidence):Reachability{};
        if(argc>=7&&std::string(argv[6])!="-"){
            std::ofstream report(argv[6]);
            for(size_t i=0;i<reached.state.size();i++)if(reached.decoded(i))report<<"code "<<base+i<<"\n";
            for(auto address:reads)report<<"data "<<address<<"\n";
            for(auto pc:external)report<<"edge "<<pc<<"\n";
            if(argc==8){
                table_trace::Tracer tracer(bytes,base,reached,evidence);
                for(auto address:tracer.run())report<<"table "<<address<<"\n";
                std::cout<<"table traces="<<tracer.traces<<" steps="<<tracer.steps<<"\n";
            }
            if(!report)throw std::runtime_error("cannot write offline discovery report");
        }
        if(std::string(argv[3])=="--scan"){if(argc<7)throw std::runtime_error("scan requires an explicit report path");std::cout<<"offline sites="<<reached.sites<<"\n";return 0;}
        std::ofstream main_out(argv[3]);if(!main_out)throw std::runtime_error("cannot create AOT output");
        bool split=bytes.size()>262144;const size_t chunks=(bytes.size()+1023)/1024;
        const auto part=[&](size_t chunk){return symbol+"_part"+std::to_string(chunk);};
        const std::string parameters="(NativeMachine&m,Cpu&c,uint64_t end,uint64_t left)",table=symbol+"_parts";
        std::string prologue="#include <psvn/native.hpp>\nusing namespace psvn;\n";
        for(size_t chunk=0;chunk<chunks;chunk++)for(const bool exact:{false,true})
            prologue+=std::string(exact?"PSVN_EXACT ":"PSVN_BLOCK ")+(split?"void ":"static void ")+part(chunk)+(exact?"_exact":"")+parameters+";\n";
        // The type comes from a block itself, which carries its calling convention along.
        const std::string table_type=(chunks?"decltype(&"+part(0)+") const ":"const void*const ")+table+"["+std::to_string(std::max<size_t>(chunks,1))+"]";
        prologue+=(split?"extern ":"static ")+table_type+(split?";\n":"={");
        std::string rows;for(size_t chunk=0;chunk<chunks;chunk++)rows+=part(chunk)+",";
        if(!split)prologue+=rows+"};\n";
        main_out<<prologue;if(split)main_out<<table_type<<"={"<<rows<<"};\n";
        const auto prepared=[&](uint32_t pc,arm_insn& i){
            const uint32_t at=(pc&~1u)-base;const auto mode=pc&1?ARM_T32:ARM_A32;
            return at<bytes.size()&&(mode==ARM_T32||!(at&3))&&(argc<6||reached.decoded(pc-base))&&decode_instruction(bytes,base,pc&~1u,mode,i);
        };
        // ITSTATE is non-zero only at the one to four instructions after an IT, so every other site drops the check.
        std::vector<bool> conditional(bytes.size());
        for(size_t off=0;off<bytes.size();off+=2){
            arm_insn i;if(!prepared(uint32_t(base+off)|1u,i)||i.op!=OP_IT||!i.it_mask)continue;
            uint32_t pc=uint32_t(base+off+i.width)|1u;
            for(unsigned left=4-unsigned(std::countr_zero(unsigned(i.it_mask)));left;left--){
                arm_insn next;if(!prepared(pc,next))break;
                conditional[(pc&~1u)-base]=true;pc+=next.width;
            }
        }
        std::ofstream part_out;
        unsigned translated=0,traps=0;
        for(unsigned chunk=0;chunk*1024<bytes.size();chunk++) {
            const auto name=part(chunk);
            if(split){
                if(chunk%256==0){if(part_out.is_open()){part_out.close();if(!part_out)throw std::runtime_error("AOT part write failed");}
                    auto path=std::filesystem::path(argv[3]);path.replace_filename(path.stem().string()+"_part"+std::to_string(chunk/256)+".cpp");
                    part_out.open(path);if(!part_out)throw std::runtime_error("cannot create AOT part");part_out<<prologue;}
            }
            auto& out=split?part_out:main_out;
            struct Site {uint32_t pc;arm_insn insn;uint32_t next=0;std::string body{};bool leaves=false,conditional=false,always=true;};
            std::vector<Site> sites;std::map<uint32_t,size_t> present;
            for(unsigned off=chunk*1024;off<std::min<size_t>(bytes.size(),(chunk+1)*1024);off+=2)for(uint32_t thumb:{1u,0u}){
                if(evidence.stubs.contains(base+off))continue;
                arm_insn i;if(!prepared((base+off)|thumb,i))continue;
                Site site{(base+off)|thumb,i};site.next=(i.addr+i.width)|thumb;
                site.conditional=thumb&&conditional[off];site.always=thumb?!site.conditional:(i.raw>>28)>=14;
                try{site.body=emit(i);translated++;}
                catch(const std::runtime_error&){site.body="c.instructions=end-left;m.fault("+lit(site.pc)+","+lit(i.raw)+",\"untranslated ARM/Thumb instruction\");";traps++;}
                site.leaves=site.body.find("r[15]=")!=std::string::npos;
                present.emplace(site.pc,sites.size());sites.push_back(std::move(site));
            }
            // A block runs until it leaves its 1 KiB of code or completes instruction number `end`. Straight-line code
            // and direct branches inside the block continue in place. `left` counts down in a register; c.instructions
            // is written on return, so a stop inside a block reports the count of the block's entry. r[15] is current
            // whenever something outside the block can see it: before a call and on return.
            // On the way out it continues in the block that holds the next instruction, if this module has it and its page
            // is open: at a known one directly, otherwise through the table. A stub always goes back to the dispatcher.
            // Two functions share this work: the block itself, made of straight-line runs only, and its exact code, one
            // instruction at a time, for everything else. Kept apart, the seldom used half takes no room beside the other.
            const auto label=[&](uint32_t pc){return "L"+std::to_string(pc);};
            static const std::string leave="goto leave;";
            const auto inside=[&](uint32_t pc){return !(base&1023)&&(pc&~1u)-base<bytes.size();};
            const auto onward=[&](uint32_t pc){
                if(evidence.stubs.contains(pc&~1u))return std::string("{c.instructions=end-left;return;}");
                return inside(pc)?"{c.instructions=end-left;if(m.open("+lit(pc&~1u)+"))PSVN_CONTINUE "+part(((pc&~1u)-base)/1024)+"(m,c,end,left);return;}":leave;
            };
            // Only arithmetic on registers and flags: nothing in it can stop, call out or look at the PC.
            const auto plain=[](const std::string& body){
                static const std::set<std::string> known{"if","uint8_t","uint16_t","uint32_t","uint64_t","int8_t","int16_t","int32_t","int64_t","add","shift","nz","nzcv","cond"};
                for(size_t at=body.find('(');at!=std::string::npos;at=body.find('(',at+1)){
                    size_t from=at;while(from&&(std::isalnum(static_cast<unsigned char>(body[from-1]))||body[from-1]=='_'))from--;
                    if(from!=at&&!known.contains(body.substr(from,at-from)))return false;
                }
                return body.find("r[15]")==std::string::npos&&body.find("m.")==std::string::npos&&body.find("throw")==std::string::npos;
            };
            // Whether the straight-line code after `site` replaces N, Z, C and V before anything can read them.
            const auto flags_dead=[&](const Site& site){
                const Site* at=&site;
                for(unsigned steps=0;steps<16;steps++){
                    const auto found=present.find(at->next);if(found==present.end())return false;
                    at=&sites[found->second];const auto& body=at->body;
                    if(!at->always||at->conditional||at->leaves||body.find("cpsr")!=std::string::npos||body.find("cond(")!=std::string::npos||
                       body.find("fault")!=std::string::npos||body.find("c.it")!=std::string::npos)return false;
                    if(body.find("c.add(")!=std::string::npos&&(body.find(",flags)")!=std::string::npos||body.find(",true)")!=std::string::npos)&&
                       body.find("c.shift(")==std::string::npos)return true;
                }
                return false;
            };
            // What a site does, and what follows once it is counted. `hidden`: nothing outside sees the PC move.
            struct Code {std::string work,after;bool hidden=false;std::set<uint32_t> targets{};};
            std::vector<Code> code;
            for(size_t s=0;s<sites.size();s++){
                auto& site=sites[s];const auto& i=site.insn;const uint32_t pc=site.pc,next=site.next;
                const bool thumb=pc&1,it=site.conditional,leaves=site.leaves,always=site.always;
                std::string body=site.body;
                std::set<uint32_t> targets;
                static const std::string assign="r[15]=";
                std::ostringstream out,after;
                for(size_t at=body.find(assign);at!=std::string::npos;at=body.find(assign,at+1)){
                    const size_t first=at+assign.size(),last=body.find_first_not_of("0123456789",first);
                    if(last!=first&&body.compare(last,2,"u;")==0)targets.insert(uint32_t(std::stoul(body.substr(first,last-first))));
                }
                if(it&&leaves)body+="if(c.it)m.fault("+lit(pc)+","+lit(i.raw)+",\"branch before the end of an IT block\");";
                const bool hidden=present.contains(next)&&plain(body);
                out<<"{";
                if(body.find("flags")!=std::string::npos)out<<"const bool flags="<<(it&&i.width==2?"c.it==0":!it&&always&&flags_dead(site)?"false":"true")<<";";
                if(it)out<<"const auto oldit=c.it;";
                if(!hidden)out<<"r[15]="<<lit(next)<<";";
                if(it)out<<"if(oldit)c.it=(oldit&7)?((oldit&224)|((oldit<<1)&31)):0;";
                if(!always)out<<"if("<<(thumb?"!oldit||c.cond(oldit>>4)":"c.cond("+lit(i.raw>>28)+")")<<")";
                out<<"{"<<body<<"}}";
                const bool goes=leaves&&always&&body.find("if(")==std::string::npos;
                if(goes&&targets.size()==1&&!present.contains(*targets.begin()))after<<onward(*targets.begin());
                else{
                    for(auto target:targets){
                        if(present.contains(target))after<<"if(r[15]=="<<lit(target)<<")goto "<<label(target)<<";";
                        else if(leaves&&target!=next)after<<"if(r[15]=="<<lit(target)<<")"<<onward(target);
                    }
                    if(goes)after<<leave;
                    else{
                        if(leaves)after<<"if(r[15]!="<<lit(next)<<")"<<leave;
                        if(!present.contains(next))after<<onward(next);
                        else after<<"goto "<<label(next)<<";";
                    }
                }
                code.push_back({out.str(),after.str(),hidden,std::move(targets)});
            }
            // Straight-line runs start where a branch or a call lands or the one before ended. While more instructions are left than
            // a run has, it is executed whole and counted once, which lets the compiler keep registers and drop flags
            // between its instructions; memory is reached without a call there. Any other entry, and the end of a budget,
            // takes the exact code of each instruction, which goes back at the next run that fits.
            const auto stops=[&](size_t s){return sites[s].body.find("end-left")!=std::string::npos;};
            std::vector<bool> starts(sites.size());
            for(size_t s=0;s<sites.size();s++){
                for(auto target:code[s].targets)if(const auto found=present.find(target);found!=present.end())starts[found->second]=true;
                if(sites[s].leaves||s+1==sites.size()||sites[s+1].pc!=sites[s].next)if(const auto found=present.find(sites[s].next);found!=present.end())starts[found->second]=true;
                if(!s||sites[s-1].next!=sites[s].pc||stops(s)||stops(s-1)||(sites[s].pc-base<reached.entered.size()&&reached.entered[sites[s].pc-base]))starts[s]=true;
            }
            // In a run nothing comes back from a rare case: an access outside the page cache, an unusual floating-point value
            // or a stop goes over to the exact code of its instruction, which then does all of it. No call is left between
            // the instructions of most runs, so the compiler keeps guest registers in host registers across them.
            // Each such turn is a number: its PC and the instructions done by then stand in a table, not in the code.
            std::vector<std::pair<uint32_t,size_t>> turns;
            const auto turn=[&](uint32_t pc,size_t done){turns.emplace_back(pc,done);return "turn="+std::to_string(turns.size()-1)+"u;goto turned;";};
            const auto near=[&](size_t s,size_t done){
                static const std::string calls[]{"m.read(","m.write(","m.fault(","c.fp_binary(","c.fp_compare(","c.fp_from_int(","c.fp_to_int("};
                const auto& site=sites[s];std::string body=site.body,work=code[s].work;const std::string moved="r[15]="+lit(site.next)+";";
                // The lanes of a vector operation, written out.
                static const std::string loop="{for(unsigned j=0;j<",lane_call="u;j++)c.fp_binary(";
                if(body.rfind(loop,0)==0&&body.compare(loop.size()+1,lane_call.size(),lane_call)==0&&body.find(';',loop.size()+1+lane_call.size())==body.size()-2&&body.back()=='}'){
                    std::string lanes;
                    for(char j='0';j<body[loop.size()];j++){
                        auto lane=body.substr(loop.size()+lane_call.size()+1-12);lane.pop_back();
                        for(size_t at=0;(at=lane.find("+j",at))!=std::string::npos;)lane[at+1]=j;
                        lanes+=lane;
                    }
                    work.replace(work.find(body),body.size(),lanes);body=lanes;
                }
                // Operations that Cpu::quick_fp_binary never takes.
                bool rare=false;
                for(size_t at=0;(at=body.find("c.fp_binary(",at))!=std::string::npos;){
                    const auto op=std::strtoul(body.c_str()+(at+=12),nullptr,10);
                    rare|=op==9||op==10||op==15||op==19||op==20;
                }
                if(rare)return work;
                size_t last=std::string::npos;
                for(const auto& call:calls)if(const size_t at=body.rfind(call);at!=std::string::npos&&(last==std::string::npos||at>last))last=at;
                if(last==std::string::npos){
                    for(size_t at=0;(at=work.find("c.add(",at))!=std::string::npos;at+=7)work.insert(at+2,"near_");
                    return work;
                }
                // The exact code starts the instruction again, so what it reads may not have changed by then.
                bool again=body.find("throw")==std::string::npos;
                if(body.find("for(")!=std::string::npos)last=body.size();
                for(size_t at=0;again&&at<last;at++){
                    if(body.compare(at,2,"c.")==0&&(!at||!std::isalnum(static_cast<unsigned char>(body[at-1])))){
                        size_t to=at+2;while(std::isalnum(static_cast<unsigned char>(body[to]))||body[to]=='_')to++;
                        const auto name=body.substr(at+2,to-at-2);
                        if(name=="v"||name=="r"||name=="reg"||name=="shift"||name=="cond"){
                            if(name=="shift"){const size_t close=body.find(';',to);again=body.substr(to,close-to).find("true")==std::string::npos&&body.substr(to,close-to).find("flags")==std::string::npos;}
                        }else again=false;
                    }
                    if(body.compare(at,10,"memcpy(&c.")==0)again=false;
                    if((body.compare(at,2,"r[")==0&&(!at||!std::isalnum(static_cast<unsigned char>(body[at-1]))))||body.compare(at,4,"c.v[")==0){
                        const size_t close=body.find(']',at),after=close+1;
                        const bool plain=body[after]=='='&&body[after+1]!='=',combined=body[after+1]=='='&&std::string_view("+-|&^").find(body[after])!=std::string_view::npos;
                        if(combined)again=false;
                        if(plain&&body.find(';',at)<last){ // a load into its own base still reads the base first
                            const auto name=body.substr(at,after-at);
                            for(size_t use=0;again&&(use=body.find(name,use))!=std::string::npos;use+=name.size())
                                again=body[use+name.size()]=='='&&body[use+name.size()+1]!='=';
                        }
                    }
                }
                // A vector operation is one call for each lane; lanes already written are put back.
                std::vector<std::string> lanes;
                if(!again&&body.rfind("c.fp_binary(",0)==0){
                    size_t at=0;
                    while(body.compare(at,12,"c.fp_binary(")==0){
                        const size_t first=body.find(',',body.find(',',at)+1)+1;
                        lanes.push_back("c.v["+body.substr(first,body.find(',',first)-first)+"]");at=body.find(';',at)+1;
                    }
                    again=at==body.size();
                }
                if(!again)return work;
                std::string undo;const std::string over=std::string(site.conditional?"c.it=oldit;":"")+turn(site.pc,done);
                size_t lane=0;
                // Nothing sees the PC any more, unless the instruction itself or what follows the run does.
                if(!code[s].hidden&&!site.leaves&&present.contains(site.next)&&body.find("r[15]")==std::string::npos)work.erase(work.find(moved),moved.size());
                for(const auto& call:calls)for(size_t at=0;(at=work.find(call,at))!=std::string::npos;){
                    size_t close=at+call.size();for(unsigned depth=1;depth;close++)depth+=work[close]=='('?1:work[close]==')'?-1:0;
                    const std::string given=work.substr(at+call.size(),close-1-at-call.size());std::string instead;
                    const std::string rest=undo+over+","+lit(site.next)+","+given+")";
                    if(call=="m.read(")instead="PSVN_RUN_READ("+rest;
                    else if(call=="m.fault(")instead="PSVN_RUN_FAULT("+rest;
                    else instead="PSVN_RUN("+call.substr(0,1)+","+call.substr(2,call.size()-3)+","+rest;
                    if(!lanes.empty()){
                        const auto was="was"+std::to_string(lane);instead="const uint32_t "+was+"="+lanes[lane++]+";"+instead;undo+=lanes[lane-1]+"="+was+";";
                    }
                    work.replace(at,close-at,instead);at+=call=="m.read("?14:instead.size();
                }
                for(size_t at=0;(at=work.find("c.add(",at))!=std::string::npos;at+=7)work.insert(at+2,"near_");
                return work;
            };
            const std::string leaving="leave:c.instructions=end-left;"+(base&1023?std::string():"if(const uint32_t at=(r[15]&~1u)-"+lit(base)+";at<"+
                lit(uint32_t(bytes.size()))+"&&m.open(r[15]))PSVN_CONTINUE "+table+"[at/1024u](m,c,end,left);")+"return;";
            // The length of the run that starts at a site, 0 without one.
            std::vector<size_t> run(sites.size());
            out<<"PSVN_BLOCK "<<(split?"void ":"static void ")<<name<<parameters<<"{[[maybe_unused]]auto&r=c.r;[[maybe_unused]]uint32_t turn=0;switch(r[15]){\n";
            for(size_t s=0;s<sites.size();s++){
                if(!starts[s])continue;
                const uint32_t pc=sites[s].pc;out<<"case "<<lit(pc)<<":"<<label(pc)<<":";
                if(!stops(s)){
                    size_t last=s;
                    while(!sites[last].leaves&&last+1<sites.size()&&sites[last+1].pc==sites[last].next&&!starts[last+1]&&!stops(last+1))last++;
                    run[s]=last-s+1;
                    out<<"if(left>"<<run[s]<<"){";
                    for(size_t k=s;k<=last;k++)out<<near(k,k-s);
                    out<<"left-="<<run[s]<<";"<<code[last].after<<"}";
                }
                out<<turn(pc,0)<<"\n";
            }
            out<<"default:goto exact;}\n";
            if(!turns.empty()){
                out<<"turned:{static constexpr struct{uint32_t pc,done;} from[]={";
                for(const auto& [pc,done]:turns)out<<"{"<<lit(pc)<<","<<done<<"},";
                out<<"};left-=from[turn].done;r[15]=from[turn].pc;}\n";
            }
            out<<"exact:PSVN_CONTINUE "<<name<<"_exact(m,c,end,left);\ngoto leave;"<<leaving<<"}\n";
            out<<"PSVN_EXACT "<<(split?"void ":"static void ")<<name<<"_exact"<<parameters<<"{[[maybe_unused]]auto&r=c.r;switch(r[15]){\n";
            for(size_t s=0;s<sites.size();s++){
                const uint32_t pc=sites[s].pc,next=sites[s].next;
                // An entry carries out its own instruction here in any case, so the two never hand it to each other.
                out<<label(pc)<<":";
                if(run[s])out<<"if(left>"<<run[s]<<"){r[15]="<<lit(pc)<<";PSVN_CONTINUE "<<name<<"(m,c,end,left);}";
                out<<"case "<<lit(pc)<<":";
                const auto& [work,after,hidden,targets]=code[s];
                out<<work<<"if(!--left){"<<(hidden?"r[15]="+lit(next)+";":"")<<"c.instructions=end;return;}";
                // The code of the next instruction follows, unless another instruction set lies between.
                if(const std::string jump="goto "+label(next)+";";s+1<sites.size()&&sites[s+1].pc==next&&after.ends_with(jump))out<<after.substr(0,after.size()-jump.size());
                else out<<after;
                out<<"\n";
            }
            for(auto stub=evidence.stubs.lower_bound(base+chunk*1024);stub!=evidence.stubs.end()&&*stub<base+(chunk+1)*1024;stub++)
                out<<"case "<<lit(*stub)<<":case "<<lit(*stub|1)<<":c.instructions=end-left;return;\n";
            out<<"default:m.fault(r[15],0,\"AOT_MISS: unprepared entry/mode\");}\ngoto leave;"<<leaving<<"}\n";
        }
        if(part_out.is_open()){part_out.close();if(!part_out)throw std::runtime_error("AOT part write failed");}
        auto& out=main_out;
        out<<"void "<<symbol<<"(Machine&machine,Cpu&c,unsigned budget){auto&m=native_machine(machine);const uint64_t end=c.instructions+budget;while(c.instructions<end&&m.running){";
        out<<"const uint32_t pc=c.r[15]&~1u,block=(pc-"<<lit(base)<<")/1024u;const bool inside=pc-"<<lit(base)<<"<"<<lit(uint32_t(bytes.size()))<<";";
        // Outside this module the PC may still be a service; its single page then stands for the block.
        out<<"const uint32_t first=inside?"<<lit(base)<<"+block*1024u:pc,last=inside?first+1023u:pc;";
        out<<"const uint64_t stop=m.enter(c,first,last,end);if(!stop)return;if(!inside)";
        out<<(argc>=5?"return;":"m.fault(c.r[15],0,\"AOT_MISS: outside prepared code\");");
        out<<"const uint64_t before=c.instructions;"<<table<<"[block](m,c,stop,stop-before);";
        out<<"if(c.instructions==before)m.fault(c.r[15],0,\"translated stub without its import\");}}\n";
        if(!out)throw std::runtime_error("AOT output write failed");
        std::cout<<"native sites="<<translated<<" explicit unsupported sites="<<traps<<"\n";
        return 0;
    }catch(const std::exception& e){std::cerr<<"PSVN_BLOCKED: "<<e.what()<<"\n";return 3;}
}
