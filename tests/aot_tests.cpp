#include <psvn/runtime.hpp>
#include <array>
#include <bit>
#include <cstring>
#include <iostream>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <sstream>
using namespace psvn;
void native_code(Machine&,Cpu&,unsigned);
void reachable_code(Machine&,Cpu&,unsigned);
void split_code(Machine&,Cpu&,unsigned);
void stub_code(Machine&,Cpu&,unsigned);
int main(){try{
    Machine m;m.map(0x3000,4096,6);m.threads.emplace(1,Thread{});
    auto&c=m.threads.at(1).cpu;c.r[15]=0x1001;c.r[13]=0x4000;c.r[7]=0x3100;
    c.v[32]=0xffffffff;c.v[33]=0xffffffff;c.tpidruro=0x90001800;
    native_code(m,c,150);
    if(c.r[4]!=0x12345678||c.r[5]!=0x89abcdef||c.r[13]!=0x4000||c.r[2]!=7||c.r[6]!=21||c.r[10]!=21)
        throw Fault("native stack, IT, multiply or halfword semantics mismatch");
    if(c.r[7]!=0x3108||m.read(0x3100,4)||m.read(0x3104,4))throw Fault("NEON register/transfer mismatch");
    if(c.r[8]!=0xffffff00||((c.cpsr>>16)&15)!=1||c.r[9]!=0x89abcd78)throw Fault("UADD8/SEL GE lane mismatch");
    if(c.r[11]!=11)throw Fault("Thumb TEQ must use XOR, not AND");
    if(c.v[0]!=0xa5a5a5a5||c.v[3]!=0xa5a5a5a5||c.v[32]!=0x56785678||c.v[35]!=0x56785678||c.v[6]!=0x89abcdef||c.v[7]!=0x89abcdef)throw Fault("NEON VDUP width/register bank mismatch");
    if(c.v[62]!=0x12345678||c.v[63]!=0x89abcdef||c.r[0]!=0x89abcdef||c.r[1]!=0x89abcdef||c.r[3]!=0x89abcdef)throw Fault("core/double register transfer mismatch");
    if(c.r[12]!=c.tpidruro)throw Fault("TPIDRURO read must use current guest thread state");
    if(m.read(0x3108,4)!=1||m.read(0x3120,4)!=0x55aa||m.read(0x3110,4)||m.read(0x3114,4)||m.read(0x3128,4)||m.read(0x312c,4)||m.read(0x3130,4)!=1)throw Fault("native exclusive transfer/status mismatch");
    if(m.exclusive_successes!=4||m.exclusive_failures!=1||m.barriers!=3)throw Fault("native monitor/barrier state mismatch");
    c.r[15]=0x80000001u;bool stopped=false;
    try{native_code(m,c,1);}catch(const Fault&){stopped=true;}
    if(!stopped)throw Fault("unknown AOT address must stop");
    c.r[15]=0x10df;stopped=false;
    try{native_code(m,c,1);}catch(const Fault&){stopped=true;}
    if(!stopped)throw Fault("WFI must not silently execute as NOP");
    c.r[15]=0x10e0;native_code(m,c,5);
    if(c.r[12]!=c.tpidruro||c.r[1]!=0||c.exclusive)throw Fault("A32 TPIDRURO/exclusive transfer mismatch");
    {
        // A dispatch slice must not be observable: one instruction at a time ends in the same state as one long slice.
        const auto run=[](Machine& g,unsigned slice){
            g.map(0x3000,4096,6);g.threads.emplace(1,Thread{});
            auto& cpu=g.threads.at(1).cpu;cpu.r[15]=0x1001;cpu.r[13]=0x4000;cpu.r[7]=0x3100;cpu.tpidruro=0x90001800;
            while(cpu.instructions<60){
                const auto before=cpu.instructions;native_code(g,cpu,slice);
                if(cpu.instructions!=before+slice)throw Fault("native slice length mismatch");
            }
            return cpu;
        };
        Machine whole,stepped,thirds;const auto a=run(whole,60),b=run(stepped,1),d=run(thirds,3);
        for(const auto& other:{b,d})if(a.r!=other.r||a.v!=other.v||a.cpsr!=other.cpsr||a.it!=other.it||a.fpscr!=other.fpscr)throw Fault("native slicing changed the result");
        for(uint32_t at=0x3000;at<0x4000;at+=4)if(whole.read(at,4)!=stepped.read(at,4)||whole.read(at,4)!=thirds.read(at,4))throw Fault("native slicing changed memory");
        // Straight-line code that reaches an import stub in its own block still calls the service first.
        Machine hooked;hooked.map(0x3000,4096,6);hooked.imports.emplace(0x1010,Import{0x1010,1,2,"unprepared contract service"});
        Cpu cpu;cpu.r[15]=0x1001;cpu.r[13]=0x4000;stopped=false;
        try{native_code(hooked,cpu,10);}catch(const Fault&){stopped=true;}
        if(!stopped||cpu.instructions!=4||cpu.r[15]!=0x1011||cpu.r[5]!=0x89abcdef||hooked.read(0x3ff8,4))throw Fault("native block ran past an import stub");
    }
    {
        // The page cache of translated code follows unmapping, and its stores still clear other threads' monitors.
        Machine g;for(int id:{1,2})g.threads.emplace(id,Thread{});
        auto& cpu=g.threads.at(1).cpu;auto& other=g.threads.at(2).cpu;
        const auto store=[&](uint32_t value){cpu.r[15]=0x1175;cpu.r[1]=0x90000000;cpu.v[40]=value;cpu.v[41]=~value;reachable_code(g,cpu,1);};
        const auto block=[&](int uid){g.map(0x90000000,4096,6);g.blocks.emplace(uid,std::pair{0x90000000u,4096u});};
        block(100);store(1);store(2);
        if(g.read(0x90000004,4)!=2||g.read(0x90000008,4)!=~2u)throw Fault("cached native store lost its value");
        g.current=2;g.load_exclusive(other,0x90000004,4);g.current=1;store(3);
        if(other.exclusive||g.read(0x90000004,4)!=3)throw Fault("cached native store kept another thread's monitor");
        g.current=2;if(g.store_exclusive(other,0x90000004,4,9)!=1)throw Fault("cleared monitor accepted a store");g.current=1;
        g.imports.emplace(0x5000,Import{0x5000,1,2,"sceKernelFreeMemBlock"});cpu.r[0]=100;cpu.r[14]=0x5005;cpu.r[15]=0x5000;
        if(!g.service(cpu)||cpu.r[0])throw Fault("contract block was not freed");
        stopped=false;try{store(4);}catch(const Fault&){stopped=true;}
        if(!stopped)throw Fault("native store reached an unmapped page");
        block(101);store(5);
        if(g.read(0x90000004,4)!=5||g.read(0x90000008,4)!=~5u)throw Fault("native store used the page of a freed mapping");
    }
    {
        // From every address of the fixture and from random states, one long slice ends exactly like single instructions,
        // whatever its accesses meet: cached and new pages, unaligned addresses, protected and unmapped memory.
        std::minstd_rand random(20261228);std::ostringstream reports;const auto console=std::cerr.rdbuf(reports.rdbuf());
        const auto word=[&]{return uint32_t(random())<<16^uint32_t(random());};
        unsigned compared=0,ran=0;std::string wrong;std::array<Machine,2> machines;
        for(auto& g:machines){g.map(0x3000,4096,6);g.map(0x4000,4096,6);g.map(0x5000,4096,4);g.threads.emplace(1,Thread{});}
        for(uint32_t pc=0x1000;pc<0x1000+std::filesystem::file_size("contract.bin")&&wrong.empty();pc+=2)for(uint32_t thumb:{1u,0u}){
            if(!thumb&&pc&3)continue;
            for(unsigned round=0;round<3&&wrong.empty();round++){
                Cpu start;start.r[15]=pc|thumb;start.cpsr=word()&0xf80f0000u;start.fpscr=round&1?0x10u:round&2?0x03000010u:0u;
                for(auto& r:start.r)if(&r!=&start.r[15])r=word()&7?0x3000+(word()&(round<2?0x2ffcu:0x2fffu)):word();
                for(auto& v:start.v)v=word()&1?std::bit_cast<uint32_t>(float(int32_t(word())>>(word()&31))/64):word()&3?word():0u;
                const unsigned length=2+word()%14;std::array<std::string,2> stops;
                std::array<uint32_t,0x800> content;for(auto& value:content)value=word();
                for(unsigned k=0;k<2;k++){
                    auto& g=machines[k];for(unsigned page=0;page<2;page++)std::memcpy(g.memory[page].data.data(),content.data()+0x400*page,4096);
                    for(const bool write:{false,true})g.pages.forget(0x3000,0x3000,write);
                    g.exclusive_threads.clear();g.exclusive_outstanding=false;g.watch_writes(false);auto& cpu=g.threads.at(1).cpu;cpu=start;
                    if(round&1)g.read(0x3000,4),g.write(0x4000,g.read(0x4000,4),4);
                    try{for(unsigned n=0;n<length;n+=k?1:length)native_code(g,cpu,k?1:length);}catch(const std::exception& e){stops[k]=e.what();}
                }
                const auto &a=machines[0].threads.at(1).cpu,&b=machines[1].threads.at(1).cpu;compared++;ran+=stops[0].empty();
                bool same=stops[0].empty()==stops[1].empty()&&a.r==b.r&&a.cpsr==b.cpsr&&a.it==b.it&&a.fpscr==b.fpscr&&a.v==b.v&&(!stops[0].empty()||a.instructions==b.instructions);
                for(unsigned region=0;region<2;region++)same&=machines[0].memory[region].data==machines[1].memory[region].data;
                if(!same){
                    std::ostringstream text;text<<"native slicing differs from "<<std::hex<<start.r[15]<<" after "<<std::dec<<length<<" round "<<round<<": "<<stops[0]<<" / "<<stops[1]<<std::hex;
                    for(unsigned i=0;i<16;i++)if(a.r[i]!=b.r[i])text<<" r"<<std::dec<<i<<std::hex<<"="<<a.r[i]<<"/"<<b.r[i];
                    for(unsigned i=0;i<64;i++)if(a.v[i]!=b.v[i])text<<" v"<<std::dec<<i<<std::hex<<"="<<a.v[i]<<"/"<<b.v[i]<<" from "<<start.v[i];
                    text<<" cpsr "<<a.cpsr<<"/"<<b.cpsr<<" fpscr "<<a.fpscr<<"/"<<b.fpscr<<" it "<<unsigned(a.it)<<"/"<<unsigned(b.it);wrong=text.str();
                }
            }
        }
        std::cerr.rdbuf(console);if(!wrong.empty())throw Fault(wrong);
        if(ran<500)throw Fault("too few random slices ran to their end: "+std::to_string(ran)+" of "+std::to_string(compared));
    }
    std::ifstream binary("contract.bin",std::ios::binary);if(!binary)throw Fault("contract input missing");
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(binary)),std::istreambuf_iterator<char>());
    Machine reached;reached.map(0x1000,uint32_t(bytes.size()),5,bytes.data(),uint32_t(bytes.size()));reached.map(0x3000,4096,6);Cpu discovered;
    discovered.r[15]=0x1001;discovered.r[13]=0x4000;discovered.r[7]=0x3100;
    reachable_code(reached,discovered,150);
    if(discovered.r[11]!=11||reached.exclusive_successes!=4)throw Fault("offline reachability lost original control flow");
    discovered.r[15]=0x10df;stopped=false;
    try{reachable_code(reached,discovered,1);}catch(const Fault& error){stopped=std::string(error.what()).find("AOT_MISS")!=std::string::npos;}
    if(!stopped)throw Fault("unreachable bytes must require explicit offline preparation");
    discovered.r[15]=0x10f5;reachable_code(reached,discovered,4);
    if(discovered.r[1]!=29)throw Fault("offline discovery lost PC-relative table branch destination");
    discovered.r[15]=0x1109;reachable_code(reached,discovered,4);
    if(discovered.r[2]!=37||discovered.r[15]!=0x1113)throw Fault("offline discovery lost negative T3 conditional branch fallthrough");
    for(auto entry:{0x1114u,0x1119u}){
        discovered.r[15]=entry;discovered.it=0;discovered.cpsr=0xf80f0000u;
        discovered.r[0]=0x010280ff;discovered.r[1]=0x02030180;
        reachable_code(reached,discovered,1);
        if(discovered.r[2]!=0x00007f7f||discovered.cpsr!=0xf80f0000u)throw Fault("UQSUB8 lane saturation or preserved flags mismatch");
    }
    struct ShiftCase {uint32_t pc;unsigned source,dest,count;std::array<uint32_t,4> input,expected;};
    for(auto test:std::array<ShiftCase,16>{{
        {0x1120,2,6,2,{0x89abcdef,0x01234567},{0x89abcdef,0x01234567}},
        {0x1124,4,8,4,{0x0001ffff,0x80000002,0x7fff0001,0x00008001},{0x80008000,0,0x80008000,0x8000}},
        {0x1128,62,14,2,{0xffffffff,0x80000000},{0x80000000,0}},
        {0x112c,32,32,4,{0x11223345,0xffffffff,0xdeadbeee,0xffffffff},{0,0x80000000,0,0}},
        {0x1135,32,38,2,{0x89abcdef,0xfedcba98},{0,0x89abcdef}},
        {0x1139,8,4,4,{0x00010203,0x7f80feff,0xff010101,0x80808080},{0x00800080,0x80000080,0x80808080,0}},
        {0x113d,6,62,2,{0x89abcdef,0x01234567},{0x89abcdef,0x01234567}},
        {0x1141,32,32,4,{1,2,0xffffffff,0x80000000},{0x80000000,0,0x80000000,0}},
        {0x1190,2,6,2,{0x89abcdef,0x01234567},{0xffffffff,0}},
        {0x1194,4,8,4,{0x0001ffff,0x80000002,0x7fff0001,0x00008001},{0x00007fff,0x40000001,0x3fff0000,0x00004000}},
        {0x1198,62,14,2,{0xffffffff,0x7fffffff},{0xffffffff,0}},
        {0x119c,32,32,4,{0xffffffff,0xffffffff,0x12345678,0x89abcdef},{0,0,0,0}},
        {0x11a5,34,32,2,{0x89abcdef,0xfedcba98},{0xfedcba98,0}},
        {0x11a9,8,4,4,{0x00010203,0x7f80feff,0xff010101,0x80808080},{0x00000101,0x3fc0ffff,0xff000000,0xc0c0c0c0}},
        {0x11ad,6,62,2,{0x89abcdef,0x01234567},{0,0}},
        {0x11b1,32,32,4,{0,0x7fffffff,0x80000000,0xffffffff},{0,0,0xffffffff,0xffffffff}}
    }}){
        Cpu shifted;shifted.r[15]=test.pc;shifted.cpsr=0xf80f0000;shifted.fpscr=0xf800009f;
        for(unsigned j=0;j<64;j++)shifted.v[j]=0xcafe0000+j;
        for(unsigned j=0;j<test.count;j++)shifted.v[test.source+j]=test.input[j];auto before=shifted.v;
        reachable_code(reached,shifted,1);
        for(unsigned j=0;j<64;j++)if(shifted.v[j]!=(j>=test.dest&&j<test.dest+test.count?test.expected[j-test.dest]:before[j]))throw Fault("NEON immediate shift lane/register/overlap mismatch");
        if(shifted.cpsr!=0xf80f0000||shifted.fpscr!=0xf800009f)throw Fault("NEON immediate shift changed integer or floating-point status");
    }
    discovered.r[15]=0x1148;stopped=false;try{reachable_code(reached,discovered,1);}catch(const Fault&){stopped=true;}
    if(!stopped)throw Fault("misaligned NEON quad shift register group must stop");
    discovered.r[15]=0x11b8;stopped=false;try{reachable_code(reached,discovered,1);}catch(const Fault&){stopped=true;}
    if(!stopped)throw Fault("misaligned NEON right-shift quad group must stop");
    struct LogicCase {uint32_t pc;unsigned dest,words;std::array<uint32_t,4> expected;};
    for(auto test:std::array<LogicCase,16>{{
        {0x11bc,6,2,{0x2048d201,0x306e8301}},
        {0x11c0,8,4,{0x09c04a00,0x10441200,0x04406490,0x10880008}},
        {0x11c4,38,2,{0x7bd18543,0x2267fcf3}},
        {0x11c8,32,4,{0xdfffdadb,0x82fdefff,0x5f59dedb,0x7effff73}},
        {0x11cc,60,4,{0x89621b24,0x89fee924,0x996ff924,0x98dee91c}},
        {0x11d0,62,2,{0x4ddcff97,0xd0981caf}},
        {0x11d4,8,4,{0x700d9419,0x26098459,0x329c804b,0x6210d0c3}},
        {0x11d8,8,4,{0x712ffd19,0x2f09845d,0x32be806b,0x6bbaf1cb}},
        {0x11e1,32,4,{0x20180421,0x741a1411,0x648d0083,0x3088008b}},
        {0x11e5,62,2,{0x45e00884,0x404c3d80}},
        {0x11e9,4,4,{0x712ffd19,0x2f09845d,0x32be806b,0x6bbaf1cb}},
        {0x11ed,40,2,{0xefefe8eb,0xb3abefaf}},
        {0x11f1,6,2,{0,0}},
        {0x11f5,60,4,{0x7684a0d9,0x5e90d6c9,0x0215963b,0x1521c63b}},
        {0x11f9,62,2,{0x117a4e1f,0x8cfd2b27}},
        {0x11fd,32,4,{0x88fa2905,0x093d6d35,0xcd2b39b7,0xb9aa4b27}}
    }}){
        Cpu logic;logic.r[15]=test.pc;logic.cpsr=0xf80f0000;logic.fpscr=0xf800009f;
        for(unsigned j=0;j<64;j++)logic.v[j]=0x9e3779b9u*(j+1)^(j&1?0x01234567u:0xfedcba98u);auto before=logic.v;
        reachable_code(reached,logic,1);
        for(unsigned j=0;j<64;j++)if(logic.v[j]!=(j>=test.dest&&j<test.dest+test.words?test.expected[j-test.dest]:before[j]))throw Fault("NEON logic/mask/alias/register range mismatch");
        if(logic.cpsr!=0xf80f0000||logic.fpscr!=0xf800009f)throw Fault("NEON logic changed status registers");
    }
    discovered.r[15]=0x1205;stopped=false;try{reachable_code(reached,discovered,1);}catch(const Fault&){stopped=true;}
    if(!stopped)throw Fault("invalid NEON logical quad group must stop");
    for(auto [input,expected]:std::array<std::pair<uint32_t,uint32_t>,8>{{
        {0,0},{0xffffffff,0xffffffff},{1,0x80000000},{0x80000000,1},
        {0x89abcdef,0xf7b3d591},{0x01234567,0xe6a2c480},{0xaaaaaaaa,0x55555555},{0xf0f0f0f0,0x0f0f0f0f}
    }})for(auto test:std::array<std::array<uint32_t,3>,5>{{{0x1208,1,4},{0x120c,2,2},{0x1214,12,13},{0x121d,1,4},{0x1221,2,2}}}){
        Cpu reversed;for(unsigned j=0;j<15;j++)reversed.r[j]=0xcafe0000+j;
        reversed.r[15]=test[0];reversed.r[test[1]]=input;auto before=reversed.r;reversed.cpsr=0xf80f0000;reversed.fpscr=0xf800009f;
        reachable_code(reached,reversed,1);
        for(unsigned j=0;j<15;j++)if(reversed.r[j]!=(j==test[2]?expected:before[j]))throw Fault("RBIT value/alias/register preservation mismatch");
        if(reversed.cpsr!=0xf80f0000||reversed.fpscr!=0xf800009f)throw Fault("RBIT changed status registers");
    }
    Cpu reverse_condition;reverse_condition.r[15]=0x1210;reverse_condition.r[3]=0xdeadbeef;reverse_condition.r[5]=0x89abcdef;
    reachable_code(reached,reverse_condition,1);if(reverse_condition.r[3]!=0xdeadbeef)throw Fault("RBIT ignored ARM condition");
    reverse_condition.r[15]=0x1210;reverse_condition.cpsr=1u<<30;reachable_code(reached,reverse_condition,1);
    if(reverse_condition.r[3]!=0xf7b3d591||reverse_condition.cpsr!=(1u<<30))throw Fault("conditional RBIT result/flags mismatch");
    for(auto entry:{0x1225u,0x1229u,0x122du,0x1231u,0x1235u,0x1238u,0x123cu}){
        discovered.r[15]=entry;stopped=false;try{reachable_code(reached,discovered,1);}catch(const Fault&){stopped=true;}
        if(!stopped)throw Fault("invalid RBIT encoding/base must stop");
    }
    for(auto test:std::array<std::array<uint32_t,5>,4>{{{0x1240,6,2,4,2},{0x1244,32,32,36,4},{0x124d,62,60,58,2},{0x1251,60,56,60,4}}}){
        Cpu neon;neon.r[15]=test[0];neon.v.fill(0xcafebabe);neon.cpsr=0xf80f0000;neon.fpscr=0xfbf79f00;
        for(unsigned lane=0;lane<test[4];lane++){neon.v[test[2]+lane]=lane&1?0x80000000:0x3fc00000;neon.v[test[3]+lane]=lane&1?0xc0000000:0x40000000;}
        auto before=neon.v;reachable_code(reached,neon,1);
        for(unsigned j=0;j<64;j++)if(neon.v[j]!=(j>=test[1]&&j<test[1]+test[4]?((j-test[1])&1?0u:0x40400000u):before[j]))throw Fault("NEON floating multiply lane/register/alias mismatch");
        if(neon.cpsr!=0xf80f0000||neon.fpscr!=0xfbf79f00)throw Fault("exact NEON floating multiply changed status");
    }
    for(auto pc:{0x1259u,0x125du,0x1260u,0x1264u}){discovered.r[15]=pc;stopped=false;try{reachable_code(reached,discovered,1);}catch(const Fault&){stopped=true;}if(!stopped)throw Fault("invalid NEON floating multiply encoding must stop");}
    for(auto test:std::array<std::array<uint32_t,4>,4>{{{0x1268,6,4,2},{0x126c,32,32,4},{0x127d,62,60,2},{0x1281,60,60,4}}}){
        Cpu reciprocal;reciprocal.r[15]=test[0];reciprocal.v.fill(0xcafebabe);reciprocal.fpscr=0xfbf79f00;
        for(unsigned lane=0;lane<test[3];lane++)reciprocal.v[test[2]+lane]=lane&1?0xbf800000:0x3f800000;
        auto before=reciprocal.v;reachable_code(reached,reciprocal,1);
        for(unsigned j=0;j<64;j++)if(reciprocal.v[j]!=(j>=test[1]&&j<test[1]+test[3]?((j-test[1])&1?0xbf7f8000u:0x3f7f8000u):before[j]))throw Fault("NEON reciprocal estimate lane/register/alias mismatch");
        if(reciprocal.fpscr!=0xfbf79f00)throw Fault("ordinary reciprocal estimate changed status");
    }
    for(auto test:std::array<std::array<uint32_t,5>,4>{{{0x1270,10,6,4,2},{0x1274,60,56,60,4},{0x1285,62,62,60,2},{0x1289,32,36,40,4}}}){
        Cpu reciprocal;reciprocal.r[15]=test[0];reciprocal.v.fill(0xcafebabe);reciprocal.fpscr=0xfbf79f00;
        for(unsigned lane=0;lane<test[4];lane++){reciprocal.v[test[2]+lane]=0x3f800000;reciprocal.v[test[3]+lane]=0x3f800000;}
        auto before=reciprocal.v;reachable_code(reached,reciprocal,1);
        for(unsigned j=0;j<64;j++)if(reciprocal.v[j]!=(j>=test[1]&&j<test[1]+test[4]?0x3f800000u:before[j]))throw Fault("NEON reciprocal step lane/register/alias mismatch");
        if(reciprocal.fpscr!=0xfbf79f00)throw Fault("exact reciprocal step changed status");
    }
    for(auto pc:{0x1291u,0x1295u,0x1298u,0x129cu}){discovered.r[15]=pc;stopped=false;try{reachable_code(reached,discovered,1);}catch(const Fault&){stopped=true;}if(!stopped)throw Fault("invalid NEON reciprocal register group must stop");}
    struct ListCase {uint32_t pc;bool load;unsigned first,words,base;int writeback;};
    for(auto test:std::array<ListCase,10>{{
        {0x114c,false,40,4,1,0},{0x1150,true,60,4,2,0},{0x1154,false,1,3,3,0},{0x1158,true,29,3,4,0},
        {0x115d,false,40,4,1,0},{0x1161,true,60,4,2,0},{0x1165,false,1,3,3,0},{0x1169,true,29,3,4,0},
        {0x116d,false,32,4,1,16},{0x1171,true,36,4,2,-16}
    }}){
        Cpu list;list.r[15]=test.pc;list.cpsr=0xf80f0000;list.fpscr=0xf800009f;
        for(unsigned j=0;j<64;j++)list.v[j]=0xcafe0000+j;
        for(unsigned j=0;j<15;j++)list.r[j]=0xaabb0000+j;
        list.r[test.base]=test.writeback<0?0x3110:0x3100;auto before=list.v;auto registers=list.r;
        for(unsigned j=0;j<6;j++)reached.write(0x30fc+j*4,0x87650000+j,4);
        reachable_code(reached,list,1);
        for(unsigned j=0;j<64;j++)if(list.v[j]!=(test.load&&j>=test.first&&j<test.first+test.words?0x87650001+j-test.first:before[j]))throw Fault("VFP list load range/order mismatch");
        for(unsigned j=0;j<6;j++)if(reached.read(0x30fc+j*4,4)!=(!test.load&&j>=1&&j<=test.words?before[test.first+j-1]:0x87650000+j))throw Fault("VFP list store range/order mismatch");
        for(unsigned j=0;j<15;j++)if(list.r[j]!=registers[j]+(j==test.base?test.writeback:0))throw Fault("VFP list writeback or unrelated core register mismatch");
        if(list.cpsr!=0xf80f0000||list.fpscr!=0xf800009f)throw Fault("VFP list changed status registers");
    }
    Cpu offset;offset.r[15]=0x1175;offset.r[1]=0x3100;offset.v[40]=0x12345678;offset.v[41]=0x89abcdef;
    reachable_code(reached,offset,1);if(reached.read(0x3104,4)!=0x12345678||reached.read(0x3108,4)!=0x89abcdef||offset.r[1]!=0x3100)throw Fault("VFP list normalization captured VSTR offset");
    offset.r[15]=0x1179;offset.r[0]=0x12345678;offset.r[1]=0x89abcdef;reachable_code(reached,offset,1);
    if(offset.v[62]!=0x12345678||offset.v[63]!=0x89abcdef)throw Fault("VFP list normalization captured core/double move");
    for(auto entry:{0x117du,0x1181u,0x1185u,0x118du}){offset.r[15]=entry;stopped=false;try{reachable_code(reached,offset,1);}catch(const Fault&){stopped=true;}if(!stopped)throw Fault("invalid/legacy VFP list must stop");}
    offset.r[15]=0x115d;offset.r[1]=0x3102;reached.write(0x3100,0xdeadbeef,4);stopped=false;
    try{reachable_code(reached,offset,1);}catch(const Fault&){stopped=true;}if(!stopped||reached.read(0x3100,4)!=0xdeadbeef)throw Fault("unaligned VFP list must stop before transfer");
    offset.r[15]=0x1188;offset.r[1]=0x3100;offset.cpsr=0;reachable_code(reached,offset,1);
    if(reached.read(0x3100,4)!=0xdeadbeef)throw Fault("conditional ARM VFP list ignored condition");
    offset.r[15]=0x1188;offset.cpsr=1u<<30;reachable_code(reached,offset,1);
    if(reached.read(0x3100,4)!=0x12345678)throw Fault("conditional ARM VFP list failed when condition passed");
    Cpu half;half.r[15]=0x12a0;half.r[0]=0x3100;half.r[2]=2;half.r[4]=0xabcdef01;
    reached.write(0x31a8,0xfeed,2);reached.write(0x30fc,0x12345678,4);
    reachable_code(reached,half,3);
    if(half.r[3]!=0xfeed||half.r[0]!=0x30fe||half.r[5]||reached.read(0x30fc,4)!=0xef015678)
        throw Fault("ARM halfword offset, width, condition or pre-indexed writeback mismatch");
    half.cpsr=1u<<30;half.r[15]=0x12a8;reachable_code(reached,half,1);
    if(half.r[0]!=0x3100||half.r[5]!=0xef01||half.cpsr!=1u<<30)throw Fault("ARM halfword post-indexed load mismatch");
    for(auto pc:{0x12b0u,0x12b4u}){
        half.r[15]=pc;stopped=false;try{reachable_code(reached,half,1);}catch(const Fault&){stopped=true;}
        if(!stopped||half.r[0]!=0x3100)throw Fault("unsupported ARM halfword writeback must stop before access");
    }
    // Expected values: signed 64-bit products computed independently (Ra=0x7fffffff, R rounds by 2^31).
    for(auto test:std::array<std::array<uint32_t,3>,5>{{{0x12b8,4,0xf795e368},{0x12bc,5,0xf795e369},{0x12c0,6,0x7795e367},{0x12cd,4,0xf795e368},{0x12d1,6,0x7795e368}}}){
        Cpu product;for(unsigned j=0;j<15;j++)product.r[j]=0xcafe0000+j;
        product.r[1]=0x89abcdef;product.r[2]=0x12345678;product.r[3]=0x7fffffff;product.cpsr=0xf80f0000|(test[0]&1?0x20:0);product.r[15]=test[0];auto before=product.r;
        reachable_code(reached,product,1);
        for(unsigned j=0;j<15;j++)if(product.r[j]!=(j==test[1]?test[2]:before[j]))throw Fault("SMMUL/SMMLA value, rounding or register preservation mismatch");
        if((product.cpsr&~0x20u)!=0xf80f0000)throw Fault("SMMUL/SMMLA changed flags");
    }
    for(auto pc:{0x12c8u,0x12d9u}){
        half.r[15]=pc;stopped=false;try{reachable_code(reached,half,1);}catch(const Fault&){stopped=true;}
        if(!stopped)throw Fault("invalid SMMUL register must stop");
    }
    Cpu computed;computed.r[15]=0x12dd;
    reachable_code(reached,computed,1);reachable_code(reached,computed,1);
    if(computed.r[15]!=0x12e1)throw Fault("Thumb MOV PC must branch without leaving Thumb state");
    reachable_code(reached,computed,1);if(computed.r[0]!=7)throw Fault("Thumb computed branch target mismatch");
    computed.r[15]=0x12e5;computed.r[1]=0;reachable_code(reached,computed,1);
    if(computed.r[15]!=0x12e9)throw Fault("Thumb ADD PC must add the PC and stay in Thumb state");
    reachable_code(reached,computed,1);if(computed.r[0]!=9)throw Fault("Thumb ADD PC target mismatch");
    computed.r[15]=0x12e3;computed.r[14]=0x12b8;reachable_code(reached,computed,1);
    if(computed.r[15]!=0x12b8)throw Fault("Thumb BX must interwork to ARM state");
    for(bool thumb:{true,false}){
        Cpu pairs;pairs.r[15]=thumb?0x12ed:0x1300;pairs.r[0]=0x3181;pairs.r[1]=7;
        pairs.cpsr=0xb0000000;pairs.fpscr=0x01000000;
        for(unsigned i=0;i<32;i++)reached.write(0x3181+i,0x80+i,1);
        reachable_code(reached,pairs,thumb?4:3);
        if(pairs.r[0]!=0x3181+(thumb?32:7)||pairs.fpscr!=0x01000000||(pairs.cpsr&~0x20u)!=0xb0000000)
            throw Fault("VLD2 writeback or flags");
        for(unsigned i=0;i<8;i++){
            unsigned even=0x80+(thumb?0:16)+2*i,odd=even+1;
            auto lane=[&](unsigned word){return (pairs.v[word+i/2]>>(16*(i%2)))&65535;};
            if(lane(thumb?48:0)!=(even<<8)||lane(thumb?44:4)!=odd||(thumb&&lane(36)!=((even<<8)|odd)))
                throw Fault("VLD2.8 lane order or overlapping widening shift");
        }
    }
    Cpu range;range.r[15]=0x1311;range.fpscr=0x01000000;range.cpsr=0xa0000000;
    range.v[8]=0x001f0000;range.v[9]=0x00410020;range.v[10]=0x007f007e;range.v[11]=0xffff0080;
    reachable_code(reached,range,14);
    if(range.v[56]!=0x41203f3f||range.v[57]!=0x3f3f7f7e||range.fpscr!=0x01000000||(range.cpsr&~0x20u)!=0xa0000000)
        throw Fault("unsigned NEON comparison, wraparound or narrowing mismatch");
    for(unsigned pc:{0x134du,0x1358u})for(unsigned flags:{0u,0x40000000u}){
        Cpu fp;fp.r[15]=pc;fp.cpsr=flags;fp.fpscr=0x80;fp.r[1]=0xffffffff;
        reachable_code(reached,fp,2);
        if(fp.fpscr!=((pc&1)||flags?0xfff7009fu:0x80u)||fp.r[2]!=fp.fpscr||(fp.cpsr&~0x20u)!=flags)
            throw Fault("VMSR/VMRS FPSCR fields or condition mismatch");
    }
    Cpu signed_lanes;signed_lanes.r[15]=0x1365;signed_lanes.v[32]=0x7fff8000;signed_lanes.v[33]=0x0000ffff;
    reachable_code(reached,signed_lanes,1);
    if(signed_lanes.v[32]!=0xffff8000u||signed_lanes.v[33]!=32767||signed_lanes.v[34]!=0xffffffffu||signed_lanes.v[35])
        throw Fault("VMOVL.S16 must sign extend overlapping lanes");
    Cpu dup;dup.r[15]=0x136d;dup.v[0]=0x807fffffu;dup.v[35]=0xabcd1234;
    reachable_code(reached,dup,2);
    for(unsigned j=36;j<40;j++)if(dup.v[j]!=dup.v[0])throw Fault("Thumb VDUP.32");
    if(dup.v[34]!=0xabcdabcdu||dup.v[35]!=dup.v[34])throw Fault("Thumb VDUP.16");
    dup.r[15]=0x1378;dup.v[63]=0x12fe3456;dup.v[3]=0x80000001;
    reachable_code(reached,dup,2);
    for(unsigned j=60;j<64;j++)if(dup.v[j]!=0xfefefefeu)throw Fault("ARM VDUP.8");
    if(dup.v[2]!=0x80000001||dup.v[3]!=dup.v[2])throw Fault("ARM VDUP.32");
    for(uint32_t z:{0u,1u<<30}){
        Cpu field;field.r[15]=0x1384;field.cpsr=z;field.r[0]=0x2400;field.r[2]=0x81234567;
        reachable_code(reached,field,4);
        if(field.r[0]!=(z?2u:1u)||field.r[1]!=0xfffffff8u||field.r[3]!=field.r[2]||field.cpsr!=z)
            throw Fault("conditional ARM bitfield extract");
    }
    Cpu clamp;clamp.r[15]=0x1398;clamp.v[62]=0x00800000;clamp.v[0]=0x00800001;
    clamp.v[63]=clamp.v[1]=0x7f800000;
    reachable_code(reached,clamp,1);
    if(clamp.v[62]!=0x80000000||clamp.v[63]!=0x7fc00000||clamp.fpscr!=9)throw Fault("ARM VSUB FZ and infinity");
    clamp.r[15]=0x13a1;clamp.fpscr=0x00400000;
    for(unsigned i=0;i<4;i++)clamp.sf(32+i,1.f);
    clamp.sf(4,-2.f);clamp.sf(5,-0.5f);clamp.sf(6,2.f);clamp.v[7]=0x33800000;
    reachable_code(reached,clamp,1);
    if(clamp.v[51]!=0x3f800000||clamp.fpscr!=0x00400010)throw Fault("NEON add ignores VFP rounding mode");
    reachable_code(reached,clamp,2);
    if(clamp.v[48]||clamp.sf(49)!=0.5f||clamp.sf(50)!=1.f||clamp.sf(51)!=1.f)throw Fault("Thumb NEON clamp");
    Cpu pairs;pairs.r[15]=0x13b1;
    for(unsigned i=0;i<6;i++)pairs.sf(36+i,float(i+1));
    pairs.v[45]=0x81234567;pairs.sf(0,2);pairs.sf(1,3);pairs.sf(2,5);pairs.v[3]=0x80000000;
    reachable_code(reached,pairs,9);
    if(pairs.sf(36)!=3||pairs.sf(37)!=10||pairs.sf(40)!=7||pairs.sf(41)!=11||
       pairs.v[50]!=0x81234567||pairs.v[51])throw Fault("pairwise reduction, shift and transpose");
    if(pairs.sf(0)!=4||pairs.sf(1)!=6||pairs.v[44]||pairs.r[0]!=0xffffffffu||
       pairs.v[32]||pairs.v[33]!=0xffffffffu||pairs.sf(38)!=-5||pairs.v[39])throw Fault("scalar multiply alias or NEON predicate");
    Cpu root;root.r[15]=0x13d8;root.sf(34,1);root.sf(35,-1);root.sf(46,1);root.sf(47,1);root.sf(48,1);
    for(unsigned i=52;i<56;i++)root.v[i]=0xffffffffu;
    reachable_code(reached,root,5);
    if(root.v[44]!=0x3f7f8000||root.v[45]!=0x7fc00000||root.fpscr!=1||
       root.sf(46)!=1||root.sf(47)!=2||root.v[48]!=0xffffffffu||root.v[49]||
       root.v[50]||root.v[51]!=0xffffffffu)throw Fault("ARM reciprocal square root and masks");
    for(unsigned i=52;i<56;i++)if(root.v[i])throw Fault("VSHR.U64 full width");
    root.r[15]=0x13f0;stopped=false;
    try{reachable_code(reached,root,1);}catch(const Fault&){stopped=true;}
    if(!stopped)throw Fault("invalid VPADD quad group");
    root.r[15]=0x13f5;root.fpscr=0;root.v[50]=0x80000000;root.v[51]=0x7fc00001;
    reachable_code(reached,root,1);
    if(root.v[50]!=0xffffffffu||root.v[51]||root.fpscr)throw Fault("VCEQ.F32 compares signed zeros and quiet NaN");
    Cpu matrix;matrix.r[15]=0x13fd;
    for(unsigned j=0;j<4;j++){matrix.sf(32+j,float(j+1));matrix.sf(36+j,3);matrix.sf(40+j,1);matrix.sf(48+j,2);matrix.sf(52+j,4);}
    matrix.sf(44,5);matrix.sf(2,2);
    reachable_code(reached,matrix,3);
    if(matrix.sf(52)!=4||matrix.sf(53)!=3||matrix.sf(36)!=2||matrix.sf(37)!=3||matrix.v[50]||matrix.sf(51)!=5)
        throw Fault("64-bit shifts preserve the correct half");
    reachable_code(reached,matrix,2);
    if(matrix.sf(36)!=4||matrix.sf(39)!=11||matrix.sf(40)!=9||matrix.sf(41)!=7||matrix.sf(43)!=21)
        throw Fault("vector and scalar VMLA");
    matrix.r[15]=0x1414;matrix.v[2]=1;matrix.v[3]=2;matrix.sf(8,5);matrix.sf(9,2);matrix.sf(10,3);matrix.sf(11,4);
    matrix.sf(12,1);matrix.v[14]=0x3f800001;matrix.v[16]=0x3f7ffffe;
    reachable_code(reached,matrix,5);
    if(matrix.v[2]!=1||matrix.v[3]!=2||matrix.v[4]!=2||matrix.v[5]!=1||matrix.sf(8)!=-1||matrix.sf(9)!=-6||
       matrix.v[12]||!(matrix.fpscr&16))throw Fault("full-width insert and separately rounded VMLS");
    Cpu window;window.r[15]=0x142c;
    for(unsigned j=0;j<8;j++)window.v[32+j]=0x03020100u+j*0x04040404u;
    reachable_code(reached,window,1);
    for(unsigned j=0;j<4;j++)if(window.v[36+j]!=0x1211100fu+j*0x04040404u)throw Fault("VEXT across overlapping Q registers");
    window.r[15]=0x1435;window.v[4]=7;window.v[5]=11;
    reachable_code(reached,window,1);
    if(window.v[4]!=11||window.v[5]!=7)throw Fault("Thumb VEXT in-place rotation");
    window.r[15]=0x143d;window.v[34]=0;window.v[35]=0x80000000;
    reachable_code(reached,window,1);
    if(window.v[34]!=~0u||window.v[35])throw Fault("Thumb VCEQ.I32 zero in place");
    window.r[15]=0x1444;window.v[4]=1;window.v[5]=0;window.v[6]=~0u;window.v[7]=0;
    reachable_code(reached,window,1);
    if(window.v[0]||window.v[1]!=~0u||window.v[2]||window.v[3]!=~0u)throw Fault("ARM VCEQ.I32 zero quad");
    window.r[15]=0x144d;window.v[32]=0xffc12345;window.v[33]=0xbf800000;window.fpscr=0;
    reachable_code(reached,window,1);
    if(window.v[32]!=0x7fc12345||window.v[33]!=0x3f800000||window.fpscr)throw Fault("VABS preserves NaN payload");
    reachable_code(reached,window,1);
    if(window.v[34]||window.v[35]!=~0u||window.fpscr!=1)throw Fault("VCGT.F32 zero with unordered lane");
    window.r[15]=0x1459;window.sf(9,2);window.sf(1,3);window.sf(10,4);
    reachable_code(reached,window,1);if(window.sf(10)!=2)throw Fault("VNMLS subtracts old destination from product");
    reachable_code(reached,window,1);if(window.sf(10)!=-8)throw Fault("VNMLA negates both terms");
    reachable_code(reached,window,1);if(window.sf(10)!=-6)throw Fault("VNMUL ignores old destination");
    window.r[15]=0x1468;window.df(17,2);window.df(18,5);
    reachable_code(reached,window,1);if(window.df(17)!=8)throw Fault("ARM VNMLS with overlapping high D registers");
    window.r[15]=0x1471;window.fpscr=0x10;
    window.v[36]=0;window.v[37]=0x80000000;window.v[38]=1;window.v[39]=0x7fc00001;
    reachable_code(reached,window,1);
    if(window.v[36]!=~0u||window.v[37]!=~0u||window.v[38]!=~0u||window.v[39]||window.fpscr!=0x90)
        throw Fault("Thumb VCEQ.F32 zero in place with signed zero, denormal and quiet NaN");
    window.r[15]=0x1478;window.v[4]=0x7f800001;window.v[5]=0x3f800000;
    reachable_code(reached,window,1);
    if(window.v[0]||window.v[1]||window.fpscr!=0x91)throw Fault("ARM VCEQ.F32 zero signaling NaN");
    Cpu hint;hint.r[15]=0x1481;hint.r[2]=0xe0000000;hint.r[6]=7;hint.cpsr=0xa0000000;
    reachable_code(reached,hint,2);
    if(hint.r[15]!=0x1489||hint.r[2]!=0xe0000000||hint.r[6]!=7||hint.cpsr!=0xa0000000)
        throw Fault("Thumb PLD register hint must not access unmapped data or change flags");
    for(auto pc:{0x148du,0x1491u}){
        hint.r[15]=pc;stopped=false;
        try{reachable_code(reached,hint,1);}catch(const Fault&){stopped=true;}
        if(!stopped)throw Fault("Thumb PLD register rejects SP and PC offsets");
    }
    Cpu insert;insert.r[15]=0x1495;insert.r[4]=0x3100;insert.r[10]=0x90400010;insert.r[9]=0x7f800123;
    insert.v.fill(0xdeadbeef);insert.fpscr=0x10;
    reachable_code(reached,insert,3);
    if(reached.read(0x3100,4)!=insert.r[10]||reached.read(0x3104,4)!=insert.r[9]||insert.fpscr!=0x10)
        throw Fault("Thumb VMOV.32 to high D lanes followed by VST1.32 must preserve raw words");
    insert.r[15]=0x14a4;insert.r[0]=0x80000000;insert.r[1]=0x40404040;
    reachable_code(reached,insert,2);
    for(unsigned j=0;j<64;++j){
        const auto expected=j==4?insert.r[0]:j==5?insert.r[1]:j==34?insert.r[10]:j==35?insert.r[9]:0xdeadbeefu;
        if(insert.v[j]!=expected)throw Fault("VMOV.32 changed unrelated lanes");
    }
    Cpu mac;mac.r[15]=0x14b1;mac.r[9]=0xfffe0003;mac.r[4]=0x0004ffff;
    mac.r[11]=0x80000001;mac.cpsr=0xa0000000;
    for(auto expected:{0x7ffffffeu,0x8000000au,0x8000000cu,0x80000004u}){
        reachable_code(reached,mac,1);
        if(mac.r[11]!=expected||mac.cpsr!=0xa8000000)throw Fault("SMLAxy halves, wrap or sticky Q");
    }
    mac.r[15]=0x14b1;mac.r[11]=4;mac.cpsr=0x20000000;
    reachable_code(reached,mac,1);
    if(mac.r[11]!=1||mac.cpsr!=0x20000000)throw Fault("exact SMLABB must preserve flags");
    mac.r[15]=0x14c5;stopped=false;
    try{reachable_code(reached,mac,1);}catch(const Fault&){stopped=true;}
    if(!stopped)throw Fault("Thumb SMLABB must reject SP as accumulator");
    Cpu link;link.r[15]=0x14c9;link.r[14]=0x14cc;
    reachable_code(reached,link,1);
    if(link.r[15]!=0x14cc||link.r[14]!=0x14cb)throw Fault("Thumb BLX LR lost ARM target");
    reachable_code(reached,link,1);
    if(link.r[15]!=0x14cb||link.r[14]!=0x14d0)throw Fault("ARM BLX LR lost Thumb target");
    Cpu extend;extend.r[15]=0x14d5;extend.r[1]=0x10;extend.r[2]=0xff80;extend.r[3]=0x100;extend.r[4]=0xab00;
    extend.r[6]=0x00010002;extend.r[7]=0xff7f0180;
    reachable_code(reached,extend,1);
    if(extend.r[1]!=0xffffff90u)throw Fault("Thumb SXTAH must add the sign-extended halfword");
    reachable_code(reached,extend,1);
    if(extend.r[0]!=0x1abu)throw Fault("Thumb UXTAB must rotate before extending");
    reachable_code(reached,extend,1);
    if(extend.r[5]!=0xff810081u)throw Fault("Thumb SXTAB16 must add both sign-extended lanes");
    reachable_code(reached,extend,1);
    if(extend.r[0]!=0xffffffffu)throw Fault("Thumb SXTB.W must honor ROR #24");
    extend.r[15]=0x14e8;extend.r[1]=0x1000;extend.r[2]=0x00fffe00;
    reachable_code(reached,extend,1);
    if(extend.r[0]!=0x10ffeu)throw Fault("ARM UXTAH must rotate before adding");
    // NEON VCVT truncates with saturation, NaN to zero and flushed inputs.
    Cpu convert;convert.r[15]=0x14f1;convert.fpscr=0;
    for(unsigned j=0;j<4;j++)convert.v[32+j]=std::array<uint32_t,4>{0x406ccccd,0xbf800000,0x7fc00000,0x4f9502f9}[j];
    reachable_code(reached,convert,1);
    if(convert.v[32]!=3||convert.v[33]||convert.v[34]||convert.v[35]!=~0u||convert.fpscr!=0x11)throw Fault("Thumb VCVT.U32.F32 quad");
    convert.fpscr=0;convert.v[2]=0xfffffffd;convert.v[3]=16777217;
    reachable_code(reached,convert,1);
    if(convert.v[0]!=0xc0400000u||convert.v[1]!=0x4b800000u||convert.fpscr!=16)throw Fault("Thumb VCVT.F32.S32 rounds to nearest");
    convert.r[15]=0x14fc;convert.fpscr=0;
    for(unsigned j=0;j<4;j++)convert.v[8+j]=std::array<uint32_t,4>{0xc0200000,1,0x4f32d05e,0x80000000}[j];
    reachable_code(reached,convert,1);
    if(convert.v[4]!=0xfffffffeu||convert.v[5]||convert.v[6]!=0x7fffffffu||convert.v[7]||convert.fpscr!=0x91)throw Fault("ARM VCVT.S32.F32 quad");
    // Saturating narrows clamp each lane and set QC, reading Qm before Dd.
    Cpu narrow;narrow.r[15]=0x1505;narrow.fpscr=0;
    narrow.v[32]=3;narrow.v[33]=70000;narrow.v[34]=0x10000;narrow.v[35]=65535;
    reachable_code(reached,narrow,1);
    if(narrow.v[32]!=0xffff0003u||narrow.v[33]!=~0u||narrow.fpscr!=0x08000000u)throw Fault("Thumb VQMOVN.U32");
    narrow.fpscr=0;reachable_code(reached,narrow,1);
    if(narrow.v[32]!=0xffffff03u||narrow.v[33]!=0x00ff0100u||narrow.fpscr!=0x08000000u)throw Fault("Thumb VQMOVN.U16");
    narrow.r[15]=0x1510;narrow.fpscr=0;narrow.v[4]=0xfffffffb;narrow.v[5]=~0u;narrow.v[6]=0;narrow.v[7]=1;
    reachable_code(reached,narrow,1);
    if(narrow.v[0]!=0xfffffffbu||narrow.v[1]!=0x7fffffffu||narrow.fpscr!=0x08000000u)throw Fault("ARM VQMOVN.S64");
    narrow.fpscr=0;narrow.v[8]=0x80000100;narrow.v[9]=0x007fffff;narrow.v[10]=0x80;narrow.v[11]=0;
    reachable_code(reached,narrow,1);
    if(narrow.v[2]!=0x7f0000ffu||narrow.v[3]!=0x80u||narrow.fpscr!=0x08000000u)throw Fault("ARM VQMOVUN.S16");
    narrow.fpscr=0;narrow.v[4]=7;narrow.v[5]=0;narrow.v[6]=0xfffffff0u;narrow.v[7]=~0u;narrow.r[15]=0x1510;
    reachable_code(reached,narrow,1);
    if(narrow.v[0]!=7||narrow.v[1]!=0xfffffff0u||narrow.fpscr)throw Fault("ARM VQMOVN.S64 in range");
    // VACGT/VACGE compare flushed magnitudes; any NaN lane fails and raises IOC.
    Cpu magnitude;magnitude.r[15]=0x151d;magnitude.fpscr=0;
    magnitude.v[42]=0xc0400000u;magnitude.v[43]=0x7fc00000u;magnitude.v[32]=0x40000000u;magnitude.v[33]=0x3f800000u;
    for(unsigned j=0;j<4;j++){
        magnitude.v[8+j]=std::array<uint32_t,4>{0xc0000000u,0x3f800000u,1u,0xff800000u}[j];
        magnitude.v[12+j]=std::array<uint32_t,4>{0x40000000u,0xc0000000u,0x80000000u,0x7f7fffffu}[j];
    }
    reachable_code(reached,magnitude,1);
    if(magnitude.v[44]!=~0u||magnitude.v[45]||magnitude.fpscr!=1)throw Fault("Thumb VACGT.F32 magnitude with unordered lane");
    magnitude.fpscr=0;reachable_code(reached,magnitude,1);
    if(magnitude.v[4]!=~0u||magnitude.v[5]||magnitude.v[6]!=~0u||magnitude.v[7]!=~0u||magnitude.fpscr!=0x80)
        throw Fault("Thumb VACGE.F32 quad flushes subnormal magnitudes");
    Cpu difference;difference.r[15]=0x1529;difference.fpscr=0;
    for(unsigned j=0;j<4;j++){
        difference.v[8+j]=std::array<uint32_t,4>{5u,0u,0x80000000u,7u}[j];
        difference.v[12+j]=std::array<uint32_t,4>{7u,1u,1u,7u}[j];
    }
    reachable_code(reached,difference,1);
    if(difference.v[4]!=0xfffffffeu||difference.v[5]!=~0u||difference.v[6]!=0x7fffffffu||difference.v[7])throw Fault("Thumb VSUB.I32 quad wraps");
    difference.v[42]=0x40000000u;difference.v[43]=0x7fc00000u;difference.v[32]=0x40000000u;difference.v[33]=0x3f800000u;
    reachable_code(reached,difference,1);
    if(difference.v[44]!=~0u||difference.v[45]||difference.fpscr!=1)throw Fault("Thumb VCGE.F32 equal and unordered lanes");
    difference.r[15]=0x1534;difference.v[2]=3;difference.v[3]=0;difference.v[4]=5;difference.v[5]=1;
    reachable_code(reached,difference,1);
    if(difference.v[0]!=0xfffffffeu||difference.v[1]!=~0u)throw Fault("ARM VSUB.I32 wraps");
    // ADDW/SUBW with Rn = PC are ADR T3/T2: Align(PC,4) +/- imm12, even at a halfword-aligned PC.
    Cpu adr;adr.r[15]=0x153d;reachable_code(reached,adr,3);
    if(adr.r[0]!=0x158du||adr.r[1]!=0x1541u)throw Fault("Thumb ADR.W must use the word-aligned PC");
    // VSHL (register): vshl.u64 d17,d16,d18 then vshl.s32 d1,d2,d3; only each lane's low byte is the signed amount.
    Cpu shifts;shifts.r[15]=0x1549;shifts.v[32]=1;shifts.v[33]=0x80000000u;shifts.v[36]=0x123456fdu;shifts.v[37]=0x7fffffffu;
    shifts.v[4]=0x80000000u;shifts.v[5]=0x10u;shifts.v[6]=0xfcu;shifts.v[7]=0x12345602u;
    reachable_code(reached,shifts,2);
    if(shifts.v[34]!=0||shifts.v[35]!=0x10000000u)throw Fault("Thumb VSHL.U64 by a negative register amount shifts right logically");
    if(shifts.v[2]!=0xf8000000u||shifts.v[3]!=0x40u)throw Fault("Thumb VSHL.S32 by register: arithmetic right and left lanes");
    shifts.r[15]=0x154d;shifts.v[6]=0xe0u;shifts.v[7]=0x20u;reachable_code(reached,shifts,1);
    if(shifts.v[2]!=~0u||shifts.v[3]!=0)throw Fault("Thumb VSHL.S32 amounts beyond the lane width fill with the sign");
    Cpu neg;neg.r[15]=0x1555;neg.fpscr=0x8000000u;
    neg.v[54]=1;neg.v[55]=0x80000000u;neg.v[4]=0x00018000;neg.v[7]=0xffff0000;
    reachable_code(reached,neg,2);
    if(neg.v[44]!=~0u||neg.v[45]!=0x80000000u||neg.v[4]!=0xffff8000u||neg.v[7]!=0x10000||
       neg.fpscr!=0x8000000u)throw Fault("Thumb VNEG minimum, in-place lanes and FPSCR");
    neg.r[15]=0x1560;neg.v[2]=0xff018000u;neg.v[36]=9;neg.v[39]=~0u;
    reachable_code(reached,neg,2);
    if(neg.v[0]!=0x01ff8000u||neg.v[32]!=0xfffffff7u||neg.v[35]!=1)throw Fault("ARM VNEG bytes and high quad");
    for(auto at:{0x156du,0x1571u}){
        neg.r[15]=at;stopped=false;
        try{reachable_code(reached,neg,1);}catch(const Fault&){stopped=true;}
        if(!stopped)throw Fault("invalid VNEG encoding executed");
    }
    Cpu cmp;cmp.r[15]=0x1575;cmp.v[34]=~0u;cmp.v[35]=0;cmp.v[52]=0;cmp.v[53]=0x80000000u;
    cmp.v[44]=0x80000000u;cmp.v[45]=0;
    reachable_code(reached,cmp,2);
    if(cmp.v[38]||cmp.v[39]!=~0u||cmp.v[46]!=~0u||cmp.v[47])throw Fault("Thumb signed NEON lane comparisons");
    cmp.r[15]=0x1580;cmp.v[4]=~0u;cmp.v[5]=0x7fffffffu;cmp.v[6]=0;cmp.v[7]=0x80000000u;
    cmp.v[12]=~0u;cmp.v[13]=~0u;cmp.v[14]=1;cmp.v[15]=0;
    cmp.v[32]=1;cmp.v[33]=0;cmp.v[34]=~0u;cmp.v[35]=0x80000000u;
    reachable_code(reached,cmp,2);
    if(cmp.v[4]||cmp.v[5]!=~0u||cmp.v[6]||cmp.v[7]||cmp.v[32]||cmp.v[33]||
       cmp.v[34]!=~0u||cmp.v[35]!=~0u)throw Fault("ARM signed NEON quad compares in place");
    cmp.r[15]=0x158d;stopped=false;
    try{reachable_code(reached,cmp,1);}catch(const Fault&){stopped=true;}
    if(!stopped)throw Fault("invalid VCGT executed");
    Cpu pack;pack.r[15]=0x1591;pack.fpscr=1u<<22;
    pack.v[44]=0x3f801000;pack.v[45]=0x80000000;pack.v[46]=0x33800000;pack.v[47]=0x7f800000;
    reachable_code(reached,pack,1);
    if(pack.v[44]!=0x80003c00||pack.v[45]!=0x7c000001||pack.fpscr!=((1u<<22)|16u))
        throw Fault("Thumb vector half ties-even, signed zero, subnormal output and infinity");
    pack.r[15]=0x1598;pack.fpscr=0;pack.v[4]=0xffc01234;pack.v[5]=0x7f800001;
    pack.v[6]=0x80000001;pack.v[7]=0x47800000;
    reachable_code(reached,pack,1);
    if(pack.v[6]!=0x7e007e00||pack.v[7]!=0x7c008000||pack.fpscr!=0x95)
        throw Fault("ARM overlapping half conversion, NaNs, denormal input and overflow");
    pack.r[15]=0x15a1;stopped=false;
    try{reachable_code(reached,pack,1);}catch(const Fault&){stopped=true;}
    if(!stopped)throw Fault("invalid odd vector half source executed");
    for(uint32_t start:{0x15a5u,0x15c8u}){
        Cpu lanes;lanes.r[15]=start;lanes.fpscr=0x8000000;auto& v=lanes.v;
        v[54]=0x11223344;v[55]=0xaabbccdd;
        v[0]=0xffff8003;v[1]=0x10204080;v[2]=0xff038003;v[3]=0x01010101;
        v[8]=0x20001;v[9]=0x40003;v[10]=0x60005;v[11]=0x80007;
        v[12]=0x20001;v[13]=0xffff8000;v[16]=0x80008001;v[17]=~0u;
        v[20]=v[21]=~0u;v[22]=0x80000000u;v[23]=1;v[62]=1;v[63]=0xf00;
        reachable_code(reached,lanes,8);
        if(v[52]!=0x22114433||v[53]!=0xbbaaddcc||v[48]!=0x44332211||v[49]!=0xddccbbaa||
           v[50]!=0x33441122||v[51]!=0xccddaabb)throw Fault("VREV halfword and word groups");
        if(v[0]!=0x40000005||v[1]!=0x55550101||v[2]!=0x00400080||v[3]!=0x00100020)throw Fault("overlapping VMULL.P8");
        if(v[8]!=0x30001||v[9]!=0x70005||v[10]!=0x40002||v[11]!=0x80006)throw Fault("VUZP.16 lane order");
        if(v[12]!=256||v[13]!=512||v[14]!=0x800000||v[15]!=0xffff00||v[16]!=0x20000||v[17]!=0x10001||
           v[18]!=0xfffe0000||v[19]!=0x1ffff)throw Fault("overlapping widening shifts");
        if(v[20]!=0xfffffffeu||v[21]!=~0u||v[22]||v[23]!=3||v[62]!=0xc1||v[63]!=0xfc0||lanes.fpscr!=0x8000000)
            throw Fault("VADD.I64 wrap and VORR.I32 immediate");
    }
    pack.r[15]=0x15ed;stopped=false;
    try{reachable_code(reached,pack,1);}catch(const Fault&){stopped=true;}
    if(!stopped)throw Fault("odd VMULL.P8 destination executed");
    for(uint32_t start:{0x15f1u,0x1624u}){
        Cpu sums;sums.r[15]=start;sums.fpscr=0x8000000;auto& v=sums.v;
        v[32]=0x7f80ff01;v[33]=0x807f0000;v[62]=0x7f7f00ff;v[63]=0xff800000;
        v[0]=0xff804002;v[1]=0x0a090807;v[2]=0xffff0203;v[3]=0x01010101;v[12]=~0u;
        v[34]=0xffff8001;v[35]=0x01020304;v[40]=0xabcdefef;v[41]=255;
        v[42]=0x01020304;v[43]=~0u;v[44]=0x5977fffc;v[45]=~0u;v[47]=0xff00ff00;
        // For both accumulators, the low D contains {3,2,7,5} and the
        // high D contains {7,5,65535,65535}. Read both before changing Qd.
        v[48]=v[56]=0x20003;v[49]=v[50]=v[57]=v[58]=0x50007;v[51]=v[59]=~0u;
        v[52]=0x12345678;v[53]=0xabcdef01;v[54]=0x98765432;v[55]=0xdeadbeef;
        v[60]=~0u;v[61]=1;
        reachable_code(reached,sums,12);
        if(v[32]!=0xff0000ff||v[33]!=0x00ffffff)throw Fault("VCGE.S8 signed boundaries and equality");
        if(v[0]!=0x800006||v[1]!=0xfe017f80||v[2]!=0x80007||v[3]!=0xa0009)throw Fault("overlapping VMULL.U8");
        if(v[12]!=0x85||v[13]!=0x17d81||v[14]!=15||v[15]!=19||v[34]!=0x1fe0081||v[35]!=0x30007||
           v[36]!=0x27f||v[37]!=10)throw Fault("pairwise widening sums and modular accumulation");
        if(v[38]!=0xfff1fff1||v[39]!=0xfff1fff1||v[40]!=0xabcdef0f||v[41]!=31)throw Fault("VMVN.I16 and VBIC.I32");
        if(v[44]!=0x597a0000||v[45]!=1||v[46]!=0xff00ff||v[47]!=~0u)throw Fault("VADDW.U8 lane carries");
        if(v[48]!=0x20018||v[49]!=0x50011||v[50]!=0xc0000||v[51]!=0x4fffa||
           v[56]!=0x1ffee||v[57]!=0x4fffd||v[58]!=0xfffe000e||v[59]!=0xfffb0004)throw Fault("overlapping unsigned multiply accumulates");
        if(v[54]!=0xabcd1234||v[55]!=0xdead9876||v[60]||v[61]!=0x7eff00ff||sums.fpscr!=0x8000000)
            throw Fault("VSHRN and VPADD read both inputs before writing");
    }
    pack.r[15]=0x1659;stopped=false;
    try{reachable_code(reached,pack,1);}catch(const Fault&){stopped=true;}
    if(!stopped)throw Fault("odd VMULL.U8 destination executed");
    for(bool thumb:{true,false}){
        Cpu bounds;bounds.r[15]=thumb?0x165d:0x1688;bounds.r[4]=0x3184;bounds.r[3]=12;bounds.r[2]=0x3210;
        bounds.cpsr=0xa0000000;bounds.fpscr=0x08000000;
        constexpr uint32_t points[]{0x80000000u,0,0x7fffffffu,~0u,2,2,~2u,3};
        for(unsigned i=0;i<8;i++)reached.write(0x3184+4*i,points[i],4);
        for(unsigned i=0;i<16;i++)reached.write(0x3210+2*i,0x8100+i,2);
        reachable_code(reached,bounds,10);
        const auto& v=bounds.v;
        if(bounds.r[4]!=0x3184+(thumb?32:12)||bounds.r[2]!=0x3210||
           (bounds.cpsr&~0x20u)!=0xa0000000||bounds.fpscr!=0x08000000)throw Fault("VLD2 address modes and signed bounds flags");
        if(v[40]!=0x80000000u||v[41]!=~0u||v[42]!=2||v[43]!=~2u||
           v[36]!=0||v[37]!=0x7fffffffu||v[38]!=2||v[39]!=3)throw Fault("VLD2.32 and overlapping signed Q bounds");
        if(v[44]!=2||v[45]!=0x7fffffffu||v[34]!=0x80000000u||v[35]!=~2u)throw Fault("signed D min/max alias");
        if(v[58]!=0x80000000u||v[59]!=~2u||v[60]!=0x7fffffffu||v[61]!=3||v[62]!=0x80000000u||v[63])
            throw Fault("signed pairwise bounds must read both D registers before an overlapping write");
        for(unsigned j=0;j<8;j++){
            unsigned a=0x8100+4*(j%4)+j/4;
            if(v[48+j]!=(a|((a+2)<<16)))throw Fault("VLD2.16 streams or lane order");
        }
    }
    pack.r[15]=0x16b5;stopped=false;
    try{reachable_code(reached,pack,1);}catch(const Fault&){stopped=true;}
    if(!stopped)throw Fault("odd VMIN.S32 quad destination executed");
    Cpu short_words;short_words.r[15]=0x165d;short_words.r[4]=0x3fe4;short_words.v[32]=42;stopped=false;
    try{reachable_code(reached,short_words,1);}catch(const Fault&){stopped=true;}
    if(!stopped||short_words.r[4]!=0x3fe4||short_words.v[32]!=42)throw Fault("short VLD2.32 changed registers");
    for(uint32_t pc:{0x16b9u,0x16c4u}){
        Cpu fields;fields.r[15]=pc;fields.cpsr=0xa0000000;fields.fpscr=0x08000000;
        reachable_code(reached,fields,2);
        for(unsigned j=44;j<48;j++)if(fields.v[j]!=0xffff8000u)throw Fault("VMVN.I32 byte fill and Q replication");
        if(fields.v[62]!=0xff5a0000u||fields.v[63]!=0xff5a0000u||fields.v[61]||
           (fields.cpsr&~0x20u)!=0xa0000000||fields.fpscr!=0x08000000)
            throw Fault("VMVN.I32 halfword fill, high immediate bit or flags");
    }
    auto divide=[&](uint32_t dividend,uint32_t divisor){
        Cpu c;c.r[15]=0x16d1;c.r[14]=0x3001;c.r[7]=dividend;c.r[5]=divisor;
        reachable_code(reached,c,8);
        const unsigned index=31u-std::countl_zero(divisor)+std::countl_zero(dividend);
        if(c.r[15]!=0x16f1+16*index)throw Fault("Thumb divide entered the wrong shift");
        for(unsigned i=0;i<161&&c.r[15]!=0x3001;i++)reachable_code(reached,c,1);
        if(c.r[15]!=0x3001||c.r[4]!=dividend/divisor||c.r[7]!=dividend%divisor)
            throw Fault("Thumb divide quotient or remainder");
    };
    for(unsigned bit=0;bit<32;bit++)divide(1u<<bit,1);
    divide(0x7fffffff,20);divide(0xffffffff,37);
    Cpu compare;compare.r[15]=0x18f5;compare.fpscr=0x10;
    compare.v[36]=0xbf800000;compare.v[37]=0x80000000;
    compare.v[38]=0xaabbccdd;compare.v[39]=0x12345678;
    reachable_code(reached,compare,1);
    if(compare.v[44]||compare.v[45]!=~0u||compare.fpscr!=0x10)throw Fault("Thumb VCGE.F32 zero and negative zero");
    reachable_code(reached,compare,1);
    if(compare.v[44]!=0xaabbccdd||compare.v[45])throw Fault("VBIC consumes comparison masks in place");
    compare.r[15]=0x1900;compare.v[44]=0x7fc00001;compare.v[45]=0x80000001;
    compare.v[46]=0x7f800000;compare.v[47]=0xff800000;
    reachable_code(reached,compare,1);
    if(compare.v[44]||compare.v[45]!=~0u||compare.v[46]!=~0u||compare.v[47]||compare.fpscr!=0x91)
        throw Fault("ARM VCGE.F32 zero in place with NaN, flushed input and infinities");
    compare.r[15]=0x1909;stopped=false;
    try{reachable_code(reached,compare,1);}catch(const Fault&){stopped=true;}
    if(!stopped)throw Fault("invalid odd VCGE.F32 destination executed");
    // Value and carry after each shifter-operand form, for two inputs and both initial carries.
    struct Shifted {uint32_t input,carry;std::array<std::pair<uint32_t,uint32_t>,13> expected;};
    constexpr std::array<unsigned,13> destinations{1,2,3,4,16,5,6,7,16,9,8,10,11};
    for(const auto& test:{Shifted{0x81000081u,0,{{{0,1},{0,1},{0xc0800040u,1},{0,0},{0,1},{0xbf7fffbfu,1},{0xfffffff1u,1},
                                                   {0x8100007eu,1},{0,1},{0xfffffeffu,0},{0x81000082u,0},{0xc18000c1u,0},{0x40800040u,1}}}},
                          Shifted{0x17c,1,{{{0x17c,0},{0,0},{0xbe,0},{0x140,0},{0,1},{0x7fffff7du,0},{0xfffffffcu,0},
                                            {0x183,0},{0,0},{0xfffffeffu,0},{0x17c,0},{0x23a,0},{0xbe,0}}}}}){
        Cpu cpu;cpu.r[15]=0x190d;cpu.r[0]=test.input;cpu.cpsr=test.carry<<29;
        for(size_t k=0;k<destinations.size();k++){
            if(k+1==destinations.size())cpu.r[15]=0x1940;
            reachable_code(reached,cpu,1);
            if((destinations[k]<16&&cpu.r[destinations[k]]!=test.expected[k].first)||((cpu.cpsr>>29)&1)!=test.expected[k].second)
                throw Fault("shifter operand "+std::to_string(k)+" value or carry");
        }
    }
    // Byte movements, lane arithmetic, interleaved transfers and fixed point, against a byte model of the register file.
    for(const bool arm:{false,true}){
        Machine g;g.map(0x1000,4096,6);g.map(0x3000,4096,6);
        Cpu c;c.r[15]=arm?0x19dcu:0x1949u;c.r[13]=0x3800;c.fpscr=0;
        std::array<uint8_t,256> f{};uint32_t seed=0x2545f491;
        const auto random=[&]{seed^=seed<<13;seed^=seed>>17;seed^=seed<<5;return seed;};
        for(auto& x:f)x=uint8_t(random()>>11);
        // Lane values that the comparisons and saturating edges depend on.
        const uint16_t edges[]={0x8000,0x7fff,0,0x00ff};
        const auto commit=[&]{std::memcpy(c.v.data(),f.data(),256);};
        commit();
        const auto step=[&](const char* name){
            reachable_code(g,c,1);
            if(std::memcmp(c.v.data(),f.data(),256))throw Fault(std::string(arm?"ARM ":"Thumb ")+name);
        };
        using Bytes=std::vector<uint8_t>;
        const auto get=[&](unsigned d,unsigned n){return Bytes(f.begin()+8*d,f.begin()+8*d+n);};
        const auto put=[&](unsigned d,const Bytes& x){std::copy(x.begin(),x.end(),f.begin()+8*d);};
        const auto element=[](const Bytes& x,unsigned size,unsigned k){uint64_t v=0;for(unsigned j=0;j<size;j++)v|=uint64_t(x[k*size+j])<<(8*j);return v;};
        const auto append=[](Bytes& x,unsigned size,uint64_t v){for(unsigned j=0;j<size;j++)x.push_back(uint8_t(v>>(8*j)));};
        const auto sign=[](uint64_t v,unsigned size){return int64_t(v<<(64-8*size))>>(64-8*size);};
        {auto x=get(0,8),y=get(1,8);put(0,y);put(1,x);}step("VSWP");
        {auto x=get(2,16),y=get(4,16);Bytes p,q;
         for(unsigned k=0;k<8;k+=2){append(p,2,element(x,2,k));append(p,2,element(y,2,k));append(q,2,element(x,2,k+1));append(q,2,element(y,2,k+1));}
         put(2,p);put(4,q);}step("VTRN.16");
        const auto zip=[&](unsigned d,unsigned m,unsigned n,unsigned size){auto x=get(d,n),y=get(m,n);Bytes p;
            for(unsigned k=0;k<n/size;k++){append(p,size,element(x,size,k));append(p,size,element(y,size,k));}
            put(d,Bytes(p.begin(),p.begin()+n));put(m,Bytes(p.begin()+n,p.end()));};
        zip(6,7,8,1);step("VZIP.8");zip(8,10,16,4);step("VZIP.32");
        {auto x=get(12,16),y=get(14,16);Bytes p,q;
         for(const auto* z:{&x,&y})for(unsigned k=0;k<4;k++)append(k&1?q:p,4,element(*z,4,k));
         put(12,p);put(14,q);}step("VUZP.32");
        {auto x=get(17,8);std::reverse(x.begin(),x.end());put(16,x);}step("VREV64.8");
        {auto x=get(18,16);for(unsigned k=0;k<16;k+=4)std::reverse(x.begin()+k,x.begin()+k+4);put(18,x);}step("VREV32.8");
        const Bytes index{0,15,16,7,255,8,9,1};put(23,index);commit();
        for(const bool extend:{false,true}){
            auto table=get(21,16),out=get(extend?24:20,8);
            for(unsigned k=0;k<8;k++)out[k]=index[k]<16?table[index[k]]:extend?out[k]:uint8_t(0);
            put(extend?24:20,out);step(extend?"VTBX":"VTBL");
        }
        {Bytes x,y;for(unsigned k=0;k<4;k++){append(x,2,edges[k]);append(y,2,edges[k==3?0:k==0?1:k]);}
         x[4]=0x80;x[5]=0x01;put(2,x);put(4,y);commit();}
        // One operation on each lane of d2 (or q1) and d4 (or q2) with the previous destination lane.
        const auto lanes=[&](const char* name,unsigned d,unsigned bytes,unsigned size,auto operation){
            auto x=get(2,bytes),y=get(4,bytes),z=get(d,bytes);Bytes out;
            for(unsigned k=0;k<bytes/size;k++)append(out,size,uint64_t(operation(element(x,size,k),element(y,size,k),element(z,size,k))));
            put(d,out);step(name);
        };
        using U=uint64_t;
        lanes("VSUB.I8",0,16,1,[](U x,U y,U){return x-y;});
        lanes("VADD.I16",0,8,2,[](U x,U y,U){return x+y;});
        lanes("VMUL.I16",1,8,2,[](U x,U y,U){return x*y;});
        lanes("VMIN.S16",6,8,2,[&](U x,U y,U){return std::min(sign(x,2),sign(y,2));});
        lanes("VMAX.U8",7,8,1,[](U x,U y,U){return std::max(x,y);});
        lanes("VCEQ.I16",8,8,2,[](U x,U y,U){return x==y?~U(0):0;});
        lanes("VTST.8",9,8,1,[](U x,U y,U){return x&y?~U(0):0;});
        lanes("VCGT.S8",10,8,1,[&](U x,U y,U){return sign(x,1)>sign(y,1)?~U(0):0;});
        lanes("VCGE.U16",11,8,2,[](U x,U y,U){return x>=y?~U(0):0;});
        lanes("VMLA.I32",12,8,4,[](U x,U y,U z){return z+x*y;});
        lanes("VMLS.I8",13,8,1,[](U x,U y,U z){return z-x*y;});
        lanes("VABS.S16",14,8,2,[&](U x,U,U){return std::abs(sign(x,2));});
        {auto x=get(2,8),y=get(4,8);Bytes out;for(unsigned k=0;k<8;k++)append(out,2,U(x[k])-U(y[k]));put(16,out);}step("VSUBL.U8");
        {auto x=get(20,16),y=get(2,8);Bytes out;for(unsigned k=0;k<4;k++)append(out,4,element(x,4,k)+U(sign(element(y,2,k),2)));put(18,out);}step("VADDW.S16");
        lanes("VSUB.I64",15,8,8,[](U x,U y,U){return x-y;});
        {Bytes out;for(unsigned k=0;k<4;k++)append(out,4,0x3f000000);put(30,out);}step("VMOV.F32 Q");
        Bytes memory(64);for(unsigned k=0;k<64;k++){memory[k]=uint8_t(random()>>7);g.write(0x3000+k,memory[k],1);}
        const auto load=[&](unsigned at,unsigned n,unsigned size,std::initializer_list<unsigned> registers){
            unsigned slot=0;for(auto d:registers){Bytes out;for(unsigned k=0;k<8/size;k++)
                for(unsigned j=0;j<size;j++)out.push_back(memory[at+(k*n+slot)*size+j]);put(d,out);slot++;}
        };
        c.r[0]=0x3000;c.r[1]=0x24;c.r[2]=0x3100;
        load(0,4,4,{0,2,4,6});step("VLD4.32 with spacing");
        if(c.r[0]!=0x3020)throw Fault("VLD4 writeback");
        Cpu misaligned=c;misaligned.r[0]=0x3008;bool faulted=false;
        try{reachable_code(g,misaligned,1);}catch(const Fault&){faulted=true;}
        if(!faulted||misaligned.v!=c.v)throw Fault("VLD2 ignored its stated alignment");
        load(0x20,2,4,{16,17});step("VLD2.32");load(0x20,3,1,{20,21,22});step("VLD3.8");
        if(c.r[0]!=0x3044)throw Fault("VLD3 register writeback");
        step("VST4.16");
        for(unsigned slot=0;slot<4;slot++)for(unsigned k=0;k<4;k++)if(g.read(0x3100+2*(4*k+slot),2)!=element(get(slot,8),2,k))throw Fault("VST4.16 memory");
        if(c.r[2]!=0x3120)throw Fault("VST4 writeback");
        const auto scalar=[&](unsigned s,uint32_t value){std::memcpy(f.data()+4*s,&value,4);};
        const auto convert=[&](const char* name,unsigned s,std::initializer_list<std::array<uint32_t,3>> cases){
            const Cpu before=c;const auto file=f;
            for(const auto& x:cases){c=before;f=file;c.fpscr=0x00c00000;scalar(s,x[0]);commit();scalar(s,x[1]);step(name);
                if(c.fpscr!=(0x00c00000|x[2]))throw Fault(std::string(name)+" flags");}
        };
        // FPSCR selects truncation: conversions from fixed point still round to nearest.
        convert("VCVT.F32.S32 #2",14,{{0xfffffff9u,0xbfe00000u,0},{0,0,0},{0x7fffffffu,0x4e000000u,16}});
        convert("VCVT.F32.U32 #10",15,{{1,0x3a800000u,0},{0xffffffffu,0x4a800000u,16}});
        convert("VCVT.S32.F32 #16",16,{{0x80000000u,0,0},{0x7f000000u,0x7fffffffu,1},{0xff7fffffu,0x80000000u,1},{0x35800000u,0,16},{0xbfc00000u,0xfffe8000u,0}});
        scalar(18,0x3e000000);step("VMOV.F32 S");
        c.r[4]=0x00345678;c.r[7]=0xffffffff;c.r[8]=1;c.r[9]=0xfffffffe;c.r[2]=0x3104;c.cpsr=0x80000000;
        if(!arm){
            step("REV.W");step("REV16.W");step("REV16");step("PLD");
            if(c.r[3]!=0x78563400||c.r[5]!=0x34007856||c.r[6]!=0x34007856||c.r[15]!=0x19db)throw Fault("Thumb byte reversal");
            continue;
        }
        step("CLZ");step("UMULL");
        if(c.r[3]!=10||(uint64_t(c.r[6])<<32|c.r[5])!=uint64_t(0x345678)*0x345678)throw Fault("ARM CLZ or UMULL");
        step("SMLAL");uint64_t sum=0x1ffffffffull-2*0x345678ull;
        if((uint64_t(c.r[8])<<32|c.r[7])!=sum||c.cpsr!=0x80000000)throw Fault("ARM SMLAL");
        step("UMLALS");sum+=uint64_t(0x345678)*0x345678;
        if((uint64_t(c.r[8])<<32|c.r[7])!=sum||c.cpsr)throw Fault("ARM UMLALS");
        step("VPUSH");
        if(c.r[13]!=0x37f0||g.read(0x37f0,4)!=c.v[16]||g.read(0x37fc,4)!=c.v[19])throw Fault("ARM VPUSH");
        scalar(25,g.read(0x3100,4));step("VLDMDB");if(c.r[2]!=0x3100)throw Fault("ARM VLDMDB writeback");
        scalar(26,g.read(0x3100,4));step("VLDMIA");if(c.r[2]!=0x3104)throw Fault("ARM VLDMIA writeback");
        step("VSTR");if(g.read(0x37f4,4)!=c.v[0])throw Fault("ARM VSTR");
        g.write(0x1a84,0x13579bdf,4);scalar(28,0x13579bdf);step("VLDR literal");
        scalar(30,g.read(0x37f0,4));scalar(31,g.read(0x37f4,4));step("VLDR double");
    }
    // One element per vector, to one lane or to every lane, against the same byte model.
    for(const bool arm:{false,true}){
        Machine g;g.map(0x1000,4096,6);g.map(0x3000,4096,6);
        Cpu c;c.r[15]=arm?0x1ad0u:0x1a8du;c.r[0]=0x3000;c.r[1]=0x17;c.r[2]=0x3100;
        std::array<uint8_t,256> f;
        for(unsigned k=0;k<256;k++){f[k]=uint8_t(k*37+11);g.write(0x3000+k,uint8_t(k*91+5),1);}
        std::memcpy(c.v.data(),f.data(),256);
        const auto step=[&](const char* name,uint32_t base,uint32_t destination=0x3100){
            reachable_code(g,c,1);
            if(std::memcmp(c.v.data(),f.data(),256)||c.r[0]!=base||c.r[2]!=destination)throw Fault(std::string(arm?"ARM ":"Thumb ")+name);
        };
        const auto load=[&](uint32_t at,unsigned size,std::initializer_list<unsigned> registers,int lane){
            unsigned slot=0;
            for(auto d:registers){for(unsigned k=0;k<8/size;k++)if(lane<0||unsigned(lane)==k)
                for(unsigned j=0;j<size;j++)f[8*d+k*size+j]=uint8_t(g.read(at+slot*size+j,1));slot++;}
        };
        load(0x3000,4,{24},-1);load(0x3000,4,{25},-1);step("VLD1.32 all lanes of two registers",0x3000);
        load(0x3000,1,{0},-1);step("VLD1.8 all lanes",0x3001);
        load(0x3001,2,{3,4},-1);step("VLD2.16 all lanes",0x3018);
        load(0x3018,1,{1,3,5},-1);step("VLD3.8 all lanes",0x3018);
        Cpu misaligned=c;misaligned.r[0]=0x3014;bool faulted=false;
        try{reachable_code(g,misaligned,1);}catch(const Fault&){faulted=true;}
        if(!faulted||misaligned.v!=c.v)throw Fault("VLD4 to all lanes ignored its stated alignment");
        load(0x3018,2,{19,21,23,25},-1);step("VLD4.16 all lanes",0x3018);
        c.r[0]=0x3020;load(0x3020,4,{26,27,28,29},-1);step("VLD4.32 all lanes",0x3030);
        load(0x3030,1,{0},4);step("VLD1.8 lane",0x3047);
        c.r[0]=0x3044;load(0x3044,4,{7},1);step("VLD1.32 lane",0x3048);
        load(0x3048,4,{8,10},1);step("VLD2.32 lane",0x3048);
        load(0x3048,2,{11,13,15},3);step("VLD3.16 lane",0x304e);
        load(0x304e,2,{4,5,6,7},2);step("VLD4.16 lane",0x304e);
        for(unsigned j=0;j<16;j++)f[240+j]=uint8_t(g.read(0x304e +j,1));
        step("VLD1.32 multiple",0x304e);
        const auto stored=[&](uint32_t at,unsigned size,std::initializer_list<unsigned> registers,unsigned lane){
            unsigned slot=0;
            for(auto d:registers){for(unsigned j=0;j<size;j++)if(g.read(at+slot*size+j,1)!=f[8*d+lane*size+j])throw Fault("NEON lane store memory");slot++;}
            if(g.read(at+slot*size,1)!=uint8_t((at+slot*size-0x3000)*91+5)&&at+slot*size<0x3100)throw Fault("NEON lane store ran past its elements");
        };
        step("VST1.16 lane",0x304e,0x3102);stored(0x3100,2,{2},3);
        step("VST2.8 lane",0x304e,0x3102);stored(0x3102,1,{16,17},5);
        step("VST3.8 lane",0x304e,0x3119);stored(0x3102,1,{4,5,6},7);
        c.r[2]=0x3080;step("VST4.32 lane",0x304e,0x3080);stored(0x3080,4,{18,20,22,24},0);
        faulted=false;try{reachable_code(g,c,1);}catch(const Fault&){faulted=true;}
        if(!faulted||c.r[15]!=(arm?0x1b10u:0x1acdu)&&c.r[15]!=(arm?0x1b14u:0x1ad1u))throw Fault("an undefined NEON element transfer executed");
    }
    // NEON fixed point, 256-bit aligned structures, and the scalar VFP and signed or double loads of ARM code.
    for(const bool arm:{false,true}){
        Machine g;g.map(0x1000,4096,6);g.map(0x3000,4096,6);for(unsigned k=0;k<256;k++)g.write(0x3000+k,uint8_t(k*91+5),1);
        Cpu c;c.r[15]=arm?0x1b28u:0x1b15u;c.r[0]=0x3020;c.fpscr=0x00400000;
        const auto expect=[&](const char* name,std::initializer_list<std::pair<unsigned,uint32_t>> values){
            reachable_code(g,c,1);
            for(const auto& [s,value]:values)if(c.v[s]!=value)throw Fault(std::string(arm?"ARM ":"Thumb ")+name);
        };
        // 1.75 and -1.75 truncate to 3 and -3 halves; what does not fit saturates and NaN is zero.
        c.v[0]=0x3fe00000;c.v[1]=0xbfe00000;c.v[2]=0x7f000000;c.v[3]=0x7fc00000;
        expect("VCVT.S32.F32 Q #1",{{0,3},{1,0xfffffffdu},{2,0x7fffffff},{3,0}});
        if((c.fpscr&0x11)!=0x11)throw Fault("NEON fixed-point flags");
        c.v[6]=0x3f000000;c.v[7]=0xbf800000;expect("VCVT.U32.F32 D #32",{{4,0x80000000u},{5,0}});
        c.v[12]=24;c.v[13]=0xffffffff;c.v[14]=0;c.v[15]=0x7fffffff;
        expect("VCVT.F32.S32 Q #4",{{8,0x3fc00000},{9,0xbd800000u},{10,0},{11,0x4d000000}});
        c.r[0]=0x3010;bool faulted=false;Cpu misaligned=c;try{reachable_code(g,misaligned,1);}catch(const Fault&){faulted=true;}
        if(!faulted)throw Fault("VLD4 ignored its 256-bit alignment");
        c.r[0]=0x3020;expect("VLD4.32 @256",{{32,g.read(0x3020,4)},{33,g.read(0x3030,4)},{36,g.read(0x3024,4)},{44,g.read(0x302c,4)}});
        if(!arm)continue;
        c.v[15]=0x3f800000;c.r[3]=0x40000000;c.v[14]=0x40400000;c.v[17]=0xc0a00000u;
        expect("VCMP zero and VMRS",{});expect("VMRS",{});expect("VMOVGT",{{13,0x40000000}});expect("VMOVLE skipped",{});
        if(c.r[3]!=0x40000000||(c.cpsr>>28)!=2)throw Fault("ARM VFP comparison flags");
        expect("VMOV.F32",{{12,0x40400000}});expect("VMUL.F32",{{14,0x40c00000}});
        c.v[18]=0;c.v[19]=0x3ff00000;c.v[20]=0;c.v[21]=0x40000000;expect("VADD.F64",{{16,0},{17,0x40080000}});
        c.v[17]=0xc0a00000u;expect("VNEG.F32",{{16,0x40a00000}});
        c.r[0]=0x3000;c.r[1]=0x10;c.r[2]=0x3100;for(auto at:{0x3010u,0x302eu,0x3002u})g.write(at,0x8001,2);
        for(unsigned k=0;k<4;k++)expect("ARM signed load",{});
        if(c.r[4]!=0xffff8001u||c.r[5]!=0xffff8001u||c.r[6]!=0xffff8001u||c.r[7]!=1||c.r[0]!=0x3001)throw Fault("ARM LDRSH or LDRSB");
        c.r[4]=0x11223344;c.r[5]=0x55667788;c.r[1]=0xfffffff8u;expect("STRD",{});
        if(c.r[2]!=0x3108||g.read(0x3108,4)!=0x11223344||g.read(0x310c,4)!=0x55667788)throw Fault("ARM STRD");
        expect("LDRD",{});if(c.r[8]!=0x11223344||c.r[9]!=0x55667788||c.r[2]!=0x3100)throw Fault("ARM LDRD");
    }
    // Saturating narrowing shifts against a wide-integer model; QC is set only when a lane saturates.
    for(const bool arm:{false,true}){
        Machine g;g.map(0x1000,4096,6);Cpu c;c.r[15]=arm?0x1b88u:0x1b75u;c.fpscr=0;
        const std::array<uint32_t,20> input{0x0000fffd,0xffff0001u,0x00010000,0x7fffffff, 0x7f80ff80u,0x00800001,0x7fff8000,0x0100007f, 0,0,0,0,
            0x9abcdef0u,0x12345678,0,0x80000000u, 0x00fe00ff,0xff00fefeu,0x7fff8000,0x0003fffdu};
        std::copy(input.begin(),input.end(),c.v.begin());auto expected=c.v;
        const auto lane=[&](unsigned s,unsigned bytes,unsigned k){uint64_t x=0;std::memcpy(&x,reinterpret_cast<const uint8_t*>(expected.data()+s)+bytes*k,bytes);return x;};
        const auto step=[&](const char* name,unsigned d,unsigned q,unsigned bytes,bool from_signed,bool to_signed,bool round,unsigned shift,bool saturates){
            uint8_t out[8];const unsigned half=bytes/2;bool saturated=false;
            for(unsigned k=0;k<16/bytes;k++){
                // The 64-bit lanes of this contract are unsigned and lose their low half first.
                int64_t x=int64_t(bytes==8?lane(q,8,k)>>32:lane(q,bytes,k));const unsigned rest=bytes==8?shift-32:shift;
                if(from_signed&&(x>>(8*bytes-1)))x-=int64_t(1)<<(8*bytes);
                x=(x+(round?int64_t(1)<<(rest-1):0))>>rest;
                const int64_t high=(int64_t(1)<<(8*half-(to_signed?1:0)))-1,low=to_signed?-high-1:0;
                if(x>high){x=high;saturated=true;}if(x<low){x=low;saturated=true;}
                const uint64_t bits=uint64_t(x);std::memcpy(out+k*half,&bits,half);
            }
            std::memcpy(expected.data()+d,out,8);c.fpscr=0;reachable_code(g,c,1);
            if(c.v!=expected||saturated!=saturates||c.fpscr!=(saturated?0x08000000u:0u))throw Fault(std::string(arm?"ARM ":"Thumb ")+name);
        };
        step("VQRSHRN.S32 #1",0,0,4,true,true,true,1,true);
        step("VQRSHRUN.S16 #8",8,4,2,true,false,true,8,true);
        step("VQSHRN.U64 #32",10,12,8,false,false,false,32,false);
        step("VQSHRN.S16 #1",12,16,2,true,true,false,1,true);
    }
    // SSAT and USAT set only CPSR.Q; VCVTB/VCVTT.F32.F16 widen exactly.
    for(const bool arm:{false,true}){
        Machine g;g.map(0x1000,4096,6);Cpu c;const auto step=[&](unsigned r,uint32_t value,bool q){
            c.cpsr&=~0x08000000u;const auto flags=c.cpsr;reachable_code(g,c,1);
            if(c.r[r]!=value||c.cpsr!=(flags|(q?0x08000000u:0u)))throw Fault(arm?"ARM saturation":"Thumb saturation");};
        for(const auto& [r3,r5]:{std::pair{0x3ffu,0x7fu},{0x400u,0x80u},{0xffffffffu,0x80000001u},{5u,0xffffff80u}}){
            c.r[15]=arm?0x1d20u:0x1d05u;c.r[3]=r3;c.r[5]=r5;const int32_t s=int32_t(r5);
            step(3,r3==0x400?0x3ffu:r3==0xffffffffu?0u:r3,r3==0x400||r3==0xffffffffu);
            const int32_t shifted=s>>3,narrow=std::clamp(shifted,-16,15);
            step(4,uint32_t(narrow),narrow!=shifted);step(6,r5<<4,false);step(2,0,s<0);
            c.v[20]=0x7c0103ffu;reachable_code(g,c,2);
            if(c.v[0]!=0x387fc000u||c.v[3]!=0x7fc02000u||!(c.fpscr&1))throw Fault("VCVTB or VCVTT.F32.F16");
            if(arm)step(1,0,s<0);
        }
        c.r[15]=arm?0x1d30u:0x1d15u;c.v[20]=0xfc00bc00u;c.fpscr=0;reachable_code(g,c,2);
        if(c.v[0]!=0xbf800000u||c.v[3]!=0xff800000u||c.fpscr)throw Fault("VCVTB or VCVTT.F32.F16 normal and infinity");
    }
    // The other integer lane families, one instruction at a time on random and extreme lanes, against scalar models.
    for(const bool arm:{false,true}){
        Machine g;g.map(0x1000,4096,6);Cpu c;uint32_t seed=0x9e3779b9;
        const auto random=[&]{seed^=seed<<13;seed^=seed>>17;seed^=seed<<5;return seed;};
        for(unsigned round=0;round<64;round++){
            c.r[15]=arm?0x1c50u:0x1b9du;c.r[7]=random();c.fpscr=0;
            for(auto& x:c.v){x=random();if(random()&1)x=(x&0xffff0000u)|std::array{0u,0xffffu,0x8000u,0x7fffu}[x&3];if(random()&1)x=(x&0xffffu)|std::array{0u,0xffff0000u,0x80000000u,0x7fff0000u}[(x>>16)&3];}
            auto before=c.v;bool saturated=false;
            const auto U=[&](unsigned d,unsigned bits,unsigned k){uint64_t x=0;std::memcpy(&x,reinterpret_cast<const uint8_t*>(before.data()+2*d)+k*bits/8,bits/8);return x;};
            const auto I=[&](unsigned d,unsigned bits,unsigned k){return int64_t(U(d,bits,k)<<(64-bits))>>(64-bits);};
            const auto S=[&](int64_t x,unsigned bits){const int64_t high=int64_t((uint64_t(1)<<(bits-1))-1);const int64_t y=std::clamp(x,-high-1,high);saturated|=x!=y;return y;};
            const auto N=[&](int64_t x,unsigned bits){const int64_t y=std::clamp(x,int64_t(0),int64_t((uint64_t(1)<<bits)-1));saturated|=x!=y;return y;};
            // Runs one instruction whose results are `total` bits of `bits`-wide lanes from Dd.
            const auto step=[&](const char* name,unsigned d,unsigned bits,unsigned total,auto lane){
                before=c.v;saturated=false;auto expected=c.v;
                for(unsigned k=0;k<total/bits;k++){const uint64_t x=uint64_t(lane(k));std::memcpy(reinterpret_cast<uint8_t*>(expected.data()+2*d)+k*bits/8,&x,bits/8);}
                c.fpscr=0;reachable_code(g,c,1);
                if(c.v!=expected||c.fpscr!=(saturated?0x08000000u:0u))throw Fault(std::string(arm?"ARM ":"Thumb ")+name);
            };
            using K=unsigned;constexpr int64_t least=std::numeric_limits<int64_t>::min();
            step("VQADD.S16",16,16,64,[&](K k){return S(I(17,16,k)+I(21,16,k),16);});
            step("VQADD.U64",18,64,128,[&](K k){const auto x=U(20,64,k),y=U(22,64,k);if(x>~y){saturated=true;return ~uint64_t(0);}return x+y;});
            step("VQADD.S64",18,64,64,[&](K k){const auto x=I(20,64,k),y=I(22,64,k);if(y>0&&x>~least-y){saturated=true;return ~least;}if(y<0&&x<least-y){saturated=true;return least;}return x+y;});
            step("VQSUB.U8",24,8,128,[&](K k){return N(int64_t(U(26,8,k))-int64_t(U(28,8,k)),8);});
            step("VQSUB.S32",24,32,64,[&](K k){return S(I(25,32,k)-I(26,32,k),32);});
            step("VQSUB.S64",24,64,64,[&](K k){const auto x=I(25,64,k),y=I(26,64,k);if(y<0&&x>~least+y){saturated=true;return ~least;}if(y>0&&x<least+y){saturated=true;return least;}return x-y;});
            step("VHADD.S8",0,8,64,[&](K k){return int64_t(std::floor(double(I(1,8,k)+I(2,8,k))/2));});
            step("VHSUB.U16",0,16,128,[&](K k){return int64_t(std::floor((double(U(2,16,k))-double(U(4,16,k)))/2));});
            step("VRHADD.U8",16,8,64,[&](K k){return (U(16,8,k)+U(17,8,k)+1)/2;});
            step("VRHADD.U16",14,16,64,[&](K k){return (U(14,16,k)+U(31,16,k)+1)/2;});
            step("VABD.S16",3,16,64,[&](K k){return std::abs(I(4,16,k)-I(5,16,k));});
            step("VABA.U32",6,32,128,[&](K k){return int64_t(U(6,32,k))+std::abs(int64_t(U(8,32,k))-int64_t(U(10,32,k)));});
            step("VMUL.P8",0,8,64,[&](K k){uint64_t x=0;for(unsigned b=0;b<8;b++)if(U(4,8,k)>>b&1)x^=U(0,8,k)<<b;return x;});
            step("VQRDMULH.S16",18,16,64,[&](K k){return S((2*I(18,16,k)*I(20,16,k)+0x8000)>>16,16);});
            step("VQDMULH.S32",4,32,128,[&](K k){return S((I(6,32,k)*I(8,32,k))>>31,32);});
            step("VQRDMULH.S16 scalar",3,16,64,[&](K k){return S((2*I(16,16,k)*I(0,16,2)+0x8000)>>16,16);});
            step("VQDMULH.S32 scalar",16,32,128,[&](K k){return S((I(18,32,k)*I(3,32,1))>>31,32);});
            step("VADDHN.I32",26,16,64,[&](K k){return uint32_t(U(26,32,k)+U(22,32,k))>>16;});
            step("VRSUBHN.I16",1,8,64,[&](K k){return uint16_t(U(2,16,k)-U(4,16,k)+128)>>8;});
            step("VMLAL.S16",12,32,128,[&](K k){return I(12,32,k)+I(17,16,k)*I(16,16,k);});
            step("VMLAL.U8",30,16,128,[&](K k){return U(30,16,k)+U(20,8,k)*U(25,8,k);});
            step("VMLSL.S32",10,64,128,[&](K k){return U(10,64,k)-uint64_t(I(10,32,k)*I(3,32,k));});
            step("VMULL.U16",26,32,128,[&](K k){return U(30,16,k)*U(16,16,k);});
            step("VABAL.U8",0,16,128,[&](K k){return int64_t(U(0,16,k))+std::abs(int64_t(U(1,8,k))-int64_t(U(2,8,k)));});
            step("VABDL.S16",2,32,128,[&](K k){return std::abs(I(2,16,k)-I(7,16,k));});
            step("VRSHR.U16 #2",18,16,64,[&](K k){return (U(18,16,k)+2)/4;});
            step("VRSHR.S64 #64",18,64,64,[&](K){return 0;});
            step("VRSRA.S8 #8",4,8,128,[&](K k){return I(4,8,k)+((I(6,8,k)+128)>>8);});
            step("VSRA.S32 #3",5,32,64,[&](K k){return I(5,32,k)+(I(6,32,k)>>3);});
            step("VSRA.U64 #64",5,64,64,[&](K k){return U(5,64,k);});
            step("VSRI.32 #17",28,32,64,[&](K k){return U(7,32,k)>>17|(U(28,32,k)&0xffff8000u);});
            step("VSRI.16 #16",8,16,128,[&](K k){return U(8,16,k);});
            step("VSLI.16 #5",9,16,64,[&](K k){return U(8,16,k)<<5|(U(9,16,k)&31);});
            step("VSLI.8 #0",9,8,64,[&](K k){return U(8,8,k);});
            step("VCNT.8",18,8,64,[&](K k){unsigned n=0;for(unsigned b=0;b<8;b++)n+=U(16,8,k)>>b&1;return n;});
            step("VCLZ.I16",18,16,128,[&](K k){unsigned n=0;while(n<16&&!(U(16,16,k)>>(15-n)&1))n++;return n;});
            step("VMVN",23,64,64,[&](K k){return ~U(22,64,k);});
            step("VMOV.16 from core",8,16,64,[&](K k){return k==1?uint64_t(c.r[7]&0xffff):U(8,16,k);});
            step("VMOV.8 from core",8,8,64,[&](K k){return k==5?uint64_t(c.r[7]&0xff):U(8,8,k);});
            const auto keep=[&](K k){return U(8,64,k);};
            step("VMOV.S16 to core",8,64,64,keep);step("VMOV.U8 to core",8,64,64,keep);step("VMOV.S8 to core",8,64,64,keep);
            if(c.r[3]!=uint32_t(I(8,16,3))||c.r[4]!=U(8,8,6)||c.r[5]!=uint32_t(I(8,8,1)))throw Fault("NEON lane to core register");
            const std::array<float,8> pairs{1.5f,-2.f,-0.5f,-3.f,8.f,4.f,-7.f,0.25f};std::memcpy(c.v.data(),pairs.data(),32);
            step("VPMAX.F32",15,32,64,[&](K k){return std::bit_cast<uint32_t>(k?1.5f:-0.5f);});
            step("VPMIN.F32",2,32,64,[&](K k){return std::bit_cast<uint32_t>(k?-7.f:4.f);});
            c.r[15]=arm?0x1d9cu:0x1d41u;for(auto& x:c.v)x^=random();before=c.v;
            step("VSHLL.U8 #4",2,16,128,[&](K k){return U(0,8,k)<<4;});
            step("VSHLL.S8 #7",4,16,128,[&](K k){return I(5,8,k)*128;});
            step("VSHLL.S16 #15",16,32,128,[&](K k){return I(16,16,k)*0x8000;});
            step("VSHLL.S32 #31",18,64,128,[&](K k){return I(3,32,k)*0x80000000ll;});
            step("VMOVL.S8",20,16,128,[&](K k){return I(4,8,k);});
            step("VMOVL.U32",22,64,128,[&](K k){return U(23,32,k);});
            step("VSHLL.I8 #8",24,16,128,[&](K k){return U(2,8,k)<<8;});
            step("VSHLL.I16 #16",2,32,128,[&](K k){return U(3,16,k)<<16;});
            step("VSHLL.I32 #32",4,64,128,[&](K k){return U(0,32,k)<<32;});
            step("VPADDL.S16",0,32,64,[&](K k){return I(0,16,2*k)+I(0,16,2*k+1);});
            step("VPADDL.S8",16,16,128,[&](K k){return I(18,8,2*k)+I(18,8,2*k+1);});
            step("VPADDL.U32",18,64,128,[&](K k){return U(16,32,2*k)+U(16,32,2*k+1);});
            step("VPADAL.S32",5,64,64,[&](K k){return U(5,64,k)+uint64_t(I(6,32,2*k)+I(6,32,2*k+1));});
            step("VPADAL.U8",20,16,128,[&](K k){return U(20,16,k)+U(22,8,2*k)+U(22,8,2*k+1);});
            step("VMLS.I16 scalar",24,16,128,[&](K k){return U(24,16,k)-U(22,16,k)*U(4,16,0);});
            step("VMLA.I16 scalar",7,16,64,[&](K k){return U(7,16,k)+U(6,16,k)*U(7,16,3);});
            step("VMUL.I32 scalar",26,32,128,[&](K k){return U(24,32,k)*U(14,32,1);});
            step("VMLA.I32 scalar",30,32,64,[&](K k){return U(30,32,k)+U(31,32,k)*U(15,32,0);});
            step("VMLAL.S16 scalar",8,32,128,[&](K k){return I(8,32,k)+I(9,16,k)*I(3,16,2);});
            step("VMLSL.U32 scalar",10,64,128,[&](K k){return U(10,64,k)-U(10,32,k)*U(11,32,1);});
            step("VMULL.U16 scalar",12,32,128,[&](K k){return U(1,16,k)*U(1,16,1);});
            step("VMULL.S32 scalar",14,64,128,[&](K k){return I(15,32,k)*I(14,32,0);});
        }
    }
    Cpu short_pair;short_pair.r[15]=0x12ed;short_pair.r[0]=0x3fe1;stopped=false;
    try{reachable_code(reached,short_pair,1);}catch(const Fault&){stopped=true;}
    if(!stopped||short_pair.r[0]!=0x3fe1)throw Fault("VLD2 must check the last byte before writeback");
    Machine split;split.map(0x3000,4096,6);Cpu partitioned;
    partitioned.r[15]=0x1001;partitioned.r[14]=0x5001;partitioned.r[5]=0x12345678;
    split_code(split,partitioned,2);
    if(partitioned.r[1]!=11||partitioned.r[15]!=0x5001||partitioned.r[5]!=0x12345678)throw Fault("split native module changed execution state");
    partitioned.r[15]=0x41001;split_code(split,partitioned,1);
    if(partitioned.r[0]!=42)throw Fault("split native module lost its final translation unit");
    // A byte, a halfword and a word at one address are the same memory, whichever registers hold the address.
    Machine shared;shared.map(0x3000,4096,6);shared.write(0x3000,0x11223344,4);
    for(const bool warm:{false,true}){
        shared.write(0x3000,0x11223344,4);
        Cpu cpu;cpu.r[15]=0x1011;cpu.r[14]=0x1001;cpu.r[5]=cpu.r[6]=0x3000;cpu.r[1]=0x55667788;cpu.r[3]=0x99;
        split_code(shared,cpu,64);
        if(cpu.r[0]!=0x44||cpu.r[2]!=0x88||cpu.r[4]!=0x55667788||cpu.r[7]!=0x55667799||cpu.r[3]!=0x00447799)
            throw Fault(warm?"accesses of different sizes were reordered in a run":"accesses of different sizes were reordered");
    }
    // While a dispatch lends the stub pages, blocks continue in each other, up to the budget and never past a stub.
    const auto onward=[](Machine& g,unsigned budget){
        g.map(0x3000,4096,6);g.lend_stubs();
        Cpu cpu;cpu.r[15]=0x1001;cpu.r[14]=0x41001;split_code(g,cpu,budget);return cpu;
    };
    Machine linked;const auto far_end=onward(linked,3);
    if(far_end.r[1]!=11||far_end.r[0]!=42||far_end.instructions!=3)throw Fault("native blocks did not continue in each other");
    Machine brief;const auto cut=onward(brief,2);
    if(cut.r[1]!=11||cut.r[0]||cut.r[15]!=0x41001||cut.instructions!=2)throw Fault("a native block continued past its budget");
    Machine stubbed;stubbed.imports.emplace(0x41000,Import{0x41000,1,2,"unprepared contract service"});stopped=false;
    try{onward(stubbed,3);}catch(const Fault&){stopped=true;}
    if(!stopped)throw Fault("a native block continued past an import stub");
    // A module that knows its stubs comes back at them, whether its blocks were entered by the dispatcher or by each other.
    for(const bool imported:{true,false}){
        Machine known;known.map(0x3000,4096,6);Cpu cpu;cpu.r[15]=0x1001;cpu.r[14]=0x41001;std::string why;
        if(imported)known.imports.emplace(0x41000,Import{0x41000,1,2,"unprepared contract service",true});
        known.lend_stubs();if(!known.open(0x41000))throw Fault("a known stub closed its page");
        try{stub_code(known,cpu,3);}catch(const Fault& e){why=e.what();}
        if(why.empty()||(why.find("translated stub")!=std::string::npos)==imported||cpu.r[1]!=11||cpu.r[0])throw Fault("a known stub was not offered to the services");
    }
    std::cout<<"Generated native ARM/Thumb/NEON contracts passed\n";
}catch(const std::exception&e){std::cerr<<e.what()<<"\n";return 1;}}
