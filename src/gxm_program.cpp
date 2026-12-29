#include <psvn/runtime.hpp>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string_view>

namespace psvn {
uint32_t gxm_program_service(Machine& m,Cpu& c,const Import& im) {
    const std::string_view name=im.name;
    const uint32_t p=c.r[0],arg=c.r[1];
    auto fail=[&](const char* reason){m.fault(c.r[15],im.nid,reason);};
    if(name=="sceGxmProgramCheck") {
        if(!p)return 0x805b0004;
        if(p%4)return 0x805b0005;
        m.ptr(p,6);
        return m.read(p,4)==0x00505847 && m.read(p+4,1)==1 &&
               (m.read(p+5,1)==4||m.read(p+5,1)==5)?0:0x805b0003;
    }
    if(name=="sceGxmSetUniformDataF") {
        m.ptr(arg,16);
        const uint32_t format=m.read(arg+4,4),elements=m.read(arg+8,4),index=m.read(arg+12,4);
        const uint32_t offset=c.r[2],count=c.r[3],source=m.read(c.r[13],4);
        if(!p||!source)return 0x805b0004;
        const unsigned components=(format>>8)&15u;
        if((format&15)!=1||uint64_t(offset)+count>uint64_t(elements)*components)return 0x805b0003;
        const uint32_t type=(format>>4)&15u;
        // libgxm 3.74 0x8101c560: F16 converts each value with VCVTB.F16.F32 under the
        // caller's FPSCR. One component keeps a 32-bit slot per value (low half,
        // 0x8101c580); two use the first word of each two-word element (0x8101cb8c); three
        // skip every fourth half (0x8101d7fc); four pack halves tightly (0x8101d9cc).
        if(type==1&&components>=1&&components<=4){
            if(!count)return 0;
            auto half=[&](uint64_t k){return p+4*uint64_t(index)+2*(components==1?2*k:components==2?k+(k&~1ull):components==3?k+k/3:k);};
            const uint64_t first=half(offset),end=half(uint64_t(offset)+count-1)+2;
            if(end>0x100000000ull||uint64_t(source)+4ull*count>0x100000000ull)fail("GXM uniform address overflow");
            if(uint64_t(source)<end&&first<uint64_t(source)+4ull*count)fail("overlapping GXM uniform source and destination");
            m.ptr(source,4*count);m.ptr(uint32_t(first),uint32_t(end-first),true);
            for(uint32_t i=0;i<count;i++)m.write(uint32_t(half(uint64_t(offset)+i)),c.fp_to_half(m.read(source+4*i,4)),2);
            return 0;
        }
        // libgxm 3.74 0x8101d694: F32 vec3 elements occupy four words, so flat value k
        // goes to word k + k/3 and the padding word is never written. Values are read
        // and stored one at a time in order, which also fixes overlapping copies.
        if(type==0&&components==3){
            if(!count)return 0;
            const uint64_t first=offset+offset/3,last=uint64_t(offset)+count-1,end=p+4*(uint64_t(index)+last+last/3+1);
            if(end>0x100000000ull||uint64_t(source)+4ull*count>0x100000000ull)fail("GXM uniform address overflow");
            m.ptr(source,4*count);m.ptr(uint32_t(p+4*(index+first)),uint32_t(end-(p+4*(index+first))),true);
            for(uint32_t i=0;i<count;i++){
                const uint64_t k=uint64_t(offset)+i;
                m.write(uint32_t(p+4*(index+k+k/3)),m.read(source+4*i,4),4);
            }
            return 0;
        }
        if(type!=0||components<1||components>4||components==3){
            char reason[112];
            std::snprintf(reason,sizeof reason,"unsupported GXM uniform scalar type or vector packing (type %u, %u components, offset %u, count %u)",
                (format>>4)&15u,components,offset,count);
            fail(reason);
        }
        if(!count)return 0;
        const uint64_t dest=p+4*(uint64_t(index)+offset),bytes=uint64_t(count)*4;
        if(dest+bytes>0x100000000ull||uint64_t(source)+bytes>0x100000000ull||bytes>UINT32_MAX)
            fail("GXM uniform address overflow");
        if(source!=dest&&uint64_t(source)<dest+bytes&&dest<uint64_t(source)+bytes)
            fail("overlapping GXM uniform source and destination");
        auto input=m.ptr(source,uint32_t(bytes));
        auto output=m.ptr(uint32_t(dest),uint32_t(bytes),true);
        if(source!=dest)std::memcpy(output,input,size_t(bytes));
        return 0;
    }
    if(name.starts_with("sceGxmProgramParameterGet")) {
        m.ptr(p,16);
        const uint32_t shape=m.read(p+4,4);
        const auto field=name.substr(std::string_view("sceGxmProgramParameterGet").size());
        if(field=="Category")return shape&15u;
        if(field=="Type")return (shape>>4)&15u;
        if(field=="ComponentCount")return (shape>>8)&15u;
        if(field=="ArraySize")return m.read(p+8,4);
        if(field=="ResourceIndex")return m.read(p+12,4);
        if(field=="Semantic")return (shape&15u)?0:(shape>>16)&255u;
        if(field=="SemanticIndex")return (shape>>24)&15u;
        if(field=="ContainerIndex")return (shape>>12)&15u;
        // libgxm 3.74 0x81013784: the name lies relative to the parameter; an unnamed one is null.
        if(field=="Name"){const uint32_t name_at=m.read(p,4);return name_at?p+name_at:0;}
        // 0x8101375c (program, parameter): the place in the program's table, not validated.
        if(field=="Index"){
            const uint32_t table=m.read(p+40,4);
            return uint32_t(int32_t(arg-(table?p+40+table:0))>>4);
        }
    }
    if(name=="sceGxmProgramGetSize"){m.ptr(p,12);return m.read(p+8,4);}
    if(name=="sceGxmProgramGetType"){m.ptr(p,24);return m.read(p+20,4)&1u;}
    // libgxm 3.74 0x8101324c-0x81013284: single bits of header word +20, no validation.
    for(auto [query,bit]:{std::pair{"sceGxmProgramIsDiscardUsed",3u},{"sceGxmProgramIsDepthReplaceUsed",4u},
        {"sceGxmProgramIsSpriteCoordUsed",5u},{"sceGxmProgramIsNativeColorUsed",6u},{"sceGxmProgramIsFragColorUsed",7u}})
        if(name==query){m.ptr(p,24);return (m.read(p+20,4)>>bit)&1u;}
    if(name=="sceGxmProgramGetDefaultUniformBufferSize"){m.ptr(p,104);return m.read(p+100,4)*4u;}
    if(name=="sceGxmProgramGetParameterCount"){m.ptr(p,40);return m.read(p+36,4);}
    if(name!="sceGxmProgramGetParameter"&&name!="sceGxmProgramFindParameterByName"&&
       name!="sceGxmProgramFindParameterBySemantic")
        fail(("unimplemented GXM program operation: "+im.name).c_str());
    if(!arg&&name!="sceGxmProgramGetParameter")return 0;
    m.ptr(p,0x2c);
    const uint32_t size=m.read(p+8,4),count=m.read(p+0x24,4),relative=m.read(p+0x28,4);
    const uint64_t first=0x28ull+relative;
    if(size<0x2c||size>1024*1024||uint64_t(p)+size>0x100000000ull)
        fail("GXP parameter image outside supported range");
    const auto image=m.ptr(p,size);
    if(!count)return 0;
    if(!relative||first<0x2c||first+16ull*count>size)fail("GXP parameter table outside image");
    if(name=="sceGxmProgramGetParameter")return arg<count?p+uint32_t(first)+arg*16u:0;
    const bool by_name=name=="sceGxmProgramFindParameterByName";
    const auto key=by_name?m.string(arg):std::string{};
    for(uint32_t i=0;i<count;i++) {
        uint32_t offset=uint32_t(first)+16*i,descriptor=p+offset;
        if(by_name) {
            int32_t delta=std::bit_cast<int32_t>(m.read(descriptor,4));
            if(!delta)continue;
            int64_t pos=int64_t(offset)+delta;
            if(pos<0||uint64_t(pos)>=size)fail("GXP parameter name outside image");
            auto end=std::find(image+pos,image+size,0);
            if(end==image+size)fail("unterminated GXP parameter name");
            if(key==std::string_view(reinterpret_cast<const char*>(image+pos),size_t(end-image-pos)))
                return descriptor;
        } else {
            auto shape=m.read(descriptor+4,4);
            if(!(shape&15)&&((shape>>16)&255u)==arg&&((shape>>24)&15u)==c.r[2])return descriptor;
        }
    }
    return 0;
}
}
