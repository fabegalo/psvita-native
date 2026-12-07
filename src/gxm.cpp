#include <psvn/runtime.hpp>
#include <algorithm>
#include <cstring>

namespace psvn {
bool Gxm::mapped(uint32_t address,uint32_t size,uint32_t attributes) const {
    return std::any_of(mappings.begin(),mappings.end(),[&](auto& item){auto [base,mapping]=item;
        return address>=base&&uint64_t(address)+size<=uint64_t(base)+mapping.size&&(mapping.attributes&attributes)==attributes;});
}
uint32_t Gxm::service(Machine& m,Cpu& c,const Import& im) {
    const auto& name=im.name;
    auto stop=[&](const char* reason)->void{m.fault(c.r[15],im.nid,reason);};
    auto argument=[&](unsigned i){return i<4?c.r[i]:m.read(c.r[13]+(i-4)*4,4);};
    if(name=="sceGxmInitialize") {
        if(initialized)return 0x805b0001;
        if(!c.r[0])return 0x805b0004;
        m.ptr(c.r[0],20);
        std::array<uint32_t,5> params;for(unsigned i=0;i<5;i++)params[i]=m.read(c.r[0]+i*4,4);
        if((params[0]!=0&&params[0]!=0x10000&&params[0]!=0x20000)||params[4]%0x40000||uint64_t(params[1])*params[3]>512)return 0x805b0003;
        if(params[0])stop("GXM display thread core affinity is not implemented");
        if(params[4]<0x40000||params[4]>128*1024*1024)stop("GXM parameter buffer size outside supported CDRAM budget");
        if(params[2]&&!std::any_of(m.modules.begin(),m.modules.end(),[&](auto& module){auto pc=params[2]&~1u;
            return module.execute&&pc>=module.code_base&&uint64_t(pc)<uint64_t(module.code_base)+module.code_size;}))stop("GXM display callback outside prepared module");
        parameter_buffer=m.allocate_cdram(params[4],0);parameters=params;initialized=true;return 0;
    }
    if(name=="sceGxmTerminate") {
        if(!initialized)return 0x805b0000;
        mappings.clear();
        m.memory.erase(std::remove_if(m.memory.begin(),m.memory.end(),[&](auto& region){return region.base==parameter_buffer;}),m.memory.end());
        parameter_buffer=0;parameters={};initialized=false;return 0;
    }
    if(name=="sceGxmMapMemory") {
        if(!initialized)return 0x805b0000;
        auto address=c.r[0],size=c.r[1],attributes=c.r[2];
        if(!address)return 0x805b0004;
        if(!size||!attributes||(attributes&~3u))stop("unsupported GXM mapping size/attributes");
        if((address|size)&4095)stop("GXM memory mapping must cover whole pages");
        m.ptr(address,size);if(attributes&2)m.ptr(address,size,true);
        if(std::any_of(mappings.begin(),mappings.end(),[&](auto& item){return uint64_t(address)<uint64_t(item.first)+item.second.size&&uint64_t(item.first)<uint64_t(address)+size;}))stop("overlapping GXM memory mapping");
        mappings.emplace(address,Mapping{size,attributes});return 0;
    }
    if(name=="sceGxmUnmapMemory") {
        if(!initialized)return 0x805b0000;
        if(!c.r[0])return 0x805b0004;
        if(!mappings.erase(c.r[0]))stop("GXM unmap has no matching mapping");
        return 0;
    }
    if(name=="sceGxmTransferFinish") {
        if(!initialized)return 0x805b0018;
        // shortcut: transfers complete synchronously in the software reference; add queued work before asynchronous devices.
        m.memory_barrier();finishes++;return 0;
    }
    if(name!="sceGxmTransferFill"&&name!="sceGxmTransferCopy")stop(("unimplemented GXM operation: "+name).c_str());
    if(!initialized)return 0x805b0018;
    bool copy=name=="sceGxmTransferCopy";
    m.ptr(c.r[13],copy?64:28);
    std::array<uint32_t,20> args{};for(unsigned i=0;i<(copy?20u:11u);i++)args[i]=argument(i);
    auto width=args[copy?0:5],height=args[copy?1:6];
    auto dest_format=args[copy?11:1],dest=args[copy?13:2],dx=args[copy?14:3],dy=args[copy?15:4];
    int64_t dest_stride=int32_t(args[copy?16:7]);
    if(args[copy?17:8]||args[copy?18:9]||args[copy?19:10])stop("GXM transfer sync objects/flags/notifications are not implemented");
    if(dest_format!=0x60000&&dest_format!=0x110000)stop("GXM transfer format requires unimplemented pixel conversion");
    // Original 3.74 format table permits RAW32 copies, not fills.
    if(!copy&&dest_format==0x110000)return 0x805b0009;
    if(copy&&(args[4]||args[6]||args[12]||args[5]!=dest_format))stop("GXM transfer colorkey/layout/format conversion is not implemented");
    if(!dest||(copy&&!args[7]))return 0x805b0004;
    if(dest%4||(copy&&args[7]%4))return 0x805b0005;
    if(!width||!height||width>1024||height>1024||uint64_t(dx)+width>=8192||uint64_t(dy)+height>=8192||
       dest_stride< -32768||dest_stride>32767||dest_stride%4)return 0x805b0003;
    int64_t src_stride=copy?int32_t(args[10]):0;
    if(copy&&(uint64_t(args[8])+width>=8192||uint64_t(args[9])+height>=8192||src_stride< -32768||src_stride>32767||src_stride%4))return 0x805b0003;
    auto row_address=[&](uint32_t base,uint32_t x,uint32_t y,int64_t stride,unsigned row){
        int64_t address=int64_t(base)+(int64_t(y)+row)*stride+int64_t(x)*4;
        if(address<0||uint64_t(address)+uint64_t(width)*4>0x100000000ull)stop("GXM transfer address overflow");
        return uint32_t(address);
    };
    std::vector<uint32_t> destinations,sources;
    uint64_t src_begin=0x100000000ull,src_end=0,dest_begin=0x100000000ull,dest_end=0;
    for(unsigned row=0;row<height;row++) {
        auto address=row_address(dest,dx,dy,dest_stride,row);
        if(!mapped(address,width*4,2))stop("GXM transfer destination is not GPU-writable mapped memory");
        if(!std::any_of(m.memory.begin(),m.memory.end(),[&](auto& r){return r.flags&2&&address>=r.base&&uint64_t(address)+width*4<=uint64_t(r.base)+r.size;}))stop("GXM destination CPU mapping is no longer writable");
        destinations.push_back(address);
        dest_begin=std::min(dest_begin,uint64_t(address));dest_end=std::max(dest_end,uint64_t(address)+width*4);
        if(copy) {
            address=row_address(args[7],args[8],args[9],src_stride,row);
            if(!mapped(address,width*4,1))stop("GXM transfer source is not GPU-readable mapped memory");
            m.ptr(address,width*4);sources.push_back(address);
            src_begin=std::min(src_begin,uint64_t(address));src_end=std::max(src_end,uint64_t(address)+width*4);
        }
    }
    if(copy&&src_begin<dest_end&&dest_begin<src_end)stop("overlapping GXM transfer requires verified hardware ordering");
    for(unsigned row=0;row<height;row++) {
        auto output=m.ptr(destinations[row],width*4,true);
        if(copy)std::memcpy(output,m.ptr(sources[row],width*4),width*4);
        else for(unsigned x=0;x<width;x++)for(unsigned b=0;b<4;b++)output[x*4+b]=uint8_t(args[0]>>(8*b));
    }
    m.memory_barrier();pixels+=uint64_t(width)*height;if(copy)copies++;else fills++;
    return 0;
}
}
