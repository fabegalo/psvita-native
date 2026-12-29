#include <psvn/runtime.hpp>
#include "gxm_gpu.hpp"
#include "kernel_objects.hpp"
#include <algorithm>
#include <cstdio>
#include <cstring>

namespace psvn {
bool is_system_program(Machine&,Cpu&,uint32_t);
void check_block_owner(Machine&,Cpu&,int);
uint32_t gxm_program_service(Machine&,Cpu&,const Import&);
uint32_t gxm_patcher_service(Machine&,Cpu&,const Import&);
uint32_t gxm_scene_service(Machine&,Cpu&,const Import&);
void gxm_start_display_queue(Machine&);
namespace {
bool overlaps(Gxm::Range a,Gxm::Range b) {
    return uint64_t(a.base)<uint64_t(b.base)+b.size && uint64_t(b.base)<uint64_t(a.base)+a.size;
}
uint32_t align_up(uint32_t value,uint32_t alignment) {
    return (value+alignment-1)&~(alignment-1);
}
// SceGxm 3.74's driver heap packs each record at the next page if it would
// cross the current page. Each final component occupies whole pages.
uint32_t append_record(uint32_t used,uint32_t bytes) {
    uint32_t next_page=align_up(used,4096);
    return (next_page-used<bytes?next_page:used)+bytes;
}
// Macrotile synchronization (flag 2) replaces the four-by-four macrotile grid with the counts in flag bits 8-11 and
// 12-15; grids up to two by two keep a two-by-two control record (0x81014260..0x810142a8, 0x810145cc).
uint32_t driver_memory_size(uint32_t width,uint32_t height,uint32_t scenes,uint32_t msaa,uint32_t flags) {
    uint32_t tiles_x=(width+31)/32,tiles_y=(height+31)/32;
    uint32_t samples_x=msaa==2?2:1,samples_y=msaa?2:1;
    const uint32_t grid_x=flags&2?(flags>>8)&15:4,grid_y=flags&2?(flags>>12)&15:4,grid=grid_x<=2&&grid_y<=2?2:4;
    uint32_t padded_x=align_up((tiles_x+grid_x-1)/grid_x,4)*grid*samples_x,padded_y=align_up((tiles_y+grid_y-1)/grid_y,4)*grid*samples_y;
    uint32_t side=std::bit_ceil(std::max(padded_x,padded_y));
    uint32_t regions=align_up(side*side*8,64);
    uint32_t headers=0;
    for(unsigned i=0;i<3*scenes;i++)headers=append_record(append_record(headers,608),64);
    uint32_t per_scene=align_up(12*padded_x*padded_y+
        (padded_x==tiles_x*samples_x&&padded_y==tiles_y*samples_y?256:0),64);
    uint32_t tiles=0;
    for(unsigned core=0;core<4;core++){
        tiles=append_record(align_up(tiles,64),regions);
        tiles=append_record(append_record(tiles,128),144);
    }
    uint32_t control=append_record(32,320*scenes+32);
    for(unsigned i=0;i<2*scenes;i++){
        for(unsigned core=0;core<4;core++)tiles=append_record(align_up(tiles,64),per_scene);
        tiles=append_record(tiles,1776);
        control=append_record(control,16*grid*grid);
    }
    return align_up(1600+3280*scenes,4096)+align_up(control,4096)+
        align_up(headers,4096)+4096+8192+align_up(tiles,4096);
}
std::array<uint32_t,4> linear_texture(uint32_t data,uint32_t width,uint32_t height,uint32_t mips,uint32_t stride_bytes,uint32_t format=0x0c000000) {
    uint32_t size=((width-1)<<12)|(height-1)|(format&0x1f000000);
    const uint32_t control=0x80000000u|((format&0x7000)<<16);
    const uint32_t extended=format&0x80000000u;
    if(!stride_bytes)return {0x03e00090|(((mips-1)&15)<<17)|extended,0x60000000|size,data,control};
    uint32_t stride=stride_bytes/4-1;
    return {0x90|((stride<<9)&0xe00)|((stride<<14)&0x07fe0000)|((stride>>12)&6)|extended,0xc0000000|size,data,control};
}
// libgxm 3.74 0x8102200c, 20 bytes per base format (bits 24-28, then bit 31): the halfwords at +8 (flags),
// +10 (first SDK level, 0 for all but one public format) and +12 (data alignment), and the bits per texel at +14.
struct TextureFormat {
    bool valid=true,later=false;
    bool gamma,block,yuv422,yuv420,palette,packed24; // flag bits 0-5
    uint32_t alignment,bits;
};
TextureFormat texture_format(uint32_t format) {
    const uint32_t i=(format>>24)&31;
    if(!(format>>31)){
        constexpr uint32_t gamma=0x000010bd;
        return {i!=0x16,false,bool(gamma>>i&1),false,false,false,false,false,i>=0x1b?8u:4u,i<2?8u:i<0xc?16u:i<0x1b?32u:64u};
    }
    constexpr uint32_t valid=0x07370fff,gamma=0x013005ff;
    const bool block=i<0xc;
    constexpr std::array<uint8_t,32> bits={2,4,2,4,4,4,8,8,4,4,8,8,0,0,0,0,12,12,16,0,4,8,0,0,24,24,32};
    return {bool(valid>>i&1),i==4,bool(gamma>>i&1),block,i==0x12,i==0x10||i==0x11,i==0x14||i==0x15,i==0x18||i==0x19,
        block?(i==6||i==7||i==10||i==11?16u:8u):4u,bits[i]};
}
}
bool Gxm::mapped(uint32_t address,uint32_t size,uint32_t attributes) const {
    const auto holds=[&](const auto& item){const auto& [base,mapping]=item;
        return mapping.kind==MemoryKind::data&&address>=base&&uint64_t(address)+size<=uint64_t(base)+mapping.size&&(mapping.attributes&attributes)==attributes;};
    // Nearly always the mapping that starts last before the address.
    const auto next=mappings.upper_bound(address);
    if((next!=mappings.begin()&&holds(*std::prev(next)))||std::any_of(mappings.begin(),mappings.end(),holds))return true;
    // The GPU sees pages, so mappings that follow each other are one range: PCSG00568 keeps a uniform buffer across two.
    if(!size)return false;
    for(uint64_t at=address,end=at+size;at<end;){
        const auto found=std::find_if(mappings.begin(),mappings.end(),[&](const auto& item){const auto& [base,mapping]=item;
            return mapping.kind==MemoryKind::data&&at>=base&&at<uint64_t(base)+mapping.size&&(mapping.attributes&attributes)==attributes;});
        if(found==mappings.end())return false;
        at=uint64_t(found->first)+found->second.size;
    }
    return true;
}
std::string Gxm::pinned_by(uint32_t address,uint32_t size) const {
    Range block{address,size};
    auto describe=[](const char* user,uint32_t base,uint32_t length){
        char text[96];std::snprintf(text,sizeof text,"%s 0x%08x+0x%x",user,base,length);return std::string(text);};
    if(initialized&&parameter_buffer&&overlaps(block,{parameter_buffer,parameters[4]}))return describe("parameter buffer",parameter_buffer,parameters[4]);
    for(const auto& [base,mapping]:mappings)if(overlaps(block,{base,mapping.size}))
        return describe(mapping.kind==MemoryKind::data?"mapping":mapping.kind==MemoryKind::vertex_usse?"vertex USSE mapping":"fragment USSE mapping",base,mapping.size);
    for(const auto& [base,context]:contexts)if(overlaps(block,context.buffers.front()))return describe("context",context.buffers.front().base,context.buffers.front().size);
    for(const auto& [base,target]:render_targets)if(overlaps(block,{base,target.driver_size}))return describe("render target",base,target.driver_size);
    return {};
}
// The small services a game calls thousands of times per frame. Each has a function of its own, which its stub keeps
// (Machine::service_call), so the call is not looked up by name again.
namespace {
// One field of a word at a context offset; a change marks +0x1c0. No validation; r0 is returned unchanged.
bool replace(Machine& m,Cpu& c,uint32_t at,uint32_t mask,uint32_t input,uint32_t dirty){
    const uint32_t old=m.read(c.r[0]+at,4),value=(old&~mask)|input;
    if(value!=old){m.write(c.r[0]+at,value,4);m.write(c.r[0]+0x1c0,m.read(c.r[0]+0x1c0,4)|dirty,4);}
    return value!=old;
}
// libgxm 3.74 0x8100a5a4-0x8100a810: each front (+0x1c4) or back (+0x1d0)
// setter replaces one field and, on change, marks +0x1c0 bit 1 or 8; depth
// functions also set +4 bit 0x800. Stencil ref ORs r1 unmasked into the
// cleared low byte; point/line width stores (width-1)<<28.
template<bool back,uint32_t mask,bool depth=false>
uint32_t side_field(Machine& m,Cpu& c,const Import&){
    const uint32_t input=mask==0xff?c.r[1]:mask==0xf0000000u?(c.r[1]-1)<<28:c.r[1]&mask;
    if(replace(m,c,back?0x1d0:0x1c4,mask,input,back?8:1)&&depth)m.write(c.r[0]+4,m.read(c.r[0]+4,4)|0x800u,4);
    return c.r[0];
}
template<bool back> uint32_t visibility_index(Machine& m,Cpu& c,const Import&){ // 0x8100ac10/0x8100ac60
    constexpr uint32_t base=back?0x1d0:0x1c4,dirty=back?8:1;
    replace(m,c,base,0x3000,c.r[1]&0x3000,dirty);replace(m,c,base+4,0xfff,c.r[1]&0xfff,2*dirty);return c.r[0];
}
template<bool back> uint32_t depth_bias(Machine& m,Cpu& c,const Import&){ // 0x8100a94c/0x8100a988: five-bit factor and units
    replace(m,c,(back?0x1d0:0x1c4)+4,0x3ff0000,(c.r[1]&31)<<21|(c.r[2]&31)<<16,back?16:2);return c.r[0];
}
template<bool back> uint32_t stencil_func(Machine& m,Cpu& c,const Import&){ // 0x8100a814/0x8100a8b0
    constexpr uint32_t base=back?0x1d0:0x1c4,dirty=back?8:1;
    m.ptr(c.r[13],12);
    const uint32_t word=(c.r[1]&0xe000000)|(c.r[2]&7)<<22|(c.r[3]&7)<<19|(m.read(c.r[13],4)&7)<<16|m.read(c.r[13]+4,1)<<8|m.read(c.r[13]+8,1);
    if(replace(m,c,base+8,~0u,word,4*dirty))m.write(c.r[0]+4,m.read(c.r[0]+4,4)|0x800u,4);
    replace(m,c,base,0x100,word>>16==0xe00?0:0x100,dirty);return c.r[0];
}
// libgxm 3.74 0x8100ab98/0x8100abc0/0x8100aadc/0x8100abe8: the cull bits (3), the viewport-disable
// bit (0x10000), or the W clamp or W buffer bit of +0x214; a change marks +0x1c0 bit 0x1000.
template<uint32_t mask> uint32_t mode_field(Machine& m,Cpu& c,const Import&){replace(m,c,0x214,mask,c.r[1]&mask,0x1000);return c.r[0];}
// libgxm 3.74 0x8101f9e0/0x8100c230: word 0 of a patched program is its GXP.
uint32_t program_of(Machine& m,Cpu& c,const Import&){return m.read(c.r[0],4);}
uint32_t vertex_stream(Machine& m,Cpu& c,const Import& im){
    if(!c.r[0]||!c.r[2])return 0x805b0004;
    if(c.r[1]>=16)return 0x805b0003;
    if(!m.gxm.contexts.contains(c.r[0]))m.fault(c.r[15],im.nid,"GXM vertex stream has no live immediate context");
    m.write(c.r[0]+0x280+c.r[1]*4,c.r[2],4);
    return 0;
}
// SceGxm 3.74 0x8101a210..0x8101a5d4. Only Safe preserves the stride
// when clamping a linear-strided descriptor.
template<unsigned shift,bool safe> uint32_t address_mode(Machine& m,Cpu& c,const Import&){
    const uint32_t texture=c.r[0],mode=c.r[1];
    if(!texture)return 0x805b0004;
    const uint32_t layout=m.read(texture+4,4),type=layout>>29;
    if(type==6||(!safe&&(type==2||type==7))){
        if(mode!=2)return 0x805b0009;
        if(safe)return 0;
    }else if(mode>=4&&mode<=7){
        // Format flags 1..4 in the 3.74 format table exclude extended address modes.
        const unsigned format=((layout>>24)&31)|((m.read(texture,4)>>26)&32);
        if((type!=0&&type!=5)||(format>=32&&format<=43)||(format>=48&&format<=50)||format==52||format==53)
            return 0x805b0009;
    }else if(mode==1&&type!=0)return 0x805b0009;
    m.write(texture,(m.read(texture,4)&~(7u<<shift))|((mode&7)<<shift),4);
    return 0;
}
// SceGxm 3.74 0x8101a0fc..0x8101a20c and 0x8101a84c..0x8101a8e4.
// Linear-strided descriptors use the min/mip and LOD fields for the stride.
template<uint32_t mask,uint32_t shift,uint32_t largest=~0u> uint32_t filter(Machine& m,Cpu& c,const Import&){
    const uint32_t texture=c.r[0],value=c.r[1];
    if(!texture)return 0x805b0004;
    if(mask!=0x3000&&(m.read(texture+4,4)&0xe0000000)==0xc0000000)return 0x805b0009;
    if(value>largest)return 0x805b0003;
    m.write(texture,(m.read(texture,4)&~mask)|((value<<shift)&mask),4);
    return 0;
}
struct Direct {std::string_view name;uint32_t(*service)(Machine&,Cpu&,const Import&);};
constexpr Direct direct_services[]={
    {"sceGxmSetFrontDepthFunc",side_field<false,0x1c00000,true>},{"sceGxmSetBackDepthFunc",side_field<true,0x1c00000,true>},
    {"sceGxmSetFrontDepthWriteEnable",side_field<false,0x100000>},{"sceGxmSetBackDepthWriteEnable",side_field<true,0x100000>},
    {"sceGxmSetFrontLineFillLastPixelEnable",side_field<false,0x80000>},{"sceGxmSetBackLineFillLastPixelEnable",side_field<true,0x80000>},
    {"sceGxmSetFrontPolygonMode",side_field<false,0x38000>},{"sceGxmSetBackPolygonMode",side_field<true,0x38000>},
    {"sceGxmSetFrontStencilRef",side_field<false,0xff>},{"sceGxmSetBackStencilRef",side_field<true,0xff>},
    {"sceGxmSetFrontPointLineWidth",side_field<false,0xf0000000u>},{"sceGxmSetBackPointLineWidth",side_field<true,0xf0000000u>},
    {"sceGxmSetFrontVisibilityTestEnable",side_field<false,0x4000>},{"sceGxmSetBackVisibilityTestEnable",side_field<true,0x4000>},
    {"sceGxmSetFrontVisibilityTestOp",side_field<false,0x40000>},{"sceGxmSetBackVisibilityTestOp",side_field<true,0x40000>},
    // 0x8100a614/0x8100a650 and 0x8100a9c4 also merge the bound program's own state word, which draws check directly.
    {"sceGxmSetFrontFragmentProgramEnable",side_field<false,0x200000>},{"sceGxmSetBackFragmentProgramEnable",side_field<true,0x200000>},
    {"sceGxmSetTwoSidedEnable",side_field<false,0x800>},
    {"sceGxmSetFrontVisibilityTestIndex",visibility_index<false>},{"sceGxmSetBackVisibilityTestIndex",visibility_index<true>},
    {"sceGxmSetFrontDepthBias",depth_bias<false>},{"sceGxmSetBackDepthBias",depth_bias<true>},
    {"sceGxmSetFrontStencilFunc",stencil_func<false>},{"sceGxmSetBackStencilFunc",stencil_func<true>},
    {"sceGxmSetCullMode",mode_field<3>},{"sceGxmSetViewportEnable",mode_field<0x10000>},{"sceGxmSetWClampEnable",mode_field<0x8000>},{"sceGxmSetWBufferEnable",mode_field<0x4000>},
    {"sceGxmVertexProgramGetProgram",program_of},{"sceGxmFragmentProgramGetProgram",program_of},{"sceGxmSetVertexStream",vertex_stream},
    {"sceGxmTextureSetUAddrMode",address_mode<6,false>},{"sceGxmTextureSetVAddrMode",address_mode<3,false>},
    {"sceGxmTextureSetUAddrModeSafe",address_mode<6,true>},{"sceGxmTextureSetVAddrModeSafe",address_mode<3,true>},
    {"sceGxmTextureSetMagFilter",filter<0x3000,12>},{"sceGxmTextureSetMinFilter",filter<0xc00,10>},
    {"sceGxmTextureSetMipFilter",filter<0x200,0>},{"sceGxmTextureSetLodBias",filter<0x07e00000,21,63>},
    {"sceGxmSetUniformDataF",gxm_program_service},{"sceGxmShaderPatcherGetProgramFromId",gxm_patcher_service},
    {"sceGxmShaderPatcherCreateVertexProgram",gxm_patcher_service},{"sceGxmShaderPatcherCreateFragmentProgram",gxm_patcher_service},
    {"sceGxmSetVertexProgram",gxm_scene_service},{"sceGxmSetFragmentProgram",gxm_scene_service},
    {"sceGxmSetFragmentTexture",gxm_scene_service},{"sceGxmSetVertexTexture",gxm_scene_service},
    {"sceGxmReserveVertexDefaultUniformBuffer",gxm_scene_service},{"sceGxmReserveFragmentDefaultUniformBuffer",gxm_scene_service},
    {"sceGxmDraw",gxm_scene_service},{"sceGxmDrawInstanced",gxm_scene_service},{"sceGxmDrawPrecomputed",gxm_scene_service}};
}
uint32_t(*gxm_direct_service(std::string_view name))(Machine&,Cpu&,const Import&){
    if(!name.starts_with("sceGxm"))return nullptr;
    const auto found=std::ranges::find(direct_services,name,&Direct::name);
    return found==std::end(direct_services)?nullptr:found->service;
}
uint32_t Gxm::service(Machine& m,Cpu& c,const Import& im) {
    if(const auto direct=gxm_direct_service(im.name))return direct(m,c,im);
    const ServiceName name{im.name};
    if(name.starts_with("sceGxmProgram")||name=="sceGxmSetUniformDataF")return gxm_program_service(m,c,im);
    if(name.starts_with("sceGxmShaderPatcher"))return gxm_patcher_service(m,c,im);
    static constexpr std::string_view scenes[]{"sceGxmBeginScene","sceGxmEndScene","sceGxmDraw","sceGxmDrawInstanced","sceGxmDrawPrecomputed","sceGxmMidSceneFlush","sceGxmSetVertexProgram","sceGxmSetFragmentProgram",
        "sceGxmSetFragmentTexture","sceGxmSetVertexTexture","sceGxmReserveVertexDefaultUniformBuffer","sceGxmReserveFragmentDefaultUniformBuffer","sceGxmFinish",
        "sceGxmDisplayQueueAddEntry","sceGxmDisplayQueueFinish","sceGxmSetVertexUniformBuffer","sceGxmSetFragmentUniformBuffer","sceGxmNotificationWait"};
    if(std::find(std::begin(scenes),std::end(scenes),im.name)!=std::end(scenes))return gxm_scene_service(m,c,im);
    if(name=="sceGxmPushUserMarker"||name=="sceGxmPopUserMarker"||name=="sceGxmSetUserMarker"){
        // libgxm 3.74 0x81005ed4, 0x810060bc and 0x81006218: only inside a scene (+0x3d8; a deferred context has its own
        // error), and without a capture tool (0x81024728) they record nothing.
        if(!c.r[0]||(name!="sceGxmPopUserMarker"&&!c.r[1]))return 0x805b0004;
        return m.read(c.r[0]+0x3d8,1)?0:m.read(c.r[0],4)?0x805b002d:0x805b0006;
    }
    if(name=="sceGxmPadHeartbeat")return c.r[0]&&c.r[1]?0u:0x805b0004u;
    auto stop=[&](const char* reason)->void{m.fault(c.r[15],im.nid,reason);};
    auto argument=[&](unsigned i){return i<4?c.r[i]:m.read(c.r[13]+(i-4)*4,4);};
    // SceGxm 3.74 0x8100f038: the first eight words belong to the driver.
    if(name=="sceGxmGetNotificationRegion")return initialized&&notification_buffer?notification_buffer+0x20:0;
    if(name=="sceGxmInitialize"||name=="sceGxmVshInitialize") {
        if(initialized)return 0x805b0001;
        if(!c.r[0])return 0x805b0004;
        m.ptr(c.r[0],20);
        std::array<uint32_t,5> params;for(unsigned i=0;i<5;i++)params[i]=m.read(c.r[0]+i*4,4);
        const bool vsh=name=="sceGxmVshInitialize";
        const bool invalid_flags=vsh?((params[0]&~0x1fu)||(params[0]&12u)==12u):(params[0]!=0&&params[0]!=0x10000&&params[0]!=0x20000);
        if(invalid_flags||params[4]%0x40000||uint64_t(params[1])*params[3]>512)return 0x805b0003;
        if(vsh){
            if(params[0]&~14u)stop(("GXM VSH initialization flags="+std::to_string(params[0])+": LPDDR parameter buffer and extended formats are not implemented").c_str());
            if(!is_system_program(m,c,im.nid))stop("non-system GXM VSH initialization permissions are not audited");
        }else if(params[0])stop("GXM display thread core affinity is not implemented");
        // 0x8100cb78: flag 8 allocates no parameter buffer. The driver lookup (gpu_es4 0x81004fb4) ignores the size and
        // adds one reference to the console's shared one, which stays outside this process's address space.
        const bool open=vsh&&(params[0]&8);
        auto& shared=m.kernel_objects->shared_gxm_parameter_buffer;
        if(open&&!shared)return 0x805b0017;
        if(!open&&(params[4]<0x40000||params[4]>128*1024*1024))stop("GXM parameter buffer size outside supported CDRAM budget");
        if(params[2]&&!std::any_of(m.modules.begin(),m.modules.end(),[&](auto& module){auto pc=params[2]&~1u;
            return module.execute&&pc>=module.code_base&&uint64_t(pc)<uint64_t(module.code_base)+module.code_size;}))stop("GXM display callback outside prepared module");
        if((params[0]&4)&&shared)stop("GXM shared parameter-buffer creation with an existing console allocation is not audited");
        const auto parameter=open?0:m.allocate_cdram(params[4],0);
        // 0x8100cd34..0x8100cd68: one zero-filled allocation, including the
        // private prefix. Do not publish the shared parameter UID on failure.
        try{notification_buffer=m.allocate(0x820);}
        catch(const Fault&){
            if(parameter)m.unmap(parameter);
            return 0x805b0017;
        }
        parameter_buffer=parameter;
        if(params[0]&4){
            const auto owner=m.kernel_objects->thread_process.at(m.current);int uid=m.next_id++;
            m.blocks.emplace(uid,std::pair{parameter_buffer,params[4]});
            shared=KernelObjects::GxmParameterBuffer{parameter_buffer,params[4],uid,owner};
        }
        if(open)shared->references++;
        parameters=params;initialized=true;
        gxm_start_display_queue(m);return 0;
    }
    // The state block at 0x81024000: byte +0 initialized, byte +1 set at the end of the initialization (0x8100cf18) and
    // cleared with it (0x8100d540), word +0x398 the immediate context's scene state, +0x39c the display queue.
    if(name=="sceGxmIsInitializationInternal")return initialized; // 0x8100d5f4
    if(name=="sceGxmRenderingContextIsWithinSceneInternal") // 0x8100d5d4
        return initialized&&std::any_of(contexts.begin(),contexts.end(),[](const auto& context){return context.second.target!=0;});
    if(name=="sceGxmGetDisplayQueueThreadIdInternal")return display_thread?uint32_t(display_thread):~0u; // 0x8100b8c0
    // 0x8100dec0 asks the driver services, whose check is an empty stub that always fails in 3.74 (0x81000b2c).
    if(name=="sceGxmCheckMemoryInternal")return initialized?0x805b0017u:0x805b0000u;
    if(name=="sceGxmTerminate") {
        if(!initialized)return 0x805b0000;
        if(!contexts.empty())stop("GXM termination with live immediate contexts");
        if(!render_targets.empty())stop("GXM termination with live render targets");
        if(!display_queue.empty()||display_busy)stop("GXM termination with pending display queue entries");
        if(!sync_objects.empty())stop("GXM termination with live synchronization objects");
        if(parameters[0]&4){
            auto& shared=m.kernel_objects->shared_gxm_parameter_buffer;
            auto owner=m.kernel_objects->thread_process.find(m.current);
            if(!shared||shared->base!=parameter_buffer||shared->references!=1||owner==m.kernel_objects->thread_process.end()||shared->owner!=owner->second)
                stop("GXM shared parameter-buffer termination requires its sole owning reference");
            m.blocks.erase(shared->block);shared.reset();
        }
        if(parameters[0]&8)m.kernel_objects->shared_gxm_parameter_buffer->references--;
        if(display_thread){m.threads.at(display_thread).state=Thread::exited;display_thread=0;}
        mappings.clear();
        if(parameter_buffer)m.unmap(parameter_buffer);
        m.unmap(notification_buffer);
        m.next_memory=std::min(m.next_memory,notification_buffer);
        notification_buffer=0;
        parameter_buffer=0;parameters={};initialized=false;return 0;
    }
    auto kind=name.find("VertexUsse")!=name.npos?MemoryKind::vertex_usse:MemoryKind::fragment_usse;
    // The internal USSE mappings (0x8100e320, 0x8100e518) use heaps of their own, whose banks start at 8 and 9.
    const bool internal=name.ends_with("UsseMemoryInternal");
    auto same_heap=[&](const Mapping& mapping){return mapping.kind==kind&&(mapping.offset>=0x08000000u)==internal;};
    if(name=="sceGxmMapMemory"||name=="sceGxmMapVertexUsseMemory"||name=="sceGxmMapFragmentUsseMemory"||
       name=="sceGxmMapVertexUsseMemoryInternal"||name=="sceGxmMapFragmentUsseMemoryInternal") {
        if(!initialized)return 0x805b0000;
        if(name=="sceGxmMapMemory")kind=MemoryKind::data;
        auto address=c.r[0],size=c.r[1],attributes=kind==MemoryKind::data?c.r[2]:1u;
        if(!address||(kind!=MemoryKind::data&&!c.r[2]))return 0x805b0004;
        constexpr uint32_t bank_size=8*1024*1024;
        if(kind!=MemoryKind::data&&size>bank_size)return 0x805b0003;
        if(!size||!attributes||(attributes&~3u))stop("unsupported GXM mapping size/attributes");
        if((address|size)&4095)stop("GXM memory mapping must cover whole pages");
        m.ptr(address,size);if(attributes&2)m.ptr(address,size,true);
        // libgxm 3.74 passes a heap per kind (0x8100dd5c, 0x8100df98, 0x8100e18c) and the driver refuses an overlap only
        // inside one heap: 0x804c0006 (gpu_es4 0x81003aa8, 0x81003b48), which libgxm reports as its driver error.
        // The list used below SDK 2.10 accepts a new range that encloses a mapped one.
        for(const auto& [base,mapping]:mappings)if(same_heap(mapping)&&overlaps({address,size},{base,mapping.size})){
            if(address<base&&uint64_t(address)+size>=uint64_t(base)+mapping.size)stop("GXM mapping encloses another in its heap; the driver result depends on the SDK version");
            return 0x805b0017;
        }
        uint32_t offset=0;
        if(kind!=MemoryKind::data){
            // Each SGX USSE bank holds 8 MiB; the stage bank number is in bits 31:24.
            uint32_t bank=(kind==MemoryKind::vertex_usse?0:internal?0x01000000:0x04000000)+(internal?0x08000000:0);
            offset=bank;
            for(;;){
                auto collision=std::find_if(mappings.begin(),mappings.end(),[&](const auto& item){
                    const auto& mapping=item.second;
                    return same_heap(mapping)&&overlaps({offset,size},{mapping.offset,mapping.size});
                });
                if(collision==mappings.end())break;
                offset=collision->second.offset+collision->second.size;
                if(offset-bank>bank_size-size)stop("additional GXM USSE banks are not implemented");
            }
            m.write(c.r[2],offset,4);
        }
        mappings.emplace(address,Mapping{size,attributes,kind,offset});return 0;
    }
    if(name=="sceGxmUnmapMemory"||name=="sceGxmUnmapVertexUsseMemory"||name=="sceGxmUnmapFragmentUsseMemory"||
       name=="sceGxmUnmapVertexUsseMemoryInternal"||name=="sceGxmUnmapFragmentUsseMemoryInternal") { // 0x8100e66c
        if(!initialized)return 0x805b0000;
        if(!c.r[0])return 0x805b0004;
        if(name=="sceGxmUnmapMemory")kind=MemoryKind::data;
        auto found=std::find_if(mappings.begin(),mappings.end(),[&](const auto& item){return item.first==c.r[0]&&same_heap(item.second);});
        if(found==mappings.end())stop("GXM unmap has no matching mapping for this stage");
        // An idle context may lose its ring mappings before destruction; BeginScene checks them again.
        for(const auto& [base,context]:contexts)for(auto range:context.buffers)
            if(context.target&&overlaps(range,{found->first,found->second.size}))stop("GXM mapping is in use by an active scene");
        if(const auto& gpu=m.kernel_objects->gpu)gpu->settle();
        mappings.erase(found);
        return 0;
    }
    if(name=="sceGxmCreateContext") {
        if(!initialized)return 0x805b0000;
        if(!c.r[0])return 0x805b0004;
        m.ptr(c.r[0],44);
        Context context{};
        constexpr std::array<uint32_t,5> minimum={2048,4096,32768,32768,4096};
        for(unsigned i=0;i<context.buffers.size();i++){
            auto& buffer=context.buffers[i];
            buffer={m.read(c.r[0]+i*8,4),m.read(c.r[0]+i*8+4,4)};
            if(!buffer.base)return 0x805b0004;
            if(buffer.base%4)return 0x805b0005;
            if(buffer.size<minimum[i])return 0x805b0003;
            if(buffer.size%4)return 0x805b0005;
        }
        auto usse_offset=m.read(c.r[0]+40,4);
        auto bank=usse_offset>>24;
        if((bank<4||bank>7)&&bank!=9)return 0x805b0004;
        if(!c.r[1])return 0x805b0004;
        auto host=context.buffers.front();
        for(unsigned i=0;i<context.buffers.size();i++){
            auto buffer=context.buffers[i];
            for(unsigned j=0;j<i;j++)if(overlaps(buffer,context.buffers[j]))return 0x805b0003;
            for(const auto& [base,live]:contexts)for(auto used:live.buffers)
                if(overlaps(buffer,used))stop("GXM immediate contexts share work buffers");
            if(i>0&&i<4&&!mapped(buffer.base,buffer.size,1))stop("GXM context ring lacks a GPU-readable mapping");
            m.ptr(buffer.base,buffer.size,true);
        }
        auto ring=context.buffers.back();
        bool bound=std::any_of(mappings.begin(),mappings.end(),[&](const auto& item){
            const auto& [base,mapping]=item;
            return mapping.kind==MemoryKind::fragment_usse&&base<=ring.base&&
                uint64_t(ring.base)+ring.size<=uint64_t(base)+mapping.size&&usse_offset==mapping.offset+(ring.base-base);
        });
        if(!bound)stop("GXM fragment ring address and USSE offset do not identify the same mapping");
        for(auto range:context.buffers)if(overlaps(range,{c.r[1],4}))stop("GXM context output overlaps its work buffers");
        m.ptr(c.r[1],4,true);
        contexts.emplace(host.base,context);
        // The public context is opaque and uses the caller's hostMem. Vertex stream
        // bindings are guest addresses in the original immediate-context work area.
        std::memset(m.ptr(host.base,0x554,true),0,0x554);
        for(unsigned i=0;i<16;i++)m.write(host.base+0x280+i*4,(0x3d0u+i)<<20,4);
        // libgxm 3.74 0x8100ecf4 (called at 0x8100672c) fills the state block at +0x1c0:
        // all dirty bits, front and back depth LESS_EQUAL with writes enabled (+0x1c4,
        // +0x1d0), stencil ALWAYS with KEEP ops (+0x1cc, +0x1d8), +0x210 and +0x214.
        for(auto [at,value]:{std::pair{0x1c0u,0xdfffu},{0x1c4u,0x00c00200u},{0x1d0u,0x00c00200u},{0x1ccu,0x0e000000u},
                             {0x1d8u,0x0e000000u},{0x210u,0x3727c5acu},{0x214u,0x8000u}})
            m.write(host.base+at,value,4);
        m.write(host.base+0x550,1,4); // 0x81008998: the YUV profiles start as 0 and 1
        m.write(c.r[1],host.base,4);
        return 0;
    }
    if(name=="sceGxmDestroyContext") {
        if(!initialized)return 0x805b0000;
        if(!c.r[0])return 0x805b0004;
        auto found=contexts.find(c.r[0]);
        if(found==contexts.end())stop("GXM immediate context does not exist");
        if(found->second.target)stop("GXM context destruction during an active scene");
        contexts.erase(found);
        return 0;
    }
    // SceGxm 3.74 0x81012e1c..0x8101316c: a precomputed draw holds its vertex program, a copy of that program's fetch data
    // in memory of the size at +38, and at +20 the six words that sceGxmDraw would emit (0x8101f738). The fetch data is
    // for the GPU only; here it holds one address per stream.
    if(name=="sceGxmGetPrecomputedDrawSize")return m.read(c.r[0]+38,2);
    if(name.starts_with("sceGxmPrecomputedDraw")){
        const uint32_t object=c.r[0],memory=object?m.read(object+4,4):0;
        if(name=="sceGxmPrecomputedDrawInit"){
            const uint32_t program=c.r[1],data=c.r[2];
            if(!object||!program||!data)return 0x805b0004;
            if(data&15)return 0x805b0005;
            const uint32_t sizes=m.read(program+36,4);
            m.ptr(object,44,true);m.ptr(data,sizes>>16,true);
            m.write(object,program,4);m.write(object+4,data,4);m.write(object+8,sizes,4);
            // 0x81012f38: an unset stream has an address of its own that nothing maps.
            for(uint32_t i=0;i<m.read(program+100,4);i++)m.write(data+4*i,0x3d000000u+0x100000u*i,4);
            return 0;
        }
        if(name=="sceGxmPrecomputedDrawSetVertexStream"||name=="sceGxmPrecomputedDrawSetAllVertexStreams"){
            const bool all=name=="sceGxmPrecomputedDrawSetAllVertexStreams";
            if(!object||!(all?c.r[1]:c.r[2]))return 0x805b0004;
            if(!all&&c.r[1]>15)return 0x805b0003;
            const uint32_t count=m.read(m.read(object,4)+100,4);
            if(all)for(uint32_t i=0;i<count;i++)m.write(memory+4*i,m.read(c.r[1]+4*i,4),4);
            else if(c.r[1]<count)m.write(memory+4*c.r[1],c.r[2],4);
            return 0;
        }
        const bool instanced=name=="sceGxmPrecomputedDrawSetParamsInstanced";
        if(instanced||name=="sceGxmPrecomputedDrawSetParams"){
            if(!object||!c.r[3])return 0x805b0004;
            const uint32_t program=m.read(object,4),count=argument(4),wrap=instanced?argument(5):0,registers=m.read(program+68,2);
            const uint32_t words[]={0x81c00000u|c.r[1]|count,c.r[3]|1,c.r[2]|((registers&0xff)-1)<<28,wrap&0x3fffffu,
                memory>>4|((registers>>8)-1)<<28,m.read(program+72,4)|0x100u|m.read(object+8,2)>>4};
            for(unsigned i=0;i<6;i++)m.write(object+20+4*i,words[i],4);
            return 0;
        }
    }
    if(name=="sceGxmSetWClampValue"){ // 0x8100aabc
        if(m.read(c.r[0]+0x210,4)!=c.v[0]){m.write(c.r[0]+0x210,c.v[0],4);m.write(c.r[0]+0x1c0,m.read(c.r[0]+0x1c0,4)|0x800u,4);}
        return c.r[0];
    }
    if(name=="sceGxmTextureGetUAddrMode"||name=="sceGxmTextureGetVAddrMode"||
       name=="sceGxmTextureGetUAddrModeSafe"||name=="sceGxmTextureGetVAddrModeSafe"){
        if(name.ends_with("Safe")&&(m.read(c.r[0]+4,4)>>29)==6)return 2;
        return (m.read(c.r[0],4)>>(name.starts_with("sceGxmTextureGetU")?6:3))&7;
    }
    // SceGxm 3.74 0x8101aec0/0x8101af5c. Word 3 keeps its top six bits and holds the 64-byte palette index.
    // Only P4 and P8 are paletted in the 0x8102200c table. A palette that does not match the format is
    // accepted only under the SDK-dependent 0x800 compatibility flag (0x8100d630), which is not modeled.
    if(name=="sceGxmTextureSetPalette"){
        const uint32_t texture=c.r[0],palette=c.r[1];
        if(!texture)return 0x805b0004;
        if(palette&63)return 0x805b0005;
        const uint32_t base=(m.read(texture,4)&0x80000000)|(m.read(texture+4,4)&0x1f000000);
        if((base==0x94000000||base==0x95000000)!=(palette!=0))
            stop("GXM palette/format mismatch depends on the SDK compatibility flags");
        m.write(texture+12,(m.read(texture+12,4)&0xfc000000)|(palette>>6),4);
        return 0;
    }
    if(name=="sceGxmTextureGetPalette")return m.read(c.r[0]+12,4)<<6;
    if(name=="sceGxmTextureGetMagFilter")return (m.read(c.r[0],4)>>12)&3;
    if(name=="sceGxmTextureGetMinFilter"||name=="sceGxmTextureGetMipFilter"||
       name=="sceGxmTextureGetLodBias"||name=="sceGxmTextureGetMipmapCount"){
        const bool strided=(m.read(c.r[0]+4,4)&0xe0000000)==0xc0000000;
        if(name=="sceGxmTextureGetMinFilter")return (m.read(c.r[0],4)>>(strided?12:10))&3;
        if(strided)return 0;
        const uint32_t word=m.read(c.r[0],4);
        if(name=="sceGxmTextureGetMipFilter")return word&0x200;
        if(name=="sceGxmTextureGetLodBias")return (word>>21)&63;
        return ((word>>17)+1)&15;
    }
    if(name=="sceGxmTextureGetStride"){ // 0x8101aa3c: bytes, only of a LINEAR_STRIDED texture (see linear_texture)
        const uint32_t word=m.read(c.r[0],4);
        return m.read(c.r[0]+4,4)>>29==6?(((word>>1&3)<<13|(word>>17&0x3ff)<<3|(word>>9&7))+1)*4:0;
    }
    if(name=="sceGxmTextureSetLodMin"||name=="sceGxmTextureSetMipmapCount"){ // 0x8101a8e8, 0x8101ad5c
        const uint32_t texture=c.r[0],value=c.r[1];
        if(!texture)return 0x805b0004;
        const uint32_t word=m.read(texture+4,4),type=word>>29;
        if(type==6)return 0x805b0009;
        if(name=="sceGxmTextureSetLodMin"){
            if(value>12)return 0x805b0003;
            m.write(texture+8,(m.read(texture+8,4)&~3u)|value>>2,4);
            m.write(texture+12,(m.read(texture+12,4)&~0x0c000000u)|(value&3)<<26,4);
            return 0;
        }
        const uint32_t last=value?value-1:0;
        if(value>13||(type==4&&(((word>>12&0xfff)+1)>>last<32||((word&0xfff)+1)>>last<32)))return 0x805b0003;
        m.write(texture,(m.read(texture,4)&~0x1e0000u)|((value-1)&15)<<17,4);
        return 0;
    }
    if(name=="sceGxmTextureGetType")return m.read(c.r[0]+4,4)&0xe0000000;
    if(name=="sceGxmTextureGetFormat")return (m.read(c.r[0],4)&0x80000000)|
        (m.read(c.r[0]+4,4)&0x1f000000)|(m.read(c.r[0]+14,2)&0x7000);
    if(name=="sceGxmTextureGetWidth"||name=="sceGxmTextureGetHeight"){
        const uint32_t word=m.read(c.r[0]+4,4);
        const bool width=name=="sceGxmTextureGetWidth";
        if(word&0xa0000000)return ((word>>(width?12:0))&4095)+1;
        return 1u<<((word>>(width?16:0))&15);
    }
    if(name=="sceGxmTextureInitSwizzled"||name=="sceGxmTextureInitTiled"||name=="sceGxmTextureInitCube"||
       name=="sceGxmTextureInitSwizzledArbitrary"||name=="sceGxmTextureInitCubeArbitrary") {
        // libgxm 3.74 0x81019938, 0x81019c64 and 0x81019dac. SWIZZLED (type 0) and CUBE (type 2) hold log2 of both
        // sizes; TILED (type 4) and the ARBITRARY forms (types 5 and 7, 0x81019a50 and 0x81019ec8) hold each size less
        // one like LINEAR.
        const bool arbitrary=name.ends_with("Arbitrary");
        if(!c.r[0])return 0x805b0004;
        const uint32_t format=c.r[2],width=c.r[3];
        const auto info=texture_format(format);
        m.ptr(c.r[13],8);
        const uint32_t height=argument(4),mips=argument(5);
        if(!info.valid)return 0x805b0003;
        if(info.later)stop("GXM texture format depends on the SDK version");
        uint32_t size;
        if(name=="sceGxmTextureInitTiled"){
            if(info.block)return 0x805b0009;
            if(info.yuv420)stop("GXM tiled YUV420 textures depend on the SDK version");
            if(c.r[1]&(info.alignment-1))return 0x805b0005;
            if(width<32||width>4096||height<32||height>4096||mips>13)return 0x805b0003;
            const uint32_t last=mips?mips-1:0;
            if(width>>last<32||height>>last<32)return 0x805b0003;
            size=0x80000000u|((width-1)<<12)|(height-1);
        }else{
            if(c.r[1]&(info.alignment-1)||(!arbitrary&&(!std::has_single_bit(width)||!std::has_single_bit(height))))return 0x805b0005;
            if(!width||!height||width>4096||height>4096||mips>13)return 0x805b0003;
            if(info.yuv420||info.yuv422)return 0x805b0009;
            size=arbitrary?(name=="sceGxmTextureInitCubeArbitrary"?0xe0000000u:0xa0000000u)|(width-1)<<12|(height-1):
                (name=="sceGxmTextureInitCube"?0x40000000u:0u)|(uint32_t(std::countr_zero(width))<<16)|uint32_t(std::countr_zero(height));
        }
        const std::array<uint32_t,4> words={0x03e00090u|(((mips-1)&15)<<17)|(format&0x80000000u),size|(format&0x1f000000u),
            c.r[1]&~3u,0x80000000u|((format&0x7000u)<<16)};
        m.ptr(c.r[0],16,true);
        for(unsigned i=0;i<words.size();i++)m.write(c.r[0]+i*4,words[i],4);
        return 0;
    }
    if(name=="sceGxmTextureSetFormat") {
        // libgxm 3.74 0x8101a5d8, in the form of SDK 2.10 and later (0x8100d630 sets no bit it tests from there on).
        if(!c.r[0])return 0x805b0004;
        const uint32_t format=c.r[1];
        const auto next=texture_format(format);
        if(!next.valid)return 0x805b0003;
        const auto owner=m.kernel_objects->thread_process.find(m.current);
        if(next.later||(owner!=m.kernel_objects->thread_process.end()&&
            m.kernel_objects->processes.at(owner->second).compiled_sdk.value_or(0x02100000)<0x02100000))
            stop("GXM texture format change depends on the SDK version");
        std::array<uint32_t,4> words;for(unsigned i=0;i<4;i++)words[i]=m.read(c.r[0]+4*i,4);
        const uint32_t type=words[1]>>29;
        if(texture_format((words[0]&0x80000000u)|(words[1]&0x1f000000u)).bits!=next.bits)return 0x805b0009;
        if((words[2]&~3u)&(next.alignment-1))return 0x805b0005;
        const bool rows=type==4||type==6;
        if((next.block&&(type==3||rows))||(next.yuv420&&type!=3)||(next.yuv422&&type!=3&&!rows)||(next.packed24&&type==6))return 0x805b0009;
        if((next.block||next.yuv420||next.yuv422||next.palette)&&(words[0]&0x120u))return 0x805b0009;
        if(!next.gamma&&words[0]&0x18000000u)return 0x805b0009;
        m.write(c.r[0],(words[0]&~0x80000000u)|(format&0x80000000u),4);
        m.write(c.r[0]+4,(words[1]&~0x1f000000u)|(format&0x1f000000u),4);
        m.write(c.r[0]+12,(words[3]&~0x70000000u)|((format&0x7000u)<<16),4);
        return 0;
    }
    if(name=="sceGxmTextureInitLinear"||name=="sceGxmTextureInitLinearStrided") {
        if(!c.r[0])return 0x805b0004;
        // libgxm 3.74 0x81019b3c/0x81019fb4 validate the base format through the 0x8102200c table: block formats are
        // refused (0x8100bf40), and the strided form also refuses YUV420 and 24-bit formats (0x8100c04c, 0x8100bfb0).
        const auto format=texture_format(c.r[2]);
        const bool later=format.valid&&format.later;
        if(!format.valid&&!(c.r[2]>>31)&&(c.r[2]&0x1f000000u)==0x16000000u)stop("GXM reserved texture format is not audited");
        if(!format.valid)return 0x805b0003;
        if(later)stop("GXM linear texture format depends on the SDK version");
        if(format.block)return 0x805b0009;
        if(c.r[1]&(format.alignment-1))return 0x805b0005;
        m.ptr(c.r[13],8);
        uint32_t width=c.r[3],height=argument(4),last=argument(5);
        if(!width||!height||width>4096||height>4096)return 0x805b0003;
        bool strided=name=="sceGxmTextureInitLinearStrided";
        if(strided&&last%4)return 0x805b0005;
        if(strided?(!last||last>131072):last>13)return 0x805b0003;
        if(strided&&(format.yuv420||format.packed24))return 0x805b0009;
        // 0x81019bbc: SDK compatibility bit 0x200 decides whether a planar YUV420 texture without a chain takes any width.
        if(!strided&&!last&&(c.r[2]&0x9f000000u)==0x91000000u&&width%16)stop("GXM YUV420P3 texture width depends on the SDK version");
        auto words=linear_texture(c.r[1],width,height,strided?0:last,strided?last:0,c.r[2]);
        m.ptr(c.r[0],16,true);
        for(unsigned i=0;i<words.size();i++)m.write(c.r[0]+i*4,words[i],4);
        return 0;
    }
    if(name=="sceGxmColorSurfaceInit") {
        if(!c.r[0])return 0x805b0004;
        m.ptr(c.r[13],20);
        // libgxm 3.74 0x81018b30: the format table at 0x81021acc (index: format bits 23-24
        // and 28-31) gives, per output register size, word 1's output bits or an error,
        // the bits per pixel and the texture base format; bits 20-21 pick the swizzle.
        // U8U8U8U8 ABGR and F16F16F16F16 are implemented, LINEAR and TILED.
        const uint32_t format=c.r[1],scale=c.r[3],output=argument(4);
        const bool half=(format&~0x00300000u)==0x01000000u;
        const bool tiled=c.r[2]==0x04000000u;
        if((c.r[2]&&!tiled)||(format&&!half)){
            char detail[96];
            std::snprintf(detail,sizeof detail,"GXM color surface format 0x%08x or type 0x%08x is not implemented",format,c.r[2]);
            stop(detail);
        }
        if(scale>1||output>1)return 0x805b0003;
        if(half&&!output)return 0x805b0009;
        const uint32_t pixel_bytes=half?8:4,texture_format=half?0x1b000000u|((format>>8)&0x3000u):0x0c000000u;
        auto width=argument(5),height=argument(6),stride=argument(7),data=argument(8);
        if(!width||width>4096||!height||height>4096)return 0x805b0003;
        if(stride&1)return 0x805b0005;
        if(width>stride||(data&3)||(tiled?width<32||height<32:stride*pixel_bytes>131072))return 0x805b0003;
        // 0x81018e3c: the texture words of sceGxmTextureInitTiled with one level.
        const auto texture=tiled?std::array<uint32_t,4>{0x03e00090u,0x80000000u|(texture_format&0x1f000000u)|(width-1)<<12|(height-1),data,0x80000000u|(texture_format&0x7000u)<<16}:
            linear_texture(data,width,height,1,stride==align_up(width,8)?0:stride*pixel_bytes,texture_format);
        uint32_t tile_x=std::bit_width((width+15)/16)-1,tile_y=std::bit_width((height+15)/16)-1;
        std::array<uint32_t,8> pbe={4u|scale,0x10000u|c.r[2]|(half?format:output<<25),data,stride/2-1,0,(tile_x<<24)|(tile_y<<28),
            (width-1)|((height-1)<<12),output};
        m.ptr(c.r[0],48,true);
        for(unsigned i=0;i<pbe.size();i++)m.write(c.r[0]+i*4,pbe[i],4);
        for(unsigned i=0;i<texture.size();i++)m.write(c.r[0]+32+i*4,texture[i],4);
        return 0;
    }
    if(name=="sceGxmColorSurfaceGetFormat")return m.read(c.r[0]+4,4)&0xf1b00000u; // libgxm 3.74 0x810190e8
    if(name=="sceGxmColorSurfaceGetScaleMode")return m.read(c.r[0],4)&3; // libgxm 3.74 0x81019028
    if(name=="sceGxmColorSurfaceGetStrideInPixels")return ((m.read(c.r[0]+12,4)&0x3fff)+1)*2; // libgxm 3.74 0x81019224
    if(name=="sceGxmDepthStencilSurfaceSetForceLoadMode"||name=="sceGxmDepthStencilSurfaceSetForceStoreMode") {
        // libgxm 3.74 0x81019428/0x8101944c: bit 1 or 2 of word 0. No validation; r0 holds the new word.
        const uint32_t mask=name=="sceGxmDepthStencilSurfaceSetForceLoadMode"?2u:4u;
        const uint32_t word=(m.read(c.r[0],4)&~mask)|(c.r[1]&mask);
        m.write(c.r[0],word,4);return c.r[0];
    }
    if(name=="sceGxmColorSurfaceSetClip") {
        // libgxm 3.74 0x81018fd0: no validation; the low 24 bits of words 5 and 6
        // take (yMin<<12|xMin) and (yMax<<12|xMax), keeping the tile byte, and
        // r0 is left at the surface + 0x14.
        m.ptr(c.r[13],4);m.ptr(c.r[0]+20,8,true);
        auto clip=[&](uint32_t at,uint32_t x,uint32_t y){m.write(at,(m.read(at,4)&0xff000000u)|((y<<12)&0xfff000u)|(x&0xfffu),4);};
        clip(c.r[0]+20,c.r[1],c.r[2]);clip(c.r[0]+24,c.r[3],argument(4));
        return c.r[0]+20;
    }
    if(name=="sceGxmSetRegionClip") {
        // libgxm 3.74 0x8100ab04: bounds become 32-pixel tiles; an immediate context
        // clamps yMax to the scene's valid-region yMax (+0x4b4) when yMin lies at or
        // below it. +0x1e8 = mode|xMin<<16|xMax and +0x1ec = yMin<<16|yMax (8-bit
        // tiles); a change marks +0x1c0 bit 0x80. No validation; r0 is returned.
        m.ptr(c.r[13],8);
        const uint32_t x0=c.r[2]>>5,y0=c.r[3]>>5,x1=m.read(c.r[13],4)>>5;
        uint32_t y1=m.read(c.r[13]+4,4)>>5;
        if(!m.read(c.r[0],4)){const uint32_t limit=m.read(c.r[0]+0x4b4,4)>>5;if(y0<=limit&&limit<y1)y1=limit;}
        const uint32_t first=c.r[1]|(x1&0xff)|((x0<<16)&0xff0000u),second=(y1&0xff)|((y0<<16)&0xff0000u);
        if(m.read(c.r[0]+0x1e8,4)!=first||m.read(c.r[0]+0x1ec,4)!=second){
            m.write(c.r[0]+0x1e8,first,4);m.write(c.r[0]+0x1ec,second,4);
            m.write(c.r[0]+0x1c0,m.read(c.r[0]+0x1c0,4)|0x80u,4);
        }
        return c.r[0];
    }
    if(name=="sceGxmSetViewport") {
        // libgxm 3.74 0x8100aa2c (hard-float): x/y/z offset and scale from s0-s5
        // replace +0x1f0..+0x204 when any raw word differs, marking +0x1c0 bit 0x100.
        bool changed=false;
        for(unsigned i=0;i<6;i++)changed|=m.read(c.r[0]+0x1f0+i*4,4)!=c.v[i];
        if(changed){
            for(unsigned i=0;i<6;i++)m.write(c.r[0]+0x1f0+i*4,c.v[i],4);
            m.write(c.r[0]+0x1c0,m.read(c.r[0]+0x1c0,4)|0x100u,4);
        }
        return c.r[0];
    }
    if(name=="sceGxmSetYuvProfile") {
        // libgxm 3.74 0x81008b50: immediate context (word 0 = 0), index 0..1,
        // then a profile range check that SDK compatibility bit 0x2000 skips,
        // then refusal inside a scene (+0x3d8); the slot is +0x54c + 4*index.
        if(!c.r[0])return 0x805b0004;
        if(m.read(c.r[0],4)||c.r[1]>1)return 0x805b0003;
        if(c.r[2]>3)stop("GXM YUV profile range depends on the SDK compatibility flags");
        if(m.read(c.r[0]+0x3d8,1))return 0x805b0007;
        m.write(c.r[0]+0x54c+c.r[1]*4,c.r[2],4);
        return 0;
    }
    if(name=="sceGxmDepthStencilSurfaceInit"||name=="sceGxmDepthStencilSurfaceInitDisabled") {
        if(!c.r[0])return 0x805b0004;
        std::array<uint32_t,5> words={0,0,0,0x3f800000,0x300};
        if(name=="sceGxmDepthStencilSurfaceInit"){
            uint32_t format=c.r[1],layout=c.r[2],stride=c.r[3];
            if(format!=0x22000&&format!=0x44000&&format!=0x66000&&format!=0xcc000&&
                format!=0xee000&&format!=0x1266000&&format!=0x2444000)return 0x805b0003;
            if(!stride||stride%32)return 0x805b0003;
            m.ptr(c.r[13],8);words[1]=argument(4);words[2]=argument(5);
            if((words[1]|words[2])&15)return 0x805b0005;
            if(layout&&layout!=0x11000)return 0x805b0003;
            if(!words[1]&&format!=0x22000)return 0x805b0003;
            if(!words[2]&&(format==0x22000||format==0x66000||format==0xee000))return 0x805b0003;
            words[0]=0x100000|layout|format|(((stride/32-1)&255)<<3);
        }
        m.ptr(c.r[0],20,true);
        for(unsigned i=0;i<words.size();i++)m.write(c.r[0]+i*4,words[i],4);
        return 0;
    }
    // 3.74 internal entry points 0x810147a0 and 0x810150f8 share size routine
    // 0x810141d8 with the public API. Bits 2 and 3 are mutually exclusive.
    const bool internal_target=name=="sceGxmCreateRenderTargetInternal"||name=="sceGxmGetRenderTargetMemSizeInternal";
    if(internal_target||name=="sceGxmCreateRenderTarget"||name=="sceGxmGetRenderTargetMemSize") {
        if(!c.r[0])return 0x805b0004;
        uint32_t p=c.r[0];m.ptr(p,20);
        auto flags=m.read(p,4);
        if((flags&~(internal_target?0xff1fu:0xff13u))||(flags&12)==12)return 0x805b0003;
        bool create=name=="sceGxmCreateRenderTarget"||name=="sceGxmCreateRenderTargetInternal";
        if(create&&!initialized)return 0x805b0000;
        auto width=m.read(p+4,2),height=m.read(p+6,2),scenes=m.read(p+8,2),msaa=m.read(p+10,2);
        if(!width||width>4096||!height||height>4096||!scenes||scenes>8||msaa>2)return 0x805b0003;
        // libgxm 3.74 0x810140ec: the counts are 1 to 4, not both 1, and split a single-sampled target into equal
        // macrotiles of whole 128-pixel blocks. They only order GPU work inside a scene, which runs at call time here.
        const uint32_t grid_x=(flags>>8)&15,grid_y=(flags>>12)&15;
        if(flags&2){
            if(grid_x<1||grid_x>4||grid_y<1||grid_y>4||(grid_x==1&&grid_y==1)||width%(grid_x*128)||height%(grid_y*128)||
                width/grid_x>1024||height/grid_y>1024||msaa)return 0x805b0003;
        }else if(flags&0xff00)return 0x805b0003;
        // Bits 2 and 3 reach the driver as two scheduling classes (0x81014984, 0x810149a0), each with its own quota per
        // process: 4 and 2 targets, 48 without them (gpu_es4 0x81000354), and driver error 0xb8 beyond it. Scenes run at
        // call time here, so a class changes nothing else.
        auto& classes=m.kernel_objects->gxm_target_classes;
        const auto process=m.kernel_objects->thread_process.find(m.current);
        const int pid=process==m.kernel_objects->thread_process.end()?0:process->second;const uint32_t target_class=flags&12;
        auto quota_left=[&]{return std::count_if(render_targets.begin(),render_targets.end(),[&](const auto& target){
            const auto found=classes.find({pid,target.first});return (found==classes.end()?0:found->second)==target_class;})<(target_class==4?4:target_class?2:48);};
        if(flags&~0xff0eu){char detail[80];std::snprintf(detail,sizeof detail,"GXM render target custom flags 0x%x are not implemented",flags);stop(detail);}
        if(!c.r[1])return 0x805b0004;
        uint32_t size=driver_memory_size(width,height,scenes,msaa,flags);
        if(!create){m.write(c.r[1],size,4);return 0;}
        int uid=int32_t(m.read(p+16,4));
        m.ptr(c.r[1],4,true);
        uint32_t base;
        if(uid==-1){
            if(!quota_left())return 0x805b0027;
            base=m.allocate(size);
        }else{
            // 0x8101480c checks the supplied Sysmem block before registering it.
            auto block=m.blocks.find(uid);
            if(block==m.blocks.end()||block->second.second<size)return 0x805b0003;
            check_block_owner(m,c,uid);
            base=block->second.first;
            if(pins(base,size))stop("GXM render target driver memory is already in use");
            m.ptr(base,size,true);
            if(!quota_left())return 0x805b0027;
        }
        if(target_class)classes[{pid,base}]=target_class;else classes.erase({pid,base});
        render_targets.emplace(base,RenderTarget{width,height,scenes,size,uid,msaa});
        m.write(c.r[1],base,4);
        return 0;
    }
    if(name=="sceGxmDestroyRenderTarget"||name=="sceGxmRenderTargetGetDriverMemBlock") {
        if(name=="sceGxmDestroyRenderTarget"&&!initialized)return 0x805b0000;
        if(!c.r[0]||(name=="sceGxmRenderTargetGetDriverMemBlock"&&!c.r[1]))return 0x805b0004;
        auto target=render_targets.find(c.r[0]);
        if(target==render_targets.end())return 0x805b0017;
        if(name=="sceGxmRenderTargetGetDriverMemBlock"){m.write(c.r[1],uint32_t(target->second.driver_block),4);return 0;}
        for(auto& [base,context]:contexts)if(context.target==target->first)stop("GXM render target belongs to an active scene");
        for(auto& [base,mapping]:mappings)if(overlaps({base,mapping.size},{target->first,target->second.driver_size}))
            stop("GXM render target driver memory still has GPU mappings");
        if(target->second.driver_block==-1){
            m.unmap(target->first);
            m.next_memory=std::min(m.next_memory,target->first);
        }
        const auto process=m.kernel_objects->thread_process.find(m.current);
        m.kernel_objects->gxm_target_classes.erase({process==m.kernel_objects->thread_process.end()?0:process->second,target->first});
        render_targets.erase(target);return 0;
    }
    // SceGxm 3.74 0x81019710..0x81019934. PAF publishes an existing
    // sync handle under a nonzero key (0x8108e2c8), then unpublishes it
    // before destroying the original handle. Open never creates a new fence.
    const bool publish=name=="sceGxmVshSyncObjectCreate",open=name=="sceGxmVshSyncObjectOpen";
    const bool close=name=="sceGxmVshSyncObjectClose",unpublish=name=="sceGxmVshSyncObjectDestroy";
    if(publish||open||close||unpublish){
        if(!initialized||((publish||open)&&!(parameters[0]&2)))return 0x805b0000;
        const auto key=c.r[0],arg=c.r[1];
        if(!unpublish&&!arg)return 0x805b0004;
        if(!key)return 0x805b0003;
        auto& access=m.kernel_objects->gxm_sync_access;
        const int pid=m.kernel_objects->thread_process.at(m.current);
        auto found=std::find_if(access.begin(),access.end(),[&](const auto& item){return item.second.key==key;});
        if(publish){
            auto handle=access.find(arg);
            if(found!=access.end()||handle==access.end()||handle->second.owner!=pid||handle->second.key)return 0x805b0017;
            handle->second.key=key;
        }else{
            if(found==access.end())return 0x805b0017;
            auto& object=found->second;
            if(open){
                if(object.opens.contains(pid)&&object.opens.at(pid)==UINT32_MAX)return 0x805b0017;
                m.write(arg,found->first,4);
                ++object.opens[pid];
            }else if(close){
                auto ref=object.opens.find(pid);
                if(found->first!=arg||ref==object.opens.end())return 0x805b0017;
                if(!--ref->second)object.opens.erase(ref);
            }else{
                if(object.owner!=pid||!object.opens.empty())return 0x805b0017;
                object.key=0;
            }
        }
        return 0;
    }
    if(name=="sceGxmSyncObjectCreate"||name=="sceGxmSyncObjectDestroy") {
        if(!initialized)return 0x805b0000;
        if(!c.r[0])return 0x805b0004;
        auto& access=m.kernel_objects->gxm_sync_access;
        const int pid=m.kernel_objects->thread_process.at(m.current);
        if(name=="sceGxmSyncObjectDestroy"){
            auto handle=access.find(c.r[0]);
            if(handle==access.end())stop("GXM sync object does not exist");
            if(handle->second.owner!=pid||handle->second.key)return 0x805b0017;
            for(const auto& entry:display_queue)
                if(entry.old_sync==c.r[0]||entry.new_sync==c.r[0])stop("GXM sync object still queued for display");
            access.erase(handle);sync_objects.erase(c.r[0]);
            return 0;
        }
        // The 3.74 object lives in the GPU driver; guests only hold its handle.
        // shortcut: handles are unmapped driver addresses, so a guest dereference stops; no pool limit is modeled yet.
        if(next_sync_object>=0x00ffffff)stop("GXM sync object handle space exhausted");
        uint32_t handle=0xd0000000u+16*++next_sync_object;
        m.write(c.r[0],handle,4);sync_objects.insert(handle);
        access.emplace(handle,KernelObjects::SyncAccess{pid,0,{}});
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
