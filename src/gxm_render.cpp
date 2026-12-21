#include <chrono>
#include <psvn/runtime.hpp>
#include "kernel_objects.hpp"
#include <algorithm>
#include <array>
#include <cfenv>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <optional>
#include <string>
#include <string_view>

// SceGxm 3.74 immediate-context scenes, draws and the display queue over the software
// reference GPU. Context fields use the original offsets: +28/+48 vertex/fragment ring
// cursors, +68 fragment program, +156/+636 fragment/vertex default uniform buffers,
// +496 viewport, +532 cull/viewport flags, +548 vertex program, +640 streams, +984 scene.
namespace psvn {
namespace {
constexpr uint32_t in_scene=984,vertex_program=548,fragment_program=68,streams=640;

struct Program {const Gxm::ShaderPrimary* code;uint32_t address,varyings,uniform_words;};
Program program(Machine& m,Cpu& c,uint32_t object){
    const uint32_t gxp=m.read(object,4);
    m.ptr(gxp,0x98);
    const uint32_t size=m.read(gxp+8,4);
    if(size<0x98||size>1024*1024)m.fault(c.r[15],gxp,"GXP image extent outside supported range");
    const std::span<const uint8_t> image{m.ptr(gxp,size),size};
    // Name the guest GXP address, and the offline stop for an image found in a module.
    if(std::none_of(m.gxm.shaders.begin(),m.gxm.shaders.end(),[&](const auto& s){return std::ranges::equal(image,s.gxp);})){
        for(const auto& b:m.gxm.blocked)
            if(std::ranges::equal(image,b.gxp))m.fault(c.r[15],gxp,(std::string("GXP lowering stopped offline: ")+b.reason).c_str());
        m.fault(c.r[15],gxp,"unprepared GXP primary program identity");
    }
    return {&m.gxm.prepared(image),gxp,gxp+44+m.read(gxp+44,4),m.read(gxp+100,4)};
}
// Default uniform buffer words are the program's secondary attributes from SA0.
std::vector<uint32_t> uniforms(Machine& m,Cpu& c,const Program& p,uint32_t buffer){
    std::vector<uint32_t> sa(p.code->secondary);
    if(p.code->secondary!=p.uniform_words)m.fault(c.r[15],p.address,"GXP secondary attributes beyond the default uniform buffer are not implemented");
    if(sa.empty())return sa;
    if(!buffer)m.fault(c.r[15],p.address,"GXM draw has no reserved default uniform buffer");
    for(uint32_t i=0;i<sa.size();i++)sa[i]=m.read(buffer+4*i,4);
    return sa;
}

struct Vertex {double x,y,z,inverse_w;std::vector<float> varyings;};
// A shaded vertex before projection: clip-space position and F32 outputs from o4 on.
struct Clipped {std::array<double,4> position;std::vector<float> varyings;};

// A texture unit's SceGxmTexture control words, decoded once per draw into RGBA texels.
// Word 0: bits 3-5/6-8 V/U address mode, 9 mip filter, 10-11/12-13 min/mag filter, 17-20
// mip count, 21-26 LOD bias, 27-28 gamma, 31 format bit; word 1: bits 0-11/12-23 height-1
// and width-1 (non-swizzled types), 24-28 base format, 29-31 type; word 2: data address;
// word 3: palette address >> 6, bits 28-30 swizzle, 31 normalize.
struct Texture {uint32_t width,height,u_mode,v_mode;bool linear;std::vector<std::array<uint8_t,4>> texels;
    std::vector<std::array<uint16_t,4>> halves;};
Texture texture(Machine& m,Cpu& c,uint32_t slot){
    const uint32_t w0=m.read(slot,4),w1=m.read(slot+4,4),w2=m.read(slot+8,4),w3=m.read(slot+12,4);
    char words[96];
    std::snprintf(words,sizeof words," (control words %08x %08x %08x %08x)",w0,w1,w2,w3);
    auto stop=[&](const char* reason){m.fault(c.r[15],slot,(std::string(reason)+words).c_str());};
    const uint32_t type=w1>>29,format=(w1&0x1f000000u)|(w0&0x80000000u)|((w3>>16)&0x7000u);
    const bool strided=type==6;
    if(type!=3&&!strided)stop("GXM texture types other than LINEAR and LINEAR_STRIDED are not implemented");
    if(w0&0x7801c001u||w2&3||w3&0x0c000000u)stop("GXM texture gamma or unaudited control bits are not implemented");
    const uint32_t levels=(w0>>17)&15;
    // sceGxmTextureInitLinear encodes one level as 0, no mip chain as 15.
    // LOD bias cannot change a single-level sample with a shared filter.
    if(!strided&&((levels!=0&&levels!=15)||(w0&6)))stop("GXM texture mip chains and minimum LOD are not implemented");
    const uint32_t mag=(w0>>12)&3,min=strided?mag:(w0>>10)&3;
    if(min!=mag||min>1)stop("GXM texture filters other than one shared POINT or LINEAR are not implemented");
    Texture t{(w1>>12&0xfff)+1,(w1&0xfff)+1,(w0>>6)&7,(w0>>3)&7,min==1,{}};
    for(uint32_t mode:{t.u_mode,t.v_mode})if(mode!=0&&mode!=2)stop("GXM texture address modes other than REPEAT and CLAMP are not implemented");
    const uint32_t base=format&~0x7000u;
    const bool indexed=format==0x95000000u,half_single=base==0x0b000000u,single=base==0||half_single;
    const bool half=half_single||base==0x1b000000u;
    if(!indexed&&!single&&!half&&base!=0x0c000000u)
        stop("GXM texture formats other than P8_ABGR, U8, F16, U8U8U8U8 and F16F16F16F16 are not implemented");
    // Swizzle names list the A, B, G and R results (ABGR is the identity). U8U8U8U8: ABGR,
    // ARGB, RGBA, BGRA, then 1BGR, 1RGB, RGB1 and BGR1. U8: R, 000R, 111R, RRRR, 0RRR, 1RRR,
    // R000, R111 (F16 shares the one-component modes). Each row gives the little-endian
    // byte (F16 formats: half) holding R, G, B and A; 4 is the constant one and 5 the
    // constant zero.
    static constexpr std::array<std::array<uint8_t,4>,8> swizzles{{
        {0,1,2,3},{2,1,0,3},{3,2,1,0},{1,2,3,0},{0,1,2,4},{2,1,0,4},{3,2,1,4},{1,2,3,4}}};
    static constexpr std::array<std::array<uint8_t,4>,8> single_swizzles{{
        {0,5,5,4},{0,5,5,5},{0,4,4,4},{0,0,0,0},{0,0,0,5},{0,0,0,4},{5,5,5,0},{4,4,4,0}}};
    if(single&&!(format&0x7000u))stop("GXM one-component texture swizzle R is not implemented");
    const auto& order=(single?single_swizzles:swizzles)[(format>>12)&7];
    if(!(w3>>31))stop("GXM unnormalized textures are not implemented");
    // LINEAR rows align to eight texels. LINEAR_STRIDED reuses min/mip,
    // LOD bias and minimum LOD for stride in words minus one (see linear_texture).
    const uint32_t stride_bits=((w0>>9)&7)|((w0>>14)&0x1ff8)|((w0&6)<<12);
    const uint32_t bytes=half?(single?2:8):indexed||single?1:4,row_bytes=t.width*bytes;
    const uint32_t stride=strided?(stride_bits+1)*4:((t.width+7)&~7u)*bytes;
    if(stride<row_bytes||uint64_t(w2)+uint64_t(t.height-1)*stride+row_bytes>0x100000000ull)
        stop("GXM texture stride or address range is invalid");
    static_assert(sizeof(std::array<uint8_t,4>)==4);
    std::array<std::array<uint8_t,4>,256> colors;
    if(indexed){
        const uint32_t palette=(w3&0x3ffffffu)<<6;
        for(uint32_t i=0;i<256;i++){
            const uint32_t v=m.read(palette+4*i,4);
            colors[i]={uint8_t(v),uint8_t(v>>8),uint8_t(v>>16),uint8_t(v>>24)};
        }
    }
    if(half){
        t.halves.resize(size_t(t.width)*t.height);
        for(uint32_t y=0;y<t.height;y++){
            const uint8_t* row=m.ptr(w2+y*stride,row_bytes);
            auto* dst=t.halves.data()+size_t(y)*t.width;
            for(uint32_t x=0;x<t.width;x++)for(unsigned k=0;k<4;k++){
                uint16_t value=order[k]==4?0x3c00u:0;
                if(order[k]<4)std::memcpy(&value,row+bytes*x+2*order[k],2);
                dst[x][k]=value;
            }
        }
        return t;
    }
    t.texels.resize(size_t(t.width)*t.height);
    for(uint32_t y=0;y<t.height;y++){
        const uint8_t* row=m.ptr(w2+y*stride,row_bytes);
        auto* dst=t.texels.data()+size_t(y)*t.width;
        if(indexed)for(uint32_t x=0;x<t.width;x++)dst[x]=colors[row[x]];
        else for(uint32_t x=0;x<t.width;x++)for(unsigned k=0;k<4;k++)
            dst[x][k]=order[k]<4?row[bytes*x+order[k]]:order[k]==4?uint8_t(255):uint8_t(0);
    }
    return t;
}
// Normalized (u,v) with texel centres at half-integers (GL convention); bilinear weights
// and the result are evaluated in double. The hardware filter's fixed-point weight
// precision is not reproduced; the value is then rounded to the query's F16 or F32 store.
// F16 texels are exact in double and filtered the same way (shortcut: not hardware-verified).
std::array<double,4> sample(const Texture& t,double u,double v){
    auto wrap=[](int64_t i,uint32_t size,uint32_t mode){
        if(mode==2)return uint32_t(std::clamp<int64_t>(i,0,int64_t(size)-1));
        const int64_t r=i%int64_t(size);return uint32_t(r<0?r+size:r);
    };
    // Unscaled U8 bytes or exact F16 values; U8 is divided by 255 after filtering.
    auto texel=[&](int64_t x,int64_t y){
        const size_t i=size_t(wrap(y,t.height,t.v_mode))*t.width+wrap(x,t.width,t.u_mode);
        std::array<double,4> p;
        for(unsigned k=0;k<4;k++)p[k]=t.halves.empty()?double(t.texels[i][k]):usse_f16(t.halves[i][k]);
        return p;
    };
    const double scale=t.halves.empty()?255.0:1.0;
    const double x=u*t.width,y=v*t.height;
    if(!(std::abs(x)<0x1p62&&std::abs(y)<0x1p62))throw Fault("GXM texture coordinate outside the supported range");
    std::array<double,4> out{};
    if(!t.linear){
        const auto p=texel(int64_t(std::floor(x)),int64_t(std::floor(y)));
        for(unsigned k=0;k<4;k++)out[k]=p[k]/scale;
        return out;
    }
    const double fx=x-0.5,fy=y-0.5,x0=std::floor(fx),y0=std::floor(fy),ax=fx-x0,ay=fy-y0;
    const auto p00=texel(int64_t(x0),int64_t(y0)),p10=texel(int64_t(x0)+1,int64_t(y0));
    const auto p01=texel(int64_t(x0),int64_t(y0)+1),p11=texel(int64_t(x0)+1,int64_t(y0)+1);
    for(unsigned k=0;k<4;k++)
        out[k]=((p00[k]*(1-ax)+p10[k]*ax)*(1-ay)+(p01[k]*(1-ax)+p11[k]*ax)*ay)/scale;
    return out;
}
// Compiled primaries take register files only. Bind decoded samplers to this
// draw on the rendering thread, restoring the previous draw even on a Fault.
struct DrawSamplers {
    std::array<std::optional<Texture>,16> units;
    static inline thread_local const DrawSamplers* active=nullptr;
    const DrawSamplers* previous=active;
    DrawSamplers(){active=this;}
    DrawSamplers(const DrawSamplers&)=delete;
    DrawSamplers& operator=(const DrawSamplers&)=delete;
    ~DrawSamplers(){active=previous;}
};

uint32_t blend_u8(uint32_t info,uint32_t source,uint32_t destination){
    auto lane=[](uint32_t v,unsigned i){return double((v>>(8*i))&0xff)/255.0;};
    uint32_t result=0;
    for(unsigned i=0;i<4;i++){
        const bool alpha=i==3;
        const uint32_t func=(info>>(alpha?12:8))&15,src=(info>>(alpha?24:16))&15,dst=(info>>(alpha?28:20))&15;
        const double s=lane(source,i),d=lane(destination,i),sa=lane(source,3),da=lane(destination,3);
        auto factor=[&](uint32_t f){
            switch(f){case 0:return 0.0;case 1:return 1.0;case 2:return s;case 3:return 1.0-s;case 4:return sa;
                case 5:return 1.0-sa;case 6:return d;case 7:return 1.0-d;case 8:return da;default:return 1.0-da;}
        };
        double value;
        switch(func){
            case 0:value=s;break;
            case 1:value=s*factor(src)+d*factor(dst);break;
            case 2:value=s*factor(src)-d*factor(dst);break;
            case 3:value=d*factor(dst)-s*factor(src);break;
            case 4:value=std::min(s,d);break;
            default:value=std::max(s,d);break;
        }
        result|=uint32_t(std::nearbyint(std::clamp(value,0.0,1.0)*255.0))<<(8*i);
    }
    return result;
}

static void rasterise_draw(Machine& m,Cpu& c,uint32_t ctx,uint32_t primitive,uint32_t index_format,uint32_t indices,uint32_t count);
void draw(Machine& m,Cpu& c,uint32_t ctx,uint32_t primitive,uint32_t index_format,uint32_t indices,uint32_t count){
    const auto start=std::chrono::steady_clock::now();
    struct Account {Machine& m;std::chrono::steady_clock::time_point start;
        ~Account(){m.gxm.draw_host_microseconds+=uint64_t(std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-start).count());}} account{m,start};
    rasterise_draw(m,c,ctx,primitive,index_format,indices,count);
}
static void rasterise_draw(Machine& m,Cpu& c,uint32_t ctx,uint32_t primitive,uint32_t index_format,uint32_t indices,uint32_t count){
    auto& gxm=m.gxm;auto& context=gxm.contexts.at(ctx);
    auto stop=[&](const char* reason){m.fault(c.r[15],ctx,reason);};
    // SceGxmPrimitiveType: TRIANGLES 0, TRIANGLE_STRIP 0x0c000000, TRIANGLE_FAN 0x10000000.
    if(primitive!=0&&primitive!=0x0c000000&&primitive!=0x10000000)stop("GXM primitive type is not implemented");
    if(index_format!=0&&index_format!=0x01000000)stop("GXM index format is invalid");
    // sceGxmSetCullMode stores SceGxmCullMode (NONE 0, CW 1, CCW 2) in bits 0-1 of +532.
    // shortcut (inferred from the Vita3K renderer, not hardware-verified): winding is
    // judged on the surface (y down) in submitted order, strips alternating as below,
    // and CW culls clockwise triangles there.
    const uint32_t cull_flags=m.read(ctx+532,4)&0x10003,cull=cull_flags&3;
    if(cull_flags&0x10000||cull==3){
        char detail[96];
        std::snprintf(detail,sizeof detail,"GXM disabled viewport or cull mode (flags 0x%x) is not implemented",cull_flags);
        stop(detail);
    }
    const uint32_t front=m.read(ctx+452,4),front_stencil=m.read(ctx+460,4);
    if(front&0x38000)stop("GXM front polygon modes other than fill are not implemented");
    // libgxm 3.74 0x810070dc reads the back state only when +0x1c4 bit 0x800 is set.
    if(front&0x800)stop("GXM two-sided depth and stencil state is not implemented");
    // sceGxmSetFrontStencilFunc (0x8100a814) packs func<<25, fail, depth-fail and pass ops
    // <<22/<<19/<<16 and both masks into +0x1cc; any state but ALWAYS with KEEP ops sets
    // +0x1c4 bit 0x100.
    if(front&0x100||(front_stencil>>16)!=0xe00)stop("GXM stencil testing is not implemented");
    // SceGxmDepthFunc in bits 22-24 (NEVER 0 ... ALWAYS 7); bit 20 disables depth writes.
    const uint32_t depth_func=(front>>22)&7;const bool depth_write=!(front&0x100000);
    const bool depth_active=depth_func!=7||depth_write;
    const uint32_t vobject=m.read(ctx+vertex_program,4),fobject=m.read(ctx+fragment_program,4);
    const auto vp=program(m,c,vobject),fp=program(m,c,fobject);
    const auto vsa=uniforms(m,c,vp,m.read(ctx+636,4)),fsa=uniforms(m,c,fp,m.read(ctx+156,4));
    // GXP +0x1c/+0x20 hold four texture-use bits per unit for either stage (the same words
    // SceGxm 0x81004330 tests). Vertex programs read their own units (ctx+0x2c0) by SMP.
    const uint64_t vertex_units=m.read(vp.address+0x1c,4)|uint64_t(m.read(vp.address+0x20,4))<<32;
    if(vertex_units&0x1111111111111111ull)stop("GXM vertex programs with non-dependent texture reads are not implemented");
    // Vertex outputs: position in o0-o3, then COLOR0 and COLOR1 (four F32 each), then
    // TEXCOORD0-9 by three vo2 bits each (xy, z, w). The layout must reproduce the program's
    // own output count; fog, point size and clip outputs stop. SceGxm 3.74 0x8100a4f8 loads
    // varyings +0x10, +0x14 and +0x18 into one vertex-output state block (+0x20c, +0x21c,
    // +0x220). Programs with a +0x18 bit still write that TEXCOORD as F32 in the F32 layout;
    // its value is kept at F16 precision (round to nearest even) for iteration.
    const uint32_t outputs=m.read(vp.varyings+19,1),vo1=m.read(vp.varyings+16,4)&0xffffffu;
    const uint32_t vo2=m.read(vp.varyings+20,4),packed=m.read(vp.varyings+24,4);
    if(outputs<4||outputs>vp.code->output)stop("GXP vertex output count is inconsistent");
    if(!(vo1&0x1000))stop("GXP vertex program without a position output is not implemented");
    if(vo1&~0x1c00u)stop("GXP vertex fog, point size, clip or unknown outputs are not implemented");
    if(vo2>>30)stop("GXP vertex output descriptor has unknown TEXCOORD bits");
    std::array<std::pair<uint32_t,uint32_t>,12> source{};  // {offset in varyings, components}: COLOR0, COLOR1, TEXCOORD0-9
    uint32_t at=4;std::vector<unsigned> written;std::vector<bool> half_output(outputs);
    if(packed>>10)stop("GXP vertex output descriptor has unknown half TEXCOORD bits");
    for(unsigned i=0;i<2;i++)if(vo1&(0x800u>>i)){source[i]={at-4,4};at+=4;}
    for(unsigned i=0;i<10;i++){
        const uint32_t info=(vo2>>(3*i))&7;
        if(!info)continue;
        if(info!=1&&info!=3&&info!=7)stop("GXP vertex TEXCOORD component selections other than xy, xyz and xyzw are not implemented");
        source[2+i]={at-4,info==1?2u:info==3?3u:4u};
        if((packed>>i)&1)for(uint32_t k=0;k<source[2+i].second&&at+k<outputs;k++)half_output[at+k]=true;
        at+=source[2+i].second;
        written.push_back(i);
    }
    if(at!=outputs)stop("GXP vertex output layout does not match its output count");
    for(unsigned i=0;i<10;i++)if((packed>>i)&1&&!((vo2>>(3*i))&7))stop("GXP half TEXCOORD bit names an output the program does not write");
    // Fragment inputs: each descriptor iterates one vertex output into consecutive PA
    // registers as F32, or as F16 pairs. Texture-query iterators, sprite coordinates,
    // position, fog and other formats stop.
    struct Input {uint32_t offset,components,pa;bool half;uint32_t written;bool perspective;};
    struct Query {uint32_t offset,unit,pa;bool half;Texture texture;};
    std::vector<Input> iterated;std::vector<Query> queries;
    const uint32_t inputs=m.read(fp.varyings+12,2);
    if(m.read(fp.varyings+8,1))stop("GXP fragment output start other than PA0 is not implemented");
    auto texcoord=[&](uint32_t n){
        // The patcher's routing (fragment object +88) names the vertex program's n-th written TEXCOORD.
        const uint32_t route=m.read(fobject+88+n,1);
        if(route>=written.size())stop("GXP fragment TEXCOORD routing names a vertex output that is not written");
        return 2+written[route];
    };
    const uint64_t units=m.read(fp.address+0x1c,4)|uint64_t(m.read(fp.address+0x20,4))<<32;
    DrawSamplers samplers;
    for(unsigned unit=0;unit<16;unit++)
        if((units>>(4*unit))&2)samplers.units[unit]=texture(m,c,ctx+160+16*unit);
    for(uint32_t i=0,pa=0;i<inputs;i++){
        // Descriptor: attribute word, sampler resource, register sizes (bits 4-5 iterator,
        // 6-7 texture query) and the query's component format.
        const uint32_t entry=fp.varyings+16+m.read(fp.varyings+16,4)+16*i;
        const uint32_t attribute=m.read(entry,4),resource=m.read(entry+4,4),size=m.read(entry+8,4),component=m.read(entry+12,4);
        if(attribute&~0x7ed0ff1fu||size&~0xf0u)stop("GXP fragment input descriptor has unaudited bits");
        const uint32_t id=attribute&0x4000f000u,query=attribute&0x40fu;
        if(id!=0xf000){
            // A PA iterator: one vertex output, F32 or F16 pairs.
            // The attribute word is laid out like an SGX PDS DOUTI word: bits 0-3 name the texture
            // issue and bits 12-15 the iterator (USE) issue; SceGxm passes it through. Bits 25-27
            // are zero in descriptors without an iterator, and 26-27 are set on every iterator.
            // shortcut: bit 25 is taken as the iterator's perspective correction, so a clear bit
            // iterates in screen space; this reading is structural, not hardware-verified.
            if((attribute&0x0c000000u)!=0x0c000000u)stop("GXP fragment iterator descriptor has unaudited bits");
            const bool perspective=attribute&0x02000000u;
            const uint32_t type=attribute&0x30100000u,components=((attribute>>22)&3)+1;
            unsigned slot;
            if(id==0xa000||id==0xb000)slot=id==0xa000?0:1;
            else if(id<=0x9000)slot=texcoord(id>>12);
            else{stop("GXP fragment position, fog or sprite-coordinate inputs are not implemented");return;}
            const bool color=slot<2,half=type==0x20000000u;
            if(!half&&type!=(color?0x100000u:0u))stop("GXP fragment input formats other than F32 and F16 are not implemented");
            const uint32_t registers=((size>>4)&3)+1;
            if(registers!=(half?(components+1)/2:components))stop("GXP fragment input register count does not match its format");
            // An F16 iterator may name more components than the vertex program writes (Paf
            // reads TEXCOORD0.xyzw after writing xyz). Their iterated value is unaudited, so
            // those lanes carry an F16 NaN: every F16 conversion of it stops.
            if(source[slot].second<components&&(!half||!source[slot].second)){
                char detail[160];
                std::snprintf(detail,sizeof detail,"GXP fragment input reads a vertex output the vertex program does not write"
                              " (output %u: %u written, %u read; vertex GUID %08x, fragment GUID %08x)",
                              slot,source[slot].second,components,m.read(vp.address+12,4),m.read(fp.address+12,4));
                stop(detail);
            }
            if(pa+registers>fp.code->primary)stop("GXP fragment inputs exceed the program's primary registers");
            iterated.push_back({source[slot].first,components,pa,half,std::min(components,source[slot].second),perspective});pa+=registers;
        }else if(attribute&0x3ec00000u||size&0x30)stop("GXP fragment descriptor without an iterator has iterator state");
        if(query!=0xf){
            // A non-dependent texture query: the iterator samples texture unit `resource` at
            // TEXCOORDn.xy and stores four F16 or F32 components.
            if((attribute&0xb10u)!=0x900u)stop("GXP projected, centroid or point-coordinate texture queries are not implemented");
            if(query&0x400)stop("GXP point-coordinate texture queries are not implemented");
            if(resource>15||!((units>>(4*resource))&1))stop("GXP texture query names a unit without a non-dependent read");
            if(component&~0x30u||((component>>4)&3)<2)stop("GXP texture query component formats other than F16x4 and F32x4 are not implemented");
            const bool half=((component>>4)&3)==2;
            const uint32_t registers=((size>>6)&3)+1,slot=texcoord(query);
            if(registers!=(half?2u:4u))stop("GXP texture query register count does not match its format");
            if(source[slot].second<2)stop("GXP texture query coordinates need two components");
            if(pa+registers>fp.code->primary)stop("GXP fragment inputs exceed the program's primary registers");
            queries.push_back({source[slot].first,resource,pa,half,texture(m,c,ctx+160+16*resource)});pa+=registers;
        }else if(attribute&0xb10u||resource||component||size&0xc0)stop("GXP fragment descriptor without a texture query has query state");
    }
    // Output register format (+100): UCHAR4 (1) converts the program's F16x4 output for an
    // A8B8G8R8 surface; an F16F16F16F16 surface stores it unchanged, declared (0) or HALF4 (5).
    const uint32_t format=m.read(fobject+100,4),pixel_bytes=context.pixel_bytes;
    if(m.read(fp.varyings+10,1)!=1||m.read(fp.varyings+11,1)!=4||(pixel_bytes==4?format!=1:format!=0&&format!=5))
        stop("GXM fragment output conversions other than F16x4 to UCHAR4 or HALF4 are not implemented");
    // Blend info copied by the patcher (+104). With UCHAR4 output, SceGxm emits one
    // sum-of-products operation; it is evaluated here per SceGxmBlendInfo.
    const uint32_t blend_copy=m.read(fobject+104,4),blend=blend_copy?m.read(blend_copy,4):0;
    if(blend_copy&&(blend&0xff)!=15)stop("GXM partial color write masks are not implemented");
    if(blend_copy&&pixel_bytes!=4)stop("GXM blending into F16 color surfaces is not implemented");
    // The program leaves these result lanes undefined (see usse.py primary_program): the
    // hardware result is leftover temporary data, so any stored value is a possible one.
    // shortcut (inferred, not hardware-verified): an undefined alpha alone, unblended,
    // keeps the surface's alpha; undefined color lanes or blending stop.
    const uint32_t undefined=fp.code->undefined_lanes;
    if(undefined&&(undefined!=8||blend_copy)){
        char detail[128];
        std::snprintf(detail,sizeof detail,"GXM fragment program leaves result lanes 0x%x undefined (blend info 0x%08x)",
                      undefined,blend_copy?blend:0u);
        stop(detail);
    }
    const bool keep_alpha=undefined==8;
    for(unsigned shift:{16u,20u,24u,28u})if(blend_copy&&((blend>>shift)&15)>9)stop("GXM saturating blend factors are not implemented");
    // Attributes: F32 components land in PA[regIndex...]; registers the program reads beyond
    // componentCount need patcher fill code that is not implemented.
    const uint32_t attributes=m.read(vobject+88,4),attribute_count=m.read(vobject+92,4),stream_info=m.read(vobject+96,4);
    const uint32_t bitmap=vp.varyings;
    auto used=[&](uint32_t reg){return (m.read(bitmap+4*(reg>>5),4)>>(reg&31))&1;};
    for(uint32_t i=0;i<attribute_count;i++){
        const uint32_t a=attributes+8*i,components=m.read(a+5,1),reg=m.read(a+6,2);
        if(m.read(a+4,1)!=9)stop("GXM vertex attribute format other than F32 is not implemented");
        for(uint32_t k=components;k<4;k++)if(used(reg+k))stop("GXM vertex attribute component fill is not implemented");
        if(m.read(stream_info+4*m.read(a,2)+2,2)>1)stop("GXM instanced vertex streams are not implemented");
    }
    const bool wide=index_format!=0;
    if(!gxm.mapped(indices,count*(wide?4:2),1))stop("GXM index buffer is not GPU-readable mapped memory");
    const double x_offset=std::bit_cast<float>(m.read(ctx+496,4)),x_scale=std::bit_cast<float>(m.read(ctx+500,4));
    const double y_offset=std::bit_cast<float>(m.read(ctx+504,4)),y_scale=std::bit_cast<float>(m.read(ctx+508,4));
    const double z_offset=std::bit_cast<float>(m.read(ctx+512,4)),z_scale=std::bit_cast<float>(m.read(ctx+516,4));
    // A stop inside compiled shader code names the stage, guest GXP address and GUID.
    auto execute=[&](const Program& p,const char* stage,std::span<uint32_t> primary,std::span<const uint32_t> secondary,std::span<uint32_t> output){
        try{p.code->execute(primary,secondary,output);}
        catch(const Fault& error){
            char detail[96];
            std::snprintf(detail,sizeof detail,"GXP %s program at 0x%08x (GUID %08x) stopped: ",stage,p.address,m.read(p.address+12,4));
            m.fault(c.r[15],p.address,(detail+std::string(error.what())).c_str());
        }
    };
    std::vector<uint32_t> pa(vp.code->primary),out(vp.code->output);
    auto shade_vertex=[&](uint32_t index){
        std::fill(pa.begin(),pa.end(),0u);std::fill(out.begin(),out.end(),0u);
        for(uint32_t i=0;i<attribute_count;i++){
            const uint32_t a=attributes+8*i,stream=m.read(a,2),components=m.read(a+5,1),reg=m.read(a+6,2);
            const uint32_t stride=m.read(stream_info+4*stream,2);
            const uint64_t address=uint64_t(m.read(ctx+streams+4*stream,4))+uint64_t(index)*stride+m.read(a+2,2);
            if(address+4*components>0x100000000ull||!gxm.mapped(uint32_t(address),4*components,1))stop("GXM vertex stream is not GPU-readable mapped memory");
            if(reg+components>pa.size())stop("GXM vertex attribute exceeds the program's primary registers");
            for(uint32_t k=0;k<components;k++)pa[reg+k]=m.read(uint32_t(address)+4*k,4);
        }
        execute(vp,"vertex",pa,vsa,out);gxm.vertices++;
        Clipped v{{std::bit_cast<float>(out[0]),std::bit_cast<float>(out[1]),std::bit_cast<float>(out[2]),std::bit_cast<float>(out[3])},{}};
        for(uint32_t k=4;k<outputs;k++)
            v.varyings.push_back(std::bit_cast<float>(half_output[k]?usse_unpack_f16(usse_pack_f16(out[k])):out[k]));
        return v;
    };
    // shortcut (inferred, not hardware-verified): x and y beyond the clip volume
    // rasterise directly in screen space, bounded by the surface and region clip.
    // Screen-space edges and perspective-correct weights of the unclipped triangle
    // give each covered pixel the same values as clipping against those planes.
    // Window positions past +/-2^20 pixels stop (the SGX guard band extent is unknown).
    auto project=[&](const Clipped& clipped){
        const auto [x,y,z,w]=clipped.position;
        if(!(w>0)){
            char detail[160];
            std::snprintf(detail,sizeof detail,"GXM primitive vertex with w <= 0 after clipping (clip position %g %g %g %g)",x,y,z,w);
            stop(detail);
        }
        Vertex v{};
        v.inverse_w=1.0/w;
        v.x=x_offset+x_scale*x*v.inverse_w;
        v.y=y_offset+y_scale*y*v.inverse_w;
        v.z=z_offset+z_scale*z*v.inverse_w;
        if(!(std::fabs(v.x)<=0x1p20&&std::fabs(v.y)<=0x1p20))stop("GXM window position beyond the guard band is not implemented");
        v.varyings=clipped.varyings;
        return v;
    };
    std::vector<Clipped> shaded;
    {
        DrawSamplers vertex_samplers;
        for(unsigned unit=0;unit<16;unit++)
            if((vertex_units>>(4*unit))&2)vertex_samplers.units[unit]=texture(m,c,ctx+0x2c0+16*unit);
        for(uint32_t i=0;i<count;i++)shaded.push_back(shade_vertex(m.read(indices+i*(wide?4:2),wide?4:2)));
    }
    // Triangles keep their submitted winding, three projected vertices each.
    // shortcut (inferred, not hardware-verified): a triangle crossing the near
    // (z = -w) or far (z = w) plane is clipped in clip space (Sutherland-Hodgman) and
    // fanned from its first remaining vertex. With the default viewport these planes
    // are window depth 0 and 1. New vertices interpolate position and outputs linearly
    // in clip space, which keeps perspective-correct iteration exact; new F16 outputs
    // round to F16 again. Clipping a draw with screen-space iterators stops.
    std::vector<Vertex> vertices;
    std::vector<std::optional<Vertex>> projected(shaded.size());
    auto inside=[](const Clipped& v){return v.position[3]>0&&std::fabs(v.position[2])<=v.position[3];};
    auto emit=[&](uint32_t i0,uint32_t i1,uint32_t i2){
        const std::array<uint32_t,3> corner{i0,i1,i2};
        if(std::all_of(corner.begin(),corner.end(),[&](uint32_t i){return inside(shaded[i]);})){
            for(uint32_t i:corner){
                if(!projected[i])projected[i]=project(shaded[i]);
                vertices.push_back(*projected[i]);
            }
            return;
        }
        for(const auto& input:iterated)
            if(!input.perspective)stop("GXM near/far clipping with screen-space iterated outputs is not implemented");
        std::vector<Clipped> polygon{shaded[i0],shaded[i1],shaded[i2]};
        for(const double side:{-1.0,1.0}){
            // Signed distance inside the plane: w + z (near) or w - z (far).
            auto distance=[&](const Clipped& v){return v.position[3]-side*v.position[2];};
            std::vector<Clipped> next;
            for(size_t i=0;i<polygon.size();i++){
                const auto& p=polygon[i];const auto& q=polygon[(i+1)%polygon.size()];
                const double dp=distance(p),dq=distance(q);
                if(dp>=0)next.push_back(p);
                if((dp>=0)==(dq>=0))continue;
                const double t=dp/(dp-dq);
                auto mix=[&](double from,double to){return from==to?from:from+t*(to-from);};
                Clipped r;
                for(unsigned k=0;k<4;k++)r.position[k]=mix(p.position[k],q.position[k]);
                // The new vertex lies on the plane: its depth is exactly -w or w.
                r.position[2]=side<0?-r.position[3]:r.position[3];
                for(size_t k=0;k<p.varyings.size();k++){
                    const float from=p.varyings[k],to=q.varyings[k];
                    float value=std::bit_cast<uint32_t>(from)==std::bit_cast<uint32_t>(to)?from:float(mix(from,to));
                    if(half_output[4+k])value=std::bit_cast<float>(usse_unpack_f16(usse_pack_f16(std::bit_cast<uint32_t>(value))));
                    r.varyings.push_back(value);
                }
                next.push_back(std::move(r));
            }
            polygon=std::move(next);
            if(polygon.size()<3)return;
        }
        const Vertex first=project(polygon[0]);
        for(size_t i=1;i+1<polygon.size();i++){
            vertices.push_back(first);vertices.push_back(project(polygon[i]));vertices.push_back(project(polygon[i+1]));
        }
    };
    // A fan shares its first vertex; odd strip triangles swap their first two vertices,
    // so every triangle keeps the winding the cull mode judges.
    if(primitive==0)for(uint32_t i=0;i+2<count;i+=3)emit(i,i+1,i+2);
    else if(primitive==0x10000000)for(uint32_t i=0;i+2<count;i++)emit(0,i+1,i+2);
    else for(uint32_t i=0;i+2<count;i++)i%2?emit(i+1,i,i+2):emit(i,i+1,i+2);
    std::vector<uint32_t> fpa(fp.code->primary);
    uint8_t* const surface=m.ptr(context.color,pixel_bytes*(context.stride*(context.height-1)+context.width),true);
    // F16 lanes R, G, B and A land in the half each swizzle names (ABGR is the identity).
    static constexpr std::array<std::array<uint8_t,4>,4> half_positions{{{0,1,2,3},{2,1,0,3},{3,2,1,0},{1,2,3,0}}};
    const auto& positions=half_positions[context.swizzle];
    auto store=[&](uint8_t* at,uint64_t pixel){
        if(!keep_alpha){std::memcpy(at,&pixel,pixel_bytes);return;}
        const auto* bytes=reinterpret_cast<const uint8_t*>(&pixel);
        // A8B8G8R8 keeps byte 3; F16 keeps the half its swizzle assigns to alpha.
        if(pixel_bytes==4)std::memcpy(at,bytes,3);
        else for(unsigned k=0;k<4;k++)if(k!=positions[3])std::memcpy(at+2*k,bytes+2*k,2);
    };
    const auto& target=gxm.render_targets.at(context.target);
    const auto width=std::min(context.width,target.width);
    const auto height=std::min(context.height,target.height);
    // shortcut (inferred, not hardware-verified): window depth is interpolated linearly
    // in screen space at each pixel center and compared as F32 against one F32 sample.
    float* depth_buffer=nullptr;
    if(depth_active){
        if(target.msaa)stop("GXM depth testing on multisampled render targets is not implemented");
        for(const auto& v:vertices)if(!(v.z>=0&&v.z<=1))stop("GXM window depth outside [0, 1] is not implemented");
        if(!context.depth_ready){context.depth.assign(size_t(target.width)*target.height,context.background_depth);context.depth_ready=true;}
        depth_buffer=context.depth.data();
    }
    auto depth_test=[&](int x,int y,double z0,double z1,double z2,int64_t w0,int64_t w1,int64_t w2,double total){
        if(!depth_buffer)return true;
        float& stored=depth_buffer[size_t(y)*target.width+size_t(x)];
        const float z=float((w0*z0+w1*z1+w2*z2)/total);
        bool pass;
        switch(depth_func){
            case 0:pass=false;break;case 1:pass=z<stored;break;case 2:pass=z==stored;break;case 3:pass=z<=stored;break;
            case 4:pass=z>stored;break;case 5:pass=z!=stored;break;case 6:pass=z>=stored;break;default:pass=true;break;
        }
        if(pass&&depth_write)stored=z;
        return pass;
    };
    // Region clip (+0x1e8/+0x1ec, inclusive 32-pixel tiles): OUTSIDE keeps the tiles inside.
    const uint32_t region=m.read(ctx+0x1e8,4),region_y=m.read(ctx+0x1ec,4);
    int clip_x0=0,clip_y0=0,clip_x1=int(width)-1,clip_y1=int(height)-1;
    if((region&0xc0000000u)==0x80000000u){
        clip_x0=int((region>>16)&0xff)*32;clip_x1=std::min(clip_x1,int(region&0xff)*32+31);
        clip_y0=int((region_y>>16)&0xff)*32;clip_y1=std::min(clip_y1,int(region_y&0xff)*32+31);
    }else if(region&0xc0000000u)stop("GXM region clip modes other than none and outside are not implemented");
    // For constant finite F32 inputs, positive perspective weights cannot
    // cancel. The double interpolation rounds back to that same F32 before
    // optional F16 packing. Compare bits to distinguish signed zeros.
    auto constant_inputs=[&]{
        if(!queries.empty())return false;
        if(iterated.empty())return true;
        if(std::fegetround()!=FE_TONEAREST)return false;
        for(const auto& v:vertices){
            if(!(v.inverse_w>0&&std::isfinite(v.inverse_w)))return false;
            for(const auto& input:iterated)for(uint32_t k=0;k<input.written;k++){
                const auto n=input.offset+k;
                const float value=v.varyings[n];
                if(!std::isfinite(value)||std::bit_cast<uint32_t>(value)!=std::bit_cast<uint32_t>(vertices.front().varyings[n]))
                    return false;
            }
        }
        return true;
    };
    // Samplers are immutable for this draw. Keep shading lazy for
    // clipped draws and blend the packed result per destination.
    const bool constant_color=constant_inputs();
    std::optional<uint64_t> uniform_color;
    auto rasterize=[&](const Vertex& a,const Vertex& b,const Vertex& d){
        // shortcut: 8 subpixel bits and a top-left fill rule; SGX rasterization rules are not hardware-verified.
        auto fixed=[](double v){return int64_t(std::llround(v*256.0));};
        const int64_t ax=fixed(a.x),ay=fixed(a.y),bx=fixed(b.x),by=fixed(b.y),dx=fixed(d.x),dy=fixed(d.y);
        int64_t area=(bx-ax)*(dy-ay)-(by-ay)*(dx-ax);
        // A positive area is clockwise on the surface.
        if(!area||(cull==1&&area>0)||(cull==2&&area<0))return;
        const bool flip=area<0;
        auto edge=[&](int64_t x0,int64_t y0,int64_t x1,int64_t y1,int64_t px,int64_t py){
            int64_t e=(x1-x0)*(py-y0)-(y1-y0)*(px-x0);
            return flip?-e:e;
        };
        auto top_left=[&](int64_t x0,int64_t y0,int64_t x1,int64_t y1){
            if(flip){std::swap(x0,x1);std::swap(y0,y1);}
            return (y0==y1&&x1<x0)||(y1<y0);
        };
        const bool t0=top_left(bx,by,dx,dy),t1=top_left(dx,dy,ax,ay),t2=top_left(ax,ay,bx,by);
        const int x0=int(std::max<int64_t>(clip_x0,std::min({ax,bx,dx})>>8)),x1=int(std::min<int64_t>(clip_x1,std::max({ax,bx,dx})>>8));
        const int y0=int(std::max<int64_t>(clip_y0,std::min({ay,by,dy})>>8)),y1=int(std::min<int64_t>(clip_y1,std::max({ay,by,dy})>>8));
        const double total=double(flip?-area:area);
        auto shade=[&](int64_t w0,int64_t w1,int64_t w2){
            const double l0=w0/total,l1=w1/total,l2=w2/total;
            const double q=l0*a.inverse_w+l1*b.inverse_w+l2*d.inverse_w;
            std::fill(fpa.begin(),fpa.end(),0u);
            for(const auto& input:iterated)for(uint32_t k=0;k<input.components;k++){
                if(k>=input.written){fpa[input.pa+k/2]|=0x7e00u<<(16*(k&1));continue;}
                const uint32_t n=input.offset+k;
                // shortcut: perspective-correct interpolation in double, rounded once to F32 (and
                // then to F16 for an F16 iterator); SGX iterator precision is not hardware-verified.
                const uint32_t value=std::bit_cast<uint32_t>(float(input.perspective?
                    (l0*a.varyings[n]*a.inverse_w+l1*b.varyings[n]*b.inverse_w+l2*d.varyings[n]*d.inverse_w)/q:
                    l0*a.varyings[n]+l1*b.varyings[n]+l2*d.varyings[n]));
                if(input.half)fpa[input.pa+k/2]|=uint32_t(usse_pack_f16(value))<<(16*(k&1));
                else fpa[input.pa+k]=value;
            }
            for(const auto& query:queries){
                double coordinate[2];
                for(unsigned k=0;k<2;k++){
                    const uint32_t n=query.offset+k;
                    coordinate[k]=float((l0*a.varyings[n]*a.inverse_w+l1*b.varyings[n]*b.inverse_w+l2*d.varyings[n]*d.inverse_w)/q);
                }
                const auto texel=sample(query.texture,coordinate[0],coordinate[1]);
                for(unsigned k=0;k<4;k++){
                    const uint32_t value=std::bit_cast<uint32_t>(float(texel[k]));
                    if(query.half)fpa[query.pa+k/2]|=uint32_t(usse_pack_f16(value))<<(16*(k&1));
                    else fpa[query.pa+k]=value;
                }
            }
            execute(fp,"fragment",fpa,fsa,{});
            // An undefined alpha is never converted: its half may hold any bits.
            if(pixel_bytes==4)return uint64_t(usse_pack_u8n_f16(fpa[0],keep_alpha?fpa[1]&0xffffu:fpa[1]));
            uint64_t pixel=0;
            for(unsigned k=0;k<4;k++)pixel|=uint64_t((fpa[k/2]>>(16*(k&1)))&0xffffu)<<(16*positions[k]);
            return pixel;
        };
        // For a uniform source with no blending, a covered row is one interval.
        // Each fixed-point edge changes by a constant per pixel. Intersect the
        // three integer intervals with the clipped row, retaining the same
        // top-left ties and the first covered sample for lazy shading.
        if(constant_color&&!blend_copy){
            if(x0>x1||y0>y1)return;
            const int64_t step=flip?256:-256;
            const int64_t d0=(dy-by)*step,d1=(ay-dy)*step,d2=(by-ay)*step;
            const int64_t px=int64_t(x0)*256+128;
            for(int y=y0;y<=y1;y++){
                const int64_t py=int64_t(y)*256+128;
                const int64_t w0=edge(bx,by,dx,dy,px,py),w1=edge(dx,dy,ax,ay,px,py),w2=edge(ax,ay,bx,by,px,py);
                int64_t first=x0,last=x1;
                auto intersect=[&](int64_t w,int64_t delta,bool inclusive){
                    const int64_t minimum=inclusive?0:1;
                    if(w<minimum){
                        if(delta<=0)return false;
                        first=std::max(first,x0+1+(minimum-1-w)/delta);
                    }else if(delta<0)last=std::min(last,x0+(w-minimum)/-delta);
                    return first<=last;
                };
                if(!intersect(w0,d0,t0)||!intersect(w1,d1,t1)||!intersect(w2,d2,t2))continue;
                if(depth_buffer){
                    for(int64_t x=first;x<=last;x++){
                        const int64_t offset=x-x0,e0=w0+offset*d0,e1=w1+offset*d1,e2=w2+offset*d2;
                        if(!depth_test(int(x),y,a.z,b.z,d.z,e0,e1,e2,total))continue;
                        if(!uniform_color)uniform_color=shade(e0,e1,e2);
                        store(surface+pixel_bytes*(size_t(y)*context.stride+size_t(x)),*uniform_color);
                        gxm.fragments++;
                    }
                    continue;
                }
                if(!uniform_color){
                    const auto offset=first-x0;
                    uniform_color=shade(w0+offset*d0,w1+offset*d1,w2+offset*d2);
                }
                const auto pixels=size_t(last-first+1);
                const uint64_t rgba=*uniform_color;
                auto* row=surface+pixel_bytes*(size_t(y)*context.stride+size_t(first));
                for(size_t i=0;i<pixels;i++)store(row+pixel_bytes*i,rgba);
                gxm.fragments+=pixels;
            }
            return;
        }
        for(int y=y0;y<=y1;y++)for(int x=x0;x<=x1;x++){
            const int64_t px=int64_t(x)*256+128,py=int64_t(y)*256+128;
            const int64_t w0=edge(bx,by,dx,dy,px,py),w1=edge(dx,dy,ax,ay,px,py),w2=edge(ax,ay,bx,by,px,py);
            if(w0<0||w1<0||w2<0||(!w0&&!t0)||(!w1&&!t1)||(!w2&&!t2))continue;
            if(!depth_test(x,y,a.z,b.z,d.z,w0,w1,w2,total))continue;
            uint64_t rgba;
            if(constant_color){
                if(!uniform_color)uniform_color=shade(w0,w1,w2);
                rgba=*uniform_color;
            }else rgba=shade(w0,w1,w2);
            uint8_t* const at=surface+pixel_bytes*(size_t(y)*context.stride+size_t(x));
            if(blend_copy){
                uint32_t destination;std::memcpy(&destination,at,4);
                rgba=blend_u8(blend,uint32_t(rgba),destination);
            }
            store(at,rgba);
            gxm.fragments++;
        }
    };
    for(size_t i=0;i+2<vertices.size();i+=3)rasterize(vertices[i],vertices[i+1],vertices[i+2]);
    m.memory_barrier();gxm.draws++;
}

// The guest display thread: deliver the oldest entry to the callback, then retire it.
void display_step(Machine& m,Cpu& c){
    auto& gxm=m.gxm;auto& thread=m.threads.at(m.current);
    if(gxm.display_busy){
        gxm.display_busy=false;gxm.display_queue.pop_front();gxm.displayed++;
        for(int waiter:gxm.display_waiters)if(m.threads.contains(waiter))m.threads.at(waiter).state=Thread::ready;
        gxm.display_waiters.clear();
    }
    if(gxm.display_queue.empty()){thread.state=Thread::waiting;return;}
    gxm.display_busy=true;
    c.r[0]=gxm.display_queue.front().slot;c.r[14]=Machine::host_thread_address;c.r[15]=gxm.parameters[2];
}
}

std::array<uint32_t,2> usse_sample_2d(unsigned unit,uint32_t u,uint32_t v){
    const auto* draw=DrawSamplers::active;
    if(!draw||unit>=draw->units.size()||!draw->units[unit])throw Fault("USSE SMP without a bound texture");
    const auto rgba=sample(*draw->units[unit],std::bit_cast<float>(usse_move_f32(u)),std::bit_cast<float>(usse_move_f32(v)));
    std::array<uint32_t,2> result{};
    for(unsigned k=0;k<4;k++)
        result[k/2]|=uint32_t(usse_pack_f16(std::bit_cast<uint32_t>(float(rgba[k]))))<<(16*(k&1));
    return result;
}

// The vertex form stores four F32 components. texture() admits only single-level
// textures with one shared filter, so the instruction's replaced LOD selects nothing.
std::array<uint32_t,4> usse_sample_2d_f32(unsigned unit,uint32_t u,uint32_t v){
    const auto* draw=DrawSamplers::active;
    if(!draw||unit>=draw->units.size()||!draw->units[unit])throw Fault("USSE SMP without a bound texture");
    const auto rgba=sample(*draw->units[unit],std::bit_cast<float>(usse_move_f32(u)),std::bit_cast<float>(usse_move_f32(v)));
    std::array<uint32_t,4> result{};
    for(unsigned k=0;k<4;k++)result[k]=std::bit_cast<uint32_t>(float(rgba[k]));
    return result;
}

void gxm_display_step(Machine& m,Cpu& c){display_step(m,c);}

int create_gxm_display_thread(Machine&);
void gxm_start_display_queue(Machine& m){
    auto& gxm=m.gxm;
    if(!gxm.parameters[2])return;
    gxm.display_slots=m.allocate(std::max(4u,(gxm.parameters[1]+1)*gxm.parameters[3]));
    // SceGxm 3.74 creates "SceGxmDisplayQueue" with priority 64 and a 4 KiB stack.
    gxm.display_thread=create_gxm_display_thread(m);
    m.threads.at(gxm.display_thread).state=Thread::waiting;
}

uint32_t gxm_scene_service(Machine& m,Cpu& c,const Import& im){
    const std::string_view name=im.name;
    auto& gxm=m.gxm;
    auto stop=[&](const char* reason){m.fault(c.r[15],im.nid,reason);};
    auto stack=[&](unsigned i){return m.read(c.r[13]+4*i,4);};
    const uint32_t ctx=c.r[0];
    auto block=[&]{m.threads.at(m.current).state=Thread::waiting;gxm.display_waiters.push_back(m.current);m.service_redirected=true;return 0u;};
    if(name=="sceGxmDisplayQueueAddEntry"){
        if(!gxm.initialized)return 0x805b0000;
        if(!c.r[0]||!c.r[1]||(gxm.parameters[3]&&!c.r[2]))return 0x805b0004;
        if(!m.kernel_objects->can_use_sync(m.current,c.r[0])||!m.kernel_objects->can_use_sync(m.current,c.r[1]))stop("GXM display queue sync object does not exist");
        if(!gxm.display_thread)stop("GXM display queue has no callback");
        // A full queue blocks the caller, which repeats the call when an entry retires.
        if(gxm.display_queue.size()>=std::max(1u,gxm.parameters[1]))return block();
        const uint32_t slot=gxm.display_slots+gxm.display_next*gxm.parameters[3];
        gxm.display_next=(gxm.display_next+1)%(gxm.parameters[1]+1);
        if(gxm.parameters[3])std::memcpy(m.ptr(slot,gxm.parameters[3],true),m.ptr(c.r[2],gxm.parameters[3]),gxm.parameters[3]);
        gxm.display_queue.push_back({slot,c.r[0],c.r[1]});
        auto& thread=m.threads.at(gxm.display_thread);
        if(thread.state==Thread::waiting&&!gxm.display_busy)thread.state=Thread::ready;
        return 0;
    }
    if(name=="sceGxmDisplayQueueFinish"){
        if(!gxm.initialized)return 0x805b0000;
        return gxm.display_queue.empty()?0u:block();
    }
    if(!ctx)return 0x805b0004;
    if(!gxm.contexts.contains(ctx))stop("GXM operation has no live immediate context");
    auto& context=gxm.contexts.at(ctx);
    const bool scene=m.read(ctx+in_scene,1);
    if(name=="sceGxmSetVertexProgram"||name=="sceGxmSetFragmentProgram"){
        m.write(ctx+(name=="sceGxmSetVertexProgram"?vertex_program:fragment_program),c.r[1],4);
        return 0;
    }
    if(name=="sceGxmSetFragmentTexture"){
        // SceGxm 3.74 0x81004444: the four control words, word 0 without bits 29-30, fill
        // slot ctx+160+16*index. The dirty bits it sets at +4 feed SceGxm's own command
        // generation, which the software GPU replaces.
        if(!c.r[2])return 0x805b0004;
        if(c.r[1]>15)return 0x805b0003;
        for(unsigned i=0;i<4;i++)m.write(ctx+160+16*c.r[1]+4*i,m.read(c.r[2]+4*i,4)&(i?~0u:~0x60000000u),4);
        return 0;
    }
    if(name=="sceGxmSetVertexTexture"){
        // SceGxm 3.74 0x81004330 checks the context and texture (0x805b0004), then the index
        // (0x805b0003). The base format (0x8101a84c) indexes the 0x8102200c table: halfword +8
        // bits 2-4 (0x8100bf74/0x8100c018) exclude YUV420/YUV422 and P4/P8 with 0x805b0009.
        // The other bases carry none of those bits. The four words then fill slot
        // ctx+0x2c0+16*index like the fragment setter, with the same dirty bits at +4.
        if(!c.r[2])return 0x805b0004;
        if(c.r[1]>15)return 0x805b0003;
        const uint32_t base=(m.read(c.r[2],4)&0x80000000u)|(m.read(c.r[2]+4,4)&0x1f000000u);
        for(uint32_t excluded:{0x90000000u,0x91000000u,0x92000000u,0x94000000u,0x95000000u})
            if(base==excluded)return 0x805b0009;
        for(unsigned i=0;i<4;i++)m.write(ctx+0x2c0+16*c.r[1]+4*i,m.read(c.r[2]+4*i,4)&(i?~0u:~0x60000000u),4);
        return 0;
    }
    if(name=="sceGxmReserveVertexDefaultUniformBuffer"||name=="sceGxmReserveFragmentDefaultUniformBuffer"){
        const bool vertex=name=="sceGxmReserveVertexDefaultUniformBuffer";
        if(!c.r[1])return 0x805b0004;
        if(!scene)return 0x805b0006;
        const uint32_t object=m.read(ctx+(vertex?vertex_program:fragment_program),4);
        if(!object)return 0x805b0008;
        const uint32_t size=4*m.read(m.read(object,4)+100,4),ring=ctx+(vertex?28:48),bound=vertex?636:156;
        m.ptr(c.r[1],4,true);
        if(!size){m.write(c.r[1],0,4);return 0;}
        // The work rings are consumed when each draw executes, so a wrap restarts at the ring base.
        const auto range=context.buffers[vertex?2:3];
        uint32_t at=(m.read(ring,4)+3)&~3u;
        if(at<range.base||uint64_t(at)+size>uint64_t(range.base)+range.size)at=range.base;
        if(size>range.size)return 0x805b000b;
        m.write(ring,at+size,4);m.write(ctx+bound,at,4);m.write(ctx+bound-24,at,4);m.write(c.r[1],at,4);
        return 0;
    }
    if(name=="sceGxmBeginScene"){
        if(scene)return 0x805b0007;
        const uint32_t target=c.r[2],color=stack(2),depth=stack(3);
        if(!target||!color)return 0x805b0004;
        // libgxm 3.74 masks the scene flags to their four bits (0x81004b0c) and stores them
        // at +0x4a8 (0x81004cf8) for the kick; they order vertex, fragment and transfer
        // work between scenes. Draws and transfers run at call time here, in order, so
        // every such dependency already holds.
        if(c.r[3]||stack(0))stop("GXM scene valid region or vertex sync are not implemented");
        if(!gxm.render_targets.contains(target))stop("GXM scene render target does not exist");
        for(unsigned i=1;i<4;i++)if(!gxm.mapped(context.buffers[i].base,context.buffers[i].size,1))stop("GXM context ring lacks a GPU-readable mapping");
        const auto ring=context.buffers[4];
        if(std::none_of(gxm.mappings.begin(),gxm.mappings.end(),[&](const auto& item){return item.second.kind==Gxm::MemoryKind::fragment_usse&&
            item.first<=ring.base&&uint64_t(ring.base)+ring.size<=uint64_t(item.first)+item.second.size;}))
            stop("GXM context fragment USSE ring lacks a fragment USSE mapping");
        if(stack(1)&&!m.kernel_objects->can_use_sync(m.current,stack(1)))stop("GXM fragment sync object does not exist");
        // The fragment sync object holds the color surface while a display queue entry names
        // it as its old or new buffer; the GPU starts the scene only after that entry flips.
        // Draws execute at call time here, so the calling thread waits for the flip and
        // repeats the call.
        if(stack(1)&&std::any_of(gxm.display_queue.begin(),gxm.display_queue.end(),[&](const auto& entry){return entry.old_sync==stack(1)||entry.new_sync==stack(1);}))
            return block();
        // libgxm 3.74 0x81004e44 copies the depth stencil surface's five words to +0x4f4;
        // without one, 0x81004bb8 uses zero control and background depth 1.0. Word 0 bits
        // 1 and 2 are the force load and force store modes (0x81019428, 0x8101944c), and
        // word 3 is the background depth (0x810193e0).
        context.background_depth=1.0f;context.depth_ready=false;context.depth.clear();
        if(depth){
            m.ptr(depth,20);
            if(m.read(depth,4)&6)stop("GXM depth stencil surface force load or store is not implemented");
            context.background_depth=std::bit_cast<float>(m.read(depth+12,4));
        }
        m.ptr(color,48);
        // Word 1 (see sceGxmColorSurfaceInit): 0x10000 with the format's bits 31-28, 24-23
        // and 21-20; A8B8G8R8 linear has none, F16F16F16F16 linear has 0x01000000.
        const uint32_t layout=m.read(color+4,4);
        if(m.read(color,4)!=4||(layout!=0x10000u&&(layout&~0x00300000u)!=0x01010000u))
            stop("GXM color surface format/layout is not implemented");
        context.pixel_bytes=layout==0x10000u?4:8;context.swizzle=(layout>>20)&3;
        // Words 5/6 hold the inclusive clip; drawing is bounded by its maximum.
        if(m.read(color+20,4)&0xffffffu)stop("GXM color surface clip origin is not implemented");
        const uint32_t size=m.read(color+24,4);
        context.color=m.read(color+8,4);context.stride=(m.read(color+12,4)+1)*2;
        context.width=(size&0xfff)+1;context.height=((size>>12)&0xfff)+1;
        if(!gxm.mapped(context.color,context.pixel_bytes*(context.stride*(context.height-1)+context.width),2))
            stop("GXM color surface is not GPU-writable mapped memory");
        context.target=target;
        // SceGxm 3.74 0x81004abc: without a valid region, +0x4b0/+0x4b4 hold the render
        // target's inclusive maximum; 0x8100ad50 then sets a full region clip and a
        // viewport covering the render target.
        const auto& rt=gxm.render_targets.at(target);
        m.write(ctx+0x4b0,rt.width-1,4);m.write(ctx+0x4b4,rt.height-1,4);
        const float half_width=0.5f*float(rt.width),half_height=0.5f*float(rt.height);
        m.write(ctx+488,0x80000000u|(((rt.width-1)>>5)&255),4);m.write(ctx+492,((rt.height-1)>>5)&255,4);
        for(auto [at,value]:{std::pair{496u,half_width},{500u,half_width},{504u,half_height},{508u,-half_height},{512u,0.5f},{516u,0.5f}})
            m.write(ctx+at,std::bit_cast<uint32_t>(value),4);
        m.write(ctx+0x4a8,c.r[1]&15,4);
        m.write(ctx+in_scene,1,1);gxm.scenes++;
        return 0;
    }
    if(name=="sceGxmEndScene"){
        if(!scene)return 0x805b0006;
        if(c.r[1]||c.r[2])stop("GXM scene notifications are not implemented");
        m.write(ctx+in_scene,0,1);context.target=0;context.depth_ready=false;context.depth.clear();
        return 0;
    }
    if(name=="sceGxmDraw"){
        if(!scene)return 0x805b0006;
        if(!c.r[3])return 0x805b0004;
        if(!m.read(ctx+vertex_program,4)||!m.read(ctx+fragment_program,4))return 0x805b0008;
        draw(m,c,ctx,c.r[1],c.r[2],c.r[3],stack(0));
        return 0;
    }
    if(name=="sceGxmFinish")return 0;
    stop(("unimplemented GXM operation: "+im.name).c_str());
    return 0;
}
}
