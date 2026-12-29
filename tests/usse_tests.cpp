#include "../src/gxm_gpu.hpp"
#include "../src/kernel_objects.hpp"
#include <psvn/runtime.hpp>
#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstdio>
#include <cstring>

void register_test_programs(psvn::Gxm&);
// Generated shaders declare these privately; the public header stays unchanged.
namespace psvn {
uint32_t usse_dot_f32(unsigned,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,uint32_t);
uint32_t usse_rcp_f32(uint32_t);
uint32_t usse_rsq_f32(uint32_t);
uint32_t usse_log_f32(uint32_t);
uint32_t usse_exp_f32(uint32_t);
uint32_t usse_mul_f32(uint32_t,uint32_t);
uint16_t usse_round_f16(double);
bool usse_kill();
uint32_t usse_uniform_buffer(unsigned);
void usse_load(uint32_t,uint32_t*,unsigned);
uint32_t usse_pack_s16(uint32_t);
uint32_t usse_pack_u16(uint32_t);
void usse_load_uniform(std::span<const uint32_t>,uint32_t,uint32_t*,unsigned);
std::array<uint32_t,2> pack_sample(const std::array<double,4>&);
}

static std::shared_ptr<psvn::GpuRenderer> gpu; // set while the same draws run on the GPU renderer (D49)
// Replay a two-triangle quad with a padded color surface.
static void check_packed_draw(const psvn::Gxm::ShaderPrimary& vertex,const psvn::Gxm::ShaderPrimary& fragment,uint32_t color,
                              uint32_t blend=0,uint32_t destination=0,void(*setup)(psvn::Machine&)=nullptr,
                              uint32_t(*pixel)(uint32_t)=nullptr,bool compare_spans=false,uint32_t primitive=0x0c000000,
                              void(*verify)(psvn::Machine&)=nullptr,uint32_t covered=16*8){
    using namespace psvn;
    Machine m;Cpu c;m.map(0x1000,0x8000,6);
    auto& g=m.gxm;
    g.initialized=true;g.shaders={vertex,fragment};g.mappings.emplace(0x1000,psvn::Gxm::Mapping{0x8000,3});
    constexpr uint32_t ctx=0x1000,vp=0x2000,fp=0x2100,width=16,height=8,stride=20;
    g.contexts[ctx]={{},1,0x7000,stride,width,height};
    g.render_targets[1]={width,height,1,0,0};
    auto put=[&](uint32_t at,uint32_t value){m.write(at,value,4);};
    auto program=[&](uint32_t object,uint32_t address,const auto& shader){
        put(object,address);
        std::copy(shader.gxp.begin(),shader.gxp.end(),m.ptr(address,shader.gxp.size(),true));
    };
    program(vp,0x3000,vertex);program(fp,0x4000,fragment);
    m.write(ctx+984,1,1);put(ctx+548,vp);put(ctx+68,fp);put(fp+100,1);
    // Depth ALWAYS without writes and stencil ALWAYS with KEEP ops: no depth or stencil work.
    put(ctx+452,0x01d00000);put(ctx+460,0x0e000000);
    put(vp+88,0x2200);put(vp+92,1);put(vp+96,0x2210);
    put(0x2204,0x0209);put(0x2210,8);put(ctx+640,0x5000);
    put(ctx+636,0x6100);
    put(0x6100,0x3f800000);put(0x6104,0x3f000000);put(0x6108,0);put(0x610c,0x3e800000);
    put(ctx+156,0x6000);
    put(0x6008,0x38003c00);put(0x600c,0x3c000000);
    if(blend){
        put(fp+104,0x2180);put(0x2180,blend);
        for(unsigned y=0;y<height;y++)for(unsigned x=0;x<width;x++)put(0x7000+4*(y*stride+x),destination);
    }
    for(unsigned i=0;i<4;i++){
        put(ctx+496+4*i,std::bit_cast<uint32_t>(i<2?8.f:4.f));
        put(0x5000+8*i,std::bit_cast<uint32_t>(i&1?1.f:-1.f));
        put(0x5004+8*i,std::bit_cast<uint32_t>(i&2?1.f:-1.f));
        m.write(0x5100+2*i,i,2);
    }
    if(setup)setup(m);
    auto& context=g.contexts.at(ctx);
    const uint64_t drawn=gpu?gpu->draws:0;
    if(gpu){
        m.kernel_objects->gpu=gpu;
        context.gpu=gpu->begin(m,context,{width,height,0,0,context.background_depth,uint8_t(m.read(ctx+0x4f4+16,4)),gpu_range(m,0x7000,4*height*stride),{}});
    }
    c.r[0]=ctx;c.r[1]=primitive;c.r[3]=0x5100;c.r[13]=0x5200;put(c.r[13],4);
    if(g.service(m,c,Import{0x8001,0xf76b66bd,1,"sceGxmDraw"})||(!gpu&&g.fragments!=covered))
        throw Fault("packed draw coverage");
    if(gpu&&gpu->draws!=drawn+1)throw Fault("the GPU renderer declined: "+gpu->first_declined);
    if(gpu)gpu->leave(m,context,m.kernel_objects->gxm_stencil[ctx]);
    for(unsigned i=0;i<height*stride;i++)
        if(m.read(0x7000+i*4,4)!=(i%stride<width?(pixel?pixel(i%stride):color):0u))throw Fault("packed draw color or padding");
    if(verify)verify(m);
    if(!compare_spans)return;
    // A source-only blend goes through the independent per-pixel coverage path.
    // Compare the entire padded surface and fragment counts, including overlaps.
    uint32_t seed=0x4571;
    auto coordinate=[&](){seed=1664525u*seed+1013904223u;return float(int(seed>>23)-256)/256.f;};
    for(unsigned trial=0;trial<128;trial++){
        for(unsigned i=0;i<8;i++)put(0x5000+4*i,std::bit_cast<uint32_t>(coordinate()));
        // Exercise both windings, clipping, horizontal ties and degenerate edges.
        if(trial%4==0)for(unsigned i=0;i<4;i++)put(0x5004+8*i,std::bit_cast<uint32_t>(i<2?-0.375f:0.375f));
        if(trial%7==0)for(unsigned i=0;i<2;i++)put(0x5008+4*i,m.read(0x5000+4*i,4));
        put(ctx+500,std::bit_cast<uint32_t>(trial%3?8.f:-16.f));
        put(ctx+508,std::bit_cast<uint32_t>(trial%5?4.f:8.f));
        auto render=[&](bool scalar){
            std::fill_n(m.ptr(0x7000,height*stride*4,true),height*stride*4,0xa5);
            put(fp+104,scalar?0x2180:0);put(0x2180,0x0f);
            g.fragments=0;
            if(g.service(m,c,Import{0x8001,0xf76b66bd,1,"sceGxmDraw"}))throw Fault("triangle coverage replay");
            return g.fragments;
        };
        const auto covered=render(false);
        std::array<uint8_t,height*stride*4> expected{};
        std::copy_n(m.ptr(0x7000,expected.size()),expected.size(),expected.begin());
        if(render(true)!=covered||!std::equal(expected.begin(),expected.end(),m.ptr(0x7000,expected.size())))
            throw Fault("uniform triangle span differs from scalar coverage");
    }
}

// A LINEAR P8_ABGR texture in unit 0 (CLAMP, one shared filter) with palette
// {red, green a=0x80, blue a=0x40, white}: rows {0,1} and {2,3}, and the fragment
// color uniform (1, 1, 1, 0.5) at the context's fragment default buffer.
static void p8_texture(psvn::Machine& m,uint32_t filter,uint32_t height){
    auto put=[&](uint32_t at,uint32_t value){m.write(at,value,4);};
    constexpr uint32_t slot=0x1000+160,data=0x6800,palette=0x6c00;
    put(slot,0x80000000u|2u<<6|2u<<3|filter<<10|filter<<12);
    put(slot+4,3u<<29|0x15u<<24|1u<<12|(height-1));
    put(slot+8,data);put(slot+12,0x80000000u|palette>>6);
    for(uint32_t i=0;i<4;i++)m.write(data+(i>>1)*8+(i&1),i,1);
    for(uint32_t i=0;i<4;i++)put(palette+4*i,std::array<uint32_t,4>{0xff0000ffu,0x8000ff00u,0x40ff0000u,0xffffffffu}[i]);
    put(0x6000,0x3c003c00);put(0x6004,0x38003c00);
}

// An 8x4 swizzled UBC1 texture at 0x6800: a red block, then a blue one whose third column uses the transparent index.
static void block_texture(psvn::Machine& m){
    p8_texture(m,0,4);
    m.write(0x1000+164,5u<<24|3u<<16|2u,4);m.write(0x1000+172,0x80000000u,4);
    m.write(0x6800,0xf800f800,4);m.write(0x6804,0,4);
    m.write(0x6808,0x001f001f,4);m.write(0x680c,0x30303030,4);
}

// A 4x4 linear UBC3 block: alpha codes 0, 1, 2 and 7 from 255 and 0, colors 0 to 3 from red and blue in each row.
static void alpha_block_texture(psvn::Machine& m){
    p8_texture(m,0,4);
    m.write(0x1000+164,3u<<29|7u<<24|3u<<12|3u,4);m.write(0x1000+172,0x80000000u,4);
    m.write(0x6800,0x0e8800ff,4);m.write(0x6804,0,4);
    m.write(0x6808,0x001ff800,4);m.write(0x680c,0xe4e4e4e4,4);
}

// An 8x4 swizzled U8U8U8U8 texture whose texel (x, y) is found from the alternating bits of y and x.
static void swizzled_texture(psvn::Machine& m){
    p8_texture(m,0,4);
    m.write(0x1000+160,2u<<6|2u<<3,4);m.write(0x1000+164,12u<<24|3u<<16|2u,4);m.write(0x1000+172,0x80000000u,4);
    for(uint32_t y=0;y<4;y++)for(uint32_t x=0;x<8;x++)
        m.write(0x6800+4*((y&1)|(x&1)<<1|(y>>1&1)<<2|(x>>1&1)<<3|(x>>2)<<4),0xff000000u|y<<16|x,4);
}

// The same texels in P4_ABGR: two per byte, the first in the low nibble. LINEAR rows
// align to eight texels, four bytes here.
static void p4_texture(psvn::Machine& m,uint32_t filter,uint32_t height){
    p8_texture(m,filter,height);
    m.write(0x1000+164,3u<<29|0x14u<<24|1u<<12|(height-1),4);
    m.write(0x6800,0x10,4);m.write(0x6804,0x32,4);m.write(0x6808,0,4);
}

// A shaded 128x128 quad is split between host workers; the same quad drawn through
// 32-pixel region clips is not. Both must give the same pixels and fragment count.
// A draw that samples its own surface must match one that samples a copy made before it.
static void check_row_workers(const psvn::Gxm::ShaderPrimary& vertex,const psvn::Gxm::ShaderPrimary& fragment,uint32_t blend){
    using namespace psvn;
    constexpr uint32_t ctx=0x1000,vp=0x2000,fp=0x2100,surface=0x10000,size=128,stride=136,surface_copy=0x30000;
    auto render=[&](bool tiles,uint32_t texels=0){
        Machine m;Cpu c;m.map(0x1000,0x8000,6);m.map(surface,0x12000,6);m.map(surface_copy,0x12000,6);
        auto& g=m.gxm;
        g.initialized=true;g.shaders={vertex,fragment};g.mappings.emplace(0x1000,psvn::Gxm::Mapping{0x8000,3});g.mappings.emplace(surface,psvn::Gxm::Mapping{0x12000,3});
        g.contexts[ctx]={{},1,surface,stride,size,size};g.render_targets[1]={size,size,1,0,0};
        auto put=[&](uint32_t at,uint32_t value){m.write(at,value,4);};
        auto program=[&](uint32_t object,uint32_t address,const auto& shader){
            put(object,address);
            std::copy(shader.gxp.begin(),shader.gxp.end(),m.ptr(address,shader.gxp.size(),true));
        };
        program(vp,0x3000,vertex);program(fp,0x4000,fragment);
        m.write(ctx+984,1,1);put(ctx+548,vp);put(ctx+68,fp);put(fp+100,1);
        put(ctx+452,0x01d00000);put(ctx+460,0x0e000000);
        put(vp+88,0x2200);put(vp+92,1);put(vp+96,0x2210);
        put(0x2204,0x0209);put(0x2210,8);put(ctx+640,0x5000);
        put(ctx+636,0x6100);
        put(0x6100,0x3f800000);put(0x6104,0x3f000000);put(0x6108,0);put(0x610c,0x3e800000);
        put(ctx+156,0x6000);
        put(fp+104,0x2180);put(0x2180,blend);
        for(uint32_t i=0;i<stride*size;i++)put(surface+4*i,0x01030507u*i);
        for(unsigned i=0;i<4;i++){
            // The slanted quad reaches past the surface, and its triangles overlap.
            put(ctx+496+4*i,std::bit_cast<uint32_t>(64.f));
            put(0x5000+8*i,std::bit_cast<uint32_t>((i&1?1.3f:-1.1f)+(i&2?0.2f:0.f)));
            put(0x5004+8*i,std::bit_cast<uint32_t>((i&2?1.2f:-1.25f)-(i&1?0.3f:0.f)));
        }
        for(unsigned i=0;i<9;i++)m.write(0x5100+2*i,std::array<uint32_t,9>{0,1,2,1,3,2,0,3,2}[i],2);
        p8_texture(m,1,2);
        c.r[13]=0x5200;
        if(texels){
            g.mappings.emplace(surface_copy,psvn::Gxm::Mapping{0x12000,3});
            std::memcpy(m.ptr(surface_copy,4*stride*size,true),m.ptr(surface,4*stride*size),4*stride*size);
            c.r[0]=ctx+160;c.r[1]=texels;c.r[2]=0x0c000000;c.r[3]=size;put(c.r[13],size);put(c.r[13]+4,4*stride);
            if(g.service(m,c,Import{0x8001,0,1,"sceGxmTextureInitLinearStrided"}))throw Fault("surface texture");
        }
        for(uint32_t tile=0;tile<(tiles?16u:1u);tile++){
            const uint32_t x=tile%4,y=tile/4;
            if(tiles){put(ctx+0x1e8,0x80000000u|x<<16|x);put(ctx+0x1ec,y<<16|y);}
            c.r[0]=ctx;c.r[1]=0;c.r[2]=0;c.r[3]=0x5100;put(c.r[13],9);
            if(g.service(m,c,Import{0x8001,0xf76b66bd,1,"sceGxmDraw"}))throw Fault("row worker draw");
        }
        const auto* bytes=m.ptr(surface,4*stride*size);
        return std::pair{g.fragments,std::vector<uint8_t>(bytes,bytes+4*stride*size)};
    };
    const auto whole=render(false),tiled=render(true);
    if(whole.first<size*size||whole!=tiled)throw Fault("row workers differ from an unsplit draw");
    const auto own=render(false,surface);
    if(own==whole||own!=render(false,surface_copy))throw Fault("a draw that samples its surface reads pixels it wrote");
}

// Use the public initializer so the control words match the firmware path.
static void rgba_texture(psvn::Machine& m,bool strided,uint32_t last,uint32_t format=0x0c000000){
    using namespace psvn;
    constexpr uint32_t slot=0x1000+160,data=0x6800;
    Cpu c;c.r[0]=slot;c.r[1]=data;c.r[2]=format;c.r[3]=2;c.r[13]=0x5900;
    m.write(c.r[13],2,4);m.write(c.r[13]+4,last,4);
    if(m.gxm.service(m,c,Import{0x8001,0,1,strided?"sceGxmTextureInitLinearStrided":"sceGxmTextureInitLinear"}))
        throw Fault("initialize direct-color texture");
    m.write(data+4,0xff112233,4);
    m.write(data+(strided?last:32)+4,0x80402010,4);
    m.write(0x6000,0x3c003c00,4);m.write(0x6004,0x3c003c00,4);
}

// A tiled 48x40 texture with one color in its lower right quarter, which fills the surface. The same draw then covers that
// quarter of a tiled surface, and a third one shows a texel of it.
static void tiled_texture(psvn::Machine& m){
    using namespace psvn;
    m.map(0x10000,0x8000,6);m.gxm.mappings.emplace(0x10000,Gxm::Mapping{0x8000,3});
    Cpu c;c.r[0]=0x1000+160;c.r[1]=0x14000;c.r[2]=0x0c000000;c.r[3]=48;c.r[13]=0x5900;m.write(0x5900,40,4);m.write(0x5904,0,4);
    if(m.gxm.service(m,c,Import{0x8001,0,1,"sceGxmTextureInitTiled"}))throw Fault("initialize tiled texture");
    for(uint32_t y=20;y<40;y++)for(uint32_t x=24;x<48;x++)m.write(0x14000+4*((y/32*2+x/32)*1024+y%32*32+x%32),0x80402010,4);
    m.write(0x6000,0x3c003c00,4);m.write(0x6004,0x3c003c00,4);
}
static void tiled_surface(psvn::Machine& m){
    using namespace psvn;
    constexpr uint32_t ctx=0x1000;auto& context=m.gxm.contexts.at(ctx);
    const auto scene=[&](uint32_t color,uint32_t width,uint32_t height,uint32_t stride){
        context.color=color;context.width=width;context.height=height;context.stride=stride;context.tiled=stride==64;
        context.depth.clear();context.depth_ready=false;context.samples.clear();m.kernel_objects->gxm_stencil[ctx].clear();
        m.gxm.render_targets.at(1)={width,height,1,0,0};context.target=1;m.write(ctx+984,1,1);
        for(unsigned i=0;i<4;i++){
            m.write(ctx+496+4*i,std::bit_cast<uint32_t>(float(i<2?width:height)/2),4);
            const float least=stride==64?0.f:-1.f;
            m.write(0x5000+8*i,std::bit_cast<uint32_t>(i&1?1.f:least),4);m.write(0x5004+8*i,std::bit_cast<uint32_t>(i&2?1.f:least),4);
        }
        if(gpu)context.gpu=gpu->begin(m,context,{width,height,0,0,1,0,gpu_range(m,color,stride==64?0x4000u:4*stride*height),{}});
        Cpu c;c.r[0]=ctx;c.r[1]=0x0c000000;c.r[3]=0x5100;c.r[13]=0x5200;m.write(0x5200,4,4);
        if(m.gxm.service(m,c,Import{0x8001,0xf76b66bd,1,"sceGxmDraw"}))throw Fault("draw on a tiled surface");
        c.r[0]=ctx;c.r[1]=c.r[2]=0;if(m.gxm.service(m,c,Import{0x8001,0xfe300e2f,1,"sceGxmEndScene"}))throw Fault("end of a tiled scene");
    };
    for(uint32_t i=0;i<0x1000;i++)m.write(0x10000+4*i,0x01000000u+i,4);
    const auto before=gpu?gpu->readbacks:0;
    scene(0x10000,48,40,64);m.write(ctx+160+8,0x10000,4);scene(0x7000,16,8,20);
    if(gpu&&gpu->readbacks!=before)throw Fault("a tiled surface left the GPU to be sampled");
    for(uint32_t y=0;y<8;y++)for(uint32_t x=0;x<16;x++)if(m.read(0x7000+4*(20*y+x),4)!=0x80402010u)throw Fault("texels of a tiled surface");
    for(uint32_t y=0;y<64;y++)for(uint32_t x=0;x<64;x++){
        const uint32_t at=(y/32*2+x/32)*1024+y%32*32+x%32;
        if(m.read(0x10000+4*at,4)!=(x>=24&&x<48&&y>=20&&y<40?0x80402010u:0x01000000u+at))throw Fault("pixels of a tiled surface");
    }
}

// A 32x4 four-level chain at 0x6800, each level one opaque color: red 0, 0x80, 0xc0, 0xff.
// Level offsets are 0, 512, 640 and 672 bytes: 4- and 8-texel rows both take 32 bytes.
namespace psvn {
std::array<uint32_t,4> usse_sample_2d_f32(unsigned,uint32_t,uint32_t);
std::array<uint32_t,4> usse_sample_2d_f32_replaced(unsigned,uint32_t,uint32_t,uint32_t);
std::array<uint32_t,4> usse_gather_2d(unsigned,uint32_t,uint32_t);
std::array<uint32_t,6> usse_gather_2d_f32(unsigned,uint32_t,uint32_t);
std::array<uint32_t,4> usse_sample_cube_f32(unsigned,uint32_t,uint32_t,uint32_t);
}
static void mip_texture(psvn::Machine& m){
    using namespace psvn;
    Cpu c;c.r[0]=0x1000+160;c.r[1]=0x6800;c.r[2]=0x0c000000;c.r[3]=32;c.r[13]=0x5900;
    m.write(c.r[13],4,4);m.write(c.r[13]+4,4,4);
    if(m.gxm.service(m,c,Import{0x8001,0,1,"sceGxmTextureInitLinear"}))throw Fault("initialize mip chain");
    m.write(0x1000+160,m.read(0x1000+160,4)|0x200,4);
    constexpr std::array<std::array<uint32_t,3>,4> levels{{{0,128,0xff000000u},{512,32,0xff000080u},{640,8,0xff0000c0u},{672,4,0xff0000ffu}}};
    for(const auto& [at,texels,color]:levels)for(uint32_t i=0;i<texels;i++)m.write(0x6800+at+4*i,color,4);
    m.write(0x6000,0x3c003c00,4);m.write(0x6004,0x3c003c00,4);
}

// The rgba_texture contract in F16F16F16F16 ABGR: texels (1,0) and (1,1) hold
// (1/16, 1/8, 1/4, 1/2), which the UCHAR4 output converts to 0x80402010.
static void half_texture(psvn::Machine& m){
    using namespace psvn;
    Cpu c;c.r[0]=0x1000+160;c.r[1]=0x6800;c.r[2]=0x1b000000;c.r[3]=2;c.r[13]=0x5900;
    m.write(c.r[13],2,4);m.write(c.r[13]+4,1,4);
    if(m.gxm.service(m,c,Import{0x8001,0,1,"sceGxmTextureInitLinear"}))throw Fault("initialize F16 texture");
    for(uint32_t at:{0x6808u,0x6848u}){m.write(at,0x30002c00,4);m.write(at+4,0x38003400,4);}
    m.write(0x6000,0x3c003c00,4);m.write(0x6004,0x3c003c00,4);
}

// U16 RRRR: texels (1,0) and (1,1) hold 0x4000, which is 0x40 of 255 in every lane.
static void sixteen_texture(psvn::Machine& m){
    using namespace psvn;
    Cpu c;c.r[0]=0x1000+160;c.r[1]=0x6800;c.r[2]=0x09003000;c.r[3]=2;c.r[13]=0x5900;
    m.write(c.r[13],2,4);m.write(c.r[13]+4,1,4);
    if(m.gxm.service(m,c,Import{0x8001,0,1,"sceGxmTextureInitLinear"}))throw Fault("initialize U16 texture");
    m.write(0x6802,0x4000,2);m.write(0x6812,0x4000,2);
    m.write(0x6000,0x3c003c00,4);m.write(0x6004,0x3c003c00,4);
}
// The same from a tile, where a D16 depth surface also lies.
static void sixteen_tile(psvn::Machine& m){
    using namespace psvn;
    Cpu c;c.r[0]=0x1000+160;c.r[1]=0x7800;c.r[2]=0x09003000;c.r[3]=32;c.r[13]=0x5900;
    m.write(c.r[13],32,4);m.write(c.r[13]+4,0,4);
    if(m.gxm.service(m,c,Import{0x8001,0,1,"sceGxmTextureInitTiled"}))throw Fault("initialize tiled U16 texture");
    for(uint32_t i=0;i<1024;i++)m.write(0x7800+2*i,0x4000,2);
    m.write(0x6000,0x3c003c00,4);m.write(0x6004,0x3c003c00,4);
}

// F16 R000 (alpha from the texel): texels (1,0) and (1,1) hold 1/2, so the
// UCHAR4 output is 0x80000000.
static void half_alpha_texture(psvn::Machine& m){
    using namespace psvn;
    Cpu c;c.r[0]=0x1000+160;c.r[1]=0x6800;c.r[2]=0x0b006000;c.r[3]=2;c.r[13]=0x5900;
    m.write(c.r[13],2,4);m.write(c.r[13]+4,1,4);
    if(m.gxm.service(m,c,Import{0x8001,0,1,"sceGxmTextureInitLinear"}))throw Fault("initialize F16 alpha texture");
    m.write(0x6802,0x3800,2);m.write(0x6812,0x3800,2);
    m.write(0x6000,0x3c003c00,4);m.write(0x6004,0x3c003c00,4);
}

// The packed-draw fixture into an 8-byte F16F16F16F16 surface with `swizzle`: every
// covered pixel holds `pixel` and the padding stays zero.
static void check_half_draw(const psvn::Gxm::ShaderPrimary& vertex,const psvn::Gxm::ShaderPrimary& fragment,
                            uint32_t format,uint32_t swizzle,uint64_t pixel){
    using namespace psvn;
    Machine m;Cpu c;m.map(0x1000,0x8000,6);m.map(0x9000,0x2000,6);
    auto& g=m.gxm;
    g.initialized=true;g.shaders={vertex,fragment};g.mappings.emplace(0x1000,psvn::Gxm::Mapping{0x8000,3});g.mappings.emplace(0x9000,psvn::Gxm::Mapping{0x2000,3});
    constexpr uint32_t ctx=0x1000,vp=0x2000,fp=0x2100,width=16,height=8,stride=20;
    g.contexts[ctx]={{},1,0x9000,stride,width,height,8,swizzle};
    g.render_targets[1]={width,height,1,0,0};
    auto put=[&](uint32_t at,uint32_t value){m.write(at,value,4);};
    auto program=[&](uint32_t object,uint32_t address,const auto& shader){
        put(object,address);
        std::copy(shader.gxp.begin(),shader.gxp.end(),m.ptr(address,shader.gxp.size(),true));
    };
    program(vp,0x3000,vertex);program(fp,0x4000,fragment);
    m.write(ctx+984,1,1);put(ctx+548,vp);put(ctx+68,fp);put(fp+100,format);
    put(ctx+452,0x01d00000);put(ctx+460,0x0e000000);
    put(vp+88,0x2200);put(vp+92,1);put(vp+96,0x2210);
    put(0x2204,0x0209);put(0x2210,8);put(ctx+640,0x5000);
    put(ctx+636,0x6100);
    put(0x6100,0x3f800000);put(0x6104,0x3f000000);put(0x6108,0);put(0x610c,0x3e800000);
    put(ctx+156,0x6000);
    put(0x6008,0x38003c00);put(0x600c,0x3c000000);
    for(unsigned i=0;i<4;i++){
        put(ctx+496+4*i,std::bit_cast<uint32_t>(i<2?8.f:4.f));
        put(0x5000+8*i,std::bit_cast<uint32_t>(i&1?1.f:-1.f));
        put(0x5004+8*i,std::bit_cast<uint32_t>(i&2?1.f:-1.f));
        m.write(0x5100+2*i,i,2);
    }
    c.r[0]=ctx;c.r[1]=0x0c000000;c.r[3]=0x5100;c.r[13]=0x5200;put(c.r[13],4);
    if(g.service(m,c,Import{0x8001,0xf76b66bd,1,"sceGxmDraw"})||g.fragments!=width*height)
        throw Fault("F16 draw coverage");
    for(unsigned i=0;i<height*stride;i++){
        const uint64_t value=m.read(0x9000+8*i,4)|uint64_t(m.read(0x9004+8*i,4))<<32;
        if(value!=(i%stride<width?pixel:0))throw Fault("F16 draw color or padding");
    }
}

// A 2x2 U8 texture: byte 0x80 at texel (1,1), the texel uv=(1,0.5) samples.
static void u8_texture(psvn::Machine& m,uint32_t format){
    using namespace psvn;
    Cpu c;c.r[0]=0x1000+160;c.r[1]=0x6800;c.r[2]=format;c.r[3]=2;c.r[13]=0x5900;
    m.write(c.r[13],2,4);m.write(c.r[13]+4,1,4);
    if(m.gxm.service(m,c,Import{0x8001,0,1,"sceGxmTextureInitLinear"}))throw Fault("initialize U8 texture");
    m.write(0x6800+9,0x80,1);
    m.write(0x6000,0x3c003c00,4);m.write(0x6004,0x3c003c00,4);
}

int main() {
    try {
        psvn::Gxm gxm;
        register_test_programs(gxm);
        auto check=[](bool result,const char* label){if(!result)throw std::runtime_error(label);};
        check(gxm.shaders.size()==24,"shader registration");
        check(gxm.shaders[22].undefined_lanes==8&&gxm.shaders[4].undefined_lanes==0,"undefined fragment result lanes are registered");
        auto stopped=[](auto probe){try{probe();return false;}catch(const psvn::Fault&){return true;}};
        // Its RGB is zero; the undefined alpha keeps each covered pixel's alpha byte.
        check_packed_draw(gxm.shaders[0],gxm.shaders[22],0xab000000u,0,0,[](psvn::Machine& m){
            for(uint32_t y=0;y<8;y++)for(uint32_t x=0;x<16;x++)m.write(0x7000+4*(y*20+x),0xabcdef12u,4);});
        check(stopped([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[22],0,0x0f,0);}),"blending an undefined alpha stops");
        // Count real primary executions without changing the generated shaders.
        static unsigned calls;
        static decltype(psvn::Gxm::ShaderPrimary::execute) primary_program;
        auto counted=[](psvn::Gxm::ShaderPrimary program){
            calls=0;primary_program=program.execute;
            program.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
                ++calls;primary_program(pa,sa,out);
            };
            return program;
        };
        check_packed_draw(gxm.shaders[0],counted(gxm.shaders[4]),0xff0080ffu);
        check(calls==1,"one uniform-only shade for both triangles");
        check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,nullptr,nullptr,true);
        // Indices 0,1,3,2 cover the quad only as a fan, (0,1,3) and (0,3,2); as a strip
        // the second triangle (1,3,2) overlaps the first and leaves the (0,3,2) half empty.
        auto fan=[](psvn::Machine& m){m.write(0x5104,3,2);m.write(0x5106,2,2);};
        check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,fan,nullptr,false,0x10000000);
        check(stopped([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,fan);}),
              "fan indices are not a strip");
        // Both strip triangles of the quad are clockwise on the surface (y down): CULL_CCW
        // keeps them, CULL_CW removes them and the undefined mode 3 stops.
        check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){m.write(0x1000+532,2,4);});
        auto fault_text=[](auto probe){try{probe();}catch(const psvn::Fault& fault){return std::string(fault.what());}return std::string();};
        check(fault_text([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,
                                               [](psvn::Machine& m){m.write(0x1000+532,1,4);});})=="packed draw coverage"&&
              fault_text([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,
                                               [](psvn::Machine& m){m.write(0x1000+532,3,4);});}).find("cull mode")!=std::string::npos,
              "clockwise culling removes the quad and cull mode 3 stops");
        // The quad's window depth is 0 (zero z offset and scale). The scene's depth starts
        // at the background value: LESS passes against 1 and fails against 0, LESS_EQUAL
        // passes against 0 and NEVER draws nothing. Writes store the quad's depth 0.
        static uint32_t depth_front;static float depth_background;
        auto depth_setup=[](psvn::Machine& m){
            m.write(0x1000+452,depth_front,4);m.gxm.contexts.at(0x1000).background_depth=depth_background;};
        auto depth_draw=[&](uint32_t front,float background,bool spans=false){
            depth_front=front;depth_background=background;
            return fault_text([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,depth_setup,nullptr,spans,
                0x0c000000,[](psvn::Machine& m){
                    const auto& context=m.gxm.contexts.at(0x1000);
                    const float expected=depth_front&0x100000?depth_background:0.f;
                    if(context.depth.size()!=16*8||std::any_of(context.depth.begin(),context.depth.end(),
                        [&](float value){return value!=expected;}))throw psvn::Fault("scene depth after the draw");
                });});
        };
        check(depth_draw(0x400000,1.f).empty()&&depth_draw(0x500000,1.f).empty()&&depth_draw(0xc00000,0.f).empty()&&
              depth_draw(0x1c00000,0.5f).empty()&&depth_draw(0x1800000,0.f).empty(),
              "depth LESS, LESS_EQUAL, GREATER_EQUAL and ALWAYS pass and write the quad's depth unless disabled");
        check(depth_draw(0x400000,0.f)=="packed draw coverage"&&depth_draw(0x500000,0.f)=="packed draw coverage"&&
              depth_draw(0,1.f)=="packed draw coverage"&&depth_draw(0x1000000,0.f)=="packed draw coverage",
              "depth LESS against 0, NEVER and GREATER against 0 cover nothing");
        // Depth bias: the flat quad at 0 keeps slope 0, so only the units (24-bit steps) move it; negatives clamp at 0.
        for(const auto& [bias,depth]:{std::pair{2u<<16,0x2p-24f},{31u<<16,0.f},{31u<<21|3u<<16,0x3p-24f}}){
            static uint32_t bias_word;static float bias_depth;bias_word=bias;bias_depth=depth;
            check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
                m.write(0x1000+452,0x400000,4);m.write(0x1000+456,bias_word,4);m.gxm.contexts.at(0x1000).background_depth=1.f;},nullptr,false,0x0c000000,
                [](psvn::Machine& m){for(const float value:m.gxm.contexts.at(0x1000).depth)if(value!=bias_depth)throw psvn::Fault("biased depth");});
        }
        check(fault_text([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
                  m.write(0x1000+452,0xc00000,4);m.write(0x1000+512,std::bit_cast<uint32_t>(2.f),4);});})
                  .find("depth above 1")!=std::string::npos,"depth above 1 stops");
        // Each side has its own state. Clockwise culling tells which side the quad shows: clockwise is the back.
        static bool back;back=!fault_text([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){m.write(0x1000+532,1,4);});}).empty();
        check(back==fault_text([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){m.write(0x1000+532,2,4);});}).empty(),"a quad shows one side");
        check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
            // Both sides pass and replace the stencil, each with its own reference.
            m.write(0x1000+452,0x01d00905,4);m.write(0x1000+460,0x0e02ffff,4);m.write(0x1000+464,0x01d00109,4);m.write(0x1000+472,0x0e02ffff,4);},nullptr,false,0x0c000000,
            [](psvn::Machine& m){for(const auto value:m.kernel_objects->gxm_stencil[0x1000])if(value!=(back?9:5))throw psvn::Fault("stencil of the other side");});
        if(!gpu)for(const bool hidden:{false,true}){
            // The side that shows never passes, or the other one.
            static bool front_fails;front_fails=back==hidden;
            check(fault_text([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
                m.write(0x1000+452,front_fails?0x00100800:0x01d00800,4);m.write(0x1000+464,front_fails?0x01d00000:0x00100000,4);m.write(0x1000+472,0x0e000000,4);});}).empty()==hidden,"depth of each side");
        }
        // Two vertical lines through the centers of columns 3 and 10, longer than the surface. Polygon mode LINE goes with them.
        static uint32_t line_state;static uint32_t half;
        for(const uint32_t width:{1u,3u}){
            if(gpu&&width!=1)continue;
            half=width/2;line_state=0x01d08000|(width-1)<<28;
            check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
                m.write(0x1000+452,line_state,4);
                for(unsigned i=0;i<4;i++){m.write(0x5000+8*i,std::bit_cast<uint32_t>(i<2?-0.5625f:0.3125f),4);m.write(0x5004+8*i,std::bit_cast<uint32_t>(i&1?1.25f:-1.25f),4);}},
                [](uint32_t x){return x+half>=3&&x<=3+half||x+half>=10&&x<=10+half?0xff0080ffu:0u;},false,0x04000000,nullptr,16*width);
        }
        check(fault_text([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,nullptr,nullptr,false,0x04000000);}).find("polygon mode")!=std::string::npos,"lines with polygon mode FILL stop");
        // The same quad from vertices that start at an odd address and are 11 bytes apart.
        check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
            for(unsigned i=0;i<4;i++)for(unsigned k=0;k<2;k++)m.write(0x5301+11*i+4*k,std::bit_cast<uint32_t>((k?i&2:i&1)?1.f:-1.f),4);
            m.write(0x2210,11,2);m.write(0x1000+640,0x5301,4);});
        // A viewport may map the near plane below window depth 0; the fragments there keep depth 0.
        check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
            m.write(0x1000+452,0x400000,4);m.write(0x1000+512,std::bit_cast<uint32_t>(-0.5f),4);
            m.gxm.contexts.at(0x1000).background_depth=1.f;},nullptr,false,0x0c000000,
            [](psvn::Machine& m){for(const float value:m.gxm.contexts.at(0x1000).depth)if(value!=0.f)throw psvn::Fault("depth below 0");});
        // Stencil: the masked reference is compared with the masked stencil, and the fail, depth-fail and pass operations
        // change only the bits of the write mask. Depth ALWAYS unless the case fails it with NEVER.
        struct StencilCase {uint32_t func,ref,fail,depth_fail,pass,compare,write,background,result;bool drawn,depth_passes;};
        static StencilCase stencil;
        auto stencil_draw=[&](const auto& fragment){
            return fault_text([&]{check_packed_draw(gxm.shaders[0],fragment,stencil.drawn?0xff0080ffu:0u,0,0,[](psvn::Machine& m){
                const auto& s=stencil;
                m.write(0x1000+452,(s.depth_passes?0x01d00000u:0x00100000u)|0x100|s.ref,4);
                m.write(0x1000+460,s.func<<25|s.fail<<22|s.depth_fail<<19|s.pass<<16|s.compare<<8|s.write,4);
                m.write(0x1000+0x4f4+16,s.background,4);},nullptr,false,0x0c000000,[](psvn::Machine& m){
                    const auto& values=m.kernel_objects->gxm_stencil.at(0x1000);
                    if(values.size()!=16*8||std::any_of(values.begin(),values.end(),[](uint8_t v){return v!=stencil.result;}))throw psvn::Fault("stencil values");
                },stencil.drawn?16*8:0);});
        };
        for(const StencilCase& s:{StencilCase{7,0x5a,0,0,2,255,255,1,0x5a,true,true},{7,0x5a,0,0,2,255,0x0f,0x31,0x3a,true,true},
                                  {2,0x35,0,0,0,0x0f,255,0xc5,0xc5,true,true},{2,0x35,1,0,0,255,255,0xc5,0,false,true},
                                  {1,3,0,0,3,255,255,4,5,true,true},{1,4,0,0,3,255,255,4,4,false,true},{4,5,0,0,4,255,255,4,3,true,true},
                                  {0,0,5,0,0,255,255,0x0f,0xf0,false,true},{5,4,0,0,0,255,255,4,4,false,true},{3,4,0,0,6,255,255,255,0,true,true},
                                  {7,0,0,0,3,255,255,255,255,true,true},{7,0,0,0,4,255,255,0,0,true,true},{7,0,0,0,7,255,255,0,255,true,true},
                                  {7,0x11,0,2,1,255,255,8,0x11,false,false},{6,4,0,0,0,255,255,5,5,false,true}}){
            stencil=s;const auto result=stencil_draw(gxm.shaders[4]);
            check(result.empty(),"stencil comparisons, operations and masks");
        }
        check(fault_text([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
                  m.write(0x1000+460,0x0e010000,4);});}).find("stencil state is inconsistent")!=std::string::npos,"a stencil state without its enable bit stops");
        // The write mask (A, R, G, B in bits 0-3) keeps the other components, with or without a blend function.
        check_packed_draw(gxm.shaders[0],gxm.shaders[4],0x112280ffu,0x00000006,0x11223344);
        check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff223344u,0x00000001,0x11223344);
        check_packed_draw(gxm.shaders[0],gxm.shaders[4],0x11003344u,0x01010108,0x11223344);
        check_packed_draw(gxm.shaders[0],gxm.shaders[4],0x11223344u,0,0,[](psvn::Machine& m){
            m.write(0x2100+104,0x2180,4);
            for(unsigned y=0;y<8;y++)for(unsigned x=0;x<16;x++)m.write(0x7000+4*(y*20+x),0x11223344,4);});
        // F16 positions arrive packed in the stream and unpacked in the vertex registers.
        // Only registers in the program's input bitmap (PA0 and PA1 here) are unpacked.
        std::vector<uint8_t> packed_gxp(gxm.shaders[0].gxp.begin(),gxm.shaders[0].gxp.end());
        uint32_t input_bitmap;std::memcpy(&input_bitmap,packed_gxp.data()+0x2c,4);packed_gxp[0x2c+input_bitmap]|=3;
        auto packed_vertex=gxm.shaders[0];packed_vertex.gxp=packed_gxp;
        check_packed_draw(packed_vertex,gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
            m.write(0x2204,0x0208,4);m.write(0x2210,4,4);
            for(unsigned i=0;i<4;i++)m.write(0x5000+4*i,(i&1?0x3c00u:0xbc00u)|(i&2?0x3c000000u:0xbc000000u),4);});
        // Integer formats: S8N and S16N corners at -1 (from -127 and -128 alike) and 1, plain S8 and S16 at -1 and 1.
        for(const auto& [attribute,low,high]:{std::tuple{0x0205u,0x80u,0x7fu},{0x0205u,0x81u,0x7fu},{0x0201u,0xffu,1u},
                                               {0x0207u,0x8000u,0x7fffu},{0x0203u,0xffffu,1u}}){
            static uint32_t word,corner[2];word=attribute;corner[0]=low;corner[1]=high;
            check_packed_draw(packed_vertex,gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
                const uint32_t bytes=word&2?2:1;
                m.write(0x2204,word,4);m.write(0x2210,2*bytes,4);
                for(unsigned i=0;i<4;i++)for(unsigned k=0;k<2;k++)m.write(0x5000+bytes*(2*i+k),corner[i>>k&1],bytes);});
        }
        // U8N and U16N reach 1 at their maximum and U8 stays an integer: only the quad's upper right quarter is inside.
        for(const uint32_t attribute:{0x0204u,0x0206u,0x0200u}){
            static uint32_t word;word=attribute;
            check_packed_draw(packed_vertex,gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
                const uint32_t bytes=word&2?2:1,one=word&4?(1u<<8*bytes)-1:1;
                m.write(0x2204,word,4);m.write(0x2210,2*bytes,4);
                m.write(0x1000+496,0,4);m.write(0x1000+500,std::bit_cast<uint32_t>(16.f),4); // x and y from 0
                m.write(0x1000+504,0,4);m.write(0x1000+508,std::bit_cast<uint32_t>(8.f),4);
                for(unsigned i=0;i<4;i++)for(unsigned k=0;k<2;k++)m.write(0x5000+bytes*(2*i+k),i>>k&1?one:0,bytes);});
        }
        check(fault_text([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
                  m.write(0x2204,0x020a,4);});}).find("untyped vertex attribute")!=std::string::npos,"untyped attributes stop");
        // Registers read beyond componentCount hold z=0 and w=1.
        static decltype(psvn::Gxm::ShaderPrimary::execute) filled_program;
        auto filled=packed_vertex;filled.primary=4;filled_program=filled.execute;
        std::vector<uint8_t> filled_gxp=packed_gxp;filled_gxp[0x2c+input_bitmap]|=15;filled.gxp=filled_gxp;
        filled.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
            if(pa[2]||pa[3]!=0x3f800000u)throw psvn::Fault("component fill");
            filled_program(pa,sa,out);};
        check_packed_draw(filled,gxm.shaders[4],0xff0080ffu);
        // Discarded fragments leave color and depth alone; kept ones write both.
        std::vector<uint8_t> discard_gxp(gxm.shaders[4].gxp.begin(),gxm.shaders[4].gxp.end());discard_gxp[20]|=8;
        static bool discards;static decltype(psvn::Gxm::ShaderPrimary::execute) kept_program;
        auto discarding=gxm.shaders[4];discarding.gxp=discard_gxp;kept_program=discarding.execute;
        discarding.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
            if(discards&&psvn::usse_kill())return;
            kept_program(pa,sa,out);};
        for(const bool kill:{true,false}){
            discards=kill;
            check_packed_draw(gxm.shaders[0],discarding,kill?0u:0xff0080ffu,0,0,[](psvn::Machine& m){
                m.write(0x1000+452,0x400000,4);m.gxm.contexts.at(0x1000).background_depth=1.f;},nullptr,false,0x0c000000,
                [](psvn::Machine& m){for(const float value:m.gxm.contexts.at(0x1000).depth)if(value!=(discards?1.f:0.f))throw psvn::Fault("discarded depth");});
            // Only kept fragments apply the pass operation. An operation of a failed test would need the program's result.
            stencil={7,9,0,0,2,255,255,1,kill?1u:9u,true,true};
            check(stencil_draw(discarding)==(kill?"packed draw color or padding":""),"a discarded fragment writes no color");
            stencil.fail=2;check(stencil_draw(discarding).find("discarding program")!=std::string::npos,"failed-test operations of a discarding program stop");
        }
        // One clip distance after the position: x keeps the right half.
        std::vector<uint8_t> clip_gxp(gxm.shaders[0].gxp.begin(),gxm.shaders[0].gxp.end());
        uint32_t clip_varyings,vo1;std::memcpy(&clip_varyings,clip_gxp.data()+44,4);clip_varyings+=44;
        std::memcpy(&vo1,clip_gxp.data()+clip_varyings+16,4);vo1|=1;std::memcpy(clip_gxp.data()+clip_varyings+16,&vo1,4);
        clip_gxp[clip_varyings+19]++;
        static uint32_t clip_register;static decltype(psvn::Gxm::ShaderPrimary::execute) unclipped_program;
        auto halved=gxm.shaders[0];halved.gxp=clip_gxp;clip_register=clip_gxp[clip_varyings+19]-1;
        halved.output=uint16_t(clip_register+1);unclipped_program=halved.execute;
        halved.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
            unclipped_program(pa,sa,out);out[clip_register]=out[0];};
        check_packed_draw(halved,gxm.shaders[4],0,0,0,nullptr,[](uint32_t x){return x<8?0u:0xff0080ffu;},false,0x0c000000,nullptr,8*8);
        // A native color program reads each stored pixel from O0 and its result replaces it.
        auto native=gxm.shaders[4];native.output=1;
        native.execute=[](std::span<uint32_t>,std::span<const uint32_t>,std::span<uint32_t> out){
            out[0]=psvn::usse_sop2<3,3,0,1,28>(0x80402010u,out[0]);};
        auto stored_pixels=[](psvn::Machine& m){
            for(uint32_t y=0;y<8;y++)for(uint32_t x=0;x<16;x++)m.write(0x7000+4*(y*20+x),0xff8040c0u,4);};
        check_packed_draw(gxm.shaders[0],native,0xff603068u,0,0,stored_pixels);
        check(fault_text([&]{check_packed_draw(gxm.shaders[0],native,0,0,0,[](psvn::Machine& m){
                  m.gxm.contexts.at(0x1000).multisampled=true;});}).find("native color")!=std::string::npos,"native color in a multisampled scene stops");
        // Instances: the index list wraps after four entries and every instance shades its own vertices.
        // A stream with an instance index source reads one element per instance, so its quads are points.
        static uint32_t index_source,index_wrap;
        auto instanced=[&](uint32_t source,uint32_t wrap,uint32_t fragments,uint32_t primitive=0x0c000000){
            index_source=source;index_wrap=wrap;
            return fault_text([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
                m.write(0x2210,8|index_source<<16,4);},nullptr,false,primitive,[](psvn::Machine& m){
                    if(index_source&2){
                        if(m.gxm.vertices!=4)throw psvn::Fault("one instance shades each index once");
                        return;
                    }
                    psvn::Cpu c;c.r[0]=0x1000;c.r[1]=0x0c000000;c.r[3]=0x5100;c.r[13]=0x5200;
                    m.write(0x5200,12,4);m.write(0x5204,index_wrap,4);m.gxm.fragments=m.gxm.vertices=0;
                    if(m.gxm.service(m,c,psvn::Import{0x8001,0x14c4e7d3,1,"sceGxmDrawInstanced"})||
                       m.gxm.fragments!=3*16*8||m.gxm.vertices!=12)throw psvn::Fault("three wrapped instances");
                    c.r[0]=0x1000;c.r[1]=0;
                    try{m.gxm.service(m,c,psvn::Import{0x8001,0x14c4e7d3,1,"sceGxmDrawInstanced"});}
                    catch(const psvn::Fault& fault){if(std::string_view(fault.what()).find("span two instances")!=std::string_view::npos)return;}
                    throw psvn::Fault("triangles across instances");
                },fragments);});
        };
        check(instanced(0,4,16*8).empty(),"instances repeat the wrapped index list");
        check(instanced(2,4,0)=="packed draw color or padding","an instance stream gives every vertex of the quad one element");
        // A 4X scene: the quad covers window x 4.75..12.75 and y 2.25..6.25, so its border pixels keep the
        // samples of the rotated grid that lie inside. The surface changes only when the scene ends.
        constexpr uint32_t background=0x40201008u;
        check_packed_draw(gxm.shaders[0],gxm.shaders[4],0,0,0,[](psvn::Machine& m){
            auto& context=m.gxm.contexts.at(0x1000);
            context.multisampled=true;m.gxm.render_targets.at(1).msaa=2;context.background_depth=1.f;
            m.write(0x1000+452,0x400000,4);
            for(unsigned y=0;y<8;y++)for(unsigned x=0;x<16;x++)m.write(0x7000+4*(y*20+x),background,4);
            for(unsigned i=0;i<4;i++){
                m.write(0x5000+8*i,std::bit_cast<uint32_t>((i&1?12.75f:4.75f)/8.f-1.f),4);
                m.write(0x5004+8*i,std::bit_cast<uint32_t>((i&2?6.25f:2.25f)/4.f-1.f),4);
            }
        },[](uint32_t){return background;},false,0x0c000000,[](psvn::Machine& m){
            constexpr float grid[4][2]={{.375f,.125f},{.875f,.375f},{.125f,.625f},{.625f,.875f}};
            const auto depth=m.gxm.contexts.at(0x1000).depth;
            psvn::Cpu c;c.r[0]=0x1000;c.r[13]=0x5200;
            if(depth.size()!=16*8*4||m.gxm.service(m,c,psvn::Import{0x8001,0xfe300e2f,1,"sceGxmEndScene"}))
                throw psvn::Fault("4X scene end");
            for(unsigned y=0;y<8;y++)for(unsigned x=0;x<20;x++){
                unsigned covered=0;
                if(x<16)for(unsigned s=0;s<4;s++){
                    const float sx=float(x)+grid[s][0],sy=float(y)+grid[s][1];
                    const bool inside=sx>4.75f&&sx<12.75f&&sy>2.25f&&sy<6.25f;covered+=inside;
                    if(depth[4*(y*16+x)+s]!=(inside?0.f:1.f))throw psvn::Fault("4X sample depth");
                }
                uint32_t expected=0;
                if(x<16)for(unsigned k=0;k<32;k+=8)
                    expected|=((covered*((0xff0080ffu>>k)&255)+(4-covered)*((background>>k)&255)+2)/4)<<k;
                if(m.read(0x7000+4*(y*20+x),4)!=expected)throw psvn::Fault("4X resolved pixel");
            }
            auto begin=[&](uint32_t control,uint32_t layout,uint32_t msaa,uint32_t origin=0){
                m.gxm.render_targets.at(1).msaa=msaa;m.write(0x1000+984,0,1);
                m.gxm.contexts.at(0x1000).buffers={{{0x1000,16},{0x1000,16},{0x1000,16},{0x1000,16},{0x9000,16}}};
                m.gxm.mappings.emplace(0x9000,psvn::Gxm::Mapping{0x1000,0,psvn::Gxm::MemoryKind::fragment_usse});
                const uint32_t words[]={control,layout,0x7000,9,0,origin,15|7u<<12};
                for(unsigned i=0;i<7;i++)m.write(0x5300+4*i,words[i],4);
                m.write(0x5200,0,4);m.write(0x5204,0,4);m.write(0x5208,0x5300,4);m.write(0x520c,0,4);
                c.r[0]=0x1000;c.r[1]=0;c.r[2]=1;c.r[3]=0;
                try{return m.gxm.service(m,c,psvn::Import{0x8001,0x8734ff4e,1,"sceGxmBeginScene"});}
                catch(const psvn::Fault& fault){return std::string_view(fault.what()).find("multisampling other")!=std::string_view::npos?1u:2u;}
            };
            if(begin(5,0x10000,2)||!m.gxm.contexts.at(0x1000).multisampled||begin(4,0x10000,0)||m.gxm.contexts.at(0x1000).multisampled||
               begin(4,0x10000,2)!=1||begin(5,0x10000,0)!=1||begin(5,0x10000,1)!=1||begin(5,0x01010000,2)!=1)
                throw psvn::Fault("multisampled scene surfaces");
            const auto& scene=m.gxm.contexts.at(0x1000);
            if(begin(4,0x10000,0,0x5a000000u|3u<<12|5)||scene.left!=5||scene.top!=3||scene.width!=16||scene.height!=8)
                throw psvn::Fault("color surface clip rectangle");
            // A forced store keeps the scene depth as tiled S8D24 with two samples per axis; a forced load restores it.
            m.map(0xb000,0x1000,6);m.gxm.mappings.emplace(0xb000,psvn::Gxm::Mapping{0x1000,3,psvn::Gxm::MemoryKind::data});
            auto depth_scene=[&](uint32_t mode,float fill,uint32_t format=0x1377000){
                m.gxm.contexts.at(0x1000).multisampled=true;m.gxm.render_targets.at(1).msaa=2;m.write(0x1000+984,0,1);
                const uint32_t color[]={5,0x10000,0x7000,9,0,0,15|7u<<12},surface[]={format|mode,0xb000,0,std::bit_cast<uint32_t>(fill),0x35a};
                for(unsigned i=0;i<7;i++)m.write(0x5300+4*i,color[i],4);
                for(unsigned i=0;i<5;i++)m.write(0x5340+4*i,surface[i],4);
                m.write(0x520c,0x5340,4);c.r[0]=0x1000;c.r[1]=0;c.r[2]=1;c.r[3]=0;
                return m.gxm.service(m,c,psvn::Import{0x8001,0x8734ff4e,1,"sceGxmBeginScene"});
            };
            // Both notifications complete with the scene; a word outside the driver region is rejected with the scene open.
            m.gxm.notification_buffer=0x5400;m.write(0x5360,0x5420,4);m.write(0x5364,7,4);m.write(0x5368,0x541c,4);
            auto end=[&]{c.r[0]=0x1000;c.r[1]=0x5368;c.r[2]=0;
                if(m.gxm.service(m,c,psvn::Import{0x8001,0xfe300e2f,1,"sceGxmEndScene"})!=0x805b0003u||m.read(0x5420,4)==7)throw psvn::Fault("scene notification address");
                c.r[0]=0x1000;c.r[1]=0;c.r[2]=0x5360;const auto ended=m.gxm.service(m,c,psvn::Import{0x8001,0xfe300e2f,1,"sceGxmEndScene"});
                if(m.read(0x5420,4)!=7)throw psvn::Fault("scene notification value");m.write(0x5420,0,4);return ended;};
            if(depth_scene(4,1.f)||end()||m.read(0xb000,4)!=0x5affffffu||m.read(0xb000+4*(15*32+31),4)!=0x5affffffu||m.read(0xb000+4*16*32,4))
                throw psvn::Fault("forced depth store of the background");
            m.write(0xb000+4*(3*32+5),0x77400000u,4); // pixel (2,1), sample 3
            if(depth_scene(6,1.f)||!m.gxm.contexts.at(0x1000).depth_ready||m.gxm.contexts.at(0x1000).depth.at(4*(16+2)+3)!=float(0x400000/16777215.0)||
               m.gxm.contexts.at(0x1000).depth.at(0)!=1.f||end()||m.read(0xb000+4*(3*32+5),4)!=0x77400000u)
                throw psvn::Fault("forced depth load");
            // DF32M keeps the background mask, set here, in the sign's place.
            m.write(0xb000,0xbf000000u,4);
            if(depth_scene(6,1.f,0x1dd000)||m.gxm.contexts.at(0x1000).depth.at(0)!=0.5f||end()||m.read(0xb000,4)!=0xbf000000u||m.read(0xb000+4*(3*32+5),4)!=0xf7400000u)
                throw psvn::Fault("forced DF32M transfer");
            // Without a color surface only depth is drawn, and a program that cannot discard is not even looked up.
            const auto depth_only=[&](uint32_t surface){
                m.gxm.contexts.at(0x1000).multisampled=false;m.gxm.render_targets.at(1).msaa=0;m.write(0x1000+984,0,1);
                m.write(0x5208,0,4);m.write(0x520c,surface,4);c.r[0]=0x1000;c.r[1]=0;c.r[2]=1;c.r[3]=0;
                return m.gxm.service(m,c,psvn::Import{0x8001,0x8734ff4e,1,"sceGxmBeginScene"});
            };
            m.write(0x5340,0,4);
            if(depth_only(0)!=0x805b0003u||depth_only(0x5340)!=0x805b0003u)throw psvn::Fault("a scene needs a color or a depth surface");
            m.write(0x5340,0xcd004u,4);m.write(0x534c,0x3e800000u,4);m.write(0x1000+452,0x1c00000,4);m.write(m.read(m.read(0x1000+68,4),4)+8,0,4);
            const uint32_t color=m.read(0x7000,4);
            if(depth_only(0x5340))throw psvn::Fault("depth-only scene");
            const uint64_t shaded=m.gxm.fragments;c.r[1]=0x0c000000;c.r[2]=0;c.r[3]=0x5100;m.write(0x5200,4,4);
            if(m.gxm.service(m,c,psvn::Import{0x8001,0xf76b66bd,1,"sceGxmDraw"})||m.gxm.fragments!=shaded+8*4||end()||
               m.read(0xb000+4*(2*32+5),4)!=0xbf800000u||m.read(0xb000,4)!=0xbe800000u||m.read(0x7000,4)!=color)
                throw psvn::Fault("depth-only draw");
        },44+7); // 44 pixels hold a covered sample; both triangles shade 7 of them along the diagonal.
        check(depth_draw(0xc00000,1.f,true).empty(),"depth testing keeps the uniform spans equal to scalar coverage");
        // Positions at +/-2 put every vertex outside the x/y clip planes: the quad still
        // covers exactly the 16x8 surface.
        check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
            for(unsigned i=0;i<8;i++)m.write(0x5000+4*i,std::bit_cast<uint32_t>(i&1?(i&4?2.f:-2.f):(i&2?2.f:-2.f)),4);});
        // A corner far past the guard band is cut outside the surface and changes no pixel.
        check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){m.write(0x5000,std::bit_cast<uint32_t>(-1e6f),4);});
        // Near/far clipping: z = 2x with w = 1 keeps |x| <= 1/2 of the quad, window x 4..12,
        // so columns 4-11 are covered and the rest of the surface stays zero. A quad
        // entirely behind the near plane draws nothing; w = 0 on both planes stops.
        static unsigned clip_mode;
        static decltype(psvn::Gxm::ShaderPrimary::execute) clip_source;
        clip_source=gxm.shaders[0].execute;
        auto clipped=gxm.shaders[0];
        clipped.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
            clip_source(pa,sa,out);
            const float z=clip_mode==0?2*std::bit_cast<float>(pa[0]):clip_mode==1?-2.f:0.f;
            out[2]=std::bit_cast<uint32_t>(z);out[3]=std::bit_cast<uint32_t>(clip_mode==2?0.f:1.f);
        };
        clip_mode=0;
        check_packed_draw(clipped,gxm.shaders[4],0,0,0,nullptr,[](uint32_t x){return x>=4&&x<12?0xff0080ffu:0u;},
                          false,0x0c000000,nullptr,8*8);
        // The color surface's clip origin keeps the pixels before it.
        check_packed_draw(gxm.shaders[0],gxm.shaders[4],0,0,0,[](psvn::Machine& m){m.gxm.contexts.at(0x1000).left=5;},
                          [](uint32_t x){return x>=5?0xff0080ffu:0u;},false,0x0c000000,nullptr,11*8);
        clip_mode=1;
        check_packed_draw(clipped,gxm.shaders[4],0,0,0,nullptr,[](uint32_t){return 0u;},false,0x0c000000,nullptr,0);
        clip_mode=2;
        check(fault_text([&]{check_packed_draw(clipped,gxm.shaders[4],0);}).find("w <= 0")!=std::string::npos,
              "near/far clipping keeps the inside part, drops primitives behind the near plane and stops on w = 0");
        check_packed_draw(gxm.shaders[5],counted(gxm.shaders[6]),0x400080ffu);
        check(calls==1,"constant F32 iterator across both triangles");
        check_packed_draw(gxm.shaders[9],counted(gxm.shaders[10]),0x400080ffu);
        check(calls==1,"constant F16 iterator across both triangles");
        // Replace just the red vertex output with an x ramp. The varying
        // reaches each pixel center at (x+0.5)/16 in both strip triangles.
        auto ramp=gxm.shaders[9];
        static const auto vertex_program=ramp.execute;
        ramp.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
            vertex_program(pa,sa,out);
            out[4]=out[0]>>31?0u:0x3f800000u;
        };
        check_packed_draw(ramp,counted(gxm.shaders[10]),0,0,0,nullptr,[](uint32_t x){
            return 0x40008000u|((2*x+1)*255+16)/32;
        });
        check(calls==16*8,"varying inputs are shaded per covered sample");
        auto perspective=gxm.shaders[9];
        perspective.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
            vertex_program(pa,sa,out);
            if(out[0]>>31)for(unsigned i=0;i<4;i++)
                out[i]=std::bit_cast<uint32_t>(std::bit_cast<float>(out[i])*3.f);
        };
        check_packed_draw(perspective,counted(gxm.shaders[10]),0x400080ffu);
        check(calls==1,"constant iterator with different positive vertex w");
        {
            // Iterator attribute bit 25 clear: screen-space iteration. The x ramp with w=3 on
            // the left vertices keeps its screen-linear values; perspective iteration bends it.
            static std::vector<uint8_t> clear_gxp;
            auto cleared=gxm.shaders[10];
            clear_gxp.assign(cleared.gxp.begin(),cleared.gxp.end());
            uint32_t varyings,first;std::memcpy(&varyings,clear_gxp.data()+0x2c,4);varyings+=0x2c;
            std::memcpy(&first,clear_gxp.data()+varyings+16,4);
            auto& high=clear_gxp.at(varyings+16+first+3);
            check(high&2,"fixture iterator has attribute bit 25");
            high&=~2;
            cleared.gxp=clear_gxp;
            check_packed_draw(gxm.shaders[9],cleared,0x400080ffu);
            check_packed_draw(perspective,cleared,0x400080ffu);
            auto deep_ramp=gxm.shaders[9];
            deep_ramp.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
                vertex_program(pa,sa,out);
                const bool left=out[0]>>31;
                out[4]=left?0u:0x3f800000u;
                if(left)for(unsigned i=0;i<4;i++)out[i]=std::bit_cast<uint32_t>(std::bit_cast<float>(out[i])*3.f);
            };
            auto linear=[](uint32_t x){return 0x40008000u|((2*x+1)*255+16)/32;};
            check_packed_draw(deep_ramp,cleared,0,0,0,nullptr,linear);
            // The near plane cuts the ramp at the middle column, which keeps its screen-linear value.
            auto cut_ramp=deep_ramp;
            cut_ramp.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
                vertex_program(pa,sa,out);
                const bool left=out[0]>>31;
                out[4]=left?0u:0x3f800000u;
                if(left)for(unsigned i=0;i<4;i++)out[i]=std::bit_cast<uint32_t>(std::bit_cast<float>(out[i])*3.f);
                out[2]=left?0xc0c00000u:0u; // -6
            };
            check_packed_draw(cut_ramp,cleared,0,0,0,nullptr,[](uint32_t x){return x>=8?0x40008000u|((2*x+1)*255+16)/32:0u;},
                              false,0x0c000000,nullptr,8*8);
            // The same output read with perspective into PA0-1 and in screen space into PA2-3 keeps both values.
            static std::vector<uint8_t> both_gxp;
            auto both=cleared;
            both_gxp=clear_gxp;const uint32_t table=varyings+16+first,moved=uint32_t(both_gxp.size());
            both_gxp.resize(moved+32);
            for(unsigned i=0;i<2;i++)std::memcpy(both_gxp.data()+moved+16*i,both_gxp.data()+table,16);
            both_gxp[moved+3]|=2;both_gxp[varyings+12]=2;
            const uint32_t size=moved+32,relative=moved-varyings-16;
            std::memcpy(both_gxp.data()+8,&size,4);std::memcpy(both_gxp.data()+varyings+16,&relative,4);
            both.gxp=both_gxp;both.primary=std::max<uint16_t>(both.primary,4);
            static decltype(both.execute) color;color=cleared.execute;static float bent;bent=0;
            both.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
                const auto red=[](uint32_t word){return std::bit_cast<float>(psvn::usse_unpack_f16(word&0xffffu));};
                bent=std::max(bent,std::abs(red(pa[0])-red(pa[2])));
                pa[0]=pa[2];pa[1]=pa[3];color(pa,sa,out);
            };
            check_packed_draw(cut_ramp,both,0,0,0,nullptr,[](uint32_t x){return x>=8?0x40008000u|((2*x+1)*255+16)/32:0u;},
                              false,0x0c000000,nullptr,8*8);
            check(bent>0.05f,"the perspective copy differs");
            check(stopped([&]{check_packed_draw(deep_ramp,gxm.shaders[10],0,0,0,nullptr,linear);}),
                  "a set bit 25 iterates the ramp with perspective");
        }
        {
            // The vertex program writes TEXCOORD0.xyz while the F16 iterator reads xyzw: the
            // unwritten w lane is an F16 NaN, harmless only while the program never converts it.
            static std::vector<uint8_t> xyz_gxp,read_gxp;
            auto xyz=gxm.shaders[9];
            xyz_gxp.assign(xyz.gxp.begin(),xyz.gxp.end());
            uint32_t varyings,vo2;std::memcpy(&varyings,xyz_gxp.data()+0x2c,4);varyings+=0x2c;
            std::memcpy(&vo2,xyz_gxp.data()+varyings+20,4);
            check((vo2&7)==7,"fixture vertex program writes TEXCOORD0.xyzw");
            vo2=(vo2&~7u)|3;std::memcpy(xyz_gxp.data()+varyings+20,&vo2,4);
            --xyz_gxp.at(varyings+19);
            xyz.gxp=xyz_gxp;
            auto reader=gxm.shaders[10];
            read_gxp.assign(reader.gxp.begin(),reader.gxp.end());
            uint32_t fvaryings,first,attribute;std::memcpy(&fvaryings,read_gxp.data()+0x2c,4);fvaryings+=0x2c;
            std::memcpy(&first,read_gxp.data()+fvaryings+16,4);
            std::memcpy(&attribute,read_gxp.data()+fvaryings+16+first,4);
            check(attribute==0x2ec0000fu,"fixture fragment program iterates TEXCOORD0 as F16x4");
            check(stopped([&]{check_packed_draw(xyz,gxm.shaders[10],0);}),"converting the unwritten lane stops");
            reader.execute=[](std::span<uint32_t> pa,std::span<const uint32_t>,std::span<uint32_t>){
                if(pa[1]>>16!=0x7e00u)throw psvn::Fault("unwritten TEXCOORD0.w lane");
                pa[0]=pa[1]=0x3c003c00u;
            };
            check_packed_draw(xyz,reader,0xffffffffu);
            // The same for F32 iterators, one register per component.
            auto wide=read_gxp;attribute=0x0ec0000fu;
            const uint32_t registers=3u<<4;
            std::memcpy(wide.data()+fvaryings+16+first,&attribute,4);std::memcpy(wide.data()+fvaryings+16+first+8,&registers,4);
            reader.gxp=wide;reader.primary=std::max<uint16_t>(reader.primary,4);
            reader.execute=[](std::span<uint32_t> pa,std::span<const uint32_t>,std::span<uint32_t>){
                if(pa[3]!=0x7fc00000u||pa[2]==pa[3])throw psvn::Fault("unwritten F32 TEXCOORD0.w lane");
                pa[0]=pa[1]=0x3c003c00u;
            };
            check_packed_draw(xyz,reader,0xffffffffu);
        }
        auto special=gxm.shaders[9];
        special.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
            vertex_program(pa,sa,out);
            out[4]=out[0]&0x80000000u;
        };
        check_packed_draw(special,counted(gxm.shaders[10]),0x40008000u);
        check(calls==16*8,"opposite signed zeros are distinct iterator inputs");
        special.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
            vertex_program(pa,sa,out);
            out[4]=0x7fc00000u;
        };
        check(stopped([&]{check_packed_draw(special,counted(gxm.shaders[10]),0);})&&calls==0,
              "nonfinite iterator still stops at F16 conversion before shading");
        // SRC_ALPHA, ONE_MINUS_SRC_ALPHA color and ONE, ONE_MINUS_SRC_ALPHA alpha over
        // R=0x60 G=0x40 B=0x20 A=0xff: R=1*a+0.376*(1-a)=0x88, G=0x50, B=0x18, A=0xff.
        check_packed_draw(gxm.shaders[9],gxm.shaders[10],0xff185088u,0x5154110fu,0xff204060u);
        {
            // VMAD2 against host fused multiply-adds with the same operand modifiers.
            std::array<uint32_t,4> pa{0x3fc00000u,0xc0200000u,0xbe800000u,0},out{};
            std::array<uint32_t,8> sa{0x3f000000u,0x40400000u,0xc1000000u,0x3e000000u,0,0,0,0x40a00000u};
            gxm.run_shader_primary(gxm.shaders.at(11).gxp,pa,sa,out);
            auto f=[](uint32_t v){return std::bit_cast<float>(v);};
            auto u=[](float v){return std::bit_cast<uint32_t>(v);};
            check(out[0]==u(std::fma(f(pa[0]),f(sa[2]),f(sa[0])))&&out[1]==u(std::fma(f(pa[1]),f(sa[3]),f(sa[1])))&&
                  out[2]==u(std::fma(std::fabs(f(pa[2])),-f(sa[7]),std::fabs(f(sa[0]))))&&
                  out[3]==u(std::fma(std::fabs(f(pa[2])),-f(sa[7]),std::fabs(f(sa[2])))),"VMAD2 swizzles, modifiers and fused rounding");
        }
        // Unit 1, sampled with (1,0.5) * (0.25,1) -> red instead of green.
        auto dependent=[](psvn::Machine& m){
            p8_texture(m,0,1);
            for(unsigned i=0;i<16;i+=4){
                m.write(0x1000+176+i,m.read(0x1000+160+i,4),4);
                m.write(0x1000+160+i,0,4);
            }
            m.write(0x6000,0x3e800000,4);m.write(0x6004,0x3f800000,4);
        };
        check_packed_draw(gxm.shaders[9],gxm.shaders[16],0xff0000ffu,0,0,dependent);
        auto unbound=[&]{
            std::array<uint32_t,2> pa{},sa{};
            gxm.run_shader_primary(gxm.shaders[16].gxp,pa,sa,{});
        };
        check(stopped(unbound),"SMP sampler must not outlive its draw");
        // F32 SMP on DRC1, NOSCHED WDF, then F16 VMAD2 and V16ADD from internal lanes.
        check_packed_draw(gxm.shaders[9],gxm.shaders[17],0xff0000ffu,0,0,dependent);
        check(psvn::usse_round_f16(1+0x1p-11)==0x3c00u&&psvn::usse_round_f16(1+3*0x1p-11)==0x3c02u&&
              psvn::usse_round_f16(-0x1p-24)==0x8001u&&psvn::usse_round_f16(0x1p-25)==0&&
              psvn::usse_round_f16(65504.0)==0x7bffu&&psvn::usse_round_f16(0x1p-14*(1-0x1p-12))==0x0400u,
              "F16 results round once to nearest even, including denormals");
        check(stopped([]{psvn::usse_round_f16(65520.0);}),"F16 overflow stops");
        // Every finite half against its definition, then each rounding interval between neighbours.
        bool decoded=true,rounded=true;
        for(unsigned half=0;half<0x7c00u;half++){
            const unsigned exponent=half>>10,mantissa=half&0x3ffu;
            const double value=exponent?std::ldexp(1024.0+mantissa,int(exponent)-25):std::ldexp(double(mantissa),-24);
            decoded&=psvn::usse_f16(uint16_t(half))==value&&std::bit_cast<uint64_t>(psvn::usse_f16(uint16_t(half|0x8000u)))==std::bit_cast<uint64_t>(-value);
            rounded&=psvn::usse_round_f16(value)==half&&psvn::usse_round_f16(-value)==(half|0x8000u);
            if(half==0x7bffu)continue;
            const double middle=(value+psvn::usse_f16(uint16_t(half+1)))/2;
            rounded&=psvn::usse_round_f16(std::nextafter(middle,0.0))==half&&psvn::usse_round_f16(middle)==half+(half&1)&&
                     psvn::usse_round_f16(std::nextafter(middle,1e9))==half+1;
        }
        // One rounding, against std::fma, over random operands and near-ties that round twice in double.
        bool bytes=true,packed=true;
        for(unsigned half=0;half<0x7c00u;half++){
            bytes&=psvn::usse_unorm8_f16(half)==psvn::usse_unorm8(psvn::usse_f16(uint16_t(half)))&&psvn::usse_unorm8_f16(half|0x8000u)==0;
            // Each half's rounding boundary and its float neighbours, with a zero lane.
            const uint32_t middle=std::bit_cast<uint32_t>(float((psvn::usse_f16(uint16_t(half))+psvn::usse_f16(uint16_t(std::min(half+1,0x7bffu))))/2));
            const uint32_t lanes[4]{middle,(half?middle-1:0u)|0x80000000u,middle+(half<0x7bfeu),(half&1)<<31};
            const auto pair=psvn::pack_sample({std::bit_cast<float>(lanes[0]),std::bit_cast<float>(lanes[1]),std::bit_cast<float>(lanes[2]),std::bit_cast<float>(lanes[3])});
            for(unsigned k=0;k<4;k++)packed&=uint16_t(pair[k/2]>>(16*(k&1)))==psvn::usse_pack_f16(lanes[k]);
        }
        check(bytes,"every F16 converts to its U8N byte");
        check(packed,"four sampled lanes pack like single F16 values");
        bool fused=true;uint32_t random=1;
        auto draw=[&]{random^=random<<13;random^=random>>17;random^=random<<5;return random;};
        for(unsigned i=0;i<400000;i++){
            const float a=std::bit_cast<float>((draw()&0x807fffffu)|(96+draw()%64)<<23),b=std::bit_cast<float>((draw()&0x807fffffu)|(96+draw()%64)<<23);
            float d=std::bit_cast<float>((draw()&0x807fffffu)|(96+draw()%64)<<23);
            if(i%4==1)d=float(-double(a)*b);
            else if(i%4==2)d=std::ldexp(float(a*b),int(draw()%60)-30);
            else if(i%4==3)d=std::ldexp(std::bit_cast<float>(0x3f800000u|(draw()&0x80000000u)),int(draw()%60)-30);
            const float expected=std::fma(a,b,d);
            if(expected==0||(std::fpclassify(expected)==FP_NORMAL&&std::fpclassify(d)==FP_NORMAL))
                fused&=psvn::usse_fmad_f32(std::bit_cast<uint32_t>(a),std::bit_cast<uint32_t>(b),std::bit_cast<uint32_t>(d))==std::bit_cast<uint32_t>(expected);
        }
        check(fused,"F32 multiply-add rounds once");
        check(decoded,"every finite half decodes exactly");check(rounded,"F16 rounding is to nearest even at every interval");
        check(stopped([&]{check_packed_draw(gxm.shaders[9],gxm.shaders[16],0,0,0,[](psvn::Machine& m){
            p8_texture(m,0,1);
        });}),"dependent sampler cannot use another unit");
        check(stopped(unbound),"faulting draw cannot leak a sampler");
        // uv=(1,0.5), point clamp samples the second texel of row 1.
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x80402010u,0,0,[](psvn::Machine& m){rgba_texture(m,false,1);});
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x80402010u,0,0,[](psvn::Machine& m){rgba_texture(m,false,0);});
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x80402010u,0,0,[](psvn::Machine& m){rgba_texture(m,true,52);});
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x80402010u,0,0,tiled_texture,nullptr,false,0x0c000000,tiled_surface);
        // Texel word 0x80402010 as ARGB is R=0x40 G=0x20 B=0x10 A=0x80; as RGB1, R=0x80 G=0x40 B=0x20 A=1.
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x80102040u,0,0,[](psvn::Machine& m){rgba_texture(m,false,1,0x0c001000);});
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0xff204080u,0,0,[](psvn::Machine& m){rgba_texture(m,false,1,0x0c006000);});
        // U8 rows align to eight bytes: 1RRR is opaque luminance, R111 white with alpha.
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0xff808080u,0,0,[](psvn::Machine& m){u8_texture(m,0x00005000);});
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x80402010u,0,0,half_texture);
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x40404040u,0,0,sixteen_texture);
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x40404040u,0,0,sixteen_tile);
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x80000000u,0,0,half_alpha_texture);
        // The constant fragment output (1, 1/2, 0, 1) stored as F16 in each surface swizzle.
        check_half_draw(gxm.shaders[0],gxm.shaders[4],5,0,0x3c00000038003c00ull);
        check_half_draw(gxm.shaders[0],gxm.shaders[4],0,2,0x3c00380000003c00ull);
        check(stopped([&]{check_half_draw(gxm.shaders[0],gxm.shaders[4],1,0,0);}),"UCHAR4 output into an F16 surface stops");
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x80ffffffu,0,0,[](psvn::Machine& m){u8_texture(m,0x00007000);});
        check(stopped([&]{check_packed_draw(gxm.shaders[9],gxm.shaders[12],0,0,0,[](psvn::Machine& m){u8_texture(m,0);});}),
              "U8 swizzle R stops");
        check(stopped([&]{check_packed_draw(gxm.shaders[9],gxm.shaders[12],0,0,0,[](psvn::Machine& m){rgba_texture(m,false,2);});}),
              "a mip chain without the mip filter stops");
        {
            // The 16x8 target sees u*32 or v*4 texels, so a coordinate span of s gives log2(2s) or log2(s/2).
            static float across=0,down=0;
            auto ramp=gxm.shaders[9];
            ramp.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
                vertex_program(pa,sa,out);
                out[4]=std::bit_cast<uint32_t>(out[0]>>31?0.f:across);out[5]=std::bit_cast<uint32_t>(out[1]>>31?0.f:down);
            };
            auto level=[&](float u,float v,uint32_t color){across=u;down=v;check_packed_draw(ramp,gxm.shaders[12],color,0,0,mip_texture);};
            level(0.25f,0,0xff000000u);level(0.5f,0,0xff000000u); // magnified, then one texel per pixel
            level(1,0,0xff000080u);level(2,0,0xff0000c0u);level(4,0,0xff0000ffu);
            level(64,0,0xff0000ffu); // past the chain
            level(0,4,0xff000080u);level(0,8,0xff0000c0u);level(1,8,0xff0000c0u); // the longer derivative wins
            level(std::sqrt(0.5f),0,0xff000040u); // halfway between levels 0 and 1
            // Unit 1 read by SMP at (u*0.25, v): the level comes from the quad's coordinate differences.
            auto move_unit=[](psvn::Machine& m){
                mip_texture(m);
                for(unsigned i=0;i<16;i+=4){m.write(0x1000+176+i,m.read(0x1000+160+i,4),4);m.write(0x1000+160+i,0,4);}
                m.write(0x6000,0x3e800000,4);m.write(0x6004,0x3f800000,4);
            };
            auto quad_level=[&](float u,float v,uint32_t color){across=u;down=v;check_packed_draw(ramp,gxm.shaders[16],color,0,0,move_unit);};
            quad_level(1,0,0xff000000u);quad_level(4,0,0xff000080u);quad_level(8,0,0xff0000c0u);quad_level(0,4,0xff000080u);
            quad_level(4,8,0xff0000c0u);quad_level(2*std::sqrt(2.f),0,0xff000040u);
            check(stopped([&]{std::array<uint32_t,2> pa{},sa{};gxm.run_shader_primary(gxm.shaders[16].gxp,pa,sa,{});}),"a quad cannot outlive its draw");
            // One level whose rows repeat: at v=0 POINT reads the black row 0, LINEAR half of the red row 3 too.
            static uint32_t filters=0;
            static bool dependent=false; // unit 1 at (u*0.25, v)
            auto filtered=[](psvn::Machine& m){
                mip_texture(m);m.write(0x1000+160,(m.read(0x1000+160,4)&~(15u<<17|7u<<3))|filters,4);
                for(uint32_t x=0;x<32;x++)m.write(0x6800+4*(3*32+x),0xff0000ffu,4);
                if(!dependent)return;
                for(unsigned i=0;i<16;i+=4){m.write(0x1000+176+i,m.read(0x1000+160+i,4),4);m.write(0x1000+160+i,0,4);}
                m.write(0x6000,0x3e800000,4);m.write(0x6004,0x3f800000,4);
            };
            down=0;
            for(auto [bits,magnified,reduced]:{std::array<uint32_t,3>{1u<<10,0xff000000u,0xff000080u},{1u<<12,0xff000080u,0xff000000u}}){
                filters=bits;
                for(auto [u,color]:{std::pair{0.25f,magnified},{0.5f,magnified},{2.f,reduced}}){
                    dependent=false;across=u;check_packed_draw(ramp,gxm.shaders[12],color,0,0,filtered);
                    dependent=true;across=4*u;check_packed_draw(ramp,gxm.shaders[16],color,0,0,filtered);
                }
            }
            across=1;down=0;
            {
                // Without the mip filter one level is read, the lower at the middle; a minimum LOD holds back the finer ones.
                static uint32_t cleared,least;
                for(const auto& [lod,filter,minimum,color]:{std::tuple{0.5f,0x200u,0u,0xff000000u},{0.75f,0x200u,0u,0xff000080u},{1.5f,0x200u,0u,0xff000080u},{5.f,0x200u,0u,0xff0000ffu},
                                                           {0.f,0u,1u<<26,0xff000080u},{0.f,0u,2u<<26,0xff0000c0u},{2.f,0u,1u<<26,0xff0000c0u}}){
                    cleared=filter;least=minimum;across=std::exp2(lod)*(lod==0.5f||lod==1.5f?0.4999f:0.5f);
                    check_packed_draw(ramp,gxm.shaders[12],color,0,0,[](psvn::Machine& m){
                        mip_texture(m);m.write(0x1000+160,m.read(0x1000+160,4)&~cleared,4);m.write(0x1000+172,m.read(0x1000+172,4)|least,4);});
                }
                across=1;
            }
            // A bias of eight eighths from 31 moves one level either way.
            check_packed_draw(ramp,gxm.shaders[12],0xff0000c0u,0,0,[](psvn::Machine& m){mip_texture(m);m.write(0x1000+160,m.read(0x1000+160,4)+(8u<<21),4);});
            check_packed_draw(ramp,gxm.shaders[12],0xff000000u,0,0,[](psvn::Machine& m){mip_texture(m);m.write(0x1000+160,m.read(0x1000+160,4)-(8u<<21),4);});
            for(auto setup:{+[](psvn::Machine& m){mip_texture(m);m.write(0x1000+160,m.read(0x1000+160,4)|2,4);},
                            +[](psvn::Machine& m){mip_texture(m);m.write(0x1000+164,m.read(0x1000+164,4)-1,4);},
                            +[](psvn::Machine& m){mip_texture(m);m.write(0x1000+160,m.read(0x1000+160,4)+(4u<<17),4);}})
                check(stopped([&]{check_packed_draw(ramp,gxm.shaders[12],0xff000080u,0,0,setup);}),
                      "minimum LOD, odd sizes and overlong chains stop");
        }
        check(stopped([&]{check_packed_draw(gxm.shaders[9],gxm.shaders[12],0,0,0,[](psvn::Machine& m){rgba_texture(m,true,4);});}),
              "a strided row cannot overlap the next one");
        check(stopped([&]{check_packed_draw(gxm.shaders[9],gxm.shaders[12],0,0,0,[](psvn::Machine& m){
            rgba_texture(m,false,1);m.write(0x1000+168,0xfffffffcu,4);
        });}),"a texture must not wrap the guest address space");
        // TEXCOORD0 = (1, 0.5): POINT on a 2x1 texture clamps to texel 1 (green, a=0.5);
        // LINEAR on 2x2 averages column 1 (green a=0.5 and white): (0.5, 1, 0.5, 0.751).
        // Each texel F16 lane is then multiplied by the color uniform (1, 1, 1, 0.5).
        check_packed_draw(gxm.shaders[9],counted(gxm.shaders[12]),0x4000ff00u,0,0,[](psvn::Machine& m){p8_texture(m,0,1);});
        check(calls==16*8,"texture queries are shaded per covered sample");
        {
            // Two queries of the same unit: only the last descriptor carries bit 11.
            static std::vector<uint8_t> two_gxp;
            auto two=gxm.shaders[12];
            auto queries=[&](uint32_t first,uint32_t second){
                two_gxp.assign(gxm.shaders[12].gxp.begin(),gxm.shaders[12].gxp.end());
                auto word=[&](size_t at){uint32_t value;std::memcpy(&value,two_gxp.data()+at,4);return value;};
                const uint32_t varyings=0x2c+word(0x2c),table=varyings+16+word(varyings+16),moved=uint32_t(two_gxp.size());
                two_gxp.resize(moved+32);
                for(unsigned i=0;i<2;i++){
                    std::memcpy(two_gxp.data()+moved+16*i,two_gxp.data()+table,16);
                    std::memcpy(two_gxp.data()+moved+16*i,i?&second:&first,4);
                }
                const uint32_t size=moved+32,relative=moved-varyings-16;
                std::memcpy(two_gxp.data()+8,&size,4);std::memcpy(two_gxp.data()+varyings+16,&relative,4);two_gxp[varyings+12]=2;
                two.gxp=two_gxp;two.primary=std::max<uint16_t>(two.primary,4);
                return fault_text([&]{check_packed_draw(gxm.shaders[9],two,0x4000ff00u,0,0,[](psvn::Machine& m){p8_texture(m,0,1);});});
            };
            check(queries(0xf100,0xf900).empty(),"texture queries before the last one sample alike");
            check(queries(0xf900,0xf900).find("follows the one marked last")!=std::string::npos&&
                  queries(0xf100,0xf100).find("lack the last-query mark")!=std::string::npos,"an unaudited last-query order stops");
            check(queries(0xf200,0xf900).find("projected")!=std::string::npos,"projected queries stop");
            check(queries(0xf300,0xf900).find("do not fit the texture type")!=std::string::npos,"a cube query of another texture type stops");
            // TEXCOORD0.xyz picks a face by its longest coordinate, here +Z on the left half and -Y on the right.
            static std::vector<uint8_t> cube_gxp;
            auto single=gxm.shaders[12];
            cube_gxp.assign(single.gxp.begin(),single.gxp.end());
            uint32_t table,word;std::memcpy(&table,cube_gxp.data()+0x2c,4);table+=0x2c+16;
            std::memcpy(&word,cube_gxp.data()+table,4);table+=word;word=0xfb00;std::memcpy(cube_gxp.data()+table,&word,4);
            single.gxp=cube_gxp;
            auto direction=gxm.shaders[9];
            direction.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
                vertex_program(pa,sa,out);
                const bool right=!(out[0]>>31);
                out[4]=0;out[5]=std::bit_cast<uint32_t>(right?-2.f:0.f);out[6]=std::bit_cast<uint32_t>(right?0.f:2.f);
            };
            check_packed_draw(direction,single,0,0,0,[](psvn::Machine& m){
                m.map(0x40000,0x18000,6);
                m.write(0x1000+160,15u<<17|0x03e00000u|1u<<10|1u<<12|2u<<6|2u<<3,4);m.write(0x1000+164,2u<<29|0x0cu<<24|6u<<16|6u,4);
                m.write(0x1000+168,0x40000,4);m.write(0x1000+172,0x80000000u,4);
                for(unsigned f=0;f<6;f++)for(unsigned i=0;i<4096;i++)m.write(0x40000+4*(4096*f+i),0xff000000u|(f+1)*0x20u,4);
                m.write(0x6000,0x3c003c00,4);m.write(0x6004,0x3c003c00,4);
            },[](uint32_t x){return x<8?0xff0000a0u:0xff000080u;});
        }
        {
            // A varyings +0x18 bit keeps TEXCOORD0.x = 0.5-2^-14 at F16 precision (0.5), so
            // POINT samples texel 1 (green); at F32 it stays in texel 0.
            static std::vector<uint8_t> half_gxp;
            auto half=gxm.shaders[9];
            half_gxp.assign(half.gxp.begin(),half.gxp.end());
            uint32_t varyings;std::memcpy(&varyings,half_gxp.data()+0x2c,4);varyings+=0x2c;
            half_gxp.at(varyings+24)|=1;
            half.gxp=half_gxp;
            half.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
                vertex_program(pa,sa,out);
                out[4]=std::bit_cast<uint32_t>(0.5f-0x1p-14f);
            };
            auto full=gxm.shaders[9];full.execute=half.execute;
            auto texture=[](psvn::Machine& m){p8_texture(m,0,1);};
            check_packed_draw(half,gxm.shaders[12],0x4000ff00u,0,0,texture);
            check(stopped([&]{check_packed_draw(full,gxm.shaders[12],0x4000ff00u,0,0,texture);}),"F32 TEXCOORD keeps texel 0");
            half_gxp.at(varyings+24)|=2;
            check(stopped([&]{check_packed_draw(half,gxm.shaders[12],0x4000ff00u,0,0,texture);}),
                  "half TEXCOORD bit for an output the program does not write");
        }
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x6080ff80u,0,0,[](psvn::Machine& m){p8_texture(m,1,2);});
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x4000ff00u,0,0,[](psvn::Machine& m){p4_texture(m,0,1);});
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x6080ff80u,0,0,[](psvn::Machine& m){p4_texture(m,1,2);});
        // The swizzle reorders the palette entry: RGBA, then 1BGR, whose alpha is the constant one.
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x00ff0080u,0,0,[](psvn::Machine& m){p4_texture(m,0,1);m.write(0x1000+172,m.read(0x1000+172,4)|2u<<28,4);});
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x8000ff00u,0,0,[](psvn::Machine& m){p8_texture(m,0,1);m.write(0x1000+172,m.read(0x1000+172,4)|4u<<28,4);});
        // Source-only, then source alpha over the destination, which depends on draw order.
        check_row_workers(gxm.shaders[9],gxm.shaders[12],0x0000000fu);
        check_row_workers(gxm.shaders[9],gxm.shaders[12],0x5454110fu);
        // A stop inside a worker reaches the caller as the same named shader fault.
        auto failing=gxm.shaders[12];
        failing.execute=[](std::span<uint32_t>,std::span<const uint32_t>,std::span<uint32_t>){throw psvn::Fault("worker probe");};
        check(fault_text([&]{check_row_workers(gxm.shaders[9],failing,0x0000000fu);}).find("GXP fragment program")!=std::string::npos,
              "a stop in a row worker names the shader");
        check(stopped([&]{check_packed_draw(gxm.shaders[9],gxm.shaders[12],0,0,0,[](psvn::Machine& m){p8_texture(m,1,2);m.write(0x1000+164,2u<<29|0x15u<<24|0x1001u,4);});}),
              "non-LINEAR texture types stop");
        check(stopped([&]{check_packed_draw(gxm.shaders[9],gxm.shaders[12],0,0,0,[](psvn::Machine& m){p8_texture(m,1,2);m.write(0x1000+164,3u<<29|0x0cu<<24|0x1001u,4);});}),
              "unsupported extended texture formats stop");
        check(stopped([&]{check_packed_draw(gxm.shaders[9],gxm.shaders[12],0,0,0,[](psvn::Machine& m){p8_texture(m,1,2);m.write(0x1000+160,0x80000490u,4);});}),
              "differing minification and magnification filters stop");
        check(stopped([&]{check_packed_draw(gxm.shaders[5],gxm.shaders[10],0);})&&stopped([&]{check_packed_draw(gxm.shaders[9],gxm.shaders[6],0);}),
              "a fragment input stops when the vertex program does not write that output");
        for(uint32_t x:{0x3f000000u,0xbf000000u}) {
            std::array<uint32_t,8> pa{x,0xbf000000u,0x3e800000u,0,0,0x3f000000u,0x3f800000u,0x3e800000u},out{};
            std::array<uint32_t,4> sa{0x3f800000u,0,0x3f000000u,0x3e000000u};
            auto run=[&](unsigned i){gxm.run_shader_primary(gxm.shaders.at(i).gxp,pa,sa,out);};
            run(0);
            check(out[0]==x&&out[1]==pa[1]&&out[2]==0x3f800000u&&out[3]==0x3f800000u,"clear vertex outputs");
            run(1);
            check(out[0]==x&&out[1]==pa[1]&&out[2]==pa[2]&&out[3]==0x3f800000u,"triangle vertex position");
            check(std::equal(pa.begin()+4,pa.end(),out.begin()+4),"triangle vertex varying");
            run(2);
            check(pa[0]==0x00003c00u&&pa[1]==0x30003800u,"uniform fragment color");
            pa[0]=x;pa[1]=0x3e800000u;pa[2]=0x3f800000u;pa[3]=0;
            run(3);
            check(pa[0]==(0x34003800u|((x>>16)&0x8000u))&&pa[1]==0x3c00u,"varying fragment color");
            sa[2]=0x80000001u;sa[3]=0x7e013c00u;
            run(4);
            check(pa[0]==sa[2]&&pa[1]==sa[3]&&pa[2]==0x3f800000u,"packed F16 move preserves bits");
        }
        auto gxp=gxm.shaders.at(3).gxp;
        // Halfway cases round to even: 1+2^-11 -> 0x3c00, 1+3*2^-11 -> 0x3c02; 2^-25 halfway to the smallest denormal.
        std::array<uint32_t,4> pa{0x3f801000u,0x3f803000u,0x33000001u,0x3f800001u};
        gxm.run_shader_primary(gxp,pa,{},{});
        check(pa[0]==0x3c023c00u&&pa[1]==0x3c000001u,"F32 to F16 rounds to nearest even");
        pa={0x3f800000u,0,0,0x47800000u};
        const auto original=pa;
        check(stopped([&]{gxm.run_shader_primary(gxp,pa,{},{});})&&pa==original,"atomic rejection of unverified overflow");
        check(psvn::usse_pack_u8n_f16(0x3c003800u,0xbc004000u)==0x00ffff80u,"F16 to U8N clamps and rounds");
        // Factors: the other operand's lane, a complemented lane, alphas, and a complemented first operand.
        check(psvn::usse_sop2<2,0,2,0,0>(0xff80ff40u,0x80ff4080u)==0x80804020u&&psvn::usse_sop2<1,2,1,2,2+4>(0x00ff0080u,0xffff0000u)==0xff000040u&&
              psvn::usse_sop2<0,0,0,0,2+4+8+16>(0xc0c0c0c0u,0x80402010u)==0xffffe0d0u&&psvn::usse_sop2<0,0,0,0,1+2+8>(0x00ff4000u,0u)==0xff00bfffu,
              "SOP2 selects, complements, sums and clamps each U8 lane");
        check(stopped([]{psvn::usse_f16(0x7c00u);}),"F16 infinity input stops");
        check(stopped([&]{gxm.run_shader_primary(gxp,{}, {}, {});}),"short register file");
        std::vector<uint8_t> changed(gxp.begin(),gxp.end());
        changed[12]^=1;
        check(stopped([&]{gxm.run_shader_primary(changed,pa,{},{});}),"changed GXP must miss");
        // Differential: decoded VPCK/VMAD transform against host single-rounding arithmetic.
        auto f=[](uint32_t bits){return std::bit_cast<float>(bits);};
        auto u=[](float value){return std::bit_cast<uint32_t>(value);};
        {
            std::array<uint32_t,4> pa{u(2.f),u(-3.f),0x38003c00u,0xbc004000u},sa{u(0.5f),u(1.f)},out{};
            gxm.run_shader_primary(gxm.shaders.at(14).gxp,pa,sa,out);
            check(out[0]==u(4.5f)&&out[1]==u(-11.f)&&out[2]==pa[2]&&out[3]==pa[3],
                  "SGX constant registers select F32 words and packed F16 halves");
        }
        {
            std::array<uint32_t,4> pa{u(-4.f),u(5.f),u(0.5f),u(-0.75f)},sa{u(-1.f),u(-2.f),u(-3.f),u(-4.f)},out{};
            auto program=gxm.shaders.at(15).gxp;
            gxm.run_shader_primary(program,pa,sa,out);
            check(out==std::array<uint32_t,4>{u(-1.f),u(2.f),u(0.5f),u(-0.75f)},
                  "V32MAX and V32MIN with internal lanes and absolute source");
            pa[1]=0x7fc00000u;
            check(stopped([&]{gxm.run_shader_primary(program,pa,sa,out);}),"V32MAX rejects NaN before selection");
        }
        uint32_t seed=0x2545f491u;
        auto next=[&]{seed=seed*1664525u+1013904223u;return float(int32_t(seed>>8)%8001-4000)/1000.f;};
        for(unsigned round=0;round<64;round++){
            std::array<uint32_t,4> pa{};std::array<uint32_t,16> sa{};std::array<uint32_t,4> out{};
            for(auto& value:pa)value=u(next());
            for(auto& value:sa)value=u(next());
            auto inputs=pa;
            gxm.run_shader_primary(gxm.shaders.at(13).gxp,inputs,sa,out);
            check(inputs[0]==pa[1]&&inputs[1]==pa[1]&&inputs[2]==pa[2]&&inputs[3]==pa[3],
                  "VMOV.F32 captures all lanes before writing the destination");
            check(out[0]==u(f(pa[1])+f(sa[0]))&&out[1]==u(f(pa[1])+f(sa[1]))&&
                  out[2]==u(-f(pa[2])+f(sa[2]))&&out[3]==u(-f(pa[3])+f(sa[3])),
                  "V32ADD reads the swizzled internal lanes and applies signs before addition");
            out={};
            gxm.run_shader_primary(gxm.shaders.at(7).gxp,pa,sa,out);
            for(unsigned lane=0;lane<4;lane++){
                float sum=f(sa[12+lane]);
                sum=std::fma(f(pa[2]),f(sa[8+lane]),sum);
                sum=std::fma(f(pa[1]),f(sa[4+lane]),sum);
                sum=std::fma(f(pa[0]),f(sa[lane]),sum);
                check(out[lane]==u(sum),"VMAD transform matches fused host arithmetic");
            }
        }
        {
            std::array<uint32_t,4> pa{u(1.5f),u(-2.f),u(0.25f),u(3.f)},out{0,0,0x12345678u,0};
            std::array<uint32_t,8> sa{u(-0.5f),u(4.f),u(1.f),u(-8.f),u(-2.f),u(0.75f),u(0.5f),u(-1.f)};
            gxm.run_shader_primary(gxm.shaders.at(8).gxp,pa,sa,out);
            // Negated GPI, absolute SA and GPI operands.
            check(out[0]==u(std::fma(-1.5f,2.f,0.5f))&&out[1]==u(std::fma(2.f,0.75f,4.f)),"VMAD operand modifiers");
            // i2.w = 3*1.0 + (-8); r1 = i2.w * sa7 + sa1 exercises the constant lane.
            const float r0=std::fma(std::fma(3.f,0.5f,1.f),0.5f,-0.5f),r1=std::fma(std::fma(3.f,1.f,-8.f),-1.f,4.f);
            check(out[2]==(psvn::usse_pack_f16(u(r0))|(uint32_t(psvn::usse_pack_f16(u(r1)))<<16)),"VPCK F16 half merges");
            check(out[3]==u(r1),"VPCK F16 to F32 of an exact half");
            pa[0]=0x00000001u;
            check(stopped([&]{gxm.run_shader_primary(gxm.shaders.at(8).gxp,pa,sa,out);}),"denormal VPCK input stops");
        }
        {
            // The SA update program writes a private copy: SA2 = RSQ(4), SA1 = RCP(0.5), SA3 negated.
            std::array<uint32_t,4> pa{u(1.f),u(3.f),u(5.f),0},sa{u(1.5f),u(7.f),u(9.f),u(0.75f)},out{};
            const auto uniforms=sa;
            gxm.run_shader_primary(gxm.shaders.at(18).gxp,pa,sa,out);
            check(out[0]==u(10.f)&&out[1]==u(-0.75f)&&sa==uniforms,"SA update program, literals, VDP3 and VBW");
            check(out[2]==u(2.f)&&out[3]==u(6.5f),"VMAD3 standard and extended swizzles");
            pa[2]=0x7f800000u;
            check(stopped([&]{gxm.run_shader_primary(gxm.shaders.at(18).gxp,pa,sa,out);}),"VDP infinite operand stops");
        }
        check(psvn::usse_rsq_f32(u(4.f))==u(0.5f)&&psvn::usse_rcp_f32(u(-0.5f))==u(-2.f),"VCOMP RSQ and RCP");
        check(psvn::usse_dot_f32(3,u(1.f),u(1.f),u(0x1p-24f),u(1.f),u(0x1p-48f),u(1.f),0,0)==u(1.f+0x1p-23f),"VDP rounds the exact sum once");
        // sqrt(+0) lowered as RCP(RSQ(+0)) is +0.
        check(psvn::usse_exp_f32(u(-2.f))==u(0.25f)&&psvn::usse_log_f32(u(8.f))==u(3.f)&&psvn::usse_exp_f32(0)==u(1.f),
              "VCOMP EXP and LOG are base 2");
        check(stopped([&]{psvn::usse_log_f32(u(-1.f));})&&stopped([]{psvn::usse_exp_f32(0x7f800000u);})&&
              stopped([&]{psvn::usse_exp_f32(u(200.f));}),"LOG of negative values and EXP overflow stop");
        check(psvn::usse_exp_f32(u(-126.f))==0x00800000u&&!psvn::usse_exp_f32(u(-126.5f))&&!psvn::usse_exp_f32(u(-3000.f)),
              "EXP underflow approaches the +0 of EXP(-infinity)");
        // pow(+0,y) lowered as EXP(y*LOG(+0)) is +0 for y>0; y=0 (NaN in IEEE) stops.
        check(psvn::usse_log_f32(0)==0xff800000u&&psvn::usse_log_f32(0x80000000u)==0xff800000u&&
              psvn::usse_exp_f32(psvn::usse_mul_f32(psvn::usse_log_f32(0),u(8.f)))==0&&
              psvn::usse_mul_f32(0xff800000u,u(-0.5f))==0x7f800000u&&psvn::usse_mul_f32(u(1.5f),u(-2.f))==u(-3.f),
              "EXP(y*LOG(+0)) is +0");
        check(stopped([&]{psvn::usse_mul_f32(0xff800000u,0);})&&stopped([]{psvn::usse_mul_f32(0xff800000u,0x7f800000u);})&&
              stopped([&]{psvn::usse_mul_f32(u(0x1p100f),u(0x1p100f));})&&stopped([&]{psvn::usse_mul_f32(1,u(1.f));}),
              "F32 multiply of an infinity by zero, of two infinities, overflow and denormals stop");
        check(psvn::usse_rsq_f32(0)==0x7f800000u&&psvn::usse_rcp_f32(psvn::usse_rsq_f32(0))==0,"RCP(RSQ(+0)) is +0");
        check(stopped([&]{psvn::usse_rsq_f32(u(-1.f));})&&stopped([]{psvn::usse_rsq_f32(0x80000000u);})&&
              stopped([]{psvn::usse_rsq_f32(0x7f800000u);})&&stopped([]{psvn::usse_rcp_f32(0xff800000u);})&&
              stopped([]{psvn::usse_rcp_f32(0x80000000u);})&&stopped([]{psvn::usse_rcp_f32(0);}),
              "other VCOMP zero, negative and infinite inputs stop");
        // Vertex SMP of unit 0 at (1, 0.5): texel 1 (green, a=0x80) becomes COLOR0.
        check_packed_draw(gxm.shaders[19],gxm.shaders[6],0x8000ff00u,0,0,[](psvn::Machine& m){
            p8_texture(m,0,1);
            for(unsigned i=0;i<16;i+=4){m.write(0x1000+0x2c0+i,m.read(0x1000+160+i,4),4);m.write(0x1000+160+i,0,4);}
        });
        check(stopped([&]{check_packed_draw(gxm.shaders[19],gxm.shaders[6],0,0,0,[](psvn::Machine& m){p8_texture(m,0,1);});}),
              "vertex SMP does not read fragment units");
        {
            // A replaced LOD picks the level itself, in the vertex stage too: 0, 1, 2, between 0 and 1, past the chain.
            static float level;
            auto chosen=gxm.shaders[19];
            chosen.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
                vertex_program(pa,sa,out);
                const auto rgba=psvn::usse_sample_2d_f32_replaced(0,0x3f000000,0x3f000000,std::bit_cast<uint32_t>(level));
                std::copy(rgba.begin(),rgba.end(),out.begin()+4);
            };
            auto vertex_mip=[](psvn::Machine& m){
                mip_texture(m);
                for(unsigned i=0;i<16;i+=4){m.write(0x1000+0x2c0+i,m.read(0x1000+160+i,4),4);m.write(0x1000+160+i,0,4);}
            };
            for(const auto& [lod,color]:{std::pair{0.f,0xff000000u},{-3.f,0xff000000u},{1.f,0xff000080u},{2.f,0xff0000c0u},{0.5f,0xff000040u},{9.f,0xff0000ffu}}){
                level=lod;check_packed_draw(chosen,gxm.shaders[6],color,0,0,vertex_mip);
            }
            level=1;
            check(stopped([&]{check_packed_draw(chosen,gxm.shaders[6],0xff0000c0u,0,0,[](psvn::Machine& m){
                mip_texture(m);
                for(unsigned i=0;i<16;i+=4)m.write(0x1000+0x2c0+i,m.read(0x1000+160+i,4)+(i?0:8u<<21),4);
            });}),"a replaced LOD with a bias stops");
            level=std::numeric_limits<float>::quiet_NaN();
            check(stopped([&]{check_packed_draw(chosen,gxm.shaders[6],0,0,0,vertex_mip);}),"a NaN LOD stops");
            chosen.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
                vertex_program(pa,sa,out);
                const auto rgba=psvn::usse_sample_2d_f32(0,0x3f000000,0x3f000000);std::copy(rgba.begin(),rgba.end(),out.begin()+4);
            };
            check(stopped([&]{check_packed_draw(chosen,gxm.shaders[6],0xff000000u,0,0,vertex_mip);}),"a vertex has no implicit LOD");
            // Texel centres of swizzled and block-compressed textures.
            static uint32_t(*expected)(uint32_t,uint32_t);static uint32_t columns;
            chosen.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
                vertex_program(pa,sa,out);
                for(uint32_t y=0;y<4;y++)for(uint32_t x=0;x<columns;x++){
                    const auto rgba=psvn::usse_sample_2d_f32_replaced(0,std::bit_cast<uint32_t>((float(x)+.5f)/float(columns)),std::bit_cast<uint32_t>((float(y)+.5f)/4),0);
                    for(unsigned k=0;k<4;k++)if(std::lround(std::bit_cast<float>(rgba[k])*255)!=(expected(x,y)>>(8*k)&255))throw std::runtime_error("texel order or block colors");
                }
                for(unsigned i=4;i<8;i++)out[i]=0x3f800000;
            };
            const auto vertex_unit=[](psvn::Machine& m){for(unsigned i=0;i<16;i+=4){m.write(0x1000+0x2c0+i,m.read(0x1000+160+i,4),4);m.write(0x1000+160+i,0,4);}};
            static const auto bind=vertex_unit;
            columns=8;expected=[](uint32_t x,uint32_t y){return 0xff000000u|y<<16|x;};
            check_packed_draw(chosen,gxm.shaders[6],0xffffffffu,0,0,[](psvn::Machine& m){swizzled_texture(m);bind(m);});
            columns=5; // the first five columns of the same places
            check_packed_draw(chosen,gxm.shaders[6],0xffffffffu,0,0,[](psvn::Machine& m){swizzled_texture(m);m.write(0x1000+164,5u<<29|12u<<24|4u<<12|3u,4);bind(m);});
            columns=8;expected=[](uint32_t x,uint32_t){return x<4?0xff0000ffu:x==6?0u:0xffff0000u;};
            check_packed_draw(chosen,gxm.shaders[6],0xffffffffu,0,0,[](psvn::Machine& m){block_texture(m);bind(m);});
            columns=4;expected=[](uint32_t x,uint32_t y){return std::array<uint32_t,4>{0x0000ffu,0xff0000u,0x5500aau,0xaa0055u}[x]|(y?255u:std::array<uint32_t,4>{255,0,219,36}[x])<<24;};
            check_packed_draw(chosen,gxm.shaders[6],0xffffffffu,0,0,[](psvn::Machine& m){alpha_block_texture(m);bind(m);});
            // YUV420P2 of 16x4 texels with one chroma pair on each half: studio-range BT.601 white and red from the first
            // profile, then the full-range BT.709 of the second one with Cb first.
            columns=16;static uint32_t swizzle;
            const auto video=[](psvn::Machine& m){
                p8_texture(m,0,4);
                m.write(0x1000+160,m.read(0x1000+160,4)|2u<<6|2u<<3,4);
                m.write(0x1000+164,3u<<29|0x10u<<24|15u<<12|3u,4);m.write(0x1000+172,0x80000000u|swizzle<<28,4);
                m.write(0x1000+0x54c,0,4);m.write(0x1000+0x550,3,4);
                for(uint32_t i=0;i<64;i++)m.write(0x6800+i,i%16<8?235:81,1);
                for(uint32_t i=0;i<32;i++)m.write(0x6840+i,i%16<8?128:i%2?90:240,1);
                bind(m);
            };
            swizzle=0;expected=[](uint32_t x,uint32_t){return x<8?0xffffffffu:0xff0000feu;};
            check_packed_draw(chosen,gxm.shaders[6],0xffffffffu,0,0,video);
            swizzle=3;expected=[](uint32_t x,uint32_t){return x<8?0xffebebebu:0xffff4e15u;};
            check_packed_draw(chosen,gxm.shaders[6],0xffffffffu,0,0,video);
            swizzle=4;check(stopped([&]{check_packed_draw(chosen,gxm.shaders[6],0xffffffffu,0,0,video);}),"unknown YUV swizzles stop");
            // A gather at (0.625, 0.5) of the 2x2 texture, whose red texels are 1, 0 / 0, 1: three quarters of the way
            // between the columns and halfway between the rows. Weight i belongs to texel 3-i.
            chosen.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
                vertex_program(pa,sa,out);
                const auto wide=psvn::usse_gather_2d_f32(0,0x3f200000,0x3f000000);const auto half=psvn::usse_gather_2d(0,0x3f200000,0x3f000000);
                if(wide!=std::array<uint32_t,6>{0,0x3f800000,0,0x3f800000,0x36003000,0x30003600}||
                   half!=std::array<uint32_t,4>{0x3c000000,0x3c000000,wide[4],wide[5]})throw std::runtime_error("gathered texels and weights");
                for(unsigned i=4;i<8;i++)out[i]=0x3f800000;
            };
            check_packed_draw(chosen,gxm.shaders[6],0xffffffffu,0,0,[](psvn::Machine& m){
                p8_texture(m,1,2);
                for(unsigned i=0;i<16;i+=4){m.write(0x1000+0x2c0+i,m.read(0x1000+160+i,4),4);m.write(0x1000+160+i,0,4);}
            });
            // Each axis names its face of a 64x64 U8U8U8 RGB cube map, and one off-axis texel fixes the orientation.
            chosen.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
                vertex_program(pa,sa,out);
                const auto at=[](float x,float y,float z){
                    const auto rgba=psvn::usse_sample_cube_f32(0,std::bit_cast<uint32_t>(x),std::bit_cast<uint32_t>(y),std::bit_cast<uint32_t>(z));
                    std::array<uint32_t,4> bytes;for(unsigned k=0;k<4;k++)bytes[k]=uint32_t(std::lround(std::bit_cast<float>(rgba[k])*255));
                    return bytes;
                };
                const std::array<std::array<float,3>,6> axes{{{2,0,0},{-2,0,0},{0,2,0},{0,-2,0},{0,0,2},{0,0,-2}}};
                for(unsigned f=0;f<6;f++)if(at(axes[f][0],axes[f][1],axes[f][2])!=std::array<uint32_t,4>{10*f+10,0,7,255})throw std::runtime_error("cube face");
                // The first texel of each face, at (-1, -1) of its plane.
                const float e=63/64.f;
                const std::array<std::array<float,3>,6> corners{{{1,e,e},{-1,e,-e},{-e,1,-e},{-e,-1,e},{-e,e,1},{e,e,-1}}};
                for(unsigned f=0;f<6;f++)if(at(corners[f][0],corners[f][1],corners[f][2])[1]!=200)throw std::runtime_error("cube orientation");
                for(unsigned i=4;i<8;i++)out[i]=0x3f800000;
            };
            static bool flat;
            const auto cube=[](psvn::Machine& m){
                m.map(0x40000,0x12000,6);
                m.write(0x1000+160,15u<<17|0x03e00000u|0x80000000u|1u<<10|1u<<12|2u<<6|2u<<3,4);m.write(0x1000+164,(flat?0u:2u<<29)|0x18u<<24|6u<<16|6u,4);
                m.write(0x1000+168,0x40000,4);m.write(0x1000+172,0x90000000u,4);
                for(unsigned f=0;f<6;f++)for(unsigned i=0;i<4096;i++){
                    const uint32_t at=0x40000+3*(4096*f+i);m.write(at,7,1);m.write(at+1,i?0:200,1);m.write(at+2,10*f+10,1);
                }
                bind(m);
            };
            check(fault_text([&]{check_packed_draw(chosen,gxm.shaders[6],0xffffffffu,0,0,cube);}).empty(),"cube map faces");
            flat=true;check(stopped([&]{check_packed_draw(chosen,gxm.shaders[6],0xffffffffu,0,0,cube);}),"a cube read of another texture type stops");
            // The same gather of a tiled 64x64 F32M shadow map around texel (32, 32), where four 32x32 tiles meet. The mask
            // bit in the sign's place is not part of the value.
            chosen.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
                vertex_program(pa,sa,out);
                const auto wide=psvn::usse_gather_2d_f32(0,0x3f000000,0x3f000000);
                if(wide!=std::array<uint32_t,6>{0x3f000000,0x3f400000,0x3e800000,0x3e000000,0x34003400,0x34003400})throw std::runtime_error("shadow map texels");
                for(unsigned i=4;i<8;i++)out[i]=0x3f800000;
            };
            static bool plain;
            const auto shadow=[](psvn::Machine& m){
                m.map(0x40000,0x4000,6);
                m.write(0x1000+160,3u<<21|0x03800000u|1u<<10|1u<<12|2u<<6|2u<<3,4);m.write(0x1000+164,4u<<29|0x13u<<24|63u<<12|63u,4);
                m.write(0x1000+168,0x40000,4);m.write(0x1000+172,0x80000000u,4);
                const auto put=[&](uint32_t tile,uint32_t x,uint32_t y,uint32_t value){m.write(0x40000+4*(tile*1024+y*32+x),value,4);};
                put(0,31,31,0x3e000000);put(1,0,31,0xbe800000);put(2,31,0,0x3f000000);put(3,0,0,0xbf400000);
                bind(m);
                if(plain)m.write(0x1000+0x2c0+12,0x90000000u,4);
            };
            check_packed_draw(chosen,gxm.shaders[6],0xffffffffu,0,0,shadow);
            plain=true;check(stopped([&]{check_packed_draw(chosen,gxm.shaders[6],0xffffffffu,0,0,shadow);}),"other swizzles of a shadow map stop");
        }
        {
            // A vertex program that reads its user uniform buffer 0 at 0x5400 through a computed address. Its category 4
            // parameter gives the 32 readable bytes.
            auto skinned=gxm.shaders[19];
            std::vector<uint8_t> image(skinned.gxp.begin(),skinned.gxp.end());
            auto put=[&](size_t at,uint32_t value){std::memcpy(image.data()+at,&value,4);};
            const uint32_t table=uint32_t(image.size()+3)&~3u;
            image.resize(table+16);put(8,uint32_t(image.size()));put(0x18,0x10000002);put(0x24,1);put(0x28,table-0x28);
            put(table+4,0x10094);put(table+8,32);
            put(table+12,0);
            skinned.gxp=image;
            static uint32_t offset;
            skinned.execute=[](std::span<uint32_t> pa,std::span<const uint32_t> sa,std::span<uint32_t> out){
                vertex_program(pa,sa,out);
                psvn::usse_load(psvn::usse_uniform_buffer(0)+offset,&out[4],4);
            };
            auto textured=[](psvn::Machine& m){
                p8_texture(m,1,2);
                for(unsigned i=0;i<16;i+=4){m.write(0x1000+0x2c0+i,m.read(0x1000+160+i,4),4);m.write(0x1000+160+i,0,4);}
            };
            auto bones=[](psvn::Machine& m){
                p8_texture(m,1,2);
                for(unsigned i=0;i<16;i+=4){m.write(0x1000+0x2c0+i,m.read(0x1000+160+i,4),4);m.write(0x1000+160+i,0,4);}
                m.write(0x1000+0x22c,0x5400,4);for(unsigned i=4;i<8;i++)m.write(0x5400+4*i,0x3f800000,4);
            };
            offset=16;check_packed_draw(skinned,gxm.shaders[6],0xffffffffu,0,0,bones);
            check(stopped([&]{check_packed_draw(skinned,gxm.shaders[6],0xffffffffu,0,0,textured);}),"an unbound uniform buffer stops");
            for(const uint32_t outside:{20u,0xfffffffcu,18u}){
                offset=outside;check(stopped([&]{check_packed_draw(skinned,gxm.shaders[6],0xffffffffu,0,0,bones);}),"a load outside its uniform buffer stops");
            }
            check(psvn::usse_pack_s16(0x42fe0000)==127&&psvn::usse_pack_s16(0xbf800000)==0xffff&&stopped([]{psvn::usse_pack_s16(0x3f000000);})&&
                  stopped([]{psvn::usse_pack_s16(0x47000000);}),"whole numbers pack to S16");
            check(psvn::usse_pack_u16(0x477fff00)==0xffff&&stopped([]{psvn::usse_pack_u16(0xbf800000);})&&stopped([]{psvn::usse_pack_u16(0x47800000);}),"whole numbers pack to U16");
            const uint32_t uniforms[]={1,2,3,4};uint32_t loaded[2]{};psvn::usse_load_uniform(uniforms,8,loaded,2);
            check(loaded[0]==3&&loaded[1]==4&&stopped([&]{psvn::usse_load_uniform(uniforms,12,loaded,2);})&&stopped([&]{psvn::usse_load_uniform(uniforms,2,loaded,1);})&&
                  stopped([&]{psvn::usse_load_uniform(uniforms,16,loaded,1);}),"loads stay inside the default uniform buffer");
        }
        {
            // Default uniform buffer words past the SA copy, VTST/BR if-else and VDUAL pairs.
            const std::array<uint32_t,6> sa{u(3.f),u(2.f),0,0,u(5.f),u(7.f)};
            for(const float x:{1.f,0.25f}){
                std::array<uint32_t,4> pa{u(x),u(2.f),u(2.f),0};std::array<uint32_t,8> out{};
                gxm.shaders[20].execute(pa,sa,out);
                const bool taken=x>0.5f;
                check(out[0]==u(taken?15.f:8.f)&&out[1]==u(taken?14.f:9.f),"predicated branch selects one block");
                check(out[2]==psvn::usse_rsq_f32(u(x+3.f))&&out[3]==u(x*x+8.f),"VDUAL issues both operations");
                check(out[4]==u(x*x+2*x+3.f)&&out[5]==u(10.f)&&out[6]==u(x+3.f)&&out[7]==u(4.f),"vec4 VDUAL VMAD with VMOV");
            }
        }
        {
            // V32FRC is src1 - floor(src2): negative values take the floor, not truncation.
            std::array<uint32_t,4> pa{u(2.75f),u(-1.25f),0,0},out{};
            gxm.shaders[21].execute(pa,{},out);
            check(out[0]==u(0.75f)&&out[1]==u(0.75f),"V32FRC subtracts the floor");
        }
        check(psvn::usse_fmad_f32(u(2.f),u(3.f),u(-6.f))==0,"exact cancellation gives +0");
        check(stopped([&]{psvn::usse_fmad_f32(u(3e38f),u(2.f),0);}),"F32 multiply-add overflow stops");
        check(psvn::usse_fmad_f32(u(1e-30f),u(1e-10f),0)==0&&psvn::usse_mul_f32(u(-0x1p-126f),u(0.5f))==0x80000000u&&
              psvn::usse_mul_f32(u(0x1p-125f),u(0.5f))==0x00800000u&&psvn::usse_dot_f32(3,u(1e-20f),u(1e-20f),0,0,0,0,0,0)==0,
              "F32 results below 2^-126 are zeros of the same sign");
        check(stopped([&]{psvn::usse_fmad_f32(0x7fc00000u,0,0);}),"F32 multiply-add NaN operand stops");
        check(psvn::usse_round_f32(-0x1p-130)==0x80000000u&&psvn::usse_round_f32(0x1p-126)==0x00800000u&&
              stopped([&]{psvn::usse_round_f32(0x1p128);}),"an F32 result of an F16 operation underflows to a signed zero");
        check(psvn::usse_exp_f32(psvn::usse_fmad_f32(psvn::usse_log_f32(0),u(11.5f),0))==0&&
              psvn::usse_fmad_f32(u(-2.f),0xff800000u,0)==0x7f800000u,"pow(0, y) also lowers through a multiply-add of zero");
        check(stopped([&]{psvn::usse_fmad_f32(0xff800000u,u(2.f),u(1.f));})&&stopped([]{psvn::usse_fmad_f32(0xff800000u,0,0);})&&
              stopped([]{psvn::usse_fmad_f32(0xff800000u,0x7fc00000u,0);})&&stopped([&]{psvn::usse_fmad_f32(u(1.f),u(2.f),0x7f800000u);}),
              "other infinite multiply-adds stop");
        check(psvn::usse_unpack_f16(0x0001u)==u(0x1p-24f)&&psvn::usse_unpack_f16(0xc000u)==u(-2.f),"F16 to F32 is exact");
        check(psvn::usse_pack_f16(0x7f800000u)==0x7c00u&&psvn::usse_pack_f16(0xff800000u)==0xfc00u&&stopped([]{psvn::usse_pack_f16(0x7fc00000u);})&&
              psvn::usse_rcp_f32(psvn::usse_unpack_f16(psvn::usse_pack_f16(psvn::usse_rsq_f32(0))))==0,"F16 RCP(RSQ(+0)) is +0 and NaNs stop");
        // Three uniform buffers of one program: SA0 of buffer 0 is an element's number, SA3 the byte offset 16 in buffer 3.
        const auto arrays=[](psvn::Machine& m){
            m.write(0x1000+636,0,4); // no default buffer
            for(unsigned i:{0u,1u,3u})m.write(0x1000+0x22c+4*i,0x5400+0x100*i,4);
            m.write(0x5400,0x3f800000,4);m.write(0x540c,0x10010,4);
            for(unsigned i=0;i<8;i++)m.write(0x5700+4*i,i<4?0x3e800000u:i==5?0x3f000000u:i==6?0u:0x3f800000u,4);
        };
        const auto& element=gxm.shaders[23];const auto& interpolated=gxm.shaders[6];
        check_packed_draw(element,interpolated,0xff0080ffu,0,0,arrays);
        // A buffer in two mappings that follow each other is one range for the GPU; with a page missing it is not.
        const auto halves=[](psvn::Machine& m){auto& maps=m.gxm.mappings;const auto whole=maps.find(0x1000)->second;maps.erase(0x1000);
            maps.emplace(0x1000,psvn::Gxm::Mapping{0x4710,whole.attributes});maps.emplace(0x5710,psvn::Gxm::Mapping{whole.size-0x4710,whole.attributes});};
        static void(*arranged)(psvn::Machine&);static void(*split)(psvn::Machine&);arranged=arrays;split=halves;
        check_packed_draw(element,interpolated,0xff0080ffu,0,0,[](psvn::Machine& m){arranged(m);split(m);});
        check(fault_text([&]{check_packed_draw(element,interpolated,0,0,0,[](psvn::Machine& m){arranged(m);split(m);
            const auto last=m.gxm.mappings.find(0x5710)->second;m.gxm.mappings.erase(0x5710);m.gxm.mappings.emplace(0x5714,last);});}).find("not GPU-readable")!=std::string::npos,"a gap between two mappings stops");
        for(const auto& [at,value,text]:std::initializer_list<std::tuple<uint32_t,uint32_t,const char*>>{
                {0x540c,0x10014,"USSE load outside its uniform buffer"},{0x540c,0x10,"offset in another form"},{0x5400,0x40000000,"index beyond the uniform registers"},
                {0x1000+0x22c,0,"without a uniform buffer"},{0x1000+0x230,0,"without the uniform buffer"},{0x1000+0x238,0x20000,"not GPU-readable"}}){
            static uint32_t place,word;place=at;word=value;static void(*base)(psvn::Machine&);base=arrays;
            check(fault_text([&]{check_packed_draw(element,interpolated,0,0,0,[](psvn::Machine& m){base(m);m.write(place,word,4);});}).find(text)!=std::string::npos,text);
        }
        check(psvn::usse_unorm16(1.0)==0xffff&&psvn::usse_unorm16(-1.0)==0&&psvn::usse_unorm16(double(std::bit_cast<float>(0x38800080u))*3)==12,"U16 normalizes");
        // The GPU renderer draws the same quads from the SPIR-V form of the same programs (D49).
        std::string no_gpu;gpu=psvn::GpuRenderer::create(no_gpu);
        if(!gpu)std::printf("GPU renderer not checked: %s\n",no_gpu.c_str());
        else{
            const auto& quad=gxm.shaders[0];const auto& plain=gxm.shaders[4];const auto& textured=gxm.shaders[12];const auto& varying=gxm.shaders[9];
            check_packed_draw(quad,plain,0xff0080ffu);
            check_packed_draw(quad,plain,0xff0080ffu,0,0,fan,nullptr,false,0x10000000);
            check_packed_draw(quad,plain,0xff0080ffu,0,0,[](psvn::Machine& m){m.write(0x1000+532,2,4);});
            check(fault_text([&]{check_packed_draw(quad,plain,0xff0080ffu,0,0,[](psvn::Machine& m){m.write(0x1000+532,1,4);});})=="packed draw color or padding","GPU culling");
            check(depth_draw(0x400000,1.f).empty()&&depth_draw(0x500000,1.f).empty()&&depth_draw(0x1800000,0.f).empty()&&
                  depth_draw(0x400000,0.f)=="packed draw color or padding"&&depth_draw(0x1000000,0.f)=="packed draw color or padding","GPU depth functions and writes");
            for(const StencilCase& s:{StencilCase{7,0x5a,0,0,2,255,0x0f,0x31,0x3a,true,true},{2,0x35,1,0,0,255,255,0xc5,0,false,true},{1,3,0,0,3,255,255,4,5,true,true},
                                      {0,0,5,0,0,255,255,0x0f,0xf0,false,true},{7,0,0,0,3,255,255,255,255,true,true},{7,0x11,0,2,1,255,255,8,0x11,false,false}}){
                stencil=s;check(stencil_draw(plain).empty(),"GPU stencil comparisons, operations and masks");
            }
            check_packed_draw(quad,plain,0x112280ffu,0x00000006,0x11223344);
            check_packed_draw(quad,plain,0x11003344u,0x01010108,0x11223344);
            check_packed_draw(varying,gxm.shaders[10],0xff185088u,0x5154110fu,0xff204060u);
            check_packed_draw(quad,gxm.shaders[22],0xab000000u,0,0,[](psvn::Machine& m){
                for(uint32_t y=0;y<8;y++)for(uint32_t x=0;x<16;x++)m.write(0x7000+4*(y*20+x),0xabcdef12u,4);});
            check_packed_draw(packed_vertex,plain,0xff0080ffu,0,0,[](psvn::Machine& m){
                m.write(0x2204,0x0208,4);m.write(0x2210,4,4);
                for(unsigned i=0;i<4;i++)m.write(0x5000+4*i,(i&1?0x3c00u:0xbc00u)|(i&2?0x3c000000u:0xbc000000u),4);});
            check_packed_draw(varying,textured,0x80402010u,0,0,[](psvn::Machine& m){rgba_texture(m,true,52);});
            check_packed_draw(varying,textured,0x80402010u,0,0,tiled_texture,nullptr,false,0x0c000000,tiled_surface);
            check_packed_draw(varying,textured,0x80102040u,0,0,[](psvn::Machine& m){rgba_texture(m,false,1,0x0c001000);});
            check_packed_draw(varying,textured,0x80402010u,0,0,half_texture);
            check_packed_draw(varying,textured,0x40404040u,0,0,sixteen_texture);
            // A D16 depth surface is sampled from the GPU's copy, in steps of 16 bits.
            check_packed_draw(varying,textured,0x40404040u,0,0,sixteen_tile,nullptr,false,0x0c000000,[](psvn::Machine& m){
                auto& context=m.gxm.contexts.at(0x1000);const auto before=gpu->readbacks;
                context.gpu=gpu->begin(m,context,{32,32,0x2555004,0,0.75f,0,psvn::gpu_range(m,0x7000,4*8*20),psvn::gpu_range(m,0x7800,2*32*32)});
                gpu->end(m,context,true);context.gpu=gpu->begin(m,context,{16,8,0,0,1,0,psvn::gpu_range(m,0x7000,4*8*20),{}});
                psvn::Cpu c;c.r[0]=0x1000;c.r[1]=0x0c000000;c.r[3]=0x5100;c.r[13]=0x5200;
                if(m.gxm.service(m,c,psvn::Import{0x8001,0xf76b66bd,1,"sceGxmDraw"}))throw psvn::Fault("draw with a D16 texture");
                gpu->end(m,context,false);context.gpu.reset();
                if(gpu->readbacks!=before)throw psvn::Fault("a D16 depth surface left the GPU to be sampled");
                if(m.read(0x7000,4)!=0xbfbfbfbfu||m.read(0x7800,2)!=49151)throw psvn::Fault("texels of a D16 depth surface");
            });
            check_packed_draw(varying,textured,0x4000ff00u,0,0,[](psvn::Machine& m){p8_texture(m,0,1);});
            check_packed_draw(varying,textured,0x6080ff80u,0,0,[](psvn::Machine& m){p4_texture(m,1,2);});
            check_packed_draw(varying,gxm.shaders[16],0xff0000ffu,0,0,dependent);
            check_packed_draw(varying,gxm.shaders[17],0xff0000ffu,0,0,dependent);
            check_packed_draw(element,interpolated,0xff0080ffu,0,0,arrays);
            // A host write between two scenes reaches the surface the GPU keeps: the second draw replaces only red and green.
            check_packed_draw(quad,plain,0xff0080ffu,0,0,nullptr,nullptr,false,0x0c000000,[](psvn::Machine& m){
                m.write(0x7000,0x44332211,4);m.write(0x2100+104,0x2180,4);m.write(0x2180,6,4);
                auto& context=m.gxm.contexts.at(0x1000);
                context.gpu=gpu->begin(m,context,{16,8,0,0,1,0,psvn::gpu_range(m,0x7000,4*8*20),{}});
                psvn::Cpu c;c.r[0]=0x1000;c.r[1]=0x0c000000;c.r[3]=0x5100;c.r[13]=0x5200;
                const auto result=m.gxm.service(m,c,psvn::Import{0x8001,0xf76b66bd,1,"sceGxmDraw"});
                gpu->end(m,context,false);context.gpu.reset();const auto before=gpu->readbacks;
                if(result||m.read(0x7000,4)!=0x443380ffu||m.read(0x7004,4)!=0xff0080ffu||gpu->readbacks!=before+1)throw psvn::Fault("surface shared by host and GPU");
            });
            // Two multisampled scenes on a surface the host reads each time: it sees the second one.
            check_packed_draw(quad,plain,0xff0080ffu,0,0,nullptr,nullptr,false,0x0c000000,[](psvn::Machine& m){
                m.write(0x7000,0x44332211,4);m.write(0x2180,6,4);
                auto& context=m.gxm.contexts.at(0x1000);context.multisampled=true;m.gxm.render_targets.at(1).msaa=2;
                for(const uint32_t blend:{0x2180u,0u}){
                    m.write(0x2100+104,blend,4);
                    context.gpu=gpu->begin(m,context,{16,8,0,0,1,0,psvn::gpu_range(m,0x7000,4*8*20),{}});
                    psvn::Cpu c;c.r[0]=0x1000;c.r[1]=0x0c000000;c.r[3]=0x5100;c.r[13]=0x5200;
                    if(m.gxm.service(m,c,psvn::Import{0x8001,0xf76b66bd,1,"sceGxmDraw"}))throw psvn::Fault("multisampled draw");
                    gpu->end(m,context,false);context.gpu.reset();
                }
                if(m.read(0x7000,4)!=0xff0080ffu)throw psvn::Fault("the host reads an older multisampled scene");
            });
            // Depth and stencil stay on the GPU between two scenes that store and load an S8D24 surface, and reach guest memory packed.
            check_packed_draw(quad,plain,0xff0080ffu,0,0,nullptr,nullptr,false,0x0c000000,[](psvn::Machine& m){
                auto& context=m.gxm.contexts.at(0x1000);constexpr uint32_t control=0x1266006,surface=0x7800;const auto before=gpu->readbacks;
                for(const bool second:{false,true}){
                    m.write(0x1000+452,0x01d00000u|0x100|(second?0x3au:0x5au),4);
                    m.write(0x1000+460,second?2u<<25|3u<<16|0xffffu:7u<<25|2u<<16|0xff0fu,4);
                    context.gpu=gpu->begin(m,context,{16,8,control,second?0u:0x31u,second?1.f:0.3f,uint8_t(second?0:0x31),psvn::gpu_range(m,0x7000,4*8*20),psvn::gpu_range(m,surface,4*32*32)});
                    if(second&&!gpu->load_depth(*context.gpu,nullptr,nullptr))throw psvn::Fault("depth surface left the GPU");
                    psvn::Cpu c;c.r[0]=0x1000;c.r[1]=0x0c000000;c.r[3]=0x5100;c.r[13]=0x5200;
                    if(m.gxm.service(m,c,psvn::Import{0x8001,0xf76b66bd,1,"sceGxmDraw"}))throw psvn::Fault("draw with a stored depth surface");
                    gpu->end(m,context,true);context.gpu.reset();
                }
                if(gpu->readbacks!=before)throw psvn::Fault("depth surface read back between scenes");
                const uint32_t word=uint32_t(double(0.3f)*16777215.0+0.5)|0x3b000000u;
                for(uint32_t y=0;y<8;y++)for(uint32_t x=0;x<32;x++)if(m.read(surface+4*(32*y+x),4)!=(x<16?word:0u))throw psvn::Fault("packed depth and stencil");
            });
            // A program without a SPIR-V form is drawn by the software renderer, which continues the scene and is counted.
            auto untranslated=plain;untranslated.vulkan={};
            check(fault_text([&]{check_packed_draw(quad,untranslated,0xff0080ffu);}).starts_with("the GPU renderer declined: ")&&gpu->declined==1,"declined draws are counted");
            gpu.reset();
        }
        std::puts("Offline-compiled GXP primary programs passed position, varying and packed color checks.");
        return 0;
    } catch(const std::exception& error) {
        std::fprintf(stderr,"%s\n",error.what());
        return 1;
    }
}
