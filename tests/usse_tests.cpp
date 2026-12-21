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
}

// Replay a two-triangle quad through the software draw path with a padded color surface.
static void check_packed_draw(const psvn::Gxm::ShaderPrimary& vertex,const psvn::Gxm::ShaderPrimary& fragment,uint32_t color,
                              uint32_t blend=0,uint32_t destination=0,void(*setup)(psvn::Machine&)=nullptr,
                              uint32_t(*pixel)(uint32_t)=nullptr,bool compare_spans=false,uint32_t primitive=0x0c000000,
                              void(*verify)(psvn::Machine&)=nullptr,uint32_t covered=16*8){
    using namespace psvn;
    Machine m;Cpu c;m.map(0x1000,0x8000,6);
    auto& g=m.gxm;
    g.initialized=true;g.shaders={vertex,fragment};g.mappings[0x1000]={0x8000,3};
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
    c.r[0]=ctx;c.r[1]=primitive;c.r[3]=0x5100;c.r[13]=0x5200;put(c.r[13],4);
    if(g.service(m,c,Import{0x8001,0xf76b66bd,1,"sceGxmDraw"})||g.fragments!=covered)
        throw Fault("packed draw coverage");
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
    g.initialized=true;g.shaders={vertex,fragment};g.mappings[0x1000]={0x8000,3};g.mappings[0x9000]={0x2000,3};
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
        check(gxm.shaders.size()==23,"shader registration");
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
        check(fault_text([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
                  m.write(0x1000+452,0xc00000,4);m.write(0x1000+512,std::bit_cast<uint32_t>(2.f),4);});})
                  .find("outside [0, 1]")!=std::string::npos&&
              fault_text([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
                  m.write(0x1000+460,0x0e010000,4);});}).find("stencil")!=std::string::npos&&
              fault_text([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
                  m.write(0x1000+452,0x01d00800,4);});}).find("two-sided")!=std::string::npos&&
              fault_text([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
                  m.write(0x1000+452,0xc00000,4);m.gxm.render_targets.at(1).msaa=1;});}).find("multisampled")!=std::string::npos,
              "depth outside [0, 1], stencil, two-sided state and multisampled depth stop");
        check(depth_draw(0xc00000,1.f,true).empty(),"depth testing keeps the uniform spans equal to scalar coverage");
        // Positions at +/-2 put every vertex outside the x/y clip planes: the quad still
        // covers exactly the 16x8 surface. Positions far past the guard band stop.
        check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
            for(unsigned i=0;i<8;i++)m.write(0x5000+4*i,std::bit_cast<uint32_t>(i&1?(i&4?2.f:-2.f):(i&2?2.f:-2.f)),4);});
        check(fault_text([&]{check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu,0,0,[](psvn::Machine& m){
                  m.write(0x5000,std::bit_cast<uint32_t>(-1e6f),4);});}).find("guard band")!=std::string::npos,
              "window positions beyond the guard band stop");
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
        check(stopped([&]{check_packed_draw(gxm.shaders[9],gxm.shaders[16],0,0,0,[](psvn::Machine& m){
            p8_texture(m,0,1);
        });}),"dependent sampler cannot use another unit");
        check(stopped(unbound),"faulting draw cannot leak a sampler");
        // uv=(1,0.5), point clamp samples the second texel of row 1.
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x80402010u,0,0,[](psvn::Machine& m){rgba_texture(m,false,1);});
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x80402010u,0,0,[](psvn::Machine& m){rgba_texture(m,false,0);});
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x80402010u,0,0,[](psvn::Machine& m){rgba_texture(m,true,52);});
        // Texel word 0x80402010 as ARGB is R=0x40 G=0x20 B=0x10 A=0x80; as RGB1, R=0x80 G=0x40 B=0x20 A=1.
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x80102040u,0,0,[](psvn::Machine& m){rgba_texture(m,false,1,0x0c001000);});
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0xff204080u,0,0,[](psvn::Machine& m){rgba_texture(m,false,1,0x0c006000);});
        // U8 rows align to eight bytes: 1RRR is opaque luminance, R111 white with alpha.
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0xff808080u,0,0,[](psvn::Machine& m){u8_texture(m,0x00005000);});
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x80402010u,0,0,half_texture);
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x80000000u,0,0,half_alpha_texture);
        // The constant fragment output (1, 1/2, 0, 1) stored as F16 in each surface swizzle.
        check_half_draw(gxm.shaders[0],gxm.shaders[4],5,0,0x3c00000038003c00ull);
        check_half_draw(gxm.shaders[0],gxm.shaders[4],0,2,0x3c00380000003c00ull);
        check(stopped([&]{check_half_draw(gxm.shaders[0],gxm.shaders[4],1,0,0);}),"UCHAR4 output into an F16 surface stops");
        check_packed_draw(gxm.shaders[9],gxm.shaders[12],0x80ffffffu,0,0,[](psvn::Machine& m){u8_texture(m,0x00007000);});
        check(stopped([&]{check_packed_draw(gxm.shaders[9],gxm.shaders[12],0,0,0,[](psvn::Machine& m){u8_texture(m,0);});}),
              "U8 swizzle R stops");
        check(stopped([&]{check_packed_draw(gxm.shaders[9],gxm.shaders[12],0,0,0,[](psvn::Machine& m){rgba_texture(m,false,2);});}),
              "multiple mip levels need LOD selection");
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
              stopped([&]{psvn::usse_exp_f32(u(200.f));})&&stopped([&]{psvn::usse_exp_f32(u(-140.f));}),
              "LOG of negative values and EXP overflow or denormal results stop");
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
        check(stopped([&]{psvn::usse_fmad_f32(u(1e-30f),u(1e-10f),0);}),"F32 multiply-add denormal result stops");
        check(stopped([&]{psvn::usse_fmad_f32(0x7fc00000u,0,0);}),"F32 multiply-add NaN operand stops");
        check(psvn::usse_unpack_f16(0x0001u)==u(0x1p-24f)&&psvn::usse_unpack_f16(0xc000u)==u(-2.f),"F16 to F32 is exact");
        std::puts("Offline-compiled GXP primary programs passed position, varying and packed color checks.");
        return 0;
    } catch(const std::exception& error) {
        std::fprintf(stderr,"%s\n",error.what());
        return 1;
    }
}
