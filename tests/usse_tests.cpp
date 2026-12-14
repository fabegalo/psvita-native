#include <psvn/runtime.hpp>
#include <algorithm>
#include <bit>
#include <cstdio>

void register_test_programs(psvn::Gxm&);

// Replay a two-triangle quad through the software draw path with a padded color surface.
static void check_packed_draw(const psvn::Gxm::ShaderPrimary& vertex,const psvn::Gxm::ShaderPrimary& fragment,uint32_t color){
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
        throw Fault("packed draw coverage");
    for(unsigned i=0;i<height*stride;i++)
        if(m.read(0x7000+i*4,4)!=(i%stride<width?color:0u))throw Fault("packed draw color or padding");
}

int main() {
    try {
        psvn::Gxm gxm;
        register_test_programs(gxm);
        auto check=[](bool result,const char* label){if(!result)throw std::runtime_error(label);};
        check(gxm.shaders.size()==7,"shader registration");
        check_packed_draw(gxm.shaders[0],gxm.shaders[4],0xff0080ffu);
        check_packed_draw(gxm.shaders[5],gxm.shaders[6],0x400080ffu);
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
        auto stopped=[](auto probe){try{probe();return false;}catch(const psvn::Fault&){return true;}};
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
        std::puts("Offline-compiled GXP primary programs passed position, varying and packed color checks.");
        return 0;
    } catch(const std::exception& error) {
        std::fprintf(stderr,"%s\n",error.what());
        return 1;
    }
}
