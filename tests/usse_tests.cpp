#include <psvn/runtime.hpp>
#include <algorithm>
#include <cstdio>

void register_test_programs(psvn::Gxm&);

int main() {
    try {
        psvn::Gxm gxm;
        register_test_programs(gxm);
        auto check=[](bool result,const char* label){if(!result)throw std::runtime_error(label);};
        check(gxm.shaders.size()==4,"shader registration");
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
        std::puts("Four offline-compiled GXP primary programs passed position, varying and packed color checks.");
        return 0;
    } catch(const std::exception& error) {
        std::fprintf(stderr,"%s\n",error.what());
        return 1;
    }
}
