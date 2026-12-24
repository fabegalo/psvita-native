#include <psvn/runtime.hpp>
#include <algorithm>
#include <bit>
#include <cmath>
#include <cstdio>
#include <string>

namespace psvn {
constinit thread_local bool usse_neighbour_done=false;
void usse_stop(const char* reason) {throw Fault(reason);}
void usse_stop(const char* reason,uint32_t a,uint32_t b,uint32_t c) {
    char operands[48];std::snprintf(operands,sizeof operands," (operands %08x %08x %08x)",a,b,c);
    throw Fault(std::string(reason)+operands);
}

uint32_t usse_mul_one(uint32_t bits) {
    auto magnitude=bits&0x7fffffffu;
    if((magnitude&&magnitude<0x00800000u)||magnitude>=0x7f800000u)
        throw Fault("USSE VMUL requires unverified denormal or special-value handling");
    return bits;
}

// VDP: products of finite F32 values are exact in double; their sum rounds there
// and once more to F32. shortcut: SGX dot-product rounding is not hardware-verified;
// denormal, infinite and NaN operands and overflow stop.
uint32_t usse_dot_f32(unsigned n,uint32_t a0,uint32_t b0,uint32_t a1,uint32_t b1,uint32_t a2,uint32_t b2,uint32_t a3,uint32_t b3) {
    const uint32_t terms[8]={a0,b0,a1,b1,a2,b2,a3,b3};
    double sum=0;
    for(unsigned i=0;i<2*n;i+=2){
        if(usse_unverified_f32(terms[i])||usse_unverified_f32(terms[i+1]))
            throw Fault("USSE F32 dot product of denormal, infinite or NaN operands is unverified");
        sum+=double(std::bit_cast<float>(terms[i]))*double(std::bit_cast<float>(terms[i+1]));
    }
    const uint32_t result=usse_underflow_f32(std::bit_cast<uint32_t>(float(sum)));
    if(usse_unverified_f32(result))throw Fault("USSE F32 dot product overflow is unverified");
    return result;
}
// VCOMP RCP and RSQ, evaluated in double and rounded to F32. shortcut: the SGX complex unit's
// precision is not hardware-verified. The 3.74 shader compiler lowers sqrt(x) to RCP(RSQ(x))
// (Paf vertex GUID 83f2bf8f), which yields sqrt(+0)=+0 only if RSQ(+0) is +infinity and
// RCP(+infinity) is +0; those two cases follow. Other zero, negative and special inputs stop.
uint32_t usse_rcp_f32(uint32_t bits) {
    if(bits==0x7f800000u)return 0;
    if(usse_unverified_f32(bits)||!(bits&0x7fffffffu))throw Fault("USSE RCP of zero, denormal, infinite or NaN values is unverified");
    const uint32_t result=std::bit_cast<uint32_t>(float(1.0/double(std::bit_cast<float>(bits))));
    if(usse_unverified_f32(result))throw Fault("USSE RCP overflow or denormal result is unverified");
    return result;
}
uint32_t usse_rsq_f32(uint32_t bits) {
    if(!bits)return 0x7f800000u;
    if(usse_unverified_f32(bits)||!(bits&0x7fffffffu)||bits>>31)
        throw Fault("USSE RSQ of zero, negative, denormal, infinite or NaN values is unverified");
    return std::bit_cast<uint32_t>(float(1.0/std::sqrt(double(std::bit_cast<float>(bits)))));
}
// VCOMP LOG and EXP are base 2, evaluated in double and rounded to F32. shortcut: the SGX
// complex unit's precision is not hardware-verified. The 3.74 shader compiler lowers
// pow(x,y) to EXP(y*LOG(x)) (Paf fragment GUID 647453e7, x clamped to [0,1]), which yields
// pow(+0,y>0)=+0 only if LOG(0) is -infinity and EXP(-infinity) is +0; those cases follow
// IEEE (inferred, not hardware-verified). EXP approaches that +0 monotonically, so results below
// 2^-126 are +0 too (inferred: SGX F32 keeps no denormals; an error under 2^-126). LOG of negative
// and other special values, and EXP of other special values or with overflow stop.
uint32_t usse_log_f32(uint32_t bits) {
    if(!(bits&0x7fffffffu))return 0xff800000u;
    if(usse_unverified_f32(bits)||bits>>31)
        throw Fault("USSE LOG of negative, denormal, infinite or NaN values is unverified");
    return std::bit_cast<uint32_t>(float(std::log2(double(std::bit_cast<float>(bits)))));
}
uint32_t usse_exp_f32(uint32_t bits) {
    if(bits==0xff800000u)return 0;
    if(usse_unverified_f32(bits))throw Fault("USSE EXP of denormal, infinite or NaN values is unverified");
    const double power=std::exp2(double(std::bit_cast<float>(bits)));
    if(power<0x1p-126)return 0;
    const uint32_t result=std::bit_cast<uint32_t>(float(power));
    if(usse_unverified_f32(result))throw Fault("USSE EXP overflow is unverified");
    return result;
}
const Gxm::ShaderPrimary& Gxm::prepared(std::span<const uint8_t> gxp) const {
    for(const auto& program:shaders)
        if(std::equal(gxp.begin(),gxp.end(),program.gxp.begin(),program.gxp.end()))return program;
    throw Fault("unprepared GXP primary program identity");
}
void Gxm::run_shader_primary(std::span<const uint8_t> gxp,std::span<uint32_t> primary,
                             std::span<const uint32_t> secondary,std::span<uint32_t> output) const {
    const auto& program=prepared(gxp);
    if(primary.size()<program.primary||secondary.size()<program.secondary||output.size()<program.output)
        throw Fault("USSE shader register file is too small");
    program.execute(primary.first(program.primary),secondary.first(program.secondary),output.first(program.output));
}
}
