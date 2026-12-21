#include <psvn/runtime.hpp>
#include <algorithm>
#include <bit>
#include <cmath>

namespace psvn {
// VPCK F32 to F16 rounds to nearest even, including F16 denormals.
// shortcut: SGX rounding is not hardware-verified; overflow, infinities and NaNs still stop.
uint16_t usse_pack_f16(uint32_t bits) {
    const uint16_t sign=uint16_t((bits>>16)&0x8000u);
    const uint32_t magnitude=bits&0x7fffffffu,exponent=magnitude>>23;
    if(magnitude>=0x7f800000u)throw Fault("USSE VPCK F32 to F16 of infinity or NaN is unverified");
    if(!exponent)return sign;
    const int half_exponent=int(exponent)-112;
    const uint32_t mantissa=(magnitude&0x7fffffu)|0x800000u;
    const uint32_t shift=half_exponent>=1?13u:uint32_t(14-half_exponent);
    if(shift>24)return sign;
    uint32_t q=mantissa>>shift;
    const uint32_t rest=mantissa&((1u<<shift)-1),halfway=1u<<(shift-1);
    if(rest>halfway||(rest==halfway&&(q&1)))q++;
    const uint32_t value=half_exponent>=1?(uint32_t(half_exponent)<<10)+q-0x400u:q;
    if(value>=0x7c00u)throw Fault("USSE VPCK F32 to F16 overflow handling is unverified");
    return uint16_t(sign|value);
}

double usse_f16(uint16_t half) {
    const unsigned exponent=(half>>10)&31,mantissa=half&0x3ffu;
    if(exponent==31)throw Fault("USSE F16 infinity or NaN conversion is unverified");
    const double value=exponent?std::ldexp(1024.0+mantissa,int(exponent)-25):std::ldexp(double(mantissa),-24);
    return half&0x8000u?-value:value;
}

// Patcher-generated VPCK F16x4 to U8x4 normalized (UCHAR4 output register).
// shortcut: clamps and rounds to nearest even; SGX rounding is not hardware-verified.
uint32_t usse_pack_u8n_f16(uint32_t low,uint32_t high) {
    uint32_t packed=0;
    for(unsigned lane=0;lane<4;lane++) {
        const double value=std::clamp(usse_f16(uint16_t((lane<2?low:high)>>(16*(lane&1)))),0.0,1.0);
        packed|=uint32_t(std::nearbyint(value*255.0))<<(8*lane);
    }
    return packed;
}

uint32_t usse_mul_one(uint32_t bits) {
    auto magnitude=bits&0x7fffffffu;
    if((magnitude&&magnitude<0x00800000u)||magnitude>=0x7f800000u)
        throw Fault("USSE VMUL requires unverified denormal or special-value handling");
    return bits;
}

namespace {
bool unverified_f32(uint32_t bits) {
    const uint32_t magnitude=bits&0x7fffffffu;
    return (magnitude&&magnitude<0x00800000u)||magnitude>=0x7f800000u;
}
}

// VMAD lane: a*b+c with one rounding to nearest even.
// shortcut: SGX fused rounding is not hardware-verified; denormal, infinite and NaN
// operands, overflow and denormal results stop.
uint32_t usse_fmad_f32(uint32_t a,uint32_t b,uint32_t c) {
    if(unverified_f32(a)||unverified_f32(b)||unverified_f32(c))
        throw Fault("USSE F32 multiply-add of denormal, infinite or NaN operands is unverified");
    const uint32_t result=std::bit_cast<uint32_t>(std::fma(std::bit_cast<float>(a),std::bit_cast<float>(b),std::bit_cast<float>(c)));
    if(unverified_f32(result))throw Fault("USSE F32 multiply-add overflow or denormal result is unverified");
    return result;
}

// VDP: products of finite F32 values are exact in double; their sum rounds there
// and once more to F32. shortcut: SGX dot-product rounding is not hardware-verified;
// denormal, infinite and NaN operands, overflow and denormal results stop.
uint32_t usse_dot_f32(unsigned n,uint32_t a0,uint32_t b0,uint32_t a1,uint32_t b1,uint32_t a2,uint32_t b2,uint32_t a3,uint32_t b3) {
    const uint32_t terms[8]={a0,b0,a1,b1,a2,b2,a3,b3};
    double sum=0;
    for(unsigned i=0;i<2*n;i+=2){
        if(unverified_f32(terms[i])||unverified_f32(terms[i+1]))
            throw Fault("USSE F32 dot product of denormal, infinite or NaN operands is unverified");
        sum+=double(std::bit_cast<float>(terms[i]))*double(std::bit_cast<float>(terms[i+1]));
    }
    const uint32_t result=std::bit_cast<uint32_t>(float(sum));
    if(unverified_f32(result))throw Fault("USSE F32 dot product overflow or denormal result is unverified");
    return result;
}
// VCOMP RCP and RSQ, evaluated in double and rounded to F32. shortcut: the SGX complex unit's
// precision is not hardware-verified. The 3.74 shader compiler lowers sqrt(x) to RCP(RSQ(x))
// (Paf vertex GUID 83f2bf8f), which yields sqrt(+0)=+0 only if RSQ(+0) is +infinity and
// RCP(+infinity) is +0; those two cases follow. Other zero, negative and special inputs stop.
uint32_t usse_rcp_f32(uint32_t bits) {
    if(bits==0x7f800000u)return 0;
    if(unverified_f32(bits)||!(bits&0x7fffffffu))throw Fault("USSE RCP of zero, denormal, infinite or NaN values is unverified");
    const uint32_t result=std::bit_cast<uint32_t>(float(1.0/double(std::bit_cast<float>(bits))));
    if(unverified_f32(result))throw Fault("USSE RCP overflow or denormal result is unverified");
    return result;
}
uint32_t usse_rsq_f32(uint32_t bits) {
    if(!bits)return 0x7f800000u;
    if(unverified_f32(bits)||!(bits&0x7fffffffu)||bits>>31)
        throw Fault("USSE RSQ of zero, negative, denormal, infinite or NaN values is unverified");
    return std::bit_cast<uint32_t>(float(1.0/std::sqrt(double(std::bit_cast<float>(bits)))));
}
// VCOMP LOG and EXP are base 2, evaluated in double and rounded to F32. shortcut: the SGX
// complex unit's precision is not hardware-verified. The 3.74 shader compiler lowers
// pow(x,y) to EXP(y*LOG(x)) (Paf fragment GUID 647453e7, x clamped to [0,1]), which yields
// pow(+0,y>0)=+0 only if LOG(0) is -infinity and EXP(-infinity) is +0; those cases follow
// IEEE (inferred, not hardware-verified). LOG of negative and other special values, and EXP
// of other special values, overflow or denormal results stop.
uint32_t usse_log_f32(uint32_t bits) {
    if(!(bits&0x7fffffffu))return 0xff800000u;
    if(unverified_f32(bits)||bits>>31)
        throw Fault("USSE LOG of negative, denormal, infinite or NaN values is unverified");
    return std::bit_cast<uint32_t>(float(std::log2(double(std::bit_cast<float>(bits)))));
}
uint32_t usse_exp_f32(uint32_t bits) {
    if(bits==0xff800000u)return 0;
    if(unverified_f32(bits))throw Fault("USSE EXP of denormal, infinite or NaN values is unverified");
    const uint32_t result=std::bit_cast<uint32_t>(float(std::exp2(double(std::bit_cast<float>(bits)))));
    if(unverified_f32(result))throw Fault("USSE EXP overflow or denormal result is unverified");
    return result;
}
// F16 NMAD results: one round-to-nearest-even of a double to F16, including F16
// denormals. shortcut: SGX F16 ALU rounding is not hardware-verified; overflow stops.
uint16_t usse_round_f16(double value) {
    if(!std::isfinite(value))throw Fault("USSE F16 operation on infinite or NaN values is unverified");
    const uint16_t sign=std::signbit(value)?0x8000u:0;
    const double magnitude=std::fabs(value);
    if(magnitude<0x1p-14)return uint16_t(sign|uint16_t(std::nearbyint(std::ldexp(magnitude,24))));
    int exponent;
    std::frexp(magnitude,&exponent);
    double significand=std::nearbyint(std::ldexp(magnitude,11-exponent));
    if(significand==2048){significand=1024;exponent++;}
    if(exponent+14>=31)throw Fault("USSE F16 operation overflow handling is unverified");
    return uint16_t(sign|uint32_t(exponent+14)<<10|(uint32_t(significand)-1024));
}
// F16 NMAD results stored to F32 internal lanes. shortcut: as usse_round_f16.
uint32_t usse_round_f32(double value) {
    if(!std::isfinite(value))throw Fault("USSE F16 operation on infinite or NaN values is unverified");
    const uint32_t result=std::bit_cast<uint32_t>(float(value));
    if(unverified_f32(result))throw Fault("USSE F16 operation overflow or denormal F32 result is unverified");
    return result;
}
// F32 multiply with one rounding to nearest even. shortcut: SGX rounding is not
// hardware-verified. For the pow lowering (see usse_log_f32), an infinity times a finite
// non-zero normal value is the signed infinity, as in IEEE (inferred, not hardware-verified).
// Other infinite, denormal and NaN operands, overflow and denormal results stop.
uint32_t usse_mul_f32(uint32_t a,uint32_t b) {
    const bool infinite_a=(a&0x7fffffffu)==0x7f800000u,infinite_b=(b&0x7fffffffu)==0x7f800000u;
    if(infinite_a!=infinite_b) {
        const uint32_t other=infinite_a?b:a;
        if(unverified_f32(other)||!(other&0x7fffffffu))
            throw Fault("USSE F32 multiply of an infinity by zero or a special value is unverified");
        return ((a^b)&0x80000000u)|0x7f800000u;
    }
    if(unverified_f32(a)||unverified_f32(b))
        throw Fault("USSE F32 multiply of denormal, infinite or NaN values is unverified");
    const uint32_t result=std::bit_cast<uint32_t>(std::bit_cast<float>(a)*std::bit_cast<float>(b));
    if(unverified_f32(result))throw Fault("USSE F32 multiply overflow or denormal result is unverified");
    return result;
}
// VPCK F32 to F32 keeps the value. shortcut: denormal, infinite and NaN handling is unverified.
uint32_t usse_move_f32(uint32_t bits) {
    if(unverified_f32(bits))throw Fault("USSE VPCK F32 move of denormal, infinite or NaN values is unverified");
    return bits;
}

// VPCK F16 to F32 is exact for finite halves; infinities and NaNs stop.
uint32_t usse_unpack_f16(uint32_t half) {
    return std::bit_cast<uint32_t>(float(usse_f16(uint16_t(half))));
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
