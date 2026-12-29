#pragma once
// USSE lane arithmetic, inline because compiled shaders run it for every fragment.
// Values outside the audited range stop through usse_stop.
#include <algorithm>
#include <bit>
#include <cmath>
#include <cstdint>

namespace psvn {
[[noreturn]] void usse_stop(const char* reason);
[[noreturn]] void usse_stop(const char* reason,uint32_t a,uint32_t b,uint32_t c); // names the operand bits
// Set once a neighbour of the shaded pixel has made the read its run exists for (see DrawSamplers::Quad);
// the program then returns early. Always false for the pixel itself and in vertex programs.
extern constinit thread_local bool usse_neighbour_done;
inline bool usse_unverified_f32(uint32_t bits) {
    const uint32_t magnitude=bits&0x7fffffffu;
    return (magnitude&&magnitude<0x00800000u)||magnitude>=0x7f800000u;
}
// Arithmetic results below 2^-126 become a zero of the same sign. shortcut: SGX F32 keeps no
// denormals (inferred, not hardware-verified); the error stays under 2^-126.
inline uint32_t usse_underflow_f32(uint32_t bits) {return bits&0x7f800000u?bits:bits&0x80000000u;}
// VPCK F32 to F16 rounds to nearest even, including F16 denormals.
// An infinity stays one, as in the F16 RCP(RSQ(0)) of a square root of zero (Paf fragment GUID 87c5a8c1).
// shortcut: SGX rounding and infinities are not hardware-verified; overflow and NaNs still stop.
inline uint16_t usse_pack_f16(uint32_t bits) {
    const uint16_t sign=uint16_t((bits>>16)&0x8000u);
    const uint32_t magnitude=bits&0x7fffffffu,exponent=magnitude>>23;
    // Results from the smallest normal F16 to the largest finite one: adding just under half a unit, or
    // half for an odd result, rounds to nearest even.
    if(magnitude-0x38800000u<0x477ff000u-0x38800000u)
        return uint16_t(sign|(((magnitude+0xfffu+((magnitude>>13)&1u))>>13)-(112u<<10)));
    if(magnitude==0x7f800000u)return uint16_t(sign|0x7c00u);
    if(magnitude>0x7f800000u)usse_stop("USSE VPCK F32 to F16 of NaN is unverified");
    if(!exponent)return sign;
    const int half_exponent=int(exponent)-112;
    const uint32_t mantissa=(magnitude&0x7fffffu)|0x800000u;
    const uint32_t shift=half_exponent>=1?13u:uint32_t(14-half_exponent);
    if(shift>24)return sign;
    uint32_t q=mantissa>>shift;
    const uint32_t rest=mantissa&((1u<<shift)-1),halfway=1u<<(shift-1);
    if(rest>halfway||(rest==halfway&&(q&1)))q++;
    const uint32_t value=half_exponent>=1?(uint32_t(half_exponent)<<10)+q-0x400u:q;
    if(value>=0x7c00u)usse_stop("USSE VPCK F32 to F16 overflow handling is unverified");
    return uint16_t(sign|value);
}

// Rounds 0 <= value < 2^51 like nearbyint, without the library call.
inline double usse_round_integer(double value) {return (value+0x1p52)-0x1p52;}

inline double usse_f16(uint16_t half) {
    // Every finite half is a double; a normal one only changes exponent bias. This runs per texel and shader lane.
    const uint64_t sign=uint64_t(half&0x8000u)<<48;const uint32_t magnitude=half&0x7fffu;
    if(magnitude-0x400u<0x7800u)return std::bit_cast<double>(sign|((uint64_t(magnitude)<<42)+(uint64_t(1008)<<52)));
    if(magnitude>=0x7c00u)usse_stop("USSE F16 infinity or NaN conversion is unverified");
    return std::bit_cast<double>(std::bit_cast<uint64_t>(magnitude*0x1p-24)|sign);
}

// Patcher-generated VPCK F16x4 to U8x4 normalized (UCHAR4 output register).
// shortcut: clamps and rounds to nearest even; SGX rounding is not hardware-verified.
// The byte of every half in [0, 1]; larger magnitudes clamp.
struct UsseUnormBytes {
    uint8_t of[0x3c01];
    UsseUnormBytes() {for(uint32_t half=0;half<=0x3c00u;half++)of[half]=uint8_t(usse_round_integer(usse_f16(uint16_t(half))*255.0));}
};
inline const UsseUnormBytes usse_unorm_bytes;
inline uint32_t usse_unorm8_f16(uint32_t half) {
    if(half<=0x3c00u)return usse_unorm_bytes.of[half];
    if((half&0x7fffu)>=0x7c00u)usse_stop("USSE F16 infinity or NaN conversion is unverified");
    return half&0x8000u?0u:255u;
}
inline uint32_t usse_pack_u8n_f16(uint32_t low,uint32_t high) {
    return usse_unorm8_f16(low&0xffffu)|usse_unorm8_f16(low>>16)<<8|usse_unorm8_f16(high&0xffffu)<<16|usse_unorm8_f16(high>>16)<<24;
}

// One lane of a normalized VPCK to U8, with the rounding above.
inline uint32_t usse_unorm8(double value) {return uint32_t(usse_round_integer(std::clamp(value,0.0,1.0)*255.0));}
inline uint32_t usse_unorm16(double value) {return uint32_t(usse_round_integer(std::clamp(value,0.0,1.0)*65535.0));}
// An F32 operand of a normalized conversion.
inline double usse_f32(uint32_t bits) {
    if(usse_unverified_f32(bits))usse_stop("USSE normalized VPCK of a denormal, infinity or NaN is unverified");
    return std::bit_cast<float>(bits);
}
// SOP2: each U8x4 lane is a*x + b*y over the normalized operands. A factor selects 0 zero, 1 or 2 the
// operand's lane, 3 or 4 its alpha. Complement bits 0-4 replace a, the color factors and the alpha factors by 1-v.
// shortcut: one rounding to nearest even after clamping, as in the patcher's blending; not hardware-verified.
template<unsigned Color1,unsigned Color2,unsigned Alpha1,unsigned Alpha2,unsigned Complement>
inline uint32_t usse_sop2(uint32_t first,uint32_t second) {
    double a[4],b[4];
    for(unsigned k=0;k<4;k++){
        a[k]=((first>>(8*k))&255u)/255.0;b[k]=((second>>(8*k))&255u)/255.0;
        if(Complement&1)a[k]=1.0-a[k];
    }
    uint32_t packed=0;
    for(unsigned k=0;k<4;k++){
        const auto factor=[&](unsigned selector,unsigned bit){
            const double value=selector==0?0.0:selector==1?a[k]:selector==2?b[k]:selector==3?a[3]:b[3];
            return Complement&bit?1.0-value:value;
        };
        const double x=k<3?factor(Color1,2):factor(Alpha1,8),y=k<3?factor(Color2,4):factor(Alpha2,16);
        packed|=usse_unorm8(a[k]*x+b[k]*y)<<(8*k);
    }
    return packed;
}

// Fused multiply-add in double. Shader factors are F16 or F32 values, whose product is
// exact in double, so the sum is the only rounding.
inline double usse_fma(double a,double b,double c) {return a*b+c;}

// VMAD lane: a*b+c with one rounding to nearest even.
// shortcut: SGX fused rounding is not hardware-verified; denormal, infinite and NaN
// operands and overflow stop, except the infinite factor of the pow
// lowering: InitialSetup's iris shader computes y*LOG(0) as a multiply-add of zero.
inline uint32_t usse_mul_f32(uint32_t a,uint32_t b);
inline uint32_t usse_fmad_f32(uint32_t a,uint32_t b,uint32_t c) {
    if(usse_unverified_f32(a)||usse_unverified_f32(b)||usse_unverified_f32(c)) {
        if(!(c&0x7fffffffu)&&((a&0x7fffffffu)==0x7f800000u)!=((b&0x7fffffffu)==0x7f800000u))return usse_mul_f32(a,b);
        usse_stop("USSE F32 multiply-add of denormal, infinite or NaN operands is unverified",a,b,c);
    }
    // The product is exact in double. The sum keeps its rounding error by rounding to odd,
    // so the conversion to F32 is the only rounding, as in std::fma without the library call.
    const double product=double(std::bit_cast<float>(a))*double(std::bit_cast<float>(b)),addend=std::bit_cast<float>(c);
    double sum=product+addend;
    const double part=sum-product,error=(product-(sum-part))+(addend-part);
    if(error!=0&&!(std::bit_cast<uint64_t>(sum)&1))
        sum=std::bit_cast<double>(std::bit_cast<uint64_t>(sum)+((error>0)==(sum>0)?1:-1));
    const uint32_t result=usse_underflow_f32(std::bit_cast<uint32_t>(float(sum)));
    if(usse_unverified_f32(result))usse_stop("USSE F32 multiply-add overflow is unverified",a,b,c);
    return result;
}

// F16 NMAD results: one round-to-nearest-even of a double to F16, including F16
// denormals. shortcut: SGX F16 ALU rounding is not hardware-verified; overflow stops.
inline uint16_t usse_round_f16(double value) {
    const uint64_t bits=std::bit_cast<uint64_t>(value),magnitude=bits&0x7fffffffffffffffull;
    const auto sign=uint16_t((bits>>48)&0x8000u);
    // From the smallest normal F16 up to 65520, where rounding would overflow: adding just under half a unit,
    // or half for an odd result, rounds to nearest even and carries into the exponent by itself.
    constexpr uint64_t normal=std::bit_cast<uint64_t>(0x1p-14),overflow=std::bit_cast<uint64_t>(65520.0);
    if(magnitude-normal<overflow-normal)
        return uint16_t(sign|uint32_t(((magnitude+((uint64_t(1)<<41)-1)+((magnitude>>42)&1))>>42)-(uint64_t(1008)<<10)));
    if(magnitude>=uint64_t(2047)<<52)usse_stop("USSE F16 operation on infinite or NaN values is unverified");
    if(magnitude>=overflow)usse_stop("USSE F16 operation overflow handling is unverified");
    return uint16_t(sign|uint32_t(usse_round_integer(std::bit_cast<double>(magnitude)*0x1p24)));
}
// F16 NMAD results stored to F32 internal lanes. shortcut: as usse_round_f16, with the underflow of the F32 operations.
inline uint32_t usse_round_f32(double value) {
    if(!std::isfinite(value))usse_stop("USSE F16 operation on infinite or NaN values is unverified");
    const uint32_t result=usse_underflow_f32(std::bit_cast<uint32_t>(float(value)));
    if(usse_unverified_f32(result))usse_stop("USSE F16 operation with an F32 result overflows, which is unverified");
    return result;
}
// F32 multiply with one rounding to nearest even. shortcut: SGX rounding is not
// hardware-verified. For the pow lowering (see usse_log_f32), an infinity times a finite
// non-zero normal value is the signed infinity, as in IEEE (inferred, not hardware-verified).
// Other infinite, denormal and NaN operands and overflow stop.
inline uint32_t usse_mul_f32(uint32_t a,uint32_t b) {
    const bool infinite_a=(a&0x7fffffffu)==0x7f800000u,infinite_b=(b&0x7fffffffu)==0x7f800000u;
    if(infinite_a!=infinite_b) {
        const uint32_t other=infinite_a?b:a;
        if(usse_unverified_f32(other)||!(other&0x7fffffffu))
            usse_stop("USSE F32 multiply of an infinity by zero or a special value is unverified");
        return ((a^b)&0x80000000u)|0x7f800000u;
    }
    if(usse_unverified_f32(a)||usse_unverified_f32(b))
        usse_stop("USSE F32 multiply of denormal, infinite or NaN values is unverified",a,b,0);
    const uint32_t result=usse_underflow_f32(std::bit_cast<uint32_t>(std::bit_cast<float>(a)*std::bit_cast<float>(b)));
    if(usse_unverified_f32(result))usse_stop("USSE F32 multiply overflow is unverified",a,b,0);
    return result;
}
// VPCK F32 to F32 keeps the value. shortcut: denormal, infinite and NaN handling is unverified.
inline uint32_t usse_move_f32(uint32_t bits) {
    if(usse_unverified_f32(bits))usse_stop("USSE VPCK F32 move of denormal, infinite or NaN values is unverified");
    return bits;
}

// VPCK F16 to F32 is exact, infinities included; NaNs stop.
inline uint32_t usse_unpack_f16(uint32_t half) {
    if((half&0x7fffu)==0x7c00u)return (half&0x8000u)<<16|0x7f800000u;
    return std::bit_cast<uint32_t>(float(usse_f16(uint16_t(half))));
}
}
