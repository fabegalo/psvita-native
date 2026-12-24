#include <psvn/runtime.hpp>
#include <algorithm>
#include <cfenv>
#include <cmath>
#include <limits>
#include <optional>
#include <type_traits>
#if defined(_M_X64)||defined(__x86_64__)
#include <xmmintrin.h>
#endif
#pragma STDC FENV_ACCESS ON

namespace psvn {
namespace {
#if defined(_M_X64)||defined(__x86_64__)
// The <cfenv> calls below on MXCSR alone, the only FP state x64 arithmetic uses. Guest
// NEON runs one scope per lane, where the library calls cost more than the arithmetic.
struct Environment {
    Cpu& cpu;const unsigned saved=_mm_getcsr();
    explicit Environment(Cpu& c,bool standard=false):cpu(c){
        if(!standard&&(c.fpscr&0x03371f00u))throw Fault("VFP control mode/traps require further implementation");
        // ARM RMode RN, RP, RM, RZ as MXCSR RC, with every exception masked and no flag set.
        static constexpr unsigned rounding[]={0,0x4000,0x2000,0x6000};
        _mm_setcsr(0x1f80u|rounding[standard?0:(c.fpscr>>22)&3]);
    }
    ~Environment(){
        const unsigned flags=_mm_getcsr();
        // IE, ZE, OE, UE and PE to IOC, DZC, OFC, UFC and IXC.
        cpu.fpscr|=(flags&1)|((flags>>1)&0x1e);
        _mm_setcsr(saved);
    }
};
#else
struct Environment {
    Cpu& cpu;fenv_t saved{};
    explicit Environment(Cpu& c,bool standard=false):cpu(c){
        if(!standard&&(c.fpscr&0x03371f00u))throw Fault("VFP control mode/traps require further implementation");
        if(std::feholdexcept(&saved))throw Fault("host FP environment unavailable");
        static const int rounding[]={FE_TONEAREST,FE_UPWARD,FE_DOWNWARD,FE_TOWARDZERO};
        if(std::fesetround(rounding[standard?0:(c.fpscr>>22)&3])){std::fesetenv(&saved);throw Fault("host FP rounding unavailable");}
    }
    ~Environment(){int flags=std::fetestexcept(FE_ALL_EXCEPT);uint32_t guest=0;
        if(flags&FE_INVALID)guest|=1;if(flags&FE_DIVBYZERO)guest|=2;if(flags&FE_OVERFLOW)guest|=4;
        if(flags&FE_UNDERFLOW)guest|=8;if(flags&FE_INEXACT)guest|=16;cpu.fpscr|=guest;std::fesetenv(&saved);}
};
#endif
// IEEE bit patterns: tests on them never raise a host exception, unlike comparisons with a NaN.
template<class T>struct Format {
    using Bits=std::conditional_t<sizeof(T)==4,uint32_t,uint64_t>;
    static constexpr Bits sign=Bits(1)<<(sizeof(T)*8-1),minimum=std::bit_cast<Bits>(std::numeric_limits<T>::min()),
        infinity=std::bit_cast<Bits>(std::numeric_limits<T>::infinity()),quiet=minimum>>1;
    static Bits magnitude(T value){return std::bit_cast<Bits>(value)&~sign;}
    static bool nan(T value){return magnitude(value)>infinity;}
    static bool signaling(T value){return nan(value)&&!(std::bit_cast<Bits>(value)&quiet);}
    static T negate(T value){return std::bit_cast<T>(std::bit_cast<Bits>(value)^sign);}
};
template<class T>T evaluate(unsigned op,T aa,T bb){
    volatile T a=aa,b=bb,v=0;
    switch(op){case 0:v=a+b;break;case 1:v=a-b;break;case 2:v=a*b;break;case 3:v=a/b;break;case 4:v=std::sqrt(a);break;
    default:throw Fault("unsupported VFP arithmetic");}
    return v;
}
// ARM detects a tiny result before rounding and x64 after it. They differ only when the result rounds up to the smallest
// normal number, so evaluating again toward zero raises the missing underflow.
template<class Again>void underflow_before_rounding(Again again){
#if defined(_M_X64)||defined(__x86_64__)
    // Not every C library keeps the raised flags when it changes the rounding.
    const unsigned mode=_mm_getcsr()&0x6000u;
    _mm_setcsr(_mm_getcsr()|0x6000u);again();_mm_setcsr((_mm_getcsr()&~0x6000u)|mode);
#else
    const int mode=std::fegetround();std::fesetround(FE_TOWARDZERO);again();std::fesetround(mode);
#endif
}
// With rounding to nearest and IXC already set, an operation whose result is finite and above the smallest normal number
// can raise nothing new, so it needs no scope of its own: the host's default state rounds the same way, and its flags
// are read nowhere. A zero is exact when it is a sum or a product by zero. False leaves the case to the full path.
bool steady(const Cpu& cpu){return (cpu.fpscr&0x03f71f10u)==0x10u;}
template<class T>bool settled(T value){
    using F=Format<T>;
    return typename F::Bits(F::magnitude(value)-F::minimum-1)<typename F::Bits(F::infinity-F::minimum-1);
}
template<class T>bool quick_arithmetic(unsigned op,T a,T b,T& result){
    switch(op){
    case 0:result=a+b;return settled(result)||result==0;
    case 1:result=a-b;return settled(result)||result==0;
    case 2:result=a*b;return settled(result)||(result==0&&(a==0||b==0));
    case 3:result=a/b;return settled(result);
    default:return false;
    }
}
template<class T>bool quick_binary(unsigned op,T a,T b,T old,T& result){
    if(op<4)return quick_arithmetic(op,a,b,result);
    T product;
    if((op!=5&&op!=6&&op!=7&&op!=25&&op!=26)||!quick_arithmetic(2,a,b,product))return false;
    if(op==6||op==7||op==26)product=Format<T>::negate(product);
    if(op==7){result=product;return true;}
    return quick_arithmetic(0,op>=25?Format<T>::negate(old):old,product,result);
}
template<class T>T arithmetic(Cpu& cpu,unsigned op,T a,T b){
    using F=Format<T>;
    const T value=evaluate(op,a,b);const auto magnitude=F::magnitude(value);
    if(magnitude>F::infinity){
        // FPProcessNaNs: the first signaling operand, else the first quiet one, made quiet. An invalid operation gives the default NaN.
        const bool second=op!=4&&F::nan(b)&&(!F::nan(a)||(F::signaling(b)&&!F::signaling(a)));
        const T source=second?b:a;
        if(!F::nan(source))return std::numeric_limits<T>::quiet_NaN();
        if(F::signaling(source))cpu.fpscr|=1;
        return std::bit_cast<T>(std::bit_cast<typename F::Bits>(source)|F::quiet);
    }
    if(magnitude==F::minimum)underflow_before_rounding([&]{evaluate(op,a,b);});
    return value;
}
template<class T>T binary(Cpu& cpu,unsigned op,T a,T b,T old){
    using F=Format<T>;
    if(op<5)return arithmetic(cpu,op,a,b);
    T product=arithmetic(cpu,2,a,b);
    if(op==6||op==7||op==26)product=F::negate(product);
    if(op==7)return product;
    if(op!=5&&op!=6&&op!=25&&op!=26)throw Fault("unsupported VFP arithmetic");
    return arithmetic(cpu,0,op>=25?F::negate(old):old,product);
}
// VCMP raises IOC for a signaling NaN, VCMPE for any NaN; both leave them unordered.
template<class T>uint32_t compare(Cpu& cpu,T a,T b,bool signal){
    using F=Format<T>;
    if(F::nan(a)||F::nan(b)){if(signal||F::signaling(a)||F::signaling(b))cpu.fpscr|=1;return 0x30000000u;}
    return a==b?0x60000000u:a<b?0x80000000u:0x20000000u;
}
uint32_t neon_unpack(Cpu& cpu,uint32_t value){
    if(!(value&0x7f800000u)&&(value&0x7fffffu)){cpu.fpscr|=0x80;return value&0x80000000u;}return value;
}
uint32_t neon_arithmetic(Cpu& cpu,unsigned op,uint32_t a,uint32_t b){
    a=neon_unpack(cpu,a);b=neon_unpack(cpu,b);
    uint32_t aa=a&0x7fffffffu,bb=b&0x7fffffffu,sign=(a^b)&0x80000000u;
    if(aa>0x7f800000u||bb>0x7f800000u){
        if((aa>0x7f800000u&&!(a&0x400000u))||(bb>0x7f800000u&&!(b&0x400000u)))cpu.fpscr|=1;
        return 0x7fc00000u;
    }
    if(op==13||op==14){
        const bool minimum=op==13;
        if(!aa&&!bb)return minimum?a|b:a&b;
        const bool less=std::bit_cast<float>(a)<std::bit_cast<float>(b);
        return less==minimum?a:b;
    }
    if(op==11||op==12){
        if(op==12)b^=0x80000000u;
        if(aa==0x7f800000u&&bb==aa&&a!=b){cpu.fpscr|=1;return 0x7fc00000u;}
        if(cpu.fpscr&16){
            float sum;if(quick_arithmetic(0,std::bit_cast<float>(a),std::bit_cast<float>(b),sum))return std::bit_cast<uint32_t>(sum);
        }
        Environment env(cpu,true);
        volatile float result=std::bit_cast<float>(a)+std::bit_cast<float>(b);
        uint32_t bits=std::bit_cast<uint32_t>(float(result));
        // A nonzero subnormal sum of normal F32 operands is exact before FZ.
        if((bits&0x7fffffffu)&&(bits&0x7fffffffu)<0x00800000u){cpu.fpscr|=8;return bits&0x80000000u;}
        return bits;
    }
    if((aa==0x7f800000u&&!bb)||(bb==0x7f800000u&&!aa)){cpu.fpscr|=1;return 0x7fc00000u;}
    if(aa==0x7f800000u||bb==0x7f800000u)return sign|0x7f800000u;
    if(!aa||!bb)return sign;
    uint64_t product=uint64_t((a&0x7fffffu)|0x800000u)*((b&0x7fffffu)|0x800000u);
    unsigned shift=product&(1ull<<47)?24:23;
    int exponent=int(aa>>23)+int(bb>>23)-127+int(shift-23);
    // Advanced SIMD flushes a tiny exact result before rounding, without setting IXC.
    if(exponent<=0){cpu.fpscr|=8;return sign;}
    uint32_t significand=uint32_t(product>>shift);
    uint64_t remainder=product&((1ull<<shift)-1),half=1ull<<(shift-1);
    if(remainder)cpu.fpscr|=16;
    if(remainder>half||(remainder==half&&(significand&1)))++significand;
    if(significand==0x1000000u){significand>>=1;++exponent;}
    if(exponent>=255){cpu.fpscr|=0x14;return sign|0x7f800000u;}
    return sign|(uint32_t(exponent)<<23)|(significand&0x7fffffu);
}
uint32_t neon_reciprocal(Cpu& cpu,uint32_t value,bool root){
    value=neon_unpack(cpu,value);uint32_t magnitude=value&0x7fffffffu,sign=value&0x80000000u;
    if(magnitude>0x7f800000u){if(!(value&0x400000u))cpu.fpscr|=1;return 0x7fc00000u;}
    if(!magnitude){cpu.fpscr|=2;return sign|0x7f800000u;}
    if(root&&sign){cpu.fpscr|=1;return 0x7fc00000u;}
    if(magnitude==0x7f800000u)return sign;
    unsigned exponent=magnitude>>23;
    if(root){
        // ARM RecipSqrtEstimate: compare the squared half-integer rounding
        // boundaries with the midpoint of the selected mantissa bin.
        unsigned midpoint=257+2*((value>>16)&127);
        if(!(exponent&1))midpoint*=2;
        unsigned lo=256,hi=512;
        while(lo+1<hi){
            unsigned mid=(lo+hi)/2,edge=2*mid-1;
            if(midpoint*edge*edge<(1u<<28))lo=mid;
            else hi=mid;
        }
        return ((380-exponent)/2<<23)|((lo-256)<<15);
    }
    if(exponent>=253){cpu.fpscr|=8;return sign;}
    // Quantize the normalized operand to a 1/512 bin and round its midpoint reciprocal to 1/256.
    unsigned denominator=2*(256+((value&0x7fffffu)>>15))+1;
    unsigned estimate=262144/denominator+(2*(262144%denominator)>=denominator?1:0);
    return sign|((253-exponent)<<23)|((estimate-256)<<15);
}
uint32_t neon_reciprocal_step(Cpu& cpu,uint32_t a,uint32_t b,bool root){
    a=neon_unpack(cpu,a);b=neon_unpack(cpu,b);
    uint32_t aa=a&0x7fffffffu,bb=b&0x7fffffffu;
    if((aa==0x7f800000u&&!bb)||(bb==0x7f800000u&&!aa))return root?0x3fc00000u:0x40000000u;
    auto product=neon_arithmetic(cpu,8,a,b);
    if((product&0x7fffffffu)>0x7f800000u)return 0x7fc00000u;
    if((product&0x7fffffffu)==0x7f800000u)return product^0x80000000u;
    Environment env(cpu,true);
    // Armv7 rounds the product before the subtraction in both refinement steps.
    volatile float operand=std::bit_cast<float>(product),result=root?(3.0f-operand)*0.5f:2.0f-operand;
    return std::bit_cast<uint32_t>(float(result));
}
}
void Cpu::fp_binary(unsigned op,bool dp,unsigned vd,unsigned vn,unsigned vm){
    if((op>=8&&op<=24)||(op>=27&&op<=29)){
        if(dp)throw Fault("Advanced SIMD arithmetic requires a 32-bit lane");
        if(op==15){ // VPADD.F32 reads both D registers before either result is written.
            auto x=neon_arithmetic(*this,11,v.at(vn),v.at(vn+1));
            auto y=neon_arithmetic(*this,11,v.at(vm),v.at(vm+1));
            v.at(vd)=x;v.at(vd+1)=y;
        }else if((op>=16&&op<=18)||op==21||op==24||(op>=27&&op<=29)){
            // VCEQ.F32 and VCGE.F32 take either a register or an immediate zero.
            // VACGE/VACGT (27/28) compare FPAbs of both flushed operands; VCGE is 29.
            const bool has_rhs=op==16||op==27||op==28||((op==21||op==29)&&vm!=~0u);
            auto a=neon_unpack(*this,v.at(vn)),b=has_rhs?neon_unpack(*this,v.at(vm)):0u;
            if(op==27||op==28){a&=0x7fffffffu;b&=0x7fffffffu;}
            if((a&0x7fffffffu)>0x7f800000u||(b&0x7fffffffu)>0x7f800000u){
                auto signaling=[](uint32_t x){return (x&0x7fffffffu)>0x7f800000u&&!(x&0x400000u);};
                if(op!=21||signaling(a)||signaling(b))fpscr|=1;
                v.at(vd)=0;
            }else{
                float x=std::bit_cast<float>(a),y=std::bit_cast<float>(b);
                bool pass=(op==16||op==24||op==28)?x>y:(op==27||op==29)?x>=y:op==17?x<=0.f:op==18?x<0.f:x==y;
                v.at(vd)=pass?0xffffffffu:0;
            }
        }else if(op==22||op==23){
            // Cortex-A9 VMLA/VMLS round the product separately from the sum.
            auto product=neon_arithmetic(*this,8,v.at(vn),v.at(vm));
            v.at(vd)=neon_arithmetic(*this,op==22?11:12,v.at(vd),product);
        }else if(op==9||op==19)v.at(vd)=neon_reciprocal(*this,v.at(vn),op==19);
        else if(op==10||op==20)v.at(vd)=neon_reciprocal_step(*this,v.at(vn),v.at(vm),op==20);
        else v.at(vd)=neon_arithmetic(*this,op,v.at(vn),v.at(vm));
        return;
    }
    if(steady(*this)){
        if(dp){double result;if(quick_binary(op,df(vn),df(vm),df(vd),result)){df(vd,result);return;}}
        else{float result;if(quick_binary(op,sf(vn),sf(vm),sf(vd),result)){sf(vd,result);return;}}
    }
    Environment env(*this);
    if(dp)df(vd,binary(*this,op,df(vn),df(vm),df(vd)));else sf(vd,binary(*this,op,sf(vn),sf(vm),sf(vd)));
}
// vm is the second register, or -1 for zero. VCMPE passes the register plus 64, or -2.
void Cpu::fp_compare(bool dp,unsigned vd,int vm){
    std::optional<Environment> env;if(fpscr&0x03371f00u)env.emplace(*this); // comparisons of ordered values raise nothing
    const bool signal=vm<-1||vm>=64;const unsigned other=unsigned(vm)&63;
    const uint32_t flags=dp?compare(*this,df(vd),vm<0?0.0:df(other),signal):compare(*this,sf(vd),vm<0?0.f:sf(other),signal);
    fpscr=(fpscr&0x0fffffffu)|flags;
}
void Cpu::fp_convert(bool to_double,unsigned vd,unsigned vm){Environment env(*this);
    // The host conversion quiets a NaN and keeps the top of its payload, as FPConvertNaN does.
    if(to_double){volatile float value=sf(vm);df(vd,double(value));}
    else{
        volatile double value=df(vm);volatile float converted=float(value);
        if(Format<float>::magnitude(converted)==Format<float>::minimum)underflow_before_rounding([&]{converted=float(value);converted=0;});
        else{sf(vd,converted);return;}
        sf(vd,std::copysign(std::numeric_limits<float>::min(),float(value)));
    }
}
void Cpu::fp_from_int(bool dp,bool is_unsigned,unsigned vd,unsigned vm){
    if(dp||steady(*this)){ // a double holds every 32-bit integer
        if(fpscr&0x03371f00u)throw Fault("VFP control mode/traps require further implementation");
        const double value=is_unsigned?double(v.at(vm)):double(int32_t(v.at(vm)));
        if(dp)df(vd,value);else sf(vd,float(value));
        return;
    }
    Environment env(*this);
    if(dp){volatile double value=is_unsigned?double(v.at(vm)):double(int32_t(v.at(vm)));df(vd,value);}
    else{volatile float value=is_unsigned?float(v.at(vm)):float(int32_t(v.at(vm)));sf(vd,value);}
}
void Cpu::fp_to_int(bool dp,bool is_unsigned,bool truncate,unsigned vd,unsigned vm){
    if(truncate&&steady(*this)&&!is_unsigned){
        const double value=dp?df(vm):double(sf(vm));
        if(value>-2147483649.0&&value<2147483648.0){v.at(vd)=uint32_t(int32_t(value));return;}
    }
    Environment env(*this);
    const double value=dp?df(vm):double(sf(vm));
    if(Format<double>::nan(value)){v.at(vd)=0;fpscr|=1;return;}
    double integral=truncate?std::trunc(value):std::nearbyint(value);
    const double minimum=is_unsigned?0.0:-2147483648.0,maximum=is_unsigned?4294967295.0:2147483647.0;
    if(integral<minimum){v.at(vd)=is_unsigned?0:0x80000000u;fpscr|=1;}
    else if(integral>maximum){v.at(vd)=is_unsigned?0xffffffffu:0x7fffffffu;fpscr|=1;}
    else{v.at(vd)=is_unsigned?uint32_t(integral):uint32_t(int32_t(integral));if(integral!=value)fpscr|=16;}
}
// VCVTB/VCVTT.F16.F32 with IEEE half precision (ARM ARM FPConvert/FPRound, N=16):
// FPSCR rounding; tininess before rounding raises UFC when inexact; overflow gives
// infinity or the largest finite value by rounding mode with OFC and IXC. Control
// modes (FZ, DN, AHP, traps) stop as elsewhere. A NaN turns quiet and keeps the top of its payload.
static uint16_t ieee_half(uint32_t bits,unsigned mode,uint32_t& fpscr){
    const uint16_t sign=uint16_t((bits>>16)&0x8000u);
    const uint32_t magnitude=bits&0x7fffffffu;
    if(magnitude>0x7f800000u){
        if(!(magnitude&0x400000u))fpscr|=1;
        return uint16_t(sign|0x7e00u|((magnitude>>13)&0x1ffu));
    }
    if(magnitude==0x7f800000u)return sign|0x7c00u;
    if(!magnitude)return sign;
    const int exponent=int(magnitude>>23)-112;
    const uint64_t mantissa=(magnitude&0x7fffffu)|(magnitude>>23?0x800000u:0u);
    const unsigned shift=exponent>=1?13u:unsigned(std::min(14-exponent,40));
    uint64_t q=mantissa>>shift;
    const uint64_t rest=mantissa&((1ull<<shift)-1),halfway=1ull<<(shift-1);
    const bool up=mode==0?rest>halfway||(rest==halfway&&(q&1)):mode==1?rest&&!sign:mode==2?rest&&sign:false;
    q+=up;
    if(rest){fpscr|=16;if(exponent<1)fpscr|=8;}
    const uint64_t value=exponent>=1?(uint64_t(exponent)<<10)+q-0x400u:q;
    if(value>=0x7c00u){
        fpscr|=0x14;
        const bool infinite=mode==0||(mode==1&&!sign)||(mode==2&&sign);
        return uint16_t(sign|(infinite?0x7c00u:0x7bffu));
    }
    return uint16_t(sign|value);
}
uint16_t Cpu::fp_to_half(uint32_t bits){
    if(fpscr&0x07371f00u)throw Fault("VFP control mode/traps require further implementation");
    return ieee_half(bits,(fpscr>>22)&3,fpscr);
}
// Advanced SIMD VCVT between F32 and 32-bit integers (op: F32.S32, F32.U32,
// S32.F32, U32.F32) uses the standard FPSCR value: integers round to nearest
// even, floats flush subnormal inputs (IDC) and truncate; NaN converts to 0 and
// saturation raises IOC (ARM ARM FixedToFP/FPToFixed).
void Cpu::neon_convert(unsigned op,unsigned vd,unsigned vm){
    if(op==4){
        // ARMv7-A A8.8.311: Qm -> Dd uses standard SIMD rounding and
        // default NaNs. Dd may overlap either half of the source.
        if(fpscr&(1u<<26))throw Fault("NEON alternative half precision is not implemented");
        uint32_t out[2]{};
        for(unsigned j=0;j<4;j++){
            const uint32_t bits=neon_unpack(*this,v.at(vm+j));
            uint16_t half;
            if((bits&0x7fffffffu)>0x7f800000u){
                if(!(bits&0x400000u))fpscr|=1;
                half=0x7e00;
            }else half=ieee_half(bits,0,fpscr);
            out[j/2]|=uint32_t(half)<<((j&1)*16);
        }
        v.at(vd)=out[0];v.at(vd+1)=out[1];return;
    }
    uint32_t a=v.at(vm);
    if(op==5||op==6){
        // Scalar half to single (FPConvert): exact, also for subnormal halves; FPSCR.DN selects the default NaN.
        if(fpscr&(1u<<26))throw Fault("VFP alternative half precision is not implemented");
        const uint32_t half=op==6?a>>16:a&0xffffu,sign=(half&0x8000u)<<16,exponent=(half>>10)&31,fraction=half&0x3ffu;
        uint32_t value;
        if(exponent==31){
            if(fraction&&!(fraction&0x200u))fpscr|=1;
            value=!fraction?sign|0x7f800000u:fpscr&(1u<<25)?0x7fc00000u:sign|0x7fc00000u|(fraction<<13);
        }else if(exponent)value=sign|((exponent+112)<<23)|(fraction<<13);
        else value=sign|std::bit_cast<uint32_t>(float(fraction)*0x1p-24f);
        v.at(vd)=value;return;
    }
    if(op<2){Environment env(*this,true);volatile float value=op?float(a):float(int32_t(a));v.at(vd)=std::bit_cast<uint32_t>(float(value));return;}
    a=neon_unpack(*this,a);
    if((a&0x7fffffffu)>0x7f800000u){fpscr|=1;v.at(vd)=0;return;}
    const bool is_unsigned=op==3;const double value=std::bit_cast<float>(a),integral=std::trunc(value);
    const double minimum=is_unsigned?0.0:-2147483648.0,maximum=is_unsigned?4294967295.0:2147483647.0;
    if(integral<minimum){v.at(vd)=is_unsigned?0:0x80000000u;fpscr|=1;}
    else if(integral>maximum){v.at(vd)=is_unsigned?0xffffffffu:0x7fffffffu;fpscr|=1;}
    else{v.at(vd)=is_unsigned?uint32_t(integral):uint32_t(int32_t(integral));if(integral!=value)fpscr|=16;}
}
}
