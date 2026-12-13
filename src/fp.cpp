#include <psvn/runtime.hpp>
#include <cfenv>
#include <cmath>
#include <limits>
#pragma STDC FENV_ACCESS ON

namespace psvn {
namespace {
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
template<class T>T supported(T value){
    if(!std::isfinite(value)||std::fpclassify(value)==FP_SUBNORMAL)
        throw Fault("VFP NaN/infinity/subnormal semantics not implemented; execution stopped");
    return value;
}
template<class T>T binary(unsigned op,T aa,T bb,T old){
    volatile T a=supported(aa),b=supported(bb),v=0;
    switch(op){case 0:v=a+b;break;case 1:v=a-b;break;case 2:v=a*b;break;case 3:v=a/b;break;
    case 4:v=std::sqrt(a);break;case 5:{volatile T product=a*b;v=supported(old)+product;break;}
    case 6:{volatile T product=a*b;v=supported(old)-product;break;}case 7:v=-(a*b);break;
    default:throw Fault("unsupported VFP arithmetic");}return supported(T(v));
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
uint32_t neon_reciprocal(Cpu& cpu,uint32_t value){
    value=neon_unpack(cpu,value);uint32_t magnitude=value&0x7fffffffu,sign=value&0x80000000u;
    if(magnitude>0x7f800000u){if(!(value&0x400000u))cpu.fpscr|=1;return 0x7fc00000u;}
    if(magnitude==0x7f800000u)return sign;
    if(!magnitude){cpu.fpscr|=2;return sign|0x7f800000u;}
    unsigned exponent=magnitude>>23;
    if(exponent>=253){cpu.fpscr|=8;return sign;}
    // Quantize the normalized operand to a 1/512 bin and round its midpoint reciprocal to 1/256.
    unsigned denominator=2*(256+((value&0x7fffffu)>>15))+1;
    unsigned estimate=262144/denominator+(2*(262144%denominator)>=denominator?1:0);
    return sign|((253-exponent)<<23)|((estimate-256)<<15);
}
uint32_t neon_reciprocal_step(Cpu& cpu,uint32_t a,uint32_t b){
    a=neon_unpack(cpu,a);b=neon_unpack(cpu,b);
    uint32_t aa=a&0x7fffffffu,bb=b&0x7fffffffu;
    if((aa==0x7f800000u&&!bb)||(bb==0x7f800000u&&!aa))return 0x40000000u;
    auto product=neon_arithmetic(cpu,8,a,b);
    if((product&0x7fffffffu)>0x7f800000u)return 0x7fc00000u;
    if((product&0x7fffffffu)==0x7f800000u)return product^0x80000000u;
    Environment env(cpu,true);
    // Armv7 rounds the product before subtracting it from two. This difference cannot be subnormal.
    volatile float operand=std::bit_cast<float>(product),result=2.0f-operand;
    return std::bit_cast<uint32_t>(float(result));
}
}
void Cpu::fp_binary(unsigned op,bool dp,unsigned vd,unsigned vn,unsigned vm){
    if(op>=8&&op<=14){
        if(dp)throw Fault("Advanced SIMD arithmetic requires a 32-bit lane");
        v.at(vd)=op==9?neon_reciprocal(*this,v.at(vn)):op==10?neon_reciprocal_step(*this,v.at(vn),v.at(vm)):
            neon_arithmetic(*this,op,v.at(vn),v.at(vm));return;
    }
    Environment env(*this);
    if(dp)df(vd,binary(op,df(vn),df(vm),df(vd)));else sf(vd,binary(op,sf(vn),sf(vm),sf(vd)));
}
void Cpu::fp_compare(bool dp,unsigned vd,int vm){Environment env(*this);
    double a=supported(dp?df(vd):double(sf(vd))),b=vm<0?0:supported(dp?df(unsigned(vm)):double(sf(unsigned(vm))));
    uint32_t flags=a==b?0x60000000u:a<b?0x80000000u:0x20000000u;fpscr=(fpscr&0x0fffffffu)|flags;
}
void Cpu::fp_convert(bool to_double,unsigned vd,unsigned vm){Environment env(*this);
    if(to_double){volatile float value=supported(sf(vm));df(vd,double(value));}
    else{volatile double value=supported(df(vm));volatile float converted=float(value);sf(vd,supported(float(converted)));}
}
void Cpu::fp_from_int(bool dp,bool is_unsigned,unsigned vd,unsigned vm){Environment env(*this);
    if(dp){volatile double value=is_unsigned?double(v.at(vm)):double(int32_t(v.at(vm)));df(vd,value);}
    else{volatile float value=is_unsigned?float(v.at(vm)):float(int32_t(v.at(vm)));sf(vd,value);}
}
void Cpu::fp_to_int(bool dp,bool is_unsigned,bool truncate,unsigned vd,unsigned vm){Environment env(*this);
    double value=supported(dp?df(vm):double(sf(vm)));
    double integral=truncate?std::trunc(value):std::nearbyint(value);
    const double minimum=is_unsigned?0.0:-2147483648.0,maximum=is_unsigned?4294967295.0:2147483647.0;
    if(integral<minimum){v.at(vd)=is_unsigned?0:0x80000000u;fpscr|=1;}
    else if(integral>maximum){v.at(vd)=is_unsigned?0xffffffffu:0x7fffffffu;fpscr|=1;}
    else{v.at(vd)=is_unsigned?uint32_t(integral):uint32_t(int32_t(integral));if(integral!=value)fpscr|=16;}
}
}
