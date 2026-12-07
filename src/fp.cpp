#include <psvn/runtime.hpp>
#include <cfenv>
#include <cmath>
#include <limits>
#pragma STDC FENV_ACCESS ON

namespace psvn {
namespace {
struct Environment {
    Cpu& cpu;fenv_t saved{};
    explicit Environment(Cpu& c):cpu(c){
        if(c.fpscr&0x03371f00u)throw Fault("VFP control mode/traps require further implementation");
        if(std::feholdexcept(&saved))throw Fault("host FP environment unavailable");
        static const int rounding[]={FE_TONEAREST,FE_UPWARD,FE_DOWNWARD,FE_TOWARDZERO};
        if(std::fesetround(rounding[(c.fpscr>>22)&3])){std::fesetenv(&saved);throw Fault("host FP rounding unavailable");}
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
}
void Cpu::fp_binary(unsigned op,bool dp,unsigned vd,unsigned vn,unsigned vm){Environment env(*this);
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
