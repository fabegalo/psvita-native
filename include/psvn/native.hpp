#pragma once
// Everything offline-translated code may use. Prepared units include only this header, so a change to the rest of
// the runtime does not invalidate them; their objects are keyed by its contents (scripts/psvn.py).
#include <array>
#include <bit>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <type_traits>
#include <utility>
#if defined(_M_X64)||defined(__x86_64__)
#include <emmintrin.h>
#endif

// For members whose arguments are constants at every call: only the matching case remains.
#ifdef _MSC_VER
#define PSVN_INLINE __forceinline
#define PSVN_FAR __declspec(noinline)
#else
#define PSVN_INLINE inline __attribute__((always_inline))
#define PSVN_FAR __attribute__((noinline))
#endif
// Blocks of translated code continue in one another without returning. Where the compiler offers a convention that saves
// no registers, a block then costs little more than its own instructions.
#define PSVN_BLOCK
#ifdef __has_attribute
#if __has_attribute(preserve_none)
#undef PSVN_BLOCK
#define PSVN_BLOCK __attribute__((preserve_none))
#endif
#endif
// The exact code of a block runs seldom: it is kept small, and in a section of its own, away from the rest.
#if defined(__clang__)&&defined(_WIN32)
#define PSVN_EXACT PSVN_BLOCK __attribute__((cold,minsize,section(".text$exact")))
#elif defined(__clang__)&&defined(__APPLE__)
#define PSVN_EXACT PSVN_BLOCK __attribute__((cold,minsize,section("__TEXT,__exact,regular,pure_instructions")))
#elif defined(__clang__)
#define PSVN_EXACT PSVN_BLOCK __attribute__((cold,minsize,section(".text.unlikely.exact")))
#else
#define PSVN_EXACT PSVN_BLOCK
#endif
#define PSVN_CONTINUE return
#ifdef __has_cpp_attribute
#if __has_cpp_attribute(clang::musttail)
#undef PSVN_CONTINUE
#define PSVN_CONTINUE [[clang::musttail]] return
#endif
#endif
// An operation inside a straight-line run. `over` leaves the run for the exact code of the instruction when the quick
// form declines; it ends in a goto, which needs the statement expressions of GCC and Clang. Elsewhere the full form
// follows in place, with `next` as the PC that it reports.
#ifdef __GNUC__
#define PSVN_RUN_READ(over,next,...) ({uint32_t got;if(!m.quick_read(got,__VA_ARGS__))[[unlikely]]{over}got;})
#define PSVN_RUN(object,name,over,next,...) ({if(!object.quick_##name(__VA_ARGS__))[[unlikely]]{over}})
#define PSVN_RUN_FAULT(over,next,...) ({over})
#else
#define PSVN_RUN_READ(over,next,...) (c.r[15]=next,m.read(__VA_ARGS__))
#define PSVN_RUN(object,name,over,next,...) (c.r[15]=next,object.name(__VA_ARGS__))
#define PSVN_RUN_FAULT(over,next,...) (c.r[15]=next,m.fault(__VA_ARGS__))
#endif

namespace psvn {
// With rounding to nearest and IXC already set, a VFP or NEON operation whose result is finite and above the smallest
// normal number can raise nothing new, so it needs no scope of its own: the host's default state rounds the same way,
// and its flags are read nowhere. A zero is exact when it is a sum or a product by zero. False leaves the case to the
// full path in src/fp.cpp.
template<class T> struct FloatBits;
template<> struct FloatBits<float>{using Bits=uint32_t;static constexpr Bits minimum=0x00800000u,infinity=0x7f800000u;};
template<> struct FloatBits<double>{using Bits=uint64_t;static constexpr Bits minimum=0x0010000000000000ull,infinity=0x7ff0000000000000ull;};
template<class T> PSVN_INLINE bool settled(T value){
    using F=FloatBits<T>;using Bits=typename F::Bits;
    return Bits((std::bit_cast<Bits>(value)&(Bits(~Bits(0))>>1))-F::minimum-1)<Bits(F::infinity-F::minimum-1);
}
// A comparison with 0 would convert the integer at run time under the strict floating-point model.
template<class T> PSVN_INLINE bool zero(T value){return typename FloatBits<T>::Bits(std::bit_cast<typename FloatBits<T>::Bits>(value)<<1)==0;}
// Subnormal operands of a NEON operation are flushed first, and recorded.
PSVN_INLINE bool subnormal(uint32_t bits){return (bits&0x7fffffffu)-1<0x7fffffu;}
template<class T> PSVN_INLINE bool quick_arithmetic(unsigned op,T a,T b,T& result){
    switch(op){
    case 0:result=a+b;return settled(result)||zero(result);
    case 1:result=a-b;return settled(result)||zero(result);
    case 2:result=a*b;return settled(result)||(zero(result)&&(zero(a)||zero(b)));
    case 3:result=a/b;return settled(result)||(zero(a)&&settled(b));
    default:return false;
    }
}
// The same with VNMUL (7) and the operations that add a product to the old value: VMLA, VMLS (5, 6) and VNMLA, VNMLS (25, 26).
template<class T> PSVN_INLINE bool quick_binary(unsigned op,T a,T b,T old,T& result){
    if(op<4)return quick_arithmetic(op,a,b,result);
    T product;
    if((op!=5&&op!=6&&op!=7&&op!=25&&op!=26)||!quick_arithmetic(2,a,b,product))return false;
    if(op==6||op==7||op==26)product=-product;
    if(op==7){result=product;return true;}
    return quick_arithmetic(0,op>=25?-old:old,product,result);
}
// The square root of a positive number or a zero, without the library's care for others.
PSVN_INLINE float root(float value){
#if defined(_M_X64)||defined(__x86_64__)
    return _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(value)));
#else
    return std::sqrt(value);
#endif
}
PSVN_INLINE double root(double value){
#if defined(_M_X64)||defined(__x86_64__)
    return _mm_cvtsd_f64(_mm_sqrt_sd(_mm_setzero_pd(),_mm_set_sd(value)));
#else
    return std::sqrt(value);
#endif
}
// Whether the compiler already knows a value, so that a form that suits it costs nothing to choose.
#ifdef __GNUC__
#define PSVN_KNOWN(value) __builtin_constant_p(value)
#else
#define PSVN_KNOWN(value) false
#endif
// CPSR. Almost every Thumb instruction sets N, Z, C and V and few read them, so each has a word that costs little to
// store; the register is put together only for those who want all of it.
struct Status {
    uint32_t negative=0,nonzero=1; // N is bit 31 of the one, Z is set when the other is 0
    uint32_t carry=0,overflow=0;   // 0 or 1, and bit 31
    uint32_t rest=0;               // the other bits, in place
    PSVN_INLINE operator uint32_t() const {return rest|(negative&0x80000000u)|(uint32_t(nonzero==0)<<30)|(carry<<29)|((overflow>>31)<<28);}
    PSVN_INLINE void nzcv(uint32_t value){negative=value;nonzero=~value&0x40000000u;carry=(value>>29)&1;overflow=value<<3;}
    PSVN_INLINE Status& operator=(uint32_t value){nzcv(value);rest=value&0x0fffffffu;return *this;}
    Status& operator&=(uint32_t value){return *this=*this&value;}
    Status& operator|=(uint32_t value){return *this=*this|value;}
};
struct Cpu {
    std::array<uint32_t,16> r{};
    Status cpsr;uint32_t fpscr=0, it=0; // near the start, where an access takes the shortest host instruction
    std::array<uint32_t,64> v{};
    uint32_t tls=0, tpidruro=0;
    uint64_t instructions=0;
    bool exclusive=false;uint32_t exclusive_address=0;unsigned exclusive_size=0;
    PSVN_INLINE bool cond(unsigned c) const {
        if(!PSVN_KNOWN(c))return (conditions[c&15]>>(uint32_t(cpsr)>>28))&1;
        bool holds=true;
        switch((c&15)>>1){
        case 0:holds=cpsr.nonzero==0;break;
        case 1:holds=cpsr.carry!=0;break;
        case 2:holds=cpsr.negative>>31;break;
        case 3:holds=cpsr.overflow>>31;break;
        case 4:holds=cpsr.carry&&cpsr.nonzero;break;
        case 5:holds=!((cpsr.negative^cpsr.overflow)>>31);break;
        case 6:holds=!((cpsr.negative^cpsr.overflow)>>31)&&cpsr.nonzero;break;
        default:return true;
        }
        return holds!=bool(c&1);
    }
    PSVN_INLINE void nz(uint32_t value){cpsr.negative=cpsr.nonzero=value;}
    uint32_t add(uint32_t a,uint32_t b,uint32_t carry,bool flags){return near_add(a,b,carry,flags);}
    PSVN_INLINE uint32_t near_add(uint32_t a,uint32_t b,uint32_t carry,bool flags){
        if(PSVN_KNOWN(carry)&&carry==1){ // a subtraction
            const uint32_t taken=~b,v=a-taken;
            if(flags){nz(v);cpsr.carry=a>=taken;cpsr.overflow=(a^taken)&(a^v);}
            return v;
        }
        const uint64_t wide=uint64_t(a)+b+carry;const uint32_t v=uint32_t(wide);
        if(flags){nz(v);cpsr.carry=uint32_t(wide>>32);cpsr.overflow=~(a^b)&(a^v);}
        return v;
    }
    PSVN_INLINE uint32_t shift(uint32_t a,unsigned kind,unsigned n,bool flags){
        if(!n)return a;
        uint32_t v=0,carry=0;
        switch(kind){
        case 0:if(n<=32)carry=(a>>(32-n))&1;v=n<32?a<<n:0;break;
        case 1:if(n<=32)carry=(a>>(n-1))&1;v=n<32?a>>n:0;break;
        case 2:carry=n>=32?a>>31:(a>>(n-1))&1;v=n>=32?(a>>31?~0u:0u):uint32_t(int32_t(a)>>n);break;
        case 3:v=std::rotr(a,int(n&31));carry=v>>31;break;
        default:invalid_shift();
        }
        if(flags)cpsr.carry=carry;
        return v;
    }
    void branch(uint32_t address) {r[15]=address;}
    uint32_t reg(unsigned n, uint32_t pc, bool thumb) const {return n==15 ? (thumb ? ((pc+4)&~3u) : pc+8) : r.at(n);}
    float sf(unsigned n) const {return std::bit_cast<float>(v.at(n));}
    double df(unsigned n) const {return std::bit_cast<double>(uint64_t(v.at(2*n))|(uint64_t(v.at(2*n+1))<<32));}
    void sf(unsigned n,float f) {v.at(n)=std::bit_cast<uint32_t>(f);}
    void df(unsigned n,double f) {auto b=std::bit_cast<uint64_t>(f);v.at(2*n)=uint32_t(b);v.at(2*n+1)=uint32_t(b>>32);}
    void fp_binary(unsigned op,bool dp,unsigned vd,unsigned vn,unsigned vm);
    // Translated code tries these first. False changes nothing: the full operation then has a case of its own to look at.
    PSVN_INLINE bool quick_fp_binary(unsigned op,bool dp,unsigned vd,unsigned vn,unsigned vm){
        if((op<8||op==25||op==26)&&(fpscr&0x03f71f10u)==0x10u){
            if(op==4){
                if(dp){const double a=df(vn);if(!zero(a)&&(!settled(a)||int32_t(v[2*vn+1])<0))return false;df(vd,root(a));return true;}
                const float a=sf(vn);if(!zero(a)&&(!settled(a)||int32_t(v[vn])<0))return false;sf(vd,root(a));return true;
            }
            if(dp){double result;if(!quick_binary(op,df(vn),df(vm),df(vd),result))return false;df(vd,result);return true;}
            float result;if(!quick_binary(op,sf(vn),sf(vm),sf(vd),result))return false;
            sf(vd,result);return true;
        }
        if(dp)return false;
        // A NEON operand once flushed leaves no further trace.
        uint32_t left=v[vn],right=vm<64&&op!=17&&op!=18&&op!=24?v[vm]:0u;
        if(subnormal(left)||subnormal(right)){
            if(!(fpscr&0x80u))return false;
            if(subnormal(left))left&=0x80000000u;
            if(subnormal(right))right&=0x80000000u;
        }
        const float a=std::bit_cast<float>(left),b=std::bit_cast<float>(right);
        // NEON comparisons: VCGT (16), VCLE and VCLT with zero (17, 18), VCEQ (21), VCGT with zero (24), VACGE, VACGT (27, 28), VCGE (29).
        if((op>=16&&op<=18)||op==21||op==24||op>=27){
            const float x=op==27||op==28?std::bit_cast<float>(left&0x7fffffffu):a,y=op==27||op==28?std::bit_cast<float>(right&0x7fffffffu):b;
            const bool below=x<y,above=x>y,equal=x==y;if(!below&&!above&&!equal)return false;
            v[vd]=(op==16||op==24||op==28?above:op==27||op==29?!below:op==17?!above:op==18?below:equal)?~0u:0u;return true;
        }
        // NEON VMIN (13) and VMAX (14) round nothing. A NaN and two zeros of different signs are left.
        if(op==13||op==14){
            if(!(a<b||a>b)&&!(a==b&&left==right))return false;
            v[vd]=a<b==(op==13)?left:right;return true;
        }
        // NEON VADD (11), VSUB (12), VMUL (8), VMLA (22) and VMLS (23).
        if((op!=8&&op!=11&&op!=12&&op!=22&&op!=23)||!(fpscr&0x10u)||(op>=22&&subnormal(v[vd])))return false;
        float result;
        if(!(op<22?quick_arithmetic(op==8?2:op-11,a,b,result):quick_arithmetic(2,a,b,result)&&quick_arithmetic(op-22,sf(vd),result,result)))return false;
        sf(vd,result);return true;
    }
    PSVN_INLINE bool quick_fp_compare(bool dp,unsigned vd,int vm){
        if(fpscr&0x03371f00u)return false;
        const unsigned other=unsigned(vm)&63;uint32_t flags;
        const auto order=[&](auto a,auto b){flags=a<b?0x80000000u:a==b?0x60000000u:0x20000000u;return a==a&&b==b;};
        if(!(dp?order(df(vd),vm<0?0.0:df(other)):order(sf(vd),vm<0?0.f:sf(other))))return false;
        fpscr=(fpscr&0x0fffffffu)|flags;return true;
    }
    PSVN_INLINE bool quick_fp_from_int(bool dp,bool is_unsigned,unsigned vd,unsigned vm){
        if(dp?(fpscr&0x03371f00u)!=0:(fpscr&0x03f71f10u)!=0x10u)return false;
        const double value=is_unsigned?double(v.at(vm)):double(int32_t(v.at(vm))); // holds every 32-bit integer
        if(dp)df(vd,value);else sf(vd,float(value));
        return true;
    }
    PSVN_INLINE bool quick_fp_to_int(bool dp,bool is_unsigned,bool truncate,unsigned vd,unsigned vm){
        if(!truncate||is_unsigned||(fpscr&0x03f71f10u)!=0x10u)return false;
        const double value=dp?df(vm):double(sf(vm));
        if(!(value>-2147483649.0&&value<2147483648.0))return false;
        v.at(vd)=uint32_t(int32_t(value));return true;
    }
    void fp_compare(bool dp,unsigned vd,int vm);
    void fp_convert(bool to_double,unsigned vd,unsigned vm);
    void fp_from_int(bool dp,bool is_unsigned,unsigned vd,unsigned vm);
    void fp_to_int(bool dp,bool is_unsigned,bool truncate,unsigned vd,unsigned vm);
    void neon_convert(unsigned op,unsigned vd,unsigned vm);
    uint16_t fp_to_half(uint32_t bits);
private:
    [[noreturn]] static void invalid_shift();
    // Bit f of entry c tells whether condition c holds for the NZCV nibble f (ARM ARM A8.3).
    static constexpr std::array<uint16_t,16> conditions=[]{
        std::array<uint16_t,16> table{};
        for(unsigned f=0;f<16;f++){
            const bool n=f&8,z=f&4,c=f&2,v=f&1;
            const bool holds[]={z,!z,c,!c,n,!n,v,!v,c&&!z,!c||z,n==v,n!=v,!z&&n==v,z||n!=v,true,false};
            for(unsigned k=0;k<16;k++)if(holds[k])table[k]=uint16_t(table[k]|(1u<<f));
        }
        return table;
    }();
};
struct Machine;
// Guest data in host memory, as translated code reads and writes it. A type of its own tells the compiler that it is no
// part of Cpu or NativeMachine, so that guest registers stay in host registers across a store. It must be the only one:
// with a type for each size the compiler takes a byte for no part of a word and moves its load before the word's store.
enum class GuestWord:uint32_t {};
#pragma pack(push,1)
struct GuestPlace {GuestWord value;};
#pragma pack(pop)
// The part of Machine that translated code reaches.
struct NativeMachine {
    // For each guest page, what turns an address in it into its host address, or 0 where an access must ask Machine::ptr:
    // that alone fills the tables, with pages that lie wholly inside one ordinary mapping. The kernel timer and shared
    // block views never enter. While any thread may hold an exclusive monitor that a store must clear, `writable` is
    // the empty table.
    static constexpr uint32_t page_count=1u<<20;
    static uintptr_t no_pages[page_count];
    const uintptr_t* readable=no_pages;
    const uintptr_t* writable=no_pages;
    // One bit per guest page that holds an import or binding stub, while Machine::dispatch runs; null otherwise.
    const uint64_t* service_bits=nullptr;
    // The pages among them with a stub that their translated code does not know; see Machine::stepped_block.
    const uint64_t* stepped_bits=nullptr;
    bool running=true;
    // For an aligned address in a page of the tables. False leaves everything as it was.
    template<class T> PSVN_INLINE bool quick_load(uint32_t& to,uint32_t address){
        const uintptr_t host=readable[address>>12];
        if(!host||address&(sizeof(T)-1))[[unlikely]]return false;
        // The word around an aligned byte or halfword lies in the same page.
        static_assert(std::endian::native==std::endian::little);
        to=T(uint32_t(reinterpret_cast<const GuestPlace*>(host+(address&~3u))->value)>>8*(address&(4-sizeof(T))));return true;
    }
    template<class T> PSVN_INLINE bool quick_store(uint32_t address,uint32_t value){
        const uintptr_t host=writable[address>>12];
        if(!host||address&(sizeof(T)-1))[[unlikely]]return false;
        // Another thread may write the rest of the word, so a smaller store stays small; memcpy tells no type.
        if constexpr(sizeof(T)==4)reinterpret_cast<GuestPlace*>(host+address)->value=GuestWord(value);
        else{const auto part=T(value);std::memcpy(reinterpret_cast<void*>(host+address),&part,sizeof(T));}
        return true;
    }
    // Any address, as long as the access stays inside its page.
    template<class T> PSVN_FAR uint32_t far_load(uint32_t address){
        const uintptr_t host=readable[address>>12];
        if(!host||(address&4095)+sizeof(T)>4096)return read_mapped(address,sizeof(T));
        T value;std::memcpy(&value,reinterpret_cast<const void*>(host+address),sizeof(T));return value;
    }
    template<class T> PSVN_FAR void far_store(uint32_t address,uint32_t value){
        const uintptr_t host=writable[address>>12];
        if(!host||(address&4095)+sizeof(T)>4096){write_mapped(address,value,sizeof(T));return;}
        const auto part=T(value);std::memcpy(reinterpret_cast<void*>(host+address),&part,sizeof(T));
    }
    PSVN_INLINE uint32_t read(uint32_t address,unsigned bytes){
        return bytes==4?far_load<uint32_t>(address):bytes==1?far_load<uint8_t>(address):bytes==2?far_load<uint16_t>(address):read_mapped(address,bytes);
    }
    PSVN_INLINE void write(uint32_t address,uint32_t value,unsigned bytes){
        if(bytes==4)far_store<uint32_t>(address,value);
        else if(bytes==1)far_store<uint8_t>(address,value);
        else if(bytes==2)far_store<uint16_t>(address,value);
        else write_mapped(address,value,bytes);
    }
    // The same for the straight-line runs that hold nearly all executed instructions, where `read` and `write` follow a false.
    PSVN_INLINE bool quick_read(uint32_t& to,uint32_t address,unsigned bytes){
        return bytes==4?quick_load<uint32_t>(to,address):bytes==2?quick_load<uint16_t>(to,address):bytes==1&&quick_load<uint8_t>(to,address);
    }
    PSVN_INLINE bool quick_write(uint32_t address,uint32_t value,unsigned bytes){
        return bytes==4?quick_store<uint32_t>(address,value):bytes==2?quick_store<uint16_t>(address,value):bytes==1&&quick_store<uint8_t>(address,value);
    }
    uint32_t read_mapped(uint32_t address,unsigned bytes);
    void write_mapped(uint32_t address,uint32_t value,unsigned bytes);
    uint64_t load_exclusive(Cpu& cpu,uint32_t address,unsigned bytes);
    uint32_t store_exclusive(Cpu& cpu,uint32_t address,unsigned bytes,uint64_t value);
    void memory_barrier();
    [[noreturn]] void fault(uint32_t pc,uint32_t raw,const char* reason);
    // Entry to a block of translated code. Offers the PC to the services first and returns 0 when one handled it;
    // otherwise returns the instruction count at which the block must come back: `end`, or after one instruction
    // when the 1 KiB of the block hold a stub that its translation does not know, which every instruction must then check for.
    uint64_t enter(Cpu& cpu,uint32_t first,uint32_t last,uint64_t end){
        return service_bits&&!marked(service_bits,cpu.r[15])&&open(first)&&open(last)?end:enter_services(cpu,first,last,end);
    }
    uint64_t enter_services(Cpu& cpu,uint32_t first,uint32_t last,uint64_t end);
    static PSVN_INLINE bool marked(const uint64_t* pages,uint32_t address){return pages[address>>18]>>((address>>12)&63)&1;}
    // Whether translated code may continue at this address of its module without `enter`: it comes back by itself at
    // every stub of that page.
    PSVN_INLINE bool open(uint32_t address) const {return stepped_bits&&!marked(stepped_bits,address);}
protected:
    NativeMachine()=default;
    ~NativeMachine()=default;
};
NativeMachine& native_machine(Machine& machine);
}
