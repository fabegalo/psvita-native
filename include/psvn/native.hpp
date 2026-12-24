#pragma once
// Everything offline-translated code may use. Prepared units include only this header, so a change to the rest of
// the runtime does not invalidate them; their objects are keyed by its contents (scripts/psvn.py).
#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <memory>
#include <utility>

// For members whose arguments are constants at every call: only the matching case remains.
#ifdef _MSC_VER
#define PSVN_INLINE __forceinline
#else
#define PSVN_INLINE inline __attribute__((always_inline))
#endif

namespace psvn {
struct Cpu {
    std::array<uint32_t,16> r{};
    std::array<uint32_t,64> v{};
    uint32_t cpsr=0, fpscr=0, it=0, tls=0, tpidruro=0;
    uint64_t instructions=0;
    bool exclusive=false;uint32_t exclusive_address=0;unsigned exclusive_size=0;
    bool cond(unsigned c) const {return (conditions[c&15]>>(cpsr>>28))&1;}
    void nz(uint32_t value){cpsr=(cpsr&0x3fffffffu)|(value&0x80000000u)|(value==0?0x40000000u:0);}
    uint32_t add(uint32_t a,uint32_t b,uint32_t carry,bool flags){
        const uint64_t wide=uint64_t(a)+b+carry;const uint32_t v=uint32_t(wide);
        if(flags)cpsr=(cpsr&0x0fffffffu)|(v&0x80000000u)|(v==0?0x40000000u:0)|(uint32_t(wide>>32)<<29)|(((~(a^b)&(a^v))>>3)&0x10000000u);
        return v;
    }
    uint32_t shift(uint32_t a,unsigned kind,unsigned n,bool flags){
        if(!n)return a;
        uint32_t v=0,carry=0;
        switch(kind){
        case 0:if(n<=32)carry=(a>>(32-n))&1;v=n<32?a<<n:0;break;
        case 1:if(n<=32)carry=(a>>(n-1))&1;v=n<32?a>>n:0;break;
        case 2:carry=n>=32?a>>31:(a>>(n-1))&1;v=n>=32?(a>>31?~0u:0u):uint32_t(int32_t(a)>>n);break;
        case 3:v=std::rotr(a,int(n&31));carry=v>>31;break;
        default:invalid_shift();
        }
        if(flags)cpsr=(cpsr&~(1u<<29))|(carry<<29);
        return v;
    }
    void branch(uint32_t address) {r[15]=address;}
    uint32_t reg(unsigned n, uint32_t pc, bool thumb) const {return n==15 ? (thumb ? ((pc+4)&~3u) : pc+8) : r.at(n);}
    float sf(unsigned n) const {return std::bit_cast<float>(v.at(n));}
    double df(unsigned n) const {return std::bit_cast<double>(uint64_t(v.at(2*n))|(uint64_t(v.at(2*n+1))<<32));}
    void sf(unsigned n,float f) {v.at(n)=std::bit_cast<uint32_t>(f);}
    void df(unsigned n,double f) {auto b=std::bit_cast<uint64_t>(f);v.at(2*n)=uint32_t(b);v.at(2*n+1)=uint32_t(b>>32);}
    void fp_binary(unsigned op,bool dp,unsigned vd,unsigned vn,unsigned vm);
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
// The part of Machine that translated code reaches.
struct NativeMachine {
    // Direct-mapped cache of guest pages that lie wholly inside one ordinary mapping. The kernel timer and shared
    // block views are never cached, and Machine::ptr is the only writer. Dropped whenever a mapping disappears; each
    // address space keeps its own.
    static constexpr unsigned page_slots=512;
    struct Page {uint32_t number=~0u;uint8_t* data=nullptr;};
    struct Pages {std::array<Page,page_slots> read{},write{};};
    // A copy of an address space starts with an empty cache: the pages belong to the original's mappings.
    class PageCache {
        std::unique_ptr<Pages> pages=std::make_unique<Pages>();
    public:
        PageCache()=default;
        PageCache(const PageCache&):PageCache(){}
        PageCache& operator=(const PageCache&){*pages={};return *this;}
        void swap(PageCache& other) noexcept {pages.swap(other.pages);}
        Pages* operator->() const {return pages.get();}
        void clear(){*pages={};}
    } pages;
    // One bit per guest page that holds an import or binding stub, while Machine::dispatch runs; null otherwise.
    const uint64_t* service_bits=nullptr;
    // Set while any thread may hold an exclusive monitor that a store must clear.
    bool watched_writes=false;
    bool running=true;
    template<class T> uint32_t load(uint32_t address){
        const auto& page=pages->read[(address>>12)%page_slots];const uint32_t offset=address&4095;
        if(page.number!=address>>12||offset+sizeof(T)>4096)return read_mapped(address,sizeof(T));
        T value;std::memcpy(&value,page.data+offset,sizeof(T));return value;
    }
    template<class T> void store(uint32_t address,uint32_t value){
        const auto& page=pages->write[(address>>12)%page_slots];const uint32_t offset=address&4095;
        if(page.number!=address>>12||offset+sizeof(T)>4096||watched_writes){write_mapped(address,value,sizeof(T));return;}
        const auto part=T(value);std::memcpy(page.data+offset,&part,sizeof(T));
    }
    PSVN_INLINE uint32_t read(uint32_t address,unsigned bytes){
        return bytes==4?load<uint32_t>(address):bytes==1?load<uint8_t>(address):bytes==2?load<uint16_t>(address):read_mapped(address,bytes);
    }
    PSVN_INLINE void write(uint32_t address,uint32_t value,unsigned bytes){
        if(bytes==4)store<uint32_t>(address,value);
        else if(bytes==1)store<uint8_t>(address,value);
        else if(bytes==2)store<uint16_t>(address,value);
        else write_mapped(address,value,bytes);
    }
    uint32_t read_mapped(uint32_t address,unsigned bytes);
    void write_mapped(uint32_t address,uint32_t value,unsigned bytes);
    void forget_pages(){pages.clear();}
    uint64_t load_exclusive(Cpu& cpu,uint32_t address,unsigned bytes);
    uint32_t store_exclusive(Cpu& cpu,uint32_t address,unsigned bytes,uint64_t value);
    void memory_barrier();
    [[noreturn]] void fault(uint32_t pc,uint32_t raw,const char* reason);
    // Entry to a block of translated code. Offers the PC to the services first and returns 0 when one handled it;
    // otherwise returns the instruction count at which the block must come back: `end`, or after one instruction
    // when the block shares a page with an import or binding stub, which every instruction must then check for.
    uint64_t enter(Cpu& cpu,uint32_t first,uint32_t last,uint64_t end){
        const auto free=[&](uint32_t address){return !(service_bits[address>>18]>>((address>>12)&63)&1);};
        return service_bits&&free(cpu.r[15])&&free(first)&&free(last)?end:enter_services(cpu,first,last,end);
    }
    uint64_t enter_services(Cpu& cpu,uint32_t first,uint32_t last,uint64_t end);
protected:
    NativeMachine()=default;
    ~NativeMachine()=default;
};
NativeMachine& native_machine(Machine& machine);
}
