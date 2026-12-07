#pragma once
#include <array>
#include <bit>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace psvn {
struct Fault : std::runtime_error { using std::runtime_error::runtime_error; };
struct Cpu {
    std::array<uint32_t,16> r{};
    std::array<uint32_t,64> v{};
    uint32_t cpsr=0, fpscr=0, it=0, tls=0;
    uint64_t instructions=0;
    bool cond(unsigned c) const;
    uint32_t add(uint32_t a,uint32_t b,uint32_t carry,bool flags);
    uint32_t shift(uint32_t a,unsigned kind,unsigned amount,bool flags);
    void nz(uint32_t value);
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
};
struct Region {uint32_t base,size,flags;std::vector<uint8_t> data;};
struct Thread {int id,priority;Cpu cpu;enum State {ready,waiting,exited} state=ready;uint64_t wake=0;};
struct Import {uint32_t address,library,nid;std::string name;};
struct Module {std::string identity;uint32_t entry;std::vector<Import> imports;};
struct Machine {
    std::vector<Region> memory;
    std::map<int,Thread> threads;
    std::vector<Module> modules;
    std::map<uint32_t,Import> imports;
    std::map<int,std::pair<uint32_t,uint32_t>> blocks;
    struct Mutex {int owner=0,count=0;bool recursive=false;};
    std::map<int,Mutex> mutexes;
    int current=1,next_id=2;
    uint32_t next_memory=0x90000000;
    uint32_t next_cdram=0xa0000000;
    uint64_t microseconds=0,frames=0,pcm_frames=0,input_reads=0,nonzero_pcm=0;
    uint64_t input_nonzero_reads=0;
    uint32_t seen_buttons=0;
    uint32_t framebuffer=0,pitch=0,width=0,height=0,buttons=0;
    int sampling_mode=0;
    bool running=true;
    std::vector<std::pair<uint64_t,uint32_t>> input_replay;
    void* host=nullptr;
    std::function<void(Machine&,Cpu&,unsigned)> native;
    explicit Machine();
    ~Machine();
    void map(uint32_t base,uint32_t size,uint32_t flags,const uint8_t* data=nullptr,uint32_t count=0);
    uint8_t* ptr(uint32_t address,uint32_t size,bool write=false);
    uint32_t read(uint32_t address,unsigned bytes);
    void write(uint32_t address,uint32_t value,unsigned bytes);
    std::string string(uint32_t address);
    uint32_t allocate(uint32_t size,uint32_t flags=6);
    [[noreturn]] void fault(uint32_t pc,uint32_t raw,const char* reason);
    bool service(Cpu& c);
    void run(uint32_t entry,unsigned seconds);
    void present();
    void poll();
};
int run_app(int argc,char** argv,void(*load)(Machine&),void(*code)(Machine&,Cpu&,unsigned),uint32_t entry);
}
