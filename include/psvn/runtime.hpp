#pragma once
#include <array>
#include <bit>
#include <cstdint>
#include <functional>
#include <map>
#include <unordered_map>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>
#include <psvn/gxm.hpp>

namespace psvn {
struct Fault : std::runtime_error { using std::runtime_error::runtime_error; };
struct Cpu {
    std::array<uint32_t,16> r{};
    std::array<uint32_t,64> v{};
    uint32_t cpsr=0, fpscr=0, it=0, tls=0, tpidruro=0;
    uint64_t instructions=0;
    bool exclusive=false;uint32_t exclusive_address=0;unsigned exclusive_size=0;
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
    void neon_convert(unsigned op,unsigned vd,unsigned vm);
    uint16_t fp_to_half(uint32_t bits);
};
struct Region {uint32_t base,size,flags;std::vector<uint8_t> data;};
struct Thread {int id,priority;Cpu cpu;enum State {ready,waiting,exited,dormant} state=ready;uint64_t wake=0;
    uint32_t stack_base=0,stack_size=0;int exit_status=0;
    // D42: virtual user cores this thread may run on (bit n = core n) and the
    // scheduler dispatch that last ran it.
    uint32_t cores=7;uint64_t last_run=0;};
struct Import {uint32_t address,library,nid;std::string name;};
struct Machine;
struct KernelObjects;
enum class ProcessBudget {unspecified,full_game,other};
enum class StartupContext {unspecified,direct_entry};
enum class ModuleState {mapped,starting,started,failed,loaded};
struct Module {std::string identity;uint32_t entry;std::vector<Import> imports;
    uint32_t code_base=0,code_size=0;void(*execute)(Machine&,Cpu&,unsigned)=nullptr;
    bool dependency=false;ModuleState state=ModuleState::mapped;uint64_t instructions=0;
    int uid=0;uint32_t load_flags=0,system_id=0,references=0;
    bool initialized()const{return state==ModuleState::started;}};
struct Machine {
    Gxm gxm;
    std::vector<Region> memory;
    // Indices of recently hit regions. Mappings never overlap, so a cached index is valid whenever its region still
    // contains the access; it is checked on every use and never trusted across map/unmap.
    std::array<size_t,4> recent_regions{};
    // True whenever some thread may hold an exclusive monitor (load_exclusive is the only setter); lets ordinary
    // writes skip the monitor scan when none is held.
    bool exclusive_outstanding=false;
    std::map<int,Thread> threads;
    std::vector<Module> modules;
    std::map<uint32_t,Import> imports;
    std::map<uint32_t,uint32_t> bindings;
    std::array<uint32_t,6> libkernel_addresses{};
    uint32_t timer_base=0,process_param=0;
    bool development_mode=false;
    ProcessBudget process_budget=ProcessBudget::unspecified;
    std::map<int,std::pair<uint32_t,uint32_t>> blocks;
    struct Mutex {int owner=0,count=0;bool recursive=false;std::string name{};uint32_t attributes=0,process=0,opens=0;};
    std::map<int,Mutex> mutexes;
    struct Semaphore {std::string name;uint32_t attributes;int initial,count,maximum;uint32_t opens=0;};
    std::map<int,Semaphore> semaphores;
    std::map<uint32_t,int> lwmutexes;
    int current=1,next_id=2;uint64_t dispatches=0;
    uint32_t next_memory=0x90000000;
    uint64_t microseconds=0,frames=0,pcm_frames=0,input_reads=0,nonzero_pcm=0;
    uint64_t idle_host_microseconds=0; // host time the scheduler slept with no ready thread (diagnostics only)
    uint64_t input_nonzero_reads=0;
    uint32_t seen_buttons=0;
    uint64_t exclusive_loads=0,exclusive_successes=0,exclusive_failures=0,barriers=0;
    uint32_t framebuffer=0,pitch=0,width=0,height=0,buttons=0;
    // RGB copy of the last presented frame; the guest may free its buffer before the session ends.
    std::vector<uint8_t> scanout;uint32_t scanout_width=0,scanout_height=0;
    int sampling_mode=0;
    bool running=true;
    bool process_exited=false;int process_exit_status=0;
    uint64_t module_list_queries=0;uint32_t module_list_type=0,module_list_matches=0,module_list_returned=0;
    std::vector<std::pair<uint64_t,uint32_t>> input_replay;
    void* host=nullptr;
    std::function<void(Machine&,Cpu&,unsigned)> native;
    std::unique_ptr<KernelObjects> kernel_objects;
    explicit Machine(StartupContext startup=StartupContext::unspecified);
    ~Machine();
    void map(uint32_t base,uint32_t size,uint32_t flags,const uint8_t* data=nullptr,uint32_t count=0);
    uint8_t* ptr(uint32_t address,uint32_t size,bool write=false);
    uint32_t read(uint32_t address,unsigned bytes);
    void write(uint32_t address,uint32_t value,unsigned bytes);
    uint64_t load_exclusive(Cpu& cpu,uint32_t address,unsigned bytes);
    uint32_t store_exclusive(Cpu& cpu,uint32_t address,unsigned bytes,uint64_t value);
    void memory_barrier();
    std::string string(uint32_t address);
    uint32_t allocate(uint32_t size,uint32_t flags=6);
    uint32_t allocate_cdram(uint32_t size,uint32_t flags=6);
    [[noreturn]] void fault(uint32_t pc,uint32_t raw,const char* reason);
    bool service(Cpu& c);
    bool service_call(Cpu& c);
    // service_call offers each import to these groups in order (runtime.cpp states the handler contract).
    struct ServiceCall;
    bool services_modules(Cpu& c,ServiceCall& call);
    bool services_threadmgr_objects(Cpu& c,ServiceCall& call);
    bool services_threadmgr_scheduling(Cpu& c,ServiceCall& call);
    bool services_profile(Cpu& c,ServiceCall& call);
    bool services_network(Cpu& c,ServiceCall& call);
    bool services_appmgr_registry(Cpu& c,ServiceCall& call);
    bool services_libkernel_io(Cpu& c,ServiceCall& call);
    bool services_process_devices(Cpu& c,ServiceCall& call);
    // Pages (4 KiB) that hold an import or binding stub. imports and bindings only grow, so the filter is rebuilt
    // whenever their combined size changes; a clear bit proves the address is neither, a set bit takes the full lookup.
    std::vector<uint64_t> service_pages;size_t service_pages_keys=size_t(-1);
    // Host time and call count per import address (diagnostics only).
    std::unordered_map<uint32_t,std::pair<uint64_t,uint64_t>> service_host_time;
    // A service may call a guest function on the calling thread; `next` runs when it
    // returns and must either call_guest again or finish_service. Both mark the
    // service as already returned, so its own result is ignored.
    using GuestReturn=std::function<void(Machine&,Cpu&,uint32_t)>;
    static constexpr uint32_t guest_return_address=0xfffffffbu;
    // PC of a guest thread whose body is an HLE routine (the GXM display queue).
    static constexpr uint32_t host_thread_address=0xfffffff7u;
    struct GuestFrame {std::array<uint32_t,16> registers;GuestReturn next;};
    std::map<int,GuestFrame> guest_frames;
    bool service_redirected=false;
    void call_guest(Cpu& c,uint32_t function,std::array<uint32_t,4> arguments,GuestReturn next);
    void finish_service(Cpu& c,uint32_t result);
    void dispatch(Cpu& c,unsigned budget);
    int create_thread(uint32_t entry,uint32_t stack_size,int priority,int id=0);
    void run(uint32_t entry,unsigned seconds);
    void present();
    void poll();
};
int run_app(int argc,char** argv,void(*load)(Machine&),void(*code)(Machine&,Cpu&,unsigned),uint32_t entry);
}
