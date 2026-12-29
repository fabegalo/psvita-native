#pragma once
#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <unordered_map>
#include <memory>
#include <new>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#include <psvn/gxm.hpp>
#include <psvn/native.hpp>

namespace psvn {
struct Fault : std::runtime_error { using std::runtime_error::runtime_error; };
struct GpuPages;
// `gpu` exists once the GPU renderer (D49) drew into or read from the region.
struct Region {uint32_t base,size,flags;std::vector<uint8_t> data;std::shared_ptr<GpuPages> gpu{};};
// A value that also keeps a copy in the scheduler's index, where walking every thread costs little. Copying the thread
// leaves the index with the original.
template<class T> class Indexed {
    T value;T* copy=nullptr;
public:
    Indexed(T from):value(from){}
    Indexed(const Indexed& other):value(other.value){}
    Indexed& operator=(const Indexed& other){return *this=other.value;}
    Indexed& operator=(T from){value=from;if(copy)*copy=from;return *this;}
    operator T() const {return value;}
    void index(T* to){copy=to;*to=value;}
};
// Counts the threads made and destroyed, which is when the index has to be built again.
struct ThreadCensus {
    static inline uint64_t changes=0;
    ThreadCensus(){changes++;}
    ThreadCensus(const ThreadCensus&){changes++;}
    ThreadCensus& operator=(const ThreadCensus&)=default;
    ~ThreadCensus(){changes++;}
};
struct Thread {int id,priority;Cpu cpu;enum State {ready,waiting,exited,dormant};Indexed<State> state=ready;Indexed<uint64_t> wake=0;
    uint32_t stack_base=0,stack_size=0;int exit_status=0;
    // D42: virtual user cores this thread may run on (bit n = core n) and the
    // scheduler dispatch that last ran it.
    uint32_t cores=7;uint64_t last_run=0;
    // Set with the owning process. Waits still end while it holds, but nothing dispatches the thread.
    bool suspended=false;
    // Creation parameters that every start restores.
    uint32_t entry=0,link=0;int initial_priority=0;
    // What sceKernelCreateThread was given; absent for threads the runtime creates.
    struct Creation {std::string name;uint32_t attributes=0,affinity=0;};
    std::optional<Creation> creation{};
    // Accounting of real dispatches: host time run, budgets that ended while still ready, waits entered,
    // the virtual core in use and how often it changed.
    std::chrono::nanoseconds run_time{};uint32_t preemptions=0,releases=0,core_changes=0;int core=-1;
    ThreadCensus census{};};
struct Import {
    uint32_t address,library,nid;std::string name;
    bool translated=false;                  // the translated code of its module comes back at this stub by itself
    int8_t child_service=-1;                // whether an application process may call it, once asked
    uint64_t calls=0,host_microseconds=0;   // diagnostics only; the time is an estimate (see service_call)
};
// An import's name as the service chains compare it: length first, then a fixed-size comparison, both inline.
struct ServiceName {
    static constexpr size_t npos=std::string::npos;
    const std::string& text;
    template<size_t N> PSVN_INLINE bool operator==(const char(&other)[N]) const {return text.size()==N-1&&!std::memcmp(text.data(),other,N-1);}
    template<size_t N> PSVN_INLINE bool starts_with(const char(&other)[N]) const {return text.size()>=N-1&&!std::memcmp(text.data(),other,N-1);}
    template<size_t N> PSVN_INLINE bool ends_with(const char(&other)[N]) const {return text.size()>=N-1&&!std::memcmp(text.data()+text.size()-(N-1),other,N-1);}
    bool operator==(std::string_view other) const {return text==other;}
    std::string substr(size_t at,size_t count=std::string::npos) const {return text.substr(at,count);}
    size_t find(const char* other,size_t at=0) const {return text.find(other,at);}
    operator const std::string&() const {return text;}
    friend std::string operator+(const char* a,const ServiceName& b){return a+b.text;}
    friend std::string operator+(const std::string& a,const ServiceName& b){return a+b.text;}
    friend std::string operator+(const ServiceName& a,const char* b){return a.text+b;}
};
struct Machine;
struct KernelObjects;
enum class ProcessBudget {unspecified,full_game,other};
enum class StartupContext {unspecified,direct_entry};
enum class ModuleState {mapped,starting,started,failed,loaded,stopping,stopped};
struct Module {std::string identity;uint32_t entry;std::vector<Import> imports;
    uint32_t code_base=0,code_size=0;void(*execute)(Machine&,Cpu&,unsigned)=nullptr;
    bool dependency=false;ModuleState state=ModuleState::mapped;uint64_t instructions=0;
    int uid=0;uint32_t load_flags=0,system_id=0,references=0;
    // LIB0 module_stop, and the prepared segments that an unload puts back for a later load.
    struct Segment {uint32_t base=0,size=0;const uint8_t* data=nullptr;uint32_t count=0;};
    uint32_t stop=0;std::vector<Segment> segments;
    // What ModuleMgr keeps from the SCE module info, its LIB0 exports and every LOAD segment, at the prepared addresses.
    struct Info {
        struct Segment {uint32_t base=0,size=0,file_size=0,flags=0;};
        std::string name;uint16_t attribute=0,version=0;uint32_t start=0,stop=0,exit=0;
        std::array<uint32_t,4> unwind{};std::array<uint32_t,3> tls{};std::vector<Segment> segments;
    };
    std::optional<Info> info;
    bool initialized()const{return state==ModuleState::started;}};
// The page tables of NativeMachine for one address space. The host commits the memory of a table as its pages are used.
class PageTables {
    struct Free {void operator()(uintptr_t* table) const {std::free(table);}};
    std::array<std::unique_ptr<uintptr_t[],Free>,2> tables{};
public:
    PageTables()=default;
    PageTables(PageTables&&)=default;
    PageTables& operator=(PageTables&&)=default;
    // A copy of an address space starts empty: the pages belong to the original's mappings.
    PageTables(const PageTables&){}
    PageTables& operator=(const PageTables&){tables={};return *this;}
    void swap(PageTables& other) noexcept {tables.swap(other.tables);}
    const uintptr_t* table(bool write) const {return tables[write]?tables[write].get():NativeMachine::no_pages;}
    uintptr_t at(uint32_t address,bool write) const {return table(write)[address>>12];}
    void add(uint32_t address,bool write,uintptr_t host){
        auto& table=tables[write];
        if(!table){table.reset(static_cast<uintptr_t*>(std::calloc(NativeMachine::page_count,sizeof(uintptr_t))));if(!table)throw std::bad_alloc();}
        table[address>>12]=host;
    }
    // Every page that holds one of these bytes.
    void forget(uint32_t address,uint64_t size,bool write){
        if(size&&tables[write])std::fill(tables[write].get()+(address>>12),tables[write].get()+std::min<uint64_t>((address+size+4095)>>12,NativeMachine::page_count),uintptr_t(0));
    }
};
struct Machine : NativeMachine {
    PageTables pages;
    // Set while any thread may hold an exclusive monitor that a store must clear.
    bool watched_writes=false;
    void watch_writes(bool watched){watched_writes=watched;aim_pages();}
    // After any change of `pages` as a whole or of `watched_writes`.
    void aim_pages() noexcept {readable=pages.table(false);writable=watched_writes?no_pages:pages.table(true);}
    Gxm gxm;
    std::vector<Region> memory;
    // Indices of recently hit regions. Mappings never overlap, so a cached index is valid whenever its region still
    // contains the access; it is checked on every use and never trusted across map/unmap.
    std::array<size_t,4> recent_regions{};
    // True whenever a thread other than the current one may hold an exclusive monitor; lets ordinary writes skip the
    // monitor scan otherwise. A thread switch drops the leaving thread's monitor.
    bool exclusive_outstanding=false;
    std::vector<int> exclusive_threads{}; // every thread that may hold a monitor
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
    bool process_exited=false;int process_exit_status=0;
    uint64_t module_list_queries=0;uint32_t module_list_type=0,module_list_matches=0,module_list_returned=0;
    std::vector<std::pair<uint64_t,uint32_t>> input_replay;
    void* host=nullptr;
    std::function<void(Machine&,Cpu&,unsigned)> native;
    std::unique_ptr<KernelObjects> kernel_objects;
    explicit Machine(StartupContext startup=StartupContext::unspecified);
    ~Machine();
    void map(uint32_t base,uint32_t size,uint32_t flags,const uint8_t* data=nullptr,uint32_t count=0);
    // The only way to drop a region: cached page pointers must go with it.
    void unmap(uint32_t base);
    uint8_t* ptr(uint32_t address,uint32_t size,bool write=false);
    // Runtime accesses always resolve the mapping; only prepared code uses the page cache of NativeMachine.
    uint32_t read(uint32_t address,unsigned bytes);
    void write(uint32_t address,uint32_t value,unsigned bytes);
    uint64_t load_exclusive(Cpu& cpu,uint32_t address,unsigned bytes);
    uint32_t store_exclusive(Cpu& cpu,uint32_t address,unsigned bytes,uint64_t value);
    void memory_barrier();
    [[noreturn]] void fault(uint32_t pc,uint32_t raw,const char* reason);
    std::string string(uint32_t address);
    uint32_t allocate(uint32_t size,uint32_t flags=6);
    uint32_t allocate_cdram(uint32_t size,uint32_t flags=6,uint32_t alignment=0x40000);
    bool service(Cpu& c);
    bool service_call(Cpu& c);
    // service_call offers each import to these groups in order (runtime.cpp states the handler contract).
    struct ServiceCall;
    bool services_modules(Cpu& c,ServiceCall& call);
    bool services_threadmgr_objects(Cpu& c,ServiceCall& call);
    bool services_threadmgr_scheduling(Cpu& c,ServiceCall& call);
    bool services_profile(Cpu& c,ServiceCall& call);
    bool services_network(Cpu& c,ServiceCall& call);
    bool services_appmgr_launch(Cpu& c,ServiceCall& call);
    bool services_appmgr_registry(Cpu& c,ServiceCall& call);
    bool services_libkernel_io(Cpu& c,ServiceCall& call);
    bool services_process_devices(Cpu& c,ServiceCall& call);
    // Pages (4 KiB) that hold an import or binding stub. imports and bindings only grow, so the filter is rebuilt
    // whenever their combined size changes; a clear bit proves the address is neither, a set bit takes the full lookup.
    // The blocks (1 KiB) tell the same more finely. The stepped ones hold a stub that the translation did not know.
    std::vector<uint64_t> service_pages,service_blocks,stepped_pages,stepped_blocks;size_t service_pages_keys=size_t(-1);
    bool service_page(uint32_t address);
    bool service_block(uint32_t address);
    bool stepped_block(uint32_t address);
    // Lets translated code continue from block to block; only while no import or binding can be added.
    void lend_stubs(bool lend=true);
    // Direct-mapped cache of the stubs in both maps, whose nodes never move; emptied with the filter.
    struct ServiceSite {uint32_t address=~0u;const uint32_t* bound=nullptr;Import* import=nullptr;int8_t group=-1;uint32_t(*direct)(Machine&,Cpu&,const Import&)=nullptr;}; // `group` handled its last call
    std::vector<ServiceSite> service_sites;
    // Modules that lately owned a dispatched PC; each use checks the module again.
    std::array<size_t,4> recent_modules{};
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
