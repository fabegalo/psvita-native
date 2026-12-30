#include <psvn/runtime.hpp>
#include "../src/kernel_objects.hpp"
#include <algorithm>
#include <cmath>
#include <cstring>
#include <cstdlib>
#include <iostream>
#include <fstream>
#include <iterator>
#include <chrono>
#include <thread>
#include <filesystem>
using namespace psvn;
namespace psvn {void initialize_registry_parameter(Machine&,uint32_t,const char*);void load_registry_store(Machine&,const std::string&,const std::string&);}
namespace psvn {void initialize_process_auth(Machine&,uint64_t);void register_module_path(Machine&,uint32_t,const char*,bool);void register_system_module(Machine&,uint32_t,uint32_t,const uint32_t*,uint32_t);}
namespace psvn {void latch_overlays(Machine&);void finish_frame_captures(Machine&);bool compose_panel(Machine&);void expire_timers(Machine&);bool keep_asleep(Machine&);void expire_semaphore_waits(Machine&);void expire_cond_waits(Machine&);void notify_callback(Machine&,KernelObjects::Callback&,uint32_t,uint32_t,uint32_t);void load_system_version(Machine&,const std::string&);void load_open_psid(Machine&,const std::string&);void load_console_id(Machine&,const std::string&);void load_sa0_version(Machine&,const std::string&,const std::string&);void expire_pipe_waits(Machine&);void expire_mutex_waits(Machine&);void expire_event_flag_waits(Machine&);void expire_audio_waits(Machine&);void check_shell_watchdog(Machine&,uint64_t);void app_mount_teardown(Machine&,Cpu&,uint32_t,int);void finish_process_end(Machine&);void run_ready(Machine&,unsigned);void advance_process_transitions(Machine&);void load_application(Machine&,const std::filesystem::path&);}
namespace psvn {void initialize_process_capability(Machine&,const std::array<uint8_t,32>&);}
namespace psvn {void initialize_process_attribute(Machine&,const std::array<uint8_t,32>&);}
namespace psvn {void initialize_process_tls(Machine&,uint32_t,uint32_t,uint32_t);}
static void check(bool value,const char* reason){if(!value){std::cerr<<"check failed: "<<reason<<'\n';throw Fault(reason);}}
// Windows finishes a deletion only when its last handle closes, and not every remove_all waits for that.
static void remove_tree(const std::filesystem::path& path){
    std::error_code error;
    for(int attempt=0;attempt<200;attempt++){
        std::filesystem::remove_all(path,error);
        if(!error)return;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    throw std::filesystem::filesystem_error("test folder",path,error);
}
static void check_client_callbacks(Machine& m,Cpu& child){
    auto& k=*m.kernel_objects;
    auto invoke=[&](uint32_t address,uint32_t lib,uint32_t nid,const char* name,uint32_t arg){
        m.imports.emplace(address,Import{address,lib,nid,name});
        child.r[15]=address;child.r[0]=arg;check(m.service(child),"client callback service");return child.r[0];
    };
    m.write(0x18f4,0x6263,4);
    child.r[1]=0;child.r[2]=0x3001;child.r[3]=53;
    const int id=int(invoke(0x363c,0x859a24b1,0xb19cf7e9,"sceKernelCreateCallback",0x18f4));
    check(k.callbacks.contains(id)&&k.callbacks.at(id).thread==m.current,"callback belongs to the child thread");
    const auto subscribe=[&](){
        return invoke(0x3680,0xe23fad62,0x743a066f,"sceHidKeyboardRegisterEnumHintCallback",uint32_t(id));
    };
    check(!subscribe()&&!subscribe()&&k.callbacks.at(id).notify_count==1,"a single keyboard hint reaches the client");
    child.r[14]=0x3121;
    invoke(0x3684,0x859a24b1,0xe53e41f6,"sceKernelCheckCallback",0);
    check(child.r[15]==0x3001&&child.r[14]==Machine::guest_return_address&&child.r[1]==1&&child.r[3]==53,
          "only the owning thread receives its callback arguments");
    const auto previous=m.running;m.running=true;
    child.r[15]=child.r[14];child.r[0]=0;m.dispatch(child,1);m.running=previous;
    check(child.r[15]==0x3121&&child.r[0]==1&&!k.callbacks.at(id).notify_count,"child returns from its hint");
    check(!invoke(0x3688,0xe23fad62,0x8068d61e,"sceHidKeyboardUnregisterEnumHintCallback",uint32_t(id))&&
          !k.callbacks.at(id).keyboard_enum_hint,"child releases its hint");
    const auto release=[&](int uid){
        return invoke(0x36e4,0x859a24b1,0xd469676b,"sceKernelDeleteCallback",uint32_t(uid));
    };
    const int foreign=m.next_id++;
    k.callbacks.emplace(foreign,KernelObjects::Callback{"other",0x3001,0,1});
    check(release(foreign)==0xc00280a1u&&k.callbacks.contains(foreign),"child cannot delete Shell callback");
    const auto notify=[&](int uid){child.r[1]=7;return invoke(0x3700,0x859a24b1,0xa4683592,"sceKernelNotifyCallback",uint32_t(uid));};
    check(notify(foreign)==0xc00280a1u&&!k.callbacks.at(foreign).notify_count&&!notify(id)&&k.callbacks.at(id).notify_count==1&&
          k.callbacks.at(id).notify_argument==7,"a program notifies its own callbacks only");
    k.callbacks.at(id).notify_count=0;
    // RegMgr accepts the child's own callback and notifies it of a console-wide change.
    const auto watch=[&](uint32_t address,uint32_t nid,const char* name,int uid){return invoke(address,0xc436f916,nid,name,uint32_t(uid));};
    auto& permission=k.processes.at(k.memory_process).capability->at(0);const auto granted=permission;permission=0x40;
    bool refused=false;try{watch(0x36e8,0x82a4464d,"sceRegMgrRegisterCallback",foreign);}catch(const Fault&){refused=true;}
    const uint32_t slot=watch(0x36e8,0x82a4464d,"sceRegMgrRegisterCallback",id);
    std::memcpy(m.ptr(0x19d0,15),"/CONFIG/SYSTEM",15);child.r[1]=0x19d0;
    check(refused&&slot<16&&watch(0x36ec,0xa86f0a71,"sceRegMgrAddRegistryCallback",id)<16&&
          watch(0x36f0,0xce84fe2f,"sceRegMgrStartCallback",id)==slot&&k.registry_callbacks[slot]->started&&
          k.registry_callbacks[slot]->categories==std::vector<std::string>{"/CONFIG/SYSTEM"},"child watches the registry with its own callback only");
    k.registry_callbacks[slot].reset();permission=granted;
    // Cond UIDs are private: the Shell's stays invisible.
    const int own=m.next_id++,other=m.next_id++;
    k.conds[own]={"own",0,0,uint32_t(k.memory_process)};k.conds[other]={"other",0,0,1};
    check(invoke(0x36f4,0x859a24b1,0x6ed2e2dc,"sceKernelSignalCond",uint32_t(other))==0xc00281a1u&&
          !invoke(0x36f4,0x859a24b1,0x6ed2e2dc,"sceKernelSignalCond",uint32_t(own))&&
          invoke(0x36f8,0x859a24b1,0x879e6ebd,"sceKernelDeleteCond",uint32_t(other))==0xc00281a1u&&
          !invoke(0x36f8,0x859a24b1,0x879e6ebd,"sceKernelDeleteCond",uint32_t(own))&&
          !k.conds.contains(own)&&k.conds.contains(other),"child signals and deletes its own conds only");
    k.conds.erase(other);
    const auto base=std::exchange(k.rtc_base_tick,uint64_t(63'072'000)*1'000'000);
    check(!invoke(0x36fc,0x3503487e,0x41a6c861,"_sceRtcGetCurrentClockLocalTime",0x19e0)&&m.read(0x19e0,2)==3,"child reads the console's local clock");
    k.rtc_base_tick=base;
    k.callbacks.erase(foreign);
    check(!subscribe()&&k.callbacks.at(id).notify_count==1&&!release(id)&&!k.callbacks.contains(id)&&
          release(id)==0xc00280a1u,"callback deletion discards pending notifications and invalidates the UID");
    check(!invoke(0x3684,0x859a24b1,0xe53e41f6,"sceKernelCheckCallback",0),"deleted callback is not dispatched");
}
static void check_audio_ports(Machine& m,int pid){
    const auto main=m.kernel_objects->processes.at(pid).main_thread;
    auto call=[&](uint32_t stub,uint32_t nid,const char* name,uint32_t a=0,uint32_t b=0,uint32_t c=0,uint32_t d=0){
        m.imports.emplace(stub,Import{stub,0x438bb957,nid,name});
        auto& cpu=m.threads.at(m.current).cpu;
        cpu.r[15]=stub;cpu.r[0]=a;cpu.r[1]=b;cpu.r[2]=c;cpu.r[3]=d;
        check(m.service(cpu),"audio service");return cpu.r[0];
    };
    auto open=[&](uint32_t type,uint32_t frames,uint32_t rate,uint32_t mode){return call(0x3690,0x5bc341e4,"sceAudioOutOpenPort",type,frames,rate,mode);};
    auto close=[&](uint32_t port){check(!call(0x3694,0x69e2e6b5,"sceAudioOutReleasePort",port),"audio port release");};
    auto effect=[&](uint32_t type){return call(0x3688,0xb41facce,"sceAudioOutSetEffectType",type);};
    auto level=[&](uint32_t mode){return call(0x368c,0x940ce469,"sceAudioOutSetAlcMode",mode);};
    int refused=0;try{effect(1);}catch(const Fault&){refused++;}try{level(1);}catch(const Fault&){refused++;}
    check(!effect(0)&&effect(5)==0x80260200u&&!level(0)&&level(2)==0x80260200u&&refused==2,"only the unprocessed BGM port is modeled");
    auto output=[&](uint32_t port){
        // Send only silence from the mapped page. The ports use different block sizes.
        check(!call(0x3698,0x02db3f5f,"sceAudioOutOutput",port,0x50000),"audio output");
        while(m.threads.at(m.current).state==Thread::waiting)expire_audio_waits(m);
    };
    // SceAudio 3.74 0x81000fb0 rejects arguments before opening a host device.
    check(open(0,1000,48000,1)==0x80260006u&&open(0,0,48000,1)==0x80260006u&&open(0,0x10000,48000,1)==0x80260006u,
          "frames must be a nonzero multiple of 64 below 0x10000");
    check(open(4,1024,48000,1)==0xc026000au&&open(0,1024,44100,1)==0x80260008u&&
          open(1,1024,47000,1)==0x80260008u&&open(0,1024,48000,2)==0x80260007u&&open(2,1024,48000,0x102)==0x80260007u,
          "type, rate and mode are checked");
    auto extended=[&](uint32_t frames,uint32_t mode){return call(0x369c,0x6184b939,"sceAudioOutOpenExtPort",frames,mode);};
    check(extended(1000,1)==0x80260006u&&extended(0,1)==0x80260006u&&extended(1024,2)==0x80260007u,"the extended port checks its frames and mode");
    auto rest=[&](uint32_t port){return call(0x3684,0x9a5370c4,"sceAudioOutGetRestSample",port);};
    check(rest(0x300)==0x8026000au&&rest(9)==0x80260003u&&rest(7)==0xc0260001u,"the remaining samples need an open port of the process");
    for(uint32_t type:{1u,3u}){bool stopped=false;try{open(type,1024,type==1?44184:48000,1);}catch(const Fault&){stopped=true;}
        check(stopped,"AcMgr-dependent rates and port types stop");}
    const auto frames=m.pcm_frames;
    // A build host may have no audio endpoint. Only a device run opens it.
#ifdef _MSC_VER
    char enabled[2]{};size_t required=0;
    const bool device=!getenv_s(&required,enabled,sizeof(enabled),"PSVN_TEST_AUDIO_DEVICE")&&enabled[0]=='1';
#else
    const auto enabled=std::getenv("PSVN_TEST_AUDIO_DEVICE");
    const bool device=enabled&&!std::strcmp(enabled,"1");
#endif
    if(device){
        m.map(0x50000,4096,6);
        check(open(0,1024,48000,1)==7,"the first MAIN port takes the highest slot");
        output(7);
        // A second block blocks its caller, not the session, until the first has played.
        call(0x3698,0x02db3f5f,"sceAudioOutOutput",7,0x50000);
        auto& caller=m.threads.at(m.current);
        check(caller.state==Thread::waiting&&!caller.wake&&m.pcm_frames==frames+1024,"output waits for the previous block");
        const auto blocked=caller.cpu;bool refused_close=false;try{close(7);}catch(const Fault&){refused_close=true;}
        check(refused_close,"a port with a blocked output is not released");caller.cpu=blocked;
        while(caller.state==Thread::waiting)expire_audio_waits(m);
        check(!caller.cpu.r[0]&&m.pcm_frames==frames+1024*2,"the blocked output resumes with success");
        const auto left=rest(7);check(left>0&&left<=1024,"a playing block has samples left");
    }
    m.current=main;
    {
        ProcessMemoryScope scope(m,pid,ProcessMemoryScope::Access::preload);
        bool denied=false;try{close(7);}catch(const Fault&){denied=true;}
        check(denied,"child cannot release Shell's audio port");
        if(device){
            m.map(0x50000,4096,6);
            check(open(0,512,48000,1)==7&&open(1,512,44100,1)==0x100&&open(2,256,16000,0)==0x200&&open(0,512,48000,0)==6&&
                  open(1,512,48000,1)==0x80260005u,"each process has eight MAIN ports and one BGM and VOICE port");
            m.write(0x18f0,8192,4);
            check(!call(0x369c,0x64167f11,"sceAudioOutSetVolume",7,1,0x18f0),"audio volume");
            output(7);output(0x100);output(0x200);
            for(uint32_t port:{7u,0x100u,0x200u,6u})close(port);
            check(open(0,512,48000,1)==7,"a released slot is reused");close(7);
        }
    }
    m.current=1;
    if(device){
        output(7);close(7);
        check(m.pcm_frames==frames+1024*3+512+512+256,"Shell queue persists after child output and release");
    }
}
static void check_simple_event(Machine& m,int pid){
    auto& k=*m.kernel_objects;
    auto& process=k.processes.at(pid);
    auto& child=m.threads.at(process.main_thread).cpu;
    auto& shell=m.threads.at(1).cpu;
    int id=0;
    auto signal=[&](Cpu& cpu,uint32_t bits){
        m.imports.emplace(0x36c4,Import{0x36c4,0x859a24b1,0x324218cd,"sceKernelSetEvent"});
        cpu.r[15]=0x36c4;cpu.r[0]=uint32_t(id);cpu.r[1]=bits;cpu.r[2]=12;cpu.r[3]=34;
        check(m.service(cpu),"simple event post");return cpu.r[0];
    };
    m.current=process.main_thread;
    {
        ProcessMemoryScope scope(m,pid,ProcessMemoryScope::Access::preload);
        m.imports.emplace(0x36bc,Import{0x36bc,0x859a24b1,0xbd0139f2,"sceKernelChangeThreadPriority"});
        const auto priority=m.threads.at(m.current).priority;
        child.r[15]=0x36bc;child.r[0]=0;child.r[1]=0x100000ed;
        check(m.service(child)&&!child.r[0]&&m.threads.at(m.current).priority==141,
              "the application main thread uses normal full-game priority translation");
        child.r[15]=0x36bc;child.r[0]=0;child.r[1]=uint32_t(priority);
        check(m.service(child)&&!child.r[0],"restore main priority");
        m.imports.emplace(0x36c8,Import{0x36c8,0x859a24b1,0x15129174,"sceKernelChangeThreadCpuAffinityMask"});
        auto affinity=[&](uint32_t thread,uint32_t mask){child.r[15]=0x36c8;child.r[0]=thread;child.r[1]=mask;check(m.service(child),"affinity change");return child.r[0];};
        const auto cores=m.threads.at(m.current).cores;const auto word=m.read(child.tls+36,4);
        check(affinity(0,0x20000)==word&&m.threads.at(m.current).cores==2&&m.read(child.tls+36,4)==0x20000&&affinity(uint32_t(m.current),0)==0x20000&&
              m.threads.at(m.current).cores==7,"an affinity change returns the previous mask");
        check(affinity(0,0x80000)==0x80028025u&&affinity(0,1)==0x80028025u&&affinity(1,0x10000)==0xc0028021u,"a game has cores 0-2 and only its own threads");
        m.threads.at(m.current).cores=cores;m.write(child.tls+36,word,4);
        m.imports.emplace(0x36c0,Import{0x36c0,0x859a24b1,0x9c187fad,"_sceKernelCreateSimpleEvent"});
        auto create=[&](uint32_t name,uint32_t attr,uint32_t initial,uint32_t option=0){
            child.r[15]=0x36c0;child.r[0]=name;child.r[1]=attr;child.r[2]=initial;child.r[3]=option;
            check(m.service(child),"simple event create");return child.r[0];
        };
        std::memset(m.ptr(0x1900,32,true),'X',32);m.write(0x1940,8,4);
        check(create(0,0x180,0)==0x80020006u&&create(0x1900,0x180,0)==0xc0024002u,
              "publishing needs a bounded name");
        m.write(0x1906,0,1);
        check(create(0x1900,0x181,1,0x1940)==0x8002000eu&&create(0x1900,0x180,1,0x1940)==0x8002000bu&&
              create(0x1900,0x180,1)==0x8002000du,"simple event validation order");
        id=int(create(0x1900,0x180,0x1000000));
        const auto& event=k.simple_events.at(id);
        check(event.creator==uint32_t(pid)&&event.events==0x1000004&&event.data==(uint32_t(pid)|(uint64_t(m.current)<<32)),
              "initial event reports process and thread");
        check(signal(child,1)==0x8002000du&&!signal(child,0x80000000u)&&event.events==0x81000004u&&
              event.data==(12|(uint64_t(34)<<32)),"event mask accumulates while the 64-bit payload is replaced");
    }
    m.current=1;
    check(signal(shell,0x20000000u)==0xc0028201u&&k.simple_events.at(id).events==0x81000004u,
          "Shell cannot post to the child by raw UID");
}
static void check_child_publication(Machine& m,int pid){
    auto& k=*m.kernel_objects;
    auto& process=k.processes.at(pid);
    auto& child=m.threads.at(process.main_thread).cpu;
    auto& shell=m.threads.at(1).cpu;
    constexpr char name[]="client-share";
    int owner=0;uint32_t base=0;
    m.current=process.main_thread;
    {
        ProcessMemoryScope scope(m,pid,ProcessMemoryScope::Access::preload);
        std::memcpy(m.ptr(0x1900,sizeof name,true),name,sizeof name);
        std::memset(m.ptr(0x1940,64,true),0,64);
        m.write(0x1940,64,4);m.write(0x1944,0x4020,4);m.write(0x1954,0x30,4);
        child.r[15]=0x3294;child.r[0]=0x1900;child.r[1]=0x0c208060;child.r[2]=4096;child.r[3]=0x1940;
        check(m.service(child)&&k.named_blocks.at(name).owner==uint32_t(pid),"child publishes uncached memory");
        owner=int(child.r[0]);base=m.blocks.at(owner).first;
        m.write(base,33,4);
    }
    m.current=1;
    check(!m.blocks.contains(owner),"Shell cannot use the raw owner UID");
    std::memcpy(m.ptr(0x1900,sizeof name,true),name,sizeof name);
    m.imports.emplace(0x36a0,Import{0x36a0,0x37fe725a,0x8eb8dfbb,"sceKernelOpenMemBlock"});
    m.imports.emplace(0x36a4,Import{0x36a4,0x37fe725a,0xb680e3a0,"sceKernelCloseMemBlock"});
    shell.r[15]=0x36a0;shell.r[0]=0x1900;shell.r[1]=0x30;
    check(m.service(shell)&&m.blocks.contains(int(shell.r[0])),"Shell opens the child's memory by name");
    const auto view=m.blocks.at(int(shell.r[0])).first;
    check(m.read(view,4)==33,"child data is available while parked");m.write(view,42,4);
    shell.r[15]=0x36a4;
    check(m.service(shell)&&!shell.r[0]&&k.named_blocks.contains(name),"closing the alias retains its owner");
    m.current=process.main_thread;
    {
        ProcessMemoryScope scope(m,pid,ProcessMemoryScope::Access::preload);
        check(m.read(base,4)==42,"a client sees writes by the consuming Shell");
        m.imports.emplace(0x36a4,Import{0x36a4,0x37fe725a,0xb680e3a0,"sceKernelCloseMemBlock"});
        child.r[15]=0x36a4;child.r[0]=uint32_t(owner);
        check(m.service(child)&&!child.r[0]&&!k.named_blocks.contains(name),"client retires its publication");
    }
    m.current=1;
}
static void check_child_panel(Machine& m,int pid){
    auto& k=*m.kernel_objects;
    auto& process=k.processes.at(pid);
    const auto saved_time=m.microseconds;
    constexpr uint32_t address=0x18e0,descriptor=0x1880,option=0x18a0;
    m.write(address,0xffccbb28,4);
    auto submit=[&](unsigned head,unsigned plane,uint32_t frame){
        m.current=process.main_thread;
        ProcessMemoryScope scope(m,pid,ProcessMemoryScope::Access::preload);
        auto& cpu=m.threads.at(m.current).cpu;
        m.imports.emplace(0x36a0,Import{0x36a0,0x5ed8f994,0x7a8cb78e,"_sceDisplaySetFrameBufInternal"});
        const uint32_t words[]={28,address,2,0,1,2,0x100000};
        for(unsigned i=0;i<7;i++)m.write(descriptor+i*4,words[i],4);
        m.write(option,1,4);m.write(option+4,28,4);
        m.write(address,0xff030201,4);m.write(address+8,0x00abcdef,4);
        cpu.r[15]=0x36a0;cpu.r[0]=head;cpu.r[1]=plane;cpu.r[2]=frame;cpu.r[3]=option;
        check(m.service(cpu)&&!cpu.r[0],"submit internal display plane");
    };
    auto query=[&](unsigned head,unsigned plane,uint32_t timing,uint32_t size,uint32_t expected){
        m.current=process.main_thread;
        ProcessMemoryScope scope(m,pid,ProcessMemoryScope::Access::preload);
        auto& cpu=m.threads.at(m.current).cpu;
        m.imports.emplace(0x37ec,Import{0x37ec,0x5ed8f994,0x86a8e436,"_sceDisplayGetFrameBufInternal"});
        m.write(option,timing,4);m.write(option+4,size,4);
        m.write(descriptor,size,4);m.write(descriptor+4,0xffffffff,4);m.write(descriptor+24,0x1234,4);
        cpu.r[15]=0x37ec;cpu.r[0]=head;cpu.r[1]=plane;cpu.r[2]=descriptor;cpu.r[3]=option;
        check(m.service(cpu)&&cpu.r[0]==expected,"display descriptor status");
        if(size==24)check(m.read(descriptor+24,4)==0x1234,"short descriptor preserves its tail");
        return m.read(descriptor+4,4);
    };
    check(!query(0,0,0,28,0)&&query(0,0,2,24,0xc0290006)==0xffffffff&&
          query(0,0,1,32,0x8002710b)==0xffffffff,"fresh descriptor and rejected timing or copy size");
    submit(0,1,descriptor);
    check(!k.pending_overlay[0]&&query(0,1,1,28,0)==address,"the child's frame for the Shell's plane stays in its own record");
    k.processes.at(pid).display_frames[0][1]={};k.processes.at(pid).display_shown[0][1]=k.processes.at(pid).submitted_framebuffer[0][1]=false;
    submit(0,0,descriptor);
    check(query(0,0,1,28,0)==address&&query(0,0,0,24,0)==address&&!query(1,0,0,28,0)&&!query(0,1,1,28,0),
          "last submission is process and plane local before vblank");
    submit(1,0,descriptor);
    m.current=1;
    check(k.pending_base[0]&&k.pending_base[1]&&!m.framebuffer&&process.submitted_framebuffer[0][0]&&
          !process.submitted_framebuffer[0][1],"the two base planes are pending independently");
    m.microseconds=k.pending_base[0]->latch-1;latch_overlays(m);
    check(!m.framebuffer,"no premature base flip");
    m.microseconds++;latch_overlays(m);
    check(compose_panel(m)&&!compose_panel(m),"an unchanged panel is not composed again");
    check(m.scanout==std::vector<uint8_t>{1,2,3,239,205,171}&&k.memory_process==1&&m.read(address,4)==0xffccbb28,
          "panel reads the child mapping at the correct pitch without switching the Shell");
    // While the Shell hands the panel over, its opaque overlay covers the child's base plane.
    const auto overlay_owner=std::exchange(k.display_owner[0][1],1);
    m.write(0x18c0,0xff060504,4);m.write(0x18c4,0xff090807,4);
    k.pending_overlay[0]=KernelObjects::Overlay{1,0x18c0,1,1,2,m.microseconds};
    latch_overlays(m);compose_panel(m);
    check(m.framebuffer==0x18c0&&m.scanout==std::vector<uint8_t>{4,5,6,7,8,9},"an opaque overlay covers the base plane");
    m.write(0x18c4,0,4);
    check(compose_panel(m)&&m.scanout==std::vector<uint8_t>{4,5,6,239,205,171},"a cleared overlay pixel shows the base plane");
    m.write(0x18c4,0x99090807,4);
    check(compose_panel(m)&&m.scanout==std::vector<uint8_t>{4,5,6,103,90,77},"a translucent overlay adds its premultiplied color to the attenuated base");
    k.pending_overlay[0]=KernelObjects::Overlay{1,0,0,0,0,m.microseconds};
    latch_overlays(m);compose_panel(m);k.display_owner[0][1]=overlay_owner;
    check(m.framebuffer==address&&m.scanout==std::vector<uint8_t>{1,2,3,239,205,171},"disabling the overlay shows the base again");
    submit(0,0,0);submit(1,0,0);
    check(query(0,0,0,28,0)==address,"disabling scanout retains the last descriptor");
    m.current=1;
    check(m.framebuffer==address,"the active base survives until vblank");
    m.microseconds+=16667;latch_overlays(m);
    check(!m.framebuffer&&!k.active_base[0]&&!k.active_base[1],"both child planes released");
    m.microseconds=saved_time;
}

static void check_gxm_switch(Machine& m,int pid){
    auto& k=*m.kernel_objects;
    auto& process=k.processes.at(pid);
    auto& root=m.threads.at(1).cpu;
    auto& child=m.threads.at(process.main_thread).cpu;
    auto client=[&](Cpu& cpu,uint32_t address,uint32_t nid,const char* name,uint32_t a,uint32_t b=0,uint32_t c=0){
        const auto library=nid==0xa04f5fac?0xc98aeb79u:0xf76b66bdu;
        m.imports.emplace(address,Import{address,library,nid,name});
        cpu.r[15]=address;cpu.r[0]=a;cpu.r[1]=b;cpu.r[2]=c;
        check(m.service(cpu),"GXM service");return cpu.r[0];
    };
    auto init=[&](Cpu& cpu,uint32_t callback){
        m.write(0x1800,2,4);m.write(0x1804,1,4);m.write(0x1808,callback,4);
        m.write(0x180c,4,4);m.write(0x1810,0x40000,4);
        return client(cpu,0x35a0,0xa04f5fac,"sceGxmVshInitialize",0x1800);
    };
    auto fence=[&](Cpu& cpu){
        check(!client(cpu,0x35a4,0x6a6013e1,"sceGxmSyncObjectCreate",0x1820),"create process fence");
        return m.read(0x1820,4);
    };
    check(!init(root,0),"Shell GXM initialization");
    const auto shell_fence=fence(root);
    m.write(0x1840,0x87654321,4);
    m.gxm.blocked.push_back({{},"offline"});
    m.gxm.shaders.push_back({});
    m.gxm.draws=5;
    auto sampling=[&](Cpu& cpu,uint32_t mode){
        m.imports.emplace(0x3628,Import{0x3628,0xd197e3c7,0xa497b150,"sceCtrlSetSamplingMode"});
        cpu.r[15]=0x3628;cpu.r[0]=mode;check(m.service(cpu),"controller mode");return cpu.r[0];
    };
    check(!sampling(root,2),"Shell controller mode");
    int display=0;uint32_t child_fence=0;
    m.current=process.main_thread;
    {
        ProcessMemoryScope scope(m,pid,ProcessMemoryScope::Access::preload);
        check(!sampling(child,1)&&sampling(child,4)==0x80340001u&&sampling(child,1)==1,
              "the new child receives a private controller mode and rejects invalid modes");
        {
            m.imports.emplace(0x3a40,Import{0x3a40,0xd197e3c7,0xb1dc4378,"sceCtrlSetSamplingModeExt"});m.imports.emplace(0x3a44,Import{0x3a44,0xd197e3c7,0xbd27f830,"sceCtrlGetSamplingModeExt"});
            auto extended=[&](uint32_t stub,uint32_t argument){child.r[15]=stub;child.r[0]=argument;check(m.service(child),"extended controller mode");return child.r[0];};
            check(!extended(0x3a40,2)&&extended(0x3a40,4)==0x80340001u&&extended(0x3a44,0)==0x80340001u&&!extended(0x3a44,0x18f0)&&m.read(0x18f0,4)==2&&
                  extended(0x3a40,1)==2&&sampling(child,1)==1&&!k.processes.at(1).extended_sampling_mode,"the extended controller mode is separate and private");
        }
        m.imports.emplace(0x362c,Import{0x362c,0x3e4f4a81,0x1b9c5d14,"sceTouchSetSamplingState"});
        child.r[15]=0x362c;child.r[0]=0;child.r[1]=1;
        check(m.service(child)&&!child.r[0]&&process.touch_sampling_mask==1&&!k.processes.at(1).touch_sampling_mask,
              "the foreground app enables its own touch reader");
        m.imports.emplace(0x3630,Import{0x3630,0x8af17416,0x37e94672,"_sceAppMgrGetRecommendedScreenOrientation"});
        auto orientation=[&](){
            child.r[15]=0x3630;child.r[0]=0x18f0;check(m.service(child),"child orientation");return child.r[0];
        };
        auto& permission=process.capability->at(0);const auto previous=permission;
        permission=0x40;
        check(!orientation()&&m.read(0x18f0,4)==k.recommended_orientation,"child reads panel orientation");
        permission=0;
        check(orientation()==0x8080201fu&&!m.read(0x18f0,4),"child cannot inherit Shell orientation rights");
        m.imports.emplace(0x3638,Import{0x3638,0x8af17416,0x10e23253,"_sceAppMgrSetShellScreenOrientation"});
        auto request=[&](){
            child.r[15]=0x3638;child.r[0]=4;check(m.service(child),"child orientation request");return child.r[0];
        };
        const auto saved_orientation=k.applications[0]->shell_orientation;
        check(request()==0x8080201fu,"client request requires system authority");
        permission=0x40;
        check(k.applications[k.path_launch->slot]->parameters==std::deque<std::string>{""},"a launch queues its string, empty when there is none");
        check(!request()&&!request()&&k.applications[k.path_launch->slot]->shell_orientation==4&&
              k.applications[0]->shell_orientation==saved_orientation&&
              std::count_if(k.shell_events.begin(),k.shell_events.end(),[](const auto& e){return e[0]==0x11;})==1,
              "orientation requests update the caller and coalesce the Shell notification");
        m.imports.emplace(0x36d0,Import{0x36d0,0x8af17416,0x3eeec172,"_sceAppMgrReceiveEventNum"});
        m.imports.emplace(0x36d4,Import{0x36d4,0x8af17416,0xa90546f4,"_sceAppMgrReceiveEvent"});
        auto receive=[&](uint32_t address){
            child.r[15]=address;child.r[0]=0x1950;
            check(m.service(child),"client event read");return child.r[0];
        };
        const auto shell_queue=k.shell_events;
        check(!receive(0x36d0)&&m.read(0x1950,4)==1&&!receive(0x36d4)&&
              m.read(0x1950,4)==0x20000004&&m.read(0x1954,4)==0xffffffff&&
              !receive(0x36d0)&&!m.read(0x1950,4)&&receive(0x36d4)==0x80802020u&&
              k.shell_events==shell_queue,"client consumes its launch notification exactly once, independently of Shell");
        m.imports.emplace(0x36d8,Import{0x36d8,0xc436f916,0x16ddf3dc,"sceRegMgrGetKeyInt"});
        m.imports.emplace(0x36dc,Import{0x36dc,0xc436f916,0xd72ea399,"sceRegMgrSetKeyInt"});
        std::memcpy(m.ptr(0x1960,15),"/CONFIG/SYSTEM",15);
        std::memcpy(m.ptr(0x1970,11),"initialize",11);
        k.registry["/CONFIG/SYSTEM/initialize"]=7;
        k.registry_attributes["/CONFIG/SYSTEM/initialize"]={32,1};
        auto registry=[&](uint32_t address){
            child.r[15]=address;child.r[0]=0x1960;child.r[1]=0x1970;child.r[2]=0x1980;
            check(m.service(child),"client registry call");return child.r[0];
        };
        m.write(0x1980,42,4);permission=0;
        check(registry(0x36d8)==0x80010058u&&m.read(0x1980,4)==42,"client does not inherit Shell registry rights");
        permission=0x40;
        check(!registry(0x36d8)&&m.read(0x1980,4)==7,"system client reads console setting into its own image");
        // Class 0x1000 keys live in RegMgr memory only, so this write needs no store file.
        k.registry_attributes["/CONFIG/SYSTEM/initialize"]={0x1000,1};
        permission=0;check(registry(0x36dc)==0x80010058u&&k.registry.at("/CONFIG/SYSTEM/initialize")==7,"client does not inherit Shell registry writes");
        permission=0x40;check(!registry(0x36dc)&&k.registry.at("/CONFIG/SYSTEM/initialize")==0x1980,"system client writes the common console store");
        m.imports.emplace(0x36e0,Import{0x36e0,0x8af17416,0xf42e27ad,"_sceAppMgrSendNotificationRequest"});
        k.registry["/CONFIG/SHELL/trc_check_notify"]=1;
        m.write(0x1990,0,4);m.write(0x19cc,0x31415926,4);
        child.r[15]=0x36e0;child.r[0]=0x1990;child.r[1]=1;
        check(m.service(child)&&!child.r[0]&&k.notification_requests.size()==1&&
              k.notification_requests.front().back()==0x31415926,"child submits its own notification payload to Shell");
        permission=previous;
        m.imports.emplace(0x3634,Import{0x3634,0xd197e3c7,0x15f81e8c,"sceCtrlPeekBufferPositive2"});
        child.r[15]=0x3634;child.r[0]=0;child.r[1]=0x18c0;child.r[2]=1;
        k.foreground[3]=1;m.input_replay={{0,0x4000}};
        check(m.service(child)&&child.r[0]==1&&m.read(0x18c8,4)==0x10000,"a background child only learns that its keys were intercepted");
        k.foreground[3]=pid;child.r[15]=0x3634;child.r[0]=0;
        check(m.service(child)&&child.r[0]==1&&m.read(0x18c8,4)==0x4000&&m.read(0x18cc,4)==0x80808080,"foreground child reads the handheld");
        {
            // A button intercept by the process with the input starts once no button is held; from then on only the
            // extended reads see its keys.
            m.imports.emplace(0x37a0,Import{0x37a0,0xd197e3c7,0x433d71f4,"sceCtrlSetButtonIntercept"});
            m.imports.emplace(0x37a4,Import{0x37a4,0xd197e3c7,0x6fafad05,"sceCtrlGetButtonIntercept"});
            m.imports.emplace(0x37a8,Import{0x37a8,0xd197e3c7,0x860bf292,"sceCtrlPeekBufferPositiveExt2"});
            auto intercept=[&](uint32_t pc,uint32_t value){child.r[15]=pc;child.r[0]=value;m.service(child);return child.r[0];};
            auto keys=[&](uint32_t pc,uint32_t held){
                m.input_replay={{0,held}};child.r[15]=pc;child.r[0]=0;child.r[1]=0x18c0;child.r[2]=1;
                check(m.service(child)&&child.r[0]==1,"controller read");return m.read(0x18c8,4);};
            const auto& client_process=k.processes.at(pid);
            check(intercept(0x37a0,2)==0x80340001u&&!intercept(0x37a0,1)&&!client_process.button_intercept&&
                  keys(0x3634,0x4000)==0x14000u&&keys(0x3634,0)==0x10000u&&client_process.button_intercept&&
                  keys(0x3634,0x4000)==0x10000u&&keys(0x37a8,0x4000)==0x4000u,"an intercept waits for released buttons, then hides the keys");
            check(!intercept(0x37a4,0x18c0)&&m.read(0x18c0,4)==1&&!intercept(0x37a0,0)&&!keys(0x37a8,0)&&
                  keys(0x3634,0x4000)==0x4000u,"the intercept is reported and withdrawn");
        }
        m.input_replay.clear();
        check_client_callbacks(m,child);
        check(!m.gxm.initialized&&m.gxm.blocked.size()==1&&m.gxm.shaders.size()==1&&m.gxm.draws==5,
              "GXP catalog and device counters survive an image change");
        bool denied=false;try{m.allocate_cdram(128*1024*1024);}catch(const Fault&){denied=true;}
        check(denied,"the Shell allocation counts against physical CDRAM");
        check(!init(child,0x3001)&&init(child,0x3001)==0x805b0001,"duplicate state is image-local");
        const auto sp=child.r[13];child.r[13]=0x1860;child.r[3]=8;
        m.write(0x1860,4,4);m.write(0x1864,1,4);
        check(!client(child,0x35d0,0x4811aecb,"sceGxmTextureInitLinear",0x1840,0x1900,0x5000)&&
              !client(child,0x35d4,0x416764e3,"sceGxmTextureSetMinFilter",0x1840,1)&&
              client(child,0x35d8,0x126a3eb3,"sceGxmTextureGetWidth",0x1840)==8&&
              client(child,0x35dc,0x5420a086,"sceGxmTextureGetHeight",0x1840)==4,
              "the active client initializes a texture from its own stack");
        child.r[13]=sp;
        m.imports.emplace(0x35e0,Import{0x35e0,0x37fe725a,0xa91e15ee,"sceKernelFreeMemBlock"});
        for(const auto type:{0x0c208060u,0x09408060u}){
            const auto before=m.blocks.size();
            child.r[15]=0x3294;child.r[0]=0;child.r[1]=type;child.r[2]=0x100000;child.r[3]=0;
            check(m.service(child)&&m.blocks.size()==before+1,"private client surface allocation");
            const auto block=child.r[0],base=m.blocks.at(int(block)).first;
            check(!(base&0x3ffff)&&(base>=0xa0000000)==(type==0x09408060u)&&
                  !client(child,0x35e4,0xc61e34fc,"sceGxmMapMemory",base,0x100000,3)&&m.gxm.mapped(base,0x100000,3),
                  "the active client maps its own surface");
            child.r[15]=0x35e0;child.r[0]=block;
            bool pinned=false;try{m.service(child);}catch(const Fault&){pinned=true;}
            check(pinned&&m.blocks.contains(int(block)),"the GPU pin prevents premature release");
            check(!client(child,0x35e8,0x828c68e8,"sceGxmUnmapMemory",base),"client unmaps its own surface");
            child.r[15]=0x35e0;child.r[0]=block;
            check(m.service(child)&&!child.r[0]&&m.blocks.size()==before,"unmapped client surface is released");
        }
        m.map(0x30000,0x16000,6);
        check(!client(child,0x3600,0xc61e34fc,"sceGxmMapMemory",0x30000,0x11000,1)&&
              !client(child,0x3604,0x008402c6,"sceGxmMapFragmentUsseMemory",0x41000,4096,0x43028),
              "map context queues in the child");
        const uint32_t params[]={0x44000,2048,0x30000,4096,0x31000,32768,0x39000,32768,0x41000,4096};
        for(unsigned i=0;i<std::size(params);i++)m.write(0x43000+i*4,params[i],4);
        check(!client(child,0x3608,0xe84ce5b4,"sceGxmCreateContext",0x43000,0x43030)&&
              m.read(0x43030,4)==0x44000&&m.gxm.contexts.contains(0x44000),"client owns immediate context");

        m.write(0x43208,0x80,4);m.write(0x43224,1,4);m.write(0x43228,0x18,4);
        m.write(0x43244,0x010b0000,4);m.write(0x4324c,12,4);
        check(!client(child,0x3614,0x633caa54,"sceGxmProgramFindParameterBySemantic",0x43200,11,0)&&
              client(child,0x3614,0x633caa54,"sceGxmProgramFindParameterBySemantic",0x43200,11,1)==0x43240&&
              client(child,0x3618,0x5c79d59a,"sceGxmProgramParameterGetResourceIndex",0x43240)==12,
              "GXP metadata lookup checks the semantic index in the selected image");

        child.r[13]=0x43300;child.r[3]=0;
        m.map(0x46000,0x4000,6);
        check(!client(child,0x3600,0xc61e34fc,"sceGxmMapMemory",0x46000,0x4000,3),"map a private color surface");
        const uint32_t color[]={0,64,64,64,0x46000};
        for(unsigned i=0;i<std::size(color);i++)m.write(child.r[13]+i*4,color[i],4);
        check(!client(child,0x361c,0xed0f6e25,"sceGxmColorSurfaceInit",0x43340)&&
              m.read(0x43348,4)==0x46000&&m.read(0x43358,4)==(63|(63<<12)),
              "child surface uses its own stride and color data");
        child.r[13]=sp;
        m.write(0x43404,64|(64<<16),4);m.write(0x43408,1,4);m.write(0x43410,0xffffffff,4);
        check(!client(child,0x3620,0x207af96b,"sceGxmCreateRenderTarget",0x43400,0x43414)&&
              m.gxm.render_targets.contains(m.read(0x43414,4)),"render target is registered in the client");

        // A scene in the client must use its own mappings, bindings and uniform rings.
        constexpr uint32_t ctx=0x44000;
        child.r[13]=0x43300;child.r[3]=0;
        m.write(0x43300,0,4);m.write(0x43304,0,4);m.write(0x43308,0x43340,4);m.write(0x4330c,0,4);
        check(client(child,0x3640,0xfe300e2f,"sceGxmEndScene",ctx)==0x805b0006u&&
              !client(child,0x3644,0x8734ff4e,"sceGxmBeginScene",ctx,0x13,m.read(0x43414,4))&&m.read(ctx+0x4a8,4)==3&&
              client(child,0x3644,0x8734ff4e,"sceGxmBeginScene",ctx,0,m.read(0x43414,4))==0x805b0007u&&m.gxm.scenes==1,
              "child scene begin keeps the four scene flags and checks nesting");
        child.r[3]=0x43540;
        check(client(child,0x3648,0xbc059afc,"sceGxmDraw",ctx)==0x805b0008u&&client(child,0x3648,0x14c4e7d3,"sceGxmDrawInstanced",ctx)==0x805b0008u&&
              !client(child,0x364c,0x895df2e9,"sceGxmSetVertexStream",ctx,1,0x43500)&&m.read(ctx+644,4)==0x43500&&
              !client(child,0x3650,0x29c34df5,"sceGxmSetFragmentTexture",ctx,0,0x43360)&&m.read(ctx+168,4)==0x46000,
              "child draw requires programs and binds its own stream and color texture");
        check(!client(child,0x366c,0xea0fc310,"sceGxmSetFragmentUniformBuffer",ctx,13,0x43500)&&m.read(ctx+0x4c+4*13,4)==0x43500&&
              client(child,0x366c,0xea0fc310,"sceGxmSetFragmentUniformBuffer",ctx,14,0x43500)==0x805b0003u&&
              client(child,0x366c,0xea0fc310,"sceGxmSetFragmentUniformBuffer",ctx,0,0)==0x805b0004u,"fragment uniform buffers have 14 slots");
        // SceGxm 3.74 0x81004330: separate vertex slots at +0x2c0; P8 is excluded by the format table.
        m.write(0x435c0,0x80000000u,4);m.write(0x435c4,0x15000000u,4);m.write(0x435c8,0x47000,4);m.write(0x435cc,0,4);
        check(client(child,0x3668,0x9eb4380f,"sceGxmSetVertexTexture",ctx,0,0)==0x805b0004u&&
              client(child,0x3668,0x9eb4380f,"sceGxmSetVertexTexture",ctx,16,0x43360)==0x805b0003u&&
              client(child,0x3668,0x9eb4380f,"sceGxmSetVertexTexture",ctx,2,0x435c0)==0x805b0009u&&
              !m.read(ctx+0x2c0+32+8,4)&&
              !client(child,0x3668,0x9eb4380f,"sceGxmSetVertexTexture",ctx,2,0x43360)&&
              m.read(ctx+0x2c0+32+8,4)==0x46000&&m.read(ctx+168,4)==0x46000&&
              m.read(ctx+0x2c0+32,4)==(m.read(0x43360,4)&~0x60000000u),
              "child vertex texture uses its own slot and rejects paletted formats");
        m.write(0x43580,0x43200,4);m.write(0x43264,8,4);
        check(!client(child,0x3654,0x31ff8abd,"sceGxmSetVertexProgram",ctx,0x43580)&&
              !client(child,0x3658,0x97118913,"sceGxmReserveVertexDefaultUniformBuffer",ctx,0x43588)&&
              m.read(0x43588,4)==0x31000&&m.read(ctx+636,4)==0x31000&&
              !client(child,0x365c,0xad2f48d9,"sceGxmSetFragmentProgram",ctx,0x43580)&&
              !client(child,0x3660,0x7b1fabb6,"sceGxmReserveFragmentDefaultUniformBuffer",ctx,0x4358c)&&
              m.read(0x4358c,4)==0x39000&&m.read(ctx+156,4)==0x39000,
              "client reservations use separate vertex and fragment rings");
        check(!client(child,0x3640,0xfe300e2f,"sceGxmEndScene",ctx)&&!client(child,0x3664,0x0733d8ae,"sceGxmFinish",ctx)&&
              !m.gxm.contexts.at(ctx).target,"client closes its own scene");
        child.r[13]=sp;child.r[3]=0;

        // Force a switch while the shader patcher's allocator is running.
        for(auto offset:{4,8,12,16,28,32,48,52})m.write(0x43100+offset,0x3001,4);
        child.r[14]=0x3121;
        client(child,0x360c,0x05032658,"sceGxmShaderPatcherCreate",0x43100,0x43148);
        check(child.r[14]==Machine::guest_return_address&&child.r[15]==0x3001&&child.r[1]==0xb8,
              "patcher requests its object from the child allocator");
    }
    m.current=1;
    check(sampling(root,0)==2,"Shell retained its own controller mode");
    check(m.gxm.contexts.empty()&&m.gxm.render_targets.empty(),"Shell cannot see the client context or target");
    const auto saved=root.r;const auto prev=m.running;m.running=true;
    root.r[15]=Machine::guest_return_address;
    bool rejected=false;try{m.dispatch(root,1);}catch(const Fault&){rejected=true;}
    check(rejected,"another thread cannot resume the client allocator");
    root.r=saved;
    m.current=process.main_thread;
    {
        ProcessMemoryScope scope(m,pid,ProcessMemoryScope::Access::preload);
        check(m.sampling_mode==1,"the child retains its mode across a callback");
        child.r[0]=0x45000;child.r[15]=Machine::guest_return_address;m.dispatch(child,1);m.running=prev;
        check(child.r[15]==0x3121&&!child.r[0]&&m.read(0x43148,4)==0x45000&&m.read(0x45004,4)==0x3001,
              "client patcher resumes on its original thread and mapping");
        check(!client(child,0x3624,0x0b94c50a,"sceGxmDestroyRenderTarget",m.read(0x43414,4))&&
              m.gxm.render_targets.empty(),"client releases its render target");
        check(!client(child,0x3610,0xeddc5fb2,"sceGxmDestroyContext",0x44000)&&m.gxm.contexts.empty(),
              "client releases its immediate context");
        child_fence=fence(child);display=m.gxm.display_thread;
        check(k.thread_process.at(display)==pid&&shell_fence!=child_fence&&
              !k.can_use_sync(m.current,shell_fence)&&!m.gxm.sync_objects.contains(shell_fence),
              "display worker and private fences belong to the active image");
        m.write(0x1824,0x12345678,4);
        check(!client(child,0x35a8,0xec5c26b5,"sceGxmDisplayQueueAddEntry",child_fence,child_fence,0x1824),
              "the child queues a display callback");
    }
    m.current=1;
    check(m.read(0x1840,4)==0x87654321,"the child texture does not overwrite the same VA in Shell");
    check(!m.gxm.display_thread&&m.gxm.display_queue.empty()&&m.gxm.sync_objects.contains(shell_fence)&&
          !k.can_use_sync(1,child_fence),"Shell has its own client and queue");
    m.current=display;
    {
        ProcessMemoryScope scope(m,pid,ProcessMemoryScope::Access::preload);
        // The synthetic launch stopped its scheduler on reaching main.
        const auto previous=m.running;m.running=true;
        auto& cpu=m.threads.at(display).cpu;m.dispatch(cpu,1);
        check(cpu.r[15]==0x3001&&cpu.r[14]==Machine::host_thread_address&&m.read(cpu.r[0],4)==0x12345678,
              "the display worker reads the callback slot in the creating image");
        cpu.r[15]=cpu.r[14];m.dispatch(cpu,1);m.running=previous;
        check(m.threads.at(display).state==Thread::waiting&&m.gxm.display_queue.empty(),"display callback retires");
    }
    m.current=1;
    check(m.gxm.displayed==1&&!m.gxm.display_busy,"shared display counter, separate queues");
}
// The slots and files of a game's own save data. `invoke` calls one import; savedata0: is mounted with four free slots.
static void check_save_data(Machine& m,Cpu& cpu,const auto& invoke){
    auto& objects=*m.kernel_objects;auto& card=*objects.ux0;
    const std::vector<std::string> root{"user","03","savedata","OWNG00001"};
    const auto saved=[&](std::initializer_list<const char*> names){auto path=root;path.insert(path.end(),names.begin(),names.end());return card.find(path);};
    const auto stops=[](const auto& action){try{action();}catch(const Fault&){return true;}return false;};
    const auto text=[&](uint32_t at,const std::string& value){std::memcpy(m.ptr(at,uint32_t(value.size()+1),true),value.c_str(),value.size()+1);};
    constexpr uint32_t param=0x5000,size=0x5780;
    const auto slot=[&](const char* operation,uint32_t bytes,uint32_t index,uint32_t copied=0,const char* mount="savedata0:"){
        m.write(param,bytes,4);m.write(param+4,index,4);text(param+bytes-0x10,mount);
        m.write(size,copied?copied:bytes,4);m.write(size+4,0,4);
        return invoke(cpu,0x8af17416,0,operation,{param,size,0,0});
    };
    const auto describe=[&](const char* title,uint32_t status=0){std::memset(m.ptr(param,0x418,true),0,0x418);m.write(param+8,status,4);text(param+0xc,title);};
    const auto status=[&](uint32_t index){std::memset(m.ptr(param,0x1c,true),0,0x1c);return slot("_sceAppMgrSaveDataSlotGetStatus",0x1c,index)?~0u:m.read(param+8,4);};
    {
        const auto content=[&](const char* operation,uint32_t bytes,const char* drive){
            std::memset(m.ptr(param,40,true),0,40);m.write(param,bytes,4);text(param+4,"DLC0000000000001");text(param+24,drive);
            m.write(size,bytes,4);m.write(size+4,0,4);return invoke(cpu,0x8af17416,0,operation,{param,size,0,0});
        };
        check(content("_sceAppMgrDrmOpen",41,"addcont0:")==0x8002710bu&&content("_sceAppMgrDrmOpen",36,"addcont0:")==0x80800001u&&
              content("_sceAppMgrDrmOpen",40,"addcont2:")==0x80800001u,"the add-on parameter and drive are checked");
        check(content("_sceAppMgrDrmOpen",40,"addcont0:")==0x80800002u&&content("_sceAppMgrDrmClose",40,"addcont0:")==0x80010002u,"a title without add-on content has no drive for it");
    }
    describe("one",5);
    check(slot("_sceAppMgrSaveDataSlotCreate",0x414,0)==0x80800001u&&slot("_sceAppMgrSaveDataSlotCreate",0x418,0,0,"savedata2:")==0x80800001u,"slot parameter size and mount are checked");
    describe("one",5);check(slot("_sceAppMgrSaveDataSlotCreate",0x418,0,0x419)==0x8002710bu&&slot("_sceAppMgrSaveDataSlotCreate",0x418,4)==0x80801084u,"a slot number stays below the count");
    check(slot("_sceAppMgrSaveDataSlotSetParam",0x418,0)==0x8080108bu,"a free slot has no parameter");
    check(!slot("_sceAppMgrSaveDataSlotCreate",0x418,0)&&slot("_sceAppMgrSaveDataSlotCreate",0x418,0)==0x8080108au&&status(0)==5,"a slot is created once with its status");
    std::memset(m.ptr(param,0x418,true),0,0x418);
    check(!slot("_sceAppMgrSaveDataSlotGetParam",0x418,0)&&m.string(param+0xc)=="one"&&m.read(param+8,4)==5,"a slot parameter reads back");
    describe("one");text(param+8+0x2c4,"savedata0:../icon.png");check(slot("_sceAppMgrSaveDataSlotSetParam",0x418,0)==0x80800001u,"an icon path does not leave the save data");
    describe("one");m.write(param+8+0x31c,1,1);check(slot("_sceAppMgrSaveDataSlotSetParam",0x418,0)==0x80800001u,"the reserved area is clear");
    describe("two",7);check(!slot("_sceAppMgrSaveDataSlotSetParam",0x418,0)&&status(0)==7,"a slot parameter is replaced");
    m.write(param+8,9,4);check(!slot("_sceAppMgrSaveDataSlotSetStatus",0x1c,0)&&status(0)==9,"a slot status is replaced alone");
    check(!slot("_sceAppMgrSaveDataSlotDelete",0x18,0)&&slot("_sceAppMgrSaveDataSlotDelete",0x18,0)==0x8080108bu&&status(0)==~0u,"a slot is deleted once");
    // SAVEDATA_MAX_SIZE of 4 MiB is the quota.
    std::vector<uint8_t> sfo(64+4);const auto put=[&](std::size_t at,uint32_t value){std::memcpy(sfo.data()+at,&value,4);};
    put(0,0x46535000);put(4,0x101);put(8,36);put(12,60);put(16,1);put(20,0x04040000);put(24,4);put(28,4);put(32,0);std::memcpy(sfo.data()+36,"SAVEDATA_MAX_SIZE",18);put(60,4096);
    auto& info=*objects.processes.at(1).application_info;const auto original=info.sfo;info.sfo.assign(sfo.begin(),sfo.end());
    struct Item {const char* name;uint32_t bytes,offset,mode;};
    const auto save=[&](std::initializer_list<Item> items,uint32_t index,uint32_t slot_param){
        constexpr uint32_t call=0x5500,rows=0x5580,names=0x5700,data=0x5790;
        std::memset(m.ptr(call,0x4c,true),0,0x4c);std::memset(m.ptr(rows,0x100,true),0,0x100);text(data,"0123456789abcdef");
        uint32_t at=rows,name=names;
        for(const auto& item:items){text(name,item.name);m.write(at,name,4);m.write(at+4,data,4);m.write(at+8,item.bytes,4);m.write(at+0x10,item.offset,4);m.write(at+0x18,item.mode,4);at+=0x40;name+=0x20;}
        m.write(call,0x4c,4);m.write(call+4,index,4);m.write(call+8,slot_param,4);m.write(call+0x2c,rows,4);m.write(call+0x30,uint32_t(items.size()),4);
        text(call+0x34,"savedata0:");m.write(call+0x48,0x99,4);m.write(size,0x4c,4);m.write(size+4,0,4);
        const auto result=invoke(cpu,0x8af17416,0,"_sceAppMgrSaveDataDataSave",{call,size,0,0});
        check(!m.read(call+0x48,4),"a save that fits misses no space");return result;
    };
    const auto content=[&](const WritableMount::Entry* file){std::string bytes(file?std::size_t(file->size):0,'\0');if(file)card.read(*file,0,bytes.data(),bytes.size());return bytes;};
    check(save({{"a.bin",8,0,3}},~0u,0)==0x80800001u&&save({{"../a.bin",8,0,0}},~0u,0)==0x80800001u&&save({{"sce_sys/a.bin",8,0,0}},~0u,0)==0x80800001u&&!saved({"a.bin"}),"save data items are checked");
    check(save({{"a.bin",8,0,0}},1,0)==0x8080108eu&&!saved({"a.bin"}),"a save into a new slot needs its parameter");
    describe("three",3);
    check(!save({{"a.bin",8,0,0},{"dir/b.bin",4,2,0},{"empty",0,0,2}},1,param+8)&&content(saved({"a.bin"}))=="01234567"&&content(saved({"dir","b.bin"}))==std::string("\0\0""0123",6)&&
          saved({"empty"})&&saved({"empty"})->directory&&!status(1),"a save writes its files and directories and leaves a good slot");
    check(!save({{"a.bin",2,4,0}},1,0)&&content(saved({"a.bin"}))=="01230167"&&!save({{"a.bin",3,0,1}},~0u,0)&&content(saved({"a.bin"}))=="012","mode 1 ends a file after its data");
    describe("four",6);check(!save({{"a.bin",1,0,0}},1,param+8)&&status(1)==6,"a save into a used slot replaces its parameter");
    check(stops([&]{sfo.resize(68);const uint32_t small=64;std::memcpy(info.sfo.data()+60,&small,4);save({{"c.bin",8,0,0}},~0u,0);})&&!saved({"c.bin"}),"a save near its quota stops");
    info.sfo=original;
    // The license terms of the game: a flags word and the SKU, both zero without a license.
    const auto term=[&](uint32_t selector){m.write(param,0xdead,4);return invoke(cpu,0x8af17416,0xdc7f8de5,"_sceAppMgrAppParamGetInt",{0,selector,param,0})?~0u:m.read(param,4);};
    check(!term(1)&&!term(2),"an application without a license has no terms");
    std::vector<std::string> folder;for(const char* part:{"license","app","OWNG00001"}){folder.push_back(part);card.make_directory(folder,6,1);}
    std::string rif(0x200,'\0');rif[5]=1;rif[6]=char(0x25);rif[0x9f]=1;rif[0xff]=3;folder.push_back("own.rif");
    card.write(card.create_file(folder,6,1),0,rif.data(),rif.size(),nullptr);
    check(term(1)==0x30003u&&term(2)==3,"the license flags and SKU come from the license file");
    objects.registry["/CONFIG/NP/debug_upgradable"]=2;check(term(1)==0x30002u&&term(2)==2,"the debug setting replaces the SKU");objects.registry.erase("/CONFIG/NP/debug_upgradable");
    auto& authority=objects.processes.at(1).auth_id;const auto kept=authority;
    const auto streaming=[&]{return invoke(cpu,0x8af17416,0x972ea7ba,"sceAppMgrIsPsNowClient",{0,0,0,0});};
    check(!streaming(),"a game is not the streaming client");authority=0x001022001cd2000cull;check(streaming()==1,"the streaming client has two program authorities");authority=kept;
    auto& own_title=objects.processes.at(1).sysroot_title_id;const auto kept_title=own_title;own_title="OWNG00001";
    const auto title=[&](uint32_t at,uint32_t size){return invoke(cpu,0x2dd91812,0x03a48771,"sceKernelGetProcessTitleId",{at,size,0,0});};
    m.write(param+8,0xffffffff,4);
    check(title(0,32)==0x80020005u&&title(param,33)==0x80020005u&&title(param,12)==9&&m.string(param)=="OWNG00001"&&m.read(param+8,4)==0x31&&title(param,4)==4,
          "a process reads its own title ID");
    own_title=kept_title;
}
// Direct entry of an installed game: main thread description, AppMgr record, module queries and thread end handlers.
// Only the 1 KiB that holds a stub makes translated code come back after each instruction, also for a stub added later.
static void check_stub_blocks(){
    Machine m;m.map(0x3000,4096,7);m.imports.emplace(0x3500,Import{0x3500,1,2,"unprepared contract service"});
    const auto enter=[&](uint32_t block){
        m.lend_stubs();Cpu cpu;cpu.instructions=5;cpu.r[15]=block|1;
        return m.enter(cpu,block,block+0x3fe,100);
    };
    check(m.service_page(0x3000)&&!m.service_block(0x3000)&&m.service_block(0x3400),"a stub marks its page and its own block");
    check(enter(0x3000)==100&&enter(0x3400)==6&&enter(0x3800)==100&&enter(0x4000)==100,"only the block of a stub runs by single instructions");
    m.imports.emplace(0x3800,Import{0x3800,1,3,"unprepared contract service",true});
    check(m.service_block(0x3800)&&!m.stepped_block(0x3800)&&enter(0x3802)==100,"code beside a stub that its translation knows runs on");
    Cpu at_stub;at_stub.r[15]=0x3800;bool stopped=false;m.lend_stubs();
    try{m.enter(at_stub,0x3800,0x3bfe,100);}catch(const Fault&){stopped=true;}
    check(stopped,"a stub added later is offered to the services");
}
static void check_direct_application(){
    namespace fs=std::filesystem;
    const uint8_t sfo[]={0,'P','S','F',1,2,3,4};
    const auto base=fs::temp_directory_path()/("psvn-direct-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    fs::create_directories(base/"sce_sys");
    std::ofstream(base/"sce_sys"/"param.sfo",std::ios::binary).write(reinterpret_cast<const char*>(sfo),sizeof sfo);
    std::ofstream(base/"eboot.bin",std::ios::binary)<<std::string("SCE\0rest",8);
    Machine m(StartupContext::direct_entry);m.process_budget=ProcessBudget::full_game;
    initialize_process_auth(m,0x2f00000000000001ull);
    std::array<uint8_t,32> capability{};initialize_process_capability(m,capability);
    initialize_application_info(m,"OWNG00001","gd",0,0,0,sfo,sizeof sfo);
    // D45: a card with what an interrupted save data creation left.
    std::ofstream(base/"sce_sys"/"keystone",std::ios::binary)<<std::string(0x60,'k');
    const auto card=fs::path(base.string()+"-card");fs::create_directories(card/"ux0");
    std::ofstream(card/"ux0.entries")<<"psvn-exfat-entries 3\nvolume exfat virtual 32768 4194304 512 64 65519 3 3\nroot 1 3\nnext 1\n";
    auto& objects=*m.kernel_objects;objects.ux0=WritableMount::open(card/"ux0",fold_ascii);
    objects.registry["/CONFIG/NP2/current_account2"]=3;objects.rtc_base_tick=0x100000000ull;
    {std::vector<std::string> left;for(const char* part:{"user","03","savedata","OWNG00001_TMP","sce_sys"}){left.push_back(part);objects.ux0->make_directory(left,6,1);}}
    load_application(m,base);
    m.map(0x5000,0x1000,6);m.map(0x1000,0x1000,5);
    m.modules.push_back(Module{"own-game",0x1001,{}});
    auto& main=m.modules.back();main.code_base=0x1000;main.code_size=0x1000;main.execute=[](Machine&,Cpu&,unsigned){};
    main.info=Module::Info{"OwnGame",0,0x0101,0x1001,0,0,{0x10,0x20,0x30,0x40},{},{{0x1000,0x1000,0x800,5},{0x5000,0x1000,0x20,6}}};
    // Process parameter with a thread name, attributes and core 0 affinity.
    m.process_param=0x5800;
    m.write(0x5800,0x34,4);m.write(0x5804,0x32505350,4);m.write(0x580c,0x03000000,4);
    m.write(0x5810,0x5880,4);std::memcpy(m.ptr(0x5880,9,true),"own_main",9);
    m.write(0x581c,0x5890,4);m.write(0x5890,0x00002000,4);
    m.write(0x5828,0x5894,4);m.write(0x5894,1,4);
    uint32_t next=0x3000;
    auto invoke=[&](Cpu& cpu,uint32_t library,uint32_t nid,const char* name,std::array<uint32_t,4> arguments){
        const auto address=next;next+=16;m.imports.emplace(address,Import{address,library,nid,name});
        std::copy(arguments.begin(),arguments.end(),cpu.r.begin());cpu.r[15]=address;m.service(cpu);return cpu.r[0];
    };
    const auto refused=[](const auto& action){try{action();}catch(const Fault&){return true;}return false;};
    std::vector<uint32_t> ended;uint32_t handler=0,once=0;bool queried=false;
    int vblank_callback=0;uint32_t vblanks=0,vblank_calls=0;uint64_t delay_start=0,frame_start=0;
    m.native=[&](Machine& m,Cpu& cpu,unsigned){
        const uint32_t pc=cpu.r[15];
        if(pc==Machine::guest_return_address||pc==0xfffffffdu){m.dispatch(cpu,1);return;}
        if(m.imports.contains(pc)){m.service(cpu);return;}
        if(pc==0x1001){
            const std::vector<std::string> save{"user","03","savedata","OWNG00001"};
            auto saved=[&](std::initializer_list<const char*> names){auto path=save;path.insert(path.end(),names.begin(),names.end());return objects.ux0->find(path);};
            check(saved({"sce_sys","keystone"})&&saved({"sce_sys","keystone"})->size==0x60&&!objects.ux0->find({"user","03","savedata","OWNG00001_TMP"})&&
                  std::any_of(objects.app_mounts.begin(),objects.app_mounts.end(),[](const auto& mount){return mount.pid==1&&mount.name=="savedata0:";}),
                  "a game start commits its save data to the card and mounts it");
            const auto slots=[&](uint32_t size,uint32_t count,uint32_t flags,const char* mount="savedata0:"){
                std::memset(m.ptr(0x5000,0x40,true),0,0x40);m.write(0x5000,size,4);m.write(0x5004,count,4);m.write(0x5008,flags,4);
                std::memcpy(m.ptr(0x502c,std::strlen(mount),true),mount,std::strlen(mount));m.write(0x5100,0x3c,4);m.write(0x5104,0,4);
                return invoke(cpu,0x8af17416,0,"_sceAppMgrSaveDataSlotInit",{0x5000,0x5100,0,0});
            };
            check(slots(0x38,8,0)==0x80800001u&&slots(0x3c,8,0,"app0:")==0x80800001u&&!saved({"sce_sys","sdslot.dat"}),"slot parameters are checked");
            check(!slots(0x3c,8,0)&&saved({"sce_sys","sdslot.dat"})->size==0x2400&&!slots(0x3c,8,0)&&slots(0x3c,4,0)==0x80801085u&&
                  !slots(0x3c,4,1)&&saved({"sce_sys","sdslot.dat"})->size==0x1400,"slots are created, checked against their count and recreated on request");
            check_save_data(m,cpu,invoke);
            // CDRAM takes an explicit alignment above its 256 KiB granule, and a power mode replaces the process's clock requests.
            m.write(0x5500,0x14,4);m.write(0x5504,4,4);for(uint32_t at=0x5508;at<0x5514;at+=4)m.write(at,0,4);m.write(0x5508,0x100000,4);
            const auto block=[&](uint32_t size,uint32_t option){return int(invoke(cpu,0x37fe725a,0xb9d5ebde,"sceKernelAllocMemBlock",{0x5880,0x09408060,size,option}));};
            const int small=block(0x40000,0),aligned=block(0x40000,0x5500);
            check(m.blocks.contains(small)&&m.blocks.contains(aligned)&&!(m.blocks.at(aligned).first&0xfffff),"an aligned CDRAM block");
            check(!invoke(cpu,1,5,"scePowerSetConfigurationMode",{0x800,0,0,0})&&invoke(cpu,1,6,"scePowerGetArmClockFrequency",{0,0,0,0})==333&&
                  invoke(cpu,1,7,"scePowerGetGpuClockFrequency",{0,0,0,0})==166&&invoke(cpu,1,5,"scePowerSetConfigurationMode",{0x81,0,0,0})==0x802b0000u&&
                  invoke(cpu,1,5,"scePowerSetConfigurationMode",{0x10880,0,0,0})==0x802b0000u&&
                  refused([&]{invoke(cpu,1,5,"scePowerSetConfigurationMode",{0x10080,0,0,0});}),"power configuration modes");
            const auto handheld=objects.model_info;objects.model_info=0x20100;
            check(!invoke(cpu,1,5,"scePowerSetConfigurationMode",{0x10880,0,0,0})&&invoke(cpu,1,6,"scePowerGetArmClockFrequency",{0,0,0,0})==444,"a PS TV has one more power mode");
            objects.model_info=handheld;
            // Kernel libc time: seconds since 1970, and mktime carries out-of-range fields.
            const int zone=objects.rtc_time_zone_minutes;objects.rtc_time_zone_minutes=120;
            m.write(0x5200,951782400,4); // 2000-02-29 00:00:00 UTC, a Tuesday
            invoke(cpu,0x2dd91812,0,"sceKernelLibcGmtime_r",{0x5200,0x5300,0,0});
            const std::array<uint32_t,9> leap{0,0,0,29,1,2000,2,59,0};
            check(!std::memcmp(m.ptr(0x5300,36),leap.data(),36),"gmtime fills the calendar of a leap day");
            invoke(cpu,0x2dd91812,0,"sceKernelLibcLocaltime_r",{0x5200,0x5300,0,0});check(m.read(0x5308,4)==2,"localtime adds the console zone");
            const std::array<int32_t,9> odd{60,59,23,31,13,1999,0,0,0}; // month 13 of 1999 is February 2000; its 31st is March 2nd
            std::memcpy(m.ptr(0x5300,36,true),odd.data(),36);
            check(!invoke(cpu,0x2dd91812,0,"sceKernelLibcMktime",{0x5300,0x5204,0x5208,0})&&m.read(0x530c,4)==3&&m.read(0x5310,4)==2&&m.read(0x5314,4)==2000&&
                  m.read(0x5204,4)==951782400+3*86400-7200&&int32_t(m.read(0x5208,4))==-120,"mktime normalises local time");
            m.write(0x5314,0,4);check(invoke(cpu,0x2dd91812,0,"sceKernelLibcMktime",{0x5300,0x5204,0,0})==0x80251000u,"mktime rejects a year outside the calendar");
            objects.rtc_time_zone_minutes=zone;
            m.write(0x5000,0x80,4);m.write(0x5100,0x80,4);m.write(0x5104,0,4);
            check(!invoke(cpu,0x859a24b1,0xb373d8a1,"_sceKernelGetThreadInfo",{0,0x5000,0x5100,0})&&m.string(0x5008)=="own_main"&&
                  m.read(0x5028,4)==0x80002000u&&m.read(0x5044,4)==0x10000&&m.threads.at(1).cores==1,
                  "the main thread takes its name, attributes and cores from the process parameter");
            m.write(0x5100,16,4);
            check(!invoke(cpu,0x8af17416,0xef34ca42,"_sceAppMgrAppParamGetString",{0,12,0x5200,0x5100})&&m.string(0x5200)=="OWNG00001",
                  "a direct entry reads its own title ID");
            std::memset(m.ptr(0x5200,0x30,true),0xee,0x30);m.write(0x5100,0x2c,4);m.write(0x5104,0,4);
            check(!invoke(cpu,0x8af17416,0xeefbc756,"_sceAppMgrGetBootParam",{1,0x5200,0x5100,0})&&m.read(0x5200,4)==0xeeeeeeeeu&&
                  !m.read(0x5204,4)&&!m.read(0x5208,4)&&m.read(0x520c,4)==0xeeeeeeeeu,"boot parameters clear only their two words");
            m.write(0x5100,0x2d,4);
            check(invoke(cpu,0x8af17416,0xeefbc756,"_sceAppMgrGetBootParam",{1,0x5200,0x5100,0})==0x8002710bu&&
                  invoke(cpu,0x8af17416,0xeefbc756,"_sceAppMgrGetBootParam",{1,0,0x5100,0})==0x80801001u,"boot parameter size and pointer are checked");
            const auto uid=uint32_t(m.modules[0].uid);
            check(invoke(cpu,1,1,"sceKernelGetModuleIdByAddr",{0x5010,0,0,0})==uid&&
                  invoke(cpu,1,1,"sceKernelGetModuleIdByAddr",{0x9000,0,0,0})==0x8002d082u,"data segments identify their module too");
            check(!invoke(cpu,1,2,"sceKernelGetModuleInfo",{uid,0x5200,0,0})&&m.read(0x5200,4)==0x1b8&&m.read(0x5204,4)==uid&&
                  m.string(0x520c)=="OwnGame"&&m.read(0x5238,4)==0x10&&m.string(0x5254)=="ux0:app/OWNG00001/eboot.bin","module info describes the installed program");
            // No overlay of this program is visible below the system order, and an ID buffer needs its capacity.
            m.write(0x5100,0,4);m.write(0x5104,1,4);m.write(0x5108,0x5110,4);m.write(0x510c,0,4);
            check(invoke(cpu,1,3,"sceFiosKernelOverlayGetList02",{1,0,0xff,0x5100})==0x80820006u,"an overlay list needs a buffer");
            m.write(0x5104,0,4);
            check(!invoke(cpu,1,3,"sceFiosKernelOverlayGetList02",{1,0,0xff,0x5100})&&!m.read(0x5110,4),"a game does not see system overlays");
            check(!invoke(cpu,1,0xd6a4fdd6,"sceFiosKernelOverlayThreadIsDisabled",{})&&!invoke(cpu,1,0x7f26d4dd,"sceFiosKernelOverlayThreadSetDisabled",{1})&&
                  invoke(cpu,1,0xd6a4fdd6,"sceFiosKernelOverlayThreadIsDisabled",{})==1&&!invoke(cpu,1,0x7f26d4dd,"sceFiosKernelOverlayThreadSetDisabled",{0})&&
                  !invoke(cpu,1,0xd6a4fdd6,"sceFiosKernelOverlayThreadIsDisabled",{}),"each thread can leave the overlays out");
            // A game may not set the attribute bits reserved for system programs.
            m.write(0x5400,0x18,4);m.write(0x5404,0x2000,4);m.write(0x5408,0x4000,4);
            for(uint32_t offset=12;offset<24;offset+=4)m.write(0x5400+offset,0,4);
            check(invoke(cpu,0x859a24b1,0xc0faf6a3,"sceKernelCreateThreadForUser",{0x5880,0x1801,0x10000100,0x5400})==0x8002000eu,
                  "a game cannot set system thread attributes");
            m.write(0x5408,0,4);
            const auto worker=int(invoke(cpu,0x859a24b1,0xc0faf6a3,"sceKernelCreateThreadForUser",{0x5880,0x1821,0x10000100,0x5400}));
            check(m.threads.contains(worker)&&m.threads.at(worker).creation->attributes==0x80000000u,"a game creates an ordinary worker");
            // SceKernelThreadOptParam {size, flags, -, stack type, TLS type}: a selected USER_RW is the ordinary memory.
            m.write(0x5410,0x5420,4);
            for(uint32_t offset=0;offset<0x1c;offset+=4)m.write(0x5420+offset,offset==0?0x1c:offset==4?6:offset==12||offset==16?0x0c20d060:0,4);
            const auto plain=int(invoke(cpu,0x859a24b1,0xc0faf6a3,"sceKernelCreateThreadForUser",{0x5880,0x1821,0x10000100,0x5400}));
            check(m.threads.contains(plain)&&m.threads.at(plain).creation->attributes==0x80000000u,"ordinary memory types select an ordinary thread");
            m.write(0x5424,8,4);bool option_stopped=false;
            try{invoke(cpu,0x859a24b1,0xc0faf6a3,"sceKernelCreateThreadForUser",{0x5880,0x1821,0x10000100,0x5400});}catch(const Fault&){option_stopped=true;}
            check(option_stopped,"other thread options stop");m.write(0x5410,0,4);m.threads.erase(plain);
            m.write(0x5000,0x80,4);m.write(0x5100,0x80,4);m.write(0x5104,0,4);
            check(!invoke(cpu,0x859a24b1,0xb373d8a1,"_sceKernelGetThreadInfo",{uint32_t(worker),0x5000,0x5100,0})&&m.string(0x5008)=="own_main"&&
                  m.read(0x502c,4)==0x10,"a thread that never started is dormant");
            vblank_callback=int(invoke(cpu,0x859a24b1,0xb19cf7e9,"sceKernelCreateCallback",{0x5880,0,0x1831,0x99}));
            check(invoke(cpu,0x5ed8f994,0,"sceDisplayRegisterVblankStartCallback",{0x7ffffff,0,0,0})==0xc00280a1u&&
                  !invoke(cpu,0x5ed8f994,0,"sceDisplayRegisterVblankStartCallback",{uint32_t(vblank_callback),0,0,0}),"a vblank callback must exist");
            // End handlers: one for every user thread, one for the caller alone.
            std::memcpy(m.ptr(0x5300,4,true),"own",4);m.write(0x5310,0x1801,4);m.write(0x5314,0x77,4);m.write(0x5318,0,4);m.write(0x531c,0,4);
            const auto add=[&](uint32_t target,uint32_t mask){return invoke(cpu,0x859a24b1,0xce6b49d8,"_sceKernelRegisterThreadEventHandler",{0x5300,target,mask,0x5310});};
            const auto remove=[&](uint32_t id){return invoke(cpu,0x859a24b1,0x2c8ed6f0,"sceKernelUnregisterThreadEventHandler",{id,0,0,0});};
            check(add(0x10027,0x10)==0x80020005u&&add(0,4)==0x80020005u&&refused([&]{add(0x10027,4);})&&refused([&]{add(1,8);}),
                  "thread event masks are checked and start handlers stay explicit");
            const auto gone=add(0x10027,8);check(!remove(gone)&&remove(gone)==0x80028061u,"a removed handler is unknown");
            handler=add(0x10027,8);m.write(0x5310,0x1811,4);once=add(0x10027,8);
            check(!invoke(cpu,0x859a24b1,0,"_sceKernelStartThread",{uint32_t(worker),0,0,0}),"the worker starts");
            queried=true;cpu.r[15]=0x1003;
        }else if(pc==0x1003){
            m.poll();delay_start=m.microseconds;cpu.r[14]=0x1005;
            invoke(cpu,0x859a24b1,0x9c0180e1,"sceKernelDelayThreadCB",{60000,0,0,0});
        }else if(pc==0x1831){
            check(cpu.r[0]==0xffffffffu&&cpu.r[1]&&!cpu.r[2]&&cpu.r[3]==0x99,"a vblank callback receives the pulse count and its argument");
            vblanks+=cpu.r[1];vblank_calls++;cpu.r[0]=0;cpu.r[15]=cpu.r[14];
        }else if(pc==0x1005){
            check(!cpu.r[0]&&m.microseconds>=delay_start+60000&&vblanks>=2&&vblanks<=(m.microseconds-delay_start)/16667+2&&vblank_calls,"a delay runs vblank callbacks and keeps its deadline");
            const auto unregister=[&]{return invoke(cpu,0x5ed8f994,0,"sceDisplayUnregisterVblankStartCallback",{uint32_t(vblank_callback),0,0,0});};
            const auto calls=vblank_calls;
            if(!frame_start){
                frame_start=m.microseconds;cpu.r[14]=0x1005;
                invoke(cpu,0x5ed8f994,0x78b41b92,"sceDisplayWaitVblankStartCB",{0,0,0,0});
                return;
            }
            check(m.microseconds/16667>frame_start/16667&&calls,"a wait for the vblank runs its callbacks and ends in the next frame");
            check(!unregister()&&unregister()==0x800280a3u,"a vblank callback is removed once");
            invoke(cpu,1,4,"sceKernelExitThread",{9,0,0,0});
        }
        else if(pc==0x1821){cpu.r[0]=5;cpu.r[15]=cpu.r[14];} // ends by returning
        else if(pc==0x1801||pc==0x1811){
            check(cpu.r[0]==8&&cpu.r[1]==uint32_t(m.current)&&!cpu.r[2]&&cpu.r[3]==0x77&&m.threads.at(m.current).state!=Thread::exited,"an end handler runs in the ending thread");
            ended.push_back(pc);cpu.r[0]=pc==0x1811;cpu.r[15]=cpu.r[14];
        }else throw Fault("unexpected direct application PC");
    };
    m.run(0x1001,10); // ends with its last thread; the limit only leaves room for a loaded host
    const auto returned=std::count_if(m.threads.begin(),m.threads.end(),[](const auto& item){return item.second.exit_status==5;});
    // Both threads may already be inside the second handler when its result removes it, as in the original.
    check(queried&&returned==1&&std::count(ended.begin(),ended.end(),0x1801u)==2&&std::count(ended.begin(),ended.end(),0x1811u)>=1&&m.threads.at(1).exit_status==9&&
          m.kernel_objects->thread_event_handlers.contains(int(handler))&&!m.kernel_objects->thread_event_handlers.contains(int(once)),
          "end handlers run for exits and returns, and a nonzero result removes one");
    remove_tree(base);remove_tree(card);
}
int main(){std::set_terminate([]{try{throw;}catch(const std::exception& e){std::cerr<<"uncaught: "<<e.what()<<'\n';}catch(...){}std::abort();});
    check_stub_blocks();
    check_direct_application();
    {
        Machine m;auto& k=*m.kernel_objects;
        m.threads.try_emplace(1);k.processes.try_emplace(2);
        constexpr uint32_t timeout=0x1800;
        m.map(0x1000,4096,6);
        KernelObjects::Callback callback{"display",0x2101,0,1};
        m.microseconds=2000;
        for(bool pipe:{false,true}){
            m.write(timeout,500,4);m.threads.at(1).state=Thread::waiting;
            if(pipe){
                auto& wait=k.pipe_receivers[1];
                wait.callbacks=true;wait.timeout_address=timeout;wait.deadline=2380;
            }else k.sema_waiters[1]={1,1,true,false,0,timeout,2380};
            {
                ProcessMemoryScope child(m,2);
                if(!pipe)m.map(0x1000,4096,6);
                m.write(timeout,0x55667788,4);
                notify_callback(m,callback,2,0xffffffffu,1);
                check(m.read(timeout,4)==0x55667788&&k.memory_process==2,"notifier's storage is unchanged");
            }
            check(m.read(timeout,4)==380&&m.threads.at(1).state==Thread::ready,
                  "cross-process callback writes remaining time in the waiting process");
        }
    }
    {
        Machine console;auto& kernel=*console.kernel_objects;
        kernel.processes.try_emplace(2);kernel.processes.try_emplace(3);
        const uint32_t va=0x81000000;
        console.map(va,4096,6);console.write(va,0x11111111,4);
        const auto shell_page=console.allocate(4096);
        console.blocks[42]={shell_page,4096};console.timer_base=0x92000000;
        console.microseconds=7200;console.threads.try_emplace(1);
        auto& cpu=console.threads.at(1).cpu;
        console.load_exclusive(cpu,va,4);
        auto cache=console.recent_regions;
        bool overlap_attempted=false,rejected=false;
        try{
            ProcessMemoryScope setup(console,2);
            check(kernel.memory_process==2&&console.memory.empty()&&console.blocks.empty()&&!console.timer_base&&
                  !console.exclusive_outstanding,"secondary mappings inherit no shell state");
            console.map(va,4096,6);console.write(va,0x22222222,4);
            check(console.allocate(8192)==shell_page,"guest allocators can use the same virtual address");
            console.blocks[43]={shell_page,8192};
            overlap_attempted=true;
            console.map(va,4,6);
        }catch(const Fault&){rejected=true;}
        check(overlap_attempted&&rejected&&kernel.memory_process==1&&console.recent_regions==cache&&console.read(va,4)==0x11111111&&
              console.blocks.contains(42)&&!console.blocks.contains(43)&&console.timer_base==0x92000000&&
              console.next_memory==shell_page+4096&&console.exclusive_outstanding&&cpu.exclusive,
              "a failed secondary mapping restores the shell cache, memory, timer and monitor");
        {
            ProcessMemoryScope setup(console,2);
            check(console.read(va,4)==0x22222222&&console.next_memory==shell_page+8192&&console.blocks.contains(43),
                  "process memory persists between loader accesses");
            rejected=false;try{ProcessMemoryScope nested(console,3);}catch(const Fault&){rejected=true;}
            check(rejected&&kernel.memory_process==2,"nested selection cannot disturb the active mapping");
            rejected=false;try{console.dispatch(cpu,1);}catch(const Fault&){rejected=true;}
            check(rejected,"an unlaunched image cannot dispatch guest code");
            rejected=false;try{console.create_thread(va,4096,0x60);}catch(const Fault&){rejected=true;}
            check(rejected&&console.next_id==2,"staging cannot allocate a guest thread");
            rejected=false;try{console.service_call(cpu);}catch(const Fault&){rejected=true;}
            check(rejected,"shell imports are unavailable while accessing an inactive image");
        }
        check(console.current==1&&console.threads.size()==1&&console.microseconds==7200&&console.read(va,4)==0x11111111,
              "one kernel, clock and scheduler survive guest image staging");
        kernel.native_batch=KernelObjects::NativeBatch{0,&cpu,0};
        rejected=false;try{ProcessMemoryScope active(console,2);}catch(const Fault&){rejected=true;}
        kernel.native_batch.reset();
        check(rejected&&console.read(va,4)==0x11111111,"a live native batch retains its address space");
        kernel.thread_process[9]=3;
        for(int pid:{1,3,99}){
            rejected=false;try{ProcessMemoryScope invalid(console,pid);}catch(const Fault&){rejected=true;}
            check(rejected&&kernel.memory_process==1,"only inactive registered secondary processes can be staged");
        }
    }
    {
        Machine m;auto& k=*m.kernel_objects;
        auto load=[](Machine& guest){
            const bool root=guest.kernel_objects->memory_process==1;
            const uint32_t id=root?1:2,stub=root?0x3000:0x8000;
            initialize_process_auth(guest,id);
            std::array<uint8_t,32> fields{};fields[0]=uint8_t(id);
            initialize_process_capability(guest,fields);
            initialize_process_attribute(guest,fields);
            guest.map(0x1000,4096,5);
            guest.modules.push_back(Module{root?"shell":"setup",0x1001,{}});
            auto& main=guest.modules.back();main.code_base=0x1000;main.code_size=4;
            if(root)main.execute=[](Machine&,Cpu& cpu,unsigned){cpu.r[0]=1;cpu.instructions++;};
            else main.execute=[](Machine&,Cpu& cpu,unsigned){cpu.r[0]=2;cpu.instructions++;};
            guest.modules.push_back(Module{"provider",0x1101,{}});
            auto& provider=guest.modules.back();provider.dependency=true;provider.code_base=0x1100;provider.code_size=4;
            provider.execute=guest.modules.front().execute;
            register_module_path(guest,1,root?"vs0:root":"vs0:child",true);
            const uint32_t entries[]={1};register_system_module(guest,10,id,entries,1);
            guest.imports.emplace(stub,Import{stub,1,id,"test"});
            guest.bindings.emplace(stub+4,0x1101);
            guest.process_param=id;guest.libkernel_addresses[0]=stub;
        };
        stage_process_image(m,1,load);
        constexpr auto path="vs0:system/owned.self";
        register_process_image(m,path,load);
        bool duplicate=false;
        try{register_process_image(m,path,[](Machine&){});}catch(const Fault&){duplicate=true;}
        check(duplicate&&k.prepared_images.size()==1,"another loader cannot replace a prepared path");
        m.threads.emplace(1,Thread{});auto& cpu=m.threads.at(1).cpu;
        auto root=m.modules[0].execute;
        m.native=[](Machine& guest,Cpu& c,unsigned n){guest.dispatch(c,n);};
        m.modules[0].state=ModuleState::started;
        cpu.r[15]=0x3005;check(m.service(cpu)&&cpu.r[15]==0x1101,"root stub resolves before staging");m.imports.at(0x3000).calls=1;
        auto* pages=m.service_pages.data();
        k.module_loader_process.emplace(1,1);
        bool rejected=false;
        try{stage_process_image(m,2,[](Machine& g){initialize_process_auth(g,22);g.map(0x1000,4,5);g.map(0x1000,4,5);});}
        catch(const Fault&){rejected=true;}
        check(rejected&&!k.processes.contains(2)&&m.modules[0].execute==root&&m.service_pages.data()==pages,
              "a failed image load discards only its own metadata and mappings");
        rejected=false;
        try{stage_process_image(m,2,[](Machine& g){
            g.map(0x1000,4096,6);g.modules.push_back(Module{"bad",0x1001,{}});
            auto& module=g.modules[0];module.code_base=0x1000;module.code_size=4;
            module.execute=[](Machine&,Cpu&,unsigned){};
        });}catch(const Fault&){rejected=true;}
        check(rejected&&!k.processes.contains(2),"an executable shell page cannot validate a non-executable child page");
        for(const auto* unknown:{"vs0:other/owned.self","owned.self","vs0:system/../system/owned.self"}){
            rejected=false;try{stage_process_image_by_path(m,2,unknown);}catch(const Fault&){rejected=true;}
            check(rejected&&!k.processes.contains(2),"no fallback to a different path or filename");
        }
        rejected=false;try{register_process_image(m,"vs0:late.self",load);}catch(const Fault&){rejected=true;}
        check(rejected&&k.prepared_images.size()==1,"prepared image catalog is sealed once threads exist");
        stage_process_image_by_path(m,2,path);
        rejected=false;try{stage_process_image_by_path(m,2,path);}catch(const Fault&){rejected=true;}
        check(rejected&&k.processes.at(2).auth_id==2&&k.processes.at(1).auth_id==1&&
              k.processes.at(2).capability->at(0)==2&&k.processes.at(1).attribute->at(0)==1,"process metadata cannot replace the caller");
        {
            ProcessMemoryScope child(m,2);
            check(m.modules.size()==2&&m.modules[0].execute!=root&&!m.native&&m.modules[0].state==ModuleState::mapped&&
                  k.module_paths.at(1).path=="vs0:child"&&k.system_modules.at(10).flags==2&&k.module_loader_process.empty()&&
                  m.process_param==2&&m.libkernel_addresses[0]==0x8000&&m.imports.at(0x8000).nid==2&&!m.imports.at(0x8000).calls,
                  "same virtual addresses select independent executable metadata");
            cpu.r[15]=0x3005;check(!m.service(cpu),"root page is absent in equal-sized child tables");
            cpu.r[15]=0x8005;rejected=false;try{m.service(cpu);}catch(const Fault&){rejected=true;}
            check(rejected&&cpu.r[15]==0x8005,"child page is recognized but cannot execute a service during staging");
        }
        check(m.service_pages.data()==pages&&m.imports.at(0x3000).calls==1&&m.process_param==1&&
              m.libkernel_addresses[0]==0x3000&&k.module_paths.at(1).path=="vs0:root"&&k.system_modules.at(10).flags==1&&
              k.module_loader_process.at(1)==1&&!m.service(cpu),"root linkage, filter and counters restored");
        cpu.r[15]=0x1001;m.native(m,cpu,1);
        check(cpu.r[0]==1&&m.modules[0].instructions==1,"only restored root code dispatches");
        rejected=false;try{stage_process_image(m,1,load);}catch(const Fault&){rejected=true;}
        check(rejected,"staging does not reopen root initialization");
    }
    enum class LaunchCase {incomplete,bad_entry,bad_stack,defaults,changed,configured,adopt,existing,collision,preload,debug,services,replaced,system,reserved};
    for(auto scenario:{LaunchCase::incomplete,LaunchCase::bad_entry,LaunchCase::bad_stack,LaunchCase::defaults,LaunchCase::changed,LaunchCase::configured,LaunchCase::adopt,LaunchCase::reserved,LaunchCase::system,LaunchCase::existing,LaunchCase::collision,LaunchCase::preload,LaunchCase::debug,LaunchCase::services,LaunchCase::replaced}){
        Machine m;auto& k=*m.kernel_objects;
        m.process_budget=ProcessBudget::other;
        m.map(0x1000,4096,6);
        m.modules.push_back(Module{"caller",0x3001,{}});
        m.imports.emplace(0x3000,Import{0x3000,0x8af17416,0x8fe4f651,"_sceAppMgrLaunchAppByPath4"});
        constexpr char path[]="vs0:vsh/example/owned.self";
        std::memcpy(m.ptr(0x1100,sizeof(path),true),path,sizeof(path));
        std::memcpy(m.ptr(0x1300,10,true),"TEST00001",10);
        k.vs0["vsh/example/owned.self"].executable=true;
        k.vs0["vsh/example/sce_sys/param.sfo"].bytes={1,2,3};
        if(scenario==LaunchCase::changed)k.vs0["vsh/example/sce_sys/param.sfo"].bytes.back()=4;
        k.processes.at(1).auth_id=0x2800000000000001ull;
        Cpu c;uint32_t type=0;
        auto invoke=[&](uint32_t address=0x1100){
            c.r[15]=0x3001;c.r[0]=address;c.r[1]=0x1300;c.r[2]=type;c.r[3]=0x1400;
            check(m.service(c),"Path4 import handled");return c.r[0];
        };
        std::memset(m.ptr(0x1600,0x124,true),'X',0x124);
        check(invoke(0x1600)==0x8002710bu&&invoke()==0x8080201fu,"bounded copy precedes shell registration check");
        k.shell_pid=1;k.applications[0]=KernelObjects::Application{0x1002,0x12,1,"shell",{}};
        k.running_applications[0]=KernelObjects::RunningApplication{0x1002,1,"shell",1};
        k.foreground[0]=1;
        namespace fs=std::filesystem;
        const auto base=fs::temp_directory_path()/("psvn-path4-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        // `replaced` is `services` whose application ends with LoadExec.
        const bool services=scenario==LaunchCase::services||scenario==LaunchCase::replaced;
        const bool preload=scenario==LaunchCase::preload||scenario==LaunchCase::debug||services;
        const bool system=scenario==LaunchCase::system,adopt=preload||system||scenario==LaunchCase::adopt||scenario==LaunchCase::reserved||scenario==LaunchCase::existing;
        if(preload){
            k.registry["/DEVENV/TOOL/use_default_lib"]=scenario==LaunchCase::debug?0:1;
            k.display_owner.fill({-1,1});
            m.lwmutexes.emplace(0x1400,42);
            m.semaphores.emplace(43,Machine::Semaphore{"published",0x2080,1,1,1,1});
            k.semaphore_creators.insert(43);k.semaphore_handles.emplace(44,43);
            if(services){
                m.map(0x5000,4096,6);m.write(0x5000,0x1234,4);
                m.blocks.emplace(45,std::pair{0x5000u,4096u});
                k.named_blocks.emplace("published",KernelObjects::NamedBlock{45,1,0x30,{}});
                k.lwconds.emplace(0x1c00,KernelObjects::LwCond{"parent",0,0x1400,42,0x41ab});
                k.rtc_base_tick=0x100000000ull;
                k.registry_parameters.emplace(42,"/TEST/profile");
                k.registry.emplace("/TEST/profile",12);
            }
            m.imports.emplace(0x3090,Import{0x3090,0x8af17416,0x43631508,"sceAppMgrActivateApp"});
            c.r[15]=0x3091;c.r[0]=4;
            check(m.service(c)&&c.r[0]==0x80802012u,"stale activation fails without creating a process");
        }
        if(adopt||scenario==LaunchCase::collision){
            check(fs::create_directory(base),"exclusive Path4 test directory");
            fs::create_directory(base/"ur0");
            std::ofstream(base/"ur0.entries")<<"psvn-exfat-entries 3\nvolume exfat virtual 32768 4194304 512 64 65519 3 3\nroot 1 3\nnext 1\n";
            k.ur0=WritableMount::open(base/"ur0",fold_ascii);
            k.registry["/CONFIG/NP2/current_account2"]=3;
            k.processes.at(1).capability.emplace();(*k.processes.at(1).capability)[0]=0x40;
            k.vs0["data/external/file"].bytes={4};
            k.vs0["sys/external/file"].bytes={5};
            if(scenario!=LaunchCase::adopt&&scenario!=LaunchCase::reserved){
                std::vector<std::string> path;
                for(const char* part:{"user","03","savedata",adopt?"TEST00001":"TEST00001_TMP","sce_sys"}){
                    path.push_back(part);k.ur0->make_directory(path,6,1);
                }
            }
        }
        m.write(0x1404,8,4);check(invoke()==0x80802002u,"Path4 rejects unknown flag bits");
        m.write(0x1404,0,4);m.write(0x1408,0x1500,4);m.write(0x1568,0x6e,4);
        check(invoke()==0x80802002u,"Path4 bounds the copied option");
        m.write(0x1568,0,4);m.write(0x1408,0,4);
        if(system){
            // Shell 3.74 passes these for its LiveArea Start button.
            type=0x2000000;m.write(0x1408,0x1500,4);
            m.write(0x1500,0x80,4);m.write(0x1528,0x1a00,4);m.write(0x1530,1,4);m.write(0x1534,1,4);
            m.write(0x1540,1,4);
            bool other=false;try{invoke();}catch(const Fault&){other=true;}
            check(other&&!k.path_launch,"other launch options are not accepted silently");
            m.write(0x1540,0,4);
        }else{
            // A game's memory expansion in MiB (+0x68) is accepted: the call goes on to look for the image.
            m.write(0x1408,0x1500,4);m.write(0x1500,0x80,4);m.write(0x1568,0x4d,4);
            std::string why;try{invoke();}catch(const Fault& fault){why=fault.what();}
            check(why.find("requires the prepared image")!=std::string::npos,"a game may ask for more memory");
            m.write(0x1568,0,4);m.write(0x1408,0,4);
        }
        bool stopped=false;
        try{invoke();}catch(const Fault&){stopped=true;}
        check(stopped&&!k.path_launch&&k.processes.size()==1&&!k.applications[1]&&!k.application_generation,
              "missing offline image cannot queue a launch or consume a slot");
        static constexpr auto load_child=[](Machine& g,LaunchCase mode){
            check(g.process_budget==ProcessBudget::unspecified,"loader does not inherit caller budget");
            initialize_process_auth(g,0x2800000000008005ull);
            initialize_process_attribute(g,{});
            initialize_process_capability(g,{0x40});
            static const uint8_t sfo[]={1,2,3};
            if(mode!=LaunchCase::defaults)initialize_application_info(g,"TEST00001","gda",0x1000,0x4021,0,sfo,sizeof sfo);
            g.map(0x1000,4096,6);g.map(0x3000,4096,5);
            g.process_param=0x1100;g.write(0x1100,0x34,4);g.write(0x1104,0x32505350,4);
            g.write(0x110c,0x03740011,4);g.write(0x1118,0x1130,4);g.write(0x1130,0x18000,4);
            g.write(0x1114,0x1140,4);g.write(0x1140,mode==LaunchCase::defaults?0xffffffffu:0x100000f3u,4);
            if(mode==LaunchCase::defaults)g.write(0x1130,0,4);
            if(mode==LaunchCase::bad_stack)g.write(0x1130,0x2000000,4);
            g.modules.push_back(Module{"new",mode==LaunchCase::bad_entry?0x3005u:0x3001u,{}});
            auto& main=g.modules[0];main.code_base=0x3000;main.code_size=4;
            main.execute=[](Machine& machine,Cpu& cpu,unsigned){
                const auto& k=*machine.kernel_objects;
                if(cpu.r[15]==0x3003){
                    check(!cpu.r[0]&&!machine.read(0x1a30,4)&&machine.read(0x1a00,4)==0x6543210&&
                          machine.modules.at(4).state==ModuleState::started&&machine.modules.at(4).references==1&&
                          k.system_modules.at(0x80000008).references==1&&k.module_starts.empty(),
                          "demand module releases its caller only after returning status in the child");
                    const auto& plugin=machine.modules.at(5);
                    if(plugin.state==ModuleState::mapped){
                        constexpr char path[]="vs0:/sys/external/plugin.suprx";
                        std::memcpy(machine.ptr(0x1d00,sizeof(path),true),path,sizeof(path));
                        machine.write(0x1d40,4,4);
                        cpu.r[0]=0x1d00;cpu.r[1]=0;cpu.r[2]=0x1d40;cpu.r[15]=0x3450;
                        check(machine.service(cpu)&&int(cpu.r[0])==plugin.uid&&plugin.state==ModuleState::loaded&&
                              !plugin.instructions&&k.module_loader_process.at(5)==k.memory_process,
                              "loading an inventory path with a root separator assigns a local UID without starting");
                        machine.write(0x1d58,0x1d60,4);
                        cpu.r[1]=0;cpu.r[2]=0;cpu.r[3]=0x1d50;cpu.r[14]=0x3003;cpu.r[15]=0x3454;
                        check(machine.service(cpu)&&plugin.state==ModuleState::starting&&
                              machine.threads.at(machine.current).state==Thread::waiting,"separate module start waits");
                        cpu.instructions++;return;
                    }
                    check(plugin.state==ModuleState::started&&plugin.instructions==1&&!machine.read(0x1d60,4),
                          "the caller resumes after the plugin returned to its own LibKernel");
                    auto loaded=[&](uint32_t id){cpu.r[0]=id;cpu.r[15]=0x3440;check(machine.service(cpu),"system module query");return cpu.r[0];};
                    check(loaded(4)==0x805a1001u&&loaded(0x56)==0xc05a1000u&&loaded(0xffff)==0xc05a1000u,
                          "an unloaded public ID is 0x805a1001 and IDs above 0x55 are 0xc05a1000");
                    machine.imports.insert_or_assign(0x3444,Import{0x3444,0x03fcf19d,0x09a4af1d,"sceSysmoduleIsLoadedInternal"});
                    auto internal=[&](uint32_t id){cpu.r[0]=id;cpu.r[15]=0x3444;check(machine.service(cpu),"internal module query");return cpu.r[0];};
                    check(!internal(0x80000008u)&&!internal(0xc0000008u)&&internal(4)==0x805a1001u&&internal(0x8000002au)==0xc05a1000u&&internal(0x56)==0xc05a1000u,
                          "the internal query reaches both tables with their own limits");
                    bool unknown=false;try{loaded(5);}catch(const Fault&){unknown=true;}
                    check(unknown,"an ID without a prepared provider stops");
                    cpu.r[0]=4;cpu.r[15]=0x3458;
                    check(machine.service(cpu)&&!cpu.r[0]&&machine.modules.at(4).references==3&&plugin.references==2&&
                          k.system_modules.at(4).references==1,"a public module list retains shared dependencies in order");
                    check(!loaded(4)&&!loaded(0x10004),"a loaded public ID is 0, from the low 16 bits");
                    cpu.r[0]=4;cpu.r[15]=0x3458;
                    check(machine.service(cpu)&&!cpu.r[0]&&machine.modules.at(4).references==3&&plugin.references==2&&
                          k.system_modules.at(4).references==2,"a second load retains only the public ID");
                    {
                        auto& process=machine.kernel_objects->processes.at(int(k.thread_process.at(machine.current)));const auto auth=process.auth_id;const auto capability=process.capability;
                        machine.kernel_objects->system_modules.at(4).flags=4;process.capability.emplace();
                        const auto load=[&](uint64_t id){process.auth_id=id;cpu.r[0]=4;cpu.r[15]=0x3458;machine.service(cpu);return cpu.r[0];};
                        check(load(0x2100000000000001ull)==0xc05a1000u&&k.system_modules.at(4).references==2&&!load(0x2f00000000000002ull)&&
                              k.system_modules.at(4).references==3,"a game program cannot load an ID reserved for system and non-game programs");
                        machine.kernel_objects->system_modules.at(4).flags=0x21;
                        check(load(0x2f00000000000002ull)==0xc05a1000u&&loaded(4)==0xc05a1000u&&internal(4)==0xc05a1000u,"only a development console has the IDs with flag 0x20");
                        machine.kernel_objects->system_modules.at(4).flags=1;machine.kernel_objects->system_modules.at(4).references=2;process.auth_id=auth;process.capability=capability;
                    }
                    for(auto id:{0x80000008u,0xc0000008u}){
                        cpu.r[0]=id;cpu.r[15]=0x3458;
                        bool blocked=false;try{machine.service(cpu);}catch(const Fault&){blocked=true;}
                        check(blocked&&k.system_modules.at(0x80000008).references==1,"an internal ID cannot use the public loader");
                    }
                    cpu.r[0]=0x80000008;cpu.r[1]=0xffffffff;cpu.r[2]=0xffffffff;cpu.r[3]=0xffffffff;cpu.r[15]=0x3490;
                    check(machine.service(cpu)&&!cpu.r[0]&&k.system_modules.at(0x80000008).references==2&&
                          machine.modules.at(4).references==3,"internal load without arguments only retains the ID");
                    const auto waiter=int(machine.read(0x1c40,4));
                    check(machine.threads.at(waiter).state==Thread::waiting&&k.lw_waiters.at(waiter).mutex_work==0x1400&&
                          !machine.read(0x1400,4),"waiting releases the child's private mutex");
                    cpu.r[0]=0x1c00;cpu.r[15]=0x342c;
                    check(machine.service(cpu)&&!cpu.r[0]&&machine.threads.at(waiter).state==Thread::ready&&!machine.read(0x1400,4),
                          "signal only wakes the user thread");
                    resume_light_wait(machine,machine.threads.at(waiter));
                    check(k.lw_waiters.empty()&&machine.read(0x1400,4)==uint32_t(waiter)&&machine.read(0x1408,4)==1,
                          "the user thread reacquires the private mutex before it resumes");
                    cpu.instructions++;machine.running=false;return;
                }
                check(k.path_launch&&k.applications[1]->main_started&&machine.current==k.processes.at(k.memory_process).main_thread&&
                      machine.modules.front().state==ModuleState::started&&machine.modules.at(1).state==ModuleState::started&&
                      !cpu.r[0]&&!cpu.r[1]&&cpu.r[15]==0x3001&&machine.read(0x1101,1)==0xcd,
                      "main executes only after the final successful initializer, without synthetic arguments");
                cpu.r[0]=0;cpu.r[1]=0x1580;cpu.r[2]=0x1540;cpu.r[15]=0x3250;
                check(machine.service(cpu)&&!cpu.r[0]&&machine.read(0x15b8,4)==1&&machine.read(0x15bc,4)==1,
                      "the child reports active and started separately");
                machine.write(0x1a00,0x6543210,4);machine.write(0x1a14,0x1234567,4);
                machine.write(0x1a24,0x1a30,4);machine.write(0x1a30,0xffffffffu,4);
                cpu.r[0]=0x80000008;cpu.r[1]=24;cpu.r[2]=0x1a00;cpu.r[3]=0x1a20;cpu.r[14]=0x3003;cpu.r[15]=0x3404;
                machine.write(0x1a20,0x11,4);
                check(machine.service(cpu)&&cpu.r[0]==0xc05a10feu,"module start flags other than 0x10 are refused");
                machine.write(0x1a20,0x10,4);cpu.r[0]=0x80000008;cpu.r[1]=24;cpu.r[2]=0x1a00;cpu.r[3]=0x1a20;cpu.r[15]=0x3404;
                check(machine.service(cpu)&&machine.threads.at(machine.current).state==Thread::waiting&&
                      machine.read(0x1a30,4)==0xffffffffu,"the requester waits with no early status write");
                cpu.instructions++;
            };
            if(mode==LaunchCase::preload||mode==LaunchCase::services){
                g.modules.push_back(Module{"later",0x3201,{}});
                g.modules.push_back(Module{"first",0x3101,{}});
                g.modules.push_back(Module{"no_entry",0,{}});
                g.modules[3].code_base=0x3300;g.modules[3].code_size=4;
                g.modules[3].execute=[](Machine&,Cpu&,unsigned){check(false,"entryless module needs no worker");};
                g.modules[1].dependency=g.modules[2].dependency=g.modules[3].dependency=true;
                g.modules[1].code_base=0x3200;g.modules[1].code_size=4;
                g.modules[1].execute=[](Machine& machine,Cpu& cpu,unsigned){
                    const auto& proc=machine.kernel_objects->processes.at(machine.kernel_objects->memory_process);
                    if(proc.dialog_threads.contains(machine.current)){
                        check(cpu.r[15]==0x3201&&!cpu.r[0]&&!cpu.r[1]&&machine.read(cpu.tls+4,4)==uint32_t(machine.current)&&
                              machine.threads.at(machine.current).priority==156,"scheduled dialog worker has its own TLS and full-game priority");
                        machine.write(0x1103,0x5a,1);cpu.instructions++;cpu.r[15]=0x3214;
                        check(machine.service(cpu),"dialog worker exits without completing its module initializer");
                        return;
                    }
                    if(cpu.r[15]==0x3203){
                        check(!cpu.r[0]&&!machine.threads.at(machine.current).wake&&
                              machine.read(0x1410,4)==uint32_t(machine.lwmutexes.at(0x1400)),
                              "delayed worker resumes in the same child address space");
                        machine.write(0x1101,0xcd,1);cpu.instructions++;cpu.r[15]=0x3214;
                        check(machine.service(cpu),"second worker exits through child LibKernel");
                        return;
                    }
                    check(machine.modules[2].state==ModuleState::started&&machine.modules[2].references==1&&
                          machine.modules[3].state==ModuleState::started&&machine.modules[3].references==1&&
                          machine.modules[1].state==ModuleState::starting&&machine.read(0x1100,1)==0xab&&
                          machine.read(0x1110,4)!=cpu.tls&&!cpu.r[0]&&!cpu.r[1]&&cpu.r[14]==0x3101&&machine.threads.at(machine.current).stack_size==0x4000,
                          "second initializer follows the first in child memory with a fresh context");
                    cpu.r[0]=0x1400;cpu.r[1]=0x1308;cpu.r[2]=2;cpu.r[3]=0x1340;cpu.r[15]=0x3218;
                    check(machine.service(cpu)&&!cpu.r[0]&&machine.read(0x1410,4)==uint32_t(machine.lwmutexes.at(0x1400)),
                          "second initializer creates a private lwmutex at a shared virtual address");
                    auto& handles=machine.kernel_objects->semaphore_handles;
                    check(handles.empty(),"Shell open handles do not enter the child");
                    cpu.r[0]=0x1500;cpu.r[15]=0x3224;
                    check(machine.service(cpu)&&cpu.r[0]==0x8002450au&&handles.empty(),
                          "unpublished semaphore cannot produce a handle");
                    std::memcpy(machine.ptr(0x1500,10,true),"published",10);
                    cpu.r[0]=0x1500;cpu.r[15]=0x3224;
                    check(machine.service(cpu)&&handles.at(int(cpu.r[0]))==43,
                          "child opens the published semaphore by name");
                    cpu.r[0]=0x1500;cpu.r[1]=0x30;cpu.r[15]=0x3228;
                    check(machine.service(cpu)&&int(cpu.r[0])>0,"child obtains a writable view");
                    cpu.r[1]=0x1510;cpu.r[15]=0x322c;
                    check(machine.service(cpu)&&!cpu.r[0]&&machine.read(machine.read(0x1510,4),4)==0x1234,
                          "view resolves the publisher even with a different private mapping at that address");
                    cpu.r[15]=0x3230;
                    check(machine.service(cpu)&&cpu.r[0]==1,"child queries its own full-game budget");
                    cpu.r[15]=0x329c;cpu.r[0]=1;cpu.r[1]=0xffffffffu;
                    check(machine.service(cpu)&&cpu.r[0]==0x80020012u,"retail subbudget query rejects before dereferencing output");
                    cpu.r[15]=0x328c;
                    check(machine.service(cpu)&&!cpu.r[0],"system process identity is distinct from its full-game budget");
                    cpu.r[15]=0x32a0;cpu.r[0]=uint32_t(*machine.kernel_objects->shell_pid);
                    check(machine.service(cpu)&&!cpu.r[0],"child asks whether the running shell crashed");
                    cpu.r[15]=0x3290;cpu.r[0]=0x1920;cpu.r[1]=0x1924;
                    check(machine.service(cpu)&&!cpu.r[0]&&machine.read(0x1920,4)==960&&machine.read(0x1924,4)==544&&
                          proc.sysroot_title_id=="TEST00001"&&proc.display_flags==0,"Path4 metadata supplies the display query");
                    cpu.r[15]=0x3294;cpu.r[0]=0;cpu.r[1]=0x0e208060u;cpu.r[2]=0x20000;cpu.r[3]=0;
                    check(machine.service(cpu)&&proc.dialog_blocks.at(int(cpu.r[0]))==0x20000&&
                          machine.blocks.at(int(cpu.r[0])).second==0x20000,"dialog block is local and charged to the partition");
                    cpu.r[15]=0x3298;cpu.r[0]=1;
                    check(machine.service(cpu)&&!cpu.r[0]&&proc.dialog_lease_limit==1,"lease limit belongs to the active process");
                    cpu.r[15]=0x3298;cpu.r[0]=0x801;
                    check(machine.service(cpu)&&cpu.r[0]==0x80024b0bu&&proc.dialog_lease_limit==1,
                          "invalid lease size leaves the accepted limit unchanged");
                    cpu.r[15]=0x327c;
                    check(machine.service(cpu)&&cpu.r[0]==1,"full-game descriptor includes common dialog memory");
                    auto title=[&](uint32_t capacity,uint32_t out=0x1900){
                        machine.write(0x1910,capacity,4);cpu.r[0]=0;cpu.r[1]=12;cpu.r[2]=out;cpu.r[3]=0x1910;cpu.r[15]=0x3280;
                        machine.service(cpu);return cpu.r[0];
                    };
                    std::memset(machine.ptr(0x1900,11,true),0xff,11);
                    check(!title(10)&&machine.string(0x1900)=="TEST00001"&&machine.read(0x190a,1)==0xff,
                          "AppMgr returns the current process title ID and terminator only");
                    check(title(9)==0x80801000u&&!machine.read(0x1900,1)&&machine.read(0x1901,1)=='E'&&
                          title(10,0)==0x80800001u,"AppMgr handles short title and null output");
                    cpu.r[15]=0x3234;
                    check(machine.service(cpu)&&cpu.r[0]==uint32_t(machine.kernel_objects->path_launch->staged_pid)&&cpu.r[0]!=1,
                          "child sees its own PID during preload");
                    cpu.r[0]=0x1500;cpu.r[1]=0x2000;cpu.r[2]=0;cpu.r[3]=0;cpu.r[15]=0x3238;
                    check(machine.service(cpu)&&int(cpu.r[0])>0&&
                          machine.mutexes.at(int(cpu.r[0])).process==uint32_t(machine.kernel_objects->path_launch->staged_pid),
                          "private mutex belongs to the child process");
                    const auto uid=cpu.r[0];
                    cpu.r[1]=1;cpu.r[2]=0;cpu.r[15]=0x3248;
                    check(machine.service(cpu)&&!cpu.r[0]&&machine.mutexes.at(int(uid)).owner==machine.current,
                          "preload worker acquires its own private mutex");
                    cpu.r[0]=uid;cpu.r[1]=1;cpu.r[15]=0x324c;
                    check(machine.service(cpu)&&!cpu.r[0]&&!machine.mutexes.at(int(uid)).owner,
                          "preload worker releases its own private mutex");
                    std::memcpy(machine.ptr(0x1520,7,true),"upload",7);
                    machine.write(0x1540,32,4);machine.write(0x1548,0x3203,4);
                    cpu.r[0]=0x1520;cpu.r[1]=0x40;cpu.r[2]=0x83;cpu.r[3]=0x1540;cpu.r[15]=0x323c;
                    check(machine.service(cpu)&&int(cpu.r[0])>0&&machine.kernel_objects->message_pipes.at(int(cpu.r[0])).caller==0x3203,
                          "preload publishes its message pipe and preserves the caller");
                    machine.write(0x1540,1,4);
                    cpu.r[0]=0x1520;cpu.r[1]=0;cpu.r[2]=0;cpu.r[3]=0x1540;cpu.r[15]=0x3240;
                    check(machine.service(cpu)&&machine.kernel_objects->semaphore_creators.contains(int(cpu.r[0]))&&
                          !machine.kernel_objects->semaphore_creators.contains(43),"only the child's direct semaphore UID is active");
                    auto& kernel=*machine.kernel_objects;const auto pid=kernel.path_launch->staged_pid;
                    cpu.r[0]=0x1520;cpu.r[15]=0x3254;
                    check(machine.service(cpu)&&cpu.r[0]==uint32_t(pid),"pipe lookup returns the publishing PID");
                    cpu.r[0]=0x1520;cpu.r[15]=0x3258;
                    check(machine.service(cpu)&&kernel.message_pipe_handles.contains(int(cpu.r[0])),"child opens its own published pipe");
                    cpu.r[0]=0;cpu.r[15]=0x325c;
                    check(machine.service(cpu)&&!cpu.r[0]&&kernel.processes.at(pid).power_locks==1&&
                          !kernel.processes.at(1).power_locks&&kernel.power_locks==1,"power lock belongs to the child");
                    cpu.r[0]=0;cpu.r[15]=0x3260;
                    check(machine.service(cpu)&&!cpu.r[0]&&!kernel.processes.at(pid).power_locks&&!kernel.power_locks,
                          "child power lock balances the shared suspend counter");
                    std::memcpy(machine.ptr(0x1520,6,true),"event",6);
                    cpu.r[0]=0x1520;cpu.r[1]=0x1080;cpu.r[2]=0;cpu.r[3]=0;cpu.r[15]=0x3244;
                    check(machine.service(cpu)&&int(cpu.r[0])>0&&
                          machine.kernel_objects->event_flags.at(int(cpu.r[0])).creator==uint32_t(machine.kernel_objects->path_launch->staged_pid),
                          "the child owns the event flag it publishes");
                    cpu.r[0]=0;cpu.r[1]=0x1580;cpu.r[2]=0x1540;cpu.r[15]=0x3250;
                    check(machine.service(cpu)&&!cpu.r[0]&&machine.read(0x15b0,4)==0x1004&&
                          machine.read(0x15b4,4)==uint32_t(machine.kernel_objects->path_launch->staged_pid)&&
                          machine.read(0x15b8,4)==1&&!machine.read(0x15bc,4),
                          "active app status selects the child PID before process startup finishes");
                    cpu.r[15]=0x321c;
                    check(machine.service(cpu)&&!cpu.r[0],"motion readiness is read from the shared device");
                    machine.write(0x1920,0x18,4);machine.write(0x1924,0x10000,4);machine.write(0x1930,0x1940,4);
                    machine.write(0x1940,0x1c,4);machine.write(0x1944,6,4);
                    machine.write(0x194c,0x0e20d060,4);machine.write(0x1950,0x0e20d060,4);
                    cpu.r[0]=0x1520;cpu.r[1]=0x3201;cpu.r[2]=0x100000fc;cpu.r[3]=0x1920;cpu.r[15]=0x3284;
                    check(machine.service(cpu)&&proc.dialog_threads.contains(int(cpu.r[0]))&&
                          machine.threads.at(int(cpu.r[0])).state==Thread::dormant,"creation reserves a private dialog stack and TLS");
                    const int user=int(cpu.r[0]);
                    cpu.r[1]=0;cpu.r[2]=0;cpu.r[15]=0x3288;
                    check(machine.service(cpu)&&!cpu.r[0]&&machine.threads.at(user).state==Thread::ready&&
                          machine.threads.at(proc.main_thread).state==Thread::dormant,"user start never releases the dormant main");
                    cpu.r[0]=200;cpu.r[14]=0x3203;cpu.r[15]=0x3220;cpu.instructions++;
                    check(machine.service(cpu)&&machine.threads.at(machine.current).state==Thread::waiting,
                          "initializer yields while waiting for a motion device");
                };
                register_module_path(g,2,"os0:us/first.suprx",false);
                register_module_path(g,3,"os0:us/no_entry.suprx",false);
                register_module_path(g,1,"os0:us/later.suprx",false);
                if(mode!=LaunchCase::services)g.imports.emplace(0x3000,Import{0x3000,1,0x56c2e8ff,"_sceKernelRegisterLibkernelAddresses"});
                if(mode==LaunchCase::services){
                    g.modules.push_back(Module{"demand",0x3401,{}});
                    auto& demand=g.modules.back();demand.dependency=true;demand.code_base=0x3400;demand.code_size=4;
                    demand.execute=[](Machine& machine,Cpu& cpu,unsigned){
                        const auto& k=*machine.kernel_objects;
                        if(cpu.r[15]==0x3401){
                            check(k.processes.at(k.memory_process).dialog_threads.contains(machine.current),
                                  "start flag 0x10 runs the initializer on a common dialog thread");
                            // A dialog thread takes the game priority base, or the system one when it may run on core 3.
                            machine.imports.emplace(0x35f4,Import{0x35f4,0x859a24b1,0xbd0139f2,"sceKernelChangeThreadPriority"});
                            auto& thread=machine.threads.at(machine.current);const auto saved=cpu;const int initial=thread.priority;
                            const uint32_t core=cpu.tls+36,cores=machine.read(core,4);
                            const auto change=[&]{cpu.r[15]=0x35f4;cpu.r[0]=0;cpu.r[1]=0x100000f6;check(machine.service(cpu)&&!cpu.r[0],"change dialog thread priority");return thread.priority;};
                            machine.write(core,cores&~0x80000u,4);const bool game=change()==0x96;
                            machine.write(core,cores|0x80000u,4);thread.priority=0x5c;const bool system=change()==0x56;
                            check(game&&system,"a dialog thread's relative priority follows its cores");
                            machine.write(core,cores,4);machine.write(cpu.tls+32,uint32_t(initial),4);thread.priority=initial;cpu=saved;
                        }
                        if(cpu.r[15]==0x3403){
                            check(k.processes.at(k.memory_process).ordinary_threads.contains(machine.current)&&
                                  machine.threads.at(machine.current).stack_size==4096&&!cpu.r[0]&&!cpu.r[1],
                                  "ordinary user worker starts with its own page and no arguments");
                            machine.imports.emplace(0x35f0,Import{0x35f0,0x859a24b1,0xbd0139f2,"sceKernelChangeThreadPriority"});
                            auto change=[&](int id,uint32_t priority){
                                cpu.r[15]=0x35f0;cpu.r[0]=uint32_t(id);cpu.r[1]=priority;
                                check(machine.service(cpu),"change ordinary worker priority");return cpu.r[0];
                            };
                            const auto& thread=machine.threads.at(machine.current);
                            check(change(1,0x100000f6)==0xc0028021u&&change(0,0x10000120)==0x80028023u,
                                  "a child must address a local thread with a legal relative value");
                            check(!change(machine.current,0x100000f6)&&thread.priority==0x96&&
                                  !change(0,0x100000e0)&&thread.priority==0x80,
                                  "ordinary full-game workers use the game priority base for explicit and current UID");
                            cpu.r[0]=0x1400;cpu.r[1]=1;cpu.r[2]=0;cpu.r[15]=0x3434;
                            check(machine.service(cpu)&&!cpu.r[0],"user thread locks child work area");
                            // A stray work area is an error for the caller, found by the UID at +16 and then by its address.
                            const auto stray=[&](uint32_t work,uint32_t uid,uint32_t count){
                                if(work!=0x1400)machine.write(0x1450,uid,4);
                                cpu.r[0]=work;cpu.r[1]=count;cpu.r[2]=0;cpu.r[15]=0x3434;check(machine.service(cpu),"lock a stray work area");return cpu.r[0];
                            };
                            const uint32_t before=machine.read(0x1450,4),uid=machine.read(0x1410,4);
                            check(stray(0,before,1)==0x80020006u&&stray(0x1440,0,1)==0xc0028181u&&stray(0x1440,0x3f800000,1)==0xc0028181u&&
                                  stray(0x1440,uid,1)==0xc0020006u&&stray(0x1400,0,0)==0x8002000fu&&machine.read(0x1410,4)==uid,"invalid lwmutex work areas return the kernel errors");
                            machine.write(0x1450,before,4);
                            cpu.r[0]=0x1c00;cpu.r[1]=0;cpu.r[15]=0x3438;
                            check(machine.service(cpu)&&!cpu.r[0],"user thread waits on local condition");
                            cpu.instructions++;return;
                        }
                        check(k.memory_process!=1&&k.thread_process.at(machine.current)==k.memory_process&&
                              machine.modules.at(4).state==ModuleState::starting&&cpu.r[0]==24&&cpu.r[1]==cpu.r[13]&&
                              machine.threads.at(machine.current).stack_size==0x4000&&machine.read(cpu.r[1],4)==0x6543210&&
                              machine.read(cpu.r[1]+20,4)==0x1234567,"system module worker receives its own argument copy");
                        machine.write(cpu.r[1],0,4);
                        machine.write(0x1c00,0x41ab,4);
                        cpu.r[0]=0x1c00;cpu.r[15]=0x342c;
                        check(machine.service(cpu)&&cpu.r[0]==0xc00281c1u,"copied Shell condition UID is foreign");
                        auto create=[&](){
                            machine.write(0x1c20,0x1400,4);
                            cpu.r[0]=0x1c00;cpu.r[1]=0x1308;cpu.r[2]=0x2000;cpu.r[3]=0x1c20;cpu.r[15]=0x3428;
                            check(machine.service(cpu)&&!cpu.r[0]&&machine.read(0x1c04,4)==uint32_t(machine.lwmutexes.at(0x1400)),
                                  "condition belongs to the caller's private mutex");
                        };
                        create();cpu.r[0]=0x1c00;cpu.r[15]=0x342c;
                        check(machine.service(cpu)&&!cpu.r[0],"signal a local condition with no waiters");
                        cpu.r[0]=0x1c00;cpu.r[15]=0x3430;
                        check(machine.service(cpu)&&!cpu.r[0]&&k.lwconds.empty(),"delete the local condition only");
                        create();
                        machine.write(0x1c30,24,4);machine.write(0x1c34,4096,4);
                        cpu.r[0]=0x1308;cpu.r[1]=0x3403;cpu.r[2]=0x100000e0;cpu.r[3]=0x1c30;cpu.r[15]=0x3284;
                        check(machine.service(cpu)&&int(cpu.r[0])>0&&machine.threads.at(int(cpu.r[0])).state==Thread::dormant,
                              "create a normal user thread after preload");
                        machine.write(0x1c40,cpu.r[0],4);cpu.r[1]=0;cpu.r[2]=0;cpu.r[15]=0x3288;
                        check(machine.service(cpu)&&!cpu.r[0],"request child user worker startup");
                        const auto published=k.named_blocks.size(),allocated=machine.blocks.size();
                        cpu.r[15]=0x3294;cpu.r[0]=0;cpu.r[1]=0x0c20d060u;cpu.r[2]=0x3000;cpu.r[3]=0x1b00;
                        bool rejected=false;try{machine.service(cpu);}catch(const Fault&){rejected=true;}
                        check(rejected&&machine.blocks.size()==allocated,"child cannot publish an unaudited allocation");
                        cpu.r[3]=0;
                        check(machine.service(cpu)&&machine.blocks.size()==allocated+1&&k.named_blocks.size()==published,
                              "child system module has private user memory");
                        machine.write(0x1a44,cpu.r[0],4);cpu.r[15]=0x322c;cpu.r[1]=0x1a48;
                        check(machine.service(cpu)&&!cpu.r[0]&&machine.read(0x1a48,4)>=0x90000000u,
                              "block base resolved inside the calling image");
                        auto query=[&](uint32_t stub,uint32_t key){
                            cpu.r[0]=key;cpu.r[1]=0x1a50;cpu.r[15]=stub;
                            check(machine.service(cpu),"child profile query");return cpu.r[0];
                        };
                        check(!query(0x3414,42)&&machine.read(0x1a50,4)==12&&
                              !query(0x3418,0x1a58)&&machine.read(0x1a5c,4)==1&&
                              machine.read(0x1a58,4)==uint32_t(machine.microseconds),
                              "the same console registry and clock write to the selected image");
                        check(query(0x341c,0)==0x10000&&!query(0x3420,0)&&query(0x3424,2)==1,
                              "model, program class and capability are queried by the system worker");
                        auto& permission=machine.kernel_objects->processes.at(k.memory_process).capability->at(0);
                        permission=0;
                        check(query(0x3424,2)==0x80010058u,"VshBridge checks child capability separately");
                        permission=0x40;
                        check(!query(0x345c,14)&&query(0x345c,16)==0x80010016u&&
                              k.io_thread_priorities.at(machine.current)==14,"worker I/O priority is thread-local and bounded");
                        machine.write(0x1d70,0x12345678,4);
                        cpu.r[0]=0xffffffffu;cpu.r[1]=0x14;cpu.r[2]=0x1d70;cpu.r[3]=3;cpu.r[15]=0x3460;
                        check(machine.service(cpu)&&cpu.r[0]==uint32_t(-22)&&machine.read(0x1d70,4)==0x12345678,
                              "network bootstrap refuses a short output");
                        cpu.r[0]=0xffffffffu;cpu.r[3]=4;cpu.r[15]=0x3460;
                        check(machine.service(cpu)&&!cpu.r[0],"libnet bootstrap runs in the child image");
                        cpu.r[0]=0xffffffffu;cpu.r[1]=0x20000020;cpu.r[15]=0x3460;
                        bool denied=false;try{machine.service(cpu);}catch(const Fault&){denied=true;}
                        check(denied,"libnet seed does not grant other network controls");
                        auto call=[&](uint32_t stub,uint32_t a,uint32_t b=0,uint32_t c=0,uint32_t d=0){
                            cpu.r[0]=a;cpu.r[1]=b;cpu.r[2]=c;cpu.r[3]=d;cpu.r[15]=stub;
                            check(machine.service(cpu),"child service binding");return cpu.r[0];
                        };
                        const auto flag=call(0x3244,0x1520,0,2);
                        machine.write(0x1e00,0x1e10,4);
                        check(!call(0x3464,flag,1)&&!call(0x3468,flag,1,5,0x1e00)&&machine.read(0x1e10,4)==3&&
                              call(0x346c,flag,1,1,0x1e10)==0x800280e3u&&machine.read(0x1e10,4)==2,
                              "wait reports pre-clear pattern and poll reports remaining bits in child memory");
                        check(!call(0x3470,flag,0)&&!call(0x3474,flag)&&call(0x3464,flag,1)==0xc00280e1u,
                              "deleted event flags no longer signal");
                        check(!call(0x348c,0)&&k.gcauth_adhoc_bb224.has_value()&&!call(0x348c,0),
                              "NetCtl reuses the console's existing kernel context");
                        const auto fd=call(0x3478,0x1520,2,6);
                        check(fd<128&&int(k.net.sockets.at(int(fd)).owner)==k.memory_process&&call(0x347c,0)==1&&
                              call(0x3480,fd,0x802450c9u,0)==uint32_t(-14)&&!call(0x3484,fd)&&
                              !call(0x3488,fd)&&call(0x3488,fd)==uint32_t(-9),
                              "the process owns its full-game socket and sees the console loopback");
                        cpu.r[15]=0x3408;check(machine.service(cpu)&&cpu.r[0],"child stdout registered");
                        const auto out=cpu.r[0];machine.write(0x1a40,out,4);
                        cpu.r[15]=0x3408;check(machine.service(cpu)&&out==cpu.r[0],"stable child stdout");
                        cpu.r[15]=0x340c;check(machine.service(cpu)&&out!=cpu.r[0],"child stdin is independent");
                        cpu.r[15]=0x3410;check(machine.service(cpu)&&cpu.r[0]==0xffffffffu,"no extra debug terminal");
                        cpu.instructions++;cpu.r[0]=0;cpu.r[15]=0x3214;
                        check(machine.service(cpu),"demand module exits through the same child LibKernel");
                    };
                    register_module_path(g,4,"vs0:sys/external/demand.suprx",true);
                    g.modules.push_back(Module{"plugin",0x3501,{}});
                    auto& plugin=g.modules.back();plugin.dependency=true;plugin.code_base=0x3500;plugin.code_size=4;
                    plugin.execute=[](Machine& machine,Cpu& cpu,unsigned){
                        check(!cpu.r[0]&&!cpu.r[1]&&machine.modules.at(5).state==ModuleState::starting,
                              "a separately started plugin receives only its own arguments");
                        cpu.instructions++;cpu.r[15]=0x3214;check(machine.service(cpu),"plugin thread exit");
                    };
                    bool collision=false;try{register_module_path(g,5,"vs0:/sys/external/demand.suprx",true);}
                    catch(const Fault&){collision=true;}
                    check(collision,"alternate device root syntax cannot register a second provider");
                    register_module_path(g,5,"vs0:sys/external/plugin.suprx",true);
                    g.imports.emplace(0x3450,Import{0x3450,0xeaed1616,0xb4c5ef9e,"_sceKernelLoadModule"});
                    g.imports.emplace(0x3454,Import{0x3454,0xeaed1616,0x72cd301f,"_sceKernelStartModule"});
                    g.imports.emplace(0x345c,Import{0x345c,0xf2ff276e,0xb9c9c9cf,"sceIoSetThreadDefaultPriorityForSystem"});
                    g.imports.emplace(0x3464,Import{0x3464,0x859a24b1,0xec94dff7,"sceKernelSetEventFlag"});
                    g.imports.emplace(0x3468,Import{0x3468,0x859a24b1,0xfce2f728,"_sceKernelWaitEventFlag"});
                    g.imports.emplace(0x346c,Import{0x346c,0x859a24b1,0xdab1b1c8,"_sceKernelPollEventFlag"});
                    g.imports.emplace(0x3470,Import{0x3470,0x859a24b1,0x4cb87ca7,"sceKernelClearEventFlag"});
                    g.imports.emplace(0x3474,Import{0x3474,0x859a24b1,0x5840162c,"sceKernelDeleteEventFlag"});
                    g.imports.emplace(0x3478,Import{0x3478,0x2cbed2c6,0x81a120be,"sceNetSyscallSocket"});
                    g.imports.emplace(0x347c,Import{0x347c,0x2cbed2c6,0x878274ce,"sceNetSyscallGetIfList"});
                    g.imports.emplace(0x3480,Import{0x3480,0x2cbed2c6,0x310f0725,"sceNetSyscallIoctl"});
                    g.imports.emplace(0x3484,Import{0x3484,0x2cbed2c6,0x8c3fbc87,"sceNetSyscallIcmConnect"});
                    g.imports.emplace(0x3488,Import{0x3488,0x2cbed2c6,0x1ebc2e28,"sceNetSyscallClose"});
                    g.imports.emplace(0x3490,Import{0x3490,0x03fcf19d,0x2399bf45,"sceSysmoduleLoadModuleInternal"});
                    g.imports.emplace(0x348c,Import{0x348c,0x7b13bcf7,0x5ab126a7,"_sceSblGcAuthMgrAdhocBB224Init"});
                    g.imports.emplace(0x3460,Import{0x3460,0x2cbed2c6,0xea0c1b71,"sceNetSyscallControl"});
                    g.imports.emplace(0x3458,Import{0x3458,0x03fcf19d,0x79a0160a,"sceSysmoduleLoadModule"});
                    g.imports.emplace(0x3440,Import{0x3440,0x03fcf19d,0x53099b7a,"sceSysmoduleIsLoaded"});
                    const uint32_t shared[]={4,5,4};register_system_module(g,4,1,shared,3);
                    const uint32_t list[]={4};register_system_module(g,0x80000008,0x42,list,1);
                    g.imports.emplace(0x3414,Import{0x3414,0x0b351269,0x347c1bdb,"sceRegMgrSystemParamGetInt"});
                    g.imports.emplace(0x3418,Import{0x3418,0x3503487e,0x247ee33b,"_sceRtcGetCurrentTick"});
                    g.imports.emplace(0x341c,Import{0x341c,0x37fe725a,0xa2cb322f,"sceKernelGetModelForCDialog"});
                    g.imports.emplace(0x3420,Import{0x3420,0x8af17416,0x5f22e192,"sceAppMgrIsNonGameProgram"});
                    g.imports.emplace(0x3434,Import{0x3434,0x859a24b1,0x9c572180,"_sceKernelLockLwMutex"});
                    g.imports.emplace(0x3438,Import{0x3438,0x859a24b1,0x18c65756,"_sceKernelWaitLwCond"});
                    g.imports.emplace(0x3428,Import{0x3428,0x859a24b1,0x940b9ebe,"_sceKernelCreateLwCond"});
                    g.imports.emplace(0x342c,Import{0x342c,0x859a24b1,0xc37f6983,"_sceKernelSignalLwCond"});
                    g.imports.emplace(0x3430,Import{0x3430,0x859a24b1,0x75fcf058,"_sceKernelDeleteLwCond"});
                    g.imports.emplace(0x3424,Import{0x3424,0x35c5acd4,0x9b38eaec,"vshKernelCheckModelCapability"});
                    g.imports.emplace(0x3408,Import{0x3408,0x2dd91812,0xe5aa625c,"sceKernelGetStdout"});
                    g.imports.emplace(0x340c,Import{0x340c,0x2dd91812,0xc1727f59,"sceKernelGetStdin"});
                    g.imports.emplace(0x3410,Import{0x3410,0x2dd91812,0x2d635a00,"sceKernelGetExtraTty"});
                    g.imports.emplace(0x3404,Import{0x3404,0x03fcf19d,0xc3c26339,"sceSysmoduleLoadModuleInternalWithArg"});
                    g.imports.emplace(0x3204,Import{0x3204,0x2dd91812,0x56c2e8ff,"_sceKernelRegisterLibkernelAddresses"});
                    g.imports.emplace(0x3208,Import{0x3208,0x2dd91812,0x2f73d72f,"_sceKernelGetTimer5Reg"});
                    g.imports.emplace(0x320c,Import{0x320c,0xb07b6a3f,0xbf371a98,"_sceKernelBacktrace"});
                    g.imports.emplace(0x3210,Import{0x3210,0x2dd91812,0x2be3e066,"sceKernelGetProcessParam"});
                    g.imports.emplace(0x321c,Import{0x321c,0x1f766ac7,0xe8a3e48e,"sceMotionDevIsReady"});
                    g.map(0x5000,4096,6);
                    g.imports.emplace(0x3228,Import{0x3228,0x37fe725a,0x8eb8dfbb,"sceKernelOpenMemBlock"});
                    g.imports.emplace(0x323c,Import{0x323c,0x859a24b1,0x2aac8bfd,"_sceKernelCreateMsgPipeWithLR"});
                    g.imports.emplace(0x3248,Import{0x3248,0x859a24b1,0x7fa945ad,"_sceKernelLockMutex"});
                    g.imports.emplace(0x3254,Import{0x3254,0x859a24b1,0x70e2a6d2,"sceKernelGetMsgPipeCreatorId"});
                    g.imports.emplace(0x3258,Import{0x3258,0x859a24b1,0x0e1cb9f6,"sceKernelOpenMsgPipe"});
                    g.imports.emplace(0x325c,Import{0x325c,0x2dd91812,0x7aa73378,"sceKernelPowerLock"});
                    g.imports.emplace(0x3260,Import{0x3260,0x2dd91812,0x466c0cbd,"sceKernelPowerUnlock"});
                    g.imports.emplace(0x3250,Import{0x3250,0x8af17416,0x46998afc,"_sceAppMgrGetStatusByName"});
                    g.imports.emplace(0x324c,Import{0x324c,0x859a24b1,0x1a372ec8,"sceKernelUnlockMutex"});
                    g.imports.emplace(0x3244,Import{0x3244,0x859a24b1,0x38aa5e8e,"_sceKernelCreateEventFlag"});
                    g.imports.emplace(0x3240,Import{0x3240,0x859a24b1,0x0d76458e,"_sceKernelCreateSema"});
                    g.imports.emplace(0x3238,Import{0x3238,0x859a24b1,0x92667ae5,"_sceKernelCreateMutex"});
                    g.imports.emplace(0x329c,Import{0x329c,0x37fe725a,0x832b4a65,"sceKernelGetSubbudgetInfo"});
                    g.imports.emplace(0x328c,Import{0x328c,0x8af17416,0xfff8f7f0,"sceAppMgrIsGameProgram"});
                    g.imports.emplace(0x32a0,Import{0x32a0,0x8af17416,0xc648ea9b,"sceAppMgrIsPidShellAndCrashed"});
                    g.imports.emplace(0x3290,Import{0x3290,0x5ed8f994,0x2ebfc7cb,"_sceDisplayGetMaximumFrameBufResolution"});
                    g.imports.emplace(0x3294,Import{0x3294,0x37fe725a,0xb9d5ebde,"sceKernelAllocMemBlock"});
                    g.imports.emplace(0x3298,Import{0x3298,0x2dd91812,0xec8ddaad,"sceKernelCDialogSetLeaseLimit"});
                    g.imports.emplace(0x3284,Import{0x3284,0x859a24b1,0xc0faf6a3,"sceKernelCreateThreadForUser"});
                    g.imports.emplace(0x3288,Import{0x3288,0x859a24b1,0xc30b1745,"_sceKernelStartThread"});
                    g.imports.emplace(0x327c,Import{0x327c,0x2dd91812,0x143bc4d6,"sceKernelIsCDialogAvailable"});
                    g.imports.emplace(0x3280,Import{0x3280,0x8af17416,0xef34ca42,"_sceAppMgrAppParamGetString"});
                    g.imports.emplace(0x3234,Import{0x3234,0x859a24b1,0x9dcb4b7a,"sceKernelGetProcessId"});
                    g.imports.emplace(0x3230,Import{0x3230,0x2dd91812,0xce0f02f0,"sceKernelIsGameBudget"});
                    g.imports.emplace(0x322c,Import{0x322c,0x37fe725a,0xb8ef5818,"sceKernelGetMemBlockBase"});
                    g.imports.emplace(0x3224,Import{0x3224,0x859a24b1,0xcbe235c7,"sceKernelOpenSema"});
                    g.imports.emplace(0x3220,Import{0x3220,0x859a24b1,0x4b675d05,"sceKernelDelayThread"});
                    g.imports.emplace(0x3218,Import{0x3218,0x859a24b1,0x4bb3154a,"__sceKernelCreateLwMutex"});
                    g.imports.emplace(0x3214,Import{0x3214,0x5e8d0e22,0x0c8a38e1,"sceKernelExitThread"});
                }
                auto& first=g.modules[2];first.code_base=0x3100;first.code_size=4;
                first.execute=[](Machine& machine,Cpu& cpu,unsigned){
                    check(!cpu.r[0]&&!cpu.r[1]&&machine.threads.at(machine.current).stack_size==0x4000&&
                          machine.threads.at(machine.current).priority==160,"private ModuleMgr initializer context");
                    machine.write(0x1100,0xab,1);machine.write(0x1110,cpu.tls,4);cpu.instructions++;cpu.r[15]=0x3001;
                    if(machine.imports.contains(0x3204)){
                        auto call=[&](uint32_t pc,uint32_t arg){
                            cpu.r[15]=pc;cpu.r[0]=arg;check(machine.service(cpu),"private import");return cpu.r[0];
                        };
                        machine.write(0x1200,28,4);machine.write(0x1204,0x3101,4);
                        check(!call(0x3204,0x1200)&&!call(0x3208,0x1300),"child registers private trampolines and timer");
                        cpu.r[3]=0x1320;
                        check(call(0x320c,0)==0x80020008u&&call(0x3210,0)==0x1100,"retail backtrace denied and parameter local");
                        check(!call(0x3214,0),"child exits its own preload thread");return;
                    }
                    machine.service(cpu);
                    check(false,"unknown service must not fall back to a root binding");
                };
            }
        };
        if(scenario==LaunchCase::incomplete)register_process_image(m,path,[](Machine& g){g.map(0x1000,4096,6);});
        else if(scenario==LaunchCase::bad_entry)register_process_image(m,path,[](Machine& g){load_child(g,LaunchCase::bad_entry);});
        else if(scenario==LaunchCase::bad_stack)register_process_image(m,path,[](Machine& g){load_child(g,LaunchCase::bad_stack);});
        else if(scenario==LaunchCase::defaults)register_process_image(m,path,[](Machine& g){load_child(g,LaunchCase::defaults);});
        else if(services)register_process_image(m,path,[](Machine& g){load_child(g,LaunchCase::services);});
        else if(preload)register_process_image(m,path,[](Machine& g){load_child(g,LaunchCase::preload);});
        else register_process_image(m,path,[](Machine& g){load_child(g,LaunchCase::configured);});
        if(scenario==LaunchCase::replaced){
            k.vs0["vsh/example/second.self"].executable=true;
            register_process_image(m,"vs0:vsh/example/second.self",[](Machine& g){
                load_child(g,LaunchCase::configured);
                g.modules[0].execute=[](Machine& machine,Cpu& cpu,unsigned){
                    check(cpu.r[0]==5&&cpu.r[1]==cpu.r[13]&&!(cpu.r[13]&15)&&machine.string(cpu.r[1])=="-a"&&machine.string(cpu.r[1]+3)=="b",
                          "the next program receives the packed arguments on its stack");
                    cpu.instructions++;machine.threads.at(machine.current).state=Thread::waiting;
                };
                g.modules.push_back(Module{"first",0x3101,{}});
                auto& first=g.modules[1];first.dependency=true;first.code_base=0x3100;first.code_size=4;
                first.execute=[](Machine& machine,Cpu& cpu,unsigned){cpu.instructions++;cpu.r[0]=0;cpu.r[15]=0x3214;check(machine.service(cpu),"initializer exit");};
                g.imports.emplace(0x3214,Import{0x3214,0x5e8d0e22,0x0c8a38e1,"sceKernelExitThread"});
                register_module_path(g,1,"os0:us/first.suprx",false);
            });
        }
        m.native=[](Machine& g,Cpu& cpu,unsigned budget){g.dispatch(cpu,budget);};
        auto& shell=m.modules.front();shell.code_base=0x3000;shell.code_size=4;
        shell.execute=[](Machine& g,Cpu& cpu,unsigned){
            if(cpu.r[15]==0x3003){
                if(g.kernel_objects->path_launch->preload_thread){
                    check(!cpu.r[0]&&g.kernel_objects->memory_process==1&&g.read(0x1100,1)=='X'&&
                          !g.threads.at(g.kernel_objects->path_launch->preload_thread).cpu.instructions,
                          "Shell can run after activation signals the worker and before initialization finishes");
                    g.write(0x1102,'R',1);g.threads.at(g.current).state=Thread::waiting;
                    return;
                }
                check(g.kernel_objects->path_launch->replied&&cpu.r[0]==uint32_t(g.kernel_objects->path_launch->staged_pid),
                      "scheduler returns the PID at the original LR after adoption");
                if(g.imports.contains(0x3090)){
                    cpu.r[0]=0x1004;cpu.r[15]=0x3091;
                    check(g.service(cpu)&&g.kernel_objects->memory_process==1&&!g.kernel_objects->path_launch->preload_thread,
                          "activation waits until the shell native batch finishes");
                    return;
                }
                g.running=false;return;
            }
            cpu.r[14]=0x3003;
            cpu.r[0]=0x1100;cpu.r[1]=0x1300;cpu.r[2]=g.read(0x1408,4)?0x2000000:0;cpu.r[3]=0x1400;
            if(g.kernel_objects->applications[1]){cpu.r[0]=g.kernel_objects->applications[1]->id;cpu.r[1]=0x1100;}
            check(g.service(cpu)&&g.kernel_objects->processes.size()==1,"no image swap within native batch");
            g.write(0x1100,'X',1);
        };
        if(scenario==LaunchCase::reserved){
            // The Shell reserves the entry by name with a launch string, and the second stage starts that same entry.
            std::memcpy(m.ptr(0x1340,7,true),"page=3",7);
            m.imports.emplace(0x30c4,Import{0x30c4,0x8af17416,0x4c3b5bb8,"_sceAppMgrLaunchAppByNameForShell"});
            c.r[15]=0x30c5;c.r[0]=0x10000;c.r[1]=0x1300;c.r[2]=0x1340;c.r[3]=0x1400;
            check(m.service(c)&&c.r[0]==4&&k.shell_events.size()==1&&k.application_generation==1,"the entry is reserved before its image starts");
            k.shell_events.clear();
            m.imports.insert_or_assign(0x3000,Import{0x3000,0x8af17416,0xdedd2aed,"_sceAppMgrLaunchAppByName2ndStage"});
        }
        stopped=false;try{m.run(0x3001,2);}catch(const Fault&){stopped=true;}
        check(m.process_budget==ProcessBudget::other&&m.threads.at(1).priority==96&&k.processes.at(1).main_thread==1,
              "private process setup leaves the shell's budget and main thread intact");
        if(scenario==LaunchCase::incomplete||scenario==LaunchCase::bad_entry||scenario==LaunchCase::bad_stack){
            check(stopped&&k.path_launch&&!k.path_launch->startup&&k.memory_process==1&&k.processes.size()==1&&
                  k.thread_process.size()==1&&m.threads.size()==1&&m.next_id==3&&
                  !k.application_generation&&!k.applications[1]&&m.read(0x1100,1)=='X',
                  "invalid staged image leaves shell memory intact and consumes no application slot");
            continue;
        }
        if(preload){
            const bool started=services;
            check(stopped!=started&&k.path_launch&&k.path_launch->activation_caller==1&&k.memory_process==1&&
                  !k.native_batch&&m.threads.at(1).state==Thread::waiting&&
                  m.threads.at(1).cpu.r[15]==(scenario==LaunchCase::debug?0x3091u:0x3003u)&&
                  (m.read(0x1102,1)=='R')==(scenario!=LaunchCase::debug)&&
                  m.modules.size()==1&&m.imports.at(0x3000).nid==0x8fe4f651&&m.read(0x1100,1)=='X',
                  "activation replies only after scheduling and never leaks child memory");
            const auto pid=k.path_launch->staged_pid;
            const auto& process=k.processes.at(pid);
            check(k.applications[1]->main_started==started&&m.threads.at(process.main_thread).state==(started?Thread::ready:Thread::dormant)&&
                  m.threads.at(process.main_thread).cpu.instructions==3u*unsigned(started)&&
                  std::count_if(k.shell_events.begin(),k.shell_events.end(),[](const auto& ev){return ev[0]==0x12;})==int(started),
                  "only successful preload releases main and queues one startup event");
            if(scenario==LaunchCase::debug)
                check(!k.path_launch->preload_thread&&k.applications[1]->type==0x31&&
                      !k.running_applications[1]->flags&&k.display_owner[0][0]==-1,"unsupported library selection cannot activate");
            else{
                const auto id=k.path_launch->preload_thread;
                const auto& modules=process.address_space.modules;
                const auto expected=services?2u:0u;
                check(id&&k.thread_process.at(id)==pid&&m.threads.at(id).cpu.instructions==(expected?expected:1)&&
                      modules.at(2).instructions==1&&modules.at(2).state==(services?ModuleState::started:ModuleState::starting)&&
                      modules.at(2).uid<modules.at(3).uid&&modules.at(3).uid<modules.at(1).uid&&
                      !modules.at(3).instructions&&modules.at(1).instructions==(expected?expected+1:0)&&
                      process.address_space.memory.front().data[0x100]==0xab,
                      "only successful initializers advance the process preload list in table order");
                if(services)
                    check(modules.at(1).state==ModuleState::started&&modules.at(1).references==1&&
                          k.lwconds.at(0x1c00).uid==0x41ab&&process.address_space.lwconds.at(0x1c00).uid!=0x41ab&&
                          k.io_thread_priorities.empty()&&!m.read(0x1d70,4)&&
                          modules.at(4).instructions==2&&k.system_modules.empty()&&!m.read(0x1a30,4)&&
                          process.address_space.memory.front().data[0x101]==0xcd&&process.address_space.memory.front().data[0x103]==0x5a&&
                          process.dialog_threads.size()==1&&m.threads.at(*process.dialog_threads.begin()).state==Thread::exited&&
                          m.lwmutexes.at(0x1400)==42&&process.address_space.lwmutexes.at(0x1400)!=42,
                          "separate module workers finish in sequence and retain private writes");
                if(services)
                    check(m.semaphores.at(43).opens==2&&m.semaphores.at(43).count==1&&
                          k.semaphore_handles.size()==1&&k.semaphore_handles.at(44)==43&&
                          process.address_space.semaphore_handles.size()==1&&!process.address_space.semaphore_handles.contains(44),
                          "publishing shares the count and keeps each process handle private");
                if(services)
                    check(m.threads.at(id).state==Thread::exited&&process.address_space.timer_base==0xb0000000&&
                          !m.timer_base&&!m.libkernel_addresses[0]&&process.address_space.libkernel_addresses[0]==0x3101,
                          "preload exit does not carry the child timer or trampolines into Shell");
                check(k.applications[1]->type==(started?0x12u:0x32u)&&k.running_applications[1]->flags==1&&
                      k.display_owner[0]==std::array<int,2>{pid,1}&&k.display_owner[0]==k.display_owner[1],
                      "activation retains the shell overlay on each head");
                m.current=1;
                m.imports.emplace(0x34b8,Import{0x34b8,0x8af17416,0x63fac2a9,"sceAppMgrGetProcessIdByAppIdForShell"});
                const auto lookup_pid=[&](int app){
                    c.r[15]=0x34b8;c.r[0]=uint32_t(app);check(m.service(c),"Shell process lookup");return c.r[0];
                };
                check(lookup_pid(-2)==1&&lookup_pid(-4)==uint32_t(pid)&&lookup_pid(0x1004)==uint32_t(pid),
                      "process lookup resolves the caller, active application and exact application ID");
                check(lookup_pid(0x2004)==0x80802012u&&lookup_pid(-1)==0x80802012u,
                      "stale IDs and absent selectors have no PID");
                m.current=process.main_thread;
                check(lookup_pid(0x1004)==0x8080201fu,"only Shell can query application PIDs");
                m.current=1;
                m.imports.emplace(0x30f4,Import{0x30f4,0x8af17416,0xda66ae0e,"_sceAppMgrGetRunningAppIdListForShell"});
                auto list=[&](uint32_t limit,uint32_t bytes,uint32_t output=0x1b00){
                    m.write(0x1bf0,bytes,4);c.r[0]=output;c.r[1]=limit;c.r[2]=0x1bf0;c.r[15]=0x30f4;
                    m.service(c);return c.r[0];
                };
                std::memset(m.ptr(0x1b00,81,true),0xff,81);
                check(list(20,80)==unsigned(started)&&m.read(0x1b00,4)==(started?0x1004u:0u)&&
                      !m.read(0x1b4c,4)&&m.read(0x1b50,1)==0xff,"Shell list includes only started processes");
                if(services){
                    uint32_t child_output;std::memcpy(&child_output,process.address_space.memory.front().data.data()+0xa40,4);
                    m.imports.emplace(0x30f8,Import{0x30f8,0x2dd91812,0xe5aa625c,"sceKernelGetStdout"});
                    m.imports.emplace(0x30fc,Import{0x30fc,0xf2ff276e,0x34efd876,"sceIoWrite"});
                    c.r[15]=0x30f8;check(m.service(c)&&child_output&&c.r[0]!=child_output,"separate Shell stdout handle");
                    c.r[15]=0x30fc;c.r[0]=child_output;c.r[1]=0x1a40;c.r[2]=0;
                    bool refused=false;try{m.service(c);}catch(const Fault&){refused=true;}
                    check(refused,"Shell cannot write to another process's console descriptor");
                    uint32_t heap;std::memcpy(&heap,process.address_space.memory.front().data.data()+0xa44,4);
                    check(!m.blocks.contains(int(heap))&&process.address_space.blocks.at(int(heap)).second==0x3000,
                          "child private allocations are absent from Shell's block table");
                    check(list(21,84)==0x8002710bu&&m.read(0x1b00,4)==0x1004&&list(21,84,0)==0x80802016u,
                          "oversize and null Shell lists do not write");
                    m.write(0x1b00,0xffffffffu,4);
                    check(list(0,2)==1&&m.read(0x1b00,4)==0xffff1004u,"post-store count test and descriptor byte limit");
                    m.current=process.main_thread;
                    check(list(1,4)==0x8080201cu&&!m.read(0x1b00,4),"only Shell can list running applications");
                    m.current=1;
                    m.imports.emplace(0x30f0,Import{0x30f0,0x8af17416,0x55c60d20,"SceAppMgr"});
                    std::memset(m.ptr(0x1700,129,true),0xff,129);
                    c.r[15]=0x30f0;c.r[0]=0x1700;
                    check(m.service(c)&&!c.r[0]&&m.read(0x1708,4)==0xffffffffu&&!m.read(0x170c,4)&&
                          !m.read(0x177c,4)&&m.read(0x1780,1)==0xff,"activation alone does not establish a chat owner");
                    m.imports.emplace(0x30c4,Import{0x30c4,0x8af17416,0xdc7f8de5,"_sceAppMgrAppParamGetInt"});
                    auto attribute=[&](uint32_t target,uint32_t output=0x1700,uint32_t field=15){
                        c.r[0]=target;c.r[1]=field;c.r[2]=output;c.r[15]=0x30c4;m.service(c);return c.r[0];
                    };
                    m.write(0x1704,0xff,1);
                    check(!attribute(uint32_t(pid))&&m.read(0x1700,4)==0x1000&&m.read(0x1704,1)==0xff,
                          "Shell reads the verified child ATTRIBUTE with an exact four-byte copy");
                    check(!attribute(uint32_t(pid),0x1700,17)&&m.read(0x1700,4)==0x4021,
                          "selector 17 returns the independent ATTRIBUTE2 word");
                    check(attribute(0x12343)==0x80802012u&&!m.read(0x1700,4)&&attribute(uint32_t(pid),0)==0x80800001u,
                          "AppParamGetInt clears stale values on misses and checks null output");
                    m.current=process.main_thread;
                    k.registry_parameters.emplace(0x229142,"/CONFIG/SYSTEM/button_assign");
                    auto& minor=k.processes.at(pid).application_info->attribute_minor;
                    for(auto setting:{0u,1u}){
                        k.registry["/CONFIG/SYSTEM/button_assign"]=setting;
                        for(auto mode:{0u,1u,2u,3u}){
                            minor=mode|0x20;
                            check(!attribute(0,0x1700,16)&&m.read(0x1700,4)==(mode?unsigned(mode>=2):setting),
                                  "minor flags override the selected registry's button assignment");
                        }
                    }
                    minor=0;
                    check(attribute(uint32_t(pid))==0x80800009u,"only the Shell may query selector 15");
                    m.imports.emplace(0x30d8,Import{0x30d8,0x8af17416,0xd366aa44,"sceAppMgrSaveSafeMemory"});
                    m.imports.emplace(0x30dc,Import{0x30dc,0x8af17416,0xfaf3daaa,"sceAppMgrLoadSafeMemory"});
                    auto safe=[&](uint32_t at,uint32_t buffer,uint32_t size,uint32_t offset,uint32_t high=0){
                        c.r[0]=buffer;c.r[1]=size;c.r[2]=offset;c.r[3]=high;c.r[15]=at;m.service(c);return c.r[0];
                    };
                    m.write(0x1700,0x12345678,4);
                    check(safe(0x30d8,0x1700,4,0xfffc)==4&&process.safe_memory_changed&&safe(0x30dc,0x1704,4,0xfffc)==4&&m.read(0x1704,4)==0x12345678&&
                          safe(0x30dc,0,4,0)==0x80801001u&&safe(0x30dc,0x1700,4,0xfffd)==0x80801000u&&safe(0x30d8,0x1700,4,0,1)==0x80801000u,
                          "safe memory keeps the caller's bytes and bounds the 64-bit offset");
                    m.current=1;
                    k.registry["/CONFIG/SYSTEM/button_assign"]=1;const bool assigned=!attribute(1,0x1700,16)&&m.read(0x1700,4)==1;
                    k.registry["/CONFIG/SYSTEM/button_assign"]=0;
                    check(assigned&&!attribute(0,0x1700,16)&&!m.read(0x1700,4),"the Shell follows the registry's button assignment");
                    m.imports.emplace(0x30ac,Import{0x30ac,0x35c5acd4,0x74311638,"_vshKernelGetCompiledSdkVersionByPid"});
                    auto sdk_version=[&](uint32_t target){c.r[0]=target;c.r[1]=0x1700;c.r[15]=0x30ac;m.service(c);return c.r[0];};
                    check(!sdk_version(uint32_t(pid))&&m.read(0x1700,4)==*k.processes.at(pid).compiled_sdk&&sdk_version(0x12343)==0x80029001u,
                          "a system program reads the SDK version of a process");
                    m.imports.emplace(0x30c8,Import{0x30c8,0x859a24b1,0x5840162c,"sceKernelDeleteEventFlag"});
                    c.r[0]=uint32_t(k.event_flags.begin()->first);c.r[15]=0x30c8;
                    check(m.service(c)&&c.r[0]==0xc00280e1u&&!k.event_flags.empty(),"foreign event flag UID cannot be deleted");
                    m.imports.emplace(0x30cc,Import{0x30cc,0x859a24b1,0xdb32948a,"sceKernelDeleteSema"});
                    auto sema=*process.address_space.semaphore_creators.begin();
                    c.r[0]=uint32_t(sema);c.r[15]=0x30cc;
                    check(m.service(c)&&c.r[0]==0xc0028101u&&m.semaphores.contains(sema),"foreign semaphore UID cannot be deleted");
                    auto pipe=k.message_pipes.begin()->first;
                    check(k.message_pipe_handles.empty()&&process.address_space.message_pipe_handles.size()==1,
                          "child pipe handles do not enter Shell");
                    check(k.message_pipes.at(pipe).creator==uint32_t(pid)&&k.semaphore_creators.size()==1&&k.semaphore_creators.contains(43),
                          "published objects retain creator identity across process switches");
                    m.imports.emplace(0x30bc,Import{0x30bc,0x859a24b1,0xe78bccf7,"sceKernelDeleteMsgPipe"});
                    c.r[15]=0x30bc;c.r[0]=uint32_t(pipe);
                    check(m.service(c)&&c.r[0]==0xc0028221u&&k.message_pipes.contains(pipe),"Shell cannot delete the child's pipe by direct UID");
                    m.imports.emplace(0x30c0,Import{0x30c0,0x859a24b1,0x0e1cb9f6,"sceKernelOpenMsgPipe"});
                    std::memcpy(m.ptr(0x1520,7,true),"upload",7);c.r[15]=0x30c0;c.r[0]=0x1520;
                    check(m.service(c)&&k.message_pipe_handles.at(int(c.r[0]))==pipe&&k.message_pipes.at(pipe).opens==2,
                          "Shell opens the child's published pipe by name");
                    const auto opened_pipe=c.r[0];
                    const auto mutex=m.mutexes.begin()->first;
                    m.imports.emplace(0x30b0,Import{0x30b0,0x859a24b1,0x7fa945ad,"_sceKernelLockMutex"});
                    c.r[15]=0x30b0;c.r[0]=uint32_t(mutex);c.r[1]=1;c.r[2]=0;
                    bool denied=false;try{m.service(c);}catch(const Fault&){denied=true;}
                    check(denied&&!m.mutexes.at(mutex).owner,"Shell cannot lock a child's private mutex by UID");
                    m.imports.emplace(0x30b4,Import{0x30b4,0x859a24b1,0xcc14fa59,"_sceKernelCreateCond"});
                    c.r[15]=0x30b4;c.r[0]=0x1300;c.r[1]=0;c.r[2]=uint32_t(mutex);c.r[3]=0;
                    check(m.service(c)&&c.r[0]==0xc0028141u&&k.conds.empty(),
                          "a foreign mutex UID cannot back a Shell condition variable");
                    m.imports.emplace(0x30b8,Import{0x30b8,0x859a24b1,0xcb78710d,"sceKernelDeleteMutex"});
                    c.r[15]=0x30b8;c.r[0]=uint32_t(mutex);
                    check(m.service(c)&&c.r[0]==0xc0028141u&&m.mutexes.contains(mutex),"a foreign mutex UID cannot be deleted");
                    auto& shell=m.threads.at(1).cpu;
                    auto& worker=m.threads.at(process.main_thread).cpu;
                    m.load_exclusive(shell,0x5000,4);
                    m.current=process.main_thread;
                    {
                        ProcessMemoryScope scope(m,pid,ProcessMemoryScope::Access::preload);
                        const auto alias=m.read(0x1510,4);
                        m.write(0x5000,0x55,4);m.write(alias+32,0x66,4);
                        check(shell.exclusive&&m.read(alias,4)==0x1234,"private VA and adjacent granule preserve owner reservation");
                        m.write(alias+28,0x77,4);
                        check(!shell.exclusive,"alias write invalidates the owner reservation");
                        m.load_exclusive(worker,alias,4);
                    }
                    m.current=1;
                    check(m.read(0x501c,4)==0x77&&m.read(0x5020,4)==0x66&&m.read(0x5000,4)==0x1234,
                          "published bytes are shared without exposing private memory");
                    m.write(0x5000,0x89,4);
                    m.current=process.main_thread;
                    {
                        ProcessMemoryScope scope(m,pid,ProcessMemoryScope::Access::preload);
                        const auto alias=m.read(0x1510,4);
                        check(m.store_exclusive(worker,alias,4,0)==1&&m.read(alias,4)==0x89&&m.read(0x5000,4)==0x55,
                              "owner write invalidates the view reservation and survives a process switch");
                        m.load_exclusive(worker,alias,4);
                        check(!m.store_exclusive(worker,alias,4,0xab),"uncontended exclusive write through a writable view");
                    }
                    m.current=1;check(m.read(0x5000,4)==0xab,"owner sees the committed store");
                    // Queue a scatter receive in Shell. Sender and receiver have
                    // identical private VAs for payload and result.
                    m.imports.emplace(0x30d0,Import{0x30d0,0x859a24b1,0x3dd9e4ab,"_sceKernelReceiveMsgPipeVector"});
                    m.write(0x1880,0x1800,4);m.write(0x1884,2,4);
                    m.write(0x1888,0x1804,4);m.write(0x188c,2,4);
                    m.write(0x1890,1,4);m.write(0x1894,0x1810,4);
                    c.r[15]=0x30d0;c.r[0]=opened_pipe;c.r[1]=0x1880;c.r[2]=2;c.r[3]=0x1890;
                    check(m.service(c)&&k.pipe_receivers.at(1).process==1&&m.threads.at(1).state==Thread::waiting,
                          "queued receiver captures its process");
                    m.load_exclusive(shell,0x1800,4);
                    m.current=process.main_thread;
                    {
                        ProcessMemoryScope scope(m,pid,ProcessMemoryScope::Access::preload);
                        m.imports.emplace(0x3264,Import{0x3264,0x859a24b1,0x5e65e454,"_sceKernelSendMsgPipeVector"});
                        m.write(0x1800,0x44332211,4);m.write(0x1804,0x55,4);m.write(0x1810,0xaa,4);
                        m.write(0x1880,0x1800,4);m.write(0x1884,4,4);
                        m.write(0x1890,1,4);m.write(0x1894,0x1814,4);
                        worker.r[15]=0x3264;worker.r[0]=uint32_t(pipe);worker.r[1]=0x1880;worker.r[2]=1;worker.r[3]=0x1890;
                        check(m.service(worker)&&!worker.r[0]&&m.read(0x1814,4)==4&&m.read(0x1810,4)==0xaa&&
                              m.read(0x1800,4)==0x44332211&&m.read(0x1804,4)==0x55,
                              "send completes in the child without overwriting its private data");
                        m.imports.emplace(0x3268,Import{0x3268,0x859a24b1,0xe6b761d1,"sceKernelSignalSema"});
                        m.imports.emplace(0x326c,Import{0x326c,0x859a24b1,0xa2d81f9e,"sceKernelCloseSema"});
                        m.imports.emplace(0x3270,Import{0x3270,0x859a24b1,0x1305a065,"sceKernelCloseMsgPipe"});
                        const auto opened_sema=uint32_t(k.semaphore_handles.begin()->first);
                        m.semaphores.at(43).count=0;
                        worker.r[15]=0x3268;worker.r[0]=43;worker.r[1]=1;
                        check(m.service(worker)&&worker.r[0]==0xc0028101u&&!m.semaphores.at(43).count,
                              "sending child cannot signal a foreign semaphore by direct UID");
                        worker.r[15]=0x3268;worker.r[0]=opened_sema;worker.r[1]=1;
                        check(m.service(worker)&&!worker.r[0]&&m.semaphores.at(43).count==1,"signal through the child handle");
                        m.imports.emplace(0x32f8,Import{0x32f8,0x859a24b1,0x866ef048,"sceKernelPollSema"});
                        worker.r[15]=0x32f8;worker.r[0]=43;worker.r[1]=1;
                        check(m.service(worker)&&worker.r[0]==0xc0028101u&&m.semaphores.at(43).count==1,
                              "child cannot poll a foreign semaphore by direct UID");
                        worker.r[15]=0x32f8;worker.r[0]=opened_sema;worker.r[1]=1;
                        check(m.service(worker)&&!worker.r[0]&&!m.semaphores.at(43).count,"child polls the token through its handle");
                        worker.r[15]=0x32f8;worker.r[0]=opened_sema;worker.r[1]=1;
                        check(m.service(worker)&&worker.r[0]==0x80028102u,"an empty poll fails without waiting");
                        worker.r[15]=0x3268;worker.r[0]=opened_sema;worker.r[1]=1;
                        check(m.service(worker)&&!worker.r[0]&&m.semaphores.at(43).count==1,"signal again for the wait");
                        m.imports.emplace(0x3274,Import{0x3274,0x859a24b1,0x45389b6b,"_sceKernelWaitSema"});
                        worker.r[15]=0x3274;worker.r[0]=opened_sema;worker.r[1]=1;worker.r[2]=0;
                        check(m.service(worker)&&!worker.r[0]&&!m.semaphores.at(43).count,"child can consume the published token");
                        worker.r[15]=0x326c;worker.r[0]=opened_sema;
                        check(m.service(worker)&&!worker.r[0]&&k.semaphore_handles.empty()&&m.semaphores.at(43).opens==1,
                              "child close preserves the other process's semaphore reference");
                        worker.r[15]=0x3270;worker.r[0]=uint32_t(k.message_pipe_handles.begin()->first);
                        check(m.service(worker)&&!worker.r[0]&&k.message_pipe_handles.empty()&&k.message_pipes.at(pipe).opens==1,
                              "child close preserves the other process's pipe reference");
                    }
                    m.current=1;
                    check(!shell.exclusive&&m.read(0x1800,4)==0x2211&&m.read(0x1804,4)==0x4433&&
                          m.read(0x1810,4)==4&&m.threads.at(1).state==Thread::ready&&m.service(c)&&!c.r[0]&&
                          k.pipe_receivers.empty(),"scatter delivery wakes Shell and invalidates the receiver reservation");
                    m.imports.emplace(0x30d4,Import{0x30d4,0x859a24b1,0x5e65e454,"_sceKernelSendMsgPipeVector"});
                    c.r[15]=0x30d4;c.r[0]=opened_pipe;c.r[1]=0x1880;c.r[2]=2;c.r[3]=0x1890;
                    m.write(0x1800,0xaabb,2);m.write(0x1804,0xccdd,2);
                    check(m.service(c)&&!c.r[0]&&k.message_pipes.at(pipe).used==4,"Shell queues the reply");
                    m.current=process.main_thread;
                    {
                        ProcessMemoryScope scope(m,pid,ProcessMemoryScope::Access::preload);
                        m.imports.emplace(0x3278,Import{0x3278,0x859a24b1,0x03cfcf00,"_sceKernelTryReceiveMsgPipeVector"});
                        worker.r[15]=0x3278;worker.r[0]=uint32_t(pipe);worker.r[1]=0x1880;worker.r[2]=1;worker.r[3]=0x1890;
                        check(m.service(worker)&&!worker.r[0]&&!k.message_pipes.at(pipe).used&&m.read(0x1800,4)==0xccddaabb,
                              "child receives the actual Shell response from the pipe ring");
                        m.imports.emplace(0x34a0,Import{0x34a0,0x859a24b1,0xb3d600ab,"_sceKernelTrySendMsgPipeVector"});
                        m.imports.emplace(0x34a4,Import{0x34a4,0x859a24b1,0x3dd9e4ab,"_sceKernelReceiveMsgPipeVector"});
                        auto vector=[&](uint32_t pc){
                            worker.r[15]=pc;worker.r[0]=uint32_t(pipe);worker.r[1]=0x1880;worker.r[2]=1;worker.r[3]=0x1890;
                            m.service(worker);return worker.r[0];
                        };
                        const auto size=uint32_t(k.message_pipes.at(pipe).buffer.size());
                        m.write(0x1884,size+1,4);
                        check(vector(0x34a0)==0x8002000bu&&!k.message_pipes.at(pipe).used,
                              "oversized nonblocking WAIT_ALL send cannot partially fill the pipe");
                        m.write(0x1884,4,4);
                        check(!vector(0x34a0)&&k.message_pipes.at(pipe).used==4,"child tries a nonblocking send");
                        m.write(0x1884,size,4);
                        check(vector(0x34a0)==0x80028222u&&k.message_pipes.at(pipe).used==4,
                              "WAIT_ALL preserves queued bytes when there is insufficient room");
                        m.write(0x1884,4,4);
                        m.write(0x1800,0,4);
                        check(!vector(0x34a4)&&!k.message_pipes.at(pipe).used&&m.read(0x1800,4)==0xccddaabb,
                              "blocking child receive consumes the complete vector without sleeping");
                    }
                    m.current=1;
                    m.imports.emplace(0x34a8,Import{0x34a8,0x859a24b1,0x1305a065,"sceKernelCloseMsgPipe"});
                    c.r[15]=0x34a8;c.r[0]=opened_pipe;
                    check(m.service(c)&&!c.r[0]&&!k.message_pipes.at(pipe).opens,"Shell closes the last pipe reference");
                    m.current=process.main_thread;
                    {
                        ProcessMemoryScope scope(m,pid,ProcessMemoryScope::Access::preload);
                        m.imports.emplace(0x34ac,Import{0x34ac,0x859a24b1,0xdb32948a,"sceKernelDeleteSema"});
                        m.imports.emplace(0x34b0,Import{0x34b0,0x859a24b1,0xe78bccf7,"sceKernelDeleteMsgPipe"});
                        m.imports.emplace(0x34b4,Import{0x34b4,0x859a24b1,0xcb78710d,"sceKernelDeleteMutex"});
                        worker.r[15]=0x34b4;worker.r[0]=uint32_t(mutex);
                        check(m.service(worker)&&!worker.r[0]&&!m.mutexes.contains(mutex),"client releases its private mutex");
                        worker.r[15]=0x34ac;worker.r[0]=uint32_t(sema);
                        check(m.service(worker)&&!worker.r[0]&&!m.semaphores.contains(sema)&&
                              !k.semaphore_creators.contains(sema),"client releases its semaphore");
                        const auto bytes=k.pipe_bytes-uint32_t(k.message_pipes.at(pipe).buffer.size());
                        worker.r[15]=0x34b0;worker.r[0]=uint32_t(pipe);
                        check(m.service(worker)&&!worker.r[0]&&!k.message_pipes.contains(pipe)&&k.pipe_bytes==bytes,
                              "client releases its pipe and restores the buffer budget");
                    }
                    m.current=1;
                    check_audio_ports(m,pid);
                    check_simple_event(m,pid);
                    check_child_publication(m,pid);
                    check_gxm_switch(m,pid);
                    check_child_panel(m,pid);
                    const int ordinary=*process.ordinary_threads.begin();
                    const int prior=m.threads.at(ordinary).priority;
                    const Import change_priority{0x35f0,0x859a24b1,0xbd0139f2,"sceKernelChangeThreadPriority"};
                    m.imports.emplace(0x35f0,change_priority);
                    c.r[15]=0x35f0;c.r[0]=uint32_t(ordinary);c.r[1]=0x100000f6;
                    check(m.service(c)&&c.r[0]==0xc0028021u&&m.threads.at(ordinary).priority==prior,
                          "Shell cannot reprioritize a private child thread");
                    int font=0;
                    m.current=process.main_thread;
                    {
                        ProcessMemoryScope scope(m,pid,ProcessMemoryScope::Access::preload);
                        k.vs0["data/external/font/sample"].bytes={0x11,0x22,0x33};
                        m.imports.emplace(0x35b0,Import{0x35b0,0x8af17416,0x19b76d11,"_sceAppMgrConvertVs0UserDrivePath"});
                        m.imports.emplace(0x35b4,Import{0x35b4,0xf2ff276e,0xcc67b6fd,"_sceIoOpen"});
                        m.imports.emplace(0x35b8,Import{0x35b8,0xf2ff276e,0xfdb32293,"sceIoRead"});
                        constexpr char path[]="vs0:data/external/font/sample";
                        std::memcpy(m.ptr(0x1800,sizeof path,true),path,sizeof path);
                        worker.r[15]=0x35b0;worker.r[0]=0x1800;worker.r[1]=0x1900;worker.r[2]=0x100;worker.r[3]=0x1850;
                        check(m.service(worker)&&!worker.r[0]&&m.string(0x1900)==k.applications.at(k.path_launch->slot)->user_drive_mounts.at(0x3f0)+"/font/sample",
                              "child converts the external path to its private drive");
                        worker.r[15]=0x35b4;worker.r[0]=0x1900;worker.r[1]=1;
                        check(m.service(worker)&&k.asset_handles.at(int(worker.r[0])).owner==uint32_t(pid),"asset belongs to the requesting child");
                        font=int(worker.r[0]);worker.r[15]=0x35b8;worker.r[1]=0x1880;worker.r[2]=2;
                        check(m.service(worker)&&worker.r[0]==2&&m.read(0x1880,2)==0x2211,"font data copied to the child");
                    }
                    m.current=1;
                    m.imports.emplace(0x35b8,Import{0x35b8,0xf2ff276e,0xfdb32293,"sceIoRead"});
                    c.r[15]=0x35b8;c.r[0]=uint32_t(font);c.r[1]=0x1880;c.r[2]=1;
                    check(m.service(c)&&c.r[0]==0x80010009u&&k.asset_handles.at(font).position==2,
                          "Shell cannot read a child asset descriptor");
                    m.current=process.main_thread;
                    {
                        ProcessMemoryScope scope(m,pid,ProcessMemoryScope::Access::preload);
                        m.imports.emplace(0x35c0,Import{0x35c0,0xf2ff276e,0x1d2988f1,"_sceIoIoctl"});
                        worker.r[15]=0x35c0;worker.r[0]=uint32_t(font);worker.r[1]=0x1001;worker.r[2]=0x1880;worker.r[3]=0x18a0;
                        std::memset(m.ptr(0x1880,48,true),0,48);m.write(0x18a0,28,4);
                        check(m.service(worker)&&worker.r[0]==0x80010069u&&k.asset_handles.at(font).position==2,
                              "the child sees the installed system file without a buffer cache");
                        m.imports.emplace(0x35bc,Import{0x35bc,0xf2ff276e,0xc70b8886,"sceIoClose"});
                        worker.r[15]=0x35bc;worker.r[0]=uint32_t(font);
                        check(m.service(worker)&&!worker.r[0]&&!k.asset_handles.contains(font),
                              "the child releases the asset before unmount");
                        // InitialSetup plays pd0:data/systembgm/initialsetup.at9 from the read-only pd0 mount.
                        constexpr char music[]="pd0:data/systembgm/sample.at9",writable[]="vd0:sample.at9";
                        k.pd0_data["systembgm/sample.at9"].bytes={0x44,0x55};
                        std::memcpy(m.ptr(0x1800,sizeof music,true),music,sizeof music);
                        worker.r[15]=0x35b4;worker.r[0]=0x1800;worker.r[1]=1;
                        check(m.service(worker)&&k.asset_handles.contains(int(worker.r[0])),"the child opens installed pd0 data");
                        font=int(worker.r[0]);worker.r[15]=0x35b8;worker.r[1]=0x1880;worker.r[2]=2;
                        check(m.service(worker)&&worker.r[0]==2&&m.read(0x1880,2)==0x5544,"pd0 data copied to the child");
                        worker.r[15]=0x35bc;worker.r[0]=uint32_t(font);
                        check(m.service(worker)&&!worker.r[0]&&!k.asset_handles.contains(font),"the child closes pd0 data");
                        k.pd0_data.clear();
                        std::memcpy(m.ptr(0x1800,sizeof writable,true),writable,sizeof writable);
                        worker.r[15]=0x35b4;worker.r[0]=0x1800;worker.r[1]=1;
                        bool refused=false;try{m.service(worker);}catch(const Fault&){refused=true;}
                        check(refused,"other devices stay outside the audited child asset path");
                    }
                    m.current=1;
                }
                m.imports.insert_or_assign(0x3080,Import{0x3080,0x8af17416,0x3f7b9bb5,"SceAppMgr"});
                c.r[15]=0x3081;c.r[0]=0x1500;
                check(m.service(c)&&!c.r[0]&&m.read(0x1500,4)==uint32_t(pid)&&!m.read(0x1504,4)&&m.read(0x150c,4)==0x1004,
                      "first activation hands BGM to the foreground application");
            }
            if(services){
                // AppMgr 3.74 0x8100e5e0/0x8100e764 around the ProcessMgr worker: the Shell suspends the application and resumes it.
                auto& app=*k.applications[1];
                m.current=1;
                m.imports.insert_or_assign(0x35d0,Import{0x35d0,0x8af17416,0xffa093d9,"sceAppMgrDeactivateApp"});
                m.imports.insert_or_assign(0x35d4,Import{0x35d4,0x8af17416,0x43631508,"sceAppMgrActivateApp"});
                m.imports.insert_or_assign(0x35d8,Import{0x35d8,0x8af17416,0xe8357021,"_sceAppMgrSetBackRenderPortOwner"});
                const auto ask=[&](uint32_t address,uint32_t id){Cpu q;q.r[15]=address;q.r[14]=0x3003;q.r[0]=id;check(m.service(q),"application switch");return q.r[0];};
                m.current=process.main_thread;
                check(ask(0x35d0,0x1004)==0x8080201fu&&ask(0x35d8,0x1004)==0x8080201cu,"only the Shell switches applications");
                m.current=1;
                check(ask(0x35d0,0x2004)==0x80802012u&&ask(0x35d8,0x2004)==0x80802012u,"stale application IDs are refused");
                k.shell_events.clear();
                k.shared_fb[1].emplace(KernelObjects::SharedFb{1,1,0});
                auto& client=k.shared_fb[1]->clients[0];using Turn=KernelObjects::SharedFb::Turn;
                client.emplace(KernelObjects::SharedFb::Client{pid,0,1,Turn::drawing});
                auto& worker_thread=m.threads.at(process.main_thread);
                auto& clock_word=k.processes.at(pid).address_space.libkernel_addresses[4];const auto clock_base=clock_word;
                const auto clock=[&]{uint64_t value=0;std::memcpy(&value,process.address_space.memory.front().data.data()+0xb00,8);return value;};
                clock_word=0x1b00;
                check(process.address_space.memory.front().base==0x1000,"the child's first region holds the clock base");
                const uint64_t clock_before=clock(),counted_before=process.suspended_time;
                check(!ask(0x35d0,0x1004)&&app.type==0x21&&k.foreground==std::array<int32_t,7>{1,pid,-1,1,0,-1,0}&&
                      k.display_owner[0]==std::array<int,2>{pid,1}&&k.shell_events.empty()&&ask(0x35d0,0x1004)==0x80802013u,
                      "deactivation returns the input to the Shell at once and publishes nothing");
                {
                    Cpu q;m.imports.insert_or_assign(0x30f4,Import{0x30f4,0x8af17416,0xda66ae0e,"_sceAppMgrGetRunningAppIdListForShell"});
                    m.write(0x1bf0,80,4);q.r[0]=0x1b00;q.r[1]=20;q.r[2]=0x1bf0;q.r[15]=0x30f4;
                    check(m.service(q)&&!q.r[0],"a suspended application is not listed as running");
                }
                {auto& record=k.processes.at(pid);record.display_frames[0][0]={24,0x1000,960,0,960,544,0x100000};record.display_shown[0][0]=true;}
                k.active_base[0]=KernelObjects::Overlay{pid,0x1000,960,960,544,0};
                check(!ask(0x35d8,~0u)&&k.foreground[1]==-1&&k.display_owner[0]==std::array<int,2>{-1,1}&&k.active_base[0]&&
                      k.pending_base[0]&&!k.pending_base[0]->base&&!k.pending_base[1],"the Shell takes the back render port away, which turns its plane off at the next vblank");
                k.active_base[0].reset();k.pending_base[0].reset();
                const uint64_t asked=m.microseconds;
                advance_process_transitions(m);m.microseconds=asked+4999;advance_process_transitions(m);
                m.microseconds=asked+5000;advance_process_transitions(m);
                check(!worker_thread.suspended&&k.process_transitions.size()==1,"a client that is drawing postpones the suspension");
                client->state=Turn::offered;m.microseconds=asked+10000;advance_process_transitions(m);
                check(worker_thread.suspended&&!m.threads.at(1).suspended&&k.process_transitions.empty()&&client->state==Turn::suspended&&
                      !client->opaque&&k.shared_fb[1]->done==1,"the drivers answer, the owner gets its turn back and every thread stops");
                k.shared_fb[1]->done=0;app.pending_events[2]=0;
                check(!ask(0x35d4,0x1004)&&app.type==0x12&&k.foreground==std::array<int32_t,7>{1,pid,pid,pid,0,-1,0}&&
                      k.display_owner[0]==std::array<int,2>{pid,1}&&k.shell_events.size()==1&&k.shell_events[0][0]==0x12&&worker_thread.suspended,
                      "activation selects the application before its process resumes");
                check(k.pending_base[0]&&k.pending_base[0]->owner==pid&&k.pending_base[0]->base==0x1000&&k.pending_base[0]->width==960&&!k.pending_base[1],
                      "a plane shows the last frame of its new owner");
                k.pending_base[0].reset();k.processes.at(pid).display_shown[0][0]=false;
                m.microseconds=asked+60000;advance_process_transitions(m);m.microseconds=asked+65000;advance_process_transitions(m);
                check(!worker_thread.suspended&&client->state==Turn::idle&&app.pending_events[2]==1&&clock()==clock_before+55000&&
                      process.suspended_time==counted_before+55000&&k.memory_process==1&&m.current==1,
                      "the process resumes with its event and a clock that did not count the pause");
                {
                    const auto simulated=m.microseconds;
                    Cpu q;m.imports.insert_or_assign(0x30f4,Import{0x30f4,0x2da79ea3,0xe6e9fca3,"sceKernelGetRemoteProcessTime"});
                    q.r[0]=uint32_t(pid);q.r[1]=0x1b10;q.r[15]=0x30f4;check(m.service(q)&&!q.r[0],"process time query");
                    const uint64_t counted=m.read(0x1b10,4)|uint64_t(m.read(0x1b14,4))<<32;
                    check(counted==m.microseconds-process.suspended_time,"the time of another process leaves its pause out");m.microseconds=simulated;
                }
                client->state=Turn::suspended;
                clock_word=clock_base;app.pending_events[2]=0;
                // AppMgr 3.74 0x8100fdd0: the client destroys itself by name; ProcessMgr ends it later.
                k.shell_events.clear();
                const auto opens=m.semaphores.at(43).opens;
                m.current=process.main_thread;
                {
                    ProcessMemoryScope scope(m,pid,ProcessMemoryScope::Access::preload);
                    auto& child=m.threads.at(process.main_thread).cpu;
                    std::memcpy(m.ptr(0x1800,10,true),"published",10);
                    child.r[15]=0x3224;child.r[0]=0x1800;
                    check(m.service(child)&&m.semaphores.at(43).opens==opens+1,"the client leaves a shared semaphore open");
                    m.imports.insert_or_assign(0x35c0,Import{0x35c0,0x8af17416,0xeb318002,"_sceAppMgrDestroyAppByName"});
                    auto destroy=[&](uint32_t name){
                        child.r[15]=0x35c0;child.r[14]=0x3003;child.r[0]=name;child.r[1]=0x1880;
                        check(m.service(child),"destroy request");return child.r[0];
                    };
                    std::memset(m.ptr(0x1800,33,true),'A',33);
                    check(destroy(0x1800)==0x8002710bu,"an unterminated application name is refused");
                    m.write(0x1801,0,1);
                    check(destroy(0x1800)==0x80802012u&&k.shell_events.empty()&&!k.process_end,"an unknown name destroys nothing");
                    if(scenario==LaunchCase::replaced){
                        m.imports.insert_or_assign(0x35c0,Import{0x35c0,0x8af17416,0xdc2f23e0,"_sceAppMgrLoadExec"});
                        auto load=[&](const char* name,uint32_t list=0,uint32_t option=0){
                            if(name)std::memcpy(m.ptr(0x1800,std::strlen(name)+1,true),name,std::strlen(name)+1);
                            child.r[15]=0x35c0;child.r[14]=0x3003;child.r[0]=name?0x1800:0;child.r[1]=list;child.r[2]=option;child.r[3]=0x1880;
                            check(m.service(child),"LoadExec request");return child.r[0];
                        };
                        check(load(nullptr)==0x80802016u&&load("app0:second.self",0,0x1880)==0x8080201au&&load("vs0:second.self")==0x8080201eu&&
                              load("app0://second.self")==0x8080201eu&&load("app0:exec/second.self")==0x8080201eu&&load("app0:a:b")==0x8080201eu&&
                              load(std::string(0x124,'a').c_str())==0x8002710bu,"LoadExec takes one name in the root of app0:");
                        app.application_class=0;check(load("app0:second.self")==0x8080201cu,"only a game can replace itself");app.application_class=1;
                        std::memset(m.ptr(0x5000,1025,true),'x',1025);m.write(0x1890,0x5000,4);m.write(0x1894,0,4);
                        check(load("app0:second.self",0x1890)==0x8001005bu&&!k.process_end&&k.shell_events.empty(),"1024 bytes of arguments are the limit");
                        bool missing=false;try{load("app0:third.self");}catch(const Fault&){missing=true;}
                        check(missing&&!k.process_end&&k.shell_events.empty(),"a program that was not prepared stops");
                        std::memcpy(m.ptr(0x18a0,5,true),"-a\0b",5);m.write(0x1890,0x18a0,4);m.write(0x1894,0x18a3,4);m.write(0x1898,0,4);
                        load("app0:/Second.self",0x1890);
                        check(app.type==0x82&&app.stop_reason==5&&k.process_end&&k.process_end->next&&k.shell_events.size()==2&&
                              k.shell_events[0][0]==3&&k.shell_events[0][2]==5&&k.shell_events[0][4]==1&&k.shell_events[0][7]==1&&k.shell_events[1][0]==0x12,
                              "the Shell learns that another program follows");
                    }else destroy(0);
                    check(child.r[15]==0x35c0&&m.threads.at(process.main_thread).state==Thread::waiting&&k.process_end&&
                          k.process_end->pid==pid&&!k.process_end->caller,"the request parks the caller until the process ends");
                }
                m.current=1;
                if(scenario==LaunchCase::replaced){
                    m.threads.at(1).state=Thread::waiting;m.threads.at(1).wake=0;
                    finish_process_end(m);
                    const int next=app.pid;
                    check(next!=pid&&k.processes.size()==2&&!k.processes.contains(pid)&&k.processes.contains(next)&&app.id==0x1004&&app.type==0x32&&!app.stop_reason&&
                          k.path_launch->path=="vs0:vsh/example/Second.self"&&k.path_launch->staged_pid==next&&k.running_applications[1]->pid==next&&
                          k.foreground==std::array<int32_t,7>{1,next,next,next,0,-1,0}&&k.display_owner[0]==std::array<int,2>{next,1},
                          "the next program takes the entry and the foreground");
                    check(k.shell_events.size()==4&&k.shell_events[2][0]==4&&k.shell_events[2][1]==uint32_t(pid)&&k.shell_events[2][7]==1&&
                          k.shell_events[3][0]==2&&k.shell_events[3][1]==uint32_t(next)&&k.shell_events[3][2]==0x1004,"the Shell sees one process end and the next one start");
                    auto& main=m.threads.at(k.processes.at(next).main_thread);
                    m.running=true;for(int turn=0;turn<8&&!main.cpu.instructions;turn++)run_ready(m,1);
                    check(main.cpu.instructions==1&&app.main_started&&app.type==0x12,"the next program starts without the Shell");
                    k.ur0.reset();remove_tree(base);continue;
                }
                check(k.processes.contains(pid)&&k.shell_events.size()==2&&k.shell_events[0]==
                      std::array<uint32_t,16>{3,uint32_t(pid),2,~0u,1,0x1004,~0u,0,k.shell_events[0][8],k.shell_events[0][9],k.shell_events[0][10]}&&
                      !std::memcmp(k.shell_events[0].data()+8,"TEST00001",10)&&k.shell_events[1][0]==0x12&&
                      k.display_owner[0]==std::array<int,2>{pid,1}&&k.display_owner[1]==k.display_owner[0]&&
                      k.foreground==std::array<int32_t,7>{1,pid,-1,1,0,-1,0},
                      "the Shell learns of the request and takes the input; the back render port stays with the process");
                k.processes.at(1).power_suspend_locks=1;{auto& ending=k.processes.at(pid);ending.power_locks=ending.power_suspend_locks=2;}k.power_locks=3;
                const int kept=m.next_id++,shell_handle=m.next_id++;
                m.semaphores.emplace(kept,Machine::Semaphore{"kept",0x80,1,1,1});m.semaphores.at(kept).opens=1;
                k.processes.at(pid).address_space.semaphore_creators.insert(kept);k.semaphore_handles.emplace(shell_handle,kept);
                k.callbacks[900]={"ended",0x3101,0,1};k.processes.at(pid).termination_callbacks={901,900};
                const auto drive=std::find_if(k.pfs_drives.begin(),k.pfs_drives.end(),[](const auto& d){return d.second.source.starts_with("ur0:/");});
                check(drive!=k.pfs_drives.end(),"the application has a drive on ur0");
                std::vector<std::string> below;{std::stringstream parts(drive->second.source.substr(5));for(std::string part;std::getline(parts,part,'/');)below.push_back(part);}
                below.push_back("left.tmp");k.ur0->create_file(below,0x20,1);const auto left=k.ur0->key(below);
                k.writable_handles.emplace(910,KernelObjects::WritableHandle{left,3,0,uint32_t(pid)});
                k.writable_handles.emplace(911,KernelObjects::WritableHandle{k.ur0->entries.begin()->first,1,0,1u});
                k.deferred_removals.insert("ur0:"+left);
                finish_process_end(m);
                check(k.writable_handles.size()==1&&k.writable_handles.contains(911)&&k.deferred_removals.empty()&&!k.ur0->find(below),
                      "a file left open is closed before its drive is unmounted, and a removed one goes with it");
                k.writable_handles.clear();
                check(k.callbacks.at(900).notify_count==1&&k.callbacks.at(900).notify_argument==uint32_t(pid),
                      "the Shell's termination callback receives the pid; a deleted one is skipped");
                k.callbacks.erase(900);
                check(m.semaphores.contains(kept)&&k.orphaned_objects.contains(kept),"a semaphore the Shell opened outlives its creator");
                m.imports.insert_or_assign(0x35d0,Import{0x35d0,0x859a24b1,0xa2d81f9e,"sceKernelCloseSema"});
                auto& shell=m.threads.at(m.current).cpu;const Cpu before=shell;shell.r[15]=0x35d0;shell.r[14]=0x3003;shell.r[0]=uint32_t(shell_handle);
                check(m.service(shell)&&!shell.r[0]&&!m.semaphores.contains(kept)&&k.orphaned_objects.empty(),"its last close destroys it");
                shell=before;m.imports.erase(0x35d0);
                check(!k.shared_fb[1]->clients[0]&&!k.shared_fb[1]->done,"a suspended framebuffer client leaves no turn behind (0x81036c38)");
                k.shared_fb[1].reset();
                check(k.power_locks==1,"the ended process gives back only its own power locks");
                k.processes.at(1).power_suspend_locks=k.power_locks=0;
                check(k.processes.size()==1&&!k.path_launch&&!k.process_end&&!k.applications[1]&&!k.running_applications[1]&&
                      k.applications[0]&&m.current==1&&k.shell_events.size()==3&&k.shell_events[2][0]==4&&
                      k.shell_events[2][1]==uint32_t(pid)&&k.shell_events[2][2]==2&&!k.shell_events[2][4]&&
                      k.display_owner[0]==std::array<int,2>{-1,1}&&k.foreground[1]==-1,
                      "the ended process frees its slot and publishes the final event");
                const auto child_thread=[&](const auto& item){return item.second!=1;};
                check(std::none_of(k.thread_process.begin(),k.thread_process.end(),child_thread)&&m.threads.size()==k.thread_process.size()&&
                      m.semaphores.at(43).opens==opens&&m.semaphores.size()==1&&m.mutexes.empty()&&k.event_flags.empty()&&
                      k.message_pipes.empty()&&!k.pipe_bytes&&k.app_mounts.empty()&&m.read(0x1100,1)=='X',
                      "nothing the process owned stays behind and Shell memory is untouched");
                k.ur0.reset();remove_tree(base);continue;
            }
            app_mount_teardown(m,c,0,pid);
            k.ur0.reset();remove_tree(base);continue;
        }
        const bool defaults=scenario==LaunchCase::defaults;
        check(stopped==!adopt&&k.path_launch&&k.path_launch->startup&&k.path_launch->path==path&&k.path_launch->name=="TEST00001"&&
              k.path_launch->startup->stack==(defaults?0x40000u:0x18000u)&&k.path_launch->startup->entry==0x3001&&
              k.processes.at(k.path_launch->staged_pid).compiled_sdk==0x03740011&&!k.processes.at(1).compiled_sdk,
              "scheduler stages the copied path with the new process parameters");
        const auto pid=k.path_launch->staged_pid;
        const auto& child=k.processes.at(pid);
        const auto& thread=m.threads.at(child.main_thread);
        check(k.thread_process.at(thread.id)==pid&&thread.state==Thread::dormant&&!thread.cpu.instructions&&
              thread.cpu.r[15]==0x3001&&child.address_space.process_budget==(system?ProcessBudget::other:ProcessBudget::full_game)&&
              thread.priority==(defaults?160:system?83:147)&&thread.stack_size==k.path_launch->startup->stack,
              "dormant main thread belongs to the new process and uses its budget");
        check(thread.stack_base==m.threads.at(1).stack_base&&thread.cpu.r[13]==thread.stack_base+thread.stack_size-16,
              "private stacks may use identical virtual addresses");
        const auto& tls=child.address_space.memory.back();
        check(tls.base==thread.cpu.tls&&tls.size==4096&&tls.data[4]==thread.id&&m.read(thread.cpu.tls+4,4)==(defaults?1u:0u),
              "child TLS cannot overwrite the same virtual address in the caller");
        m.imports.emplace(0x3050,Import{0x3050,0,0,"_sceKernelStartThread"});
        c.r[15]=0x3051;c.r[0]=uint32_t(thread.id);c.r[1]=4;c.r[2]=0x1100;
        check(m.service(c)&&c.r[0]==0xc0028021u&&thread.state==Thread::dormant,
              "a caller cannot write arguments into another process or activate its thread");
        const auto& caller=m.threads.at(1);
        check(k.memory_process==1&&m.threads.size()==2&&caller.state==(adopt?Thread::ready:Thread::waiting)&&
              caller.cpu.r[15]==(adopt?0x3003u:0x3001u)&&caller.cpu.r[0]==(adopt?uint32_t(pid):0x1100u)&&
              k.running_applications[1].has_value()==adopt&&k.path_launch->replied==adopt,
              "only an adopted process returns a PID to the caller");
        check(k.shell_events.size()==size_t(adopt)&&k.applications[1]->pending_events[4]==adopt&&
              !k.applications[0]->pending_events[4],"only adoption emits separate Shell and application events");
        if(adopt){
            m.imports.emplace(0x3060,Import{0x3060,0x8af17416,0xe0dadf51,"_sceAppMgrReceiveShellEvent"});
            c.r[15]=0x3061;c.r[0]=0x1500;
            std::array<uint32_t,16> event{2,uint32_t(pid),0x1004};
            std::memset(m.ptr(0x1500,65,true),0xaa,65);
            check(m.service(c)&&!c.r[0]&&k.shell_events.empty()&&k.applications[1]->pending_events[4]&&
                  !std::memcmp(event.data(),m.ptr(0x1500,64),64)&&m.read(0x1540,1)==0xaa,
                  "Shell receives the creation event exactly once without consuming the child event");
            m.imports.emplace(0x3070,Import{0x3070,1,1,"_sceAppMgrGetStatusByAppId"});
            auto status=[&](uint32_t id){c.r[15]=0x3071;c.r[0]=id;c.r[1]=0x1500;m.service(c);return c.r[0];};
            check(status(4)==0x80802012u&&!m.read(0x1530,4),"reservation ID is stale after promotion");
            m.imports.insert_or_assign(0x3080,Import{0x3080,0x8af17416,0xef34ca42,"_sceAppMgrAppParamGetString"});
            m.write(0x1500,10,4);m.write(0x1510,0xffffffff,4);
            c.r[15]=0x3081;c.r[0]=uint32_t(pid);c.r[1]=12;c.r[2]=0x1510;c.r[3]=0x1500;
            check(m.service(c)&&!c.r[0]&&m.string(0x1510)=="TEST00001","the Shell reads the title of the process that it launched");
            m.write(0x1500,4,4);c.r[15]=0x3081;c.r[0]=uint32_t(pid);c.r[1]=8;c.r[2]=0x1510;c.r[3]=0x1500;
            check(m.service(c)&&!c.r[0]&&m.string(0x1510)=="gda"&&(m.write(0x1500,3,4),c.r[15]=0x3081,c.r[0]=uint32_t(pid),
                  m.service(c))&&c.r[0]==0x80801000u,"and its category, which needs four bytes");
            {
                // Titles follow the console language and fall back to the common one; each needs its whole field.
                auto& info=*k.processes.at(pid).application_info;const auto metadata=info.sfo;
                const std::string keys("STITLE\0TITLE\0TITLE_09\0",22);std::string values(52+128+128,'\0');
                values.replace(0,5,"Short");values.replace(52,6,"Common");values.replace(180,5,"Local");
                std::array<uint32_t,17> head{0x46535000u,0x101,68,68+uint32_t(keys.size()),3,0x02040000u,6,52,0,0x02040007u,7,128,52,0x0204000du,6,128,180};
                std::string blob(reinterpret_cast<const char*>(head.data()),68);blob+=keys+values;info.sfo.assign(blob.begin(),blob.end());
                k.registry["/CONFIG/SYSTEM/language"]=9;
                auto text=[&](uint32_t selector,uint32_t capacity){m.write(0x1a80,capacity,4);c.r[15]=0x3081;c.r[0]=uint32_t(pid);c.r[1]=selector;c.r[2]=0x1a90;c.r[3]=0x1a80;m.service(c);return c.r[0];};
                check(!text(9,128)&&m.string(0x1a90)=="Local"&&!text(10,52)&&m.string(0x1a90)=="Short"&&!text(6,48)&&m.string(0x1a90).empty()&&text(9,127)==0x80801000u,
                      "titles use the console language before the common text");
                k.registry["/CONFIG/SYSTEM/language"]=1;check(!text(9,128)&&m.string(0x1a90)=="Common","a language without its own title uses the common one");
                k.registry.erase("/CONFIG/SYSTEM/language");info.sfo=metadata;
            }
            std::array<uint32_t,32> expected{};
            expected[0]=1;std::memcpy(expected.data()+3,"TEST00001",9);
            expected[12]=0x1004;expected[13]=uint32_t(pid);expected[17]=0x1002;
            expected[18]=system;expected[19]=1;expected[28]=system?0:0x100;expected[30]=1;
            if(system)check(!std::memcmp(expected.data(),m.ptr(0x1a00,128),128)&&status(0xfffffffdu)==0x80802012u,
                            "a system application returns its status and is not the game selector");
            for(auto id:system?std::vector<uint32_t>{0x1004u}:std::vector<uint32_t>{0x1004u,0xfffffffdu})
                check(!status(id)&&!std::memcmp(expected.data(),m.ptr(0x1500,128),128),
                      "adopted process status includes its parent, class and no-option Path4 descriptor");
            m.imports.insert_or_assign(0x3080,Import{0x3080,0x8af17416,0x211d9558,"_sceAppMgrGetStatusById"});
            auto by_pid=[&](uint32_t id){c.r[15]=0x3081;c.r[0]=id;c.r[1]=0x1500;m.service(c);return c.r[0];};
            check(!by_pid(uint32_t(pid))&&!std::memcmp(expected.data(),m.ptr(0x1500,128),128)&&by_pid(0x1004)==0x80802012u,"the status is also found by process ID, not by application ID");
            auto audio=[&](uint32_t nid){
                m.imports.insert_or_assign(0x3080,Import{0x3080,0x8af17416,nid,"SceAppMgr"});
                c.r[15]=0x3081;c.r[0]=0x1500;m.service(c);return c.r[0];
            };
            check(!audio(0x3f7b9bb5)&&m.read(0x1500,4)==uint32_t(*k.shell_pid)&&m.read(0x150c,4)==0x1002&&
                  !audio(0x55c60d20)&&m.read(0x1508,4)==0xffffffffu,"dormant child does not adopt BGM or change routing");
            k.running_applications[1]->flags=1;
            bool denied=false;try{audio(0x55c60d20u);}catch(const Fault&){denied=true;}
            check(denied,"activation cannot inherit dormant routing");
            k.running_applications[1]->flags=0;
        }
        check(k.path_launch->slot==1&&k.applications[1]&&k.applications[1]->id==0x1004&&k.applications[1]->pid==(adopt?pid:4)&&
              k.applications[1]->type==(adopt?0x31u:0x301u)&&k.applications[1]->name=="TEST00001"&&k.application_generation==1,
              "first non-shell application only adopts its PID after registration");
        check(k.applications[1]->parameters.size()==1&&k.applications[1]->parameters.front()==(scenario==LaunchCase::reserved?"page=3":""),"only a reserved entry carries a launch string");
        if(scenario==LaunchCase::defaults||scenario==LaunchCase::changed){
            check(!child.appmgr_title_id&&k.app_mounts.empty()&&k.pfs_drives.empty()&&k.fios_overlays.empty(),
                  "missing or changed application metadata cannot publish mounts or process-local title");
            continue;
        }
        check((pid&1)&&child.appmgr_title_id=="TEST00001"&&!k.processes.at(1).appmgr_title_id&&k.app_mounts.size()==(adopt?4u:1u)&&
              k.app_mounts.front().pid==pid&&k.app_mounts.front().name=="app0:"&&k.app_mounts.front().id==0x3e8,
              "Path4 mounts the selected application only for the child");
        const auto& drive=k.pfs_drives.at(k.app_mounts.front().drive);
        check(drive.mode==0x14&&drive.source=="vs0:/vsh/example"&&drive.approved.size()==4&&
              k.fios_overlays.size()==(adopt?4u:1u)&&k.fios_overlays.back().dst=="app0:/"&&k.fios_overlays.back().pid==pid&&
              k.fios_overlays.back().src==k.app_mounts.front().drive+"0:/","immutable source and private FIOS mapping");
        if(adopt){
            const auto& save=k.pfs_drives.at(k.app_mounts[1].drive);
            check(save.mode==0x15&&save.source=="ur0:/user/03/savedata/TEST00001"&&k.app_mounts[1].name=="savedata0:"&&
                  k.ur0->find({"user","03","savedata","TEST00001","sce_sys"})&&
                  !k.ur0->find({"user","03","savedata","TEST00001_TMP"})&&k.ur0->entries.size()==6,
                  "system savedata selects this account and reuses existing directories");
            check(k.running_applications[1]->pid==pid&&!k.running_applications[1]->flags&&
                  k.applications[1]->user_drive_mounts.at(0x3ef)==k.app_mounts[2].name&&
                  k.applications[1]->user_drive_mounts.at(0x3f0)==k.app_mounts[3].name,
                  "registered PID has two distinct vs0 user drives before foreground activation");
            const auto* safe=k.ur0->find({"user","03","savedata","TEST00001","sce_sys","safemem.dat"});
            check(safe&&safe->size==0x10000&&child.safe_memory==std::vector<uint8_t>(0x10000),"a new system application gets a cleared 64 KiB safe memory");
        }else if(scenario==LaunchCase::collision)
            check(k.ur0->entries.size()==5&&k.ur0->find({"user","03","savedata","TEST00001_TMP","sce_sys"})&&
                  !k.ur0->find({"user","03","savedata","TEST00001"}),"existing staging content is never replaced");
        app_mount_teardown(m,c,0,pid);
        if(k.ur0){k.ur0.reset();remove_tree(base);}
        check(k.fios_overlays.empty()&&k.app_mounts.empty()&&k.app_mount_globals.empty()&&k.pfs_drives.empty(),
              "read-only application mount can be released without touching assets");
    }
    Machine accounted;accounted.threads.emplace(1,Thread{});auto& accounted_cpu=accounted.threads.at(1).cpu;accounted_cpu.r[15]=0x1001;
    accounted.modules.push_back(Module{"owned-accounting",0x1001,{}});auto& counted_module=accounted.modules.back();
    counted_module.state=ModuleState::started;counted_module.code_base=0x1000;counted_module.code_size=4;
    counted_module.execute=[](Machine& m,Cpu& cpu,unsigned budget){cpu.instructions+=budget==3?3:2;if(budget!=3)m.fault(cpu.r[15],0,"owned native stop");};
    accounted.dispatch(accounted_cpu,3);check(counted_module.instructions==3,"successful native batches count completed instructions");
    bool accounting_stop=false;try{accounted.dispatch(accounted_cpu,5);}catch(const Fault&){accounting_stop=true;}
    std::ifstream accounting_file("aot-stop.txt");std::string accounting_text((std::istreambuf_iterator<char>(accounting_file)),{});
    check(accounting_stop&&accounting_text.find("instructions=5")!=std::string::npos&&counted_module.instructions==5&&!accounted.kernel_objects->native_batch,"fault evidence and final module counter include the interrupted native batch exactly once");
    {
        // D34 generic VFS path parse (IoFileMgr 3.74 0x81004718/0x8100464c/0x810116d0).
        auto parsed=[](const std::string& path,uint32_t expected,std::string device,std::vector<std::string> components){
            VfsPath out;auto error=parse_vfs_path(path,out);
            return error==expected&&(error||(out.device==device&&out.components==components));
        };
        check(parsed("ur0:app",0,"ur0",{"app"})&&parsed("  ur0:/shell//tabpaper/",0,"ur0",{"shell","tabpaper"}),"device, leading spaces, slashes");
        check(parsed("ur0:a/./b/../c",0,"ur0",{"a","c"})&&parsed("ur0:../../escape",0,"ur0",{"escape"})&&parsed("ur0:a/..",0,"ur0",{}),
              "dot components normalise and never climb above the mount root");
        check(parsed("ur0:.../x",0,"ur0",{"...","x"})&&parsed("ur0:",0,"ur0",{}),"three dots are a name; an empty path has no component");
        std::string sixteen,seventeen;for(int i=0;i<16;i++)sixteen+="/d";seventeen=sixteen+"/d";
        check(parsed("ur0:"+sixteen,0,"ur0",std::vector<std::string>(16,"d"))&&parsed("ur0:"+sixteen+"/",0x80010016,"",{})&&parsed("ur0:"+seventeen,0x80010016,"",{}),
              "sixteen components only when the last ends the path");
        check(parsed("app",0x80010016,"",{})&&parsed(std::string(0x1f,'x')+":a",0x8001005b,"",{})&&parsed("ur0:"+std::string(0x105,'a'),0x8001005b,"",{})&&
              parsed("ur0:"+std::string(0x104,'a'),0,"ur0",{std::string(0x104,'a')}),"device and character limits");
        check(parsed("ur0:\x80",0x80010016,"",{})&&parsed("ur0:\xc3",0x80010016,"",{})&&parsed("ur0:\xfe",0x80010016,"",{})&&
              parsed("ur0:\xc3\xa9",0,"ur0",{"\xc3\xa9"}),"UTF-8 validation");
        // D34 persistent mount: first boot, second boot, isolation, transactions, refusal to repair.
        namespace fs=std::filesystem;
        const auto base=fs::temp_directory_path()/("psvn-d34-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        auto make_console=[&](const char* name){auto root=base/name/"ur0";fs::create_directories(root);std::ofstream(base/name/"ur0.entries")<<"psvn-exfat-entries 3\nvolume exfat virtual 0 64 512 1 40 2 3\nroot 1 3\nnext 1\n";return root;};
        auto first=make_console("first"),second=make_console("second");
        {
            // One time scale on every host: 2026-12-24 20:05:09.3509181 UTC, as ur0_volume.host_ticks writes it.
            constexpr int64_t written=134426163093509181;
            const auto file=base/"time.bin";std::ofstream(file)<<'x';
            std::error_code error;host_time(file,written,error);
#ifdef _MSC_VER
            const auto known=std::chrono::clock_cast<std::chrono::system_clock>(fs::last_write_time(file));
#else
            const auto known=std::chrono::file_clock::to_sys(fs::last_write_time(file));
#endif
            check(!error&&host_time(file)==written&&std::chrono::duration_cast<std::chrono::seconds>(known.time_since_epoch()).count()==1798142709,
                  "host file times count from 1601");
            fs::remove(file);
        }
        auto contents=[](WritableMount& mount,std::vector<std::string> path){
            const auto* file=mount.find(path);std::string bytes(file?file->size:0,'\0');
            if(file)mount.read(*file,0,bytes.data(),bytes.size());return bytes;
        };
        {
            auto mount=WritableMount::open(first,fold_ascii);
            check(mount.entries.empty()&&fs::is_empty(first),"a new console starts with an empty partition");
            mount.make_directory({"app"},6,100);mount.make_directory({"shell"},6,101);mount.make_directory({"shell","tabpaper"},6,102);
            mount.make_directory({"CON"},6,103);mount.make_directory({"name. "},6,104);mount.make_directory({"\xc3\xa9t\xc3\xa9"},6,105);
            const auto& data=mount.create_file({"shell","r.dat"},6,106);
            mount.write(data,0,"hello",5,nullptr);
            const uint64_t later=107;mount.write(data,8,"tail",4,&later);
            check(data.size==12&&data.modified==107&&contents(mount,{"shell","r.dat"})==std::string("hello\0\0\0tail",12),"writes past the end zero the gap");
        }
        {
            auto again=WritableMount::open(first,fold_ascii);
            const auto* tab=again.find({"SHELL","TabPaper"});
            check(again.entries.size()==7&&tab&&tab->directory&&tab->path=="shell/tabpaper"&&tab->attribute==6&&tab->created==102,
                  "a second boot keeps the namespace, metadata and case-insensitive lookup");
            check(again.find({"con"})&&again.find({"name. "})&&again.find({"\xc3\xa9t\xc3\xa9"})&&contents(again,{"SHELL","R.DAT"})==std::string("hello\0\0\0tail",12),
                  "names the host could not hold and file contents persist");
            check(WritableMount::open(second,fold_ascii).entries.empty()&&fs::is_empty(second),"consoles do not share ur0 data");
        }
        {
            // D46: an object linked into an installation tree becomes the partition's own before it changes.
            const auto linked=base/"linked.bin";
            {auto mount=WritableMount::open(second,fold_ascii);mount.write(mount.create_file({"game.bin"},6,1),0,"original",8,nullptr);}
            fs::create_hard_link(second/"0000000000000001",linked);
            auto source=[&]{std::ifstream input(linked,std::ios::binary);return std::string(std::istreambuf_iterator<char>(input),{});};
            {auto mount=WritableMount::open(second,fold_ascii);mount.write(*mount.find({"game.bin"}),0,"CHANGED",7,nullptr);
             check(contents(mount,{"game.bin"})=="CHANGEDl"&&source()=="original"&&fs::hard_link_count(linked)==1,"writing an installed file leaves its source alone");}
            fs::remove(second/"0000000000000001");fs::rename(linked,second/"0000000000000001");fs::remove(second/"0000000000000001");
            std::ofstream(second.parent_path()/"ur0.entries")<<"psvn-exfat-entries 3\nvolume exfat virtual 32768 4194304 512 64 65519 3 3\nroot 1 3\nnext 1\n";
        }
        // Abrupt termination at each transaction stage rolls back to the state before it.
        for(int stage=1;stage<=3;stage++){
            WritableMount::checkpoint=nullptr;
            auto mount=WritableMount::open(first,fold_ascii);
            static int crash_at;crash_at=stage;
            WritableMount::checkpoint=[](int at){if(at==crash_at)throw Fault("simulated termination");};
            bool interrupted=false;
            try{const uint64_t tick=200;mount.write(*mount.find({"shell","r.dat"}),2,"XYZWVUTSRQ",10,&tick);}catch(const Fault&){interrupted=true;}
            WritableMount::checkpoint=nullptr;
            auto after=WritableMount::open(first,fold_ascii);
            check(interrupted&&contents(after,{"shell","r.dat"})==std::string("hello\0\0\0tail",12)&&after.find({"shell","r.dat"})->modified==107,
                  "an interrupted write is rolled back on the next open");
            WritableMount::checkpoint=[](int at){if(at==crash_at)throw Fault("simulated termination");};
            interrupted=false;
            try{after.create_file({"new.bin"},6,201);}catch(const Fault&){interrupted=true;}
            WritableMount::checkpoint=nullptr;
            auto created=WritableMount::open(first,fold_ascii);
            check(interrupted&&!created.find({"new.bin"})&&created.next_object==2&&!fs::exists(first/"0000000000000002"),"an interrupted create leaves no file");
            check(!fs::exists(base/"first"/"ur0.journal")&&created.entries.size()==7,"recovery retires its journal");
        }
        {
            auto mount=WritableMount::open(first,fold_ascii);
            mount.resize(*mount.find({"shell","r.dat"}),3,nullptr);
            check(contents(mount,{"shell","r.dat"})=="hel","truncation keeps the leading bytes");
            mount.resize(*mount.find({"shell","r.dat"}),5,nullptr);
            check(contents(mount,{"shell","r.dat"})==std::string("hel\0\0",5),"growth reads as zeroes");
        }
        {
            // Removal parks the object under the journal; an interruption restores it, a committed leftover is deleted.
            std::string id;
            {auto mount=WritableMount::open(first,fold_ascii);const auto& gone=mount.create_file({"gone.bin"},6,300);mount.write(gone,0,"bye",3,nullptr);
             char name[17];std::snprintf(name,sizeof name,"%016llx",static_cast<unsigned long long>(gone.object));id=name;}
            for(int stage=1;stage<=3;stage++){
                auto mount=WritableMount::open(first,fold_ascii);
                static int crash_at;crash_at=stage;
                WritableMount::checkpoint=[](int at){if(at==crash_at)throw Fault("simulated termination");};
                bool interrupted=false;try{mount.remove_file(*mount.find({"gone.bin"}));}catch(const Fault&){interrupted=true;}
                WritableMount::checkpoint=nullptr;
                auto after=WritableMount::open(first,fold_ascii);
                check(interrupted&&contents(after,{"GONE.BIN"})=="bye"&&fs::exists(first/id)&&!fs::exists(base/"first"/"ur0.removed"/id)&&!fs::exists(base/"first"/"ur0.journal"),
                      "an interrupted removal is rolled back with the object in place");
            }
            {auto mount=WritableMount::open(first,fold_ascii);mount.remove_file(*mount.find({"gone.bin"}));}
            auto removed=WritableMount::open(first,fold_ascii);
            check(!removed.find({"gone.bin"})&&!fs::exists(first/id)&&!fs::exists(base/"first"/"ur0.removed"/id),"a committed removal persists and deletes the object");
            std::ofstream(base/"first"/"ur0.removed"/id)<<"bye";std::ofstream(base/"first"/"ur0.removed"/"00000000000000ff")<<"x";
            check(WritableMount::open(first,fold_ascii).entries.size()==removed.entries.size()&&!fs::exists(base/"first"/"ur0.removed"/id),
                  "the leftover of a committed removal is deleted on the next open");
            check(fs::exists(base/"first"/"ur0.removed"/"00000000000000ff"),"a parked id that was never issued is left alone");
            {auto mount=WritableMount::open(first,fold_ascii);mount.make_directory({"empty"},6,301);bool blocked=false;
             try{mount.remove_directory({"shell"});}catch(const Fault&){blocked=true;}
             mount.remove_directory({"EMPTY"});check(blocked&&!mount.find({"empty"}),"only an empty directory is removed");}
            check(!WritableMount::open(first,fold_ascii).find({"empty"}),"a directory removal persists");
        }
        {
            // D35 exFAT accounting on a 512-byte-cluster test volume (16 slots per cluster, 40 clusters, 2 system
            // clusters, 3 reserved root slots): entry sets of 2 + ceil(units/15) slots, first fit before the end marker,
            // one directory cluster per overflow, files ceil(size/cluster), ENOSPC before any change.
            auto third=make_console("third");
            auto mount=WritableMount::open(third,fold_ascii);
            check(mount.used_clusters()==3&&mount.free_clusters()==37,"a formatted volume holds its system clusters and one root cluster");
            for(const char* name:{"a","b","c","d"})mount.make_directory({name},6,1);
            check(mount.root_end==15&&mount.root_clusters==1&&mount.find({"d"})->slot==12,"entry sets follow the reserved root slots");
            mount.make_directory({"e"},6,1);
            check(mount.root_end==18&&mount.root_clusters==2&&mount.used_clusters()==3+1+5,"the end marker past the last cluster grows the directory");
            mount.remove_directory({"b"});
            const auto& small=mount.create_file({"f"},6,2);
            check(small.slot==6&&mount.root_end==18&&mount.used_clusters()==3+1+4,"a removed entry's slots are reused first fit, and rmdir frees its clusters");
            mount.create_file({std::string(16,'n')},6,3);
            check(mount.find({std::string(16,'n')})->slot==18&&mount.root_end==22,"a 16-unit name needs four slots and skips a three-slot hole");
            check(mount.write(small,0,"x",1,nullptr)==0&&mount.write(small,511,"y",1,nullptr)==0&&mount.used_clusters()==3+1+4+1,"bytes within one cluster use one cluster");
            check(mount.write(small,512,"z",1,nullptr)==0&&mount.used_clusters()==3+1+4+2&&mount.data_length(*mount.find({"a"}))==512,"the next byte takes a second cluster; a directory's size is its DataLength");
            const auto before=mount.free_clusters();
            check(mount.write(small,40*512,"!",1,nullptr)==WritableMount::enospc&&small.size==513,"a write past the heap is ENOSPC with nothing written");
            check(mount.write(small,(before+2)*512,"!",1,nullptr)==WritableMount::enospc&&mount.resize(small,(before+2)*512+1,nullptr)==WritableMount::enospc&&small.size==513,
                  "a write or extension needing more clusters than are free is ENOSPC");
            check(mount.resize(small,(before+2)*512,nullptr)==0&&!mount.free_clusters(),"the last free cluster can be used");
            check(mount.make_directory({"g"},6,4)==WritableMount::enospc&&!mount.find({"g"}),"mkdir without a free cluster is ENOSPC");
            bool stopped=false;try{mount.create_file({"h"},6,5);mount.create_file({"i"},6,5);mount.create_file({"j"},6,5);mount.create_file({"k"},6,5);}catch(const Fault&){stopped=true;}
            check(stopped&&mount.root_end<32,"directory growth without space stops instead of guessing the partial entry set");
            check(mount.resize(small,1,nullptr)==0&&mount.free_clusters()==before+1,"shrinking frees the tail clusters");
            for(int stage=1;stage<=3;stage++){
                static int crash_at;crash_at=stage;
                WritableMount::checkpoint=[](int at){if(at==crash_at)throw Fault("simulated termination");};
                bool interrupted=false;try{mount.rename({"f"},{"c","f2"});}catch(const Fault&){interrupted=true;}
                WritableMount::checkpoint=nullptr;
                mount=WritableMount::open(third,fold_ascii);
                check(interrupted&&mount.find({"f"})&&!mount.find({"c","f2"})&&mount.find({"c"})->end==0,"an interrupted rename is rolled back");
            }
            mount.rename({"f"},{"c","f2"});
            check(mount.find({"c","f2"})->slot==0&&mount.find({"c"})->end==3&&mount.find({"c","f2"})->size==1,"a rename inserts the set in the destination directory");
            auto again=WritableMount::open(third,fold_ascii);
            check(again.used_clusters()==mount.used_clusters()&&again.volume.origin=="virtual"&&again.root_end==mount.root_end,"the volume and its allocation persist");
            std::ofstream(base/"third"/"ur0.entries")<<"psvn-exfat-entries 2\nnext 1\n";
            stopped=false;try{WritableMount::open(third,fold_ascii);}catch(const Fault&){stopped=true;}
            check(stopped,"metadata without a volume geometry needs an explicit migration");
        }
        {
            // D37 FAT16 (exfatfs 3.74 FAT branch) on a 512-byte-cluster test volume: 1 reserved sector, two 1-sector FATs,
            // a 64-entry root (4 sectors) and 40 clusters.
            const auto root=base/"fat"/"vd0";fs::create_directories(root);
            std::ofstream(base/"fat"/"vd0.entries")<<"psvn-exfat-entries 3\nvolume fat16 virtual 0 47 512 1 40 1 1 64\nroot 0 0\nnext 1\n";
            auto mount=WritableMount::open(root,fold_ascii);
            check(mount.volume.fat16()&&mount.used_clusters()==0&&mount.free_clusters()==40,"a formatted FAT16 volume keeps its FATs and root outside the heap");
            check(mount.make_directory({"network"},6,1)==0&&mount.root_end==2&&mount.find({"NETWORK"})->short_name=="NETWORK"&&mount.find({"network"})->end==2
                  &&mount.used_clusters()==1,"a lower-case name takes a long-name entry and its 8.3 entry; the directory starts after \".\" and \"..\"");
            const auto& stats=mount.create_file({"network","ifstat.bin"},6,1);
            check(stats.slot==2&&stats.short_name=="IFSTAT.BIN"&&mount.find({"network"})->end==4&&mount.used_clusters()==1,"a new file owns no cluster");
            const std::string bytes(192,'\x5a');
            check(mount.write(stats,0,bytes.data(),bytes.size(),nullptr)==0&&mount.used_clusters()==2,"192 bytes take one cluster");
            mount.create_file({"NAME.TXT"},6,1);
            check(mount.find({"name.txt"})->slot==2&&mount.root_end==3,"a valid upper-case 8.3 name is one short entry");
            mount.create_file({"longfilename.txt"},6,1);mount.create_file({"longfiles.txt"},6,1);
            check(mount.find({"longfilename.txt"})->short_name=="LONGFI~1.TXT"&&mount.find({"longfiles.txt"})->short_name=="LONGFI~2.TXT"&&mount.root_end==8,
                  "a lossy name gets a numeric tail, bumped past existing 8.3 entries");
            for(int i=1;i<=8;i++)mount.create_file({"longfilename"+std::to_string(i)+".txt"},6,1);
            check(mount.find({"longfilename8.txt"})->short_name=="LONGF~01.TXT"&&mount.root_end==32,"tail digits are written least significant first (counter 10 is ~01)");
            check(mount.alias({"LONGFI~1.TXT"})==mount.find({"longfilename.txt"})&&mount.alias({"longfi~2.txt"})&&!mount.alias({"NAME.TXT"}),
                  "an 8.3 alias names its entry in any ASCII case");
            for(const char* name:{"a+b","a.b.c",".hidden","\xc3\xa9t\xc3\xa9"}){
                bool stopped=false;try{mount.create_file({name},6,1);}catch(const Fault&){stopped=true;}
                check(stopped&&!mount.find({name}),"names whose 8.3 alias is pseudo-random or not modelled stop");
            }
            check(mount.write(stats,0x100000000ull,"x",1,nullptr)==0x8001001bu&&stats.size==192,"a FAT16 write ending at 4 GiB is EFBIG");
            mount.rename({"NAME.TXT"},{"network","renamed.txt"});
            check(mount.find({"network","renamed.txt"})->short_name=="RENAMED.TXT"&&mount.find({"network","renamed.txt"})->slot==4&&mount.find({"network"})->end==6,
                  "a rename writes a new entry set and 8.3 alias");
            for(int i=0;mount.root_end<64;i++){char name[8];std::snprintf(name,sizeof name,"F%02d",i);mount.create_file({name},6,1);}
            check(mount.insertion({"MORE"})==WritableMount::enospc&&mount.make_directory({"MORE"},6,1)==WritableMount::enospc&&mount.used_clusters()==2,
                  "the fixed root never grows: a full root is ENOSPC and mkdir keeps no cluster");
            for(const auto& [key,entry]:mount.entries)if(key.find('/')==std::string::npos&&entry.slot==63){mount.remove_file(entry);break;}
            bool stopped=false;try{mount.insertion({"lower"});}catch(const Fault&){stopped=true;}
            check(stopped&&mount.insertion({"UPPER"})==0,"a set that only partly fits the root stops; one that fits a freed slot does not");
            for(int i=0;i<9;i++)mount.create_file({"network","N"+std::to_string(i)},6,1);
            stopped=false;try{mount.create_file({"network","LAST"},6,1);}catch(const Fault&){stopped=true;}
            check(stopped&&mount.find({"network"})->clusters==1,"FAT16 directory growth stops");
            auto again=WritableMount::open(root,fold_ascii);
            check(again.find({"longfilename8.txt"})->short_name=="LONGF~01.TXT"&&again.root_end==64&&again.used_clusters()==mount.used_clusters()
                  &&again.find({"network","ifstat.bin"})->size==192,"short names, slots and data persist");
            for(int stage=1;stage<=3;stage++){
                static int crash_at;crash_at=stage;
                WritableMount::checkpoint=[](int at){if(at==crash_at)throw Fault("simulated termination");};
                bool interrupted=false;try{again.remove_file(*again.find({"network","ifstat.bin"}));}catch(const Fault&){interrupted=true;}
                WritableMount::checkpoint=nullptr;
                again=WritableMount::open(root,fold_ascii);
                check(interrupted&&again.find({"network","ifstat.bin"})&&again.find({"network","ifstat.bin"})->size==192,"an interrupted FAT16 removal is rolled back");
            }
            std::ofstream(base/"fat"/"vd0.entries")<<"psvn-exfat-entries 3\nvolume fat16 virtual 0 47 512 1 40 1 1 64\nroot 0 5\nnext 1\n"
                                                    "d 6 1 1 0 1 2 LONGNA~1 longname\nd 6 1 1 3 1 2 LONGNA~1 LONGNA~1\n";
            stopped=false;try{WritableMount::open(root,fold_ascii);}catch(const Fault&){stopped=true;}
            check(stopped,"metadata whose 8.3 aliases name two entries stops");
            std::ofstream(base/"fat"/"vd0.entries")<<"psvn-exfat-entries 3\nvolume fat16 virtual 0 47 512 1 39 1 1 64\nroot 0 0\nnext 1\n";
            stopped=false;try{WritableMount::open(root,fold_ascii);}catch(const Fault&){stopped=true;}
            check(stopped,"a FAT16 cluster count the mount would recount differently stops");
        }
        // External changes are not transactions: they stop and nothing is touched.
        const auto object=first/"0000000000000001";
        {std::ofstream(object,std::ios::app)<<"x";}
        bool refused=false;
        try{WritableMount::open(first,fold_ascii);}catch(const Fault&){refused=true;}
        check(refused&&fs::file_size(object)==6,"a file changed outside the runtime stops and is left untouched");
        fs::resize_file(object,5);fs::create_directory(first/"stray");refused=false;
        try{WritableMount::open(first,fold_ascii);}catch(const Fault&){refused=true;}
        check(refused&&fs::exists(first/"stray"),"an unlisted host entry stops and is left untouched");
        fs::remove(first/"stray");fs::remove(base/"first"/"ur0.entries");refused=false;
        try{WritableMount::open(first,fold_ascii);}catch(const Fault&){refused=true;}
        check(refused&&fs::exists(object),"missing metadata is never recreated over existing data");
        remove_tree(base);
    }
    Cpu c;
    check(c.add(0xffffffffu,0,1,true)==0,"ADC wraps");
    check(c.cond(0)&&c.cond(2)&&!c.cond(6),"ADC carry/zero without overflow");
    check(c.add(0x7fffffffu,0,1,true)==0x80000000u,"signed overflow result");
    check(c.cond(4)&&c.cond(6)&&!c.cond(2),"signed overflow flags");
    check(c.add(3,~5u,1,true)==0xfffffffeu&&!c.cond(2),"SUB borrow");
    check(c.add(0,~0xffffffffu,0,true)==0&&!c.cond(2),"SBC wide borrow");
    check(c.shift(0x80000001,0,32,true)==0&&c.cond(2),"LSL 32 carry");
    check(c.shift(0x80000001,1,32,true)==0&&c.cond(2),"LSR 32 carry");
    check(c.shift(0x80000001,2,255,true)==0xffffffffu,"ASR saturates");
    check(c.shift(0x80000001,3,32,true)==0x80000001u&&c.cond(2),"ROR 32 carry");
    c.df(31,1.5);check(c.v[62]==0&&c.v[63]==0x3ff80000u,"D31 independent storage");
    c.sf(1,2.0f);check(c.v[1]==0x40000000u,"single alias bits");
    c.v[0]=0xffffffffu;c.fp_from_int(false,true,1,0);
    check(c.v[1]==0x4f800000u&&(c.fpscr&16),"unsigned integer to float rounding/inexact");
    c.fpscr=0;c.v[0]=0xffffffffu;c.fp_from_int(false,false,1,0);
    check(c.v[1]==0xbf800000u,"signed integer conversion");
    c.sf(0,1.5f);c.fp_convert(true,1,0);check(c.df(1)==1.5,"float/double conversion");
    // With IXC set, the paths without a host FP scope give the bits and the flags of the full one.
    for(const unsigned op:{0u,1u,2u,3u,4u,5u,6u,7u,8u,10u,11u,12u,13u,14u,16u,17u,18u,20u,21u,22u,23u,24u,25u,26u,27u,28u,29u})for(const uint32_t mode:{0u,0x80u,0x03000000u}){
        const uint32_t values[]={0u,0x80000000u,1u,0x807fffffu,0x00800000u,0x80800001u,0x1f800001u,0x20000000u,0x3f800000u,0xbf800001u,0x33800000u,0x5f7fffffu,0xdf800000u,0x7f7fffffu,0xff800000u,0x7f800000u,0x7fc00001u,0x7f800001u};
        if((mode&0x03000000u)&&op<8)continue; // FZ and DN stop in VFP code
        for(const auto x:values)for(const auto y:values)for(const auto z:{0x80000000u,0x3f800000u,0x00800000u,0xdf7fffffu}){
            Cpu full,quick,near;for(auto* q:{&full,&quick,&near}){q->v[0]=x;q->v[1]=y;q->v[2]=z;q->fpscr=mode|(q==&full?0u:16u);}
            if((mode&0x03000000u)&&(op==25||op==26))continue;
            full.fp_binary(op,false,2,0,1);quick.fp_binary(op,false,2,0,1);const bool taken=near.quick_fp_binary(op,false,2,0,1);
            check(taken||(near.v[2]==z&&near.fpscr==(mode|16)),"declined arithmetic leaves the state alone");if(!taken)near.fp_binary(op,false,2,0,1);
            if(quick.v[2]!=full.v[2]||near.v[2]!=full.v[2]||quick.fpscr!=(full.fpscr|16)||near.fpscr!=quick.fpscr){
                std::cerr<<"op "<<op<<std::hex<<" "<<x<<" "<<y<<" "<<z<<": "<<full.v[2]<<" "<<quick.v[2]<<" "<<near.v[2]<<" flags "<<full.fpscr<<" "<<quick.fpscr<<" "<<near.fpscr<<std::dec<<"\n";
                check(false,"quick floating-point arithmetic");
            }
        }
    }
    // Flags of additions, subtractions and results, and every condition on them, against their definitions (ARM ARM A2.2.1, A8.3).
    {
        const uint32_t edges[]={0,1,2,0x7ffffffeu,0x7fffffffu,0x80000000u,0x80000001u,0xfffffffeu,0xffffffffu,0x12345678u};
        const auto conditions=[&]<unsigned... C>(const Cpu& cpu,std::integer_sequence<unsigned,C...>){
            const uint32_t f=cpu.cpsr>>28;const bool n=f&8,z=f&4,c=f&2,v=f&1;
            const bool holds[]={z,!z,c,!c,n,!n,v,!v,c&&!z,!c||z,n==v,n!=v,!z&&n==v,z||n!=v,true,false};
            (check(cpu.cond(C)==(C==15?cpu.cond(15):holds[C]),"condition of a known code"),...);
            for(volatile unsigned k=0;k<15;k=k+1)check(cpu.cond(k)==holds[k],"condition of a code found at run time");
        };
        const auto every=std::make_integer_sequence<unsigned,16>{};
        for(uint32_t value=0;value<32;value++){Cpu cpu;cpu.cpsr=value<<27|0x000f0020u;check(cpu.cpsr==(value<<27|0x000f0020u),"CPSR as one register");conditions(cpu,every);}
        for(const uint32_t a:edges)for(const uint32_t b:edges)for(const uint32_t carry:{0u,1u}){
            const uint64_t sum=uint64_t(a)+b+carry;const int64_t signed_sum=int64_t(int32_t(a))+int32_t(b)+carry;const uint32_t v=uint32_t(sum);
            const uint32_t flags=(v&0x80000000u)|(v?0:1u<<30)|(uint32_t(sum>>32)<<29)|(signed_sum!=int32_t(v)?1u<<28:0);
            Cpu cpus[3];for(auto& cpu:cpus)cpu.cpsr=0xf80f0000u;
            const uint32_t results[]={cpus[0].add(a,b,carry,true),carry?cpus[1].near_add(a,b,1,true):cpus[1].near_add(a,b,0,true),cpus[2].near_add(a,b,carry,false)};
            for(unsigned k=0;k<3;k++)check(results[k]==v&&cpus[k].cpsr==(0x080f0000u|(k==2?0xf0000000u:flags)),"flags of an addition or subtraction");
            conditions(cpus[0],every);cpus[0].nz(a);check(cpus[0].cpsr==(0x080f0000u|(flags&0x30000000u)|(a&0x80000000u)|(a?0:1u<<30)),"N and Z of a result");
        }
    }
    // The same for comparisons and conversions: an accepted quick form gives the state of the full one, a declined one none.
    for(const uint32_t mode:{0u,16u,0x00400010u}){
        const uint32_t values[]={0u,0x80000000u,1u,0x3f800000u,0xbfc00000u,0x4b000001u,0x4effffffu,0x4f000000u,0xcf000000u,0xcf000001u,0x4f7fffffu,0x4f800000u,0x7f800000u,0x7fc00001u,0x7f800001u};
        unsigned accepted=0;
        const auto same=[&](uint32_t x,uint32_t y,auto&& quick,auto&& full){
            Cpu a,b;for(auto* q:{&a,&b}){q->v[0]=x;q->v[1]=y;q->v[2]=0x12345678u;q->v[3]=0x9abcdef0u;q->v[4]=x;q->v[5]=y;q->fpscr=mode;}
            const Cpu before=a;const bool taken=quick(a);full(b);accepted+=taken;
            check(taken?a.v==b.v&&a.fpscr==b.fpscr&&a.cpsr==b.cpsr:a.v==before.v&&a.fpscr==before.fpscr,"quick floating-point comparison or conversion");
        };
        for(const auto x:values)for(const auto y:values)for(const bool dp:{false,true}){
            for(const int other:{1,-1})same(x,y,[&](Cpu& q){return q.quick_fp_compare(dp,0,other);},[&](Cpu& q){q.fp_compare(dp,0,other);});
            for(const bool sign:{false,true}){
                same(x,y,[&](Cpu& q){return q.quick_fp_from_int(dp,sign,dp?1:2,0);},[&](Cpu& q){q.fp_from_int(dp,sign,dp?1:2,0);});
                for(const bool toward:{false,true})same(x,y,[&](Cpu& q){return q.quick_fp_to_int(dp,sign,toward,2,0);},[&](Cpu& q){q.fp_to_int(dp,sign,toward,2,0);});
            }
        }
        if(mode==16)check(accepted>1000,"common comparisons and conversions take the quick form");
    }
    for(const auto& [value,truncated,natural,inexact]:{std::tuple{0x4effffffu,0x7fffff80u,0x7fffff80u,false},{0x4f000000u,0x7fffffffu,0x80000000u,false},{0xcf000000u,0x80000000u,0u,false},
            {0xbf7fffffu,0u,0u,true},{0xbf800000u,0xffffffffu,0u,false},{0x3fc00000u,1u,1u,true},{0x4f7fffffu,0x7fffffffu,0xffffff00u,false},{0x4f800000u,0x7fffffffu,0xffffffffu,false}}){
        Cpu q;q.v[1]=value;q.neon_convert(2,0,1);const bool sign_inexact=q.fpscr&16;q.neon_convert(3,2,1);
        check(q.v[0]==truncated&&q.v[2]==natural&&sign_inexact==inexact,"NEON conversions to integers truncate and saturate");
    }
    for(const uint32_t value:{0u,1u,0x7fffffffu,0x80000001u,0xffffffffu,0x01000001u,0xff7fffffu})for(const unsigned op:{0u,1u}){
        Cpu full,quick;full.v[1]=quick.v[1]=value;quick.fpscr=16;full.neon_convert(op,0,1);quick.neon_convert(op,0,1);
        check(full.v[0]==quick.v[0],"integers convert alike with IXC set");
    }
    c.sf(0,1.0f);c.v[1]=0x33800000u;c.fpscr=0;c.fp_binary(0,false,2,0,1);
    check(c.v[2]==0x3f800000u,"VFP ties to even");
    c.fpscr=1u<<22;c.fp_binary(0,false,2,0,1);check(c.v[2]==0x3f800001u,"VFP upward rounding");
    c.fpscr=0;c.df(0,-1.75);c.fp_to_int(true,false,true,3,0);check(c.v[3]==0xffffffffu&&(c.fpscr&16),"VFP signed truncation");
    c.fpscr=0;c.sf(0,1.0f);c.sf(1,2.0f);c.fp_compare(false,0,1);check((c.fpscr>>28)==8,"VFP comparison flags");
    c.fpscr=16;c.v[1]=0x80000000;c.fp_binary(3,false,2,0,1);
    check(c.v[2]==0xff800000&&c.fpscr==18,"VFP division by negative zero preserves sticky flags and sets DZC");
    c.fp_binary(0,false,2,2,0);
    check(c.v[2]==0xff800000&&c.fpscr==18,"infinity plus finite remains infinite");
    c.fp_binary(2,false,2,2,1);
    check(c.v[2]==0x7fc00000&&c.fpscr==19,"infinity times zero yields default NaN and sets IOC");
    bool blocked=false;
    // op, n, m, d, result, FPSCR: NaN operand order and payload, gradual underflow and tininess before rounding.
    for(auto test:std::array<std::array<uint32_t,6>,13>{{
        {0,0x7fc12345,0x3f800000,0,0x7fc12345,0},{0,0x3f800000,0x7f800001,0,0x7fc00001,1},{1,0x7fc00001,0xff800002,0,0xffc00002,1},
        {1,0xffc00003,0x7fc00004,0,0xffc00003,0},{4,0xbf800000,0xbf800000,0,0x7fc00000,1},{4,0x7fc00009,0x7f800001,0,0x7fc00009,0},
        {0,1,1,0,2,0},{2,0x00800000,0x3f000000,0,0x00400000,0},{2,0x00800001,0x3f000000,0,0x00400000,0x18},
        {2,0x3f7ffffe,0x00800001,0,0x00800000,0x18},{6,0x7f800000,0,0x3f800000,0xffc00000,1},{7,0x7f800000,0,0,0xffc00000,1},
        {25,0x3f800000,0x3f800000,0x7fc00005,0xffc00005,0}}}){
        Cpu ieee;ieee.v[0]=test[1];ieee.v[1]=test[2];ieee.v[2]=test[3];ieee.fp_binary(test[0],false,2,0,1);
        check(ieee.v[2]==test[4]&&ieee.fpscr==test[5],"VFP NaN propagation and subnormal results");
    }
    {
        Cpu ieee;ieee.v[0]=0x7fc00000;ieee.v[1]=1;
        ieee.fp_compare(false,0,1);check(ieee.fpscr==0x30000000,"VCMP leaves a quiet NaN unordered without IOC");
        ieee.fp_compare(false,1,-1);check(ieee.fpscr==0x20000000,"a subnormal is greater than zero");
        ieee.fp_compare(false,0,64+1);check(ieee.fpscr==0x30000001,"VCMPE signals a quiet NaN");
        ieee.fpscr=0;ieee.fp_compare(false,1,-2);check(ieee.fpscr==0x20000000,"VCMPE with zero");
        ieee.fp_to_int(false,false,true,3,0);check(!ieee.v[3]&&(ieee.fpscr&1),"NaN converts to zero");
        ieee.fpscr=0;ieee.v[4]=0x20000000;ieee.v[5]=0x7ff80000;ieee.fp_convert(false,6,2);check(ieee.v[6]==0x7fc00001&&!ieee.fpscr,"narrowing keeps the top of a NaN payload");
        ieee.df(2,-0x1.8p-149);ieee.fp_convert(false,6,2);check(ieee.v[6]==0x80000002&&ieee.fpscr==0x18,"narrowing underflows gradually");
        ieee.fpscr=0;ieee.df(2,-0x1.fffffffffffffp-127);ieee.fp_convert(false,6,2);check(ieee.v[6]==0x80800000&&ieee.fpscr==0x18,"narrowing up to the smallest normal is still tiny");
        ieee.fpscr=0;check(ieee.fp_to_half(0x7f802001)==0x7e01&&ieee.fpscr==1,"half precision NaN");
        ieee.fpscr=0;check(ieee.fp_to_half(0x80000001)==0x8000&&ieee.fpscr==0x18,"a subnormal single underflows to a half zero");
    }
    for(auto test:std::array<std::array<uint32_t,4>,18>{{
        {0x3fc00000,0x40000000,0x40400000,0},{0x80000000,0xc0000000,0,0},
        {0,0xc0000000,0x80000000,0},{0x7f800000,0xbf800000,0xff800000,0},
        {0x7f800000,0,0x7fc00000,1},{0xff800000,0x80000000,0x7fc00000,1},
        {0xffc12345,0x3f800000,0x7fc00000,0},{0x7f812345,0x3f800000,0x7fc00000,1},
        {1,0x3f800000,0,0x80},{0x80000001,0x3f800000,0x80000000,0x80},
        {1,0x7f800000,0x7fc00000,0x81},{0x7fc00000,0x80000001,0x7fc00000,0x80},
        {0x00800000,0x3f000000,0,8},{0x80800000,0x3f7fffff,0x80000000,8},
        {0x7f000000,0x40000000,0x7f800000,0x14},{0x7f7fffff,0x3f800001,0x7f800000,0x14},
        {0x3f800001,0x3fc00000,0x3fc00002,16},{0x3f800003,0x3fc00000,0x3fc00004,16}
    }})for(uint32_t controls:{0u,0xfbf79f00u}){
        Cpu neon;neon.v[0]=test[0];neon.v[1]=test[1];neon.fpscr=controls|2;neon.cpsr=0xf80f0000;
        neon.fp_binary(8,false,0,0,1);
        check(neon.v[0]==test[2]&&neon.fpscr==(controls|2|test[3])&&neon.cpsr==0xf80f0000,"Advanced SIMD multiply uses nearest-even/default NaN/flush-to-zero and cumulative exceptions independently of VFP controls");
    }
    for(auto test:std::array<std::array<uint32_t,3>,20>{{
        {0x3f800000,0x3f7f8000,0},{0xbf800000,0xbf7f8000,0},{0x40000000,0x3eff8000,0},
        {0x437f0000,0x3b808000,0},{0x00800000,0x7e7f8000,0},{0x7e000000,0x00ff8000,0},
        {0x7e800000,0,8},{0xff7fffff,0x80000000,8},{0x7f800000,0,0},{0xff800000,0x80000000,0},
        {0,0x7f800000,2},{0x80000000,0xff800000,2},{0x80000001,0xff800000,0x82},
        {0xffc12345,0x7fc00000,0},{0x7f812345,0x7fc00000,1},
        {0x3f807fff,0x3f7f8000,0},{0x3f808000,0x3f7e8000,0},{0x3f80ffff,0x3f7e8000,0},
        {0x3fc00000,0x3f2a8000,0},{0x3fffffff,0x3f000000,0}
    }}){
        Cpu reciprocal;reciprocal.v[63]=test[0];reciprocal.fpscr=0xfbf79f00;reciprocal.fp_binary(9,false,63,63,0);
        check(reciprocal.v[63]==test[1]&&reciprocal.fpscr==(0xfbf79f00|test[2]),"reciprocal estimate retains Arm's precision, special values and cumulative exceptions");
    }
    for(auto test:std::array<std::array<uint32_t,4>,10>{{
        {0x3f800000,0x3f800000,0x3f800000,0},{0x3fc00000,0x40000000,0xbf800000,0},
        {0xbf800000,0x3f800000,0x40400000,0},{0,0x7f800000,0x40000000,0},
        {0x80000001,0xff800000,0x40000000,0x80},{0x7f812345,0,0x7fc00000,1},
        {0x7f800000,0xbf800000,0x7f800000,0},{0x00800000,0x3f000000,0x40000000,8},
        {0x7f000000,0x40000000,0xff800000,0x14},{0x3f800001,0x3fc00000,0x3efffff8,16}
    }}){
        Cpu reciprocal;reciprocal.v[0]=test[0];reciprocal.v[1]=test[1];reciprocal.fpscr=0xfbf79f00;reciprocal.fp_binary(10,false,0,0,1);
        check(reciprocal.v[0]==test[2]&&reciprocal.fpscr==(0xfbf79f00|test[3]),"Armv7 reciprocal step rounds its multiply separately, handles zero-times-infinity and retains sticky exceptions");
    }
    // Independent midpoint reference for both exponent parities and all 128 bins.
    for(unsigned exponent:{126u,127u})for(unsigned bin=0;bin<128;bin++){
        Cpu estimate;estimate.fpscr=0xfbf79f00;
        estimate.v[0]=(exponent<<23)|(bin<<16);
        const double midpoint=(1.0+(bin+0.5)/128.0)*(exponent==126?0.5:0.25);
        const auto rounded=unsigned(std::lround(256.0/std::sqrt(midpoint)));
        estimate.fp_binary(19,false,0,0,0);
        check(estimate.v[0]==(((380-exponent)/2<<23)|((rounded-256)<<15))&&estimate.fpscr==0xfbf79f00,
              "VRSQRTE.F32 mantissa bin and standard controls");
    }
    for(auto test:std::array<std::array<uint32_t,3>,6>{{
        {0,0x7f800000,2},{0x80000001,0xff800000,0x82},{0x7f800000,0,0},
        {0xff800000,0x7fc00000,1},{0xffc12345,0x7fc00000,0},{0x7f812345,0x7fc00000,1}
    }}){
        Cpu estimate;estimate.v[0]=test[0];estimate.fp_binary(19,false,0,0,0);
        check(estimate.v[0]==test[1]&&estimate.fpscr==test[2],"VRSQRTE.F32 exceptional operand");
    }
    Cpu refinement;refinement.v[0]=0x7f800000;refinement.v[1]=0;
    refinement.fp_binary(20,false,2,0,1);
    check(refinement.v[2]==0x3fc00000&&!refinement.fpscr,"VRSQRTS.F32 infinity times zero");
    Machine m;m.map(0x1000,16,6);m.write(0x1001,0x12345678,4);
    check(m.read(0x1001,4)==0x12345678,"unaligned little-endian memory");
    check(m.read(0x1ffc,4)==0&&m.readable[1],"a mapping covers whole pages, which translated code then reads by itself");
    try{m.map(0x1008,8,6);throw std::runtime_error("overlap accepted");}catch(const Fault&){}
    m.map(0x2000,16,5);blocked=false;
    try{m.write(0x2000,1,4);}catch(const Fault&){blocked=true;}check(blocked,"executable write must stop");
    m.imports.emplace(0x3000,Import{0x3000,1,2,"sceGxmBeginCommandList"});c.r[15]=0x3001;blocked=false;
    try{m.service(c);}catch(const Fault&){blocked=true;}check(blocked,"missing device import must stop");
    m.imports.emplace(0x3010,Import{0x3010,1,3,"sceKernelAllocMemBlock"});
    c.r[15]=0x3011;c.r[14]=0x4001;c.r[1]=0x09408060;c.r[2]=262144;c.r[3]=0;m.service(c);
    check(m.blocks.at(int(c.r[0])).first==0xa0000000u,"separate CDRAM address range");
    c.r[15]=0x3011;c.r[1]=0xdeadbeef;blocked=false;
    try{m.service(c);}catch(const Fault&){blocked=true;}check(blocked,"unknown memory type must stop");
    m.bindings.emplace(0x3020,0x4001);c.r[15]=0x3021;c.r[0]=123;c.r[14]=0x5001;
    check(m.service(c)&&c.r[15]==0x4001&&c.r[14]==0x5001&&c.r[0]==123,"original import binding preserves ABI registers/mode");
    {
        Machine m;Cpu c;m.map(0x1000,0x1000,6);
        auto& t=m.kernel_objects->timers[9];t.attributes=0x100;t.running=true;
        auto& worker=m.threads.emplace(m.current,Thread{}).first->second;
        m.imports.emplace(0x9000,Import{0x9000,0x859a24b1u,0x4e0ea70du,"_sceKernelWaitEvent"});
        m.write(0x1010,0x1030,4);m.write(0x1030,55,4);m.write(0x1034,66,4);
        auto wait=[&]{
            c.r[0]=9;c.r[1]=0x8000;c.r[2]=0x1020;c.r[3]=0x1010;c.r[15]=0x9000;m.service(c);
        };
        t.event=KernelObjects::TimerEvent{1,0,10,10};
        wait();m.microseconds=9;expire_timers(m);
        check(worker.state==Thread::waiting&&!m.read(0x1020,4)&&m.read(0x1030,4)==55,"timer wait cannot return early");
        m.microseconds=10;expire_timers(m);
        check(worker.state==Thread::ready&&!worker.cpu.r[0]&&m.read(0x1020,4)==0x8000&&
              !m.read(0x1030,4)&&!m.read(0x1034,4)&&!t.signaled&&!t.wait,"timer pulse wakes exactly one waiter with zero data");
        t.signaled=true;t.event=KernelObjects::TimerEvent{1,0,10,20};m.microseconds=20;expire_timers(m);
        check(!t.signaled,"pulse without a waiter is not latched");
        t.event=KernelObjects::TimerEvent{0,0,10,30};m.microseconds=30;expire_timers(m);
        check(t.signaled,"set latches before a wait");
        wait();check(worker.state==Thread::ready&&!t.signaled&&!c.r[0],"auto-clear consumes latched timer");
        auto cancel=[&](uint32_t id){m.imports.insert_or_assign(0x9010,Import{0x9010,0x859a24b1u,0x29483405u,"_sceKernelCancelEvent"});
            m.write(0x1050,7,4);c.r[0]=id;c.r[1]=0x1050;c.r[15]=0x9010;m.service(c);return c.r[0];};
        check(!cancel(9)&&!m.read(0x1050,4)&&cancel(0x7fffffff)==0x80028201u&&!m.read(0x1050,4),"cancelling a timer without waiters");
        t.running=false;wait();
        check(worker.state==Thread::waiting&&!cancel(9)&&m.read(0x1050,4)==1&&worker.state==Thread::ready&&worker.cpu.r[0]==0x80028007u&&
              m.read(0x1020,4)==0x10&&!t.wait,"cancelling a timer event ends its wait");
        t.running=true;
        m.write(0x1014,0x1040,4);
        bool rejected=false;try{wait();}catch(const Fault&){rejected=true;}
        check(rejected&&!t.wait,"unsupported timed wait cannot consume an event");
    }
    {
        Machine host,other;Cpu cpu;auto& k=*host.kernel_objects;
        host.threads.try_emplace(1);
        k.callbacks.emplace(100,KernelObjects::Callback{"usb",0x8001,0,1});
        k.callbacks.emplace(101,KernelObjects::Callback{"other",0x9001,0,1});
        auto listener=[&](uint32_t id,bool remove=false,uint32_t flags=1){
            host.imports.insert_or_assign(0x2000,Import{0x2000,0xc3aeab67u,remove?0x0585ea80u:0x9a820167u,"SceUsbd"});
            cpu.r[15]=0x2000;cpu.r[0]=id;cpu.r[1]=flags;host.service(cpu);return cpu.r[0];};
        check(listener(1)==0x80240003u&&!k.usb_listener,"USBD requires a callback, not a thread");
        check(!listener(100)&&k.usb_listener&&k.usb_listener->process==1&&k.usb_listener->flags==1&&
            !k.callbacks.at(100).notify_count&&!other.kernel_objects->usb_listener,"USB registration on an empty host bus");
        check(listener(100)==0x80240005u&&listener(101)==0x80240005u&&listener(1)==0x80240003u,"USBD class before duplicate check");
        check(!listener(101,true)&&k.usb_listener->callback==100,"unregistering a different callback preserves the slot");
        check(!listener(100,true)&&!k.usb_listener&&!listener(101,false,0)&&!k.usb_listener->flags,"USBD slot reuse");
        bool blocked=false;try{listener(999);}catch(const Fault&){blocked=true;}
        check(blocked&&k.usb_listener->callback==101,"unknown UID cannot replace the USB callback");
        auto ctrl=[&](uint32_t id,bool remove=false){
            host.imports.insert_or_assign(0x2004,Import{0x2004,0x35c5acd4u,remove?0x64db80c8u:0x25b77e4fu,"SceVshBridge"});
            cpu.r[15]=0x2004;cpu.r[0]=id;host.service(cpu);return cpu.r[0];};
        auto& caps=k.processes.at(1).capability.emplace();
        check(ctrl(999)==0x80010058u&&ctrl(999,true)==0x80010058u,"Ctrl checks access before translating UIDs");
        caps[0]=0x40;
        for(unsigned i=0;i<16;++i)check(!ctrl(100)&&k.ctrl_listeners[i]&&k.ctrl_listeners[i]->process==1,"Ctrl admits duplicates");
        check(!ctrl(101)&&k.ctrl_listeners.back()->callback==100&&!k.callbacks.at(100).notify_count,"a full Ctrl list is unchanged");
        check(!ctrl(100,true)&&!k.ctrl_listeners.front()&&!k.ctrl_listeners.back()&&!ctrl(101)&&
            k.ctrl_listeners.front()->callback==101&&k.usb_listener->callback==101,"Ctrl removes all matches and reuses its first slot");
        auto remote=[&](uint32_t uid,bool remove=false){
            host.imports.insert_or_assign(0x200c,Import{0x200c,0xd197e3c7u,remove?0x103eb2b0u:0x0a06b7e4u,"SceCtrl"});
            cpu.r[15]=0x200c;cpu.r[0]=uid;host.service(cpu);return cpu.r[0];};
        check(remote(1)==0x803400ffu&&remote(100,true)==0x803400ffu,"BD remote rejects a non-callback and an absent registration");
        k.callbacks.at(100).notify_count=3;
        for(unsigned i=0;i<16;i++)check(remote(100)==3&&k.bd_rmc_listeners[i]->process==1,"each slot reports the pending callback count");
        check(remote(101)==0x803400ffu&&remote(100,true)==3&&!k.bd_rmc_listeners[0]&&k.bd_rmc_listeners[1]->callback==100&&
              k.callbacks.at(100).notify_count==3,"a full BD list rejects additions and removal consumes only one slot, not a notification");
        k.callbacks.at(100).notify_count=0;
        check(!remote(101)&&k.bd_rmc_listeners[0]->callback==101&&!remote(101,true)&&k.ctrl_listeners[0]->callback==101,
              "BD callback slot reuse leaves the VshBridge controller list alone");
        auto bt=[&](int thread,uint32_t uid,bool remove=false,uint32_t value=0){
            host.current=thread;
            host.imports.insert_or_assign(0x2008,Import{0x2008,0x9785db68u,remove?0x605ef71fu:0xa23fb154u,"SceBt"});
            cpu.r[15]=0x2008;cpu.r[0]=uid;cpu.r[1]=0xdeadbeef;cpu.r[2]=0x2000;cpu.r[3]=value;
            host.service(cpu);return cpu.r[0];};
        auto& slots=k.bt_listeners;
        check(bt(1,100,true)==0x802f0c03u&&!bt(1,100)&&slots[0]->process==1&&slots[0]->thread==1&&
              slots[0]->uid==100&&slots[0]->options==0x2000&&!k.callbacks.at(100).notify_count&&!other.kernel_objects->bt_listeners[0],
              "Bluetooth registration belongs to this thread and console without a synthetic notification");
        for(int i=2;i<=9;i++){host.threads.try_emplace(i);k.thread_process[i]=1;}
        for(int i=2;i<=8;i++)check(!bt(i,100),"multiple Bluetooth listeners can share one UID");
        check(bt(9,100)==0x802f0c02u&&!bt(1,101,false,42)&&slots[0]->uid==101&&slots[0]->extra==42&&slots[1]->uid==100,
              "a full Bluetooth table permits same-thread replacement only");
        check(!bt(2,101,true)&&!slots[1]&&slots[0]&&!bt(9,9)&&slots[1]->thread==9,"unregister uses the thread, and a translated UID can reuse its slot");
        k.processes.try_emplace(2);k.thread_process[9]=2;blocked=false;
        try{bt(9,100);}catch(const Fault&){blocked=true;}
        check(blocked&&slots[1]->uid==9,"a foreign Bluetooth callback cannot replace a registration");
    }
    {
        Machine console(StartupContext::direct_entry);Cpu cpu;auto& k=*console.kernel_objects;
        console.map(0x1000,4096,6);console.threads.try_emplace(1);
        k.processes.at(1).auth_id=0x2800000000000001ull;
        k.callbacks.emplace(100,KernelObjects::Callback{"radio",0x8001,0,1});
        const auto call=[&](uint32_t library,uint32_t nid,const char* name,std::array<uint32_t,4> args){
            console.imports.insert_or_assign(0x2000,Import{0x2000,library,nid,name});
            for(unsigned i=0;i<4;i++)cpu.r[i]=args[i];
            cpu.r[15]=0x2000;console.service(cpu);return cpu.r[0];};
        const auto stops=[&](auto&& action){try{action();}catch(const Fault&){return true;}return false;};
        const auto text=[&](uint32_t at,const char* value){std::memcpy(console.ptr(at,uint32_t(std::strlen(value)+1),true),value,std::strlen(value)+1);};

        // Wi-Fi
        const auto wlan=[&](uint32_t nid,uint32_t value=0){return call(0x22821ea3u,nid,"SceWlan",{value,0,0,0});};
        constexpr uint32_t wlan_get=0x70af9bd6u,wlan_set=0xdbe8aef2u,wlan_listen=0xaa2e46f6u,wlan_forget=0x826dc04fu;
        check(stops([&]{wlan(wlan_get);}),"Wi-Fi needs a console registry");
        k.wlan.emplace(psvn::KernelObjects::Wlan{}).wanted=1;k.registry["/CONFIG/NET/wifi_config"]=0;
        check(wlan(wlan_get)==9&&!wlan(wlan_listen,100)&&wlan(wlan_listen,100)==0x80418002u&&wlan(wlan_listen,5)==0x800200d2u,"one Wi-Fi listener per thread");
        check(!wlan(wlan_set,3)&&wlan(wlan_get)==2&&k.registry["/CONFIG/NET/wifi_config"]==1&&k.callbacks.at(100).notify_count==1&&
              k.callbacks.at(100).notify_argument==2,"flight mode switches Wi-Fi off, remembers it and tells the listener");
        check(!wlan(wlan_set,2)&&wlan(wlan_get)==9&&!k.registry["/CONFIG/NET/wifi_config"],"the end of flight mode restores Wi-Fi");
        check(!wlan(wlan_set,0)&&!wlan(wlan_set,3)&&!wlan(wlan_set,2)&&!wlan(wlan_get),"a radio that was off stays off");
        check(!wlan(wlan_forget)&&!k.wlan->listeners[0]&&!wlan(wlan_forget),"a listener leaves only once");

        // Bluetooth
        const auto bt=[&](uint32_t nid,uint32_t a0=0,uint32_t a1=0,uint32_t a2=0,uint32_t a3=0){return call(0x9785db68u,nid,"SceBt",{a0,a1,a2,a3});};
        constexpr uint32_t bt_set=0x9b1f2964u,bt_read=0x26bac23du;
        k.bt_boot_configuration=9;k.registry["/CONFIG/BT/bt_config"]=0;
        check(bt(bt_read,0x1000,16)==0x802f0c03u&&!bt(0xa23fb154u,100,0,1u<<21)&&!bt(bt_read,0x1000,16),"Bluetooth events belong to a registered thread");
        k.callbacks.at(100).notify_count=0;
        check(!bt(bt_set,3)&&*k.bt_boot_configuration==0x82&&k.registry["/CONFIG/BT/bt_config"]==1&&k.callbacks.at(100).notify_count==1&&
              bt(bt_read,0x1000,16)==1&&console.read(0x1000,4)==21&&!bt(bt_read,0x1000,16),"flight mode switches Bluetooth off with one event");
        check(!bt(bt_set,2)&&*k.bt_boot_configuration==9&&!k.registry["/CONFIG/BT/bt_config"]&&bt(bt_set,9)==0x802f1502u,"the end of flight mode restores Bluetooth");
        for(unsigned i=0;i<9;i++){bt(bt_set,0);bt(bt_set,1);}
        check(bt(bt_read,0x1000,1)==0x802f0c04u&&bt(bt_read,0x1000,1)==1&&bt(bt_read,0x1000,32)==15,"a lost Bluetooth event is reported once");

        // Display and audio devices
        const auto av=[&](uint32_t nid,uint32_t value){return call(0x79e0f03fu,nid,"SceAVConfig",{value,0,0,0});};
        k.processes.at(1).capability.emplace();
        check(av(0x6aba67f4u,0x1000)==0x80010058u&&av(0xe0c1b743u,1)==0x80010058u&&av(0x1dd86805u,0x1000)==0x80010058u,"display settings need a system program");
        (*k.processes.at(1).capability)[0]=0x40;
        check(!av(0x6aba67f4u,0x1000)&&console.read(0x1000,4)==0x10000&&av(0x6aba67f4u,0)==0x803a0102u,"full brightness is available");
        check(av(0x1dd86805u,0x1000)==0x803a0109u&&av(0x1dd86805u,0)==0x803a0102u,"a handheld has no HDMI monitor");
        check(!av(0x32a0cecfu,0x1000)&&console.read(0x1000,4)==0x100,"only the built-in speaker and microphone are connected");
        k.model_info=0x20100;
        const auto tv=[&](const char* name,uint32_t a0=0,uint32_t a1=0){return call(name[0]=='v'?0x35c5acd4u:name[3]=='C'?0xd197e3c7u:0x79e0f03fu,1,name,{a0,a1,0,0});};
        check(tv("vshCtrlGetActiveControllerPort")==2&&!tv("vshCtrlIsBdRemoconConnected")&&!tv("sceCtrlGetBatteryInfo",1,0x1000)&&console.read(0x1000,1)==0xef&&
              tv("sceCtrlGetBatteryInfo",2,0x1000)==0x80340020u&&tv("sceCtrlGetBatteryInfo",1,0)==0x80340001u,"the controller of a PS TV is a charged one on port 1");
        console.write(0x1000,32,4);
        check(!av(0x4d0ab59fu,0x1000)&&!console.read(0x1000,4)&&!tv("sceAVConfigHdmiClearCecInfo")&&!av(0x4d0ab59fu,0x1000)&&console.read(0x1000,4)==32&&
              !console.read(0x1010,4)&&!tv("sceAVConfigHdmiSetResolution",0x8600,1)&&tv("sceAVConfigHdmiSetResolution",1,1)==0x803a0101u,"without a television a PS TV has no CEC events");
        console.write(0x1000,28,4);console.write(0x1040,28,4);
        check(!call(0x35c5acd4u,0x59f24c78u,"",{1,0,0,0})&&!call(0x35c5acd4u,0x85745035u,"",{5000000,0,0,0})&&call(0x5ed8f994u,0x7178fadau,"",{0,0,0,0})==1&&
              call(0x5ed8f994u,0xfefeb240u,"",{1,0x1000,0x1040,0})==0xc0290009u&&call(0x5ed8f994u,0xfefeb240u,"",{3,0x1000,0x1040,0})==0xc0290000u,
              "HDMI is the default head of a PS TV and stays off without a television");
        for(uint32_t i=0;i<0x120;i+=4)console.write(0x1000+i,0,4);
        console.write(0x100c,1,4);console.write(0x1010,5,1);console.write(0x1012,960,2);console.write(0x1014,544,2);
        check(!call(0xd197e3c7u,0xa2a56685u,"",{1,0x1200,0,0})&&!console.read(0x1200,4)&&call(0xd197e3c7u,0xa2a56685u,"",{99,0x1200,0,0})==0x80340002u,
              "a process says whether it takes the PS button");
        const auto emulate=[&]{return call(0x35c5acd4u,0x77aa1e8bu,"",{0x1000,0x1090,0,0});};
        check(!emulate()&&k.front_contact&&k.front_contact->id==5&&k.front_contact->x==960,"a PS TV controller acts as a finger");
        console.write(0x100c,0,4);check(!emulate()&&!k.front_contact,"and lifts it");
        console.write(0x1000,8,4);console.write(0x1004,950000000,4);
        check(!tv("sceAVConfigHdmiSetOutScalingRatio",0x1000)&&!av(0x5910a9cbu,0x1000)&&console.read(0x1004,4)==900000000&&
              tv("sceAVConfigHdmiSetOutScalingRatio",0)==0x803a0102u,"the picture scale of a PS TV comes from the registry");
        console.write(0x1004,1300000000,4);check(tv("sceAVConfigHdmiSetOutScalingRatio",0x1000)==0x80290001u,"a picture scale has limits");
        console.write(0x1000,64,4);
        check(av(0x1dd86805u,0x1000)==0x803a010au&&!av(0x32a0cecfu,0x1000)&&!console.read(0x1000,4),"a PS TV without a television has no monitor or audio device");
        k.model_info=0x10100;

        // Error codes and their history
        const auto code=[&](uint32_t value){call(0x5cd2cad1u,0x85747003u,"SceError",{0x1000,value,0,0});return console.string(0x1000);};
        check(stops([&]{code(0x80410001u);}),"error codes need the firmware table");
        auto& table=k.error_table.emplace(psvn::KernelObjects::ErrorTable{});table.groups={{0x41,2,"NW"}};table.codes={0x80410001u,0x82000002u,0x80410003u};table.numbered=1;table.first_number=2026;
        check(code(0x80410001u)=="NW-2026-0"&&code(0x82000002u)=="NS-2027-1"&&code(0x80410003u)=="*-80410003"&&code(0x80410009u)=="E-80410009","an error code shows its group, number and check digit");
        const auto history=[&](uint32_t nid,uint32_t first,uint32_t second=0){return call(0x5cd2cad1u,nid,"SceErrorHistory",{first,second,0,0});};
        constexpr uint32_t post=0x70f9d872u,get=0xf16df981u,sequence=0x6fbe4bdcu,forget=0xc88f479eu;
        k.system_version=0x3740011;k.rtc_base_tick=1000;
        const auto fail=[&](uint32_t value){std::memset(console.ptr(0x1200,0x180,true),0,0x180);console.write(0x1200+0x140,value,4);return history(post,0x1200);};
        check(history(post,0)==0x80010016u&&!fail(0x80410001u)&&!fail(0x82000002u)&&!fail(0x80410001u)&&k.error_history.size()==2,"the same error of a title is kept once");
        check(!history(get,0,0x1400)&&console.read(0x1402,1)==3&&console.string(0x1410)=="NW-2026-0"&&console.read(0x1400+0x178,4)==0x3740011&&
              !history(get,1,0x1400)&&console.string(0x1410)=="NS-2027-1"&&!history(get,5,0x1400)&&!console.read(0x1402,1)&&
              history(get,10,0x1400)==0x80010016u,"the error history starts at the newest record");
        history(get,1,0x1400);console.write(0x1600,console.read(0x1402,1)|0x700u,4);console.write(0x1608,console.read(0x1408,4),4);console.write(0x160c,console.read(0x140c,4),4);
        check(!history(sequence,0x1600)&&k.error_history[1][1]==7&&history(sequence,0x1600,1)==0x80010016u,"a record is found again by its number and time");
        for(uint32_t i=0;i<12;i++)fail(0x80500000u+i);
        check(k.error_history.size()==10&&!history(forget,0)&&k.error_history.empty()&&history(forget,1)==0x80010016u,"ten records are kept until they are cleared");

        // An application opened through an address
        k.shell_pid=1;k.applications[0]=KernelObjects::Application{0x1002,0x12,1,"shell",{}};
        k.running_applications[0]=KernelObjects::RunningApplication{0x1002,1,"shell",1};
        const auto app=[&](const char* name,uint32_t nid,uint32_t a0,uint32_t a1,uint32_t a2=0){return call(0x8af17416u,nid,name,{a0,a1,a2,0x1800});};
        text(0x1700,"wbapp0:");std::memset(console.ptr(0x1800,64,true),0,64);
        const uint32_t id=app("_sceAppMgrLaunchAppByUri",1,0x20000,0x1700,0x1800);
        check(int32_t(id)>0&&!(id&1)&&k.applications[1]&&k.applications[1]->id==id&&!k.running_applications[1]&&!k.shell_events.empty()&&
              k.shell_events.back()[0]==6&&k.shell_events.back()[1]==id,"an address only reserves an entry for the Shell");
        constexpr uint32_t peek=0x8cc3dc46u,cancel=0x5369bc0au;
        check(!app("_sceAppMgrPeekLaunchParamForShell",peek,id,0x1900,0x1800)&&console.string(0x1900)=="wbapp0:"&&
              app("_sceAppMgrPeekLaunchParamForShell",peek,id,0,0x1800)==0x80802016u&&app("_sceAppMgrPeekLaunchParamForShell",peek,id+2,0x1900,0x1800)==0x80802012u&&
              app("_sceAppMgrPeekLaunchParamForShell",peek,0x1002,0x1900,0x1800)==0x80802013u,"the Shell reads the address back");
        check(!app("_sceAppMgrGetStatusByAppId",2,id,0x1a00)&&console.read(0x1a04,4)==0x120000&&console.read(0x1a30,4)==id&&console.read(0x1a44,4)==0x1002,"the reserved entry names its launcher");
        text(0x1700,"vs0:app/TEST00001/eboot.bin");
        auto second=[&](uint32_t entry,uint32_t options){console.write(0x1800,0,4);console.write(0x1804,options,4);return app("_sceAppMgrLaunchAppByName2ndStage",0xdedd2aedu,entry,0x1700);};
        check(second(id,0)==0x8080201au&&second(id+2,0)==0x80802012u,"an entry reserved by an address has no name of its own");
        std::memset(console.ptr(0x1b00,0x80,true),0,0x80);console.write(0x1b04,0x100000,4);text(0x1b08,"TEST00001");
        check(stops([&]{second(id,0x1b00);})&&k.applications[1]->name=="TEST00001","an application without a prepared image stops by name");
        check(!app("sceAppMgrLaunchAppCancel",cancel,id,0)&&!k.applications[1]&&app("sceAppMgrLaunchAppCancel",cancel,id,0)==0x80802012u,"the Shell can give the entry up");
        constexpr uint32_t by_name=0x4c3b5bb8u;
        const auto named=[&](uint32_t flags,uint32_t title,uint32_t parameter){return app("_sceAppMgrLaunchAppByNameForShell",by_name,flags,title,parameter);};
        text(0x1700,"TEST00002");text(0x1740,"page=3");text(0x1780,"");
        k.shell_pid=99;check(named(0x10000,0x1700,0x1740)==0x8080201fu,"only the Shell starts an application by its name");k.shell_pid=1;
        check(named(0x10000,0,0)==0x80802016u&&named(0x10000,0x1780,0)==0x8080201au&&!k.applications[1],"a name is required");
        const uint32_t reserved=named(0x10000,0x1700,0x1740);
        check(int32_t(reserved)>0&&reserved!=id&&k.applications[1]&&k.applications[1]->id==reserved&&k.applications[1]->name=="TEST00002"&&k.applications[1]->launch_flags==0x10000&&
              k.applications[1]->parameters.front()=="page=3"&&k.shell_events.back()[0]==6&&k.shell_events.back()[1]==reserved,"a name reserves an entry with its launch string");
    }
    {
        Machine mtp,other;Cpu cpu;auto& k=*mtp.kernel_objects;
        auto call=[&](Machine& console,uint32_t index,bool start=false){
            console.imports.insert_or_assign(0x2000,Import{0x2000,0x5efa4138u,start?0x1624280eu:0x352f61b9u,"SceMtpIf"});
            cpu.r[15]=0x2000;cpu.r[0]=index;console.service(cpu);return cpu.r[0];
        };
        auto stop=[&](uint32_t index){
            mtp.imports.insert_or_assign(0x2008,Import{0x2008,0x5efa4138u,0xd3c974d9u,"sceMtpIfStopPort"});
            cpu.r[15]=0x2008;cpu.r[0]=index;mtp.service(cpu);return cpu.r[0];
        };
        const int first=mtp.next_id;
        bool missing=false;
        try{call(mtp,1);}catch(const Fault& e){missing=std::string(e.what()).find("capabilities")!=std::string::npos;}
        check(missing&&!k.mtp_usb_port,"GetPort requires original process capabilities");
        auto& caps=k.processes.at(1).capability.emplace();
        check(!call(mtp,1)&&call(mtp,1,true)==0x80010058u,"MTP lookup and start have distinct permission failures");
        caps[0]=0x40;
        check(!call(mtp,0)&&!call(mtp,2)&&!call(mtp,~0u)&&!k.mtp_usb_port&&mtp.next_id==first,
              "only index one names the USB descriptor, failed lookups allocate nothing");
        const auto port=call(mtp,1);
        check(port&&call(mtp,1)==port&&mtp.next_id==first+1,"the static port has exactly one identity");
        bool unmapped=false;
        try{mtp.read(port,1);}catch(const Fault&){unmapped=true;}
        check(unmapped,"the kernel identity does not map the descriptor in guest user memory");
        k.thread_process[mtp.current]=7;
        auto& second=k.processes[7].capability.emplace();
        check(!call(mtp,1)&&call(mtp,port,true)==0x80010058u,"a known port cannot bypass per-process access");
        second[0]=0x40;
        check(call(mtp,1)==port&&mtp.next_id==first+1,"system processes on the console share one port");
        check(!k.mtp_owner&&stop(0)==0x80543602u,"StopPort requires a claim before checking the descriptor");
        check(call(mtp,0,true)==0x80543603u&&k.mtp_owner==7,"claim precedes invalid descriptor");
        check(call(mtp,port+1,true)==0x80543603u&&k.mtp_owner==7,"same owner retry still checks identity");
        k.thread_process[mtp.current]=1;
        check(call(mtp,0,true)==0x80543602u&&call(mtp,port,true)==0x80543602u&&k.mtp_owner==7,
              "another PID gets busy before descriptor validation");
        caps[0]=0;
        check(stop(port)==0x80010058u&&k.mtp_owner==7,"non-system callers cannot release the claim");
        caps[0]=0x40;
        check(stop(0)==0x80543603u&&!k.mtp_owner,"system StopPort clears even a different owner's claim first");
        check(call(mtp,0,true)==0x80543603u&&stop(port)==0x8054360cu&&!k.mtp_owner,
              "a valid descriptor does not turn a failed start into an active USB driver");
        k.thread_process[mtp.current]=7;
        auto stops=[&](Machine& console,uint32_t descriptor,const char* expected){
            try{call(console,descriptor,true);}catch(const Fault& e){return std::string(e.what()).find(expected)!=std::string::npos;}
            return false;
        };
        check(stops(mtp,port,"no IdStorage store")&&k.mtp_owner==7,"UsbMtp initialization requires the console store");
        auto& leaves=k.idstorage.emplace();
        check(stops(mtp,port,"neither imported nor declared absent")&&leaves.empty()&&!k.mtp_serial_descriptor,
              "missing 0x112 is not declared absent");
        leaves[0x112]=std::nullopt;
        auto& usb=k.usb_mtp;
        check(usb.arena.empty()&&!usb.events&&!usb.udcd_state,"no driver activation on failed initialization");
        check(!call(mtp,port,true)&&!leaves.at(0x112)&&k.mtp_serial_descriptor&&usb.udcd_state==0x2111&&usb.events==2,
              "driver ready with cable disconnected and no established connection");
        check(usb.arena.size()==0x11000&&usb.arena[0x7d]==2&&usb.arena[0x9e]==4&&
              usb.arena[0xc0+0x7c]==64&&usb.arena[0xc0+0x9e]==1,"bulk and interrupt descriptors at both speeds");
        check(call(mtp,port,true)==0x80543602u&&usb.udcd_state==0x2111,"same-owner repeated start is busy");
        mtp.map(0x10000,0x1000,6);
        auto device_state=[&](uint32_t out){
            mtp.imports.insert_or_assign(0x2010,Import{0x2010,0xa84bde8a,0xfcd31220,"sceUdcdGetDeviceState"});
            cpu.r[15]=0x2010;cpu.r[0]=out;mtp.service(cpu);return cpu.r[0];
        };
        mtp.write(0x10014,0xaaaaaaaau,4);
        check(device_state(0)==0x8024300au&&!device_state(0x10000)&&mtp.read(0x10000,4)==0x2000&&
              mtp.read(0x10004,4)==0x100&&mtp.read(0x10008,4)==0x10&&mtp.read(0x1000c,4)==1&&
              !mtp.read(0x10010,4)&&mtp.read(0x10014,4)==0xaaaaaaaau,"UDCD masks and reserved tail");
        bool short_out=false;
        try{device_state(0x10fec);}catch(const Fault&){short_out=true;}
        check(short_out&&!mtp.read(0x10fec,4),"UDCD validates all 24 bytes before copyout");
        check(!stop(port)&&!k.mtp_owner&&!usb.udcd_state&&usb.events==0x1e002,"stop retires bus and wakes waits");
        check(stop(port)==0x80543602u&&!call(mtp,port,true)&&usb.events==2,"restart clears stop signals");
        const auto& serial=*k.mtp_serial_descriptor;
        check(serial[0]==0x24&&serial[1]==3,"USB string descriptor header");
        for(size_t i=2;i<serial.size();i+=2)check(serial[i]==0x30&&!serial[i+1],"UsbMtp lookup error pattern");
        auto connection=[&](uint32_t descriptor,bool wait,uint32_t timeout){
            mtp.imports.insert_or_assign(0x200c,Import{0x200c,0x5efa4138u,wait?0x1e0156beu:0xa9c97661u,"SceMtpIf"});
            cpu.r[15]=0x200c;cpu.r[0]=descriptor;cpu.r[1]=timeout;mtp.service(cpu);return cpu.r[0];
        };
        auto& worker=mtp.threads.emplace(mtp.current,Thread{}).first->second;
        check(connection(0,false,0)==0x80543603u&&!connection(port,false,0),"started bus is not an MTP connection");
        auto cancel=[&](uint32_t descriptor){
            mtp.imports.insert_or_assign(0x2014,Import{0x2014,0x5efa4138u,0x80d1ca60u,"sceMtpIfCancelTransfer"});
            cpu.r[15]=0x2014;cpu.r[0]=descriptor;mtp.service(cpu);return cpu.r[0];
        };
        check(cancel(0)==0x80543603u&&!cancel(port)&&usb.events==2,"without a host there is no transfer to cancel");
        bool zero_wait=false;
        try{connection(port,true,0);}catch(const Fault& e){zero_wait=std::string(e.what()).find("zero MTP")!=std::string::npos;}
        check(zero_wait&&usb.connection_waiters.empty(),"zero duration is not silently treated as an expired deadline");
        auto udcd=[&](uint32_t nid,uint32_t in,uint32_t timeout){mtp.imports.insert_or_assign(0x2010,Import{0x2010,0xa84bde8a,nid,"SceUdcd"});cpu.r[15]=0x2010;cpu.r[0]=in;cpu.r[1]=timeout;mtp.service(cpu);return cpu.r[0];};
        const auto bus_wait=[&](uint32_t connection){std::memset(mtp.ptr(0x10100,24,true),0,24);mtp.write(0x10104,connection,4);mtp.write(0x10114,0x10120,4);std::memcpy(mtp.ptr(0x10120,15,true),"USB_MTP_Driver",15);return udcd(0x59effaf1,0x10100,1000000);};
        check(bus_wait(0x800)==0x8024300au&&!bus_wait(0x100)&&usb.state_waiters.empty(),"a bus state that already holds does not wait");
        bus_wait(0x200);check(worker.state==Thread::waiting&&usb.state_waiters.size()==1&&worker.wake,"without a cable the connection never comes");
        worker.state=Thread::waiting;mtp.microseconds=worker.wake;expire_event_flag_waits(mtp);
        check(worker.state==Thread::ready&&worker.cpu.r[0]==0x8024300cu&&usb.state_waiters.empty(),"the wait for a connection ends by time");
        bus_wait(0x200);udcd(0xf1a3690b,0,0);
        check(worker.state==Thread::ready&&worker.cpu.r[0]==0x8024300du&&usb.state_waiters.empty()&&!cpu.r[0]&&usb.udcd_state==0x2111,"another thread cancels the wait for a bus state");
        connection(port,true,1000000);
        check(worker.state==Thread::waiting&&worker.wake==mtp.microseconds+1000000,"connection wait yields its thread");
        mtp.microseconds=worker.wake-1;expire_event_flag_waits(mtp);
        check(worker.state==Thread::waiting,"no early MTP timeout");
        mtp.microseconds++;expire_event_flag_waits(mtp);
        check(worker.state==Thread::ready&&worker.cpu.r[0]==0x80543605u&&!worker.wake,"MTP timeout mapping");
        connection(port,true,1000000);
        mtp.threads.emplace(77,Thread{});k.thread_process[77]=7;
        const auto owner_thread=mtp.current;mtp.current=77;
        check(!stop(port)&&worker.state==Thread::ready&&worker.cpu.r[0]==0x80543606u&&usb.connection_waiters.empty(),
              "port stop interrupts connection wait");
        mtp.current=owner_thread;
        check(cancel(port)==0x8054360cu,"inactive driver rejects a cancellation");
        check(connection(port,true,1000)==0x8054360cu&&!call(mtp,port,true),"inactive driver rejects wait");
        mtp.imports.emplace(0x2004,Import{0x2004,1,1,"sceKernelExitProcess"});
        cpu.r[15]=0x2004;cpu.r[0]=0;mtp.service(cpu);
        check(mtp.process_exited&&!k.mtp_owner&&!usb.udcd_state&&k.mtp_usb_port==port,"owner exit releases the claim, not the static identity");
        check(!other.kernel_objects->mtp_usb_port,"a second console has its own descriptor state");
        other.kernel_objects->processes.at(1).capability.emplace()[0]=0x40;
        other.next_id=77;
        check(call(other,0,true)==0x80543603u&&other.kernel_objects->mtp_owner==1&&!other.kernel_objects->mtp_usb_port,
              "a null descriptor is invalid even before GetPort");
        check(call(other,1)==77&&k.mtp_usb_port==port&&!k.mtp_owner,"descriptor and owner are local to the console");
        auto& imported=other.kernel_objects->idstorage.emplace()[0x112].emplace();
        for(size_t i=0;i<imported.size();i++)imported[i]=uint8_t(i);
        const auto before=imported;
        check(!call(other,77,true)&&imported==before&&other.kernel_objects->mtp_serial_descriptor&&
              other.kernel_objects->usb_mtp.udcd_state==0x2111&&!usb.udcd_state,
              "a second disconnected controller uses its own read-only identity");
        const auto& actual=*other.kernel_objects->mtp_serial_descriptor;
        check(actual[0]==0x24&&actual[1]==3&&!actual.back()&&std::equal(actual.begin()+2,actual.end()-1,before.begin()+31),
              "UsbMtp serial copies the exact lookup slice and final zero byte");
    }
    {
        Machine power;Cpu cpu;auto& k=*power.kernel_objects;
        power.imports.emplace(0x2000,Import{0x2000,0x1082da7f,0x04b7766e,"scePowerRegisterCallback"});
        power.imports.emplace(0x2004,Import{0x2004,0x1082da7f,0xdfa8baf8,"scePowerUnregisterCallback"});
        auto call=[&](bool enable,int uid){
            cpu.r[15]=enable?0x2000:0x2004;cpu.r[0]=uint32_t(uid);power.service(cpu);return cpu.r[0];
        };
        auto& capability=k.processes.at(1).capability.emplace();
        k.callbacks.emplace(12,KernelObjects::Callback{"power",0x3001,0,power.current});
        auto& cb=k.callbacks.at(12);
        check(call(true,0)==0xc00280a1&&call(false,12)==0x802b0002,"power UID and missing registration");
        using PowerState=KernelObjects::PowerState;
        check(k.power_state&&k.power_state->battery_present&&!k.power_state->external_power&&k.power_state->status()==0x100&&
              k.power_callback_enable==~0u,"D29 handheld profile: battery present, no external power, every callback bit enabled");
        check(PowerState::initial(0x10200)->status()==0x100&&PowerState::initial(0x20000)->status()==0x1000&&
              !PowerState::initial(0x20000)->battery_present&&!PowerState::initial(0x30000)&&!PowerState::initial(0),
              "D29 profiles by model class: PS TV has external power and no battery; unknown classes have none");
        auto level=[&](uint32_t nid){
            power.imports.insert_or_assign(0x2008,Import{0x2008,0x1082da7f,nid,"ScePower"});
            cpu.r[15]=0x2008;power.service(cpu);return cpu.r[0];
        };
        constexpr uint32_t current_level=0xea3e3715u,max_level=0x1db00f10u;
        check(level(max_level)==4&&level(current_level)==4&&!cb.notify_count,"a full virtual battery does not trigger an event on read");
        for(auto [percent,expected]:std::array<std::pair<unsigned,unsigned>,6>{{{34,1},{35,2},{54,2},{55,3},{69,3},{70,4}}}){
            k.power_state->battery_percent=percent;
            check(level(current_level)==expected&&level(max_level)==4&&level(0x2085d15d)==percent&&!level(0x1e490401),
                  "ScePower level, percent and charging queries agree at each software threshold");
        }
        check(!level(0x87440f5e),"a handheld on its battery has no external supply");
        k.power_state=PowerState::initial(0x20000);
        check(level(0x87440f5e)==1,"a PS TV runs on its external supply");
        bool missing_charge=false;try{level(current_level);}catch(const Fault&){missing_charge=true;}
        check(missing_charge,"a PS TV does not inherit the handheld battery");
        k.power_state=PowerState::initial(0x10100);
        check(!call(true,12)&&cb.notify_argument==0x100&&cb.notify_id==~0u&&
              call(true,12)==0x802b0001&&cb.notify_count==1,"normal caller receives battery presence once");
        check(!call(false,12)&&!cb.power_mask&&cb.notify_count==1,"removal preserves pending notifications");
        k.power_state->external_power=true;k.power_callback_enable=~0x100u;
        check(!call(true,12)&&cb.notify_argument==0x1000&&cb.notify_count==2,"payload follows the shared state and global enable mask");
        k.power_state->battery_present=false;k.power_state->external_power=false;
        check(!call(false,12)&&!call(true,12)&&cb.notify_argument==0&&cb.notify_count==3,"an empty state still notifies with zero");
        *k.power_state=*PowerState::initial(0x10100);k.power_callback_enable=~0u;
        capability[0]=0x40;
        check(!call(false,12)&&!call(true,12)&&cb.notify_argument==0x100&&cb.power_mask==0xfcf71f80&&cb.notify_count==4,"system power mask");
        {
            // One clock and pad sample per step; the callback consumes its notification between steps.
            auto step=[&](uint64_t at,uint32_t buttons){
                cb.notify_count=0;cb.notify_argument=0;power.microseconds=at;power.buttons=buttons;expire_timers(power);
                return cb.notify_count?cb.notify_argument&~0x100u:0u;
            };
            check(!step(1000,0x10000)&&step(999999,0)==0x20000000&&!step(1000000,0),"a PS button released within one second is a press");
            check(!step(2000000,0x10000)&&!step(2999999,0x10000)&&step(3000000,0x10000)==0x10000000&&
                  !step(4500000,0x10000)&&!step(4600000,0),"a PS button held one second is one hold without a press");
            check(!step(5000000,0x10000)&&k.ps_button.start_hidden&&step(5100000,0x10008)==0x04000000&&
                  !step(5200000,8)&&!k.ps_button.start_hidden&&!step(5300000,0),"PS with START is its own event and hides START from applications");
            check(!step(6000000,0x4000)&&!step(6100000,0),"other buttons raise no power event");
            check(!step(7000000,0x10000)&&step(7100000,0)==0x20000000,"the next press is reported again");
            cb.notify_count=1;power.buttons=0x10000;power.microseconds=8000000;expire_timers(power);
            power.microseconds=9000000;expire_timers(power);
            check(cb.notify_count==2&&cb.notify_argument==0x30000100,"an event not yet consumed stays in the next argument");
            power.buttons=0;expire_timers(power);
        }
        {
            using Panel=KernelObjects::Panel;using Sleep=KernelObjects::Sleep;
            auto clear=[&]{cb.notify_count=0;cb.notify_argument=0;cb.power_pending=0;};
            auto at=[&](uint64_t time,uint32_t buttons=0){clear();power.microseconds=time;power.buttons=buttons;expire_timers(power);
                return cb.notify_count?cb.notify_argument&~0x100u:0u;};
            auto request=[&](const char* name,uint32_t value=0){clear();power.imports.insert_or_assign(0x3f40,Import{0x3f40,1,1,name});
                cpu.r[0]=value;cpu.r[15]=0x3f40;power.service(cpu);return cb.notify_count?cb.notify_argument&~0x100u:0u;};
            power.threads.try_emplace(power.current);at(20000000);
            check(request("scePowerRequestDisplayOff")==0x400000&&k.panel==Panel::off&&!k.panel_lit()&&!request("scePowerRequestDisplayOff"),"switching the panel off is reported once");
            k.idle_intervals=std::array<uint64_t,3>{0,0,1000000};k.idle_epoch.fill(power.microseconds);for(auto& slot:k.pending_idle_activity)slot.reset();
            check(!at(20100000,0x4000)&&k.panel==Panel::off,"ordinary buttons do nothing on a panel that is off");
            check(at(20200000,0x10000)==0x800000&&k.panel==Panel::on&&!at(20300000),"the PS press that lights the panel is no other event");
            request("scePowerRequestDisplayOff");
            check(at(20400000,0x10000)==0x800000&&at(21400000,0x10000)==0x10000000&&!at(21500000),"held on, that press still opens the quick menu");
            request("scePowerRequestDisplayOff");k.power_button=true;
            check(at(21600000)==0x800000&&!k.power_button,"the power button lights the panel");
            check(request("scePowerRequestDisplayOn")==0,"a lit panel is not reported again");
            k.power_switch_mode=0;for(auto& slot:k.pending_idle_activity)slot.reset();k.idle_epoch.fill(power.microseconds);k.idle_expired={};
            check(at(22600000)==0x400000&&k.panel==Panel::dark&&at(22700000,0x4000)==0x800000&&k.panel==Panel::on,"any button lights an idle dark panel");
            at(22800000);at(23800000);
            k.power_switch_mode=4;for(auto& slot:k.pending_idle_activity)slot=power.microseconds;
            at(23900000);for(auto& slot:k.pending_idle_activity)slot.reset();
            check(at(24900000)==0x400000&&k.panel==Panel::off,"bit 2 of the switch mode turns an idle panel off");
            k.idle_intervals=std::array<uint64_t,3>{1000000,0,0};k.idle_expired={};k.idle_epoch.fill(25000000);k.power_locks=1;
            check(!at(26000000)&&k.sleep==Sleep::awake,"a power lock keeps the console awake");
            k.power_locks=0;
            check(at(26000001)==0x410000&&k.sleep==Sleep::entering&&!keep_asleep(power),"sleep is announced first");
            const auto pending=cb.notify_count;
            power.microseconds=26010001;expire_timers(power);
            check(pending==1&&k.sleep==Sleep::entering,"an announcement not taken yet delays the sleep");
            clear();power.microseconds=26020001;expire_timers(power);
            check(k.sleep==Sleep::asleep&&!k.panel_lit()&&keep_asleep(power),"the console sleeps once its callbacks know");
            power.buttons=0x4000;check(keep_asleep(power),"a console button does not wake the console");
            power.buttons=0x10000;clear();
            check(!keep_asleep(power)&&k.sleep==Sleep::leaving&&k.panel==Panel::on&&k.wakeup_factor==0&&(cb.notify_argument&~0x100u)==0x820000,"the PS button wakes it and lights the panel");
            check(at(26120001,0)==0x40000&&k.sleep==Sleep::awake,"the end of the wake-up is announced");
            k.idle_intervals.reset();k.power_switch_mode=0;k.idle_expired={};for(auto& slot:k.pending_idle_activity)slot.reset();k.ps_button={};
        }
        k.callbacks.emplace(13,KernelObjects::Callback{"unprofiled",0x3001,0,power.current});
        k.power_state.reset();
        bool unprofiled=false;try{call(true,13);}catch(const Fault& error){unprofiled=std::string(error.what()).find("D29")!=std::string::npos;}
        check(unprofiled&&!k.callbacks.at(13).notify_count&&!k.callbacks.at(13).power_mask,"a model without a power profile stops before registration");
    }
    {
        Machine hid;Cpu cpu;hid.map(0x1000,4096,6);
        auto& k=*hid.kernel_objects;
        auto call=[&](uint32_t nid,uint32_t arg,uint32_t count=0){
            hid.imports.insert_or_assign(0x2000,Import{0x2000,0xe23fad62,nid,"SceHid"});
            cpu.r[15]=0x2000;cpu.r[0]=arg;cpu.r[1]=count;hid.service(cpu);return cpu.r[0];
        };
        constexpr uint32_t enumerate=0x34bdface,subscribe=0x743a066f,unsubscribe=0x8068d61e;
        hid.write(0x1000,42,4);
        check(call(enumerate,0)==0x803b0001&&!call(enumerate,0x1000,8)&&hid.read(0x1000,4)==42,"empty HID bus preserves buffer");
        k.callbacks.emplace(12,KernelObjects::Callback{"keyboard",0x3001,0,hid.current});
        auto& cb=k.callbacks.at(12);
        check(call(subscribe,0)==0x80024501&&!call(subscribe,12)&&!call(subscribe,12)&&
              cb.notify_count==1&&cb.notify_argument==0&&cb.notify_id==~0u,"initial HID hint only once");
        check(!call(0x1c740a7a,12)&&cb.notify_count==2&&cb.keyboard_read_hint,"distinct HID read list");
        k.processes.emplace(2,KernelObjects::Process{});k.thread_process[2]=2;hid.current=2;
        check(call(unsubscribe,12)==0x80024501&&cb.keyboard_enum_hint,"foreign callback UID rejected");
        hid.current=1;
        check(!call(unsubscribe,12)&&!call(unsubscribe,12)&&!cb.keyboard_enum_hint&&cb.keyboard_read_hint&&
              !call(0xf73c5fba,12)&&!cb.keyboard_read_hint&&cb.notify_count==2,"removal preserves pending hints");
        k.keyboards[1]=37;k.keyboards[7]=85;
        check(!call(enumerate,0x1000,~0u)&&!call(enumerate,0x1000,1)&&call(enumerate,0x1000,9)==2&&
              hid.read(0x1000,4)==37&&hid.read(0x1004,4)==85,"keyboard scan bounds slots and packs IDs");
        constexpr uint32_t intercept=0x5d727742,intercepted=0xcda9d24c;
        check(call(intercept,2)==0x803b0001&&call(intercepted,0)==0x803b0001&&!call(intercepted,0x1000)&&!hid.read(0x1000,4)&&
              !call(intercept,1)&&!call(intercepted,0x1000)&&hid.read(0x1000,4)==1,"keyboard interception is off until a process asks");
        hid.current=2;
        check(!call(intercepted,0x1000)&&!hid.read(0x1000,4),"keyboard interception belongs to one process");
        hid.current=1;
        check(!call(intercept,0)&&!call(intercepted,0x1000)&&!hid.read(0x1000,4),"keyboard interception ends on request");
    }
    {
        Machine touch;Cpu cpu;touch.map(0x1000,4096,6);
        touch.imports.emplace(0x2000,Import{0x2000,0x3e4f4a81,0xf0704cf3,"sceTouchGetPixelDensity"});
        auto density=[&](uint32_t a,uint32_t b){
            cpu.r[15]=0x2000;cpu.r[0]=a;cpu.r[1]=b;touch.service(cpu);return cpu.r[0];
        };
        touch.write(0x1000,42,4);
        check(density(0x1000,0)==0x80350001&&density(0,0x1000)==0x80350001&&touch.read(0x1000,4)==42,"touch validates both destinations first");
        check(!density(0x1000,0x1004)&&touch.read(0x1000,4)==0x418c51ec&&touch.read(0x1004,4)==0x418c51ec,"PCH-1000 density bits");
        touch.imports.emplace(0x2004,Import{0x2004,0x3e4f4a81,0x10a2ca25,"sceTouchGetPanelInfo"});
        auto panel=[&](uint32_t port,uint32_t dest){
            cpu.r[15]=0x2004;cpu.r[0]=port;cpu.r[1]=dest;touch.service(cpu);return cpu.r[0];
        };
        std::memset(touch.ptr(0x1100,49,true),0xaa,49);
        check(panel(2,0x1100)==0x80350001&&panel(0,0)==0x80350001&&touch.read(0x1100,1)==0xaa,"bad panel query leaves output untouched");
        check(!panel(0,0x1100)&&touch.read(0x1100,4)==0&&touch.read(0x1104,2)==1919&&touch.read(0x1106,2)==1087&&
              touch.read(0x1110,2)==0x8001&&touch.read(0x112c,4)==0&&touch.read(0x1130,1)==0xaa,"front panel geometry and copy extent");
        check(!panel(1,0x1100)&&touch.read(0x1102,2)==108&&touch.read(0x1106,2)==889&&touch.read(0x110e,2)==1087,"rear active and display bounds differ");
        touch.imports.emplace(0x2008,Import{0x2008,0x3e4f4a81,0xbd59d652,"sceTouchActivateRegion"});
        auto activate=[&](uint32_t port,uint32_t region,uint32_t enable){
            cpu.r[15]=0x2008;cpu.r[0]=port;cpu.r[1]=region;cpu.r[2]=enable;touch.service(cpu);return cpu.r[0];
        };
        auto& k=*touch.kernel_objects;
        auto& regions=k.processes.at(1).touch_regions;
        check(activate(2,0,1)==0x80350001&&activate(0,8,1)==0x80350001&&activate(0,0,2)==0x80350001&&
              regions[0][0].active&&regions[1][0].active&&!regions[0][1].active,"invalid region arguments preserve initial state");
        check(!activate(1,0,0)&&regions[0][0].active&&!regions[1][0].active,"independent rear region");
        k.processes.emplace(2,KernelObjects::Process{});k.thread_process[touch.current]=2;
        check(k.processes.at(2).touch_regions[1][0].active&&!activate(0,0,0)&&regions[0][0].active,"touch regions are process-local");
        k.processes.at(2).touch_regions[0][0].active=true;
        k.thread_process[touch.current]=1;
        check(!activate(1,0,1)&&!activate(1,0,1)&&regions[1][0].active,"default region activation is idempotent");
        for(const auto& [address,nid,name]:std::initializer_list<std::tuple<uint32_t,uint32_t,const char*>>{
                {0x2020,0x6134dfbe,"sceTouchSetRegion"},{0x2024,0x2d94eaea,"sceTouchClearRegion"},{0x2028,0x08dd4c7c,"sceTouchSetRegionAttr"}})
            touch.imports.emplace(address,Import{address,0x3e4f4a81,nid,name});
        auto region_call=[&](uint32_t address,uint32_t port,uint32_t region,uint32_t value=0,uint32_t attribute=0){
            cpu.r[15]=address;cpu.r[0]=port;cpu.r[1]=region;cpu.r[2]=value;cpu.r[3]=attribute;touch.service(cpu);return cpu.r[0];
        };
        auto set_region=[&](uint32_t port,uint32_t region,std::array<int16_t,4> rect,uint32_t attribute=0){
            std::memcpy(touch.ptr(0x1140,8,true),rect.data(),8);return region_call(0x2020,port,region,0x1140,attribute);
        };
        for(const auto& rect:{std::array<int16_t,4>{-1,0,8,8},{0,-1,8,8},{0,0,0,8},{0,0,8,0},{1913,0,8,8},{0,1081,8,8}})
            check(set_region(0,1,rect)==0x80350001,"a region lies inside the panel");
        check(region_call(0x2020,0,1)==0x80350001&&set_region(2,1,{0,0,8,8})==0x80350001&&set_region(0,8,{0,0,8,8})==0x80350001&&
              set_region(1,1,{0,107,8,8})==0x80350001&&!regions[0][1].active,"region setup rejects bad arguments");
        check(!set_region(0,1,{1912,1080,8,8},3)&&regions[0][1].active&&regions[0][1].attribute==3&&!region_call(0x2028,0,1,1)&&
              regions[0][1].attribute==1&&!activate(0,1,0)&&!regions[0][1].active&&!activate(0,1,1)&&regions[0][1].active,
              "a region is set active and keeps its rectangle while inactive");
        check(!region_call(0x2024,0,1)&&!regions[0][1].active&&!regions[0][1].attribute&&!activate(0,1,1)&&regions[0][1].active&&
              activate(1,1,1)==0x80350001&&!region_call(0x2024,0,1),"a cleared region is empty at the panel origin");
        touch.imports.emplace(0x200c,Import{0x200c,0x3e4f4a81,0x1b9c5d14,"sceTouchSetSamplingState"});
        touch.imports.emplace(0x2010,Import{0x2010,0x3e4f4a81,0x26531526,"sceTouchGetSamplingState"});
        auto sampling=[&](bool set,uint32_t port,uint32_t arg){
            cpu.r[15]=set?0x200c:0x2010;cpu.r[0]=port;cpu.r[1]=arg;touch.service(cpu);return cpu.r[0];
        };
        touch.write(0x1100,42,4);
        check(sampling(false,2,0x1100)==0x80350001&&touch.read(0x1100,4)==42&&
              sampling(false,1,0)==0x80350001&&sampling(true,0,2)==0x80350001,"invalid sampling arguments");
        check(!sampling(true,0,1)&&sampling(true,0,1)==1&&!sampling(false,1,0x1100)&&
              touch.read(0x1100,4)==0,"sampling returns old state and preserves other panel");
        k.thread_process[touch.current]=2;
        check(!sampling(false,0,0x1100)&&!touch.read(0x1100,4),"sampling starts disabled per process");
        k.thread_process[touch.current]=1;
        check(!sampling(false,0,0x1100)&&touch.read(0x1100,4)==1&&sampling(true,0,0)==1&&
              !sampling(true,0,0),"sampling stop returns previous bit");
        touch.map(0x4000,0x3000,6);
        touch.imports.emplace(0x2014,Import{0x2014,0x3e4f4a81,0x04440622,"sceTouchPeekRegion"});
        auto peek=[&](uint32_t port,uint32_t buffer,uint32_t count,uint32_t region){
            cpu.r[15]=0x2014;cpu.r[0]=port;cpu.r[1]=buffer;cpu.r[2]=count;cpu.r[3]=region;touch.service(cpu);return cpu.r[0];
        };
        std::memset(touch.ptr(0x4000,0x3000,true),0xaa,0x3000);
        check(peek(0,0,1,0)==0x80350001&&peek(0,0x4000,0,0)==0x80350001&&peek(0,0x4000,65,0)==0x80350001&&
              peek(2,0x4000,1,0)==0x80350001&&peek(0,0x4000,1,0x100)==0x80350001&&touch.read(0x4000,1)==0xaa,
              "invalid peek arguments leave the buffer untouched");
        auto zero=[&](uint32_t from,uint32_t size){
            for(uint32_t i=0;i<size;i++)if(touch.read(from+i,1))return false;
            return true;
        };
        check(peek(0,0x4000,16,1)==16&&zero(0x4000,16*0x90)&&touch.read(0x4000+16*0x90,1)==0xaa,
              "no host panel frames yield zeroed records without contacts");
        check(peek(1,0x4000,64,0xff)==64&&zero(0x4000,64*0x90),"rear panel accepts all 64 records");
        auto& front=k.processes.at(1).touch_rings[0];
        front.samples[0]={100,7,0};front.samples[1]={200,9,0};front.next=2;
        auto record=[&](uint32_t index){
            const uint32_t at=0x4000+index*0x90;
            return std::array<uint32_t,4>{touch.read(at,4),touch.read(at+4,4),touch.read(at+8,4),touch.read(at+12,4)};
        };
        check(peek(0,0x4000,3,0)==3&&record(0)==std::array<uint32_t,4>{0,0,0,0}&&
              record(1)==std::array<uint32_t,4>{100,0,7,0}&&record(2)==std::array<uint32_t,4>{200,0,9,0},
              "peek returns the newest samples last");
        check(peek(0,0x4000,1,0)==1&&record(0)==std::array<uint32_t,4>{200,0,9,0}&&front.next==2,
              "peek does not consume samples");
        check(peek(1,0x4000,1,0)==1&&zero(0x4000,0x90),"rear ring is independent");
        k.touch_data_buffer[0x20]=0x55;
        check(peek(0,0x4000,1,0)==1&&touch.read(0x4020,1)==0x55,"unwritten report bytes come from the shared buffer");
        k.touch_data_buffer[0x20]=0;
        // One frame per vblank from here on: time is written in vblank periods.
        front=KernelObjects::Process::TouchRing{};
        const uint64_t vblank=16667;
        auto at=[&](uint64_t frame){touch.microseconds=frame*vblank;return touch.microseconds;};
        FrontPointer pointer;
        at(3);
        check(peek(0,0x4000,4,1)==4&&zero(0x4000,0x90)&&record(1)[0]==vblank&&record(2)[0]==2*vblank&&record(3)==std::array<uint32_t,4>{uint32_t(3*vblank),0,0,0},
              "every vblank stores a sample without a finger");
        check(peek(1,0x4000,1,1)==1&&record(0)[0]==3*vblank&&k.processes.at(2).touch_rings[0].next==3&&front.next==3,"both panels of every process advance once");
        sampling(true,0,1);
        pointer.update(k,at(3)+5,true,959,0,960,544);
        check(peek(0,0x4000,1,1)==1&&!record(0)[3],"a press shows up in the next panel frame");
        at(5);
        {
            // The extended calls read the same samples through a sampling bit of their own.
            touch.imports.emplace(0x2030,Import{0x2030,0x3e4f4a81,0x13cdfc43,"sceTouchSetSamplingStateExt"});touch.imports.emplace(0x2034,Import{0x2034,0x3e4f4a81,0xdc8671ea,"sceTouchGetSamplingStateExt"});
            touch.imports.emplace(0x2038,Import{0x2038,0x3e4f4a81,0x2cf6d7e2,"sceTouchPeekRegionExt"});
            auto extended=[&](uint32_t stub,uint32_t a,uint32_t b=0,uint32_t c=0){cpu.r[15]=stub;cpu.r[0]=0;cpu.r[1]=a;cpu.r[2]=b;cpu.r[3]=c;touch.service(cpu);return cpu.r[0];};
            check(!extended(0x2034,0x1100)&&!touch.read(0x1100,4)&&extended(0x2038,0x4000,1,1)==1&&!record(0)[3],"extended sampling starts disabled");
            check(!extended(0x2030,1)&&!extended(0x2034,0x1100)&&touch.read(0x1100,4)==1&&extended(0x2038,0x4000,1,1)==1&&record(0)[3]==1&&
                  extended(0x2030,2)==0x80350001u&&extended(0x2030,0)==1&&sampling(true,0,1)==1,"extended sampling reports contacts and keeps the ordinary bit");
        }
        peek(0,0x4000,1,1);
        pointer.update(k,at(5)+5,false,0,543,960,544);
        at(6);peek(0,0x4000,1,1);
        pointer.release(k,at(6)+5);at(7);
        check(peek(0,0x4000,4,1)==4&&record(0)[3]==1&&record(1)[3]==1&&record(2)[3]==1&&record(3)[3]==0&&
              record(0)[0]==4*vblank&&record(1)[0]==5*vblank&&record(2)[0]==6*vblank&&
              touch.read(0x4010,1)==touch.read(0x4130,1)&&touch.read(0x4011,1)==0&&
              touch.read(0x4012,2)==1919&&touch.read(0x4014,2)==0&&zero(0x4016,10)&&touch.read(0x40a2,2)==1919&&
              touch.read(0x4132,2)==0&&touch.read(0x4134,2)==1087,"a held finger repeats, then drag, report layout and release");
        const auto& foreign=k.processes.at(2).touch_rings[0].samples[4];
        check(foreign.contact&&foreign.owner==1&&!foreign.region&&front.samples[4].owner==1,"a contact is stored with its owner");
        touch.imports.emplace(0x2018,Import{0x2018,0x3e4f4a81,0x609ea489,"sceTouchSetProcessPrivilege"});
        auto privilege=[&](uint32_t value){cpu.r[15]=0x2018;cpu.r[0]=value;touch.service(cpu);return cpu.r[0];};
        k.processes.at(1).capability.emplace();k.processes.at(2).capability.emplace();
        k.processes.at(2).capability->at(0)=0x40;
        check(privilege(1)==0x80350002&&!k.processes.at(1).touch_privilege,"touch privilege needs a system program");
        k.thread_process[touch.current]=2;sampling(true,0,1);
        check(peek(0,0x4000,4,1)==4&&!record(0)[3],"an ordinary process does not see contacts of other owners");
        check(!privilege(5)&&k.processes.at(2).touch_privilege==5&&peek(0,0x4000,4,0)==4&&record(0)[3]==1&&!record(3)[3]&&
              touch.read(0x4012,2)==1919,"a privileged process sees contacts of other owners in any region");
        check(!privilege(0)&&peek(0,0x4000,4,1)==4&&!record(0)[3],"clearing the privilege hides them again");
        sampling(true,0,0);k.thread_process[touch.current]=1;
        check(peek(0,0x4000,4,2)==4&&!record(0)[3]&&!record(1)[3],"unselected region hides contacts");
        check(peek(0,0x4000,4,1)==4&&record(0)[3]==1,"repeated peek preserves contact history");
        sampling(true,0,0);
        check(peek(0,0x4000,4,1)==4&&!record(0)[3],"reports are withheld while sampling is off");
        sampling(true,0,1);
        pointer.update(k,at(7)+1,true,0,0,2,2);pointer.release(k,at(7)+2);at(9);
        check(peek(0,0x4000,3,1)==3&&!record(0)[3]&&record(1)[3]==1&&!record(2)[3]&&!k.front_contact,"a click between two vblanks lasts one frame");
        activate(0,0,0);
        pointer.update(k,at(9)+1,true,1,1,2,2);
        check(k.front_contact&&k.front_contact->owner==-1,"a press outside every active region has no owner");
        activate(0,0,1);
        pointer.update(k,at(9)+2,true,0,0,2,2);at(10);peek(0,0x4000,1,1);
        pointer.update(k,at(10)+1,false,-1,0,2,2);
        check(!pointer.down&&!k.front_contact,"leaving panel ends capture");
        // The Shell keeps a strip above an application: the region under the press keeps the contact.
        k.foreground={1,2,2,2,0,-1,0};activate(0,0,0);check(!set_region(0,1,{0,0,1920,64},1),"the Shell's strip");
        pointer.update(k,at(10)+2,true,0,0,1920,1088);at(11);
        check(peek(0,0x4000,1,1)==1&&!record(0)[3]&&peek(0,0x4000,1,2)==1&&record(0)[3]==1&&!touch.read(0x401e,2),"the first process in the order takes the press");
        k.thread_process[touch.current]=2;sampling(true,0,1);k.processes.at(2).touch_privilege=1;
        check(peek(0,0x4000,1,1)==1&&!record(0)[3],"a region can hide its contacts from privileged processes");
        k.processes.at(2).touch_privilege=0;k.thread_process[touch.current]=1;
        pointer.update(k,at(11)+1,false,0,64,1920,1088);at(12);
        check(peek(0,0x4000,1,2)==1&&record(0)[3]==1&&touch.read(0x401e,2)==0x100&&k.front_contact->owner==1,"a drag stays with its region above a lower layer");
        pointer.update(k,at(12)+1,true,0,64,1920,1088);at(13);
        k.thread_process[touch.current]=2;
        check(peek(0,0x4000,1,1)==1&&record(0)[3]==1&&!touch.read(0x401e,2)&&touch.read(0x4014,2)==64,"below the strip the application takes the press");
        pointer.update(k,at(13)+1,false,0,0,1920,1088);at(14);
        check(peek(0,0x4000,1,1)==1&&record(0)[3]==1&&touch.read(0x401e,2)==1,"a drag under a higher layer is marked");
        k.foreground[4]=1;pointer.update(k,at(14)+1,true,0,64,1920,1088);
        check(k.front_contact&&k.front_contact->owner==-1,"the impose screen removes the application from the order");
        pointer.release(k,at(14)+2);k.front_contact.reset();sampling(true,0,0);k.thread_process[touch.current]=1;
        region_call(0x2024,0,1);activate(0,0,1);
        at(1000);
        check(peek(0,0x4000,64,1)==64&&record(0)[0]==937*vblank&&record(63)[0]==1000*vblank&&zero(0x4008,8),"a long gap keeps the newest 64 frames");
        touch.microseconds=0;
        k.foreground={-1,-1,-1,-1,0,-1,0};
        k.touch_data_buffer={};
        sampling(true,0,0);front=KernelObjects::Process::TouchRing{};k.processes.at(2).touch_rings[0]={};
        k.thread_process[touch.current]=2;
        k.processes.at(1).touch_rings[0].samples[63]={5,1,0};
        check(peek(0,0x4000,1,0)==1&&zero(0x4000,0x90),"touch rings are process-local");
        k.thread_process[touch.current]=1;
        {
            // A read returns only new frames and waits for the next one; force is a fixed value without a measuring panel.
            auto touch_call=[&](uint32_t nid,uint32_t port,uint32_t buffer,uint32_t count){
                touch.imports.insert_or_assign(0x2018,Import{0x2018,0x3e4f4a81,nid,"SceTouch"});
                cpu.r[15]=0x2018;cpu.r[0]=port;cpu.r[1]=buffer;cpu.r[2]=count;touch.service(cpu);return cpu.r[0];
            };
            k.touch_frame=0;front=KernelObjects::Process::TouchRing{};at(3);
            check(touch_call(0x169a1d58,0,0x4000,2)==2&&record(0)[0]==2*vblank&&record(1)[0]==3*vblank,"a read returns the newest of the new frames");
            auto& reader=touch.threads[touch.current];touch_call(0x169a1d58,0,0x4000,2);
            check(cpu.r[15]==0x2018&&reader.state==Thread::waiting&&reader.wake==4*vblank,"a read without new frames waits for the panel");
            reader.state=Thread::ready;at(4);check(touch_call(0x169a1d58,0,0x4000,8)==1&&record(0)[0]==4*vblank,"the next frame completes it");
            const auto sdk=k.processes.at(1).compiled_sdk;k.processes.at(1).compiled_sdk=0x03000011;sampling(true,0,1);
            auto& held=front.samples[3];held.contact=true;held.owner=1;held.region=0;
            check(!touch_call(0xb18370c2,0,0,0)&&touch_call(0xff082df0,0,0x4000,1)==1&&touch.read(0x4000+17,1)==0x80&&
                  !touch_call(0x41194411,0,0,0)&&touch_call(0xff082df0,0,0x4000,1)==1&&!touch.read(0x4000+17,1)&&touch_call(0xb18370c2,2,0,0)==0x80350001u,
                  "enabled force reads 0x80 from a panel that does not measure it");
            sampling(true,0,0);k.processes.at(1).compiled_sdk=sdk;
        }
        select_console_model(*touch.kernel_objects,"pch-2000");
        check(!density(0x1000,0x1004)&&touch.read(0x1000,4)==0x418c51ec&&touch.read(0x1004,4)==0x418c51ec,"PCH-2000 boards take the same density branch");
        select_console_model(*touch.kernel_objects,"vte-1000");k.front_contact.reset();
        pointer.update(k,at(5),true,10,10,1920,1088);
        check(!density(0x1000,0x1004)&&touch.read(0x1000,4)==0x418c51ec&&!k.front_contact&&!pointer.down,"a PS TV answers for a panel that is never touched");
        select_console_model(*touch.kernel_objects,"pch-2000");
        touch.kernel_objects->panel_hardware_flags=8;
        bool failed=false;try{density(0x1008,0x100c);}catch(const Fault&){failed=true;}
        check(failed&&!touch.read(0x1008,4),"a panel on the other display head does not inherit the density");
    }
    {
        Machine sys;Cpu cpu;auto& k=*sys.kernel_objects;
        sys.map(0x1000,4096,6);
        auto call=[&](uint32_t nid,uint32_t arg,uint32_t buffer=0){
            sys.imports.insert_or_assign(0x2000,Import{0x2000,0x32a0442e,nid,"SceSharedFb"});
            cpu.r[15]=0x2000;cpu.r[0]=arg;cpu.r[1]=buffer;
            sys.service(cpu);return cpu.r[0];
        };
        constexpr uint32_t create=0xd6c643b5,info=0x819954fb,remove=0xbe5a1a81;
        k.processes.at(1).capability.emplace();
        check(call(create,1)==0x80010058u,"shared framebuffer creation requires system capability");
        (*k.processes.at(1).capability)[0]=0x40;
        check(call(create,~0u)==0x80200007u,"negative framebuffer index precedes input copy");
        bool failed=false;
        try{call(create,1,0x1fec);}catch(const Fault&){failed=true;}
        check(failed&&sys.blocks.empty(),"short framebuffer parameters cannot allocate");
        sys.write(0x1000,0x40000,4);
        auto first=call(create,1,0x1000),second=call(create,2,0x1000);
        check(first!=second&&call(create,3,0x1000)==0x80200002u&&sys.blocks.size()==2,"two shared framebuffer slots");
        std::memset(sys.ptr(0x1100,0x59,true),0xaa,0x59);
        check(!call(info,first,0x1100)&&sys.read(0x1100,4)==sys.blocks.at(int(first)).first&&
              sys.read(0x1104,4)==0x40000&&sys.read(0x1154,4)==0&&sys.read(0x1158,1)==0xaa,"initial framebuffer info extent");
        {
            constexpr uint32_t begin=0xf9754ad9,end=0x565a9ab6;
            auto update=[&](uint32_t uid,uint32_t render,uint32_t count){cpu.r[2]=count;return call(begin,uid,render);};
            for(uint32_t i=0;i<0x40;i+=4)sys.write(0x1200+i,0x1000+i,4);
            sys.write(0x1300,0xaaaaaaaa,4);
            bool stopped=false;try{call(end,0);}catch(const Fault&){stopped=true;}
            check(stopped,"update end without a begin stops instead of dereferencing a null slot");
            check(update(first,0x1200,0)==0x80200007u&&!k.shared_fb_update,"update begin requires a count pointer");
            stopped=false;try{update(0x7777,0x1200,0x1300);}catch(const Fault&){stopped=true;}
            check(stopped&&!k.shared_fb_update,"unknown update UIDs stop like the other shared framebuffer calls");
            check(!update(second,0x1200,0x1300)&&sys.read(0x1300,4)==0&&k.shared_fb_update==1u,
                  "with no opened clients the update needs no process handoff");
            std::memset(sys.ptr(0x1100,0x58,true),0xaa,0x58);
            check(!call(info,second,0x1100)&&sys.read(0x1108,4)==0x1000&&sys.read(0x1144,4)==0x103c&&
                  sys.read(0x1148,4)==0&&sys.read(0x1154,4)==0,"info publishes the latest render info after base and size");
            check(!call(info,first,0x1100)&&sys.read(0x1108,4)==0,"render info belongs to the updated slot only");
            check(!call(end,0)&&k.shared_fb_update==1u,"update end with no clients signals nothing");
            (*k.processes.at(1).capability)[0]=0;
            check(update(second,0x1200,0x1300)==0x80010058u&&k.shared_fb_update==1u&&call(end,0)==0x80010058u,
                  "update calls require a system program before touching the current update");
            (*k.processes.at(1).capability)[0]=0x40;
            check(update(second,0x1200,0)==0x80200007u&&!k.shared_fb_update,"a failed begin still clears the current update");
        }
        k.processes.emplace(2,KernelObjects::Process{});k.thread_process[sys.current]=2;
        failed=false;try{call(remove,first);}catch(const Fault&){failed=true;}
        check(failed&&sys.blocks.size()==2,"foreign UID cannot destroy the owner's framebuffer");
        k.thread_process[sys.current]=1;
        check(!call(remove,first)&&!call(remove,second)&&sys.blocks.empty(),"owner releases both framebuffer blocks");
        auto reused=call(create,1,0x1000);
        check(sys.blocks.at(int(reused)).first==sys.read(0x1100,4)&&!call(remove,reused),"released CDRAM can be reused");
        constexpr uint32_t render_port=0xac49fc1d;
        check(call(render_port,0)==0&&!k.shell_render_port,"render port starts at the zeroed AppMgr word");
        k.shell_render_port=1;
        check(call(render_port,0)==1,"render port reads the foreground update's value");
        (*k.processes.at(1).capability)[0]=0;
        check(call(render_port,0)==0x80010058u,"render port requires a system program");
    }
    {
        // AppMgr 3.74 0x81036fd8..0x81038b1a: a client process maps the shared framebuffer and draws in the turns that the owner gives it.
        Machine peer;auto& pk=*peer.kernel_objects;using Turn=KernelObjects::SharedFb::Turn;
        constexpr int owner=11,client=12;
        constexpr uint32_t create=0xd6c643b5,remove=0xbe5a1a81,begin_update=0xf9754ad9,turn=0x3889acf8,end_update=0x565a9ab6,
            rendering=0x61feedfa,open=0xb358e1b6,begin=0x72067c6b,end=0xfc5a62b6,close=0x33da3428;
        peer.map(0x1000,4096,6);pk.processes.at(1).capability.emplace();(*pk.processes.at(1).capability)[0]=0x40;
        pk.processes[3].capability=pk.processes.at(1).capability;
        peer.threads.emplace(owner,Thread{owner,64});peer.threads.emplace(client,Thread{client,64});
        pk.thread_process[owner]=1;pk.thread_process[client]=3;peer.next_id=500;
        auto resume=[&](int thread,uint32_t nid){
            peer.imports.insert_or_assign(0x2000,Import{0x2000,0x32a0442e,nid,"SceSharedFb"});
            peer.current=thread;auto& cpu=peer.threads.at(thread).cpu;peer.service(cpu);return cpu.r[0];
        };
        auto ask=[&](int thread,uint32_t nid,uint32_t a,uint32_t b=0,uint32_t d=0){
            auto& cpu=peer.threads.at(thread).cpu;cpu.r[15]=0x2000;cpu.r[14]=0x3000;cpu.r[0]=a;cpu.r[1]=b;cpu.r[2]=d;
            return resume(thread,nid);
        };
        auto waits=[&](int thread){return peer.threads.at(thread).state==Thread::waiting&&peer.threads.at(thread).cpu.r[15]==0x2000;};
        auto stops=[&](auto&& action){try{action();return false;}catch(const Fault&){return true;}};
        pk.processes.at(3).main_thread=client;
        pk.applications[1]=KernelObjects::Application{1,0,3,"client",{}};pk.applications[1]->main_started=true;
        pk.path_launch=KernelObjects::PathLaunch{owner,0,0,"client","client"};
        pk.path_launch->staged_pid=3;pk.path_launch->slot=1;pk.path_launch->activation_caller=owner;pk.path_launch->preload_thread=client;
        struct ClientSpace {
            ProcessMemoryScope scope;
            explicit ClientSpace(Machine& p):scope((p.current=12,p),3,ProcessMemoryScope::Access::preload){}
        };
        peer.write(0x1000,0x40000,4);
        const auto fb=ask(owner,create,1,0x1000);const auto address=peer.blocks.at(int(fb)).first;uint32_t handle=0;
        peer.write(address+16,0x12345678,4);for(uint32_t i=0;i<0x40;i+=4)peer.write(0x1200+i,0x700+i,4);
        check(ask(owner,rendering,3)==0x80200004u&&ask(owner,rendering,~0u)==0x80200004u,"a process without a handle is not a client");
        {
            ClientSpace scope(peer);peer.map(0x1000,4096,6);
            check(ask(client,open,1,0x00ff0000)==0x80200007u&&ask(client,open,1,0x03750000)==0x80200007u&&
                  ask(client,open,7,0x03740011)==0x80200004u,"open checks the SDK version, then the index");
            const auto used=peer.allocate_cdram(0x40000);
            check(used==address&&stops([&]{ask(client,open,1,0x03740011);})&&!pk.shared_fb[0]->clients[0],
                  "a view never replaces memory that the client already uses at that address");
            peer.unmap(used);handle=ask(client,open,1,0x03740011);
            check(int(handle)>0&&peer.blocks.at(int(handle)).first==address&&peer.read(address+16,4)==0x12345678,
                  "the client sees the owner's bytes at the owner's address");
            peer.write(address+20,0xcafe,4);
            const auto own=peer.allocate_cdram(0x40000);check(own!=address,"the client's own CDRAM avoids the view");peer.unmap(own);
        }
        check(peer.read(address+20,4)==0xcafe,"the owner sees what the client wrote");
        check(ask(owner,rendering,3)==0x80200005u,"an opened client has not drawn yet");
        pk.foreground[2]=3;
        check(!ask(owner,begin_update,fb,0x1200,0x1300)&&peer.read(0x1300,4)==1,"the foreground application is the client to serve");
        {
            ClientSpace scope(peer);std::memset(peer.ptr(0x1700,0x58,true),0xaa,0x58);peer.write(0x1748,1,1);
            ask(client,begin,handle,0x1700);check(waits(client)&&!peer.read(0x1700,4),"begin clears its output and waits for the turn");
        }
        ask(owner,turn,0);
        check(waits(owner)&&peer.threads.at(client).state==Thread::ready&&pk.shared_fb[0]->clients[0]->state==Turn::offered,
              "the owner offers the turn and waits for the client");
        {
            ClientSpace scope(peer);
            check(!resume(client,begin)&&peer.read(0x1700,4)==address&&peer.read(0x1704,4)==0x40000&&peer.read(0x1708,4)==0x700&&
                  pk.shared_fb[0]->clients[0]->state==Turn::drawing,"the client draws with the owner's render information");
            check(!ask(client,end,handle)&&ask(client,end,handle)==~0u,"end hands the turn back once");
        }
        check(peer.threads.at(owner).state==Thread::ready&&!resume(owner,turn),"no frame was opaque before this turn");
        check(ask(owner,turn,0)==0x80200004u,"only one client is in the rendering list");
        check(!ask(owner,end_update,0)&&!ask(owner,rendering,3),"the client now draws opaque frames");
        pk.foreground[2]=-1;
        {ClientSpace scope(peer);ask(client,begin,handle,0x1700);check(waits(client),"the client waits again");}
        check(!ask(owner,begin_update,fb,0x1200,0x1300)&&!peer.read(0x1300,4)&&!ask(owner,end_update,0),"an application in the background is not served");
        {
            ClientSpace scope(peer);
            check(resume(client,begin)==0x80200008u,"the end of the update releases a client that is not in the list");
            ask(client,begin,handle,0x1700);peer.threads.at(client).state=Thread::ready;
            check(resume(client,begin)==0x80200008u&&pk.shared_fb_waits.empty(),"so does the check every 160 ms");
            pk.foreground[2]=3;pk.shared_fb[0]->rendering=3;
            peer.write(0x1748,1,1);ask(client,begin,handle,0x1700);peer.threads.at(client).state=Thread::ready;resume(client,begin);
            check(waits(client),"a client in the list keeps waiting after 160 ms");
            pk.shared_fb_waits.clear();peer.threads.at(client).state=Thread::ready;
        }
        ask(owner,begin_update,fb,0x1200,0x1300);ask(owner,turn,0);peer.threads.at(owner).state=Thread::ready;
        check(stops([&]{resume(owner,turn);}),"a client that never answers stops explicitly");
        pk.shared_fb[0]->clients[0]->state=Turn::idle;pk.shared_fb_waits.clear();
        ask(owner,begin_update,fb,0x1200,0x1300);ask(owner,turn,0);
        check(waits(owner)&&stops([&]{Cpu q;q.r[0]=fb;q.r[15]=0x2000;
            peer.imports.insert_or_assign(0x2000,Import{0x2000,0x32a0442e,remove,"SceSharedFb"});peer.service(q);}),
              "a framebuffer that a client maps cannot be deleted");
        {
            ClientSpace scope(peer);
            check(!ask(client,close,handle)&&!peer.blocks.contains(int(handle)),"close removes the client's view");
        }
        check(peer.threads.at(owner).state==Thread::ready&&resume(owner,turn)==1&&ask(owner,rendering,3)==0x80200004u,
              "closing during a turn returns it with the opacity of the previous frame");
        check(!ask(owner,remove,fb),"the framebuffer can be deleted after its last client");
    }
    {
        Machine sys;Cpu cpu;auto& k=*sys.kernel_objects;
        sys.map(0x1000,4096,6);
        std::memcpy(sys.ptr(0x1000,7,true),"shared",7);
        auto call=[&](const char* name,uint32_t nid,uint32_t a,uint32_t b=0,uint32_t size=0,uint32_t opt=0){
            sys.imports.insert_or_assign(0x2000,Import{0x2000,0x37fe725a,nid,name});
            cpu.r[15]=0x2000;cpu.r[0]=a;cpu.r[1]=b;cpu.r[2]=size;cpu.r[3]=opt;
            sys.service(cpu);return cpu.r[0];
        };
        auto open=[&](unsigned flags){return call("sceKernelOpenMemBlock",0x8eb8dfbb,0x1000,flags);};
        auto close=[&](unsigned id){return call("sceKernelCloseMemBlock",0xb680e3a0,id);};
        auto alloc=[&](unsigned opt){return call("sceKernelAllocMemBlock",0xb9d5ebde,0x1000,0x0c20d060,4096,opt);};
        auto base=[&](unsigned id){call("sceKernelGetMemBlockBase",0xb8ef5818,id,0x1200);return sys.read(0x1200,4);};
        check(open(0x20)==0x80020005&&open(0x10)==0x8002450a,"Sysmem validates access before lookup");
        auto local=alloc(0);
        {
            auto sized=[&](uint32_t size){return call("sceKernelAllocMemBlock",0xb9d5ebde,0x1000,0x0c20d060,size,0);};
            const auto small=sized(0x3000),middle=sized(0x6000),large=sized(0x300000);
            check(!(base(small)&0x1fff)&&!(base(middle)&0x3fff)&&!(base(large)&0xfffff),"blocks align to the largest power of two up to the size, at most 1 MiB");
            auto find=[&](uint32_t address,uint32_t size){return call("sceKernelFindMemBlockByAddr",0xa33b99d1,address,size);};
            check(find(base(middle),0)==middle&&find(base(middle)+0x5fff,1)==middle&&find(base(large)+4,0x1000)==large,"an address names its block");
            bool outside=false;try{find(base(middle)+0x5fff,2);}catch(const Fault&){outside=true;}
            check(outside,"a range past its block stops");
            auto information=[&](uint32_t address){return call("sceKernelGetMemBlockInfoByAddr",0x4010ad65,address,0x1300);};
            sys.write(0x1300,0x14,4);check(information(base(middle))==0x80020005u,"the information needs its own size");
            sys.write(0x1300,0x18,4);
            check(!information(base(middle)+0x5fff)&&sys.read(0x1304,4)==base(middle)&&sys.read(0x1308,4)==0x6000&&sys.read(0x130c,4)==0xd0&&
                  sys.read(0x1310,4)==6&&sys.read(0x1314,4)==0x0c20d060,"an address gives its block, access and requested type");
            std::map<uint32_t,uint32_t> pages;unsigned touching=0;
            for(unsigned i=0;i<8;i++){const auto page=sized(0x1000);pages[base(page)]=page;}
            for(const auto& [address,page]:pages){touching+=pages.contains(address-0x1000);check(find(address,0)==page,"an empty range at the end of a block names the next one");}
            check(touching,"some pages touch");
            for(const auto& [address,page]:pages)close(page);
            for(auto id:{small,middle,large})close(id);
        }
        check(open(0x10)==0x8002450a&&!close(local),"a private label does not publish a named block");
        {
            const auto budget=sys.process_budget;sys.process_budget=ProcessBudget::full_game;
            auto contiguous=[&](uint32_t size){return call("sceKernelAllocMemBlock",0xb9d5ebde,0x1000,0x0d808060,size,0);};
            check(contiguous(0x1800)==0x80024b05u&&contiguous(0)==0x80020005u&&contiguous(0x180000)==0x80020005u,"contiguous blocks are whole MiB");
            const auto first=contiguous(0x200000),second=contiguous(0x1800000);
            bool exhausted=false;try{contiguous(0x100000);}catch(const Fault&){exhausted=true;}
            check(int(first)>0&&int(second)>0&&!((base(first)|base(second))&0xfffff)&&exhausted,"contiguous blocks share a 26 MiB partition");
            sys.write(0x1300,12,4);const auto sizes=[&]{return call("sceKernelGetFreeMemorySize",0x87cc580b,0x1300);};
            check(sizes()==0x80020005u,"free memory needs its own size");
            sys.write(0x1300,16,4);
            check(!sizes()&&sys.read(0x1304,4)==(254u-0u)<<20&&sys.read(0x1308,4)==112u<<20&&!sys.read(0x130c,4),"free memory in whole MiB");
            close(second);const auto again=contiguous(0x1800000);
            check(int(again)>0&&!close(again)&&!close(first)&&k.processes.at(k.memory_process).contiguous_blocks.empty(),"freed contiguous memory returns to its partition");
            sys.process_budget=budget;
        }
        // SceShell's SceScreenShotBuffer: a 0x14-byte option with PHYCONT 0x200000 is a private block, nothing published.
        sys.write(0x1300,0x14,4);sys.write(0x1304,0x200000,4);sys.write(0x1308,0,4);sys.write(0x130c,0,4);sys.write(0x1310,0,4);
        auto contiguous=call("sceKernelAllocMemBlock",0xb9d5ebde,0x1000,0x0c208060,0x1fe000,0x1300);
        check(int(contiguous)>0&&base(contiguous)&&!(base(contiguous)&0xfffff)&&k.named_blocks.empty()&&open(0x10)==0x8002450a&&!close(contiguous),"a PHYCONT option allocates a private block");
        sys.write(0x1304,4,4);sys.write(0x1308,0x3000,4);
        const auto count=sys.blocks.size();
        check(alloc(0x1300)==0x80020005u&&sys.blocks.size()==count,"non-power-of-two alignment fails before allocation");
        auto pad=alloc(0);
        sys.write(0x1308,0x200000,4);
        const auto aligned=alloc(0x1300);
        check(!(base(aligned)&0x1fffff)&&!close(aligned),"explicit alignment raises the virtual granule");
        sys.write(0x1304,0x200004,4);
        for(auto requested:{0u,512u,0x1000u,0x80000u}){
            sys.write(0x1308,requested,4);
            auto block=call("sceKernelAllocMemBlock",0xb9d5ebde,0x1000,0x0c20d060,0x60000,0x1300);
            check(base(block)&&!(base(block)&(std::max(0x40000u,requested)-1))&&k.named_blocks.empty()&&!close(block),"aligned PHYCONT keeps natural alignment and privacy");
        }
        close(pad);
        sys.write(0x1304,0x4000,4);
        bool option_stopped=false;try{call("sceKernelAllocMemBlock",0xb9d5ebde,0x1000,0x0c208060,0x1fe000,0x1300);}catch(const Fault&){option_stopped=true;}
        check(option_stopped,"other 0x14-byte option attributes stop");
        sys.write(0x1100,64,4);sys.write(0x1104,0x4020,4);sys.write(0x1114,0x10,4);
        sys.write(0x1114,0x30,4);
        auto surface=call("sceKernelAllocMemBlock",0xb9d5ebde,0x1000,0x09408060,0xc0000,0x1100);
        auto video=base(surface);
        check(video>=0xa0000000&&video<=0xa8000000-0xc0000&&!(video&0x3ffff)&&
              k.named_blocks.size()==1&&k.named_blocks.begin()->second.access==0x30,
              "published graphics memory uses aligned CDRAM and preserves permissions");
        sys.write(video+0xbfffc,0x12345678,4);
        auto readonly=open(0x10);
        check(sys.read(base(readonly)+0xbfffc,4)==0x12345678&&!close(readonly)&&!close(surface)&&
              k.named_blocks.empty(),"CDRAM publication shares the last word and releases the name");
        sys.write(0x1114,0x10,4);
        auto source=alloc(0x1100),address=base(source);
        check(open(0x30)==0x80024b0c&&sys.blocks.size()==1,"shared access mask denies writable opens without allocation");
        auto first=open(0x10),second=open(0x10),view=base(first);
        sys.write(address+16,0xabcdef01,4);
        check(view!=address&&base(second)!=view&&sys.read(view+16,4)==0xabcdef01,"separate views share owner bytes");
        blocked=false;try{sys.write(view+16,1,4);}catch(const Fault&){blocked=true;}
        check(blocked&&sys.read(address+16,4)==0xabcdef01,"read-only open does not grant write access");
        k.processes.emplace(2,KernelObjects::Process{});k.thread_process[sys.current]=2;
        blocked=false;try{close(first);}catch(const Fault&){blocked=true;}
        check(blocked&&k.block_views.contains(int(first)),"foreign close cannot revoke an open view");
        auto foreign=open(0x10);
        check(sys.read(base(foreign)+16,4)==0xabcdef01&&!close(foreign),"another process obtains its own read-only mapping");
        k.thread_process[sys.current]=1;
        blocked=false;try{close(source);}catch(const Fault&){blocked=true;}
        check(blocked&&sys.blocks.contains(int(source)),"unsupported owner teardown preserves live views");
        check(!close(first)&&sys.read(base(second)+16,4)==0xabcdef01,"close releases one view");
        check(!close(second)&&!close(source)&&open(0x10)==0x8002450a&&sys.blocks.empty(),"last close removes publication");
        sys.write(0x1118,2,4);
        source=alloc(0x1100);k.processes.at(1).capability.emplace();
        check(open(0x10)==0x80010058u,"missing required capability denied");
        (*k.processes.at(1).capability)[0]=0x40;
        first=open(0x10);
        check(k.block_views.contains(int(first))&&!close(first)&&!close(source),"SELF capability bit order");
    }
    Machine linked;
    linked.modules.push_back(Module{"first",0,{}});linked.modules.back().code_base=0x1000;linked.modules.back().code_size=4;
    linked.modules.back().execute=[](Machine&,Cpu&cpu,unsigned){cpu.instructions++;cpu.r[15]=0x2001;};
    linked.modules.push_back(Module{"second",0,{}});linked.modules.back().code_base=0x2000;linked.modules.back().code_size=4;
    linked.modules.back().execute=[](Machine&,Cpu&cpu,unsigned){cpu.instructions++;cpu.r[15]=0x1001;};
    c.r[15]=0x1001;blocked=false;try{linked.dispatch(c,1);}catch(const Fault&){blocked=true;}check(blocked,"mapped module cannot execute before a start request");
    for(auto& module:linked.modules)module.state=ModuleState::started;
    c.r[15]=0x1001;linked.dispatch(c,3);
    check(linked.modules[0].instructions==2&&linked.modules[1].instructions==1,"one dispatcher accounts cross-module execution");
    c.r[15]=0x8001;blocked=false;try{linked.dispatch(c,1);}catch(const Fault&){blocked=true;}check(blocked,"unknown module target must stop");
    Machine kernel;kernel.map(0x1000,4096,6);Cpu call;
    kernel.write(0x1000,28,4);kernel.write(0x1014,0x1120,4);kernel.write(0x1018,0x1130,4);kernel.write(0x1130,0x1234,4);
    kernel.imports.emplace(0x3000,Import{0x3000,1,1,"_sceKernelRegisterLibkernelAddresses"});
    call.r[15]=0x3000;call.r[0]=0x1000;kernel.service(call);
    check(kernel.libkernel_addresses[4]==0x1120&&kernel.read(0x1120,4)==0&&kernel.read(0x1130,4)==0x1234,"LibKernel registration owns process state and preserves PMU cache");
    kernel.write(0x1014,0x1140,4);call.r[15]=0x3000;call.r[0]=0x1000;kernel.service(call);
    check(kernel.libkernel_addresses[4]==0x1120,"registered non-null LibKernel addresses are not replaced");
    kernel.imports.emplace(0x3010,Import{0x3010,1,2,"_sceKernelGetTimer5Reg"});call.r[15]=0x3010;call.r[0]=0x1140;kernel.service(call);
    auto timer=kernel.read(0x1140,4),ticks=kernel.read(timer,4);std::this_thread::sleep_for(std::chrono::milliseconds(1));
    check(kernel.read(timer,4)>ticks,"mapped process timer advances in microseconds");
    kernel.imports.emplace(0x3020,Import{0x3020,1,3,"_sceKernelBacktrace"});kernel.write(0x1180,0xdeadbeef,4);
    call.r[15]=0x3020;call.r[3]=0x1200;kernel.service(call);
    check(call.r[0]==0x80020008&&kernel.read(0x1180,4)==0xdeadbeef,"retail backtrace permission denial does not invent frames");
    kernel.development_mode=true;call.r[15]=0x3020;blocked=false;try{kernel.service(call);}catch(const Fault&){blocked=true;}check(blocked,"unimplemented development unwind must stop");
    {
        Machine m;m.map(0x1000,4096,4);const uint32_t word=0x11223344;std::memcpy(m.memory.back().data.data()+0x20,&word,4);
        auto rejected=[&](uint32_t count,uint32_t size){try{initialize_process_tls(m,0x1020,count,size);}catch(const Fault&){return true;}return false;};
        check(rejected(4,0)&&rejected(8,4)&&rejected(4,0x100001),"TLS template bounds");
        initialize_process_tls(m,0x1020,4,0x900);check(rejected(4,8),"one TLS template per process");
        const int first=m.create_thread(0x2001,4096,80),second=m.create_thread(0x2001,4096,80);
        const auto a=m.threads.at(first).cpu.tpidruro,b=m.threads.at(second).cpu.tpidruro;
        m.write(a,1,4);
        check(m.read(b,4)==0x11223344&&!m.read(b+4,4)&&!m.read(b+0x8fc,4)&&m.read(0x1020,4)==0x11223344,
              "each thread gets its own copy of the main module TLS template and zeroed tail");
        check(rejected(4,8),"the TLS template is fixed once threads exist");
    }
    {
        Machine m;for(int i=0;i<3;i++){m.modules.push_back(Module{"module",0x1001,{}});m.modules.back().dependency=i>0;}
        register_module_path(m,1,"app0:sce_module/own.suprx",true);
        bool collision=false;try{register_module_path(m,2,"app0:/sce_module/own.suprx",true);}catch(const Fault&){collision=true;}
        check(collision,"an application path ignores the optional root separator");
    }
    {
        Machine join;join.map(0x1000,4096,6);
        const int target=join.create_thread(0x2001,4096,80),a=join.create_thread(0x2001,4096,80),b=join.create_thread(0x2001,4096,80);
        join.imports.emplace(0x3000,Import{0x3000,0x859a24b1,0xea5c52f5,"_sceKernelWaitThreadEnd"});
        join.imports.emplace(0x3010,Import{0x3010,1,1,"sceKernelExitThread"});
        auto wait=[&](int caller,int id,uint32_t status){
            join.current=caller;auto& cpu=join.threads.at(caller).cpu;
            cpu.r[15]=0x3000;cpu.r[14]=0x2201;cpu.r[0]=uint32_t(id);cpu.r[1]=status;cpu.r[2]=0;
            join.service(cpu);return cpu.r[0];
        };
        join.write(0x1000,123,4);
        check(wait(a,0,0x1000)==0x80028022u&&wait(a,a,0)==0x80028022u&&wait(a,999,0x1000)==0x80028021u&&join.read(0x1000,4)==123,
              "invalid thread-end waits preserve status");
        check(!wait(a,target,0x1000)&&!wait(b,target,0)&&join.threads.at(a).state==Thread::waiting&&
              join.threads.at(b).state==Thread::waiting&&join.read(0x1000,4)==123,"join parks callers until exit without an early status write");
        join.current=target;auto& cpu=join.threads.at(target).cpu;cpu.r[15]=0x3010;cpu.r[0]=0x81230017;join.service(cpu);
        check(join.threads.at(a).state==Thread::ready&&join.threads.at(b).state==Thread::ready&&join.threads.at(a).cpu.r[15]==0x2201&&
              join.read(0x1000,4)==0x81230017&&join.kernel_objects->thread_end_waits.empty(),"thread exit releases every waiter with the original exit word");
        check(!wait(b,target,0x1004)&&join.read(0x1004,4)==0x81230017,"joining an exited thread returns immediately");
        // _sceKernelWaitThreadEndCB (0x81004c9c) runs what is notified and waits again; the end of the thread runs nothing more.
        join.imports.at(0x3000)=Import{0x3000,0x859a24b1,0xfa3d4491,"_sceKernelWaitThreadEndCB"};
        check(!wait(b,target,0x1008)&&join.read(0x1008,4)==0x81230017&&join.threads.at(b).cpu.r[15]==0x2201,"a callback wait finds an exited thread too");
        auto& ends=join.kernel_objects->thread_end_waits;auto& waiter=join.threads.at(a);
        const int next=join.create_thread(0x2001,4096,80),id=join.next_id++;
        wait(a,next,0x100c);
        check(waiter.state==Thread::waiting&&waiter.cpu.r[15]==0x3000&&ends.at(a).target==next,"a callback wait blocks on the import stub");
        auto& callback=join.kernel_objects->callbacks.emplace(id,KernelObjects::Callback{"end",0x2301,0x55,a}).first->second;
        notify_callback(join,callback,7,0xffffffffu,1);
        check(waiter.state==Thread::ready&&ends.empty(),"a notification wakes the wait");
        wait(a,next,0x100c);
        check(waiter.cpu.r[15]==0x2301&&waiter.cpu.r[1]==1&&waiter.cpu.r[2]==7&&waiter.cpu.r[3]==0x55&&!callback.notify_count,"the woken thread runs its callback first");
        join.kernel_objects->callbacks.clear();
        wait(a,next,0x100c);
        join.current=next;auto& last=join.threads.at(next).cpu;last.r[15]=0x3010;last.r[0]=0x42;join.service(last);
        check(waiter.state==Thread::ready&&join.read(0x100c,4)==0x42&&!wait(a,next,0x100c)&&waiter.cpu.r[15]==0x2201&&ends.empty(),"the end of the thread completes the wait");
    }
    {
        // Only threads of the target's own process can wait for it, so the status goes to the image that is selected at exit.
        Machine join;join.map(0x1000,4096,6);join.write(0x1000,123,4);
        auto& k=*join.kernel_objects;auto& process=k.processes[2];
        k.applications[1]=KernelObjects::Application{0x2002,0,2,"child",{}};
        k.path_launch.emplace(KernelObjects::PathLaunch{1,0,0,"",""});k.path_launch->staged_pid=2;k.path_launch->slot=1;
        const int target=join.create_thread(0x2001,4096,80),waiter=join.create_thread(0x2001,4096,80);
        k.path_launch->preload_thread=waiter;
        {
            ProcessMemoryScope child(join,2);
            join.map(0x1000,4096,6);
            for(int id:{target,waiter}){k.thread_process[id]=2;process.ordinary_threads.insert(id);}
            join.imports.emplace(0x3000,Import{0x3000,0x859a24b1,0xea5c52f5,"_sceKernelWaitThreadEnd"});
            join.imports.emplace(0x3010,Import{0x3010,0x5e8d0e22,0x0c8a38e1,"sceKernelExitThread"});
            auto call=[&](int id,uint32_t pc,uint32_t a,uint32_t b){
                join.current=id;auto& cpu=join.threads.at(id).cpu;cpu.r[15]=pc;cpu.r[0]=a;cpu.r[1]=b;cpu.r[2]=0;join.service(cpu);
            };
            call(waiter,0x3000,uint32_t(target),0x1000);call(target,0x3010,0x17,0);
            check(join.threads.at(waiter).state==Thread::ready&&join.read(0x1000,4)==0x17&&k.thread_end_waits.empty(),
                  "a child process worker releases its waiter");
            join.current=1;
        }
        check(join.read(0x1000,4)==123,"a child thread exit leaves the Shell image unchanged");
    }
    auto first=kernel.create_thread(0x2001,4096,0x10000100),second=kernel.create_thread(0x2001,4096,0x10000100);
    auto& first_cpu=kernel.threads.at(first).cpu;auto& second_cpu=kernel.threads.at(second).cpu;
    check(first_cpu.tpidruro==first_cpu.tls+0x800&&kernel.read(first_cpu.tls+4,4)==uint32_t(first),"thread TLS/TPIDRURO identity layout");
    kernel.write(first_cpu.tls+64,123,4);check(kernel.read(second_cpu.tls+64,4)==0,"guest threads own separate TLS storage");
    kernel.imports.emplace(0x3030,Import{0x3030,1,4,"sceKernelExitThread"});kernel.current=first;first_cpu.r[15]=0x3030;first_cpu.r[0]=7;kernel.service(first_cpu);
    check(kernel.running&&kernel.threads.at(first).state==Thread::exited&&kernel.threads.at(first).exit_status==7&&kernel.threads.at(second).state==Thread::ready,"thread exit preserves other console threads");
    Machine atomic;atomic.map(0x4000,64,6);atomic.threads.emplace(1,Thread{});atomic.threads.emplace(2,Thread{});
    auto& a=atomic.threads.at(1).cpu;auto& b=atomic.threads.at(2).cpu;
    atomic.load_exclusive(a,0x4000,4);atomic.current=2;atomic.write(0x401c,1,4);atomic.current=1;
    check(atomic.store_exclusive(a,0x4000,4,7)==1&&atomic.read(0x4000,4)==0,"other writer invalidates Cortex-A9 32-byte reservation");
    atomic.current=2;atomic.load_exclusive(b,0x4000,8);atomic.current=1;
    check(atomic.store_exclusive(a,0x4000,4,7)==1&&b.exclusive,"failed store-exclusive does not invalidate another reservation");
    atomic.current=2;check(atomic.store_exclusive(b,0x4000,8,0x89abcdef12345678ull)==0&&atomic.read(0x4004,4)==0x89abcdef,"doubleword store-exclusive commits actual data");
    atomic.load_exclusive(b,0x4000,4);atomic.write(0x4018,2,4);atomic.memory_barrier();
    check(b.exclusive&&atomic.store_exclusive(b,0x4000,4,3)==0,"same-core STR/barrier preserves local exclusive monitor");
    blocked=false;try{atomic.store_exclusive(a,0x9000,4,1);}catch(const Fault&){blocked=true;}check(blocked,"failed reservation still checks store permissions");
    kernel.current=second;kernel.imports.emplace(0x3040,Import{0x3040,1,5,"__sceKernelCreateLwMutex"});
    for(unsigned j=0;j<5;j++)kernel.write(0x1260+j,"lock"[j],1);kernel.write(0x1300,2,4);
    call.r[15]=0x3040;call.r[0]=0x1280;call.r[1]=0x1260;call.r[2]=2;call.r[3]=0x1300;kernel.service(call);
    check(kernel.read(0x1280,4)==uint32_t(second)&&kernel.read(0x1288,4)==2&&kernel.read(0x128c,4)==2&&kernel.read(0x1290,4)>0,"raw lwmutex creation initializes original guest work layout");
    {
        // Core 0x81022330 copies 0x20 name bytes and clears the 32nd: a long name (np_manager's 37-character
        // "SceNpImpsUtilityForNpInfraSystemMutex") is truncated, an empty one kept and a NULL one is 0x80020006.
        const char* long_name="SceNpImpsUtilityForNpInfraSystemMutex";
        for(unsigned j=0;j<=std::strlen(long_name);j++)kernel.write(0x1340+j,long_name[j],1);
        Cpu lw;lw.r[15]=0x3040;lw.r[14]=0x4000;lw.r[0]=0x13a0;lw.r[1]=0x1340;lw.r[2]=0x2000;lw.r[3]=0x1300;kernel.write(0x1300,0,4);kernel.service(lw);
        check(kernel.read(0x13b0,4)>0&&kernel.lwmutexes.contains(0x13a0),"a name longer than 31 characters is truncated, not refused");
        kernel.write(0x1380,0,1);lw.r[15]=0x3040;lw.r[0]=0x13c0;lw.r[1]=0x1380;kernel.service(lw);check(kernel.lwmutexes.contains(0x13c0),"an empty name is accepted");
        lw.r[15]=0x3040;lw.r[0]=0x13e0;lw.r[1]=0;kernel.service(lw);check(lw.r[0]==0x80020006u&&!kernel.lwmutexes.contains(0x13e0),"a NULL name is 0x80020006");
        // 0x8102af58 copies the option's size word; 0x81022384 accepts sizes up to 4 and checks it before the name.
        kernel.write(0x1304,0x1320,4);kernel.write(0x1320,5,4);lw.r[15]=0x3040;lw.r[0]=0x13e0;lw.r[1]=0;kernel.service(lw);
        check(lw.r[0]==0x8002000bu&&!kernel.lwmutexes.contains(0x13e0),"an option size above 4 is 0x8002000b before the name check");
        kernel.write(0x1320,4,4);lw.r[15]=0x3040;lw.r[0]=0x13e0;lw.r[1]=0x1380;kernel.service(lw);
        check(kernel.lwmutexes.contains(0x13e0),"an option of up to 4 bytes is accepted and ignored");
        kernel.write(0x1304,0,4);kernel.lwmutexes.erase(0x13e0);
        kernel.lwmutexes.erase(0x13a0);kernel.lwmutexes.erase(0x13c0);
    }
    kernel.write(0x1288,1,4);kernel.imports.emplace(0x3050,Import{0x3050,1,6,"sceKernelUnlockLwMutex"});call.r[15]=0x3050;call.r[0]=0x1280;call.r[1]=1;kernel.service(call);
    check(kernel.read(0x1280,4)==0&&kernel.read(0x1288,4)==0,"lwmutex HLE uses guest-updated work area as canonical state");
    kernel.imports.emplace(0x3070,Import{0x3070,1,8,"_sceKernelCreateLwCond"});
    kernel.write(0x1300,0x1280,4);kernel.write(0x1304,0,4);kernel.write(0x12b0,0xdeadbeef,4);
    {
        auto create=[&](uint32_t work,uint32_t name){
            Cpu cond;cond.r[15]=0x3070;cond.r[14]=0x4000;cond.r[0]=work;cond.r[1]=name;
            cond.r[2]=0x2000;cond.r[3]=0x1300;kernel.service(cond);return cond.r[0];
        };
        kernel.write(0x13e0,0xdeadbeefu,4);
        check(create(0x13e0,0)==0x80020006u&&kernel.read(0x13e0,4)==0xdeadbeefu&&!kernel.kernel_objects->lwconds.contains(0x13e0),
              "null lwcond name leaves work and object table unchanged");
        kernel.write(0x1380,0,1);
        check(!create(0x13e0,0x1380)&&kernel.kernel_objects->lwconds.at(0x13e0).name.empty(),"empty lwcond name");
        for(unsigned i=0;i<35;i++)kernel.write(0x1340+i,'L',1);
        kernel.write(0x1363,0,1);
        check(!create(0x13c0,0x1340)&&kernel.kernel_objects->lwconds.at(0x13c0).name==std::string(31,'L'),"long lwcond name");
        kernel.kernel_objects->lwconds.erase(0x13e0);kernel.kernel_objects->lwconds.erase(0x13c0);
    }
    call.r[15]=0x3070;call.r[0]=0x12a0;call.r[1]=0x1260;call.r[2]=0x2000;call.r[3]=0x1300;kernel.service(call);
    auto condition_uid=kernel.read(0x12a0,4);
    check(!call.r[0]&&condition_uid!=kernel.read(0x1290,4)&&kernel.read(0x12a4,4)==kernel.read(0x1290,4)&&!kernel.read(0x12a8,4)&&!kernel.read(0x12ac,4)&&kernel.read(0x12b0,4)==0xdeadbeef,"raw lwcond creation stores a real unique UID and original mutex UID layout without overrunning work");
    check(kernel.kernel_objects->lwconds.at(0x12a0).mutex_work==0x1280,"condition owns an actual shared mutex association");
    {
        auto third=kernel.create_thread(0x2001,4096,0x10000100);
        for(auto [address,name]:{std::pair<uint32_t,const char*>{0x3090,"_sceKernelWaitLwCond"},{0x30a0,"_sceKernelSignalLwCond"},{0x30b0,"_sceKernelUnlockLwMutex"}})
            kernel.imports.emplace(address,Import{address,1,address,name});
        auto lw=[&](uint32_t address,uint32_t a,uint32_t b=0){call.r[15]=address;call.r[0]=a;call.r[1]=b;call.r[2]=0;kernel.service(call);return call.r[0];};
        // A woken thread takes its lwmutex back itself, when it runs.
        const auto resume=[&](int id){resume_light_wait(kernel,kernel.threads.at(id));};
        const auto queue=[&]{return kernel.read(0x1284,4);};const auto state=[&](int id){return kernel.threads.at(id).state;};
        kernel.current=second;kernel.write(0x1280,uint32_t(second),4);kernel.write(0x1288,2,4);
        check(lw(0x3090,0)==0x80020006u&&lw(0x3090,0x1300)==0xc00281c1u,"lwcond wait checks its work area and UID");
        check(lw(0x3090,0x12a0)==0&&kernel.threads.at(second).state==Thread::waiting&&!kernel.read(0x1280,4)&&!kernel.read(0x1288,4),"lwcond wait releases the whole lwmutex count and blocks");
        kernel.current=third;kernel.write(0x1280,uint32_t(third),4);kernel.write(0x1288,1,4);
        check(lw(0x30a0,0x12a0)==0&&state(second)==Thread::ready&&!queue(),"a signal wakes the waiter and leaves the lwmutex alone");
        resume(second);
        check(state(second)==Thread::waiting&&queue()==1,"a woken waiter that runs queues on the lwmutex its signaller holds");
        check(lw(0x30a0,0x12a0)==0,"a signal without waiters succeeds");
        check(lw(0x30b0,0x1280,1)==0&&kernel.threads.at(second).state==Thread::ready&&kernel.read(0x1280,4)==uint32_t(second)&&kernel.read(0x1288,4)==2&&!kernel.read(0x1284,4)&&kernel.kernel_objects->lw_waiters.empty(),
            "unlock hands the lwmutex and the saved count to the woken waiter");
        // The signaller may release and take the lwmutex again before the waiter runs: nothing hands it over in between.
        kernel.current=second;check(!lw(0x3090,0x12a0),"wait again");
        kernel.current=third;kernel.write(0x1280,uint32_t(third),4);kernel.write(0x1288,1,4);
        check(!lw(0x30a0,0x12a0)&&!lw(0x30b0,0x1280,1)&&!kernel.read(0x1280,4)&&state(second)==Thread::ready,"an lwmutex released before the waiter runs is free");
        kernel.write(0x1280,uint32_t(third),4);kernel.write(0x1288,1,4);resume(second);
        check(state(second)==Thread::waiting&&queue()==1&&kernel.read(0x1280,4)==uint32_t(third),"a signaller that takes it back first keeps it");
        check(!lw(0x30b0,0x1280,1)&&state(second)==Thread::ready&&kernel.read(0x1280,4)==uint32_t(second)&&kernel.read(0x1288,4)==2,"until it unlocks");
        kernel.current=second;check(!lw(0x3090,0x12a0),"wait on a free lwmutex");kernel.current=third;check(!lw(0x30a0,0x12a0),"signal without the lwmutex");
        resume(second);
        check(state(second)==Thread::ready&&kernel.read(0x1280,4)==uint32_t(second)&&kernel.read(0x1288,4)==2&&kernel.kernel_objects->lw_waiters.empty(),"a woken waiter takes a free lwmutex");
        {
            // A broadcast wakes every waiter; those that run queue, and the unlocks then hand the lwmutex over one at a time.
            kernel.imports.insert_or_assign(0x30b8,Import{0x30b8,1,0x30b8,"_sceKernelSignalLwCondAll"});
            kernel.current=second;check(!lw(0x3090,0x12a0),"first waiter");
            kernel.current=third;kernel.write(0x1280,uint32_t(third),4);kernel.write(0x1288,1,4);check(!lw(0x3090,0x12a0),"second waiter");
            kernel.current=1;kernel.write(0x1280,1,4);kernel.write(0x1288,1,4);
            check(lw(0x30b8,0)==0x80020006u&&lw(0x30b8,0x1300)==0xc00281c1u,"broadcast checks its work area and UID");
            check(!lw(0x30b8,0x12a0)&&!queue()&&state(second)==Thread::ready&&state(third)==Thread::ready,"a broadcast wakes every waiter");
            resume(second);resume(third);
            check(queue()==2&&state(second)==Thread::waiting&&state(third)==Thread::waiting,"they queue while the caller holds the lwmutex");
            check(!lw(0x30b0,0x1280,1)&&kernel.read(0x1280,4)==uint32_t(second)&&kernel.threads.at(third).state==Thread::waiting,"arrival order");
            kernel.current=second;
            check(!lw(0x30b0,0x1280,2)&&kernel.read(0x1280,4)==uint32_t(third)&&kernel.kernel_objects->lw_waiters.empty()&&!lw(0x30b8,0x12a0),
                  "every waiter reacquires the lwmutex and an empty broadcast succeeds");
            kernel.write(0x1280,uint32_t(second),4);kernel.write(0x1288,2,4);
        }
        const auto original_time=kernel.microseconds;
        for(bool timeout:{true,false}){
            kernel.current=second;kernel.microseconds=1000;kernel.write(0x1350,500,4);
            check(!lw(0x3090,0x12a0,0x1350)&&!kernel.read(0x1280,4),"timed lwcond releases ownership");
            // run_ready looks at the waits only once a thread's own time is up.
            check(kernel.threads.at(second).wake==1500,"a timed lwcond wait keeps its deadline in its thread");
            kernel.current=third;kernel.write(0x1280,uint32_t(third),4);kernel.write(0x1288,1,4);
            kernel.microseconds=1200;expire_cond_waits(kernel);
            check(!kernel.read(0x1284,4),"no early expiry");
            if(!timeout)check(!lw(0x30a0,0x12a0),"timed waiter signalled");
            kernel.microseconds=1500;expire_cond_waits(kernel);
            check(state(second)==Thread::ready&&!kernel.threads.at(second).wake&&!queue(),"a signal or the deadline wakes the waiter");resume(second);
            check(kernel.threads.at(second).state==Thread::waiting&&kernel.read(0x1284,4)==1&&kernel.read(0x1350,4)==500,"no copyback during mutex contention");
            kernel.microseconds=1800;expire_cond_waits(kernel);
            check(!lw(0x30b0,0x1280,1)&&kernel.threads.at(second).state==Thread::ready&&kernel.read(0x1280,4)==uint32_t(second)&&
                  kernel.read(0x1288,4)==2&&kernel.kernel_objects->lw_waiters.empty(),"timed lwcond reacquires saved count once");
            check(kernel.threads.at(second).cpu.r[0]==(timeout?0x80028005u:0)&&kernel.read(0x1350,4)==(timeout?0u:300u),"signal freezes remaining time and expiry returns timeout");
        }
        kernel.current=second;kernel.write(0x1350,0,4);
        blocked=false;try{lw(0x3090,0x12a0,0x1350);}catch(const Fault&){blocked=true;}
        check(blocked&&kernel.read(0x1280,4)==uint32_t(second)&&kernel.kernel_objects->lw_waiters.empty(),"unaudited zero timeout does not release the lock");
        kernel.write(0x1350,1,4);check(!lw(0x3090,0x12a0,0x1350),"short wait on a free mutex");
        ++kernel.microseconds;expire_cond_waits(kernel);resume(second);
        check(kernel.threads.at(second).state==Thread::ready&&kernel.read(0x1280,4)==uint32_t(second)&&kernel.read(0x1288,4)==2&&
              !kernel.read(0x1350,4)&&kernel.threads.at(second).cpu.r[0]==0x80028005u,"a waiter that expires takes a free mutex back");
        kernel.microseconds=original_time;
        kernel.write(0x1280,0,4);kernel.write(0x1288,0,4);kernel.current=second;
    }
    auto next_condition=kernel.next_id;call.r[15]=0x3070;call.r[0]=0x12c0;call.r[2]=1;blocked=false;try{kernel.service(call);}catch(const Fault&){blocked=true;}
    check(blocked&&kernel.next_id==next_condition&&!kernel.kernel_objects->lwconds.contains(0x12c0),"unsupported condition attributes cannot create phantom objects");
    kernel.imports.emplace(0x3060,Import{0x3060,1,7,"_sceKernelDeleteLwMutex"});call.r[15]=0x3060;call.r[0]=0x1280;blocked=false;try{kernel.service(call);}catch(const Fault&){blocked=true;}
    check(blocked&&kernel.lwmutexes.contains(0x1280),"attached condition prevents unsupported mutex destruction");
    kernel.imports.emplace(0x3080,Import{0x3080,1,9,"_sceKernelDeleteLwCond"});kernel.write(0x12c0,condition_uid,4);
    call.r[15]=0x3080;call.r[0]=0x12c0;blocked=false;try{kernel.service(call);}catch(const Fault&){blocked=true;}
    check(blocked&&kernel.kernel_objects->lwconds.contains(0x12a0),"unimplemented condition work aliases cannot report a false unknown UID or destroy the object");
    call.r[15]=0x3080;call.r[0]=0x12a0;kernel.service(call);
    check(!call.r[0]&&kernel.kernel_objects->lwconds.empty()&&kernel.read(0x12a0,4)==0xffffffffu&&kernel.read(0x12a4,4)==0xffffffffu,"condition deletion releases the object and invalidates both original work IDs");
    call.r[15]=0x3080;call.r[0]=0x12a0;kernel.service(call);check(call.r[0]==0xc00281c1u,"repeated condition deletion returns the original unknown-condition error");
    call.r[15]=0x3080;call.r[0]=0;kernel.service(call);check(call.r[0]==0x80020006u,"null condition work retains the original invalid-argument error");
    call.r[15]=0x3080;call.r[0]=0xdead0000;blocked=false;try{kernel.service(call);}catch(const Fault&){blocked=true;}check(blocked,"unknown condition work still validates the caller's memory");
    kernel.imports.emplace(0x3060,Import{0x3060,1,7,"_sceKernelDeleteLwMutex"});call.r[15]=0x3060;call.r[0]=0x1280;kernel.service(call);
    check(!kernel.lwmutexes.contains(0x1280),"lwmutex deletion removes the actual shared kernel object");
    call.r[15]=0x3060;call.r[0]=0x1280;blocked=false;try{kernel.service(call);}catch(const Fault&){blocked=true;}check(blocked,"repeated lwmutex deletion cannot fabricate success");
    Machine listing;listing.map(0x1000,4096,6);listing.imports.emplace(0x3000,Import{0x3000,1,1,"sceKernelGetModuleList"});
    listing.modules.push_back(Module{"first",0,{}});listing.modules.back().uid=7;
    listing.modules.push_back(Module{"second",0,{}});listing.modules.back().uid=8;
    Cpu query;
    auto list=[&](uint32_t type,uint32_t buffer,uint32_t count){query.r[15]=0x3000;query.r[0]=type;query.r[1]=buffer;query.r[2]=count;listing.service(query);return query.r[0];};
    check(list(0,0,0)==2,"null list returns actual count without requiring a count pointer");
    listing.write(0x1000,4,4);listing.write(0x1028,0xabcdef01,4);
    check(list(1,0x1020,0x1000)==0&&listing.read(0x1000,4)==2&&listing.read(0x1020,4)==8&&listing.read(0x1024,4)==7&&listing.read(0x1028,4)==0xabcdef01,"actual UID list in loader insertion order preserves unused capacity");
    listing.write(0x1000,4,4);check(list(0x80,0x1020,0x1000)==0&&listing.read(0x1000,4)==0,"default load flags do not fabricate modules in special load class");
    listing.modules[0].load_flags=0x8000;
    check(list(0,0,0)==1&&list(0x80,0,0)==1&&list(0x81,0,0)==2,"loader flag selects actual class independently of module identity");
    listing.write(0x1000,1,4);check(list(0x81,0x1020,0x1000)==0&&listing.read(0x1000,4)==1&&listing.read(0x1020,4)==8,"list count is copied count on truncation");
    blocked=false;try{list(2,0,0);}catch(const Fault&){blocked=true;}check(blocked,"unknown module filter stops");
    listing.modules[0].load_flags=4;blocked=false;try{list(0x81,0,0);}catch(const Fault&){blocked=true;}check(blocked,"unknown load flag classification stops");listing.modules[0].load_flags=0x8000;
    listing.write(0x1000,0,4);blocked=false;try{list(1,0x1020,0x1000);}catch(const Fault&){blocked=true;}check(blocked,"unsupported zero-capacity non-null list stops");
    listing.write(0x1000,4,4);blocked=false;try{list(0x81,0xdead0000,0x1000);}catch(const Fault&){blocked=true;}check(blocked&&listing.read(0x1000,4)==4,"invalid output leaves count unchanged");
    listing.threads.emplace(1,Thread{});listing.threads.emplace(2,Thread{});listing.imports.emplace(0x3010,Import{0x3010,1,1,"_sceKernelExitProcessForUser"});query.r[15]=0x3010;query.r[0]=7;listing.service(query);
    check(listing.process_exited&&listing.process_exit_status==7&&!listing.running&&listing.threads.at(2).state==Thread::exited,"process exit preserves status and terminates all its threads");
    char arg0[]="contract",arg1[]="1";char* argv[]={arg0,arg1};
    check(run_app(2,argv,[](Machine& machine){machine.imports.emplace(0x9990,Import{0x9990,1,1,"sceKernelExitProcess"});},
        [](Machine& machine,Cpu& cpu,unsigned){cpu.r[0]=7;machine.service(cpu);},0x9990)==7,"guest process failure reaches native process result");
    char unlimited[]="0";char* open_ended[]={arg0,unlimited};
    check(run_app(2,open_ended,[](Machine& machine){machine.imports.emplace(0x9990,Import{0x9990,1,1,"sceKernelExitProcess"});},
        [](Machine& machine,Cpu& cpu,unsigned){cpu.r[0]=7;machine.service(cpu);},0x9990)==7,"a session of 0 seconds lasts until the software ends");
    char no_replay[]="",other_budget[]="other";char* configured[]={arg0,arg1,no_replay,other_budget};
    check(run_app(4,configured,[](Machine& machine){check(machine.process_budget==ProcessBudget::other,"budget class is configured before module load");machine.imports.emplace(0x9990,Import{0x9990,1,1,"sceKernelExitProcess"});},
        [](Machine& machine,Cpu& cpu,unsigned){cpu.r[0]=0;machine.service(cpu);},0x9990)==0,"explicit budget class supports a session without a replay file");
    char direct[]="direct-entry",resume[]="resume";char* startup_args[20]={arg0,arg1,no_replay,other_budget,direct};
    // The launcher passes all optional console paths, including the final pd0 slot.
    std::fill_n(startup_args+5,15,&no_replay[0]);
    check(run_app(20,startup_args,[](Machine& machine){
        check(machine.threads.empty()&&machine.kernel_objects->startup_context==StartupContext::direct_entry&&machine.kernel_objects->wakeup_factor==0,"fresh direct-entry state is available before any module loads");
        initialize_process_auth(machine,0x2800000000008005ull);std::array<uint8_t,32> capability{};capability[0]=0x40;initialize_process_capability(machine,capability);
        machine.imports.emplace(0x9980,Import{0x9980,1,1,"vshPowerGetWakeupFactor"});machine.imports.emplace(0x9990,Import{0x9990,1,2,"sceKernelExitProcess"});
    },[](Machine& machine,Cpu& cpu,unsigned){
        cpu.r[15]=0x9980;cpu.r[0]=0xdeadbeefu;machine.service(cpu);check(cpu.r[0]==0,"authorized wakeup query reads the direct-entry console word");
        cpu.r[15]=0x9990;machine.service(cpu);
    },0x9980)==0,"direct-entry descriptor survives process and thread creation");
    startup_args[4]=resume;
    check(run_app(5,startup_args,[](Machine&){check(false,"invalid startup context reached the loader");},nullptr,0)==3,"unimplemented resume context stops before loading a module");
    Machine blank;blank.framebuffer=0x5000;blank.pitch=1024;blank.width=960;blank.height=544;blank.imports.emplace(0x8000,Import{0x8000,1,1,"sceDisplaySetFrameBuf"});
    Cpu disable;disable.r[15]=0x8000;blank.service(disable);
    check(!blank.framebuffer&&!blank.pitch&&!blank.width&&!blank.height&&disable.r[0]==0,"null framebuffer disables scanout without reading null guest memory");
    disable.r[15]=0x8000;disable.r[0]=0;disable.r[1]=1;blocked=false;try{blank.service(disable);}catch(const Fault&){blocked=true;}check(blocked,"deferred disable requires actual event scheduling");
    Machine sema;sema.map(0x1000,4096,6);Cpu token;
    sema.imports.emplace(0x3100,Import{0x3100,1,1,"sceKernelIsGameBudget"});token.r[15]=0x3100;
    blocked=false;try{sema.service(token);}catch(const Fault&){blocked=true;}check(blocked,"unspecified process budget cannot fabricate a descriptor class");
    sema.process_budget=ProcessBudget::full_game;token.r[15]=0x3100;sema.service(token);check(token.r[0]==1,"full-game descriptor comparison");
    sema.process_budget=ProcessBudget::other;token.r[15]=0x3100;sema.service(token);check(token.r[0]==0,"other process budget remains distinct from full-game");
    for(unsigned i=0;i<5;i++)sema.write(0x1000+i,"test"[i],1);
    std::vector<std::string> calls={"sceKernelCreateSema","sceKernelOpenSema","sceKernelPollSema","sceKernelSignalSema","sceKernelWaitSema","sceKernelDeleteSema"};
    for(unsigned i=0;i<calls.size();i++)sema.imports.emplace(0x3000+i*16,Import{0x3000+i*16,1,i,calls[i]});
    auto invoke=[&](unsigned index,uint32_t id,uint32_t count=0,uint32_t timeout=0){token.r[15]=0x3000+index*16;token.r[0]=id;token.r[1]=count;token.r[2]=timeout;sema.service(token);return token.r[0];};
    check(invoke(1,0x1000)==0x8002450a&&sema.semaphores.empty(),"missing named semaphore returns actual lookup failure without creating an object");
    token.r[13]=0x1800;token.r[3]=2;auto uid=invoke(0,0x1000,0,1);
    check(sema.semaphores.at(int(uid)).count==1&&invoke(1,0x1000)==0x8002450a,"private semaphore creation does not publish a named service");
    check(invoke(2,uid,1)==0&&invoke(2,uid,1)==0x80028102,"poll consumes real semaphore tokens");
    check(invoke(3,uid,2)==0&&invoke(3,uid,1)==0x80028103&&sema.semaphores.at(int(uid)).count==2,"signal overflow preserves token count");
    check(invoke(4,uid,2)==0,"uncontended wait consumes requested tokens");
    blocked=false;try{invoke(4,uid,1);}catch(const Fault&){blocked=true;}check(blocked,"blocking semaphore wait cannot fabricate acquisition");
    check(invoke(5,uid)==0&&invoke(2,uid,1)==0xc0028101,"deleted semaphore reports the user-handle translation error");
    sema.imports.emplace(0x3080,Import{0x3080,1,1,"_sceKernelCreateSema"});sema.write(0x1100,3,4);
    {
        auto create=[&](uint32_t name,uint32_t attributes,uint32_t initial){
            token.r[3]=0x1100;return invoke(8,name,attributes,initial);};
        std::memset(sema.ptr(0x1fe0,32,true),'x',32);
        const auto next=sema.next_id;
        sema.write(0x1104,0x1150,4);sema.write(0x1150,5,4);
        check(create(0,0,0)==0x80020006u&&create(0x1fe0,0x80,0)==0xc0024002u,
              "null and unterminated published names fail before option validation");
        check(create(0x1000,1,4)==0x8002000eu&&create(0x1000,0,4)==0x8002000fu&&
            create(0x1000,0,1)==0x8002000bu&&sema.next_id==next,"semaphore errors respect attribute, count and option order");
        sema.write(0x1150,4,4);
        const auto private_id=create(0x1fe0,0x2000,2);
        check(sema.semaphores.at(int(private_id)).count==2&&invoke(5,private_id)==0,
              "a private semaphore reads at most 32 bytes at a mapping boundary");
        sema.write(0x1104,0,4);
    }
    token.r[15]=0x3080;token.r[0]=0x1000;token.r[1]=0x2080;token.r[2]=0;token.r[3]=0x1100;sema.service(token);auto shared_uid=token.r[0];
    check(sema.semaphores.at(int(shared_uid)).attributes==0x2080&&sema.semaphores.at(int(shared_uid)).count==0&&sema.semaphores.at(int(shared_uid)).maximum==3,"raw semaphore creation preserves actual count and priority/openable attributes");
    {
        // ThreadMgr 3.74 sceKernelOpenSema 0x8102d468 / sceKernelCloseSema 0x8102c2bc: a published semaphore opens as
        // a new handle of the same object, and closing that handle drops the open count.
        const auto opened=invoke(1,0x1000);
        check(int(opened)>0&&opened!=shared_uid&&sema.kernel_objects->semaphore_handles.at(int(opened))==int(shared_uid)&&sema.semaphores.at(int(shared_uid)).opens==1,
              "a published semaphore opens as a new handle");
        check(invoke(3,opened,1)==0&&sema.semaphores.at(int(shared_uid)).count==1&&invoke(2,opened,1)==0&&!sema.semaphores.at(int(shared_uid)).count,"the opened handle signals and polls the same object");
        sema.imports.emplace(0x30a0,Import{0x30a0,0x859a24b1,0xa2d81f9e,"sceKernelCloseSema"});
        token.r[15]=0x30a0;token.r[0]=opened;sema.service(token);
        check(!token.r[0]&&!sema.kernel_objects->semaphore_handles.contains(int(opened))&&!sema.semaphores.at(int(shared_uid)).opens,"closing the opened handle releases it");
        check(invoke(1,0x1100)==0x8002450au,"an absent name is not found");
    }
    {
        // ThreadMgr 3.74 0x81011bc0 / 0x810125a8 / 0x8100c110 semaphore waits, grants and callback delivery.
        auto first=sema.create_thread(0x2001,4096,100),second=sema.create_thread(0x2001,4096,100);
        sema.imports.emplace(0x3200,Import{0x3200,1,0x10,"_sceKernelWaitSemaCB"});
        auto& objects=*sema.kernel_objects;auto& waiters=objects.sema_waiters;
        auto wait=[&](int thread,uint32_t id,uint32_t need){sema.current=thread;token.r[15]=0x3200;token.r[14]=0x4000;token.r[0]=id;token.r[1]=need;token.r[2]=0;sema.service(token);return token.r[0];};
        check(wait(first,shared_uid,0)==0x8002000fu&&wait(first,shared_uid,4)==0x8002000fu&&wait(first,0x7777,1)==0xc0028101u,"wait checks need, UID and maximum");
        wait(first,shared_uid,2);
        check(sema.threads.at(first).state==Thread::waiting&&token.r[15]==0x3200&&waiters.at(first).need==2,"an empty semaphore blocks with the PC on the import stub");
        Cpu other=sema.threads.at(second).cpu;
        auto signal=[&](uint32_t count){sema.current=second;other.r[15]=0x3030;other.r[0]=shared_uid;other.r[1]=count;sema.service(other);return other.r[0];};
        check(signal(1)==0&&sema.threads.at(first).state==Thread::waiting&&sema.semaphores.at(int(shared_uid)).count==1,"a signal that does not fit the first waiter keeps it queued");
        check(signal(1)==0&&sema.threads.at(first).state==Thread::ready&&waiters.at(first).granted&&!sema.semaphores.at(int(shared_uid)).count,"a fitting signal hands the tokens over");
        check(wait(first,shared_uid,2)==0&&token.r[15]==0x4000&&waiters.empty(),"the woken waiter re-enters and returns success");
        {
            // ThreadMgr 3.74 timed waits: deadline = system time + *timeout (0x8101ade0); a grant writes the time
            // left (0x8101b032); expiry (0x81010790) writes 0, returns 0x80028005 and rescans the queue (0x81011944).
            auto timed=[&](int thread,uint32_t need,uint32_t timeout){sema.write(0x1180,timeout,4);sema.current=thread;token.r[15]=0x3200;token.r[14]=0x4000;
                token.r[0]=shared_uid;token.r[1]=need;token.r[2]=0x1180;sema.service(token);return token.r[0];};
            sema.microseconds=1000;timed(first,1,500);
            check(waiters.at(first).deadline==1500&&sema.threads.at(first).wake==1500,"a timed wait arms an absolute deadline");
            sema.microseconds=1200;signal(1);
            check(timed(first,1,500)==0&&sema.read(0x1180,4)==300&&waiters.empty(),"a grant writes back the time left");
            const auto third=sema.create_thread(0x2001,4096,100);
            sema.microseconds=2000;timed(first,2,500);wait(third,shared_uid,1);signal(1);
            check(!waiters.at(third).granted&&sema.semaphores.at(int(shared_uid)).count==1,"the queue head blocks the waiter behind it");
            sema.microseconds=2499;expire_semaphore_waits(sema);check(!waiters.at(first).expired,"no early expiry");
            sema.microseconds=2500;expire_semaphore_waits(sema);
            check(waiters.at(first).expired&&waiters.at(third).granted&&!sema.semaphores.at(int(shared_uid)).count,"expiry leaves the queue and the rescan grants the next waiter");
            check(timed(first,2,500)==0x80028005u&&!sema.read(0x1180,4)&&wait(third,shared_uid,1)==0&&waiters.empty(),"the expired wait returns 0x80028005 with no time left");
            sema.semaphores.at(int(shared_uid)).count=1;
            check(timed(first,1,0)==0&&!sema.read(0x1180,4)&&!sema.semaphores.at(int(shared_uid)).count,"a zero timeout does not block a take that fits");
            auto& sdk=objects.processes.at(objects.thread_process.at(first)).compiled_sdk;
            for(auto version:{std::optional<uint32_t>{},std::optional<uint32_t>{0x020fffff}}){
                sdk=version;
                bool legacy=false;try{timed(first,1,0);}catch(const Fault& e){legacy=std::string(e.what()).find("legacy ThreadMgr timer")!=std::string::npos;}
                check(legacy&&waiters.empty(),"an older or unavailable SDK cannot select modern immediate expiry");
            }
            sdk=0x02100000u;
            check(timed(first,1,0)==0x80028005u&&waiters.empty()&&!sema.read(0x1180,4)&&!sema.semaphores.at(int(shared_uid)).count,
                  "at SDK 2.10 a zero timeout on an empty semaphore expires without queueing");
            sema.threads.at(third).state=Thread::exited;
        }
        objects.callbacks.emplace(900,KernelObjects::Callback{"cb",0x5001,0x77,first,2,9});
        objects.callbacks.at(900).notify_argument=9;
        sema.semaphores.at(int(shared_uid)).count=1;wait(first,shared_uid,1);
        check(token.r[15]==0x5001&&token.r[0]==0xffffffffu&&token.r[1]==2&&token.r[2]==9&&token.r[3]==0x77&&token.r[14]==Machine::guest_return_address&&!objects.callbacks.at(900).notify_count,
            "a CB wait first runs the notified callback with notifyId, count, argument and common");
        token.r[0]=1;token.r[15]=Machine::guest_return_address;sema.dispatch(token,1);
        check(!objects.callbacks.contains(900)&&token.r[15]==0x4000&&token.r[0]==0&&!sema.semaphores.at(int(shared_uid)).count,"a nonzero callback return deletes it and the wait then takes the tokens");
        objects.callbacks.emplace(901,KernelObjects::Callback{"timer",0x5001,0x77,first});
        objects.timers.emplace(902,KernelObjects::Timer{"pulse",0,true,0,100,KernelObjects::TimerEvent{1,1,50,50},{900,901}});
        wait(first,shared_uid,1);
        sema.microseconds=149;expire_timers(sema);
        check(waiters.contains(first)&&!objects.callbacks.at(901).notify_count,"no early timer wake");
        sema.microseconds=550;expire_timers(sema);expire_timers(sema);
        check(!waiters.contains(first)&&sema.threads.at(first).state==Thread::ready,"timer wakes a callback-enabled waiter");
        wait(first,shared_uid,1);
        check(token.r[15]==0x5001&&token.r[0]==902&&token.r[1]==3&&!token.r[2]&&token.r[3]==0x77,"pulse catches up once per deadline and supplies timer UID");
        token.r[0]=0;token.r[15]=Machine::guest_return_address;sema.dispatch(token,1);
        auto& timer=objects.timers.at(902);
        timer.event=KernelObjects::TimerEvent{0,0,10,460};
        sema.microseconds=560;expire_timers(sema);expire_timers(sema);
        check(!timer.event&&timer.running&&objects.callbacks.at(901).notify_count==1,"one-shot disarms without stopping timer");
        // ThreadMgr 3.74 0x8100ca40: one pass over the caller's notified callbacks.
        sema.imports.emplace(0x3210,Import{0x3210,0xe2c40624,0xe53e41f6,"sceKernelCheckCallback"});
        auto check_callback=[&](int thread){sema.current=thread;token.r[15]=0x3210;token.r[14]=0x4000;sema.service(token);};
        check_callback(second);
        check(token.r[15]==0x4000&&token.r[0]==0,"no pending callbacks returns zero");
        objects.callbacks.emplace(903,KernelObjects::Callback{"later",0x5001,0x88,first,1,5});
        check_callback(first);
        check(token.r[15]==0x5001&&token.r[0]==902&&token.r[3]==0x77,"the first notified callback runs first");
        objects.callbacks.at(901).notify_count=1;
        token.r[0]=0;token.r[15]=Machine::guest_return_address;sema.dispatch(token,1);
        check(token.r[15]==0x5001&&token.r[2]==5&&token.r[3]==0x88,"the pass continues with later callbacks");
        token.r[0]=0;token.r[15]=Machine::guest_return_address;sema.dispatch(token,1);
        check(token.r[15]==0x4000&&token.r[0]==2&&objects.callbacks.at(901).notify_count==1,
              "the result counts callbacks run and earlier renotifications wait for the next check");
    }
    Machine ipc;ipc.map(0x1000,4096,6);Cpu endpoint;
    std::vector<std::string> pipe_calls={"_sceKernelCreateMsgPipeWithLR","_sceKernelGetMsgPipeInfo","sceKernelDeleteMsgPipe"};
    for(unsigned i=0;i<pipe_calls.size();i++)ipc.imports.emplace(0x3000+i*16,Import{0x3000+i*16,1,i,pipe_calls[i]});
    for(unsigned i=0;i<5;i++)ipc.write(0x1000+i,"pipe"[i],1);
    ipc.write(0x1100,37,4);ipc.write(0x1108,0x12345679,4);
    endpoint.r[15]=0x3000;endpoint.r[0]=0x1000;endpoint.r[1]=0x40;endpoint.r[2]=0x83;endpoint.r[3]=0x1100;ipc.service(endpoint);
    auto pipe_uid=endpoint.r[0];auto next_uid=ipc.next_id;
    ipc.write(0x1200,60,4);auto pipe_info=[&](){endpoint.r[15]=0x3010;endpoint.r[0]=pipe_uid;endpoint.r[1]=0x1300;endpoint.r[2]=0x1200;ipc.service(endpoint);return endpoint.r[0];};
    check(pipe_info()==0&&ipc.read(0x1304,4)==pipe_uid&&ipc.string(0x1308)=="pipe"&&ipc.read(0x1328,4)==0x83,"raw message pipe ABI creates a registered named object");
    check(ipc.read(0x132c,4)==4096&&ipc.read(0x1330,4)==4096&&!ipc.read(0x1334,4)&&!ipc.read(0x1338,4),"message pipe capacity rounds to pages and begins empty with no waiters");
    ipc.write(0x1100,0xffffffffu,4);endpoint.r[15]=0x3000;endpoint.r[0]=0x1000;endpoint.r[1]=0x40;endpoint.r[2]=0x83;endpoint.r[3]=0x1100;blocked=false;
    try{ipc.service(endpoint);}catch(const Fault&){blocked=true;}check(blocked&&ipc.next_id==next_uid,"overflowing pipe allocation cannot wrap or consume a UID");ipc.write(0x1100,37,4);
    endpoint.r[15]=0x3000;endpoint.r[0]=0x1000;endpoint.r[1]=0x40;endpoint.r[2]=0x83;endpoint.r[3]=0x1100;blocked=false;
    try{ipc.service(endpoint);}catch(const Fault&){blocked=true;}check(blocked&&ipc.next_id==next_uid,"unsupported duplicate publication cannot fabricate another object");
    ipc.write(0x1200,56,4);blocked=false;try{pipe_info();}catch(const Fault&){blocked=true;}check(blocked,"unimplemented partial pipe info stops");
    {
        // ThreadMgr 3.74 0x81015d10: user attributes within 0x98f, as SceNetCtl's SceNetAdhocAuthMbx (0x10c, 0x200 bytes).
        const char mailbox[]="SceNetAdhocAuthMbx";std::memcpy(ipc.ptr(0x1400,sizeof mailbox,true),mailbox,sizeof mailbox);
        ipc.write(0x1100,0x200,4);endpoint.r[15]=0x3000;endpoint.r[0]=0x1400;endpoint.r[1]=0x40;endpoint.r[2]=0x10c;endpoint.r[3]=0x1100;ipc.service(endpoint);
        const auto mailbox_uid=endpoint.r[0];auto& created=ipc.kernel_objects->message_pipes.at(int(mailbox_uid));
        check(created.attributes==0x10c&&created.buffer.size()==4096,"attribute 0x10c creates a page-rounded unpublished pipe");
        ipc.write(0x1200,60,4);endpoint.r[15]=0x3010;endpoint.r[0]=mailbox_uid;endpoint.r[1]=0x1300;endpoint.r[2]=0x1200;blocked=false;
        try{ipc.service(endpoint);}catch(const Fault&){blocked=true;}check(blocked,"info of an unpublished pipe stops on the unaudited 0x4000 bit");
        for(uint32_t attributes:{0x1083u,0x210u}){
            endpoint.r[15]=0x3000;endpoint.r[0]=0x1400;endpoint.r[1]=0x40;endpoint.r[2]=attributes;endpoint.r[3]=0x1100;blocked=false;
            try{ipc.service(endpoint);}catch(const Fault&){blocked=true;}check(blocked,"attributes outside 0x98f stop");
        }
        endpoint.r[15]=0x3020;endpoint.r[0]=mailbox_uid;ipc.service(endpoint);
        check(!endpoint.r[0]&&!ipc.kernel_objects->message_pipes.contains(int(mailbox_uid)),"the unpublished pipe is deleted");
        ipc.write(0x1100,37,4);ipc.write(0x1200,60,4);
    }
    {
        // ThreadMgr 3.74 sceKernelOpenMsgPipe 0x81016340 over the SysMem published-name lookup 0x81002708.
        ipc.imports.emplace(0x3030,Import{0x3030,0x859a24b1,0x0e1cb9f6,"sceKernelOpenMsgPipe"});
        auto open_pipe=[&](const char* name){if(name)std::memcpy(ipc.ptr(0x1e00,std::strlen(name)+1,true),name,std::strlen(name)+1);
            endpoint.r[15]=0x3030;endpoint.r[0]=name?0x1e00:0;ipc.service(endpoint);return endpoint.r[0];};
        const auto handle=open_pipe("pipe");
        check(int(handle)>0&&handle!=pipe_uid&&ipc.kernel_objects->message_pipe_handles.at(int(handle))==int(pipe_uid)&&ipc.kernel_objects->message_pipes.at(int(pipe_uid)).opens==1,
              "a published pipe opens as a new handle of the same object");
        check(open_pipe("absent")==0x8002450au&&open_pipe(nullptr)==0x80020006u&&open_pipe("0123456789abcdef0123456789abcdef")==0xc0024002u,"absent, null and over-long names fail");
        blocked=false;endpoint.r[15]=0x3010;endpoint.r[0]=handle;endpoint.r[1]=0x1300;endpoint.r[2]=0x1200;try{ipc.service(endpoint);}catch(const Fault&){blocked=true;}
        check(blocked,"pipe info through an opened handle stops until audited");
        // sceKernelGetMsgPipeCreatorId 0x8102db04 takes the name and reports the creating process.
        ipc.imports.emplace(0x3040,Import{0x3040,0x859a24b1,0x70e2a6d2,"sceKernelGetMsgPipeCreatorId"});
        auto creator=[&](const char* name){std::memcpy(ipc.ptr(0x1e00,std::strlen(name)+1,true),name,std::strlen(name)+1);endpoint.r[15]=0x3040;endpoint.r[0]=0x1e00;ipc.service(endpoint);return endpoint.r[0];};
        check(creator("pipe")==ipc.kernel_objects->thread_process.at(ipc.current)&&creator("absent")==0x8002450au,"the creator id is the creating process");
        // ThreadMgr 3.74 vector transfers 0x8102ac94 / 0x8102ad2c / 0x8102ae0c over the byte ring.
        const std::vector<std::string> transfers={"_sceKernelSendMsgPipeVector","_sceKernelTrySendMsgPipeVector","_sceKernelTryReceiveMsgPipeVector","sceKernelCloseMsgPipe","_sceKernelReceiveMsgPipeVector"};
        for(unsigned i=0;i<transfers.size();i++)ipc.imports.emplace(0x3050+i*16,Import{0x3050+i*16,0x859a24b1,0x100+i,transfers[i]});
        auto transfer=[&](unsigned call,uint32_t uid,uint32_t address,uint32_t size,uint32_t mode,uint32_t count=1){
            ipc.write(0x1d00,address,4);ipc.write(0x1d04,size,4);ipc.write(0x1d10,mode,4);ipc.write(0x1d14,0x1d20,4);ipc.write(0x1d18,0,4);ipc.write(0x1d20,0xdead,4);
            endpoint.r[15]=0x3050+call*16;endpoint.r[0]=uid;endpoint.r[1]=0x1d00;endpoint.r[2]=count;endpoint.r[3]=0x1d10;ipc.service(endpoint);return endpoint.r[0];};
        for(unsigned i=0;i<20;i++)ipc.write(0x1c00+i,0x40+i,1);
        check(transfer(0,handle,0x1c00,20,1)==0&&ipc.read(0x1d20,4)==20&&ipc.kernel_objects->message_pipes.at(int(pipe_uid)).used==20,"a WAIT_ALL send through the opened handle fills the ring");
        check(transfer(2,pipe_uid,0x1c40,8,0x101)==0&&ipc.read(0x1d20,4)==8&&ipc.read(0x1c40,4)==0x43424140&&ipc.kernel_objects->message_pipes.at(int(pipe_uid)).used==20,"peek copies without consuming");
        check(transfer(2,pipe_uid,0x1c40,8,1)==0&&transfer(2,pipe_uid,0x1c48,12,1)==0&&ipc.read(0x1c48,4)==0x4b4a4948&&ipc.read(0x1c50,4)==0x53525150,
              "one send is read back as a byte stream in separate WAIT_ALL receives");
        check(transfer(2,pipe_uid,0x1c40,4,1)==0x80028223u&&ipc.read(0x1d20,4)==0xdead&&transfer(2,pipe_uid,0x1c40,4,0)==0x80028223u,"an empty ring fails both receive modes");
        check(transfer(1,pipe_uid,0x1c00,4097,1)==0x8002000bu&&transfer(1,pipe_uid,0,4,1)==0x80020006u&&transfer(1,pipe_uid,0x1c00,4,1,0)==0x8002000fu&&transfer(1,pipe_uid,0x1c00,4,0x100)==0x80020010u&&transfer(1,0x7777,0x1c00,4,1)==0xc0028221u,
              "vector, count, mode, size and handle errors");
        ipc.map(0x40000,4096,6);check(transfer(1,pipe_uid,0x40000,4096,1)==0&&transfer(1,pipe_uid,0x1c00,1,1)==0x80028222u&&transfer(1,pipe_uid,0x1c00,1,0)==0x80028222u,"a full ring rejects try-sends");
        check(transfer(2,pipe_uid,0x1c40,4,0)==0&&transfer(1,pipe_uid,0x1c00,8,0)==0&&ipc.read(0x1d20,4)==4,"ASAP moves what fits");
        blocked=false;try{transfer(0,pipe_uid,0x1c00,8,1);}catch(const Fault&){blocked=true;}check(blocked,"a send that must wait stops");
        ipc.kernel_objects->message_pipes.at(int(pipe_uid)).used=0;
        {
            // ThreadMgr 3.74 blocking receive 0x8102ad74 -> core 0x8101456c, served by senders (core 0x81013dfc) straight
            // into the queued receiver's vectors before the ring.
            // The pipe has attribute 0x2 (priority receivers); the sender ranks below the receiver, so it never passes it.
            const int caller=ipc.current,sender=ipc.create_thread(0x2001,4096,0x70),receiver=ipc.create_thread(0x2001,4096,0x60);ipc.current=sender;
            auto receive=[&](uint32_t size,uint32_t mode,uint32_t timeout_address=0){
                ipc.current=receiver;ipc.write(0x1d40,0x1c80,4);ipc.write(0x1d44,size,4);ipc.write(0x1d50,mode,4);ipc.write(0x1d54,0x1d60,4);ipc.write(0x1d58,timeout_address,4);
                Cpu rc;rc.r[15]=0x3090;rc.r[14]=0x4000;rc.r[0]=pipe_uid;rc.r[1]=0x1d40;rc.r[2]=1;rc.r[3]=0x1d50;ipc.service(rc);ipc.current=sender;return rc;};
            auto& queued=ipc.kernel_objects->pipe_receivers;auto& ring=ipc.kernel_objects->message_pipes.at(int(pipe_uid));
            receive(8,1);
            check(ipc.threads.at(receiver).state==Thread::waiting&&!ipc.read(0x1d60,4)&&queued.at(receiver).remaining==8,"a WAIT_ALL receive on an empty ring queues");
            check(transfer(2,pipe_uid,0x1c40,4,0)==0x80028223u,"a try-receive behind a queued receiver fails");
            check(transfer(1,pipe_uid,0x1c00,5,0)==0&&ipc.read(0x1d20,4)==5&&ipc.read(0x1d60,4)==5&&!ring.used&&ipc.threads.at(receiver).state==Thread::waiting,
                  "a send goes straight to the receiver, which stays queued until WAIT_ALL is complete");
            check(transfer(0,pipe_uid,0x1c00,5,1)==0&&ipc.read(0x1d20,4)==5&&ring.used==2&&ipc.read(0x1d60,4)==8&&ipc.threads.at(receiver).state==Thread::ready,
                  "the rest of a send fills the ring once the receiver is complete");
            check(ipc.read(0x1c80,4)==0x43424140&&ipc.read(0x1c84,4)==0x42414044,"the receiver gets the bytes in send order");
            auto resumed=receive(8,1);check(!resumed.r[0]&&resumed.r[15]==0x4000&&!queued.contains(receiver),"the woken receiver returns 0");
            auto asap=receive(8,0);check(!asap.r[0]&&ipc.read(0x1d60,4)==2&&ipc.read(0x1c80,2)==0x4443&&!ring.used,"an ASAP receive takes what the ring holds");
            ipc.write(0x1d70,500,4);ipc.microseconds=1000;receive(4,1,0x1d70);
            ipc.microseconds=1499;expire_pipe_waits(ipc);check(ipc.threads.at(receiver).state==Thread::waiting,"no early pipe expiry");
            ipc.microseconds=1500;expire_pipe_waits(ipc);auto expired=receive(4,1,0x1d70);
            check(expired.r[0]==0x80028005u&&!ipc.read(0x1d70,4)&&!queued.contains(receiver),"an expired receive returns 0x80028005 with no time left");
            // _sceKernelReceiveMsgPipeVectorCB 0x8102adc0: pending callbacks run first with the PC on the stub; a callback
            // notification takes a queued receiver off the queue and it re-enters against the same deadline.
            ipc.imports.emplace(0x30a0,Import{0x30a0,0x859a24b1,0x4dbf648e,"_sceKernelReceiveMsgPipeVectorCB"});
            ipc.threads.at(receiver).state=Thread::ready;
            auto receive_cb=[&](Cpu& rc,uint32_t size,uint32_t timeout_address=0){
                ipc.current=receiver;ipc.write(0x1d40,0x1c80,4);ipc.write(0x1d44,size,4);ipc.write(0x1d50,1,4);ipc.write(0x1d54,0x1d60,4);ipc.write(0x1d58,timeout_address,4);
                rc.r[15]=0x30a0;rc.r[14]=0x4000;rc.r[0]=pipe_uid;rc.r[1]=0x1d40;rc.r[2]=1;rc.r[3]=0x1d50;ipc.service(rc);ipc.current=sender;};
            auto& callback=ipc.kernel_objects->callbacks[0x5000];callback=KernelObjects::Callback{"cb",0x2201,0x77,receiver};callback.notify_count=1;
            Cpu rc;receive_cb(rc,4);
            check(rc.r[15]==0x2201&&rc.r[3]==0x77&&!queued.contains(receiver)&&ipc.guest_frames.contains(receiver),"a pending callback runs before the receive");
            {auto frame=std::move(ipc.guest_frames.at(receiver));ipc.guest_frames.erase(receiver);rc.r=frame.registers;ipc.current=receiver;ipc.service_redirected=false;
             frame.next(ipc,rc,0);ipc.current=sender;}
            check(ipc.service_redirected&&rc.r[15]==0x30a0&&!callback.notify_count,"the callback's return re-enters the receive on the stub");
            ipc.service_redirected=false;
            ipc.write(0x1d70,500,4);ipc.microseconds=2000;receive_cb(rc,4,0x1d70);
            check(queued.at(receiver).callbacks&&queued.at(receiver).deadline==2500&&ipc.threads.at(receiver).state==Thread::waiting,"with nothing pending a CB receive queues");
            ipc.microseconds=2100;notify_callback(ipc,callback,9,0xffffffffu,1);
            check(queued.at(receiver).callback_woken&&ipc.threads.at(receiver).state==Thread::ready&&ipc.read(0x1d70,4)==400,"a notification wakes the receiver with the time left");
            check(transfer(2,pipe_uid,0x1c40,4,0)==0x80028223u&&!ring.used,"a callback-woken receiver is no longer queued");
            receive_cb(rc,4,0x1d70);check(rc.r[15]==0x2201&&!queued.contains(receiver),"the woken receiver runs its callback");
            {auto frame=std::move(ipc.guest_frames.at(receiver));ipc.guest_frames.erase(receiver);rc.r=frame.registers;ipc.current=receiver;frame.next(ipc,rc,0);ipc.current=sender;}
            ipc.service_redirected=false;ipc.current=receiver;rc.r[15]=0x30a0;ipc.write(0x1d70,400,4);ipc.service(rc);ipc.current=sender;
            check(queued.at(receiver).deadline==2500,"the re-entered receive keeps the same absolute deadline");
            check(transfer(1,pipe_uid,0x1c00,4,1)==0&&ipc.threads.at(receiver).state==Thread::ready,"a send completes the CB receiver");
            receive_cb(rc,4,0x1d70);check(!rc.r[0]&&rc.r[15]==0x4000&&!queued.contains(receiver),"it returns 0 with no callbacks pending");
            ipc.kernel_objects->callbacks.erase(0x5000);
            ipc.threads.at(receiver).state=Thread::exited;ipc.threads.at(sender).state=Thread::exited;ipc.current=caller;
        }
        endpoint.r[15]=0x3080;endpoint.r[0]=handle;ipc.service(endpoint);
        check(!endpoint.r[0]&&!ipc.kernel_objects->message_pipe_handles.contains(int(handle))&&!ipc.kernel_objects->message_pipes.at(int(pipe_uid)).opens,"closing the opened pipe handle releases it");std::memset(ipc.ptr(0x1e00,0x40,true),0,0x40);
    }
    endpoint.r[15]=0x3020;endpoint.r[0]=pipe_uid;ipc.service(endpoint);ipc.write(0x1200,60,4);
    check(pipe_info()==0xc0028221,"deleted message pipe returns the observed user-handle translation error");
    std::vector<std::string> flag_calls={"_sceKernelCreateEventFlag","sceKernelSetEventFlag","sceKernelClearEventFlag","sceKernelGetEventFlagInfo","sceKernelDeleteEventFlag"};
    for(unsigned i=0;i<flag_calls.size();i++)ipc.imports.emplace(0x3100+i*16,Import{0x3100+i*16,1,i,flag_calls[i]});
    endpoint.r[15]=0x3100;endpoint.r[0]=0x1000;endpoint.r[1]=0x1080;endpoint.r[2]=0xf0;endpoint.r[3]=0;ipc.service(endpoint);auto flag_uid=endpoint.r[0];
    auto flag_call=[&](unsigned index,uint32_t argument){endpoint.r[15]=0x3100+index*16;endpoint.r[0]=flag_uid;endpoint.r[1]=argument;ipc.service(endpoint);return endpoint.r[0];};
    check(flag_call(1,5)==0&&flag_call(2,0xfb)==0,"event flag set and AND-mask clear update the actual pattern");
    ipc.write(0x1400,56,4);check(flag_call(3,0x1400)==0&&ipc.read(0x1404,4)==flag_uid&&ipc.read(0x1428,4)==0x1080&&ipc.read(0x142c,4)==0xf0&&ipc.read(0x1430,4)==0xf1&&!ipc.read(0x1434,4),"event info preserves initial bits and reports current bits with no invented waiters");
    check(flag_call(2,0)==0&&flag_call(3,0x1400)==0&&!ipc.read(0x1430,4),"zero clear mask clears every event bit");
    {
        // SceShell creates an unpublished flag with an empty name (0x811c74e6); rejected arguments follow the core's order.
        auto create=[&](uint32_t name,uint32_t attributes,uint32_t options){endpoint.r[15]=0x3100;endpoint.r[0]=name;endpoint.r[1]=attributes;endpoint.r[2]=0;endpoint.r[3]=options;ipc.service(endpoint);return endpoint.r[0];};
        ipc.write(0x1500,0,4);ipc.write(0x1504,8,4);
        const auto unnamed=create(0x1500,0x1000,0);
        check(ipc.kernel_objects->event_flags.at(int(unnamed)).name.empty(),"an unpublished event flag may have an empty name");
        ipc.kernel_objects->event_flags.erase(int(unnamed));
        check(create(0,0x4000,0)==0x80020006u&&create(0x1500,0x4000,0x1504)==0x8002000eu&&create(0x1500,0x1000,0x1504)==0x8002000bu,"event flag creation checks the name, attributes and option size");
    }
    {
        // ThreadMgr 3.74 sceKernelOpenEventFlag 0x8102d1a8 / sceKernelCloseEventFlag 0x8102c228 follow the semaphore shape.
        ipc.imports.emplace(0x3e80,Import{0x3e80,0x859a24b1,0xbc19f8a1,"sceKernelOpenEventFlag"});ipc.imports.emplace(0x3e90,Import{0x3e90,0x859a24b1,0x9a68f547,"sceKernelCloseEventFlag"});
        ipc.imports.emplace(0x3ea0,Import{0x3ea0,0x859a24b1,0xcbe235c7,"sceKernelOpenSema"});
        const auto saved_pattern=ipc.kernel_objects->event_flags.at(int(flag_uid)).pattern;
        ipc.imports.emplace(0x3ef0,Import{0x3ef0,0x859a24b1,0x52e17182,"sceKernelOpenMutex"});
        endpoint.r[15]=0x3ef0;endpoint.r[0]=0x1000;ipc.service(endpoint);check(endpoint.r[0]==0x80028002u,"a published event flag name opened as a mutex is a class mismatch");
        std::memcpy(ipc.ptr(0x1e00,8,true),"nomutex",8);endpoint.r[15]=0x3ef0;endpoint.r[0]=0x1e00;ipc.service(endpoint);check(endpoint.r[0]==0x8002450au,"an absent mutex name is not found");
        // ThreadMgr 3.74 _sceKernelCreateMutex 0x8102a8c4 / core 0x8100e018 and sceKernelCloseMutex 0x8102c350.
        ipc.imports.emplace(0x3f00,Import{0x3f00,0x859a24b1,0x92667ae5,"_sceKernelCreateMutex"});
        ipc.imports.emplace(0x3f10,Import{0x3f10,0x859a24b1,0x2ac1d9a2,"sceKernelCloseMutex"});
        ipc.imports.emplace(0x3f20,Import{0x3f20,0x859a24b1,0x1d8d7945,"sceKernelLockMutex"});
        ipc.imports.emplace(0x3f30,Import{0x3f30,0x859a24b1,0x1a372ec8,"sceKernelUnlockMutex"});
        auto create_mutex=[&](uint32_t name,uint32_t attributes,uint32_t count,uint32_t size){ipc.write(0x1e40,size,4);ipc.write(0x1e44,0,4);
            endpoint.r[15]=0x3f00;endpoint.r[0]=name;endpoint.r[1]=attributes;endpoint.r[2]=count;endpoint.r[3]=size==0xffffffffu?0:0x1e40;ipc.service(endpoint);return endpoint.r[0];};
        std::memcpy(ipc.ptr(0x1e00,22,true),"SceDbsl_AVContent.db",21);
        check(create_mutex(0,0x2080,0,8)==0x80020006u&&create_mutex(0x1e00,0x2088,0,8)==0x8002000eu&&create_mutex(0x1e00,0x2080,0,9)==0x8002000bu&&
              create_mutex(0x1e00,0x2084,0,0xffffffffu)==0x80020005u&&create_mutex(0x1e00,0x2080,2,8)==0x8002000fu&&create_mutex(0x1e00,0x2082,0xffffffffu,8)==0x8002000fu,
              "mutex name, attributes, option size, ceiling and count checks");
        const auto created=create_mutex(0x1e00,0x2080,0,8);
        check(int(created)>0&&ipc.mutexes.at(int(created)).name=="SceDbsl_AVContent.db"&&!ipc.mutexes.at(int(created)).owner,"an 8-byte option block creates an unowned published mutex");
        endpoint.r[15]=0x3ef0;endpoint.r[0]=0x1e00;ipc.service(endpoint);const auto opened_mutex=endpoint.r[0];
        check(int(opened_mutex)>0&&opened_mutex!=created&&ipc.mutexes.at(int(created)).opens==1,"the published mutex opens by name");
        endpoint.r[15]=0x3f20;endpoint.r[0]=opened_mutex;endpoint.r[1]=1;ipc.service(endpoint);
        check(!endpoint.r[0]&&ipc.mutexes.at(int(created)).owner==ipc.current,"locking through the opened handle owns the same mutex");
        endpoint.r[15]=0x3f30;endpoint.r[0]=created;endpoint.r[1]=1;ipc.service(endpoint);
        endpoint.r[15]=0x3f10;endpoint.r[0]=opened_mutex;ipc.service(endpoint);
        check(!endpoint.r[0]&&!ipc.mutexes.at(int(created)).owner&&!ipc.mutexes.at(int(created)).opens&&ipc.kernel_objects->mutex_handles.empty(),"unlock through the creator handle and close the opened one");
        ipc.mutexes.erase(int(created));
        endpoint.r[15]=0x3e80;endpoint.r[0]=0x1000;ipc.service(endpoint);const auto opened=endpoint.r[0];
        check(int(opened)>0&&opened!=flag_uid&&ipc.kernel_objects->event_flag_handles.at(int(opened))==int(flag_uid)&&ipc.kernel_objects->event_flags.at(int(flag_uid)).opens==1,"a published event flag opens as a new handle");
        endpoint.r[15]=0x3110;endpoint.r[0]=opened;endpoint.r[1]=2;ipc.service(endpoint);
        check(!endpoint.r[0]&&(ipc.kernel_objects->event_flags.at(int(flag_uid)).pattern&2),"the opened handle sets the same event flag");
        endpoint.r[15]=0x3ea0;endpoint.r[0]=0x1000;ipc.service(endpoint);check(endpoint.r[0]==0x80028002u,"opening an event flag name as a semaphore is a class mismatch");
        endpoint.r[15]=0x3e90;endpoint.r[0]=opened;ipc.service(endpoint);
        check(!endpoint.r[0]&&ipc.kernel_objects->event_flag_handles.empty()&&!ipc.kernel_objects->event_flags.at(int(flag_uid)).opens,"closing the opened event flag releases it");
        ipc.kernel_objects->event_flags.at(int(flag_uid)).pattern=saved_pattern;
    }
    ipc.imports.emplace(0x3170,Import{0x3170,0x859a24b1,0xdab1b1c8,"_sceKernelPollEventFlag"});
    auto poll_flag=[&](uint32_t uid,uint32_t bits,uint32_t mode){ipc.write(0x1640,42,4);endpoint.r[15]=0x3170;endpoint.r[0]=uid;
        endpoint.r[1]=bits;endpoint.r[2]=mode;endpoint.r[3]=0x1640;ipc.service(endpoint);return endpoint.r[0];};
    check(poll_flag(flag_uid,0,6)==0x80020005&&!ipc.read(0x1640,4)&&poll_flag(flag_uid,1,6)==0x80020010&&
          poll_flag(flag_uid+1,1,0)==0xc00280e1,"event poll validates the UID, then bits before mode, copying out zero");
    check(!flag_call(1,5)&&poll_flag(flag_uid,3,4)==0x800280e3&&ipc.read(0x1640,4)==5&&!flag_call(3,0x1400)&&ipc.read(0x1430,4)==5,
          "failed event poll reports the pattern without consuming it");
    check(!poll_flag(flag_uid,3,5)&&ipc.read(0x1640,4)==5&&!flag_call(3,0x1400)&&ipc.read(0x1430,4)==4&&
          !poll_flag(flag_uid,4,2)&&ipc.read(0x1640,4)==4&&!flag_call(3,0x1400)&&!ipc.read(0x1430,4),"event poll applies CLEAR_PAT and CLEAR after a match");
    {
        ipc.imports.emplace(0x3160,Import{0x3160,0x859a24b1,0xfce2f728,"_sceKernelWaitEventFlag"});
        auto id=ipc.create_thread(0x1001,4096,74);
        auto& worker=ipc.threads.at(id);
        ipc.write(0x1600,0x1620,4);ipc.write(0x1620,42,4);
        auto await_flag=[&](uint32_t bits,uint32_t mode){
            ipc.current=id;auto& c=worker.cpu;c.r[15]=0x3160;c.r[0]=flag_uid;c.r[1]=bits;c.r[2]=mode;
            c.r[3]=0x1600;c.r[14]=0x1001;ipc.service(c);ipc.current=1;return c.r[0];
        };
        check(await_flag(0,6)==0x80020010&&await_flag(0,1)==0x80020005&&!ipc.read(0x1620,4),"event wait validates mode before bits");
        check(!await_flag(3,4)&&worker.state==Thread::waiting&&!flag_call(3,0x1400)&&ipc.read(0x1434,4)==1,"event WAITAND queues thread");
        check(!flag_call(1,5)&&worker.state==Thread::waiting&&!flag_call(1,2)&&worker.state==Thread::ready&&
              worker.cpu.r[15]==0x1001&&ipc.read(0x1620,4)==7,"event wake reports full pattern before consuming bits");
        check(!await_flag(12,3)&&ipc.read(0x1620,4)==4&&!flag_call(3,0x1400)&&!ipc.read(0x1430,4)&&
              !ipc.read(0x1434,4),"immediate WAITOR clears all");
        {
            // ThreadMgr 3.74 timed event flag waits (0x8102a39c / core 0x8100f0e4).
            ipc.write(0x1604,0x1630,4);ipc.write(0x1630,500,4);ipc.microseconds=1000;
            check(!await_flag(8,1)&&worker.state==Thread::waiting&&worker.wake==1500,"a timed event wait arms an absolute deadline");
            ipc.microseconds=1200;
            check(!flag_call(1,8)&&worker.state==Thread::ready&&ipc.read(0x1630,4)==300&&ipc.read(0x1620,4)==8,"a wake writes the time left and the pattern");
            check(!flag_call(2,0),"clear the pattern");ipc.write(0x1630,500,4);ipc.microseconds=2000;
            check(!await_flag(16,1)&&!flag_call(1,1)&&worker.state==Thread::waiting,"a non-matching set keeps the timed waiter");
            ipc.microseconds=2499;expire_event_flag_waits(ipc);check(worker.state==Thread::waiting,"no early event expiry");
            ipc.microseconds=2500;expire_event_flag_waits(ipc);
            check(worker.state==Thread::ready&&worker.cpu.r[0]==0x80028005u&&!ipc.read(0x1630,4)&&ipc.read(0x1620,4)==1&&!flag_call(3,0x1400)&&!ipc.read(0x1434,4),
                  "expiry returns 0x80028005 with no time left and the pattern at expiry");
            auto& sdk=ipc.kernel_objects->processes.at(ipc.kernel_objects->thread_process.at(id)).compiled_sdk;const auto saved_sdk=sdk;
            auto& flag=ipc.kernel_objects->event_flags.at(int(flag_uid));const auto attributes=flag.attributes;
            sdk=0x020fffffu;bool legacy=false;try{await_flag(16,1);}catch(const Fault&){legacy=true;}
            check(legacy&&flag.waiting.empty(),"an older SDK needs the legacy timer for a zero event timeout");
            sdk=0x02100000u;flag.attributes&=~0x1000u;ipc.write(0x1620,0,4);
            check(!ipc.read(0x1630,4)&&await_flag(16,1)==0x80028005u&&worker.state==Thread::ready&&ipc.read(0x1620,4)==1&&flag.waiting.empty()&&flag.holder==id,
                  "a zero timeout expires at once with the pattern and keeps the single-waiter flag");
            check(await_flag(16,1)==0x80028005u&&!await_flag(1,1)&&poll_flag(flag_uid,1,0)==0x800280e2u,"the owner may wait again and another thread may not");
            worker.state=Thread::exited;check(!poll_flag(flag_uid,1,0)&&!flag.holder,"the end of the thread releases the flag");
            worker.state=Thread::ready;flag.attributes=attributes;sdk=saved_sdk;
            ipc.write(0x1604,0,4);check(!flag_call(2,0),"clear the pattern");
        }
        {
            // The CB wait 0x8102a448 blocks on its import stub and runs notified callbacks before each pattern test.
            ipc.imports.emplace(0x3164,Import{0x3164,0x859a24b1,0x401e0c68,"_sceKernelWaitEventFlagCB"});
            auto& objects=*ipc.kernel_objects;auto& c=worker.cpu;
            auto resume=[&]{ipc.current=id;ipc.service(c);ipc.current=1;return c.r[0];};
            auto wait_cb=[&](uint32_t bits){c.r[15]=0x3164;c.r[0]=flag_uid;c.r[1]=bits;c.r[2]=5;c.r[3]=0x1600;c.r[14]=0x1001;return resume();};
            wait_cb(2);
            check(worker.state==Thread::waiting&&c.r[15]==0x3164,"a CB event wait blocks on its import stub");
            check(!flag_call(1,2)&&worker.state==Thread::ready&&!resume()&&c.r[15]==0x1001&&ipc.read(0x1620,4)==2&&objects.event_ended.empty(),
                  "a set completes the CB event wait");
            objects.callbacks.emplace(950,KernelObjects::Callback{"flag",0x8001,0x77,id});
            ipc.write(0x1604,0x1630,4);ipc.write(0x1630,500,4);ipc.microseconds=3000;wait_cb(2);
            ipc.microseconds=3100;notify_callback(ipc,objects.callbacks.at(950),9,0xffffffffu,1);
            check(worker.state==Thread::ready&&ipc.read(0x1630,4)==400&&!flag_call(3,0x1400)&&!ipc.read(0x1434,4),"a notification takes the waiter off the flag");
            resume();check(c.r[15]==0x8001&&c.r[2]==9&&c.r[3]==0x77,"the notified callback runs in the wait");
            ipc.current=id;c.r[0]=0;c.r[15]=Machine::guest_return_address;ipc.dispatch(c,1);ipc.current=1;
            check(worker.state==Thread::waiting&&worker.wake==3500&&!flag_call(3,0x1400)&&ipc.read(0x1434,4)==1,"the wait goes on to the same deadline");
            ipc.microseconds=3500;expire_event_flag_waits(ipc);
            check(worker.state==Thread::ready&&resume()==0x80028005u&&c.r[15]==0x1001,"the CB event wait expires");
            objects.callbacks.erase(950);ipc.write(0x1604,0,4);
        }
        {
            ipc.imports.emplace(0x3168,Import{0x3168,0x859a24b1,0xf76f3056,"_sceKernelCancelEventFlag"});
            auto cancel=[&](uint32_t uid,uint32_t pattern,uint32_t count){endpoint.r[15]=0x3168;endpoint.r[0]=uid;endpoint.r[1]=pattern;endpoint.r[2]=count;ipc.service(endpoint);return endpoint.r[0];};
            ipc.write(0x1630,9,4);check(cancel(flag_uid+1,0,0x1630)==0xc00280e1u&&!ipc.read(0x1630,4),"cancelling an unknown event flag reports no thread");
            check(!flag_call(2,0)&&!await_flag(1,0)&&worker.state==Thread::waiting&&!cancel(flag_uid,6,0x1630)&&ipc.read(0x1630,4)==1&&
                  worker.cpu.r[0]==0x80028007u&&worker.state==Thread::ready&&ipc.read(0x1620,4)==6&&!cancel(flag_uid,0,0)&&!flag_call(3,0x1400)&&
                  !ipc.read(0x1430,4)&&!ipc.read(0x1434,4),"a cancel sets the pattern and ends the waits with it");
        }
        check(!await_flag(1,0)&&!flag_call(4,0)&&worker.cpu.r[0]==0x80028006&&worker.state==Thread::ready,
              "deleting an event releases a blocked thread");
    }
    check(flag_call(1,1)==0xc00280e1,"deleted event flag cannot be signaled");
    ipc.map(0x8000,4096,5);ipc.imports.emplace(0x3180,Import{0x3180,0x859a24b1,0xb19cf7e9,"sceKernelCreateCallback"});
    auto create_callback=[&](uint32_t name,uint32_t attributes,uint32_t function){endpoint.r[15]=0x3180;endpoint.r[0]=name;endpoint.r[1]=attributes;endpoint.r[2]=function;endpoint.r[3]=0x55;ipc.service(endpoint);return endpoint.r[0];};
    next_uid=ipc.next_id;
    check(create_callback(0,1,0x1000)==0x80020006u&&create_callback(0x1000,1,0x8001)==0x8002000eu,"callback rejects a null name before nonzero attributes");
    check(create_callback(0x1000,0,0)==0x80020006u&&create_callback(0x1000,0,0x1001)==0x80020006u&&ipc.next_id==next_uid,"callback function must be executable and failures consume no UID");
    auto callback_uid=create_callback(0x1000,0,0x8001);auto& callback=ipc.kernel_objects->callbacks.at(int(callback_uid));
    check(callback.name=="pipe"&&callback.function==0x8001&&callback.argument==0x55&&callback.thread==ipc.current&&!callback.notify_count,"callback binds the creating thread, function and argument");
    {
        // ProcessMgr 3.74 0x81000d44 process termination callbacks.
        ipc.imports.emplace(0x3ec0,Import{0x3ec0,0x2dd91812,0x5ec77870,"sceKernelRegisterProcessTerminationCallback"});
        ipc.imports.emplace(0x3ed0,Import{0x3ed0,0x2dd91812,0x973a4527,"sceKernelUnregisterProcessTerminationCallback"});
        auto term=[&](uint32_t call,uint32_t pid,uint32_t cb){endpoint.r[15]=call;endpoint.r[0]=pid;endpoint.r[1]=cb;ipc.service(endpoint);return endpoint.r[0];};
        const auto pid=uint32_t(ipc.kernel_objects->thread_process.at(ipc.current));
        check(term(0x3ec0,0,callback_uid)==0x80020005u&&term(0x3ec0,pid,0)==0x80020005u&&term(0x3ec0,0x7777,callback_uid)==0x80029001u,"pid and callback are checked first");
        check(term(0x3ec0,pid,callback_uid)==0&&term(0x3ec0,pid,callback_uid)==0&&ipc.kernel_objects->processes.at(int(pid)).termination_callbacks.size()==2,"registration has no duplicate check");
        check(term(0x3ed0,pid,callback_uid)==0&&term(0x3ed0,pid,callback_uid)==0&&term(0x3ed0,pid,callback_uid)==0x80029005u,"unregistration removes one match at a time");
    }
    ipc.imports.emplace(0x3200,Import{0x3200,1,1,"_sceAppMgrGetStatusByName"});
    auto app_status=[&](uint32_t name=0,uint32_t out=0x1500){endpoint.r[15]=0x3200;endpoint.r[0]=name;endpoint.r[1]=out;endpoint.r[2]=0x1200;ipc.service(endpoint);return endpoint.r[0];};
    std::memset(ipc.ptr(0x1500,128,true),0xaa,128);
    check(app_status()==0x80802012,"direct-entry process has no invented AppMgr launch context");
    check(std::all_of(ipc.ptr(0x1500,128),ipc.ptr(0x1500,128)+128,[](uint8_t v){return v==0;}),"original syscall copies its zero status block on context absence");
    ipc.kernel_objects->applications[1]=KernelObjects::Application{0x1003,0x20,1,"registered"};blocked=false;
    try{app_status();}catch(const Fault&){blocked=true;}check(blocked,"registered status cannot be replaced by fabricated success or absence");
    ipc.kernel_objects->applications[1].reset();ipc.kernel_objects->thread_process[1]=99;blocked=false;
    try{app_status();}catch(const Fault&){blocked=true;}check(blocked,"status lookup requires an actual current process owner");
    ipc.kernel_objects->thread_process[1]=1;
    {
        // AppMgr 3.74 _sceAppMgrGetStatusByAppId 0x81035460 -> 0x810105c0 over the 0x81002ff8 slot lookup.
        auto& k=*ipc.kernel_objects;auto& owner=k.processes.at(1);const auto saved=owner.capability;
        owner.capability=std::array<uint8_t,32>{};
        ipc.imports.emplace(0x3ee0,Import{0x3ee0,0x8af17416,0xbf4213a3,"_sceAppMgrGetStatusByAppId"});
        auto by_id=[&](uint32_t id,uint32_t out){std::memset(ipc.ptr(0x1500,128,true),0xaa,128);endpoint.r[15]=0x3ee0;endpoint.r[0]=id;endpoint.r[1]=out;ipc.service(endpoint);return endpoint.r[0];};
        check(by_id(0x1002,0x1500)==0x8080201fu&&!ipc.read(0x1500,4),"only system programs may query by id; the zero block is still copied");
        (*owner.capability)[0]=0x40;
        check(by_id(0x1002,0)==0x80802016u&&by_id(0x1002,0x1500)==0x80802012u&&by_id(0x1001,0x1500)==0x80802012u,"null buffer and empty slots");
        k.applications[0]=KernelObjects::Application{0x1002,0x12,1,"main"};k.shell_pid=1;
        check(by_id(0x1002,0x1500)==0&&ipc.read(0x1530,4)==0x1002&&ipc.read(0x1534,4)==1&&ipc.string(0x150c)=="main"&&by_id(0x2002,0x1500)==0x80802012u,
              "the shell slot reports its status and other ids do not match it");
        check(!by_id(uint32_t(-2),0x1500)&&ipc.read(0x1530,4)==0x1002&&by_id(uint32_t(-4),0x1500)==0x80802012u&&
              !ipc.read(0x1530,4),"status resolves the caller and clears output when the non-shell slot is absent");
        // _sceAppMgrGetAppParam 0x810351e4 -> 0x81012324.
        ipc.imports.emplace(0x3ee4,Import{0x3ee4,0x8af17416,0x258c3e3c,"_sceAppMgrGetAppParam"});
        auto parameter=[&](uint32_t out){std::memset(ipc.ptr(0x1500,0x400,true),0xaa,0x400);endpoint.r[15]=0x3ee4;endpoint.r[0]=out;endpoint.r[1]=0x1000;ipc.service(endpoint);return endpoint.r[0];};
        k.applications[0]->parameters={"first",""};
        check(parameter(0)==0x80802016u&&!parameter(0x1500)&&ipc.string(0x1500)=="first"&&!ipc.read(0x18fc,4)&&!parameter(0x1500)&&!ipc.read(0x1500,4)&&
              parameter(0x1500)==0x80802015u&&!ipc.read(0x1500,4),"queued launch strings are taken in order, even an empty one");
        // __sceAppMgrGetAppState 0x81032f00 -> 0x81011508.
        ipc.imports.emplace(0x3ee8,Import{0x3ee8,0x8af17416,0x210c0046,"__sceAppMgrGetAppState"});
        auto state=[&](uint32_t out,uint32_t size=128,uint32_t sdk=0x03740011){std::memset(ipc.ptr(0x1500,128,true),0xaa,128);endpoint.r[15]=0x3ee8;endpoint.r[0]=out;endpoint.r[1]=size;endpoint.r[2]=sdk;ipc.service(endpoint);return endpoint.r[0];};
        k.applications[0]->parameters={"","next"};k.applications[0]->pending_events={0,0,1,0,1,0,0};k.impose_input=1;
        check(state(0x1500,64)==0x8080201au&&!ipc.read(0x1500,4)&&state(0x1500,128,0x03740012)==0x8080201au&&state(0)==0x80802016u,"application state argument order");
        check(!state(0x1500)&&ipc.read(0x1500,4)==1&&ipc.read(0x1504,4)==1&&ipc.read(0x1508,4)==1&&!ipc.read(0x150c,4)&&
              k.applications[0]->parameters.size()==1,"application state counts events and launch strings and drops empty strings");
        k.applications[0]->parameters.clear();k.applications[0]->pending_events={};k.impose_input=0;
        check(!state(0x1500)&&!ipc.read(0x1500,4)&&!ipc.read(0x1504,4)&&!ipc.read(0x1508,4),"an idle application has an empty state");
        // _sceAppMgrReceiveSystemEvent 0x81032f60 -> 0x81012d14.
        ipc.imports.emplace(0x3eec,Import{0x3eec,0x8af17416,0x7240375b,"_sceAppMgrReceiveSystemEvent"});
        auto system_event=[&](uint32_t out){std::memset(ipc.ptr(0x1500,0x44,true),0xaa,0x44);endpoint.r[15]=0x3eec;endpoint.r[0]=out;ipc.service(endpoint);return endpoint.r[0];};
        k.applications[0]->pending_events={1,1,1,0,1,2,1};
        check(system_event(0)==0x80802016u&&!system_event(0x1500)&&ipc.read(0x1500,4)==0x10000003&&!ipc.read(0x1504,4)&&!ipc.read(0x153c,4)&&
              ipc.read(0x1540,4)==0xaaaaaaaau&&k.applications[0]->pending_events==std::array<uint8_t,7>{1,1,0,0,1,2,1},
              "a program takes its resume event once and leaves the Shell's own events");
        check(system_event(0x1500)==0x80802013u&&!ipc.read(0x1500,4)&&!state(0x1500)&&!ipc.read(0x1500,4),"no further system event clears the output");
        k.applications[0]->pending_events={0,0,0,1,0,0,0};
        try{system_event(0x1500);check(false,"system event 0x20000001");}catch(const Fault&){}
        k.applications[0]->pending_events={};
        k.applications[0]->pid=7;check(system_event(0x1500)==0x80802012u&&parameter(0x1500)==0x80802012u&&state(0x1500)==0x80802012u,"a process outside AppMgr's entries has no parameter queue");
        k.applications[0].reset();k.shell_pid.reset();owner.capability=saved;
    }
    {
        // D34 _sceIoMkdir on the console's writable ur0 (IoFileMgr 3.74 0x81001da1 -> 0x810090b5).
        namespace fs=std::filesystem;
        const auto base=fs::temp_directory_path()/("psvn-d34-mkdir-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        fs::create_directories(base/"ur0");std::ofstream(base/"ur0.entries")<<"psvn-exfat-entries 3\nvolume exfat virtual 0 64 512 1 40 2 3\nroot 1 3\nnext 1\n";
        auto& k=*ipc.kernel_objects;k.ur0=WritableMount::open(base/"ur0",fold_ascii);
        k.ur0->make_directory({"shell"},6,1);ipc.map(0x30000,4096,6);
        ipc.imports.emplace(0x3a10,Import{0x3a10,0xf2ff276e,0x8f1acc32,"_sceIoMkdir"});
        auto mkdir=[&](const char* path,uint32_t mode){
            std::memset(ipc.ptr(0x30000,0x400,true),'x',0x400);if(path)std::memcpy(ipc.ptr(0x30000,std::strlen(path)+1,true),path,std::strlen(path)+1);
            endpoint.r[15]=0x3a10;endpoint.r[0]=0x30000;endpoint.r[1]=mode;ipc.service(endpoint);return endpoint.r[0];
        };
        check(mkdir(nullptr,6)==0x8002710bu,"an unterminated path fails its 0x400-byte copy");
        check(mkdir("ur0:new",0)==0x80010016u&&mkdir("ur0:new",0x206)==0x80010016u&&mkdir("app",6)==0x80010016u,"mode mask and device-less paths are EINVAL");
        check(mkdir("ur0:",6)==0&&mkdir("ur0:a/..",6)==0&&k.ur0->entries.size()==1,"a path without components succeeds without creating anything");
        check(mkdir("ur0:missing/child",6)==0x80010002u,"a missing parent is ENOENT");
        k.media_empty=std::set<std::string>{"mcd","gcd"};
        check(mkdir("ux0:data",6)==0x80010013u&&mkdir("gro0:",6)==0x80010013u&&mkdir("grw0:temp",6)==0x80010013u,"an empty card slot leaves ux0, gro0 and grw0 unmounted");
        k.media_empty.reset();
        auto& capability=k.processes.at(1).capability;const auto saved=capability;
        capability.emplace();(*capability)[0]=0x40;
        check(mkdir("ur0:SHELL",6)==0x80010011u&&mkdir("ur0:../shell",6)==0x80010011u,"an existing name in any case is EEXIST, also through '..'");
        bool stopped=false;try{mkdir("sa0:data",6);}catch(const Fault&){stopped=true;}
        check(stopped&&!fs::exists(base/"data"),"read-only and unaudited devices are never written");
        for(const char* name:{"ur0:a\\b","ur0:a.","ur0:a ","ur0:a?b","ur0:\xed\xa0\x80","ur0:\xf5\x80\x80\x80"}){
            stopped=false;try{mkdir(name,6);}catch(const Fault&){stopped=true;}
            check(stopped&&k.ur0->entries.size()==1,"exFAT names it rewrites or rejects stop before any change");
        }
        k.rtc_base_tick=1000;
        check(mkdir("ur0:app",6)==0&&mkdir("ur0:shell/tabpaper",6)==0&&k.ur0->find({"shell","tabpaper"})&&fs::is_empty(base/"ur0"),"system-level mkdir creates directories in the metadata only");
        const auto* tab=k.ur0->find({"shell","tabpaper"});
        check(tab&&tab->attribute==6&&tab->created==63082281600000000ull&&tab->modified==tab->created&&mkdir("ur0:APP",6)==0x80010011u,
              "mode 6 maps to SCE attribute 6, dated 2000-01-01 by the uninstalled exFAT time hook");
        check(mkdir("ur0:mode",0x1)==0x80010016u&&!k.ur0->find({"mode"}),"a system-level mode missing from the ACMgr table is EINVAL");
        check(mkdir("ur0:\xc3\xa9t\xc3\xa9",6)==0&&mkdir("ur0:CON",6)==0&&mkdir("ur0:con",6)==0x80010011u&&mkdir("ur0:\xc3\xa9t\xc3\xa9/x",6)==0,
              "non-ASCII and host-reserved names are created; ASCII case variants exist");
        stopped=false;try{mkdir("ur0:\xc3\x89T\xc3\x89",6);}catch(const Fault&){stopped=true;}
        check(stopped&&!k.ur0->find({"\xc3\x89T\xc3\x89"}),"a non-ASCII case comparison without the volume up-case table stops");
        (*capability)[0]=0x01;
        check(mkdir("ur0:level",6)==0x8001000du&&!k.ur0->find({"level"}),"other access levels fail the parent check 0x81009160 with EACCES");
        (*capability)[0]=0x20;
        check(mkdir("ur0:level",6)==0x8001000du&&mkdir("ur0:shell/level",6)==0x80010002u,"at user level the mount root refuses mkdir and an attribute-6 parent is hidden");
        check(WritableMount::open(base/"ur0",fold_ascii).entries.size()==6,"created directories persist with their metadata");
        {
            // AppMgr 3.74 _sceAppMgrGetUserDirPath 0x81034994 / core 0x81020be8.
            (*capability)[0]=0x40;ipc.imports.emplace(0x3f40,Import{0x3f40,0x8af17416,0x84b138bf,"_sceAppMgrGetUserDirPath"});
            auto user_dir=[&](uint32_t device,uint32_t buffer,uint32_t size){std::memset(ipc.ptr(0x30100,0x40,true),'x',0x40);
                endpoint.r[15]=0x3f40;endpoint.r[0]=device;endpoint.r[1]=buffer;endpoint.r[2]=size;endpoint.r[3]=0x30200;ipc.service(endpoint);return endpoint.r[0];};
            k.registry["/CONFIG/NP2/current_account2"]=3;
            check(user_dir(1,0,0x20)==0x80801000u&&user_dir(1,0x30100,0x1f)==0x80801000u&&!ipc.read(0x30100,1)&&user_dir(3,0x30100,0x20)==0x80800001u&&!ipc.read(0x30100,1),
                  "buffer, size and device checks write one NUL byte");
            check(!user_dir(1,0x30100,0x40)&&ipc.string(0x30100)=="ur0:user/03"&&ipc.read(0x3010c,1)=='x'&&k.ur0->find({"user","03"})&&k.ur0->find({"user","03"})->attribute==6,
                  "the current user's directory is created and its path copied with the terminator only");
            k.registry["/CONFIG/NP2/current_account2"]=5;
            check(!user_dir(1,0x30100,0x20)&&ipc.string(0x30100)=="ur0:user/03","the user digits are cached once");
            {
                // AppMgr 3.74 _sceAppMgrGetRawPath 0x810344fc -> FIOS ksceFiosKernelOverlayResolveSync, no overlays.
                ipc.imports.emplace(0x3f48,Import{0x3f48,0x8af17416,0x9fb3e2c8,"_sceAppMgrGetRawPath"});
                auto& process=k.processes.at(1);const auto auth=process.auth_id;const auto attribute=process.attribute;
                process.auth_id=0x2800000000000001ull;process.attribute.emplace();
                auto raw=[&](const char* path,uint32_t out,uint32_t size){
                    if(path)std::memcpy(ipc.ptr(0x30000,std::strlen(path)+1,true),path,std::strlen(path)+1);
                    std::memset(ipc.ptr(0x30100,0x130,true),'x',0x130);
                    endpoint.r[15]=0x3f48;endpoint.r[0]=path?0x30000:0;endpoint.r[1]=out;endpoint.r[2]=size;endpoint.r[3]=0x30200;ipc.service(endpoint);return endpoint.r[0];};
                check(!raw("ur0:user/00/psnfriend/database/friends.db",0x30100,0x101)&&ipc.string(0x30100)=="ur0:/user/00/psnfriend/database/friends.db"&&ipc.read(0x3012b,1)=='x',
                      "FIOS inserts the root separator and copies the terminator only");
                check(!raw("ux0:\\a//b/",0x30100,0x101)&&ipc.string(0x30100)=="ux0:/a/b","separators collapse without checking the mount");
                check(raw("ur0:a",0,0x101)==0x80820006u&&raw(nullptr,0x30100,0x101)==0x80820006u&&!ipc.read(0x30100,1)&&ipc.read(0x30101,1)=='x',"a null path or buffer is 0x80820006");
                check(raw("ur0:abc",0x30100,7)==0x80820018u&&!ipc.read(0x30100,1)&&raw("ur0:abc",0x30100,0)==0x80820018u,"an input that does not fit is 0x80820018 with one NUL byte");
                check(raw("ur0:abc",0x30100,8)==0x80820005u&&ipc.string(0x30100)=="ur0:abc","a normalised path that does not fit is 0x80820005 with the raw input");
                std::memset(ipc.ptr(0x30000,0x130,true),'a',0x130);
                endpoint.r[15]=0x3f48;endpoint.r[0]=0x30000;endpoint.r[1]=0x30100;endpoint.r[2]=0x101;endpoint.r[3]=0x30200;ipc.service(endpoint);
                check(endpoint.r[0]==0x8002710bu,"an unterminated path fails its 0x124-byte copy");
                check(!raw("ur0:",0x30100,0x101)&&ipc.string(0x30100)=="ur0:/"&&!raw("ur0:/",0x30100,0x101)&&ipc.string(0x30100)=="ur0:/","a device root keeps one separator");
                for(const char* path:{"ur0:a/./b","ur0:.x","app","host0:x"}){
                    bool stopped=false;try{raw(path,0x30100,0x101);}catch(const Fault&){stopped=true;}
                    check(stopped,"untraced FIOS normalisation stops");
                }
                (*process.attribute)[0x10]=0x40;
                bool stopped=false;try{raw("ur0:a",0x30100,0x101);}catch(const Fault&){stopped=true;}
                check(stopped,"a process that receives device restriction overlays stops");
                process.auth_id=auth;process.attribute=attribute;
            }
            k.media_empty=std::set<std::string>{"mcd","gcd"};
            check(!user_dir(2,0x30100,0x20)&&ipc.string(0x30100)=="ux0:user/03","an unmounted ux0 leaves the ignored mkdir results");
            ipc.imports.emplace(0x3f50,Import{0x3f50,0xf2ff276e,0x75c96d25,"_sceIoGetstat"});
            auto getstat=[&](const char* path){std::memcpy(ipc.ptr(0x30000,std::strlen(path)+1,true),path,std::strlen(path)+1);std::memset(ipc.ptr(0x30300,0x58,true),0xaa,0x58);
                endpoint.r[15]=0x3f50;endpoint.r[0]=0x30000;endpoint.r[1]=0x30300;ipc.service(endpoint);return endpoint.r[0];};
            check(getstat("ur0:user/03/missing/friends.db")==0x80010002u&&getstat("ur0:user/03/x")==0x80010002u&&!ipc.read(0x30300,4)&&!ipc.read(0x30354,4),
                  "getstat of a missing ur0 entry is ENOENT with a zeroed stat");
            check(getstat("ur0:user/03")==0&&ipc.read(0x30300,4)==0x1006&&ipc.read(0x30308,4)==512&&!ipc.read(0x3030c,4),"a directory's getstat size is its DataLength");
            ipc.imports.emplace(0x3f60,Import{0x3f60,0xf2ff276e,0x54abacfa,"_sceIoDevctl"});
            auto devctl=[&](uint32_t length){std::memcpy(ipc.ptr(0x30000,5,true),"ur0:",5);std::memset(ipc.ptr(0x30400,0x28,true),0xaa,0x28);
                ipc.write(0x30500,0,4);ipc.write(0x30504,0x30400,4);ipc.write(0x30508,length,4);
                endpoint.r[15]=0x3f60;endpoint.r[0]=0x30000;endpoint.r[1]=0x3001;endpoint.r[2]=0;endpoint.r[3]=0x30500;ipc.service(endpoint);return endpoint.r[0];};
            check(devctl(0x20)==0x80010016u&&ipc.read(0x30400,4)==0xaaaaaaaau,"devctl 0x3001 needs 0x18 or 0x28 output bytes and copies nothing on error");
            check(devctl(0x18)==0&&ipc.read(0x30400,4)==40*512&&!ipc.read(0x30404,4)&&ipc.read(0x30408,4)==k.ur0->free_clusters()*512&&ipc.read(0x30410,4)==512
                  &&ipc.read(0x30414,4)==0xffffffffu&&ipc.read(0x30418,4)==0xaaaaaaaau,"devctl 0x3001 reports heap bytes, free bytes and the cluster size");
            k.media_empty.reset();k.registry.erase("/CONFIG/NP2/current_account2");k.appmgr_user_digits.reset();
        }
        // D34 file I/O (IoFileMgr 3.74 vfsOpen 0x81008b35, vfsRead/vfsWrite, ksceVopLseek, vfsClose).
        (*capability)[0]=0x40;
        unsigned at=0x7000; // a private import range: other tests own the low addresses
        auto call=[&](const char* name,std::initializer_list<uint32_t> args){
            ipc.imports.insert_or_assign(at,Import{at,1,1,name}); // a stopped call leaves at unchanged
            unsigned i=0;for(auto v:args)endpoint.r[i++]=v;
            endpoint.r[15]=at;ipc.service(endpoint);at+=4;return endpoint.r[0];
        };
        auto open=[&](const char* path,uint32_t flags,uint32_t mode=6){
            std::memcpy(ipc.ptr(0x30000,std::strlen(path)+1,true),path,std::strlen(path)+1);return call("_sceIoOpen",{0x30000,flags,mode,0});
        };
        auto data=[&](const char* text){auto size=uint32_t(std::strlen(text));std::memcpy(ipc.ptr(0x30800,size,true),text,size);return size;};
        auto remove=[&](const char* path){std::memcpy(ipc.ptr(0x30000,std::strlen(path)+1,true),path,std::strlen(path)+1);return call("_sceIoRemove",{0x30000});};
        k.media_empty=std::set<std::string>{"mcd","gcd"};
        check(remove("")==0x80010016u&&remove("file")==0x80010016u&&remove("ux0:a")==0x80010013u,"remove rejects device-less paths and unmounted cards");
        k.media_empty.reset();
        check(open("ur0:shell/missing/r.dat",0x203)==0x80010002u&&open("ur0:shell/r.dat",0x3)==0x80010002u,"a missing parent or file without CREAT is ENOENT");
        check(open("ur0:shell/r.dat",0x200)==0x80010016u&&!k.ur0->find({"shell","r.dat"}),"access mode 0 is EINVAL before creation");
        check(open("ur0:shell/r.dat",0x203,0x1)==0x80010016u&&open("ur0:shell/r.dat",0x703)==0x80010016u&&open("ur0:shell/r.dat",0x601)==0x80010016u,
              "invalid modes, APPEND with TRUNC and RDONLY with TRUNC are EINVAL");
        check(open("ur0:shell/tabpaper",0x1)==0x80010015u,"opening a directory is EISDIR");
        stopped=false;try{open("ur0:shell/r.dat",0x4203);}catch(const Fault&){stopped=true;}
        check(stopped&&!k.ur0->find({"shell","r.dat"}),"NOBUF opens stop before any change");
        const auto fd=open("ur0:shell/r.dat",0x10203); // SQLite's survive-suspend bit changes nothing without suspend events
        const auto* created=k.ur0->find({"SHELL","R.DAT"});
        check(int(fd)>0&&created&&!created->directory&&created->attribute==6&&created->size==0,"RDWR|CREAT creates an empty file with the ACMgr attribute");
        check(call("sceIoWrite",{fd,0x30800,data("hello")})==5&&call("sceIoLseek32",{fd,0,1})==5,"writes advance the position");
        check(call("sceIoLseek32",{fd,uint32_t(-3),1})==2&&call("sceIoRead",{fd,0x30900,16})==3&&std::memcmp(ipc.ptr(0x30900,3),"llo",3)==0,"reads from the position up to the end");
        check(call("sceIoRead",{fd,0x30900,16})==0&&call("sceIoLseek32",{fd,uint32_t(-1),0})==0x80010016u,"reads at the end return 0; a negative position is EINVAL");
        check(call("sceIoLseek32",{fd,8,0})==8&&call("sceIoWrite",{fd,0x30800,data("XY")})==2&&created->size==10,"a write after a seek past the end grows the file");
        std::string bytes(10,'\0');k.ur0->read(*created,0,bytes.data(),10);
        check(bytes==std::string("hello\0\0\0XY",10),"the gap reads as zeroes");
        {
            // vfsIoctl 0x810083b9 / 0x81008184: SQLite's 0x1001 sets only the big-buffer unit (mask 8).
            auto ioctl=[&](uint32_t descriptor,uint32_t unit,uint32_t mask=8,uint32_t word6=0){
                const uint32_t words[8]{0,0,0,unit,0,mask,word6,0};std::memcpy(ipc.ptr(0x30a00,0x20,true),words,0x20);
                const uint32_t record[3]{0x20,0,0};std::memcpy(ipc.ptr(0x30a40,12,true),record,12);
                return call("_sceIoIoctl",{descriptor,0x1001,0x30a00,0x30a40});};
            check(ioctl(fd,0x200)==0&&ioctl(fd,0x200,8,1)==0x80010016u&&ioctl(fd,0x300)==0x80010016u&&ioctl(fd,0)==0x80010016u,
                  "a unit up to the cluster size that divides the cache is accepted; word 6 and bad units are EINVAL");
            check(ioctl(fd,0x1000)==0x80010016u,"a unit above the mount limit is EINVAL while the file is open for writing");
            const uint32_t record[3]{0x20,0,0};std::memcpy(ipc.ptr(0x30a40,12,true),record,12);
            check(call("_sceIoIoctl",{fd,0x1001,0,0x30a40})==0x80010016u,"a null argument is EINVAL");
            const uint32_t empty[3]{};std::memcpy(ipc.ptr(0x30a40,12,true),empty,12);
            check(!call("_sceIoIoctl",{fd,0x1801,0,0x30a40})&&!call("_sceIoIoctl",{fd,0x1802,0,0x30a40})&&call("_sceIoIoctl",{0x7777,0x1801,0,0x30a40})==0x80010009u,
                  "a system program sets and clears the suspend flag of its own descriptor");
            for(uint32_t mask:{1u,0xfu}){bool stopped=false;try{ioctl(fd,0x200,mask);}catch(const Fault&){stopped=true;}check(stopped,"other geometry fields stop");}
        }
        {
            // _sceIoPread/_sceIoPwrite 0x81002b2a/0x81002b32: s64 offset at +0 of a 16-byte record; the position stays.
            auto at=[&](int64_t offset){std::memcpy(ipc.ptr(0x30a80,16,true),&offset,8);return 0x30a80u;};
            const auto position=call("sceIoLseek32",{fd,0,1});
            check(call("_sceIoPread",{fd,0x30900,4,at(1)})==4&&std::memcmp(ipc.ptr(0x30900,4),"ello",4)==0&&call("_sceIoPread",{fd,0x30900,16,at(8)})==2
                  &&call("_sceIoPread",{fd,0x30900,16,at(10)})==0&&call("_sceIoPread",{fd,0x30900,16,at(-1)})==0x80010016u&&call("_sceIoPread",{fd,0x30900,0,at(-1)})==0,
                  "pread clamps at the end; a negative offset is EINVAL unless no byte is asked");
            check(call("_sceIoPwrite",{fd,0x30800,data("ab"),at(12)})==2&&created->size==14&&call("sceIoLseek32",{fd,0,1})==position,"pwrite grows the file and keeps the position");
            std::string grown(4,'\0');k.ur0->read(*created,10,grown.data(),4);
            check(grown==std::string("\0\0ab",4),"the pwrite gap reads as zeroes");
            const auto reader=open("ur0:shell/r.dat",0x1);
            check(call("_sceIoPwrite",{reader,0x30800,data("z"),at(0)})==0x8001000du&&call("_sceIoPwrite",{reader,0x30800,0,at(-1)})==0,"pwrite needs write access unless no byte is written");
            // SQLite truncates its database by descriptor: only st_size (mask 4) changes, and the position stays.
            auto truncate=[&](uint32_t descriptor,int64_t size,uint32_t mask=4){
                std::memset(ipc.ptr(0x30b00,0x58,true),0,0x58);std::memcpy(ipc.ptr(0x30b08,8,true),&size,8);
                return call("_sceIoChstatByFd",{descriptor,0x30b00,mask});};
            check(truncate(reader,4)==0x8001000du&&created->size==14&&call("_sceIoChstatByFd",{fd,0,4})==0x80010016u,"a size change needs write access and a stat");
            {bool stopped=false;try{truncate(fd,4,5);}catch(const Fault&){stopped=true;}check(stopped&&created->size==14,"other stat fields stop");}
            check(!truncate(fd,20)&&created->size==20&&truncate(fd,int64_t(41)*512)==0x8001001cu&&!truncate(fd,14)&&created->size==14,"a larger size allocates clusters and is ENOSPC when they run out");
            call("sceIoClose",{reader});
            check(call("_sceIoPwrite",{fd,0x30800,data("x"),at(int64_t(41)*512)})==0x8001001cu&&created->size==14,"pwrite beyond the heap is ENOSPC before any change");
            check(!truncate(fd,10)&&created->size==10&&call("sceIoLseek32",{fd,0,1})==position,"a size change frees the end of the file and keeps the position");
        }
        {
            // sceIoFlockForSystem 0x8101825d -> core 0x81003214: SQLite's levels for one owner process.
            auto flock=[&](uint32_t descriptor,uint32_t mode){return call("sceIoFlockForSystem",{descriptor,mode,0x12345678,0});};
            check(flock(fd,0x110)==0x80010016u&&k.file_locks.at(k.writable_handles.at(int(fd)).identity()).level(k.writable_handles.at(int(fd)).owner)==0&&k.writable_handles.at(int(fd)).registered,
                  "unlocking without a lock is EINVAL after the descriptor is registered");
            check(flock(fd,0x101)==0&&flock(fd,0x104)==0&&flock(fd,0x104)==0x80010010u&&flock(fd,0x102)==0&&flock(fd,0x101)==0&&flock(fd,0x110)==0,
                  "shared, reserved, exclusive and unlock succeed for one owner; reserved twice is EBUSY");
            check(flock(fd,0x103)==0x80010016u&&flock(fd,0x8)==0x80010016u,"other operations are EINVAL");
            check(call("vshIoFlock",{fd,2,0,0})==0&&k.file_locks.at(k.writable_handles.at(int(fd)).identity()).level(k.writable_handles.at(int(fd)).owner)==3&&call("vshIoFlock",{fd,0x10,0,0})==0,"vshIoFlock reaches the same lock record");
            (*capability)[0]=0x20;check(call("vshIoFlock",{fd,2,0,0})==0x80010058u,"vshIoFlock is for system programs");(*capability)[0]=0x40;
            const auto reader=open("ur0:shell/r.dat",0x1);
            check(flock(reader,0x102)==0&&call("sceIoClose",{reader})==0&&k.file_locks.at(k.writable_handles.at(int(fd)).identity()).level(k.writable_handles.at(int(fd)).owner)==0,
                  "closing a locking descriptor that is not the last releases the owner's lock, also on a read-only descriptor");
            bool stopped=false;try{flock(fd,0x102);flock(fd,0x104);}catch(const Fault&){stopped=true;}
            check(stopped,"reserved while exclusive stops");
            flock(fd,0x110);
            {
                // A second process shares the record; its descriptor belongs to it alone.
                const uint32_t mine=k.writable_handles.at(int(fd)).owner,other=mine+0x1000;
                const auto shared=open("ur0:shell/r.dat",0x3);
                auto& foreign=k.writable_handles.at(int(shared));
                foreign.owner=other;
                check(call("sceIoRead",{shared,0x30900,1})==0x80010009u&&call("sceIoClose",{shared})==0x80010009u&&k.writable_handles.contains(int(shared)),
                      "another process's descriptor is EBADF");
                auto& lock=k.file_locks.at(foreign.identity());
                lock.owners[other]=1;
                check(flock(fd,0x101)==0&&flock(fd,0x102)==0x8002a005u&&lock.level(mine)==1&&flock(fd,0x104)==0&&lock.level(mine)==2,
                      "shared locks coexist, and exclusive without waiting is refused while another process reads");
                flock(fd,0x110);lock.owners[other]=2;
                check(flock(fd,0x101)==0x8002a005u&&flock(fd,0x104)==0x80010010u&&!lock.level(mine),"another process's reserved lock refuses new locks");
                stopped=false;try{flock(fd,0x1);}catch(const Fault&){stopped=true;}
                check(stopped,"waiting for another process's lock stops");
                lock.owners.erase(other);k.writable_handles.erase(int(shared));
            }
            std::memcpy(ipc.ptr(0x30000,16,true),"ur0:shell/r.dat",16);std::memcpy(ipc.ptr(0x30100,16,true),"ur0:shell/q.dat",16);
            stopped=false;try{call("_sceIoRename",{0x30000,0x30100});}catch(const Fault&){stopped=true;}
            check(stopped&&k.ur0->find({"shell","r.dat"}),"renaming a file with a lock record stops");
        }
        check(call("sceIoSyncByFd",{fd,0})==0&&call("sceIoClose",{fd})==0&&!k.writable_handles.contains(int(fd))&&k.file_locks.empty(),"sync and close release the descriptor and the last close drops the lock record");
        check(open("ur0:shell/r.dat",0xa03)==0x80010011u,"CREAT|EXCL on an existing file is EEXIST");
        const auto again=open("ur0:SHELL/R.DAT",0x203);
        check(int(again)>0&&created->size==10,"RDWR|CREAT on an existing file keeps its contents");
        check(call("sceIoRead",{again,0x30900,5})==5&&std::memcmp(ipc.ptr(0x30900,5),"hello",5)==0,"a new descriptor starts at position 0");
        call("sceIoClose",{again});
        const auto reader=open("ur0:shell/r.dat",0x1),appender=open("ur0:shell/r.dat",0x102);
        check(call("sceIoWrite",{reader,0x30800,data("z")})==0x8001000du&&call("sceIoRead",{appender,0x30900,1})==0x8001000du,"access bits gate read and write");
        check(call("sceIoWrite",{appender,0x30800,data("!")})==1&&created->size==11&&call("sceIoLseek32",{appender,0,1})==0,"O_APPEND writes at the end and keeps the position");
        call("sceIoClose",{reader});call("sceIoClose",{appender});
        const auto truncating=open("ur0:shell/r.dat",0x402);
        check(int(truncating)>0&&created->size==0,"O_TRUNC empties an existing file");
        call("sceIoClose",{truncating});
        check(WritableMount::open(base/"ur0",fold_ascii).find({"shell","r.dat"})->size==0,"file state persists across a reopen");
        {
            // Getstat worker 0x81006874 and exFAT vop [14] 0x81009ead on an existing file.
            k.ur0->create_file({"shell","stat.bin"},5,63082281612345678ull);
            const auto& dated=*k.ur0->find({"shell","stat.bin"});const uint64_t later=63082368061999999ull;k.ur0->write(dated,0,"abc",3,&later);
            std::memcpy(ipc.ptr(0x30000,20,true),"ur0:SHELL/stat.bin",19);std::memset(ipc.ptr(0x30300,0x58,true),0xaa,0x58);
            check(call("_sceIoGetstat",{0x30000,0x30300})==0,"getstat finds an existing file");
            auto u16=[&](uint32_t a){return uint32_t(ipc.read(a,2));};
            check(ipc.read(0x30300,4)==0x2104&&ipc.read(0x30304,4)==0&&ipc.read(0x30308,4)==3&&ipc.read(0x3030c,4)==0,"a file's mode comes from the ACMgr table, st_attr is cleared");
            check(u16(0x30310)==2000&&u16(0x30312)==1&&u16(0x30314)==1&&u16(0x3031a)==12&&ipc.read(0x3031c,4)==0&&u16(0x3032a)==12,"ctime and atime are the creation time in whole seconds");
            check(u16(0x30330)==2000&&u16(0x30334)==2&&u16(0x30336)==0&&u16(0x30338)==1&&u16(0x3033a)==1&&ipc.read(0x3033c,4)==0,"mtime is the last modification in whole seconds");
            bool clear=true;for(uint32_t a=0x30340;a<0x30358;a+=4)clear&=ipc.read(a,4)==0;check(clear,"st_private is zero");
            (*capability)[0]=0x20;std::memset(ipc.ptr(0x30300,0x58,true),0xaa,0x58);
            check(call("_sceIoGetstat",{0x30000,0x30300})==0x80010002u&&!ipc.read(0x30300,4),"a read-refused directory hides the file at user level");
            (*capability)[0]=0x40;k.ur0->remove_file(dated);
        }
        // IoFileMgr 3.74 remove worker 0x81006a58.
        check(remove("ur0:shell/missing.db-journal")==0x80010002u&&remove("ur0:nope/x")==0x80010002u&&remove("ur0:shell/r.dat/x")==0x80010014u,
              "a missing target or parent is ENOENT and a file used as a directory ENOTDIR");
        check(remove("ur0:shell/tabpaper")==0x80010015u&&k.ur0->find({"shell","tabpaper"}),"removing a directory is EISDIR");
        check(open("ur0:shell/r.dat/x",0x203)==0x80010014u&&mkdir("ur0:shell/r.dat/x",6)==0x80010014u,"open and mkdir share the ENOTDIR walk");
        {
            // Remove worker 0x81006ca0: an open file is renamed to SCEDEL~ (bytes 0..6 of the given name, then '~' per
            // EEXIST retry) and keeps its descriptors, data and flock record; vfsClose deletes it on the last close.
            const auto held=open("ur0:shell/r.dat",0x1),writer=open("ur0:shell/r.dat",0x2);
            const auto object=k.ur0->find({"shell","r.dat"})->object;
            k.ur0->create_file({"shell","SCEDEL~"},6,1);
            check(call("sceIoFlockForSystem",{held,0x101,0,0})==0&&remove("ur0:shell/r.dat")==0&&!k.ur0->find({"shell","r.dat"}),"removing an open file succeeds");
            const auto* hidden=k.ur0->find({"shell","SCEDEL~~"});
            check(hidden&&hidden->object==object&&k.writable_handles.at(int(held)).key=="SHELL/SCEDEL~~"&&k.file_locks.contains("ur0:SHELL/SCEDEL~~")&&!k.file_locks.contains("ur0:SHELL/R.DAT"),
                  "a short name becomes SCEDEL~, a taken name gets another '~', and the entry keeps its descriptors and lock");
            check(call("sceIoWrite",{writer,0x30800,data("ok")})==2&&call("sceIoRead",{held,0x30900,2})==2&&std::memcmp(ipc.ptr(0x30900,2),"ok",2)==0,"descriptors keep reading and writing");
            check(open("ur0:shell/r.dat",0x1)==0x80010002u,"the old name is gone");
            call("sceIoFlockForSystem",{held,0x110,0,0});
            check(call("sceIoClose",{held})==0&&k.ur0->find({"shell","SCEDEL~~"}),"an earlier close keeps the entry");
            check(call("sceIoClose",{writer})==0&&!k.ur0->find({"shell","SCEDEL~~"})&&k.deferred_removals.empty()&&!WritableMount::open(base/"ur0",fold_ascii).find({"shell","SCEDEL~~"}),
                  "the last close removes it durably");
            k.ur0->remove_file(*k.ur0->find({"shell","SCEDEL~"}));
            k.ur0->create_file({"shell","r.dat"},6,1);
            const auto again=open("ur0:shell/r.dat",0x1);
            check(remove("ur0:shell/r.dat")==0&&k.ur0->find({"shell","SCEDEL~"})&&call("sceIoClose",{again})==0&&!k.ur0->find({"shell","SCEDEL~"}),"a free SCEDEL~ name is used first");
            k.ur0->create_file({"shell","r.dat"},6,1);
            const auto longer=open("ur0:shell/longname.db",0x203);
            check(remove("ur0:shell/longname.db")==0&&k.ur0->find({"shell","SCEDEL~e.db"})&&call("sceIoClose",{longer})==0,"a long name keeps its bytes from index 7");
        }
        check(remove("ur0:SHELL/R.DAT")==0&&!k.ur0->find({"shell","r.dat"})&&!WritableMount::open(base/"ur0",fold_ascii).find({"shell","r.dat"}),
              "a closed file is removed in any case and the removal persists");
        check(remove("ur0:shell/r.dat")==0x80010002u,"a removed file is gone");
        {
            // IoFileMgr 3.74 rename worker 0x81009278 and exFAT 0x810056a8.
            auto rename=[&](const char* from,const char* to){
                std::memcpy(ipc.ptr(0x30000,std::strlen(from)+1,true),from,std::strlen(from)+1);std::memcpy(ipc.ptr(0x30600,std::strlen(to)+1,true),to,std::strlen(to)+1);
                return call("_sceIoRename",{0x30000,0x30600});};
            const auto tmp=open("ur0:shell/f.tmp",0x203);call("sceIoWrite",{tmp,0x30800,data("db")});
            const auto* staged=k.ur0->find({"shell","f.tmp"});const auto slot=staged->slot;const auto object=staged->object;
            check(rename("ur0:shell/missing","ur0:shell/x")==0x80010002u&&rename("ur0:nope/a","ur0:shell/x")==0x80010002u&&rename("shell/f.tmp","ur0:x")==0x80010016u,
                  "a missing source or parent is ENOENT; an old path without a device is EINVAL");
            check(rename("ur0:shell/f.tmp","ur0:shell/tabpaper")==0x80010011u&&rename("ur0:shell/f.tmp","F.TMP")==0x80010011u,"an existing destination, a case variant included, is EEXIST");
            check(rename("ur0:shell/f.tmp","a/b")==0x80010016u&&rename("ur0:shell/f.tmp","..")==0x80010016u&&rename("ur0:shell/f.tmp","ur0:")==0,
                  "a bare name with '/' or no component is EINVAL; a full path without components does nothing");
            k.media_empty=std::set<std::string>{"mcd","gcd"};
            check(rename("ur0:shell/f.tmp","ux0:f")==0x80010013u,"an unmounted destination device is ENODEV");
            k.media_empty.reset();
            check(rename("ur0:shell/f.tmp","f.db")==0&&!k.ur0->find({"shell","f.tmp"}),"a bare name renames within the directory");
            const auto* renamed=k.ur0->find({"SHELL","F.DB"});
            check(renamed&&renamed->path=="shell/f.db"&&renamed->slot==slot&&renamed->object==object&&renamed->size==2,
                  "the entry keeps its object, size and times and reuses its own freed slots");
            check(call("sceIoWrite",{tmp,0x30800,data("!")})==1&&k.ur0->find({"shell","f.db"})->size==3,"an open descriptor follows the renamed entry");
            call("sceIoClose",{tmp});
            check(rename("ur0:shell/tabpaper","ur0:app/tabpaper")==0&&k.ur0->find({"app","tabpaper"})&&k.ur0->find({"app","tabpaper"})->directory,"a directory moves to another parent");
            k.ur0->make_directory({"app","tabpaper","inner"},6,1);
            check(rename("ur0:app/tabpaper","ur0:app/tp2")==0&&k.ur0->find({"app","tp2","inner"})&&!k.ur0->find({"app","tabpaper"}),"a directory moves with its contents");
            auto reopened=WritableMount::open(base/"ur0",fold_ascii);
            check(reopened.find({"app","tp2","inner"})&&reopened.find({"shell","f.db"})&&reopened.find({"shell","f.db"})->size==3,"renames persist");
            stopped=false;try{rename("ur0:app/tp2","ur0:app/tp2/inner/x");}catch(const Fault&){stopped=true;}
            check(stopped&&k.ur0->find({"app","tp2"}),"moving a directory into itself stops");
            // IoFileMgr 3.74 _sceIoSync 0x81002145 -> worker 0x810075c8.
            auto sync=[&](const char* path){std::memcpy(ipc.ptr(0x30000,std::strlen(path)+1,true),path,std::strlen(path)+1);return call("_sceIoSync",{0x30000,0});};
            check(sync("ur0:")==0&&sync("ur0:a/..")==0&&sync("tty")==0x80010016u&&sync("ur0:\x80")==0x80010016u,"a path without components syncs nothing; bad paths are EINVAL");
            check(call("_sceIoSync",{0,0})==0x8001000eu,"a null device is EFAULT");
            check(sync("ur0:app")==0&&call("_sceIoSync",{0x30000,7})==0&&sync("ur0:APP/tp2")==0,"an existing directory syncs for any flag");
            check(sync("ur0:missing")==0x80010002u&&sync("ur0:missing/x")==0x80010002u,"a missing component is ENOENT");
            check(sync("ur0:shell/f.db")==0&&sync("ur0:shell/f.db/x")==0x80010014u,"a file syncs; a file used as a directory is ENOTDIR");
        }
        // ACMgr 0x810014e8 tables 0x81002864 (levels 0x40/0x80) and 0x81002834 (levels 0x10/0x20).
        check(mkdir("ur0:locked",0x104)==0&&k.ur0->find({"locked"})->attribute==5&&mkdir("ur0:friends",0x106)==0&&k.ur0->find({"friends"})->attribute==4,
              "system modes 0x104 and 0x106 map to attributes 5 and 4");
        k.ur0->create_file({"locked","kept"},6,1);
        check(open("ur0:locked/new",0x203)==0x8001000du&&remove("ur0:locked/kept")==0x8001000du&&k.ur0->find({"locked","kept"}),
              "a directory with attribute 5 refuses creation and removal at system level");
        call("sceIoClose",{open("ur0:friends/db-journal",0x203)});
        (*capability)[0]=0x20;
        check(remove("ur0:friends/db-journal")==0x8001000du&&remove("ur0:shell/x")==0x80010002u,"at user level attribute 4 is read-only and attribute 6 hidden");
        (*capability)[0]=0x01;
        check(remove("ur0:friends/db-journal")==0x80010002u,"other access levels are refused");
        (*capability)[0]=0x80;
        check(remove("ur0:friends/db-journal")==0&&!k.ur0->find({"friends","db-journal"}),"level 0x80 shares the system table");
        {
            // D39: AppMgr 3.74 WorkDirMount(0xc8) -> PfsMgr redirect drive (mode 0x15) on ur0:/temp/sqlite plus a FIOS OPAQUE overlay
            // "td<hex>:" -> "PD<hex>d0:" of order 0x81 for the caller; sceAppMgrUmount and process teardown undo both.
            (*capability)[0]=0x40;auto& self=k.processes.at(1);const auto auth=self.auth_id;const auto attribute=self.attribute;
            self.auth_id=0x2800000000000001ull;self.attribute.emplace();
            auto work=[&](uint32_t id,uint32_t out){std::memset(ipc.ptr(0x30a00,16,true),0xaa,16);return call("_sceAppMgrWorkDirMount",{id,out,0x1234});};
            auto umount=[&](const std::string& name){std::memset(ipc.ptr(0x30b00,16,true),0,16);std::memcpy(ipc.ptr(0x30b00,16,true),name.data(),std::min<size_t>(name.size(),16));
                return call("_sceAppMgrUmount",{0x30b00});};
            auto put=[&](const std::string& path){std::memcpy(ipc.ptr(0x30000,uint32_t(path.size()+1),true),path.c_str(),path.size()+1);};
            auto getstat=[&](const std::string& path){put(path);std::memset(ipc.ptr(0x30300,0x58,true),0xaa,0x58);return call("_sceIoGetstat",{0x30000,0x30300});};
            check(!getstat("ur0:")&&ipc.read(0x30300,4)==0x1106&&!ipc.read(0x30304,4)&&ipc.read(0x30308,4)==k.ur0->root_clusters*k.ur0->volume.cluster_bytes()&&
                  ipc.read(0x30310,4)==0x000107d0&&ipc.read(0x30330,4)==0x000107d0,"a volume root reports its chain and a fixed date");
            auto raw=[&](const std::string& path){put(path);std::memset(ipc.ptr(0x30100,0x130,true),'x',0x130);
                endpoint.r[15]=0x3f48;endpoint.r[0]=0x30000;endpoint.r[1]=0x30100;endpoint.r[2]=0x101;endpoint.r[3]=0x30200;ipc.service(endpoint);return endpoint.r[0];};
            check(work(0xc8,0x30a00)==0x80801002u&&!ipc.read(0x30a00,4)&&!k.ur0->find({"temp"}),"a process without an application slot is 0x80801002 with a zeroed name");
            k.applications[0]=KernelObjects::Application{0x1002,0x12,1,"main"};k.shell_pid=1;
            check(work(0xc7,0x30a00)==0x80800001u&&work(0xcd,0x30a00)==0x80800001u&&work(0xcf,0x30a00)==0x80800001u&&!ipc.read(0x30a00,4),"ids outside the 0xc8..0xce mask are 0x80800001");
            bool stopped=false;try{work(0xc9,0x30a00);}catch(const Fault&){stopped=true;}
            check(stopped&&k.app_mounts.empty()&&k.pfs_drives.empty(),"unaudited work-directory ids stop");
            check(work(0xc8,0)==0&&k.app_mounts.size()==1&&k.ur0->find({"temp","sqlite"})&&k.ur0->find({"temp","sqlite"})->attribute==6,
                  "a null name buffer still mounts and creates ur0:temp/sqlite with mode 6");
            std::string name=k.app_mounts.front().name,drive=k.app_mounts.front().drive;
            check(work(0xc8,0x30a00)==0x80800003u&&ipc.string(0x30a00)==name&&k.app_mounts.size()==1,"a second mount of the id returns 0x80800003 with the existing name");
            k.shell_pid=99;check(work(0xc8,0x30a00)==0x80800003u,"the work directory mounts do not depend on the kind of program");k.shell_pid=1;
            check(name.size()==15&&name.starts_with("td")&&name.back()==':'&&drive.size()==15&&drive.starts_with("PD")&&drive.back()=='d'&&
                  std::all_of(name.begin()+2,name.end()-1,[](char ch){return std::isxdigit(uint8_t(ch))&&!std::isupper(uint8_t(ch));}),"names are td/PD with 12 lowercase hex digits");
            const auto& overlay=k.fios_overlays.front();const auto& pfs=k.pfs_drives.at(drive);
            check(k.fios_overlays.size()==1&&!overlay.type&&overlay.order==0x81&&overlay.pid==1&&overlay.dst==name+"/"&&overlay.src==drive+"0:/"&&
                  pfs.source=="ur0:/temp/sqlite"&&pfs.mode==0x15&&pfs.approved==std::vector<uint64_t>{0x2800000000000001ull,0x2800000000007001ull,0x280000000000002dull},
                  "one OPAQUE overlay of order 0x81 and a mode 0x15 drive approved for the caller and the three AppMgr auth ids");
            // Aliases: the overlay name, the drive and ur0 reach one entry, one descriptor table and one lock record.
            const auto file=name+"/livearea.db";
            const auto fd=open(file.c_str(),0x203);
            check(int(fd)>0&&call("sceIoWrite",{fd,0x30800,data("sql")})==3&&k.ur0->find({"temp","sqlite","livearea.db"})&&k.ur0->find({"temp","sqlite","livearea.db"})->size==3,
                  "a file created through the mount name lands in ur0:temp/sqlite");
            const auto alias=open((drive+"0:/livearea.db").c_str(),0x1),direct=open("ur0:TEMP/sqlite/LIVEAREA.DB",0x1);
            check(k.writable_handles.at(int(fd)).identity()==k.writable_handles.at(int(alias)).identity()&&k.writable_handles.at(int(alias)).identity()==k.writable_handles.at(int(direct)).identity(),
                  "the mount name, the PFS drive and ur0 share one file identity");
            auto flock=[&](uint32_t descriptor,uint32_t mode){return call("sceIoFlockForSystem",{descriptor,mode,0x12345678,0});};
            check(flock(fd,0x101)==0&&flock(alias,0x101)==0&&flock(fd,0x104)==0&&flock(alias,0x104)==0x80010010u&&flock(direct,0x110)==0&&k.file_locks.size()==1,"a reserved lock through one alias is the record of every alias");
            check(call("sceIoRead",{direct,0x30900,3})==3&&std::memcmp(ipc.ptr(0x30900,3),"sql",3)==0,"data written through the mount reads back through ur0");
            for(auto descriptor:{fd,alias,direct})call("sceIoClose",{descriptor});
            check(getstat(name+"/livearea.db")==0&&ipc.read(0x30308,4)==3&&getstat(drive+"0:")==0&&ipc.read(0x30300,4)==0x1006,"getstat resolves files and the drive root is the source directory");
            check(getstat(name)==0&&ipc.read(0x30300,4)==0x1006,"a bare mount name is the source directory");
            check(!raw(name+"/x.db")&&ipc.string(0x30100)==drive+"0:/x.db"&&!raw(name.substr(0,14)+"z:x")&&ipc.string(0x30100)==name.substr(0,14)+"z:/x"&&
                  !raw("TD"+name.substr(2)+"/x")&&ipc.string(0x30100)=="TD"+name.substr(2,12)+":/x","GetRawPath substitutes the caller's overlay case-sensitively at a device boundary");
            std::string tmp=name+"/x.db-journal";
            check(!getstat(name+"/livearea.db")&&getstat(tmp)==0x80010002u,"a missing name under the mount is ENOENT, as SqliteVsh's temp-name loop expects");
            put(tmp);std::memcpy(ipc.ptr(0x30600,0x40,true),(name+"/y.db").c_str(),name.size()+6);
            call("sceIoClose",{open(tmp.c_str(),0x203)});
            check(call("_sceIoRename",{0x30000,0x30600})==0&&k.ur0->find({"temp","sqlite","y.db"})&&!k.ur0->find({"temp","sqlite","x.db-journal"}),"rename resolves both paths");
            put(name+"/y.db");check(call("_sceIoRemove",{0x30000})==0&&!k.ur0->find({"temp","sqlite","y.db"}),"remove resolves through the mount");
            check(mkdir((name+"/dir").c_str(),6)==0&&k.ur0->find({"temp","sqlite","dir"})&&[&]{put(name+"/dir");return call("_sceIoRmdir",{0x30000});}()==0&&!k.ur0->find({"temp","sqlite","dir"}),
                  "mkdir and rmdir resolve through the mount");
            {
                // AppDataMount 0x65..0x67 share the engine: "ad" names, PFS mode 0x16 and the account's ur0:user directory.
                auto data_mount=[&](uint32_t id){std::memset(ipc.ptr(0x30a00,16,true),0xaa,16);return call("_sceAppMgrAppDataMount",{id,0x30a00});};
                const auto digits=k.appmgr_user_digits;k.appmgr_user_digits="07";
                const std::pair<uint32_t,std::vector<std::string>> sources[]{{0x65,{"user","07","psnfriend"}},{0x66,{"user","07","psnmsg"}},{0x67,{"user","07","near","data_sys"}}};
                for(const auto& [id,directories]:sources){
                    std::string source="ur0:";for(const auto& part:directories)source+="/"+part;
                    check(data_mount(id)==0,"an application data directory mounts");
                    const auto data_name=ipc.string(0x30a00),data_drive=k.app_mounts.back().drive;
                    check(data_name.size()==15&&data_name.starts_with("ad")&&data_name.back()==':'&&k.pfs_drives.at(data_drive).source==source&&k.pfs_drives.at(data_drive).mode==0x16&&
                          k.ur0->find(directories)&&k.ur0->find(directories)->attribute==6,"the mount name reaches the account directory created with mode 6");
                    check(data_mount(id)==0x80800003u&&ipc.string(0x30a00)==data_name,"a repeated application data mount keeps its name");
                    const auto created=open((data_name+"/x.db").c_str(),0x203);call("sceIoClose",{created});
                    auto child=directories;child.push_back("x.db");
                    check(int(created)>0&&k.ur0->find(child),"files reach the account directory");
                    put(data_name+"/dir");call("_sceIoMkdir",{0x30000,6});call("sceIoClose",{open((data_name+"/dir/y.db").c_str(),0x203)});
                    put(data_name+"/dir/");const auto listing=call("_sceIoDopen",{0x30000,0});std::memset(ipc.ptr(0x30400,0x160,true),0xaa,0x160);
                    check(int(listing)>0&&call("_sceIoDread",{listing,0x30400})==1&&ipc.string(0x30458)=="y.db"&&call("_sceIoDread",{listing,0x30400})==0&&call("sceIoDclose",{listing})==0,
                          "a directory opened through an OPAQUE overlay lists its source");
                    {
                        const auto written=open((data_name+"/x.db").c_str(),0x2);call("sceIoWrite",{written,0x30800,data("journal")});call("sceIoClose",{written});
                        auto chstat=[&](const std::string& target,uint32_t size,bool with_stat=true){put(target);ipc.write(0x30508,size,4);ipc.write(0x3050c,0,4);return call("_sceIoChstat",{0x30000,with_stat?0x30500u:0u,4});};
                        check(k.ur0->find(child)->size==7&&chstat(data_name+"/x.db",3)==0&&k.ur0->find(child)->size==3&&chstat(data_name+"/x.db",0)==0&&!k.ur0->find(child)->size,"chstat by path shrinks a file through the mount");
                        check(chstat(data_name+"/dir",0)==0x80010015u&&chstat(data_name+"/none",0)==0x80010002u&&chstat(data_name+"/x.db/y",0)==0x80010014u&&chstat(data_name+"/x.db",0,false)==0x80010016u,"chstat by path reports directories, missing files and a null stat");
                        std::array<uint8_t,4> grown{1,1,1,1};
                        check(chstat(data_name+"/x.db",0x403)==0&&k.ur0->find(child)->size==0x403&&k.ur0->read(*k.ur0->find(child),0x3ff,grown.data(),4)==4&&grown==std::array<uint8_t,4>{},"growing a file by path extends it");
                    }
                    put(data_name+"/missing/");check(call("_sceIoDopen",{0x30000,0})==0x80010002u,"a missing directory below the overlay is ENOENT");
                    k.fios_overlays.push_back({99,0,0x81,1,data_name+"/dir/inner",data_drive+"0:/"});
                    put(data_name+"/dir/");stopped=false;try{call("_sceIoDopen",{0x30000,0});}catch(const Fault&){stopped=true;}k.fios_overlays.pop_back();
                    check(stopped,"an overlay below the opened directory stops");
                    (*capability)[0]=0x20;stopped=false;try{getstat(data_name+"/x.db");}catch(const Fault&){stopped=true;}(*capability)[0]=0x40;
                    check(stopped,"application-level access to a mode 0x16 drive stops");
                    check(umount(data_name)==0&&!k.pfs_drives.contains(data_drive),"unmounting the data directory releases its drive");
                }
                {
                    // The trophy service of the Shell mounts the account's trophy data, one set's data and that set's backup in PFS mode 6.
                    ipc.imports.emplace(0x3b1c,Import{0x3b1c,1,1,"_sceAppMgrTrophyMount"});ipc.imports.emplace(0x3b20,Import{0x3b20,1,2,"_sceAppMgrTrophyMountById"});
                    auto trophy=[&](uint32_t stub,uint32_t id,uint32_t argument,uint32_t output=0x30a00){std::memset(ipc.ptr(0x30a00,16,true),0xaa,16);
                        endpoint.r[15]=stub;endpoint.r[0]=id;endpoint.r[1]=argument;endpoint.r[2]=output;endpoint.r[3]=0x30500;ipc.service(endpoint);return endpoint.r[0];};
                    auto set=[&](uint32_t id,const std::string& name){put(name);return trophy(0x3b20,id,0x30000);};
                    check(trophy(0x3b1c,0x12d,0)==0x80800001u&&!ipc.read(0x30a00,4)&&trophy(0x3b1c,0x12e,0,0)==0x80800001u&&trophy(0x3b1c,0x12c,99)==0x80801002u,"trophy mount ids, output and application are checked");
                    check(set(0x131,"NPWR00001_00")==0x80800001u&&set(0x12f,"NPWR00001-00")==0x80800001u&&set(0x12f,"NPWr00001_00")==0x80800001u&&set(0x12f,"NPWR0000A_00")==0x80800001u&&
                          set(0x12f,"NPWR00001_000")==0x80800001u&&trophy(0x3b20,0x12f,0)==0x80800001u&&set(0x12f,std::string(64,'A'))==0x8002710bu&&!k.ur0->find({"user","07","trophy"}),"a trophy set ID has a fixed form");
                    self.auth_id=0x2800000000000002ull;check(trophy(0x3b1c,0x12e,0)==0x80800009u&&set(0x12f,"NPWR00001_00")==0x80800009u,"only the Shell mounts trophy data");self.auth_id=0x2800000000000001ull;
                    for(const auto& [id,fixed,directory]:std::initializer_list<std::tuple<uint32_t,std::string,std::string>>{{0x12e,"trophy_sys0:","sce_trop"},{0x12f,"trophy_dat0:","NPWR00001_00"},{0x130,"trophy_dbk0:","NPWR00001_00_BK"}}){
                        const auto mount=[&]{return id==0x12e?trophy(0x3b1c,id,0):set(id,"NPWR00001_00");};
                        check(!mount()&&ipc.string(0x30a00)==fixed&&k.ur0->find({"user","07","trophy","data",directory})&&k.pfs_drives.at(k.app_mounts.back().drive).mode==6&&
                              k.pfs_drives.at(k.app_mounts.back().drive).source=="ur0:/user/07/trophy/data/"+directory&&mount()==0x80800003u,"trophy data mounts under a fixed name");
                        const auto created=open((fixed+"/x.dat").c_str(),0x203);call("sceIoClose",{created});
                        check(int(created)>0&&k.ur0->find({"user","07","trophy","data",directory,"x.dat"})&&umount(fixed)==0,"files reach the trophy directory");
                        k.ur0->remove_file(*k.ur0->find({"user","07","trophy","data",directory,"x.dat"}));k.ur0->remove_directory({"user","07","trophy","data",directory}); // the test volume is small
                    }
                }
                // The media ids reach the card (D45) under fixed names.
                const auto card=std::filesystem::path(k.ur0->root).parent_path()/"media-card";
                auto saved_card=std::move(k.ux0);remove_tree(card);std::filesystem::create_directories(card/"ux0");
                std::ofstream(card/"ux0.entries")<<"psvn-exfat-entries 3\nvolume exfat virtual 32768 4194304 512 64 65519 3 3\nroot 1 3\nnext 1\n";
                k.ux0=WritableMount::open(card/"ux0",fold_ascii);
                for(const auto& [id,fixed,directory]:std::initializer_list<std::tuple<uint32_t,std::string,std::string>>{{0x64,"photo0:","picture"},{0x69,"music0:","music"},{0x6d,"video0:","video"}}){
                    check(data_mount(id)==0&&ipc.string(0x30a00)==fixed&&k.ux0->find({directory})&&k.ux0->find({directory})->attribute==6&&k.pfs_drives.at(k.app_mounts.back().drive).source=="ux0:/"+directory,
                          "a media id mounts its card directory under a fixed name");
                    check(data_mount(id)==0x80800003u&&ipc.string(0x30a00)==fixed,"a repeated media mount keeps its name");
                    const auto created=open((fixed+"/x.bin").c_str(),0x203);call("sceIoClose",{created});
                    check(int(created)>0&&k.ux0->find({directory,"x.bin"}),"files reach the media directory of the card");
                    const auto mounts=k.app_mounts.size();check(umount(fixed)==0&&k.app_mounts.size()==mounts-1,"a media mount is released");
                }
                check(work(0xca,0x30a00)==0&&ipc.string(0x30a00)=="ms0:"&&k.ux0->find({"pspemu"})&&k.pfs_drives.at(k.app_mounts.back().drive).mode==0x15&&umount("ms0:")==0,"the PSP directory of the card mounts as ms0");
                self.auth_id=0x2800000000000002ull;check(work(0xca,0x30a00)==0x80800009u&&!ipc.read(0x30a00,4),"a program outside the list may not mount ms0");self.auth_id=0x2800000000000001ull;
                {
                    ipc.imports.emplace(0x3b10,Import{0x3b10,1,0xf4703412,"_sceAppMgrUpdateSaveDataParam"});
                    auto update=[&](uint32_t path){endpoint.r[15]=0x3b10;endpoint.r[0]=path;endpoint.r[1]=0x30500;ipc.service(endpoint);return endpoint.r[0];};
                    put("ux0:");check(update(0)==0x80800001u&&update(0x30000)==0,"a card without save data has nothing to update");
                    std::vector<std::string> left;for(const char* part:{"user","07","savedata"}){left.push_back(part);k.ux0->make_directory(left,6,1);}
                    check(update(0x30000)==0,"an empty save data directory has nothing to update");
                    left.push_back("OWNG00001");k.ux0->make_directory(left,6,1);
                    left.push_back("sce_sys");k.ux0->make_directory(left,6,1);
                    const auto before=k.ux0->entries.size();check(update(0x30000)==0&&k.ux0->entries.size()==before,"a save without its own param.sfo has nothing to update");
                    left.push_back("param.sfo");k.ux0->create_file(left,6,1);
                    bool blocked=false;try{update(0x30000);}catch(const Fault&){blocked=true;}check(blocked,"a save with its own param.sfo stops before it is rewritten");
                }
                {
                    // D46: an imported game on the card: package drive, license header, save data query and its LiveArea folder.
                    auto by_nid=[&](uint32_t library,uint32_t nid,std::initializer_list<uint32_t> args){
                        ipc.imports.insert_or_assign(0x3b14,Import{0x3b14,library,nid,"SceAppMgr"});unsigned i=0;for(auto v:args)endpoint.r[i++]=v;
                        endpoint.r[15]=0x3b14;ipc.service(endpoint);return endpoint.r[0];};
                    auto directory=[&](std::initializer_list<const char*> names){std::vector<std::string> parts;for(const char* part:names){parts.push_back(part);if(!k.ux0->find(parts))k.ux0->make_directory(parts,6,1);}};
                    auto add=[&](const std::vector<std::string>& parts,const std::string& bytes){k.ux0->write(k.ux0->create_file(parts,6,1),0,bytes.data(),bytes.size(),nullptr);};
                    const auto stops=[&](auto&& action){try{action();}catch(const Fault&){return true;}return false;};
                    directory({"app","GAME00001","sce_sys"});directory({"app","GAME00001","data"});directory({"license","app","GAME00001"});directory({"appmeta","GAME00001"});
                    std::string sfo("\0PSF\1\1\0\0\x34\0\0\0\x48\0\0\0\2\0\0\0" "\0\0\4\2\3\0\0\0\4\0\0\0\0\0\0\0" "\x9\0\4\2\xa\0\0\0\xc\0\0\0\4\0\0\0"
                                    "CATEGORY\0TITLE_ID\0\0\0" "gd\0\0GAME00001\0\0\0",88);
                    ipc.imports.insert_or_assign(0x3b18,Import{0x3b18,1,0x454eb183,"_sceAppMgrGameDataMount"});
                    auto mount_game=[&](uint32_t patch=0){put("ux0:/app/GAME00001");ipc.write(0x30500,0x30a00,4);std::memset(ipc.ptr(0x30a00,16,true),0xaa,16);
                        endpoint.r[0]=0x30000;endpoint.r[1]=patch;endpoint.r[2]=0;endpoint.r[3]=0x30500;endpoint.r[15]=0x3b18;ipc.service(endpoint);return endpoint.r[0];};
                    check(mount_game()==0x8080000du&&!ipc.read(0x30a00,4),"a folder without PARAM.SFO is not an application");
                    add({"app","GAME00001","sce_sys","param.sfo"},sfo);
                    check(stops([&]{mount_game();}),"a folder that no import produced stops");
                    add({"app","GAME00001","sce_sys","clearsign"},"signed");add({"app","GAME00001","data","level.bin"},"level data");
                    check(stops([&]{mount_game();}),"an application without a license stops");
                    std::string rif(0x200,'\0');rif[1]=1;rif[5]=1;rif[7]=2;rif[8]=0x5a;rif.replace(0x10,36,"EP0000-GAME00001_00-0000000000000000");rif[0x50]=0x77;
                    add({"license","app","GAME00001","owned.rif"},rif);
                    check(stops([&]{mount_game(0x30000);}),"an explicit patch path is not audited");
                    check(!mount_game()&&ipc.string(0x30a00).starts_with("gp")&&ipc.string(0x30a00).ends_with("d:"),"an imported game mounts under a random gp name");
                    const auto game=ipc.string(0x30a00),drive=k.app_mounts.back().drive;
                    check(k.pfs_drives.at(drive).mode==2&&k.pfs_drives.at(drive).source=="ux0:/app/GAME00001","its drive has PFS mode 2");
                    // System programs also reach sce_sys; an application reads the data files and nothing changes them.
                    check(!getstat(game+"/sce_sys/param.sfo")&&ipc.read(0x30308,4)==sfo.size(),"the Shell reads the package metadata");
                    check(stops([&]{open((game+"/data/new.bin").c_str(),0x202);})&&stops([&]{put(game+"/data/level.bin");call("_sceIoRemove",{0x30000});}),"a package cannot be changed through its drive");
                    (*capability)[0]=0x20;
                    check(!getstat(game+"/data/level.bin")&&ipc.read(0x30300,4)==0x2106&&getstat(game+"/data/none.bin")==0x80010002u,"an application sees read-only data files");
                    check(stops([&]{getstat(game+"/sce_sys/param.sfo");})&&!getstat(game+"/DATA/LEVEL.bin")&&ipc.read(0x30308,4)==10,"package metadata stops and package names fold case");
                    const auto level=open((game+"/data/level.bin").c_str(),1);
                    check(int(level)>0&&call("sceIoRead",{level,0x30900,5})==5&&!std::memcmp(ipc.ptr(0x30900,5),"level",5)&&call("sceIoWrite",{level,0x30900,1})!=1,"an application reads a package file");
                    check(!call("_sceIoGetstatByFd",{level,0x30300})&&ipc.read(0x30300,4)==0x2106&&ipc.read(0x30308,4)==10,"a descriptor reports the same stat");
                    // The asynchronous read finishes at once: its record, the event that names it, and the release.
                    std::memset(ipc.ptr(0x30c00,24,true),0xaa,24);
                    const auto request=call("sceIoReadAsync",{level,0x30900,32,0x30c00});
                    check(int(request)>0&&ipc.read(0x30c00,4)==5&&!ipc.read(0x30c04,4)&&ipc.read(0x30c08,4)==0xaaaaaaaau&&!ipc.read(0x30c14,4)&&!std::memcmp(ipc.ptr(0x30900,5)," data",5),"an asynchronous read fills its record");
                    check(call("sceIoComplete",{request})==0x80010010u,"a request whose event is still set is busy");
                    check(!by_nid(0x859a24b1,0x21c7913e,{request,1,0x30c20,0x30c28})&&ipc.read(0x30c20,4)==1&&ipc.read(0x30c28,4)==0x30c00,"the event returns the record and clears");
                    check(stops([&]{by_nid(0x859a24b1,0x21c7913e,{request,1,0x30c20,0x30c28});})&&!call("sceIoComplete",{request})&&!k.simple_events.contains(int(request)),"a completed request is released");
                    check(call("sceIoReadAsync",{0x7fffffff,0x30900,1,0})==0x80010009u&&!call("sceIoClose",{level}),"an unknown descriptor is refused");
                    (*capability)[0]=0x40;
                    // AppDataMountById 0x6e: the application's folder in ux0:appmeta.
                    std::memset(ipc.ptr(0x30a00,16,true),0xaa,16);put("GAME00001");
                    check(!call("_sceAppMgrAppDataMountById",{0x6e,0x30000,0x30a00,0x30510})&&ipc.string(0x30a00).starts_with("ad")&&k.pfs_drives.at(k.app_mounts.back().drive).source=="ux0:/appmeta/GAME00001"&&
                          k.pfs_drives.at(k.app_mounts.back().drive).mode==5&&!umount(ipc.string(0x30a00)),"the LiveArea folder of a title mounts from the card");
                    // CheckRifGD reads only the plain header (D44); the key stays zero.
                    put("ux0:app/GAME00001");std::memset(ipc.ptr(0x30c00,0x70,true),0xaa,0x70);ipc.write(0x30510,0,4);ipc.write(0x30514,0,4);
                    check(!by_nid(0x8af17416,0x15d7ca34,{0x30000,0x30c00,0x30510})&&ipc.string(0x30c00)=="EP0000-GAME00001_00-0000000000000000"&&ipc.read(0x30c40,1)==0x5a&&!ipc.read(0x30c60,4),"an open license reports its header without a key");
                    put("ux0:app/GAME00002");check(by_nid(0x8af17416,0x15d7ca34,{0x30000,0x30c00,0x30510})==0x80800004u,"a title without a license has no state");
                    // GetSaveDataInfo before the first start: the card is named and the directory is missing.
                    put("ux0:app/GAME00001");std::memset(ipc.ptr(0x30c00,0x10,true),0,0x10);std::memcpy(ipc.ptr(0x30c00,9,true),"GAME00001",9);ipc.write(0x30510,0x30d00,4);
                    check(by_nid(0x8af17416,0x6c52a377,{0x30000,0x30c00,0,0x30510})==0x80010002u&&ipc.read(0x30d00,4)==4&&!ipc.read(0x30d18,4),"a game without save data names only its device");
                    // After it: where the save is, whether it is mounted or broken, its owner and its size.
                    const auto information=[&]{std::memset(ipc.ptr(0x30d00,0x1c,true),0xaa,0x1c);return by_nid(0x8af17416,0x6c52a377,{0x30000,0x30c00,0,0x30510});};
                    directory({"user","07","savedata","GAME00001"});
                    check(information()==0x80010002u&&ipc.read(0x30d00,4)==4,"a save whose creation was interrupted does not exist yet");
                    directory({"user","07","savedata","GAME00001","sce_sys"});add({"user","07","savedata","GAME00001","game.dat"},std::string(700,'s'));
                    const auto account=k.registry_strings;k.registry_strings.erase("/CONFIG/NP/account_id");
                    check(!information()&&ipc.read(0x30d00,4)==4&&!ipc.read(0x30d04,4)&&!ipc.read(0x30d08,4)&&!ipc.read(0x30d0c,4)&&ipc.read(0x30d10,4)==2&&!ipc.read(0x30d14,4)&&
                          ipc.read(0x30d18,4)>=1024,"an existing save is reported with its size and without an account");
                    k.registry_strings["/CONFIG/NP/account_id"]=std::string("\1\0\0\0\0\0\0\0",8);
                    k.app_mount_globals.push_back({0x3ed,"ux0:/user/07/savedata/GAME00001","sd0:",{1}});
                    check(!information()&&ipc.read(0x30d04,4)==1&&!ipc.read(0x30d10,4),"a running game's save is mounted and belongs to the account");
                    k.app_mount_globals.back().id=0x385;check(information()==0x80800017u,"a save that is being copied is busy");
                    k.app_mount_globals.pop_back();k.registry_strings=account;
                    k.ux0->remove_file(*k.ux0->find({"user","07","savedata","GAME00001","game.dat"}));
                    k.ux0->remove_directory({"user","07","savedata","GAME00001","sce_sys"});k.ux0->remove_directory({"user","07","savedata","GAME00001"});
                    put("vs0:app/GAME00001");check(by_nid(0x8af17416,0x6c52a377,{0x30000,0x30c00,0,0x30510})==0x8080000bu&&!ipc.read(0x30d00,4),"a system application has no save data to report");
                    check(!umount(game)&&!k.pfs_drives.contains(drive),"the game data mount is released");
                    directory({"patch","GAME00001"});check(stops([&]{mount_game();}),"a patch stops until its overlay exists");
                    while(!k.app_mounts.empty()&&k.app_mounts.back().name.starts_with("gp"))check(!umount(k.app_mounts.back().name),"the application mount below a patch is released");
                }
                k.ux0=std::move(saved_card);remove_tree(card);
                k.appmgr_user_digits=digits;
            }
            {
                const auto absent=k.emmc_absent;k.emmc_absent=std::set<std::string>{"userext"};
                bool undeclared=false;try{getstat("ud0:/PSP2UPDATE");}catch(const Fault&){undeclared=true;}check(undeclared,"a console with neither a ud0 volume nor an absent updater stops");
                k.emmc_absent->insert("updater");check(getstat("ud0:PSP2UPDATE/PSP2UPDAT.PUP")==0x80010013u,"an absent updater partition is not mounted");
                k.emmc_absent=absent;
            }
            // Isolation: another process has no overlay, so the mount name is an unknown device there.
            k.processes[2]=self;k.thread_process[ipc.current]=2;
            check(getstat(name+"/livearea.db")==0x80010013u&&!raw(name+"/x")&&ipc.string(0x30100)==name+"/x","another process does not see the overlay");
            check(work(0xc8,0x30a00)==0x80801002u&&umount(name)==0x80801002u,"a process without an application slot cannot mount or unmount");
            self.auth_id=0x2f00000000000099ull;k.processes[2].auth_id=0x2f00000000000099ull;
            stopped=false;try{getstat(drive+"0:/livearea.db");}catch(const Fault&){stopped=true;}
            check(stopped,"a redirect access by an unapproved auth id below level 0x80 stops");
            self.auth_id=0x2800000000000001ull;k.thread_process[ipc.current]=1;k.processes.erase(2);
            // Invalid requests and unmount.
            check(call("_sceAppMgrUmount",{0})==0x80800001u&&umount("tdffffffffffff:")==0x80800002u&&umount(name.substr(0,14))==0x80800002u,"a null, unknown or short name is refused");
            const auto counter=k.fios_next_overlay;
            check(umount(name)==0&&k.app_mounts.empty()&&k.fios_overlays.empty()&&k.pfs_drives.empty()&&k.app_mount_globals.empty(),"umount releases the drive, the overlay and the node");
            check(getstat(name+"/livearea.db")==0x80010013u&&getstat(drive+"0:/livearea.db")==0x80010013u&&umount(name)==0x80800002u,"after umount both names are unknown devices");
            check(WritableMount::open(base/"ur0",fold_ascii).find({"temp","sqlite","livearea.db"})&&WritableMount::open(base/"ur0",fold_ascii).find({"temp","sqlite","livearea.db"})->size==3,
                  "the database persists on ur0 after umount");
            check(work(0xc8,0x30a00)==0&&ipc.string(0x30a00)!=name&&k.fios_overlays.front().id==counter&&getstat(ipc.string(0x30a00)+"/livearea.db")==0,
                  "a new mount has a new name, a fresh overlay id and the same data");
            const auto held=open((ipc.string(0x30a00)+"/livearea.db").c_str(),0x1);
            stopped=false;try{umount(ipc.string(0x30a00));}catch(const Fault&){stopped=true;}
            check(stopped&&k.app_mounts.size()==1,"unmounting with a file open under the drive stops");
            call("sceIoClose",{held});
            // Process exit teardown (AppMgr 0x81018470) releases only the exiting pid's mounts.
            k.app_mounts.push_back(KernelObjects::AppMount{7,0xc8,"td000000000000:","",0,0});
            app_mount_teardown(ipc,endpoint,0,1);
            check(k.app_mounts.size()==1&&k.app_mounts.front().pid==7&&k.fios_overlays.empty()&&k.pfs_drives.empty()&&k.app_mount_globals.empty(),"teardown releases the pid's drive and overlay");
            k.app_mounts.clear();
            k.applications[0].reset();k.shell_pid.reset();self.auth_id=auth;self.attribute=attribute;
        }
        capability=saved;k.rtc_base_tick.reset();
        k.ur0.reset();remove_tree(base);
    }
    {
        // IoFileMgr 3.74 sceIoDopen/sceIoDread/sceIoDclose on the exFAT ur0 partition (SceShell lists ur0:shell/whats_new).
        namespace fs=std::filesystem;
        const auto base=fs::temp_directory_path()/("psvn-dir-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        fs::create_directories(base/"ur0");std::ofstream(base/"ur0.entries")<<"psvn-exfat-entries 3\nvolume exfat virtual 0 64 512 1 40 2 3\nroot 1 3\nnext 1\n";
        auto& k=*ipc.kernel_objects;k.ur0=WritableMount::open(base/"ur0",fold_ascii);
        auto& capability=k.processes.at(1).capability;const auto saved=capability;capability.emplace();(*capability)[0]=0x40;
        unsigned at=0x7600;
        auto call=[&](const char* name,std::initializer_list<uint32_t> args){
            ipc.imports.insert_or_assign(at,Import{at,1,1,name});unsigned i=0;for(auto v:args)endpoint.r[i++]=v;
            endpoint.r[15]=at;ipc.service(endpoint);at+=4;return endpoint.r[0];
        };
        auto path=[&](const char* text){std::memcpy(ipc.ptr(0x30000,uint32_t(std::strlen(text)+1),true),text,std::strlen(text)+1);return 0x30000u;};
        auto stopped=[&](auto&& operation){try{operation();}catch(const Fault&){return true;}return false;};
        auto dirent=[&]{std::memset(ipc.ptr(0x30400,0x160,true),0,0x160);return 0x30400u;};
        check(call("_sceIoMkdir",{path("ur0:shell"),6})==0&&call("_sceIoMkdir",{path("ur0:shell/whats_new"),6})==0,"SceShell creates its directories");
        const auto empty=call("_sceIoDopen",{path("ur0:shell/whats_new"),0});
        check(int(empty)>0&&k.directory_handles.contains(int(empty)),"an existing directory opens to a descriptor");
        check(call("_sceIoDread",{empty,dirent()})==0&&call("_sceIoDread",{empty,dirent()})==0&&
              std::all_of(ipc.ptr(0x30400,0x160),ipc.ptr(0x30400,0x160)+0x160,[](uint8_t b){return !b;}),"an empty exFAT directory has no \".\" or \"..\" and ends at once");
        check(call("_sceIoRmdir",{path("ur0:shell/whats_new")})==0x80010010u,"rmdir of a directory open through sceIoDopen is EBUSY");
        check(call("sceIoDclose",{empty})==0&&!k.directory_handles.contains(int(empty))&&call("_sceIoRmdir",{path("ur0:shell/whats_new")})==0,"dclose frees the descriptor and rmdir then succeeds");
        check(stopped([&]{call("_sceIoDread",{empty,dirent()});}),"a closed descriptor stops at the unaudited PUID error");
        // Slot order: "zz" is created before "aa" and listed first; a removed entry leaves a gap that is skipped.
        auto create=[&](const char* name){const auto fd=call("_sceIoOpen",{path(name),0x602,6,0});call("sceIoClose",{fd});};
        create("ur0:shell/zz");create("ur0:shell/gone");create("ur0:shell/aa");
        check(call("_sceIoRemove",{path("ur0:shell/gone")})==0,"a removed entry leaves its slots free");
        const auto listing=call("_sceIoDopen",{path("ur0:shell"),0});
        std::vector<std::string> names;
        for(int i=0;i<4&&call("_sceIoDread",{listing,dirent()})==1;i++){
            names.push_back(ipc.string(0x30458));
            if(names.back()=="zz")check(ipc.read(0x30400,4)==0x2006&&!ipc.read(0x30404,4)&&!ipc.read(0x30408,4)&&ipc.read(0x30410,2)==2000,
                                        "a file dirent carries st_mode, a cleared st_attr, its size and the exFAT generated time");
        }
        check((names==std::vector<std::string>{"zz","aa"}),"entries come in physical slot order without dot entries");
        check(call("_sceIoDread",{listing,dirent()})==0,"after the last entry the listing stays at its end");
        auto garbage=[&]{std::memset(ipc.ptr(0x30400,0x160,true),0xaa,0x160);return 0x30400u;};
        auto zero=[&](unsigned from,unsigned to){return std::all_of(ipc.ptr(0x30400+from,to-from),ipc.ptr(0x30400+from,to-from)+(to-from),[](uint8_t b){return !b;});};
        check(call("_sceIoDread",{listing,garbage()})==0&&zero(0,0x160),"the end clears the caller's dirent");
        const auto reread=call("_sceIoDopen",{path("ur0:shell"),0});
        check(call("_sceIoDread",{reread,garbage()})==1&&ipc.string(0x30458)=="zz"&&zero(0x40,0x58)&&zero(0x5b,0x160)&&call("sceIoDclose",{reread})==0,
              "an entry clears the bytes it does not fill");
        const auto file=call("_sceIoOpen",{path("ur0:shell/aa"),1,6,0});
        check(call("_sceIoDread",{file,dirent()})==0x80010014u&&call("sceIoDclose",{file})==0x80010014u&&k.writable_handles.contains(int(file)),
              "a file descriptor is ENOTDIR for dread and dclose and stays open");
        call("sceIoClose",{file});
        // exFAT takes '\\' for '/' when it looks a name up. No new entry gets such a name.
        const auto separated=call("_sceIoOpen",{path("ur0:shell\\aa"),1,6,0});
        check(!(separated>>31)&&call("sceIoClose",{separated})==0&&call("_sceIoOpen",{path("ur0:shell/no\\aa"),1,6,0})==0x80010002u,"a backslash separates names in a lookup");
        check(stopped([&]{call("_sceIoOpen",{path("ur0:shell\\new"),0x602,6,0});}),"a file is not created through a backslash");
        const auto opened=k.directory_handles.size();
        check(call("_sceIoDopen",{path("ur0:shell/missing"),0})==0x80010002u&&call("_sceIoDopen",{path("ur0:shell/missing/x"),0})==0x80010002u&&
              call("_sceIoDopen",{path("ur0:shell/aa"),0})==0x80010014u&&call("_sceIoDopen",{path("ur0:shell/aa/x"),0})==0x80010014u&&
              k.directory_handles.size()==opened,"FIOS returns the VFS open errors unchanged and leaves no descriptor");
        check(stopped([&]{call("_sceIoDopen",{path("ur0:"),0});}),"the mount root stops");
        k.directory_handles.at(int(listing)).owner=2;
        check(stopped([&]{call("sceIoDclose",{listing});}),"another process's directory descriptor stops");
        k.directory_handles.clear();capability=saved;k.ur0.reset();remove_tree(base);
    }
    {
        // D37 vd0 (FAT16 on sdstor0:int-lp-ign-vshdata) through the same IoFileMgr paths, with the SceShell ifstat.bin
        // sequence (0x8121494e load, 0x81214a0c save) and the D10 registry guard.
        namespace fs=std::filesystem;
        const auto base=fs::temp_directory_path()/("psvn-d37-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        auto make=[&](const char* name){fs::create_directories(base/name/"vd0");
            std::ofstream(base/name/"vd0.entries")<<"psvn-exfat-entries 3\nvolume fat16 virtual 0 47 512 1 40 1 1 64\nroot 0 0\nnext 1\n";return base/name/"vd0";};
        auto& k=*ipc.kernel_objects;k.vd0=WritableMount::open(make("one"),fold_ascii); // 0x30000 is mapped by the ur0 block
        auto& capability=k.processes.at(1).capability;const auto saved=capability;capability.emplace();(*capability)[0]=0x40;
        unsigned at=0x7800;
        auto call=[&](const char* name,std::initializer_list<uint32_t> args){
            ipc.imports.insert_or_assign(at,Import{at,1,1,name});unsigned i=0;for(auto v:args)endpoint.r[i++]=v;
            endpoint.r[15]=at;ipc.service(endpoint);at+=4;return endpoint.r[0];
        };
        auto path=[&](const char* text){std::memcpy(ipc.ptr(0x30000,std::strlen(text)+1,true),text,std::strlen(text)+1);return 0x30000u;};
        auto open=[&](const char* text,uint32_t flags){return call("_sceIoOpen",{path(text),flags,6,0});};
        auto stopped=[&](auto&& operation){try{operation();}catch(const Fault&){return true;}return false;};
        // Load on a first boot: nothing exists yet.
        check(open("vd0:network/ifstat.bin",1)==0x80010002u&&call("_sceIoRemove",{path("vd0:network/ifstat.bin")})==0x80010002u,"a first boot finds no saved statistics");
        check(call("_sceIoRmdir",{path("vd0:network/sub")})==0x80010002u&&call("_sceIoRmdir",{path("vd0:")})==0,"rmdir below a missing directory is ENOENT; no components is 0");
        // Save: mkdir mode 6, open WRONLY|CREAT|TRUNC|0x10000, three 64-byte writes, close.
        check(call("_sceIoMkdir",{path("vd0:network"),6})==0&&k.vd0->find({"network"})->short_name=="NETWORK","SceShell creates vd0:network itself");
        const auto fd=open("vd0:network/ifstat.bin",0x10602);
        for(int i=0;i<3;i++){std::memset(ipc.ptr(0x30800,0x40,true),0x10+i,0x40);check(call("sceIoWrite",{fd,0x30800,0x40})==0x40,"each 64-byte record is written");}
        check(call("sceIoClose",{fd})==0&&k.vd0->find({"network","ifstat.bin"})->size==192&&k.vd0->used_clusters()==2,"the 192-byte file is the Shell's own output");
        check(!fs::is_empty(base/"one"/"vd0"),"file contents live in the console's own vd0 directory");
        // getstat: FAT16 mode, size and DOS times (2000-01-01 from the uninstalled time hook).
        check(call("_sceIoGetstat",{path("vd0:network/ifstat.bin"),0x30300})==0&&ipc.read(0x30300,4)==0x2006&&ipc.read(0x30308,4)==192
              &&ipc.read(0x30310,2)==2000&&ipc.read(0x30320,2)==2000&&!ipc.read(0x30326,4),"getstat reports the FAT16 file");
        check(call("_sceIoGetstat",{path("vd0:NETWORK"),0x30300})==0&&ipc.read(0x30300,4)==0x1006&&ipc.read(0x30308,4)==512,"a directory's size is its cluster chain");
        // ud0 (sdstor0:int-lp-ign-updater) is a separate volume: SceShell creates PSP2UPDATE in an empty one.
        k.ud0=WritableMount::open(make("updater"),fold_ascii);
        check(call("_sceIoGetstat",{path("ud0:/PSP2UPDATE"),0x30300})==0x80010002u&&call("_sceIoMkdir",{path("ud0:/PSP2UPDATE"),6})==0
              &&call("_sceIoGetstat",{path("ud0:/PSP2UPDATE"),0x30300})==0&&ipc.read(0x30300,4)==0x1006&&!k.vd0->find({"PSP2UPDATE"}),"ud0 keeps its own directories");
        k.ud0.reset();
        // D53: tm0 (sdstor0:int-lp-ign-vtrm) keeps the Shell's launch list and answers for nothing else.
        k.tm0=WritableMount::open(make("vtrm"),fold_ascii);
        check(call("_sceIoGetstat",{path("tm0:teleport/force.dat"),0x30300})==0x80010002u&&call("_sceIoMkdir",{path("tm0:teleport"),6})==0
              &&call("_sceIoGetstat",{path("tm0:teleport"),0x30300})==0&&ipc.read(0x30300,4)==0x1006&&!k.vd0->find({"teleport"}),"tm0 keeps the launch list directory");
        for(const char* other:{"tm0:utoken/utoken.dat","tm0:"}){
            bool stopped=false;try{call("_sceIoGetstat",{path(other),0x30300});}catch(const Fault&){stopped=true;}
            check(stopped,"other tm0 paths stop instead of reading as absent");
        }
        k.tm0.reset();
        // Reload on the next boot.
        k.vd0=WritableMount::open(base/"one"/"vd0",fold_ascii);
        const auto reader=open("vd0:network/ifstat.bin",1);
        check(call("sceIoRead",{reader,0x30900,0x40})==0x40&&ipc.read(0x30900,1)==0x10&&call("sceIoRead",{reader,0x30900,0x40})==0x40&&ipc.read(0x30900,1)==0x11,
              "a restart reads back what the Shell saved");
        call("sceIoClose",{reader});
        check(call("_sceIoRmdir",{path("vd0:network/ifstat.bin")})==0x80010014u,"rmdir of a file is ENOTDIR");
        k.vd0->make_directory({"network","sub"},6,1);k.vd0->create_file({"network","sub","x"},6,1);
        check(call("_sceIoRmdir",{path("vd0:network/sub")})==0x8001005au,"rmdir of a non-empty directory is ENOTEMPTY");
        check(call("_sceIoRemove",{path("vd0:network/sub/x")})==0&&call("_sceIoRmdir",{path("vd0:network/SUB")})==0&&!k.vd0->find({"network","sub"})
              &&k.vd0->used_clusters()==2,"an emptied directory is removed and its cluster freed");
        // devctl 0x3001 on vd0: heap bytes, free bytes, cluster size.
        ipc.write(0x30500,0,4);ipc.write(0x30504,0x30400,4);ipc.write(0x30508,0x18,4);
        check(call("_sceIoDevctl",{path("vd0:"),0x3001,0,0x30500})==0&&ipc.read(0x30400,4)==40*512&&ipc.read(0x30408,4)==38*512&&ipc.read(0x30410,4)==512,
              "devctl 0x3001 reports the FAT16 heap");
        ipc.write(0x30400,0xaaaaaaaa,4);k.media_empty=std::set<std::string>{"mcd"};
        check(call("_sceIoDevctl",{path("ux0:"),0x3001,0,0x30500})==0x80010013u&&ipc.read(0x30400,4)==0xaaaaaaaau,"devctl on an empty card slot is ENODEV and copies nothing");
        // D10 owns the registry: every spelling of vd0:registry stops, also as a rename target.
        for(const char* name:{"vd0:registry","vd0:REGISTRY/system.ireg","vd0:Registry/x","vd0:network/../registry"}){
            check(stopped([&]{open(name,1);})&&stopped([&]{call("_sceIoMkdir",{path(name),6});})&&stopped([&]{call("_sceIoGetstat",{path(name),0x30300});}),
                  "direct vd0:registry access stops");
        }
        check(stopped([&]{std::memcpy(ipc.ptr(0x30100,19,true),"vd0:registry/x.bin",19);call("_sceIoRename",{path("vd0:network/ifstat.bin"),0x30100});})
              &&k.vd0->find({"network","ifstat.bin"}),"a rename into vd0:registry stops with nothing changed");
        check(!k.vd0->find({"registry"})&&!fs::exists(base/"one"/"registry"),"no second registry representation is created");
        // An 8.3 alias would resolve to another entry: it stops instead of reaching it under another key.
        k.vd0->create_file({"network","longfilename.bin"},6,1);
        check(stopped([&]{open("vd0:network/LONGFI~1.BIN",1);})&&stopped([&]{call("_sceIoMkdir",{path("vd0:network/longfi~1.bin"),6});}),"a lookup through an 8.3 alias stops");
        // Consoles are isolated; an interrupted transaction is rolled back on the next boot.
        check(WritableMount::open(make("two"),fold_ascii).entries.empty(),"another console starts with its own empty vd0");
        {
            static int crash_at;crash_at=2;
            WritableMount::checkpoint=[](int stage){if(stage==crash_at)throw Fault("simulated termination");};
            const bool interrupted=stopped([&]{open("vd0:network/ifstat.bin",0x602);});
            WritableMount::checkpoint=nullptr;
            k.vd0=WritableMount::open(base/"one"/"vd0",fold_ascii);
            check(interrupted&&k.vd0->find({"network","ifstat.bin"})->size==192&&!fs::exists(base/"one"/"vd0.journal"),"an interrupted truncation is rolled back on the next boot");
        }
        capability=saved;k.vd0.reset();remove_tree(base);
    }
    ipc.imports.emplace(0x3208,Import{0x3208,1,1,"_sceAppMgrDeclareShellProcess2"});
    auto declare_shell=[&](uint32_t name=0x1600,uint32_t option=0x1200){endpoint.r[15]=0x3208;endpoint.r[0]=name;endpoint.r[1]=option;ipc.service(endpoint);return endpoint.r[0];};
    auto& apps=*ipc.kernel_objects;
    std::memset(ipc.ptr(0x1600,32,true),'x',32);
    check(declare_shell()==0x8002710bu&&!apps.shell_pid,"unterminated shell name is rejected before checking authority");
    std::memcpy(ipc.ptr(0x1600,10,true),"NPXS19999",10);
    apps.processes.at(1).auth_id=0x2800000000000002ull;
    check(declare_shell()==0x8080201fu&&!apps.shell_pid&&!apps.shell_watchdog,"shell permission checks the entire original authority ID without changing state");
    apps.processes.at(1).auth_id=0x2800000000000001ull;
    blocked=false;try{declare_shell(0x1600,0);}catch(const Fault&){blocked=true;}
    check(blocked&&!apps.shell_pid,"shell option copy validates memory before mutating the application table");
    check(declare_shell()==0&&apps.shell_pid==1,"original shell declaration succeeds once");
    auto& shell=*apps.applications[0];auto& active=*apps.running_applications[0];
    check(shell.id==0x1002&&shell.type==0x12&&shell.pid==1&&shell.name=="NPXS19999"&&active.id==shell.id&&active.pid==1&&active.name==shell.name&&active.flags==1,"declaration fills the actual reserved application and running-list slots");
    check(apps.display_owner==std::array<std::array<int,2>,2>{{{-1,1},{-1,1}}}&&apps.audio_adopt_mode==1&&apps.foreground==std::array<int32_t,7>{1,-1,-1,1,0,-1,0},"first foreground adopts both overlay planes, clears base owners and adopts audio for the sole shell");
    check(apps.shell_render_port==1,"first foreground update sets render port 1");apps.shell_render_port=0;
    ipc.imports.emplace(0x3204,Import{0x3204,1,1,"sceAppMgrRestoreDisplaySettingForShell"});
    auto restore_display=[&](){endpoint.r[15]=0x3204;ipc.service(endpoint);return endpoint.r[0];};
    apps.display_owner.fill({99,99});apps.processes.at(1).auth_id=0x2800000000000002ull;
    check(restore_display()==0x8080201cu&&apps.display_owner[0][0]==99,"display restoration checks complete shell authority before changing owners");
    apps.processes.at(1).auth_id=0x2800000000000001ull;apps.shell_pid.reset();
    check(restore_display()==0x8080201cu,"display restoration requires a registered shell even with its original authority");
    apps.shell_pid=1;apps.audio_adopt_mode=77;
    check(restore_display()==0&&apps.display_owner==std::array<std::array<int,2>,2>{{{-1,1},{-1,1}}}&&apps.audio_adopt_mode==77,"restoration reapplies both heads' cached base/overlay owners without replaying an unchanged audio foreground transition");apps.audio_adopt_mode=1;
    check(apps.shell_render_port==1,"display restoration reapplies render port 1");
    auto refreshed=apps.shell_watchdog->refreshed;
    check(declare_shell()==0x8080201fu&&apps.shell_watchdog->refreshed==refreshed,"duplicate declaration preserves entries and watchdog timestamp");
    std::memset(ipc.ptr(0x1500,128,true),0xaa,128);
    {
        std::array<uint8_t,128> expected{};
        auto put=[&](std::size_t offset,uint32_t value){std::memcpy(expected.data()+offset,&value,4);};
        std::memcpy(expected.data()+0xc,"NPXS19999",9);put(0x30,0x1002);put(0x34,1);put(0x38,1);expected[0x71]=2;put(0x78,1);
        check(app_status()==0&&std::memcmp(ipc.ptr(0x1500,128),expected.data(),128)==0,"shell status follows the reset and declared slot fields");
        auto& capability=apps.processes.at(1).capability;
        const auto saved=capability;capability.emplace();
        constexpr uint32_t name=0x1600;
        std::memset(ipc.ptr(name,32,true),'A',32);
        check(app_status(name)==0x8002710bu&&!std::memcmp(ipc.ptr(0x1500,128),expected.data(),128),"unterminated application name fails before permission and copyout");
        ipc.write(name+31,0,1);
        const std::array<uint8_t,128> zeros{};
        check(app_status(name,0)==0x8080201cu&&app_status(name)==0x8080201cu&&!std::memcmp(ipc.ptr(0x1500,128),zeros.data(),128),"named lookup checks permission before output and copies zero status on denial");
        capability->at(0)=0x40;
        std::memcpy(ipc.ptr(name,10,true),"NPXS19999",10);
        check(app_status(name,0)==0x80802016u&&app_status(name)==0&&!std::memcmp(ipc.ptr(0x1500,128),expected.data(),128),"system program resolves the declared name to the same status");
        ipc.write(name,'n',1);
        check(app_status(name)==0x80802012u&&!std::memcmp(ipc.ptr(0x1500,128),zeros.data(),128),"name comparison is case-sensitive and clears status on miss");
        ipc.write(name,0,1);
        check(app_status(name)==0x80802012u,"an empty name does not select the caller by PID");
        ipc.write(name,'N',1);capability=saved;
    }
    {
        // AppMgr 3.74 AppDataMount 0x81033cdc: the 16-byte name is copied out on failure as well.
        ipc.imports.emplace(0x3b00,Import{0x3b00,1,1,"_sceAppMgrAppDataMount"});
        auto mount=[&](uint32_t id,uint32_t out){std::memset(ipc.ptr(0x1500,16,true),0xaa,16);endpoint.r[15]=0x3b00;endpoint.r[0]=id;endpoint.r[1]=out;ipc.service(endpoint);return endpoint.r[0];};
        auto zeroed=[&]{return std::all_of(ipc.ptr(0x1500,16),ipc.ptr(0x1500,16)+16,[](uint8_t v){return v==0;});};
        check(mount(0x68,0x1500)==0x80800001u&&zeroed()&&mount(0x69,0)==0x80800001u,"ids outside the accepted mask and a null output are rejected");
        apps.media_empty=std::set<std::string>{"mcd","gcd"};
        check(mount(0x69,0x1500)==0x80010013u&&zeroed(),"music0 fails at the mkdir of ux0:music while the card slot is empty");
        apps.media_empty.reset();blocked=false;try{mount(0x69,0x1500);}catch(const Fault&){blocked=true;}
        check(blocked,"an undeclared card slot stops before any PFS mount");
    }
    apps.applications[0]->type=0x20;blocked=false;try{app_status();}catch(const Fault&){blocked=true;}
    check(blocked,"other registered application layouts still stop");apps.applications[0]->type=0x12;
    check_shell_watchdog(ipc,refreshed+15000000);check_shell_watchdog(ipc,refreshed+30000000);
    check(apps.shell_watchdog->next_check==refreshed+45000000,"watchdog checks the 15-second cadence and permits exactly 30 seconds");
    blocked=false;try{check_shell_watchdog(ipc,refreshed+45000000);}catch(const Fault& e){blocked=std::string(e.what()).find("SceAppMgrShellWatchDog")!=std::string::npos;}
    check(blocked,"unrefreshed retail shell stops explicitly on watchdog expiry");
    {
        auto app_call=[&](uint32_t nid,uint32_t arg){
            ipc.imports.insert_or_assign(0x3800,Import{0x3800,0x8af17416,nid,"SceAppMgr"});
            endpoint.r[15]=0x3800;endpoint.r[0]=arg;ipc.service(endpoint);return endpoint.r[0];
        };
        constexpr uint32_t orientation=0x75876896,count=0xfb67babd,receive=0xe0dadf51;
        check(!app_call(orientation,1)&&!app_call(orientation,3)&&shell.recommended_orientation_active==3&&
              apps.shell_events.size()==1,"orientation stores raw value and coalesces notifications");
        constexpr uint32_t get_orientation=0x37e94672,set_orientation=0x10e23253;
        auto& capability=apps.processes.at(1).capability;
        const auto saved=capability;
        capability.emplace();
        ipc.write(0x1500,42,4);
        check(app_call(get_orientation,0x1500)==0x8080201f&&ipc.read(0x1500,4)==0,"orientation denial clears output");
        constexpr uint32_t pending_count=0x3eeec172,receive_app=0xa90546f4;
        check(app_call(pending_count,0)==0x8080201fu,"application count checks permission first");
        (*capability)[0]=0x40;
        ipc.write(0x1504,42,4);
        check(app_call(pending_count,0)==0x80802016u&&!app_call(pending_count,0x1500)&&ipc.read(0x1500,4)==0&&ipc.read(0x1504,4)==42,
              "a shell notification is not a pending application event and count copies one word");
        shell.pending_events={1,0,0,0,0,2,1};
        check(!app_call(pending_count,0x1500)&&ipc.read(0x1500,4)==3,"each nonzero event field counts once");
        for(auto code:{0x10000001u,0x10000102u,0x20000010u}){
            check(!app_call(receive_app,0x1500)&&ipc.read(0x1500,4)==code&&ipc.read(0x1504,4)==0xffffffffu,
                  "application events are consumed in field order");
        }
        check(app_call(receive_app,0x1500)==0x80802020u&&!ipc.read(0x1500,4)&&!ipc.read(0x1504,4)&&apps.shell_events.size()==1,
              "empty application event copy clears output without consuming the shell queue");
        (*capability)[0]=0;
        check(app_call(set_orientation,0)==0x80802002&&app_call(set_orientation,5)==0x80802002&&
              app_call(set_orientation,1)==0x8080201f,"orientation range precedes privilege check");
        (*capability)[0]=0x40;
        check(!app_call(set_orientation,4)&&shell.shell_orientation==4&&shell.recommended_orientation_active==3&&
              apps.shell_events.size()==1,"orientation changes coalesce with activation");
        check(app_call(get_orientation,0)==0x80802016&&!app_call(get_orientation,0x1500)&&
              ipc.read(0x1500,4)==1,"global orientation is independent of activation");
        // sceAppMgrIsPidShellAndCrashed 0x81009cec: no caller check; the running declared shell (state 0x10) is not crashed.
        constexpr uint32_t crashed=0xc648ea9b;
        capability.emplace();
        check(!app_call(crashed,uint32_t(*apps.shell_pid))&&!app_call(crashed,77)&&!app_call(crashed,0xffffffffu),"a running shell and other pids are not a crashed shell");
        (*capability)[0]=0x40;
        {
            // _sceAppMgrSetBgmProxyApp 0x810358b4: title copy, then privilege, then the caller's running entry.
            constexpr uint32_t title=0x1680;
            auto proxy=[&](uint32_t name){endpoint.r[1]=0x1500;return app_call(0xf6b093bcu,name);};
            auto& entry=apps.running_applications[0];
            std::memset(ipc.ptr(title,32,true),'A',32);(*capability)[0]=0;
            check(proxy(title)==0x8002710bu&&entry->bgm_proxy.empty(),"an unterminated proxy title fails before the privilege check");
            std::memcpy(ipc.ptr(title,10,true),"NPXS19998",10);
            check(proxy(title)==0x8080201fu&&entry->bgm_proxy.empty(),"only a system program names a BGM proxy");
            (*capability)[0]=0x40;
            check(!proxy(title)&&entry->bgm_proxy=="NPXS19998","the proxy title is kept on the caller's entry");
            check(!proxy(0)&&entry->bgm_proxy.empty(),"a null title clears the proxy");
            const auto removed=std::exchange(entry,std::nullopt);
            check(proxy(title)==0x80802012u,"a caller without a running entry is not found");
            entry=removed;
        }
        auto resolve=[&](int id){return app_call(0x332c9d98u,uint32_t(id));};
        check(resolve(0x1002)==0x1002&&resolve(0x2002)==~0u&&resolve(0)==~0u&&resolve(42)==~0u,
              "direct lookup requires a matching full ID within the slot table");
        check(resolve(-1)==~0u&&resolve(-2)==0x1002&&resolve(-3)==~0u&&resolve(-4)==~0u&&resolve(-5)==0x1002&&resolve(-6)==0x1002,
              "only designated aliases fall back to the sole shell");
        apps.applications[1]=KernelObjects::Application{0x1004,0x11,3,"other",{}};
        apps.applications[2]=KernelObjects::Application{0x1006,0x12,5,"target",{}};
        check(resolve(-4)==0x1006&&resolve(-6)==0x1006&&resolve(0x1004)==0x1004,"non-shell selectors scan by type in table order");
        check(resolve(-3)==0x1004&&resolve(-5)==0x1006,"selectors -3 and -5 find applications of the game class");
        apps.applications[1]->application_class=apps.applications[2]->application_class=0;
        check(resolve(-3)==~0u&&resolve(-5)==0x1002&&resolve(-6)==0x1006,"a system application is skipped by -3 and leaves -5 to the shell");
        apps.applications[1].reset();apps.applications[2].reset();
        {
            // AppMgr 3.74 0x81020da0 and 0x81019b84: what the Shell asks before it starts an application.
            auto ask=[&](uint32_t nid,uint32_t path,uint32_t a,uint32_t b,uint32_t option){
                ipc.imports.insert_or_assign(0x3810,Import{0x3810,0x8af17416,nid,"SceAppMgr"});
                Cpu q;q.r[0]=path;q.r[1]=a;q.r[2]=b;q.r[3]=option;q.r[15]=0x3811;ipc.service(q);return q.r[0];
            };
            constexpr uint32_t save=0x6c52a377,licence=0x15d7ca34;
            auto text=[&](const char* value){std::memcpy(ipc.ptr(0x1500,uint32_t(std::strlen(value)+1),true),value,std::strlen(value)+1);};
            text("vs0:app/NPXS10015");ipc.write(0x1700,0x1600,4);
            std::memset(ipc.ptr(0x1600,0x74,true),0xaa,0x74);
            check(ask(save,0x1500,0x1720,0,0x1700)==0x8080000bu&&!ipc.read(0x1618,4)&&ipc.read(0x161c,1)==0xaa,
                  "a system application has no save data to report");
            check(ask(save,0,0x1720,0,0x1700)==0x80800001u,"save data needs a path");
            apps.vs0["app/npxs10015/eboot.bin"].executable=true;
            std::memset(ipc.ptr(0x1600,0x74,true),0xaa,0x74);
            check(ask(licence,0x1500,0x1600,0x1700,0)==0x80800004u&&!ipc.read(0x166c,4)&&ipc.read(0x1670,1)==0xaa,
                  "a system application has no licence directory");
            check(ask(licence,0x1500,0,0x1700,0)==0x80800001u,"the licence query needs an output");
            text("NPXS10015");check(ask(licence,0x1500,0x1600,0x1700,0)==0x8080000cu,"the licence query needs a device");
            text("ux0:app/TEST00001");
            for(const uint32_t nid:{save,licence}){
                blocked=false;try{ask(nid,0x1500,0x1600,nid==save?0:0x1700,0x1700);}catch(const Fault&){blocked=true;}
                check(blocked,"installed games are not answered without their files");
            }
            apps.vs0.clear();
            const auto auth=std::exchange(apps.processes.at(1).auth_id,0x2800000000008005ull);
            check(ask(save,0x1500,0x1720,0,0x1700)==0x80800009u,"save data queries need one of three system programs");
            apps.processes.at(1).auth_id=auth;
        }
        constexpr uint32_t bgm=0x3f7b9bb5;
        std::memset(ipc.ptr(0x1500,33,true),0xaa,33);
        auto& auth=apps.processes.at(1).auth_id;
        auth=0x2800000000000002ull;
        check(resolve(-2)==0x8080201fu,"application ID lookup requires shell authority");
        check(app_call(bgm,0)==0x80802016u&&ipc.read(0x1500,1)==0xaa,"null BGM output fails before shell authorization");
        check(app_call(bgm,0x1500)==0x8080201fu&&ipc.read(0x1500,4)==0&&ipc.read(0x151c,4)==0&&ipc.read(0x1520,1)==0xaa,
              "denied BGM query copies a cleared 32-byte temporary");
        auth=0x2800000000000001ull;apps.shell_pid.reset();
        check(app_call(bgm,0x1500)==0x8080201fu,"BGM requires a registered shell even with its original authority");
        apps.shell_pid=1;std::memset(ipc.ptr(0x1500,32,true),0xaa,32);
        auto owner=[&](uint32_t pid,uint32_t priority,uint32_t id){
            return !app_call(bgm,0x1500)&&ipc.read(0x1500,4)==pid&&ipc.read(0x1504,4)==priority&&!ipc.read(0x1508,4)&&ipc.read(0x150c,4)==id;};
        check(owner(1,0,0x1002)&&ipc.read(0x1510,4)==0&&ipc.read(0x151c,4)==0&&ipc.read(0x1520,1)==0xaa,
              "the sole shell owns BGM without a request and the byte past the state is preserved");
        {
            // AppMgr 0x81007154..0x81007450 store a request in the caller's running entry; 0x810064c4 picks the owner.
            auto& entries=apps.running_applications;const auto saved=entries;const auto front=apps.foreground;
            constexpr uint32_t acquire=0xafceab96,music=0x44ec36fa,chosen=0xaaed7419,release=0xf3717e37;
            entries[1]=KernelObjects::RunningApplication{0x1004,3,"NPXS19997",1};
            check(owner(1,0,0x1002),"an active background application does not take BGM by itself");
            apps.foreground[2]=3;
            check(owner(3,0,0x1004),"the foreground application owns BGM without a request");
            check(!app_call(acquire,0)&&owner(1,0x100,0x1002)&&!app_call(music,0)&&owner(1,0x82,0x1002)&&
                  !app_call(chosen,0x7fffffff)&&owner(1,0x7fffffff,0x1002),"a request outranks the foreground");
            entries[1]->bgm_priority=0x7fffffff;check(owner(1,0x7fffffff,0x1002),"the first of two equal requests wins");
            ipc.imports.insert_or_assign(0x3808,Import{0x3808,0x438bb957,0x12fb1767,"sceAudioOutGetAdopt"});
            auto adopted=[&](uint32_t type){endpoint.r[0]=type;endpoint.r[15]=0x3808;ipc.service(endpoint);return endpoint.r[0];};
            check(adopted(0)==1&&adopted(1)==1&&!adopted(2)&&!adopted(3)&&adopted(4)==0xc026000au,"the owner holds MAIN and BGM and no chat holds VOICE");
            entries[0]->bgm_priority=0x81;check(adopted(0)==1&&!adopted(1),"a lower request loses BGM and keeps the Shell's MAIN ports");check(owner(3,0x7fffffff,0x1004),"the highest request wins");
            entries[1]->flags=0;check(owner(1,0x81,0x1002),"an inactive entry has no request");
            entries[1]->flags=1;entries[1]->bgm_proxy="shell-title";entries[0]->name="shell-title";
            check(owner(1,0x81,0x1002),"a proxy hands the port and its own priority over");
            entries[0]->bgm_proxy="NPXS19997";check(owner(3,0x7fffffff,0x1004),"a proxy cycle keeps the requesting entry");
            entries[0]->bgm_proxy.clear();entries[1]->bgm_proxy="NPXS00000";check(owner(3,0x7fffffff,0x1004),"an absent proxy title is ignored");
            check(app_call(chosen,0x80000000u)==0x8080201au&&!app_call(release,0)&&!entries[0]->bgm_priority,"negative priorities are refused and release clears the request");
            const auto caps=(*capability)[0];(*capability)[0]=0;
            check(app_call(chosen,1)==0x8080201fu&&app_call(music,0)==0x8080201fu&&!app_call(acquire,0)&&entries[0]->bgm_priority==0x100,
                  "only the plain acquisition is open to every program");
            (*capability)[0]=caps;entries=saved;apps.foreground=front;
        }
        auto audio_in=[&](uint32_t arg){
            ipc.imports.insert_or_assign(0x3800,Import{0x3800,0xf8dc61a3,0x1dfe7698,"SceAudioIn"});
            endpoint.r[15]=0x3800;endpoint.r[0]=arg;ipc.service(endpoint);return endpoint.r[0];
        };
        check(audio_in(1)==1&&audio_in(1)==1&&audio_in(2)==0,"AudioIn reports the updated flags on each command");
        apps.audio_in_flags=0x100;
        check(audio_in(1)==0x101&&audio_in(7)==7&&apps.audio_in_flags==0x101&&audio_in(2)==0x100,
              "AudioIn preserves other flags and passes unknown commands through");
        apps.audio_in_flags=0;
        constexpr uint32_t send_request=0xf42e27ad,receive_request=0x21a86141;
        auto send_notification=[&](uint32_t tag,uint32_t wait=0){
            ipc.write(0x1500,0,4);ipc.write(0x153c,tag,4);endpoint.r[1]=wait;return app_call(send_request,0x1500);
        };
        check(app_call(send_request,0)==0x80802016u&&app_call(send_request,0x1500)==0x8080201au,
              "notification pointer and type checks precede the registry gate");
        check(!send_notification(1)&&app_call(receive_request,0)==0x80802016u&&
              app_call(receive_request,0x1500)==0x80802024u&&ipc.read(0x153c,4)==0,
              "disabled notifications leave the FIFO empty and poll copies a cleared temporary");
        apps.registry["/CONFIG/SHELL/trc_check_notify"]=1;
        for(unsigned i=1;i<=5;i++)check(!send_notification(i),"nonblocking notification send");
        blocked=false;try{send_notification(6,1);}catch(const Fault&){blocked=true;}
        check(blocked&&apps.notification_requests.size()==4,"blocking send on a full FIFO stops without losing pending requests");
        auth=0x2800000000000002ull;
        check(app_call(receive_request,0)==0x8080201cu&&app_call(receive_request,0x1500)==0x8080201cu&&
              !ipc.read(0x153c,4),"only the registered shell may consume notifications");
        auth=0x2800000000000001ull;
        ipc.write(0x1540,0xaa,1);
        for(unsigned i=1;i<=4;i++)check(!app_call(receive_request,0x1500)&&ipc.read(0x153c,4)==i&&
              ipc.read(0x1540,1)==0xaa,"notification requests preserve FIFO order and exact payload bounds");
        check(app_call(receive_request,0x1500)==0x80802024u&&apps.shell_events.size()==1,
              "full nonblocking sends are discarded and notification polls leave shell events intact");
        apps.registry.erase("/CONFIG/SHELL/trc_check_notify");
        constexpr uint32_t app_mgr_state=0x55c60d20;
        std::memset(ipc.ptr(0x1500,0x81,true),0xaa,0x81);
        check(app_call(app_mgr_state,0)==0x80802016&&ipc.read(0x1500,4)==0xaaaaaaaa,"AppMgr state rejects null before privilege");
        check(!app_call(app_mgr_state,0x1500)&&ipc.read(0x1500,4)==0&&ipc.read(0x1504,4)==0&&ipc.read(0x1508,4)==~0u&&
              ipc.read(0x150c,4)==0&&ipc.read(0x1510,4)==1&&ipc.read(0x1514,4)==0&&ipc.read(0x157c,4)==0&&ipc.read(0x1580,1)==0xaa,
              "sole-shell AppMgr state: module-init block with shared orientation and audio routing 0");
        constexpr uint32_t chat=0x3e1fab92;
        (*capability)[0]=0x10;
        check(!app_call(chat,7)&&apps.prioritize_system_chat==7,"non-game permission stores the raw chat priority");
        (*capability)[0]=0x20;
        check(app_call(chat,0)==0x8080201fu&&apps.prioritize_system_chat==7,"chat priority denial preserves state");
        (*capability)[0]=0x40;
        check(!app_call(app_mgr_state,0x1500)&&ipc.read(0x1500,4)==7&&!app_call(chat,0)&&
              !app_call(app_mgr_state,0x1500)&&ipc.read(0x1500,4)==0&&apps.audio_adopt_mode==1,
              "system chat changes appear in AppMgr state and preserve sole-shell audio");
        apps.recommended_orientation=2;
        check(!app_call(app_mgr_state,0x1500)&&ipc.read(0x1510,4)==2,"AppMgr state reads the shared recommended orientation");
        apps.recommended_orientation=1;
        constexpr uint32_t impose=0x2163759a;
        check(!app_call(impose,1)&&apps.foreground==std::array<int32_t,7>{1,-1,-1,1,1,-1,0}&&!app_call(app_mgr_state,0x1500)&&ipc.read(0x1504,4)==1&&!ipc.read(0x1514,4)&&
              !app_call(impose,2)&&apps.foreground==std::array<int32_t,7>{1,-1,-1,1,0,-1,1}&&apps.input_owner()==1&&!app_call(app_mgr_state,0x1500)&&!ipc.read(0x1504,4)&&ipc.read(0x1514,4)==1&&
              app_call(impose,3)==0x80802002u&&apps.impose_mute&&!app_call(impose,0)&&apps.foreground==std::array<int32_t,7>{1,-1,-1,1,0,-1,0},"the impose states steer the foreground's touch and controls");
        check(!app_call(0xd16b91b5,5)&&apps.impose_input==5&&apps.foreground[4]==1&&!app_call(0xd16b91b5,0)&&!apps.impose_input,"the first impose service stores the raw word");
        apps.back_render_port=0x1002;apps.running_applications[0]=KernelObjects::RunningApplication{0x1002,1,"shell",1};
        check(!app_call(0xd9bcc50c,0)&&!app_call(0xb0ecb9c2,0)&&apps.foreground[1]==1&&!app_call(0xb0ecb9c2,1)&&apps.power_save_mode==1&&
              apps.foreground[1]==-1&&!app_call(0xb0ecb9c2,0)&&apps.foreground[1]==1,"power save mode takes the back plane from its owner");
        apps.back_render_port=-1;app_call(0xb0ecb9c2,0);
        {const auto auth=apps.processes.at(1).auth_id;apps.processes.at(1).auth_id=0x2800000000000002ull;
         check(app_call(0xb0ecb9c2,0)==0x8080201cu&&app_call(0xd9bcc50c,0)==0x8080201cu,"only the shell sets the power save mode");apps.processes.at(1).auth_id=auth;}
        apps.running_applications[1]=KernelObjects::RunningApplication{0x1003,2,"other",0};blocked=false;
        try{app_call(chat,1);}catch(const Fault&){blocked=true;}
        check(blocked&&!apps.prioritize_system_chat,"a second application stops before changing chat priority");
        blocked=false;
        try{app_call(app_mgr_state,0x1500);}catch(const Fault& e){blocked=std::string(e.what()).find("audio routing")!=std::string::npos;}
        check(blocked,"AppMgr state with another application stops on unaudited routing");
        check(owner(1,0,0x1002),"an inactive second application does not change the BGM owner");
        apps.running_applications[1].reset();
        (*capability)[0]=0;std::memset(ipc.ptr(0x1500,0x80,true),0xaa,0x80);
        check(app_call(app_mgr_state,0x1500)==0x8080201f&&ipc.read(0x1508,4)==0&&ipc.read(0x157c,4)==0,"AppMgr state denial still copies the zeroed temporary");
        capability=saved;
        apps.shell_watchdog->refreshed=~uint64_t(0);
        apps.processes.at(1).auth_id=0x2800000000000002ull;
        check(app_call(count,0)==0x8080201f&&app_call(receive,0x1500)==0x8080201f&&
              apps.shell_watchdog->refreshed==~uint64_t(0),"unauthorized listener cannot refresh or consume");
        apps.processes.at(1).auth_id=0x2800000000000001ull;
        check(app_call(count,0)==1&&apps.shell_watchdog->refreshed==ipc.microseconds,"event count refreshes watchdog");
        std::memset(ipc.ptr(0x1500,65,true),0xaa,65);
        check(app_call(receive,0)==0x80802016&&!app_call(receive,0x1500)&&ipc.read(0x1500,4)==0x11&&
              ipc.read(0x153c,4)==0&&ipc.read(0x1540,1)==0xaa,"receive copies one full Shell event");
        check(app_call(receive,0x1500)==0x80802015&&ipc.read(0x1500,4)==0,"empty queue copies cleared payload");
    }
    apps.shell_watchdog.reset();
    ipc.imports.emplace(0x320c,Import{0x320c,1,1,"sceAppMgrSetDisplayMergeConf"});
    auto merge_conf=[&](uint32_t setting,uint32_t alpha){endpoint.r[15]=0x320c;endpoint.r[0]=setting;endpoint.r[1]=alpha;ipc.service(endpoint);return endpoint.r[0];};
    check(merge_conf(128,257)==0x80290001u&&apps.appmgr_merge_conf==std::array<uint32_t,2>{128,257}&&!apps.display_merge_configured,"AppMgr caches even a configuration that Display rejects before updating IFTU state");
    check(merge_conf(128,257)==0&&!apps.display_merge_configured,"identical retry preserves the original AppMgr cache behavior without inventing a display update");
    check(merge_conf(128,256)==0&&apps.display_merge_conf[0]==std::array<uint32_t,2>{128,256}&&apps.display_merge_conf[1]==apps.display_merge_conf[0],"original shell merge configuration updates both destinations");
    ipc.framebuffer=0x1000;ipc.pitch=ipc.width=ipc.height=1;blocked=false;
    try{ipc.present();}catch(const Fault& e){blocked=std::string(e.what()).find("IFTU")!=std::string::npos;}
    check(blocked&&ipc.scanout.empty(),"unaudited merge composition cannot silently display an unmerged layer");
    ipc.framebuffer=ipc.pitch=ipc.width=ipc.height=0;
    ipc.imports.emplace(0x32ec,Import{0x32ec,0x5ed8f994,0x7a8cb78e,"_sceDisplaySetFrameBufInternal"});
    auto submit=[&](uint32_t head,uint32_t address){
        ipc.write(0x1804,address,4);endpoint.r[15]=0x32ec;endpoint.r[0]=head;endpoint.r[1]=1;endpoint.r[2]=0x1800;endpoint.r[3]=0x1820;
        ipc.service(endpoint);return endpoint.r[0];};
    ipc.write(0x1800,24,4);ipc.write(0x1808,2,4);ipc.write(0x180c,0,4);ipc.write(0x1810,1,4);ipc.write(0x1814,2,4);
    ipc.write(0x1820,1,4);ipc.write(0x1824,24,4);ipc.microseconds=16666;
    ipc.imports.emplace(0x32ee,Import{0x32ee,0x35c5acd4,0x9038c55c,"vshDisplayRegisterFrameBufCallback"});
    auto register_frame=[&](uint32_t uid){endpoint.r[15]=0x32ee;endpoint.r[0]=uid;ipc.service(endpoint);return endpoint.r[0];};
    auto& display_cap=apps.processes.at(1).capability;const auto saved_display_cap=display_cap;
    display_cap.emplace();
    const auto first_listener=create_callback(0x1600,0,0x8001),frame_listener=create_callback(0x1600,0,0x8001);
    check(register_frame(frame_listener)==0x80010058u&&!apps.framebuffer_callback[0],"framebuffer callback requires a system process");
    display_cap->at(0)=0x40;
    check(register_frame(0)==0xc0024501u&&register_frame(uint32_t(ipc.current))==0x800280a1u,"VshBridge distinguishes failed UID conversion from a non-callback thread");
    check(!register_frame(first_listener)&&!register_frame(frame_listener)&&!apps.callbacks.at(int(frame_listener)).notify_count,"registration replaces the panel listener without notifying");
    check(!merge_conf(2,256)&&!submit(0,0x1900)&&!submit(1,0x1940),"both original overlay destinations accept descriptors");
    auto& frame_cb=apps.callbacks.at(int(frame_listener));
    check(!apps.callbacks.at(int(first_listener)).notify_count&&frame_cb.notify_count==1&&frame_cb.notify_argument==1&&frame_cb.notify_id==0xffffffffu,
          "only the original panel's first non-null submission notifies with the submitting PID before latch");
    latch_overlays(ipc);check(!ipc.framebuffer,"overlay remains pending before vblank");
    ipc.write(0x1900,0xff030201,4);ipc.write(0x1908,0x00ff8040,4);
    ipc.microseconds++;latch_overlays(ipc);compose_panel(ipc);
    check(apps.active_overlay[1]->base==0x1940&&ipc.scanout==std::vector<uint8_t>{1,2,3,64,128,255},"panel uses live RGB with pitch and full plane alpha independently of HDMI");
    apps.display_color_configured=true;apps.display_invert[0]=1;compose_panel(ipc);
    check(ipc.scanout==std::vector<uint8_t>{254,253,252,191,127,0}&&ipc.read(0x1900,4)==0xff030201,"CSC inversion preserves original pixels");
    ipc.write(0x1800,28,4);ipc.write(0x1824,28,4);ipc.write(0x1818,0x110000,4);blocked=false;
    try{submit(1,0x1940);}catch(const Fault& e){blocked=std::string(e.what()).find("scanout 00110000")!=std::string::npos;}
    check(blocked&&!apps.pending_overlay[1],"a 28-byte descriptor with another scanout word stops before submission");
    ipc.write(0x1818,0x100000,4);
    check(!submit(1,0x1940)&&apps.pending_overlay[1]&&apps.pending_overlay[1]->base==0x1940,"a 28-byte descriptor carrying the default scanout word matches the 24-byte form");
    ipc.write(0x1800,24,4);ipc.write(0x1824,24,4);
    apps.display_owner[0][0]=2;compose_panel(ipc);
    check(ipc.scanout==std::vector<uint8_t>{254,253,252,191,127,0},"assigning an idle base plane preserves the Shell overlay");
    apps.active_base[0]=apps.active_overlay[0];apps.active_base[0]->owner=2;
    blocked=false;try{compose_panel(ipc);}catch(const Fault&){blocked=true;}
    check(blocked,"a second active plane cannot be dropped");
    apps.active_base[0].reset();apps.display_owner[0][0]=-1;
    {
        // Display 3.74 0x810078b8 -> 0x810041b8 with a null descriptor: base 0 for the plane, applied at the next vblank.
        ipc.microseconds+=16667;latch_overlays(ipc);
        auto disable=[&](uint32_t sync){ipc.write(0x1820,sync,4);ipc.write(0x1824,0,4);endpoint.r[15]=0x32ec;endpoint.r[0]=0;endpoint.r[1]=1;endpoint.r[2]=0;endpoint.r[3]=0x1820;
            ipc.service(endpoint);return endpoint.r[0];};
        blocked=false;try{disable(0);}catch(const Fault&){blocked=true;}
        check(blocked&&apps.active_overlay[0]&&!apps.pending_overlay[0],"the immediate disable stops");
        check(!disable(1)&&apps.pending_overlay[0]&&!apps.pending_overlay[0]->base&&apps.active_overlay[0]&&ipc.framebuffer==0x1900,"a null descriptor stays pending until vblank");
        ipc.microseconds+=16667;ipc.present();
        check(!apps.active_overlay[0]&&!apps.pending_overlay[0]&&!ipc.framebuffer,"at vblank the plane is off and the panel shows nothing");
        ipc.write(0x1820,1,4);ipc.write(0x1824,24,4);
        check(!submit(0,0x1900)&&(ipc.microseconds+=16667,latch_overlays(ipc),apps.active_overlay[0]&&ipc.framebuffer==0x1900),"a later descriptor turns the plane back on");
        // 0x81004376: without a recorded frame the immediate form applies at once and keeps the current vblank count.
        auto& own=apps.processes.at(apps.display_owner[0][1]);const auto recorded=own.display_frames[0][1];own.display_frames[0][1]={};
        check(!disable(0)&&!apps.active_overlay[0]&&!apps.pending_overlay[0]&&!ipc.framebuffer,"an immediate null descriptor turns the plane off now");
        ipc.write(0x1820,1,4);ipc.write(0x1824,24,4);
        check(!submit(0,0x1900)&&(ipc.microseconds+=16667,latch_overlays(ipc),ipc.framebuffer==0x1900),"and the plane can be used again");
        check(!submit(0,0x1900)&&!submit(0,0x1940)&&(ipc.microseconds+=16667,latch_overlays(ipc),ipc.framebuffer==0x1940)&&!submit(0,0x1900)&&
              (ipc.microseconds+=16667,latch_overlays(ipc),ipc.framebuffer==0x1900),"the last frame set before a vblank is the one shown");
        own.display_frames[0][1]=recorded;
        apps.processes.at(1).submitted_framebuffer[0][0]=true;ipc.write(0x1804,0x1940,4);endpoint.r[15]=0x32ec;endpoint.r[0]=0;endpoint.r[1]=0;endpoint.r[2]=0x1800;endpoint.r[3]=0x1820;ipc.service(endpoint);
        check(!endpoint.r[0]&&!apps.pending_base[0]&&apps.processes.at(1).display_frames[0][0][1]==0x1940&&apps.processes.at(1).display_shown[0][0]&&
              ipc.framebuffer==0x1900,"a frame for the plane of another owner is recorded and not shown");
        // AppMgr 3.74 0x81010ae0 -> Display 0x81004c00: the plane is read after the next vblank, alpha becomes 0xff.
        const auto saved_app=apps.applications[0];const auto saved_shell=apps.shell_pid;
        const int root=int(apps.thread_process.at(ipc.current));
        apps.applications[0]=KernelObjects::Application{0x1002,0x12,root,"shell",{}};apps.shell_pid=root;
        ipc.imports.emplace(0x32f4,Import{0x32f4,0x8af17416,0xf29e0732,"_sceAppMgrCaptureFrameBufIFTUByAppId"});
        auto capture=[&](uint32_t id,uint32_t descriptor){endpoint.r[15]=0x32f4;endpoint.r[0]=id;endpoint.r[1]=descriptor;ipc.service(endpoint);return endpoint.r[0];};
        const bool own_thread=ipc.threads.try_emplace(ipc.current).second;auto& ready=ipc.threads.at(ipc.current);ready.cpu.r[0]=7;
        const std::array<uint32_t,6> destination{0x18,0x1a00,3,0,1,2};
        for(unsigned i=0;i<6;i++)ipc.write(0x1880+4*i,destination[i],4);
        display_cap->at(0)=0;
        check(capture(0xfffffffbu,0x1880)==0x8080201fu,"framebuffer capture is limited to system programs");
        display_cap->at(0)=0x40;
        check(capture(0x7002,0x1880)==0x80802012u&&capture(0xfffffffbu,0)==0x80290002u,"capture needs a known application and a descriptor");
        ipc.write(0x1880,28,4);check(capture(0xfffffffbu,0x1880)==0x80290001u,"capture descriptor size");ipc.write(0x1880,0x18,4);
        ipc.write(0x1884,0x1a04,4);check(capture(0xfffffffbu,0x1880)==0x80290002u,"capture buffer alignment");ipc.write(0x1884,0x1a00,4);
        ipc.write(0x188c,1,4);check(capture(0xfffffffbu,0x1880)==0x80290003u&&ready.state==Thread::ready,"capture pixel format");ipc.write(0x188c,0,4);
        std::memset(ipc.ptr(0x1a00,24,true),0xaa,24);ipc.write(0x1900,0x00030201,4);
        check(!capture(0xfffffffbu,0x1880)&&ready.state==Thread::waiting,"capture waits for the next vblank");
        finish_frame_captures(ipc);
        check(ready.state==Thread::waiting&&ipc.read(0x1a00,4)==0xaaaaaaaa,"nothing is copied before the vblank");
        ipc.write(0x1900,0x00060504,4);ipc.microseconds=ready.wake;finish_frame_captures(ipc);
        check(ready.state==Thread::ready&&!ready.cpu.r[0]&&ipc.read(0x1a00,4)==0xff060504&&ipc.read(0x1a04,4)==0xaaaaaaaa&&
              ipc.read(0x1a0c,4)==(ipc.read(0x1908,4)|0xff000000u)&&ipc.read(0x1a10,4)==0xaaaaaaaa,"capture reads live pixels, keeps the pitch and writes opaque alpha");
        ipc.write(0x1900,0xff030201,4);
        // An entry of the game class has its frames on plane 0; the last one it set is read whoever owns the plane.
        apps.shell_pid=root+2;ipc.write(0x1940,0x00112233,4);
        check(!capture(0x1002,0x1880),"capture of an application");ipc.microseconds=ready.wake;finish_frame_captures(ipc);
        check(!ready.cpu.r[0]&&ipc.read(0x1a00,4)==0xff112233,"an application of the game class is captured from plane 0");
        apps.processes.at(1).display_shown[0][0]=false;
        check(!capture(0x1002,0x1880),"capture of an application without a frame");ipc.microseconds=ready.wake;finish_frame_captures(ipc);
        check(ready.cpu.r[0]==0x80290008u,"a plane without a frame cannot be captured");
        if(own_thread)ipc.threads.erase(ipc.current);
        apps.applications[0]=saved_app;apps.shell_pid=saved_shell;
    }
    check(frame_cb.notify_count==1&&!register_frame(first_listener)&&!apps.callbacks.at(int(first_listener)).notify_count,
          "disable and re-enable do not replay first submission, nor does late registration");
    apps.callbacks.erase(int(frame_listener));apps.callbacks.erase(int(first_listener));
    apps.framebuffer_callback[0].reset();display_cap=saved_display_cap;
    ipc.imports.emplace(0x320e,Import{0x320e,1,1,"sceCtrlSetButtonRemappingInfo"});
    apps.ctrl_remapping_enabled=true;endpoint.r[15]=0x320e;endpoint.r[0]=0x1600;blocked=false;
    try{ipc.service(endpoint);}catch(const Fault&){blocked=true;}check(blocked&&apps.ctrl_remapping_enabled,"unsupported positive remapping cannot change the existing controller state");
    endpoint.r[15]=0x320e;endpoint.r[0]=0;endpoint.r[1]=0xffffffffu;ipc.service(endpoint);
    check(endpoint.r[0]==0&&!apps.ctrl_remapping_enabled,"null remapping resets the real enable state and ignores the unused second register");
    {
        ipc.imports.emplace(0x32f0,Import{0x32f0,0xd197e3c7,0x324f1b66,"sceCtrlGetControllerPortInfo"});
        auto port_info=[&](uint32_t out){endpoint.r[15]=0x32f0;endpoint.r[0]=out;ipc.service(endpoint);return endpoint.r[0];};
        std::memset(ipc.ptr(0x1700,17,true),0xaa,17);
        check(port_info(0)==0x80340001u&&!port_info(0x1700)&&ipc.read(0x1700,4)==1&&ipc.read(0x1704,4)==0&&
              ipc.read(0x1708,4)==0&&ipc.read(0x170c,4)==0&&ipc.read(0x1710,1)==0xaa,
              "PCH-1000 port info reports only the built-in controller without a virtual driver");
        apps.model_info=0x20000;blocked=false;
        try{port_info(0x1700);}catch(const Fault&){blocked=true;}
        check(blocked,"a board without an audited model has no port info");
        select_console_model(apps,"vte-1000");
        check(!port_info(0x1700)&&ipc.read(0x1700,4)==0x802&&!ipc.read(0x1704,1),"a PS TV has a DualShock 4 on port 1 and no built-in controls");
        select_console_model(apps,"pch-2000");
        check(!port_info(0x1700)&&ipc.read(0x1700,4)==1,"the PCH-2000 has only its built-in controller too");
        select_console_model(apps,"pch-1000");
    }
    for(auto [index,name]:{std::pair<unsigned,const char*>{0,"sceCtrlPeekBufferPositive"},{1,"sceCtrlPeekBufferPositive2"}}){
        ipc.imports.emplace(0x3218+index*4,Import{0x3218+index*4,1,1,name});
        ipc.input_replay={{0,0x4318}};std::memset(ipc.ptr(0x1700,32,true),0xaa,32);
        endpoint.r[15]=0x3218+index*4;endpoint.r[0]=0;endpoint.r[1]=0x1700;endpoint.r[2]=1;ipc.service(endpoint);
        bool zero=true;for(unsigned j=16;j<32;j++)zero&=!ipc.read(0x1700+j,1);
        check(endpoint.r[0]==1&&ipc.read(0x1708,4)==(index?0x4c18u:0x4318u)&&ipc.read(0x170c,4)==0x80808080u&&zero,
              "Positive reports L/R while Positive2 reports raw L1/R1, both with zero pressure bytes");
        ipc.kernel_objects->model_info=0x10100;ipc.write(0x1708,7,4);
        auto peek=[&](uint32_t port,uint32_t buffer,uint32_t count){endpoint.r[15]=0x3218+index*4;endpoint.r[0]=port;endpoint.r[1]=buffer;endpoint.r[2]=count;ipc.service(endpoint);return endpoint.r[0];};
        check(peek(1,0x1700,1)==0x80340001u&&peek(0,0,1)==0x80340001u&&peek(0,0x1700,0)==0x80340001u&&peek(0,0x1700,65)==0x80340001u&&
              ipc.read(0x1708,4)==7,"PCH-1000 has no extra controller ports and rejects invalid buffers without sampling");
        ipc.kernel_objects->model_info=0x20100;
        const auto keys=[&](uint32_t port){return peek(port,0x1700,1)==1?ipc.read(0x1708,4):0xffffffffu;};
        check(keys(0)==(index?0x4c18u:0x4318u)&&keys(1)==keys(0)&&!keys(2)&&!keys(4)&&ipc.read(0x170c,4)==0x80808080u&&peek(5,0x1700,1)==0x80340001u,
              "ports 0 and 1 of a PS TV share its controller, and the others are untouched");
        ipc.kernel_objects->model_info=0x10100;
    }
    ipc.input_replay.clear();ipc.buttons=0;
    {
        // sceCtrlReadBufferPositive2 waits for the next vblank when it has read the newest sample, then returns those it missed.
        const int caller=ipc.current;ipc.current=ipc.create_thread(0x2001,4096,0x60);auto& thread=ipc.threads.at(ipc.current);
        auto& process=ipc.kernel_objects->processes.at(ipc.kernel_objects->thread_process.at(ipc.current));
        ipc.imports.emplace(0x3224,Import{0x3224,0xd197e3c7,0xc4226a3e,"sceCtrlReadBufferPositive2"});
        ipc.imports.emplace(0x322c,Import{0x322c,0x5ed8f994,0xb6fde0ba,"sceDisplayGetVcount"});
        auto read=[&](uint32_t count){endpoint.r[15]=0x3224;endpoint.r[0]=0;endpoint.r[1]=0x1700;endpoint.r[2]=count;ipc.service(endpoint);return endpoint.r[0];};
        ipc.write(0x1728,7,4);
        check(read(65)==0x80340001u&&read(4)==1&&ipc.read(0x1728,4)==7&&process.controls_read==ipc.microseconds/16667+1,"the first read returns the newest sample alone");
        process.controls_read=ipc.microseconds/16667+100;endpoint.r[14]=0x4000;read(1);
        check(thread.state==Thread::waiting&&thread.wake>ipc.microseconds&&thread.wake%16667==0&&endpoint.r[15]==0x3224,"a second read in one vblank waits for the next one");
        ipc.service_redirected=false;std::this_thread::sleep_for(std::chrono::milliseconds(50));
        process.controls_read=1;const bool two=read(2)==2;
        check(two&&ipc.read(0x1720,4)-ipc.read(0x1700,4)==16667&&ipc.read(0x1728,4)==ipc.read(0x1708,4),"two vblanks give two samples, the older one first");
        // The first form shares that count, and folds L1 and R1 into L and R.
        ipc.imports.emplace(0x3228,Import{0x3228,0xd197e3c7,0x67e7ab83,"sceCtrlReadBufferPositive"});
        const auto after=process.controls_read;ipc.buttons=0x100;process.controls_read=1;
        endpoint.r[15]=0x3228;endpoint.r[0]=0;endpoint.r[1]=0x1700;endpoint.r[2]=2;ipc.service(endpoint);
        const bool both=endpoint.r[0]==2&&process.controls_read>=after;const auto keys=ipc.read(0x1708,4);
        endpoint.r[15]=0x3218;endpoint.r[0]=0;endpoint.r[1]=0x1700;endpoint.r[2]=1;ipc.service(endpoint);
        check(both&&ipc.read(0x1708,4)==keys,"both reads share the count of a port");ipc.buttons=0;
        const auto suspended=std::exchange(process.suspended_time,16667*3);
        endpoint.r[15]=0x322c;ipc.service(endpoint);
        check(endpoint.r[0]==((ipc.microseconds/16667-3)&0xffffu),"the vblank count leaves out the time in suspension");
        process.suspended_time=suspended;process.controls_read=0;thread.state=Thread::exited;ipc.current=caller;
    }
    {
        auto& k=*ipc.kernel_objects;const int pid=k.thread_process.at(ipc.current);
        const auto foreground=k.foreground;const auto saved=k.processes.at(pid);auto& process=k.processes.at(pid);
        ipc.imports.emplace(0x3220,Import{0x3220,1,1,"sceCtrlPeekBufferPositiveExt2"});
        auto sticks=[&](uint32_t service){endpoint.r[15]=service;endpoint.r[0]=0;endpoint.r[1]=0x1700;endpoint.r[2]=1;ipc.service(endpoint);return ipc.read(0x170c,4);};
        k.sticks={0,128,200,255};k.foreground.fill(-1);k.foreground[4]=k.foreground[6]=0;
        const int mode=std::exchange(ipc.sampling_mode,0);process.extended_sampling_mode=2;
        check(sticks(0x3218)==0x80808080u&&sticks(0x3220)==0xffc88000u,"the digital mode centres the sticks and the extended reads have their own mode");
        ipc.sampling_mode=1;const bool analog=sticks(0x3218)==0xffc88000u;ipc.sampling_mode=2;
        check(analog&&sticks(0x321c)==0xffc88000u,"both analog modes report the sticks");
        k.foreground[0]=k.foreground[3]=pid;k.foreground[6]=1;
        check(sticks(0x3218)==0x80808080u,"a muted owner sees centred sticks");
        k.foreground[6]=0;k.foreground[0]=k.foreground[3]=pid+1;process.capability.emplace();(*process.capability)[0]=0x40;process.owned_input=false;
        const bool waiting=sticks(0x3218)==0x80808080u;process.owned_input=true;
        const bool returned=sticks(0x3218)==0xffc88000u;process.owned_input=false;(*process.capability)[0]=0;
        check(waiting&&returned&&sticks(0x3218)==0xffc88000u,"only a system program that never had the controls sees centred sticks without them");
        ipc.sampling_mode=mode;k.foreground=foreground;process=saved;k.sticks.fill(128);
    }
    ipc.imports.emplace(0x3210,Import{0x3210,1,1,"sceMotionDevIsReady"});endpoint.r[15]=0x3210;ipc.service(endpoint);
    check(!endpoint.r[0],"uninitialized motion device cannot report readiness");
    ipc.kernel_objects->motion_state=128;endpoint.r[15]=0x3210;ipc.service(endpoint);check(endpoint.r[0]==0x80360006,"motion initialization failure preserves the firmware error");
    {
        ipc.kernel_objects->model_info=0x20100;std::memset(ipc.ptr(0x1700,256,true),0xaa,256);
        auto motion=[&](const char* name,uint32_t first,uint32_t second=0,uint32_t third=0){
            ipc.imports.insert_or_assign(0x3228,Import{0x3228,0x1f766ac7,1,name});
            endpoint.r[15]=0x3228;endpoint.r[0]=first;endpoint.r[1]=second;endpoint.r[2]=third;ipc.service(endpoint);return endpoint.r[0];};
        endpoint.r[15]=0x3210;ipc.service(endpoint);
        check(endpoint.r[0]==1&&motion("sceMotionDevGetDeviceInfo",0)==0x80360001u&&!motion("sceMotionDevGetDeviceInfo",0x1700)&&!ipc.read(0x1728,4)&&
              ipc.read(0x172c,4)==0xaaaaaaaau&&!motion("sceMotionDevGetAccCalibData",0x1700)&&ipc.read(0x1704,4)==0x3f800000u&&
              ipc.read(0x1718,4)==0x3f800000u&&ipc.read(0x172c,4)==0x3f800000u&&!ipc.read(0x1740,4)&&!motion("sceMotionDevGetGyroCalibData",0x1700)&&
              ipc.read(0x1738,4)==0x3f800000u&&!ipc.read(0x1704,4),"the motion driver of a PS TV gives fixed answers");
        ipc.write(0x17f0,7,4);
        check(motion("sceMotionDevRead",0x1700,1,0x17f0)==1&&!ipc.read(0x17f0,4)&&!ipc.read(0x1738,4)&&motion("sceMotionDevRead",0x1700,65,0x17f0)==0x80360001u&&
              !motion("sceMotionDevSamplingStart",0),"motion samples of a PS TV are always zero");
        ipc.kernel_objects->model_info=0x10100;
    }
    ipc.imports.emplace(0x3214,Import{0x3214,0x35c5acd4,0x334e9fd3,"vshMotionNoiseFilterIsAvailable"});
    auto filter=[&](){endpoint.r[15]=0x3214;ipc.service(endpoint);return endpoint.r[0];};
    auto& device_id=ipc.kernel_objects->motion_device_info_id;
    check(!device_id&&!filter(),"uninitialized motion information has no filter");
    device_id=0x100f;check(!filter(),"below noise filter range");
    device_id=0x1010;check(filter()==1,"filter lower bound is independent of readiness");
    device_id=0x11ff;check(filter()==1,"last supported motion ID");
    device_id=0x1200;check(!filter(),"filter upper bound is exclusive");
    device_id=0;
    Machine scheduled;bool slept=false,worker_ran=false,resumed=false;uint64_t wake=0;
    scheduled.modules.push_back(Module{"own-initializer",0x2001,{}});scheduled.modules.back().dependency=true;
    scheduled.imports.emplace(0x4000,Import{0x4000,1,1,"sceKernelDelayThread"});
    auto worker=scheduled.create_thread(0x3001,4096,0x10000110);
    scheduled.native=[&](Machine& m,Cpu& cpu,unsigned){
        if(cpu.r[15]==0x2001){cpu.r[0]=2000;cpu.r[14]=0x2003;cpu.r[15]=0x4000;m.service(cpu);wake=m.threads.at(m.current).wake;slept=true;}
        else if(cpu.r[15]==0x3001){check(!m.modules[0].initialized(),"another core runs the worker while the initializer is pending");worker_ran=true;m.threads.at(worker).state=Thread::exited;}
        else if(cpu.r[15]==0x2003){check(worker_ran&&m.microseconds>=wake&&!m.modules[0].initialized(),"timer wakes only after its deadline without completing module initialization early");resumed=true;cpu.r[0]=0;cpu.r[15]=0xfffffffdu;}
        else if(cpu.r[15]==0x1001){check(resumed&&m.modules[0].initialized(),"root entry follows completed initializer");m.running=false;}
        else throw Fault("unexpected scheduler contract PC");
    };
    scheduled.run(0x1001,1);check(resumed&&worker_ran,"timed wait schedules independent ready work and resumes original state");
    {
        // D42: three virtual cores take the best ready threads their affinity allows and run in turns.
        Machine cores;std::vector<int> order;
        const int high=cores.create_thread(0x3001,4096,10),mid=cores.create_thread(0x3005,4096,20),low=cores.create_thread(0x3009,4096,30),
                  pinned=cores.create_thread(0x300d,4096,5),blocked=cores.create_thread(0x3011,4096,6);
        cores.threads.at(pinned).cores=cores.threads.at(blocked).cores=1;
        cores.native=[&](Machine& m,Cpu&,unsigned){
            if(m.current==1){m.threads.at(1).state=Thread::exited;return;}
            order.push_back(m.current);if(order.size()==9)m.running=false;
        };
        cores.run(0x1001,1);
        check(order==std::vector<int>{high,mid,pinned,high,mid,pinned,high,mid,pinned},
              "three cores rotate the best threads, and a core-0 thread waits behind a better core-0 thread");
        check(std::count(order.begin(),order.end(),low)==0&&std::count(order.begin(),order.end(),blocked)==0,
              "ready threads beyond the cores wait");
    }
    {
        // A thread keeps its core against others of its priority until it waits; there are no time slices.
        Machine core;std::vector<int> order;
        const int first=core.create_thread(0x3001,4096,20),second=core.create_thread(0x3005,4096,20);
        core.threads.at(first).cores=core.threads.at(second).cores=1;
        core.native=[&](Machine& m,Cpu&,unsigned){
            if(m.current==1){m.threads.at(1).state=Thread::exited;return;}
            order.push_back(m.current);
            if(order.size()==3)m.threads.at(m.current).state=Thread::waiting;
            if(order.size()==5)m.threads.at(first).state=Thread::ready;
            if(order.size()==7)m.running=false;
        };
        core.run(0x1001,1);
        check(order==std::vector<int>{first,first,first,second,second,second,second},"equal priority does not take a core away");
    }
    Machine demand;demand.map(0x5000,4096,6);unsigned starts=0;bool argument_copy=false;
    demand.modules.push_back(Module{"own-caller",0x1001,{}});demand.modules.back().uid=demand.next_id++;
    demand.modules.push_back(Module{"own-demand-module",0x2001,{}});auto& dynamic=demand.modules.back();dynamic.dependency=true;
    {register_module_path(demand,1,"vs0:sys/external/own_demand.suprx",true);const uint32_t list[]={1};register_system_module(demand,0x80000008,0x42,list,1);}
    for(unsigned i=0;i<6;i++)demand.write(0x5000+4*i,0x100+i,4);
    demand.write(0x5100,0xdeadbeef,4);demand.write(0x5204,0x5100,4);
    demand.imports.emplace(0x4000,Import{0x4000,1,1,"sceSysmoduleLoadModuleInternalWithArg"});
    demand.imports.emplace(0x4010,Import{0x4010,1,2,"sceKernelDelayThread"});
    demand.native=[&](Machine& m,Cpu& cpu,unsigned){
        if(cpu.r[15]==0x1001){
            check(dynamic.state==ModuleState::mapped&&!starts,"system module remains mapped until original request");
            cpu.r[0]=0x80000008;cpu.r[1]=24;cpu.r[2]=0x5000;cpu.r[3]=0x5200;cpu.r[4]=0x12345678;cpu.r[14]=0x1003;cpu.r[15]=0x4000;m.service(cpu);
            check(m.threads.at(1).state==Thread::waiting&&dynamic.state==ModuleState::starting&&m.read(0x5100,4)==0xdeadbeef,"caller and output wait for actual module return");m.write(0x5000,0xbad,4);
        }else if(cpu.r[15]==0x2001){
            check(cpu.r[0]==24&&cpu.r[1]!=0x5000,"module receives copied argument size and guest stack pointer");
            for(unsigned i=0;i<6;i++)check(m.read(cpu.r[1]+4*i,4)==0x100+i,"module arguments preserve all original bytes");
            starts++;argument_copy=true;cpu.r[0]=2000;cpu.r[14]=0x2003;cpu.r[15]=0x4010;m.service(cpu);
        }else if(cpu.r[15]==0x2003){check(m.threads.at(1).state==Thread::waiting&&!dynamic.initialized(),"module wait cannot complete caller early");cpu.r[0]=0;cpu.r[15]=0xfffffffdu;}
        else if(cpu.r[15]==0xfffffffdu)m.dispatch(cpu,1);
        else if(cpu.r[15]==0x1003){
            check(dynamic.initialized()&&dynamic.references==1&&cpu.r[0]==0&&cpu.r[4]==0x12345678&&m.read(0x5100,4)==0,"real initializer completion restores caller with actual result");
            cpu.r[0]=0x80000008;cpu.r[1]=0;cpu.r[2]=0;cpu.r[3]=0x5200;cpu.r[14]=0x1005;cpu.r[15]=0x4000;m.service(cpu);
        }else if(cpu.r[15]==0x1005){check(starts==1&&dynamic.references==1&&m.kernel_objects->system_modules.at(0x80000008).references==2,"repeated system load retains a reference without another initialization");m.running=false;}
        else throw Fault("unexpected demand-start PC");
    };
    demand.run(0x1001,1);check(argument_copy&&starts==1,"shared scheduler carries demand initialization to original return");
    // SceSysmodule lists load in order, each module once per process; a repeated ID only gains a reference.
    Machine lists;lists.map(0x5000,4096,6);std::vector<uint32_t> started;bool lists_checked=false;
    lists.modules.push_back(Module{"own-image",0x1001,{}});
    for(uint32_t i=1;i<=3;i++){lists.modules.push_back(Module{"own-list-module",0x2001+0x100*i,{}});lists.modules.back().dependency=true;
        register_module_path(lists,i,("vs0:sys/external/own"+std::to_string(i)+".suprx").c_str(),true);}
    {const uint32_t first[]={1,2},second[]={2,3,2};register_system_module(lists,1,1,first,2);register_system_module(lists,4,1,second,3);
     register_system_module(lists,0xf,1,nullptr,0);register_system_module(lists,9,0x21,nullptr,0);bool invalid=false;try{register_system_module(lists,0x80000001,0x42,nullptr,0);}catch(const Fault&){invalid=true;}check(invalid,"only public entries may have an empty module list");}
    static const uint8_t list_image[]={7};std::vector<uint32_t> stopped;
    lists.map(0x7000,3,6);for(uint32_t i=1;i<=3;i++){lists.modules[i].stop=0x3001+0x100*i;lists.modules[i].segments.push_back({0x7000+i-1,1,list_image,1});}
    lists.imports.emplace(0x4010,Import{0x4010,1,2,"sceSysmoduleUnloadModuleInternal"});
    blocked=false;try{const uint32_t image[]={0};register_system_module(lists,5,1,image,1);}catch(const Fault&){blocked=true;}check(blocked,"system module lists name only demand-loaded modules");
    lists.imports.emplace(0x4000,Import{0x4000,1,1,"sceSysmoduleLoadModuleInternal"});
    lists.native=[&](Machine& m,Cpu& cpu,unsigned){
        if(cpu.r[15]==0x1001){cpu.r[0]=1;cpu.r[14]=0x1003;cpu.r[15]=0x4000;m.service(cpu);check(m.threads.at(1).state==Thread::waiting,"system load waits for the first module_start");}
        else if((cpu.r[15]&0xff)==0x01&&cpu.r[15]>0x3000){stopped.push_back((cpu.r[15]-0x3001)/0x100);cpu.r[0]=0;cpu.r[15]=0xfffffffdu;}
        else if((cpu.r[15]&0xff)==0x01&&cpu.r[15]>0x2000){started.push_back((cpu.r[15]-0x2001)/0x100);check(cpu.r[0]==0,"argumentless system loads pass no start arguments");cpu.r[0]=0;cpu.r[15]=0xfffffffdu;}
        else if(cpu.r[15]==0xfffffffdu)m.dispatch(cpu,1);
        else if(cpu.r[15]==0x1003){
            check(cpu.r[0]==0&&started==std::vector<uint32_t>{1,2}&&m.modules[1].load_flags==0x8000,"an ID resumes its caller after its whole list, in class 0x8000");
            cpu.r[0]=4;cpu.r[14]=0x1005;cpu.r[15]=0x4000;m.service(cpu);
        }else if(cpu.r[15]==0x1005){
            check(started==std::vector<uint32_t>{1,2,3}&&m.modules[2].references==3&&m.modules[3].references==1,"shared list modules gain references instead of a second start");
            cpu.r[0]=1;cpu.r[14]=0x1007;cpu.r[15]=0x4000;m.service(cpu);
            check(cpu.r[15]==0x1007&&cpu.r[0]==0&&started.size()==3&&m.modules[1].references==1&&m.kernel_objects->system_modules.at(1).references==2,"a loaded ID returns at once with another ID reference");
            Cpu other;other.r[0]=0x80000009;other.r[15]=0x4000;blocked=false;try{m.service(other);}catch(const Fault&){blocked=true;}check(blocked,"an ID without a prepared list stops");
            cpu.r[0]=1;cpu.r[14]=0x1009;cpu.r[15]=0x4010;m.service(cpu);
            check(cpu.r[15]==0x1009&&!cpu.r[0]&&stopped.empty()&&m.kernel_objects->system_modules.at(1).references==1,"an unload releases one ID reference first");
            cpu.r[0]=1;cpu.r[14]=0x1009;cpu.r[15]=0x4010;m.service(cpu);
            check(m.threads.at(1).state==Thread::waiting,"the last ID reference waits for module_stop");
        }else if(cpu.r[15]==0x1009){
            check(!cpu.r[0]&&stopped==std::vector<uint32_t>{1}&&m.modules[1].state==ModuleState::mapped&&m.modules[2].references==2&&m.read(0x7000,1)==7,
                  "a module of another loaded ID keeps running");
            cpu.r[0]=4;cpu.r[14]=0x100b;cpu.r[15]=0x4010;m.service(cpu);
        }else if(cpu.r[15]==0x100b){
            check(!cpu.r[0]&&stopped==std::vector<uint32_t>{1,3,2},"a list unloads in the reverse of its load order");
            cpu.r[0]=4;cpu.r[14]=0x100d;cpu.r[15]=0x4010;m.service(cpu);
            check(cpu.r[0]==0xc05a1001u,"an ID that is not loaded cannot unload");
            cpu.r[0]=1;cpu.r[14]=0x100d;cpu.r[15]=0x4000;m.service(cpu);
        }else if(cpu.r[15]==0x100d){
            check(!cpu.r[0]&&started==std::vector<uint32_t>{1,2,3,1,2},"an unloaded list loads and starts again");
            const auto& empty=m.kernel_objects->system_modules.at(0xf);
            cpu.r[0]=0x4000000f;cpu.r[14]=0x100d;cpu.r[15]=0x4000;m.service(cpu);
            check(!cpu.r[0]&&m.threads.at(1).state==Thread::ready&&empty.references==1&&started.size()==5,"an entry without modules loads at once");
            cpu.r[0]=0xf;cpu.r[15]=0x4010;m.service(cpu);check(!cpu.r[0]&&!empty.references,"an entry without modules unloads at once");
            lists_checked=true;m.running=false;
        }else throw Fault("unexpected system-list PC");
    };
    lists.run(0x1001,1);check(lists_checked,"system module lists reach their original callers");
    // D33: a module outside the preload set stays mapped, without a UID or a module-list entry,
    // until an original open names its path; the opener waits for module_start and receives the UID.
    Machine opened;opened.map(0x5000,4096,6);unsigned open_starts=0;bool open_checked=false;
    opened.modules.push_back(Module{"own-image",0x1001,{}});
    opened.modules.push_back(Module{"own-preloaded",0,{}});opened.modules.back().dependency=true;
    opened.modules.push_back(Module{"own-path-module",0x2001,{}});opened.modules.back().dependency=true;
    blocked=false;try{register_module_path(opened,0,"app0:own.suprx",true);}catch(const Fault&){blocked=true;}check(blocked,"the process image has no module path registration");
    register_module_path(opened,1,"os0:us/own_preload.suprx",false);
    blocked=false;try{register_module_path(opened,2,"os0:us/own_preload.suprx",true);}catch(const Fault&){blocked=true;}check(blocked,"duplicate module paths stop");
    register_module_path(opened,2,"vs0:sys/external/own_path.suprx",true);
    const char own_path[]="vs0:sys/external/own_path.suprx";for(unsigned i=0;i<sizeof own_path;i++)opened.write(0x5100+i,uint8_t(own_path[i]),1);
    opened.write(0x5000,0xa5,1);opened.write(0x5200,0x20,4);opened.write(0x5204,0,4);opened.write(0x5208,0x5300,4);opened.write(0x5300,0xdeadbeef,4);
    opened.imports.emplace(0x4000,Import{0x4000,1,1,"_sceKernelOpenModule"});opened.imports.emplace(0x4010,Import{0x4010,1,2,"sceKernelGetModuleList"});
    auto& path_module=opened.modules[2];
    opened.native=[&](Machine& m,Cpu& cpu,unsigned){
        auto listed=[&]{Cpu query;query.r[15]=0x4010;query.r[0]=0;query.r[1]=0;m.service(query);return query.r[0];};
        if(cpu.r[15]==0x1001){
            check(path_module.state==ModuleState::mapped&&!path_module.uid&&m.modules[1].initialized()&&m.modules[1].uid&&listed()==2,"demand module is not loaded before its open while preloaded modules start first");
            cpu.r[0]=0x5100;cpu.r[1]=1;cpu.r[2]=0x5000;cpu.r[3]=0x5200;cpu.r[14]=0x1001;cpu.r[15]=0x4000;m.service(cpu);
            check(cpu.r[0]==0x8002000au&&path_module.state==ModuleState::mapped,"unsupported open flags fail before the path is read");
            m.write(0x5200,0,4);cpu.r[0]=0x5100;cpu.r[1]=1;cpu.r[2]=0x5000;cpu.r[3]=0x5200;cpu.r[4]=0x12345678;cpu.r[14]=0x1003;cpu.r[15]=0x4000;m.service(cpu);
            check(m.threads.at(1).state==Thread::waiting&&path_module.state==ModuleState::starting&&path_module.uid&&m.read(0x5300,4)==0xdeadbeef,"open loads the module and waits for module_start");
            m.write(0x5000,0xbad,4);
        }else if(cpu.r[15]==0x2001){
            check(cpu.r[0]==1&&m.read(cpu.r[1],1)==0xa5,"module_start receives the exact argument size and bytes");
            open_starts++;cpu.r[0]=0;cpu.r[15]=0xfffffffdu;
        }else if(cpu.r[15]==0xfffffffdu)m.dispatch(cpu,1);
        else if(cpu.r[15]==0x1003){
            check(cpu.r[0]==uint32_t(path_module.uid)&&cpu.r[4]==0x12345678&&path_module.initialized()&&m.read(0x5300,4)==0&&listed()==3,"opener receives the module UID and module_start status");
            Cpu query;query.r[15]=0x4010;query.r[0]=0;query.r[1]=0x5500;query.r[2]=0x5400;m.write(0x5400,4,4);m.service(query);
            check(m.read(0x5500,4)==uint32_t(path_module.uid),"module list names the newest load first");
            open_checked=true;m.running=false;
        }else throw Fault("unexpected module-open PC");
    };
    opened.run(0x1001,1);check(open_checked&&open_starts==1,"original open by path starts a demand module once");
    for(auto [address,reason]:{std::pair{0x5100u,"repeated open of a loaded module stops"},std::pair{0x5180u,"a path without a prepared original stops"}}){
        const char other[]="vs0:sys/external/absent.suprx";for(unsigned i=0;i<sizeof other;i++)opened.write(0x5180+i,uint8_t(other[i]),1);
        Cpu call;call.r[0]=address;call.r[1]=0;call.r[3]=0x5200;call.r[13]=0x5600;call.r[15]=0x4000;
        blocked=false;try{opened.service(call);}catch(const Fault&){blocked=true;}check(blocked,reason);
    }
    // LoadStartModule combines the ordinary loader and a waiting start. The
    // LibKernel argument block can omit the status pointer, even for a real entry.
    // `split` stops and unloads with the two separate services instead of the combined one.
    for(auto [status,split]:{std::pair{0u,false},std::pair{0x5300u,false},std::pair{0x5300u,true}}){
        Machine combined;combined.map(0x5000,4096,6);
        combined.modules.push_back(Module{"own-image",0x1001,{}});
        combined.modules.push_back(Module{"own-library",0x2001,{}});combined.modules[1].dependency=true;
        register_module_path(combined,1,own_path,true);
        for(unsigned i=0;i<sizeof own_path;i++)combined.write(0x5100+i,uint8_t(own_path[i]),1);
        combined.imports.emplace(0x4000,Import{0x4000,0xeaed1616,0x60647592,"_sceKernelLoadStartModule"});
        combined.imports.emplace(0x4010,Import{0x4010,0xeaed1616,0x86eaea0a,"_sceKernelStopUnloadModule"});
        combined.imports.emplace(0x4020,Import{0x4020,0xeaed1616,0x086867a8,"_sceKernelStopModule"});
        combined.imports.emplace(0x4030,Import{0x4030,0xeaed1616,0x8e4a7716,"_sceKernelUnloadModule"});
        static const uint8_t image[]={0x11,0x22,0x33,0x44};
        combined.map(0x6000,8,6,image,4);combined.modules[1].stop=0x2101;combined.modules[1].segments.push_back({0x6000,8,image,4});
        unsigned starts=0;bool resumed=false,unloaded=false;
        combined.native=[&,status=status,split=split](Machine& m,Cpu& cpu,unsigned){
            auto& lib=m.modules[1];
            auto simple=[&](uint32_t import,uint32_t flags){
                Cpu call;call.r[0]=uint32_t(lib.uid);call.r[1]=import==0x4030?flags:0;call.r[3]=0x5200;call.r[15]=import;
                m.service(call);return call.r[0];
            };
            auto load_start=[&](uint32_t path,uint32_t flags,uint32_t option){
                m.write(0x5200,flags,4);m.write(0x5204,option,4);m.write(0x5208,status,4);m.write(0x5300,0xdeadbeef,4);
                cpu.r[0]=path;cpu.r[1]=1;cpu.r[2]=0x5000;cpu.r[3]=0x5200;cpu.r[14]=0x1003;cpu.r[15]=0x4000;
                m.service(cpu);return cpu.r[0];
            };
            if(cpu.r[15]==0x1001){
                check(load_start(0,1,0)==0x8002000au&&m.read(0x5300,4)==(status?0u:0xdeadbeefu),"bad load-start flags precede path lookup");
                m.write(0x5400,8,4);
                check(load_start(0x5100,0,0x5400)==0x80020005u&&!lib.uid&&lib.state==ModuleState::mapped,"invalid load-start option leaves module mapped");
                m.write(0x5400,4,4);m.write(0x5000,0xa5,1);load_start(0x5100,0,status?0x5400:0);
                check(m.threads.at(1).state==Thread::waiting&&lib.state==ModuleState::starting&&m.read(0x5300,4)==0xdeadbeef,"load-start waits before writing status");
                m.write(0x5000,0,1);
            }else if(cpu.r[15]==0x2001){
                check(cpu.r[0]==1&&m.read(cpu.r[1],1)==0xa5,"combined load preserves argument bytes");
                ++starts;cpu.r[0]=0;cpu.r[15]=0xfffffffdu;
            }else if(cpu.r[15]==0xfffffffdu)m.dispatch(cpu,1);
            else if(cpu.r[15]==0x1003){
                check(lib.initialized()&&lib.uid>0&&cpu.r[0]==uint32_t(lib.uid)&&m.read(0x5300,4)==(status?0u:0xdeadbeefu),"combined load returns UID and copies optional status");
                resumed=true;
                // ModuleMgr 3.74 0x810083dc: module_stop runs on its own thread before the image is freed.
                m.write(0x6000,0x99,4);m.write(0x6004,7,4);m.write(0x5000,0x5a,1);
                m.write(0x5200,1,4);m.write(0x5204,0,4);m.write(0x5300,0xdeadbeef,4);
                Cpu refused;refused.r[0]=uint32_t(lib.uid);refused.r[3]=0x5200;refused.r[15]=0x4010;m.service(refused);
                check(refused.r[0]==0x8002000au&&lib.initialized(),"unload flags fail before the module stops");
                m.write(0x5200,0,4);m.write(0x5300,0xdeadbeef,4);
                cpu.r[0]=uint32_t(lib.uid);cpu.r[1]=1;cpu.r[2]=0x5000;cpu.r[3]=0x5200;cpu.r[14]=0x1005;cpu.r[15]=split?0x4020:0x4010;
                if(split){
                    check(simple(0x4030,0)==0x8002d016u&&simple(0x4030,1)==0x8002000au&&lib.initialized(),"a started module does not unload");
                    m.write(0x5208,0,4);check(simple(0x4020,0)==0x80020005u&&lib.initialized(),"a stop without a status pointer is refused");
                    m.write(0x5208,status,4);
                }
                m.service(cpu);
                check(m.threads.at(1).state==Thread::waiting&&lib.state==ModuleState::stopping&&m.read(0x6000,4)==0x99,"the caller waits for module_stop");
            }else if(cpu.r[15]==0x2101){
                check(cpu.r[0]==1&&m.read(cpu.r[1],1)==0x5a,"module_stop receives its argument bytes");
                cpu.r[0]=0x55;cpu.r[15]=0xfffffffdu;
            }else if(cpu.r[15]==0x1005){
                if(split){
                    check(!cpu.r[0]&&lib.state==ModuleState::stopped&&lib.uid>0&&m.read(0x6000,4)==0x99,"a stopped module keeps its image");
                    check(simple(0x4020,0)==0x8002d022u&&lib.state==ModuleState::stopped,"a second stop is refused");
                    m.write(0x5300,0x55,4);check(!simple(0x4030,0),"a stopped module unloads");
                }
                check(!cpu.r[0]&&m.read(0x5300,4)==(status?0x55u:0xdeadbeefu)&&lib.state==ModuleState::mapped&&!lib.uid&&
                      !m.kernel_objects->module_loader_process.contains(1)&&m.read(0x6000,4)==0x44332211&&!m.read(0x6004,4),
                      "an unload reports module_stop and returns the image to its prepared bytes");
                unloaded=true;m.running=false;
            }else throw Fault("unexpected combined module PC");
        };
        combined.run(0x1001,1);check(resumed&&unloaded&&starts==1,"combined load starts exactly once");
    }
    // D33: a load by path gives a UID and a module-list entry without module_start or reachable
    // code (ModuleMgr 3.74 0x81007c78); the start that follows (0x81007cc8) runs module_start.
    Machine loading;loading.map(0x5000,4096,6);bool load_checked=false;unsigned load_starts=0;
    loading.modules.push_back(Module{"own-image",0x1001,{}});
    loading.modules.push_back(Module{"own-loaded",0x2001,{}});loading.modules.back().dependency=true;
    loading.modules.push_back(Module{"own-dialog",0x2101,{}});loading.modules.back().dependency=true;
    register_module_path(loading,1,"vs0:vsh/shell/own_db.suprx",true);
    register_module_path(loading,2,"vs0:vsh/common/own_dialog.suprx",true);
    const char dialog_path[]="vs0:vsh/common/own_dialog.suprx";for(unsigned i=0;i<sizeof dialog_path;i++)loading.write(0x5140+i,uint8_t(dialog_path[i]),1);
    const char load_path[]="vs0:vsh/shell/own_db.suprx";for(unsigned i=0;i<sizeof load_path;i++)loading.write(0x5100+i,uint8_t(load_path[i]),1);
    const char host_path[]="host0:own_db.suprx";for(unsigned i=0;i<sizeof host_path;i++)loading.write(0x5180+i,uint8_t(host_path[i]),1);
    for(unsigned i=0;i<0x400;i++)loading.write(0x5600+i,'a',1);
    loading.write(0x5000,0xa5,1);loading.write(0x5200,4,4);loading.write(0x5300,0x10,4);
    loading.imports.emplace(0x4000,Import{0x4000,1,0xb4c5ef9e,"_sceKernelLoadModule"});loading.imports.emplace(0x4010,Import{0x4010,1,2,"sceKernelGetModuleList"});
    loading.imports.emplace(0x4020,Import{0x4020,1,0x72cd301f,"_sceKernelStartModule"});
    auto& loaded_module=loading.modules[1];
    loading.native=[&](Machine& m,Cpu& cpu,unsigned){
        auto listed=[&]{Cpu query;query.r[15]=0x4010;query.r[0]=0;query.r[1]=0;m.service(query);return query.r[0];};
        auto load=[&](uint32_t path,uint32_t flags,uint32_t option){cpu.r[0]=path;cpu.r[1]=flags;cpu.r[2]=option;cpu.r[14]=0x1001;cpu.r[15]=0x4000;m.service(cpu);return cpu.r[0];};
        auto start=[&](uint32_t uid,uint32_t flags,uint32_t option,uint32_t status,uint32_t lr){
            m.write(0x5280,flags,4);m.write(0x5284,option,4);m.write(0x5288,status,4);m.write(0x5320,0xdeadbeef,4);
            cpu.r[0]=uid;cpu.r[1]=1;cpu.r[2]=0x5000;cpu.r[3]=0x5280;cpu.r[14]=lr;cpu.r[15]=0x4020;m.service(cpu);return cpu.r[0];};
        if(cpu.r[15]==0x1001){
            check(loaded_module.state==ModuleState::mapped&&!loaded_module.uid&&listed()==1,"a module named only by a later load is not loaded at boot");
            check(load(0x5100,1,0x5200)==0x8002000au&&load(0x5100,0x20,0x5200)==0x8002000au,"load flags other than 0 and 0x10 fail before the path is read");
            check(load(0x5600,0,0x5200)==0x8002d01fu,"a load path of 0x400 bytes fails");
            m.write(0x5200,8,4);check(load(0x5100,0,0x5200)==0x80020005u,"a load option size other than 4 fails");m.write(0x5200,4,4);
            check(load(0x5180,0,0x5200)==0x8002d01cu&&loaded_module.state==ModuleState::mapped,"a user load from host0 fails");
            bool stopped=false;
            const auto uid=load(0x5100,0,0x5200);
            check(uid==uint32_t(loaded_module.uid)&&loaded_module.state==ModuleState::loaded&&!loaded_module.initialized()&&listed()==2,"load returns the UID and lists the module without starting it");
            Cpu newest;newest.r[15]=0x4010;newest.r[0]=0;newest.r[1]=0x5500;newest.r[2]=0x5400;m.write(0x5400,4,4);m.service(newest);
            check(m.read(0x5500,4)==uid,"the loaded module heads the module list");
            stopped=false;try{load(0x5100,0,0);}catch(const Fault&){stopped=true;}check(stopped,"a repeated load is not audited and stops");
            check(start(uid,1,0x5300,0x5320,0x1001)==0x8002000au&&m.read(0x5320,4)==0,"start flags fail and the status is still cleared");
            check(start(uid,0,0x5300,0,0x1001)==0x80020005u,"start requires a status");
            m.write(0x5300,4,4);check(start(uid,0,0x5300,0x5320,0x1001)==0x80020005u,"a start option size other than 0x10 fails");m.write(0x5300,0x10,4);
            m.kernel_objects->module_loader_process[1]=99;
            check(start(uid,0,0x5300,0x5320,0x1001)==0x8002d017u&&loaded_module.state==ModuleState::loaded,"another process cannot start the module");
            m.kernel_objects->module_loader_process[1]=int(m.kernel_objects->thread_process.at(1));
            stopped=false;try{start(0x7777,0,0x5300,0x5320,0x1001);}catch(const Fault&){stopped=true;}check(stopped,"an unknown start UID stops");
            start(uid,0,0x5300,0x5320,0x1003);
            check(m.threads.at(1).state==Thread::waiting&&loaded_module.state==ModuleState::starting,"start waits for module_start");
            m.write(0x5000,0xbad,4);
        }else if(cpu.r[15]==0x2001){
            check(cpu.r[0]==1&&m.read(cpu.r[1],1)==0xa5,"module_start receives the start arguments");
            load_starts++;cpu.r[0]=0;cpu.r[15]=0xfffffffdu;
        }else if(cpu.r[15]==0xfffffffdu)m.dispatch(cpu,1);
        else if(cpu.r[15]==0x1003){
            check(cpu.r[0]==0&&m.read(0x5320,4)==0&&loaded_module.initialized(),"start returns 0 and stores module_start's return");
            check(start(uint32_t(loaded_module.uid),0,0,0x5320,0x1001)==0x8002d014u,"a started module cannot start again");
            const auto dialog=load(0x5140,0x10,0x5200);
            check(dialog==uint32_t(m.modules[2].uid)&&m.kernel_objects->dialog_modules==std::set<std::size_t>{2},"load flag 0x10 marks a module of the common dialogs");
            load_checked=true;m.running=false;
        }else throw Fault("unexpected module-load PC");
    };
    loading.run(0x1001,1);check(load_checked&&load_starts==1,"original load then start runs module_start once");
    {
        // ThreadMgr 3.74 mutex contention (core 0x8100d79c, unlock 0x8100e6cc): queued waiters, direct hand-off with
        // the waiter's own count, priority order with attribute 0x2000, expiry with 0x80028005 and the rescan.
        Machine locks;locks.map(0x1000,4096,6);
        locks.imports.emplace(0x3000,Import{0x3000,0x859a24b1,0x7fa945ad,"_sceKernelLockMutex"});
        locks.imports.emplace(0x3010,Import{0x3010,0x859a24b1,0x1a372ec8,"sceKernelUnlockMutex"});
        locks.imports.emplace(0x3020,Import{0x3020,0x859a24b1,0x72fc1f54,"sceKernelTryLockMutex"});
        const int a=locks.create_thread(0x2001,4096,0x60),b=locks.create_thread(0x2001,4096,0x60),d=locks.create_thread(0x2001,4096,0x50);
        locks.mutexes[700]=Machine::Mutex{a,1,false,"fifo",0,1};locks.mutexes[701]=Machine::Mutex{a,1,true,"prio",0x2002,1};
        auto& waiters=locks.kernel_objects->mutex_waiters;Cpu call;
        auto lock=[&](int thread,uint32_t uid,uint32_t count,uint32_t timeout=0){locks.current=thread;call.r[15]=0x3000;call.r[14]=0x4000;call.r[0]=uid;call.r[1]=count;call.r[2]=timeout;locks.service(call);return call.r[0];};
        auto unlock=[&](int thread,uint32_t uid,uint32_t count){locks.current=thread;Cpu other;other.r[15]=0x3010;other.r[14]=0x4000;other.r[0]=uid;other.r[1]=count;locks.service(other);return other.r[0];};
        auto attempt=[&](int thread,uint32_t uid,uint32_t count){locks.current=thread;Cpu other;other.r[15]=0x3020;other.r[14]=0x4000;other.r[0]=uid;other.r[1]=count;locks.service(other);return other.r[0];};
        locks.mutexes[702]=Machine::Mutex{0,0,true,"try",2,1};
        check(attempt(b,700,0)==0x8002000fu&&attempt(b,700,2)==0x8002000fu&&attempt(b,700,1)==0x80028145u&&attempt(a,700,1)==0x80028142u&&
              !attempt(b,702,2)&&!attempt(b,702,1)&&locks.mutexes.at(702).owner==b&&locks.mutexes.at(702).count==3&&attempt(b,702,0x7fffffff)==0x80028143u&&waiters.empty(),
              "a try takes a free or owned recursive mutex and never waits");
        check(lock(b,700,0)==0x8002000fu&&lock(b,700,2)==0x8002000fu&&unlock(a,700,2)==0x8002000fu,"mutex counts are checked before ownership");
        bool stopped=false;try{lock(a,700,1);}catch(const Fault&){stopped=true;}check(stopped,"relocking an owned non-recursive mutex stops on its unaudited error form");
        lock(b,700,1);check(locks.threads.at(b).state==Thread::waiting&&call.r[15]==0x3000&&waiters.at(b).count==1,"a held mutex blocks with the PC on the import stub");
        lock(d,700,1);
        check(!unlock(a,700,1)&&locks.mutexes.at(700).owner==b&&waiters.at(b).granted&&locks.threads.at(b).state==Thread::ready&&locks.threads.at(d).state==Thread::waiting,
              "FIFO hands the mutex to the first waiter even when a later one outranks it");
        check(lock(b,700,1)==0&&call.r[15]==0x4000&&!waiters.contains(b),"the new owner re-enters and returns 0");
        check(!unlock(b,700,1)&&locks.mutexes.at(700).owner==d&&lock(d,700,1)==0&&!unlock(d,700,1)&&!locks.mutexes.at(700).owner,"the hand-off continues down the queue");
        check(!lock(a,701,2)&&locks.mutexes.at(701).count==3,"the owner adds to a recursive count");
        lock(b,701,2);lock(d,701,1);
        check(!unlock(a,701,2)&&locks.mutexes.at(701).owner==a&&!unlock(a,701,1)&&locks.mutexes.at(701).owner==d&&locks.mutexes.at(701).count==1&&!waiters.at(b).granted,
              "attribute 0x2000 serves the higher priority first, with its own count");
        lock(d,701,1);check(!unlock(d,701,1)&&locks.mutexes.at(701).owner==b&&locks.mutexes.at(701).count==2,"the lower priority waiter takes the mutex next");
        lock(b,701,2);unlock(b,701,2);
        // Timed waits: the deadline is absolute; expiry returns 0x80028005 with no time left, and a hand-off writes the time left.
        locks.mutexes.at(700).owner=a;locks.mutexes.at(700).count=1;
        locks.write(0x1100,500,4);locks.microseconds=1000;lock(b,700,1,0x1100);locks.write(0x1104,800,4);lock(d,700,1,0x1104);
        check(waiters.at(b).deadline==1500&&locks.threads.at(b).wake==1500,"a timed mutex wait arms an absolute deadline");
        locks.microseconds=1499;expire_mutex_waits(locks);check(!waiters.at(b).expired,"no early mutex expiry");
        locks.microseconds=1500;expire_mutex_waits(locks);
        check(waiters.at(b).expired&&locks.mutexes.at(700).owner==a&&!waiters.at(d).granted,"expiry leaves the queue without taking an owned mutex");
        check(lock(b,700,1,0x1100)==0x80028005u&&!locks.read(0x1100,4),"the expired lock returns 0x80028005 with no time left");
        locks.microseconds=1600;
        check(!unlock(a,700,1)&&lock(d,700,1,0x1104)==0&&locks.read(0x1104,4)==200&&locks.mutexes.at(700).owner==d,"a hand-off writes back the time left");
        unlock(d,700,1);locks.write(0x1100,0,4);
        check(!lock(b,700,1,0x1100)&&locks.mutexes.at(700).owner==b,"a zero timeout takes an unowned mutex");
        locks.kernel_objects->processes.at(1).compiled_sdk=0x03740011u;
        check(lock(a,700,1,0x1100)==0x80028005u&&!waiters.contains(a)&&locks.mutexes.at(700).owner==b&&!locks.read(0x1100,4),
              "a modern zero-timeout mutex wait expires without hand-off");
        locks.threads.at(b).state=Thread::exited;stopped=false;try{lock(a,700,1);}catch(const Fault&){stopped=true;}
        check(stopped,"waiting on a mutex held by an exited thread stops before the unimplemented exit release");
    }
    {
        // ThreadMgr 3.74 condition variables (create 0x810200c4, wait 0x8101fab4, signal 0x8102044c/0x81020588/0x810206e0):
        // one mutex level released while waiting, the mutex re-taken (or queued for) with count 1 after the wake.
        Machine conds;conds.map(0x1000,4096,6);
        conds.imports.emplace(0x3000,Import{0x3000,0x859a24b1,0xcc14fa59,"_sceKernelCreateCond"});
        conds.imports.emplace(0x3004,Import{0x3004,0x859a24b1,0x040795c7,"_sceKernelWaitCond"});
        conds.imports.emplace(0x3008,Import{0x3008,0x859a24b1,0x6ed2e2dc,"sceKernelSignalCond"});
        conds.imports.emplace(0x300c,Import{0x300c,0x859a24b1,0xc2e7ac22,"sceKernelSignalCondAll"});
        conds.imports.emplace(0x3010,Import{0x3010,0x859a24b1,0x1269f4ec,"sceKernelSignalCondTo"});
        conds.imports.emplace(0x3014,Import{0x3014,0x859a24b1,0x879e6ebd,"sceKernelDeleteCond"});
        conds.imports.emplace(0x3018,Import{0x3018,0x859a24b1,0x1a372ec8,"sceKernelUnlockMutex"});
        const int a=conds.create_thread(0x2001,4096,0x60),b=conds.create_thread(0x2001,4096,0x60),d=conds.create_thread(0x2001,4096,0x50);
        conds.mutexes[800]=Machine::Mutex{a,1,true,"m",0x2,1};
        for(uint32_t i=0;i<5;i++)conds.write(0x1000+i,i<4?"cond"[i]:0,1);
        Cpu call;
        auto svc=[&](int thread,uint32_t at,uint32_t r0,uint32_t r1=0,uint32_t r2=0,uint32_t r3=0){
            conds.current=thread;call.r[15]=at;call.r[14]=0x4000;call.r[0]=r0;call.r[1]=r1;call.r[2]=r2;call.r[3]=r3;conds.service(call);return call.r[0];};
        check(svc(a,0x3000,0,0,800)==0x80020006u&&svc(a,0x3000,0x1000,0,999)==0xc0028141u&&svc(a,0x3000,0x1000,1,800)==0x8002000eu,
              "cond creation checks the name, the mutex UID, then the attributes");
        conds.write(0x1100,8,4);check(svc(a,0x3000,0x1000,0,800,0x1100)==0x8002000bu,"cond options are a single size word");
        const uint32_t cv=svc(a,0x3000,0x1000,0,800);check(int32_t(cv)>0&&conds.kernel_objects->conds.at(int(cv)).name=="cond","a cond binds to its mutex");
        check(svc(a,0x3004,999)==0xc00281a1u&&svc(a,0x3008,999)==0xc00281a1u,"unknown conds fail with 0xC00281A1");
        bool stopped=false;try{svc(b,0x3004,cv);}catch(const Fault&){stopped=true;}check(stopped,"waiting without owning the mutex stops on its unaudited error form");
        auto& mutex=conds.mutexes.at(800);
        svc(a,0x3004,cv);check(conds.threads.at(a).state==Thread::waiting&&!mutex.owner,"waiting releases the mutex and blocks");
        conds.mutexes.at(800).owner=b;conds.mutexes.at(800).count=2;
        svc(b,0x3004,cv);check(conds.threads.at(b).state==Thread::waiting&&mutex.owner==b&&mutex.count==1,"a recursive owner keeps the mutex while it waits");
        check(svc(d,0x3008,cv)==0&&conds.threads.at(a).state==Thread::ready&&conds.threads.at(b).state==Thread::waiting,"Signal wakes the first waiter only");
        svc(a,0x3004,cv);check(conds.threads.at(a).state==Thread::waiting&&conds.kernel_objects->cond_waiters.at(a).relocking&&conds.kernel_objects->mutex_waiters.at(a).count==1,
              "a woken waiter queues for the held mutex with count 1");
        check(svc(d,0x3008,cv)==0,"a second Signal wakes the next waiter");
        conds.current=b;Cpu resume;resume.r[15]=0x3004;resume.r[14]=0x4000;resume.r[0]=cv;conds.service(resume);
        check(resume.r[0]==0&&mutex.owner==b&&mutex.count==2,"a recursive owner counts the mutex back up and returns 0");
        conds.current=b;Cpu release;release.r[15]=0x3018;release.r[14]=0x4000;release.r[0]=800;release.r[1]=2;conds.service(release);
        check(mutex.owner==a&&mutex.count==1&&conds.threads.at(a).state==Thread::ready,"the unlock hands the mutex to the re-locking waiter");
        check(svc(a,0x3004,cv)==0&&!conds.kernel_objects->cond_waiters.contains(a),"the waiter returns 0 holding the mutex");
        check(svc(d,0x3008,cv)==0&&svc(d,0x300c,cv)==0,"signals without waiters return 0");
        // Timed wait: expiry returns 0x80028005 with no time left; a signal records the time left.
        conds.write(0x1200,500,4);conds.microseconds=1000;svc(a,0x3004,cv,0x1200);
        conds.microseconds=1500;expire_cond_waits(conds);check(conds.threads.at(a).state==Thread::ready,"an expired cond wait wakes");
        check(svc(a,0x3004,cv,0x1200)==0x80028005u&&!conds.read(0x1200,4)&&mutex.owner==a,"expiry returns 0x80028005 holding the mutex again");
        conds.write(0x1200,500,4);svc(a,0x3004,cv,0x1200);conds.microseconds=1700;
        check(svc(d,0x3010,cv,a)==0&&svc(a,0x3004,cv,0x1200)==0&&conds.read(0x1200,4)==300,"SignalTo wakes that waiter and the time left is kept");
        check(svc(d,0x3010,cv,0)==0x80028022u&&svc(d,0x3010,cv,d)==0x80028022u&&svc(d,0x3010,cv,9999)==0xc0028021u,"SignalTo checks the target thread");
        svc(a,0x3004,cv);stopped=false;try{svc(d,0x3014,cv);}catch(const Fault&){stopped=true;}check(stopped,"deleting a cond with waiters stops");
        svc(d,0x300c,cv);svc(a,0x3004,cv);
        check(svc(a,0x3014,cv)==0&&!conds.kernel_objects->conds.contains(int(cv))&&svc(a,0x3014,cv)==0xc00281a1u,"an idle cond is deleted once");
    }
    {
        Machine signals;signals.map(0x1000,4096,6);
        signals.imports.emplace(0x3000,Import{0x3000,0x859a24b1,0xd4c367b2,"sceKernelSendSignal"});
        signals.imports.emplace(0x3004,Import{0x3004,0x859a24b1,0x50407bf4,"_sceKernelWaitSignal"});
        signals.imports.emplace(0x3008,Import{0x3008,0x1,0x50f2f2aa,"_sceUlobjMgrRegisterLibultProtocolRevision"});
        const int a=signals.create_thread(0x2001,4096,0x60),b=signals.create_thread(0x2001,4096,0x60);
        Cpu call;
        auto svc=[&](int thread,uint32_t at,uint32_t r0){
            signals.current=thread;call.r[15]=at;call.r[14]=0x4000;call.r[0]=r0;call.r[1]=call.r[2]=0;signals.service(call);return call.r[0];};
        check(svc(a,0x3000,0)==0x80028022u&&svc(a,0x3000,9999)==0xc0028021u,"a signal needs a thread");
        check(!svc(a,0x3000,uint32_t(b))&&svc(a,0x3000,uint32_t(b))==0x80028121u&&!svc(b,0x3004,0)&&call.r[15]==0x4000,"one signal stays pending for the next wait");
        svc(b,0x3004,0);check(call.r[15]==0x3004&&signals.threads.at(b).state==Thread::waiting,"a wait without a signal blocks");
        check(!svc(a,0x3000,uint32_t(b))&&signals.threads.at(b).state==Thread::ready&&!svc(a,0x3000,uint32_t(b)),"a send ends the wait and the next one stays pending");
        check(!svc(b,0x3004,0)&&!svc(b,0x3004,0)&&call.r[15]==0x4000,"both signals are consumed in order");
        signals.imports.emplace(0x300c,Import{0x300c,0xa166c96e,0x780a3ed6,"_sceAudiodecInitLibrary"});
        auto init=[&](uint32_t type,uint32_t size,uint32_t count){
            signals.write(0x1000,size,4);signals.write(0x1004,count,4);
            call.r[15]=0x300c;call.r[14]=0x4000;call.r[0]=type;call.r[1]=0x1000;signals.service(call);return call.r[0];};
        check(!init(0x1003,4,1),"only games get the audio decoder library");
        signals.process_budget=ProcessBudget::full_game;
        check(init(0x1002,8,1)==0x807f0001u&&init(0x1007,8,1)==0x807f000eu&&init(0x1003,4,1)==0x807f000du&&init(0x1003,8,17)==0x807f0002u&&
              !init(0x1003,8,3)&&init(0x1003,8,1)==0x807f0003u,"the ATRAC9 library takes up to 16 streams once");
        {
            // SceAvcodec 3.74 creates, decodes and deletes ATRAC9 decoders (0x8100100c, 0x8100221c, 0x81001a7c). The first
            // frame is own test data for the 12 kHz mono configuration fe1002f0: 96-byte superframes of four frames.
            const uint32_t ctrl=0x1100,info=0x1140,es=0x1200,pcm=0x1400;
            auto audio=[&](uint32_t nid,uint32_t a0,uint32_t a1,uint32_t a2=0){
                signals.imports[0x3010]=Import{0x3010,0xa166c96e,nid,"audiodec"};
                call.r[15]=0x3010;call.r[14]=0x4000;call.r[0]=a0;call.r[1]=a1;call.r[2]=a2;signals.service(call);return call.r[0];};
            auto create=[&](uint32_t type,uint32_t config){
                const uint32_t words[]={40,0,es,0,0,pcm,0,0,16,info};
                for(uint32_t i=0;i<10;i++)signals.write(ctrl+4*i,words[i],4);
                for(uint32_t i=0;i<7;i++)signals.write(info+4*i,i?0:28,4);
                for(uint32_t i=0;i<4;i++)signals.write(info+4+i,config>>(24-8*i)&255,1);
                return audio(0x38fe5c91,ctrl,type);};
            auto word=[&](uint32_t at){return signals.read(at,4);};
            check(create(0x1007,0xfe1002f0)==0x807f000eu&&create(0x1002,0xfe1002f0)==0x807f0001u&&create(0x1003,0xfe1001f0)==0x807f2000u,
                  "a decoder needs a known type and a configuration from the firmware's table");
            check(!create(0x1003,0xfe1002f0)&&word(ctrl+4)==0x10030000u&&word(ctrl+16)==96&&word(ctrl+28)==128&&word(info+8)==1&&
                  word(info+16)==12000&&word(info+20)==96&&word(info+24)==4,"a new decoder reports its superframe and the PCM of one frame");
            const uint32_t handle=word(ctrl+4);
            check(!create(0x1003,0xfe7207f0)&&word(ctrl+4)==0x10030001u&&create(0x1003,0xfe7207f0)==0x807f000bu,"stereo decoders count two channels of the library's streams");
            const uint8_t first[]={0x09,0xf1,0xc8,0x14,0x18,0x25,0x6f,0x1e,0xa1,0x65,0xb5,0xc3,0x50,0x0c,0xbc,0x68,0x1a,0x28,0x61,0xbb,0x72,0x99,0xfe,0x5c};
            const uint8_t next[]={0xd8,0xd4,0x43,0x90,0x49,0xba,0x78,0x0c,0xff,0xe2,0xfe,0x9d,0x41,0xe2,0x49,0xb8}; // three times
            for(uint32_t i=0;i<96;i++)signals.write(es+i,i<24?first[i]:i<72?next[(i-24)%16]:0,1);
            signals.write(ctrl+4,handle,4);
            uint32_t at=0,peak=0;std::vector<uint8_t> whole;
            for(uint32_t frame=0;frame<4;frame++){
                signals.write(ctrl+8,es+at,4);
                check(!audio(0x7f5dd597,ctrl,0)&&word(ctrl+24)==128&&word(ctrl+12)==(frame==0?24u:frame<3?16u:40u),"each call decodes one frame and the last one takes the padding");
                at+=word(ctrl+12);whole.insert(whole.end(),signals.ptr(pcm,128),signals.ptr(pcm,128)+128);
                for(uint32_t i=0;i<64&&!frame;i++)peak=std::max(peak,uint32_t(std::abs(int(int16_t(signals.read(pcm+2*i,2))))));
            }
            check(at==96&&peak>2000&&peak<3000,"a superframe is consumed whole and its PCM is not silent");
            // 0x810027a4: 100 samples after the first 20 take two frames, and 70 after 30 the other two.
            signals.write(ctrl+8,es,4);
            check(audio(0xce1ab19a,ctrl,321,1)==0x807f0082u&&audio(0xce1ab19a,ctrl,0,513)==0x807f0083u,"a partial decode is limited to five skipped and eight written frames");
            check(!audio(0x914cc7a7,ctrl,0)&&!audio(0xce1ab19a,ctrl,20,100)&&word(ctrl+12)==40&&word(ctrl+24)==200&&!std::memcmp(signals.ptr(pcm,200),whole.data()+40,200),
                  "a partial decode writes the samples after the skipped ones");
            signals.write(ctrl+8,es+40,4);
            check(!audio(0xce1ab19a,ctrl,30,70)&&word(ctrl+12)==56&&word(ctrl+24)==140&&!std::memcmp(signals.ptr(pcm,140),whole.data()+256+60,140),
                  "and leaves the stream after its last frame");
            signals.write(ctrl+20,pcm+1,4);
            check(audio(0x7f5dd597,ctrl,0)==0x807f0008u&&audio(0x4a9cda20,0x1003,0)==0x807f0006u,"PCM is aligned and the library waits for its decoders");
            check(!audio(0x914cc7a7,ctrl,0)&&!audio(0x5c548173,ctrl,0)&&audio(0x5c548173,ctrl,0)==0x807f000au,"a decoder is deleted once");
            signals.write(ctrl+4,handle+1,4);
            check(!audio(0x5c548173,ctrl,0)&&!audio(0x4a9cda20,0x1003,0)&&audio(0x4a9cda20,0x1003,0)==0x807f0005u,"the library ends after its last decoder");
        }
        {
            // SceNgs 3.74. Sizes, handles, errors, structure offsets and defaults were computed by the firmware's own code.
            constexpr uint32_t base=0x62000000,args=base,list=base+0x40,system_memory=base+0x100,data=base+0x40000;
            signals.map(base,0x50000,6);
            const auto ngs=[&](uint32_t nid,uint32_t a0,uint32_t a1=0,uint32_t a2=0,uint32_t a3=0){
                signals.imports[0x3014]=Import{0x3014,0xe1825f41,nid,"ngs"};
                call.r[15]=0x3014;call.r[14]=0x4000;call.r[0]=a0;call.r[1]=a1;call.r[2]=a2;call.r[3]=a3;signals.service(call);return call.r[0];};
            const auto put=[&](uint32_t at,std::initializer_list<uint32_t> words){for(uint32_t word:words){signals.write(at,word,4);at+=4;}};
            const auto word=[&](uint32_t at){return signals.read(at,4);};const auto f=[](float x){return std::bit_cast<uint32_t>(x);};
            put(args,{4,32,64,48000,0});
            check(!ngs(0x19ff8a35,args,list)&&word(list)==1280,"NGS system size");
            put(args,{4,32,96,48000,0});check(ngs(0x19ff8a35,args,list)==0x804a0002u,"NGS updates take multiples of 64 samples");
            put(args,{4,32,64,48000,0});put(list,{system_memory+4,1280,system_memory,1279,system_memory,1280});
            check(ngs(0x68031121,list,0x3500000,args,list+0x20)==0x804a0003u&&ngs(0x68031121,list+8,0x3500000,args,list+0x20)==0x804a000du&&
                  !ngs(0x68031121,list+16,0x3500000,args,list+0x20)&&word(list+0x20)==0x10fabfabu,"an NGS system needs aligned memory of its size");
            const uint32_t system=word(list+0x20);
            uint32_t memory=base+0x1000;
            const auto rack=[&](uint32_t definition,uint32_t voices,uint32_t channels,uint32_t in,uint32_t out,uint32_t size,uint32_t handle){
                put(args,{ngs(definition,0),voices,channels,in,out,0});
                check(!ngs(0x47f13846,system,args,list)&&word(list)==size,"NGS rack size");
                put(list,{memory,size-1,memory,size});
                check(ngs(0x0b1a2af8,system,list,args,list+0x20)==0x804a000du&&!ngs(0x0b1a2af8,system,list+8,args,list+0x20)&&word(list+0x20)==handle,"NGS rack handle");
                const uint32_t at=memory;memory+=size;return at;};
            const auto size=[](uint32_t n,uint32_t o,uint32_t ch,uint32_t parameters,uint32_t states,uint32_t source){
                return (864+4+4*n+n*o*ch*8+8*n+n*parameters+24*n*o+8*n+n*states+28*n+28*n*source+28+255)&~255u;};
            const uint32_t scream=rack(0x5e4adc7f,2,2,0,2,size(2,4,2,84+72+32+176+56+16,24+20,1),0x1beeba),
                master=rack(0xe204946b,1,2,8,0,size(1,0,2,0,256,0),0x9beeba);rack(0xb8636646,1,1,4,1,size(1,1,1,0,0,0),0x11beeba);
            const uint32_t voice=0xdbea,out=0x805bea,mixer=0x1005bea;
            check(!ngs(0x8da78916,0x1beeba,1,list)&&word(list)==voice&&ngs(0x8da78916,0x1beeba,2,list)==0x804a0002u&&!word(list)&&ngs(0x8da78916,0x1beebb,1,list)==0x804a000cu,"NGS voice handle");
            check(word(scream+300)==scream+0x364&&word(scream+304)==scream+0x36c&&word(scream+308)==scream+0x3ec&&word(scream+316)==scream+0x3fc&&
                  word(scream+580)==scream+0x764&&word(scream+584)==scream+0x804&&word(scream+288)==scream+0x824&&word(scream+292)==scream+0x82c&&word(scream+844)==scream+0x834,"NGS rack arrays");
            const auto route=[&](std::initializer_list<uint32_t> info){put(args,info);signals.write(list,0,4);return ngs(0x550e9413,args,list);};
            check(!route({voice,0,~0u,out,0})&&word(list)==0x805eu&&word(scream+0x814)==2&&word(scream+0x7b4)==voice&&word(scream+0x7c0)==out,"first free NGS patch");
            check(!route({voice,1,0,mixer,0})&&word(list)==0x815eu&&route({voice,1,0,mixer,0})==0x804a0001u,"a used NGS patch slot is refused");
            check(!route({voice,0,~0u,mixer,0})&&word(list)==0x80deu&&route({voice,0,~0u,mixer,0})==0x804a0006u,"NGS outputs have a fixed number of patches");
            check(!route({mixer,0,0,out,0})&&word(list)==0x100005eu,"NGS submix patch");
            check(route({out,0,0,voice,0})==0x804a0002u&&route({voice,2,0,out,0})==0x804a000au&&route({voice,0,0,out,1})==0x804a000au,"NGS patch errors");
            check(!ngs(0x749e9779,0x815e)&&ngs(0x749e9779,0x815e)==0x804a0001u&&!ngs(0x749e9779,0x80de)&&!ngs(0x8b8d43cf,voice,0,0,list)&&word(list)==0x805eu&&
                  ngs(0x8b8d43cf,voice,0,1,list)==0x804a000eu,"removed NGS patches");
            const uint32_t stride=word(scream+320),player=word(scream+316)+stride;
            check(word(player)==0x01015ce6u&&word(player+4)==84&&word(player+16)==~0u&&word(player+56)==f(-1)&&word(player+76)==~0u&&
                  word(player+84)==0x01015ce3u&&word(player+88)==72&&word(player+92)==256&&word(player+96)==f(1),"default NGS parameters");
            // 64 stereo samples at the system rate reach the master unchanged; the left one also at half volume on the right.
            for(uint32_t i=0;i<64;i++){signals.write(data+4*i,uint16_t(i*300),2);signals.write(data+4*i+2,uint16_t(-int(i)*200),2);}
            put(player+8,{data,256,0xffff0000u});put(player+56,{f(48000),f(1),0,0,0,0x00ffff02u,0});
            put(word(scream+304)+4*2*8,{f(1),f(.5f),0,f(1)});
            signals.write(word(scream+308)+4,1,4);signals.write(word(scream+300)+4,1,4);
            const auto turn=[&]{return ngs(0xf021cf1e,system,7)|ngs(0xa98f9d60,system)|ngs(0x66b43b6f,system);};
            const auto status=[&]{return word(word(scream+292)+4);};
            check(!ngs(0xd4e8f83c,voice,0,0x5001,0x77)&&!ngs(0x79bac4b6,voice,0x5003,0x99),"NGS callbacks");
            check(ngs(0x467efa9d,voice)==0x804a0010u&&!ngs(0xaec9d124,voice)&&!ngs(0xaec9d124,out)&&ngs(0xaec9d124,voice)==0x804a0010u&&!ngs(0x66b43b6f,system)&&
                  status()==17,"an NGS voice keys on once");
            check(!turn()&&status()==1&&word(word(scream+288)+4)==1,"an NGS update clears the key");
            const uint32_t pcm=word(master+844);bool same=true;
            for(uint32_t i=0;i<64;i++)same&=int16_t(signals.read(pcm+4*i,2))==int(i)*300&&std::abs(int16_t(signals.read(pcm+4*i+2,2))-(int(i)*150-int(i)*200))<=1;
            check(same,"NGS PCM through a patch");
            const uint32_t states=word(scream+844)+word(scream+848);
            check(!word(states+4)&&word(states+8)==128&&word(states+12)==256&&word(states+16)==128&&word(states+20)==256,"generated NGS samples count both channels");
            check(ngs(0x00993680,system,list)==1&&word(word(list))==0x5001,"NGS module callback");
            const uint32_t info=word(word(list)+4);
            check(word(info)==voice&&word(info+4)==0x1beebau&&word(info+8)==0x5ce6&&!word(info+12)&&word(info+24)==0x77,"the end of NGS data is reported");
            check(!turn()&&!status()&&ngs(0x00993680,system,list)==1&&word(word(list))==0x5003&&word(word(word(list)+4)+24)==0x99,"a finished NGS voice is available again");
            check(!signals.read(pcm+4,4),"and is silent");
            // Vita ADPCM: a looping block of 28 samples without prediction, then the key-off.
            for(uint32_t i=0;i<16;i++)signals.write(data+i,i<2?0:0x21,1);
            put(player+8,{data,16,0xffffffffu});put(player+76,{0x01ffff01u,0});signals.write(word(scream+308)+4,1,4);
            check(!ngs(0xaec9d124,voice)&&!turn(),"NGS ADPCM voice");same=true;
            for(uint32_t i=0;i<64;i++)same&=signals.read(pcm+4*i,2)==(i%28%2?0x2000u:0x1000u);
            check(same&&status()==1,"NGS ADPCM loops");
            check(!ngs(0x05d2487d,voice)&&!ngs(0x66b43b6f,system)&&status()==33&&!turn()&&!turn()&&!signals.read(pcm+4*8,4)&&!ngs(0x144f0d33,voice)&&!turn()&&
                  status()==1&&signals.read(pcm+4*63,2),"a paused NGS voice is silent until it resumes");
            check(!ngs(0x467efa9d,voice)&&!ngs(0x66b43b6f,system)&&status()==68&&!turn()&&!status(),"NGS key-off");
            // The envelope of a Scream voice, in milliseconds: one up, then down in two and, with -2, off by itself.
            const uint32_t shape=player+84;put(player+80,{0});
            for(uint32_t i=0;i<16;i++)signals.write(data+i,i<2?0:0x11,1);
            put(shape+8,{1,0,1, 2,f(1),1, 0,0,1, 0,0,1, 0,3,2,uint32_t(-2)});signals.write(word(scream+308)+4,3,4);
            check(!ngs(0x39e58e87,voice,0x3c)&&!ngs(0xaec9d124,voice)&&!turn(),"NGS envelope");
            const auto left=[&](uint32_t i){return int(int16_t(signals.read(pcm+4*i,2)));};
            check(!left(0)&&std::abs(left(24)-0x800)<=2&&std::abs(left(48)-0x1000)<=2&&std::abs(left(63)-0x1000*81/96)<=90,"NGS envelope times are milliseconds");
            check(!turn()&&!turn()&&!left(63)&&!status(),"an NGS envelope that does not hold ends its voice");
            put(shape+68,{uint32_t(-1)});put(shape+24,{f(1),1, 0,f(.5f),1});signals.write(word(scream+308)+4,2,4);
            check(!ngs(0xaec9d124,voice)&&!turn()&&!turn()&&!turn()&&!turn()&&status()==1&&std::abs(left(63)-0x800)<=2,"and one that holds waits for the key-off");
            put(shape+56,{1});signals.write(word(scream+308)+4,2,4);
            check(!ngs(0x467efa9d,voice)&&!turn()&&std::abs(left(24)-0x400)<=2&&!left(63)&&!status(),"then fades out in its release time");
            check(!ngs(0x7c434055,0x1beeba,0x5005)&&!turn()&&ngs(0xaec9d124,voice)==0x804a000cu&&!ngs(0x74cb5dab,system)&&ngs(0xa98f9d60,system)==0x804a000cu,"NGS release");
        }
        {
            // SceCodecEngine memory, then AAC and H.264 decoders in it (SceAvcodec 3.74 0x810162fc, 0x8100172c, 0x81018c54).
            constexpr uint32_t base=0x60000000,size=0xc00000,out=0x1100,info=0x1140,ctrl=0x1180,unit=0x11c0,array=0x1200,picture=0x1240,data=0x68000000;
            signals.map(base,size,6);signals.blocks[signals.next_id++]={base,size};signals.map(data,0x10000,6);
            auto codec=[&](uint32_t library,uint32_t nid,uint32_t a0,uint32_t a1=0,uint32_t a2=0,uint32_t a3=0){
                signals.imports[0x3014]=Import{0x3014,library,nid,"codec"};
                call.r[15]=0x3014;call.r[14]=0x4000;call.r[0]=a0;call.r[1]=a1;call.r[2]=a2;call.r[3]=a3;signals.service(call);return call.r[0];};
            auto engine=[&](uint32_t nid,uint32_t a0,uint32_t a1=0,uint32_t a2=0){return codec(0x5c9ee5b9,nid,a0,a1,a2);};
            auto put=[&](uint32_t at,std::initializer_list<uint32_t> words){for(uint32_t word:words){signals.write(at,word,4);at+=4;}};
            auto word=[&](uint32_t at){return signals.read(at,4);};
            check(engine(0xb0e654ee,0,size)==0x80600000u&&engine(0xb0e654ee,base+4,256)==0x80600002u&&engine(0xb0e654ee,base,100)==0x80600001u&&
                  engine(0xb0e654ee,base,size+256)==0x80600001u,"codec memory is an aligned part of one block");
            const uint32_t memory=engine(0xb0e654ee,base,size);
            check(int(memory)>0&&!engine(0x03dcbdca,memory,0,256)&&!engine(0x03dcbdca,memory,256,768)&&!engine(0x03dcbdca,memory,size,256),"refused codec allocations are null");
            const uint32_t context=engine(0x03dcbdca,memory,0x18000,256),library=engine(0x03dcbdca,memory,0x240000,0x40000),frames=engine(0x03dcbdca,memory,0x100000,0x100000);
            check(context>library&&library>frames&&frames>=base&&!(context&255)&&!(library&0x3ffff)&&!(frames&0xfffff)&&context+0x18000<base+size,"codec allocations are aligned and go down from the end");
            check(engine(0x489ff965,memory,frames+256)==0x80600000u,"only an allocation is freed");

            // One 48 kHz mono AAC frame, own test data: a long block with one line of the first scale factor band.
            auto aac=[&](uint32_t length){put(out,{40,0,data,0,0,data+0x8000,0,0,16,info});put(info,{length,0,1,48000,0});};
            aac(20);
            check(codec(0xa166c96e,0x74a9fa86,out,0x1005)==0x18000&&codec(0xa166c96e,0x74a9fa86,out,0x1002)==0x807f0001u,"AAC contexts take 96 KiB");
            check(codec(0xa166c96e,0x82710fae,out,0x1005,context,0x17000)==0x807f000du&&codec(0xa166c96e,0x82710fae,out,0x1005,0,0x18000)==0x807f0008u&&
                  codec(0xa166c96e,0x82710fae,out,0x1005,0x1000,0x18000)==0x807f0008u,"an AAC context is the right size of codec memory");
            aac(12);check(codec(0xa166c96e,0x82710fae,out,0x1005,context,0x18000)==0x807f000du,"the AAC description has at least four words");
            aac(20);check(!codec(0xa166c96e,0x82710fae,out,0x1005,context,0x18000)&&word(out+4)==0x90050000u&&word(out+16)==1536&&word(out+28)==2048,"a new AAC decoder reports its buffer sizes");
            struct Bits {
                std::vector<uint8_t> bytes;unsigned used=0;
                void put(uint32_t value,unsigned count){while(count--){if(!(used++&7))bytes.push_back(0);if(value>>count&1)bytes.back()|=uint8_t(0x80>>((used-1)&7));}}
                void ue(uint32_t value){const unsigned width=unsigned(std::bit_width(value+1));put(0,width-1);put(value+1,width);}
                void align(uint32_t first){put(first,1);while(used&7)put(0,1);}
            };
            {
                Bits b;b.put(0,3);b.put(0,4);b.put(190,8);b.put(0,4);b.put(1,6);b.put(0,1); // mono, gain, one band
                b.put(7,4);b.put(1,5);b.put(0,1);         // its codebook 7, scale factor equal to the gain
                b.put(0,3);                               // no pulse, TNS or gain data
                b.put(4,3);b.put(0,1);b.put(0,1);         // lines 1, 0 and 0, 0
                b.put(7,3);                               // end
                for(uint32_t i=0;i<b.bytes.size();i++)signals.write(data+i,b.bytes[i],1);
                uint32_t peak=0;
                for(unsigned frame=0;frame<3;frame++)
                    check(!codec(0xa166c96e,0x7f5dd597,out)&&word(out+12)==b.bytes.size()&&word(out+24)==2048,"an AAC frame gives 1024 samples");
                for(uint32_t i=0;i<1024;i++)peak=std::max(peak,uint32_t(std::abs(int(int16_t(signals.read(data+0x8000+2*i,2))))));
                check(peak>4000&&peak<6000,"the line sounds at its scale factor");
            }
            signals.write(out+20,data+1,4);check(codec(0xa166c96e,0x7f5dd597,out)==0x807f0008u,"AAC PCM is aligned");
            check(!codec(0xa166c96e,0x7aa7d478,out,unit)&&word(unit)==context&&codec(0xa166c96e,0x7aa7d478,out,unit)==0x807f000au&&!word(unit),"a deleted AAC decoder returns its context once");

            auto video=[&](uint32_t nid,uint32_t a0,uint32_t a1=0,uint32_t a2=0){return codec(0xa166c96e,nid,a0,a1,a2);};
            put(info,{20,72,64,1,1});
            check(video(0xaf9bdda7,0x1001,info,out)==0x80620802u&&video(0xaf9bdda7,0x1003,info,out)==0x80620802u&&video(0xaf9bdda7,0x1001,0,out)==0x80620809u,"video sizes are whole macroblocks");
            put(info,{24,64,64,1,1});check(video(0xaf9bdda7,0x1001,info,out)==0x8062080eu,"the video description has five words");
            put(info,{20,64,64,1,1});
            check(!video(0xaf9bdda7,0x1001,info,out)&&word(out)==0x240000,"a small stream needs 2.25 MiB of library memory");
            put(ctrl,{0,0,0});put(unit,{64,64,1});
            check(video(0x95ef1a0c,0x1001,ctrl,unit)==0x8062000cu,"video decoders need the library");
            put(out,{20,0,0,library,0x230000});check(video(0x3a8f0e2b,0x1001,out,info)==0x80620802u,"library memory has the queried size");
            put(out,{20,0,0,library+256,0x240000});check(video(0x3a8f0e2b,0x1001,out,info)==0x80620809u,"library memory is aligned to 256 KiB");
            put(out,{20,0,0,library,0x240000});
            check(!video(0x3a8f0e2b,0x1001,out,info)&&video(0x3a8f0e2b,0x1001,out,info)==0x80620808u&&video(0xaf9bdda7,0x1001,info,out)==0x80620808u,"a process has one video library");
            check(!video(0x0b47ebc1,0x1001,unit,out)&&word(out)<=0x100000,"the frame memory of a small stream fits");
            put(ctrl,{0,frames+256,0x100000});check(video(0x95ef1a0c,0x1001,ctrl,unit)==0x80620009u,"frame memory is aligned to 1 MiB");
            put(ctrl,{0,frames,0x100000});put(unit,{128,64,1});check(video(0x95ef1a0c,0x1001,ctrl,unit)==0x80620002u,"a decoder fits its library");
            put(unit,{64,64,1});
            check(!video(0x95ef1a0c,0x1001,ctrl,unit)&&word(ctrl)==1&&video(0x95ef1a0c,0x1001,ctrl,unit)==0x80620008u,"the library has one decoder per stream");
            check(video(0x9d576e7e,ctrl)==0x80000-1024,"an idle decoder takes a whole stream buffer");

            // An H.264 stream, own test data: 64x64 I_PCM macroblocks cropped to 60x64, the luma counting them.
            Bits stream;
            auto unit_start=[&](uint32_t type){stream.put(1,32);stream.put(type,8);};
            unit_start(0x67);stream.put(66,8);stream.put(0xc0,8);stream.put(30,8);stream.ue(0);stream.ue(0);stream.ue(2);stream.ue(1);stream.put(0,1);
            stream.ue(3);stream.ue(3);stream.put(3,2);stream.put(1,1);stream.ue(0);stream.ue(2);stream.ue(0);stream.ue(0);stream.put(0,1);stream.align(1);
            unit_start(0x68);stream.ue(0);stream.ue(0);stream.put(0,2);stream.ue(0);stream.ue(0);stream.ue(0);stream.put(0,3);stream.ue(0);stream.ue(0);stream.ue(0);stream.put(0,3);stream.align(1);
            unit_start(0x65);stream.ue(0);stream.ue(7);stream.ue(0);stream.put(0,4);stream.ue(0);stream.put(0,2);stream.ue(0);
            for(uint32_t block=0;block<16;block++){
                stream.ue(25);while(stream.used&7)stream.put(0,1);
                for(uint32_t i=0;i<384;i++)stream.put(i<256?16+8*block:i<320?100:200,8);
            }
            stream.align(1);
            for(uint32_t i=0;i<stream.bytes.size();i++)signals.write(data+i,stream.bytes[i],1);
            const uint32_t frame=data+0x8000;
            auto describe=[&](uint32_t pitch,uint32_t target){
                for(uint32_t i=0;i<25;i++)signals.write(picture+4*i,0,4);
                put(picture,{100,32,pitch,64,64});signals.write(picture+60,target,4);
                put(array,{7,1,array+12,picture});put(unit,{1,0x5f90,0,0,data,uint32_t(stream.bytes.size())});};
            describe(80,frame);
            check(video(0xcdb74e5d,ctrl,0,0)==0x80620009u&&video(0xcdb74e5d,0,unit,array)==0x80620009u,"decoding needs a decoder and a unit or a picture");
            signals.write(array+4,2,4);check(video(0xcdb74e5d,ctrl,unit,array)==0x80620002u,"one picture is returned at a time");
            describe(80,frame);
            uint32_t decoded=video(0xcdb74e5d,ctrl,unit,array);
            if(!decoded&&!word(array))decoded=video(0xd390d6e9,ctrl,array);
            check(!decoded&&word(array)==1&&word(picture+20)==64&&word(picture+24)==64&&!word(picture+28)&&word(picture+32)==4&&!word(picture+40)&&
                  word(picture+92)==1&&word(picture+96)==0x5f90,"the picture reports its coded size, cropping and time stamp");
            check(signals.read(frame,1)==16&&signals.read(frame+16,1)==24&&signals.read(frame+80*16,1)==48&&signals.read(frame+80*63+63,1)==136&&
                  signals.read(frame+80*64,1)==100&&signals.read(frame+80*64+1,1)==200&&signals.read(frame+80*95+63,1)==200,"luma and interleaved chroma use the frame's pitch");
            check(!video(0xd390d6e9,ctrl,array)&&!word(array),"no picture is left");
            describe(80,frame+4);
            decoded=video(0xcdb74e5d,ctrl,unit,array);if(!decoded&&!word(array))decoded=video(0xd390d6e9,ctrl,array);
            check(decoded==0x80620009u&&word(array)==1,"picture memory is aligned to 256 bytes");
            describe(72,frame);
            decoded=video(0xcdb74e5d,ctrl,unit,array);if(!decoded&&!word(array))decoded=video(0xd390d6e9,ctrl,array);
            check(decoded==0x80620005u,"the picture's pitch is a multiple of 16");
            check(!video(0x80c78430,ctrl)&&!video(0x1fad5c13,ctrl)&&video(0x1fad5c13,ctrl)==0x80620002u&&video(0x80c78430,0)==0x80620009u,"a video decoder is deleted once");
            check(!video(0x07b26b00,0x1001)&&video(0x07b26b00,0x1001)==0x8062080cu,"the video library ends once");
            check(!engine(0x489ff965,memory,frames)&&!engine(0x489ff965,memory,library)&&!engine(0x489ff965,memory,context)&&!engine(0xad30912d,memory),"empty codec memory is closed");
        }
        check(svc(a,0x3008,0x17fffff)==0x80020005u&&svc(a,0x3008,0x3740000)==0x80020005u&&!svc(a,0x3008,0x3740001),"the libult revision is validated");
    }
    {
        // A timed wait ends as timed out however its deadline falls between two looks at the waiting threads.
        Machine timed;timed.map(0x1000,4096,6);
        timed.imports.emplace(0x3020,Import{0x3020,0x859a24b1,0x6d212bac,"_sceKernelWaitSema"});
        timed.kernel_objects->semaphore_creators.insert(900);timed.semaphores[900]=Machine::Semaphore{"s",0,0,0,1};
        const int waiter=timed.create_thread(0x2001,4096,20);timed.create_thread(0x3001,4096,20);unsigned expired=0;
        timed.native=[&](Machine& m,Cpu& cpu,unsigned){
            if(m.current==1){m.threads.at(1).state=Thread::exited;return;}
            if(m.current!=waiter)return; // stays ready
            if(cpu.r[15]==0x2003){check(cpu.r[0]==0x80028005u,"a semaphore wait past its deadline times out");if(++expired==40)m.running=false;}
            if(cpu.r[15]!=0x3020){m.write(0x1100,150+7*expired,4);cpu.r[0]=900;cpu.r[1]=1;cpu.r[2]=0x1100;cpu.r[14]=0x2003;cpu.r[15]=0x3020;}
            m.service(cpu);
        };
        timed.run(0x1001,10);check(expired==40,"timed waits expire while another thread stays ready");
    }
    {
        // Service dispatch contract (Machine::service_call over the eight service groups): bindings redirect the PC,
        // a normal completion writes r0 and returns to LR, a wait leaves PC and registers on the stub with no result,
        // and an import that no group handles stops without touching the registers.
        Machine dispatch;dispatch.map(0x1000,4096,6);
        dispatch.imports.emplace(0x3000,Import{0x3000,0x859a24b1,0x0fb972f9,"sceKernelGetThreadId"});
        dispatch.imports.emplace(0x3010,Import{0x3010,0x859a24b1,0xdeadbeef,"sceTestServiceNoGroupHandles"});
        dispatch.imports.emplace(0x3020,Import{0x3020,0x859a24b1,0x6d212bac,"_sceKernelWaitSema"});
        dispatch.bindings.emplace(0x3030,0x2001);
        const int waiter=dispatch.create_thread(0x2001,4096,0x60);dispatch.current=waiter;
        Cpu call;call.r[15]=0x3000;call.r[14]=0x4001;call.r[1]=0x55;
        check(dispatch.service(call)&&call.r[0]==uint32_t(waiter)&&call.r[15]==0x4001&&call.r[1]==0x55,"a normal completion writes r0 and returns to LR");
        call.r[15]=0x3030;check(dispatch.service(call)&&call.r[15]==0x2001,"a binding redirects the PC to its native export");
        call.r[15]=0x3010;call.r[0]=0x77;bool stopped=false;std::string reason;
        try{dispatch.service(call);}catch(const Fault& error){stopped=true;reason=error.what();}
        check(stopped&&reason.find("unimplemented import: sceTestServiceNoGroupHandles")!=std::string::npos&&call.r[0]==0x77&&call.r[15]==0x3010,
              "an import no group handles stops with the registers untouched");
        dispatch.kernel_objects->semaphore_creators.insert(900);
        dispatch.semaphores[900]=Machine::Semaphore{"s",0,0,0,1};
        call.r[15]=0x3020;call.r[14]=0x4001;call.r[0]=900;call.r[1]=1;call.r[2]=0;
        check(dispatch.service(call)&&call.r[15]==0x3020&&call.r[0]==900&&dispatch.threads.at(waiter).state==Thread::waiting&&!dispatch.service_redirected,
              "a wait parks the PC on the stub, writes no result and clears the redirect flag");
    }
    {
        Machine reg;Cpu cpu;
        reg.imports.emplace(0x3000,Import{0x3000,0xc436f916,0x282027b7,"sceRegMgrIsBlueScreen"});
        auto& caps=reg.kernel_objects->processes.at(1).capability.emplace();
        auto query=[&](uint32_t code){cpu.r[15]=0x3000;cpu.r[14]=0x4000;cpu.r[0]=code;reg.service(cpu);return cpu.r[0];};
        check(!query(0x800d2711),"unprivileged RegMgr caller uses the substituted access error");
        caps[0]=0x40;
        check(!query(0x80af0002)&&!query(0x800e2711)&&!query(0)&&!query(0x800d2710)&&!query(0x800d4e2c),
              "other facilities and both exclusive neighbors are outside the registry failure range");
        check(query(0x800d2711)==1&&query(0x800d4e2b)==1&&query(0x800da711)==1&&query(0x800dce2b)==1,
              "RegMgr normalizes flagged errors at both inclusive bounds");
    }
    {
        Machine history;history.map(0x1000,4096,6);Cpu cpu;
        history.imports.emplace(0x3000,Import{0x3000,0x5cd2cad1,0xb94daa2f,"_sceErrorHistorySetDefaultFormat"});
        auto set=[&](uint32_t in){cpu.r[15]=0x3000;cpu.r[14]=0x4000;cpu.r[0]=in;history.service(cpu);return cpu.r[0];};
        auto& format=history.kernel_objects->error_history_format;
        check(set(0)==0x80010016u&&!format,"null error history format");
        history.write(0x1100,0x12345678,4);history.write(0x1104,1,4);
        check(!set(0x1100)&&format==0x12345678u,"history format copied from the guest");
        history.write(0x1100,0,4);
        for(auto flag:{0u,2u,3u,0x80000001u}){
            history.write(0x1104,flag,4);
            check(set(0x1100)==0x80010016u&&format==0x12345678u,"invalid history flags preserve the last format");
        }
        history.write(0x1104,1,4);
        check(!set(0x1100)&&format==0u,"zero is a valid replacement history format");
    }
    {
        Machine console;console.map(0x1000,4096,6);Cpu cpu;
        console.imports.emplace(0x3000,Import{0x3000,0xd473f968,0x6e283e2e,"_sceKernelGetOpenPsId"});
        auto get=[&](uint32_t out){cpu.r[15]=0x3000;cpu.r[14]=0x4000;cpu.r[0]=out;console.service(cpu);return cpu.r[0];};
        auto stops=[&](uint32_t out){try{get(out);}catch(const Fault&){return true;}return false;};
        check(get(0)==0x800f0c16u&&stops(0x1100),"null OpenPSID output and unspecified console identity");
        const std::string path="openpsid-fixture.bin";
        auto load=[&](size_t size){
            std::ofstream(path,std::ios::binary).write("0123456789abcdef!",size);
            try{load_open_psid(console,path);}catch(const Fault&){return false;}return true;
        };
        check(!load(15)&&!load(17)&&load(16)&&!load(16),"load exactly one console identity");
        std::remove(path.c_str());
        console.write(0x1ffc,0x12345678,4);
        check(stops(0x1ffc)&&console.read(0x1ffc,4)==0x12345678,"short OpenPSID output stays unchanged");
        console.write(0x1111,0xaa,1);
        for(auto address:{0x1101u,0x1200u})
            check(!get(address)&&!std::memcmp(console.ptr(address,16,false),"0123456789abcdef",16),"repeatable OpenPSID copy");
        check(console.read(0x1111,1)==0xaa,"OpenPSID has no extra terminator");
        // _vshSblAimgrGetConsoleId: a separate identity, for system programs only, which clears a refused caller's output.
        console.imports.emplace(0x3010,Import{0x3010,0x35c5acd4,0xf183726e,"_vshSblAimgrGetConsoleId"});
        auto id=[&](uint32_t out){cpu.r[15]=0x3010;cpu.r[0]=out;console.service(cpu);return cpu.r[0];};
        auto& caps=console.kernel_objects->processes.at(1).capability.emplace();
        check(id(0)==0x80010058u&&id(0x1101)==0x80010058u&&!console.read(0x1101,4)&&!console.read(0x110d,4),"ConsoleId needs a system program");
        caps[0]=0x40;bool stopped=false;try{id(0x1101);}catch(const Fault&){stopped=true;}
        check(stopped&&id(0)==0x800f0c16u,"unspecified ConsoleId stops");
        std::ofstream(path,std::ios::binary).write("fedcba9876543210",16);load_console_id(console,path);std::remove(path.c_str());
        check(!id(0x1101)&&!std::memcmp(console.ptr(0x1101,16,false),"fedcba9876543210",16),"ConsoleId is the console's own private value");
        console.imports.emplace(0x3030,Import{0x3030,0x35c5acd4,0x71d9db5c,"vshKernelSendSysEvent"});
        auto event=[&](uint32_t value){cpu.r[15]=0x3030;cpu.r[0]=value;console.service(cpu);return cpu.r[0];};
        check(event(1)==0x80010016u&&!console.kernel_objects->shell_ready&&!event(0)&&!event(0)&&console.kernel_objects->shell_ready,"only the shell-ready event exists");
        // _vshSblSsDecryptWithPortability: type 0 has no key; keyed types are refused, with the size and no data.
        console.imports.emplace(0x3020,Import{0x3020,0x35c5acd4,0x99506729,"_vshSblSsDecryptWithPortability"});
        auto decrypt=[&](uint32_t type,uint32_t size,uint32_t out){
            console.write(0x1300,size,4);for(unsigned i=0;i<32;i+=4)console.write(0x1304+i,0x11111111,4);
            if(out)for(unsigned i=0;i<0x28;i+=4)console.write(out+i,0xaaaaaaaa,4);
            cpu.r[15]=0x3020;cpu.r[0]=type;cpu.r[1]=0x1200;cpu.r[2]=0x1300;cpu.r[3]=out;console.service(cpu);return cpu.r[0];
        };
        check(!decrypt(0,16,0x1400)&&console.read(0x1400,4)==16&&console.read(0x1410,4)==0x11111111&&!console.read(0x1414,4),"key type 0 copies the data");
        check(decrypt(3,16,0x1400)==0x800f0016u&&console.read(0x1400,4)==16&&!console.read(0x1404,4)&&console.read(0x1424,4)==0xaaaaaaaa
              &&console.kernel_objects->secure_key_refusals==1,"a hardware key is refused, never invented");
        check(decrypt(3,17,0x1400)==0x800f1716u&&decrypt(21,16,0x1400)==0x800f0016u&&!console.read(0x1400,4)&&decrypt(3,16,0)==0x800f0016u&&console.kernel_objects->secure_key_refusals==1,"argument checks come first");
    }
    {
        Machine packages;packages.map(0x1000,4096,6);Cpu cpu;
        packages.imports.emplace(0x3000,Import{0x3000,0x8e3ec2e1,0x31406c49,"sceSblUsGetSpkgInfo"});
        auto& k=*packages.kernel_objects;
        auto& caps=k.processes.at(1).capability.emplace();k.system_version=0x03740000u;
        auto query=[&](uint32_t type,uint32_t out){cpu.r[15]=0x3000;cpu.r[14]=0x4000;cpu.r[0]=type;cpu.r[1]=out;packages.service(cpu);return cpu.r[0];};
        auto stops=[&](uint32_t type,uint32_t out){try{query(type,out);}catch(const Fault&){return true;}return false;};
        for(unsigned i=0;i<20;i+=4)packages.write(0x1100+i,0xaaaaaaaa,4);
        check(query(0x17,0)==0x800f022cu&&query(0x17,0x1100)==0x800f022cu,"SPKG capability before buffer");
        caps[0]=0x40;
        check(query(0x17,0)==0x800f0216u&&stops(0x17,0x1100)&&packages.read(0x1100,4)==0xaaaaaaaa,"OS version cannot supply missing system data");
        const std::string record="sa0-version-test.txt",digest(64,'b'),mount="sa0-"+digest+"/sa0";
        auto load=[&](std::string magic,std::string word,std::string path){
            std::ofstream(record,std::ios::binary)<<magic<<" 1\nversion "<<word<<"\nsource pup\nfirmware-sha256 "<<digest<<"\n";
            try{load_sa0_version(packages,record,path);}catch(const Fault&){return false;}return true;
        };
        check(!load("psvn-system-version","0x03740000",mount)&&!load("psvn-sa0-version","0x03a30000",mount)&&
              !load("psvn-sa0-version","0x03730000","other/sa0")&&!k.sa0_version,"reject swapped, malformed or unbound system data");
        check(load("psvn-sa0-version","0x03730000",mount)&&k.sa0_pup_sha256==digest&&k.system_version==0x03740000u,"separate installed package versions");
        std::remove(record.c_str());
        packages.write(0x1ffc,0x12345678,4);
        check(stops(0xd,0x1100)&&stops(0x17,0x1ffc)&&packages.read(0x1ffc,4)==0x12345678,"unsupported type or short output cannot partially write");
        check(!query(0x17,0x1100)&&packages.read(0x1100,4)==16&&packages.read(0x1104,4)==0x03730000u&&
              !packages.read(0x1108,4)&&!packages.read(0x110c,4)&&packages.read(0x1110,4)==0xaaaaaaaa,"SA0 info is exactly 16 bytes with zero status and reserved word");
        check(stops(1,0x1100),"an os0 version without its PUP is not assumed");k.system_version_source="pup";
        check(!query(1,0x1100)&&packages.read(0x1100,4)==16&&packages.read(0x1104,4)==0x03740000u&&!packages.read(0x1108,4),"the os0 package reports the installed system version");
        // The signed launch list of a PS TV (D53)
        const auto update=[&](uint32_t nid,uint32_t a0,uint32_t a1=0,uint32_t a2=0){
            packages.imports.insert_or_assign(0x3010,Import{0x3010,0x31406c49,nid,""});
            cpu.r[15]=0x3010;cpu.r[14]=0x4000;cpu.r[0]=a0;cpu.r[1]=a1;cpu.r[2]=a2;packages.service(cpu);return cpu.r[0];
        };
        auto& signed_list=k.vs0["data/internal/launch/list_launch_teleport.dat"].bytes;
        signed_list.assign(0x184,7);signed_list[16]=0;signed_list[17]=1;for(int i=18;i<24;i++)signed_list[size_t(i)]=0;
        k.launch_list={'l','i','s','t'};
        check(!update(0x4c06f41cu,0x184,0x1200),"allocate an update buffer");
        const uint32_t package=packages.read(0x1200,4);
        for(uint32_t i=0;i<signed_list.size();i++)packages.write(package+i,signed_list[i],1);
        const auto parameters=[&](std::initializer_list<uint32_t> words){uint32_t at=0x1300;for(const auto word:words){packages.write(at,word,4);at+=4;}};
        parameters({44,27,package,0x184,9});
        check(!update(0xc1792a1cu,27,0x1300,0x1204)&&packages.read(package+0x180,4)==0x7473696cu,"the launch list is opened in place");
        const uint32_t handle=packages.read(0x1204,4);
        parameters({44,0,0,0,0,0,0,0x1210,0x1214,0x1218,0x121c});
        check(!update(0xf403143eu,3,handle,0x1300)&&packages.read(0x1218,4)==5&&!packages.read(0x1214,4)&&update(0xf403143eu,3,handle+1,0x1300)==0x800f0202u,"a finished extraction is in state 5");
        check(!update(0x4897ad56u,3,handle,0x1300)&&packages.read(0x1308,4)==package,"and returns its buffer");
        parameters({44,27,package,0x184,9});
        bool other=false;try{update(0xc1792a1cu,27,0x1300,0x1204);}catch(const Fault&){other=true;}
        check(other,"any other package stops");
        check(!update(0xbd677f5au,package)&&update(0xbd677f5au,package)==0x800f0202u,"an update buffer is released once");
    }
    {
        // D41: SceModulemgr 3.74 sceKernelGetSystemSwVersion (0x810086e4 / 0x81003d10) over the console's version record.
        Machine version;version.map(0x1000,4096,6);
        version.imports.emplace(0x3000,Import{0x3000,0xeaed1616,0x5182e212,"sceKernelGetSystemSwVersion"});
        Cpu call;auto query=[&](uint32_t address){call.r[15]=0x3000;call.r[14]=0x4000;call.r[0]=address;version.service(call);return call.r[0];};
        for(uint32_t i=0;i<0x28;i+=4)version.write(0x1100+i,0xaaaaaaaau,4);
        version.write(0x1100,0x24,4);check(query(0x1100)==0x80020005u&&version.read(0x1104,4)==0xaaaaaaaau,"only a 0x28-byte buffer is accepted, untouched otherwise");
        version.write(0x1100,0x28,4);bool stopped=false;try{query(0x1100);}catch(const Fault&){stopped=true;}
        check(stopped,"an undetermined console version stops instead of being assumed");
        const std::string record="system-version-test.txt";
        auto load=[&](const std::string& text){std::ofstream(record,std::ios::binary)<<text;bool failed=false;try{load_system_version(version,record);}catch(const Fault&){failed=true;}return !failed;};
        const std::string firmware(64,'a');
        check(!load("psvn-system-version 1\nversion 0x3740000\nsource pup\nfirmware-sha256 "+firmware+"\n")&&
              !load("psvn-system-version 1\nversion 0x03740000\nsource guess\nfirmware-sha256 "+firmware+"\n")&&
              !load("psvn-system-version 1\nversion 0x03740000\nsource pup\nfirmware-sha256 abc\n")&&
              !load("psvn-system-version 1\nversion 0x03740000\nsource pup\nfirmware-sha256 "+firmware+"\nextra 1\n"),"malformed version records are refused");
        check(load("psvn-system-version 1\nversion 0x03650011\nsource pup\nfirmware-sha256 "+firmware+"\n")&&version.kernel_objects->system_version==0x03650011u&&
              version.kernel_objects->system_version_source=="pup"&&version.kernel_objects->system_version_firmware==firmware,"the record keeps the word and its provenance");
        std::remove(record.c_str());
        check(!query(0x1100)&&version.read(0x1100,4)==0x28&&std::string(reinterpret_cast<const char*>(version.ptr(0x1104,0x1c)))=="3.65"&&
              !version.read(0x1104+5,4)&&!version.read(0x111c,4)&&version.read(0x1120,4)==0x03650011u&&!version.read(0x1124,4),
              "the 0x28-byte result holds the BCD string, zero padding, the raw word and 0");
        {
            // One version per logical console: a thread of another process reads the same word.
            const int other=version.create_thread(0x2001,4096,0x60);version.kernel_objects->thread_process[other]=2;
            const int saved=version.current;version.current=other;version.write(0x1100,0x28,4);
            check(!query(0x1100)&&version.read(0x1120,4)==0x03650011u,"every process reads the console's version");version.current=saved;
        }
        version.kernel_objects->system_version=0x10000000u;query(0x1100);
        check(std::string(reinterpret_cast<const char*>(version.ptr(0x1104,0x1c)))=="10.00","the major uses both BCD nibbles");
    }
    Machine settings;settings.map(0x1000,4096,6);Cpu parameter;
    auto store=[](const char* text){std::ofstream("registry-test.txt",std::ios::binary)<<text;return std::string("registry-test.txt");};
    const std::string header="psvn-registry 3 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 0x104\n";
    for(std::string bad:{std::string("psvn-registry 3 x\n"),std::string("psvn-registry 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 0x104\nint /A/b 1\n"),
        std::string("psvn-registry 3 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef 0x102\n"),header+std::string("int /A/b 1\nint /A/b 2\n"),
        header+std::string("int /A/b 1\nstr /A/b 00\n"),header+std::string("str /A/b 0\n"),header+std::string("str /A/b 0G\n"),header+std::string("str /A/b 4142\nstr /A/b 00\n"),
        header+"str /A/b "+std::string(2*0x7c1,'0')+"\n",
        header+std::string("int /A/b 4294967296\n"),header+std::string("int A/b 1\n"),header+std::string("str /A/b x\n")}){
        Machine invalid;blocked=false;
        try{load_registry_store(invalid,store(bad.c_str()),"");}catch(const Fault&){blocked=true;}
        check(blocked,"malformed registry store stops before a session");
    }
    {
        auto configuration=[](Machine& m){
            m.imports.insert_or_assign(0x3000,Import{0x3000,0x9785db68u,0x9d619f35u,"sceBtGetConfiguration"});
            Cpu c;c.r[15]=0x3000;c.r[0]=0xdeadbeef;m.service(c);return c.r[0];
        };
        Machine missing;
        blocked=false;try{configuration(missing);}catch(const Fault&){blocked=true;}
        check(blocked,"missing Bluetooth settings cannot become a disabled adapter");
        for(unsigned i=0;i<8;i++){
            Machine device;
            auto data=header+"int /CONFIG/BT/bt_enable "+std::to_string(i&1u)+"\nint /CONFIG/SYSTEM/flight_mode "+
                std::to_string((i>>1)&1u)+"\nint /CONFIG/BT/bt_config "+std::to_string(i>>2)+"\n";
            load_registry_store(device,store(data.c_str()),"");
            device.kernel_objects->registry.at("/CONFIG/BT/bt_enable")^=1;
            check(configuration(device)==std::array<unsigned,8>{0,9,2,11,128,128,130,130}[i],
                  "Bluetooth configuration reports the initialized console state independently of later registry writes");
            device.kernel_objects->dip_switches[152/32]|=1u<<(152%32);
            blocked=false;try{configuration(device);}catch(const Fault&){blocked=true;}
            check(blocked,"the handheld snapshot does not stand in for the Dolce configuration path");
        }
    }
    load_registry_store(settings,store((header+"int /CONFIG/X/y 2271560481\nint /CONFIG/SYSTEM/initialize 0\n").c_str()),"");
    initialize_registry_parameter(settings,7,"/CONFIG/X/y");initialize_registry_parameter(settings,8,"/CONFIG/X/missing");
    settings.imports.emplace(0x3000,Import{0x3000,1,1,"sceRegMgrSystemParamGetInt"});
    parameter.r[15]=0x3000;parameter.r[0]=7;parameter.r[1]=0x1000;settings.service(parameter);
    check(!parameter.r[0]&&settings.read(0x1000,4)==0x87654321,"registry parameter reads the console store with exact 32-bit bits");
    for(uint32_t id:{8u,9u}){
        settings.write(0x1000,0xdeadbeef,4);parameter.r[15]=0x3000;parameter.r[0]=id;blocked=false;try{settings.service(parameter);}catch(const Fault&){blocked=true;}
        check(blocked&&settings.read(0x1000,4)==0xdeadbeef,"unresolved registry state cannot fabricate a default or change output");
    }
    blocked=false;try{initialize_registry_parameter(settings,7,"/CONFIG/X/z");}catch(const Fault&){blocked=true;}check(blocked,"parameter bootstrap cannot be replaced");
    blocked=false;try{load_registry_store(settings,"registry-test.txt","");}catch(const Fault&){blocked=true;}check(blocked,"console registry store loads once");
    settings.create_thread(0x4001,4096,0x10000100);blocked=false;try{initialize_registry_parameter(settings,9,"/CONFIG/X/y");}catch(const Fault&){blocked=true;}check(blocked,"registry boot configuration cannot be injected into an executing session");
    for(auto [auth,expected]:std::array<std::pair<uint64_t,uint32_t>,5>{{
        {0x210abcde12345678ull,1},{0x2110000000000000ull,0},{0x2f00000000000001ull,1},{0x2f00000000000002ull,0},{0x2800000000008005ull,0}
    }}){
        Machine identity;Cpu query;identity.process_budget=ProcessBudget::full_game;initialize_process_auth(identity,auth);
        identity.imports.emplace(0x3000,Import{0x3000,1,1,"sceAppMgrIsGameProgram"});query.r[15]=0x3000;query.r[1]=0x12345678;identity.service(query);
        check(query.r[0]==expected&&query.r[1]==0x12345678,"game-program classification follows original AuthID rules independently of budget class");
        identity.imports.emplace(0x3010,Import{0x3010,1,2,"sceAppMgrIsNonGameProgram"});query.r[15]=0x3010;identity.service(query);
        check(query.r[0]==(uint32_t(auth>>32&0xfff00000u)==0x2f000000u),"non-game classification is not the inverse of game classification");
        blocked=false;try{initialize_process_auth(identity,0);}catch(const Fault&){blocked=true;}check(blocked,"process AuthID cannot be overwritten by another bootstrap");
    }
    Machine paths;paths.map(0x1000,4096,6);Cpu path_cpu;
    paths.imports.emplace(0x3000,Import{0x3000,1,1,"_sceAppMgrConvertVs0UserDrivePath"});
    auto convert_path=[&](const std::string& path,uint32_t size=256){std::memcpy(paths.ptr(0x1100,uint32_t(path.size()+1),true),path.c_str(),path.size()+1);path_cpu.r[15]=0x3000;path_cpu.r[0]=0x1100;path_cpu.r[1]=0x1300;path_cpu.r[2]=size;path_cpu.r[3]=0x1500;paths.service(path_cpu);return path_cpu.r[0];};
    check(convert_path("vs0:app",63)==0x80800001u&&paths.read(0x1300,1)==0,"short vs0 output returns original parameter error and copies the empty local result");
    blocked=false;try{convert_path("vs0:app");}catch(const Fault&){blocked=true;}check(blocked,"vs0 path conversion cannot guess missing SELF attributes");
    initialize_process_auth(paths,0x2800000000000001ull);std::array<uint8_t,32> path_attribute{};initialize_process_attribute(paths,path_attribute);
    check(convert_path("vs0:vsh/shell/example.rco")==0&&paths.string(0x1300)=="vs0:vsh/shell/example.rco","clear attribute 0x81 preserves a system resource path");
    check(convert_path("vs0:app/NPXS10000")==0&&paths.string(0x1300)=="vs0:app/NPXS10000","authorized ordinary vs0 paths are preserved");
    check(convert_path(std::string(80,'x'),64)==0x80800001u&&paths.read(0x133f,1)=='x',"truncated vs0 output retains original nonterminated bytes and error");
    check(convert_path("vs0:sys/external/a")==0x80801002u&&paths.read(0x1300,1)==0,"external path conversion requires an actual AppMgr application");
    paths.kernel_objects->applications[0]=KernelObjects::Application{0x1002,0x12,1,"shell",{}};
    for(const char* external:{"vs0:sys/external/a","vs0:/data/external/a"})check(convert_path(external)==0&&paths.string(0x1300)==external,"empty original application mount list preserves external paths");
    check(convert_path("vs0:sys/external/"+std::string(70,'x'),64)==0&&paths.string(0x1300).size()==63,"missing user-drive mount follows original forced termination on truncation");
    auto& mounts=paths.kernel_objects->applications[0]->user_drive_mounts;
    mounts.emplace(0x3ef,"test:");mounts.emplace(0x3f0,"sd0123456789ab:");
    for(const auto& slash:{std::string{},std::string{"/"}}){
        check(!convert_path("vs0:"+slash+"sys/external/a")&&paths.string(0x1300)=="test:/a","system drive substitution");
        check(!convert_path("vs0:"+slash+"data/external/a")&&paths.string(0x1300)=="sd0123456789ab:/a","data drive substitution");
    }
    check(!convert_path("vs0:sys/external/"+std::string(70,'x'),64)&&paths.string(0x1300)=="test:/"+std::string(47,'x'),
          "mount substitution reserves the full sixteen-byte field");
    mounts.clear();
    blocked=false;try{initialize_process_attribute(paths,path_attribute);}catch(const Fault&){blocked=true;}check(blocked,"SELF attribute bootstrap cannot overwrite permissions");
    paths.kernel_objects->processes.at(1).attribute->at(16)=0x40;
    check(convert_path("vs0:app")==0x80800009u&&paths.read(0x1300,1)==0,"set attribute 0x81 requires a matching authority and path");
    paths.kernel_objects->processes.at(1).auth_id=0x2800000000008005ull;
    check(convert_path("vs0:/data/external/cert/a")==0&&paths.string(0x1300)=="vs0:/data/external/cert/a","ACMgr's matching authority and path prefix grant access without an attribute bypass");
    check(convert_path("vs0:data/external/other")==0x80800009u,"ACMgr allowlist does not grant an adjacent directory");
    Machine unknown_identity;Cpu unknown_query;unknown_identity.imports.emplace(0x3000,Import{0x3000,1,1,"sceAppMgrIsGameProgram"});unknown_query.r[15]=0x3000;
    blocked=false;try{unknown_identity.service(unknown_query);}catch(const Fault&){blocked=true;}check(blocked,"missing SELF metadata cannot fabricate a program classification");
    {
        Machine io;Cpu cpu;auto& k=*io.kernel_objects;
        io.map(0x1000,0x400,6);
        auto path=[&](const char* name){std::memcpy(io.ptr(0x1000,64,true),name,std::strlen(name)+1);};
        auto call=[&](const char* name,uint32_t nid,uint32_t a,uint32_t b=0,uint32_t c=0,uint32_t d=0){
            io.imports.insert_or_assign(0x2000,Import{0x2000,0xf2ff276e,nid,name});
            cpu.r[15]=0x2000;cpu.r[0]=a;cpu.r[1]=b;cpu.r[2]=c;cpu.r[3]=d;
            io.service(cpu);return cpu.r[0];
        };
        auto stat=[&](){return call("_sceIoGetstat",0x8e7e11f2,0x1000,0x1100);};
        auto open=[&](unsigned flags){return call("_sceIoOpen",0xcc67b6fd,0x1000,flags,0,0x1200);};
        path("sa0:/data/Asset.bin");
        blocked=false;try{stat();}catch(const Fault&){blocked=true;}check(blocked,"sa0 must be installed explicitly");
        auto& file=k.sa0["data/asset.bin"];file.bytes={1,2,3,4};file.stat[8]=4;
        check(!stat()&&io.read(0x1108,4)==4,"sa0 canonical path and stat");
        check(open(0x602)==0x8001001eu&&k.asset_handles.empty(),"sa0 cannot be created or truncated");
        auto fd=open(1),other=open(1);
        check(fd!=other&&k.asset_handles.size()==2,"sa0 independent descriptors");
        auto read=[&](unsigned id,unsigned size){return call("sceIoRead",0xfdb32293,id,0x1300,size);};
        check(read(fd,2)==2&&io.read(0x1300,2)==0x0201,"sa0 initial bytes");
        io.write(0x1200,1,4);
        check(call("_sceIoPread",0x539fd5c4,fd,0x1300,2,0x1200)==2&&io.read(0x1300,2)==0x0302,"sa0 offset ABI");
        check(read(fd,8)==2&&io.read(0x1300,2)==0x0403&&!read(fd,1),"pread preserves cursor, short read then EOF");
        io.write(0x1200,0xffffffff,4);io.write(0x1204,0xffffffff,4);io.write(0x1208,2,4);
        check(call("_sceIoLseek",0xa604764a,fd,0x1200)==3&&!cpu.r[1]&&read(fd,1)==1&&io.read(0x1300,1)==4,"signed 64-bit seek from end");
        check(call("sceIoLseek32",0x49252b9b,other,0xffffffff,0)==0x80010016u,"negative seek rejected");
        k.processes.emplace(2,KernelObjects::Process{});k.thread_process[io.current]=2;
        check(read(other,1)==0x80010009u,"sa0 descriptors are process owned");
        k.thread_process[io.current]=1;
        check(read(other,1)==1&&io.read(0x1300,1)==1,"failed operations preserve independent cursor");
        {
            // D31: libpvf/libSceFt2 request a VFS buffer cache; exFAT sa0/vs0 files have none.
            auto ioctl=[&](unsigned id,unsigned command,uint32_t arg,uint32_t arglen,uint32_t buf=0,uint32_t buflen=0){
                io.write(0x1380,arglen,4);io.write(0x1384,buf,4);io.write(0x1388,buflen,4);
                return call("_sceIoIoctl",0x1d2988f1,id,command,arg,0x1380);
            };
            for(unsigned i=0;i<8;i++)io.write(0x1340+4*i,0,4);
            io.write(0x134c,0x8000,4);io.write(0x1354,8,4);
            check(ioctl(fd,0x1001,0x1340,0x20)==0x80010069u,"sa0 files have no VFS buffer cache");
            check(ioctl(fd,0x1001,0,0)==0x80010016u,"cache setting requires an argument record");
            io.write(0x1358,1,4);
            check(ioctl(fd,0x1001,0x1340,0x20)==0x80010016u,"cache setting rejects a nonzero reserved word");
            io.write(0x1358,0,4);io.write(0x1360,0x12345678,4);
            check(ioctl(fd,0x1002,0,0,0x1340,0x20)==0x80010069u&&io.read(0x1360,4)==0x12345678,"cache query writes nothing without a cache");
            check(ioctl(fd,0x1002,0x1340,0x20)==0x80010016u,"cache query requires an output record");
            blocked=false;try{ioctl(fd,0x1001,0x1340,0x18);}catch(const Fault&){blocked=true;}check(blocked,"short cache record stops");
            blocked=false;try{ioctl(fd,0x1003,0x1340,0x20);}catch(const Fault&){blocked=true;}check(blocked,"unaudited asset ioctl stops");
            k.thread_process[io.current]=2;
            check(ioctl(fd,0x1001,0x1340,0x20)==0x80010009u,"foreign descriptor ioctl rejected");
            k.thread_process[io.current]=1;
        }
        check(!call("sceIoClose",0xc70b8886,fd)&&!k.asset_handles.contains(int(fd)),"sa0 close releases handle");
        path("sa0:data/missing");
        check(stat()==0x80010002u&&!io.read(0x1108,4)&&open(1)==0x80010002u,"missing sa0 file clears stat");
        path("sa0:data/../outside");
        blocked=false;try{open(1);}catch(const Fault&){blocked=true;}check(blocked,"sa0 traversal rejected");
        path("vs0:/vsh/example.RCO");
        blocked=false;try{open(1);}catch(const Fault&){blocked=true;}check(blocked,"missing vs0 stops");
        k.vs0["vsh/example.rco"].bytes={5,6};
        k.vs0["vsh/example.rco"].stat[8]=2;
        check(open(2)==0x8001001eu&&open(0x10002)==0x8001001eu&&open(0x10201)==0x8001001eu,"vs0 denies writes and creation with either suspend policy");
        for(unsigned flags:{0x10000u,0x14001u,0x20001u}){
            blocked=false;try{open(flags);}catch(const Fault&){blocked=true;}
            check(blocked,"a suspend flag never implies read access or enables unrelated open flags");
        }
        auto transient=open(0x10001);
        check(read(transient,3)==2&&io.read(0x1300,2)==0x605&&!read(transient,1),"suspend policy preserves read access and EOF");
        check(!call("sceIoClose",0xc70b8886,transient),"close transient asset");
        auto asset=open(1);
        auto fstat=[&](){return call("_sceIoGetstatByFd",0xe6c53567,asset,0x1100);};
        check(!fstat()&&io.read(0x1108,4)==2,"descriptor stat reports the opened resource size");
        k.thread_process[io.current]=2;
        check(fstat()==0x80010009u&&!io.read(0x1108,4),"foreign descriptor stat clears output");
        check(read(asset,2)==0x80010009u,"vs0 descriptor ownership");
        k.thread_process[io.current]=1;
        check(read(asset,3)==2&&io.read(0x1300,2)==0x605&&k.vs0_bytes_read==4,"vs0 reads installed bytes");
        check(!call("sceIoClose",0xc70b8886,asset),"close vs0 resource");
        {
            namespace fs=std::filesystem;
            const auto base=fs::temp_directory_path()/("psvn-app0-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
            fs::create_directories(base/"Data");
            std::ofstream(base/"Data"/"Level 1.bin",std::ios::binary)<<"abcdef";
            std::ofstream(base/"eboot.bin",std::ios::binary)<<std::string("SCE\0rest",8);
            load_application(io,base);
            path("app0:/Data/Level 1.bin");
            check(!stat()&&io.read(0x1108,4)==6,"app0 stat reports the installed size");
            const auto level=open(1);
            check(read(level,4)==4&&io.read(0x1300,4)==0x64636261&&read(level,4)==2&&io.read(0x1300,2)==0x6665&&!read(level,1),"app0 is read by range from the user's folder");
            check(k.app0_bytes_read==6&&k.app0.at("Data/Level 1.bin").bytes.empty(),"app0 content is not held in memory");
            check(!call("sceIoClose",0xc70b8886,level),"close an app0 file");
            path("app0:Data");check(!stat()&&io.read(0x1100,4)&0x1000,"app0 lists its directories");
            path("app0:Data/none.bin");check(stat()==0x80010002u&&open(1)==0x80010002u,"absent app0 file");
            path("app0:data/LEVEL 1.bin");check(!stat()&&io.read(0x1108,4)==6,"app0 names fold case");
            path("app0:DATA");check(!stat()&&io.read(0x1100,4)&0x1000,"app0 directories fold case");
            for(const char* stopped:{"app0:Eboot.bin","app0:eboot.bin","app0:Data"}){
                path(stopped);blocked=false;try{open(1);}catch(const Fault&){blocked=true;}check(blocked,"images and directories never open as data");
            }
            path("app0:Data/Level 1.bin");blocked=false;try{open(2);}catch(const Fault&){blocked=true;}check(blocked,"app0 write access stops");
            remove_tree(base);
        }
        path("vs0:vsh/absent.rco");
        check(open(1)==0x80010002u&&open(0x10001)==0x80010002u,"absent vs0 RCO");
        path("vs0:vsh/module.self");
        check(open(1)==0x80010002u,"an absent vs0 file of any type is ENOENT");
        {auto& image=k.vs0["vsh/image.self"];image.executable=true;}
        path("vs0:vsh/image.self");
        for(unsigned flags:{1u,0x10001u}){
            blocked=false;try{open(flags);}catch(const Fault&){blocked=true;}check(blocked,"opening a vs0 executable image stops");
        }
        {
            // The Shell parses the plain SELF header of the system applications it registers.
            auto& image=k.vs0["vsh/image.self"];image.bytes={'S','C','E',0,3,0};image.stat[8]=9;
            const auto self=open(1);
            check(read(self,4)==4&&io.read(0x1300,4)==0x454353,"a SELF header is served");
            auto seek=[&](uint32_t offset,uint32_t whence){
                io.imports.insert_or_assign(0x2000,Import{0x2000,1,1,"sceIoLseek32"});
                cpu.r[15]=0x2000;cpu.r[0]=self;cpu.r[1]=offset;cpu.r[2]=whence;io.service(cpu);return cpu.r[0];
            };
            check(seek(0,2)==9&&!read(self,4),"the end of a SELF is its installed size");
            check(seek(4,0)==4,"a SELF seeks inside its installed size");
            blocked=false;try{read(self,4);}catch(const Fault&){blocked=true;}check(blocked,"bytes past the SELF header stop");
            check(!call("sceIoClose",0xc70b8886,self),"close the SELF header");
        }
        k.vs0.erase("vsh/image.self");
        {
            // The recovery finds each system application by the stat of its installed directory.
            auto& folder=k.asset_directories["vs0:app/own00001"];folder[0]=4;folder[1]=0x11;
            path("vs0:app/OWN00001");
            check(!call("_sceIoGetstat",0x8e7e11f2,0x1000,0x1100)&&io.read(0x1100,4)==0x1104,"an installed vs0 directory has a stat");
            blocked=false;try{open(1);}catch(const Fault&){blocked=true;}check(blocked,"opening an asset directory as a file stops");
            path("vs0:app/OWN00002");
            check(call("_sceIoGetstat",0x8e7e11f2,0x1000,0x1100)==0x80010002u&&!io.read(0x1100,4),"an absent vs0 directory is ENOENT");
        }
        k.pd0_data["systembgm/test.at9"].bytes={9,8,7};
        k.pd0_data["systembgm/test.at9"].stat[8]=3;
        path("pd0:/DATA/SystemBGM/test.at9");
        check(!stat()&&io.read(0x1108,4)==3&&open(2)==0x8001001eu,"pd0 assets have read-only stat and open semantics");
        path("pd0:data/systembgm/test.at9");asset=open(1);
        check(!fstat()&&read(asset,4)==3&&io.read(0x1300,2)==0x809&&k.pd0_bytes_read==3&&k.vs0_bytes_read==8,"pd0 descriptors count only installed data bytes");
        auto set_priority=[&](uint32_t fd,uint32_t priority){return call("sceIoSetPriorityForSystem",0x27373135,fd,priority);};
        auto get_priority=[&](uint32_t fd){return call("sceIoGetPriorityForSystem",0xef5432ed,fd);};
        auto& io_access=k.processes.at(1).capability;
        io_access.emplace();io_access->at(0)=0x30;
        check(set_priority(0,14)==0x80010058u&&get_priority(asset)==0x80010058u,"I/O access check precedes descriptor lookup");
        io_access->at(0)=0x40;
        const auto sibling=open(1);
        blocked=false;try{get_priority(sibling);}catch(const Fault&){blocked=true;}
        check(blocked&&!set_priority(asset,14)&&!set_priority(sibling,0)&&get_priority(asset)==14&&!get_priority(sibling),
              "priority is explicit and independent across two opens of the same asset");
        check(!set_priority(sibling,15)&&set_priority(sibling,16)==0x80010016u&&get_priority(sibling)==15,
              "a failed priority update preserves the previous level");
        check(!call("sceIoClose",0xc70b8886,sibling)&&get_priority(sibling)==0xc0010009u&&set_priority(sibling,16)==0xc0010009u,
              "closed file UID conversion fails before range validation");
        check(!call("sceIoClose",0xc70b8886,asset),"close pd0 resource");
        path("pd0:data/missing.at9");
        check(stat()==0x80010002u&&!io.read(0x1108,4),"an absent file on mounted pd0 clears the stat");
        for(auto denied:{"pd0:app/title/file","pd0:license/test","pd0:data/../app/test"}){
            path(denied);blocked=false;try{open(1);}catch(const Fault&){blocked=true;}
            check(blocked,"pd0 does not expose applications, licenses or traversal");
        }
        // The database recovery asks whether the pre-install partition has applications.
        path("pd0:app");
        check(stat()==0x80010002u&&!io.read(0x1108,4),"an installation without applications has no pd0:app directory");
        k.pd0_entries.insert("app/");blocked=false;try{stat();}catch(const Fault&){blocked=true;}
        check(blocked,"an installed pd0:app directory stops until its tree is bound");
        k.pd0_entries.clear();
        {
            // AppMgr 3.74 _sceAppMgrGameDataMount (0x8103406d -> 0x8101b4c0) when the title's PARAM.SFO is absent.
            io.map(0x4000,0x1000,6);
            auto mount=[&](uint32_t source,uint32_t output){
                io.write(0x1300,output,4);if(output)std::memset(io.ptr(output,16,true),0xaa,16);
                io.imports.insert_or_assign(0x2000,Import{0x2000,0x8af17416,0x454eb183,"_sceAppMgrGameDataMount"});
                cpu.r[15]=0x2000;cpu.r[0]=source;cpu.r[1]=0;cpu.r[2]=0;cpu.r[3]=0x1300;io.service(cpu);return cpu.r[0];
            };
            path("pd0:/app/NPXS10007");
            check(mount(0x1000,0)==0x80800001u,"a null output reaches the core as 0x80800001");
            check(mount(0x1000,0x1340)==0x80801002u&&!io.read(0x1340,4),"a caller without an application slot gets 0x80801002 and a zeroed name");
            k.applications[0]=KernelObjects::Application{0x1002,0x12,1,"shell",{}};
            check(mount(0,0x1340)==0x80800001u,"a null path is 0x80800001");
            path("pd0:/app/../NPXS10007");
            check(mount(0x1000,0x1340)==0x80800001u,"the AppMgr normaliser rejects a parent component");
            std::memset(io.ptr(0x4000,0x124,true),'a',0x124);
            check(mount(0x4000,0x1340)==0x8002710bu,"a path with no NUL in 0x124 bytes is 0x8002710b");
            path("pd0:/app/NPXS10007");
            check(mount(0x1000,0x1340)==0x8080000du&&!io.read(0x1340,4)&&!io.read(0x134c,4),"a title absent from pd0 is 0x8080000d with a zeroed name");
            k.pd0_entries.insert("app/");
            check(mount(0x1000,0x1340)==0x8080000du,"an installed app directory without the title is still 0x8080000d");
            k.pd0_entries.insert("app/npxs10007/");k.pd0_entries.insert("app/npxs10007/sce_sys/");k.pd0_entries.insert("app/npxs10007/sce_sys/param.sfo");
            blocked=false;try{mount(0x1000,0x1340);}catch(const Fault&){blocked=true;}
            check(blocked,"an installed, encrypted title stops until a decrypted tree is bound (D43)");
            k.pd0_entries.clear();k.pd0_data.clear();k.emmc_absent.emplace();k.emmc_absent->insert("pidata");
            check(mount(0x1000,0x1340)==0x80010013u,"an absent pidata partition is returned unchanged");
        }
    }
    Machine model_query;Cpu model_cpu;model_query.imports.emplace(0x3000,Import{0x3000,1,1,"vshKernelCheckModelCapability"});model_cpu.r[15]=0x3000;
    blocked=false;try{model_query.service(model_cpu);}catch(const Fault&){blocked=true;}check(blocked,"model service cannot bypass missing process capabilities");
    initialize_process_auth(model_query,0x2800000000008005ull);std::array<uint8_t,32> capability{};initialize_process_capability(model_query,capability);
    model_cpu.r[15]=0x3000;model_query.service(model_cpu);check(model_cpu.r[0]==0x80010058u,"system AuthID alone cannot grant VSH permission");
    model_query.kernel_objects->processes.at(1).capability->at(0)=0x40;
    model_query.imports.emplace(0x3008,Import{0x3008,1,1,"vshDisplaySetInvertColors"});
    auto invert=[&](uint32_t head,uint32_t enabled){model_cpu.r[15]=0x3008;model_cpu.r[0]=head;model_cpu.r[1]=enabled;model_query.service(model_cpu);return model_cpu.r[0];};
    model_query.kernel_objects->processes.at(1).capability->at(0)=0;
    check(invert(0,1)==0x80010058u&&!model_query.kernel_objects->display_color_configured,"display color changes require the original VSH system-program capability");
    model_query.kernel_objects->processes.at(1).capability->at(0)=0x40;
    check(invert(2,1)==0x80290000u&&!model_query.kernel_objects->display_color_configured,"invalid display head does not change color-conversion state");
    check(invert(1,2)==0&&model_query.kernel_objects->display_invert[1]==2&&invert(0,0)==0&&model_query.kernel_objects->display_invert[0]==0,"display inversion retains each head's original raw configuration, including disable");
    model_query.framebuffer=1;blocked=false;try{model_query.present();}catch(const Fault& e){blocked=std::string(e.what()).find("color-conversion")!=std::string::npos;}
    check(blocked&&model_query.scanout.empty(),"unimplemented display CSC cannot silently present unconverted pixels");model_query.framebuffer=0;
    {
        model_query.map(0x7f000000,4096,6);
        model_query.imports.emplace(0x300c,Import{0x300c,1,1,"_vshDisplaySetViewportConf"});
        auto& viewports=model_query.kernel_objects->display_viewport;
        auto viewport=[&](uint32_t head,uint32_t plane,uint32_t conf,uint32_t size){
            model_query.write(0x7f000100,size,4);model_cpu.r[15]=0x300c;model_cpu.r[0]=head;model_cpu.r[1]=plane;model_cpu.r[2]=conf;model_cpu.r[3]=0x7f000100;
            model_query.service(model_cpu);return model_cpu.r[0];};
        auto conf=[&](uint32_t size,uint32_t x,uint32_t y,uint32_t w,uint32_t h){for(uint32_t i=0,v[5]={size,x,y,w,h};i<5;i++)model_query.write(0x7f000000+4*i,v[i],4);};
        conf(20,32,16,896,512);
        check(viewport(0,1,0x7f000000,24)==0x8002710bu&&!viewports[0][1],"viewport copy size above 20 precedes every other check");
        model_query.kernel_objects->processes.at(1).capability->at(0)=0;
        check(viewport(0,1,0x7f000000,20)==0x80010058u&&!viewports[0][1],"viewport changes require a system program");
        model_query.kernel_objects->processes.at(1).capability->at(0)=0x40;
        check(viewport(2,1,0x7f000000,20)==0x80290000u&&viewport(0,2,0x7f000000,20)==0x80290000u,"viewport head and plane are 0 or 1");
        conf(16,32,16,896,512);check(viewport(0,1,0x7f000000,20)==0x80290001u,"viewport descriptor size must be 20");
        conf(20,641,0,896,512);check(viewport(0,1,0x7f000000,20)==0x80290001u,"viewport x is at most 640");
        conf(20,0,365,896,512);check(viewport(0,1,0x7f000000,20)==0x80290001u&&!viewports[0][1],"viewport y is at most 364");
        conf(20,32,16,896,512);
        check(!viewport(0,1,0x7f000000,20)&&viewports[0][1]==std::array<uint32_t,4>{32,16,896,512},"a scaled viewport is stored per head and plane");
        model_query.framebuffer=1;blocked=false;try{model_query.present();}catch(const Fault& e){blocked=std::string(e.what()).find("viewport")!=std::string::npos;}
        check(blocked,"composition stops on viewport scaling instead of ignoring it");model_query.framebuffer=0;
        conf(20,0,0,960,544);check(!viewport(0,1,0x7f000000,20)&&!viewports[0][1],"the full panel rectangle is the identity viewport");
        check(!viewport(1,0,0,20)&&!viewports[1][0],"a null configuration restores the identity");
        bool partial=false;try{viewport(0,0,0x7f000000,12);}catch(const Fault&){partial=true;}
        check(partial,"a partial configuration copy stops");
    }
    {
        Machine clocks;Cpu clock_cpu;
        auto clock=[&](const char* name){clocks.imports.insert_or_assign(0x3000,Import{0x3000,0x1082da7f,1,name});clock_cpu.r[15]=0x3000;clocks.service(clock_cpu);return clock_cpu.r[0];};
        bool stopped=false;try{clock("scePowerGetGpuClockFrequency");}catch(const Fault&){stopped=true;}
        check(stopped,"process clock requests need the original AuthID");
        initialize_process_auth(clocks,0x2800000000000001ull);
        check(clock("scePowerGetBusClockFrequency")==222&&clock("scePowerGetArmClockFrequency")==333&&
              clock("scePowerGetGpuXbarClockFrequency")==111&&clock("scePowerGetGpuClockFrequency")==0,"a non-game program requests no GPU clock");
        clocks.kernel_objects->processes.at(1).power_clocks.reset();clocks.kernel_objects->processes.at(1).auth_id=0x2100000000000123ull;
        check(clock("scePowerGetGpuClockFrequency")==111,"a game program requests the 111 MHz GPU clock");
    }
    Machine av_query(StartupContext::direct_entry);Cpu av_cpu;
    initialize_process_auth(av_query,0x2800000000000001ull);initialize_process_capability(av_query,capability);
    av_query.imports.emplace(0x3000,Import{0x3000,1,1,"sceAVConfigDisplayOn"});
    auto display_on=[&](){av_cpu.r[15]=0x3000;av_query.service(av_cpu);return av_cpu.r[0];};
    check(display_on()==0x80010058u&&!av_query.kernel_objects->avconfig,"AVConfig rejects a caller without the system-program capability before reading console state");
    av_query.map(0x1000,4096,6);
    auto av_call=[&](uint32_t nid,uint32_t first,uint32_t second=0,uint32_t third=0){
        av_query.imports.insert_or_assign(0x3004,Import{0x3004,0x79e0f03f,nid,"SceAVConfig"});
        av_cpu.r[15]=0x3004;av_cpu.r[0]=first;av_cpu.r[1]=second;av_cpu.r[2]=third;
        av_query.service(av_cpu);return av_cpu.r[0];};
    constexpr uint32_t av_register=0xfb5e3e74u,av_unregister=0xdd78c3bau;
    constexpr uint32_t auto_suspend=0x764ca1b3u;
    check(av_call(auto_suspend,600)==0x80010058u&&!av_query.kernel_objects->idle_intervals,
          "auto-suspend requires system privilege before updating any timer");
    check(av_call(av_register,0)==0x80010058u&&av_call(av_unregister,0)==0x80010058u&&
          !av_query.kernel_objects->avconfig,"AVConfig registration checks caller privilege before UID translation");
    constexpr uint32_t volume_control=0x830b950bu,system_volume=0xfc227cc8u;
    check(av_call(volume_control,0)==0x80010058u&&av_call(system_volume,0)==0x80010058u&&
          !av_query.kernel_objects->avconfig,"volume checks caller privilege before device and destination checks");
    av_query.kernel_objects->processes.at(1).capability->at(0)=0x40;blocked=false;
    try{display_on();}catch(const Fault&){blocked=true;}check(blocked&&!av_query.kernel_objects->avconfig,"AVConfig cannot fabricate an IdStorage store");
    auto& av_leaves=av_query.kernel_objects->idstorage;av_leaves.emplace();av_leaves->emplace(0x118,std::nullopt);blocked=false;
    try{display_on();}catch(const Fault&){blocked=true;}check(blocked&&!av_query.kernel_objects->avconfig,"declaring one optional leaf absent cannot silently declare another absent");
    av_leaves->emplace(0x11b,std::nullopt);
    auto& sound_registry=av_query.kernel_objects->registry;
    sound_registry["/CONFIG/SOUND/main_volume"]=17;sound_registry["/CONFIG/SOUND/avls"]=1;sound_registry["/CONFIG/SOUND/speaker_mute"]=0;
    check(display_on()==0&&av_query.kernel_objects->avconfig->mode==0&&av_query.kernel_objects->avconfig->volume_limit==30&&av_query.kernel_objects->avconfig->display_on,"declared-absent leaves follow original post-0x200 initialization and mode-0 display request behavior");
    check(display_on()==0,"repeated display-on request retains the original successful behavior");
    auto& av_kernel=*av_query.kernel_objects;
    auto& av=*av_kernel.avconfig;
    check(!av_call(auto_suspend,0xffffffffu)&&av_kernel.idle_intervals->at(2)==4294967295000000ull,
          "auto-suspend converts unsigned seconds without truncating microseconds");
    av_kernel.pending_idle_activity[0]=42;
    av_query.microseconds=42;
    check(!av_call(auto_suspend,600)&&av_kernel.idle_intervals->at(0)==600000000,"PCH interval uses microseconds");
    expire_timers(av_query);
    check(av_kernel.idle_epoch==std::array<uint64_t,3>{42,0,0}&&!av_kernel.pending_idle_activity[0],
          "worker consumes activity for the suspend slot alone");
    av_query.microseconds=599999999;expire_timers(av_query);
    av_query.microseconds=600000000;expire_timers(av_query);
    check(av_kernel.sleep==KernelObjects::Sleep::awake,"the suspend interval counts from the last activity");
    av_query.microseconds=600000042;expire_timers(av_query);
    check(av_kernel.sleep==KernelObjects::Sleep::entering,"the suspend interval sends the console to sleep");
    av_kernel.sleep=KernelObjects::Sleep::awake;av_kernel.panel=KernelObjects::Panel::on;av_kernel.idle_expired={};
    check(!av_call(auto_suspend,0)&&*av_kernel.idle_intervals==std::array<uint64_t,3>{},"zero disables all three intervals");
    {
        using Intervals=std::array<uint64_t,3>;const auto before=av_kernel.idle_epoch;
        check(!av_call(0x5023700f,180)&&*av_kernel.idle_intervals==Intervals{195000000,60000000,180000000}&&!av_call(auto_suspend,15)&&
              *av_kernel.idle_intervals==Intervals{15000000,15000000,15000000}&&!av_call(0xbd9c52b1,0)&&*av_kernel.idle_intervals==Intervals{195000000,60000000,180000000},
              "clearing the temporary suspend interval returns to the stored setting");
        expire_timers(av_query);const auto start=av_kernel.idle_epoch[0];
        check(start>before[0]&&av_kernel.idle_epoch==Intervals{start,start,start},"changing the setting counts as activity");
        av_query.microseconds=start+60000000;expire_timers(av_query);
        check(av_kernel.idle_expired==std::array<bool,3>{false,true,false},"the panel dims first");
        for(auto& slot:av_kernel.pending_idle_activity)slot=av_query.microseconds;
        expire_timers(av_query);check(!av_kernel.idle_expired[1],"activity ends the dimming");
        av_query.microseconds+=180000000;expire_timers(av_query);
        check(av_kernel.panel==KernelObjects::Panel::dark&&av_kernel.idle_expired[2],"without the power switch mode the idle panel only goes dark");
        for(auto& slot:av_kernel.pending_idle_activity)slot=av_query.microseconds;
        expire_timers(av_query);check(av_kernel.panel==KernelObjects::Panel::on,"activity lights a dark panel");
        check(!av_call(0x5023700f,60)&&*av_kernel.idle_intervals==Intervals{75000000,45000000,60000000}&&!av_call(0x5023700f,0)&&*av_kernel.idle_intervals==Intervals{},"one minute and never have their own intervals");
        // A PS TV reads its dimming time at startup and the suspend setting leaves it alone.
        const auto config=av_kernel.avconfig;const auto registry=av_kernel.registry;av_kernel.avconfig.reset();av_kernel.model_info=0x20100;
        av_kernel.registry["/CONFIG/POWER_SAVING/suspend_interval"]=7200;av_kernel.registry["/CONFIG/DISPLAY/dimming_interval"]=600;
        check(!av_call(0xbd9c52b1,0)&&*av_kernel.idle_intervals==Intervals{7215000000,600000000,7200000000}&&!av_call(0x5023700f,0)&&
              *av_kernel.idle_intervals==Intervals{0,600000000,0}&&!av_call(auto_suspend,30)&&*av_kernel.idle_intervals==Intervals{30000000,600000000,30000000},
              "the suspend setting of a PS TV leaves its dimming timer alone");
        av_kernel.registry.erase("/CONFIG/DISPLAY/dimming_interval");av_kernel.avconfig.reset();
        check(!av_call(0xbd9c52b1,0)&&(*av_kernel.idle_intervals)[1]==900000000,"an unreadable dimming time means 15 minutes");
        av_kernel.avconfig=config;av_kernel.registry=registry;av_kernel.model_info=0x10100;av_kernel.idle_intervals=Intervals{};av_kernel.suspend_seconds=0;
        av_query.microseconds=start;av_kernel.idle_epoch=before;for(auto& slot:av_kernel.pending_idle_activity)slot.reset();av_kernel.idle_expired={};
    }
    expire_timers(av_query);
    {
        auto idle=[&](uint32_t nid,std::array<uint32_t,4> args){av_query.imports.insert_or_assign(0x3f3c,Import{0x3f3c,0x35c5acd4,nid,""});
            for(unsigned i=0;i<4;i++)av_cpu.r[i]=args[i];av_cpu.r[15]=0x3f3c;av_query.service(av_cpu);return av_cpu.r[0];};
        auto active=[&](uint32_t buttons){++av_query.microseconds;av_query.buttons=buttons;expire_timers(av_query);return av_kernel.idle_epoch[1]==av_query.microseconds;};
        check(!active(0)&&active(0x4000)&&active(0x4000)&&active(0)&&!active(0),"held and changed keys count as user activity");
        check(!idle(0x8e7f67f1,{0x310000,0x310000,0,0})&&!active(0x4000)&&!active(0)&&!idle(0x8e7f67f1,{0x4000,0,0,0})&&active(0x4000)&&!active(0x4000)&&active(0),"the idle-cancel masks select changed and held keys");
        av_kernel.sticks={128,95,128,128};check(active(0)&&active(0),"a stick beyond its distance counts as user activity while it is held");
        av_kernel.sticks={96,160,128,128};check(!active(0),"a stick within its distance is no activity");av_kernel.sticks.fill(128);
        check(!idle(0xaba88997,{0x80,0xffffffff,0,0})&&av_kernel.idle_cancel_threshold==std::array<uint32_t,2>{0x80,0x81}&&idle(0xaba88997,{0x81,0,0,0})==0x80340001u&&av_kernel.idle_cancel_threshold[0]==0x80,"stick distances are bounded");
        av_query.imports.erase(0x3f3c);
    }
    av_kernel.callbacks.emplace(11,KernelObjects::Callback{"av",0x3001,0,av_query.current});
    av_kernel.callbacks.emplace(13,KernelObjects::Callback{"other",0x3001,0,99});
    av_kernel.thread_process[99]=2;
    check(!av_call(av_register,11,0x1f)&&av.callback==11&&av.callback_mask==0x1f&&
          !av_kernel.callbacks.at(11).notify_count,"AVConfig saves one listener without an initial notification");
    check(av_call(av_register,0,0)==0x80024501u&&av_call(av_register,13,1)==0x80024501u&&
          av.callback==11&&av.callback_mask==0x1f,"invalid or foreign UIDs preserve the AVConfig listener");
    check(!av_call(av_register,11,0x80000000u)&&av.callback_mask==0x80000000u&&
          !av_call(av_unregister,13)&&!av.callback&&!av.callback_mask&&!av_call(av_unregister,0),
          "AVConfig replaces the complete mask and unregistration clears both words without a UID check");
    sound_registry["/CONFIG/SOUND/main_volume"]=11;
    std::memset(av_query.ptr(0x1000,16,true),0xaa,16);
    check(!av_call(volume_control,0x1000,0x1004,0x1008)&&av_query.read(0x1000,4)==0xaaaaaaaa&&
          !av_query.read(0x1004,4)&&av_query.read(0x1008,4)==1&&av_query.read(0x100c,4)==0xaaaaaaaa,
          "no route preserves the undefined word and returns temporary mute and AVLS");
    check(!av_call(system_volume,0x1000)&&av_query.read(0x1000,4)==17&&av_call(system_volume,0)==0x803a0102u,
          "system volume reports the boot snapshot and an invalid destination fails");
    av_query.kernel_objects->avconfig.reset();sound_registry["/CONFIG/SOUND/speaker_mute"]=1;
    av_query.write(0x1008,7,4);
    check(av_call(volume_control,0x1000,0x1fff,0x1008)==0x803a0102u&&!av_query.read(0x1000,4)&&av_query.read(0x1008,4)==7,
          "speaker mute defines route zero, and a failed second copy suppresses the third");
    av_query.kernel_objects->avconfig->mode=1;av_query.kernel_objects->avconfig->display_on=false;blocked=false;
    try{display_on();}catch(const Fault&){blocked=true;}check(blocked&&!av_query.kernel_objects->avconfig->display_on,"an unaudited mode-1 worker transition cannot be replaced by immediate success");
    av_query.kernel_objects->avconfig.reset();av_leaves->at(0x118).emplace();av_leaves->at(0x118)->at(0)=1;blocked=false;
    try{display_on();}catch(const Fault&){blocked=true;}check(blocked&&!av_query.kernel_objects->avconfig,"factory-mode initialization remains distinct from ordinary missing-leaf fallback");
    av_leaves->at(0x118).reset();av_leaves->at(0x11b).emplace();av_leaves->at(0x11b)->at(0)=1;
    check(display_on()==0&&av_query.kernel_objects->avconfig->volume_limit==26,"present factory volume flag preserves the original 26-step limit");
    Machine utility;Cpu utility_cpu;utility.map(0x1000,512,6);
    initialize_process_auth(utility,0x2800000000000001ull);capability[0]=0x40;initialize_process_capability(utility,capability);
    initialize_registry_parameter(utility,7,"/CONFIG/ACCESSIBILITY/large_text");
    utility.kernel_objects->registry["/CONFIG/ACCESSIBILITY/large_text"]=5;
    auto& utility_attributes=utility.kernel_objects->registry_attributes["/CONFIG/ACCESSIBILITY/large_text"];utility_attributes={32,1};
    utility.imports.emplace(0x3000,Import{0x3000,1,1,"sceRegMgrUtilityGetInt"});
    auto utility_get=[&](uint32_t output=0x1000){utility_cpu.r[15]=0x3000;utility_cpu.r[0]=7;utility_cpu.r[1]=output;utility.service(utility_cpu);return utility_cpu.r[0];};
    check(utility_get()==0&&utility.read(0x1000,4)==5,"utility registry reads the selected console value through the verified firmware binding");
    utility.kernel_objects->registry.at("/CONFIG/ACCESSIBILITY/large_text")=8;
    check(utility_get()==0&&utility.read(0x1000,4)==8,"utility registry reads current shared state rather than a cached default");
    utility.write(0x1000,0xdeadbeef,4);utility_attributes.modes=4;
    check(utility_get()==0x800d000eu&&utility.read(0x1000,4)==0xdeadbeef,"utility mode refusal preserves output");utility_attributes={0,1};
    check(utility_get()==0x800d0015u,"utility lookup retains named-key type/access validation");utility_attributes={32,1};
    check(utility_get(0)==0x800d0004u,"utility copy-out rejects a null output with the original error");
    utility.kernel_objects->processes.at(1).capability->at(0)=0;
    check(utility_get()==0&&utility.read(0x1000,4)==8,"a game reads utility settings: RegMgr does not check the caller there");
    capability[0]=0;
    Machine io_priority;initialize_process_auth(io_priority,0x2800000000000001ull);capability[0]=0x40;initialize_process_capability(io_priority,capability);capability[0]=0;
    auto io_first=io_priority.create_thread(0x2001,4096,128,1),io_second=io_priority.create_thread(0x2001,4096,144);
    io_priority.imports.emplace(0x3000,Import{0x3000,1,1,"sceIoSetThreadDefaultPriorityForSystem"});
    io_priority.imports.emplace(0x3010,Import{0x3010,1,1,"sceIoGetThreadDefaultPriorityForSystem"});
    io_priority.imports.emplace(0x3020,Import{0x3020,1,1,"sceKernelExitThread"});
    auto io_call=[&](int thread,uint32_t pc,uint32_t value=0){io_priority.current=thread;auto& cpu=io_priority.threads.at(thread).cpu;cpu.r[15]=pc;cpu.r[0]=value;io_priority.service(cpu);return cpu.r[0];};
    blocked=false;try{io_call(io_first,0x3010);}catch(const Fault&){blocked=true;}check(blocked,"uninitialized I/O priority is not a fabricated default");
    check(io_call(io_first,0x3000,14)==0&&io_call(io_first,0x3010)==14&&io_priority.threads.at(io_first).priority==128,"system I/O priority retains the actual per-thread value without changing CPU scheduling");
    check(io_call(io_first,0x3000,16)==0x80010016u&&io_call(io_first,0x3010)==14,"invalid I/O priority preserves the last valid value");
    check(io_call(io_second,0x3000,7)==0&&io_call(io_first,0x3010)==14&&io_call(io_second,0x3010)==7,"threads have independent I/O priorities");
    io_call(io_second,0x3020);check(!io_priority.kernel_objects->io_thread_priorities.contains(io_second),"thread exit releases its I/O configuration");
    io_priority.kernel_objects->processes.at(1).capability->at(0)=0x20;
    check(io_call(io_first,0x3000,14)==0x80010001u&&io_call(io_first,0x3000,4)==0x80010016u&&!io_call(io_first,0x3000,11)&&io_call(io_first,0x3000,0)==0x80010016u&&
          io_call(io_first,0x3010)==11,"a program has I/O priorities 1-3 and 6-11 on an ordinary thread");
    io_priority.kernel_objects->processes.at(1).dialog_threads.insert(io_first);
    check(!io_call(io_first,0x3000,14)&&io_call(io_first,0x3010)==14&&io_call(io_first,0x3000,15)==0x80010016u,"a dialog thread also has 12-14");
    Machine maximum_query(StartupContext::direct_entry);Cpu maximum_cpu;maximum_query.map(0x1000,32,6);
    maximum_query.imports.emplace(0x3000,Import{0x3000,1,1,"_sceDisplayGetMaximumFrameBufResolution"});
    auto maximum=[&](uint32_t width=0x1000,uint32_t height=0x1004){maximum_cpu.r[15]=0x3000;maximum_cpu.r[0]=width;maximum_cpu.r[1]=height;maximum_query.service(maximum_cpu);return maximum_cpu.r[0];};
    check(maximum()==0&&maximum_query.read(0x1000,4)==960&&maximum_query.read(0x1004,4)==544,"declared direct-entry launch metadata selects the original default maximum framebuffer size");
    check(maximum(0,0)==0&&maximum(0x1000,0x1000)==0&&maximum_query.read(0x1000,4)==544,"maximum-resolution output pointers are optional and retain original alias order");
    auto& display_process=maximum_query.kernel_objects->processes.at(1);display_process.display_flags=1;
    check(maximum()==0&&maximum_query.read(0x1000,4)==1280&&maximum_query.read(0x1004,4)==725,"original resolution flag 1 preserves the 725-line buffer limit");display_process.display_flags=2;
    check(maximum()==0&&maximum_query.read(0x1000,4)==1920&&maximum_query.read(0x1004,4)==1088,"original resolution flag 2 takes precedence and preserves the 1088-line limit");
    display_process.display_flags=0;display_process.sysroot_title_id="OWNED0001";
    check(maximum()==0&&maximum_query.read(0x1000,4)==960,"an ordinary title keeps the default limit");display_process.sysroot_title_id="PCSG00318";
    check(maximum()==0&&maximum_query.read(0x1000,4)==1280&&maximum_query.read(0x1004,4)==725,"titles on the firmware's own list get the flag 1 limit");
    display_process.sysroot_title_id.reset();maximum_query.kernel_objects->model_info=0x20100;
    display_process.auth_id=0x2100000000000001ull;check(maximum()==0&&maximum_query.read(0x1000,4)==960,"a game keeps the default limit on a PS TV");
    display_process.auth_id=0x2800000000000001ull;check(maximum()==0&&maximum_query.read(0x1000,4)==1920&&maximum_query.read(0x1004,4)==1088,"other programs of a PS TV get the largest one");
    display_process.auth_id.reset();maximum_query.kernel_objects->model_info=0x10100;
    display_process.display_flags.reset();blocked=false;
    try{maximum();}catch(const Fault&){blocked=true;}check(blocked,"unknown process display flags are not silently initialized to zero");
    model_query.imports.emplace(0x3040,Import{0x3040,0xc436f916,0x16ddf3dc,"sceRegMgrGetKeyInt"});
    model_query.map(0x4000,512,6);std::memset(model_query.ptr(0x4000,512,true),'x',512);
    auto named_key=[&](uint32_t category,uint32_t name,uint32_t output){
        model_cpu.r[15]=0x3040;model_cpu.r[0]=category;model_cpu.r[1]=name;model_cpu.r[2]=output;
        model_query.service(model_cpu);return model_cpu.r[0];
    };
    model_query.kernel_objects->processes.at(1).capability->at(0)=0;
    check(named_key(1,1,1)==0x80010058u,"named registry read checks permission before accessing user arguments");
    model_query.kernel_objects->processes.at(1).capability->at(0)=0x40;
    check(named_key(0,1,1)==0x800d0004u&&named_key(1,0,1)==0x800d0004u&&named_key(1,1,0)==0x800d0004u,"named registry read rejects each null pointer");
    check(named_key(0x4100,1,1)==0x800d000au,"category copy stops at 256 bytes before reading the key");
    model_query.write(0x41ff,0,1);check(named_key(0x4100,0x4000,1)==0x800d0014u,"maximum category length is accepted before checking the 26-byte key field");
    model_query.write(0x4019,0,1);
    blocked=false;try{named_key(0x4100,0x4000,0x4090);}catch(const Fault&){blocked=true;}
    check(blocked&&model_query.read(0x4090,4)==0x78787878u,"a named registry read with no backing store preserves its output");
    auto attributes=[](const char* text){std::ofstream("registry-attributes-test.txt",std::ios::binary)<<text;return std::string("registry-attributes-test.txt");};
    const std::string keys="int /CONFIG/SYSTEM/initialize 7\nint /CONFIG/SYSTEM/launch_check 0\nint /CONFIG/SPECIFIC/idu_mode 0\nint /REGISTRY/region_no 4\n";
    const std::string digest="psvn-registry-attributes 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
    const std::string records="/CONFIG/SYSTEM/initialize 0 4 32 0 0\n/CONFIG/SYSTEM/launch_check 0 4 32 44 0\n/CONFIG/SPECIFIC/idu_mode 0 4 4096 15 0\n/REGISTRY/region_no 0 4 0 0 0\n";
    const std::string rest="/CONFIG/SYSTEM/launch_check 0 4 32 44 0\n/CONFIG/SPECIFIC/idu_mode 0 4 4096 15 0\n/REGISTRY/region_no 0 4 0 0 0\n";
    for(std::string bad:{"psvn-registry-attributes 2 "+std::string(64,'f')+"\n"+records,digest+"/CONFIG/SYSTEM/initialize 0 4 32 0 0\n",digest+records+"/CONFIG/X/y 0 4 32 0 0\n",
        digest+records+"/CONFIG/SYSTEM/initialize 0 4 32 0 0\n",digest+"/CONFIG/SYSTEM/initialize 0 4 65536 0 0\n"+rest,digest+"/CONFIG/SYSTEM/initialize 1 4 32 0 0\n"+rest,
        digest+"/CONFIG/SYSTEM/initialize 0 8 32 0 0\n"+rest,digest+"/CONFIG/SYSTEM/initialize 0 4 32 0 2\n"+rest,"psvn-registry-attributes 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n"+records}){
        Machine invalid;blocked=false;
        try{load_registry_store(invalid,store((header+keys).c_str()),attributes(bad.c_str()));}catch(const Fault&){blocked=true;}
        check(blocked,"registry attributes must match the store digest and cover each key once");
    }
    load_registry_store(model_query,store((header+keys).c_str()),attributes((digest+records).c_str()));
    std::memcpy(model_query.ptr(0x4100,16,true),"/CONFIG/SYSTEM",15);std::memcpy(model_query.ptr(0x4140,11,true),"initialize",11);
    check(named_key(0x4100,0x4140,0x4090)==0&&model_query.read(0x4090,4)==7,"named registry read uses the console store");
    std::memcpy(model_query.ptr(0x4140,13,true),"launch_check",13);model_query.write(0x4090,0x55555555,4);
    check(named_key(0x4100,0x4140,0x4090)==0x800d000eu&&model_query.read(0x4090,4)==0x55555555,"retail mode 1 cannot read a key whose mode mask lacks it");
    model_query.kernel_objects->dip_switches[152/32]|=1u<<(152%32);
    check(named_key(0x4100,0x4140,0x4090)==0&&model_query.read(0x4090,4)==0,"Dolce mode 4 reads a key whose mask includes it");
    model_query.kernel_objects->dip_switches[152/32]=0;
    std::memcpy(model_query.ptr(0x4100,10,true),"/REGISTRY",10);std::memcpy(model_query.ptr(0x4140,10,true),"region_no",10);
    check(named_key(0x4100,0x4140,0x4090)==0x800d0015u,"access class 0 keys are not readable by name");
    std::memcpy(model_query.ptr(0x4100,16,true),"/CONFIG/SPECIFIC",17);std::memcpy(model_query.ptr(0x4140,9,true),"idu_mode",9);
    check(named_key(0x4100,0x4140,0x4090)==0&&model_query.read(0x4090,4)==0,"a mask including mode 1 is readable on retail");
    std::memcpy(model_query.ptr(0x4100,16,true),"/CONFIG/SYSTEM",15);std::memcpy(model_query.ptr(0x4140,9,true),"language",9);
    blocked=false;try{named_key(0x4100,0x4140,0x4090);}catch(const Fault&){blocked=true;}
    check(blocked&&model_query.read(0x4090,4)==0,"context-dependent key absent from the store stops");
    model_query.imports.emplace(0x3060,Import{0x3060,0xa9ce5795,0xda4edebf,"sceSblPmMgrGetCurrentMode"});
    auto pm_mode=[&](uint32_t output){model_cpu.r[15]=0x3060;model_cpu.r[0]=output;model_query.service(model_cpu);return model_cpu.r[0];};
    model_query.write(0x41c0,0xaaaaaaaa,4);
    model_query.kernel_objects->processes.at(1).capability->at(0)=0;
    check(pm_mode(0x41c0)==0x80010058u&&model_query.read(0x41c0,4)==0xaaaaaaaa,"PM mode requires a system program");
    model_query.kernel_objects->processes.at(1).capability->at(0)=0x40;
    check(pm_mode(0)==0x800f0a16u,"PM mode rejects a null output");
    check(pm_mode(0x41c0)==0&&model_query.read(0x41c0,4)==0xaaaaaa00,"retail profile copies one clear DIP 98 byte");
    model_query.kernel_objects->dip_switches[3]=4;
    check(pm_mode(0x41c0)==0&&model_query.read(0x41c0,4)==0xaaaaaa01,"PM mode follows DIP switch 98");
    model_query.kernel_objects->dip_switches[3]=0;
    model_query.imports.emplace(0x3070,Import{0x3070,0x35c5aced,0xe493eff4,"vshSysconIsIduMode"});
    auto idu=[&]{model_cpu.r[15]=0x3070;model_cpu.r[0]=0xdeadbeef;model_query.service(model_cpu);return model_cpu.r[0];};
    check(idu()==0,"retail consumer profile is not an IDU unit");
    model_query.kernel_objects->idu_mode=true;check(idu()==1,"IDU query reads the shared hardware-info bit");
    model_query.imports.emplace(0x3078,Import{0x3078,0x35c5aced,0x0,"vshSysconIsMCEmuCapable"});
    auto memory_card=[&]{model_cpu.r[15]=0x3078;model_query.service(model_cpu);return model_cpu.r[0];};
    check(memory_card()==0,"PCH-1000 has no internal memory card, whatever the other hardware bits");
    model_query.kernel_objects->internal_memory_card=true;check(memory_card()==1,"internal memory card query reads its own hardware-info bit");
    model_query.kernel_objects->internal_memory_card=false;
    {
        auto& k=*model_query.kernel_objects;
        model_query.imports.emplace(0x3ff4,Import{0x3ff4,0x35c5acd4,0xefcbc92c,"_vshAppMgrCloudDataGetMcId"});
        model_query.imports.emplace(0x3ff8,Import{0x3ff8,0x35c5acd4,0xf34e028a,"_vshAppMgrCloudDataSetMcId"});
        auto card_id=[&](uint32_t import,uint32_t type,uint32_t out){model_cpu.r[15]=import;model_cpu.r[0]=type;model_cpu.r[1]=out;model_query.service(model_cpu);return model_cpu.r[0];};
        auto stops=[&](uint32_t type){try{card_id(0x3ff8,type,0);}catch(const Fault&){return true;}return false;};
        check(stops(0)&&stops(1),"a console without declared storage has no memory card ID answer");
        k.media_empty.emplace(std::set<std::string>{"mcd"});k.emmc_absent.emplace(std::set<std::string>{"userext"});
        check(card_id(0x3ff8,0,0)==0x80800087u&&card_id(0x3ff8,1,0)==0x80800087u&&stops(2),"without a card its ID cannot be written");
        check(card_id(0x3ff4,0,0)==0x80800001u,"the memory card ID needs an output");
        model_query.imports.emplace(0x3ffc,Import{0x3ffc,0x35c5acd4,0xe842333e,"_vshAppMgrBgdlSetQueueStatus"});
        model_query.map(0x5000000,0x1000,6);model_query.write(0x50006fc,0x12345678,4);
        check(card_id(0x3ffc,0,0)==0x80801001u&&card_id(0x3ffc,0x5000000,0)==0&&!std::memcmp(k.download_queue.data()+0x6fc,"\x78\x56\x34\x12",4),"the Shell publishes its download queue");
        {
            const auto folder=std::filesystem::temp_directory_path()/("psvn-media-id-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
            std::filesystem::create_directories(folder/"ux0");
            std::ofstream(folder/"ux0.entries")<<"psvn-exfat-entries 3\nvolume exfat virtual 32768 4194304 512 64 65519 3 3\nroot 1 3\nnext 1\n";
            k.ux0=WritableMount::open(folder/"ux0",fold_ascii);
            auto id=[&]{return uint64_t(model_query.read(0x41c0,4))|uint64_t(model_query.read(0x41c4,4))<<32;};
            model_query.write(0x41c0,1,4);
            check(card_id(0x3ff4,0,0x41c0)==0x80800085u&&!id(),"a new card has no media ID");
            check(card_id(0x3ff8,0,0)==0&&card_id(0x3ff4,1,0x41c0)==0&&id(),"the console gives the card a generated ID");
            const auto given=id();k.memory_card_id={};
            check(card_id(0x3ff4,0,0x41c0)==0&&id()==given,"the ID stays with the card");
            model_query.write(0x41c0,0x11223344,4);model_query.write(0x41c4,0x55667788,4);
            check(card_id(0x3ff8,1,0x41c0)==0,"a given ID is written");k.memory_card_id={};model_query.write(0x41c0,0,4);
            check(card_id(0x3ff4,1,0x41c0)==0&&id()==0x5566778811223344ull,"a given ID reads back");
            k.ux0.reset();k.memory_card_id={};remove_tree(folder);
        }
        k.emmc_absent.emplace();select_console_model(k,"pch-2000");check(stops(0),"ux0 on the internal memory card stops");select_console_model(k,"pch-1000");
        k.media_empty.reset();k.emmc_absent.reset();
    }
    model_query.imports.emplace(0x3074,Import{0x3074,0x35c5acd4,0xcec8b917,"vshSysconHasWWAN"});
    auto wwan=[&]{model_cpu.r[15]=0x3074;model_query.service(model_cpu);return model_cpu.r[0];};
    check(!wwan(),"the PCH-1000 Wi-Fi profile has no WWAN modem even in kiosk mode");
    model_query.kernel_objects->wwan_present=true;
    check(wwan()==1,"WWAN query reads the dedicated Syscon bit");
    model_query.kernel_objects->wwan_present=false;
    model_query.kernel_objects->model_info=0;
    bool unsupported_wwan=false;try{wwan();}catch(const Fault&){unsupported_wwan=true;}
    check(unsupported_wwan,"unknown profiles cannot inherit the Wi-Fi model");
    model_query.kernel_objects->model_info=0x10100;
    model_query.kernel_objects->idu_mode=false;model_query.kernel_objects->processes.at(1).capability->at(0)=0;
    check(wwan()==0x80010058u,"WWAN query requires the system capability");
    check(idu()==0x80010058u,"IDU query requires a system program");
    check(memory_card()==0x80010058u,"internal memory card query requires a system program");
    model_query.imports.emplace(0x3080,Import{0x3080,0xc436f916,0x82a4464d,"sceRegMgrRegisterCallback"});
    auto register_callback=[&](uint32_t uid){model_cpu.r[15]=0x3080;model_cpu.r[0]=uid;model_query.service(model_cpu);return model_cpu.r[0];};
    for(int uid=100;uid<117;uid++)model_query.kernel_objects->callbacks.emplace(uid,KernelObjects::Callback{"cb",0x8001,0,1});
    check(register_callback(100)==0x80010058u&&!model_query.kernel_objects->registry_callbacks[0],"registry callback requires a system program");
    model_query.kernel_objects->processes.at(1).capability->at(0)=0x40;
    check(register_callback(100)==0&&register_callback(101)==1&&register_callback(100)==0x800d0025u,"registry callbacks take the next slot and reject duplicates");
    for(int uid=102;uid<116;uid++)register_callback(uint32_t(uid));
    check(register_callback(116)==0x800d0026u,"seventeenth registry callback is rejected");
    blocked=false;try{register_callback(99);}catch(const Fault&){blocked=true;}check(blocked,"unknown registry callback UID stops");
    model_query.imports.emplace(0x3090,Import{0x3090,0xc436f916,0xa86f0a71,"sceRegMgrAddRegistryCallback"});
    auto add_category=[&](uint32_t uid,uint32_t category){model_cpu.r[15]=0x3090;model_cpu.r[0]=uid;model_cpu.r[1]=category;model_query.service(model_cpu);return model_cpu.r[0];};
    model_query.map(0x6000,0x2000,6);std::memcpy(model_query.ptr(0x6000,15,true),"/CONFIG/SYSTEM",15);std::memset(model_query.ptr(0x6100,256,true),'A',256);
    check(add_category(100,0)==0x800d0004u&&add_category(100,0x6100)==0x800d000au&&add_category(116,0x6000)==0x800d0027u,"registry category rejects null, overlong and unregistered callbacks");
    for(int i=0;i<5;i++)check(add_category(100,0x6000)==0,"registry callback watches a store category");
    std::memcpy(model_query.ptr(0x6000,26,true),"/CONFIG/SYSTEM/initialize",26);check(add_category(101,0x6000)==0,"registry callback can watch one store key");
    std::memcpy(model_query.ptr(0x6000,15,true),"/CONFIG/SYSTEM",15);
    check(add_category(100,0x6000)==0x800d0026u&&model_query.kernel_objects->registry_callbacks[0]->categories.size()==5,"registry callback holds at most five categories");
    std::memcpy(model_query.ptr(0x6000,15,true),"/CONFIG/NOPE\0",13);blocked=false;try{add_category(101,0x6000);}catch(const Fault&){blocked=true;}
    check(blocked&&model_query.kernel_objects->registry_callbacks[1]->categories.size()==1,"category without store keys stops");
    model_query.kernel_objects->registry_strings["/CONFIG/NP/country"]="us";
    std::memcpy(model_query.ptr(0x6000,19,true),"/CONFIG/NP/country",19);
    check(add_category(102,0x6000)==0&&model_query.kernel_objects->registry_callbacks[2]->categories==std::vector<std::string>{"/CONFIG/NP/country"},"a D38 string key can be watched");
    std::memcpy(model_query.ptr(0x6000,11,true),"/CONFIG/NP",11);
    check(add_category(102,0x6000)==0,"a category holding only string keys can be watched");
    model_query.kernel_objects->registry_strings.clear();model_query.kernel_objects->registry_callbacks[2]->categories={""};
    model_query.imports.emplace(0x30a0,Import{0x30a0,0xc436f916,0xce84fe2f,"sceRegMgrStartCallback"});
    auto start_callback=[&](uint32_t uid){model_cpu.r[15]=0x30a0;model_cpu.r[0]=uid;model_query.service(model_cpu);return model_cpu.r[0];};
    check(start_callback(116)==0x800d0027u&&start_callback(101)==1&&model_query.kernel_objects->registry_callbacks[1]->started&&model_query.kernel_objects->registry_callbacks[1]->categories.size()==1,"started registry callback keeps its categories and returns its slot");
    check(start_callback(102)==2&&model_query.kernel_objects->registry_callbacks[2]->categories==std::vector<std::string>{""},"starting without categories watches every key");
    model_query.imports.emplace(0x30b0,Import{0x30b0,0x3503487e,0x41a6c861,"_sceRtcGetCurrentClockLocalTime"});
    auto local_time=[&](uint32_t out){model_cpu.r[15]=0x30b0;model_cpu.r[0]=out;model_query.service(model_cpu);return model_cpu.r[0];};
    blocked=false;try{local_time(0x6200);}catch(const Fault&){blocked=true;}check(blocked,"local time without D11 clock state stops");
    check(local_time(0)==0x80251001u,"local time rejects a null output");
    auto date=[&](unsigned i){return model_query.read(0x6200+2*i,2);};
    model_query.kernel_objects->rtc_base_tick=63932416496789012ull-model_query.microseconds;
    check(local_time(0x6200)==0&&date(0)==2026&&date(1)==12&&date(2)==9&&date(3)==12&&date(4)==34&&date(5)==56&&model_query.read(0x620c,4)==789012,"local time converts the console tick to a date");
    model_query.imports.emplace(0x30b8,Import{0x30b8,0x3503487e,0x247ee33b,"_sceRtcGetCurrentTick"});
    model_cpu.r[15]=0x30b8;model_cpu.r[0]=0;model_query.service(model_cpu);check(model_cpu.r[0]==0x80251001u,"current tick rejects a null output");
    model_cpu.r[15]=0x30b8;model_cpu.r[0]=0x6210;model_query.service(model_cpu);
    check(!model_cpu.r[0]&&(uint64_t(model_query.read(0x6210,4))|uint64_t(model_query.read(0x6214,4))<<32)==63932416496789012ull,"current tick is the UTC console tick");
    model_query.kernel_objects->rtc_base_tick=63087465599000000ull-model_query.microseconds;model_query.kernel_objects->rtc_time_zone_minutes=-180;model_query.kernel_objects->rtc_dst_minutes=60;
    check(local_time(0x6200)==0&&date(0)==2000&&date(1)==2&&date(2)==29&&date(3)==21&&date(4)==59&&date(5)==59,"time zone and DST minutes shift local time across a leap day");
    model_query.imports.emplace(0x3fec,Import{0x3fec,0x3503487e,0x24947354,"_sceRtcGetCurrentClock"});
    auto clock_at=[&](int minutes){model_cpu.r[15]=0x3fec;model_cpu.r[0]=0x6200;model_cpu.r[1]=uint32_t(minutes);model_query.service(model_cpu);return model_cpu.r[0];};
    check(!clock_at(0)&&date(1)==2&&date(2)==29&&date(3)==23&&date(4)==59&&!clock_at(1)&&date(1)==3&&date(2)==1&&!date(3)&&!clock_at(-60)&&date(3)==22,
          "the plain clock adds only the caller's minutes");
    {
        model_query.imports.emplace(0x3fe8,Import{0x3fe8,0x3503487e,0x258be8ec,"sceRtcGetAccumulativeTime"});
        auto accumulative=[&]{model_cpu.r[15]=0x3fe8;model_query.service(model_cpu);return uint64_t(model_cpu.r[0])|uint64_t(model_cpu.r[1])<<32;};
        bool stopped=false;try{accumulative();}catch(const Fault&){stopped=true;}
        model_query.kernel_objects->rtc_counter=5000000007ull;
        check(stopped&&accumulative()==5000000007ull+model_query.microseconds,"the RTC counter runs on from its value at session start");
    }
    model_query.imports.emplace(0x30ec,Import{0x30ec,0x3503487e,0x06f734fe,"_sceRtcGetCurrentNetworkTick"});
    model_cpu.r[15]=0x30ec;model_cpu.r[0]=0;model_query.service(model_cpu);check(model_cpu.r[0]==0x80251001u,"network tick rejects a null output");
    model_query.write(0x6210,0,4);model_query.write(0x6214,0,4);model_cpu.r[15]=0x30ec;model_cpu.r[0]=0x6210;model_query.service(model_cpu);
    check(model_cpu.r[0]==0x80251002u&&(uint64_t(model_query.read(0x6210,4))|uint64_t(model_query.read(0x6214,4))<<32)==62451129600000000ull,
          "without a network time update the kernel reports 0x80251002 and the 1980 tick");
    model_query.imports.emplace(0x3fdc,Import{0x3fdc,0x3503487e,0x3ba820e5,"_sceRtcGetCurrentGpsTick"});
    model_query.write(0x6210,0,4);model_cpu.r[15]=0x3fdc;model_cpu.r[0]=0x6210;model_query.service(model_cpu);
    check(model_cpu.r[0]==0x80251002u&&model_query.read(0x6210,4)==0xb3a14000u,"a console that never had a GPS fix has no GPS tick");
    model_query.imports.emplace(0x30f8,Import{0x30f8,0x3503487e,0xbf639b21,"_sceRtcGetCurrentDebugNetworkTick"});
    model_cpu.r[15]=0x30f8;model_cpu.r[0]=0;model_query.service(model_cpu);check(model_cpu.r[0]==0x80251001u,"debug network tick rejects a null output");
    model_query.write(0x6210,0,4);model_query.write(0x6214,0,4);model_cpu.r[15]=0x30f8;model_cpu.r[0]=0x6210;model_query.service(model_cpu);
    check(model_cpu.r[0]==0x80251002u&&(uint64_t(model_query.read(0x6210,4))|uint64_t(model_query.read(0x6214,4))<<32)==62451129600000000ull,
          "the debug network tick is unset as well: 0x80251002 and the 1980 tick");
    model_query.imports.emplace(0x30fc,Import{0x30fc,0x3503487e,0xc17ea809,"_sceRtcGetCurrentRetainedNetworkTick"});
    model_cpu.r[15]=0x30fc;model_cpu.r[0]=0;model_query.service(model_cpu);
    check(model_cpu.r[0]==0x80251001u,"retained network tick rejects a null output");
    model_query.write(0x6210,~0u,4);model_query.write(0x6214,~0u,4);
    model_cpu.r[15]=0x30fc;model_cpu.r[0]=0x6210;model_query.service(model_cpu);
    check(model_cpu.r[0]==0x80251002u&&(uint64_t(model_query.read(0x6210,4))|uint64_t(model_query.read(0x6214,4))<<32)==62451129600000000ull,
          "retained network time stays unsynchronised even with a running local clock");
    model_query.imports.emplace(0x31ac,Import{0x31ac,0x3503487e,0x76efa8fe,"_sceRtcGetCurrentAdNetworkTick"});
    model_cpu.r[15]=0x31ac;model_cpu.r[0]=0;model_query.service(model_cpu);
    check(model_cpu.r[0]==0x80251001u,"Ad network tick rejects a null output");
    model_query.write(0x6210,~0u,4);model_query.write(0x6214,~0u,4);model_query.write(0x6218,0xa5,1);
    model_cpu.r[15]=0x31ac;model_cpu.r[0]=0x6210;model_query.service(model_cpu);
    check(model_cpu.r[0]==0x80251002u&&(uint64_t(model_query.read(0x6210,4))|uint64_t(model_query.read(0x6214,4))<<32)==62451129600000000ull&&
          model_query.read(0x6218,1)==0xa5,"Ad copies only the 1980 tick when neither network clock has been set");
    model_query.imports.emplace(0x30bc,Import{0x30bc,0x3503487e,0x0fc8ac41,"_sceRtcConvertLocalTimeToUtc"});
    auto to_utc=[&](uint32_t local,uint32_t utc){model_cpu.r[15]=0x30bc;model_cpu.r[0]=local;model_cpu.r[1]=utc;model_query.service(model_cpu);return model_cpu.r[0];};
    auto tick_at=[&](uint32_t at){return uint64_t(model_query.read(at,4))|uint64_t(model_query.read(at+4,4))<<32;};
    model_query.write(0x6220,0x89abcdefu,4);model_query.write(0x6224,0x00e32289u,4);model_query.write(0x6228,1,4);model_query.write(0x622c,1,4);
    check(to_utc(0x6220,0x6228)==0&&tick_at(0x6228)==0x00e3228989abcdefull+120ull*60000000ull,"local time converts to UTC by subtracting time zone and DST minutes");
    model_query.imports.emplace(0x3fd8,Import{0x3fd8,0x3503487e,0x1e61dda4,"_sceRtcConvertUtcToLocalTime"});
    model_cpu.r[15]=0x3fd8;model_cpu.r[0]=0x6228;model_cpu.r[1]=0x6228;model_query.service(model_cpu);
    check(!model_cpu.r[0]&&tick_at(0x6228)==0x00e3228989abcdefull,"UTC converts back to the same local time");
    {
        model_query.imports.emplace(0x3f1c,Import{0x3f1c,0x1f766ac7,0xaab4b41f,"sceMotionDevGetCurrentMagnCalibData"});
        auto calibration=[&](uint32_t out){model_cpu.r[15]=0x3f1c;model_cpu.r[0]=out;model_query.service(model_cpu);return model_cpu.r[0];};
        check(calibration(0)==0x80360001u&&calibration(0x6240)==0x80360105u,"a motion device that never started has no magnetometer calibration");
    }
    {
        model_query.imports.emplace(0x3f0c,Import{0x3f0c,0x3503487e,0x4c7ed349,"_sceRtcFormatRFC2822LocalTime"});
        const auto tick=63932416496000000ull;model_query.write(0x6228,uint32_t(tick),4);model_query.write(0x622c,uint32_t(tick>>32),4);
        auto format=[&](uint32_t out){model_cpu.r[15]=0x3f0c;model_cpu.r[0]=out;model_cpu.r[1]=0x6228;model_cpu.r[2]=0x6220;model_query.service(model_cpu);return model_cpu.r[0];};
        check(!format(0x6240)&&model_query.string(0x6240)=="Wed, 09 Dec 2026 10:34:56 -0200"&&format(0)==0x80251001u,"RFC 2822 text carries the local time and its offset");
        auto internet=[&](bool local,uint32_t out,uint32_t minutes){
            model_query.imports.insert_or_assign(0x3f0c,local?Import{0x3f0c,0x3503487e,0x4836474d,"_sceRtcFormatRFC3339LocalTime"}:Import{0x3f0c,0x3503487e,0x7ee2cbef,"_sceRtcFormatRFC3339"});
            model_cpu.r[15]=0x3f0c;model_cpu.r[0]=out;model_cpu.r[1]=0x6228;model_cpu.r[2]=local?0x6220:minutes;model_cpu.r[3]=0x6220;model_query.service(model_cpu);return model_cpu.r[0];};
        model_query.write(0x6228,uint32_t(tick+789999),4);
        check(!internet(true,0x6240,0)&&model_query.string(0x6240)=="2026-12-09T10:34:56.78-02:00"&&!internet(false,0x6240,0)&&model_query.string(0x6240)=="2026-12-09T12:34:56.78Z"&&
              !internet(false,0x6240,330)&&model_query.string(0x6240)=="2026-12-09T18:04:56.78+05:30"&&internet(false,0,0)==0x80251001u&&
              internet(false,0x6240,1440)==0x80251000u&&!model_query.read(0x6240,1),"RFC 3339 text carries hundredths and Z or the offset");
        model_query.write(0x6228,uint32_t(tick),4);model_query.imports.insert_or_assign(0x3f0c,Import{0x3f0c,0x3503487e,0x4c7ed349,"_sceRtcFormatRFC2822LocalTime"});
        model_query.write(0x622c,0x80000010u,4);check(format(0x6240)==0x80251000u&&!model_query.read(0x6240,1),"a tick out of range leaves an empty string");
    }
    model_query.write(0x6228,1,4);
    check(to_utc(0x6220,0)==0x80251001u&&to_utc(0,0x6228)==0x80251001u&&!tick_at(0x6228),"null conversion pointers fail and a null local tick copies out zero");
    {
        model_query.imports.emplace(0x30d0,Import{0x30d0,0x35c5acd4,0xba0385a2,"_vshAppMgrSystemParamDateTimeSetConf"});
        auto set_conf=[&](uint32_t conf){model_cpu.r[15]=0x30d0;model_cpu.r[0]=conf;model_query.service(model_cpu);return model_cpu.r[0];};
        for(uint32_t i=0;i<20;i++)model_query.write(0x6300+i,i+1,1);
        auto& conf=model_query.kernel_objects->appmgr_date_time_conf;
        model_query.kernel_objects->processes.at(1).capability->at(0)=0;
        check(set_conf(0x6300)==0x80010058u&&conf[0]==0,"date/time configuration requires a system program");
        model_query.kernel_objects->processes.at(1).capability->at(0)=0x40;
        const auto tz=model_query.kernel_objects->rtc_time_zone_minutes,dst=model_query.kernel_objects->rtc_dst_minutes;
        check(set_conf(0x6300)==0&&conf[0]==1&&conf[19]==20&&model_query.kernel_objects->rtc_time_zone_minutes==tz&&model_query.kernel_objects->rtc_dst_minutes==dst,"AppMgr keeps the 20-byte copy without changing RTC");
        blocked=false;try{set_conf(0);}catch(const Fault&){blocked=true;}check(blocked&&conf[0]==1,"null date/time configuration stops");
        model_query.imports.emplace(0x30e0,Import{0x30e0,0x35c5acd4,0xe35889ff,"vshRtcSetConf"});
        auto rtc_conf=[&](uint32_t date,uint32_t time,uint32_t zone,uint32_t dst){
            model_cpu.r[15]=0x30e0;model_cpu.r[0]=date;model_cpu.r[1]=time;model_cpu.r[2]=zone;model_cpu.r[3]=dst;model_query.service(model_cpu);return model_cpu.r[0];};
        auto& k=*model_query.kernel_objects;
        for(auto [d,t,z,s]:{std::array<uint32_t,4>{3,0,0,0},{0,2,0,0},{0,0,uint32_t(-1440),0},{0,0,1440,0},{0,0,0,1441}})
            check(rtc_conf(d,t,z,s)==0x80251000u&&k.rtc_time_zone_minutes==tz&&k.rtc_dst_minutes==dst,"RTC configuration ranges are checked before any store");
        k.processes.at(1).capability->at(0)=0;
        check(rtc_conf(2,0,uint32_t(-300),0)==0x80010058u&&k.rtc_time_zone_minutes==tz,"RTC configuration requires a system program");
        k.processes.at(1).capability->at(0)=0x40;
        {
            // RTC 3.74 0x81000ed8: the new base is the tick minus the system time.
            model_query.imports.emplace(0x3130,Import{0x3130,0x35c5acd4,0xc4ddac72,"_vshRtcSetCurrentTick"});
            const auto base=k.rtc_base_tick;const auto change=k.rtc_change;const auto callback=k.rtc_callback;k.rtc_callback.reset();
            auto set_tick=[&](uint32_t at){model_cpu.r[15]=0x3130;model_cpu.r[0]=at;model_query.service(model_cpu);return model_cpu.r[0];};
            const uint64_t tick=63087465599000000ull;model_query.write(0x6300,uint32_t(tick),4);model_query.write(0x6304,uint32_t(tick>>32),4);
            k.rtc_base_tick=1000;
            check(set_tick(0)==0x80251001u&&k.rtc_base_tick==1000u,"a null RTC tick is refused");
            check(set_tick(0x6300)==0&&*k.rtc_base_tick+model_query.microseconds==tick&&k.rtc_change-change==*k.rtc_base_tick-1000,"setting the RTC moves the base tick and records the change");
            k.rtc_base_tick=base;k.rtc_change=change;k.rtc_callback=callback;model_query.imports.erase(0x3130);
        }
        check(rtc_conf(2,1,uint32_t(-1439),1440)==0&&k.rtc_date_format==2&&k.rtc_time_format==1&&k.rtc_time_zone_minutes==-1439&&k.rtc_dst_minutes==1440,"RTC configuration boundaries are stored");
        k.rtc_base_tick=63087465599000000ull-model_query.microseconds;
        check(rtc_conf(2,0,uint32_t(-300),60)==0&&local_time(0x6200)==0&&date(2)==29&&date(3)==19&&date(4)==59,"configured zone and DST shift local time");
        k.rtc_time_zone_minutes=tz;k.rtc_dst_minutes=dst;
        model_query.imports.emplace(0x30e8,Import{0x30e8,0x35c5acd4,0xc9970eda,"vshRtcRegisterCallback"});
        auto rtc_callback=[&](uint32_t uid){model_cpu.r[15]=0x30e8;model_cpu.r[0]=uid;model_query.service(model_cpu);return model_cpu.r[0];};
        {auto notified=k.callbacks.at(116).notify_count;k.callbacks.at(116).notify_argument=5;
            check(rtc_callback(116)==0&&k.rtc_callback==116u&&k.callbacks.at(116).notify_count==notified+1&&k.callbacks.at(116).notify_argument==0,"RTC callback registration notifies at once without an alarm");
            check(rtc_callback(116)==0x80251003u&&k.callbacks.at(116).notify_count==notified+1,"RTC accepts a single callback");
            k.rtc_callback.reset();k.callbacks.at(116).notify_count=notified;
            auto owner=k.callbacks.at(116).thread;model_query.threads[owner].state=Thread::waiting;k.sema_waiters[owner]={1,1,true,false,0};
            check(rtc_callback(116)==0&&k.sema_waiters.empty()&&model_query.threads.at(owner).state==Thread::ready,"a notification wakes its owner from a CB wait");
            k.rtc_callback.reset();k.callbacks.at(116).notify_count=notified;
            // The secure clock is never set: its alarm has a callback slot, and every tick service reports it invalid.
            auto secure=[&](uint32_t nid,uint32_t value){model_query.imports.insert_or_assign(0x3f2c,Import{0x3f2c,0x35c5acd4,nid,""});model_cpu.r[15]=0x3f2c;model_cpu.r[0]=value;model_query.service(model_cpu);return model_cpu.r[0];};
            check(secure(0xab49f6e3,116)==0x80251004u&&!secure(0x70f1bd81,116)&&k.callbacks.at(116).notify_count==notified+1&&secure(0x70f1bd81,116)==0x80251003u&&
                !secure(0xab49f6e3,116)&&secure(0xab49f6e3,116)==0x80251004u&&!k.rtc_callback,"the secure alarm keeps one callback of its own");
            check(secure(0x8bf60888,0)==0x80251002u&&secure(0xc49d8699,0x6200)==0x80251002u&&secure(0xc49d8699,0)==0x80251002u&&secure(0xaf6a2745,0)==0x80251001u&&
                secure(0xaf6a2745,0x6200)==0x80251002u&&(uint64_t(model_query.read(0x6204,4))<<32|model_query.read(0x6200,4))==62451129600000000ull&&
                secure(0xfa280b0b,0x6200)==0x80251002u&&!model_query.read(0x6200,4)&&!model_query.read(0x6204,4),"an unset secure clock has no tick or alarm");
            k.callbacks.at(116).notify_count=notified;model_query.imports.erase(0x3f2c);}
        {   // Item 5 of the Syscon NVS names the memory card behind ux0:, and every other item has no source.
            model_query.map(0xa000,4096,6);model_query.imports.emplace(0x3f4c,Import{0x3f4c,0x35c5acd4,0x9dfa6d33,"_vshSblSsGetNvsData"});
            auto nvs=[&](uint32_t item,uint32_t unit,uint32_t size){model_query.write(0xa000,size,4);model_query.write(0xa010,0xaaaaaaaa,4);
                model_cpu.r[15]=0x3f4c;model_cpu.r[0]=item;model_cpu.r[1]=0xa010;model_cpu.r[2]=unit;model_cpu.r[3]=0xa000;model_query.service(model_cpu);return model_cpu.r[0];};
            const auto absent=k.emmc_absent;k.emmc_absent.emplace(std::set<std::string>{"userext"});
            check(!nvs(5,1,1)&&model_query.read(0xa010,4)==0xaaaaaa01&&nvs(6,1,2)==0x800f0016u&&model_query.read(0xa010,4)==0xaaaa0000&&
                nvs(5,3,1)==0x800f0016u&&nvs(5,1,0x21)==0x8002710bu&&model_query.read(0xa010,4)==0xaaaaaaaa,"NVS item 5 reports the removable card");
            blocked=false;try{nvs(3,1,0x20);}catch(const Fault&){blocked=true;}check(blocked,"NVS items without a source stop");
            k.emmc_absent=absent;
            model_query.imports.insert_or_assign(0x3f4c,Import{0x3f4c,0x35c5acd4,0x04f5fc78,"_vshLedSetMode"});
            auto led=[&](uint32_t id,uint32_t mode,uint32_t config,uint32_t size){model_query.write(0xa000,size,4);model_query.write(0xa010,8,4);model_query.write(0xa014,0x21,4);
                model_cpu.r[15]=0x3f4c;model_cpu.r[0]=id;model_cpu.r[1]=mode;model_cpu.r[2]=config;model_cpu.r[3]=0xa000;model_query.service(model_cpu);return model_cpu.r[0];};
            check(!led(2,4,0xa010,8)&&k.ps_led.mode==4&&k.ps_led.config==std::array<uint32_t,2>{8,0x21}&&led(2,4,0xa010,9)==0x8002710bu&&led(8,4,0,0)==0x803f0140u&&
                led(2,5,0,0)==0x803f0141u&&k.ps_led.mode==4&&!led(2,0,0,0)&&k.ps_led.mode==1&&k.ps_led.config==std::array<uint32_t,2>{8,9},"the PS button LED keeps its mode and configuration");
            const auto card=k.emmc_absent;k.emmc_absent.reset();select_console_model(k,"pch-2000");
            check(!led(2,0,0xa010,8)&&!k.ps_led.mode&&k.ps_led.config==std::array<uint32_t,2>{8,0x21},"mode 0 of a PCH-2000's PS button LED stays as given");
            select_console_model(k,"pch-1000");k.emmc_absent=card;
            model_query.imports.erase(0x3f4c);
        }
        {   // A multi-vblank wait counts from the thread's previous one and always takes the next vblank.
            model_query.imports.emplace(0x3f5c,Import{0x3f5c,0x5ed8f994,0xdd0a13b8,"sceDisplayWaitVblankStartMulti"});
            auto& thread=model_query.threads.at(model_query.current);const auto wake=thread.wake;const auto state=thread.state;
            auto wait=[&](uint32_t count){model_cpu.r[15]=0x3f5c;model_cpu.r[0]=count;model_query.service(model_cpu);return model_cpu.r[0];};
            k.vblank_seen.erase(model_query.current);
            check(wait(0)==0x80290001u&&wait(0x10000)==0x80290001u&&thread.state==state,"the vblank count is 1 to 0xffff");
            check(!wait(1)&&thread.state==Thread::waiting,"one vblank waits");const auto first=k.vblank_seen.at(model_query.current);
            check(!wait(3)&&k.vblank_seen.at(model_query.current)==first+3&&thread.wake==(first+3)*16667,"later waits count from the last vblank seen");
            // A frame wait counts from the vblank that shows the process's last frame.
            const auto shown=k.processes.at(1).set_frame_vcount;
            auto frame=[&](const char* name,uint32_t count,int delta){
                model_query.imports.insert_or_assign(0x3f5c,Import{0x3f5c,0x5ed8f994,1,name});thread.wake=0;thread.state=Thread::ready;
                uint64_t before;do{model_query.poll();before=model_query.microseconds/16667;k.processes.at(1).set_frame_vcount[0]=uint32_t(before+delta);
                    model_cpu.r[0]=wait(count);}while(model_query.microseconds/16667!=before);
                return thread.state==Thread::waiting?int(thread.wake/16667-before):model_cpu.r[0]?-1:0;};
            check(!frame("sceDisplayWaitSetFrameBuf",7,0)&&frame("sceDisplayWaitSetFrameBuf",7,1)==1&&frame("sceDisplayWaitSetFrameBufMulti",3,1)==3&&
                  frame("sceDisplayWaitSetFrameBufMulti",3,-1)==1&&!frame("sceDisplayWaitSetFrameBufMulti",3,-2)&&frame("sceDisplayWaitSetFrameBufMulti",0,0)==-1,
                  "frame waits end the requested vblanks after the last frame shows");
            k.processes.at(1).set_frame_vcount=shown;
            thread.wake=wake;thread.state=state;model_query.imports.erase(0x3f5c);
        }
        {   // IoFileMgr 0x810021d9 and SdStor vfs_devctl 0x810035d1 command 3 (D13 slot activation).
            model_query.map(0x9000,4096,6);model_query.imports.emplace(0x3ff0,Import{0x3ff0,0xf2ff276e,0x515ac017,"_sceIoDevctl"});
            for(unsigned i=0;i<9;i++)model_query.write(0x9000+i,"sdstor0:"[i],1);
            for(unsigned i=0;i<18;i++)model_query.write(0x9020+i,"xmc-lp-act-entire"[i],1);
            for(unsigned i=0;i<0x400;i++)model_query.write(0x9200+i,'a',1);
            auto devctl=[&](uint32_t cmd,uint32_t arglen,uint32_t device=0x9000){model_query.write(0x9100,arglen,4);model_query.write(0x9104,0,4);model_query.write(0x9108,0,4);
                model_cpu.r[15]=0x3ff0;model_cpu.r[0]=device;model_cpu.r[1]=cmd;model_cpu.r[2]=0x9020;model_cpu.r[3]=0x9100;model_query.service(model_cpu);return model_cpu.r[0];};
            check(devctl(3,0x15)==0x80010013u&&devctl(9,18)==0x80010030u&&devctl(3,18,0x9200)==0x8002710bu&&!k.sdstor_active,"devctl bounds the device name, the argument and the command before acting");
            blocked=false;try{devctl(3,18);}catch(const Fault&){blocked=true;}check(blocked&&!k.sdstor_active,"an ACMgr-refused program stops without activating slots");
            auto& auth=*k.processes.at(1).auth_id;auth=0x2800000000000001ull;
            check(devctl(3,18)==0&&k.sdstor_active==0x14,"xmc activation marks the memory card and usd slots, never the game card");
            // D14: SdStor lookup 0x810032e1 reports a partition missing from the eMMC table as 0x80010013.
            model_query.imports.emplace(0x3fe0,Import{0x3fe0,0xf2ff276e,0xcc67b6fd,"_sceIoOpen"});
            for(unsigned i=0;i<27;i++)model_query.write(0x9040+i,"sdstor0:int-lp-ign-userext"[i],1);
            for(unsigned i=0;i<24;i++)model_query.write(0x9060+i,"sdstor0:int-lp-ign-user"[i],1);
            auto open=[&](uint32_t path){model_cpu.r[15]=0x3fe0;model_cpu.r[0]=path;model_cpu.r[1]=1;model_cpu.r[2]=0;model_cpu.r[3]=0x9100;model_query.service(model_cpu);return model_cpu.r[0];};
            constexpr char xmc[]="sdstor0:xmc-lp-ign-entire";
            std::memcpy(model_query.ptr(0x90a0,sizeof xmc,true),xmc,sizeof xmc);
            k.media_empty.emplace(std::set<std::string>{"gcd"});
            blocked=false;try{open(0x90a0);}catch(const Fault&){blocked=true;}check(blocked,"game slot does not establish xmc status");
            k.media_empty->insert("mcd");
            check(open(0x90a0)==0x80010013u&&k.sdstor_active==0x14,"raw xmc lookup sees the empty memory card without changing activation");
            model_query.write(0x90a8,'z',1);
            blocked=false;try{open(0x90a0);}catch(const Fault&){blocked=true;}check(blocked,"unknown raw medium stays unsupported");
            k.media_empty.reset();
            check(open(0x9080)==0x80010016u,"empty paths fail before mount lookup");
            model_query.write(0x9080,'x',1);
            check(open(0x9080)==0x80010016u,"relative paths without a device are invalid");
            model_query.write(0x9081,':',1);
            blocked=false;try{open(0x9080);}catch(const Fault&){blocked=true;}check(blocked,"unknown devices still stop");
            blocked=false;try{open(0x9040);}catch(const Fault&){blocked=true;}check(blocked,"a console without a partition map cannot report a missing partition");
            k.emmc_absent.emplace(std::set<std::string>{"userext"});
            check(open(0x9040)==0x80010013u,"a partition declared absent fails like a missing eMMC partition");
            {
                bool refused=false;try{select_console_model(k,"pch-2000");}catch(const Fault&){refused=true;}
                bool unknown=false;try{select_console_model(k,"pch-3000");}catch(const Fault&){unknown=true;}
                check(refused&&unknown&&k.model_info==0x10100&&!k.internal_memory_card,"a model that contradicts the partition map, or is unknown, changes nothing");
                const auto absent=k.emmc_absent;k.emmc_absent.emplace();select_console_model(k,"pch-2000");
                model_query.imports.insert_or_assign(0x3fdc,Import{0x3fdc,0xf2ff276e,0xc70b8886,"sceIoClose"});model_query.imports.insert_or_assign(0x3fd8,Import{0x3fd8,0xf2ff276e,0x34efd876,"sceIoWrite"});
                auto file=[&](uint32_t import,uint32_t fd){model_cpu.r[15]=import;model_cpu.r[0]=fd;model_cpu.r[1]=0x9000;model_cpu.r[2]=4;model_query.service(model_cpu);return model_cpu.r[0];};
                const auto raw=open(0x9040);
                check(raw<0x80000000u&&k.raw_partitions.size()==1,"the internal memory card partition of a PCH-2000 opens");
                bool contents=false;try{file(0x3fd8,raw);}catch(const Fault&){contents=true;}
                check(contents&&!file(0x3fdc,raw)&&k.raw_partitions.empty(),"its contents stop and its descriptor closes");
                bool internal=false;try{model_query.write(0x9078,0x3a307875,4);model_query.write(0x907c,0,1);open(0x9078);}catch(const Fault&){internal=true;}
                check(internal,"ux0 of a PCH-2000 without a card is not reported as an empty slot");
                auto bridge=[&](uint32_t nid,const char* name,uint32_t mount,uint32_t r2){model_query.imports.insert_or_assign(0x3fd8,Import{0x3fd8,0x35c5acd4,nid,name});
                    for(unsigned i=0;i<6;i++)model_query.write(0x9100+4*i,0,4);
                    model_cpu.r[15]=0x3fd8;model_cpu.r[0]=mount;model_cpu.r[1]=0;model_cpu.r[2]=r2;model_cpu.r[3]=nid==0x3c522c35u?0x9100:0;model_query.service(model_cpu);return model_cpu.r[0];};
                auto mount=[&](uint32_t id){return bridge(0x3c522c35,"_vshIoMount",id,0);};
                auto unmount=[&](uint32_t id,uint32_t reserved){return bridge(0x35bc26ac,"vshIoUmount",id,reserved);};
                for(unsigned i=0;i<12;i++)model_query.write(0x9078+i,"imc0:id.dat"[i],1);
                check(open(0x9078)==0x80010013u&&mount(0)==0x80010016u&&!mount(0xd00)&&k.internal_card_mounted,"the internal memory card mounts on request");
                check(open(0x9078)==0x80010002u&&unmount(0xd00,1)==0x80010016u&&!unmount(0xd00,0)&&open(0x9078)==0x80010013u,"it is empty, and unmounting removes its device");
                bool twice=false;try{unmount(0xd00,0);}catch(const Fault&){twice=true;}
                bool card=false;try{mount(0xe00);}catch(const Fault&){card=true;}
                check(twice&&card,"other mounts still stop");
                select_console_model(k,"pch-1000");
                bool original=false;try{mount(0xd00);}catch(const Fault&){original=true;}
                check(original,"a PCH-1000 has no internal memory card to mount");
                k.emmc_absent=absent;model_query.imports.erase(0x3fdc);model_query.imports.erase(0x3fd8);
            }
            blocked=false;try{open(0x9060);}catch(const Fault&){blocked=true;}check(blocked,"an undeclared partition stops instead of opening");
            model_query.imports.emplace(0x3fe4,Import{0x3fe4,0xf2ff276e,0x8e7e11f2,"_sceIoGetstat"});
            constexpr char preinstall[]="pd0:/data/test.bin",raw[]="sdstor0:int-lp-ign-pidata";
            std::memcpy(model_query.ptr(0x90c0,sizeof preinstall,true),preinstall,sizeof preinstall);
            std::memcpy(model_query.ptr(0x90e0,sizeof raw,true),raw,sizeof raw);
            auto pd_stat=[&](){model_cpu.r[15]=0x3fe4;model_cpu.r[0]=0x90c0;model_cpu.r[1]=0x9700;model_cpu.r[2]=0x9100;model_query.service(model_cpu);return model_cpu.r[0];};
            blocked=false;try{pd_stat();}catch(const Fault&){blocked=true;}check(blocked,"userext absence is not evidence for pd0");
            k.emmc_absent->insert("pidata");
            std::memset(model_query.ptr(0x9700,0x59,true),0xaa,0x59);
            const std::array<uint8_t,0x58> zero_stat{};
            check(pd_stat()==0x80010013u&&!std::memcmp(model_query.ptr(0x9700,0x58),zero_stat.data(),0x58)&&model_query.read(0x9758,1)==0xaa,
                  "explicitly absent pidata leaves pd0 unmounted and copies exactly one zero stat");
            check(open(0x90c0)==0x80010013u&&open(0x90e0)==0x80010013u,"pd0 and the raw partition use the same D14 declaration");
            k.emmc_absent.reset();
            blocked=false;try{pd_stat();}catch(const Fault&){blocked=true;}check(blocked,"a console without a partition map cannot assume pd0 is absent");
            // ksceIoCreateMountEvent 0x810192e9 through VshBridge 0x81001fd9.
            model_query.imports.emplace(0x3fd0,Import{0x3fd0,0x35c5acd4,0x025ad398,"vshIoCreateMountEvent"});
            auto mount_event=[&](uint32_t mount,uint32_t flags){model_cpu.r[15]=0x3fd0;model_cpu.r[0]=mount;model_cpu.r[1]=flags;model_query.service(model_cpu);return model_cpu.r[0];};
            check(mount_event(0,0x300)==0x80010016u&&mount_event(0x800,0x400)==0x80010016u&&k.mount_events.empty(),"mount events need a mount point and an event bit");
            auto event=mount_event(0x800,0x700);
            check(k.mount_events.at(int(event)).mount==0x800&&k.mount_events.at(int(event)).mask==0x300,"a ux0 mount event keeps the masked event bits");
            blocked=false;try{mount_event(0xf00,0x300);}catch(const Fault&){blocked=true;}check(blocked&&k.mount_events.size()==1,"unaudited mount point registrations stop");
            model_query.imports.emplace(0x3fc0,Import{0x3fc0,1,0x10,"sceKernelRegisterCallbackToEvent"});
            model_cpu.r[15]=0x3fc0;model_cpu.r[0]=event;model_cpu.r[1]=116;model_query.service(model_cpu);
            check(!model_cpu.r[0]&&k.mount_events.at(int(event)).callbacks==std::vector<int>{116},"a callback registers on a mount event like on a timer");
            model_query.imports.emplace(0x3fa0,Import{0x3fa0,0x35c5acd4,0x0d2a63dd,"vshIoCreateErrorEvent"});
            for(unsigned i=0;i<0x1c;i+=4)model_query.write(0x9400+i,0,4);
            auto error_event=[&](uint32_t mount,uint32_t type){model_cpu.r[15]=0x3fa0;model_cpu.r[0]=mount;model_cpu.r[1]=type;model_cpu.r[2]=0x9400;model_query.service(model_cpu);return model_cpu.r[0];};
            check(error_event(0,1)==0x80010016u&&error_event(0x200,2)==0x80010016u,"error events need a mount point and type 1");
            model_query.write(0x9414,1,4);check(error_event(0x200,1)==0x80010016u,"reserved error-event info words must be zero");model_query.write(0x9414,0,4);
            auto failure=error_event(0x200,1);check(k.mount_events.at(int(failure)).mount==0x200&&k.mount_events.at(int(failure)).error_info==0x9400,"an error event keeps its mount point and info block");
            model_query.imports.emplace(0x3f90,Import{0x3f90,0x859a24b1,0x18462b11,"sceKernelUnregisterCallbackFromEvent"});
            auto unregister=[&](uint32_t event_id,uint32_t callback){model_cpu.r[15]=0x3f90;model_cpu.r[0]=event_id;model_cpu.r[1]=callback;model_query.service(model_cpu);return model_cpu.r[0];};
            check(unregister(0,116)==0xc0028201u&&unregister(event,0)==0xc00280a1u&&!unregister(event,116)&&k.mount_events.at(int(event)).callbacks.empty()&&
                  unregister(event,116)==0x800280a3u,"a callback leaves the event once");
            model_query.imports.emplace(0x3f94,Import{0x3f94,0x35c5acd4,0x57f63369,"vshIoDeleteMountEvent"});
            model_query.imports.emplace(0x3f98,Import{0x3f98,0x35c5acd4,0x86ebb9fd,"vshIoDeleteErrorEvent"});
            auto remove_event=[&](uint32_t at,uint32_t event_id){model_cpu.r[15]=at;model_cpu.r[0]=event_id;model_query.service(model_cpu);return model_cpu.r[0];};
            blocked=false;try{remove_event(0x3f98,event);}catch(const Fault&){blocked=true;}
            check(blocked&&!remove_event(0x3f94,event)&&!remove_event(0x3f98,failure)&&k.mount_events.empty(),"each event kind has its own deletion");
            // D13: with the memory card slot empty, ux0 has no mount; getstat still copies out a zeroed stat.
            model_query.imports.emplace(0x3fb0,Import{0x3fb0,0xf2ff276e,0x8e7e11f2,"_sceIoGetstat"});
            for(unsigned i=0;i<5;i++)model_query.write(0x9080+i,"ux0:"[i],1);
            for(unsigned i=0;i<0x58;i++)model_query.write(0x9300+i,0xaa,1);
            auto getstat=[&](){model_cpu.r[15]=0x3fb0;model_cpu.r[0]=0x9080;model_cpu.r[1]=0x9300;model_query.service(model_cpu);return model_cpu.r[0];};
            blocked=false;try{getstat();}catch(const Fault&){blocked=true;}check(blocked&&model_query.read(0x9300,4)==0xaaaaaaaau,"an undeclared memory card slot stops before any copy-out");
            k.media_empty.emplace(std::set<std::string>{"mcd","gcd"});
            check(getstat()==0x80010013u&&!model_query.read(0x9300,4)&&!model_query.read(0x9354,4),"getstat on unmounted ux0 fails and zeroes the stat");
            k.media_empty.reset();
            auth=0x2800000000008005ull;
        }
        model_query.imports.emplace(0x30f0,Import{0x30f0,0x35c5acd4,0x58ba5a8d,"vshIdStorageLookup"});
        auto lookup=[&](uint32_t leaf,uint32_t offset,uint32_t size){
            model_cpu.r[15]=0x30f0;model_cpu.r[0]=leaf;model_cpu.r[1]=offset;model_cpu.r[2]=0x63e0;model_cpu.r[3]=size;model_query.service(model_cpu);return model_cpu.r[0];};
        model_query.write(0x63e0,0xaaaaaaaa,4);
        check(lookup(0x116,0,0x201)==0x80010016u&&lookup(0x116,0x200,0)==0x80010016u,"bridge bounds the bounce buffer first");
        check(lookup(0xfff0,0,4)==0x80230001u&&lookup(0x116,0x1fe,4)==0x80230000u,"IdStorage leaf and range checks");
        blocked=false;try{lookup(0x116,0,4);}catch(const Fault&){blocked=true;}check(blocked,"lookup without a D12 store stops");
        k.idstorage.emplace();std::array<uint8_t,512> leaf{};for(unsigned i=0;i<512;i++)leaf[i]=uint8_t(i);
        k.idstorage->emplace(0x100,leaf);k.idstorage->emplace(0x116,std::nullopt);
        blocked=false;try{lookup(0x117,0,4);}catch(const Fault&){blocked=true;}check(blocked,"undeclared leaf stops");
        check(lookup(0x116,0,4)==0x80230005u&&model_query.read(0x63e0,4)==0xaaaaaaaa,"declared-absent leaf returns the original missing-leaf error");
        check(lookup(0x100,0x1fc,4)==0&&model_query.read(0x63e0,4)==0xfffefdfc,"imported leaf bytes are copied from the offset");
        k.processes.at(1).capability->at(0)=0;
        check(lookup(0x100,0,4)==0x80010058u,"IdStorage lookup requires a system program");
        k.processes.at(1).capability->at(0)=0x40;k.idstorage.reset();
        model_query.imports.emplace(0x3100,Import{0x3100,0xb36d5922,0x1c783fb2,"sceKernelCheckDipsw"});
        auto dipsw=[&](uint32_t bit){model_cpu.r[15]=0x3100;model_cpu.r[0]=bit;model_query.service(model_cpu);return model_cpu.r[0];};
        k.dip_switches[5]=1u<<25;k.dip_switches[1]=1;
        check(dipsw(0xb9)==1&&dipsw(0xba)==0&&dipsw(0x20)==1&&dipsw(0x100)==0x80021001u,"DIP switches read the shared console bits");
        k.processes.at(1).capability->at(0)=0;
        check(dipsw(0xb9)==0x80021001u&&dipsw(0x20)==1,"bits from 0x40 need the system-program capability");
        k.processes.at(1).capability->at(0)=0x40;k.dip_switches={};
        model_query.imports.emplace(0x3110,Import{0x3110,0x1843f124,0xc37e818c,"_sceKernelGetRandomNumber"});
        auto random=[&](uint32_t out,uint32_t size,uint32_t length){model_query.write(0x6380,length,4);
            model_cpu.r[15]=0x3110;model_cpu.r[0]=out;model_cpu.r[1]=size;model_cpu.r[2]=0x6380;model_query.service(model_cpu);return model_cpu.r[0];};
        std::memset(model_query.ptr(0x6390,0x50,true),0xaa,0x50);
        check(random(0,4,4)==0x80010016u&&random(0x6390,4,0x41)==0x8002710bu&&model_query.read(0x6390,4)==0xaaaaaaaa,"random output and option length are checked first");
        check(random(0x6390,0x41,8)==0x80010016u&&model_query.read(0x6390,4)==0&&model_query.read(0x6394,4)==0&&model_query.read(0x6398,4)==0xaaaaaaaa,"refused fill still copies the zeroed buffer");
        {
            // GcAuthMgr 3.74 AdhocBB224Init: one kernel-private random session context per boot, idempotent.
            model_query.imports.emplace(0x3114,Import{0x3114,0x7b13bcf7,0x5ab126a7,"_sceSblGcAuthMgrAdhocBB224Init"});
            auto& context=model_query.kernel_objects->gcauth_adhoc_bb224;
            model_query.write(0x6390,0xaaaaaaaau,4);model_cpu.r[15]=0x3114;model_cpu.r[0]=0x6390;model_query.service(model_cpu);
            check(model_cpu.r[0]==0&&context&&model_query.read(0x6390,4)==0xaaaaaaaau,"the first init keeps a kernel-private context and writes no user memory");
            const auto first=*context;model_query.kernel_objects->processes.at(1).capability->at(0)=0;
            model_cpu.r[15]=0x3114;model_query.service(model_cpu);
            check(model_cpu.r[0]==0&&*context==first,"a later init by any caller returns 0 and keeps the context");
            model_query.kernel_objects->processes.at(1).capability->at(0)=0x40;
        }
        {
            // SceNetPs 3.74 global control 0x14: four random bytes for libnet's generator seed.
            model_query.imports.emplace(0x3118,Import{0x3118,0x2cbed2c6,0xea0c1b71,"sceNetSyscallControl"});
            auto control=[&](uint32_t fd,uint32_t cmd,uint32_t buffer,uint32_t length){
                model_cpu.r[15]=0x3118;model_cpu.r[0]=fd;model_cpu.r[1]=cmd;model_cpu.r[2]=buffer;model_cpu.r[3]=length;model_query.service(model_cpu);return model_cpu.r[0];};
            model_query.write(0x6390,0xaaaaaaaau,4);
            check(control(0xffffffffu,0x14,0,4)==uint32_t(-22)&&control(0xffffffffu,0x14,0x6390,3)==uint32_t(-22)&&model_query.read(0x6390,4)==0xaaaaaaaau,"a missing buffer or fewer than 4 bytes is -22");
            bool seeded=false;for(int i=0;i<4&&!seeded;i++)seeded=control(0xffffffffu,0x14,0x6390,4)==0&&model_query.read(0x6390,4)!=0xaaaaaaaau;
            check(seeded,"the control writes four random bytes");
            for(auto [fd,cmd,length]:{std::tuple<uint32_t,uint32_t,uint32_t>{3,0x14,4},{0xffffffffu,0x15,4},{0xffffffffu,0x14,8}}){
                bool stopped=false;try{control(fd,cmd,0x6390,length);}catch(const Fault&){stopped=true;}check(stopped,"other SceNetPs controls stop");
            }
            model_query.write(0x6390,1,4);
            check(control(0xffffffffu,0x20000020u,0,4)==uint32_t(-22)&&control(0xffffffffu,0x20000020u,0x6390,4)==0&&k.net.control==1&&model_query.read(0x6390,4)==1,
                "global control 0x20000020 stores the console word and copies nothing out");
            k.net.control=0;
            {
                auto event=[&](uint32_t uid,bool remove=false,uint32_t reset=1){
                    model_query.write(0x6390,uid,4);model_query.write(0x6394,reset,4);
                    return control(~0u,remove?0x20000007u:0x20000003u,0x6390,8);};
                auto& slots=k.net.events;
                check(control(~0u,0x20000003u,0,8)==uint32_t(-22)&&control(~0u,0x20000007u,0x6390,7)==uint32_t(-22),
                    "SceNetPs global events need both words");
                check(!event(116)&&slots[0].callback==116&&model_query.read(0x6390,4)==116,"register a global event without copy-out");
                slots[0].pending=7;
                check(!event(116)&&slots[0].pending==7&&!slots[1].callback,"duplicate registration keeps the original state");
                check(!event(116,true)&&event(116,true)==uint32_t(-5)&&!event(116,false,0)&&slots[0].pending==7,
                    "only the first removal succeeds and re-registration can retain pending events");
                check(!event(116,true)&&!event(116)&&!slots[0].pending,"new registration may clear pending events");
                slots[1].callback=117;slots[2].callback=118;
                check(event(119)==uint32_t(-17)&&!event(116),"duplicate lookup precedes the three-slot limit");
                constexpr uint32_t consume=0x10000002u,merge=0x20000005u,buf=0x9800;
                slots[0].pending=3;slots[1].pending=1;
                for(auto op:{consume,merge}){
                    check(control(~0u,op,0,32)==uint32_t(-22)&&control(~0u,op,buf,31)==uint32_t(-22),
                        "global event operations require a 32-byte input");
                    model_query.write(buf,119,4);
                    check(control(~0u,op,buf,32)==uint32_t(-5)&&slots[0].pending==3,"no slot for an unknown callback");
                }
                for(unsigned i=0;i<36;i+=4)model_query.write(buf+i,0x12340000+i,4);
                model_query.write(buf,117,4);model_query.write(buf+16,4,4);
                check(!control(~0u,merge,buf,32)&&slots[1].pending==0x1234001400000005ull&&model_query.read(buf+16,4)==4,
                    "merge preserves both halves of the mask and does not copy out");
                model_query.write(buf+24,0,4);
                check(!control(~0u,merge,buf,32)&&!control(~0u,consume,buf,36)&&model_query.read(buf+16,4)==5&&
                    model_query.read(buf+20,4)==0x12340014&&model_query.read(buf+24,4)==0x12340018&&
                    !slots[1].pending&&slots[0].pending==3,"consume clears only the selected mask and zero cannot replace the shared word");
                check(model_query.read(buf,4)==117&&model_query.read(buf+12,4)==0x1234000c&&model_query.read(buf+28,4)==0x1234001c&&
                    model_query.read(buf+32,4)==0x12340020,"event reply preserves the caller's remaining input");
                check(!control(~0u,consume,buf,32)&&!model_query.read(buf+16,4)&&!model_query.read(buf+20,4),"second read sees no pending bits");
                model_query.write(buf,116,4);
                check(!control(~0u,consume,buf,32)&&model_query.read(buf+16,4)==3&&model_query.read(buf+24,4)==0x12340018,
                    "shared event word survives reads across callbacks");
                k.net.event_word=0;
                slots={};
            }
            {
                auto& report=k.net.control_report;
                check(report==decltype(k.net.control_report){},"SceNetPs starts with an empty console report");
                report.front()=0x13;report.back()=0x57;
                model_query.write(0x9844,0x45,1);
                check(control(~0u,0x22,0,0x44)==uint32_t(-22)&&control(~0u,0x22,0x9800,0x43)==uint32_t(-22)
                    &&report.front()==0x13,"missing or short report buffer cannot consume it");
                check(!control(~0u,0x22,0x9800,0x44)&&model_query.read(0x9800,1)==0x13&&model_query.read(0x9843,1)==0x57
                    &&model_query.read(0x9844,1)==0x45&&report==decltype(k.net.control_report){},"exact report copy clears the console block");
                check(!control(~0u,0x22,0x9800,0x44)&&!model_query.read(0x9800,1)&&!model_query.read(0x9843,1),"a second read sees the cleared block");
            }
            // Global 0x20000017 stores a word in a process's record.
            model_query.write(0x63a0,1,4);model_query.write(0x63a4,3,4);
            check(control(0xffffffffu,0x20000017u,0x63a0,7)==uint32_t(-22)&&k.net.process_words.empty(),"fewer than 8 bytes is -22");
            check(control(0xffffffffu,0x20000017u,0x63a0,8)==0&&k.net.process_words.at(1)==3,"the named process's record keeps the word");
            model_query.write(0x63a0,0x7777,4);check(control(0xffffffffu,0x20000017u,0x63a0,8)==uint32_t(-22),"an unknown process has no record");
            // Global 0x20000019 sets the calling process's thread record flag (+0x50); nothing is copied out.
            for(auto [word,value]:{std::pair<uint32_t,uint32_t>{0x63a0,uint32_t(model_query.current)},{0x63a4,0},{0x63a8,1},{0x63ac,0xaaaaaaaau}})model_query.write(word,value,4);
            check(control(0xffffffffu,0x20000019u,0x63a0,11)==uint32_t(-22)&&!k.net.thread_flags.contains(model_query.current),"fewer than 12 bytes is -22");
            check(control(0xffffffffu,0x20000019u,0x63a0,16)==0&&k.net.thread_flags.at(model_query.current)==1&&model_query.read(0x63ac,4)==0xaaaaaaaau,
                  "the flag is set for the named thread, longer buffers are accepted and nothing is copied out");
            model_query.write(0x63a8,7,4);check(control(0xffffffffu,0x20000019u,0x63a0,12)==0&&k.net.thread_flags.at(model_query.current)==7,"any 32-bit value is kept");
            model_query.write(0x63a0,0x7777,4);check(control(0xffffffffu,0x20000019u,0x63a0,12)==uint32_t(-22),"an unknown thread UID is -22");
            k.net.thread_flags.clear();
            // D36 SceNetPs sockets: sceNetInit's type-6 socket, P2P key ioctl and close.
            model_query.imports.emplace(0x3700,Import{0x3700,0x2cbed2c6,0x81a120be,"sceNetSyscallSocket"});
            model_query.imports.emplace(0x3708,Import{0x3708,0x2cbed2c6,0x310f0725,"sceNetSyscallIoctl"});
            model_query.imports.emplace(0x3710,Import{0x3710,0x2cbed2c6,0x1ebc2e28,"sceNetSyscallClose"});
            auto net_call=[&](Machine& m,Cpu& cpu,uint32_t address,uint32_t a,uint32_t b=0,uint32_t c2=0,uint32_t d=0){
                cpu.r[15]=address;cpu.r[0]=a;cpu.r[1]=b;cpu.r[2]=c2;cpu.r[3]=d;m.service(cpu);return cpu.r[0];};
            auto socket=[&](uint32_t name,uint32_t domain,uint32_t type,uint32_t protocol){return net_call(model_query,model_cpu,0x3700,name,domain,type,protocol);};
            model_query.imports.emplace(0x3730,Import{0x3730,0x2cbed2c6,0x8c3fbc87,"sceNetSyscallIcmConnect"});
            auto icm=[&](uint32_t fd,uint32_t flags){return net_call(model_query,model_cpu,0x3730,fd,flags);};
            auto ioctl=[&](uint32_t fd,uint32_t cmd,uint32_t buffer){return net_call(model_query,model_cpu,0x3708,fd,cmd,buffer);};
            auto close=[&](uint32_t fd){return net_call(model_query,model_cpu,0x3710,fd);};
            auto stops=[&](auto call){bool stopped=false;try{call();}catch(const Fault&){stopped=true;}return stopped;};
            const auto budget=model_query.process_budget;model_query.process_budget=ProcessBudget::other;
            auto& context=*k.processes.at(1).net;
            check(context.port==0x4a0e&&!context.flags&&context.peers.empty()&&k.net.sockets.empty(),"the process-create context holds port 3658 and no key");
            model_query.write(0x6c00,0,4);std::memcpy(model_query.ptr(0x6c10,12,true),"SceNetLabel",12);
            check(socket(0,2,6,0)==uint32_t(-22)&&k.net.sockets.empty()&&!context.sockets,"a NULL socket name is -22 before an fd is taken");
            check(socket(0x6c00,2,6,0)==128&&k.net.sockets.at(128).owner==1&&k.net.sockets.at(128).label.empty()&&context.sockets==1,"the first non-game socket on the console is fd 128");
            check(socket(0x6c00,2,4,0)==uint32_t(-43)&&!k.net.sockets.contains(129)&&context.sockets==2,"an AF_INET type without protosw is -43 after the fd count was taken");
            check(socket(0x6c10,2,6,0)==130&&k.net.sockets.at(130).label=="SceNetLabel","the round-robin cursor skips the failed fd and keeps the debug label");
            check(socket(0x6c00,17,6,0)==uint32_t(-43)&&socket(0x6c00,28,3,0)==uint32_t(-43)&&socket(0x6c00,1,2,0)==uint32_t(-43),"route types other than raw, arp and unknown domains are -43");
            check(stops([&]{socket(0x6c00,2,6,17);})&&stops([&]{socket(0x6c00,2,1,0);}),"unaudited protocols and types stop");
            context.sockets=2;k.net.nongame_cursor=2;
            std::array<uint8_t,36> request{};for(int i=0;i<16;i++)request[16+i]=uint8_t(0xa0+i);
            std::memcpy(model_query.ptr(0x6c20,36,true),request.data(),36);
            check(ioctl(5,0x802450c9u,0x6c20)==uint32_t(-9)&&ioctl(0x400,0x802450c9u,0x6c20)==uint32_t(-9)&&ioctl(0xffffffffu,0x802450c9u,0x6c20)==uint32_t(-9),"unknown descriptors are -9");
            check(ioctl(128,0x90010000u,0x6c20)==uint32_t(-25)&&ioctl(128,0x802450c9u,0)==uint32_t(-14)&&!context.flags,"ioctl length and buffer are checked before the handler");
            check(ioctl(128,0x802450c9u,0x6c20)==0&&context.flags==1&&std::equal(context.key.begin(),context.key.end(),request.begin()+16)&&context.peers.size()==1&&
                context.peers[0].address==0x0100007fu&&context.peers[0].port==0x4a0e&&context.peers[0].local_port==0x4a0e&&context.peers[0].references==1,
                "0x802450c9 stores the key and registers 127.0.0.1:3658 inside the console");
            check(ioctl(130,0x802450c9u,0x6c20)==0&&context.peers.size()==1&&context.peers[0].references==2,"the same key refreshes the loopback record");
            model_query.write(0x6c30,0x11111111u,4);
            check(ioctl(128,0x802450c9u,0x6c20)==0&&context.peers[0].references==1&&context.peers[0].key[0]==0x11,"a new key replaces the record's key");
            {
                const auto kept=context.peers;const auto kind=model_query.read(0x6c43,1);
                model_query.write(0x6c43,1,1);const bool other=!ioctl(128,0x802450c8u,0x6c20)&&context.peers.size()==1;
                model_query.write(0x6c43,0,1);check(other&&!ioctl(128,0x802450c8u,0x6c20)&&context.peers.empty(),"0x802450c8 removes the peers of one kind");
                model_query.write(0x6c43,kind,1);context.peers=kept;
            }
            check(stops([&]{ioctl(128,0x802450cbu,0x6c20);})&&stops([&]{ioctl(128,0xc020720au,0x6c20);}),"unaudited socket ioctls stop");
            k.processes.emplace(2,KernelObjects::Process{});k.thread_process[model_query.current]=2;
            check(ioctl(128,0x802450c9u,0x6c20)==uint32_t(-9)&&close(128)==uint32_t(-9)&&k.processes.at(2).net->peers.empty(),"another process cannot use the descriptor");
            check(icm(128,0x80)==uint32_t(-9)&&!k.net.sockets.at(128).icm_complete,"ICM cannot change another process's socket");
            check(socket(0x6c00,2,6,0)==131&&k.net.sockets.at(131).owner==2,"the fd table is shared by the console");
            k.processes.at(2).net.reset();
            check(ioctl(131,0x802450c9u,0x6c20)==uint32_t(-28),"the P2P ioctl needs the caller's context");
            k.net.sockets.erase(131);k.thread_process[model_query.current]=1;k.processes.erase(2);
            check(close(128)==0&&!k.net.sockets.contains(128)&&context.sockets==1&&close(128)==uint32_t(-9),"close releases the descriptor and the count");
            check(context.flags==1&&context.peers.size()==1,"the loopback key outlives the socket");
            {
                // The loopback interface that module start attaches, brought up through a UDP socket.
                check(k.net.interfaces.size()==1&&k.net.interfaces[0].name=="lo0"&&k.net.interfaces[0].flags==0x8008,"module start attaches only lo0, down");
                const uint32_t udp=socket(0x6c00,2,2,0);
                check(udp==132&&k.net.sockets.at(udp).type==2,"an AF_INET datagram socket takes the next fd");
                check(icm(128,0)==uint32_t(-9)&&icm(~0u,0x80)==uint32_t(-9),"ICM rejects closed and out-of-range descriptors");
                k.net.interfaces.push_back({"test0",0,2,1500});
                check(stops([&]{icm(udp,0x80);})&&!k.net.sockets.at(udp).icm_complete,"driver-specific ICM behavior stops");
                k.net.interfaces.pop_back();
                check(!icm(udp,0x80)&&k.net.sockets.at(udp).icm_complete&&!icm(udp,0)&&
                    k.net.interfaces[0].flags==0x8008&&k.net.routes.empty()&&k.net.sockets.at(udp).received.empty(),
                    "without drivers ICM completes on this socket without a link, packets or routes");
                std::memset(model_query.ptr(0x6c40,32,true),0,32);std::memcpy(model_query.ptr(0x6c40,4,true),"lo1",4);model_query.write(0x6c5c,0x5a5a5a5au,4);
                check(ioctl(udp,0xc0206911u,0x6c40)==uint32_t(-6),"an unknown interface is -6");
                model_query.write(0x6c40,0x00306f6cu,4);
                check(ioctl(udp,0xc0206911u,0x6c40)==0&&model_query.read(0x6c50,4)==0x8008&&model_query.read(0x6c5c,4)==0x5a5a5a5au,"SIOCGIFFLAGS returns the flags and the caller's other bytes");
                model_query.write(0x6c50,0x8049u,4);
                check(ioctl(udp,0x80206910u,0x6c40)==0&&k.net.interfaces[0].flags==0x8009,"SIOCSIFFLAGS brings lo0 up and keeps RUNNING unchangeable");
                check(ioctl(udp,0xc0206911u,0x6c40)==0&&model_query.read(0x6c50,4)==0x8009,"the new flags are read back");
                model_query.write(0x6c50,0x8008u,4);
                check(stops([&]{ioctl(udp,0x80206910u,0x6c40);}),"bringing an interface down stops");
                model_query.write(0x6c40,0x30u,4);
                check(stops([&]{ioctl(udp,0xc0206911u,0x6c40);})&&stops([&]{ioctl(udp,0xc0086914u,0x6c40);}),"index lookups and interface lists stop");
                // SceShell's address and route setup: SIOCDIFADDR, SIOCAIFADDR 127.0.0.1/8, RTM_ADD 127.0.0.0/8.
                model_query.write(0x6c40,0x00306f6cu,4);std::memset(model_query.ptr(0x6c44,60,true),0,60);
                check(ioctl(udp,0x80206919u,0x6c40)==uint32_t(-49)&&k.net.interfaces[0].addresses.empty(),"SIOCDIFADDR without an address is -49");
                check(stops([&]{ioctl(128+2,0x80206919u,0x6c40);}),"address ioctls on a type-6 socket stop");
                const std::array<uint8_t,8> loopback{0x10,2,0,0,127,0,0,1},netmask{0x10,2,0,0,255,0,0,0};
                std::memcpy(model_query.ptr(0x6c50,8,true),loopback.data(),8);std::memcpy(model_query.ptr(0x6c70,8,true),netmask.data(),8);
                check(ioctl(udp,0x8040691au,0x6c40)==0&&k.net.interfaces[0].addresses.size()==1&&k.net.interfaces[0].addresses[0].address==0x0100007fu&&
                    k.net.interfaces[0].addresses[0].mask==0xffu&&k.net.routes.size()==1&&k.net.routes[0].key==0x0100007fu&&!k.net.routes[0].mask&&k.net.routes[0].flags==5,
                    "SIOCAIFADDR adds 127.0.0.1/8 to lo0 with its host route");
                check(stops([&]{ioctl(udp,0x8040691au,0x6c40);}),"changing an existing address stops");
                model_query.imports.emplace(0x3720,Import{0x3720,0x2cbed2c6,0x39796c01,"sceNetSyscallSendto"});
                model_query.imports.emplace(0x3728,Import{0x3728,0x2cbed2c6,0x878274ce,"sceNetSyscallGetIfList"});
                const uint32_t route=socket(0x6c00,17,3,0);
                check(k.net.sockets.at(int(route)).domain==17,"PF_ROUTE raw sockets attach");
                std::array<uint8_t,124> message{};message[0]=124;message[2]=3;message[3]=1;message[8]=0x0b;message[9]=8;message[12]=7;message[0x10]=0x55;message[0x14]=1;
                const std::array<uint8_t,8> network{0x10,2,0,0,127,0,0,0};
                std::memcpy(message.data()+0x4c,network.data(),8);std::memcpy(message.data()+0x5c,loopback.data(),8);std::memcpy(message.data()+0x6c,netmask.data(),8);
                std::memcpy(model_query.ptr(0x6d00,124,true),message.data(),124);
                auto send=[&](uint32_t fd,uint32_t buffer,uint32_t size,uint32_t flags){
                    for(auto [offset,value]:{std::pair<uint32_t,uint32_t>{0,fd},{4,buffer},{8,size},{12,flags},{16,0},{20,0}})model_query.write(0x6c80+offset,value,4);
                    return net_call(model_query,model_cpu,0x3720,0x6c80);};
                check(send(route,0,124,0)==uint32_t(-22)&&send(route,0x6d00,124,1)==uint32_t(-22)&&send(5,0x6d00,124,0)==uint32_t(-9),"send arguments are checked first");
                check(send(route,0x6d00,124,0)==124&&k.net.routes.size()==2&&k.net.routes[1].key==0x7fu&&k.net.routes[1].mask==0xffu&&k.net.routes[1].gateway==0x0100007fu,
                    "RTM_ADD installs 127.0.0.0/8 through the loopback host route");
                const auto& reply=k.net.sockets.at(int(route)).received;
                check(reply.size()==1&&reply[0][8]==0x4b&&reply[0][0x10]==0&&reply[0][0x18]==0&&reply[0][0x4c+4]==127,"the sender receives the reply with RTF_DONE");
                check(send(route,0x6d00,124,0)==uint32_t(-17)&&reply.size()==2&&reply[1][0x18]==17&&reply[1][8]==0x0b,"a repeated route is -17 with rtm_errno");
                model_query.write(0x6d00,0x0903007cu,4);
                check(send(route,0x6d00,124,0)==uint32_t(-45)&&reply.size()==3,"an unknown message type is -45");
                model_query.write(0x6d00,0x0203007cu,4);
                check(stops([&]{send(route,0x6d00,124,0);})&&stops([&]{send(udp,0x6d00,124,0);}),"route deletes and datagram sends stop");
                check(close(route)==0&&!k.net.sockets.contains(int(route))&&k.net.routes.size()==2,"closing the route socket frees its queue and keeps the routes");
                auto iflist=[&](uint32_t buffer,uint32_t count){return net_call(model_query,model_cpu,0x3728,buffer,count);};
                std::memset(model_query.ptr(0x6e00,3200,true),0xcc,3200);
                check(iflist(0,10)==1&&iflist(0x6e00,0)==0&&model_query.read(0x6e00,4)==0xccccccccu,"GetIfList counts without a buffer and does nothing for zero records");
                check(iflist(0x6e00,10)==1&&model_query.read(0x6e00,4)==0x00306f6cu&&model_query.read(0x6e20,4)==1&&model_query.read(0x6e28,4)==0x0100007fu&&
                    model_query.read(0x6e2c,4)==0x0100007fu&&model_query.read(0x6e34,4)==0xffu&&model_query.read(0x6e48,4)==0x8009&&model_query.read(0x6e58,4)==0x81a8&&
                    model_query.read(0x6e5c,4)==0x81a8&&model_query.read(0x6e40,4)==0&&model_query.read(0x6e00+320,4)==0&&model_query.read(0x6e00+3196,4)==0,
                    "GetIfList writes the lo0 record and zeroes the rest");
                k.net.routes.clear();k.net.interfaces[0].addresses.clear();
                check(close(udp)==0&&!k.net.sockets.contains(int(udp)),"the datagram socket closes");
                k.net.interfaces[0].flags=0x8008;context.sockets=1;k.net.nongame_cursor=2;
            }
            {
                // A second logical console has its own stack.
                Machine console;Cpu console_cpu;console.process_budget=ProcessBudget::other;
                console.imports.emplace(0x3700,Import{0x3700,0x2cbed2c6,0x81a120be,"sceNetSyscallSocket"});
                console.map(0x6c00,256,6);
                check(net_call(console,console_cpu,0x3700,0x6c00,2,6,0)==128&&k.net.sockets.size()==1&&console.kernel_objects->processes.at(1).net->peers.empty(),
                    "logical consoles do not share sockets or loopback records");
                console.threads.emplace(1,Thread{});console.imports.emplace(0x3718,Import{0x3718,1,1,"sceKernelExitProcess"});
                net_call(console,console_cpu,0x3718,0);
                check(console.process_exited&&console.kernel_objects->net.sockets.empty()&&!console.kernel_objects->processes.at(1).net&&k.net.sockets.size()==1,
                    "process exit closes its own sockets and frees its context");
            }
            k.net={};context=KernelObjects::Process::NetContext{};model_query.process_budget=budget;
        }
        for(auto [address,name]:{std::pair<uint32_t,const char*>{0x3120,"_sceKernelCreateTimer"},{0x3130,"sceKernelStartTimer"},{0x3140,"sceKernelStopTimer"},{0x3150,"_sceKernelSetTimerEvent"},{0x3160,"sceKernelDeleteTimer"}})
            model_query.imports.emplace(address,Import{address,0x859a24b1,0,name});
        auto timer_call=[&](uint32_t address,uint32_t a,uint32_t b=0,uint32_t c2=0,uint32_t d=0){
            model_cpu.r[15]=address;model_cpu.r[0]=a;model_cpu.r[1]=b;model_cpu.r[2]=c2;model_cpu.r[3]=d;model_query.service(model_cpu);return model_cpu.r[0];};
        std::memcpy(model_query.ptr(0x63f0,6,true),"Timer",6);model_query.write(0x63e8,5,4);
        check(timer_call(0x3120,0x63f0,0x4000)==0x8002000eu&&timer_call(0x3120,0x63f0,0x100,0x63e8)==0x8002000bu,"timer attributes and option size are checked");
        const uint32_t timer=timer_call(0x3120,0x63f0,0x100);
        check(int32_t(timer)>0&&!k.timers.at(int(timer)).running,"timer is created stopped");
        model_query.write(0x63e0,500000,4);model_query.write(0x63e4,0,4);
        check(timer_call(0x3150,timer,2,0x63e0,1)==0x8002000cu&&timer_call(0x3150,timer,1,0,1)==0x80020006u,"timer event type and interval are checked");
        check(timer_call(0x3150,timer,1,0x63e0,1)==0&&k.timers.at(int(timer)).event->interval==500000,"timer event is armed");
        check(timer_call(0x3130,timer)==0&&timer_call(0x3130,timer)==1&&timer_call(0x3140,timer)==1&&timer_call(0x3140,timer)==0,"start and stop return the previous running state");
        model_query.imports.emplace(0x3168,Import{0x3168,0x859a24b1,0x76fb37e9,"sceKernelRegisterCallbackToEvent"});
        check(timer_call(0x3168,timer,0x7fff)==0xc00280a1u&&timer_call(0x3168,timer,116)==0&&timer_call(0x3168,timer,101)==0&&
            k.timers.at(int(timer)).callbacks==std::vector<int>{101,116},"event callbacks are checked and kept in callback UID order");
        blocked=false;try{timer_call(0x3168,0x7fff,116);}catch(const Fault&){blocked=true;}check(blocked,"non-timer callback events stop");
        check(timer_call(0x3160,timer)==0&&timer_call(0x3130,timer)==0xc0028241u,"deleted timer UID is invalid");
        model_query.imports.emplace(0x3170,Import{0x3170,0x859a24b1,0,"sceKernelCreateThreadForUser"});
        model_query.imports.emplace(0x3180,Import{0x3180,0x859a24b1,0,"_sceKernelStartThread"});
        auto thread_params=[&](uint32_t stack,uint32_t attributes,uint32_t affinity=0){
            model_query.write(0x63a0,0x18,4);model_query.write(0x63a4,stack,4);model_query.write(0x63a8,attributes,4);
            model_query.write(0x63ac,affinity,4);model_query.write(0x63b0,0,4);model_query.write(0x63b4,0,4);return 0x63a0u;};
        auto budget=model_query.process_budget;model_query.process_budget=ProcessBudget::other;
        check(timer_call(0x3170,0x63f0,0x1001,0x1000010a,thread_params(0x2000,0,1))==0x80028025u&&
            timer_call(0x3170,0x63f0,0x1001,0x1000010a,thread_params(0x2000,0x4000))==0x8002000eu,"thread affinity and attributes are checked");
        check(timer_call(0x3170,0x63f0,0x1001,0x10000200,thread_params(0x2000,0))==0x80028023u&&timer_call(0x3170,0x63f0,0x1001,40,thread_params(0x2000,0))==0x80028023u&&
            timer_call(0x3170,0x63f0,0x1001,0x1000010a,thread_params(0,0))==0x80028024u,"thread priority and stack size are checked");
        const auto bare=timer_call(0x3170,0x63f0,0x1001,0x100000e7,thread_params(0x2000,0x82000000));
        const auto& bare_thread=model_query.threads.at(int(bare));
        check(bare_thread.priority==0x47&&bare_thread.state==Thread::dormant&&
              bare_thread.cpu.tpidruro==bare_thread.cpu.tls+0x800&&model_query.read(bare_thread.cpu.tls+4,4)==bare&&
              !model_query.read(bare_thread.cpu.tpidruro,4)&&!model_query.read(bare_thread.cpu.tls+4092,4),
              "bit 25 keeps thread metadata and skips the module TLS template");
        check(bare_thread.cores==7&&model_query.threads.at(int(timer_call(0x3170,0x63f0,0x1001,0x100000e7,thread_params(0x2000,0,0x50000)))).cores==5&&
              model_query.threads.at(int(timer_call(0x3170,0x63f0,0x1001,0x100000e7,thread_params(0x2000,0,0xa0000)))).cores==2,
              "affinity zero allows every user core; bits 16-18 select cores 0-2, which core 3 beside them does not extend");
        check(model_query.threads.at(int(timer_call(0x3170,0x63f0,0x1001,0x100000e7,thread_params(0x2000,0,0x80000)))).cores==8,
              "a program outside the full-game budget may name core 3 alone");
        model_query.process_budget=ProcessBudget::full_game;
        check(timer_call(0x3170,0x63f0,0x1001,0x100000e7,thread_params(0x2000,0,0x80000))==0x80028025u,"a full game's thread may not");
        model_query.process_budget=ProcessBudget::other;
        {
            // ThreadMgr 3.74 0x810059cc: an 0x80-byte record copied up to the caller's declared size.
            model_query.imports.emplace(0x3190,Import{0x3190,0x859a24b1,0xb373d8a1,"_sceKernelGetThreadInfo"});
            const auto info=[&](uint32_t id,uint32_t declared,uint32_t output=0x7e00){
                std::memset(model_query.ptr(0x7e00,0x84,true),0xee,0x84);
                model_query.write(0x7e00,declared,4);model_query.write(0x63d0,declared,4);model_query.write(0x63d4,0,4);
                return timer_call(0x3190,id,output,0x63d0);
            };
            const int previous=model_query.current;auto& own=model_query.threads.at(int(bare));
            const auto state=own.state;
            check(info(0x7fff,0x80)==0xc0028021u&&info(0,0x81)==0x8002710bu&&info(0,0x80,0)==0x80020006u,
                  "thread information rejects unknown UIDs, oversize records and a null output");
            own.state=Thread::waiting;
            blocked=false;try{info(bare,0x80);}catch(const Fault&){blocked=true;}
            own.state=state;
            check(blocked&&model_query.read(0x7e04,4)==0xeeeeeeeeu,"another thread's wait state is not reported");
            model_query.current=int(bare);own.state=Thread::ready;own.core=1;own.run_time=std::chrono::milliseconds(3);
            check(!info(0,0x80)&&model_query.read(0x7e00,4)==0x80&&model_query.string(0x7e08)=="Timer"&&
                  model_query.read(0x7e28,4)==0x82000000u&&model_query.read(0x7e2c,4)==1&&model_query.read(0x7e30,4)==0x1001&&
                  model_query.read(0x7e34,4)==own.stack_base&&model_query.read(0x7e38,4)==0x2000&&
                  model_query.read(0x7e3c,4)==0x47&&model_query.read(0x7e40,4)==0x47&&!model_query.read(0x7e44,4)&&
                  model_query.read(0x7e4c,4)==1&&model_query.read(0x7e5c,4)==0x80028028u&&model_query.read(0x7e60,4)==3000&&
                  model_query.read(0x7e80,4)==0xeeeeeeeeu,"a thread reads its own creation record and real run time");
            check(!info(bare,0x10)&&model_query.read(0x7e00,4)==0x80&&model_query.read(0x7e0c,4)==0x72&&
                  model_query.read(0x7e10,4)==0xeeeeeeeeu,"a short record receives only its declared bytes");
            // 0x81000d78: a thread that never ran can be deleted; the running one cannot.
            model_query.imports.insert_or_assign(0x3190,Import{0x3190,0x859a24b1,0x1bbde3d9,"sceKernelDeleteThread"});
            check(timer_call(0x3190,0)==0x80028022u&&timer_call(0x3190,bare)==0x80028022u&&timer_call(0x3190,0x7fff)==0xc0028021u,
                  "thread deletion refuses the caller and unknown UIDs");
            const auto spare=timer_call(0x3170,0x63f0,0x1001,0x100000e7,thread_params(0x2000,0));
            model_query.threads.at(int(spare)).state=Thread::waiting;
            check(timer_call(0x3190,spare)==0x80028028u,"a waiting thread is not dormant");
            model_query.threads.at(int(spare)).state=Thread::dormant;
            check(!timer_call(0x3190,spare)&&timer_call(0x3190,spare)==0xc0028021u&&timer_call(0x3180,spare)==0xc0028021u,
                  "a dormant thread is deleted once and cannot start again");
            model_query.imports.erase(0x3190);model_query.current=previous;own.state=state;own.core=-1;own.run_time={};
        }
        check(timer_call(0x3170,0x63f0,0x1001,0x100000e7,thread_params(0x2000,0x82004000))==0x8002000e,
              "bit 25 does not relax invalid attribute checks");
        const auto options=thread_params(0x1800,0);
        model_query.write(options+16,0x63c0,4);
        auto with_options=[&]{return timer_call(0x3170,0x63f0,0x1001,0x1000010a,options);};
        const auto previous_threads=model_query.threads.size();
        model_query.write(0x63c0,0x20,4);
        check(with_options()==0x8002000bu,"oversize thread option rejected before creation");
        model_query.write(0x63c0,8,4);model_query.write(0x63c4,2,4);
        blocked=false;try{with_options();}catch(const Fault&){blocked=true;}
        check(blocked&&model_query.threads.size()==previous_threads,"unsupported thread memory types stop before allocating");
        model_query.write(0x63c4,0,4);model_query.write(0x63c8,0xdeadbeef,4);
        const auto opted=with_options();
        check(int32_t(opted)>0&&model_query.threads.at(int(opted)).priority==0x6a&&model_query.threads.at(int(opted)).stack_size==0x2000&&
              model_query.threads.at(int(opted)).state==Thread::dormant,"an eight-byte default option keeps ordinary stack and priority");
        const uint32_t worker=timer_call(0x3170,0x63f0,0x1001,0x1000010a,thread_params(0x1800,0));
        check(int32_t(worker)>0&&model_query.threads.at(int(worker)).priority==0x6a&&model_query.threads.at(int(worker)).stack_size==0x2000&&
            model_query.threads.at(int(worker)).state==Thread::dormant,"a non-game relative priority is based on 96 and the thread is created dormant");
        model_query.write(0x6380,0x11223344,4);
        check(timer_call(0x3180,0)==0x80028022u&&timer_call(0x3180,0x7fff)==0xc0028021u&&timer_call(0x3180,worker,4,0x6380)==0,"start checks the thread UID");
        {auto& cpu=model_query.threads.at(int(worker)).cpu;
            check(model_query.threads.at(int(worker)).state==Thread::ready&&cpu.r[0]==4&&model_query.read(cpu.r[1],4)==0x11223344&&cpu.r[15]==0x1001,"start copies the arguments to the new stack");}
        model_query.imports.emplace(0x3190,Import{0x3190,0x859a24b1,0xbd0139f2,"sceKernelChangeThreadPriority"});
        check(timer_call(0x3190,worker,0x10000120)==0x80028023u&&timer_call(0x3190,0x7fff,0x1000010a)==0xc0028021u&&
              timer_call(0x3190,worker,0x10000200)==0x80028023u&&timer_call(0x3190,worker,40)==0x80028023u&&
              model_query.threads.at(int(worker)).priority==0x6a,"priority changes check the relative range, the UID and the user range");
        check(timer_call(0x3190,worker,0x100000f6)==0&&model_query.threads.at(int(worker)).priority==0x56&&
              timer_call(0x3190,worker,0x60)==0&&model_query.threads.at(int(worker)).priority==0x60,"relative and absolute priorities are applied");
        blocked=false;try{timer_call(0x3190,worker,0x90);}catch(const Fault&){blocked=true;}
        check(blocked&&model_query.threads.at(int(worker)).priority==0x60,"moving into the 128-251 band stops");
        {
            // ThreadMgr 0x81001ca4: a thread that ended is dormant again and every start restores its creation state.
            auto& ended=model_query.threads.at(int(worker));auto word=[&](uint32_t at){return model_query.read(ended.cpu.tls+at,4);};
            check(word(8)==ended.stack_base+ended.stack_size&&word(12)==ended.stack_base&&word(32)==0x60&&!word(36),
                  "LibKernel reads the stack bounds, current priority and default affinity from TLS");
            check(timer_call(0x3180,worker)==0x80028028u,"a live thread cannot start again");
            const auto uid=model_query.threads.size();
            ended.state=Thread::exited;ended.cpu.r[4]=0x55;ended.cpu.r[13]-=64;ended.cpu.r[15]=0x2000;
            model_query.write(ended.stack_base,0x1234,4);model_query.write(ended.cpu.tls+64,0x5678,4);
            check(timer_call(0x3180,worker,0x2001,0x6380)==0x80020005u&&ended.state==Thread::exited,"arguments larger than the stack are refused");
            check(!timer_call(0x3180,worker,4,0x6380)&&ended.state==Thread::ready&&model_query.threads.size()==uid&&
                  ended.priority==0x6a&&word(32)==0x6a&&ended.cpu.r[15]==0x1001&&!ended.cpu.r[4]&&ended.cpu.r[0]==4&&
                  ended.cpu.r[1]==ended.cpu.r[13]&&ended.cpu.r[13]==ended.stack_base+ended.stack_size-32&&
                  model_query.read(ended.cpu.r[1],4)==0x11223344&&model_query.read(ended.stack_base,4)==0x1234&&word(64)==0x5678,
                  "a restart restores the entry, stack top and priority and keeps the thread's memory");
            ended.state=Thread::exited;
            check(!timer_call(0x3180,worker,4,0)&&!ended.cpu.r[0]&&!ended.cpu.r[1],"a null argument block passes no arguments");
        }
        model_query.process_budget=ProcessBudget::full_game;
        const uint32_t game_worker=timer_call(0x3170,0x63f0,0x1001,0x10000100,thread_params(0x1000,0));
        check(model_query.threads.at(int(game_worker)).priority==0xa0,"the full-game budget bases relative priorities on 160");
        model_query.threads.erase(int(worker));model_query.threads.erase(int(game_worker));model_query.process_budget=budget;
        check(random(0x6390,4,8)==0&&model_query.read(0x6394,4)==0&&model_query.read(0x6398,4)==0xaaaaaaaa,"only `size` bytes are random and `length` bytes are copied");
    }
    model_query.imports.emplace(0x30c0,Import{0x30c0,0xc436f916,0xd72ea399,"sceRegMgrSetKeyInt"});
    auto set_key=[&](uint32_t category,uint32_t name,uint32_t value){model_cpu.r[15]=0x30c0;model_cpu.r[0]=category;model_cpu.r[1]=name;model_cpu.r[2]=value;model_query.service(model_cpu);return model_cpu.r[0];};
    auto store_text=[]{std::ifstream input("registry-test.txt",std::ios::binary);return std::string((std::istreambuf_iterator<char>(input)),std::istreambuf_iterator<char>());};
    auto& callbacks=model_query.kernel_objects->callbacks;auto& slots=model_query.kernel_objects->registry_callbacks;
    std::memcpy(model_query.ptr(0x6000,15,true),"/CONFIG/SYSTEM",15);std::memcpy(model_query.ptr(0x6020,11,true),"initialize",11);
    std::memcpy(model_query.ptr(0x6040,13,true),"launch_check",13);std::memcpy(model_query.ptr(0x6060,17,true),"/CONFIG/SPECIFIC",17);
    std::memcpy(model_query.ptr(0x6080,9,true),"idu_mode",9);std::memcpy(model_query.ptr(0x60a0,10,true),"/REGISTRY",10);std::memcpy(model_query.ptr(0x60c0,10,true),"region_no",10);
    check(set_key(0,0x6020,1)==0x800d0004u&&set_key(0x6000,0,1)==0x800d0004u,"registry setter rejects null category and name");
    check(set_key(0x6000,0x6040,1)==0x800d000eu&&set_key(0x60a0,0x60c0,1)==0x800d0015u&&store_text()==header+keys,"registry setter keeps mode-masked and access-class-0 keys");
    check(set_key(0x6000,0x6020,7)==0&&store_text()==header+keys&&!callbacks.at(101).notify_count&&!callbacks.at(102).notify_count,"rewriting the same value neither writes the store nor notifies");
    check(set_key(0x6060,0x6080,1)==0&&model_query.kernel_objects->registry.at("/CONFIG/SPECIFIC/idu_mode")==1&&store_text()==header+keys&&!callbacks.at(102).notify_count,"access class 0x1000 changes RegMgr memory only");
    callbacks.at(101).notify_argument=9;
    check(set_key(0x6000,0x6020,3)==0&&model_query.kernel_objects->registry.at("/CONFIG/SYSTEM/initialize")==3&&store_text().find("int /CONFIG/SYSTEM/initialize 3\nint /CONFIG/SYSTEM/launch_check 0\n")!=std::string::npos,"a changed value replaces its store record");
    check(callbacks.at(101).notify_count==1&&callbacks.at(101).notify_argument==0&&callbacks.at(102).notify_count==1&&!callbacks.at(100).notify_count&&!callbacks.at(103).notify_count,"a changed value notifies started callbacks watching its key, its category or every key");
    callbacks.erase(101);callbacks.erase(103);callbacks.erase(104);slots[4]->started=true;slots[4]->categories={"/REGISTRY"};
    check(set_key(0x6000,0x6020,4)==0&&!slots[1]&&!slots[3]&&slots[4]&&callbacks.at(102).notify_count==2,"RegMgr frees idle or watching slots whose callback was deleted");
    {
        // RegMgr 3.74 sceRegMgrGetKeys 0x8100ce8c: all-or-nothing over 16-byte int entries.
        model_query.imports.emplace(0x30c4,Import{0x30c4,0xc436f916,0x5b161504,"sceRegMgrGetKeys"});
        auto& owner=model_query.kernel_objects->processes.at(model_query.kernel_objects->thread_process.at(model_query.current));const auto saved=owner.capability;
        owner.capability.emplace();(*owner.capability)[0]=0x40;
        auto entry=[&](unsigned i,uint32_t name,uint32_t size=0x10,uint16_t type=0,uint16_t bytes=4){
            model_query.write(0x6200+16*i,size,4);model_query.write(0x6204+16*i,name,4);model_query.write(0x6208+16*i,type,2);
            model_query.write(0x620a+16*i,bytes,2);model_query.write(0x620c+16*i,0xaaaaaaaau,4);
        };
        auto get_keys=[&](uint32_t category,uint32_t count){model_cpu.r[15]=0x30c4;model_cpu.r[0]=category;model_cpu.r[1]=0x6200;model_cpu.r[2]=count;model_query.service(model_cpu);return model_cpu.r[0];};
        entry(0,0x6020);entry(1,0x6020);
        check(get_keys(0x6000,2)==0&&model_query.read(0x620c,4)==4&&model_query.read(0x621c,4)==4,"every entry receives its integer value");
        entry(0,0x6020);entry(1,0x6040);
        check(get_keys(0x6000,2)==0x800d000eu&&model_query.read(0x620c,4)==0xaaaaaaaau,"a failing later entry leaves user memory untouched");
        entry(1,0x6020,0x10,0,8);check(get_keys(0x6000,2)==0x800d000cu,"an integer entry must hold 4 bytes");
        entry(1,0x6020,0x14);check(get_keys(0x6000,2)==0x800d001cu,"entries are 16 bytes");
        entry(1,0x6020,0x10,3);check(get_keys(0x6000,2)==0x800d0004u&&get_keys(0x6000,0)==0x800d0004u&&get_keys(0x6000,33)==0x800d0004u,"unknown types and counts outside 1..32 are rejected");
        // RegMgr 3.74 sceRegMgrSetKeys 0x8100cdfc: entries commit in order and stay committed when a later one fails.
        model_query.imports.emplace(0x30c8,Import{0x30c8,0xc436f916,0x34e550da,"sceRegMgrSetKeys"});
        auto set_keys=[&](uint32_t category,uint32_t count){model_cpu.r[15]=0x30c8;model_cpu.r[0]=category;model_cpu.r[1]=0x6200;model_cpu.r[2]=count;model_query.service(model_cpu);return model_cpu.r[0];};
        slots[2]->categories={"/OTHER","/CONFIG/SYSTEM"};const auto notified=callbacks.at(102).notify_count;
        entry(0,0x6020);model_query.write(0x620c,9,4);entry(1,0x6040);model_query.write(0x621c,1,4);
        check(set_keys(0x6000,2)==0x800d000eu&&model_query.kernel_objects->registry.at("/CONFIG/SYSTEM/initialize")==9&&store_text().find("int /CONFIG/SYSTEM/initialize 9\n")!=std::string::npos,
              "a later failing entry keeps the earlier write");
        check(callbacks.at(102).notify_count==notified+1&&callbacks.at(102).notify_argument==1&&model_query.read(0x620c,4)==9,"callbacks receive the matching watch index; nothing is copied out");
        check(set_keys(0x6000,1)==0&&callbacks.at(102).notify_count==notified+1,"an equal value is neither written nor notified");
        slots[2]->categories={""};
        (*owner.capability)[0]=0;check(get_keys(0x6000,1)==0x80010058u&&set_keys(0x6000,1)==0x80010058u,"only system programs may use the SDK syscalls");
        owner.capability=saved;
    }
    {
        // RegMgr 3.74 binary keys (store version 4): sceRegMgrGetKeyBin 0x8100cb08 reads like GetKeyStr with entry type 2;
        // cached keys are a write-through copy of the database, so they read the stored value.
        const std::string file="registry-binary-test.txt",attribute_file="registry-binary-attributes-test.txt";
        const std::string digest="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        const std::string v4="psvn-registry 4 "+digest+" 0x104\n";
        const std::string text=v4+"int /CONFIG/NP/flag 1\nstr /CONFIG/NP/env 6e7000\nbin /CONFIG/NP/account_id 0102030405060708\nbin /CONFIG/NP/blob 0000\n";
        const std::string attribute_text="psvn-registry-attributes 2 "+digest+"\n/CONFIG/NP/flag 0 4 32 0 0\n/CONFIG/NP/env 1 3 32 0 0\n"
            "/CONFIG/NP/account_id 2 8 16 0 1\n/CONFIG/NP/blob 2 4 32 0 0\n";
        auto write_file=[](const std::string& name,const std::string& data){std::ofstream(name,std::ios::binary|std::ios::trunc)<<data;};
        for(auto [store_bad,attributes_bad]:std::array<std::pair<std::string,std::string>,3>{{
            {"psvn-registry 3 "+digest+" 0x104\nbin /CONFIG/NP/blob 00\n","psvn-registry-attributes 2 "+digest+"\n/CONFIG/NP/blob 2 4 32 0 0\n"},
            {v4+"str /CONFIG/NP/blob 00\n","psvn-registry-attributes 2 "+digest+"\n/CONFIG/NP/blob 2 4 32 0 0\n"},
            {v4+"bin /CONFIG/NP/blob 00\n","psvn-registry-attributes 2 "+digest+"\n/CONFIG/NP/blob 1 4 32 0 0\n"}}}){
            write_file(file,store_bad);write_file(attribute_file,attributes_bad);Machine invalid;blocked=false;
            try{load_registry_store(invalid,file,attribute_file);}catch(const Fault&){blocked=true;}
            check(blocked,"binary records exist only in version 4 stores and only with binary attributes");
        }
        write_file(file,text);write_file(attribute_file,attribute_text);
        Machine bins;Cpu call;bins.map(0x1000,0x4000,6);
        initialize_process_auth(bins,0x2800000000008005ull);std::array<uint8_t,32> capability{};initialize_process_capability(bins,capability);
        bins.kernel_objects->processes.at(1).capability->at(0)=0x40;
        load_registry_store(bins,file,attribute_file);
        bins.imports.emplace(0x3000,Import{0x3000,0xc436f916,0x0b98d646,"sceRegMgrGetKeyBin"});
        bins.imports.emplace(0x3004,Import{0x3004,0xc436f916,0xe188382f,"sceRegMgrGetKeyStr"});
        bins.imports.emplace(0x3008,Import{0x3008,1,0xefcfa182,"sceRegMgrUtilityGetBin"});
        bins.imports.emplace(0x300c,Import{0x300c,1,1,"sceRegMgrUtilityGetInt"});
        initialize_registry_parameter(bins,17,"/CONFIG/NP/account_id");
        initialize_registry_parameter(bins,18,"/CONFIG/NP/flag");
        initialize_registry_parameter(bins,19,"/CONFIG/NP/blob");
        auto by_id=[&](uint32_t id,uint32_t size,uint32_t output=0x2000,uint32_t import=0x3008){
            call.r[15]=import;call.r[0]=id;call.r[1]=output;call.r[2]=size;call.r[3]=0;
            bins.service(call);return call.r[0];};
        bins.write(0x2008,0xee,1);
        check(by_id(17,8)==0&&bins.read(0x2000,4)==0x04030201u&&bins.read(0x2004,4)==0x08070605u&&bins.read(0x2008,1)==0xee,
              "utility ID reads exactly the current cached binary slot");
        bins.write(0x2000,0xdeadbeef,4);
        check(by_id(17,7)==0x800d000cu&&by_id(17,8,0)==0x800d0004u&&by_id(18,8)==0x800d000bu&&
              by_id(17,4,0x2000,0x300c)==0x800d000bu&&bins.read(0x2000,4)==0xdeadbeef,"utility size, NULL and type errors preserve output");
        blocked=false;try{by_id(20,8);}catch(const Fault&){blocked=true;}
        check(blocked&&bins.read(0x2000,4)==0xdeadbeef,"an unverified utility binding cannot supply a binary value");
        bins.write(0x2800,0xee,1);
        check(by_id(19,0xffffffffu)==0&&bins.read(0x2002,4)==0x06050403u&&bins.read(0x27ff,1)==0&&bins.read(0x2800,1)==0xee,
              "utility reads use the shared pool and clamp copy-out to 0x800 bytes");
        auto put=[&](uint32_t at,const std::string& value){for(size_t i=0;i<=value.size();i++)bins.write(at+uint32_t(i),i<value.size()?uint8_t(value[i]):0,1);};
        put(0x1000,"/CONFIG/NP");put(0x1100,"account_id");put(0x1200,"blob");put(0x1300,"env");put(0x1400,"flag");
        auto get=[&](uint32_t import,uint32_t name,uint32_t size){
            for(uint32_t i=0;i<16;i++)bins.write(0x2000+i,0xee,1);
            call.r[15]=import;call.r[0]=0x1000;call.r[1]=name;call.r[2]=0x2000;call.r[3]=size;bins.service(call);return call.r[0];};
        check(get(0x3000,0x1100,8)==0&&bins.read(0x2000,4)==0x04030201u&&bins.read(0x2004,4)==0x08070605u&&bins.read(0x2008,1)==0xee,
              "a cached binary key reads its stored bytes (write-through RAM copy)");
        blocked=false;try{get(0x3000,0x1100,9);}catch(const Fault&){blocked=true;}
        check(blocked,"a cached read past its RAM slot reaches neighbouring slots, which are not modelled");
        check(get(0x3000,0x1100,7)==0x800d000cu,"a buffer smaller than the key size fails");
        check(get(0x3000,0x1200,6)==0&&bins.read(0x2000,2)==0&&bins.read(0x2002,4)==0x06050403u&&bins.read(0x2006,1)==0xee,
              "an uncached binary key copies `size` bytes of the pool: its stored bytes, then what the last read left");
        check(get(0x3000,0x1300,8)==0x800d000bu&&get(0x3004,0x1200,8)==0x800d000bu&&get(0x3000,0x1400,8)==0x800d000bu,"string, integer and binary types are not interchangeable");
        call.r[15]=0x3000;call.r[0]=0x1000;call.r[1]=0x1100;call.r[2]=0;call.r[3]=8;bins.service(call);check(call.r[0]==0x800d0004u,"a NULL buffer fails first");
        bins.imports.emplace(0x3010,Import{0x3010,0xc436f916,0x5b161504,"sceRegMgrGetKeys"});
        auto entry=[&](unsigned index,uint32_t name,uint16_t type,uint16_t size,uint32_t buffer){
            const auto p=0x1500+16*index;
            bins.write(p,16,4);bins.write(p+4,name,4);bins.write(p+8,type,2);bins.write(p+10,size,2);bins.write(p+12,buffer,4);
        };
        auto batch=[&](unsigned count){
            call.r[15]=0x3010;call.r[0]=0x1000;call.r[1]=0x1500;call.r[2]=count;bins.service(call);return call.r[0];};
        entry(0,0x1400,0,4,0xdeadbeef);entry(1,0x1200,2,6,0x2100);entry(2,0x1300,1,3,0x2110);entry(3,0x1100,2,8,0x2120);
        std::memset(bins.ptr(0x2100,48,true),0x77,48);
        check(batch(4)==0&&bins.read(0x150c,4)==1&&bins.read(0x2100,2)==0&&bins.read(0x2102,4)==0x77777777u&&
              bins.read(0x2110,4)==0x7700706eu&&bins.read(0x2124,4)==0x08070605u&&bins.read(0x2128,1)==0x77,
              "GetKeys reads mixed types, preserving caller bytes past short binary data and each output bound");
        entry(0,0x1400,0,4,0xdeadbeef);entry(3,0x1100,2,7,0x2120);bins.write(0x2100,0x1234,2);
        check(batch(4)==0x800d000cu&&bins.read(0x150c,4)==0xdeadbeefu&&bins.read(0x2100,2)==0x1234,
              "a late undersized binary buffer publishes neither integer nor earlier payload");
        entry(3,0x1300,2,8,0x2120);
        check(batch(4)==0x800d000bu&&bins.read(0x2100,2)==0x1234,"binary type mismatch keeps outputs untouched");
        entry(0,0x1200,2,0x7fe,0x2100);entry(1,0x1300,1,3,0);
        check(batch(2)==0x800d000cu&&bins.kernel_objects->registry_pool[0]==0x34,"mixed copy-in checks total before NULL and keeps earlier scratch");
        entry(0,0x1200,2,4,0);check(batch(1)==0x800d0004u,"a binary entry requires a buffer");
        entry(0,0x1100,2,8,0x1510);entry(1,0x1200,2,4,0x2100);
        check(batch(2)==0&&bins.read(0x1510,4)==16&&bins.read(0x1514,4)==0x1200&&bins.read(0x2100,2)==0,
              "the final descriptor copy restores an entry overlapped by an earlier payload");
        entry(0,0x1100,2,8,0x2100);entry(1,0x1200,2,4,0x2100);
        bins.write(0x2100,0x11223344,4);
        check(batch(2)==0&&bins.read(0x2100,4)==0x11220000u&&bins.read(0x2104,4)==0x08070605u,
              "overlapping outputs follow descriptor order with all inputs captured first");
        const auto trusted=by_id(17,8);
        bins.kernel_objects->processes.at(1).capability->at(0)=0;check(get(0x3000,0x1100,8)==0x80010058u,"only system programs read binary keys");
        check(batch(2)==0x80010058u,"binary batches keep the SDK caller check");
        check(!trusted&&by_id(17,8)==trusted,"a game reads binary settings by ID, which has no caller check");
        std::remove(file.c_str());std::remove(attribute_file.c_str());
    }
    {
        // D38 source 0x80 is an explicit, one-time request only on a new store.
        const std::string file="registry-first-boot-test.txt",attrs=file+".attrs";
        const std::string digest(64,'b'),header5="psvn-registry 5 "+digest+" 0x104\n";
        const std::string request=header5+"str /CONFIG/X/generated @80\nbin /CONFIG/X/neighbor 1122\nstr /CONFIG/X/inactive 4100\n";
        const std::string metadata="psvn-registry-attributes 3 "+digest+" /CONFIG/X/generated\n"
            "/CONFIG/X/generated 1 17 32 0 1\n/CONFIG/X/neighbor 2 2 16 0 1\n/CONFIG/X/inactive 1 2 32 4 1\n";
        auto save=[](const std::string& target,const std::string& data){std::ofstream(target,std::ios::binary)<<data;};
        auto readback=[&](){std::ifstream in(file,std::ios::binary);return std::string(std::istreambuf_iterator<char>(in),{});};
        auto reject=[&](const std::string& data,const std::string& records){
            save(file,data);save(attrs,records);Machine m;bool stopped=false;
            try{load_registry_store(m,file,attrs);}catch(const Fault&){stopped=true;}
            check(stopped&&!m.kernel_objects->registry_store&&readback()==data,"invalid or unwritable first boot preserves every byte");};
        reject("psvn-registry 4 "+digest+" 0x104\n"+request.substr(header5.size()),metadata);
        reject(request,metadata+"bad\n");
        reject(request,"psvn-registry-attributes 3 "+digest+" /CONFIG/X/inactive\n"+metadata.substr(metadata.find('\n')+1));
        reject(request+"str /CONFIG/X/extra @80\n",metadata);
        check(std::filesystem::create_directory(file+".tmp"),"prepare a blocked write");
        reject(request,metadata);
        std::filesystem::remove(file+".tmp");
        Machine fresh;load_registry_store(fresh,file,attrs);
        const auto committed=readback();
        const auto& name=fresh.kernel_objects->registry_strings.at("/CONFIG/X/generated");
        check(name.size()==8&&name.substr(0,4)=="user"&&name.back()==0&&
              std::stoul(name.substr(4,3))==uint32_t(fresh.microseconds)%1000u&&committed.find("@80")==std::string::npos,
              "a retry consumes the marker using the low Vita process clock including a NUL");
        Machine next;initialize_registry_parameter(next,21,"/CONFIG/X/generated");
        initialize_process_auth(next,0x2800000000008005ull);std::array<uint8_t,32> caps{};caps[0]=0x40;initialize_process_capability(next,caps);
        load_registry_store(next,file,attrs);
        check(readback()==committed&&next.kernel_objects->registry_strings.at("/CONFIG/X/generated")==name,
              "a second boot retains the exact first value and store");
        next.map(0x1000,0x2000,6);next.imports.emplace(0x3000,Import{0x3000,1,0x1fe8949e,"sceRegMgrUtilityGetStr"});
        Cpu call;call.r[15]=0x3000;call.r[0]=21;call.r[1]=0x1000;call.r[2]=255;next.write(0x10ff,0x77,1);next.service(call);
        check(call.r[0]==0&&std::memcmp(next.ptr(0x1000,8),name.data(),8)==0&&next.read(0x1008,4)==0&&
              next.read(0x1011,2)==0x2211&&next.read(0x1013,2)==0&&next.read(0x10fe,2)==0x7700,
              "cache follows firmware order, skips inactive modes and copies exactly the requested span");
        next.imports.emplace(0x3010,Import{0x3010,0xc436f916,0x5b161504,"sceRegMgrGetKeys"});
        std::memcpy(next.ptr(0x1100,10,true),"/CONFIG/X",10);
        std::memcpy(next.ptr(0x1120,10,true),"generated",10);
        std::memcpy(next.ptr(0x1140,9,true),"neighbor",9);
        auto cached_batch=[&](unsigned length){
            for(unsigned i=0;i<2;i++){
                const auto p=0x1200+16*i;next.write(p,16,4);next.write(p+4,i?0x1140:0x1120,4);
                next.write(p+8,i+1,2);next.write(p+10,i?length:19,2);next.write(p+12,i?0x2000:0x1800,4);
            }
            call.r[15]=0x3010;call.r[0]=0x1100;call.r[1]=0x1200;call.r[2]=2;next.service(call);return call.r[0];};
        check(cached_batch(4)==0&&next.read(0x1811,2)==0x2211&&next.read(0x2000,4)==0x2211,
              "string and binary entries use the same firmware-ordered RAM cache as named reads");
        check(cached_batch(0x800-19)==0,"the shared batch pool accepts exactly 0x800 bytes");
        next.write(0x1204,0x1140,4);next.write(0x1208,2,2);next.write(0x120a,0x800,2);next.write(0x120c,0x2000,4);
        call.r[15]=0x3010;call.r[0]=0x1100;call.r[1]=0x1200;call.r[2]=1;
        blocked=false;try{next.service(call);}catch(const Fault& e){blocked=std::string(e.what()).find("crosses the cache pool")!=std::string::npos;}
        check(blocked,"a valid batch size cannot authorize reading outside the cache");
        // 0x8100475c/0x81004a32: a cached string is compared with its RAM slot, then written through to it.
        next.imports.emplace(0x3014,Import{0x3014,0xc436f916,0x41d320c5,"sceRegMgrSetKeyStr"});
        auto set_name=[&](const char* text,uint32_t size){
            std::memset(next.ptr(0x1300,17,true),0x5a,17);std::memcpy(next.ptr(0x1300,17,true),text,std::strlen(text)+1);
            call.r[15]=0x3014;call.r[0]=0x1100;call.r[1]=0x1120;call.r[2]=0x1300;call.r[3]=size;next.service(call);return call.r[0];};
        const auto& cache=next.kernel_objects->registry_cache;
        check(set_name("abc",4)==0&&!std::memcmp(cache.data(),"abc",4)&&cache[4]==uint8_t(name[4])&&cache[17]==0x11&&
              next.kernel_objects->registry_strings.at("/CONFIG/X/generated")==std::string("abc",4)&&
              readback().find("str /CONFIG/X/generated 61626300\n")!=std::string::npos,"a cached string write reaches the store and its RAM slot only");
        const auto written=readback();std::filesystem::remove(file);
        check(set_name("abc",4)==0&&!std::filesystem::exists(file),"bytes equal to the RAM slot are not written again");
        save(file,written);
        std::remove(file.c_str());std::remove(attrs.c_str());
    }
    {
        // D38 RegMgr 3.74 string keys: sceRegMgrGetKeyStr 0x8100c908, sceRegMgrSetKeyStr 0x8100c80c and string entries of
        // GetKeys/SetKeys, over the one typed console store.
        const std::string file="registry-strings-test.txt",attribute_file="registry-strings-attributes-test.txt";
        const std::string dns="str /CONFIG/NET/primary_dns_for_3g "+std::string(32,'0')+"\n";
        const std::string text=header+"int /CONFIG/NET/flag 5\n"+dns+"str /CONFIG/NP/country 757300\nstr /CONFIG/NP/env 6e7000\nstr /CONFIG/NET/short 414200\nstr /CONFIG/NET/hidden 00\n";
        const std::string attribute_text="psvn-registry-attributes 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n/CONFIG/NET/flag 0 4 32 0 0\n"
            "/CONFIG/NET/primary_dns_for_3g 1 16 32 0 0\n/CONFIG/NP/country 1 3 16 0 1\n/CONFIG/NP/env 1 3 32 0 0\n/CONFIG/NET/short 1 16 32 0 0\n/CONFIG/NET/hidden 1 1 0 0 0\n";
        auto write_file=[](const std::string& name,const std::string& data){std::ofstream(name,std::ios::binary|std::ios::trunc)<<data;};
        auto read_file=[](const std::string& name){std::ifstream input(name,std::ios::binary);return std::string((std::istreambuf_iterator<char>(input)),std::istreambuf_iterator<char>());};
        for(auto [store_bad,attributes_bad]:std::array<std::pair<std::string,std::string>,4>{{
            {text,"psvn-registry-attributes 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n/CONFIG/NET/flag 1 4 32 0 0\n"},
            {header+dns,"psvn-registry-attributes 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n/CONFIG/NET/primary_dns_for_3g 0 4 32 0 0\n"},
            {header+dns,"psvn-registry-attributes 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n/CONFIG/NET/primary_dns_for_3g 1 15 32 0 0\n"},
            {header+dns,"psvn-registry-attributes 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n/CONFIG/NET/primary_dns_for_3g 1 1985 32 0 0\n"}}}){
            write_file(file,store_bad);write_file(attribute_file,attributes_bad);Machine invalid;blocked=false;
            try{load_registry_store(invalid,file,attribute_file);}catch(const Fault&){blocked=true;}
            check(blocked,"string attributes must name a string record whose stored bytes fit the key size");
        }
        write_file(file,text);write_file(attribute_file,attribute_text);
        Machine strings;Cpu call;strings.map(0x1000,0x4000,6);
        initialize_process_auth(strings,0x2800000000008005ull);std::array<uint8_t,32> string_capability{};initialize_process_capability(strings,string_capability);
        strings.kernel_objects->processes.at(1).capability->at(0)=0x40;
        load_registry_store(strings,file,attribute_file);
        strings.imports.emplace(0x3000,Import{0x3000,0xc436f916,0xe188382f,"sceRegMgrGetKeyStr"});
        strings.imports.emplace(0x3004,Import{0x3004,0xc436f916,0x41d320c5,"sceRegMgrSetKeyStr"});
        strings.imports.emplace(0x3008,Import{0x3008,0xc436f916,0x16ddf3dc,"sceRegMgrGetKeyInt"});
        strings.imports.emplace(0x300c,Import{0x300c,0xc436f916,0x5b161504,"sceRegMgrGetKeys"});
        strings.imports.emplace(0x3010,Import{0x3010,0xc436f916,0x34e550da,"sceRegMgrSetKeys"});
        strings.imports.emplace(0x3018,Import{0x3018,1,0x1fe8949e,"sceRegMgrUtilityGetStr"});
        strings.imports.emplace(0x301c,Import{0x301c,0x0b351269,0x877adb3f,"sceRegMgrSystemParamGetStr"});
        initialize_registry_parameter(strings,21,"/CONFIG/NET/short");
        initialize_registry_parameter(strings,22,"/CONFIG/NET/flag");
        initialize_registry_parameter(strings,23,"/CONFIG/NET/hidden");
        initialize_registry_parameter(strings,24,"/CONFIG/NET/unresolved");
        initialize_registry_parameter(strings,25,"/CONFIG/NET/primary_dns_for_3g");
        {
            // RegMgr 3.74 0x8100d524: the region number follows the store's product code (tbb 0x81005288); args are ignored.
            strings.imports.emplace(0x3014,Import{0x3014,0x23a10d9b,0xbec3f77a,"sceRegMgrSrvGetRegion"});
            Cpu region;region.r[15]=0x3014;region.r[0]=0x77;strings.service(region);
            check(region.r[0]==2,"a 0x104 console reports region 2 (UC2)");
            strings.imports.emplace(0x3fe0,Import{0x3fe0,0x23a10d9b,0xbc3fe639,"sceRegMgrSrvGetRegionStr"});
            strings.map(0x7000,16,6);
            auto region_name=[&](uint32_t to,uint32_t size){region.r[15]=0x3fe0;region.r[0]=to;region.r[1]=size;strings.service(region);return region.r[0];};
            check(region_name(0x7000,4)==2&&strings.read(0x7000,4)==0x00324355u,"the region name and number are returned");
            strings.write(0x7000,0x11111111,4);
            check(region_name(0x7000,3)==0x800d0004u&&region_name(0,4)==0x800d0004u&&strings.read(0x7000,4)==0x11111111u,"a short or null region buffer is refused unchanged");
            auto saved_capability=*strings.kernel_objects->processes.at(1).capability;
            strings.kernel_objects->processes.at(1).capability->at(0)=0;region.r[15]=0x3014;strings.service(region);
            check(region.r[0]==0x80010058u,"only system programs read the region");
            *strings.kernel_objects->processes.at(1).capability=saved_capability;
            Machine storeless;storeless.imports.emplace(0x3014,Import{0x3014,0x23a10d9b,0xbec3f77a,"sceRegMgrSrvGetRegion"});
            initialize_process_auth(storeless,0x2800000000008005ull);std::array<uint8_t,32> storeless_capability{};storeless_capability[0]=0x40;
            initialize_process_capability(storeless,storeless_capability);
            Cpu none;none.r[15]=0x3014;blocked=false;try{storeless.service(none);}catch(const Fault&){blocked=true;}
            check(blocked,"a console without a D10 store has no region to report");
        }
        auto call4=[&](uint32_t pc,uint32_t a,uint32_t b,uint32_t d,uint32_t e){call.r[15]=pc;call.r[0]=a;call.r[1]=b;call.r[2]=d;call.r[3]=e;strings.service(call);return call.r[0];};
        auto put=[&](uint32_t at,const std::string& value){std::memcpy(strings.ptr(at,uint32_t(value.size()),true),value.data(),value.size());};
        auto bytes=[&](uint32_t at,uint32_t size){return std::string(reinterpret_cast<const char*>(strings.ptr(at,size)),size);};
        put(0x1000,std::string("/CONFIG/NET\0",12));put(0x1020,std::string("primary_dns_for_3g\0",19));put(0x1040,std::string("flag\0",5));
        put(0x1060,std::string("/CONFIG/NP\0",11));put(0x1080,std::string("country\0",8));put(0x10a0,std::string("env\0",4));
        put(0x10c0,std::string("short\0",6));put(0x10e0,std::string("hidden\0",7));put(0x1100,std::string(26,'n'));
        const auto fill=[&]{put(0x2000,std::string(0x900,'x'));};
        fill();
        check(call4(0x3000,0x1000,0x1020,0,16)==0x800d0004u&&call4(0x3000,0x1000,0,0x2000,16)==0x800d0004u&&call4(0x3000,0,0x1020,0x2000,16)==0x800d0004u,"GetKeyStr rejects null buffer, name and category");
        check(call4(0x3000,0x1000,0x1100,0x2000,16)==0x800d0014u,"GetKeyStr keeps the 26-byte name limit");
        check(call4(0x3000,0x1000,0x1020,0x2000,15)==0x800d000cu&&bytes(0x2000,16)==std::string(16,'x'),"a buffer smaller than the key size fails without truncating or writing");
        check(call4(0x3000,0x1000,0x1020,0x2000,16)==0&&bytes(0x2000,17)==std::string(16,'\0')+"x","a key-size buffer receives the stored bytes, the zero-filled default included");
        fill();
        check(call4(0x3000,0x1000,0x1040,0x2000,16)==0x800d000bu&&bytes(0x2000,4)=="xxxx","the string API on an integer key is a type mismatch");
        strings.write(0x2000,0xaaaaaaaau,4);
        check(call4(0x3008,0x1000,0x1020,0x2000,0)==0x800d000bu&&strings.read(0x2000,4)==0xaaaaaaaau,"the integer API on a string key is a type mismatch");
        check(call4(0x3000,0x1000,0x10e0,0x2000,16)==0x800d0015u,"access class 0 string keys are not readable by name");
        fill();
        // Pool 0x8102c9b0: a refused SetKeyStr still copied its bytes in, and GetKeyStr returns `size` bytes of the pool.
        put(0x2a00,"abcdefghijklmnop");
        check(call4(0x3004,0x1000,0x1020,0x2a00,16)==0x800d001du&&strings.kernel_objects->registry_pool[15]=='p',"SetKeyStr copies its bytes into the RegMgr pool before the core checks");
        check(call4(0x3000,0x1000,0x10c0,0x2000,16)==0&&bytes(0x2000,17)==std::string("AB\0",3)+"defghijklmnop"+"x","bytes past a shorter stored value are the pool's earlier contents");
        check(call4(0x3000,0x1000,0x1020,0x2000,0x900)==0&&bytes(0x2000,17)==std::string(17,'\0')&&bytes(0x2000+0x7ff,2)==std::string("\0x",2),
              "a size of 0x800 or more is clamped and copies the whole pool");
        fill();
        blocked=false;try{call4(0x3000,0x1060,0x1080,0x2000,3);}catch(const Fault&){blocked=true;}
        check(blocked&&bytes(0x2000,16)==std::string(16,'x'),"a RAM-cached string key stops");
        check(call4(0x301c,21,0,16,0)==0x800d0004u&&call4(0x301c,21,0x2000,15,0)==0x800d000cu&&
              call4(0x301c,22,0x2000,16,0)==0x800d000bu&&call4(0x301c,23,0x2000,16,0)==0x800d0015u&&
              bytes(0x2000,16)==std::string(16,'x'),"system parameter string checks buffer, type and access before copying");
        check(!call4(0x301c,21,0x2000,16,0xffffffffu)&&bytes(0x2000,3)==std::string("AB\0",3)&&bytes(0x2010,1)=="x",
              "system parameter lookup copies from the current store using the user ABI");
        fill();
        check(call4(0x3018,21,0,16,0)==0x800d0004u&&call4(0x3018,21,0x2000,15,0)==0x800d000cu&&
              call4(0x3018,22,0x2000,16,0)==0x800d000bu&&call4(0x3018,23,0x2000,16,0)==0x800d0015u&&
              bytes(0x2000,16)==std::string(16,'x'),"string utility NULL, size, type and access errors leave output alone");
        for(const auto& [id,reason]:{std::pair{24u,"its default is not resolved"},std::pair{26u,"no verified firmware binding"}}){
            blocked=false;try{call4(0x3018,id,0x2000,16,0);}catch(const Fault& e){blocked=std::string(e.what()).find(reason)!=std::string::npos;}
            check(blocked&&bytes(0x2000,16)==std::string(16,'x'),"utility lookup distinguishes unresolved values from missing IDs");
        }
        strings.kernel_objects->processes.at(1).capability->at(0)=0;
        check(!call4(0x3018,21,0x2000,16,0)&&bytes(0x2000,3)==std::string("AB\0",3),"a game reads string settings by ID, which has no caller check");
        fill();
        strings.kernel_objects->processes.at(1).capability->at(0)=0x40;
        check(call4(0x3018,21,0x2000,0xffffffffu,0)==0&&bytes(0x2000,3)==std::string("AB\0",3)&&
              bytes(0x27ff,2)==std::string("\0x",2),"string utility clamps the copy to the RegMgr pool");

        strings.kernel_objects->callbacks.emplace(200,KernelObjects::Callback{"cb",0x8001,0,1});
        strings.kernel_objects->registry_callbacks[0]=KernelObjects::RegistryCallback{200,{""},true};
        auto& notified=strings.kernel_objects->callbacks.at(200).notify_count;
        put(0x2000,std::string("10.0.0.1\0zzzzzzzzzzzzzzz",24));
        check(call4(0x3004,0x1000,0x1020,0,9)==0x800d0004u&&call4(0x3004,0x1000,0x1020,0x2000,0x7c1)==0x800d0004u,"SetKeyStr rejects a null buffer and sizes over 0x7c0");
        check(call4(0x3004,0x1000,0x1020,0x2000,0)==0x800d000cu&&call4(0x3004,0x1000,0x1020,0x2000,17)==0x800d000cu,"SetKeyStr rejects size 0 and sizes over the key size");
        check(call4(0x3004,0x1000,0x1020,0x2009,8)==0x800d001du,"SetKeyStr rejects a value without a NUL within its size");
        check(call4(0x3004,0x1000,0x1040,0x2000,4)==0x800d000bu&&call4(0x3004,0x1000,0x10e0,0x2000,1)==0x800d0015u,"SetKeyStr checks access class and type");
        check(read_file(file)==text&&!notified,"rejected string writes change neither the store nor callbacks");
        write_file(file+".tmp","partial");
        check(call4(0x3004,0x1000,0x1020,0x2000,9)==0&&strings.kernel_objects->registry_strings.at("/CONFIG/NET/primary_dns_for_3g")==std::string("10.0.0.1\0",9)&&notified==1,
              "SetKeyStr stores exactly `size` bytes and notifies once");
        check(call4(0x3018,25,0x2400,16,0)==0&&bytes(0x2400,9)==bytes(0x2000,9)&&notified==1,
              "utility string lookup observes named writes without a second notification");
        check(read_file(file).find("str /CONFIG/NET/primary_dns_for_3g 31302e302e302e3100\nstr /CONFIG/NP/country")!=std::string::npos&&!std::filesystem::exists(file+".tmp"),
              "the store record holds the exact bytes and replaces a leftover interrupted write");
        const auto written=read_file(file);
        check(call4(0x3004,0x1000,0x1020,0x2000,9)==0&&read_file(file)==written&&notified==1,"an equal value is neither written nor notified");
        blocked=false;try{call4(0x3004,0x1000,0x1020,0x2000,11);}catch(const Fault&){blocked=true;}
        check(blocked&&read_file(file)==written&&notified==1,"equality that depends on boot text in RegMgr's scratch stops");
        put(0x2000,std::string("1\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0",16));
        check(call4(0x3004,0x1000,0x1020,0x2000,16)==0&&strings.kernel_objects->registry_strings.at("/CONFIG/NET/primary_dns_for_3g").size()==16&&notified==2,
              "a longer value replaces a shorter one, bytes after the NUL included");
        {
            Machine next;load_registry_store(next,file,attribute_file);
            check(next.kernel_objects->registry_strings.at("/CONFIG/NET/primary_dns_for_3g")==std::string("1",1)+std::string(15,'\0')&&next.kernel_objects->registry.at("/CONFIG/NET/flag")==5,
                  "string values persist across sessions beside integer values");
        }
        // GetKeys/SetKeys string entries: {0x10, name, type 1, size, buffer}.
        auto entry=[&](unsigned i,uint32_t name,uint16_t type,uint16_t size,uint32_t buffer){
            strings.write(0x3100+16*i,0x10,4);strings.write(0x3104+16*i,name,4);strings.write(0x3108+16*i,type,2);strings.write(0x310a+16*i,size,2);strings.write(0x310c+16*i,buffer,4);};
        strings.imports.emplace(0x3020,Import{0x3020,0xc436f916,0x58421dd1,"sceRegMgrGetKeysInfo"});
        auto info=[&](uint32_t count){return call4(0x3020,0x1000,0x3100,count,0);};
        entry(0,0x10c0,0xffff,0xffff,0xdeadbeef);entry(1,0x10e0,0,0,0);
        check(info(0)==0x800d0004u&&info(33)==0x800d0004u&&info(2)==0x800d0015u&&strings.read(0x3108,4)==0xffffffff,
              "GetKeysInfo validates count and permissions before publishing metadata");
        entry(1,0x1040,1,0,0);strings.write(0x3110,15,4);
        check(info(2)==0x800d001cu&&strings.read(0x3108,4)==0xffffffff,"a malformed later entry prevents any copy-out");
        strings.write(0x3110,16,4);
        check(!info(2)&&strings.read(0x3108,4)==0x100001&&strings.read(0x3118,4)==0x40000&&
              strings.read(0x3104,4)==0x10c0&&strings.read(0x310c,4)==0xdeadbeef,"GetKeysInfo reports type and size without touching data buffers");
        put(0x2000,std::string(0x40,'y'));
        entry(0,0x10a0,1,8,0x2000);
        check(call4(0x300c,0x1060,0x3100,1,0)==0&&bytes(0x2000,9)==std::string("np\0yyyyyy",9),"GetKeys returns the stored length over the caller's own bytes");
        entry(0,0x10a0,1,2,0x2000);check(call4(0x300c,0x1060,0x3100,1,0)==0x800d000cu,"GetKeys rejects an entry smaller than the key size");
        entry(0,0x10a0,0,4,0x2000);check(call4(0x300c,0x1060,0x3100,1,0)==0x800d000bu,"an integer entry for a string key is a type mismatch");
        entry(0,0x1040,1,4,0x2000);check(call4(0x300c,0x1000,0x3100,1,0)==0x800d000bu,"a string entry for an integer key is a type mismatch");
        entry(0,0x10a0,1,0x401,0x2000);entry(1,0x10a0,1,0x400,0x2000);check(call4(0x300c,0x1060,0x3100,2,0)==0x800d000cu,"string entries share one 0x800-byte pool");
        check(strings.kernel_objects->registry_pool[0x3f]=='y'&&strings.kernel_objects->registry_pool[0x400]==strings.read(0x2400,1),"an entry copied in before a later failure stays in the pool");
        entry(0,0x10a0,1,3,0);check(call4(0x300c,0x1060,0x3100,1,0)==0x800d0004u,"a string entry needs a buffer");
        put(0x2000,std::string("sp\0",3));entry(0,0x10a0,1,3,0x2000);
        check(call4(0x3010,0x1060,0x3100,1,0)==0&&read_file(file).find("str /CONFIG/NP/env 737000\n")!=std::string::npos&&notified==3,"SetKeys writes a string entry to the store");
        entry(0,0x10a0,1,0,0x2000);check(call4(0x3010,0x1060,0x3100,1,0)==0x800d000cu,"SetKeys rejects a zero-size string entry");
        put(0x2000,"spx");entry(0,0x10a0,1,3,0x2000);check(call4(0x3010,0x1060,0x3100,1,0)==0x800d001du&&notified==3,"SetKeys rejects a string entry without a NUL");
        // 0x8100038a compares past a shorter stored value with what earlier reads left: here "10.0.0.1".
        put(0x2000,std::string("AB\0" "0.0.1\0",9));const auto before=read_file(file);
        check(call4(0x3004,0x1000,0x10c0,0x2000,9)==0&&read_file(file)==before&&notified==3,"a value equal to the stale scratch is taken as unchanged");
        put(0x2000,std::string("AB\0\0",4));
        check(call4(0x3004,0x1000,0x10c0,0x2000,4)==0&&strings.kernel_objects->registry_strings.at("/CONFIG/NET/short")==std::string("AB\0\0",4)&&notified==4,
              "a longer value that differs from the stale scratch is written");
        put(0x2000,std::string(16,'\0'));put(0x2000,std::string("AB",2));
        check(call4(0x3004,0x1000,0x10c0,0x2000,16)==0&&strings.kernel_objects->registry_strings.at("/CONFIG/NET/short").size()==16&&notified==5,
              "NUL bytes never equal the REG-BAS text left at boot");
        {
            // Binary entries share the pool, size and equality rules, without the NUL check (0x81004708).
            const std::string digest(64,'0');
            write_file(file,"psvn-registry 4 "+digest+" 0x104\nbin /CONFIG/NP/blob 01020304\n");
            write_file(attribute_file,"psvn-registry-attributes 2 "+digest+"\n/CONFIG/NP/blob 2 4 32 0 0\n");
            Machine binary;Cpu cpu;binary.map(0x1000,0x1000,6);
            initialize_process_auth(binary,0x2800000000008005ull);std::array<uint8_t,32> capability{};initialize_process_capability(binary,capability);
            binary.kernel_objects->processes.at(1).capability->at(0)=0x40;load_registry_store(binary,file,attribute_file);
            binary.imports.emplace(0x3010,Import{0x3010,0xc436f916,0x34e550da,"sceRegMgrSetKeys"});
            std::memcpy(binary.ptr(0x1000,15,true),"/CONFIG/NP\0blob",15);binary.write(0x1100,0x10,4);binary.write(0x1104,0x100b,4);binary.write(0x110c,0x1200,4);binary.write(0x1200,0x04030209,4);
            auto set=[&](unsigned type,unsigned size){binary.write(0x1108,type|size<<16,4);cpu.r[15]=0x3010;cpu.r[0]=0x1000;cpu.r[1]=0x1100;cpu.r[2]=1;binary.service(cpu);return cpu.r[0];};
            check(set(1,4)==0x800d000bu&&set(3,4)==0x800d0004u&&set(2,5)==0x800d000cu&&set(2,0)==0x800d000cu,"SetKeys checks the type and size of a binary entry");
            check(!set(2,4)&&binary.kernel_objects->registry_strings.at("/CONFIG/NP/blob")=="\x09\x02\x03\x04"&&
                  read_file(file).find("bin /CONFIG/NP/blob 09020304\n")!=std::string::npos,"SetKeys writes a binary entry to the store");
        }
        strings.kernel_objects->processes.at(1).capability->at(0)=0;
        check(call4(0x3000,0x1000,0x1020,0x2000,16)==0x80010058u&&call4(0x3004,0x1000,0x1020,0x2000,16)==0x80010058u,"only system programs may use the string syscalls");
    }
    for(auto [index,expected]:std::array<std::pair<uint32_t,uint32_t>,9>{{{1,0},{2,1},{5,0},{6,0},{9,1},{10,1},{31,0},{32,0},{258,1}}}){
        model_cpu.r[15]=0x3000;model_cpu.r[0]=index;model_query.service(model_cpu);check(model_cpu.r[0]==expected,"model capability uses original low-byte ARM shift and established PCH-1000 bits");
        select_console_model(*model_query.kernel_objects,"pch-2000");
        model_cpu.r[15]=0x3000;model_cpu.r[0]=index;model_query.service(model_cpu);check(model_cpu.r[0]==expected,"the PCH-2000 has the same base capabilities");
        for(unsigned panel:{7u,8u}){model_cpu.r[15]=0x3000;model_cpu.r[0]=panel;model_query.service(model_cpu);check(model_cpu.r[0]==uint32_t(panel==8),"the PCH-2000 has an LCD panel");}
        select_console_model(*model_query.kernel_objects,"vte-1000");
        model_cpu.r[15]=0x3000;model_cpu.r[0]=index;model_query.service(model_cpu);check(model_cpu.r[0]==((index&255u)<32?0x1232u>>(index&255u)&1u:0u),"PS TV capabilities");
        select_console_model(*model_query.kernel_objects,"pch-1000");
    }
    for(unsigned panel_flags:{0u,1u,8u}){
        model_query.kernel_objects->panel_hardware_flags=uint8_t(panel_flags);
        for(unsigned index:{7u,8u}){model_cpu.r[15]=0x3000;model_cpu.r[0]=index;model_query.service(model_cpu);check(model_cpu.r[0]==uint32_t(index==((panel_flags&9)?8u:7u)),"model panel capability follows actual shared boot flag state");}
    }
    model_cpu.r[15]=0x3000;model_cpu.r[0]=13;blocked=false;try{model_query.service(model_cpu);}catch(const Fault&){blocked=true;}check(blocked,"unknown boot hardware capability remains explicit");
    model_query.imports.emplace(0x3028,Import{0x3028,0x756b7e89,0xf45aa706,"sceSblQafMgrIsAllowRemoteSysmoduleLoad"});
    for(uint8_t flags:{uint8_t(0),uint8_t(2),uint8_t(0xfd)}){
        model_query.kernel_objects->qa_flags[13]=flags;model_cpu.r[15]=0x3028;model_query.service(model_cpu);
        check(model_cpu.r[0]==uint32_t((flags>>1)&1),"remote sysmodule loading follows QA flag byte 13 bit 1");
    }
    model_query.kernel_objects->qa_flags[13]=0;
    {
        // D40: SblSsMgr 3.74 IsAllowNpTest = QA byte 15 bit 0, else SblPostSsMgr's NP-test UT flag from tm0:utoken/utoken.dat.
        auto& kq=*model_query.kernel_objects;
        model_query.imports.emplace(0x302c,Import{0x302c,0x756b7e89,0xa9ebcbac,"sceSblQafMgrIsAllowNpTest"});
        auto np_test=[&]{model_cpu.r[15]=0x302c;model_query.service(model_cpu);return model_cpu.r[0];};
        kq.tm0_absent.reset();kq.emmc_absent.reset();blocked=false;try{np_test();}catch(const Fault&){blocked=true;}
        check(blocked,"an undeclared tm0 update token stops");
        kq.tm0_absent.emplace(std::set<std::string>{"other/file"});blocked=false;try{np_test();}catch(const Fault&){blocked=true;}
        check(blocked,"declaring another tm0 path says nothing about the token");
        kq.tm0_absent.emplace(std::set<std::string>{"utoken/utoken.dat"});
        check(np_test()==0,"an absent token leaves the NP-test UT flag clear");
        kq.tm0_absent.emplace(std::set<std::string>{"utoken"});
        check(np_test()==0,"an absent utoken directory has no token either");
        kq.qa_flags[15]=1;check(np_test()==1,"QA byte 15 bit 0 allows NP test without the token");
        kq.qa_flags[15]=0xfe;check(np_test()==0,"only bit 0 of QA byte 15 counts");
        kq.qa_flags[15]=0;kq.tm0_absent.reset();kq.emmc_absent.emplace(std::set<std::string>{"vtrm"});
        check(np_test()==0,"an unmounted tm0 (vtrm absent) fails the open as well and leaves the flag clear");
        kq.emmc_absent.reset();
    }
    model_query.imports.emplace(0x3020,Import{0x3020,1,3,"vshSblAimgrIsDolce"});
    for(uint32_t flags:{0u,1u,0x1000000u,0x1000001u}){
        model_query.kernel_objects->dip_switches[4]=flags;model_cpu.r[15]=0x3020;model_cpu.r[1]=0xdeadbeef;model_query.service(model_cpu);
        check(model_cpu.r[0]==((flags>>24)&1u)&&model_cpu.r[1]==0xdeadbeef,"retail PCH-1000 Dolce query honors shared SDK DIP 152 and preserves unrelated arguments");
    }
    model_query.kernel_objects->processes.at(1).capability->at(0)=0;model_cpu.r[15]=0x3020;model_query.service(model_cpu);
    check(model_cpu.r[0]==0x80010058u,"Dolce query retains original VSH system-program permission check");
    model_query.kernel_objects->processes.at(1).capability->at(0)=0x40;
    blocked=false;try{initialize_process_capability(model_query,capability);}catch(const Fault&){blocked=true;}check(blocked,"capability bootstrap cannot overwrite process permissions");
    for(auto name:{"sceKernelGetModelForCDialog","sceKernelGetModel"}){
        model_query.imports[0x3010]=Import{0x3010,1,2,name};
        for(uint32_t info:{0x10100u,0x20110u,0x12345678u}){model_query.kernel_objects->model_info=info;model_cpu.r[15]=0x3010;model_cpu.r[1]=0xdeadbeef;model_query.service(model_cpu);check(model_cpu.r[0]==(info&0xffff0000u)&&model_cpu.r[1]==0xdeadbeef,"model getter preserves shared high-half state without touching an unrelated pointer");}
    }
    model_cpu.r[15]=0x3000;model_cpu.r[0]=2;blocked=false;try{model_query.service(model_cpu);}catch(const Fault&){blocked=true;}check(blocked,"another model cannot inherit PCH-1000 capabilities");
    model_cpu.r[15]=0x3020;blocked=false;try{model_query.service(model_cpu);}catch(const Fault&){blocked=true;}check(blocked,"unknown product profiles cannot inherit a retail Dolce result");
    Machine power;power.threads.emplace(1,Thread{});power.threads.emplace(2,Thread{});power.kernel_objects->thread_process.emplace(2,1);
    power.imports.emplace(0x3000,Import{0x3000,1,1,"sceKernelPowerLock"});power.imports.emplace(0x3010,Import{0x3010,1,2,"sceKernelPowerUnlock"});
    auto power_call=[&](int thread,bool lock,uint32_t type=0){power.current=thread;auto& cpu=power.threads.at(thread).cpu;cpu.r[15]=lock?0x3000:0x3010;cpu.r[0]=type;cpu.r[1]=0xdeadbeef;power.service(cpu);check(!cpu.r[0]&&cpu.r[1]==0xdeadbeef,"power operation retains its return and unrelated argument contract");};
    power_call(1,false);check(!power.kernel_objects->power_locks&&!power.kernel_objects->processes.at(1).power_suspend_locks,"unmatched process power unlock does not create or underflow a lock");
    power_call(1,true);power_call(1,true);power_call(2,true);
    check(power.kernel_objects->processes.at(1).power_locks==3&&power.kernel_objects->power_locks==3&&power.kernel_objects->processes.at(1).power_suspend_locks==3,"nested locks retain both original process-local counts and the shared console count");
    power_call(1,false);power_call(2,false);power_call(1,false);
    check(!power.kernel_objects->processes.at(1).power_locks&&!power.kernel_objects->power_locks&&!power.kernel_objects->processes.at(1).power_suspend_locks,"last matching power unlock releases the console's suspend barrier");
    blocked=false;try{power_call(1,true,1);}catch(const Fault&){blocked=true;}check(blocked&&!power.kernel_objects->power_locks,"unsupported power lock types stop without fabricated state");
    power_call(1,true);power_call(2,false);
    check(!power.kernel_objects->processes.at(1).power_locks&&!power.kernel_objects->power_locks,"another thread in the same process can release its process-local power lock");
    power.kernel_objects->processes.emplace(2,KernelObjects::Process{});power.threads.emplace(3,Thread{});power.kernel_objects->thread_process.emplace(3,2);
    power_call(1,true);power_call(3,false);check(power.kernel_objects->power_locks==1&&!power.kernel_objects->processes.at(2).power_locks,"another process cannot release the owner's suspend barrier");
    power.imports.emplace(0x3020,Import{0x3020,1,3,"sceKernelExitThread"});power.current=1;auto& power_cpu=power.threads.at(1).cpu;power_cpu.r[15]=0x3020;
    power.service(power_cpu);check(power.threads.at(1).state==Thread::exited&&power.kernel_objects->power_locks==1,"thread exit preserves its process's power locks");
    power.current=2;auto& returning=power.threads.at(2).cpu;returning.r[15]=0xfffffffdu;power.dispatch(returning,1);check(power.threads.at(2).state==Thread::exited&&power.kernel_objects->power_locks==1,"implicit thread return also preserves process-local power ownership");
    power.current=1;
    power.imports.emplace(0x3030,Import{0x3030,1,4,"sceKernelExitProcess"});power_cpu.r[15]=0x3030;blocked=false;try{power.service(power_cpu);}catch(const Fault&){blocked=true;}check(blocked&&!power.process_exited&&power.running,"process exit cannot discard a live console power lock");
    Machine activity;activity.threads.emplace(1,Thread{});activity.imports.emplace(0x3000,Import{0x3000,1,1,"sceKernelPowerTick"});auto& ticking=activity.threads.at(1).cpu;
    ticking.r[15]=0x3000;ticking.r[0]=0;ticking.r[1]=0xdeadbeef;activity.service(ticking);
    auto pending=activity.kernel_objects->pending_idle_activity;
    check(!ticking.r[0]&&ticking.r[1]==0xdeadbeef&&std::all_of(pending.begin(),pending.end(),[&](const auto& stamp){return stamp&&*stamp==activity.microseconds;})&&activity.kernel_objects->processes.at(1).pending_power_activity==pending[0],"default power tick records actual shared-clock activity for every empty slot and its calling process");
    std::this_thread::sleep_for(std::chrono::milliseconds(1));ticking.r[15]=0x3000;activity.service(ticking);
    check(activity.kernel_objects->power_ticks==2&&activity.microseconds>*pending[0]&&activity.kernel_objects->pending_idle_activity==pending&&activity.kernel_objects->processes.at(1).pending_power_activity==pending[0],"repeated ticks preserve the first pending epoch until the power worker handles it");
    auto& idle_slots=activity.kernel_objects->pending_idle_activity;
    auto& process_stamp=activity.kernel_objects->processes.at(1).pending_power_activity;
    idle_slots={};process_stamp.reset();
    auto tick=[&](uint32_t mask){ticking.r[15]=0x3000;ticking.r[0]=mask;activity.service(ticking);check(!ticking.r[0],"power tick returns zero");};
    tick(0x100);
    check(!process_stamp&&std::none_of(idle_slots.begin(),idle_slots.end(),[](auto& stamp){return stamp.has_value();}),
          "a nonzero mask with no matching slot does not become a default tick");
    tick(6);auto panel=idle_slots;
    check(!process_stamp&&panel[1]&&panel[1]==panel[2]&&std::count_if(panel.begin(),panel.end(),[](auto& stamp){return stamp.has_value();})==2,
          "dimming mask touches only its two display slots");
    tick(1);auto suspend=process_stamp;
    check(suspend&&idle_slots[0]==suspend&&idle_slots[1]==panel[1]&&idle_slots[2]==panel[2]&&!idle_slots[3]&&!idle_slots[7],
          "auto-suspend tick updates only slot zero and calling process");
    tick(0x85);
    check(process_stamp==suspend&&idle_slots[0]==suspend&&idle_slots[2]==panel[2]&&idle_slots[7]&&!idle_slots[6]&&activity.kernel_objects->power_ticks==6,
          "mixed masks leave existing epochs intact and include the eighth slot");
    activity.imports.emplace(0x3010,Import{0x3010,1,2,"vshPowerSetPowerSwMode"});ticking.r[15]=0x3010;ticking.r[0]=4;blocked=false;try{activity.service(ticking);}catch(const Fault&){blocked=true;}check(blocked&&!activity.kernel_objects->power_switch_mode,"switch policy cannot bypass absent process capabilities");
    model_query.imports.emplace(0x3030,Import{0x3030,1,4,"vshPowerSetPowerSwMode"});model_query.kernel_objects->processes.at(1).capability->at(0)=0;
    model_cpu.r[15]=0x3030;model_cpu.r[0]=4;model_query.service(model_cpu);check(model_cpu.r[0]==0x80010058u&&!model_query.kernel_objects->power_switch_mode,"switch policy retains the original system-program permission error");
    model_query.kernel_objects->processes.at(1).capability->at(0)=0x40;
    for(uint32_t mode:{4u,7u,0u}){model_cpu.r[15]=0x3030;model_cpu.r[0]=mode;model_cpu.r[1]=1000;model_query.service(model_cpu);check(!model_cpu.r[0]&&model_query.kernel_objects->power_switch_mode==mode&&model_cpu.r[1]==1000,"switch policy stores its sole mode argument in shared power state");}
    model_cpu.r[15]=0x3030;model_cpu.r[0]=8;model_query.service(model_cpu);check(model_cpu.r[0]==0x802b0000u&&!model_query.kernel_objects->power_switch_mode,"invalid power-switch policy preserves state and returns the original power error");
    Machine alarm;alarm.map(0x1000,32,6);alarm.imports.emplace(0x3000,Import{0x3000,1,1,"_vshRtcSetAlarmTick"});
    initialize_process_auth(alarm,0x2800000000008005ull);initialize_process_capability(alarm,{});Cpu alarm_cpu;
    auto cancel_alarm=[&](uint32_t address,uint32_t mode=1){alarm_cpu.r[15]=0x3000;alarm_cpu.r[0]=address;alarm_cpu.r[1]=mode;alarm_cpu.r[2]=0xdeadbeef;alarm.service(alarm_cpu);};
    cancel_alarm(0);check(alarm_cpu.r[0]==0x80010058u&&!alarm.kernel_objects->rtc_alarm,"alarm cancellation cannot bypass VSH permissions or fabricate initial RTC state");
    blocked=false;try{cancel_alarm(0xdead0000);}catch(const Fault&){blocked=true;}check(blocked&&!alarm.kernel_objects->rtc_alarm,"raw RTC wrapper validates its eight input bytes before permission denial");
    alarm.kernel_objects->processes.at(1).capability->at(0)=0x40;alarm.kernel_objects->rtc_alarm=KernelObjects::RtcAlarm{12345678,1,42};
    cancel_alarm(0);check(!alarm_cpu.r[0]&&alarm_cpu.r[2]==0xdeadbeef&&alarm.kernel_objects->rtc_alarm->tick==0&&alarm.kernel_objects->rtc_alarm->mode==1&&alarm.kernel_objects->rtc_alarm->syscon_counter==0xffffffffu,"null alarm request applies the original RTC/software and Syscon disarm state");
    cancel_alarm(0x1000);check(!alarm_cpu.r[0]&&!alarm.read(0x1000,4)&&!alarm.read(0x1004,4),"an explicit zero tick cancels without changing the input buffer");
    alarm.write(0x1000,1,4);blocked=false;try{cancel_alarm(0x1000);}catch(const Fault&){blocked=true;}check(blocked&&alarm.kernel_objects->rtc_alarm->tick==0,"arming without a clock/device contract cannot alter the disabled alarm");
    {
        auto& k=*alarm.kernel_objects;k.rtc_base_tick=100000000;k.rtc_counter=7000000;alarm.microseconds=1000000;
        auto arm=[&](uint32_t tick){alarm.write(0x1000,tick,4);alarm.write(0x1004,0,4);cancel_alarm(0x1000);return k.rtc_alarm->syscon_counter;};
        const auto thread=alarm.create_thread(0x1001,4096,100);
        k.callbacks.emplace(77,KernelObjects::Callback{"rtc",0x1001,0,thread});k.rtc_callback=77;auto& callback=k.callbacks.at(77);
        check(arm(100999999)==0xffffffffu&&!callback.notify_count,"an alarm tick in the past never fires");
        check(arm(103200000)==21&&k.rtc_alarm->tick==103200000&&!callback.notify_count,"an alarm waits for the half second after its tick");
        alarm.microseconds=3499999;expire_timers(alarm);check(!callback.notify_count,"no early RTC alarm");
        alarm.microseconds=3500000;expire_timers(alarm);expire_timers(alarm);
        check(callback.notify_count==1&&callback.notify_argument==1,"a reached alarm notifies the RTC callback once");
        cancel_alarm(0);check(callback.notify_count==2&&!callback.notify_argument,"disarming a raised alarm reports it down");
        k.rtc_callback.reset();
    }
    blocked=false;try{cancel_alarm(0,2);}catch(const Fault&){blocked=true;}check(blocked&&alarm.kernel_objects->rtc_alarm->mode==1,"unknown RTC alarm modes preserve shared state and stop");
    alarm.imports.emplace(0x3010,Import{0x3010,1,2,"vshPowerGetWakeupFactor"});alarm_cpu.r[15]=0x3010;blocked=false;try{alarm.service(alarm_cpu);}catch(const Fault&){blocked=true;}check(blocked&&!alarm.kernel_objects->wakeup_factor,"missing console startup state cannot fabricate a wakeup cause");
    alarm.kernel_objects->wakeup_factor=0x87654321u;alarm_cpu.r[15]=0x3010;alarm_cpu.r[1]=0xdeadbeef;alarm.service(alarm_cpu);check(alarm_cpu.r[0]==0x87654321u&&alarm_cpu.r[1]==0xdeadbeef,"wakeup getter preserves the whole shared raw value without interpreting its bits");
    alarm.kernel_objects->processes.at(1).capability->at(0)=0;alarm_cpu.r[15]=0x3010;alarm.service(alarm_cpu);check(alarm_cpu.r[0]==0x80010058u,"wakeup query retains original VSH permission denial");
    {
        // D40: VshBridge 3.74 HasStoreFlag = system-program check, then SblPostSsMgr's store UT flag from the token.
        auto& ka=*alarm.kernel_objects;alarm.imports.emplace(0x3014,Import{0x3014,0x35c5acd4,0x4a004b05,"vshSblUtMgrHasStoreFlag"});
        auto store=[&]{alarm_cpu.r[15]=0x3014;alarm.service(alarm_cpu);return alarm_cpu.r[0];};
        ka.tm0_absent.emplace(std::set<std::string>{"utoken/utoken.dat"});
        check(store()==0x80010058u,"the store flag query keeps the VSH system-program denial");
        ka.processes.at(1).capability->at(0)=0x40;ka.tm0_absent.reset();blocked=false;try{store();}catch(const Fault&){blocked=true;}
        check(blocked,"an undeclared update token leaves the store flag unknown");
        ka.tm0_absent.emplace(std::set<std::string>{"utoken/utoken.dat"});ka.qa_flags[15]=1;
        check(store()==0,"an absent token leaves the store flag clear, independent of QA flags");
        ka.qa_flags[15]=0;ka.tm0_absent.reset();ka.processes.at(1).capability->at(0)=0;
    }
    {
        // VshBridge 3.74 IsTest: system-program check, then Sysmem's product code == 0x100 from the D10 store header.
        auto& ka=*alarm.kernel_objects;alarm.imports.emplace(0x3018,Import{0x3018,0x35c5acd4,0xa357d6cc,"vshSblAimgrIsTest"});
        auto is_test=[&]{alarm_cpu.r[15]=0x3018;alarm.service(alarm_cpu);return alarm_cpu.r[0];};
        const auto saved_store=ka.registry_store;const auto saved_code=ka.registry_product_code;
        check(is_test()==0x80010058u,"IsTest keeps the VSH system-program denial");
        ka.processes.at(1).capability->at(0)=0x40;ka.registry_store.reset();blocked=false;try{is_test();}catch(const Fault&){blocked=true;}
        check(blocked,"IsTest without a console store stops");
        ka.registry_store="store";ka.registry_product_code=0x104;check(is_test()==0,"the UC2 retail product code is not TEST");
        ka.registry_product_code=0x100;check(is_test()==1,"product code 0x100 is TEST");
        ka.registry_product_code=0x101;check(is_test()==0,"TOOL is not TEST");
        auto query=[&](uint32_t at,uint32_t nid,const char* name){alarm.imports.emplace(at,Import{at,0x35c5acd4,nid,name});alarm_cpu.r[15]=at;alarm.service(alarm_cpu);return alarm_cpu.r[0];};
        check(query(0x301c,0x1,"vshSblAimgrIsTool")==1&&query(0x3020,0x2,"vshSblAimgrIsDEX")==0,"TOOL and DEX follow product codes 0x101 and 0x102");
        ka.registry_product_code=0x104;check(query(0x3024,0x3,"vshSblAimgrIsCEX")==1&&query(0x301c,0x1,"vshSblAimgrIsTool")==0,"UC2 0x104 is CEX, not TOOL");
        ka.registry_product_code=0x112;check(query(0x3024,0x3,"vshSblAimgrIsCEX")==0,"CEX ends at 0x111");
        ka.registry_product_code=0x103;blocked=false;try{query(0x3024,0x3,"vshSblAimgrIsCEX");}catch(const Fault&){blocked=true;}
        check(blocked,"J1 CEX depends on an unmodeled product sub-code and stops");
        ka.registry_product_code=0x104;
        check(query(0x3028,0x4,"vshSblQafMgrIsAllowKeepCoreFile")==0&&query(0x302c,0x5,"vshSblQafMgrIsAllowFakeACInstall")==0,"retail QA flags allow neither");
        check(query(0x3f5c,0x333875ab,"vshNpDrmIsLooseAccountBind")==0,"retail QA flags never bind accounts loosely");
        ka.qa_flags[15]=1;blocked=false;try{query(0x3f5c,0x333875ab,"vshNpDrmIsLooseAccountBind");}catch(const Fault&){blocked=true;}
        check(blocked,"NpDrm debug settings of a QA console stop");ka.qa_flags[15]=0;
        ka.qa_flags[15]=1;ka.qa_flags[6]=2;
        check(query(0x3028,0x4,"vshSblQafMgrIsAllowKeepCoreFile")==1&&query(0x302c,0x5,"vshSblQafMgrIsAllowFakeACInstall")==1&&
              query(0x3030,0x6,"vshSblQafMgrIsAllowShowTitleUpgradeInfo")==1&&query(0x3034,0x7,"vshSblQafMgrIsAllowLiblocationChangeModel")==1,
              "KeepCoreFile reads QA byte 15 bit 0; the other three QA byte 6 bit 1");
        check(query(0x3f38,0x72168c6e,"sceSblQafMgrIsAllowNpFullTest")==1,"NP full test reads QA byte 6 bit 1");
        ka.qa_flags[6]=1;check(query(0x302c,0x5,"vshSblQafMgrIsAllowFakeACInstall")==0,"only bit 1 of QA byte 6 counts");
        check(query(0x3f38,0x72168c6e,"sceSblQafMgrIsAllowNpFullTest")==0,"NP full test ignores QA byte 6 bit 0");
        {
            // SblSsMgr single-bit QA queries: each reads exactly its {byte, bit}.
            const std::vector<std::tuple<const char*,uint32_t,unsigned,unsigned>> bits{
                {"sceSblQafManagerIsAllowKernelDebugForUser",0x3f40,13,0},{"sceSblQafMgrIsAllowAllDebugMenuDisplay",0x3f44,12,1},
                {"sceSblQafMgrIsAllowLimitedDebugMenuDisplay",0x3f48,6,1},{"sceSblQafMgrIsAllowMinimumDebugMenuDisplay",0x3f4c,15,0},
                {"sceSblQafMgrIsAllowScreenShotAlways",0x3f50,6,1},{"sceSblQafMgrIsAllowNonQAPup",0x3f54,15,0},{"sceSblQafMgrIsAllowForceUpdate",0x3f58,15,1},
                {"vshSblQafMgrIsAllowLoadMagicGate",0x3f60,11,4},{"vshSblQafMgrIsAllowSystemAppDebug",0x3f64,13,1}};
            const auto saved=ka.qa_flags;
            for(auto [name,at,byte,bit]:bits){
                ka.qa_flags.fill(0xff);ka.qa_flags[byte]&=uint8_t(~(1u<<bit));const bool clear=query(at,at,name)==0;
                ka.qa_flags.fill(0);ka.qa_flags[byte]=uint8_t(1u<<bit);
                check(clear&&query(at,at,name)==1,(std::string(name)+" reads only its QA bit").c_str());
            }
            ka.qa_flags=saved;
        }
        ka.qa_flags[15]=0;ka.qa_flags[6]=0;
        ka.tm0_absent.emplace(std::set<std::string>{"utoken/utoken.dat"});
        check(query(0x3038,0x8,"vshSblUtMgrHasComTestFlag")==0,"an absent token leaves the COM test flag clear");ka.tm0_absent.reset();
        check(query(0x303c,0x9,"vshSblSsIsDevelopmentMode")==0,"retail DIP 159 clear: not development mode");
        ka.dip_switches[159/32]|=1u<<(159%32);check(query(0x303c,0x9,"vshSblSsIsDevelopmentMode")==1,"DIP 159 selects development mode");
        ka.processes.at(1).capability->at(0)=0;check(query(0x303c,0x9,"vshSblSsIsDevelopmentMode")==0,"non-system callers get 0, not a denial");
        check(query(0x3f3c,0x7d4f8f83,"sceAppMgrIsDevelopmentMode")==1,"AppMgr reads DIP 159 without a caller check");
        ka.dip_switches[159/32]&=~(1u<<(159%32));check(query(0x3f3c,0x7d4f8f83,"sceAppMgrIsDevelopmentMode")==0,"AppMgr: retail DIP 159 clear");
        ka.dip_switches[159/32]|=1u<<(159%32);
        check(query(0x3028,0x4,"vshSblQafMgrIsAllowKeepCoreFile")==0x80010058u,"QA queries keep the VSH denial");
        check(query(0x3f68,0x74311638,"_vshKernelGetCompiledSdkVersionByPid")==0x80010058u,"an SDK query keeps the VSH denial");
        check(query(0x3f5c,0x333875ab,"vshNpDrmIsLooseAccountBind")==0x80010058u,"loose binding query keeps the VSH denial");
        ka.dip_switches[159/32]&=~(1u<<(159%32));ka.processes.at(1).capability->at(0)=0x40;
        ka.registry_store=saved_store;ka.registry_product_code=saved_code;ka.processes.at(1).capability->at(0)=0;
    }
    Machine clock_query;Cpu clock_cpu;clock_query.imports.emplace(0x3000,Import{0x3000,0x859a24b1,0x47f6de49,"unresolved"});
    clock_cpu.r[15]=0x3000;clock_cpu.r[1]=0x12345678;clock_query.service(clock_cpu);auto low_ticks=clock_cpu.r[0];std::this_thread::sleep_for(std::chrono::milliseconds(1));
    clock_cpu.r[15]=0x3000;clock_query.service(clock_cpu);check(clock_cpu.r[0]>low_ticks&&clock_cpu.r[1]==0x12345678,"audited 3.74 user low timer advances and preserves the second return register");
    Machine stdio;stdio.map(0x1000,4096,6);Cpu stream;
    stdio.imports.emplace(0x3000,Import{0x3000,1,1,"sceKernelGetStdout"});
    stdio.imports.emplace(0x3010,Import{0x3010,1,2,"sceIoWrite"});
    stream.r[15]=0x3000;stdio.service(stream);auto output=stream.r[0];auto next=stdio.next_id;
    stream.r[15]=0x3000;stdio.service(stream);
    check(stream.r[0]==output&&stdio.next_id==next,"process stdout has one stable registered handle");
    stream.r[15]=0x3010;stream.r[0]=output;stream.r[1]=0x1000;stream.r[2]=0;stdio.service(stream);
    check(stream.r[0]==0,"stdout handle resolves to the actual host stream for I/O");
    stdio.imports.emplace(0x3020,Import{0x3020,1,3,"sceKernelGetExtraTty"});stream.r[15]=0x3020;stdio.service(stream);
    check(stream.r[0]==0xffffffffu,"unconfigured extra TTY retains the actual -1 process slot");
    stdio.kernel_objects->processes.at(1).extra_tty=0x1234;stream.r[15]=0x3020;blocked=false;try{stdio.service(stream);}catch(const Fault&){blocked=true;}check(blocked,"extra TTY cannot invent a stream descriptor");
    std::cout<<"CPU flags, bank aliases and memory contracts passed\n";
}
