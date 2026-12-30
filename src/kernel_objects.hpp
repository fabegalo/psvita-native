#pragma once
#include <algorithm>
#include <filesystem>
#include <cstdint>
#include <array>
#include <cstddef>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>
#include "avc_decoder.hpp"
#include "storage.hpp"
#include <psvn/runtime.hpp>

namespace psvn {
// Whole pictures and shader programs are compared often, and some C libraries compare byte by byte.
inline bool same_bytes(const uint8_t* a,const uint8_t* b,size_t size){
    for(;size>=256;a+=256,b+=256,size-=256){
        std::array<uint64_t,32> x,y;std::memcpy(x.data(),a,256);std::memcpy(y.data(),b,256);
        uint64_t differs=0;for(size_t i=0;i<32;i++)differs|=x[i]^y[i];
        if(differs)return false;
    }
    return !std::memcmp(a,b,size);
}
class GpuRenderer;struct GpuPeek;
class ProcessMemoryScope;
struct KernelObjects {
    explicit KernelObjects(StartupContext context);
    const StartupContext startup_context;
    struct NativeBatch {std::size_t module;Cpu* cpu;uint64_t before;};
    std::optional<NativeBatch> native_batch;
    // The application thread that Machine::dispatch checked and is running.
    struct RunningChild {const Cpu* cpu=nullptr;int thread=0,process=0;} running_child;
    uint64_t waits_checked=0;  // time of the last look at the sound blocks
    bool direct_return=false;  // the last service was a direct one and its caller goes on (Machine::dispatch)
    // Every thread's state and wake time, in order of UID; see Indexed.
    struct ThreadIndex {uint64_t census=~uint64_t(0);std::vector<Thread::State> states;std::vector<uint64_t> wakes;std::vector<Thread*> threads;} thread_index;
    std::vector<int> delayed; // threads that have not run since they asked for a plain delay
    struct SystemModule {uint32_t flags=0;std::vector<std::size_t> modules;uint32_t references=0;};
    struct ModulePath {std::string path;bool demand=false;};
    // D4: an image owns the mappings and the AOT routes that refer to them.
    // Machine holds the selected image so native code needs no extra lookup.
    struct LwCond {std::string name;uint32_t attributes,mutex_work,mutex_uid,uid;};
    // Threads blocked on an lwcond (cond_uid set) or on an lwmutex handoff (cond_uid 0), with the saved lock count.
    struct LwWaiter {
        uint32_t cond_uid,mutex_work,count;uint64_t sequence;
        uint32_t timeout_address=0,remaining=0;uint64_t deadline=0;bool expired=false;
        bool woken=false; // by its condition; takes the mutex when it runs
    };
    struct AddressSpace {
        std::vector<Region> memory;
        std::array<size_t,4> recent_regions{};
        std::map<int,std::pair<uint32_t,uint32_t>> blocks;
        uint32_t next_memory=0x90000000,timer_base=0;
        bool exclusive_outstanding=false;
        decltype(Machine::pages) pages;
        // Only the client state follows a process switch. Programs, fence
        // allocation and device counters stay on the console's GXM.
        Gxm gxm;
        decltype(Machine::lwmutexes) lwmutexes;
        std::map<uint32_t,LwCond> lwconds;
        std::map<int,LwWaiter> lw_waiters;
        std::map<int,int> semaphore_handles;
        std::map<int,int> mutex_handles;
        std::map<int,int> message_pipe_handles;
        std::map<int,int> event_flag_handles;
        std::set<int> semaphore_creators;
        decltype(Machine::modules) modules;
        decltype(Machine::imports) imports;
        decltype(Machine::bindings) bindings;
        decltype(Machine::native) native;
        decltype(Machine::service_pages) service_pages,service_blocks,stepped_pages,stepped_blocks;
        size_t service_pages_keys=size_t(-1);
        decltype(Machine::service_sites) service_sites;
        decltype(Machine::libkernel_addresses) libkernel_addresses{};
        uint32_t process_param=0;
        int sampling_mode=0;
        ProcessBudget process_budget=ProcessBudget::unspecified;
        std::map<std::size_t,int> module_loader_process;
        std::set<std::size_t> dialog_modules;
        std::map<uint32_t,SystemModule> system_modules;
        std::map<std::size_t,ModulePath> module_paths;
    private:
        friend class ProcessMemoryScope;
        void exchange(Machine& machine) noexcept;
    };
    int memory_process=1;
    // Only CPU images linked into this console executable are addressable.
    // This catalog is shared, distinct from each process's live module state.
    using ImageLoader=void(*)(Machine&);
    std::map<std::string,ImageLoader> prepared_images;
    struct ApplicationInfo {
        std::string title,category;
        uint32_t attribute,attribute2,attribute_minor;
        std::vector<uint8_t> sfo;
    };
    struct Process {int extra_tty=-1;std::optional<uint64_t> auth_id;std::optional<std::array<uint8_t,32>> capability,attribute;uint32_t power_locks=0,power_suspend_locks=0;std::optional<std::array<uint32_t,4>> power_clocks;uint32_t power_flags=0;std::optional<uint64_t> pending_power_activity;
        std::optional<uint16_t> display_flags;std::optional<std::string> sysroot_title_id;
        // Display 3.74 per-process record, +0x30 in each 0x44-byte plane.
        std::array<std::array<bool,2>,2> submitted_framebuffer{};
        std::array<uint32_t,2> set_frame_vcount{}; // record +0x28 of plane 0: the vblank at which its last frame shows
        // Display +0x09c4 clears the process record including both heads and planes.
        std::array<std::array<std::array<uint32_t,7>,2>,2> display_frames{};
        std::array<std::array<bool,2>,2> display_shown{}; // record +0x20, the pixel format: zero until a frame is set and after a disable
        std::optional<uint32_t> compiled_sdk; // ProcessMgr 3.74 +0x148, captured from the main process parameter.
        // ProcessMgr 3.74 list at proc+0x2c8, newest first: callbacks notified with the pid when the process object is destroyed.
        std::vector<int> termination_callbacks;
        // ProcessMgr 3.74 +0x20: the clock counts from the creation of the process (0x810036de) and stands still from
        // 0x810024c2 to 0x81003e94. suspended_time is the system time that it does not count.
        uint64_t suspended_at=0,suspended_time=0;
        // AppMgr 3.74 process-local record 0x8104f024: the safe memory of a system application, its file, and the word
        // +0x18 that a save sets (see prepare_safe_memory).
        std::vector<uint8_t> safe_memory;std::string safe_memory_path;bool safe_memory_changed=false;
        // SceTouch 3.74 +0x28, eight 16-byte regions per panel. 0x8100146e..14bc activates region zero over
        // the panel's active area.
        struct TouchRegion {bool active=false;std::array<int16_t,4> rect{};uint32_t attribute=0;}; // x, y, width, height
        std::array<std::array<TouchRegion,8>,2> touch_regions{{{{{true,{0,0,1920,1088}}}},{{{true,{0,108,1920,782}}}}}};
        // SceTouch 3.74 clears the process record at 0x81001384.
        // SceCtrl 3.74 process record +0x2c and, for a change that waits until every button is up, +0x28 and +0x2d.
        uint32_t extended_sampling_mode=0; // Ctrl record +12
        bool owned_input=false; // Ctrl record +24: the process has received the controls before
        // The vblank of the first sample that sceCtrlReadBuffer did not return to this process; 0 before the first read.
        uint64_t controls_read=0;
        bool button_intercept=false;std::optional<bool> pending_button_intercept{};
        // SceAvcodec 3.74 per-process ATRAC9 decoders (PLS +0x180): one slot per channel that sceAudiodecInitLibrary asked for.
        struct At9Decoder {
            std::shared_ptr<void> stream;
            std::array<uint8_t,4> config{};
            uint32_t channels=0,superframe=0,frames=0,frame_pcm=0;
            uint32_t data_left=0,frames_left=0; // slot +4 and +0x34, of the superframe being decoded
        };
        std::vector<At9Decoder> at9_decoders{};
        // The AAC decoders in memory of the process itself (PLS +0x10b0), whose number the firmware fixes.
        struct AacDecoder {
            std::shared_ptr<void> stream;
            uint32_t channels=0,context=0;
        };
        std::array<AacDecoder,8> aac_decoders{};
        std::shared_ptr<void> ngs; // audio systems of ngs.cpp
        // SceCodecEngineWrapper 3.74: blocks that the process handed over to the codecs, by identifier, and what is
        // allocated in each (address and size).
        struct CodecMemory {
            uint32_t base=0,size=0;
            std::map<uint32_t,uint32_t> allocations;
        };
        std::map<uint32_t,CodecMemory> codec_memory{};
        // SceAvcodec 3.74 H.264 library (video PLS +8..+0x18) and one entry per stream (+0x1c, 0x660 bytes each).
        struct VideoDecoder {
            std::shared_ptr<AvcDecoder> stream;
            uint32_t width=0,height=0;
        };
        struct VideoLibrary {
            uint32_t width=0,height=0,references=0;
            std::vector<VideoDecoder> decoders;
        };
        std::optional<VideoLibrary> video_library{};
        uint8_t touch_sampling_mask=0,touch_force_mask=0,touch_extended_sampling_mask=0; // +4, +6 and +5, a bit per panel
        uint32_t touch_privilege=0; // SceTouch 3.74 +8, set by sceTouchSetProcessPrivilege
        // SceTouch 3.74 rings at +0xa8+port*0x3498: 64 samples of 0xd0 bytes,
        // zeroed with the record. Panel frames (D25) advance them.
        struct TouchSample {
            uint64_t timestamp=0;
            uint32_t status=0;
            bool contact=false;
            uint8_t id=0;
            uint16_t x=0,y=0;
            int owner=-1,region=-1; // the pid and region under the finger when it went down
            uint32_t attribute=0;   // of that region
            uint16_t info=0;
        };
        struct TouchRing {std::array<TouchSample,64> samples{};uint32_t next=0,read=0;}; // read: sceTouchRead's position
        std::array<TouchRing,2> touch_rings{};
        // D36 SceNetPs 3.74 per-process state. Its process-create handler 0x81001a78 adds the node
        // (0x81000c78: socket count at +20, maximum at +32) and the P2P context 0x81028b88
        // (port 3658 in network order, zero key and flags, empty peer list). Exit 0x810019bc drops both.
        struct NetPeer {uint32_t address;uint16_t port,local_port;std::array<uint8_t,16> key{};uint32_t references=1;};
        struct NetContext {uint32_t sockets=0,most_sockets=0;bool limit_checked=false;uint16_t port=0x4a0e;
            std::array<uint8_t,16> key{};uint32_t flags=0;std::vector<NetPeer> peers;};
        std::optional<NetContext> net=NetContext{};
        struct TlsTemplate {uint32_t address=0,count=0,size=0;} tls_template; // of the main module
        std::optional<ApplicationInfo> application_info; // immutable launch input
        std::optional<std::string> appmgr_title_id; // AppMgr PID-local record, distinct from Sysroot
        int main_thread=0; // ProcessMgr 3.74 +0x6c
        std::vector<size_t> preload_order;
        uint32_t dialog_lease_limit=0,dialog_leased=0; // ProcessMgr +0x464/+0x468
        std::map<int,uint32_t> dialog_blocks,contiguous_blocks,block_types;
        std::set<int> ordinary_threads; // ThreadMgr user stacks and TLS in ordinary process memory
        std::set<int> dialog_threads; // ThreadMgr user stacks and TLS in partition 0x10064
        AddressSpace address_space{};
    };
    std::map<int,Process> processes{{1,{}}};
    // SceTouch 3.74 BSS buffer 0x81009a78: 64 SceTouchData records shared by
    // every caller; fields a sample does not rewrite keep earlier bytes.
    std::array<uint8_t,64*0x90> touch_data_buffer{};
    // Finger on the front panel, held by the host pointer, and the last vblank stored in the rings.
    struct FrontContact {uint8_t id;uint16_t x,y;int owner=-1,region=-1;uint32_t attribute=0;bool sampled=false,lifted=false;};
    std::optional<FrontContact> front_contact;
    // --input-replay contacts: from `at` on, the point touched on the 960x544 screen, or none.
    struct ReplayedTouch {uint64_t at;std::optional<std::pair<int,int>> point;};
    std::vector<ReplayedTouch> touch_replay;std::size_t touch_replayed=0;
    uint64_t touch_frame=0;
    // D53 console models. KBL 3.74 (0x4002145e) turns the board byte of the hardware word into model_info: 0x80 gives
    // 0x10200, and boards it does not list, such as those of the PCH-1000, 0x10100. Both get the capability mask 0x604.
    // Panel flags 0 and 3 make psp2bootconfig (0x8100009a) load lcd.skprx instead of oled.skprx; flag 3 also swaps the
    // display heads (Display 0x81001ea6), so an LCD on the usual head has flag 0 alone (inferred).
    // PlayStation TV: board 0x70 (or 0x51) gives 0x20100 with the capability mask 0x1232 and no panel bit (0x400214d4).
    // Sysmem 0x8101f2bc calls the same boards Dolce. No firmware source ties the board to a retail name (inferred).
    struct ConsoleModel {std::string_view name;uint32_t model_info;uint8_t panel_hardware_flags;bool internal_memory_card;};
    static constexpr std::array<ConsoleModel,3> console_models{{{"pch-1000",0x10100,0,false},{"pch-2000",0x10200,1,true},{"vte-1000",0x20100,0,true}}};
    uint8_t panel_hardware_flags=0;
    uint32_t model_info=0x10100;
    // The consoles whose model-dependent firmware branches are audited: the Wi-Fi handhelds and the PS TV.
    bool audited_model() const {return std::ranges::any_of(console_models,[&](const auto& model){return model.model_info==model_info;});}
    bool genuine_dolce() const {return (model_info>>16)==2;}
    bool audited_handheld() const {return audited_model()&&!genuine_dolce();}
    // Sysmem 3.74 0x8101f378: DIP 152 makes a handheld answer as a PS TV.
    bool dolce_override() const {return dip_switches[152/32]&(1u<<(152%32));}
    bool dolce() const {return genuine_dolce()||dolce_override();}
    // Display 3.74 0x810019e2: with HDMI set up, a PS TV makes head 1 the default one. The host window shows that head.
    std::optional<uint64_t> cec_cleared; // when a PS TV last cleared its CEC event counters
    unsigned primary_head() const {return genuine_dolce()?1:0;}
    bool swapped_heads() const {return panel_hardware_flags&8;}
    // The board byte is 0x80 or more, the test of ScePower, VshBridge and SceMotion for a PCH-2000 or later.
    bool slim_board() const {return model_info==0x10200;}
    // KBL parameter DIP switches (offset 0x60, 256 bits). Retail profile: all clear.
    std::array<uint32_t,8> dip_switches{};
    // KBL parameter QA flags (offset 0x20, 16 bytes), cached by SblSsMgr 3.74 0x81000648. Retail profile: all clear.
    std::array<uint8_t,16> qa_flags{};
    // KBL +0x70, shared by all processes of this logical console.
    std::optional<std::array<uint8_t,16>> open_psid;
    // SblSsMgr 3.74 0x81003440 reads the ConsoleId from a secure module; a private console file supplies it here.
    std::optional<std::array<uint8_t,16>> console_id;
    // Requests that need a key held only by the console's secure hardware; the runtime holds none (D43) and refuses them.
    uint64_t secure_key_refusals=0;
    // VshBridge 3.74 0x8100a000: SceShell reported that its boot is complete.
    bool shell_ready=false;
    // ScePower 3.74 0x81007c04: the mode (0 to 4) and configuration of LED 2, the PS button.
    struct Led {uint32_t mode=0;std::array<uint32_t,2> config{};} ps_led;
    // Display 3.74 0x810061c4: the vblank at which each thread last left a vblank wait.
    std::map<int,uint64_t> vblank_seen;
    // Display 3.74 0x81006e9c: callbacks on the primary head's vblank event, sorted by UID, and the last vblank delivered.
    std::vector<int> vblank_callbacks;uint64_t vblank_delivered=0;
    // SceError 3.74 console-wide history format at 0x81002034, present when flag bit 0 is set.
    std::optional<uint32_t> error_history_format;
    // SceError 3.74 0x81002040: ten records, newest first here. shortcut: vd0:history/data.bin is neither read nor written.
    std::deque<std::array<uint8_t,432>> error_history;uint8_t error_history_id=1;
    // Syscon hardware-info bits 1, 7 and 4. Only the PCH-1000 has no internal memory card.
    bool wwan_present=false;
    bool idu_mode=false;
    bool internal_memory_card=false;
    // D10 console registry: integer values by full key path, loaded from the persistent store.
    std::map<std::string,uint32_t> registry;
    // D38 string and binary values of the same store: the exact bytes RegMgr holds (stored length, NULs included); the
    // attribute type (1 string, 2 binary) tells them apart.
    std::map<std::string,std::string> registry_strings;
    // RegMgr 3.74 user data pool 0x8102c9b0 (0x800 bytes of bss, zero at boot): string syscalls copy caller bytes in and
    // stored values through it, and GetKeyStr copies `size` bytes of it out, so its earlier contents are visible (D38).
    std::array<uint8_t,0x800> registry_pool{};
    // RegMgr's cached byte slots (0x8101a690) are separate from the syscall scratch pool.
    std::array<uint8_t,0x800> registry_cache{};
    // RegMgr's scratch 0x81019160: each uncached write reads the stored value into it to compare (0x8100035c), leaving
    // the bytes after that value. Boot leaves decoded REG-BAS text there (0x81001b9a); -1 marks such a byte.
    std::array<int16_t,0x7c0> registry_scratch=[]{std::array<int16_t,0x7c0> bytes{};bytes.fill(-1);return bytes;}();
    // AppMgr 3.74 bss 0x81083de8: the current user's two digits, filled once from the registry (0x810158e8).
    std::optional<std::string> appmgr_user_digits;
    std::optional<std::string> registry_store;
    // Retail product code (0x103-0x10d) named by the D10 store header; ksceSblAimgrGetProductCode on this console.
    uint32_t registry_product_code=0;
    // RegMgr 3.74 record field 3 (access class) and field 4 (console-mode mask) of each store key; D38 adds field 0
    // (type: 0 integer, 1 string), field 1 (size, the NUL included for strings) and field 2 (RAM-cache flag).
    struct RegistryAttributes {uint16_t access;uint8_t modes;uint8_t type=0;uint16_t size=4;bool cached=false;uint16_t slot=0x800;};
    std::map<std::string,RegistryAttributes> registry_attributes;
    std::map<uint32_t,std::string> registry_parameters;
    std::map<int,int> thread_process{{1,1}};
    std::array<int,4> core_threads{}; // the threads that hold the virtual cores (select_thread)
    // IoFileMgr's thread-local I/O priority; independent of the CPU scheduler priority.
    std::map<int,uint32_t> io_thread_priorities;
    // With callbacks the call is entered again when it wakes; target 0 then means that the thread has ended.
    struct EndWait {int target;uint32_t status;bool callbacks=false;};
    std::map<int,EndWait> thread_end_waits;
    std::set<int> deleted_threads;
    // Published objects whose creator closed them by ending while other processes still have them open.
    std::set<int> orphaned_objects;
    uint32_t power_locks=0;
    uint32_t power_switch_mode=0;
    uint32_t power_save_mode=0; // AppMgr 3.74 0x8104f05c
    // D29 virtual console power policy, shared by ScePower and Syscon services:
    // deterministic per model, not certified against physical hardware.
    // Physical transitions (charging, suspend, resume, low battery) are never generated.
    struct PowerState {
        bool battery_present=false,external_power=false;
        // D29 virtual handheld: start full. No discharge, charging or host telemetry.
        std::optional<uint32_t> battery_percent{};
        // sceKernelGetModel class: handheld 0x10000 (PCH-1000/2000) or PS TV 0x20000.
        static std::optional<PowerState> initial(uint32_t model_info){
            switch(model_info&0xffff0000u){
            case 0x10000u: return PowerState{true,false,100};
            case 0x20000u: return PowerState{false,true};
            default: return std::nullopt;
            }
        }
        // ScePower 3.74 0x8100024c: the status word starts empty and gains 0x100 when the
        // Syscon battery query returns 1 and 0x1000 with external power. Other bits change
        // only on events (0x81000380/0x81000a60): the panel being off, the console going to sleep and waking.
        static constexpr uint32_t suspending=0x10000,resuming=0x20000,resumed=0x40000,display_off=0x400000,display_on=0x800000;
        uint32_t transition=0;
        uint32_t status() const {return (battery_present?0x100u:0u)|(external_power?0x1000u:0u)|transition;}
    };
    std::optional<PowerState> power_state=PowerState::initial(model_info);
    // ScePower 3.74 module_start 0x810006e6 enables every callback bit;
    // only kernel kscePowerSetCallbackState (0x810007e8) narrows it.
    uint32_t power_callback_enable=0xffffffffu;
    // ScePower 3.74 button thread 0x81001c4c: it wakes on changes of PS, power and START. PS held for
    // `ps_push_time` (module start 0x810022ce) is a hold, an earlier release is a press.
    // The press that turns the panel on again only counts if it is held (0x81001f48).
    struct PsButton {uint32_t sample=0;enum {armed,timing,latched} state=armed;uint64_t deadline=0;bool start_hidden=false,waking=false;} ps_button;
    // ScePower 3.74 0x8100644c: `off` also masks the controls and the touch panels. Without bit 2 of the power switch mode
    // the idle panel only loses its brightness (`dark`), and any activity brings it back (0x810065ec, 0x8100667c).
    enum class Panel {on,dark,off} panel=Panel::on;
    // The whole console stops while it is asleep: no guest thread runs and its clock stands still.
    enum class Sleep {awake,entering,asleep,leaving} sleep=Sleep::awake;
    uint64_t sleep_step=0; // when `entering` or `leaving` may end
    bool panel_lit()const{return panel==Panel::on&&sleep!=Sleep::asleep;}
    // The host has no power button: any key or click on the dark window presses it. Keys held then stay hidden until released.
    bool power_button=false;
    uint32_t keys_before=0,keys_hidden=0;
    static constexpr uint64_t ps_push_time=1000000;
    std::optional<uint32_t> wakeup_factor;
    // ScePower 3.74 clears all eight slots before registering callbacks for
    // suspend, dim and display off. Their last activity epochs are independent.
    std::array<std::optional<uint64_t>,8> pending_idle_activity;
    std::array<uint64_t,3> idle_epoch{};
    // Slot 0 suspends, 1 dims the panel and 2 turns it off. A slot fires once, then stays expired until the next activity.
    std::optional<std::array<uint64_t,3>> idle_intervals;
    std::array<bool,3> idle_expired{};
    uint32_t suspend_seconds=0; // AVConfig 3.74 0x81007290
    // Ctrl 3.74 +0x9f4..+0xa08: the changed and held keys that count as user activity, then the pair used while key bit 17 is
    // held, and the stick distances for both. Defaults from 0x8100282a.
    std::array<uint32_t,4> idle_cancel_keys{0x343fffff,0x0431ffff,0x700e0000,0};
    std::array<uint32_t,2> idle_cancel_threshold{0x20,0x20};
    uint32_t idle_keys=0;
    std::array<uint8_t,4> sticks{128,128,128,128}; // left x and y, right x and y
    uint64_t power_ticks=0;
    // SceWlanBt 3.74: +0x6f0 bit 0 asks for Wi-Fi and bit 1 is flight mode, +0xb48 what flight mode switched off (2) or
    // found off (1), +0x734 the same for a temporary stop, and the flags at 0x8100ff90 and 0x8100ff94.
    // shortcut: the virtual radio follows a request at once and never finds a network.
    struct Wlan {
        uint32_t wanted=0,flight=0,stop=0;bool power_save=false,held=false;
        struct Listener {int thread,callback;};std::array<std::optional<Listener>,2> listeners{};
        // 0x8100981c. Bit 3 is the powered chip; no association sets bit 2, and nothing is ever in transition (bits 4 and 5).
        uint32_t configuration()const{
            const bool on=wanted&1u;
            return wanted|(on?8u:0u)|(power_save?0x100u:0u)|(stop?0x200u:0u)|(stop==1?1u:0u)|(held?0x400u:0u);
        }
    };
    std::optional<Wlan> wlan;
    struct RtcAlarm {uint64_t tick;uint32_t mode,syscon_counter;bool fired=false;}; // counter in half seconds
    std::optional<RtcAlarm> rtc_alarm;
    std::optional<uint32_t> rtc_callback;
    std::optional<uint32_t> rtc_secure_callback;
    // D11 console RTC: UTC tick (microseconds since 0001-01-01) at session microsecond 0.
    std::optional<uint64_t> rtc_base_tick;
    // D11 Syscon RTC counter in microseconds at session microsecond 0; setting the date does not change it.
    std::optional<uint64_t> rtc_counter;
    // How far the original setter moved that base, and the session file that hands it to the console clock store.
    uint64_t rtc_change=0;
    std::string rtc_change_file;
    // Set only by the original VSH through vshRtcSetConf; RTC 3.74 starts with all four at zero.
    int32_t rtc_time_zone_minutes=0,rtc_dst_minutes=0;
    uint32_t rtc_date_format=0,rtc_time_format=0;
    // AppMgr 3.74 global copied by ksceAppMgrSystemParamDateTimeSetConf (zero-initialized BSS).
    std::array<uint8_t,20> appmgr_date_time_conf{};
    // D15 AppMgr 3.74: semantic fields of the 20 application slots and 20 running-list entries.
    struct Application {uint32_t id,type;int pid;std::string name;std::map<uint32_t,std::string> user_drive_mounts;
        // Entry reset 0x81002968 stores 1 at +0x23f8 and 0 at +0x23fc.
        uint32_t recommended_orientation_active=0,shell_orientation=1;
        // AppMgr 3.74 0x81012be0 resets +0xad0..+0xae4 and +0xaf4. Slot 5
        // holds one of two mutually exclusive transitions.
        std::array<uint8_t,7> pending_events{};
        // AppMgr entry +0xaa0 reaches state 2 on process startup, independent of foreground.
        bool main_started=false;
        // +0xaa0 is 3 from the request that suspends the process until the one that resumes it.
        bool suspended=false;
        // Entry +0xac4: who asked for the end (2 for the destroy calls). Set once +0xaa0 leaves state 2 for 4.
        std::optional<uint32_t> stop_reason{};
        // Entry +0x138: 1 for the game class, 0 for a system application. Launch options +0x30 and +0x34 rest at
        // entry +0x1ba4 and +0x548 and come back in the status.
        uint32_t application_class=1,option_30=0,option_34=1,expansion=0;
        // Ring at +0xafc, four strings. Reserving the entry (0x8100b748 -> 0x81012144) queues the launch string,
        // empty when the caller gave none.
        std::deque<std::string> parameters{};
        // Entry +0x1ba8: the information bar that a common dialog asks for (visibility, colour and transparency bytes).
        // Visibility 2, also its reset value, leaves the application's own choice at +0x1ba4 (option_30).
        uint32_t dialog_infobar=2;
        uint32_t launch_flags=0;}; // entry +8
    // AppMgr 3.74 0x810127fc: a separate FIFO with four 64-byte notification requests.
    std::deque<std::array<uint32_t,16>> notification_requests;
    std::deque<std::array<uint32_t,16>> shell_events;
    // bgm_proxy is the title AppMgr 3.74 keeps at +0x3c, set only by SetBgmProxyApp; bgm_priority is
    // +0x30, the BGM port request (0 is none).
    struct RunningApplication {uint32_t id;int pid;std::string name;uint32_t flags;std::string bgm_proxy{};uint32_t bgm_priority=0;};
    struct Startup {uint32_t entry,priority=0x10000100,stack=0x40000,attributes=0,affinity=0;std::string name;};
    // Copied syscall inputs survive the return from the native batch. The
    // shell receives the adopted PID before starting the new process.
    struct PathLaunch {int caller;uint32_t pc,nid;std::string path,name;
        uint32_t application_class=1,option_30=0,option_34=1,expansion=0,status=0; // status: guest block of launch option +0x28
        int staged_pid=0;std::optional<Startup> startup;size_t slot=0;bool replied=false;
        int activation_caller=0,preload_thread=0;size_t preload_module=0;
        std::optional<size_t> reserved{}; // the entry of a launch by name, reserved before
        bool replacement=false;std::string arguments{};}; // LoadExec: the entry had a program; entry +0x144
    std::optional<PathLaunch> path_launch;
    // ProcessMgr 3.74 ends a process in its own worker. The scheduler does it once no native batch
    // holds the image; `caller` waits there when another process asked.
    // LoadExec names the program (entry +12) and packed arguments that follow in the same entry.
    struct NextProgram {std::string path,arguments;};
    struct ProcessEnd {int pid,caller=0;std::optional<NextProgram> next{};};
    std::optional<ProcessEnd> process_end;
    // ProcessMgr 3.74 0x81002870 queues suspend (4) and resume (8) commands; its worker runs them in order.
    // `started` is when the drivers were last told about the front one.
    struct ProcessTransition {int pid;bool resume;std::optional<uint64_t> started{};};
    std::deque<ProcessTransition> process_transitions;
    // 3.74 bss 0x810818fc. Shell declaration reserves slot 0 directly
    // (0x81003246) without consuming a generation.
    uint32_t application_generation=0;
    bool direct_application=false; // process 1 is the application folder mounted as app0:
    std::array<std::optional<Application>,20> applications;
    std::array<std::optional<RunningApplication>,20> running_applications;
    std::optional<uint8_t> bt_boot_configuration;
    // SceBt 3.74 allocates one listener per registering thread, with eight slots per console.
    // `options` and `extra` are the mask of wanted events. Sixteen 16-byte events wait; one more is lost and reported.
    struct BtListener {int process,thread,uid;uint32_t options,extra;std::deque<std::array<uint32_t,4>> events{};bool lost=false;};
    std::array<std::optional<BtListener>,8> bt_listeners{};
    // SceUsbd host controller listener, independent of the MTP device controller.
    struct UsbListener {int callback,process;uint32_t flags;};
    std::optional<UsbListener> usb_listener;
    // One opaque MtpIf USB descriptor per console, independent of connection or ownership.
    uint32_t mtp_usb_port=0;
    std::optional<uint32_t> mtp_owner; // MtpIf 3.74 +0x48, initialized to -1, claimed before descriptor validation.
    std::optional<std::array<uint8_t,0x24>> mtp_serial_descriptor; // Device-only data, never written to diagnostics.
    struct UsbMtp {
        // Driver-private memory. No guest address or PC USB device is exposed.
        std::vector<uint8_t> arena;
        uint32_t events=0;
        std::set<int> connection_waiters;
        std::map<int,uint32_t> state_waiters; // thread and the bus flags that it waits for
        uint32_t udcd_state=0; // Bus 2 state while the driver is started.
    } usb_mtp;
    std::optional<int> shell_pid;
    // AppMgr 3.74 0x8108425c: set to 1 by each foreground update that adopts a process (0x81038cc4).
    uint32_t shell_render_port=0;
    // Per display head, base-plane and overlay-plane owner PIDs.
    std::array<std::array<int,2>,2> display_owner{{{-1,-1},{-1,-1}}};
    // AppMgr 3.74 initializes (merge setting, alpha) to (2, 256); Display has two destinations.
    std::array<uint32_t,2> appmgr_merge_conf{{2,256}};
    uint32_t recommended_orientation=1; // AppMgr 3.74 0x81008a1a, global +0x7c
    std::array<std::array<uint32_t,2>,2> display_merge_conf{{{2,256},{2,256}}};
    bool display_merge_configured=false;
    std::array<uint32_t,2> display_invert{};
    // Display 3.74 per head/plane viewport {x,y,w,h}; empty is the full 960x544 identity.
    std::array<std::array<std::optional<std::array<uint32_t,4>>,2>,2> display_viewport{};
    bool display_color_configured=false;
    struct Overlay {int owner;uint32_t base,pitch,width,height;uint64_t latch;bool assigned=false;}; // assigned: by a change of owner
    std::array<std::optional<Overlay>,2> pending_overlay,active_overlay,pending_base,active_base;
    // Threads waiting for the vblank at which their IFTU capture of one plane is taken.
    struct FrameCapture {int owner;unsigned plane;uint32_t base,pitch,width,height;};
    std::map<int,FrameCapture> frame_captures;
    std::array<std::optional<int>,2> framebuffer_callback;
    // Ctrl 3.74 remapping-enable byte at 0x81009c70; the retained 16-byte map is not yet modelled.
    bool ctrl_remapping_enabled=false;
    struct CtrlListener {int callback,process;};
    std::array<std::optional<CtrlListener>,16> ctrl_listeners{};
    std::array<std::optional<CtrlListener>,16> bd_rmc_listeners{};
    // D17: AVConfig after the original boot callback phase 0x200, before any display-on request.
    // SceError 3.74 0x8100035c: os0:kd/error_table.bin. `groups` name a range of facilities; a code's number is its place.
    struct ErrorTable {
        struct Group {uint16_t first,count;std::string name;};
        std::vector<Group> groups;std::vector<uint32_t> codes;uint16_t numbered=0,first_number=0;
    };
    std::optional<ErrorTable> error_table;
    struct AvConfig {
        uint32_t mode,volume_limit;bool display_on=false;
        struct Sound {uint32_t main_volume,speaker_mute,avls;};
        int callback=0;
        uint32_t callback_mask=0;
        std::optional<Sound> sound{};
        uint32_t brightness=0; // shortcut: kept for the Shell only, the host screen keeps its own brightness
    };
    std::optional<AvConfig> avconfig;
    // One console-owned shared GXM parameter allocation; `references` counts its creator and the processes that opened it.
    struct GxmParameterBuffer {uint32_t base,size;int block,owner;uint32_t references=1;};
    std::optional<GxmParameterBuffer> shared_gxm_parameter_buffer;
    // AppMgr 3.74 slot 0x81083eb4+i*0x1b0. The owner gives each client of the rendering list (+0x170) one turn per
    // update: `turn` (+0x10) and `done` (+0x14) are the event flags of that exchange, one bit per client entry.
    struct SharedFb {
        // Client entry (+0x70, 16 bytes): process, mapped view, opacity byte of the last Begin and turn state.
        enum class Turn {idle=1,offered=2,suspended=3,drawing=4};
        struct Client {int process,view;uint8_t opaque=0;Turn state=Turn::idle;};
        uint32_t index,owner;int block;std::optional<std::array<uint8_t,0x40>> render_info{};
        std::array<std::optional<Client>,16> clients{};
        int rendering=-1;
        uint32_t turn=0,done=0;
    };
    std::array<std::optional<SharedFb>,2> shared_fb{};
    // A thread waiting for its turn, or the owner waiting for a client, with its PC on the import stub.
    struct SharedFbWait {size_t slot;unsigned client;bool owner;uint8_t opaque;bool signalled=false;};
    std::map<int,SharedFbWait> shared_fb_waits;
    // Update in progress (+0x364 slot, +0x360 handoff step), cleared by each Begin.
    std::optional<size_t> shared_fb_update;
    uint32_t shared_fb_update_step=0;
    struct SyncAccess {int owner;uint32_t key=0;std::map<int,uint32_t> opens;};
    std::map<uint32_t,SyncAccess> gxm_sync_access;
    bool can_use_sync(int thread,uint32_t handle) const {
        auto item=gxm_sync_access.find(handle);
        if(item==gxm_sync_access.end())return false;
        int pid=thread_process.at(thread);
        return item->second.owner==pid||item->second.opens.contains(pid);
    }
    uint32_t audio_in_flags=0;
    uint32_t prioritize_system_chat=0;
    uint32_t audio_adopt_mode=0;
    // Foreground snapshot from AppMgr 3.74 0x81005bbc, initialized before shell declaration.
    std::array<int32_t,7> foreground{{-1,-1,-1,-1,0,-1,0}};
    // +0x70 and +0x80: the Shell's impose screen takes touch and keys from the application, or mutes its keys.
    uint32_t impose_input=0,impose_mute=0;
    // AppMgr 3.74 +0x144: activation stores the application here too, deactivation leaves it, and
    // _sceAppMgrSetBackRenderPortOwner replaces it. foreground[1] is the process it resolves to.
    int32_t back_render_port=-1;
    int32_t input_owner()const{return foreground[4]?foreground[0]:foreground[3];}
    struct ShellWatchdog {uint64_t refreshed,next_check;};
    std::optional<ShellWatchdog> shell_watchdog;
    // D12 read-only console IdStorage: imported 512-byte leaves, or nullopt for leaves declared absent.
    std::optional<std::map<uint16_t,std::optional<std::array<uint8_t,512>>>> idstorage;
    // D13 SdStor 3.74 slot activation flags (byte +0x26 bit 0 per slot), as bits 1 (game card), 2 (memory card) and 4 (usd).
    uint8_t sdstor_active=0;
    // D13 removable-media slots the maintainer declared empty (gcd, mcd, usd).
    std::optional<std::set<std::string>> media_empty;
    struct SystemFile {
        std::array<uint8_t,0x58> stat{};
        std::vector<uint8_t> bytes;
        bool executable=false; // D30: SCE or ELF image; `bytes` holds only a SELF header, the rest is never served
        std::filesystem::path source; // app0: the file stays on disk and is read by range
    };
    std::map<std::string,SystemFile> sa0,vs0,pd0_data,app0;
    // SceIoStat of each installed asset directory, by mount and asset key ("vs0:app/npxs10000").
    std::map<std::string,std::array<uint8_t,0x58>> asset_directories;
    // UpdateMgr 3.74: buffers of sceSblUsAllocateBuffer by address, and its last extraction. `launch_list` is the text of
    // the one signed package that is opened here, which the launcher decrypts (D53).
    std::map<uint32_t,int> update_buffers;
    struct Extraction {uint32_t handle,buffer;};
    std::optional<Extraction> extraction;
    std::vector<uint8_t> launch_list;
    // D43: names of the pd0 installation outside data/; directories end in '/'. Never served.
    std::set<std::string> pd0_entries;
    uint64_t sa0_bytes_read=0,vs0_bytes_read=0,pd0_bytes_read=0,app0_bytes_read=0;
    struct ReadHandle {const SystemFile* file;uint32_t owner;uint64_t* bytes_read;int64_t position=0;std::optional<uint32_t> priority{};};
    // {process, driver memory} of the live GXM render targets in a scheduling class (creation flag 4 or 8).
    std::map<std::pair<int,uint32_t>,uint32_t> gxm_target_classes;
    std::map<uint32_t,std::vector<uint8_t>> gxm_stencil; // context: the scene's stencil per depth sample, empty before its first use
    std::string renderer="software";std::shared_ptr<GpuRenderer> gpu;GpuPeek* gpu_peek=nullptr; // D49: empty while the software renderer draws
    std::map<uint32_t,size_t> gxp_programs; // guest GXP address: its last index in Gxm::shaders
    std::map<int,ReadHandle> asset_handles;
    bool internal_card_mounted=false; // D53: imc0:
    std::map<int,uint32_t> raw_partitions; // descriptors of raw SdStor partitions, by owner; only opened and closed
    // Sysmem publishes a name separately from the debug label of a private allocation.
    struct NamedBlock {int source;uint32_t owner,access;std::array<uint32_t,8> required_capabilities;};
    std::map<std::string,NamedBlock> named_blocks;
    struct BlockView {
        int source;
        uint32_t process,base,size;
        uint32_t owner,source_base;
    };
    bool view_reservations=false;
    std::map<int,BlockView> block_views;
    // D14 read-only internal partition map: SdStor partitions the maintainer declared absent.
    std::optional<std::set<std::string>> emmc_absent;
    // D40: relative tm0 paths the console declares absent (tm0 is exFAT on SdStor vtrm); unset when undeclared.
    std::optional<std::set<std::string>> tm0_absent;
    // D41: the logical console's installed system software version word (SceSblUpdateMgr's sysroot+0x398 callback),
    // shared by every process, and where it came from (an SNVS import or the firmware PUP, bound to its SHA-256).
    std::optional<uint32_t> system_version;std::string system_version_source,system_version_firmware;
    std::optional<uint32_t> sa0_version;std::string sa0_pup_sha256;
    // D34 writable internal user partition (ur0:), shared by every process of this console.
    std::optional<WritableMount> ur0;
    // D37 writable vsh data partition (vd0:, FAT16 on sdstor0:int-lp-ign-vshdata), shared by every process of this console.
    std::optional<WritableMount> vd0;
    // D37 writable updater partition (ud0:, FAT16 on sdstor0:int-lp-ign-updater).
    std::optional<WritableMount> ud0;
    // D53 writable vtrm partition (tm0:, FAT16 on sdstor0:int-lp-ign-vtrm). Only tm0:teleport is served.
    std::optional<WritableMount> tm0;
    // D45 virtual memory card (ux0:, exFAT on sdstor0:xmc-lp-ign-userext), shared by every process of this console.
    std::optional<WritableMount> ux0;
    std::array<uint8_t,0x700> download_queue{}; // AppMgr 0x81083e24: the background download status the Shell publishes
    std::array<uint8_t,8> memory_card_id{}; // AppMgr 0x81083e68: the card's media ID, all zero until this boot read or wrote it
    std::optional<WritableMount>& writable(const std::string& device){return device=="ur0"?ur0:device=="vd0"?vd0:device=="ux0"?ux0:device=="tm0"?tm0:ud0;}
    // Permission a kernel service set for its own file operations (ksceKernelSetPermission) and, for a path inside a PFS
    // save data drive (mode 5), how many leading components are the drive's source. Both last one service call.
    // `sealed` marks a path inside an application's package drive (mode 2), which holds no writable node.
    struct FileAccess {std::optional<uint32_t> level;std::size_t drive_depth=0;bool sealed=false;} file_access;
    // GcAuthMgr 3.74 Adhoc BB224 session context (0x81014b00): 20 of the 64 hardware random bytes SblSsMgr 0xac57f4f0
    // returns at the first AdhocBB224Init; set once per boot, kernel-private.
    std::optional<std::array<uint8_t,20>> gcauth_adhoc_bb224;
    // IoFileMgr 3.74 SceVfsFile objects on ur0: the entry key, file->flags (open flags & 0x4103)
    // and the file position. Descriptors share the kernel handle namespace.
    // registered/locked mirror file[0x27]/file[0x26] of the flock core 0x81003214; locked stays unknown until a lock call succeeds.
    // `device` names the writable mount (ur0, vd0 or ud0) that `key` belongs to.
    struct WritableHandle {std::string key;uint32_t flags;uint64_t position=0;uint32_t owner;bool registered=false;std::optional<bool> locked{};std::string device="ur0";
        std::optional<uint32_t> priority{};
        bool package=false; // opened by an application through the drive of an installed package, which shows type 1
        std::string identity() const{return device+':'+key;}};
    std::map<int,WritableHandle> writable_handles;
    // IoFileMgr 3.74 directory descriptors (sceIoDopen) on an exFAT writable mount: the directory's entry key, the exFAT
    // iterator cursor (the next 32-byte slot 0x8100ee4c reads) and the owning process. They share the descriptor namespace.
    struct DirectoryHandle {std::string device,key;uint64_t cursor=0;uint32_t owner;bool drive=false;}; // drive: through PfsMgr
    std::map<int,DirectoryHandle> directory_handles;
    // Files removed while open (IoFileMgr 3.74 SCEDEL~ silly rename): identities whose last close deletes the entry.
    std::set<std::string> deferred_removals;
    // D39 FIOS 3.74 overlays (Fios2 0x81000a50): one list ascending by order, a new entry before equal orders; ids
    // come from one counter from 1 and are never reused. dst and src are stored normalised ("dev:" -> "dev:/").
    struct FiosOverlay {uint32_t id;uint8_t type,order;int pid;std::string dst,src;};
    std::vector<FiosOverlay> fios_overlays;
    std::set<int> overlays_disabled; // threads whose paths pass only through orders from 0x80 (FIOS 0x81002974)
    uint32_t fios_next_overlay=1;
    // D39 redirect drives: mode 0x15 on ur0 and read-only mode 0x14 on vs0.
    struct PfsDrive {std::string source;uint32_t mode;std::vector<uint64_t> approved;};
    std::map<std::string,PfsDrive> pfs_drives;
    // D39 AppMgr 3.74 mounts: global nodes (bss 0x81083748) by id and source with up to 16 user auth ids, and the
    // per-process nodes ("td<hex>:" names, the overlay id and the global node's drive).
    struct AppMountGlobal {uint32_t id;std::string source,drive;std::vector<uint64_t> users;};
    std::vector<AppMountGlobal> app_mount_globals;
    struct AppMount {int pid;uint32_t id;std::string name,drive;uint32_t overlay;uint64_t authid;};
    std::vector<AppMount> app_mounts;
    // IoFileMgr 3.74 flock records, one per file identity: the level each registered process holds (0 none,
    // 1 shared, 2 reserved, 3 exclusive), in at most 16 slots. The last close of the file drops the record.
    struct FileLock {std::map<uint32_t,int> owners;
        int level(uint32_t owner) const{const auto found=owners.find(owner);return found==owners.end()?0:found->second;}
        bool others(uint32_t owner,int least) const{return std::any_of(owners.begin(),owners.end(),[&](const auto& o){return o.first!=owner&&o.second>=least;});}};
    std::map<std::string,FileLock> file_locks;
    // D36 SceNetPs 3.74 console stack, volatile like the kernel's: descriptor table 0x81031854 (fd 0..1023,
    // each socket with its owner pid at so+192), the round-robin cursors [0x8102e004] (non-game fds
    // 128..1023) and [0x8102e01c] (game fds 0..127), and the global control word 0x8103119c.
    // It has no host interface: nothing here opens a host socket or sends a packet.
    // `received` is a PF_ROUTE socket's receive queue (so+124): one record per routing message.
    struct NetSocket {uint32_t owner;uint16_t type;std::string label;uint32_t domain=2;std::vector<std::vector<uint8_t>> received{};
        bool icm_complete=false;}; // so+0x74 bit 0x4000, independent of a connected transport.
    // Interfaces are the ifnet list 0x8102ec20: module start attaches only the loopback (loopattach 0x81010a84,
    // static ifnet 0x8102ec30, "lo0", flags 0x8008 LOOPBACK|MULTICAST, down); drivers attach the others.
    // An interface keeps its in_ifaddr records (in_ifaddrhead 0x8102f428 order): address, destination
    // (the address itself on a loopback) and subnet mask, all in network order.
    struct NetAddress {uint32_t address,destination,mask;};
    struct NetInterface {std::string name;uint32_t flags,index,mtu;std::vector<NetAddress> addresses{};};
    // Routes of the inet radix table rt_tables[2]: key, mask (absent for a host route), gateway, flags and interface.
    struct NetRoute {uint32_t key;std::optional<uint32_t> mask;uint32_t gateway,flags;std::string interface_name;uint32_t mtu;};
    struct NetStack {std::map<int,NetSocket> sockets;uint32_t nongame_cursor=0x37f,game_cursor=0x7f,control=0;
        std::vector<NetInterface> interfaces{{"lo0",0x8008,1,0x81a8}};std::vector<NetRoute> routes;
        // SceNetPs 3.74 per-thread records (list 0x810317d4+0x18, created on first use by 0x810002c0), keyed by the
        // thread's GUID: +0x50 is the value global control 0x20000019 sets.
        std::map<int,uint32_t> thread_flags;
        // SceNetPs 3.74 global events (0x810332e8 + 0x68, stride 0x38).
        struct Event {std::optional<uint32_t> callback;uint64_t pending=0;};
        std::array<Event,3> events{};
        uint32_t event_word=0; // Shared across callbacks at 0x810332e8 + 0x60.
        // SceNetPs 3.74 BSS block 0x8103320c, read and cleared by global control 0x22.
        // Word 3 of each process's SceNetPs record (0x81000b7c), which 0x81000c78 creates with the process.
        std::map<int,uint32_t> process_words;
        std::array<uint8_t,0x44> control_report{};};
    NetStack net;
    // IoFileMgr 3.74 event objects: mount events (event mask = flags & 0x333) and error events (mask 0, user info pointer).
    struct MountEvent {uint32_t mount,mask;std::vector<int> callbacks;uint32_t error_info=0;};
    std::map<int,MountEvent> mount_events;
    uint32_t motion_state=0;
    uint16_t motion_device_info_id=0; // SceMotion 3.74 BSS at 0x81011ba4
    // `caller_result` is the waiting caller's r0 once module_start returns (zero for a system
    // module load, the module UID for an open by path). A system-module request loads
    // `remaining` in order with the same argument bytes before the caller resumes.
    struct ModuleStart {std::size_t module=0;int caller=0;uint32_t result_address=0,caller_result=0;
        uint32_t system_id=0;bool system=false,return_uid=false;std::vector<std::size_t> remaining;std::vector<uint8_t> arguments;
        // The thread runs module_stop; the module unloads when it returns, unless `keep`. `stop_status` is the last such return.
        bool stopping=false,keep=false;uint32_t stop_status=0;
        bool dialog=false;}; // the request carries ModuleMgr flag 0x10, see dialog_modules
    std::map<int,ModuleStart> module_starts;
    // Process that loaded a module through sceKernelLoadModule (ModuleMgr object +0x1c), by module index.
    std::map<std::size_t,int> module_loader_process;
    // Modules loaded with ModuleMgr flag 0x10 (attribute bit 0, 0x81001568), by module index: their start and stop threads
    // use the common dialog partition.
    std::set<std::size_t> dialog_modules;
    // SceSysmodule 3.74 IDs whose whole module list is prepared, in load order, with the
    // process reference count of the ID.
    std::map<uint32_t,SystemModule> system_modules;
    // D33: original firmware paths of prepared modules (device form, e.g. vs0:sys/external/x.suprx).
    // Demand modules are outside the process preload set and stay mapped, without a UID or
    // linked exports, until an original open names their path or a system load names their ID.
    std::map<std::size_t,ModulePath> module_paths;
    std::map<int,LwWaiter> lw_waiters;uint64_t lw_sequence=0;
    // Threads blocked on a semaphore; `granted` marks tokens a signal already handed over.
    // A timed wait keeps the user timeout address and its absolute deadline in system-time microseconds.
    struct SemaWaiter {int sema;uint32_t need;bool callbacks,granted;uint64_t sequence;uint32_t timeout_address=0;uint64_t deadline=0;bool expired=false;uint32_t remaining=0;};
    std::map<int,SemaWaiter> sema_waiters;
    // ThreadMgr 3.74 mutex waiters (wait type 0x40). The queue position is fixed when the thread queues: by
    // priority then arrival with attribute 0x2000 (0x810100f8), arrival otherwise.
    struct MutexWaiter {int mutex;uint32_t count;int priority;uint64_t sequence;uint32_t timeout_address=0;uint64_t deadline=0;
        bool granted=false,expired=false;uint32_t remaining=0;};
    std::map<int,MutexWaiter> mutex_waiters;
    // ThreadMgr 3.74 condition variables bound to a mutex (core 0x810200c4); waiters queue by priority then arrival with
    // attribute 0x2000, arrival otherwise. A signalled or expired waiter re-takes the mutex with count 1 and no timeout
    // (0x8100ec00) before it returns 0 or 0x80028005; `relocking` marks that second phase.
    struct Cond {std::string name;uint32_t attributes;int mutex;uint32_t process;};
    std::map<int,Cond> conds;
    struct CondWaiter {int cond;int priority;uint64_t sequence;uint32_t timeout_address=0;uint64_t deadline=0;
        bool signalled=false,expired=false,relocking=false;uint32_t remaining=0;};
    std::map<int,CondWaiter> cond_waiters;
    std::map<uint32_t,LwCond> lwconds;
    struct MessagePipe {
        std::string name;
        uint32_t type,attributes,creator,caller;
        std::vector<uint8_t> buffer;
        uint32_t used=0;
        uint32_t opens=0; // SysMem open count, byte obj[13]
        uint32_t head=0;  // ring read offset (ThreadMgr obj+0x40 relative to the base)
    };
    std::map<int,MessagePipe> message_pipes;
    // ThreadMgr 3.74 receivers queued on a pipe (wait type 0x40000, core 0x8101456c): the vectors, the position reached,
    // the bytes still wanted and the user size pointer the senders update. Order: arrival, or priority with attribute 0x2.
    struct PipeReceiver {int pipe;uint32_t mode;std::vector<std::pair<uint32_t,uint32_t>> parts;uint32_t total,remaining;
        uint32_t result_address;int priority;uint64_t sequence;uint32_t timeout_address=0;uint64_t deadline=0;
        size_t index=0;uint32_t offset=0;bool woken=false,expired=false;uint32_t left=0;
        // The CB variant (0x8101533c with cb=1): a callback notification takes the receiver off the queue (0x800280a2);
        // it runs its callbacks and re-enters the receive against the same absolute deadline.
        bool callbacks=false,callback_woken=false;int process=1;};
    std::map<int,PipeReceiver> pipe_receivers;
    std::set<int> semaphore_creators; // direct UIDs in the selected process
    // Process handles from sceKernelOpenMsgPipe: handle -> the creator's UID of the same object.
    std::map<int,int> message_pipe_handles;
    std::map<int,int> semaphore_handles; // sceKernelOpenSema handle -> creator UID
    std::map<int,int> event_flag_handles; // sceKernelOpenEventFlag handle -> creator UID
    std::map<int,int> mutex_handles; // sceKernelOpenMutex handle -> creator UID
    uint32_t pipe_bytes=0;
    struct EventWait {int thread;uint32_t bits,mode,output;uint32_t timeout_address=0;uint64_t deadline=0;bool callbacks=false;};
    // A CB waiter blocks with its PC on the import stub: thread -> the status its ended wait returns there.
    std::map<int,uint32_t> event_ended;
    // ThreadMgr 3.74 0x810047b0 with callbacks: a delay keeps its deadline while notified callbacks run.
    struct CallbackDelay {uint64_t deadline;bool notified=false;};
    std::map<int,CallbackDelay> delay_waits;
    // ThreadMgr 3.74 thread signals: the pending bit 0x10 and the waiters (true once a send ended the wait).
    std::set<int> pending_signals;
    std::map<int,bool> signal_waits;
    struct EventFlag {std::string name;uint32_t attributes,initial,pattern,creator;std::vector<EventWait> waiting{};uint32_t opens=0;
        int holder=0;}; // the thread whose wait on a single-waiter flag expired at once: it keeps the flag until it ends
    std::map<int,EventFlag> event_flags;
    // A ThreadMgr simple event carries a 64-bit payload. It is not a
    // bit-pattern EventFlag and is addressed through a distinct UID.
    struct SimpleEvent {std::string name;uint32_t attributes,creator,events;uint64_t data;bool io=false;}; // io: an IoFileMgr request
    std::map<int,SimpleEvent> simple_events;
    // ThreadMgr 3.74 timer: accumulated microseconds plus the running span.
    struct TimerEvent {uint32_t type,repeat;uint64_t interval,deadline;};
    struct TimerWait {int thread;uint32_t pattern_out,data_out;};
    struct Timer {
        std::string name;uint32_t attributes;bool running=false;uint64_t accumulated=0,started=0;
        std::optional<TimerEvent> event;std::vector<int> callbacks;
        bool signaled=false;
        std::optional<TimerWait> wait;
    };
    std::map<int,Timer> timers;
    // ThreadMgr 3.74 binds a callback to its creating thread; CB semaphore waits deliver notifications.
    struct Callback {std::string name;uint32_t function,argument;int thread;uint32_t notify_count=0;
        uint32_t notify_argument=0;
        uint32_t notify_id=0xffffffffu;
        bool keyboard_enum_hint=false,keyboard_read_hint=false;
        uint32_t power_mask=0,power_pending=0;};
    // Hid 3.74 0x81003480 scans at most eight slots. No host HID attached.
    std::array<std::optional<uint32_t>,8> keyboards{};
    // The processes that keep keyboard reports from the others (byte 0x191 of the record 0x81004218 creates, clear at first).
    std::set<int> keyboard_intercept;
    std::map<int,Callback> callbacks;
    // Thread event handlers in registration order; thread 0x10027 names every user thread of the process.
    struct ThreadEventHandler {int pid;uint32_t thread,mask,function,argument;};
    std::map<int,ThreadEventHandler> thread_event_handlers;
    // RegMgr 3.74 keeps 16 notification slots holding a callback GUID and up to five watched categories.
    // An empty category is RegMgr's watch-everything marker (0xfffe) set when a slot starts with no category.
    struct RegistryCallback {int callback;std::vector<std::string> categories;bool started=false;};
    std::array<std::optional<RegistryCallback>,16> registry_callbacks;
    // The guest pixels, pitch and color conversion of the composed panel image (see compose_panel).
    // `scanout` follows the source when somebody reads it (unpack_scanout).
    struct PanelImage {std::vector<uint8_t> source;uint32_t pitch=0,mask=0,width=0,height=0;bool unpacked=true;} panel_image;
};

// SceTouch 3.74 handles the Display vblank sub-interrupt (0x810004f5, interrupt 8) by asking Syscon for one panel report,
// and 0x8100179c stores it in both rings of every process whether or not a finger is down. Consumers rely on that: libpaf
// 0x81045340 drops the contacts of a panel whose newest timestamp advanced by 200 ms or more between two reads. Brings the
// rings up to the vblank before now; a process also receives the empty frames that precede its start.
void sample_touch_panels(KernelObjects&,uint64_t now);
void select_console_model(KernelObjects&,std::string_view name);
// SceAvcodec audio decoder calls (src/audiodec.cpp); false for a call that is not implemented.
void resume_light_wait(Machine&,Thread&); // before a thread that a light condition woke runs
bool audiodec_service(Machine&,uint32_t nid,uint32_t pid,const uint32_t* arguments,uint32_t& result);
bool ngs_service(Machine&,uint32_t nid,uint32_t pid,const uint32_t* arguments,uint32_t& result);
// SceAvcodec H.264 decoder and SceCodecEngineWrapper calls (src/videodec.cpp); false for a call that is not implemented.
bool videodec_service(Machine&,uint32_t nid,uint32_t pid,const uint32_t* arguments,uint32_t& result);
// Whether the range lies in one allocation of a block that the process handed over to the codecs.
bool is_codec_memory(const KernelObjects::Process&,uint32_t address,uint32_t size);

// Single pointer in the host window. The region where it goes down keeps the contact until it is lifted.
struct FrontPointer {
    bool down=false;
    uint8_t id=0;
    void release(KernelObjects&,uint64_t);
    void update(KernelObjects&,uint64_t,bool press,int x,int y,int width,int height);
};

// Loads the initial CPU image or a new inactive process. No scheduler,
// foreground or AppMgr transition is implied by successful staging.
void stage_process_image(Machine&,int pid,void(*load)(Machine&));
void register_process_image(Machine&,const char* path,KernelObjects::ImageLoader);
void stage_process_image_by_path(Machine&,int pid,const std::string& path);

void initialize_application_info(Machine&,const char*,const char*,uint32_t,uint32_t,uint32_t,const uint8_t*,uint32_t);
// Only the scheduler selects a registered child for preload. Staging
// still excludes all threads and never schedules guest or device work.
class ProcessMemoryScope {
    Machine& machine;
    KernelObjects::AddressSpace& space;
public:
    enum class Access {staging,preload};
    ProcessMemoryScope(Machine&,int pid,Access access=Access::staging);
    ~ProcessMemoryScope();
    ProcessMemoryScope(const ProcessMemoryScope&)=delete;
    ProcessMemoryScope& operator=(const ProcessMemoryScope&)=delete;
};
}
