#pragma once
#include <cstdint>
#include <array>
#include <cstddef>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>
#include "storage.hpp"
#include <psvn/runtime.hpp>

namespace psvn {
class ProcessMemoryScope;
struct KernelObjects {
    explicit KernelObjects(StartupContext context);
    const StartupContext startup_context;
    struct NativeBatch {std::size_t module;Cpu* cpu;uint64_t before;};
    std::optional<NativeBatch> native_batch;
    struct SystemModule {uint32_t flags=0;std::vector<std::size_t> modules;uint32_t references=0;};
    struct ModulePath {std::string path;bool demand=false;};
    // D4: an image owns the mappings and the AOT routes that refer to them.
    // Machine holds the selected image so native code needs no extra lookup.
    struct LwCond {std::string name;uint32_t attributes,mutex_work,mutex_uid,uid;};
    // Threads blocked on an lwcond (cond_uid set) or on an lwmutex handoff (cond_uid 0), with the saved lock count.
    struct LwWaiter {
        uint32_t cond_uid,mutex_work,count;uint64_t sequence;
        uint32_t timeout_address=0,remaining=0;uint64_t deadline=0;bool expired=false;
    };
    struct AddressSpace {
        std::vector<Region> memory;
        std::array<size_t,4> recent_regions{};
        std::map<int,std::pair<uint32_t,uint32_t>> blocks;
        uint32_t next_memory=0x90000000,timer_base=0;
        bool exclusive_outstanding=false;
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
        decltype(Machine::service_pages) service_pages;
        size_t service_pages_keys=size_t(-1);
        decltype(Machine::service_host_time) service_host_time;
        decltype(Machine::libkernel_addresses) libkernel_addresses{};
        uint32_t process_param=0;
        int sampling_mode=0;
        ProcessBudget process_budget=ProcessBudget::unspecified;
        std::map<std::size_t,int> module_loader_process;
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
    struct Process {int extra_tty=-1;std::optional<uint64_t> auth_id;std::optional<std::array<uint8_t,32>> capability,attribute;uint32_t power_locks=0,power_suspend_locks=0;std::optional<std::array<uint32_t,4>> power_clocks;std::optional<uint64_t> pending_power_activity;
        std::optional<uint16_t> display_flags;std::optional<std::string> sysroot_title_id;
        // Display 3.74 per-process record, +0x30 in each 0x44-byte plane.
        std::array<std::array<bool,2>,2> submitted_framebuffer{};
        // Display +0x09c4 clears the process record including both heads and planes.
        std::array<std::array<std::array<uint32_t,7>,2>,2> display_frames{};
        std::optional<uint32_t> compiled_sdk; // ProcessMgr 3.74 +0x148, captured from the main process parameter.
        // ProcessMgr 3.74 list at proc+0x2c8, newest first: callbacks notified with the pid when the process object is destroyed.
        std::vector<int> termination_callbacks;
        // SceTouch 3.74 0x8100146e..14bc enables region zero on each panel.
        std::array<uint8_t,2> active_touch_regions{1,1};
        // SceTouch 3.74 clears the process record at 0x81001384.
        uint8_t touch_sampling_mask=0;
        // SceTouch 3.74 rings at +0xa8+port*0x3498: 64 samples of 0xd0 bytes,
        // zeroed with the record. Only host panel frames (D25) advance them.
        struct TouchSample {
            uint64_t timestamp=0;
            uint32_t status=0;
            bool contact=false;
            uint8_t id=0;
            uint16_t x=0,y=0;
        };
        struct TouchRing {std::array<TouchSample,64> samples{};uint32_t next=0;};
        std::array<TouchRing,2> touch_rings{};
        // D36 SceNetPs 3.74 per-process state. Its process-create handler 0x81001a78 adds the node
        // (0x81000c78: socket count at +20, maximum at +32) and the P2P context 0x81028b88
        // (port 3658 in network order, zero key and flags, empty peer list). Exit 0x810019bc drops both.
        struct NetPeer {uint32_t address;uint16_t port,local_port;std::array<uint8_t,16> key{};uint32_t references=1;};
        struct NetContext {uint32_t sockets=0,most_sockets=0;bool limit_checked=false;uint16_t port=0x4a0e;
            std::array<uint8_t,16> key{};uint32_t flags=0;std::vector<NetPeer> peers;};
        std::optional<NetContext> net=NetContext{};
        std::optional<ApplicationInfo> application_info; // immutable launch input
        std::optional<std::string> appmgr_title_id; // AppMgr PID-local record, distinct from Sysroot
        int main_thread=0; // ProcessMgr 3.74 +0x6c
        std::vector<size_t> preload_order;
        uint32_t dialog_lease_limit=0,dialog_leased=0; // ProcessMgr +0x464/+0x468
        std::map<int,uint32_t> dialog_blocks;
        std::set<int> ordinary_threads; // ThreadMgr user stacks and TLS in ordinary process memory
        std::set<int> dialog_threads; // ThreadMgr user stacks and TLS in partition 0x10064
        AddressSpace address_space{};
    };
    std::map<int,Process> processes{{1,{}}};
    // SceTouch 3.74 BSS buffer 0x81009a78: 64 SceTouchData records shared by
    // every caller; fields a sample does not rewrite keep earlier bytes.
    std::array<uint8_t,64*0x90> touch_data_buffer{};
    // D6's initial virtual console: model_info 0x10100, original OLED panel, no alternate panel/connector flags.
    uint8_t panel_hardware_flags=0;
    uint32_t model_info=0x10100;
    // KBL parameter DIP switches (offset 0x60, 256 bits). Retail profile: all clear.
    std::array<uint32_t,8> dip_switches{};
    // KBL parameter QA flags (offset 0x20, 16 bytes), cached by SblSsMgr 3.74 0x81000648. Retail profile: all clear.
    std::array<uint8_t,16> qa_flags{};
    // KBL +0x70, shared by all processes of this logical console.
    std::optional<std::array<uint8_t,16>> open_psid;
    // SceError 3.74 console-wide history format at 0x81002034, present when flag bit 0 is set.
    std::optional<uint32_t> error_history_format;
    // Syscon hardware-info bits 1 and 7. D6 starts with a retail Wi-Fi PCH-1000.
    bool wwan_present=false;
    bool idu_mode=false;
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
    // IoFileMgr's thread-local I/O priority; independent of the CPU scheduler priority.
    std::map<int,uint32_t> io_thread_priorities;
    struct EndWait {int target;uint32_t status;};
    std::map<int,EndWait> thread_end_waits;
    std::set<int> deleted_threads;
    uint32_t power_locks=0;
    uint32_t power_switch_mode=0;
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
        // only on Syscon events (0x81000380/0x81000a60).
        uint32_t status() const {return (battery_present?0x100u:0u)|(external_power?0x1000u:0u);}
    };
    std::optional<PowerState> power_state=PowerState::initial(model_info);
    // ScePower 3.74 module_start 0x810006e6 enables every callback bit;
    // only kernel kscePowerSetCallbackState (0x810007e8) narrows it.
    uint32_t power_callback_enable=0xffffffffu;
    std::optional<uint32_t> wakeup_factor;
    // ScePower 3.74 clears all eight slots before registering callbacks for
    // suspend, dim and display off. Their last activity epochs are independent.
    std::array<std::optional<uint64_t>,8> pending_idle_activity;
    std::array<uint64_t,3> idle_epoch{};
    std::optional<uint64_t> auto_suspend_interval;
    uint64_t power_ticks=0;
    struct RtcAlarm {uint64_t tick;uint32_t mode,syscon_counter;};
    std::optional<RtcAlarm> rtc_alarm;
    std::optional<uint32_t> rtc_callback;
    // D11 console RTC: UTC tick (microseconds since 0001-01-01) at session microsecond 0.
    std::optional<uint64_t> rtc_base_tick;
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
        bool main_started=false;};
    // AppMgr 3.74 0x810127fc: a separate FIFO with four 64-byte notification requests.
    std::deque<std::array<uint32_t,16>> notification_requests;
    std::deque<std::array<uint32_t,16>> shell_events;
    struct RunningApplication {uint32_t id;int pid;std::string name;uint32_t flags;};
    struct Startup {uint32_t entry,priority=0x10000100,stack=0x40000;};
    // Copied syscall inputs survive the return from the native batch. The
    // shell receives the adopted PID before starting the new process.
    struct PathLaunch {int caller;uint32_t pc,nid;std::string path,name;
        int staged_pid=0;std::optional<Startup> startup;size_t slot=0;bool replied=false;
        int activation_caller=0,preload_thread=0;size_t preload_module=0;};
    std::optional<PathLaunch> path_launch;
    // 3.74 bss 0x810818fc. Shell declaration reserves slot 0 directly
    // (0x81003246) without consuming a generation.
    uint32_t application_generation=0;
    std::array<std::optional<Application>,20> applications;
    std::array<std::optional<RunningApplication>,20> running_applications;
    std::optional<uint8_t> bt_boot_configuration;
    // SceBt 3.74 allocates one listener per registering thread, with eight slots per console.
    struct BtListener {int process,thread,uid;uint32_t options,extra;};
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
    struct Overlay {int owner;uint32_t base,pitch,width,height;uint64_t latch;};
    std::array<std::optional<Overlay>,2> pending_overlay,active_overlay,pending_base,active_base;
    std::array<std::optional<int>,2> framebuffer_callback;
    // Ctrl 3.74 remapping-enable byte at 0x81009c70; the retained 16-byte map is not yet modelled.
    bool ctrl_remapping_enabled=false;
    struct CtrlListener {int callback,process;};
    std::array<std::optional<CtrlListener>,16> ctrl_listeners{};
    std::array<std::optional<CtrlListener>,16> bd_rmc_listeners{};
    // D17: AVConfig after the original boot callback phase 0x200, before any display-on request.
    struct AvConfig {
        uint32_t mode,volume_limit;bool display_on=false;
        struct Sound {uint32_t main_volume,speaker_mute,avls;};
        int callback=0;
        uint32_t callback_mask=0;
        std::optional<Sound> sound{};
    };
    std::optional<AvConfig> avconfig;
    // One console-owned shared GXM parameter allocation; opening it from another process is not yet supported.
    struct GxmParameterBuffer {uint32_t base,size;int block,owner;uint32_t references=1;};
    std::optional<GxmParameterBuffer> shared_gxm_parameter_buffer;
    // AppMgr 3.74 slot 0x81083eb4+i*0x1b0. Client entries (+0x70) stay at their
    // creation value -1 because opening a shared framebuffer is not modelled.
    struct SharedFb {uint32_t index,owner;int block;std::optional<std::array<uint8_t,0x40>> render_info{};};
    std::array<std::optional<SharedFb>,2> shared_fb{};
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
        bool executable=false; // D30: SCE or ELF image; listed for getstat, never served as data
    };
    std::map<std::string,SystemFile> sa0,vs0,pd0_data;
    // D43: names of the pd0 installation outside data/; directories end in '/'. Never served.
    std::set<std::string> pd0_entries;
    uint64_t sa0_bytes_read=0,vs0_bytes_read=0,pd0_bytes_read=0;
    struct ReadHandle {const SystemFile* file;uint32_t owner;uint64_t* bytes_read;int64_t position=0;std::optional<uint32_t> priority{};};
    std::map<int,ReadHandle> asset_handles;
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
    // GcAuthMgr 3.74 Adhoc BB224 session context (0x81014b00): 20 of the 64 hardware random bytes SblSsMgr 0xac57f4f0
    // returns at the first AdhocBB224Init; set once per boot, kernel-private.
    std::optional<std::array<uint8_t,20>> gcauth_adhoc_bb224;
    // IoFileMgr 3.74 SceVfsFile objects on ur0: the entry key, file->flags (open flags & 0x4103)
    // and the file position. Descriptors share the kernel handle namespace.
    // registered/locked mirror file[0x27]/file[0x26] of the flock core 0x81003214; locked stays unknown until a lock call succeeds.
    // `device` names the writable mount (ur0 or vd0) that `key` belongs to.
    struct WritableHandle {std::string key;uint32_t flags;uint64_t position=0;uint32_t owner;bool registered=false;std::optional<bool> locked{};std::string device="ur0";
        std::optional<uint32_t> priority{};
        std::string identity() const{return device+':'+key;}};
    std::map<int,WritableHandle> writable_handles;
    // IoFileMgr 3.74 directory descriptors (sceIoDopen) on an exFAT writable mount: the directory's entry key, the exFAT
    // iterator cursor (the next 32-byte slot 0x8100ee4c reads) and the owning process. They share the descriptor namespace.
    struct DirectoryHandle {std::string device,key;uint64_t cursor=0;uint32_t owner;};
    std::map<int,DirectoryHandle> directory_handles;
    // Files removed while open (IoFileMgr 3.74 SCEDEL~ silly rename): identities whose last close deletes the entry.
    std::set<std::string> deferred_removals;
    // D39 FIOS 3.74 overlays (Fios2 0x81000a50): one list ascending by order, a new entry before equal orders; ids
    // come from one counter from 1 and are never reused. dst and src are stored normalised ("dev:" -> "dev:/").
    struct FiosOverlay {uint32_t id;uint8_t type,order;int pid;std::string dst,src;};
    std::vector<FiosOverlay> fios_overlays;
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
    // IoFileMgr 3.74 flock records, one per file identity: the single owner process and its level
    // (0 none, 1 shared, 2 reserved, 3 exclusive). The last close of the file drops the record.
    struct FileLock {uint32_t owner;int level=0;};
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
        uint32_t system_id=0;bool system=false,return_uid=false;std::vector<std::size_t> remaining;std::vector<uint8_t> arguments;};
    std::map<int,ModuleStart> module_starts;
    // Process that loaded a module through sceKernelLoadModule (ModuleMgr object +0x1c), by module index.
    std::map<std::size_t,int> module_loader_process;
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
    struct EventWait {int thread;uint32_t bits,mode,output;uint32_t timeout_address=0;uint64_t deadline=0;};
    struct EventFlag {std::string name;uint32_t attributes,initial,pattern,creator;std::vector<EventWait> waiting{};uint32_t opens=0;};
    std::map<int,EventFlag> event_flags;
    // A ThreadMgr simple event carries a 64-bit payload. It is not a
    // bit-pattern EventFlag and is addressed through a distinct UID.
    struct SimpleEvent {std::string name;uint32_t attributes,creator,events;uint64_t data;};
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
        uint32_t power_mask=0;};
    // Hid 3.74 0x81003480 scans at most eight slots. No host HID attached.
    std::array<std::optional<uint32_t>,8> keyboards{};
    std::map<int,Callback> callbacks;
    // RegMgr 3.74 keeps 16 notification slots holding a callback GUID and up to five watched categories.
    // An empty category is RegMgr's watch-everything marker (0xfffe) set when a slot starts with no category.
    struct RegistryCallback {int callback;std::vector<std::string> categories;bool started=false;};
    std::array<std::optional<RegistryCallback>,16> registry_callbacks;
};

// Single pointer in the host window. A drag cannot cross guest applications.
struct FrontPointer {
    int owner=-1;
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
