#pragma once
#include <cstdint>
#include <array>
#include <cstddef>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace psvn {
struct Cpu;
enum class StartupContext;
struct KernelObjects {
    explicit KernelObjects(StartupContext context);
    const StartupContext startup_context;
    struct NativeBatch {std::size_t module;Cpu* cpu;uint64_t before;};
    std::optional<NativeBatch> native_batch;
    struct Process {std::optional<std::string> app_name;int extra_tty=-1;std::optional<uint64_t> auth_id;std::optional<std::array<uint8_t,32>> capability;uint32_t power_locks=0,power_suspend_locks=0;std::optional<uint64_t> pending_power_activity;};
    std::map<int,Process> processes{{1,{}}};
    // D6's initial virtual console: model_info 0x10100, original OLED panel, no alternate panel/connector flags.
    uint8_t panel_hardware_flags=0;
    uint32_t model_info=0x10100;
    // KBL parameter DIP switches (offset 0x60, 256 bits). Retail profile: all clear.
    std::array<uint32_t,8> dip_switches{};
    // Syscon hardware-info bit 7: D6's retail consumer unit is not an IDU (kiosk) unit. Other bits are unmodeled.
    bool idu_mode=false;
    // D10 console registry: integer values by full key path, loaded from the persistent store.
    std::map<std::string,uint32_t> registry;
    std::optional<std::string> registry_store;
    std::map<uint32_t,std::string> registry_parameters;
    std::map<int,int> thread_process{{1,1}};
    uint32_t power_locks=0;
    uint32_t power_switch_mode=0;
    std::optional<uint32_t> wakeup_factor;
    // ScePower 3.74 clears all eight slots at initialization; callback configuration is unsupported.
    std::array<std::optional<uint64_t>,8> pending_idle_activity;
    uint64_t power_ticks=0;
    struct RtcAlarm {uint64_t tick;uint32_t mode,syscon_counter;};
    std::optional<RtcAlarm> rtc_alarm;
    uint32_t motion_state=0;
    struct ModuleStart {std::size_t module;int caller;uint32_t result_address;};
    std::map<int,ModuleStart> module_starts;
    struct LwCond {std::string name;uint32_t attributes,mutex_work,mutex_uid,uid;};
    std::map<uint32_t,LwCond> lwconds;
    struct MessagePipe {
        std::string name;
        uint32_t type,attributes,creator,caller;
        std::vector<uint8_t> buffer;
        uint32_t used=0;
    };
    std::map<int,MessagePipe> message_pipes;
    uint32_t pipe_bytes=0;
    struct EventFlag {std::string name;uint32_t attributes,initial,pattern;};
    std::map<int,EventFlag> event_flags;
};
}
