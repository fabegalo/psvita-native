#pragma once
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace psvn {
struct KernelObjects {
    struct Process {std::optional<std::string> app_name;};
    std::map<int,Process> processes{{1,{}}};
    std::map<int,int> thread_process{{1,1}};
    uint32_t motion_state=0;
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
