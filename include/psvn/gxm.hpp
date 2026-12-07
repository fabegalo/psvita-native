#pragma once
#include <array>
#include <cstdint>
#include <map>

namespace psvn {
struct Machine;
struct Cpu;
struct Import;
struct Gxm {
    struct Mapping {uint32_t size,attributes;};
    bool initialized=false;
    std::array<uint32_t,5> parameters{};
    uint32_t parameter_buffer=0;
    std::map<uint32_t,Mapping> mappings;
    uint64_t fills=0,copies=0,pixels=0,finishes=0;
    uint32_t service(Machine&,Cpu&,const Import&);
    bool mapped(uint32_t address,uint32_t size,uint32_t attributes) const;
};
}
