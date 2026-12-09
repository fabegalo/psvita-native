#pragma once
#include <array>
#include <cstdint>
#include <map>
#include <set>
#include <span>
#include <vector>

namespace psvn {
struct Machine;
struct Cpu;
struct Import;
struct Gxm {
    struct ShaderPrimary {
        std::span<const uint8_t> gxp;
        uint16_t primary, secondary, output;
        void (*execute)(std::span<uint32_t>,std::span<const uint32_t>,std::span<uint32_t>);
    };
    std::vector<ShaderPrimary> shaders;
    void run_shader_primary(std::span<const uint8_t> gxp,std::span<uint32_t> primary,
                            std::span<const uint32_t> secondary,std::span<uint32_t> output) const;
    enum class MemoryKind {data,vertex_usse,fragment_usse};
    struct Range {uint32_t base,size;};
    struct Mapping {uint32_t size,attributes;MemoryKind kind=MemoryKind::data;uint32_t offset=0;};
    struct Context {std::array<Range,5> buffers;uint32_t target=0;};
    struct RenderTarget {uint32_t width,height,scenes,driver_size;int driver_block;};
    bool initialized=false;
    std::array<uint32_t,5> parameters{};
    uint32_t parameter_buffer=0;
    std::map<uint32_t,Mapping> mappings;
    std::map<uint32_t,Context> contexts;
    std::map<uint32_t,RenderTarget> render_targets;
    std::set<uint32_t> sync_objects;
    uint32_t next_sync_object=0;
    uint64_t fills=0,copies=0,pixels=0,finishes=0;
    uint32_t service(Machine&,Cpu&,const Import&);
    bool mapped(uint32_t address,uint32_t size,uint32_t attributes) const;
    bool pins(uint32_t address,uint32_t size) const;
};
uint16_t usse_pack_f16(uint32_t bits);
uint32_t usse_mul_one(uint32_t bits);
}
