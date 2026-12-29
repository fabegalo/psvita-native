#pragma once
#include <psvn/usse.hpp>
#include <array>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <set>
#include <span>
#include <string>
#include <vector>

namespace psvn {
struct Machine;
struct GpuScene;
struct Cpu;
struct Import;
struct Gxm {
    struct ShaderPrimary {
        std::span<const uint8_t> gxp;
        uint16_t primary, secondary, output;
        void (*execute)(std::span<uint32_t>,std::span<const uint32_t>,std::span<uint32_t>);
        // Fragment result lanes (bit k: F16x4 lane k) the program leaves undefined.
        uint8_t undefined_lanes=0;
        std::span<const uint8_t> vulkan{}; // the same program for the GPU renderer (scripts/spirv.py), or none
    };
    std::vector<ShaderPrimary> shaders;
    // GXP images found in the prepared modules whose offline lowering stopped.
    struct BlockedShader {std::span<const uint8_t> gxp;const char* reason;};
    std::vector<BlockedShader> blocked;
    const ShaderPrimary& prepared(std::span<const uint8_t> gxp) const;
    void run_shader_primary(std::span<const uint8_t> gxp,std::span<uint32_t> primary,
                            std::span<const uint32_t> secondary,std::span<uint32_t> output) const;
    enum class MemoryKind {data,vertex_usse,fragment_usse};
    struct Range {uint32_t base,size;};
    struct Mapping {uint32_t size,attributes;MemoryKind kind=MemoryKind::data;uint32_t offset=0;};
    // A scene's color surface: linear or tiled pixels at data, stride in pixels. A8B8G8R8 uses 4
    // bytes; F16F16F16F16 uses 8 with `swizzle` (SceGxmColorSwizzle4Mode) ordering halves.
    // The software renderer draws a tiled one in `rows`, which EndScene puts back.
    // Scene depth: one F32 per render-target pixel, kept on the host and filled with the
    // depth stencil surface's background depth on first use. shortcut (inferred, not
    // hardware-verified): without force load or store the scene neither reads nor
    // writes the surface's depth memory.
    struct Context {std::array<Range,5> buffers;uint32_t target=0;uint32_t color=0,stride=0,width=0,height=0;
        uint32_t pixel_bytes=4,swizzle=0;bool multisampled=false,tiled=false;std::vector<uint32_t> samples;std::vector<uint8_t> rows;std::vector<float> depth;float background_depth=1.0f;bool depth_ready=false;uint32_t left=0,top=0;
        std::shared_ptr<GpuScene> gpu{};}; // set while the GPU renderer (D49) holds the scene instead of samples and depth
    struct RenderTarget {uint32_t width,height,scenes,driver_size;int driver_block;uint32_t msaa=0;};
    bool initialized=false;
    std::array<uint32_t,5> parameters{};
    uint32_t parameter_buffer=0;
    uint32_t notification_buffer=0;
    // Keyed by CPU address. Each kind is its own GPU heap, so one block may appear once per kind.
    std::multimap<uint32_t,Mapping> mappings;
    std::map<uint32_t,Context> contexts;
    std::map<uint32_t,RenderTarget> render_targets;
    std::set<uint32_t> sync_objects;
    uint32_t next_sync_object=0;
    uint64_t fills=0,copies=0,pixels=0,finishes=0;
    uint64_t scenes=0,draws=0,vertices=0,fragments=0,displayed=0;
    uint64_t draw_host_microseconds=0; // host time spent rasterising draws (diagnostics only)
    // Display queue: one guest thread runs the application's callback for each entry in order.
    struct DisplayEntry {uint32_t slot,old_sync,new_sync;};
    std::deque<DisplayEntry> display_queue;
    std::vector<int> display_waiters;
    int display_thread=0;uint32_t display_slots=0;unsigned display_next=0;bool display_busy=false;
    uint32_t service(Machine&,Cpu&,const Import&);
    bool mapped(uint32_t address,uint32_t size,uint32_t attributes) const;
    // What still uses part of the range, for a stop's evidence; empty when nothing does.
    std::string pinned_by(uint32_t address,uint32_t size) const;
    bool pins(uint32_t address,uint32_t size) const {return !pinned_by(address,size).empty();}
};
uint32_t usse_mul_one(uint32_t bits);
}
