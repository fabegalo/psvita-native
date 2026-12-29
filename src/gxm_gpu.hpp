#pragma once
#include <psvn/runtime.hpp>
#include <algorithm>
#include <array>
#include <cstring>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <type_traits>
#include <vector>

// The optional GPU renderer (D49). It draws from the same guest state as the software renderer: gxm_render.cpp checks
// a draw, describes it here, and rasterises it itself when the GPU renderer declines it.
namespace psvn {
class GpuRenderer;
// What the GPU renderer knows of a memory region, by 4 KiB page: whether a surface it drew is newer than the bytes,
// whether something was made from the bytes, and when a page last changed under such a watch.
struct GpuPages {
    static constexpr uint8_t newer=1,watched=2;
    std::weak_ptr<GpuRenderer> renderer;
    uint8_t* data;
    std::vector<uint8_t> flags;
    std::vector<uint64_t> written;
    GpuPages(std::weak_ptr<GpuRenderer> from,uint8_t* bytes,size_t size):renderer(std::move(from)),data(bytes),flags((size+4095)/4096),written(flags.size()){}
    GpuPages(const GpuPages&)=delete;
    GpuPages& operator=(const GpuPages&)=delete;
    ~GpuPages();
};
// A byte range of one region.
struct GpuRange {GpuPages* pages=nullptr;size_t first=0,last=0;
    bool overlaps(const GpuRange& other) const {return pages==other.pages&&first<other.last&&other.first<last;}
    const uint8_t* host() const {return pages->data+first;}
};
struct GpuTexture;
struct GpuScene;
// Pixels before (x,y) of a surface of row-major tiles of 32x32 pixels, and the pixels that a surface spans.
// shortcut (inferred, not hardware-verified): the pixels of a tile are row-major too.
inline size_t tiled_pixel(size_t x,size_t y,size_t stride){return (y/32*(stride/32)+x/32)*1024+y%32*32+x%32;}
inline size_t surface_pixels(size_t width,size_t height,size_t stride,bool tiled){
    return tiled?((height-1)/32*(stride/32)+(width+31)/32)*1024:stride*(height-1)+width;
}
// Copies rows of a surface to linear rows of its width, or back.
template<bool back> void surface_rows(std::conditional_t<back,uint8_t,const uint8_t>* surface,std::conditional_t<back,const uint8_t,uint8_t>* rows,
                                      size_t width,size_t first,size_t last,size_t stride,size_t bytes,bool tiled){
    const size_t step=tiled?32:width;
    for(size_t y=first;y<last;y++)for(size_t x=0;x<width;x+=step){
        auto* const at=surface+bytes*(tiled?tiled_pixel(x,y,stride):y*stride);auto* const row=rows+bytes*(y*width+x);
        const size_t size=bytes*std::min(step,width-x);
        if constexpr(back)std::memcpy(at,row,size);else std::memcpy(row,at,size);
    }
}
// One texture as the software renderer understands it, with what it takes to fill an image.
struct GpuTextureSource {
    enum Format {rgba8,bc1,bc2,bc3,rgba16f,r32f} format=rgba8;
    uint32_t width=0,height=0,levels=1,faces=1;
    std::array<uint8_t,4> order{0,1,2,3}; // which stored component each of R, G, B and A reads; 4 one, 5 zero
    bool linear=false,mixed=false,repeat_u=false,repeat_v=false,red_only=false,depth24=false,depth16=false,nearest_level=false;
    float bias=0,least=0;
    std::vector<GpuRange> ranges;
    // The first texel and bytes per row of one plain linear or tiled level; without a pitch no surface can match the
    // texture.
    const uint8_t* first=nullptr;uint32_t pitch=0;bool tiled=false;
    std::function<void(uint32_t face,uint32_t level,uint8_t* to)> fill;
};
struct GpuAttribute {const uint8_t* data;size_t bytes;uint32_t stride,reg,components,size,format;bool instanced,used;};
struct GpuDraw {
    const Gxm::ShaderPrimary* vertex=nullptr;const Gxm::ShaderPrimary* fragment=nullptr; // no fragment program: depth and stencil only
    std::span<const uint32_t> vertex_uniforms,fragment_uniforms;std::array<std::span<const uint8_t>,14> vertex_buffers; // each on 16 bytes after the one before
    std::array<uint8_t,10> routes{};                         // the varying slot each fragment TEXCOORD reads
    std::array<GpuTexture*,16> fragment_textures{},vertex_textures{};
    std::vector<GpuAttribute> attributes;
    uint32_t primitive=0,line_width=1;const uint8_t* indices=nullptr;bool wide=false;uint32_t count=0,per_instance=0,lowest=0,highest=0;
    uint32_t cull=0;bool depth=false,depth_write=false,stencil=false;uint32_t depth_func=7;
    std::array<uint32_t,2> stencil_words{};std::array<uint8_t,2> stencil_refs{}; // front, back
    bool mixed_depth=false; // the back has other depth state
    int bias_factor=0,bias_units=0;
    std::array<double,6> viewport{};                         // x, y and z offset and scale
    bool blended=false,keep_alpha=false,colorless=false;uint32_t blend=0;
    int clip_x0=0,clip_y0=0,clip_x1=0,clip_y1=0;             // inclusive
};
struct GpuSceneInfo {uint32_t target_width=0,target_height=0,depth_control=0,depth_word=0;float background_depth=1;uint8_t background_stencil=0;
    GpuRange color,depth;};

class GpuRenderer {
public:
    // Empty, with the reason, when this host has no usable Vulkan 1.3 device.
    static std::shared_ptr<GpuRenderer> create(std::string& reason,bool validate=false);
    virtual ~GpuRenderer()=default;
    virtual const std::string& device() const=0;
    // Guest code or a service reaches these bytes: bring newer surfaces back and note the change of watched pages.
    virtual void access(GpuPages& pages,size_t offset,size_t size,bool write)=0;
    virtual void forget(GpuPages& pages)=0;
    // The draws so far may read guest memory until their scene ends; after this they do not. A failure waits for the next draw.
    virtual void settle()=0;
    // The cached image of a texture; `describe` runs when it is unknown or its bytes changed.
    using TextureKey=std::array<uint64_t,5>;
    virtual GpuTexture* texture(Machine& m,const TextureKey& key,const std::function<GpuTextureSource()>& describe)=0;
    virtual std::shared_ptr<GpuScene> begin(Machine& m,Gxm::Context& context,const GpuSceneInfo& info)=0;
    // Starts from this depth instead of the background: host values, or none for what an earlier scene stored there.
    virtual bool load_depth(GpuScene& scene,const Gxm::Context* context,const std::vector<uint8_t>* stencil)=0;
    // False, with the reason, when only the software renderer can do this draw.
    virtual bool draw(Machine& m,Gxm::Context& context,const GpuDraw& draw,std::string& reason)=0;
    // Moves the scene's samples, depth and stencil to the host, where the software renderer continues.
    virtual void leave(Machine& m,Gxm::Context& context,std::vector<uint8_t>& stencil)=0;
    virtual void end(Machine& m,Gxm::Context& context,bool store_depth)=0;
    bool compressed=false; // samples BC1-3
    uint64_t draws=0,declined=0,readbacks=0,uploads=0,pipelines=0;
    std::string first_declined;
};
// runtime.cpp: the region behind guest bytes, without reading surfaces back, and the bytes prepared code may reach
// without asking again.
GpuRange gpu_range(Machine& m,uint32_t address,uint32_t size);
// An access to these bytes of a region; true when a GpuPeek only asks where they are.
bool gpu_access(Machine& m,Region& region,uint32_t address,size_t offset,uint32_t size,bool write);
void gpu_forget_cached(Machine& m,const uint8_t* first,const uint8_t* last,bool reads);
// Lets `ptr` hand out bytes without reading surfaces back, and collects the ranges it was asked for, but for the
// skipped addresses.
struct GpuPeek {
    Machine& machine;std::vector<GpuRange> ranges;uint32_t skip,skip_size;
    explicit GpuPeek(Machine& m,uint32_t skip_address=0,uint32_t skip_bytes=0);
    ~GpuPeek();
    GpuPeek(const GpuPeek&)=delete;
    GpuPeek& operator=(const GpuPeek&)=delete;
    void add(GpuPages& pages,uint32_t address,size_t offset,size_t size);
};
}
