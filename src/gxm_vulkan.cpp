#if defined(__GNUC__)||defined(__clang__)
#pragma GCC diagnostic ignored "-Wmissing-field-initializers" // Vulkan structures start with their type only
#endif
#include "gxm_gpu.hpp"
#include "gxm_vulkan_shaders.hpp"
#define VK_NO_PROTOTYPES
#include <vulkan/vulkan_core.h>
#include <algorithm>
#include <atomic>
#include <bit>
#include <cmath>
#include <cstring>
#include <exception>
#include <list>
#include <map>
#include <optional>
#include <thread>
#include <unordered_map>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#undef max
#undef min
#else
#include <dlfcn.h>
#endif

// SceGxm scenes on Vulkan 1.3 (D49). Guest memory stays the only home of guest surfaces: an image drawn here is
// marked newer than its bytes, and whoever reaches those bytes first gets them brought back. All images stay in the
// GENERAL layout and one full barrier separates passes, so no state is tracked per image.
namespace psvn {
namespace {
#define PSVN_VK_GLOBAL(X) X(vkCreateInstance)
#define PSVN_VK_INSTANCE(X) X(vkDestroyInstance) X(vkEnumeratePhysicalDevices) X(vkGetPhysicalDeviceProperties2) \
    X(vkGetPhysicalDeviceFeatures2) X(vkGetPhysicalDeviceMemoryProperties) X(vkGetPhysicalDeviceQueueFamilyProperties) \
    X(vkGetPhysicalDeviceFormatProperties) X(vkEnumerateDeviceExtensionProperties) X(vkCreateDevice) X(vkGetDeviceProcAddr)
#define PSVN_VK_DEVICE(X) X(vkDestroyDevice) X(vkGetDeviceQueue) X(vkDeviceWaitIdle) X(vkAllocateMemory) X(vkFreeMemory) \
    X(vkMapMemory) X(vkCreateBuffer) X(vkDestroyBuffer) X(vkGetBufferMemoryRequirements) X(vkBindBufferMemory) \
    X(vkCreateImage) X(vkDestroyImage) X(vkGetImageMemoryRequirements) X(vkBindImageMemory) X(vkCreateImageView) \
    X(vkDestroyImageView) X(vkCreateSampler) X(vkDestroySampler) X(vkCreateShaderModule) X(vkDestroyShaderModule) \
    X(vkCreateDescriptorSetLayout) X(vkDestroyDescriptorSetLayout) X(vkCreatePipelineLayout) X(vkDestroyPipelineLayout) \
    X(vkCreateGraphicsPipelines) X(vkDestroyPipeline) X(vkCreatePipelineCache) X(vkDestroyPipelineCache) \
    X(vkCreateDescriptorPool) X(vkDestroyDescriptorPool) X(vkResetDescriptorPool) X(vkAllocateDescriptorSets) \
    X(vkUpdateDescriptorSets) X(vkCreateCommandPool) X(vkDestroyCommandPool) X(vkResetCommandPool) \
    X(vkAllocateCommandBuffers) X(vkBeginCommandBuffer) X(vkEndCommandBuffer) X(vkCreateFence) X(vkDestroyFence) \
    X(vkResetFences) X(vkWaitForFences) X(vkGetFenceStatus) X(vkQueueSubmit) X(vkCmdPipelineBarrier) X(vkCmdBeginRendering) \
    X(vkCmdEndRendering) X(vkCmdBindPipeline) X(vkCmdBindDescriptorSets) X(vkCmdBindVertexBuffers) X(vkCmdBindIndexBuffer) \
    X(vkCmdPushConstants) X(vkCmdDraw) X(vkCmdDrawIndexed) X(vkCmdSetViewport) X(vkCmdSetScissor) X(vkCmdSetCullMode) \
    X(vkCmdSetPrimitiveTopology) X(vkCmdSetDepthTestEnable) X(vkCmdSetDepthWriteEnable) X(vkCmdSetDepthCompareOp) \
    X(vkCmdSetStencilTestEnable) X(vkCmdSetStencilOp) X(vkCmdSetStencilCompareMask) X(vkCmdSetStencilWriteMask) \
    X(vkCmdSetStencilReference) X(vkCmdSetDepthBias) X(vkCmdCopyImage) X(vkCmdCopyBufferToImage) X(vkCmdCopyImageToBuffer) \
    X(vkCmdResolveImage) X(vkCmdClearDepthStencilImage)
#define PSVN_VK_MEMBER(name) PFN_##name name=nullptr;

void check(VkResult result,const char* what){
    if(result<0)throw Fault(std::string("Vulkan ")+what+" failed ("+std::to_string(int(result))+")");
}
constexpr VkFormat depth_format=VK_FORMAT_D32_SFLOAT_S8_UINT;
constexpr VkImageAspectFlags depth_aspects=VK_IMAGE_ASPECT_DEPTH_BIT|VK_IMAGE_ASPECT_STENCIL_BIT;
// Descriptor bindings of set 0, shared with scripts/spirv.py.
constexpr uint32_t fragment_uniforms=1,fragment_textures=3,vertex_textures=19,bindings=35; // 0 vertex uniforms, 2 vertex buffer
constexpr uint32_t uniform_range=16384,storage_range=65536;
// The buffers of a draw follow each other in one storage buffer, as buffer_offsets of scripts/spirv.py places them.
constexpr size_t up16(size_t bytes){return (bytes+15)&~size_t(15);}
size_t buffer_bytes(const GpuDraw& draw){size_t all=0;for(const auto& buffer:draw.vertex_buffers)all+=up16(buffer.size());return all;}

struct Block {VkDeviceMemory memory;VkDeviceSize size;uint32_t type;std::map<VkDeviceSize,VkDeviceSize> free;};
struct Placement {Block* block=nullptr;VkDeviceSize offset=0,size=0;};
// `other_view` is the stencil of a depth image, or the plain channels of a drawable color image whose view reorders them.
struct Image {VkImage image=VK_NULL_HANDLE;VkImageView view=VK_NULL_HANDLE,other_view=VK_NULL_HANDLE;Placement memory;VkFormat format{};uint32_t width=0,height=0;};
// Host-visible memory the commands of one submission read or write.
struct Chunk {VkBuffer buffer=VK_NULL_HANDLE;VkDeviceMemory memory=VK_NULL_HANDLE;uint8_t* data=nullptr;VkDeviceSize size=0,used=0;};
struct Slice {Chunk* chunk;VkDeviceSize offset;uint8_t* data;};
struct Batch {
    uint64_t sent=0; // where the recorder submits it
    VkCommandPool pool=VK_NULL_HANDLE;VkCommandBuffer commands=VK_NULL_HANDLE;VkFence fence=VK_NULL_HANDLE;
    std::vector<std::unique_ptr<Chunk>> chunks;
    std::vector<VkDescriptorPool> pools;uint32_t sets_left=0,pools_used=0;
    std::unordered_map<std::string,VkDescriptorSet> sets;
    std::vector<std::function<void()>> garbage;uint64_t serial=0;
};
// A shader as scripts/spirv.py `program` wrote it.
struct Program {
    bool fragment=false,buffer=false;uint32_t units=0,cubes=0,gathers=0,sampled_gathers=0,whole=0;
    std::vector<std::pair<uint32_t,uint32_t>> inputs; // a fragment program's locations and their places in the words
    std::vector<uint32_t> attributes;                 // the first PA register of a vertex program's inputs, by location
    std::vector<uint32_t> words;
    uint32_t id=0;std::map<std::array<uint8_t,10>,VkShaderModule> modules;
};
Program unpack_program(std::span<const uint8_t> bytes){
    size_t at=0;
    auto number=[&]{
        uint32_t value=0;
        for(unsigned shift=0;;shift+=7){
            if(at>=bytes.size()||shift>28)throw Fault("prepared SPIR-V program is damaged");
            const uint8_t byte=bytes[at++];value|=uint32_t(byte&127)<<shift;
            if(byte<128)return value;
        }
    };
    Program p;p.fragment=number();p.units=number();p.cubes=number();p.gathers=number();p.sampled_gathers=number();p.whole=number();
    const uint32_t count=number();
    if(p.fragment)for(uint32_t i=0;i<count;i++){const uint32_t location=number();p.inputs.push_back({location,number()});}
    else{for(uint32_t i=0;i<count;i++)p.attributes.push_back(number());p.buffer=number();}
    p.words={0x07230203,0x00010300,0,number(),0};
    for(uint32_t left=number();left;left--){
        const uint32_t opcode=number(),length=number();
        p.words.push_back(length<<16|opcode);
        for(uint32_t i=1;i<length;i++)p.words.push_back(number());
    }
    if(at!=bytes.size())throw Fault("prepared SPIR-V program is damaged");
    return p;
}
}
struct GpuTexture {
    GpuTextureSource source;Image image;VkSampler sampler=VK_NULL_HANDLE;
    uint64_t synced=0,checked=0,last_use=0;size_t bytes=0;uint32_t id=0;
};
namespace {
// A color surface, or the depth a scene stored, whose image can be newer than guest memory.
struct Surface {
    GpuRange range;bool depth=false,newer=false,multisampled=false;
    uint32_t width=0,height=0,stride=0; // pixels
    uint32_t pixel_bytes=4,swizzle=0;bool tiled=false; // color
    uint32_t control=0,word=0;          // depth: SceGxmDepthStencilSurface words 0 and 4
    Image image;uint64_t synced=0,last_use=0;
    // Its bytes on the way to the host since the end of a scene, once the host has read such a surface before.
    struct Copy {Slice at;size_t batch;uint64_t serial;};
    bool host_reads=false;std::optional<Copy> copied;
    void redrawn(){if(copied){copied.reset();host_reads=true;}} // the copy is old: the next end of a scene makes another
    bool packed() const {return control&0x1000000u;} // depth: S8D24
    bool half() const {return control&0x2000000u;}   // depth: D16
};
}
struct GpuScene {
    GpuSceneInfo info;Surface* color=nullptr;bool has_color=false,multisampled=false;
    Image samples,depth;bool depth_cleared=false,drawn=false,stencil_used=false;
    uint32_t color_width=0,color_height=0,stride=0,pixel_bytes=4,swizzle=0;bool tiled=false;
};
namespace {
// How the bytes of the two color formats order R, G, B and A: the lane each component is stored in.
constexpr std::array<std::array<uint8_t,4>,4> half_positions{{{0,1,2,3},{2,1,0,3},{3,2,1,0},{1,2,3,0}}};

// A host thread that carries out small jobs in the order they were added. The driver's share of a draw is about as long
// as the renderer's own, so the thread that runs the guest leaves it to this one. A job keeps what it needs by value; its
// failure comes back from the next `settle`.
class Recorder {
    struct alignas(16) Head {void(*run)(void*);uint64_t size;};
    static constexpr uint64_t ring_size=1u<<20,share=1u<<14;
    std::unique_ptr<Head[]> ring=std::make_unique<Head[]>(ring_size/sizeof(Head));
    uint64_t written=0,shared=0; // what the adding thread wrote and let the other one see
    alignas(64) std::atomic<uint64_t> given{0};
    alignas(64) std::atomic<uint64_t> done{0};
    std::exception_ptr failure;bool stopping=false;std::thread thread;
    Head* at(uint64_t position){return &ring[size_t(position%ring_size/sizeof(Head))];}
    void work(){
        for(uint64_t position=0;!stopping;){
            given.wait(position,std::memory_order_acquire);
            const uint64_t end=given.load(std::memory_order_acquire);
            while(position<end){
                Head& job=*at(position);
                if(job.run&&!failure)try{job.run(&job+1);}catch(...){failure=std::current_exception();}
                position+=job.size;
            }
            done.store(position,std::memory_order_release);done.notify_all();
        }
    }
    void wait(uint64_t position){for(uint64_t seen=done.load(std::memory_order_acquire);seen<position;seen=done.load(std::memory_order_acquire))done.wait(seen,std::memory_order_acquire);}
    void put(uint64_t size){if(written+size-done.load(std::memory_order_acquire)>ring_size){publish();wait(written+size-ring_size);}}
public:
    Recorder():thread([this]{work();}){}
    ~Recorder(){drain();failure=nullptr;add([this]{stopping=true;});publish();thread.join();}
    template<class Job> void add(Job job){
        static_assert(std::is_trivially_copyable_v<Job>&&alignof(Job)<=alignof(Head)&&sizeof(Job)<share);
        constexpr uint64_t size=sizeof(Head)+(sizeof(Job)+sizeof(Head)-1)/sizeof(Head)*sizeof(Head);
        if(const uint64_t left=ring_size-written%ring_size;left<size){put(left);*at(written)={nullptr,left};written+=left;}
        put(size);
        Head* const head=at(written);
        *head={[](void* data){(*static_cast<Job*>(data))();},size};new(head+1) Job(job);written+=size;
        if(written-shared>=share)publish();
    }
    uint64_t publish(){if(shared!=written){shared=written;given.store(written,std::memory_order_release);given.notify_one();}return written;}
    void drain(){publish();wait(written);}
    void settle(uint64_t position){publish();wait(position);if(failure)std::rethrow_exception(failure);}
    void settle(){settle(written);}
};
class Vulkan final : public GpuRenderer,public std::enable_shared_from_this<Vulkan> {
    PFN_vkGetInstanceProcAddr vkGetInstanceProcAddr=nullptr;
    PSVN_VK_GLOBAL(PSVN_VK_MEMBER) PSVN_VK_INSTANCE(PSVN_VK_MEMBER) PSVN_VK_DEVICE(PSVN_VK_MEMBER)
    void* library=nullptr;VkInstance instance=VK_NULL_HANDLE;VkPhysicalDevice physical=VK_NULL_HANDLE;VkDevice gpu=VK_NULL_HANDLE;
    VkQueue queue=VK_NULL_HANDLE;uint32_t family=0;VkPhysicalDeviceMemoryProperties memory_types{};VkPhysicalDeviceLimits limits{};
    std::string device_name;bool linear_floats=false,sample_shading=false,coarse_strides=false;
    VkDescriptorSetLayout set_layout=VK_NULL_HANDLE;VkPipelineLayout layout=VK_NULL_HANDLE;VkPipelineCache pipeline_cache=VK_NULL_HANDLE;
    std::list<Block> blocks;
    std::vector<std::unique_ptr<Batch>> batches;size_t current=0;bool open=false;
    static constexpr size_t batch_count=8;static constexpr VkDeviceSize chunk_size=8<<20;
    std::vector<std::unique_ptr<Chunk>> spare;
    // Vertices only: the buffer whose zeros feed a program input that no attribute fills.
    Chunk zeros;
    std::unordered_map<const uint8_t*,std::unique_ptr<Program>> programs;std::unordered_map<std::string,VkPipeline> pipeline_table;
    std::map<uint32_t,VkSampler> samplers;
    struct KeyHash {size_t operator()(const TextureKey& k) const {uint64_t h=0;for(auto v:k)h=(h^v)*0x9e3779b97f4a7c15ull,h^=h>>32;return size_t(h);}};
    std::unordered_map<TextureKey,std::unique_ptr<GpuTexture>,KeyHash> textures;size_t texture_bytes=0;uint32_t next_id=1;
    std::list<Surface> surfaces;
    std::vector<Image> depth_pool,sample_pool;
    std::map<std::pair<const uint32_t*,uint32_t>,VkPipeline> passes;std::map<const uint32_t*,VkShaderModule> pass_modules;
    // One counter orders every change of watched bytes and every upload from them.
    uint64_t clock=1,scene_count=0;
    GpuScene* rendering=nullptr; // the scene whose render pass is open
    Surface* touched=nullptr;    // drawn on since its pages' last stamp
    std::vector<std::weak_ptr<GpuScene>> live;
    std::optional<Recorder> recorder;

    // ---- Device ----
    bool connect(std::string& reason,bool validate){
#ifdef _WIN32
        library=LoadLibraryExA("vulkan-1.dll",nullptr,LOAD_LIBRARY_SEARCH_SYSTEM32);
        if(library)vkGetInstanceProcAddr=reinterpret_cast<PFN_vkGetInstanceProcAddr>(reinterpret_cast<void*>(GetProcAddress(HMODULE(library),"vkGetInstanceProcAddr")));
#else
        for(const char* name:{"libvulkan.so.1","libvulkan.1.dylib","libvulkan.dylib","libMoltenVK.dylib"})if((library=dlopen(name,RTLD_NOW|RTLD_LOCAL)))break;
        if(library)vkGetInstanceProcAddr=reinterpret_cast<PFN_vkGetInstanceProcAddr>(dlsym(library,"vkGetInstanceProcAddr"));
#endif
        if(!vkGetInstanceProcAddr){reason="no Vulkan loader is installed";return false;}
#define PSVN_VK_LOAD(name) name=reinterpret_cast<PFN_##name>(vkGetInstanceProcAddr(nullptr,#name));
        PSVN_VK_GLOBAL(PSVN_VK_LOAD)
#undef PSVN_VK_LOAD
        const auto enumerate=reinterpret_cast<PFN_vkEnumerateInstanceExtensionProperties>(vkGetInstanceProcAddr(nullptr,"vkEnumerateInstanceExtensionProperties"));
        if(!vkCreateInstance||!enumerate){reason="the Vulkan loader is incomplete";return false;}
        uint32_t count=0;enumerate(nullptr,&count,nullptr);std::vector<VkExtensionProperties> extensions(count);enumerate(nullptr,&count,extensions.data());
        // MoltenVK is a portability driver, which the loader hides unless it is asked for.
        const bool portable=std::any_of(extensions.begin(),extensions.end(),[](const auto& e){return !std::strcmp(e.extensionName,VK_KHR_PORTABILITY_ENUMERATION_EXTENSION_NAME);});
        const char* const portability=VK_KHR_PORTABILITY_ENUMERATION_EXTENSION_NAME;const char* const layer="VK_LAYER_KHRONOS_validation";
        VkApplicationInfo application{VK_STRUCTURE_TYPE_APPLICATION_INFO};application.pApplicationName="psvita-native";application.apiVersion=VK_API_VERSION_1_3;
        VkInstanceCreateInfo info{VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO};info.pApplicationInfo=&application;
        if(portable){info.flags=VK_INSTANCE_CREATE_ENUMERATE_PORTABILITY_BIT_KHR;info.enabledExtensionCount=1;info.ppEnabledExtensionNames=&portability;}
        if(validate){info.enabledLayerCount=1;info.ppEnabledLayerNames=&layer;}
        if(vkCreateInstance(&info,nullptr,&instance)!=VK_SUCCESS){instance=VK_NULL_HANDLE;reason="no Vulkan 1.3 instance";return false;}
#define PSVN_VK_LOAD(name) if(!(name=reinterpret_cast<PFN_##name>(vkGetInstanceProcAddr(instance,#name)))){reason="the Vulkan loader lacks " #name;return false;}
        PSVN_VK_INSTANCE(PSVN_VK_LOAD)
#undef PSVN_VK_LOAD
        count=0;vkEnumeratePhysicalDevices(instance,&count,nullptr);std::vector<VkPhysicalDevice> devices(count);vkEnumeratePhysicalDevices(instance,&count,devices.data());
        int best=-1;reason="no Vulkan 1.3 device with the needed features";
        for(auto candidate:devices){
            VkPhysicalDeviceProperties2 properties{VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2};vkGetPhysicalDeviceProperties2(candidate,&properties);
            const auto& p=properties.properties;
            if(p.apiVersion<VK_API_VERSION_1_3)continue;
            VkPhysicalDeviceVulkan13Features new_features{VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES};
            VkPhysicalDeviceFeatures2 features{VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2,&new_features};vkGetPhysicalDeviceFeatures2(candidate,&features);
            const auto& f=features.features;
            VkFormatProperties depth{},floats{};vkGetPhysicalDeviceFormatProperties(candidate,depth_format,&depth);
            vkGetPhysicalDeviceFormatProperties(candidate,VK_FORMAT_R32_SFLOAT,&floats);
            constexpr VkFormatFeatureFlags depth_needs=VK_FORMAT_FEATURE_DEPTH_STENCIL_ATTACHMENT_BIT|VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT;
            const VkSampleCountFlags samples=p.limits.framebufferColorSampleCounts&p.limits.framebufferDepthSampleCounts&p.limits.framebufferStencilSampleCounts;
            if(!new_features.dynamicRendering||!f.shaderClipDistance||!f.depthClamp||(depth.optimalTilingFeatures&depth_needs)!=depth_needs||
               !(samples&VK_SAMPLE_COUNT_4_BIT)||p.limits.maxVertexOutputComponents<108||p.limits.maxFragmentInputComponents<104)continue;
            uint32_t families=0;vkGetPhysicalDeviceQueueFamilyProperties(candidate,&families,nullptr);
            std::vector<VkQueueFamilyProperties> queues(families);vkGetPhysicalDeviceQueueFamilyProperties(candidate,&families,queues.data());
            const auto graphics=std::find_if(queues.begin(),queues.end(),[](const auto& q){return q.queueFlags&VK_QUEUE_GRAPHICS_BIT;});
            if(graphics==queues.end())continue;
            const int rank=p.deviceType==VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU?3:p.deviceType==VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU?2:p.deviceType==VK_PHYSICAL_DEVICE_TYPE_CPU?0:1;
            if(rank<=best)continue;
            best=rank;physical=candidate;family=uint32_t(graphics-queues.begin());device_name=p.deviceName;limits=p.limits;
            compressed=f.textureCompressionBC;linear_floats=floats.optimalTilingFeatures&VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT;sample_shading=f.sampleRateShading;
        }
        if(best<0)return false;
        vkGetPhysicalDeviceMemoryProperties(physical,&memory_types);
        count=0;vkEnumerateDeviceExtensionProperties(physical,nullptr,&count,nullptr);extensions.resize(count);vkEnumerateDeviceExtensionProperties(physical,nullptr,&count,extensions.data());
        const char* const subset="VK_KHR_portability_subset";
        const bool needs_subset=std::any_of(extensions.begin(),extensions.end(),[&](const auto& e){return !std::strcmp(e.extensionName,subset);});
        const float priority=1;VkDeviceQueueCreateInfo queue_info{VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO};
        queue_info.queueFamilyIndex=family;queue_info.queueCount=1;queue_info.pQueuePriorities=&priority;
        VkPhysicalDeviceVulkan13Features new_features{VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_3_FEATURES};new_features.dynamicRendering=VK_TRUE;
        VkPhysicalDeviceFeatures2 features{VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2,&new_features};
        features.features.shaderClipDistance=features.features.depthClamp=VK_TRUE;
        features.features.textureCompressionBC=compressed;features.features.sampleRateShading=sample_shading;
        VkDeviceCreateInfo create{VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,&features};create.queueCreateInfoCount=1;create.pQueueCreateInfos=&queue_info;
        coarse_strides=needs_subset;
        if(needs_subset){create.enabledExtensionCount=1;create.ppEnabledExtensionNames=&subset;}
        if(vkCreateDevice(physical,&create,nullptr,&gpu)!=VK_SUCCESS){gpu=VK_NULL_HANDLE;reason="the Vulkan device could not be opened";return false;}
#define PSVN_VK_LOAD(name) if(!(name=reinterpret_cast<PFN_##name>(vkGetDeviceProcAddr(gpu,#name)))){reason="the Vulkan driver lacks " #name;return false;}
        PSVN_VK_DEVICE(PSVN_VK_LOAD)
#undef PSVN_VK_LOAD
        vkGetDeviceQueue(gpu,family,0,&queue);
        std::array<VkDescriptorSetLayoutBinding,bindings> slots{};
        for(uint32_t i=0;i<bindings;i++)slots[i]={i,i<2?VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER_DYNAMIC:i==2?VK_DESCRIPTOR_TYPE_STORAGE_BUFFER_DYNAMIC:VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER,1,
            VkShaderStageFlags(i==fragment_uniforms||(i>=fragment_textures&&i<vertex_textures)?VK_SHADER_STAGE_FRAGMENT_BIT:VK_SHADER_STAGE_VERTEX_BIT),nullptr};
        VkDescriptorSetLayoutCreateInfo set_info{VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO};set_info.bindingCount=bindings;set_info.pBindings=slots.data();
        check(vkCreateDescriptorSetLayout(gpu,&set_info,nullptr,&set_layout),"descriptor layout creation");
        const VkPushConstantRange constants{VK_SHADER_STAGE_VERTEX_BIT,0,24};
        VkPipelineLayoutCreateInfo layout_info{VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO};
        layout_info.setLayoutCount=1;layout_info.pSetLayouts=&set_layout;layout_info.pushConstantRangeCount=1;layout_info.pPushConstantRanges=&constants;
        check(vkCreatePipelineLayout(gpu,&layout_info,nullptr,&layout),"pipeline layout creation");
        VkPipelineCacheCreateInfo cache{VK_STRUCTURE_TYPE_PIPELINE_CACHE_CREATE_INFO};
        check(vkCreatePipelineCache(gpu,&cache,nullptr,&pipeline_cache),"pipeline cache creation");
        for(size_t i=0;i<batch_count;i++){
            auto batch=std::make_unique<Batch>();
            VkCommandPoolCreateInfo pool{VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO};pool.flags=VK_COMMAND_POOL_CREATE_TRANSIENT_BIT;pool.queueFamilyIndex=family;
            check(vkCreateCommandPool(gpu,&pool,nullptr,&batch->pool),"command pool creation");
            VkCommandBufferAllocateInfo allocate{VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO};
            allocate.commandPool=batch->pool;allocate.level=VK_COMMAND_BUFFER_LEVEL_PRIMARY;allocate.commandBufferCount=1;
            check(vkAllocateCommandBuffers(gpu,&allocate,&batch->commands),"command buffer allocation");
            VkFenceCreateInfo fence{VK_STRUCTURE_TYPE_FENCE_CREATE_INFO};fence.flags=VK_FENCE_CREATE_SIGNALED_BIT;
            check(vkCreateFence(gpu,&fence,nullptr,&batch->fence),"fence creation");
            batches.push_back(std::move(batch));
        }
        zeros=make_chunk(storage_range);std::memset(zeros.data,0,storage_range);
        return true;
    }

    // ---- Memory ----
    uint32_t memory_type(uint32_t allowed,VkMemoryPropertyFlags wanted,VkMemoryPropertyFlags preferred){
        for(auto needs:{wanted|preferred,wanted})for(uint32_t i=0;i<memory_types.memoryTypeCount;i++)
            if(allowed>>i&1&&(memory_types.memoryTypes[i].propertyFlags&needs)==needs)return i;
        throw Fault("Vulkan device has no suitable memory type");
    }
    Chunk make_chunk(VkDeviceSize size){
        Chunk c;c.size=size;
        VkBufferCreateInfo info{VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO};info.size=size;
        info.usage=VK_BUFFER_USAGE_VERTEX_BUFFER_BIT|VK_BUFFER_USAGE_INDEX_BUFFER_BIT|VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT|VK_BUFFER_USAGE_STORAGE_BUFFER_BIT|
            VK_BUFFER_USAGE_TRANSFER_SRC_BIT|VK_BUFFER_USAGE_TRANSFER_DST_BIT;
        check(vkCreateBuffer(gpu,&info,nullptr,&c.buffer),"buffer creation");
        VkMemoryRequirements needs;vkGetBufferMemoryRequirements(gpu,c.buffer,&needs);
        VkMemoryAllocateInfo allocate{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};allocate.allocationSize=needs.size;
        // Cached, because the host also reads surfaces back through these buffers.
        allocate.memoryTypeIndex=memory_type(needs.memoryTypeBits,VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT|VK_MEMORY_PROPERTY_HOST_COHERENT_BIT,VK_MEMORY_PROPERTY_HOST_CACHED_BIT);
        check(vkAllocateMemory(gpu,&allocate,nullptr,&c.memory),"buffer memory allocation");
        check(vkBindBufferMemory(gpu,c.buffer,c.memory,0),"buffer memory binding");
        void* data=nullptr;check(vkMapMemory(gpu,c.memory,0,VK_WHOLE_SIZE,0,&data),"buffer mapping");c.data=static_cast<uint8_t*>(data);
        return c;
    }
    void destroy(Chunk& c){vkDestroyBuffer(gpu,c.buffer,nullptr);vkFreeMemory(gpu,c.memory,nullptr);c={};}
    Placement place(const VkMemoryRequirements& needs){
        const uint32_t type=memory_type(needs.memoryTypeBits,VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT,0);
        auto take=[&](Block& block)->std::optional<Placement>{
            for(auto [offset,size]:block.free){
                const VkDeviceSize at=(offset+needs.alignment-1)/needs.alignment*needs.alignment;
                if(at+needs.size>offset+size)continue;
                block.free.erase(offset);
                if(at>offset)block.free[offset]=at-offset;
                if(at+needs.size<offset+size)block.free[at+needs.size]=offset+size-at-needs.size;
                return Placement{&block,at,needs.size};
            }
            return std::nullopt;
        };
        for(auto& block:blocks)if(block.type==type)if(auto found=take(block))return *found;
        VkMemoryAllocateInfo allocate{VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO};allocate.allocationSize=std::max<VkDeviceSize>(needs.size,64<<20);allocate.memoryTypeIndex=type;
        Block block{VK_NULL_HANDLE,allocate.allocationSize,type,{{0,allocate.allocationSize}}};
        check(vkAllocateMemory(gpu,&allocate,nullptr,&block.memory),"image memory allocation");
        blocks.push_back(std::move(block));
        return *take(blocks.back());
    }
    void release(const Placement& p){
        if(!p.block)return;
        auto& free=p.block->free;auto at=free.emplace(p.offset,p.size).first;
        if(auto next=std::next(at);next!=free.end()&&at->first+at->second==next->first){at->second+=next->second;free.erase(next);}
        if(at!=free.begin())if(auto before=std::prev(at);before->first+before->second==at->first){before->second+=at->second;free.erase(at);}
    }
    Image make_image(VkFormat format,uint32_t width,uint32_t height,VkImageUsageFlags usage,VkSampleCountFlagBits samples=VK_SAMPLE_COUNT_1_BIT,
                     uint32_t levels=1,uint32_t faces=1,const std::array<uint8_t,4>& order={0,1,2,3}){
        Image made;made.format=format;made.width=width;made.height=height;
        VkImageCreateInfo info{VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO};info.imageType=VK_IMAGE_TYPE_2D;info.format=format;info.extent={width,height,1};
        info.mipLevels=levels;info.arrayLayers=faces;info.samples=samples;info.usage=usage;if(faces==6)info.flags=VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT;
        check(vkCreateImage(gpu,&info,nullptr,&made.image),"image creation");
        VkMemoryRequirements needs;vkGetImageMemoryRequirements(gpu,made.image,&needs);made.memory=place(needs);
        check(vkBindImageMemory(gpu,made.image,made.memory.block->memory,made.memory.offset),"image memory binding");
        const bool depth=format==depth_format;
        VkImageViewCreateInfo view{VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO};view.image=made.image;view.viewType=faces==6?VK_IMAGE_VIEW_TYPE_CUBE:VK_IMAGE_VIEW_TYPE_2D;view.format=format;
        constexpr VkComponentSwizzle lanes[6]{VK_COMPONENT_SWIZZLE_R,VK_COMPONENT_SWIZZLE_G,VK_COMPONENT_SWIZZLE_B,VK_COMPONENT_SWIZZLE_A,VK_COMPONENT_SWIZZLE_ONE,VK_COMPONENT_SWIZZLE_ZERO};
        if(order!=std::array<uint8_t,4>{0,1,2,3})view.components={lanes[order[0]],lanes[order[1]],lanes[order[2]],lanes[order[3]]};
        view.subresourceRange={VkImageAspectFlags(depth?VK_IMAGE_ASPECT_DEPTH_BIT:VK_IMAGE_ASPECT_COLOR_BIT),0,levels,0,faces};
        check(vkCreateImageView(gpu,&view,nullptr,&made.view),"image view creation");
        if(!depth&&usage&VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT&&order!=std::array<uint8_t,4>{0,1,2,3}){view.components={};check(vkCreateImageView(gpu,&view,nullptr,&made.other_view),"image view creation");}
        if(depth){view.subresourceRange.aspectMask=VK_IMAGE_ASPECT_STENCIL_BIT;check(vkCreateImageView(gpu,&view,nullptr,&made.other_view),"image view creation");}
        pause();
        VkImageMemoryBarrier barrier{VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER};barrier.dstAccessMask=VK_ACCESS_MEMORY_READ_BIT|VK_ACCESS_MEMORY_WRITE_BIT;
        barrier.oldLayout=VK_IMAGE_LAYOUT_UNDEFINED;barrier.newLayout=VK_IMAGE_LAYOUT_GENERAL;barrier.srcQueueFamilyIndex=barrier.dstQueueFamilyIndex=VK_QUEUE_FAMILY_IGNORED;
        barrier.image=made.image;barrier.subresourceRange={VkImageAspectFlags(depth?depth_aspects:VK_IMAGE_ASPECT_COLOR_BIT),0,levels,0,faces};
        record([this,barrier](VkCommandBuffer c){vkCmdPipelineBarrier(c,VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,0,0,nullptr,0,nullptr,1,&barrier);});
        return made;
    }
    Image depth_image(uint32_t width,uint32_t height,bool multisampled){
        return pooled(depth_pool,depth_format,width,height,multisampled,
            VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT|VK_IMAGE_USAGE_SAMPLED_BIT|VK_IMAGE_USAGE_TRANSFER_SRC_BIT|VK_IMAGE_USAGE_TRANSFER_DST_BIT);
    }
    // Attachments that live for one scene. `width` keeps the sample count in its top bit while an image waits here.
    static constexpr uint32_t four_samples=1u<<31;
    Image pooled(std::vector<Image>& pool,VkFormat format,uint32_t width,uint32_t height,bool multisampled,VkImageUsageFlags usage){
        const uint32_t key=width|(multisampled?four_samples:0);
        for(auto& image:pool)if(image.format==format&&image.width==key&&image.height==height){Image found=image;image=pool.back();pool.pop_back();found.width=width;return found;}
        return make_image(format,width,height,usage,multisampled?VK_SAMPLE_COUNT_4_BIT:VK_SAMPLE_COUNT_1_BIT);
    }
    void give_back(std::vector<Image>& pool,Image& image,bool multisampled){
        if(!image.image)return;
        if(pool.size()>=8){retire(pool.front());pool.erase(pool.begin());}
        if(multisampled)image.width|=four_samples;
        pool.push_back(image);image={};
    }
    // Destroys an image once the commands that may use it are done.
    void retire(Image& image){
        if(!image.image)return;
        begin();batches[current]->garbage.push_back([this,old=image]{destroy(old);});image={};
    }
    void destroy(const Image& image){
        vkDestroyImageView(gpu,image.view,nullptr);if(image.other_view)vkDestroyImageView(gpu,image.other_view,nullptr);
        vkDestroyImage(gpu,image.image,nullptr);release(image.memory);
    }

    // ---- Commands ----
    void wait(const Batch& batch){recorder->settle(batch.sent);check(vkWaitForFences(gpu,1,&batch.fence,VK_TRUE,~0ull),"wait");}
    void recycle(Batch& batch){
        wait(batch);
        for(auto& action:batch.garbage)action();
        batch.garbage.clear();batch.sets.clear();batch.serial++;
        for(auto pool:batch.pools)vkResetDescriptorPool(gpu,pool,0);
        batch.pools_used=batch.sets_left=0;
        for(auto& chunk:batch.chunks){
            if(chunk->size==chunk_size&&spare.size()<16){chunk->used=0;spare.push_back(std::move(chunk));}
            else destroy(*chunk);
        }
        batch.chunks.clear();
    }
    // The dynamic state of the pipelines of draws; it holds while one of them stays bound.
    struct Dynamic {
        std::array<float,6> constants{};uint32_t width=0,height=0;std::array<int,4> scissor{};VkCullModeFlags cull=0;VkPrimitiveTopology topology{};
        bool depth=false,depth_write=false,stencil=false;uint32_t depth_func=0;int bias=0;std::array<uint32_t,2> stencil_words{};std::array<uint8_t,2> stencil_refs{};
    };
    // Of the recorder alone: the command buffer it fills, and what that already holds.
    struct Recorded {VkCommandBuffer commands=VK_NULL_HANDLE;VkPipeline bound=VK_NULL_HANDLE;Dynamic state;} recorded;
    void begin(){
        if(open)return;
        Batch* const batch=batches[current].get();recycle(*batch);open=true;
        recorder->add([this,batch]{
            check(vkResetCommandPool(gpu,batch->pool,0),"command pool reset");
            VkCommandBufferBeginInfo begin{VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO};begin.flags=VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
            check(vkBeginCommandBuffer(batch->commands,&begin),"command buffer begin");recorded.commands=batch->commands;recorded.bound=VK_NULL_HANDLE;
        });
        barrier();
    }
    // Every command goes through here; `job` gets the command buffer.
    template<class Job> void record(Job job){begin();recorder->add([this,job]{job(recorded.commands);});}
    void barrier(){
        record([this](VkCommandBuffer c){
            VkMemoryBarrier all{VK_STRUCTURE_TYPE_MEMORY_BARRIER};all.srcAccessMask=VK_ACCESS_MEMORY_WRITE_BIT;all.dstAccessMask=VK_ACCESS_MEMORY_READ_BIT|VK_ACCESS_MEMORY_WRITE_BIT;
            vkCmdPipelineBarrier(c,VK_PIPELINE_STAGE_ALL_COMMANDS_BIT|VK_PIPELINE_STAGE_HOST_BIT,VK_PIPELINE_STAGE_ALL_COMMANDS_BIT|VK_PIPELINE_STAGE_HOST_BIT,0,1,&all,0,nullptr,0,nullptr);
        });
    }
    // Ends an open render pass; its scene resumes with the next draw.
    void pause(){if(rendering){record([this](VkCommandBuffer c){vkCmdEndRendering(c);});rendering=nullptr;barrier();}}
    size_t submit(){
        pause();if(!open)return current;
        Batch* const batch=batches[current].get();
        recorder->add([this,batch]{
            check(vkEndCommandBuffer(batch->commands),"command buffer end");check(vkResetFences(gpu,1,&batch->fence),"fence reset");
            VkSubmitInfo info{VK_STRUCTURE_TYPE_SUBMIT_INFO};info.commandBufferCount=1;info.pCommandBuffers=&batch->commands;
            check(vkQueueSubmit(queue,1,&info,batch->fence),"submission");
        });
        batch->sent=recorder->publish();
        const size_t sent=current;current=(current+1)%batch_count;open=false;return sent;
    }
    void finish(){wait(*batches[submit()]);}
    // Memory for this submission. `tail` bytes after the offset stay inside the buffer, for fixed descriptor ranges.
    Slice reserve(VkDeviceSize size,VkDeviceSize alignment=16,VkDeviceSize tail=0){
        begin();auto& chunks=batches[current]->chunks;const VkDeviceSize extent=std::max(size,tail);
        auto fits=[&](Chunk& c){return (c.used+alignment-1)/alignment*alignment+extent<=c.size;};
        if(chunks.empty()||!fits(*chunks.back())){
            if(extent>chunk_size)chunks.insert(chunks.begin(),std::make_unique<Chunk>(make_chunk(extent)));
            else if(!spare.empty()){chunks.push_back(std::move(spare.back()));spare.pop_back();}
            else chunks.push_back(std::make_unique<Chunk>(make_chunk(chunk_size)));
            if(extent>chunk_size){auto& own=*chunks.front();own.used=own.size;return {&own,0,own.data};}
        }
        auto& c=*chunks.back();const VkDeviceSize at=(c.used+alignment-1)/alignment*alignment;c.used=at+size;
        return {&c,at,c.data+at};
    }
    VkDescriptorSet descriptor_set(VkBuffer buffer,std::span<const std::array<uint64_t,3>> images){ // binding, view, sampler
        auto& key=scratch.key;key.assign(reinterpret_cast<const char*>(&buffer),sizeof buffer);key.append(reinterpret_cast<const char*>(images.data()),images.size_bytes());
        begin();auto& batch=*batches[current];
        auto& set=batch.sets[key];if(set)return set;
        constexpr uint32_t sets=512;
        if(!batch.sets_left){
            if(batch.pools_used==batch.pools.size()){
                const VkDescriptorPoolSize sizes[]{{VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER_DYNAMIC,2*sets},{VK_DESCRIPTOR_TYPE_STORAGE_BUFFER_DYNAMIC,sets},{VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER,32*sets}};
                VkDescriptorPoolCreateInfo info{VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO};info.maxSets=sets;info.poolSizeCount=3;info.pPoolSizes=sizes;
                VkDescriptorPool pool;check(vkCreateDescriptorPool(gpu,&info,nullptr,&pool),"descriptor pool creation");batch.pools.push_back(pool);
            }
            batch.pools_used++;batch.sets_left=sets;
        }
        batch.sets_left--;
        VkDescriptorSetAllocateInfo allocate{VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO};
        allocate.descriptorPool=batch.pools[batch.pools_used-1];allocate.descriptorSetCount=1;allocate.pSetLayouts=&set_layout;
        check(vkAllocateDescriptorSets(gpu,&allocate,&set),"descriptor set allocation");
        const VkDescriptorBufferInfo uniforms{buffer,0,uniform_range},storage{buffer,0,storage_range};
        std::array<VkDescriptorImageInfo,32> infos;std::array<VkWriteDescriptorSet,bindings> writes;uint32_t count=0;
        for(uint32_t i=0;i<3&&buffer;i++){
            writes[count]={VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,nullptr,set,i,0,1,i<2?VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER_DYNAMIC:VK_DESCRIPTOR_TYPE_STORAGE_BUFFER_DYNAMIC,nullptr,i<2?&uniforms:&storage,nullptr};count++;
        }
        for(size_t i=0;i<images.size();i++){
            infos[i]={std::bit_cast<VkSampler>(images[i][2]),std::bit_cast<VkImageView>(images[i][1]),VK_IMAGE_LAYOUT_GENERAL};
            writes[count++]={VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,nullptr,set,uint32_t(images[i][0]),0,1,VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER,&infos[i],nullptr,nullptr};
        }
        vkUpdateDescriptorSets(gpu,count,writes.data(),0,nullptr);
        return set;
    }
    VkSampler sampler(bool linear,bool mixed,bool repeat_u,bool repeat_v,uint32_t levels,float bias,float least=0,bool nearest_level=false){
        const uint32_t key=uint32_t(linear)|uint32_t(repeat_u)<<1|uint32_t(repeat_v)<<2|levels<<3|uint32_t(int(bias*8)+64)<<8|uint32_t(mixed)<<16|uint32_t(least)<<17|uint32_t(nearest_level)<<21;
        auto& found=samplers[key];if(found)return found;
        VkSamplerCreateInfo info{VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO};info.minFilter=linear?VK_FILTER_LINEAR:VK_FILTER_NEAREST;info.magFilter=linear!=mixed?VK_FILTER_LINEAR:VK_FILTER_NEAREST;
        info.mipmapMode=levels>1&&!nearest_level?VK_SAMPLER_MIPMAP_MODE_LINEAR:VK_SAMPLER_MIPMAP_MODE_NEAREST;
        info.addressModeU=repeat_u?VK_SAMPLER_ADDRESS_MODE_REPEAT:VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
        info.addressModeV=repeat_v?VK_SAMPLER_ADDRESS_MODE_REPEAT:VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
        info.addressModeW=VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;info.mipLodBias=bias;info.minLod=least;info.maxLod=float(levels-1);
        // The clamped level selects the filter: a quarter level still reads the only one.
        if(mixed&&levels==1)info.maxLod=0.25f;
        check(vkCreateSampler(gpu,&info,nullptr,&found),"sampler creation");
        return found;
    }

    // ---- Full-screen passes ----
    VkShaderModule module(std::span<const uint32_t> words){
        VkShaderModuleCreateInfo info{VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO};info.codeSize=words.size_bytes();info.pCode=words.data();
        VkShaderModule made;check(vkCreateShaderModule(gpu,&info,nullptr,&made),"shader module creation");return made;
    }
    // Fills all of `to` with one of the passes of gxm_vulkan_shaders.hpp, which reads `from`.
    void pass(std::span<const uint32_t> code,VkImageView from,const Image& to,bool multisampled=false){
        pause();
        const bool depth=to.format==depth_format;
        auto& pipeline=passes[{code.data(),uint32_t(to.format)|(multisampled?four_samples:0)}];
        if(!pipeline){
            for(auto words:{std::span<const uint32_t>(full_shader),code})if(!pass_modules.contains(words.data()))pass_modules[words.data()]=module(words);
            VkPipelineShaderStageCreateInfo stages[2]{{VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO},{VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO}};
            stages[0].stage=VK_SHADER_STAGE_VERTEX_BIT;stages[0].module=pass_modules[full_shader];stages[0].pName="main";
            stages[1].stage=VK_SHADER_STAGE_FRAGMENT_BIT;stages[1].module=pass_modules[code.data()];stages[1].pName="main";
            VkPipelineVertexInputStateCreateInfo input{VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO};
            VkPipelineColorBlendAttachmentState target{};target.colorWriteMask=15;
            VkPipelineDepthStencilStateCreateInfo tests{VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO};
            tests.depthTestEnable=tests.depthWriteEnable=depth;tests.depthCompareOp=VK_COMPARE_OP_ALWAYS;
            const VkDynamicState dynamic[]{VK_DYNAMIC_STATE_VIEWPORT,VK_DYNAMIC_STATE_SCISSOR};
            pipeline=make_pipeline(stages,2,input,&target,tests,to.format,multisampled,dynamic,false);
        }
        VkRenderingAttachmentInfo target{VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO};target.imageView=!depth&&to.other_view?to.other_view:to.view;target.imageLayout=VK_IMAGE_LAYOUT_GENERAL;
        target.loadOp=depth?VK_ATTACHMENT_LOAD_OP_LOAD:VK_ATTACHMENT_LOAD_OP_DONT_CARE;target.storeOp=VK_ATTACHMENT_STORE_OP_STORE;
        const std::array<uint64_t,3> image{fragment_textures,std::bit_cast<uint64_t>(from),std::bit_cast<uint64_t>(sampler(false,false,false,false,1,0))};
        const auto set=descriptor_set(zeros.buffer,{&image,1});
        record([this,target,set,depth,drawing=pipeline,width=to.width,height=to.height](VkCommandBuffer c){
            VkRenderingInfo info{VK_STRUCTURE_TYPE_RENDERING_INFO};info.renderArea.extent={width,height};info.layerCount=1;
            if(depth)info.pDepthAttachment=info.pStencilAttachment=&target;else{info.colorAttachmentCount=1;info.pColorAttachments=&target;}
            vkCmdBeginRendering(c,&info);
            vkCmdBindPipeline(c,VK_PIPELINE_BIND_POINT_GRAPHICS,drawing);recorded.bound=VK_NULL_HANDLE;
            const uint32_t offsets[3]{};vkCmdBindDescriptorSets(c,VK_PIPELINE_BIND_POINT_GRAPHICS,layout,0,1,&set,3,offsets);
            const VkViewport viewport{0,0,float(width),float(height),0,1};const VkRect2D scissor{{0,0},{width,height}};
            vkCmdSetViewport(c,0,1,&viewport);vkCmdSetScissor(c,0,1,&scissor);
            vkCmdDraw(c,3,1,0,0);vkCmdEndRendering(c);
        });
        barrier();
    }
    VkPipeline make_pipeline(const VkPipelineShaderStageCreateInfo* stages,uint32_t stage_count,const VkPipelineVertexInputStateCreateInfo& input,
                             const VkPipelineColorBlendAttachmentState* target,const VkPipelineDepthStencilStateCreateInfo& tests,VkFormat format,
                             bool multisampled,std::span<const VkDynamicState> dynamic,bool clamp,bool lines=false){
        const bool depth_only=format==depth_format||format==VK_FORMAT_UNDEFINED;
        VkPipelineInputAssemblyStateCreateInfo assembly{VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO};assembly.topology=lines?VK_PRIMITIVE_TOPOLOGY_LINE_LIST:VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;
        VkPipelineViewportStateCreateInfo viewport{VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO};viewport.viewportCount=viewport.scissorCount=1;
        VkPipelineRasterizationStateCreateInfo raster{VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO};
        raster.depthClampEnable=raster.depthBiasEnable=clamp;raster.lineWidth=1;raster.frontFace=VK_FRONT_FACE_CLOCKWISE;
        VkPipelineMultisampleStateCreateInfo samples{VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO};
        samples.rasterizationSamples=multisampled?VK_SAMPLE_COUNT_4_BIT:VK_SAMPLE_COUNT_1_BIT;
        VkPipelineColorBlendStateCreateInfo blend{VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO};if(!depth_only){blend.attachmentCount=1;blend.pAttachments=target;}
        VkPipelineDynamicStateCreateInfo states{VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO};states.dynamicStateCount=uint32_t(dynamic.size());states.pDynamicStates=dynamic.data();
        VkPipelineRenderingCreateInfo attachments{VK_STRUCTURE_TYPE_PIPELINE_RENDERING_CREATE_INFO};
        if(!depth_only){attachments.colorAttachmentCount=1;attachments.pColorAttachmentFormats=&format;}
        if(clamp||format==depth_format)attachments.depthAttachmentFormat=attachments.stencilAttachmentFormat=depth_format;
        VkGraphicsPipelineCreateInfo info{VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO,&attachments};
        info.stageCount=stage_count;info.pStages=stages;info.pVertexInputState=&input;info.pInputAssemblyState=&assembly;info.pViewportState=&viewport;
        info.pRasterizationState=&raster;info.pMultisampleState=&samples;info.pDepthStencilState=&tests;info.pColorBlendState=&blend;info.pDynamicState=&states;info.layout=layout;
        VkPipeline made;check(vkCreateGraphicsPipelines(gpu,pipeline_cache,1,&info,nullptr,&made),"pipeline creation");return made;
    }

    // ---- Coherence with guest memory ----
    static std::pair<size_t,size_t> pages_of(const GpuRange& r){return {r.first/4096,(r.last+4095)/4096};}
    static bool unchanged(const GpuRange& r,uint64_t synced){
        for(auto [page,end]=pages_of(r);page<end;page++)if(r.pages->written[page]>synced)return false;
        return true;
    }
    // From now on a write to these bytes is noticed, and with `newer` so is a read.
    void watch(Machine& m,const GpuRange& r,bool newer){
        const uint8_t set=GpuPages::watched|(newer?GpuPages::newer:0);bool fresh=false;const auto [first,end]=pages_of(r);
        for(size_t page=first;page<end;page++){fresh|=(r.pages->flags[page]&set)!=set;r.pages->flags[page]|=set;}
        if(fresh)gpu_forget_cached(m,r.pages->data+4096*first,r.pages->data+4096*end,newer);
    }
    void changed(const GpuRange& r){clock++;for(auto [page,end]=pages_of(r);page<end;page++)r.pages->written[page]=clock;}
    void stamp(){if(touched){changed(touched->range);touched->synced=clock;touched=nullptr;}}
    // The image now holds what guest memory would.
    void mark_newer(Machine& m,Surface& s){
        for(auto& other:surfaces)if(&other!=&s&&other.newer&&other.range.overlaps(s.range))read_back(other);
        if(touched==&s)touched=nullptr;
        changed(s.range);s.synced=clock;s.newer=true;watch(m,s.range,true);
    }
    void clear_newer(Surface& s){
        s.newer=false;
        for(auto [page,end]=pages_of(s.range);page<end;page++)s.range.pages->flags[page]&=uint8_t(~GpuPages::newer);
        // Pages can hold the edges of two surfaces.
        for(auto& other:surfaces)if(other.newer&&other.range.pages==s.range.pages)
            for(auto [page,end]=pages_of(other.range);page<end;page++)s.range.pages->flags[page]|=GpuPages::newer;
    }
    void copy_to_buffer(const Image& from,VkImageAspectFlags aspect,const Slice& to){
        VkBufferImageCopy copy{};copy.bufferOffset=to.offset;copy.imageSubresource={aspect,0,0,1};copy.imageExtent={from.width,from.height,1};
        record([this,copy,image=from.image,buffer=to.chunk->buffer](VkCommandBuffer c){vkCmdCopyImageToBuffer(c,image,VK_IMAGE_LAYOUT_GENERAL,buffer,1,&copy);});
    }
    // Samples of a depth or color image as rows of twice the width and height, ready for the host after `finish`.
    Slice fetch(const Image& from,bool multisampled,bool stencil){
        pause();
        const uint32_t scale=multisampled?2:1,bytes=stencil?1:from.format==VK_FORMAT_R16G16B16A16_SFLOAT?8:4;
        const auto to=reserve(VkDeviceSize(from.width)*scale*from.height*scale*bytes);
        if(!multisampled)copy_to_buffer(from,stencil?VK_IMAGE_ASPECT_STENCIL_BIT:from.format==depth_format?VK_IMAGE_ASPECT_DEPTH_BIT:VK_IMAGE_ASPECT_COLOR_BIT,to);
        else{
            Image wide=make_image(stencil?VK_FORMAT_R8_UINT:from.format==depth_format?VK_FORMAT_R32_SFLOAT:from.format,from.width*2,from.height*2,
                VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT|VK_IMAGE_USAGE_TRANSFER_SRC_BIT);
            pass(stencil?std::span<const uint32_t>(expand_stencil_shader):expand_shader,stencil?from.other_view:from.view,wide);
            copy_to_buffer(wide,VK_IMAGE_ASPECT_COLOR_BIT,to);retire(wide);
        }
        barrier();return to;
    }
    void read_back(Surface& s){
        readbacks++;
        if(s.copied&&batches[s.copied->batch]->serial!=s.copied->serial)s.copied.reset();
        std::optional<Slice> stencil;if(s.depth&&s.packed())stencil=fetch(s.image,s.multisampled,true);
        const auto from=s.copied?s.copied->at:fetch(s.image,s.multisampled,false);
        if(s.copied)wait(*batches[s.copied->batch]);else finish();
        s.host_reads=!s.depth;s.copied.reset();
        // The batch keeps its buffers until its commands are recorded again.
        uint8_t* const to=s.range.pages->data+s.range.first;
        if(s.depth){
            const uint32_t width=s.width*(s.multisampled?2:1),height=s.height*(s.multisampled?2:1),mask=(s.control&0x3eee000u)==0xcc000u?(s.word>>8&1)<<31:0;
            const bool tiled=s.control&0x11000u,half=s.half();const size_t bytes=half?2:4;
            for(uint32_t y=0;y<height;y++)for(uint32_t x=0;x<width;x+=tiled?32:width){
                const uint32_t* row=reinterpret_cast<const uint32_t*>(from.data)+size_t(y)*width+x;const uint32_t count=std::min(tiled?32u:width,width-x);
                uint8_t* at=to+bytes*(tiled?tiled_pixel(x,y,s.stride):size_t(y)*s.stride+x);
                const uint8_t* const beside=stencil?stencil->data+size_t(y)*width+x:nullptr;
                for(uint32_t k=0;k<count;k++){
                    const uint32_t word=beside?uint32_t(double(std::bit_cast<float>(row[k]))*16777215.0+0.5)|uint32_t(beside[k])<<24:half?uint32_t(double(std::bit_cast<float>(row[k]))*65535.0+0.5):row[k]|mask;
                    std::memcpy(at+bytes*k,&word,bytes);
                }
            }
        }else if(s.pixel_bytes==4||!s.swizzle)surface_rows<true>(to,from.data,s.width,0,s.height,s.stride,s.pixel_bytes,s.tiled);
        else for(uint32_t y=0;y<s.height;y++)for(uint32_t x=0;x<s.width;x++){
            const uint8_t* const row=from.data+8*(size_t(y)*s.width+x);uint8_t* const at=to+8*(s.tiled?tiled_pixel(x,y,s.stride):size_t(y)*s.stride+x);
            for(unsigned k=0;k<4;k++)std::memcpy(at+2*half_positions[s.swizzle][k],row+2*k,2);
        }
        clear_newer(s);
    }
    void bring_back(const GpuRange& r){for(auto& s:surfaces)if(s.newer&&s.range.overlaps(r))read_back(s);}
    void upload(const Image& to,const Slice& from,uint32_t face=0,uint32_t level=0,VkImageAspectFlags aspect=VK_IMAGE_ASPECT_COLOR_BIT){
        VkBufferImageCopy copy{};copy.bufferOffset=from.offset;copy.imageSubresource={aspect,level,face,1};
        copy.imageExtent={std::max(to.width>>level,1u),std::max(to.height>>level,1u),1};
        record([this,copy,buffer=from.chunk->buffer,image=to.image](VkCommandBuffer c){vkCmdCopyBufferToImage(c,buffer,image,VK_IMAGE_LAYOUT_GENERAL,1,&copy);});
    }
    // The scene's color surface with what guest memory holds now.
    Surface& color_surface(Machine& m,GpuScene& scene){
        const auto& range=scene.info.color;Surface* found=nullptr;
        for(auto& s:surfaces)if(!s.depth&&s.range.pages==range.pages&&s.range.first==range.first&&s.width==scene.color_width&&s.height==scene.color_height&&
            s.stride==scene.stride&&s.pixel_bytes==scene.pixel_bytes&&s.swizzle==scene.swizzle&&s.tiled==scene.tiled)found=&s;
        if(!found){
            surfaces.emplace_back();found=&surfaces.back();
            found->range=range;found->width=scene.color_width;found->height=scene.color_height;found->stride=scene.stride;
            found->pixel_bytes=scene.pixel_bytes;found->swizzle=scene.swizzle;found->tiled=scene.tiled;
            found->image=make_image(scene.pixel_bytes==4?VK_FORMAT_R8G8B8A8_UNORM:VK_FORMAT_R16G16B16A16_SFLOAT,found->width,found->height,
                VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT|VK_IMAGE_USAGE_SAMPLED_BIT|VK_IMAGE_USAGE_TRANSFER_SRC_BIT|VK_IMAGE_USAGE_TRANSFER_DST_BIT);
        }
        auto& s=*found;s.last_use=scene_count;
        if(!s.synced||(!s.newer&&!unchanged(s.range,s.synced))){
            bring_back(s.range);pause();
            const auto rows=reserve(VkDeviceSize(s.width)*s.height*s.pixel_bytes);const uint8_t* from=s.range.host();
            if(s.pixel_bytes==4||!s.swizzle)surface_rows<false>(from,rows.data,s.width,0,s.height,s.stride,s.pixel_bytes,s.tiled);
            else for(uint32_t y=0;y<s.height;y++)for(uint32_t x=0;x<s.width;x++){
                uint8_t* const row=rows.data+8*(size_t(y)*s.width+x);const uint8_t* const at=from+8*(s.tiled?tiled_pixel(x,y,s.stride):size_t(y)*s.stride+x);
                for(unsigned k=0;k<4;k++)std::memcpy(row+2*k,at+2*half_positions[s.swizzle][k],2);
            }
            upload(s.image,rows);barrier();uploads++;s.synced=clock;watch(m,s.range,false);
        }
        return s;
    }
    void drop(std::list<Surface>::iterator s){
        if(touched==&*s)touched=nullptr;
        for(auto& entry:live)if(auto scene=entry.lock();scene&&scene->color==&*s)scene->color=nullptr;
        retire(s->image);surfaces.erase(s);
    }
    // Where a texture shows exactly the texels of a drawn surface, if it does.
    static std::optional<VkOffset3D> shows(const GpuTextureSource& t,const Surface& s){
        if(t.levels!=1||t.faces!=1||!t.pitch||std::less<>()(t.first,s.range.host())||!std::less<>()(t.first,s.range.pages->data+s.range.last))return std::nullopt;
        const auto at=size_t(t.first-s.range.host());const uint32_t scale=s.multisampled?2:1;
        if(s.depth){
            if(at||s.half()!=t.depth16||(s.half()&&s.multisampled)||s.packed()!=t.depth24||t.format!=GpuTextureSource::r32f||!(s.control&0x11000u)||t.pitch!=(s.half()?2:4)*s.stride||t.width>s.width*scale||t.height>s.height*scale)return std::nullopt;
            return VkOffset3D{};
        }
        const size_t row=size_t(s.stride)*s.pixel_bytes,x=at%row/s.pixel_bytes,y=at/row;
        if(t.tiled!=s.tiled||(s.tiled&&at)||at%s.pixel_bytes||t.format!=(s.pixel_bytes==4?GpuTextureSource::rgba8:GpuTextureSource::rgba16f)||s.swizzle||t.pitch!=row||x+t.width>s.width||y+t.height>s.height)return std::nullopt;
        return VkOffset3D{int32_t(x),int32_t(y),0};
    }
    void fill(Machine& m,GpuTexture& t){
        Surface* drawn=nullptr;VkOffset3D at{};
        for(auto& s:surfaces)if(s.newer)if(const auto found=shows(t.source,s)){drawn=&s;at=*found;}
        const auto& source=t.source;pause();
        if(drawn){
            drawn->last_use=scene_count;
            if(drawn->multisampled){
                // The larger image of all samples can extend beyond the texture.
                if(t.image.width==drawn->width*2&&t.image.height==drawn->height*2)pass(expand_shader,drawn->image.view,t.image);
                else{
                    Image wide=make_image(VK_FORMAT_R32_SFLOAT,drawn->width*2,drawn->height*2,VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT|VK_IMAGE_USAGE_TRANSFER_SRC_BIT);
                    pass(expand_shader,drawn->image.view,wide);copy(wide,t.image);retire(wide);
                }
            }else if(drawn->depth)pass(drawn->half()?std::span<const uint32_t>(round_sixteen_shader):copy_shader,drawn->image.view,t.image);
            else copy(drawn->image,t.image,at);
            barrier();
        }else{
            for(const auto& r:source.ranges)bring_back(r);
            constexpr uint32_t unit_bytes[]{4,8,16,16,8,4};const bool block=source.format>=GpuTextureSource::bc1&&source.format<=GpuTextureSource::bc3;
            for(uint32_t face=0;face<source.faces;face++)for(uint32_t level=0;level<source.levels;level++){
                const uint32_t width=std::max(source.width>>level,1u),height=std::max(source.height>>level,1u);
                const auto to=reserve(VkDeviceSize(block?(width+3)/4:width)*(block?(height+3)/4:height)*unit_bytes[source.format]);
                source.fill(face,level,to.data);upload(t.image,to,face,level);
            }
            barrier();uploads++;
        }
        t.synced=t.checked=clock;for(const auto& r:source.ranges)watch(m,r,false);
    }
    void copy(const Image& from,const Image& to,VkOffset3D at={}){
        VkImageCopy region{};region.srcOffset=at;region.srcSubresource=region.dstSubresource={VK_IMAGE_ASPECT_COLOR_BIT,0,0,1};region.extent={to.width,to.height,1};
        copy(from.image,to.image,region);
    }
    void copy(VkImage from,VkImage to,const VkImageCopy& region){
        record([this,from,to,region](VkCommandBuffer c){vkCmdCopyImage(c,from,VK_IMAGE_LAYOUT_GENERAL,to,VK_IMAGE_LAYOUT_GENERAL,1,&region);});
    }

    // ---- Draws ----
    Program* program(const Gxm::ShaderPrimary& code){
        if(code.vulkan.empty())return nullptr;
        auto& found=programs[code.vulkan.data()];
        if(!found){found=std::make_unique<Program>(unpack_program(code.vulkan));found->id=next_id++;}
        return found.get();
    }
    // The program with its TEXCOORD inputs at the locations of the outputs they read.
    VkShaderModule routed(Program& p,const std::array<uint8_t,10>& routes){
        std::array<uint8_t,10> used{};if(p.fragment)for(auto [location,place]:p.inputs)if(const uint32_t slot=location/2;slot>=2&&slot<12)used[slot-2]=routes[slot-2];
        auto& found=p.modules[used];if(found)return found;
        auto words=p.words;
        for(auto [location,place]:p.inputs)if(const uint32_t slot=location/2;slot>=2&&slot<12)words[place]=2*used[slot-2]+(location&1);
        return found=module(words);
    }
    struct Layout {std::vector<VkVertexInputBindingDescription> bindings;std::vector<VkVertexInputAttributeDescription> attributes;};
    struct Stream {const uint8_t *first,*last;uint32_t stride;bool instanced;};
    // What each draw fills anew, kept for its memory.
    struct Scratch {
        std::string key;std::vector<Stream> streams;std::vector<uint32_t> stream_of;std::vector<const GpuAttribute*> sources;std::vector<VkFormat> formats;
        Layout input;std::vector<VkBuffer> buffers;std::vector<VkDeviceSize> offsets;
    } scratch;
    VkPipeline pipeline(const GpuDraw& draw,const GpuScene& scene,Program& vertex,Program* fragment,const Layout& input){
        const auto vertex_module=routed(vertex,{}),fragment_module=fragment?routed(*fragment,draw.routes):VK_NULL_HANDLE;
        const VkFormat format=!scene.has_color?VK_FORMAT_UNDEFINED:scene.pixel_bytes==4?VK_FORMAT_R8G8B8A8_UNORM:VK_FORMAT_R16G16B16A16_SFLOAT;
        const uint32_t blend=draw.blended?draw.blend:0;
        auto& key=scratch.key;key.clear();auto add=[&](const auto& value){key.append(reinterpret_cast<const char*>(&value),sizeof value);};
        add(vertex_module);add(fragment_module);add(format);add(blend);add(uint32_t(draw.blended)|uint32_t(draw.keep_alpha)<<1|uint32_t(scene.multisampled)<<2|uint32_t(draw.primitive==0x04000000u)<<3|uint32_t(draw.colorless)<<31|uint32_t(input.bindings.size())<<8);
        for(const auto& b:input.bindings)add(b);
        for(const auto& a:input.attributes)add(a);
        auto& found=pipeline_table[key];if(found)return found;
        const VkBool32 bytes=scene.pixel_bytes==4;const VkSpecializationMapEntry entry{0,0,4};const VkSpecializationInfo constants{1,&entry,4,&bytes};
        VkPipelineShaderStageCreateInfo stages[2]{{VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO},{VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO}};
        stages[0].stage=VK_SHADER_STAGE_VERTEX_BIT;stages[0].module=vertex_module;stages[0].pName="main";
        stages[1].stage=VK_SHADER_STAGE_FRAGMENT_BIT;stages[1].module=fragment_module;stages[1].pName="main";stages[1].pSpecializationInfo=&constants;
        VkPipelineVertexInputStateCreateInfo vertices{VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO};
        vertices.vertexBindingDescriptionCount=uint32_t(input.bindings.size());vertices.pVertexBindingDescriptions=input.bindings.data();
        vertices.vertexAttributeDescriptionCount=uint32_t(input.attributes.size());vertices.pVertexAttributeDescriptions=input.attributes.data();
        VkPipelineColorBlendAttachmentState target{};target.colorWriteMask=draw.colorless?0:draw.keep_alpha?7:15;
        if(draw.blended){
            // SceGxmBlendInfo: the mask's bits 0-3 are A, R, G, B; factors 0-9 are Vulkan's first ones up to the
            // destination's color, whose complement and alpha follow in the same order.
            constexpr VkBlendFactor factors[]{VK_BLEND_FACTOR_ZERO,VK_BLEND_FACTOR_ONE,VK_BLEND_FACTOR_SRC_COLOR,VK_BLEND_FACTOR_ONE_MINUS_SRC_COLOR,VK_BLEND_FACTOR_SRC_ALPHA,
                VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA,VK_BLEND_FACTOR_DST_COLOR,VK_BLEND_FACTOR_ONE_MINUS_DST_COLOR,VK_BLEND_FACTOR_DST_ALPHA,VK_BLEND_FACTOR_ONE_MINUS_DST_ALPHA};
            constexpr VkBlendOp operations[]{VK_BLEND_OP_ADD,VK_BLEND_OP_ADD,VK_BLEND_OP_SUBTRACT,VK_BLEND_OP_REVERSE_SUBTRACT,VK_BLEND_OP_MIN,VK_BLEND_OP_MAX};
            target.colorWriteMask=(blend>>1&7)|(blend&1)<<3;target.blendEnable=VK_TRUE;
            auto fill=[&](unsigned function,unsigned from,unsigned to,VkBlendFactor& s,VkBlendFactor& d,VkBlendOp& op){
                const uint32_t f=std::min(blend>>function&15,5u);op=operations[f];s=f?factors[blend>>from&15]:VK_BLEND_FACTOR_ONE;d=f?factors[blend>>to&15]:VK_BLEND_FACTOR_ZERO;
            };
            fill(8,16,20,target.srcColorBlendFactor,target.dstColorBlendFactor,target.colorBlendOp);
            fill(12,24,28,target.srcAlphaBlendFactor,target.dstAlphaBlendFactor,target.alphaBlendOp);
        }
        VkPipelineDepthStencilStateCreateInfo tests{VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO};
        const VkDynamicState dynamic[]{VK_DYNAMIC_STATE_VIEWPORT,VK_DYNAMIC_STATE_SCISSOR,VK_DYNAMIC_STATE_CULL_MODE,VK_DYNAMIC_STATE_PRIMITIVE_TOPOLOGY,
            VK_DYNAMIC_STATE_DEPTH_TEST_ENABLE,VK_DYNAMIC_STATE_DEPTH_WRITE_ENABLE,VK_DYNAMIC_STATE_DEPTH_COMPARE_OP,VK_DYNAMIC_STATE_STENCIL_TEST_ENABLE,VK_DYNAMIC_STATE_STENCIL_OP,
            VK_DYNAMIC_STATE_STENCIL_COMPARE_MASK,VK_DYNAMIC_STATE_STENCIL_WRITE_MASK,VK_DYNAMIC_STATE_STENCIL_REFERENCE,VK_DYNAMIC_STATE_DEPTH_BIAS};
        found=make_pipeline(stages,fragment?2:1,vertices,&target,tests,format,scene.multisampled,dynamic,true,draw.primitive==0x04000000u);pipelines++;
        return found;
    }
    // A vertex format the device reads by itself, or none.
    // The format of an attribute whose vertices are aligned, if this device has it.
    VkFormat vertex_format(const GpuAttribute& a){
        static constexpr VkFormat formats[10][4]{
            {VK_FORMAT_R8_USCALED,VK_FORMAT_R8G8_USCALED,VK_FORMAT_R8G8B8_USCALED,VK_FORMAT_R8G8B8A8_USCALED},{VK_FORMAT_R8_SSCALED,VK_FORMAT_R8G8_SSCALED,VK_FORMAT_R8G8B8_SSCALED,VK_FORMAT_R8G8B8A8_SSCALED},
            {VK_FORMAT_R16_USCALED,VK_FORMAT_R16G16_USCALED,VK_FORMAT_R16G16B16_USCALED,VK_FORMAT_R16G16B16A16_USCALED},{VK_FORMAT_R16_SSCALED,VK_FORMAT_R16G16_SSCALED,VK_FORMAT_R16G16B16_SSCALED,VK_FORMAT_R16G16B16A16_SSCALED},
            {VK_FORMAT_R8_UNORM,VK_FORMAT_R8G8_UNORM,VK_FORMAT_R8G8B8_UNORM,VK_FORMAT_R8G8B8A8_UNORM},{VK_FORMAT_R8_SNORM,VK_FORMAT_R8G8_SNORM,VK_FORMAT_R8G8B8_SNORM,VK_FORMAT_R8G8B8A8_SNORM},
            {VK_FORMAT_R16_UNORM,VK_FORMAT_R16G16_UNORM,VK_FORMAT_R16G16B16_UNORM,VK_FORMAT_R16G16B16A16_UNORM},{VK_FORMAT_R16_SNORM,VK_FORMAT_R16G16_SNORM,VK_FORMAT_R16G16B16_SNORM,VK_FORMAT_R16G16B16A16_SNORM},
            {VK_FORMAT_R16_SFLOAT,VK_FORMAT_R16G16_SFLOAT,VK_FORMAT_R16G16B16_SFLOAT,VK_FORMAT_R16G16B16A16_SFLOAT},{VK_FORMAT_R32_SFLOAT,VK_FORMAT_R32G32_SFLOAT,VK_FORMAT_R32G32B32_SFLOAT,VK_FORMAT_R32G32B32A32_SFLOAT}};
        const VkFormat format=formats[a.format][a.components-1];
        auto [known,added]=vertex_formats.try_emplace(format,false);
        if(added){VkFormatProperties p;vkGetPhysicalDeviceFormatProperties(physical,format,&p);known->second=p.bufferFeatures&VK_FORMAT_FEATURE_VERTEX_BUFFER_BIT;}
        return known->second?format:VK_FORMAT_UNDEFINED;
    }
    std::map<VkFormat,bool> vertex_formats;
    void prepare_depth(GpuScene& scene){
        if(!scene.depth.image)scene.depth=depth_image(scene.info.target_width,scene.info.target_height,scene.multisampled);
        if(scene.depth_cleared)return;
        pause();
        const VkClearDepthStencilValue value{scene.info.background_depth,scene.info.background_stencil};const VkImageSubresourceRange range{depth_aspects,0,1,0,1};
        record([this,value,range,image=scene.depth.image](VkCommandBuffer c){vkCmdClearDepthStencilImage(c,image,VK_IMAGE_LAYOUT_GENERAL,&value,1,&range);});barrier();scene.depth_cleared=true;
    }
    void resume(GpuScene& scene){
        if(rendering==&scene)return;
        pause();
        VkRenderingAttachmentInfo color{VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO},depth{VK_STRUCTURE_TYPE_RENDERING_ATTACHMENT_INFO};
        color.imageLayout=depth.imageLayout=VK_IMAGE_LAYOUT_GENERAL;color.loadOp=depth.loadOp=VK_ATTACHMENT_LOAD_OP_LOAD;color.storeOp=depth.storeOp=VK_ATTACHMENT_STORE_OP_STORE;
        depth.imageView=scene.depth.view;
        if(scene.has_color)color.imageView=scene.multisampled?scene.samples.view:scene.color->image.view;
        record([this,color,depth,area=extent(scene)](VkCommandBuffer c){
            VkRenderingInfo info{VK_STRUCTURE_TYPE_RENDERING_INFO};info.layerCount=1;info.pDepthAttachment=info.pStencilAttachment=&depth;info.renderArea.extent=area;
            if(color.imageView){info.colorAttachmentCount=1;info.pColorAttachments=&color;}
            vkCmdBeginRendering(c,&info);
        });
        rendering=&scene;
    }
    static VkExtent2D extent(const GpuScene& scene){
        if(!scene.has_color)return {scene.info.target_width,scene.info.target_height};
        return {std::min(scene.color_width,scene.info.target_width),std::min(scene.color_height,scene.info.target_height)};
    }
    void release_scene(GpuScene& scene){
        if(rendering==&scene)pause();
        give_back(depth_pool,scene.depth,scene.multisampled);give_back(sample_pool,scene.samples,true);
    }
    // Drops what no recent scene used, oldest first, once there is a lot of it.
    void trim(){
        constexpr size_t budget=size_t(1)<<30;
        if(texture_bytes>budget){
            std::vector<std::pair<uint64_t,TextureKey>> old;
            for(const auto& [key,t]:textures)if(t->last_use+60<scene_count)old.push_back({t->last_use,key});
            std::sort(old.begin(),old.end());
            for(const auto& [use,key]:old){if(texture_bytes<=budget/2)break;auto found=textures.find(key);texture_bytes-=found->second->bytes;retire(found->second->image);textures.erase(found);}
        }
        for(auto s=surfaces.begin();s!=surfaces.end();){
            const auto old=s++;if(!old->newer&&old->last_use+600<scene_count)drop(old);
        }
    }
    bool decline(std::string& reason,const char* why){reason=why;return false;}

public:
    bool start(std::string& reason,bool validate){if(!connect(reason,validate))return false;recorder.emplace();return true;}
    const std::string& device() const override {return device_name;}
    ~Vulkan() override {
        if(gpu){
            recorder.reset();vkDeviceWaitIdle(gpu);
            for(auto& batch:batches){
                for(auto& action:batch->garbage)action();
                for(auto& chunk:batch->chunks)destroy(*chunk);
                for(auto pool:batch->pools)vkDestroyDescriptorPool(gpu,pool,nullptr);
                vkDestroyFence(gpu,batch->fence,nullptr);vkDestroyCommandPool(gpu,batch->pool,nullptr);
            }
            for(auto& chunk:spare)destroy(*chunk);
            if(zeros.buffer)destroy(zeros);
            for(auto& [key,t]:textures)destroy(t->image);
            for(auto& s:surfaces)if(s.image.image)destroy(s.image);
            for(auto* pool:{&depth_pool,&sample_pool})for(auto& image:*pool)destroy(image);
            for(auto& [key,p]:pipeline_table)vkDestroyPipeline(gpu,p,nullptr);
            for(auto& [key,p]:passes)vkDestroyPipeline(gpu,p,nullptr);
            for(auto& [key,p]:pass_modules)vkDestroyShaderModule(gpu,p,nullptr);
            for(auto& [key,p]:programs)for(auto& [routes,made]:p->modules)vkDestroyShaderModule(gpu,made,nullptr);
            for(auto& [key,s]:samplers)vkDestroySampler(gpu,s,nullptr);
            for(auto& block:blocks)vkFreeMemory(gpu,block.memory,nullptr);
            if(pipeline_cache)vkDestroyPipelineCache(gpu,pipeline_cache,nullptr);
            if(layout)vkDestroyPipelineLayout(gpu,layout,nullptr);
            if(set_layout)vkDestroyDescriptorSetLayout(gpu,set_layout,nullptr);
            vkDestroyDevice(gpu,nullptr);
        }
        if(instance&&vkDestroyInstance)vkDestroyInstance(instance,nullptr);
        // The loader stays: drivers leave threads and exit handlers behind.
    }
    void access(GpuPages& pages,size_t offset,size_t size,bool write) override {
        const GpuRange r{&pages,offset,offset+size};const auto [first,end]=pages_of(r);
        uint8_t seen=0;for(size_t page=first;page<end;page++)seen|=pages.flags[page];
        if(seen&GpuPages::newer){
            // The pages of a surface are flagged whole.
            const GpuRange whole{&pages,4096*first,4096*end};
            for(auto& s:surfaces)if(s.newer&&s.range.pages==&pages&&GpuRange{&pages,s.range.first/4096*4096,(s.range.last+4095)/4096*4096}.overlaps(whole))read_back(s);
        }
        if(write&&seen&GpuPages::watched){
            clock++;
            for(size_t page=first;page<end;page++)if(pages.flags[page]&GpuPages::watched){pages.written[page]=clock;pages.flags[page]&=uint8_t(~GpuPages::watched);}
        }
    }
    void settle() override {recorder->drain();}
    void forget(GpuPages& pages) override {
        settle();
        for(auto t=textures.begin();t!=textures.end();){
            if(std::none_of(t->second->source.ranges.begin(),t->second->source.ranges.end(),[&](const auto& r){return r.pages==&pages;})){++t;continue;}
            texture_bytes-=t->second->bytes;retire(t->second->image);t=textures.erase(t);
        }
        for(auto s=surfaces.begin();s!=surfaces.end();){const auto old=s++;if(old->range.pages==&pages)drop(old);}
        for(auto& entry:live)if(auto scene=entry.lock())for(auto* r:{&scene->info.color,&scene->info.depth})if(r->pages==&pages)r->pages=nullptr;
    }
    GpuTexture* texture(Machine& m,const TextureKey& key,const std::function<GpuTextureSource()>& describe) override {
        auto& slot=textures[key];
        // The current scene may have drawn on a surface this texture shows.
        if(touched&&slot&&std::any_of(slot->source.ranges.begin(),slot->source.ranges.end(),[&](const auto& r){return r.overlaps(touched->range);}))stamp();
        const bool valid=slot&&(slot->checked==clock||std::all_of(slot->source.ranges.begin(),slot->source.ranges.end(),[&](const auto& r){return unchanged(r,slot->synced);}));
        if(valid){slot->checked=clock;slot->last_use=scene_count;return slot.get();}
        GpuTextureSource source;
        try{source=describe();}catch(...){if(!slot)textures.erase(key);throw;}
        const bool fresh=!slot;
        if(fresh){
            constexpr VkFormat formats[]{VK_FORMAT_R8G8B8A8_UNORM,VK_FORMAT_BC1_RGBA_UNORM_BLOCK,VK_FORMAT_BC2_UNORM_BLOCK,VK_FORMAT_BC3_UNORM_BLOCK,VK_FORMAT_R16G16B16A16_SFLOAT,VK_FORMAT_R32_SFLOAT};
            constexpr uint32_t bits[]{32,4,8,8,64,32};
            slot=std::make_unique<GpuTexture>();slot->id=next_id++;
            slot->image=make_image(formats[source.format],source.width,source.height,VK_IMAGE_USAGE_SAMPLED_BIT|VK_IMAGE_USAGE_TRANSFER_DST_BIT|
                (source.format==GpuTextureSource::r32f?VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT:0),VK_SAMPLE_COUNT_1_BIT,source.levels,source.faces,source.order);
            slot->bytes=size_t(source.width)*source.height*source.faces*bits[source.format]/8*4/3;texture_bytes+=slot->bytes;
            slot->sampler=sampler(source.linear&&(source.format!=GpuTextureSource::r32f||linear_floats),source.mixed&&(source.format!=GpuTextureSource::r32f||linear_floats),source.repeat_u,source.repeat_v,source.levels,source.bias,source.least,source.nearest_level);
        }
        slot->source=std::move(source);slot->last_use=scene_count;fill(m,*slot);
        slot->source.fill=nullptr;
        return slot.get();
    }
    std::shared_ptr<GpuScene> begin(Machine&,Gxm::Context& context,const GpuSceneInfo& info) override {
        auto scene=std::make_shared<GpuScene>();
        scene->info=info;scene->has_color=context.color;scene->multisampled=context.multisampled;
        scene->color_width=context.width;scene->color_height=context.height;scene->stride=context.stride;scene->pixel_bytes=context.pixel_bytes;scene->swizzle=context.swizzle;scene->tiled=context.tiled;
        const uint32_t limit=limits.maxImageDimension2D;
        if(info.target_width>limit||info.target_height>limit||context.width>limit||context.height>limit)return nullptr;
        std::erase_if(live,[](const auto& entry){return entry.expired();});live.push_back(scene);
        if(++scene_count%64==0)trim();
        return scene;
    }
    bool load_depth(GpuScene& scene,const Gxm::Context* context,const std::vector<uint8_t>* stencil) override {
        const auto& info=scene.info;
        if(!context){
            const bool packed=info.depth_control&0x1000000u;
            if((packed&&scene.multisampled&&!sample_shading)||info.depth_control&0x2000000u)return false; // D16: its rounded values, from guest memory
            for(auto& s:surfaces)if(s.depth&&s.range.pages==info.depth.pages&&s.range.first==info.depth.first&&s.range.last==info.depth.last&&
                !((s.control^info.depth_control)&~6u)&&s.width==info.target_width&&s.height==info.target_height&&s.multisampled==scene.multisampled&&
                (s.newer||unchanged(s.range,s.synced))){
                prepare_depth(scene);pause();s.last_use=scene_count;
                VkImageCopy region{};region.srcSubresource=region.dstSubresource={VkImageAspectFlags(packed?VK_IMAGE_ASPECT_STENCIL_BIT:VK_IMAGE_ASPECT_DEPTH_BIT),0,0,1};region.extent={s.width,s.height,1};
                copy(s.image.image,scene.depth.image,region);barrier();
                // S8D24 keeps the stencil, and depth in steps of 24 bits.
                if(packed){pass(s.multisampled?std::span<const uint32_t>(round_samples_shader):round_depth_shader,s.image.view,scene.depth,s.multisampled);scene.stencil_used=true;}
                return true;
            }
            return false;
        }
        const bool uniform=!stencil||std::all_of(stencil->begin(),stencil->end(),[&](uint8_t v){return v==info.background_stencil;});
        if(scene.multisampled&&(!uniform||!sample_shading))return false;
        prepare_depth(scene);pause();
        const uint32_t width=info.target_width,height=info.target_height;
        const auto depth=reserve(context->depth.size()*4);
        if(!scene.multisampled){
            std::memcpy(depth.data,context->depth.data(),context->depth.size()*4);upload(scene.depth,depth,0,0,VK_IMAGE_ASPECT_DEPTH_BIT);
            if(!uniform){const auto bytes=reserve(stencil->size());std::memcpy(bytes.data,stencil->data(),stencil->size());upload(scene.depth,bytes,0,0,VK_IMAGE_ASPECT_STENCIL_BIT);scene.stencil_used=true;}
            barrier();return true;
        }
        for(size_t y=0;y<size_t(height)*2;y++)for(size_t x=0;x<size_t(width)*2;x++)
            std::memcpy(depth.data+4*(y*width*2+x),&context->depth[4*(y/2*width+x/2)+(y&1)*2+(x&1)],4);
        Image wide=make_image(VK_FORMAT_R32_SFLOAT,width*2,height*2,VK_IMAGE_USAGE_SAMPLED_BIT|VK_IMAGE_USAGE_TRANSFER_DST_BIT);
        upload(wide,depth);barrier();pass(contract_depth_shader,wide.view,scene.depth,true);retire(wide);
        return true;
    }
    // Records what differs from the state before, or all of it.
    void dynamic_state(VkCommandBuffer c,const Dynamic& was,const Dynamic& now,bool all){
        const auto changed=[&](auto Dynamic::* part){return all||was.*part!=now.*part;};
        if(changed(&Dynamic::constants))vkCmdPushConstants(c,layout,VK_SHADER_STAGE_VERTEX_BIT,0,sizeof now.constants,now.constants.data());
        if(changed(&Dynamic::width)||changed(&Dynamic::height)){const VkViewport viewport{0,0,float(now.width),float(now.height),0,1};vkCmdSetViewport(c,0,1,&viewport);}
        if(changed(&Dynamic::scissor)){const auto& s=now.scissor;const VkRect2D scissor{{s[0],s[1]},{uint32_t(s[2]),uint32_t(s[3])}};vkCmdSetScissor(c,0,1,&scissor);}
        if(changed(&Dynamic::cull))vkCmdSetCullMode(c,now.cull);
        if(changed(&Dynamic::topology))vkCmdSetPrimitiveTopology(c,now.topology);
        if(changed(&Dynamic::depth))vkCmdSetDepthTestEnable(c,now.depth);
        if(changed(&Dynamic::depth_write))vkCmdSetDepthWriteEnable(c,now.depth_write);
        if(changed(&Dynamic::depth_func))vkCmdSetDepthCompareOp(c,VkCompareOp(now.depth_func));
        if(changed(&Dynamic::bias))vkCmdSetDepthBias(c,0,0,float(now.bias));
        // SceGxmStencilOp and SceGxmStencilFunc number their values like Vulkan.
        // The clockwise side, the back of GXM, is Vulkan's front in these pipelines.
        if(changed(&Dynamic::stencil))vkCmdSetStencilTestEnable(c,now.stencil);
        if(changed(&Dynamic::stencil_words)||changed(&Dynamic::stencil_refs))for(uint32_t side=0;side<2;side++){
            const uint32_t s=now.stencil_words[side];const VkStencilFaceFlags face=side?VK_STENCIL_FACE_FRONT_BIT:VK_STENCIL_FACE_BACK_BIT;
            vkCmdSetStencilOp(c,face,VkStencilOp(s>>22&7),VkStencilOp(s>>16&7),VkStencilOp(s>>19&7),VkCompareOp(s>>25&7));
            vkCmdSetStencilCompareMask(c,face,s>>8&255);vkCmdSetStencilWriteMask(c,face,s&255);vkCmdSetStencilReference(c,face,now.stencil_refs[side]);
        }
    }
    bool draw(Machine& m,Gxm::Context& context,const GpuDraw& draw,std::string& reason) override {
        auto& scene=*context.gpu;
        if(scene.has_color&&!scene.info.color.pages)throw Fault("GXM color surface was unmapped during its scene");
        Program* const vertex=program(*draw.vertex);Program* const fragment=draw.fragment?program(*draw.fragment):nullptr;
        if(!vertex||(draw.fragment&&!fragment))return decline(reason,"a program has no SPIR-V form");
        if(draw.mixed_depth)return decline(reason,"front and back differ in depth state");
        const bool lines=draw.primitive==0x04000000u;
        if(lines&&draw.line_width!=1)return decline(reason,"a line is wider than one pixel");
        if(draw.vertex_uniforms.size_bytes()>uniform_range||draw.fragment_uniforms.size_bytes()>uniform_range||buffer_bytes(draw)>storage_range)return decline(reason,"uniform buffer size");
        if(fragment){
            // Two inputs cannot share a location, even when they read the same output.
            uint32_t seen=0;
            for(auto [location,place]:fragment->inputs){
                const uint32_t slot=location/2,at=2*(slot>=2&&slot<12?draw.routes[slot-2]:slot)+(location&1);
                if(at>31||seen>>at&1)return decline(reason,"two fragment inputs read one vertex output");
                seen|=1u<<at;
            }
        }
        std::array<std::array<uint64_t,3>,32> images;size_t image_count=0;
        for(auto* p:{vertex,fragment})if(p)for(uint32_t unit=0;unit<16;unit++)if(p->units>>unit&1){
            auto* const t=(p==vertex?draw.vertex_textures:draw.fragment_textures)[unit];
            if(!t)return decline(reason,"a program reads an undeclared texture unit");
            if((t->source.faces==6)!=bool(p->cubes>>unit&1))return decline(reason,"texture type");
            const bool gathered=p->gathers>>unit&1,sampled=!gathered||p->sampled_gathers>>unit&1;
            if((sampled&&((t->source.red_only&&p->whole>>unit&1)||(t->source.format==GpuTextureSource::r32f&&t->source.linear&&!linear_floats)))||((t->source.levels>1||t->source.mixed)&&(gathered||p==vertex)))return decline(reason,"texture read form");
            images[image_count++]={(p==vertex?vertex_textures:fragment_textures)+unit,std::bit_cast<uint64_t>(t->image.view),std::bit_cast<uint64_t>(t->sampler)};
        }
        // Streams: attributes that interleave share one copy. The recorder copies them, as the GPU would read them: some time
        // before the end of the scene, which waits for it. Until then the guest may not change them.
        [[maybe_unused]] auto& [key,streams,stream_of,sources,formats,input,buffers,offsets]=scratch;const size_t taken=vertex->attributes.size();
        streams.clear();stream_of.assign(taken,~0u);sources.assign(taken,nullptr);formats.assign(taken,VK_FORMAT_UNDEFINED);
        input.bindings.clear();input.attributes.clear();buffers.clear();offsets.clear();
        for(const auto& a:draw.attributes){
            const auto found=std::find(vertex->attributes.begin(),vertex->attributes.end(),a.reg);
            if(found==vertex->attributes.end()){if(a.used)return decline(reason,"a vertex attribute starts inside a program input");continue;}
            const auto location=size_t(found-vertex->attributes.begin());
            if(sources[location])return decline(reason,"two vertex attributes fill one program input");
            sources[location]=&a;formats[location]=vertex_format(a);
            const bool aligned=!(a.stride%(coarse_strides?4:a.size)||uint64_t(a.data)%a.size)&&a.stride<=limits.maxVertexInputBindingStride;
            if(formats[location]==VK_FORMAT_UNDEFINED||!aligned)continue;
            const uint8_t* const last=a.data+a.bytes;
            for(uint32_t i=0;i<streams.size()&&stream_of[location]==~0u;i++){
                auto& s=streams[i];
                if(s.stride!=a.stride||s.instanced!=a.instanced)continue;
                const auto first=std::min(uint64_t(s.first),uint64_t(a.data)),end=std::max(uint64_t(s.last),uint64_t(last)),apart=std::max(uint64_t(s.first),uint64_t(a.data))-first;
                if(apart>=a.stride)continue;
                s.first=reinterpret_cast<const uint8_t*>(first);s.last=reinterpret_cast<const uint8_t*>(end);stream_of[location]=i;
            }
            if(stream_of[location]==~0u){stream_of[location]=uint32_t(streams.size());streams.push_back({a.data,last,a.stride,a.instanced});}
        }
        // Everything is known: from here on the draw happens.
        if(scene.has_color){
            if(!scene.color||!(scene.multisampled||scene.color->newer))scene.color=&color_surface(m,scene);
            if(scene.multisampled&&!scene.samples.image){
                scene.samples=pooled(sample_pool,scene.color->image.format,scene.color_width,scene.color_height,true,VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT|VK_IMAGE_USAGE_SAMPLED_BIT|VK_IMAGE_USAGE_TRANSFER_SRC_BIT);
                pass(copy_shader,scene.color->image.view,scene.samples,true);
            }
        }
        prepare_depth(scene);
        if(scene.color&&!scene.multisampled){
            if(!scene.color->newer)mark_newer(m,*scene.color);
            if(touched!=scene.color)stamp();
            scene.color->redrawn();
            touched=scene.color;
        }
        for(const auto& s:streams){
            const auto bytes=size_t(s.last-s.first),skew=size_t(s.first)&3;const auto to=reserve(bytes+skew);
            recorder->add([to=to.data+skew,from=s.first,bytes]{std::memcpy(to,from,bytes);});
            input.bindings.push_back({uint32_t(buffers.size()),s.stride,s.instanced?VK_VERTEX_INPUT_RATE_INSTANCE:VK_VERTEX_INPUT_RATE_VERTEX});buffers.push_back(to.chunk->buffer);offsets.push_back(to.offset+skew);
        }
        for(uint32_t location=0;location<sources.size();location++){
            const auto* a=sources[location];
            if(a&&stream_of[location]!=~0u){input.attributes.push_back({location,stream_of[location],formats[location],uint32_t(a->data-streams[stream_of[location]].first)});continue;}
            const auto binding=uint32_t(buffers.size());const bool packed=a&&formats[location]!=VK_FORMAT_UNDEFINED;
            input.attributes.push_back({location,binding,packed?formats[location]:VK_FORMAT_R32G32B32A32_SFLOAT,0});
            if(!a){input.bindings.push_back({binding,0,VK_VERTEX_INPUT_RATE_VERTEX});buffers.push_back(zeros.buffer);offsets.push_back(0);continue;}
            const size_t width=size_t(a->size)*a->components,count=(a->bytes-width)/std::max(a->stride,1u)+1;
            // PCSF00438 keeps halves at odd addresses in 19-byte vertices: a device wants them moved.
            const size_t step=packed?(width+3)/4*4:16;const auto to=reserve(step*count);
            if(packed)recorder->add([to=to.data,from=a->data,step,count,width,stride=a->stride]{
                const auto move=[&]<size_t bytes>(){for(size_t i=0;i<count;i++)std::memcpy(to+step*i,from+i*stride,bytes);};
                switch(width){
                case 1:move.operator()<1>();break;case 2:move.operator()<2>();break;case 3:move.operator()<3>();break;case 4:move.operator()<4>();break;
                case 6:move.operator()<6>();break;case 8:move.operator()<8>();break;case 12:move.operator()<12>();break;default:move.operator()<16>();break;
                }
            });
            // Converted: a format this device does not fetch.
            else for(size_t i=0;i<count;i++){
                std::array<float,4> value{0,0,0,1};
                for(uint32_t k=0;k<a->components;k++){
                    const uint8_t* const from=a->data+i*a->stride+size_t(k)*a->size;uint32_t raw=0;std::memcpy(&raw,from,a->size);
                    constexpr float largest[4]{255,127,65535,32767};const uint32_t kind=a->format&3;
                    const int number=kind==1?int8_t(raw):kind==3?int16_t(raw):int(raw);
                    value[k]=a->format==9?std::bit_cast<float>(raw):a->format==8?std::bit_cast<float>(usse_unpack_f16(uint16_t(raw))):
                        a->format&4?std::max(float(number)/largest[kind],-1.0f):float(number);
                }
                std::memcpy(to.data+16*i,value.data(),16);
            }
            input.bindings.push_back({binding,a->stride?uint32_t(step):0u,a->instanced?VK_VERTEX_INPUT_RATE_INSTANCE:VK_VERTEX_INPUT_RATE_VERTEX});buffers.push_back(to.chunk->buffer);offsets.push_back(to.offset);
        }
        // Indices; a fan becomes a list.
        const bool fan=draw.primitive==0x10000000u;const uint32_t size=draw.wide?4:2,triangles=draw.per_instance>2?draw.per_instance-2:0;
        const auto indices=reserve(std::max<size_t>(size_t(fan?3*triangles:draw.per_instance)*size,4));
        if(!fan)recorder->add([to=indices.data,from=draw.indices,bytes=size_t(draw.per_instance)*size]{std::memcpy(to,from,bytes);});
        else for(uint32_t i=0;i<triangles;i++)for(uint32_t k=0;k<3;k++)std::memcpy(indices.data+size_t(3*i+k)*size,draw.indices+size_t(k?i+k:0)*size,size);
        // Uniforms, all three in one buffer.
        const VkDeviceSize align=std::max<VkDeviceSize>({limits.minUniformBufferOffsetAlignment,limits.minStorageBufferOffsetAlignment,16});
        auto up=[&](VkDeviceSize v){return (v+align-1)/align*align;};
        const VkDeviceSize second=up(draw.vertex_uniforms.size_bytes()),third=second+up(draw.fragment_uniforms.size_bytes());
        const auto uniforms=reserve(third+buffer_bytes(draw),align,third+storage_range);
        std::memcpy(uniforms.data,draw.vertex_uniforms.data(),draw.vertex_uniforms.size_bytes());std::memcpy(uniforms.data+second,draw.fragment_uniforms.data(),draw.fragment_uniforms.size_bytes());
        for(size_t at=0;const auto& buffer:draw.vertex_buffers){
            if(!buffer.empty())std::memcpy(uniforms.data+third+at,buffer.data(),buffer.size());
            at+=up16(buffer.size());
        }
        const auto set=descriptor_set(uniforms.chunk->buffer,{images.data(),image_count});
        const auto topology=lines?VK_PRIMITIVE_TOPOLOGY_LINE_LIST:draw.primitive==0x0c000000u?VK_PRIMITIVE_TOPOLOGY_TRIANGLE_STRIP:VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;
        const auto made=pipeline(draw,scene,*vertex,fragment,input);

        resume(scene);const auto area=extent(scene);
        struct Streams {uint32_t first,count;std::array<VkBuffer,8> buffers;std::array<VkDeviceSize,8> offsets;};
        for(size_t first=0;first<buffers.size();first+=8){
            Streams s{uint32_t(first),uint32_t(std::min<size_t>(buffers.size()-first,8)),{},{}};
            std::copy_n(buffers.begin()+ptrdiff_t(first),s.count,s.buffers.begin());std::copy_n(offsets.begin()+ptrdiff_t(first),s.count,s.offsets.begin());
            record([this,s](VkCommandBuffer c){vkCmdBindVertexBuffers(c,s.first,s.count,s.buffers.data(),s.offsets.data());});
        }
        // Window position = offset + scale * clip / w, in pixels with y down, as a clip-space position of the render area.
        const auto& v=draw.viewport;
        const int x0=std::max(draw.clip_x0,0),y0=std::max(draw.clip_y0,0),x1=std::min(draw.clip_x1+1,int(area.width)),y1=std::min(draw.clip_y1+1,int(area.height));
        const Dynamic now{{float(2*v[1]/area.width),float(2*v[0]/area.width-1),float(2*v[3]/area.height),float(2*v[2]/area.height-1),float(v[5]),float(v[4]+draw.bias_units*0x1p-24)},
            area.width,area.height,{x0,y0,std::max(x1-x0,0),std::max(y1-y0,0)},VkCullModeFlags(draw.cull==1?VK_CULL_MODE_FRONT_BIT:draw.cull==2?VK_CULL_MODE_BACK_BIT:VK_CULL_MODE_NONE),topology,
            draw.depth,draw.depth_write,draw.stencil,draw.depth_func,draw.bias_factor,draw.stencil_words,draw.stencil_refs};
        scene.stencil_used|=draw.stencil;
        const std::array<uint32_t,3> places{uint32_t(uniforms.offset),uint32_t(uniforms.offset+second),uint32_t(uniforms.offset+third)};
        // The instances, of which the last one may be incomplete.
        const auto points=[&](uint32_t n){return fan?n>2?3*(n-2):0:n;};
        const uint32_t complete=draw.count/draw.per_instance;const std::array<uint32_t,3> calls{points(draw.per_instance),complete,points(draw.count%draw.per_instance)};
        record([this,made,set,places,now,calls,index_buffer=indices.chunk->buffer,index_offset=indices.offset,wide=draw.wide,lowest=draw.lowest](VkCommandBuffer c){
            const bool fresh=!recorded.bound;if(recorded.bound!=made){vkCmdBindPipeline(c,VK_PIPELINE_BIND_POINT_GRAPHICS,made);recorded.bound=made;}
            vkCmdBindDescriptorSets(c,VK_PIPELINE_BIND_POINT_GRAPHICS,layout,0,1,&set,3,places.data());
            vkCmdBindIndexBuffer(c,index_buffer,index_offset,wide?VK_INDEX_TYPE_UINT32:VK_INDEX_TYPE_UINT16);
            dynamic_state(c,std::exchange(recorded.state,now),now,fresh);
            if(calls[0]&&calls[1])vkCmdDrawIndexed(c,calls[0],calls[1],0,-int32_t(lowest),0);
            if(calls[2])vkCmdDrawIndexed(c,calls[2],1,0,-int32_t(lowest),calls[1]);
        });
        scene.drawn=true;draws++;
        return true;
    }
    void leave(Machine&,Gxm::Context& context,std::vector<uint8_t>& stencil) override {
        auto& scene=*context.gpu;std::optional<Slice> samples,depth,stencils;
        if(scene.multisampled&&scene.samples.image)samples=fetch(scene.samples,true,false);
        if(scene.depth_cleared)depth=fetch(scene.depth,scene.multisampled,false);
        if(scene.stencil_used)stencils=fetch(scene.depth,scene.multisampled,true);
        if(samples||depth)finish();
        auto spread=[&](auto& to,const uint8_t* from,uint32_t width,uint32_t height){
            using Value=typename std::remove_reference_t<decltype(to)>::value_type;
            to.resize(size_t(width)*height*(scene.multisampled?4:1));
            if(!scene.multisampled){std::memcpy(to.data(),from,to.size()*sizeof(Value));return;}
            for(size_t y=0;y<size_t(height)*2;y++)for(size_t x=0;x<size_t(width)*2;x++)
                std::memcpy(&to[4*(y/2*width+x/2)+(y&1)*2+(x&1)],from+(y*width*2+x)*sizeof(Value),sizeof(Value));
        };
        if(samples)spread(context.samples,samples->data,scene.color_width,scene.color_height);
        if(depth){spread(context.depth,depth->data,scene.info.target_width,scene.info.target_height);context.depth_ready=true;}
        if(stencils)spread(stencil,stencils->data,scene.info.target_width,scene.info.target_height);
        release_scene(scene);context.gpu.reset();
    }
    void end(Machine& m,Gxm::Context& context,bool store_depth) override {
        auto& scene=*context.gpu;pause();
        if(scene.color){
            if(scene.multisampled){
                scene.color=&color_surface(m,scene);scene.color->redrawn();pause();
                VkImageResolve region{};region.srcSubresource=region.dstSubresource={VK_IMAGE_ASPECT_COLOR_BIT,0,0,1};
                region.srcOffset=region.dstOffset={int32_t(context.left),int32_t(context.top),0};region.extent={context.width-context.left,context.height-context.top,1};
                record([this,region,from=scene.samples.image,to=scene.color->image.image](VkCommandBuffer c){vkCmdResolveImage(c,from,VK_IMAGE_LAYOUT_GENERAL,to,VK_IMAGE_LAYOUT_GENERAL,1,&region);});barrier();
            }
            mark_newer(m,*scene.color);
            // Copied now, the host does not wait for the whole drawing when it reads the surface.
            if(auto& s=*scene.color;std::exchange(s.host_reads,false)){const auto at=fetch(s.image,false,false);s.copied=Surface::Copy{at,current,batches[current]->serial};}
        }
        if(store_depth){
            prepare_depth(scene);const auto& info=scene.info;
            Surface* found=nullptr;
            for(auto& s:surfaces)if(s.depth&&s.range.pages==info.depth.pages&&s.range.first==info.depth.first&&s.range.last==info.depth.last&&s.width==info.target_width&&s.height==info.target_height&&s.multisampled==scene.multisampled)found=&s;
            if(!found){surfaces.emplace_back();found=&surfaces.back();found->range=info.depth;found->depth=true;found->width=info.target_width;found->height=info.target_height;found->multisampled=scene.multisampled;}
            found->stride=((info.depth_control>>3&255)+1)*32;found->control=info.depth_control;found->word=info.depth_word;found->last_use=scene_count;
            std::swap(found->image,scene.depth);mark_newer(m,*found);
        }
        release_scene(scene);context.gpu.reset();
        submit();recorder->settle();
    }
};
}
std::shared_ptr<GpuRenderer> GpuRenderer::create(std::string& reason,bool validate){
    auto made=std::make_shared<Vulkan>();
    try{if(made->start(reason,validate))return made;}catch(const Fault& error){reason=error.what();}
    return nullptr;
}
GpuPages::~GpuPages(){if(auto from=renderer.lock())from->forget(*this);}
}
