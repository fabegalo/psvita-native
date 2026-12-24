#include "host.hpp"
#include <psvn/runtime.hpp>
#include <algorithm>
#include <cstring>
#include <string>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace psvn::host {
namespace {
// The few SDL 2 declarations used here. SDL keeps this ABI for all of version 2 (zlib license, D52).
struct AudioSpec {int freq;uint16_t format;uint8_t channels,silence;uint16_t samples,padding;uint32_t size;void* callback;void* userdata;};
struct WindowEvent {uint32_t type,timestamp,window;uint8_t event,padding[3];int32_t data1,data2;};
struct MotionEvent {uint32_t type,timestamp,window,which,state;int32_t x,y,xrel,yrel;};
struct ButtonEvent {uint32_t type,timestamp,window,which;uint8_t button,state,clicks,padding;int32_t x,y;};
union Event {uint32_t type;WindowEvent window;MotionEvent motion;ButtonEvent button;uint8_t size[128];};
constexpr uint32_t init_audio=0x10,init_video=0x20,window_resizable=0x20,window_undefined=0x1fff0000;
constexpr uint32_t event_quit=0x100,event_window=0x200,event_motion=0x400,event_down=0x401,event_up=0x402;
constexpr uint8_t window_exposed=3,window_resized=6,window_focus_lost=13,window_close=14;
constexpr uint32_t pixels_rgbx=0x16762004u; // SDL_PIXELFORMAT_ABGR8888: red in the first byte
constexpr int texture_streaming=1;
constexpr uint16_t audio_s16=0x8010;

#define PSVN_SDL(X) \
    X(void,SDL_SetMainReady,(void)) X(int,SDL_InitSubSystem,(uint32_t)) X(void,SDL_QuitSubSystem,(uint32_t)) \
    X(const char*,SDL_GetError,(void)) X(int,SDL_SetHint,(const char*,const char*)) \
    X(void*,SDL_CreateWindow,(const char*,int,int,int,int,uint32_t)) X(void,SDL_DestroyWindow,(void*)) \
    X(void,SDL_GetWindowSize,(void*,int*,int*)) X(int,SDL_CaptureMouse,(int)) \
    X(void*,SDL_CreateRenderer,(void*,int,uint32_t)) X(void,SDL_DestroyRenderer,(void*)) \
    X(void*,SDL_CreateTexture,(void*,uint32_t,int,int,int)) X(void,SDL_DestroyTexture,(void*)) \
    X(int,SDL_UpdateTexture,(void*,const void*,const void*,int)) X(int,SDL_RenderClear,(void*)) \
    X(int,SDL_RenderCopy,(void*,void*,const void*,const void*)) X(void,SDL_RenderPresent,(void*)) \
    X(int,SDL_PollEvent,(Event*)) X(const uint8_t*,SDL_GetKeyboardState,(int*)) X(int,SDL_GetScancodeFromKey,(int32_t)) \
    X(uint32_t,SDL_OpenAudioDevice,(const char*,int,const AudioSpec*,AudioSpec*,int)) X(void,SDL_CloseAudioDevice,(uint32_t)) \
    X(void,SDL_PauseAudioDevice,(uint32_t,int)) X(int,SDL_QueueAudio,(uint32_t,const void*,uint32_t)) \
    X(uint32_t,SDL_GetQueuedAudioSize,(uint32_t))

std::filesystem::path& folder(){static std::filesystem::path path;return path;}

struct Library {
#define PSVN_SDL_POINTER(result,name,arguments) result(*name) arguments=nullptr;
    PSVN_SDL(PSVN_SDL_POINTER)
#undef PSVN_SDL_POINTER
    Library(){
#ifdef _WIN32
        // Only the one beside the executable: the search path of Windows could name any other program's copy.
        const auto handle=LoadLibraryExW((folder()/"SDL2.dll").c_str(),nullptr,LOAD_WITH_ALTERED_SEARCH_PATH);
        auto find=[&](const char* name){return handle?reinterpret_cast<void*>(GetProcAddress(handle,name)):nullptr;};
#else
        void* handle=nullptr;
#ifdef __APPLE__
        const std::initializer_list<const char*> names={"libSDL2.dylib","libSDL2-2.0.0.dylib"};
#else
        const std::initializer_list<const char*> names={"libSDL2-2.0.so.0"};
#endif
        for(const char* name:names)if(!handle&&!folder().empty())handle=dlopen((folder()/name).c_str(),RTLD_NOW|RTLD_LOCAL);
        for(const char* name:names)if(!handle)handle=dlopen(name,RTLD_NOW|RTLD_LOCAL);
        auto find=[&](const char* name){return handle?dlsym(handle,name):nullptr;};
#endif
        if(!handle)throw Fault("the SDL2 library was not found beside the program");
#define PSVN_SDL_LOAD(result,name,arguments) name=reinterpret_cast<result(*)arguments>(find(#name));if(!name)throw Fault("the SDL2 library is incomplete");
        PSVN_SDL(PSVN_SDL_LOAD)
#undef PSVN_SDL_LOAD
        SDL_SetMainReady();
        SDL_SetHint("SDL_RENDER_SCALE_QUALITY","1");
        SDL_SetHint("SDL_APP_NAME","psvita-native");
    }
};
const Library& sdl(){static const Library library;return library;}
[[noreturn]] void fail(const char* what){throw Fault(std::string(what)+": "+sdl().SDL_GetError());}
}

void library_folder(const std::filesystem::path& path){folder()=path;}

bool linked(const std::filesystem::path& path){
#ifdef _WIN32
    const auto attributes=GetFileAttributesW(path.c_str());
    return attributes==INVALID_FILE_ATTRIBUTES||(attributes&FILE_ATTRIBUTE_REPARSE_POINT);
#else
    return std::filesystem::is_symlink(std::filesystem::symlink_status(path));
#endif
}

Window::Window(){
    const auto& s=sdl();
    if(s.SDL_InitSubSystem(init_video))fail("no window system is available");
    window=s.SDL_CreateWindow("psvita-native | original software | arrows, Z/X/C/V",int(window_undefined),int(window_undefined),960,544,window_resizable);
    if(window)renderer=s.SDL_CreateRenderer(window,-1,0);
    if(!renderer){
        const std::string why=s.SDL_GetError();
        if(window)s.SDL_DestroyWindow(window);
        s.SDL_QuitSubSystem(init_video);
        throw Fault("the session window could not be created: "+why);
    }
}
Window::~Window(){
    const auto& s=sdl();
    if(texture)s.SDL_DestroyTexture(texture);
    s.SDL_DestroyRenderer(renderer);s.SDL_DestroyWindow(window);
    s.SDL_QuitSubSystem(init_video);
}
bool Window::poll(std::vector<PointerEvent>& pointer){
    const auto& s=sdl();
    bool open=true;
    auto add=[&](PointerEvent::Kind kind,int x=0,int y=0){
        PointerEvent event{kind,x,y};s.SDL_GetWindowSize(window,&event.width,&event.height);pointer.push_back(event);
    };
    for(Event event;s.SDL_PollEvent(&event);){
        if(event.type==event_quit)open=false;
        else if(event.type==event_window){
            if(event.window.event==window_close)open=false;
            else if(event.window.event==window_exposed||event.window.event==window_resized)exposed=true;
            else if(event.window.event==window_focus_lost)add(PointerEvent::Kind::release);
        }
        else if(event.type==event_motion){if(event.motion.state&1u)add(PointerEvent::Kind::move,event.motion.x,event.motion.y);}
        else if(event.type==event_down&&event.button.button==1){s.SDL_CaptureMouse(1);add(PointerEvent::Kind::press,event.button.x,event.button.y);}
        else if(event.type==event_up&&event.button.button==1){s.SDL_CaptureMouse(0);add(PointerEvent::Kind::release);}
    }
    // Key codes, not positions: the letters stay the same on every keyboard layout. SDL clears them without the focus.
    constexpr int32_t scancode=0x40000000;
    static constexpr std::pair<int32_t,uint32_t> keys[]{{scancode|0x52,16},{scancode|0x4f,32},{scancode|0x51,64},{scancode|0x50,128},
        {'z',0x4000},{'x',0x2000},{'c',0x8000},{'v',0x1000},{'\r',8},{' ',1},{'q',256},{'e',512},{scancode|0x4a,0x10000}};
    int count=0;const auto* state=s.SDL_GetKeyboardState(&count);
    held=0;
    for(const auto& [key,mask]:keys)if(const int code=s.SDL_GetScancodeFromKey(key);code>0&&code<count&&state[code])held|=mask;
    return open;
}
void Window::present(const uint8_t* pixels,uint32_t pitch,uint32_t width,uint32_t height){
    const auto& s=sdl();
    exposed=false;
    if(pixels&&(!texture||texture_width!=width||texture_height!=height)){
        if(texture)s.SDL_DestroyTexture(texture);
        texture=s.SDL_CreateTexture(renderer,pixels_rgbx,texture_streaming,int(width),int(height));
        if(!texture)fail("the panel texture could not be created");
        texture_width=width;texture_height=height;
    }
    if(pixels&&s.SDL_UpdateTexture(texture,nullptr,pixels,int(pitch*4)))fail("the panel could not be uploaded");
    s.SDL_RenderClear(renderer);
    if(pixels)s.SDL_RenderCopy(renderer,texture,nullptr,nullptr);
    s.SDL_RenderPresent(renderer);
}

bool AudioStream::open(unsigned rate){
    const auto& s=sdl();
    if(s.SDL_InitSubSystem(init_audio))return false;
    // Around 10 ms per device request, and a lead of two requests.
    AudioSpec wanted{};wanted.freq=int(rate);wanted.format=audio_s16;wanted.channels=2;wanted.samples=uint16_t(rate>=32000?512:rate>=16000?256:128);
    device=s.SDL_OpenAudioDevice(nullptr,0,&wanted,nullptr,0);
    if(!device){s.SDL_QuitSubSystem(init_audio);return false;}
    lead=wanted.samples*2u*4u;
    s.SDL_PauseAudioDevice(device,0);
    return true;
}
bool AudioStream::playing() const {return sdl().SDL_GetQueuedAudioSize(device)>lead;}
bool AudioStream::drained() const {return !sdl().SDL_GetQueuedAudioSize(device);}
bool AudioStream::queue(const std::vector<int16_t>& samples){
    const auto& s=sdl();
    if(!s.SDL_GetQueuedAudioSize(device)){
        const std::vector<uint8_t> silence(lead);
        if(s.SDL_QueueAudio(device,silence.data(),lead))return false;
    }
    return !s.SDL_QueueAudio(device,samples.data(),uint32_t(samples.size()*2));
}
void AudioStream::close(){
    if(!device)return;
    sdl().SDL_CloseAudioDevice(device);sdl().SDL_QuitSubSystem(init_audio);device=0;
}
}
