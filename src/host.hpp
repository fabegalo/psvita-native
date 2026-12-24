#pragma once
// The session's window, keys, pointer and sound on every host (D52), through the SDL2 library that lies beside the
// executable or, except on Windows, the system's own. Nothing links against it: a test without a window never loads it.
#include <cstdint>
#include <filesystem>
#include <vector>

namespace psvn::host {
// Where to look for the library first. Call it before anything else here.
void library_folder(const std::filesystem::path& folder);
// Whether a path is a link or another kind of reparse point: an installation may not hold any.
bool linked(const std::filesystem::path& path);

struct PointerEvent {
    enum class Kind {press,move,release} kind;
    int x=0,y=0,width=0,height=0; // in the window's own units
};

class Window {
public:
    Window();
    ~Window();
    Window(const Window&)=delete;
    Window& operator=(const Window&)=delete;
    // Reads what happened since the last call; false once the user closed the window or asked the program to end.
    bool poll(std::vector<PointerEvent>& pointer);
    uint32_t buttons() const {return held;}
    // The window lost its pixels since the last present().
    bool stale() const {return exposed;}
    // R8G8B8X8 rows of `pitch` pixels, scaled to the window. Without pixels the panel is black.
    void present(const uint8_t* pixels,uint32_t pitch,uint32_t width,uint32_t height);
private:
    void* window=nullptr;
    void* renderer=nullptr;
    void* texture=nullptr;
    uint32_t texture_width=0,texture_height=0,held=0;
    bool exposed=true;
};

// One output of 16-bit stereo blocks. A block counts as played once only the lead of silence that opened the stream
// is still ahead of the device, so the next block arrives before the device runs dry.
class AudioStream {
public:
    AudioStream()=default;
    ~AudioStream(){close();}
    AudioStream(const AudioStream&)=delete;
    AudioStream& operator=(const AudioStream&)=delete;
    bool open(unsigned rate);
    bool opened() const {return device!=0;}
    bool playing() const;
    bool drained() const;
    bool queue(const std::vector<int16_t>& samples);
    void close();
private:
    uint32_t device=0,lead=0;
};
}
