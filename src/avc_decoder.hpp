#pragma once
// Adapter over the BSD-2-Clause H.264 decoder in third_party/openh264.
#include <cstdint>
#include <optional>
class ISVCDecoder;
namespace psvn {
// One picture in display order; the planes stay valid until the next call on the same decoder.
struct AvcPicture {
    const uint8_t* y=nullptr;const uint8_t* cb=nullptr;const uint8_t* cr=nullptr;
    uint32_t luma_stride=0,chroma_stride=0;
    uint32_t width=0,height=0; // what the stream displays, without its cropping
    uint64_t timestamp=0;      // of the access unit that carried the picture
};
class AvcDecoder {
    ISVCDecoder* decoder=nullptr;
public:
    AvcDecoder();
    ~AvcDecoder();
    AvcDecoder(const AvcDecoder&)=delete;
    AvcDecoder& operator=(const AvcDecoder&)=delete;
    // One Annex B access unit. `status` is the decoder's own code, zero without errors.
    std::optional<AvcPicture> decode(const uint8_t* data,uint32_t size,uint64_t timestamp,uint32_t& status);
    // The next picture that is only waiting for its turn, as if the stream had ended.
    std::optional<AvcPicture> drain();
};
}
