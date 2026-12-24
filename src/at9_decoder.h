#pragma once
/* C adapter over the unchanged MIT decoder in third_party/libatrac9, whose headers are not valid C++. */
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct At9StreamInfo {
    uint32_t channels, sampling_rate, superframe_bytes, superframe_frames, frame_samples;
} At9StreamInfo;
/* Null when the four configuration bytes are not a stream the decoder supports. */
void* at9_decoder_create(const uint8_t config[4], At9StreamInfo* info);
void at9_decoder_destroy(void* decoder);
/* One frame of 16-bit interleaved PCM. `data` needs AT9_DECODER_PADDING readable bytes after the superframe, because
   the bit reader does not check its end. Returns 0 or the decoder's status. */
#define AT9_DECODER_PADDING 8192
int at9_decoder_frame(void* decoder, const uint8_t* data, int16_t* pcm, uint32_t* bytes_used);
#ifdef __cplusplus
}
#endif
