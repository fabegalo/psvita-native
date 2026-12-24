#pragma once
/* C adapter over the Apache-2.0 decoder in third_party/libxaac, whose headers are not valid C++. */
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#define AAC_DECODER_FRAME_SAMPLES 1024
/* AAC-LC of `channels` (1 or 2) channels, as raw data blocks. Null when out of memory or the rate is not an AAC rate. */
void* aac_decoder_create(uint32_t sampling_rate, uint32_t channels);
void aac_decoder_destroy(void* decoder);
/* One raw data block to AAC_DECODER_FRAME_SAMPLES samples per channel of 16-bit interleaved PCM. Returns 0 or the
   decoder's status. */
int aac_decoder_frame(void* decoder, const uint8_t* data, uint32_t size, int16_t* pcm, uint32_t* bytes_used);
#ifdef __cplusplus
}
#endif
