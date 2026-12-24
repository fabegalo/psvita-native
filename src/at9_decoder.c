#include "at9_decoder.h"
#include "decinit.h"
#include "decoder.h"
#include "structures.h"
#include <stdlib.h>
#include <string.h>

void* at9_decoder_create(const uint8_t config[4], At9StreamInfo* info) {
    unsigned char bytes[CONFIG_DATA_SIZE];
    Atrac9Handle* handle = calloc(1, sizeof *handle);
    if (!handle) return NULL;
    memcpy(bytes, config, sizeof bytes);
    if (InitDecoder(handle, bytes, 16) != ERR_SUCCESS) {
        free(handle);
        return NULL;
    }
    info->channels = (uint32_t)handle->Config.ChannelCount;
    info->sampling_rate = (uint32_t)handle->Config.SampleRate;
    info->superframe_bytes = (uint32_t)handle->Config.SuperframeBytes;
    info->superframe_frames = (uint32_t)handle->Config.FramesPerSuperframe;
    info->frame_samples = (uint32_t)handle->Config.FrameSamples;
    return handle;
}

void at9_decoder_destroy(void* decoder) { free(decoder); }

int at9_decoder_frame(void* decoder, const uint8_t* data, int16_t* pcm, uint32_t* bytes_used) {
    int used = 0;
    const At9Status status = Decode(decoder, data, (unsigned char*)pcm, &used);
    *bytes_used = (uint32_t)used;
    return (int)status;
}
