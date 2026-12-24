#include "aac_decoder.h"
#include "ixheaac_type_def.h"
#include "ixheaacd_aac_config.h"
#include "ixheaacd_apicmd_standards.h"
#include "ixheaacd_memory_standards.h"
#include <stdlib.h>
#include <string.h>

IA_ERRORCODE ixheaacd_dec_api(pVOID object, WORD32 command, WORD32 index, pVOID value);

enum { max_blocks = 8 };
typedef struct AacDecoder {
    void* blocks[max_blocks];
    int block_count;
    void* object;
    uint8_t* input;
    int16_t* output;
    uint32_t input_size, channels;
    int started;
} AacDecoder;

static void* allocate(AacDecoder* decoder, uint32_t size, uint32_t alignment) {
    uint8_t* block;
    if (decoder->block_count == max_blocks) return NULL;
    block = calloc(1, (size_t)size + alignment);
    if (!block) return NULL;
    decoder->blocks[decoder->block_count++] = block;
    return block + (alignment - (uintptr_t)block % alignment) % alignment;
}

static int start(AacDecoder* decoder, const uint8_t* data, uint32_t size) {
    WORD32 bytes = (WORD32)size;
    UWORD32 done = 0;
    memcpy(decoder->input, data, size);
    if (ixheaacd_dec_api(decoder->object, IA_API_CMD_SET_INPUT_BYTES, 0, &bytes) ||
        ixheaacd_dec_api(decoder->object, IA_API_CMD_INIT, IA_CMD_TYPE_INIT_PROCESS, NULL) ||
        ixheaacd_dec_api(decoder->object, IA_API_CMD_INIT, IA_CMD_TYPE_INIT_DONE_QUERY, &done))
        return -1;
    return (int)done;
}

void* aac_decoder_create(uint32_t sampling_rate, uint32_t channels) {
    static const uint32_t rates[] = {96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000};
    AacDecoder* decoder;
    void* memory;
    uint8_t config[2];
    UWORD32 size = 0, count = 0, i, rate = 0;
    WORD32 value;
    while (rate < sizeof rates / sizeof *rates && rates[rate] != sampling_rate) rate++;
    if (rate == sizeof rates / sizeof *rates || channels < 1 || channels > 2) return NULL;
    decoder = calloc(1, sizeof *decoder);
    if (!decoder) return NULL;
    decoder->channels = channels;
    if (ixheaacd_dec_api(NULL, IA_API_CMD_GET_API_SIZE, 0, &size) || !(decoder->object = allocate(decoder, size, 16)) ||
        ixheaacd_dec_api(decoder->object, IA_API_CMD_INIT, IA_CMD_TYPE_INIT_API_PRE_CONFIG_PARAMS, NULL))
        goto failed;
    value = 16;
    if (ixheaacd_dec_api(decoder->object, IA_API_CMD_SET_CONFIG_PARAM, IA_XHEAAC_DEC_CONFIG_PARAM_PCM_WDSZ, &value)) goto failed;
    value = 1; /* raw data blocks behind an AudioSpecificConfig */
    if (ixheaacd_dec_api(decoder->object, IA_API_CMD_SET_CONFIG_PARAM, IA_XHEAAC_DEC_CONFIG_PARAM_MP4FLAG, &value)) goto failed;
    value = 1; /* 1 turns the limiter off */
    if (ixheaacd_dec_api(decoder->object, IA_API_CMD_SET_CONFIG_PARAM, IA_XHEAAC_DEC_CONFIG_PARAM_PEAK_LIMITER, &value)) goto failed;
    if (ixheaacd_dec_api(decoder->object, IA_API_CMD_GET_MEMTABS_SIZE, 0, &size) || !(memory = allocate(decoder, size, 16)) ||
        ixheaacd_dec_api(decoder->object, IA_API_CMD_SET_MEMTABS_PTR, 0, memory) ||
        ixheaacd_dec_api(decoder->object, IA_API_CMD_INIT, IA_CMD_TYPE_INIT_API_POST_CONFIG_PARAMS, NULL) ||
        ixheaacd_dec_api(decoder->object, IA_API_CMD_GET_N_MEMTABS, 0, &count))
        goto failed;
    for (i = 0; i < count; i++) {
        UWORD32 alignment = 0, type = 0;
        if (ixheaacd_dec_api(decoder->object, IA_API_CMD_GET_MEM_INFO_SIZE, (WORD32)i, &size) ||
            ixheaacd_dec_api(decoder->object, IA_API_CMD_GET_MEM_INFO_ALIGNMENT, (WORD32)i, &alignment) ||
            ixheaacd_dec_api(decoder->object, IA_API_CMD_GET_MEM_INFO_TYPE, (WORD32)i, &type) ||
            !(memory = allocate(decoder, size, alignment < 16 ? 16 : alignment)) ||
            ixheaacd_dec_api(decoder->object, IA_API_CMD_SET_MEM_PTR, (WORD32)i, memory))
            goto failed;
        if (type == IA_MEMTYPE_INPUT) decoder->input = memory, decoder->input_size = size;
        if (type == IA_MEMTYPE_OUTPUT) decoder->output = memory;
    }
    /* AudioSpecificConfig of ISO/IEC 14496-3: object type 2, rate index, channel configuration, 1024 samples */
    config[0] = (uint8_t)(2 << 3 | rate >> 1);
    config[1] = (uint8_t)(rate << 7 | channels << 3);
    if (!decoder->input || !decoder->output || start(decoder, config, sizeof config) < 0) goto failed;
    return decoder;
failed:
    aac_decoder_destroy(decoder);
    return NULL;
}

void aac_decoder_destroy(void* opaque) {
    AacDecoder* decoder = opaque;
    if (!decoder) return;
    while (decoder->block_count) free(decoder->blocks[--decoder->block_count]);
    free(decoder);
}

int aac_decoder_frame(void* opaque, const uint8_t* data, uint32_t size, int16_t* pcm, uint32_t* bytes_used) {
    AacDecoder* decoder = opaque;
    const uint32_t expected = decoder->channels * AAC_DECODER_FRAME_SAMPLES * 2;
    WORD32 bytes = (WORD32)size, used = 0, produced = 0;
    IA_ERRORCODE status;
    if (!size || size > decoder->input_size) return -1;
    if (!decoder->started) { /* the first block completes the initialisation and is then decoded like the others */
        if (start(decoder, data, size) != 1) return -1;
        decoder->started = 1;
    }
    memcpy(decoder->input, data, size);
    status = ixheaacd_dec_api(decoder->object, IA_API_CMD_SET_INPUT_BYTES, 0, &bytes);
    if (!status) status = ixheaacd_dec_api(decoder->object, IA_API_CMD_EXECUTE, IA_CMD_TYPE_DO_EXECUTE, NULL);
    if (!status) status = ixheaacd_dec_api(decoder->object, IA_API_CMD_GET_CURIDX_INPUT_BUF, 0, &used);
    if (!status) status = ixheaacd_dec_api(decoder->object, IA_API_CMD_GET_OUTPUT_BYTES, 0, &produced);
    if (status) return (int)status;
    if ((uint32_t)produced != expected || used < 0) return -1;
    memcpy(pcm, decoder->output, expected);
    *bytes_used = (uint32_t)used;
    return 0;
}
