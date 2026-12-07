/* Project-owned transfer/device test. No shaders or CPU pixel-drawing fallback. */
#include <stdint.h>
#include <psp2/gxm.h>
#include <psp2/display.h>
#include <psp2/ctrl.h>
#include <psp2/kernel/sysmem.h>
#include <psp2/kernel/processmgr.h>

#define WIDTH 960
#define HEIGHT 544
#define PITCH 1024
#define FRAME_BYTES (PITCH * HEIGHT * 4)

static int draw(void *frame, void *scratch, int alternate) {
    int result = sceGxmTransferFill(0xff202020, SCE_GXM_TRANSFER_FORMAT_U8U8U8U8_ABGR,
        frame, 0, 0, WIDTH, HEIGHT, PITCH*4, 0, 0, 0);
    if (result) return result;
    result = sceGxmTransferFill(alternate ? 0xffd04020 : 0xff2020d0,
        SCE_GXM_TRANSFER_FORMAT_U8U8U8U8_ABGR, scratch, 0, 0, WIDTH, HEIGHT, PITCH*4, 0, 0, 0);
    if (result) return result;
    result = sceGxmTransferFill(alternate ? 0xff20d0d0 : 0xff20c020,
        SCE_GXM_TRANSFER_FORMAT_U8U8U8U8_ABGR, scratch, WIDTH/2, 0, WIDTH/2, HEIGHT, PITCH*4, 0, 0, 0);
    if (result) return result;
    result = sceGxmTransferCopy(WIDTH-128, HEIGHT-128, 0, 0, SCE_GXM_TRANSFER_COLORKEY_NONE,
        SCE_GXM_TRANSFER_FORMAT_U8U8U8U8_ABGR, SCE_GXM_TRANSFER_LINEAR, scratch, 64, 64, PITCH*4,
        SCE_GXM_TRANSFER_FORMAT_U8U8U8U8_ABGR, SCE_GXM_TRANSFER_LINEAR, frame, 64, 64, PITCH*4, 0, 0, 0);
    if (result) return result;
    result = sceGxmTransferFill(0xffeeeeee, SCE_GXM_TRANSFER_FORMAT_U8U8U8U8_ABGR,
        frame, 464, 192, 32, 160, PITCH*4, 0, 0, 0);
    return result ? result : sceGxmTransferFinish();
}

int main(void) {
    const SceGxmInitializeParams params = { .parameterBufferSize = SCE_GXM_DEFAULT_PARAMETER_BUFFER_SIZE };
    int result = sceGxmInitialize(&params);
    if (result) goto end;
    unsigned int size = (2 * FRAME_BYTES + 0x3ffff) & ~0x3ffff;
    SceUID block = sceKernelAllocMemBlock("gxm-transfer", SCE_KERNEL_MEMBLOCK_TYPE_USER_CDRAM_RW, size, 0);
    if (block < 0) { result = block; goto end; }
    void *frame;
    result = sceKernelGetMemBlockBase(block, &frame);
    if (result) goto end;
    void *scratch = (uint8_t *)frame + FRAME_BYTES;
    result = sceGxmMapMemory(frame, size, SCE_GXM_MEMORY_ATTRIB_RW);
    if (result) goto end;
    SceDisplayFrameBuf display = { sizeof(display), frame, PITCH, SCE_DISPLAY_PIXELFORMAT_A8B8G8R8, WIDTH, HEIGHT };
    int previous = -1;
    for (;;) {
        SceCtrlData input = {0};
        result = sceCtrlPeekBufferPositive(0, &input, 1);
        if (result < 0) goto end;
        int alternate = (input.buttons & SCE_CTRL_RIGHT) != 0;
        if (alternate != previous) {
            result = draw(frame, scratch, alternate);
            if (result) goto end;
            result = sceDisplaySetFrameBuf(&display, SCE_DISPLAY_SETBUF_IMMEDIATE);
            if (result) goto end;
            previous = alternate;
        }
        if (input.buttons & SCE_CTRL_START) break;
    }
    result = sceGxmUnmapMemory(frame);
    /* Display retains this allocation until process exit. */
    if (!result) result = sceGxmTerminate();
end:
    sceKernelExitProcess(result);
    return result;
}
