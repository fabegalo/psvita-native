/* Project-owned device probe, not a shader/rendering acceptance test. */
#include <psp2/gxm.h>
#include <psp2/kernel/processmgr.h>

static void display_callback(const void *data) { (void)data; }

int main(void) {
    const SceGxmInitializeParams params = {
        .flags = SCE_GXM_INITIALIZE_FLAG_DEFAULT,
        .displayQueueMaxPendingCount = 1,
        .displayQueueCallback = display_callback,
        .displayQueueCallbackDataSize = sizeof(void *),
        .parameterBufferSize = SCE_GXM_DEFAULT_PARAMETER_BUFFER_SIZE
    };
    int result = sceGxmInitialize(&params);
    if (result == 0) result = sceGxmTerminate();
    sceKernelExitProcess(result);
    return result;
}
