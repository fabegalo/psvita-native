/* Project-owned module enumeration probe; no expected title IDs or module names. */
#include <psp2/kernel/modulemgr.h>
#include <psp2/kernel/processmgr.h>

int main(void) {
    SceUID modules[128];
    SceSize capacity = 128;
    int count = sceKernelGetModuleList(0, 0, 0);
    int result = 1;
    if (count <= 0 || count > 128) goto end;
    if (sceKernelGetModuleList(0, modules, &capacity) || capacity != (SceSize)count) goto end;
    for (SceSize i = 0; i < capacity; ++i) {
        if (modules[i] <= 0) goto end;
        for (SceSize j = 0; j < i; ++j) if (modules[i] == modules[j]) goto end;
    }
    SceUID first = modules[0];
    capacity = 1;
    if (sceKernelGetModuleList(1, modules, &capacity) || capacity != 1 || modules[0] != first) goto end;
    result = 0;
end:
    sceKernelExitProcess(result);
    return result;
}
