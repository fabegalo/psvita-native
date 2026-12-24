# Reference audit

Audit date: 2026-12-07. Scope: pinned public documentation, root license evidence,
repository trees and selected source paths. No upstream build, game, shader
corpus, installer or key tool was run. This is a targeted architecture/dependency
review, not an exhaustive correctness, security or legal audit. Upstream runtime
results below are author-reported, not independently reproduced here.

[deps.lock.json](../deps.lock.json) records immutable snapshots separately from
integrated dependencies. This section describes the initial audit; later
adoptions are the decoders of D1, D47 and D48 and the Vulkan headers of D49. Current execution evidence
and external preparation tools are recorded in [compatibility](compatibility.md)
and [notices](../THIRD_PARTY_NOTICES.md).

## Native project family

The seven boundaries, single state, generic fixes and original-system lifecycle
are the common architecture. Implementation and exceptions are console-specific.
READMEs and maintainer instruction files were read at the following snapshots,
without importing unrelated exceptions.

| Project and inspected snapshot | Relevant lesson |
| --- | --- |
| [x360-native / 05256ee](https://github.com/fabegalo/x360-native/tree/05256ee660b7debaf2105f8a9d7b0dcca3752dcc) | Prepared native code and shared compatibility runtime; distinguish original dashboard entry from physical firmware boot and from certified gameplay |
| [ps2-native / 0ece340](https://github.com/fabegalo/ps2-native/tree/0ece34022f1d2801e7de1c3d34be8febbe0e5d6f) | Generic module preparation, locked adaptations and shared devices; its approved licensing/VU execution exceptions do not authorize Vita exceptions |
| [ps3-native / 68180b8](https://github.com/fabegalo/ps3-native/tree/68180b8d02c154cb3cc1c904435de3a4b4340a21) | Native module identity, runtime integration and explicit original-shell blockers; no second local runtime |
| [xone-native / baf589b](https://github.com/fabegalo/xone-native/tree/baf589b2b5a6bb1c9477f537d568f6343ca5884e) | Shared catalog/session state; explicitly approved local-dashboard exception is incompatible with this request's authentic LiveArea requirement |
| [megadrive-native / 959ddef](https://github.com/fabegalo/megadrive-native/tree/959ddef5734aa4fccc1212bf521372d6a7749840) | Offline executable variants, explicit misses, one device/time state, original firmware and bounded real-software evidence |
| [snes-native / 2470252](https://github.com/fabegalo/snes-native/tree/2470252f4df64e00a287ca4dfd17388afffb1a31) | Address-bound offline operations, shared hardware, input/audio evidence separate from compilation |
| [psp-native / 6c82dc0](https://github.com/fabegalo/psp-native/tree/6c82dc016e0cedd156e200af8178a8403de55b01) | Closest approval/audit-stage precedent; original XMB remains a target, not evidence transferred to Vita |

No sibling source implementation was copied. Approval for another console's
dependency, shell replacement or fallback does not apply here.

## Vita3K

Snapshot: [825a2ff275e968c81906624f8ab559b622dfafcd](https://github.com/Vita3K/Vita3K/tree/825a2ff275e968c81906624f8ab559b622dfafcd).
The [README](https://github.com/Vita3K/Vita3K/blob/825a2ff275e968c81906624f8ab559b622dfafcd/README.md)
describes an emulator and reports broad homebrew/commercial execution. Those
results do not establish AOT, physical reset or original LiveArea lifecycle here.

Inspected [Dynarmic integration](https://github.com/Vita3K/Vita3K/blob/825a2ff275e968c81906624f8ab559b622dfafcd/vita3k/cpu/src/dynarmic_cpu.cpp)
confirms runtime CPU recompilation, unsuitable as this project's principal AOT path.
The [SELF loader](https://github.com/Vita3K/Vita3K/blob/825a2ff275e968c81906624f8ab559b622dfafcd/vita3k/kernel/src/load_self.cpp)
exposes module/import/relocation boundaries; the
[shader translator](https://github.com/Vita3K/Vita3K/blob/825a2ff275e968c81906624f8ab559b622dfafcd/vita3k/shader/src/spirv_recompiler.cpp)
shows GXP/USSE to SPIR-V responsibilities. Its USSE decoder (`src/usse_translator_entry.cpp` and
`src/translator/`) was read for the field layouts and repeat steps of SMP, VTST, VMOV, VPCK,
VMAD, VDUAL, VBW, I32MAD, I32MAD2 and VLDST; `scripts/usse.py` implements them independently and
stops on forms the firmware or game programs do not confirm. The tree also contains NGS, ATRAC9,
kernel synchronization and graphics memory/queue components; those bodies were
not exhaustively audited. COPYing/license text and selected headers show GPLv2
and v2-or-later grants. Use as behavioral/format reference; no copied or linked
implementation under the current dependency policy.

`vita3k/packages/src/pkg.cpp` and `license.cpp` were read for the package install
order (D44). For the memory card and save data (D45), `vita3k/io/src/io.cpp`,
`vita3k/modules/SceAppUtil/SceAppUtil.cpp`, `vita3k/modules/SceAppMgr/SceAppMgr.cpp`
and `vita3k/packages/include/packages/savedata.h` were read to locate the services
involved. The behavior comes from the 3.74 modules. For the texture layouts,
`vita3k/renderer/src/texture/format.cpp`, `vita3k/renderer/src/texture/cache.cpp`,
`vita3k/gxm/src/textures.cpp` and `vita3k/gxm/include/gxm/types.h` were read for the
bit order of swizzled texels and the format numbers. The master branch's
`vita3k/renderer/src/vulkan/pipeline_cache.cpp` and `sync_state.cpp`,
`vita3k/renderer/src/gl/sync_state.cpp` and the shader translator were read, in part through
a summary, for window depth below 0: it is clamped to 0, with no statement about the console.

## Package and PFS tools

- [pkg2zip / 9222c4e0](https://github.com/mmozeiko/pkg2zip/tree/9222c4e00235dfe7914e9db0cc352da07e63d9f9):
  PKG header, item table and content types.
- [psvpfstools / 558b91ca](https://github.com/motoharu-gosuto/psvpfstools/tree/558b91ca401cbf2720b44e8d65e232ce248b795a)
  and Vita3K's [psvpfsparser / 05d43a06](https://github.com/Vita3K/psvpfsparser/tree/05d43a06a6189302d31091c65e4fc8707476eef3):
  `files.db` and `unicv.db` layouts. No code license was found in the first.

They are format references for D44. Nothing was copied, linked or run; the 3.74
modules decide wherever they disagree.

## vitarecomp

Snapshot: [6ed4a5c59045706292c8ec03dfe5207ecc4033a4](https://github.com/sp00nznet/vitarecomp/tree/6ed4a5c59045706292c8ec03dfe5207ecc4033a4).
Root [LICENSE](https://github.com/sp00nznet/vitarecomp/blob/6ed4a5c59045706292c8ec03dfe5207ecc4033a4/LICENSE)
is MIT. The [architecture](https://github.com/sp00nznet/vitarecomp/blob/6ed4a5c59045706292c8ec03dfe5207ecc4033a4/docs/ARCHITECTURE.md)
documents SELF/ELF extraction, ARM/Thumb discovery, C generation, dispatch and
native linking. Translation percentages and corpus results are not general
compatibility; its corpus/prototype claims do not authorize obtaining those binaries.
The [HLE document](https://github.com/sp00nznet/vitarecomp/blob/6ed4a5c59045706292c8ec03dfe5207ecc4033a4/docs/HLE.md)
describes substantial remaining GXM/service work. Resolving a NID to a name is not
implementing its behavior. Translation documentation still describes unsupported
operations; nominal NEON decoding is not semantic completeness.

Selected source inspection found integration work beyond simply adding a submodule:

- [src/trap.c](https://github.com/sp00nznet/vitarecomp/blob/6ed4a5c59045706292c8ec03dfe5207ecc4033a4/src/trap.c)
  has an environment-controlled continue-after-trap mode. It must not be available
  as valid execution in psvita-native; stop before corrupted continuation.
- [src/loader.c](https://github.com/sp00nznet/vitarecomp/blob/6ed4a5c59045706292c8ec03dfe5207ecc4033a4/src/loader.c)
  can stop walking a truncated program-header table or skip invalid segments while
  still reporting success if other segments were accepted. It lacks sufficient
  format/range checks for this project's import boundary, including filesz versus
  memsz and full header identity. Harden before use; this is not a validated exploit.
- [src/hle_libc.c](https://github.com/sp00nznet/vitarecomp/blob/6ed4a5c59045706292c8ec03dfe5207ecc4033a4/src/hle_libc.c)
  explicitly assumes one non-unloading module/thread for TLS, guards and destructor
  registration. Those assumptions cannot implement real multi-module Vita sessions.
- [tools/armrecomp/emit.c](https://github.com/sp00nznet/vitarecomp/blob/6ed4a5c59045706292c8ec03dfe5207ecc4033a4/tools/armrecomp/emit.c)
  follows discovered control flow and emits traps for gaps. Its bounds/allocation
  behavior and instruction coverage require focused review and negative tests.

Recommendation D1: evaluate selected offline components, not an unreviewed drop-in
runtime. Own C++20/CMake integration must retain one authoritative machine state.
Root MIT evidence is favorable but not a completed selected/transitive source audit.

## Project Nativ

Snapshot: [1707e5053045694b11986464cfa5819efdcf0e70](https://github.com/TheLostPantheon/nativ/tree/1707e5053045694b11986464cfa5819efdcf0e70).
[Architecture](https://github.com/TheLostPantheon/nativ/blob/1707e5053045694b11986464cfa5819efdcf0e70/docs/architecture.md)
describes ARM/Thumb/VFP/NEON to C, translated firmware user libraries, lower-level
HLE, a reserved guest address space and shared software/host GPU rendering.
The [README](https://github.com/TheLostPantheon/nativ/blob/1707e5053045694b11986464cfa5819efdcf0e70/README.md)
reports four enhanced titles and an experimental path for other software. Its
supported-title results rely partly on address hooks and per-title packs; that
strategy cannot become this generic runtime's dependency.

The [runtime document](https://github.com/TheLostPantheon/nativ/blob/1707e5053045694b11986464cfa5819efdcf0e70/docs/runtime.md)
explicitly describes dropped reverb sends, shader stand-ins in one software mode,
software shader fallback, auto-completing some dialogs and title hooks. These
limits contradict a blanket fidelity claim. They are useful comparison points,
not features to inherit. Scheduler, exclusive monitor, recompiled libgxm observation,
surface aliasing and NGS/LibAtrac9 are documented engineering strategies, not
independently verified correctness here.

[Shader compiler design](https://github.com/TheLostPantheon/nativ/blob/1707e5053045694b11986464cfa5819efdcf0e70/docs/shader-compiler.md)
distinguishes future IR/compiler stages from current translation. Root LICENSE
is GPLv2 despite stale architecture prose about choosing a license. Reference-only;
do not infer permissive reuse from earlier documentation.

## God of War HD Collection / VitaRT

Snapshot: [75e7d945a67f9793b3dd259a96f7965fa13fffaa](https://github.com/luisxl15/GOD-OF-WAR-HD-COLLECTION/tree/75e7d945a67f9793b3dd259a96f7965fa13fffaa).
The [README](https://github.com/luisxl15/GOD-OF-WAR-HD-COLLECTION/blob/75e7d945a67f9793b3dd259a96f7965fa13fffaa/README.md)
labels this a game-specific proof of concept with bugs; it separates the game
integration from VitaRT. No general compatibility or original shell result follows.

The public [build guide](https://github.com/luisxl15/GOD-OF-WAR-HD-COLLECTION/blob/75e7d945a67f9793b3dd259a96f7965fa13fffaa/docs/BUILD.md)
documents the following pipeline. These are documented stages, not a reproduced build:

| Area | Documented mechanism | What remains unverified / implication here |
| --- | --- | --- |
| Import | User PKG/license, external extraction, SELF→ELF for app and libraries | No original inputs or decryption code were used here; external tool/key flow is not inherited |
| ARM/Thumb→C→native | Module link plans, import resolution, per-function C, clang-built DLLs | Translator/runtime paths named by the guide are absent from the inspected collection tree; completeness and genericity cannot be verified |
| Memory/modules | Explicit example load bases, app/libc/FIOS modules and HLE variables | Example addresses are title plans, not a universal Vita map; allocator, relocation coverage and MMU implementation unavailable |
| Graphics | GXP/USSE prepared offline into SPIR-V for Vulkan and HLSL/DXBC for D3D11; capture misses for later preparation | No complete generic translator verified; unknown shaders must stop here, not be substituted |
| Kernel/HLE | Runtime supplies kernel, I/O/FIOS and host entry | ABI, thread scheduling, atomics and lifecycle implementations unavailable for audit |
| Audio | NGS/ATRAC9 named in runtime build instructions | Mixer, decoder provenance/options and AV synchronization unavailable; replacement PS2 audio is excluded from this project's baseline |
| Synchronization | Native module and graphics pipeline are described | No inspectable complete CPU/GPU/audio fence/clock model; do not claim it preserves Vita ordering |

The tree exposes `games/gow` integrations and UI/tools, but not the full runtime
and translator referred to by the guide. A public lookup of
[luisxl15/vitaRT](https://github.com/luisxl15/vitaRT) returned 404 on the audit date;
that does not prove whether it is private, moved or unpublished. No root license
was found in the inspected collection tree. Availability, permission and full
VitaRT license are unconfirmed. No code, captured shaders, game assets or game-specific
hooks were imported. The documented separation of offline translation and runtime
is instructive; the collection is not a generic runtime dependency.

## VitaSDK

Reviewed distinct repositories, not an assumed organization-wide license:

- [vita-headers / c00157c](https://github.com/vitasdk/vita-headers/tree/c00157c2abd6dfa05c126e7f2f4efb29e8431ba6):
  MIT LICENSE.md, API layouts and firmware-versioned NID data; useful for explicit
  import/provider inventories. Metadata does not implement services.
- [vita-toolchain / c7abb4a](https://github.com/vitasdk/vita-toolchain/tree/c7abb4af721aab3b2115361537d4bb425860ce54):
  MIT COPYING; README distinguishes ELF, VELF, SELF/FSELF and module metadata.
  `src/sce-elf-defs.h` and the selected `src/vita-elf-create` headers/writers
  listed in deps.lock.json were consulted for ordinary variable-import relocation
  records: byte-count header, short/long records, target segment and signed addends.
  The checked local implementation is own code; no writer source was copied.
  These host tools are not the entire GCC/binutils/newlib SDK or its combined license.
- [samples / fe8fbef](https://github.com/vitasdk/samples/tree/fe8fbef570f3280586c0c20157146e3faefb2181):
  README declares code/build scripts CC0-1.0. Audio and controller source paths were
  inspected as first corpus candidates. Images, shader assets and linked libraries
  need separate provenance review. This initial audit preceded the unchanged
  audio/control executions now recorded in [compatibility](compatibility.md).

## SCE relocation reference

[psp2rela / a60bd210c4df984d5e1d9be36af1d1de6f14476f](https://github.com/Princess-of-Sleeping/psp2rela/tree/a60bd210c4df984d5e1d9be36af1d1de6f14476f):
MIT LICENSE, `src/rela/module_relocation_types.h` and
`src/module_relocation.c` were consulted for compact record layouts. `src/main.c`
and `src/module_loader.c` establish the two observed SCE relocation table classes,
0 and 0x10000, using the same relocation semantics. No reference
script was run and no implementation was copied or linked. The own offline
reader validates ranges, record state, opcodes and supported relocation kinds;
unknown forms stop. Current real-corpus relocation checks and original library
execution are recorded in [testing](testing.md#original-library-execution).

## Result

No inspected reference demonstrates the complete requested generic offline AOT +
authentic LiveArea + PS/suspend/resume cycle for this repository. Best current
proposal: review/reuse permissive offline translation pieces, implement one runtime,
measure a hybrid firmware/HLE boundary, and validate real homebrew before original
shell and diverse games. See [approved D1–D6](architecture.md#approved-decisions)
for concrete alternatives, costs and required approval. No license or architecture
exception is silently taken from a reference project.
