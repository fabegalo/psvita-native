# Validation and acceptance

## Checks available now

CI and release builds use the LLVM compiler pinned for AOT. On Windows x64,
run `./scripts/configure_windows.ps1` (add `-QtPrefix <Qt 6.8 folder>` to build the
launcher), followed by `cmake --build build` and `ctest --test-dir build`.
MSVC stops at
128 nested blocks, and an `else if` chain counts as nesting. The repository
test `test_service_dispatch_stays_within_msvc_nesting` therefore fails when any
brace scope in `src/*.cpp` reaches 64 `else` links. `service_call` reached 152 at
0fb3615, which caused C1061.

A release package is built with `python scripts/package.py build --build build --output <folder>`
and installed and used with `python tests/package_smoke.py <archive> <empty folder>`, which
downloads about 1 GB. The release workflow does both. Start it by hand to test a candidate; only a
version tag publishes.

`python -m unittest discover -s tests -v` checks repository/dependency hashes,
links and strict ELF/SELF boundaries, including inventory-only unsupported flags
and variable imports. `cmake --build build --parallel 3` and
`ctest --test-dir build --output-on-failure` exercise CPU flags, memory protection,
software GXM mapping/fill/copy/CDRAM/fence contracts,
VFP rounding/conversion, NaN operand order and payload, gradual underflow with
tininess before rounding, VCMP/VCMPE and a native AOT ARM/Thumb/NEON fixture, including
Thumb TEQ, ARM/Thumb UQSUB8 saturation with all status flags preserved,
PC-relative table branches, an unprepared-PC stop and WFI rejection
instead of a silent NOP. Offline module-discovery checks follow a reached literal
callback through an exact original provider binding, preserve Thumb mode and leave
an unreferenced public export unprepared. Cross-module pointer runs cover
initializer arrays and a version-prefixed callback table in separate read/write
segments. ADR-derived tables and literal references retain their targets without
seeding the table bytes as code. A callback behind an unrecognized data header
remains absent until an explicit offline entry is supplied. Negative T3 conditional branches retain both
their target and fallthrough. Variable-import checks cover exact typed providers,
signed short/long addends, malformed tables and zero-fill materialization;
static data relocations preserve their 0x10000 section flags. CI builds
these real C++20 targets on Windows x64. Fixtures
do not establish complete instruction semantics or original-software compatibility.
Actual homebrew, audio confirmation and firmware progress are in
[compatibility](compatibility.md).

Module-start regressions retain the ISA bit from the original LIB0 export and
reject a conflicting module-info offset. Semaphore contracts exercise actual
private and packed openable object creation, count consumption, overflow preservation, deletion and
named-lookup absence. Shared handle lifetime and blocking waits
remain explicit unsupported paths; no clipboard service object is precreated.
Process stdout resolves to an actual registered host stream. Budget-class tests
distinguish the full-game descriptor, other descriptors and unspecified context;
the unspecified case stops instead of choosing a title-dependent answer.
Message-pipe checks exercise the actual 3.74 packed create-with-LR argument block,
page rounding, UID/name/attributes/free-capacity info, deletion and rejection of
overflowing allocations, partial info layouts and duplicate publication. These
object contracts do not establish interprocess transfer or waiter scheduling.
Event-flag contracts check the initial/current patterns, OR set, AND clear,
clear-all by zero, full info layout and invalid user UID after deletion. The raw
packed ABIs and PUID error prefixes were corroborated against original Threadmgr
3.74; no kernel disassembly or original instruction bytes are published.
Lightweight-condition checks cover the original packed create ABI, a live shared
mutex association, unique object UID, exact 16-byte work layout, invalid attributes,
deletion/invalidation, null/unmapped work, copied-work rejection and the
unknown-condition error. Destruction of an attached
mutex and condition waits/signals remain explicit unsupported paths.
The timed-initializer regression runs other ready work during an actual guest
wait, checks the wake deadline and verifies the module is not marked initialized
until its original return. Process ownership and absent AppMgr launch context are
checked separately from unsupported positive status/permission paths. Motion
readiness checks distinguish uninitialized state from the observed failure code;
they do not certify sensor data or hardware timing.
UQSUB8 follows [Arm's instruction reference](https://documentation-service.arm.com/static/5e7b6a6216d2907d594035c4#page=362):
unsigned per-byte saturation preserves NZCV, Q and GE; SP/PC restrictions are
checked separately for A32 and T32. The fixture bytes were checked against the
separately supplied Vita assembler locally.
VSHL immediate follows [Arm's Armv7 reference](https://documentation-service.arm.com/static/5f8daeb7f86e16515cdb8c4e#page=1047).
Owned ARM/Thumb fixtures cover 8/16/32/64-bit lanes, zero and maximum shifts,
high register banks, in-place quad operations, unchanged neighboring registers
and preserved CPSR/FPSCR. Invalid odd quad groups stop. The readable assembly and
embedded bytes were compared byte-for-byte against VitaSDK assembler output.
The same native lane path supports signed/unsigned VSHR immediate according to
[Armv7 A8.8.399](https://documentation-service.arm.com/static/5f8daeb7f86e16515cdb8c4e#page=1053).
Fixtures include shifts by a full lane width, signed negative/positive lanes,
unsigned truncation and 64-bit shifts without undefined host shifts.
NEON logical-register fixtures cover AND, BIC, ORR/vector move, ORN, EOR, BSL,
BIT and BIF in both modes, with double/quad vectors, high registers and source/
destination aliases. Explicit golden results and preserved status follow Arm's
[bitwise operation table](https://documentation-service.arm.com/static/5f8daeb7f86e16515cdb8c4e#page=260)
and [mask selection rules](https://documentation-service.arm.com/static/5f8daeb7f86e16515cdb8c4e#page=844).
An invalid odd quad group stops. Fault-accounting checks require the diagnostic
and retained module counter to include completed instructions from an interrupted
native batch exactly once. Older stop records counted completed batches only.
Scalar RBIT follows [Armv7 A8.8.145](https://documentation-service.arm.com/static/5f8daeb7f86e16515cdb8c4e#page=561).
Owned fixtures check bit endpoints, alternating/dense patterns, in-place results,
ARM conditions, status preservation, ARM's allowed SP operand, Thumb's forbidden
SP/PC operands and its duplicate-source consistency rule.
NEON VMUL.f32 uses integer significand multiplication and nearest-even rounding,
with default NaNs, signed zeros, input flush/IDC, pre-rounding output flush/UFC,
overflow and sticky exceptions. It does not inherit scalar VFP control modes.
Owned cases cover both ISA modes, D/Q registers, high banks, aliases, unsupported
sizes, odd quad groups, NaNs/infinities, tiny results and both tie directions.
The arithmetic follows [VMUL, Armv7 A8.8.352](https://documentation-service.arm.com/static/5f8daeb7f86e16515cdb8c4e#page=961),
[flush-to-zero](https://documentation-service.arm.com/static/5f8dc043f86e16515cdbbc92#page=68)
and [cumulative exceptions](https://documentation-service.arm.com/static/5f8daeb7f86e16515cdb8c4e#page=69).
Reciprocal-estimate checks retain the specified 1/512 operand bins and 1/256
estimate precision, including bin boundaries and out-of-range inputs. Reciprocal
steps use Armv7's separately rounded multiply/subtract, with zero-times-infinity
producing two and exceptions retained across both stages. ARM/Thumb native
fixtures check D/Q registers, high banks, aliases and invalid quad groups; scalar
goldens distinguish the step from fused arithmetic and a precise reciprocal.
See [Armv7 reciprocal estimate and step](https://documentation-service.arm.com/static/5f8dc043f86e16515cdbbc92#page=85).
VFP register-list fixtures cover ARM/Thumb increment-after forms without
writeback, high double registers, odd-numbered single registers, writeback and
decrement-before loads. They check exact memory/register ranges, preserved status,
alignment, conditional ARM execution, and that VSTR/core-register moves are not
misclassified. Invalid ranges, Thumb PC bases and unsupported legacy odd counts
stop. Semantics were checked against Armv7's
[VLDM](https://support.arm.com/documentation/ddi0406/cb/Application-Level-Architecture/Instruction-Details/Alphabetical-list-of-instructions/VLDM?lang=en)
and [VSTM reference, A8.6.399](https://www.cs.utexas.edu/~simon/378/resources/ARMv7-AR_TRM.pdf#page=1096).
Registry fixtures use owned names, values and an owned XOR key. Checks cover
decode/layout/path bounds, region-dependent values, source identity and manifest
tampering. Runtime checks require the exact prepared value, preserve output on
unresolved context and reject duplicate/late bootstrap. No proprietary defaults
or decoder key enter the tests or repository.
Process metadata fixtures check SELF application-info bounds, exact original/ELF
identity, optional capability record sizes/chains, and game/non-game AuthID
boundaries. VSH permission checks distinguish absent capability metadata, denied
access and the real system-program bit. Model queries exercise the shared model
word, low-byte ARM shift counts, panel flag changes and explicit unknown-model/
secondary-flag stops. These fixtures do not certify a physical hardware profile.
Power-lock regressions check both original process-local counts, the shared suspend
barrier, unmatched unlocks, cross-thread release within one process and isolation
from another process. Thread exit/return preserves the process's locks; process
exit with held locks stops pending original process-storage cleanup. Original
Processmgr's storage getter and ScePower 3.74 establish the ownership. Only type
zero is implemented; suspend/resume and power callbacks remain unsupported.
Default power-tick tests check all eight freshly cleared idle slots, calling-process
activity, preservation of the first pending timestamp and rejection of other masks.
Activity uses the shared monotonic clock. Callback registration, expiry and display/
input policy are not implemented; no callback or physical interrupt timing is certified.
The privileged VSH power-switch setter checks original capabilities, stores its
single three-bit user policy argument and preserves state on invalid values.
Idle tests cover the registry default, the lock screen's 15 s setting, its return to
the default, activity, a dimmed display and the explicit suspend and display-off stops.
RTC regressions cover null/zero-tick alarm cancellation, the VSH copy-before-
permission order, shared software/Syscon disarm state, unchanged caller buffers
and explicit stops for arming or alternate modes. Initial alarm state remains
unspecified until a supported write. This does not certify a physical Syscon
revision, wire protocol, wakeup interrupt, persistent alarm or wall-clock origin.
The wakeup getter rejects unspecified startup state, retains VSH permissions and
returns a supplied raw word without truncating its high bits. Owned state is used
only in its regression; D9's production startup initializer remains unimplemented.

## Local corpus and preparation tools

Only project-owned fixtures enter CI. Original firmware, homebrew outputs,
translations, captures and private manifests stay ignored.

- VitaSDK samples: `fe8fbef570f3280586c0c20157146e3faefb2181`, audio and ctrl,
  unchanged, with their common debug screen/font. See separate notices.
- VitaSDK Windows compiler: GNU 15.2.0, official autobuild
  `master-win-v2.540/vitasdk-x86_64-w64-mingw32-2026-05-24_12-05-17.tar.bz2`,
  SHA-256 `dc2b8a5fb72e162e9ebc3890897d4ab57ab8ed0aff729a6aca6fe94079155b0e`.
  Bundled newlib: `fbb8375870d799758e0b4358d2f1708781aa26a6`,
  vita-headers: `e37621bf80f5140b567c96782f8dc369e1108e0f`,
  vita-toolchain: `71f3789342f610a4eb3ba50fc33292c4900c6666`.
- Offline NID database actually used: vita-headers
  `c00157c2abd6dfa05c126e7f2f4efb29e8431ba6`, `db/360`, in `third_party/vita-headers`. Firmware 3.74 symbols
  absent from that database are unresolved, never guessed.
- Host: clang-cl 22.1.8 (`ca7933e47d3a3451d81e72ac174dcb5aa28b59d1`),
  CMake 3.31.6, Ninja 1.13.1; tool binaries/settings are hashed by preparation.

With the separately supplied SDK on PATH and VITASDK set, build each original
sample using its own CMake project, and the own GXM probe separately:

```powershell
cmake -S .local/audit/samples/ctrl -B .local/homebrew-build/ctrl -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build .local/homebrew-build/ctrl --parallel 3
cmake -S .local/audit/samples/audio -B .local/homebrew-build/audio -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build .local/homebrew-build/audio --parallel 3
cmake -S tests/guest -B .local/homebrew-build/gxm -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build .local/homebrew-build/gxm --parallel 3
python scripts/psvn.py prepare .local/homebrew-build/ctrl/ctrl_sample.self
python scripts/psvn.py run .local/homebrew-build/ctrl/ctrl_sample.self --seconds 8 --input-replay .local/right.input
python scripts/psvn.py prepare .local/homebrew-build/audio/audio_sample.self
python scripts/psvn.py run .local/homebrew-build/audio/audio_sample.self --seconds 8 --input-replay .local/square.input
python scripts/psvn.py prepare .local/homebrew-build/gxm/gxm_probe.self
python scripts/psvn.py run .local/homebrew-build/gxm/gxm_probe.self --seconds 3
```

The final command exercises GXM initialization/termination and direct-HLE process exit.
Replay files contain `0 0` then `1500 0x20` for Right, or `0 0`, `1500 0x8000`,
`1800 0` for Square. These are controller events, not title-specific runtime code.
Native execution contains compiled guest operations, not runtime opcode decoding.
Reachability runs only during `prepare`, with module-entry/export, relocation and
cross-module binding closure. Conservative emitted-site counts can include
data/overlapping modes; they are not runtime code coverage. Large generated modules
are split into bounded translation units and compiled with at most three workers.
If an indirect entry is missed, `prepare --entry 0xADDRESS` creates a separate
artifact variant; use the same option with `run`. For the Nth linked process (each
`--firmware-process`, then each `--linked-application`) write `--entry N:0xADDRESS`, and add a module it loads later with
`--linked-module N:vs0:PATH`. Long lists can go in a file passed as `@FILE`, with one
argument per line. `run` checks identities and
hashes and never starts the guest CPU decoder or compiler.
Offline object reuse additionally verifies generated source, compiler, public
runtime headers, target, flags and object hashes. Compilation writes a fresh
temporary object and replaces the local result, preserving previous variants.
Cache checks reject corrupted objects and changed inputs, and stop if a source
changes during compilation. Cache reuse does not change guest discovery or
permit a missing entry to execute.

For a commercial PKG, `python scripts/psvn.py inspect <package>` reads the public
metadata directory and the PARAM.SFO referenced by record 14. The reader checks
the declared file and payload bounds, the nested key/value tables, the SFO digest
and agreement of content IDs when both are present. Repository fixtures also
exercise mismatched IDs, a changed digest, and invalid ranges with a valid digest.
Item counts describe the package header. Executable inventory requires authorized
module bytes. See the [PKG metadata layout](https://www.psdevwiki.com/ps3/PKG_files)
and [PARAM.SFO format](https://www.psdevwiki.com/vita/PARAM.SFO).

`inspect`, `prepare` and `run` also take a decrypted application folder, such as
`content/games/PCSB00503`. It must carry the title ID as its name and hold
`eboot.bin` and `sce_sys/param.sfo`. `inspect` lists which modules are still
encrypted, and preparation stops on any of them. The session reads the folder in
place as `app0:`.

A PKG with DRM type 2 is installed with its license file (D44):

```powershell
python scripts/psvn.py import game.pkg --license work.bin --firmware-inventory <inventory.json>
python scripts/psvn.py prepare .local/ux0/app/<TITLE_ID> --firmware-inventory <inventory.json> --firmware-closure
```

`--ux0` selects another destination. `tests/test_package_install.py` builds its own
packages with invented keys: it checks the installed tree, damaged items, foreign
licenses and rollback. The cases that need AES are skipped without the pinned package.

## Original PUP preparation

The launcher's Console page, or one command, extracts and converts the user's PUP files and
creates a console (D51). The third file, the system music, is optional. It takes under a minute in a new copy of the project:

```powershell
python scripts/session.py setup --download-tools PSVUPDAT.PUP SYSTEMDATA.PUP PREINST.PUP
```

`tests/test_firmware_setup.py` covers it with synthetic partitions and packages. The rest of
this section records the first preparation, by hand, whose results the command reproduces.

The provided PUP can supply the original system files. A separate console dump
was not required for the extraction/conversion observed here. Preparation used:

- External portable Vita3K build 4541 at the reference pin in deps.lock.json;
  Windows asset ID 843039509, archive SHA-256
  `3b116058ede3f2f038cb228a5af64d3def2d4f59757ce64df433fea0029d4519`;
  Vita3K.exe SHA-256 `f8be9c7a33177c7e5e08aa3b4dbb5fa919ddf5a8268ef989814063b92ced5ebd`.
- External [sceutils](https://github.com/olebeck/sceutils/tree/c83b78405ca34603f46c15f2c4cdcd062ccc5179)
  0.1.0 wheel, SHA-256
  `f54fdb703dd79a7fdd922eb3ed262cd3d0a84952bbfade89d786ed684bd17676`, MIT,
  including bundled unarzl. PyCryptodomex 3.23.0 Windows amd64 wheel, SHA-256
  `52e5ca58c3a0b0bd5e100a9fbc8015059b05cffc6c66ce9d98b4b45e023443b9`,
  BSD-2-Clause/public domain. Both are unpacked locally, without global installation.

For this Vita3K version, create its portable directory and config.yml before the
firmware command; set `pref-path` to the absolute existing extraction directory
inside this workspace (here firmware/3.74). The fresh-config CLI path otherwise
aborted before extraction. Invoke its `--firmware <absolute PUP path>` and wait
for the process. Require exit 0 and 100% progress, then hash/inventory the output.
The CLI only extracts packages/filesystems; module SELF encryption is a separate
stage. Do not launch guest software in the external emulator as project evidence.

The [Sony 3.74 recovery index](http://fjp01.psp2.update.playstation.net/update/psp2/list/jp/psp2-updatelist.xml)
lists a separate `preinst` PUP (128,798,720 bytes, SHA-256
`339d1439eb329cfbd1a936f0a1563458e0555ef52975486b2844e24b6049e33e`).
The verified package had 16 contiguous type 0x18 parts at version 0x01000000.
Use the same firmware importer in a separate, empty installation directory.
Pass `--pd0 <installation>/pd0` under `firmware/` or `.local/` to expose only
the read-only `data/` subtree. A conflicting `pidata absent` declaration is rejected.

Place the verified sceutils/PyCryptodomex wheels under
`.local/tools/sceutils/wheels/` and their unpacked contents under `packages/`.
The driver verifies wheel hashes and unpacked files before using the converter:

```powershell
python scripts/firmware_inventory.py firmware/3.74 --tools .local/tools/sceutils --pup firmware/PSVUPDAT.PUP
python scripts/psvn.py inspect .local/firmware/<PUP-sha256>/vs0/vsh/shell/shell.self.elf
```

This produces a local manifest of original file hashes, converted module hashes,
imports/exports and unmatched providers. It neither executes firmware nor claims
complete binding. `inspect` may inventory unsupported attributes/variable imports;
`prepare` binds supported ordinary variables and rejects unknown flags or
unresolved/TLS providers. Unknown flags are never stripped to make execution pass.

## Original library execution

For demand-started system libraries, supply the same `--module` arguments (or
`--firmware-closure`) to `prepare` and `run`. System-module IDs are read from the
original SceSysmodule tables in the same firmware inventory (D33), never from
title profiles. The exact dependency bytes, paths and ID lists enter the artifact
identity. Registered modules remain mapped until an original load request supplies
their start arguments. The caller cannot observe success before the initializer
returns. Own regressions cover argument copying, a waiting initializer, callee-saved
caller state, actual completion/output, ordered lists and repeated load references.
A separate load-then-start regression covers the load and start error order, the UID and module-list
entry before module_start, the status written on failure, another process's start and a repeated start.
They do not certify firmware UI.
Every `--module` must lie in an extracted firmware tree whose `inventory.json`
records its path and hash. That record and the root's preload-inhibit word decide
whether it starts before the entry or waits for an original open by path (D33).

Use the same explicit dependency for offline preparation and execution:

```powershell
$libkernel = '.local/firmware/6ef6dc8da6db026f28647713e473486d770087a605c52a8d751bfca7478386cf/os0/us/libkernel.suprx.elf'
python scripts/psvn.py prepare .local/homebrew-build/ctrl/ctrl_sample.self --module $libkernel
python scripts/psvn.py run .local/homebrew-build/ctrl/ctrl_sample.self --module $libkernel --seconds 8 --input-replay .local/right.input
python scripts/psvn.py prepare .local/homebrew-build/audio/audio_sample.self --module $libkernel
python scripts/psvn.py run .local/homebrew-build/audio/audio_sample.self --module $libkernel --seconds 8 --input-replay .local/square.input
python scripts/psvn.py prepare .local/homebrew-build/gxm/gxm_probe.self --module $libkernel
python scripts/psvn.py run .local/homebrew-build/gxm/gxm_probe.self --module $libkernel --seconds 8
```

The GXM probe with original LibKernel now completes initialization/termination
and original process exit with status zero. The other
sessions record module hashes, initialization, instruction counts, pixels, PCM
and replay input under `.local/prepared/<application-sha256>/<dependency-key>/`.
See [observed results](compatibility.md#original-library-execution).
Dependencies are identified by original and relocated-image hashes; the receipt
also covers the relocation preparer. Runtime execution does not compile or decode
guest instructions. Omitting `--module` selects the original direct-HLE path.

On Windows x64 with Python 3.13, streaming the SHA-256 of the 1,410,222,592-byte
SceShell and InitialSetup executable reduced median peak working set from
1,436 MB to 268 MB in a fresh verifier process that also read the receipt.
Three runs per method after warm-up produced the same digest. The hash step
took 1.406 s versus 1.093 s. These measurements exclude boot and code generation.

Reapplying relocations at linked addresses produced byte-identical ELFs for
SceLibKernel (1,084 entries), ctrl (1,673), audio (1,696) and the GXM probe (1,028).
Rebased SceLibKernel then executed original initialization, TLS, clib and lock
paths. Regressions exercise compact record forms, instruction patches, invalid
tables, NID binding, initialization order/cycles, module dispatch, TPIDRURO,
exclusive operations and barriers. This is partial relocation coverage:
unknown codes, nonzero relocation-section flags, zero-fill targets, variable
imports and static TLS templates still stop explicitly.

The retail profile returns the actual illegal-permission error for backtrace;
the original 3.74 Modulemgr development-mode gate was inspected to corroborate
that contract. Development-mode unwinding remains unsupported. The timer mapping
uses the host steady clock, not a hardware timing claim. Exclusive accesses model
aligned matching sizes/addresses with a 32-byte Cortex-A9 monitor granule and
cross-thread write invalidation; mismatched accesses stop. There is no complete
multicore, cache, DMA or preemptive scheduler certification.

## GXM transfer execution

The same optional guest build also produces `gxm_transfer.self` from the own
`tests/guest/gxm_transfer.c`. It uses actual GXM fill/copy calls to draw into a
mapped CDRAM display buffer, with no CPU drawing fallback or stock shader.
Prepare and run it using the same original LibKernel path above:

```powershell
python scripts/psvn.py prepare .local/homebrew-build/gxm/gxm_transfer.self --module $libkernel
python scripts/psvn.py run .local/homebrew-build/gxm/gxm_transfer.self --module $libkernel --seconds 4 --input-replay .local/right.input
```

Use a replay containing only `0 0` for the neutral control. Check the entire local
960×544 PPM: a 64-pixel dark border, red/green interior for neutral or blue/yellow
after Right, and a light stripe at x=464..495, y=192..351. The copied interior
covers x=64..895 and y=64..479, split at x=480. Exact colors, input identity,
counters and output hashes are in [compatibility](compatibility.md#software-gxm-transfers).

The original 3.74 SceGxm ELF SHA-256
`026d4ad893949de1136ca99e4a2864e3f5062c7cbc683581e5ca6accba36fcc9`
was inspected offline to corroborate initialization flags, callback data budget,
transfer size/coordinate/stride limits, pixel alignment and RAW32 fill rejection.
It was neither patched nor integrated. ABI/NID data uses the existing pinned MIT
vita-headers reference. Own C++ regressions check strided rectangles, offsets,
signed pitch, padding, read/write permissions, full preflight before pixel writes,
unmap/free lifetimes, shared CDRAM reuse, unsupported formats/sync and overlap stops.

Registry store regressions reject a bad header, duplicate keys, values outside
32 bits, relative paths and non-integer records. They check that ID and named
reads return exact store values, that missing keys stop without writing output,
and that bootstrap after guest threads exists stops. Python checks cover creating
the store once, keeping later edits, and stopping on other firmware defaults or a
path outside `.local`. PM-mode and IDU checks cover the system-program error, the
null output and one-byte copy-out, and the shared DIP/hardware-info state.
Region checks select REG-BAS followed by the retail product code's section, and
reject development codes. The store must match its product code. Thread-callback
checks follow ThreadMgr 3.74: null-name, attribute and executable-function errors
are returned in that order and consume no UID. RegMgr callback checks cover the
system-program error, the slot index returned, duplicate and full slots, null,
overlong and unregistered categories, the five-category limit, and starting with
no category, which watches every key. Unknown UIDs and categories with no store
keys stop. Registry attribute checks cover:
- loading attributes that match the store digest and cover each key once;
- access class 0 and mode-masked keys failing with their original errors on reads
  and writes;
- a Dolce mode reading a mask that includes it;
- an unchanged write leaving the store and callbacks untouched;
- class 0x1000 changing memory only;
- a changed value replacing exactly its record and notifying matching started
  slots with argument 0;
- slots whose callback was deleted being freed.

Python checks cover attributes taken from the applied overlay, rejecting
attributes that differ between overlays, and the session attributes file.

Clock checks cover the null-output error, stopping without D11 state, exact date
conversion with microseconds, and time-zone/DST minutes across a leap day. Python
checks cover creating the clock store once at 0, the persisted offset, a pinned
start tick, and rejecting a malformed store or a path outside `.local`. AOT
contracts cover SMMUL, SMMULR and SMMLA{R} in ARM and Thumb: exact values,
rounding, preserved registers and flags, and stops for PC and SP operands. They
also cover Thumb `MOV PC` and `ADD PC` staying in Thumb state, `ADD PC` adding
the PC, and Thumb `BX` still interworking to ARM.

Shader patcher regressions follow the original 3.74 code. They check parameter
validation and host allocation failure. They check guest allocator callbacks,
returning to the caller, heap nodes and buffer splits. Literal copies, accounting,
foreign or still-referenced IDs, unregistration with coalescing and destroy order
are also checked. Sync-object handles are not guest memory. Vertex program creation
is checked for its 3.74 host and USSE sizes, its 16-byte USSE block, shared objects
for identical layouts, and last-release unlinking and freeing. The USSE test checks
F32→F16 nearest-even rounding, F16→U8 clamping and explicit overflow stops.

The local CC0 triangle sample is run as in
[compatibility](compatibility.md#first-gxm-sceneshader-pass). Its frame hash must
stay the same across runs.

Supported transfers complete synchronously in this initial software reference;
TransferFinish fences completed memory writes. Transfer synchronization objects/flags,
notifications, display queue callbacks, conversion, tiled/swizzled layouts,
overlapping copies and scene features outside the triangle pass stop explicitly.
This does not certify hardware timing. Original SceGxm preparation still rejects its unsupported ELF attributes
and variable provider imports; those attributes are never stripped.

## Original shutdown and enumeration

The same guest CMake build produces the own `module_probe.self`. Prepare and run
it with `--module $libkernel` exactly as the GXM probe. It must observe a nonempty
ordinary module list, valid unique UIDs, stable order and one-entry truncation,
then complete original LibKernel process exit with status zero. Preparation
registers each module in the shared UID namespace before guest execution.

To reproduce full unchanged-sample shutdown, add these events to the existing
replays, run with a six-second limit and require `guest_process_exit status=0`:

- Control: Right at 1500 ms, neutral at 2500 ms, 0x309 at 3000 ms.
- Audio: Square at 1500 ms, neutral at 1800 ms, 0x8 at 3000 ms.
- GXM transfer: Right at 1500 ms, 0x8 at 3000 ms.

Successful audio shutdown includes original sceAudioOutReleasePort and debug-screen
cleanup. A null framebuffer disables scanout before original code frees its buffer;
deferred null disable remains unsupported. Lwmutex deletion removes the actual
registered object, and repeated/unknown deletion or waiter wakeup paths stop.
The host result preserves the guest process's exit status; a unit regression
checks nonzero propagation as well as termination of the process's other threads.

Module-list behavior was corroborated against the local original 3.74 Modulemgr
ELF SHA-256 `4b9c70fe70a410d93cd7820c7707e46d2644d5761b95528ac657732061278b19`.
Filter zero normalizes to one; bits 0 and 7 select the ordinary and 0x8000 loader
classes. With a null UID output, the return value is the matching count. With an
output buffer, success returns zero and updates the count to entries actually
copied, including truncation. Direct preparation has default load flags zero;
the 0x80 shutdown query is therefore empty for this corpus, while normal queries
return both actual modules. Unknown filter/load flag combinations and unsupported
copy capacities stop. This is not an ELF-attribute classification.

Original Threadmgr's lwmutex delete path was also inspected locally; converted
ELF SHA-256 `a4b4f0017f6678b2916b86b45b553cf8770eb5aaa8391e068021d883b9769fb6`.
No original code or diagnostic disassembly is distributed. This verifies observed
single-process direct-entry shutdown, not dynamic unload callbacks, preemptive
waiter behavior, original shell return, suspend/resume or hardware conformance.

## Further fidelity checks

Use C++20/CMake and CTest for affected runtime/loader/lifter tests after shared
changes. Reuse one incremental Release build and the installed toolchain. Pin
each selected dependency and verify adaptation hashes. Prepared games use the
self-installed tools (D52), not the compiler CMake found: check a change to the
C++ or floating-point behaviour with both. Do not claim Linux/macOS execution
from cross-compilation.

| Area | Focused checks and negative controls |
| --- | --- |
| Content/loader | Truncated/overflowing tables, wrong ELF machine/class/endian, filesz greater than memsz, invalid permissions/overlap, corrupted compression, encrypted SELF, unknown relocation/import, module-info vs entry PC, archive traversal and Unicode paths |
| CPU/AOT | ARM/Thumb interworking, IT/flags/PC, shifts at 0/32/greater widths, VFP/NEON lanes/rounding/NaNs/denormals/FPSCR, exclusive monitors, barriers, traps, indirect/tail calls and callbacks |
| Modules/cache | Different load bases/generations, imports/exports/variables/TLS, start/stop/destructors, unload/reload, changed dependency/compiler/flags/target/ABI, tampered native artifact and executable writes causing a miss |
| Kernel/time | Priorities, waits/timeouts, wake ordering, guest error codes, multicore races, interrupt/cache visibility, suspend-safe boundaries; host scheduling is not a conformance oracle |
| Graphics | Real guest shaders, depth/stencil/blending/precision/MSAA, texture formats/swizzles, tile/scene resolve, readback, aliasing, GPU/CPU coherence and fences; unsupported paths must stop |
| Audio/video | NGS voice graph/effects, codecs including ATRAC9, sample counts/rate/channel layout, underrun behavior, AV timestamps and audible output; no replacement music or dropped reverb |
| Input/storage | Buttons/sticks/touch IDs/sensors, missing devices, PS events, model-correct mounts/capacity, save/reload, interrupted writes, read-only originals and user isolation |
| Lifecycle | Shell→app→PS→shell→same app, close and relaunch, pending I/O/GPU/audio during suspension, shutdown/recovery; physical reset is separate |

Compare instruction/memory/service observations with licensed specifications,
authorized hardware and independently run reference tools where feasible. A
reference emulator can have bugs; agreement is corroboration, not physical fidelity.
Never vendor a proprietary trace, firmware shader corpus or generated guest code.

## First real acceptance path

Record a legally usable homebrew source revision/license,
Vita toolchain and linked-library identities, resulting SELF/ELF hashes, host
compiler/flags, project revision and model/firmware profile. VitaSDK audio/control
sources have been built unchanged and executed. The GXM device probe now completes
initialization/termination, and the transfer test exercises mapped software fills
and copies. Neither is shader/scene acceptance; the CC0 triangle sample is the
first scene/shader pass.

Run import → identify modules/dependencies → offline AOT → native compilation →
runtime initialization → original module execution. Require the original code to
produce visible output, nonzero PCM, host playback and a repeatable input-caused
change. The audio sample supports different waveforms via controller input, making
silence-to-tone a useful negative control. Establish its expected behavior on
hardware/reference execution first; uninitialized sample state may need a disclosed
homebrew-source correction, never a runtime title hack. Use a GXM homebrew as a
separate shader/scene test. Do not claim full GPU, NGS or ATRAC9 from raw audio-out.

Check a cold cache, valid warm reuse, deliberately invalidated artifacts and an
unknown opcode/import/code variant stopping explicitly. A second independent
homebrew must use the same preparation/runtime without title-specific behavior.
Then progress through unrelated authorized games, fixing shared causes.

The initial cold preparation and later object reuse were exercised locally.
Receipt mismatches for the native artifact hash and runtime identity were rejected
before launching guest code; valid warm execution left native executable/object
timestamps unchanged. The original-library path also rejected a tampered artifact
hash, altered dependency receipt identity and a changed dependency without a
matching prepared artifact before guest launch. Valid warm runs retained video,
replay input and PCM. These checks do not certify future unload/generation caches.

## Original LiveArea integration

The model-service regression checks the original VSH permission error, the retail
PCH-1000 Dolce result, SDK DIP 152, unrelated flags and unknown-profile rejection.

Inventory the user's original shell, firmware libraries, resources, revisions and
imports before selecting a module set. Do not substitute a PC UI or hard-code a
guessed module list. Exercise navigation, app selection, PS transition, resume of
the same guest state, close, return, save/reload and repeated cycles. Record which
threads/services run during suspension and verify clocks/audio/graphics at matched
boundaries. A newly started app after returning to shell is a failed resume test.

Reruns of the original Shell use a copy of the console profile:
`.local/consoles/pch-1000-run`, passed with `--clock-store --registry-store
--idstorage --emmc --snvs --tm0 --media --ur0 --memory-card --vd0 --ud0`.

Last local run, 2026-12-22, a clang-cl diagnostic build with scripted touch, from an
empty profile: InitialSetup from first to last page, its exit, the home screen,
page change and the Settings LiveArea in one session, ended without a stop. A
second start covered the lock screen, closing and reopening the LiveArea.
A drag needs consecutive samples less than 200 ms apart, so host load during a
gesture can lose it. AppMgr's 30 s Shell watchdog counts the host clock (D11). Disabling
or extending it is excluded, since it would simulate a result.

The launcher (D50) builds with the project when CMake finds Qt 6.4 or newer
(`-DCMAKE_PREFIX_PATH=<Qt prefix>`), or alone with `cmake -S launcher -B build/launcher-dev`.
Its `launcher-*` tests drive the real window offscreen with synthetic content, and
`tests/test_session.py` covers the script. The same window checks a real session, here
closing it from the launcher after more than five minutes (the inputs are verified first):

```powershell
build/launcher/psvita-native.exe --automate --data-dir .local/launcher-check --import .local/ux0/app --job play:PCSB00503 --job-seconds 410
```

Console `ur0:` (D34): `run --ur0` (default `.local/consoles/pch-1000/ur0/`)
creates an empty partition and `ur0.entries` only when both are absent. It refuses
an incomplete partition and never repairs one. Own regressions cover:
- the IoFileMgr path parse: spaces, slashes, `.`/`..` never above the root, 16
  components, UTF-8 and length limits;
- first and second start, and isolation of two consoles;
- names the host cannot hold (`CON`, `name. `, non-ASCII);
- rollback of writes, creates and removals interrupted at each transaction stage,
  and cleanup of a committed removal's leftover;
- refusal of external changes;
- mkdir, open, remove and rename error codes (EEXIST without replacement,
  bare names, slot reuse, directory moves, descriptors following a rename), including `RDWR|CREAT` keeping contents
  and ENOTDIR below a file;
- read/write positions, O_APPEND, zero-filled gaps, lseek limits, truncation,
  and unmounted card devices;
- D35 geometry: the formatter layout and cluster count, entry-set slots, first
  fit over removed entries, directory growth and DataLength, file clusters,
  ENOSPC before any change, devctl 0x3001, persistence and the explicit
  migration of version 2 metadata (`tests/test_ur0_volume.py`).

They do not certify exFAT on-disk compatibility.

Console `vd0:` (D37): `run --vd0` (default `.local/consoles/pch-1000/vd0/`) creates
an empty FAT16 volume of the labelled virtual profile only when the partition and
`vd0.entries` are both absent. Its regressions cover:
- the formatter layout, its FAT16 size limits and the refusal to reinitialise
  (`tests/test_registry_defaults.py`);
- 8.3 entry sets and aliases (lower-case names, lossy tails, reversed counter
  digits, names that stop), the fixed 512-slot root and its ENOSPC, `.`/`..`,
  EFBIG, rename aliases, rollback and ambiguous metadata;
- the SceShell `ifstat.bin` sequence through the IoFileMgr calls, with a
  restart, getstat, rmdir (ENOTDIR, ENOTEMPTY), devctl 0x3001, isolation and an
  interrupted truncation;
- the D10 registry guard for case variants, `..` spellings, mkdir, getstat and
  rename targets;
- lookups through 8.3 aliases, which stop.

They do not certify FAT16 on-disk compatibility.

D38 registry strings. The regressions cover:
- string defaults selected by field 14, including region overlays and generated
  user names, which stay absent;
- type 2 attribute records;
- the one-time, resumable migration of a version 2 integer store, which keeps
  every integer and never overwrites a different `.v2` backup
  (`tests/test_registry_defaults.py`).

The `runtime-tests` cover:
- GetKeyStr/SetKeyStr null pointers, name limits, buffer and size checks, type
  mismatches in both directions, access classes and the system-program gate;
- exact stored bytes, equal-value writes, callbacks, a leftover interrupted
  write and persistence across sessions;
- GetKeys/SetKeys string entries, the shared 0x800-byte pool and the caller's
  bytes past the stored length;
- the RegMgr pool: refused SetKeyStr bytes, the shorter-value tail returned by
  GetKeyStr, the 0x800 clamp and copy-ins left by a failing GetKeys;
- the cases that stop: equality over stale scratch, RAM-cached keys and
  malformed typed store or attribute records.

Directory listing on ur0. The `runtime-tests` cover:
- an empty directory, which ends at once with no dot entries;
- EBUSY for `rmdir` while the directory is open, and success after the close;
- entries in slot order across a removed entry, with mode, cleared attribute,
  size and time;
- ENOTDIR for a file descriptor;
- the stops: open errors, the mount root, a non-zero dirent at the end, and
  descriptors the caller does not hold.

Service dispatch contract. The `runtime-tests` cover:
- a binding redirects the PC to its native export;
- a normal completion writes r0 and returns to LR, with the other registers
  untouched;
- a wait parks the PC on the stub, writes no result and clears the redirect
  flag;
- an import that no group handles stops with the registers untouched.

D41 is also checked across processes: a thread of another process reads the
same console version.

Blocking message-pipe receive. The `runtime-tests` cover:
- queueing on an empty ring;
- a try-receive failing behind a queued receiver;
- a send delivered straight to the receiver, which stays queued until WAIT_ALL
  is complete;
- the rest of a send filling the ring;
- byte order and the received counts;
- ASAP taking what the ring holds;
- expiry with 0x80028005;
- for the CB variant:
  - callbacks pending before the receive;
  - re-entry on the stub;
  - a notification waking a queued receiver with the time left;
  - the re-entered wait keeping its absolute deadline;
  - a later send completing it.

Condition variables. The `runtime-tests` cover:
- creation checks;
- release and re-acquisition of the mutex, including the recursive owner and
  queueing behind a held mutex;
- Signal, SignalAll and SignalTo;
- expiry with 0x80028005 and the time left kept at the signal;
- delete.

Binary registry keys. `tests/test_registry_defaults.py` extracts the binary
defaults (source 0 fill; generated serials stay unresolved) and migrates a
version 3 store once, keeping its values. The `runtime-tests` check:
- `bin` records only in version 4 stores, and only with binary attributes;
- a cached key reads its stored bytes and stops past its slot;
- the size, type and permission errors;
- an uncached read copying stale pool bytes past the stored value.

LwMutex names. The `runtime-tests` cover:
- a 37-character name being truncated, not refused;
- an empty name accepted;
- a NULL name returning 0x80020006 (core 0x81022330).

SceNetPs global control 0x20000019. The `runtime-tests` cover:
- fewer than 12 bytes is -22;
- a longer buffer is accepted;
- the flag is set for the named thread, keeping any 32-bit value;
- nothing is copied out;
- an unknown thread UID is -22.

D41 system software version.

`tests/test_registry_defaults.py` builds an owned PUP container and checks:
- the header word is recorded with its provenance;
- a non-BCD word, a word that disagrees with version.txt, a changed PUP
  (SHA-256), an uncataloged PUP and an SNVS import all stop.

The `runtime-tests` cover:
- the 0x28 size check (0x80020005, buffer untouched);
- an undetermined version stopping;
- malformed records being refused;
- the provenance kept;
- the exact result layout (BCD string, zero padding, raw word, 0).

D40 update token. `tests/test_registry_defaults.py` checks the `files.txt`
validation: relative paths only, `absent` only, unique, and no declarations on
a tm0 whose `vtrm` is absent. The `runtime-tests` cover:
- an undeclared token stops, and so does declaring an unrelated path;
- an absent file or `utoken` directory leaves NP test off;
- QA byte 15 bit 0 alone turns it on;
- an unmounted tm0 behaves like an absent token.
- `vshSblUtMgrHasStoreFlag` keeps its system-program denial, stops when the
  token is undeclared, and stays clear for an absent token even with QA flags
  set. `vshSblAimgrIsTest` keeps the same denial, stops without a
  store, and is true only for product code 0x100. Tool, DEX and CEX cover the code ranges and the J1
  sub-code stop. Each QA query reads exactly its bit. The COM test flag follows
  the token. Development mode follows DIP 159, and non-system callers get 0.

D39 overlays and redirect drives. The `runtime-tests` cover, on a temporary ur0:
- WorkDirMount(0xc8): the missing-slot, id-gate and unaudited-id cases, the
  created `ur0:temp/sqlite`, the generated names, the repeat call
  (0x80800003), and the drive's mode and approvals;
- aliasing: the mount name, the drive and ur0 share one file identity, one
  descriptor's data and one flock record;
- open, getstat, mkdir, rmdir, remove and both rename paths through the mount;
- GetRawPath substitution: case-sensitive, and only at a device boundary;
- isolation: another process sees no overlay, gets 0x80010013, and cannot
  mount or unmount;
- the unapproved-auth-id stop, and the umount errors and releases;
- persistence after umount, a fresh name and overlay id on remount, the stop
  for an unmount with a file open, and process-exit teardown limited to its own
  pid.

The offline inventory also reads the `sceKernelBootimageEntries` export from the
converted bootimage and validates its directory, bounded embedded ELFs, canonical
device paths and nonoverlapping payloads. It never discovers modules by scanning
for ELF magic. The local 3.74 image contains 56 embedded modules, including AppMgr;
these expand the inventory to 325 modules without modifying the original PUP.

Each evidence entry records content hashes, model/firmware, runtime/recompiler and
compiler identity, exact command, host/backend, bounded duration, observed output,
input source, persistence and first blocker. Distinguish headless/interactive,
virtual/physical input and produced PCM/audible playback. No unsupported model,
firmware or platform inherits a pass. Keep captures local, publish sanitized results.

Default diagnostic budget: 1 GiB and 200 files per task; bound log size and session
duration before running. Source regressions remain; discard only verified task-owned
disposable output. Functional work continues until the required behavior or a real
blocker, not until the build or synthetic tests turn green.
