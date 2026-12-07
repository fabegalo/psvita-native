# Validation and acceptance

## Checks available now

`python -m unittest discover -s tests -v` checks audit metadata and local Markdown
file links. Negative cases check rejection of mutable reference pins and incomplete
dependency provenance. CI runs those checks only. They do not test Vita semantics.
No C++ target, runtime, AOT executable or original software session exists yet.

## Checks required with implementation

Use C++20/CMake and CTest for affected runtime/loader/lifter tests after integration
approval. Reuse one incremental Release build and the installed toolchain. Pin
each selected dependency and verify adaptation hashes. Do not install a duplicate
toolchain or claim Linux/macOS execution from cross-compilation.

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

After D1–D6 approval, record a legally usable homebrew source revision/license,
Vita toolchain and linked-library identities, resulting SELF/ELF hashes, host
compiler/flags, project revision and model/firmware profile. VitaSDK audio/control
sources are candidates; no binary was built or executed during this audit.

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

## Original LiveArea integration

Inventory the user's original shell, firmware libraries, resources, revisions and
imports before selecting a module set. Do not substitute a PC UI or hard-code a
guessed module list. Exercise navigation, app selection, PS transition, resume of
the same guest state, close, return, save/reload and repeated cycles. Record which
threads/services run during suspension and verify clocks/audio/graphics at matched
boundaries. A newly started app after returning to shell is a failed resume test.

Each evidence entry records content hashes, model/firmware, runtime/recompiler and
compiler identity, exact command, host/backend, bounded duration, observed output,
input source, persistence and first blocker. Distinguish headless/interactive,
virtual/physical input and produced PCM/audible playback. No unsupported model,
firmware or platform inherits a pass. Keep captures local, publish sanitized results.

Default diagnostic budget: 1 GiB and 200 files per task; bound log size and session
duration before running. Source regressions remain; discard only verified task-owned
disposable output. Functional work continues until the required behavior or a real
blocker, not until the build or synthetic tests turn green.
