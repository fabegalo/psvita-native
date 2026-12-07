<div align="center">

<img src="docs/assets/psvita-native-banner.webp" alt="psvita-native concept art: original 16-bit-style AOT pipeline, PS Vita and ARM processor" width="100%" />

</div>

<sub>Concept artwork, not a screenshot of a running PS Vita firmware, LiveArea or game.</sub>

# psvita-native

**Original PlayStation Vita software through generic offline native recompilation.**

[English](README.md) · [Português (Brasil)](README.pt-BR.md) · [Architecture](docs/architecture.md) · [Reference audit](docs/reference-audit.md) · [Testing](docs/testing.md) · [Compatibility](docs/compatibility.md)

Research toward a single C++20/CMake runtime for PS Vita 1000, PS Vita 2000 and
PlayStation TV. Windows x64 first; Linux x64 and macOS Apple Silicon later.
Original project code and documentation use [BSD-3-Clause](LICENSE).

**Current status: reference audit and architecture proposals. No recompiler,
runtime, launcher or original software execution is implemented here. No model,
firmware or game is certified compatible.** The [pending decisions](docs/architecture.md#decisions-awaiting-approval)
require maintainer validation before execution integration.

## Required experience

`POWER ON → system initialization → original firmware → original LiveArea → game → PS button → LiveArea → resume or close game`

The management launcher imports, identifies and prepares the user's local software.
It must not recreate LiveArea. LiveArea must execute original user-supplied system
code and resources. Optional direct game launch uses the same runtime and devices.
Original shell entry over HLE and physical reset boot are separate evidence levels.

## Architecture

Seven shared boundaries, following the [native project family](docs/reference-audit.md#native-project-family):

1. Management launcher, import and preparation.
2. Content catalog, identity and verification.
3. Offline AOT preparation and native execution.
4. One compatibility runtime, kernel and HLE.
5. Original and Native/Enhanced GPU paths sharing guest state.
6. Original system software, firmware, LiveArea and games.
7. Session supervisor and host platform adapters.

ARMv7-A/Cortex-A9, Thumb-2, VFP/NEON, multicore, memory/MMU/caches, interrupts,
SGX543MP4+/GXM/USSE, modules/NIDs, audio/NGS/codecs/video, controls/touch/sensors,
storage and lifecycle are required work, not implemented features.

No JIT or silent CPU interpreter fallback, per-game ports, invented service success,
replacement shell or skipped effects. Unknown executable variants must stop and
be prepared offline. Graphics enhancements must preserve original logic, effects,
physics, audio and guest timing.

## Evidence and content

Import, generated C, native compilation, guest execution, video, audible sound,
input, gameplay and suspend/resume are separate results. The first functional
acceptance path is authorized homebrew with guest-produced video and audio and
working input; original LiveArea integration follows the same contracts.

Supply authorized software and firmware locally. Never commit games, firmware,
keys, personal state or translations of proprietary binaries. No such content is
included. [deps.lock.json](deps.lock.json) separates pinned audit references from
integrated dependencies; **none are integrated**. Vita3K and Nativ are technical
references. VitaRT source availability and license remain unconfirmed.

## Checks

```powershell
python -m unittest discover -s tests -v
```

This checks repository links and audit metadata only. There is no Vita build or
run command yet. C++20/CMake execution targets will accompany the approved first
functional implementation; an empty build would not demonstrate Vita execution.

See [status and blockers](docs/compatibility.md), [test acceptance](docs/testing.md),
[contributing](CONTRIBUTING.md) and [dependency policy](THIRD_PARTY_NOTICES.md).
Independent project, not affiliated with Sony; product names belong to their owners.
