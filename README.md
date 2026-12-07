<div align="center">

<img src="docs/assets/psvita-native-banner.webp" alt="psvita-native concept art: PS Vita, ARM processor and offline AOT recompilation" width="100%" />

</div>

<sub>Concept artwork, not a screenshot of a running PS Vita firmware, LiveArea or game.</sub>

# psvita-native

**Original PlayStation Vita software through generic offline native recompilation.**

[English](README.md) · [Português (Brasil)](README.pt-BR.md) · [Architecture](docs/architecture.md) · [Reference audit](docs/reference-audit.md) · [Testing](docs/testing.md) · [Compatibility](docs/compatibility.md)

Research toward a single C++20/CMake runtime for PS Vita 1000, PS Vita 2000 and
PlayStation TV. Windows x64 first; Linux x64 and macOS Apple Silicon later.
Original project code and documentation use [BSD-3-Clause](LICENSE).

**Current status: early Windows x64 offline AOT execution.** Two unchanged VitaSDK
homebrews execute original ARM/Thumb code in one shared runtime: framebuffer video,
virtual controller input and raw PCM playback work on the observed paths. The
maintainer confirmed hearing the audio sample's tone. The original 3.74 SceLibKernel
also initializes and serves both homebrews through prepared native exports.
Both samples now complete their original shutdown paths with guest exit status zero.
Software GXM fill/copy transfers produce checked pixels and respond to replay input;
scenes/USSE shaders, original LiveArea and commercial games do not run yet. No
model or firmware is certified. [D1–D6 are approved](docs/architecture.md#approved-decisions).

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

ARM/Thumb and VFP/NEON coverage is partial. The runtime currently runs one initial
application thread and separate dependency-initialization threads, with bounded
mappings, native module bindings, per-thread TLS, uncontended mutexes,
framebuffer, raw audio-out and controls. Multicore scheduling, MMU/caches,
interrupts, GXM/USSE, module lifecycle, NGS/codecs, storage and shell lifecycle
remain substantial required work. Unsupported paths stop explicitly.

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
integrated dependencies; only the pinned MIT offline decoder is integrated.
Vita3K and Nativ are technical
references. VitaRT source availability and license remain unconfirmed.

## Build and run

Use a Windows x64 developer environment with C++20, CMake 3.24+, Ninja, Python
3.11+ and `clang-cl` on PATH. The preparation CLI currently expects the single
configuration layout below. The native session links only this project's runtime
and Windows display/audio/input libraries; guest CPU decoding happens offline.

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang-cl -DCMAKE_CXX_COMPILER=clang-cl
cmake --build build --parallel 3
ctest --test-dir build --output-on-failure
python -m unittest discover -s tests -v
python scripts/psvn.py import content/homebrew/example.self
python scripts/psvn.py prepare content/homebrew/example.self
python scripts/psvn.py run content/homebrew/example.self --seconds 10
```

For import names, preparation reads pinned VitaSDK `db/360` YAML files from
`.local/audit/vita-headers/db/360`, or `$VITASDK/share/vita-headers/db/360`.
See [testing](docs/testing.md) for exact corpus/tool pins. `run` verifies an existing
artifact and never prepares missing code. Arrows, Z/X/C/V, Enter, Space and Q/E
map to D-pad, Cross/Circle/Square/Triangle, Start, Select and L/R while focused.
Optional `--input-replay file` reads ordered `milliseconds button_mask` pairs.

Local folders: `content/games/`, `content/homebrew/`, `firmware/`, `keys/` and
`saves/`. Create them as needed; they are ignored by Git. PKG/PUP import currently
identifies containers only. [External offline firmware preparation](docs/testing.md#original-pup-preparation)
has extracted the user's PUP. Package installation and commercial game execution
are not implemented.

See [status and blockers](docs/compatibility.md), [test acceptance](docs/testing.md),
[contributing](CONTRIBUTING.md) and [dependency policy](THIRD_PARTY_NOTICES.md).
Independent project, not affiliated with Sony; product names belong to their owners.
