# Compatibility and current blockers

Updated 2026-12-07. **No Vita software has executed in psvita-native.** Audit results
from other projects are not compatibility evidence for this repository.

| Target | Import/AOT/compiled | Video/audio/input | Original shell/PS/resume | Status |
| --- | --- | --- | --- | --- |
| PCH-1000 OLED | Not implemented | Not tested | Not tested | No firmware/model certification |
| PCH-2000 Slim | Not implemented | Not tested | Not tested | No firmware/model certification |
| PlayStation TV | Not implemented | Not tested | Not tested | No firmware/model certification |
| VitaSDK audio/control homebrews | Sources reviewed as candidates; no binaries imported or prepared | Not tested | Not tested | Awaiting approved integration and reproducible corpus |
| GXM/shader homebrew | No corpus selected | Not tested | Not tested | Source/assets/library review required |
| Original SceShell/LiveArea | No user firmware supplied or modules inventoried | Not tested | Not tested | Original code/resources and service closure required |
| Commercial games | No authorized binaries supplied | Not tested | Not tested | No game certified |

Windows x64 is the initial implementation target, not validated runtime support.
Linux x64 and macOS Apple Silicon remain future targets. No executable or package
is available on any platform.

## Evidence vocabulary

| State | Minimum evidence; never implies the next state |
| --- | --- |
| Identified | Parsed metadata and exact source hashes |
| Imported | Catalog points to verified local content without altering originals |
| Prepared | Module/dependency/codegen outputs and their limitations recorded |
| Compiled | Verified native artifact exists for the matching ABI/inputs |
| Executes | Original code reaches an observed entry/path without silent fallback |
| Renders / PCM | Original guest output observed; audible playback/input still separate |
| In-game | Actual gameplay reached with identified missing coverage |
| Playable | Sustained progression, audio/input and relevant persistence validated |
| Lifecycle verified | Original LiveArea launch, PS, return, same-state resume and close verified |
| Physical reset boot | Original reset/boot chain and firmware/device startup actually observed |

No current row reaches Imported. Repository checks and CI are metadata evidence only.

## Blocking boundaries

1. [D1–D6](architecture.md#decisions-awaiting-approval) await maintainer approval,
   as required by the initial request and [AGENTS.md](../AGENTS.md).
2. No original firmware/app corpus exists in the workspace. Homebrew may be built
   from reviewed open sources after integration approval; firmware/LiveArea requires
   authorized originals and an exact matching revision/dependency inventory.
3. No CMake or C++ compiler was found on this session's PATH. This is an environment
   observation, not proof that the machine has no toolchain installed. No installation
   was attempted and no C++ build was claimed.
4. Candidate upstreams are incomplete or have different license/execution policies.
   There is no verified drop-in BSD-compatible full Vita runtime in this audit.
   [Concrete findings](reference-audit.md) define what must be implemented/reviewed.

These limits do not satisfy the final execution goal. This revision completes the
explicitly requested pre-implementation audit/publication phase; functional
acceptance remains open and cannot be inferred from documentation or fixtures.
