# Architecture and decisions

Status: the maintainer authorized D1–D8 on 2026-12-07, D9 on 2026-12-08, and D10
and D11 on 2026-12-09.
Partial native homebrew execution is implemented; evidence is
tracked separately in compatibility.md.

## Shared architecture

| Boundary | Responsibility and contract |
| --- | --- |
| 1. Launcher/import/preparation | Manage authorized local content and launch requests; never draw a substitute LiveArea |
| 2. Catalog/verification | Read-only source references, SHA-256, model/firmware/revision, modules and dependency graph; distinguish identified from verified and runnable |
| 3. Offline AOT/native execution | Validate SELF/ELF/PRX/SUPRX, discover ARM/Thumb code, relocate, bind imports, generate and compile native modules before execution; explicit misses |
| 4. Compatibility runtime/kernel/HLE | Sole owner of CPU state, guest address spaces, permissions, MMU/cache semantics, threads/processes, clocks, interrupts, services, audio, input and storage |
| 5. Original/Native GPU | Shared GXM/USSE, surfaces, textures, synchronization and memory visibility; backend selection never creates a second guest GPU state |
| 6. Original system/games | Execute original firmware modules, SceShell/LiveArea and app code/resources supplied by the user; keep original exports distinct from HLE implementations |
| 7. Supervisor/platform adapters | Power, shell/app transitions, PS, suspend/resume/close, crash recovery and Windows/Linux/macOS I/O adapters over the same console state |

These are ownership boundaries; directory and executable counts are not architectural
requirements. No component owns a competing scheduler, GPU, save store or virtual console.

```mermaid
flowchart LR
    L[Management launcher] --> C[Catalog and verification]
    C --> A[Offline module and shader AOT]
    A --> P[Verified native artifacts]
    P --> S[Session supervisor]
    S --> O[Original shell and apps]
    O --> R[One runtime: CPU, kernel, memory, clocks, devices]
    R --> G[Shared guest GPU state]
    G --> F[Original fidelity backend]
    G --> E[Native / Enhanced backend]
    R --> H[Host audio, input and storage adapters]
```

The diagram is the intended architecture, not evidence of implemented components.

## Hardware profiles

One implementation accepts model/revision profiles, not title hacks. The handheld
families use Cortex-A9 (four physical cores), SGX543MP4+, 512 MB main memory and
128 MB VRAM. Physical core count is not a promise that every core is available to
an application. Guest-visible allocations, reservations, clocks, MMU layout and
firmware restrictions need matching executable/behavioral evidence.

| Family | Real differences that the profile must preserve | Evidence status here |
| --- | --- | --- |
| PCH-1000 OLED | 5-inch OLED 960×544; front/rear touch, sticks/buttons, cameras/motion; removable Vita memory card; do not expose Slim's internal user memory card | Limited shared model descriptor; panel/device execution is not certified. PCH-1100 cellular variants need distinct capability records |
| PCH-2000 Slim | 5-inch LCD 960×544; front/rear touch, cameras/motion; nominal 1 GB internal memory card plus removable storage; micro USB | Virtual console with an inserted memory card (D53); `ux0:` on the internal card is not implemented |
| VTE / PlayStation TV | HDMI 480p/720p/1080i output, external DualShock 3/4, USB/LAN, nominal 1 GB internal memory card and removable storage; no built-in handheld touch panels/display/cameras | Virtual console without a television (D53). Not implemented: monitor modes, touch from a controller's pad, `ux0:` on the internal card, LAN |

Sources: [Sony handheld specification, 2011](https://www.sony.com/ja/SonyInfo/IR/news/110914_01.pdf),
[Sony PCH-2000 specification](https://sonyinteractive.com/en/press-releases/sony-computer-entertainment-to-introduce--new-slimmer-and-lighter-playstationvita-wi-fi-model--with-internal-memory-card/),
[Sony PS TV safety guide, specifications p. 10](https://www.playstation.com/content/dam/global_pdc/en-gb/corporate/support/manuals/pstv-docs/VTE-1016_PS%20TV_SG%24en-gb.pdf).
Nominal storage is not formatted usable capacity. Do not infer partition maps,
firmware support, title whitelists or device error codes from marketing specifications.
PS TV output resolution is separate from the game's render target size.

## Execution, modules and cache

Preparation must establish content identity before trusting module metadata.
Check file and memory ranges with overflow-safe arithmetic, ELF class/endianness/
machine/type, segment sizes/permissions/overlap, SELF compression/encryption and
all import/export/relocation tables. Encrypted or unsupported inputs stop; a header
inspection is not decryption, authentication or an executable certification.
Never treat an SCE module's ELF entry field as a generic PC entry point without
resolving its module metadata and actual start export.

Track ARM/Thumb mode at each entry/transfer, IT state, condition flags, architectural
PC values, VFP/NEON registers/FPSCR, alignment/faults, atomics and memory barriers.
Unsupported instructions are errors. Host C/C++ shifts, aliasing, overflow and FP
defaults cannot silently substitute for guest semantics. No global fast-math.
Shifted operands follow ARM ARM A8.4.3: a zero LSR or ASR field means 32, a zero ROR
field means RRX, and logical flag-setting forms take C from the shifter or from a
rotated immediate.

Translated units include only `include/psvn/native.hpp`. Their loads and stores go
through a table with one host pointer for each guest page, which `Machine::ptr` fills.
A mapping always covers whole 4 KiB pages, as under the MMU, so small segments have pointers too.
`Machine::unmap` is the only way to drop a mapping and clears its pages. Stores leave that
path while any thread holds an exclusive monitor. The end of a scheduling slice can fall between any two instructions:
a straight-line run executes as one only while more instructions than it has are left.
A block is one function made of such runs, which start wherever offline discovery finds an entry, and a second one
with its exact code, one instruction at a time. In a run, an access to a page without a pointer,
an unusual floating-point value or a stop goes over to the exact code of its instruction, which
goes back at the next run, so guest registers stay in host registers. `GuestWord` keeps guest memory and the CPU state apart for the compiler;
only translated units are built with strict aliasing. It is the one type of guest memory: bytes and halfwords
are read out of their word and written without a type, because with a type for each size the compiler
moved a byte load ahead of the store of the word that holds it.
The page tables belong to their address space and survive process switches.
Translated blocks are 1 KiB of code. A block continues in the next one by a tail call
while instructions are left, and returns to the dispatcher at the import stubs of its own
module, which the preparation lists. Only a 1 KiB range with a stub that its translation
does not know runs one instruction at a time.
A stop inside a block reports the instruction count of the block's entry, with the exact PC.

Resolve functions, variables and TLS by library/module identity, NID, firmware
revision and provider provenance, with explicit HLE/original bindings. Preserve
load bases, relocations, module start/stop ordering, refcounts and unload generations.
Register native entries by module identity + generation + guest address + ISA mode
+ executable-byte identity. Guest pointers stay guest pointers, not unchecked host pointers.

The planned cache is SHA-256 over a canonical versioned manifest containing:

- Original module/container and relevant dependency hashes, firmware/model profile.
- Module identity, load/relocation policy, executable variants and native entry map.
- Recompiler revision, runtime revision/ABI, ordered patch hashes and codegen settings.
- Compiler executable identity/version, target OS/architecture/ABI and effective flags.
- For GPU artifacts, GXP/USSE bytes, translation revision, specialization state and backend ABI.

Hash actual inputs, not filenames or a title ID. Verify output hashes at use;
reject stale/mismatched artifacts, including same bytes at incompatible load addresses.
Publish cache entries transactionally without changing originals or valid generations.
No runtime guest CPU decoding, JIT, compiler invocation or automatic continuation
after an AOT miss. Shader strategy is covered by D3.

## Original system and lifecycle

The target sequence is power-on, initialization, original firmware, original
SceShell/LiveArea, app selection, native app, PS, original LiveArea, resume/close.
Direct app entry is an optional subset, using identical kernel/device/session contracts.
Do not mark skipped boot stages as demonstrated.

| Evidence level | Required observation |
| --- | --- |
| Direct application entry | Original app module starts on approved runtime services; no shell/reset implication |
| Original shell over HLE | Original shell code/resources render and navigate over a documented service boundary; no physical reset implication |
| Shell/app lifecycle | Original shell starts app, receives PS transition, resumes same app state or closes it correctly |
| Physical reset boot | Demonstrated reset/boot-chain/privileged firmware execution and device initialization from that boundary |

PS notification, focus change, application suspension, system suspend and process
termination are distinct events. Suspend only at validated quiescent boundaries;
preserve guest address spaces, threads/TLS, handles, callbacks, GPU queues/fences,
audio position, mounted storage and pending writes. Resume must continue original
code with coherent memory and clocks. Restarting a game is not resume. Exact
event order, which services continue, and timing follow observed firmware contracts.
Crashes report a real failure and preserve persistent data; they do not certify
an authentic return to LiveArea. Host process organization must not change these rules.

## Approved decisions

These rows record the approved choices; current implementation is described below.
These choices refine the already
approved seven boundaries; they do not change the goal or authorize silent fallbacks.

| ID | Recommended proposal | Alternatives and tradeoffs | Shared architecture impact |
| --- | --- | --- | --- |
| D1 | Reuse selected pinned MIT vitarecomp offline parser/decoder/emitter components after selected-file review and required hardening; C++20/CMake host owns one runtime | Entirely own ARM lifter costs more; Vita3K/Nativ integration needs a separate license decision and conflicts with the present execution policy; no complete publicly confirmed VitaRT base | No upstream runtime is installed beside a second local runtime; any reused state helpers must be adapted into the sole owner |
| D2 | Homebrew direct entry first, then recompiled original user-mode firmware and shell over measured kernel/device HLE; track physical reset boot separately | Full firmware/privileged reset first is substantially larger; all-HLE can broaden service replacement and still cannot replace LiveArea | Original modules and HLE have explicit provider ownership in the same module graph; implementing one service does not approve all-HLE |
| D3 | Own Original software graphics with real GXM/USSE semantics, preparing supported USSE shaders offline into compiled native operations; later Vulkan/D3D12 backends reuse that state | Host GPU first may accelerate progress but raises synchronization/precision validation cost; a software USSE interpreter is another explicit choice, not approved by the CPU no-fallback rule | Start with a fidelity baseline; unsupported effects/shaders stop. Native/Enhanced never owns separate guest resources or uses stock replacement shaders |
| D4 | One host console process with separate guest processes/address spaces and an explicit guest scheduler/event clock; Windows adapters first | Host-thread-per-guest-thread simplifies blocking but does not reproduce Vita priorities/atomics by itself; multiple host processes need explicit shared state/IPC | One logical scheduler/kernel/device owner; multicore and synchronization remain real implementation work, not an assumed host-thread mapping |
| D5 | Unknown dynamic code stops before execution; optionally save a bounded local variant description, prepare it offline, then start a verified session again | Exhaustive static discovery cannot guarantee arbitrary generated code; runtime compilation/interpreting would change the requested policy and is not proposed | Module relocation, executable writes/cache maintenance and generation invalidation are mandatory. A restart after preparation is not transparent resume |
| D6 | First corpus: locally built CC0 VitaSDK audio/control homebrews, plus a reviewed GXM/shader homebrew; begin with PCH-1000 Wi-Fi semantics and one authorized firmware revision selected from available local input | PCH-2000 or PS TV first changes devices/storage/firmware baseline; a commercial title first makes provenance and diagnosis harder | All three models remain in scope; initial corpus does not certify other models or narrow the generic runtime |
| D7 | Offline reachability from real entries, reached exports/relocations and control flow; explicit offline entry additions after misses | Exhaustive translation increases compilation cost; reachability can require another preparation pass for indirect entries | Same shared runtime, explicit misses, no runtime decoder/compiler or interpreter/JIT |

D1 is conditional adoption, not a finding that upstream is production-ready. The
[audit](reference-audit.md) identifies concrete loader, trace and lifecycle issues.
D3's full SGX/GXM/USSE fidelity is a substantial compiler/device project; software
rendering alone does not guarantee hardware accuracy. D5 means strict offline AOT
cannot promise uninterrupted execution of every possible generated-code workload.
An unknown variant is a compatibility blocker, not success or a hidden fallback.

### Approval record

2026-12-07: the maintainer explicitly approved D1, D2, D3, D4, D5 and D6:

- D1: integrate only audited MIT vitarecomp components; fix demonstrated loader,
  ARM/Thumb, VFP/NEON, TLS and module gaps in shared components. No game profiles
  or second runtime.
- D2: homebrew first; original LiveArea/SceShell code and resources over faithful,
  explicit HLE remain mandatory. No visually recreated system UI.
- D3: software guest graphics/GXM/USSE is the initial fidelity reference; prepare
  shaders offline and preserve every effect. Propose Vulkan/D3D12 acceleration
  later over the same guest state.
- D4: one host process per console with actual guest processes, memory, scheduler,
  interrupts and synchronization owned by the shared runtime.
- D5: unknown dynamic code stops explicitly with evidence for later offline AOT;
  no silent interpreter/JIT fallback.
- D6: PCH-1000 and authorized homebrews first; other models follow without title hacks.

First required milestone: import → offline AOT → original code execution → video,
audible audio and working input, validated with two independent homebrews and a
separate GXM test. Then advance toward original LiveArea modules. Builds, fixtures
and documentation alone do not fulfill that milestone. These decisions need no
renewed approval; new architectural changes still follow AGENTS.md.

## Implementation sequence after approval

1. Import a reviewed authorized homebrew read-only, identify every executable,
   dependency and license, and preserve exact input hashes. Harden the selected
   loader path before allowing untrusted files into it.
2. Prepare ARM/Thumb and required VFP/NEON, relocations, imports and native entry
   maps offline; compile with the pinned toolchain (D52); verify cache identity.
3. Start the sole runtime; implement actual thread/memory/display/audio/input
   contracts demanded by the corpus. Stop at the first unimplemented requirement.
4. Demonstrate the original homebrew drawing, producing audible audio and reacting
   to input; test negative cases and cold/warm preparation. Add a second independent
   homebrew to check generality. A display-framebuffer sample alone does not validate GXM.
5. Inventory original shell/firmware modules with the same loader and record imports,
   unresolved providers and real service requirements. Grow coverage through shared fixes.
6. Demonstrate original LiveArea → prepared app → PS → LiveArea → resume/close,
   save/reload and state preservation; then advance across unrelated games/models.

## Current implementation boundary

### D7 — offline reachability preparation

2026-12-07: the maintainer approved replacing exhaustive ARM/Thumb translation
with offline discovery from module entries, exports, relocation-derived entries
and direct control flow. The previous exhaustive strategy produced about 37,000
sites / 8.7 MB of native C++ for SceLibKernel alone; SceShell and ScePaf together
have roughly 8.7 MB of executable segments and millions of possible ISA sites.
The alternative was exhaustive translation split across more source files, with
substantially greater preparation and compilation cost.

Discovery runs only during offline preparation. An unprepared indirect entry or
mode still stops explicitly with module identity/address for later preparation;
there is no runtime decoder, compiler, interpreter/JIT fallback or automatic
continuation. Repeatable `prepare --entry [N:]<PC>` adds an exact address/mode to a
separate artifact variant, in the main process or in the Nth linked process
(the `--firmware-process` images, then the `--linked-application` ones).
Hand-written ARM code may have no EHABI row of its own. An explicit ARM entry there is
followed as ARM up to the next indexed function. The firmware closure of a process
includes the modules it requests by constant system module ID and the `--module` images whose
path it names; `--linked-module N:vs0:PATH` adds another one that the Nth process loads by path. Discovery follows direct branches, supported PC-relative
tables/literals, reached relocation references and exact original function bindings
across modules until entry sets converge. Reached pointer runs prepare initializer
arrays and version-prefixed callback tables, including pointers across modules.
The Thumb software divide path jumps into an unrolled shift sequence. The
scanner checks the reached CLZ and index calculation, aligned ADR, register
use and every descending CMP/ADC/IT/SUB step. It emits the original guest
operations for all 32 shift positions.

The [FreeType module ABI](https://freetype.org/freetype2/docs/reference/ft2-module_management.html)
also identifies auxiliary and hinter records in a terminated module list
with a verified driver or renderer. The [2.4.12 hinter interface](https://github.com/freetype/freetype/blob/VER-2-4-12/src/autofit/afmodule.c#L222-L244)
has three optional callbacks followed by the glyph loader. Dense service
interfaces end at a separate object, a data pointer or an unrelocated null.
A [TrueType cmap class](https://github.com/freetype/freetype/blob/VER-2-4-12/src/sfnt/ttcmap.c)
extends the base character-map methods with its format, validator and info
callback. Require a bounded, ordered list of known formats including the
variation-selector methods for format 14. Each callback needs both an exact
Thumb index entry and a unique relocation. The 32-bit
[PostScript interface](https://github.com/freetype/freetype/blob/master/src/psaux/psauxmod.c)
exposes method groups and four Type 1 maps. Validate each nested vector
before adding its callbacks. The 3.74 [CFF dictionary reader](https://github.com/freetype/freetype/blob/master/src/cff/cffparse.c)
reads a 28-byte field at base minus 28, checks the operator and calls
through offset 16 for callback fields. Stop at the complete zero record.

A reached code relocation can also name a bounded array of tagged 32-byte
records in initialized RW data or sorted 20-byte dispatch records in read-only
data after indexed text. The latter match disjoint high-half ranges with two
required callbacks and one optional callback. They require a full zero record
at the end. Every nonzero callback must have one relocation to
an exact [EHABI function start](https://github.com/ARM-software/abi-aa/blob/main/ehabi32/ehabi32.rst#the-binary-searched-index-table)
in the same image, with the [Thumb bit](https://github.com/ARM-software/abi-aa/blob/main/aaelf32/aaelf32.rst#symbol-values)
set. In the tagged array, a zero tag ends the walk immediately. Read-only 16-byte
rows of one increasing flag bit and three callbacks follow the same rule, as do
writable rows of a parameter name, a length and its writer. Both end
before the first unrelocated row. Other layouts of a library can
still require explicit entry additions. The main image of a process also prepares every
relocated data pointer to the exact start of one of its indexed functions, such as the
callbacks of a game's script command table.
An original firmware program (the Shell and the `--firmware-process` images) also
prepares every function that its images index as Thumb code and every import stub. For
Settings this replaced 2,198 of 2,205 explicit entries for 8% more translated code. A
word-aligned even index start proves no ISA and still needs evidence or an explicit entry.
Applications keep reachability alone.

Every user module of a firmware has one address, assigned in path order from 0x82000000
(203 modules of 3.74 take 62 MB). A module therefore relocates to the same bytes in each
process that loads it, and is translated, compiled and stored once under `shared/`, with
the union of the entries those processes need. Loaders map that one constant image as the
initial content of the private pages of their own process. The modules of a package follow
the firmware's, at equal addresses in each of its programs, and are shared in the same way.
The programs themselves and the libraries of a program that reaches 0x82000000 stay separate.
Unreferenced public exports are not
unconditionally translated. Coverage can require further offline preparation. CPU, memory,
kernel, GPU and synchronization remain in the same shared runtime. No per-title
replacement logic or second runtime is authorized by this decision.

Module startup uses the exact ISA-tagged LIB0 `module_start` export when present
and checks it against the module-info offset. Own normalization of negative T3
conditional-branch metadata corrects the pinned decoder's misclassification for
offline control flow without modifying its source or introducing runtime decoding.

### D8 — original module lifecycle

The previous eager dependency initialization passed null start arguments to every
module. Original Paf 3.74 immediately reads at least 24 argument bytes, so this
policy is insufficient. The proposed change distinguishes prepared, mapped and
started modules and invokes starts with arguments from original load calls.
Unknown load/start contracts remain explicit stops. An alternative is retaining
eager starts while reproducing their full firmware caller context first. Both use
the same Machine and shared kernel/memory/GPU; the proposal requires explicit
module transitions and refcounts. After this proposal and its approval question,
the maintainer instructed “continua” on 2026-12-07, authorizing work to proceed
with the proposed lifecycle. Prepared system modules are registered by exact ID
from the original SceSysmodule table and the dependency identity (D33), then remain mapped
until an original request starts them. Start arguments are copied to the guest
initializer stack; the caller waits for its actual return. Successful repeated
loads retain references without rerunning initialization. Unknown providers,
concurrent starts, unsupported flags and failed/nonresident returns stop. This
does not implement filesystem loading or generation replacement.
Original SceShell executed its 24-byte Paf load request through this path. Paf
completed its original initializer with status zero and the waiting caller resumed.
Subsequent original execution reached power/RTC startup services and printed the
original SceShell build identification. Later progress is in
[compatibility](compatibility.md).

### D9 — explicit console startup context

The original 3.74 SceShell requests the privileged wakeup-factor
getter after power policy and RTC alarm cancellation. ScePower returns a raw word
captured through a Syscon command during initialization. The PUP does not contain
the running controller's response. The shared runtime therefore leaves this word
unspecified and stops explicitly; it does not select zero to pass the call.

On 2026-12-08 the maintainer explicitly approved a generic `direct-entry` startup context selected before
any guest module/thread starts. It declares a fresh virtual console with no resume
event and supplies raw wakeup factor zero as a simulation input. This value is not
a measured PCH-1000 reset response or proof of physical boot. Original SceShell and
direct apps use the same descriptor, independent of title/module identity.

Alternatives are an authorized matching controller/startup capture or execution
from the physical reset/privileged boot boundary. These offer stronger hardware
evidence but require additional inputs and substantially more device/boot work.
The proposed context permits D2's original-shell-over-HLE path with a documented
initial condition; it does not certify physical reset or suspend/resume.

Impact: one immutable startup descriptor belongs to the console's shared kernel/
power/session state. Starting another guest process cannot reset it. Future reset
and resume paths must derive and update their actual device state. Sessions
without a selected startup context still stop on the unspecified word.

### D10 — persistent console registry store

Current behavior: with D9 direct entry, the original 3.74 SceShell passes the
wakeup-factor query and calls `sceRegMgrGetKeyInt("/CONFIG/SYSTEM", "initialize")`
after 213,147 instructions. Only system-parameter IDs with invariant firmware
defaults are readable. Named reads check permission, null pointers and string
bounds, then stop. The firmware default for this key is 0 (initial setup not done).
A console that completed setup stores a different value. Defaults alone do not
describe the console's current registry.

On 2026-12-09 the maintainer approved one persistent virtual registry per console profile in ignored local
storage. On first creation it is initialized from the verified firmware defaults
for the selected model/region overlay. Named and ID reads use the same store.
Original RegMgr setters update the store, and writes persist across sessions. With
`initialize=0`, SceShell follows its original initial-setup path; no setup result
is fabricated. Values requiring other region/model context still stop.

Alternatives: (a) import the user's own console registry files (authentic current
state, but needs a supplied dump and a parser for its stored format); (b) per-run
read-only factory defaults without persistence (smaller, but setup progress is
lost and setters must stop); (c) an explicit command-line value for selected keys
(rejected: invites per-title configuration and fabricated state).

Impact: the registry becomes shared persistent console state owned by the
kernel/RegMgr boundary. All processes, direct launch and LiveArea launch read and
write the same store. Bootstrap cannot overwrite an existing store. Deleting it is
a factory reset and stays a user action.

Implementation: `psvn.py run --registry-defaults` creates the store once at
`--registry-store` (default `.local/consoles/pch-1000/registry.txt`). It holds the
integer keys whose default is the same in every overlay. On creation only, a new v5 store also expands
the verified RegMgr 3.74 fourth-category `dd-dd` ranges. The reset writer
uses two decimal digits per instance and includes both endpoints
(0x8100398c, 0x81003ae8). This covers uncached class 0x4020 REG-BAS records
without overlays or mode masks, with source 1 integers and source 0 zero
fills for strings and binary records. Other ranges remain unresolved.
Existing stores and migrations gain no instances. Their attributes follow the
original layout, and a partial set of instances stops loading. The header records the SHA-256 of the firmware
defaults. A store created from other defaults stops, since migration is not
implemented. The runtime loads the store before any guest thread exists. System-
parameter IDs map to key paths, and named reads look up the same values.
With an explicit retail region, bindings also include region-dependent integer
parameters such as system language; the invariant source manifest is still
verified first. Utility reads use that same store and attribute checks, and
prepared receipts bind the selected product code. Original
RegMgr 3.74 derives `region_no` from
`ksceSblAimgrGetProductCode`. Retail codes 0x103-0x10d map to J1, UC2, CEL, KR2, CEK, MX2, AU3,
E12, TW1, RU3 and CN9. TEST/TOOL/DEX codes 0x100-0x102 choose a region from
development state; only on those units are BAS (0), TOL (11) and BR2 (12) reachable.
The firmware defaults contain no `[REG-BR2` section. On a non-Dolce unit RegMgr
applies `[BASE`, `[REG-BAS` and the region section, in file order, and the region
section overrides BAS. On Dolce units (`ksceSblAimgrIsDolce`) it uses the `_D`
sections. `registry_defaults.invariant_keys` can select the overlay for a
retail product code, and `dolce_settings` the five `_D` integers of a PS TV (D53). On 2026-12-09 the maintainer chose retail product code 0x104
(UC2) for the PCH-1000 profile. `psvn.py run --product-code` defaults to it. The
store header records the code, and the store holds the 307 REG-BAS + REG-UC2
integer defaults. A store created for another code stops.

RegMgr notification follows 3.74. `sceKernelCreateCallback` binds a callback to
its creating thread. RegMgr has 16 slots: RegisterCallback fills the next slot
and returns its index. AddRegistryCallback watches up to five keys or categories,
and StartCallback marks the slot started. With no category, starting watches
every key. Integer and D38 string keys both count as store keys. A watched
category with no key of either type in the store stops, because only store
keys are known.

Key attributes come from RegMgr 3.74's record parser. Field 0 is the type,
field 1 the size, field 3 the access class and field 4 the console-mode mask.
Fields 5 and 8-13 are flag bits. `psvn.py run` writes the access class and mode
mask of each store key, from the applied overlay, to the session file
`registry-attributes.txt`. Its header carries the firmware-defaults SHA-256, and
the runtime requires the file to cover exactly the store keys.

Named reads and `sceRegMgrSetKeyInt` follow the 3.74 system-program path:
- An access class of 15 or less (ignoring bits 0x6000) returns 0x800d0015.
- A nonzero mask without the console mode returns 0x800d000e. Retail product
  codes run in mode 1; on Dolce the mode is 4. On retail this hides debug and
  development keys such as `/CONFIG/SYSTEM/debug_mode`.
- Writing the current value neither writes nor notifies.
- Access class 0x1000 keeps a new value in RegMgr memory only.
- Any other new value replaces its store record. The runtime writes the whole
  file to a temporary and swaps it in, so a failed write keeps the old store.
- After a store write, RegMgr notifies (argument 0) every started slot that
  watches the key, its category or every key, and frees slots whose callback was
  deleted. Delivering notified callbacks to their threads is not implemented.

RegMgr's external write hook is never installed: no 3.74 module imports the
library that sets it. The volatile mode, which forces class 0x1000, is only
entered after a store failure.

`sceRegMgrGetKeys` and `sceRegMgrSetKeys` (SDK syscalls 0x8100ce8c and
0x8100cdfc) accept system programs only (0x80010058 otherwise). Their copy-in
(0x8100c090) checks, in order:
- the category and array pointers (0x800d0004);
- the category terminator within 256 bytes (0x800d000a);
- a count of 1 to 32 (0x800d0004);
- each 16-byte entry `{size 0x10, name, u16 type, u16 size, value}`: size
  (0x800d001c), name (0x800d0004 or 0x800d0014) and type (0x800d0004).

The cores (0x81004b58, 0x8100445c) apply the GetKeyInt access and mode rules per
entry, plus the integer size 4 (0x800d000c).
- **GetKeys** is all-or-nothing at the user boundary: values are copied out only
  when every entry succeeds.
- **SetKeys** writes each entry before checking the next, keeps earlier writes
  when a later one fails, and copies nothing out.
- Writes of equal values neither persist nor notify.

Each callback slot is notified once per changed key, with the index of its first
matching watch as the argument (0x8102b8e0). String entries follow D38; binary
entries stop.

`sceRegMgrSrvGetRegion` (0x8100d524 -> 0x8100bc2c) ignores its arguments and returns
0x80010058 to non-system callers. Otherwise it returns the region number RegMgr computes
at init (0x81005264) from ksceSblAimgrGetProductCode through the table at 0x81005288:
0x103-0x10d give 1, 2, 5, 6, 4, 10, 3, 7, 8, 9 and 13. The product code is the store
header's, so the PCH-1000 UC2 console reports 2. On retail codes both region setters
fail (0x800d001e) and DbRestore recomputes the same number. Without a store it stops.
`vshSblAimgrIsTest` (VshBridge 0x81001670) also does the system-program check
and then calls Sysmem `ksceSblAimgrIsTest` (0x8101f1f4). That compares the
big-endian product code with 0x100 (TEST). The answer comes from the same store
header, so the UC2 retail console is not TEST. Without a store it stops.
IsTool and IsDEX compare the code with 0x101 and 0x102 (0x8101f210, 0x8101f230).
IsCEX (0x8101f28c) is true for 0x103..0x111, except a 0x103 unit whose
sub-code is 0x10 with word 0x24 (0x8101f24c). UC2 is therefore CEX, and a 0x103
code stops because its sub-code is not modeled.

The other VSH Sbl queries also come from approved state:
- VshBridge's QafMgr queries keep the system-program denial, then read the KBL
  QA flags. Sysmem reads them at KBL param +0x20 (0x8101f8e4), the same bytes
  SblSsMgr caches. KeepCoreFile is byte 15 bit 0. ShowTitleUpgradeInfo,
  FakeACInstall and LiblocationChangeModel share 0x8101f0a4: byte 6 bit 1.
- SblSsMgr's single-bit user queries read one bit of the cached QA flags
  (0x810065c8). Unlike NP test, none consults the update token:

  | Query | Byte | Bit |
  |---|---|---|
  | KernelDebugForUser | 13 | 0 |
  | AllDebugMenuDisplay | 12 | 1 |
  | LimitedDebugMenuDisplay | 6 | 1 |
  | MinimumDebugMenuDisplay | 15 | 0 |
  | ScreenShotAlways | 6 | 1 |
  | NonQAPup | 15 | 0 |
  | ForceUpdate | 15 | 1 |
  | NpFullTest | 6 | 1 |
- `vshSblUtMgrHasComTestFlag` reads byte 0x81013a61, which only the token
  parser writes. It therefore follows D40.
- `vshSblSsIsDevelopmentMode` (0x81001da4) gives 0 to non-system callers.
  Otherwise ACMgr returns `ksceKernelCheckDipsw(159)`.
- `sceAppMgrIsDevelopmentMode` (AppMgr 0x81032044) calls the same ACMgr
  function with no caller check.

### D11 — console wall clock

Current behavior: after its registry callback setup, original SceShell calls
`_sceRtcGetCurrentClockLocalTime` after 213,341 instructions. No console wall
clock exists, so it stops. In original RTC 3.74 the local time is the base tick
plus the monotonic system time (`ksceKernelGetSystemTimeWide`), plus the
time-zone and DST offsets in minutes. Before the RTC is initialized it returns
a fixed firmware tick with error 0x80251002. The UC2 store holds
`/CONFIG/DATE/time_zone=12`, `summer_time=0` and `auto_summer_time=1`.

On 2026-12-09 the maintainer approved one persistent battery-backed RTC per console profile. At
session start its UTC base tick is the host UTC clock plus a per-console offset
kept in ignored local storage, initially 0. Original setters change only that
offset. The guest system time keeps advancing from the shared machine clock.
RTC initialization reads the time zone and DST from the D10 store. Input-replay
sessions may pin the start tick explicitly for reproducible runs.

Alternatives: (a) a fixed start tick on every boot (deterministic, but the date
never advances between sessions); (b) leave the RTC uninitialized (the original
error path; SceShell would see an invalid clock); (c) use host local time
directly (rejected: it bypasses the guest time zone and DST).

Impact: one console clock shared by every process, by direct launch and by
LiveArea launch. Alarms, save timestamps and time-gated behavior use it.

Implementation: `psvn.py run` keeps `.local/consoles/pch-1000/clock.txt`
(`psvn-clock 2 <offset microseconds> <start tick>`), created at offset 0; only the original clock setter
(`_vshRtcSetCurrentTick`, through the session's `clock-change.txt`) moves the offset.
The session receives host UTC plus that offset, or the `--clock-start` tick, as
its RTC base tick. The start tick is the host UTC at which the console's Syscon RTC counter began; a
version 1 store starts it at its first run. `sceRtcGetAccumulativeTime` (0x81002490) returns that counter,
which setting the date does not change (0 at the start of a pinned session). `_sceRtcGetCurrentClockLocalTime` returns the base tick plus
session microseconds plus the time-zone and DST minutes as a SceDateTime. The
audit corrects the proposal: RTC 3.74 does not read the registry itself. Only
VshBridge imports `ksceRtcSetConf`, so the original VSH applies the time zone and
DST through `vshRtcSetConf`, and until then both offsets are zero. `vshRtcSetConf`
now follows `ksceRtcSetConf`: date format 0–2, time format 0–1, time zone
−1439..1439 and DST 0..1440 minutes, else 0x80251000; all four are stored together.
The network tick is never valid. Module start (0x81001562) clears the
network and debug-network flags, and only the VshBridge setters, which are not
implemented, set them. `_sceRtcGetCurrentNetworkTick` therefore follows
0x81001be0 as unsynchronised: it writes the 1980-01-01 tick and returns 0x80251002,
or 0x80251001 for a null output. The secure clock is unset in the same way (flag +0x50): its
tick, alarm and alarm-tick services return 0x80251002, and only its callback slot is live.
`_vshRtcSetAlarmTick` arms the Syscon alarm in mode 1 and notifies the registered callback when
the counter reaches it. The network and secure clock setters still stop.

### D12 — console IdStorage

Current behavior: after `vshRtcSetConf`, original SceShell calls
`vshIdStorageLookup(0x116, 0, buffer, 4)` after 213,864 instructions. VshBridge
3.74 checks for a system program and limits size and offset to 0x200 (else
0x80010016). `ksceIdStorageLookup` then reads that leaf from the console's eMMC
IdStorage. A missing leaf returns 0x80230005. SceShell ignores errors and a zero
first byte. Otherwise bit 0 stores a value of at most 31 from bytes 1–2, and
bits 1 and 2 set two shell flags. IdStorage holds per-unit factory data and no
console store exists, so the call stops.

On 2026-12-09 the maintainer approved this proposal: one read-only IdStorage per console profile in ignored local storage
(`.local/consoles/pch-1000/idstorage/`). It holds only leaves imported from the
maintainer's own console dump, each with its SHA-256, plus leaves the maintainer
explicitly declares absent. A declared-absent leaf returns 0x80230005 as the
original does. Any other leaf, and every write, stops with the leaf number.

Alternatives: (a) treat every unknown leaf as absent (simple, but it invents a
console layout); (b) ship generic factory leaves (invents hardware data;
rejected); (c) leave the stop (SceShell cannot continue).

Effect on shared state: one IdStorage per console, shared by every process and
by direct and LiveArea launch, never written by the runtime. Real leaves
contain unit-unique data and must stay local.

Implementation: `psvn.py run --idstorage` (default
`.local/consoles/pch-1000/idstorage/`) reads `leaves.txt`. Its first line is
`psvn-idstorage-leaves 1`; each further line is `<leaf> absent` or `<leaf> <SHA-256>`,
with the 512-byte leaf in `<leaf as 4 hex digits>.bin`. Hashes, sizes, the 0xffef
leaf limit and duplicates are checked before the session starts. Without
`leaves.txt` every lookup stops. The maintainer declared leaf 0x116 absent for the
PCH-1000 profile on 2026-12-09.
On 2026-12-12 the maintainer also explicitly declared optional leaves 0x118 and
0x11b absent for the virtual PCH-1000 profile, allowing the original AVConfig
missing-leaf branches without physical dumps or manufactured calibration data.
On 2026-12-19 the maintainer declared leaf 0x112 absent for a single fresh PCH-1000
UC2 test profile only. This permits the original UsbMtp lookup-error branch in that
profile. On 2026-12-22 the maintainer extended that declaration to the two local
LiveArea profiles, `pch-1000-livearea` and `pch-1000-first-boot`. All other profiles
still require their own D12 declaration or verified leaf.

### D13 — console removable-media slots

Current behavior: after the RTC callback, SceShellMediaDetectMgr calls
`sceIoDevctl("sdstor0:", 3, "xmc-lp-act-entire", 18, NULL, 0)` at 227,166
instructions. SdStor 3.74 `vfs_devctl` (0x810035d1, command 3 at 0x8100382e)
parses the name and maps `xmc` to type 0xff (all external media). It then calls
SceSblACMgrForDriver 0xBE5667C5 (class 8, 6-byte mask ff 0f 00 00 00 00). It sets
the active flag of the memory card slot (2) and the `usd` slot (4) with
`ksceKernelAtomicGetAndOr8`, and returns 0. The game card slot (1) is added only
when Sysroot 0xF804F761 is nonzero, and on 3.74 that query always returns 0.
Detection and mounting then depend on the media that is physically inserted. The
runtime models no slot or media state, so the call stops.

Proposal: one persistent media-slot state per console profile, in ignored local
storage (`.local/consoles/pch-1000/media/`). The maintainer declares each slot's
media; the initial PCH-1000 declaration has an empty memory card slot and an
empty game card slot. The runtime keeps the SdStor activation flags that
`sdstor0:` commands set, as shared kernel state, and implements only audited
command/device/partition combinations, including the ACMgr check. With a slot
declared empty, activation finds no medium, as on a console with no card.
Inserting a medium (an image of the maintainer's own card) would be a later,
separate decision. Unknown commands, devices or partitions, and any slot not
declared, stop with the name and command.

Alternatives: (a) return 0 and keep no state (hides the activation the driver
records, and any later query would contradict it); (b) back the memory card with
a host directory as `ux0:` now (invents a card, its partition map and its
identity; that belongs to a separate media decision); (c) keep the stop
(SceShell cannot continue).

Effect on shared state: one slot/media state per console, shared by every
process and by direct and LiveArea launch. With empty slots there is no `ux0:`
or game card for any process; homebrew sessions that never touch `sdstor0:` are
unaffected. The declaration is never changed by the runtime.

On 2026-12-10 the maintainer approved this proposal with an empty memory card slot
and an empty game card slot for the PCH-1000 profile. The audit adds two
findings. ACMgr class 8 (0x810018c0) picks a mask nibble by auth-ID class. Every
nibble of mask ff 0f holds the required bit, so the listed system classes pass,
SceShell (0x2800000000000001) included. Auth IDs 0x2800000000008003, 0x8005 and
0x0025 are refused unless the thread access level is 0x80, which is not modelled,
so they stop. IoFileMgr 0x810021d9 limits the device name to 0x400 bytes
(0x8002710b) and copies an argument of at most 0x400 bytes; SdStor returns
0x80010013 for an argument over 0x14 bytes and 0x80010030 for a command outside
1–8.

Implementation: on `sdstor0:`, `_sceIoDevctl` implements only command 3 on
`xmc-lp-act-entire`, and the activation flags are shared kernel state. For a device
of an empty slot or absent partition the mount lookup at 0x81007770 fails first:
any command returns 0x80010013 and copies nothing out.
`psvn.py run --media` (default `.local/consoles/pch-1000/media/`) reads
`slots.txt`. Its first line is `psvn-media-slots 1`, and each further line is
`<gcd|mcd|usd> empty`. The PCH-1000 declaration holds `mcd empty` and `gcd empty`.
On a handheld, IoFileMgr backs `ux0:` with `sdstor0:xmc-lp-ign-userext`
(0x81018da8, chosen by `ksceSysrootUseExternalStorage`) and `gro0:` with
`sdstor0:gcd-lp-ign-gamero` (0x8101de1c); `grw0:` is the card's `gamerw` partition.
Bit 0 of Syscon NVS byte 0x486 makes the same choice for AppMgr's cloud data ID. No NVS dump
exists, so the bit is deduced: SceShell sets it when `ux0:` moves to the card (0x811c8e92), and a console with
neither internal-memory-card hardware nor `userext` (D14) has only the card.
With the slot declared empty none is mounted, so `sceIoGetstat` copies out a zeroed 0x58-byte stat and returns the
mount walk's 0x80010013 (0x81004a30). A slot not declared empty stops.

### D14 — console internal-storage partition map

Current behavior: after D13 activation, SceShell calls
`sceIoOpen("sdstor0:int-lp-ign-userext", SCE_O_RDONLY, 0)` (0x811c8e60) to open
the internal `userext` partition as a raw block device. On any negative result it
skips the internal-card path. Whether that partition exists depends on the
partition table SdStor reads from the console's eMMC at boot. The SdStor open vop
(0x81003465) only acts on a device node found at lookup. The runtime holds no
partition map, and the AGENTS rules forbid inferring one from model
specifications, so the call stops.

Proposal: one read-only internal-storage partition map per console profile, in
ignored local storage (`.local/consoles/pch-1000/emmc/`). It holds either the
maintainer's own eMMC master boot record, imported by SHA-256, or partitions the
maintainer explicitly declares absent. Opening an absent partition returns the
error that the SdStor lookup audit establishes. Raw block reads and writes of a
present partition stay stopped until a separate decision. Any partition that is
neither imported nor declared stops with its name.

Alternatives: (a) declare the PCH-1000 `userext` partition absent with no dump
(simple, but it states a hardware layout without evidence unless the maintainer
confirms it); (b) ship a generic partition table (invents hardware data;
rejected); (c) keep the stop (SceShell cannot continue).

Effect on shared state: one partition map per console, shared by every process
and by direct and LiveArea launch, and never written by the runtime. An imported
master boot record is unit data and stays local.

On 2026-12-10 the maintainer approved this proposal with alternative (a):
`userext` is declared absent for the PCH-1000 profile, with no master boot record
imported. The audit fixes the error. When SdStor 3.74 finds no partition for the
name, its partition lookup (0x8100142c) returns nothing and the lookup vop
(0x810032e1) returns 0x80010013. IoFileMgr's `_sceIoOpen` (0x81001b29),
0x81016274 and 0x81002cc0 pass negative results through. The generic VFS walk
(0x81008b35) between `ksceIoOpen` and the vop is not audited.

Implementation: `psvn.py run --emmc` (default `.local/consoles/pch-1000/emmc/`)
reads `partitions.txt`. Its first line is `psvn-emmc-partitions 1`, and each
further line is `<partition> absent` for one of the 14 SdStor 3.74 partition
names. `ud0:` is the `updater` partition (D37); a console that declares it absent
has no `ud0:` mount. Opening `sdstor0:int-lp-ign-<partition>` returns 0x80010013 for a declared
partition. Any other partition, or a console with no map, stops.

### D15 — AppMgr application table (approved 2026-12-12)

The maintainer approved the shared faithful-HLE application table, running list,
audited display/audio ownership and guest-clock watchdog in chat on 2026-12-12.

After media detection, SceShell's main thread calls
`_sceAppMgrDeclareShellProcess2("NPXS19999", block)`. This now registers the
shell in the shared runtime. The AppMgr 3.74 audit (export 0x8103566d, core
0x810094dc) shows these steps:
- It copies an 8-byte block from the second argument and does not use it again.
  It copies the name with a limit of 0x20 bytes; an unterminated name returns
  0x8002710b.
- A caller that `ksceSblACMgrIsSceShell` rejects gets 0x8080201f. So does a second
  declaration, once the shell PID is recorded (0x8104f028).
- It fills the shell slot of a 20-entry application table (0x2410-byte stride,
  0x8100320c): app ID 0x1002, type 0x12, PID and name.
- It enters the shell into a 20-entry running-application list (0x74 bytes each,
  0x81008628). Then it runs the foreground update (0x81008198), which calls
  `ksceDisplaySetOwner` and `ksceAudioOutSetAdoptMode`. With the sole shell,
  both display destinations adopt the shell PID; audio adopt mode becomes 1.
  The foreground snapshot is `[shell PID, -1, -1, shell PID, 0, -1, 0]`. The last
  fields follow `sceAppMgrSetSystemImposeState2` (0x81008850): state 1 moves touch
  and controls from the application to the Shell, state 2 mutes the owner's keys.
- It starts a kernel thread, `SceAppMgrShellWatchDog`, at priority 0x11 with a
  4 KiB stack. The thread wakes every 15 s. If the shell has not refreshed its
  timestamp (0x81009b18) for more than 30 s, outside development mode, it
  terminates the shell (0x810014f4).

Approved implementation boundary:
- Shared state: one AppMgr application table and one running-application list in
  the shared kernel state. Both use the audited 3.74 field meanings, are created
  empty when the console starts, are not persistent, and are shared by direct and
  LiveArea launch.
- Shell declaration fills the shell entries. Each later AppMgr service is audited
  and implemented against this state. Any path that reaches an unmodelled entry,
  field or other application stops.
- Display owner and audio adopt mode become console state, only as far as the
  foreground update is audited.
- The watchdog becomes a deadline on the shared guest clock, refreshed by the
  audited refresh path. If it expires, the run stops and names the watchdog,
  because the termination path is not implemented.

The implementation checks the complete SceShell authority ID, bounded names and
the option copy, and refuses duplicate declarations. Status queries consult this
same application table. For the declared shell, the 0x80-byte status
(0x81002a6c) is built from the slot reset (0x81002968) plus declaration. The name,
app ID, PID, type flag, the +0x138 byte 2 and the two orientation words come from
the model; every other field is a reset zero that no implemented service changes.
Other registered applications still stop. `sceAppMgrIsPidShellAndCrashed`
(0x81032645 -> 0x81009cec) checks no caller; declaration leaves the shell in state 0x10, and every path that
changes that state is unimplemented and stops, so it returns 0. Retail watchdog checks run every 15 guest seconds and expire only
when the last refresh is more than 30 seconds old. Development-mode expiry stops
on its unaudited registry policy. The original 3.74 session passes declaration with one shell entry in each list.
The per-application user-drive mount list starts empty, matching the reserved
shell slot; audited path conversion preserves external paths when no matching
mount is registered. ACMgr permission checks use the original attribute bit and
authority/path allowlist. AppMgr 3.74 at 0x81018202 and 0x81018268 replaces
the external prefix with the calling application's data or system mount and
reserves 16 bytes for the drive. IoFileMgr resolves the resulting path through
the same PID's FIOS overlay and approved PFS drive before reading immutable
assets. File descriptors and offsets remain owned by the opener.

The BGM owner (0x81005ef8) is the active application with the highest port request, else
the foreground application, else the Shell; a proxy title forwards its claim.
MAIN and BGM ports are heard only for the processes that AppMgr adopts. The others output
silence and keep their pacing.

Alternatives: (a) run the original `appmgr.skprx` as kernel guest code (faithful
by construction, but every kernel dependency would also run as guest code, which
departs from the approved faithful-HLE kernel); (b) record only a "shell
declared" flag (drops the display, audio and watchdog effects; rejected);
(c) keep the stop (SceShell cannot continue).

Effect on shared state: one per-session application model that every later
launch, suspend, notification and LiveArea operation reads and changes. Display
and audio ownership become shared console state. The watchdog reads the shared
guest clock but adds no guest thread.

`_sceAppMgrAppDataMount` (0x81033cdc → 0x8103214c → 0x8101deb0) zeroes a 16-byte
mount-name buffer and copies it out whatever the result.
- Ids outside 0x64–0x70 with mask 0x1b2f, or a null output, are 0x80800001.
- A caller outside the application table is 0x80801002.
- The shell's slot keeps flag bits 0x30 clear, so the media-mount limit and busy
  check do not apply to it.
- Ids 0x64, 0x69 and 0x6d use the fixed sources `ux0:picture`, `ux0:music` and
  `ux0:video`. AppMgr getstats the source and mkdirs it with mode 6
  (0x81019698), returning any error other than EEXIST before the PFS mount.
- With the card slot declared empty (D13), `ux0:` is unmounted and the result is
  0x80010013.
- Ids 0x65, 0x66 and 0x67 use `ur0:user/<account>/` plus `psnfriend`, `psnmsg`
  and `near/data_sys`. They create missing directories like D39's work
  directory and mount it the same way, with the name prefix `ad` and PFS mode
  0x16.

Mounts of a present card's `ux0:`, the other ids and non-shell callers stop.

### D16 — Display/IFTU merge configuration (approved 2026-12-12)

The maintainer approved extending the existing shared display device with
original destination/plane ownership, merge/alpha settings and software scanout
composition. Both GXM paths feed that device; no second renderer or omitted
layer/effect is allowed. The alternatives were original Display/Lowio kernel
execution (requires guest kernel/register support) or keeping the stop. Software
composition adds CPU cost; acceleration must preserve the same pixel/timing
contract. The GXM/USSE shader boundary is unchanged.

Implemented: AppMgr's merge cache and both destinations follow 3.74, including
caching rejected alpha values before returning Display's error and identical
retry behavior. VSH inversion retains each head's raw setting after its original
permission check. DriverUser 3.74 +0x4230 submits the caller's plane on each
head. The Shell owns the overlay and the foreground app owns the base.
The panel reads live pixels from the owner's address space at vblank.
DriverUser +0x4270 reads the caller's last descriptor, including a pending
submission. With sync 1, a null descriptor disables that plane at the next
vblank and preserves the last descriptor. Immediate flips stop.

A single active plane supports mode 2, alpha 256, full-range RGB and optional
inversion. A change of owner (0x810028f0) shows the last frame that the new owner set on
the plane from the next vblank, or nothing. A frame for a plane of another owner only
updates its process's record, which is also what AppMgr's capture reads. Full-range RGB
is a compatibility choice pending panel calibration.
With both planes active and merge configuration {2, 256}, the overlay covers the base.
An all-zero overlay pixel, with which the Shell clears its plane to reveal the application,
shows the base. Any other translucent pixel or another size stops. Other merge modes, additional color matrices and external output
remain unverified.
Ctrl's original null
remapping reset clears its enable state; non-null maps still stop.

### D17 — AVConfig display lifecycle (approved 2026-12-12)

The maintainer approved faithful-HLE AVConfig state and transitions in the
existing scheduler/display device, rather than original AVConfig kernel execution
and its kernel/device dependencies. D16's pixel processing stays distinct from
actual display lifecycle; a display-on request is not proof of panel activation.

The supported virtual D6 PCH-1000 / D9 direct-entry context represents completed
boot phase 0x200. AVConfig 3.74 0x810001a2 reaches mode 0 at 0x810001c2 when the
special factory path (IdStorage 0x118 byte 0 = 1) is absent. The maintainer
explicitly declared 0x118 and 0x11b absent in the virtual profile. The original
0x11b absence branch gives a volume limit of 30 (byte 0 = 1 selects 26).
`sceAVConfigDisplayOn` checks the original system-program capability and retains
the request in mode 0; no worker event is signalled in that mode. Original shell
execution now passes it. Unknown leaves, special factory modes and other profiles
stop. A first request in mode 1 needs worker event 0x10 processing and still stops;
OLED/HDMI output, other boot phases and worker transitions remain implementation
gaps, with no second scheduler or successful activation stub.

AVConfig's mode-0 system-volume queries use the boot snapshot of main volume,
speaker mute and AVLS (3.74 0x81002958). With no active output route and
speaker mute off, 0x81001552 leaves the first word of the kernel temporary
undefined. The HLE preserves that destination instead of exposing stack data.
SceShell 3.74 at 0x811450f2 reads only the other two words (temporary mute and
AVLS), then reads the system volume separately. Active routes and volume
changes are outside this path.

### D18 — Direct-entry process display metadata (approved 2026-12-12)

The maintainer approved this virtual direct-entry metadata in chat on 2026-12-12.

Original Paf requests `_sceDisplayGetMaximumFrameBufResolution`.
Display 3.74 reads per-process display flags copied from Processmgr's launch
options (process offset 0x408), the Sysroot title ID and the Dolce profile.
Display chooses 960×544 with no override, 1280×725 with flag 1 or an
audited original title exception, and 1920×1088 with flag 2.

Implemented in the existing per-process state. The virtual D9 direct-entry
context explicitly declares no display override (flags 0) and no Sysroot launch
title ID; AppMgr's declared shell name remains a
separate original field. The original session passes the 960×544 query on D6's
non-Dolce profile without per-unit dumps. Nullable outputs and original width-before-height alias ordering
are retained. Later real launch paths must supply their actual metadata, and unsupported profiles/fields still stop. Reported
hardware limits do not imply renderer support or certify a model/platform.

Alternatives: import matching original process-launch metadata, execute original
Processmgr/boot code and dependencies, or preserve the stop. The declared virtual
context permits progress without inventing factory data, but is not a physical
boot trace and must not be reused as metadata for a different launch path.

For a no-option Path4 system launch the app supplies its own metadata.
AppMgr 3.74 at 0x81001ebe derives the display flags from ATTRIBUTE bits
29 and 30. ProcessMgr writes those flags and the launch name at +0x408 and
+0x4c0. Sysroot reads the latter through ProcessMgr 0x81000aac. Display
0x810040bc compares seven retail identifiers and gives them flag 1; every
other title uses the flags directly.

A direct entry of an installed application takes its title ID, category and
display flags from the PARAM.SFO bound at preparation, as a Shell launch does.
Its AppMgr record uses slot 1, because the Shell owns slot 0. The slot and the
main module path `ux0:app/<title>/eboot.bin` are inferred for this context.

### D19 — Read-only system assets (approved 2026-12-13)

Selective IoFileMgr HLE exposes original installed `sa0:` files to the same
console and guest processes. SceShell, PVF and Ft2 execute their original code.
`run --sa0 firmware/<revision>/sa0` selects a separate system-data installation.
An omitted partition remains an explicit stop. Windows snapshots regular files
before guest startup. Stat uses the installation's UTC dates and read-only
permissions. The extractor does not preserve original volume timestamps.
Directory operations and writable mounts remain outside this decision.

### D20 — Sysmem named memory blocks (approved 2026-12-13)

Selective Sysmem HLE keeps the original producers and consumers on the existing
Machine block table. Sysmem 3.74 at 0x81009ab8 validates open modes before name
lookup. Absent names return 0x8002450a. Private allocation labels do not publish
shared data. The USER_MAIN_RW or USER_MAIN_NC_RW option (64 bytes, attributes 0x4020)
publishes a name, access mask and capability requirements. Read-only (0x10)
and read/write (0x30) opens map the publisher's bytes through process-local
UIDs. The CPU exclusive monitor resolves aliases to the same 32-byte granule
in the publisher's block, keeping unrelated private mappings distinct.
Close uses the FreeMemBlock path as at 0x81009d94. Conflicting registrations
and owner teardown with outstanding views still stop explicitly.

A 0x14-byte option on a main-memory type (Sysmem core 0x81008274) is accepted
with any combination of PHYCONT 0x200000 and alignment flag 0x4. Other attributes stop.
- With flag 0x4, the word at +8 must be zero or a power of two (0x81008454,
  error 0x80020005). Sub-page requests have no effect. The effective alignment
  is at least the natural alignment and capped at 16 MiB (0x8100bab2,
  0x8100b9d4 and 0x8100b9ee).
- PHYCONT reads no other option field. Its only effect is block flag 0x100
  (0x8100ac6c), so the backing is one physically contiguous range (0x8100a860).
- PHYCONT alone keeps the same type entry, partition, virtual alignment, UID
  and base as without an option. Neither attribute publishes a name.
- SceShell allocates its SceScreenShotBuffer (0x0c208060, 0x1fe000 bytes) this
  way.
- USER_MAIN_PHYCONT_NC_RW blocks (0x0d808060) of a full-game process take whole
  MiB (0x81007530) from the 26 MiB physical partition of ProcessMgr 0x81008130.
  Block options, other processes and exhaustion stop.
- Main-memory blocks are virtually aligned as by 0x8100b9a4, without an
  alignment option: the largest power of two not above the size, between 4 KiB
  and 1 MiB.
- Gap: the firmware's zero-fill policy reads an uninitialised stack word
  (0x810083bc). This affects option-less allocations too.

### D21 — GXM notification memory (approved 2026-12-13)

Selective HLE models the notification allocation in the existing Machine rather
than adding a second GPU allocator or requiring the original libgpu_es4 bridge.
SceGxm 3.74 requests and zeroes 0x820 bytes (0x8100cd34–0x8100cd68).
The getter at 0x8100f038 exposes the last 0x800 bytes until termination.
Retail and VSH use the same lifecycle. Both GPU paths must observe the same
guest bytes and completion ordering. Main-memory backing is a compatibility
choice, not a verified physical heap placement. Allocation alone does not
signal work, implement waits or authorize a separate synchronization model.

### D22 — Shared GXM synchronization (approved 2026-12-13)

Selective HLE extends the existing GXM completion path. ScePaf 3.74 at
0x8108e2c8 publishes an allocated sync handle by key. Opening that key grants
a process a counted reference to the same fence. Close, unpublish and native
handle destruction are distinct operations. Both GPU paths share access and
display queue ordering. No second driver or libgpu_es4 execution is required.
Rejecting conflicting publications and destruction with outstanding references
is a compatibility choice pending verification of driver failure paths.

### D23 — Shared framebuffers (approved 2026-12-13)

Selective SceSharedFb HLE in AppMgr owns the framebuffer slots and process
access, exchange and release lifecycle. Original Paf uses the same Sysmem
backing, GXM synchronization and Display/IFTU output as both GPU paths.
The initial system-owner path covers creation, info, deletion and the update
begin/end pair. Begin stores the 0x40-byte render info that info then reports.
Its handoff count matches opened client entries against the rendering list;
with no opened clients it is 0, so End signals nothing.
A client opens the slot by index, maps the same backing and takes its turn with its
own begin and end (AppMgr 3.74 0x81036fd8, 0x81037528, 0x81037938). The owner's
UpdateProcess hands the turn to the next process of the rendering list (0x810381b8).
Closing the client, or ending its process, drops the mapping and returns a held turn.

### D24 — Read-only touch panel queries (approved 2026-12-13)

SceTouch HLE reads the shared model profile. For the initial PCH-1000 Wi-Fi
profile, 3.74 Touch at 0x81001662 stores 0x418c51ec for both densities read
at 0x810034e8. The [Syscon board table](https://github.com/DrinkingSubset/PS-Vita-Recovery-Menu-Project/blob/main/source/compat.c)
places IRS boards outside the 0x30/0x31 branch. No raw Syscon word is synthesized.
The four-value query depends on the rear sensor revision. Touch events and
other models remain unverified.

### D25 — Per-process touch state (approved 2026-12-14)

Selective SceTouch HLE keeps regions and sampling in the shared kernel process
state. Only real host input may supply contacts through the host adapter.
Each panel has eight regions per process. Region zero is the full area. A process
may set, clear, activate and flag the others (0x81002f10, 0x8100302c, 0x810030f0,
0x81003198). A new contact goes to the first process, in AppMgr's order, with an
active region around the point, highest region first. The order is the Shell and then
the foreground application (0x810082dc). The region keeps the contact until it is
lifted. A system program that raises its own privilege (0x81003568) also receives
contacts of other owners, except those of regions that hide them. Each process has
independent front and rear sampling bits. Setting a bit returns its previous
value. PeekRegion copies the newest samples from 64-entry per-process rings
through the shared kernel record buffer without consuming them. The panel is
sampled once per vblank for every process, whichever one is running. ScePaf drops a
contact when its newest sample is 200 ms or more after the previous one, so a frame
slower than that ends a drag.
The Read variants, multiple contacts and frame timing remain unverified.

### D26 — AppMgr Shell events (approved 2026-12-14)

The shared application table owns orientation preferences. The global
recommendation starts at 1 independently of either per-app setting. AppMgr maintains
one Shell FIFO of up to 180 original 64-byte records. Orientation notifications
coalesce, and the authenticated count query refreshes the existing watchdog.
Other event producers and their side effects require separate verification.

### D27 — Motion device queries (approved 2026-12-14)

Selective HLE uses shared motion device state for verified capability and
status queries. The filter capability depends on the first halfword of the
device information record, initially zero in BSS. Readiness is independent.
No sensor initialization, calibration or input samples are synthesized.

### D28 — Shared HID peripherals (approved 2026-12-14)

Selective HID enumeration and hint subscriptions use the existing kernel
callbacks and their owning processes. Host keys mapped to Vita controls
do not attach a guest HID keyboard. The initial bus has no keyboards.
Physical attachment and reports remain unimplemented.

### D29 — Power notifications (approved 2026-12-14)

Shared ScePower registrations notify the owning thread immediately with
the process-filtered state. Extended 2026-12-14: one `PowerState` per
virtual console, shared by ScePower and future Syscon power queries, is a
deterministic virtual-console policy, not certified against physical
hardware. The handheld class (0x10000, PCH-1000/2000) starts with a battery,
no external power and no critical condition. PS TV (0x20000) starts with
external power and no battery. Other model classes have no profile and stop
at registration. ScePower 3.74 0x8100024c builds the status word from the
same inputs: 0x100 for a battery and 0x1000 for external power. Other bits
change only on the events below. Module start 0x810006e6 sets the global enable
mask to all ones; registration (0x810008ac) notifies status AND that mask AND
the caller class mask. The run-local `--power-callback-state` measurement is
retired. Charging and low battery events are never generated.
[VitaSDK](https://github.com/vitasdk/vita-headers/blob/c00157c2abd6dfa05c126e7f2f4efb29e8431ba6/include/psp2common/power.h)
names the bits and both permission masks. The virtual handheld starts at
100% charge and uses the ScePower software scale (3.74 0x81007800 and
0x81007950). The [Sony status bar guide](https://manuals.playstation.net/document/en/psvita/basic/screens.html)
documents five levels. Without a critical event, levels 1–4 use inclusive
upper bounds of 34%, 54%, 69% and 100%. This deterministic choice does
not identify a physical Syscon revision. Controller-supplied level pairs,
host telemetry and physical power transitions remain unsupported.

The PS button reaches programs only as power notifications, as in ScePower 3.74
(0x81001c4c). Release within one second is 0x20000000, one second held is 0x10000000
and PS with START is 0x04000000. Ctrl drops bit 0x10000 from every program's buffer
(0x8100142c), and START is hidden from applications while PS is held (0x81000d6c).
The Shell answers a press by suspending the foreground application (see
"Application switching").

Idle time runs on the guest clock for the suspend, dim and display-off slots. The
registry's `/CONFIG/POWER_SAVING/suspend_interval` and the original AVConfig calls set
the intervals: 195, 60 and 180 s by default, and 15 s each on the lock screen. Input and
power ticks restart them. Expired dimming changes nothing. Expired display-off
makes the panel dark, or turns it off with the controls and touch masked when bit 2 of
the power switch mode is set (0x8100644c). Programs see 0x400000 in the status and then
0x800000 as an event. Expired suspend waits until no process holds a power lock and every
callback has taken 0x10000, then stops all guest threads and their clock while the console
clock goes on. 0x20000 and 0x40000 announce the wake-up. The host window has no power
button, so any key or click on the dark window presses it, and the PS button also wakes.
Not hardware-verified: the 100 ms between both wake-up events and a system time that
continues where it stopped. An RTC alarm does not wake the console. A standby request ends
the session. Brightness is stored for the Shell and does not change the host screen.

Flight mode, Wi-Fi and Bluetooth switch at once and keep their original registry values.
The virtual radio never finds a network or device.

### D30 — Read-only vs0 resources (approved 2026-12-14)

The D19 IoFileMgr service also owns process-scoped reads from installed
`vs0:` resources. Coverage started with RCO files and now spans every
installed vs0 file. The first boot needs this because the firmware copies its
own SQLite templates (for example `vsh/common/mms/db_template/friends.db`) into
ur0. Windows snapshots the files at startup after
`run --vs0 firmware/<revision>/vs0` verifies the whole set, sizes and hashes
against the selected firmware inventory. Original Paf and Shell code must
request and process the assets. SCE and ELF images are listed for getstat. SceShell
reads the plain header of each system application's SELF when it rebuilds app.db
(0x8103301c), so a SELF serves its header and stops at the first byte after it.
Opening an ELF stops. SCE files of another category than SELF are signed data and are served whole (D53).
Installed directories answer getstat too: the database
recovery finds each application by its directory. The extraction keeps no
directory allocation, so their size is 0. Opening one as a file or listing it
stops. Writes and executable loading through this mount remain unsupported.

### D31 — VFS buffer-cache ioctls on system assets (approved 2026-12-14)

The same IoFileMgr service answers `sceIoIoctl` 0x1001 (set) and 0x1002
(query) on sa0 and vs0 descriptors, as IoFileMgr 3.74 handles them itself
(0x810083b9, 0x81008184). Both exFAT mounts carry flags 0x1002 (no NOBUF).
Only PfsMgr creates buffer caches. A record whose word 6 is clear therefore
returns 0x80010069 and writes nothing. A missing record or a nonzero word 6
returns 0x80010016. Records shorter than 0x1c bytes and other commands stop.

### D32 — Evidence-based vtable and executable-target discovery (approved 2026-12-14)

Offline discovery replaces per-constructor peephole patterns with forward value
tracking in the scanner. From each reached relocated MOVW/MOVT pair or literal
near a table, it follows constants, relocated pointers, offsets, stack slots and
copies through ARM and Thumb paths, conditional branches and AAPCS calls. A
store is a vtable publication when the stored value derives from a reference to
the table header and points at a relocated slot after offset-to-top 0 (or the
store displacement) and a null type_info. For an embedded object, paired
unconditional stores at fixed offsets from the same register can establish
a relative displacement. The first must publish the primary address point of
the same relocated group, with contiguous relocated slots up to the secondary
header. Tracked immediate address arithmetic may intervene if it preserves the
base register. Instructions it does not model clobber exactly the registers their native lowering writes; stores through unknown
pointers or calls drop frame slots, and a store into RX ends the path.

An SCE module's own EHABI index (module info `exidx_top/end`) ends its
executable text at the module info and lists function starts. A relocated
address becomes an entry only with direct control-flow evidence or inside that
text and the ISA of its function (bit 0 or halfword alignment proves Thumb;
a word-aligned even start admits either). Unindexed modules accept only the
Thumb bit, plus ARM slots of traced vtables. Derived flow never enters rodata,
the other ISA or another module, so the indexed text bounds the site budget;
unindexed modules keep the fixed budget. No addresses, JIT or interpretation.

### D33 — Module open by path with demand start (approved 2026-12-15)

This extends D8. Preparation identifies every dependency by the firmware inventory
record beside it: original path, revision (PUP hash) and ELF hash. A dependency
without that record stops. ModuleMgr 3.74 ksceKernelLoadPreloadingModules
(0x81003380) walks a fixed table (0x8100cf64). A process image's
`sceKernelPreloadModuleInhibit` word (SceProcessParam +0x24) clears its entries.
On the retail profile, entries with attribute bit 5 load from their primary path
before the image entry. Such dependencies start before the entry, as before.
Preload conditions not audited stop: attribute bits 6/7, the bit-4 debug class
and the SceFios2/SceLibc import gates. Every other dependency stays mapped.
Original SceShell inhibits 0x790000, which covers libc, libshellsvc, libcdlg,
libfios2 and apputil.

A mapped dependency has no UID and is absent from the module list. Its exports are
unreachable until an original request loads it. `_sceKernelOpenModule` follows
ModuleMgr 3.74 0x81007fa8/0x81008470:
- Flags outside 0x10 and 0x100000 return 0x8002000a before the path is read.
- The exact path selects the prepared module, which receives its UID. On
  vs0 and os0, accept one optional root separator after the device colon
  (3.74 InitialSetup 0x8100001e). Registration rejects duplicate providers
  across both spellings. Components and case remain unchanged.
- module_start runs on its own thread with the caller's exact argument bytes, as in D8.
- The caller waits. It gets the UID, and a non-null status gets module_start's return.

Exports are reachable from the load, as ModuleMgr links a library before its
start, so they are not restricted until module_start returns. The module list
runs newest first. Paths without a prepared original stop. So do nonzero flags,
options, repeated opens of a loaded module, failed or nonresident starts and TLS
providers.

`_sceKernelLoadModule` and `_sceKernelStartModule` split the same path into two
calls (ModuleMgr 3.74 0x81007c78 and 0x81007cc8). LibKernel passes the load arguments
unchanged and packs the start's {flags, option, status}.

Load:
- Only the option's size word is copied.
- Flags other than 0 and 0x10 return 0x8002000a before the path is read.
- A path of 0x400 bytes or more returns 0x8002d01f.
- An option size other than 4 returns 0x80020005, and a user "host0:" path returns 0x8002d01c.
- The load-class gate (process +0x1a & 0x30) is set only by syscall 0x6ced1f63,
  which no 3.74 firmware image imports, so every process loads unrestricted.
- The loaded module receives its UID and heads the module list.
- Its exports and imports are linked only by start (0x81001c2a/0x81001c34), so
  its code stays unreachable until then.

Start:
- Flags other than 0 return 0x8002000a; a null status returns 0x80020005; an option
  size other than 0x10 returns 0x80020005.
- Another process's module returns 0x8002d017; any thread of the owner may start it.
- A started module returns 0x8002d014.
- A non-null status is cleared and written back whatever the result.
- Success returns 0 and stores module_start's return.

Load flag 0x10, repeated loads, unknown UIDs and starts of modules not loaded this
way stop. Original SceShell reaches these calls through Paf's module helper
(0x8104722a) for vs0:vsh/shell/livespace_db.suprx.

System-module IDs come from the original SceSysmodule 3.74 image named by the
same inventory. Its ELF hash is checked, and it replaces manual `--system-module`
registration. The tables used are:
- Module records at 0x81002048.
- Public entries at 0x81002488 + 8·ID.
- Internal entries at 0x81002848 + 8·(ID & 0xffff).

An ID is registered only when its whole list consists of prepared demand modules.
The rules come from 0x81000130 and 0x81000230:
- A load walks the list from its last index to its first.
- Each module loads once per process, from `vs0:sys/external/`, in ModuleMgr
  class 0x8000. A later list naming the same module adds a module reference.
- Loading an ID that is already loaded adds only an ID reference.
- The caller resumes after the last module_start returns.

An unload (0x81000614) of an ID that is not loaded returns 0xc05a1001. The last ID
reference releases the list from its first index to its last, the reverse of the load.
A module without references runs module_stop on its own thread, then unloads
(ModuleMgr 0x81002b40, 0x810026bc). `_sceKernelStopUnloadModule` uses the same steps for
modules loaded by path and reports the module_stop return. `_sceKernelStopModule` and
`_sceKernelUnloadModule` run them one at a time.

AOT code is bound to its address, so an unloaded module keeps it. Its segments
return to their prepared bytes, it loses its UID and an entry into it stops. A later load
starts from that fresh image. A module_stop that refuses (returns 1) stops the run.

Entry flag bit 2 reserves an ID for system and non-game programs; the public loader
answers 0xc05a1000 to any other. Entry flag bits 3–5, record flag bits 2, 3 and 5–8,
records 6 and 0x26, and internal IDs requested through the public loader are not
audited, so they stop.

`--firmware-closure` adds, transitively, every inventory user module that exports
an import of a prepared module. It excludes libgxm_es4 and libgpu_es4, the shared
software GXM boundary of D3. Identifiable dependencies are therefore prepared in
one offline pass instead of after successive stops.

Variable imports are still bound offline to provider data that is mapped but not
yet loaded. The lifecycle state is private runtime state registered by the
generated loader, so the public ABI, and with it the native object cache, is
unchanged.

### D34 — Persistent writable ur0 per logical console (approved 2026-12-15)

IoFileMgr 3.74 mounts `ur0:` as exFAT (`exfatur0`) on `sdstor0:int-lp-ign-user`.
After its module loop, SceShell calls `_sceIoMkdir` on `ur0:app`, `ur0:shell`
and `ur0:shell/tabpaper` (0x8140b828).

The maintainer approved alternative (a): one `ur0:` per logical console, shared by
SceShell, applications, games and every other authorized process of that console.
A follow-up approval extends it to the generic file operations.
- It lives in ignored local storage. `run --ur0` defaults to
  `.local/consoles/pch-1000/ur0/`, with `ur0.entries` (and, during a mutation,
  `ur0.journal`) beside it.
- A console with no previous data starts with an empty partition. The firmware
  creates every directory and file itself.
- Data persists across restarts, rebuilds, title changes and firmware updates,
  because the location belongs to the console, not to a revision or artifact.
- `ur0:` stays separate from `ux0:` (D13), `sa0:` (D19) and `vs0:` (D30), and those
  mounts stay read-only.
- If the console map declares the `user` partition absent, run refuses `ur0:`.

**Layout.** The namespace lives only in `ur0.entries`, never in host names, so
partition names do not meet host rules such as reserved device names, trailing
dots or host case folding. Each record holds the original name path, type, the
ACMgr attribute and the creation and modification ticks. File records also hold
an object number, size and host write time. The `ur0/` directory holds one host
file per partition file, named by its 16-digit hexadecimal object number.
Directories have no host form. The storage type (`WritableMount`) takes the
partition's name-equivalence rule as a parameter, so later writable partitions
can reuse it with their own decisions. A later import of a real `ur0:` would
supply both parts.

**Transactions.** Every mutation (mkdir, create, write, truncate, remove, rmdir, rename)
is one transaction:
1. An undo journal is written beside the manifest and made durable. It holds the
   previous manifest plus, for each touched object, either "remove" or the
   previous size, host write time and overwritten bytes.
2. The object is changed and committed to disk.
3. The new manifest replaces the old one.
4. The journal is removed.

The next open rolls back an interrupted transaction: it applies the journal in
reverse, restores the previous manifest and removes the journal. Any other
disagreement is an external change and stops, with nothing repaired, recreated
or reformatted. Disagreements include an unlisted host entry, a missing object, an
object whose size or host write time differs from its record, and damaged
metadata.

A removed file's object is moved to `ur0.removed/<id>` beside the partition
while the journal is live, and deleted after the journal is retired. Rollback
moves it back. An object left there after a committed removal is deleted on the
next open, but only when its id was issued and is no longer listed; anything else
there is left alone.

On Windows, scanners briefly hold files that were just written or renamed. So the
host opens retry on sharing violations, and so does the metadata swap. They also
drop short-lived copies beside a file: an unlisted entry counts as an external
change only if it is still there after about half a second. Any other host error
stops at once.

**Paths.** The service extends the D19 IoFileMgr HLE with the generic path parse
of 0x81004718:
- Leading spaces are skipped.
- UTF-8 is validated within 0x400 bytes (0x810116d0). An invalid sequence is
  0x80010016. No terminator within 0x400 bytes, more than 0x104 characters after
  the first `:`, or a device name over 0x1e bytes is 0x8001005b.
- A path with no device is EINVAL, and one starting with `/` stops.
- The component splitter (0x8100464c) drops a leading `/`, skips empty and `.`
  components, and lets `..` remove the previous component without ever climbing
  above the mount root. Three or more dots form an ordinary name. More than 16
  components is 0x80010016.
- The device is then looked up among mounts (0x81009e94). An unmounted device is
  0x80010013 (0x81004a30), which covers `ux0:` and `gro0:` while their D13 slot is
  declared empty.

No path can therefore leave the partition.

**Names.** exFAT 3.74 converts each component to UTF-16 (0x81000e34) and
validates it (0x810014d0). It compares names through the volume's own up-case
table, read at mount (0x8100b724). Mount requires the table's first 128 entries to
be ASCII toupper, and stored names keep their case. Non-ASCII names are
supported:
- ASCII letters compare without case.
- A D34 partition carries no up-case table, so a lookup or creation whose result
  would depend on how a non-ASCII unit folds stops instead of being guessed.

These names stop, because the exFAT rewrites and the IoFileMgr walk in front of
them (0x8100fff4) are not audited for them:
- Non-standard UTF-8 (exFAT silently truncates it).
- The characters `" : < > | * ? \` and controls other than U+0005.
- Trailing dots or spaces, and names made only of dots or spaces.
- Names over 255 UTF-16 units, and partition paths over 259 units.

**mkdir.** `_sceIoMkdir` (0x81001da1, ksceIoMkdir 0x81000ad5 → 0x810090b5):
- The copy is limited to 0x400 bytes; an unterminated path is 0x8002710b.
- Modes need a bit of 0x00f101ff and none of 0xff0efe00 (0x80010016).
- A path with no components returns 0.
- A missing parent is 0x80010002.
- An existing name in any case is 0x80010011, including one reached through `..`.
- exFAT 0x8100a4c1 converts the mode with ksceSblACMgrConvertModeToFsAttribute
  (0x8100021d → 0x81001350). The table depends on the thread access level that
  Sysroot reports (ThreadMgr 0x810008bd, TPIDRPRW+0x2c).
  - Every user syscall resets that level to the thread's base (IntrMgr
    0x81000f78). Thread creation copies the base from process+0xa0 (ThreadMgr
    0x81006668), and ProcessMgr 0x81001a6c takes it from the first word of the
    SELF capability field. SceShell's word is 0x40.
  - Levels 0x40 and 0x80 use 0x810027c4, levels 0x10 and 0x20 use 0x81002854, and
    a mode missing from its table is 0x80010016.

**open.** `_sceIoOpen` (0x81001b29 → ksceIoOpen 0x810004a5 → vfsOpen 0x81008b35)
never reads r3:
- Flags lose their top nibble.
- Parents follow the mkdir walk. The parent ACMgr check (0x8100c794) only marks
  the parent not writable.
- Then, in order:
  - APPEND with TRUNC is 0x80010016.
  - A missing file without CREAT is 0x80010002.
  - CREAT under a non-writable parent is 0x8001000d.
  - Access mode 0 is 0x80010016.
  - RDONLY with APPEND or TRUNC is 0x80010016.
- An existing directory is 0x80010015, and CREAT|EXCL on an existing file is
  0x80010011.
- An existing file passes the ACMgr open check by access mask; TRUNC is a chstat
  to size 0.
- A missing file passes the mkdir mode check, then exFAT create (0x8100a69d) with
  the ACMgr attribute, size 0, followed by the open check.
- `RDWR|CREAT` therefore opens an existing file with its contents.
- The SceVfsFile keeps flags & 0x4103 and position 0. Its descriptor comes from
  the shared kernel handle namespace.

**File I/O.**
- Read (vfsRead 0x81005f1d) and write (vfsWrite 0x81006019): zero bytes return 0,
  and a missing access bit is 0x8001000d.
- A read at or after the end returns 0.
- O_APPEND writes at the end through pwrite and keeps the position. Other writes
  advance it.
- A write past the end zero-fills the gap (exFAT 0x81007668).
- Lseek (ksceVopLseek 0x8100e939) takes SET/CUR/END. Any other whence, a negative
  result or INT64_MAX is 0x80010016. Seeking past the end is allowed, and exFAT
  subtype 2 has no 4 GiB limit. sceIoLseek32 returns the low 32 bits.
- Close releases the descriptor; exFAT close changes no timestamp.
- sceIoChstatByFd and sceIoChstat change only the size (mask 4). Growing allocates
  clusters without writing them (exFAT 0x810082d4): the new bytes would be the
  clusters' earlier contents, and they read as zero because this volume stores nothing
  in free clusters. Both need the ACMgr write check (0x8001000d) and refuse a null stat (0x80010016).
  The descriptor form also needs the write bit and keeps the position; the path form is
  EISDIR for a directory. Other fields stop.
- sceIoSyncByFd with flag 0 returns 0, since every transaction is already
  durable.

**Other stops:**
- Devices other than `ur0`, `ux0` and `gro0`.
- sa0/vs0 mkdir and writable opens.
- Opens in the partition root, whose attribute is not audited.
- Open flag bits other than access, APPEND, CREAT, TRUNC, EXCL and 0x10000,
  including 0x4000. For system and root programs, 0x10000 (vfsOpen 0x81008dee)
  clears the file's survive-suspend bit. That bit is read only by the sysevent
  0x401 and process-stop handlers, which this runtime never raises, so the flag
  changes nothing visible.
- Operations below a regular file.
- ACMgr access pairs other than level 0x40 with attribute 6.
- getstat-by-fd and ioctls other than 0x1001 on `ur0:` descriptors.

**Positioned I/O.** `_sceIoPread`/`_sceIoPwrite` (0x81002b2a, 0x81002b32)
copy 16 bytes from r3 and take the s64 offset at +0. With zero bytes they
return 0, whatever the checks would say (0x81017d32, 0x81017e2a). Otherwise the
checks run in this order:
1. The descriptor's own access bit, then ACMgr. A refusal is 0x8001000d.
2. A negative offset is 0x80010016.

pread at or past the end returns 0; otherwise it returns up to the end. pwrite
ignores O_APPEND, writes at the offset with the ENOSPC pre-check and zero-fills
any gap. It returns the full count. Neither call moves the position, because the
exFAT cores 0x810038f4/0x81003a4c save and restore it.

**File locks.** `sceIoFlockForSystem` (0x8101825d) and, for system programs only
(otherwise 0x80010058), VshBridge's `vshIoFlock` (0x81002070) reach ksceIoFlock
0x810015dd and its core 0x81003214. The core reads only the descriptor and the mode, copies nothing, and
never reaches exFAT:
- One record per file identity holds the level of each registered process. Locks
  belong to the process, not to the descriptor.
- The descriptor is registered before the operation `mode & 0x1f` is checked.
  Anything other than 1 (shared), 2 (exclusive), 4 (reserved) or 0x10 (unlock)
  is 0x80010016.
- With one owner, 0x100 ("do not wait") changes nothing:
  - Shared and exclusive always succeed.
  - Reserved is 0x80010010 when reserved is already held.
  - Unlock with no lock is 0x80010016.
- With several owners, shared yields to another process's reserved or exclusive
  lock, and exclusive to any other lock. With 0x100 the result is 0x8002a005.
- The file's last close drops the record. An earlier close of a registered
  descriptor whose last lock call succeeded releases the owner's lock.
- Stops:
  - a contended lock without 0x100, which would wait on an event flag;
  - reserved while exclusive, which leaves the record mutex locked
    (0x810038c6);
  - renaming a locked file;
  - closing a registered descriptor that never locked successfully, whose
    file[0x26] starts unaudited.

**Directory listing.** These are `_sceIoDopen` (0x81001ead, core
0x81002dfc), `_sceIoDread` (0x81001f25) and `sceIoDclose` (0x81016871) on the
exFAT ur0.

The core tests a weak-import slot (0x8102100c) that Modulemgr fills when Fios2 is
resident, which it always is. Every call therefore takes the FIOS branch (Fios2
0x810025fd), whose own open is ksceIoDopen on the resolved path.

**Open.**
- The path is walked:
  - a missing or read-refused component is ENOENT;
  - a file used as a directory is ENOTDIR.
- The target needs ACMgr read and must be a directory.
- The descriptor shares the file descriptor space.
- The open raises the vnode open count, so `rmdir` of an open directory is EBUSY
  0x80010010 (0x81006776).
- Open errors return unchanged: IoFileMgr 0x81016248 translates only facility 0x8082.
- These stop:
  - a directory with an overlay of the caller below it, whose listings FIOS
    merges (0x81001d48); an OPAQUE overlay only replaces the path;
  - a mount root;
  - FAT16 vd0, whose walker 0x8100f580 is not audited.

**Read.**
- exfatfs 0x810093dc scans 32-byte slots from the iterator (0x8100ee4c). Each
  entry set is one dirent, in physical slot order (the D34 `slot`).
- Deleted slots are skipped, and the 0x00 marker ends the listing with 0.
- exFAT has no "." or "..".
- The dirent is 0x160 bytes:
  - `st_*` are filled as for getstat, with `st_attr` cleared;
  - the name, with its NUL, is at +0x58.
- Fios2 0x81002c6c clears the whole dirent before each read, including the last one.
- An `SCEDEL~` entry whose file is still open is skipped. A leftover with no
  open node stops (exfatfs 0x810032d8).
- These also stop:
  - ACMgr-refused entries;
  - names of 256 bytes or more.

**Close and wrong descriptors.**
- `sceIoDclose` frees the iterator and the descriptor.
- A file descriptor of the caller is ENOTDIR for both read and close, and stays
  open.
- A descriptor the caller does not hold stops, because the PUID error
  0xC0010009 is not audited.

**Buffer cache ioctl.** vfsIoctl (0x810083b9, 0x81008184) handles 0x1001
itself; exFAT never sees it. ksceVopOpen gives every ur0 file vnode a cache,
because the mount flags 0x50002 have no NOBUF and the open flags miss
0x10004000. The default geometry is 0x2000 bytes, 0x200-byte blocks, 2 ways
and a big-buffer unit M = min(cluster bytes, 0x8000). SQLite sends mask 8, the
unit alone, and ignores the result. A null argument or a non-zero word 6 is
0x80010016. A unit that is 0, not a multiple of 0x200, or above M while the
file is open for writing is also 0x80010016. A unit up to M that divides 0x2000
returns 0 and changes only the cache. Since this runtime writes through,
nothing else is visible. Other masks, other argument lengths and a unit above
M with no writer stop.
- Other sync flags, mode 0x1000000, and the ACMgr application-level permission
  check.
- Directory listing beyond the audited exFAT subset (see Directory listing).
- Rename into or out of the partition root, onto a read-refused entry, to
  another device, or of a directory into its own subtree.
- Descriptor limits, which are not modelled. Capacity follows D35.

Alternatives: (b) import the maintainer's own `ur0:` image (exact state, but it
needs a dump and an exFAT image implementation); (c) keep the stop.

**User directory.** `_sceAppMgrGetUserDirPath` (AppMgr 0x81034994, core
0x81020be8) builds the path on the firmware's own terms, without fabricating
anything:
- Device 1 is ur0 and device 2 is ux0.
- The user part is `/CONFIG/NP2/current_account2`, cached once as two digits
  ("00" when the key is absent or above 63).
- A missing directory is created as `ur0:user`, then `ur0:user/NN`, with mode 6
  under permission 0x80. The results are ignored.
- Errors: a null buffer or a size below 0x20 is 0x80801000; any other device is
  0x80800001. An error copies out one NUL byte.

**Raw path.** `_sceAppMgrGetRawPath` (AppMgr 0x810344fc, core 0x810222a0) does
not use AppMgr's mount table. It returns
`ksceFiosKernelOverlayResolveSync(pid, 0, path, kbuf, min(size, 0x124))`
unchanged and always copies `min(strnlen(kbuf)+1, 0x124)` bytes out:
- r3 is read for 16 unused bytes. A path unterminated within 0x124 bytes is
  0x8002710b, and a null buffer is 0x80820006; neither writes anything.
- A null path is 0x80820006, and an input that does not fit is 0x80820018.
  Both write one NUL byte.
- A normalised path that does not fit is 0x80820005, with the raw input
  written.
- The FIOS normaliser (0x8100014c, mode 2) keeps `dev:`, inserts `/`, folds
  `\` to `/`, collapses runs of separators and drops a trailing one, so
  `ur0:user/00/x.db` becomes `ur0:/user/00/x.db`. Nothing checks the file or
  the mount.
- AppMgr process setup (0x8101f7ac) adds `dev: -> invalid:` for ten devices,
  unless ACMgr 0x5f9af49c returns 1. It does for an auth id class other than
  0x2f/0x21 with attribute byte 0x10 bit 6 clear, which is SceShell's case.
  The only other overlays are AppMgr's own mounts (D39), which substitute after
  normalisation; a result that does not fit is 0x80820018.
- Stops: other processes, `.` components, `host0:`, device-less or
  device-root paths, and any other untraced normaliser branch.

**Times.** exFAT's time source 0x810129e8 calls a hook at 0x8101d008 and falls
back to 2000-01-01 00:00:00 when the hook is NULL. Nothing in 3.74 installs it:
there is no store, relocation, export or variable import, and its SceRtc imports
are never called. So mkdir, create, write and truncate date entries 2000-01-01.
Only chstat can set other times. Entries that earlier runs dated from the console
clock keep those dates.

**Getstat.** Worker 0x81006874 walks every component, the target included. A
missing or read-refused entry is 0x80010002, and a file used as a directory is
0x80010014. The zeroed 0x58-byte stat is copied out whatever the result. For an
existing file, exFAT vop [14] 0x81009ead fills:
- st_mode: `attr & 7` through ACMgr table 0x81002814 (186 106 186 106 106 104
  006 004), with 0x2000 added for a file or 0x1000 for a directory;
- st_size;
- ctime and atime from the creation time, mtime from the last modification,
  all in whole seconds.

The user path clears st_attr, and st_private stays zero. A directory's size is
its exFAT DataLength (D35).

**Remove.** `_sceIoRemove` follows worker 0x81006a58:
1. Path copy and parse.
2. Walk. A missing directory, or one refused by the ACMgr read check, is
   0x80010002. A regular file used as a directory is 0x80010014; mkdir, open and
   getstat share this walk.
3. Parent ACMgr mask 3. A refusal is 0x8001000d.
4. Target. Missing or read-refused is 0x80010002; a directory is 0x80010015.
5. The file needs no write permission of its own. exFAT deletes the entry and
   leaves the parent's on-disk modification time unchanged.

Removing a file that is still open takes the "silly rename" path (0x81006ca0):
- ksceVopSync runs first. D34 is already durable, so it changes nothing.
- The new name is the given name with bytes 0..6 replaced by `SCEDEL~`. A
  shorter name becomes `SCEDEL~` itself.
- While exFAT whiteout (0x8100a97d) finds the name taken, byte 6+k becomes `~`
  for try k. Past index 0x3ff the result is EEXIST.
- The whiteout keeps the vnode, so the entry moves with its open descriptors,
  data and flock record. The remove returns 0.
- The last close deletes the entry (vfsClose 0x8100654c). That requires the
  mount state `mnt[0x48]` to be 1. A mount starts at 0x101, and the mount path
  clears 0x100 on success (0x81005064), so ur0 qualifies.
- A session that ends with the file still open leaves the `SCEDEL~` entry on
  ur0, as a power cut would.
- FAT16 (vd0) has its own whiteout vop, which is not audited, so it stops.

**Rename.** `_sceIoRename` (0x81001c98, worker 0x81009278) copies the old path,
then the new one, and pre-checks only the old path:
1. Walk to the source and check its parent. A missing or read-refused parent or
   source is 0x80010002, and a file used as a directory 0x80010014. A parent
   refused by ACMgr mask 3 is 0x8001000d.
2. Resolve the new path. With neither `:` nor a leading `/` it is a bare name in
   the same directory: any `/`, or anything other than one component, is
   0x80010016. A full path walks and checks its parent the same way, and with no
   components it returns 0. Another mount is 0x80010001.
3. Check the destination. One that exists is 0x80010011, whatever its type,
   including a case variant of the source.

Nothing is ever replaced. exFAT 0x810056a8 deletes the old entry set first, then
inserts the new one under the D35 placement rules. The entry keeps its size,
clusters, attribute and times, and no parent time changes. A directory moves
with its contents, and open descriptors follow the entry. When the insert finds
no space, 3.74 leaves the source deleted with its clusters still allocated; that
case stops here.

**Sync.** `_sceIoSync` (0x81002145, worker 0x810075c8) copies the device path
and applies the 0x81011ee8 check: NULL is 0x8001000e, and a path with neither
`:` nor a leading `/` is 0x80010016. A path with no component returns the parse
result before any walk, so `sceIoSync("ur0:", 0)` returns 0.

Below the mount, the walk uses flag 0x50, which does not require a directory.
It reads every component, the target included, through ACMgr mask 1 and
reports a refusal as 0x80010002. A missing component is also 0x80010002, and a
file used as a directory is 0x80010014. The flag argument is never validated.

ksceVopSync flushes only that vnode's cache. exFAT 0x81005a84 then rewrites a
dirty entry, commits the bitmap and boot sector, and returns the device sync.
The device vnode is `sdstor0:int-lp-ign-user`, with sdstor's table 0x81006440.
Its sync 0x81003068 returns 0, and the cache flush does no I/O because that
mount is write-through. D34 metadata is already durable, so an existing file or
directory syncs to 0 with no visible change. SQLite syncs the parent directory
after every create.

**Access checks.** Every ACMgr check (walk, parent, open, read, write) goes
through ACMgr 0x810014e8 with the entry's exFAT attribute. The permission for
`attribute & 7` comes from table 0x81002864 at levels 0x40/0x80
(b b b b b 9 b 9) or table 0x81002834 at levels 0x10/0x20 (b 9 b 9 1 1 0 0).
Any other level is refused. A check passes when every requested bit is granted:
1 read, 2 write, 8 execute.

### D35 — Persistent exFAT geometry per logical console (approved 2026-12-15)

A directory's size, the free space and the out-of-space errors all depend on the
volume's geometry, which D34 did not hold. The maintainer approved one persistent
geometry per logical console and partition, taken from the best available source:
1. the metadata of an imported, validated exFAT volume from the console itself;
2. values proven by hardware measurement or by auditing the original format and
   storage routines;
3. a configurable, persistent virtual storage profile, labelled as console
   configuration, until original values are proven.

Neither a physical PS Vita nor an eMMC dump is required. The host disk's
geometry is never used. A virtual value is never presented as a hardware
measurement, and replacing it with real values is an explicit migration.

**Audit.** The 3.74 sources establish these facts:
- **Who formats ur0.** No kernel module formats ur0. Safemode, auth_reset_plugin
  and backup_restore run the same user-mode formatter (safemode 0x811cb6dc) on
  `sdstor0:int-lp-ign-user`. They use partition-table entry {code 7, MBR id 7,
  cluster 0x8000}, the whole partition, no label and an RTC-derived serial.
- **Partition position and size.** These come from SdStor devctl 1: the MBR entry
  with code 9, start sector and sector count. FatOffset is
  `roundup(A+24, 64) - A`, where A is the start sector.
- **FATs and cluster count.** There are two FATs. ClusterCount N is the largest
  value with `F + 2*64*ceil((N+2)/8192) + 64*N <= S`, where S is the partition
  size in sectors (0x811c7156). The heap follows both FATs. BytesPerSectorShift
  is 9 and SectorsPerClusterShift 6, which gives 32 KiB clusters.
- **Format-time contents.** Two allocation bitmaps of B = ceil(N/262144)
  clusters each, the 5836-byte up-case table in one cluster, and a root of one
  cluster. The root holds bitmap, bitmap and up-case entries in slots 0–2. There
  is no label entry and no GUID entry. Used clusters total 2B+2.
- **Mount.** exFAT mount (0x81013f00) accepts 512–2048-byte sectors and recounts
  the heap as (VolumeLength - ClusterHeapOffset) / SectorsPerCluster. It counts
  free clusters lazily from the bitmap.

**Allocation** (exFAT 3.74, all no-space errors are ENOSPC 0x8001001c):
- **Files.** A new or empty file owns no cluster. A file owns ceil(size/cluster)
  clusters: a gap written past the end counts like data, and nothing is
  preallocated.
- **Write and extend checks.** Write, pwrite, append and truncate-extend check
  first that the end fits in the heap, then that the added clusters are free
  (0x81003a4c, 0x81004644). Both checks fail before any byte changes.
- **Freeing.** Shrinking frees the tail at once. remove and rmdir free every
  cluster of the entry.
- **Entry sets.** An entry set takes 2 + ceil(UTF-16 units / 15) slots of 32
  bytes (0x81011cbe). It goes into the first run of free (deleted) slots before
  the 0x00 end marker. Otherwise it starts at the free run that ends at the
  marker, and a new marker is written after it.
- **Directory growth.** A slot past the directory's last cluster adds one
  cluster, and DataLength and ValidDataLength grow with it. Directories never
  shrink.
- **mkdir.** mkdir takes one zeroed cluster, and is ENOSPC when no cluster is
  free.
- **Free-space query.** sceIoDevctl("ur0:", 0x3001) reports the heap bytes,
  free bytes and cluster size, to callers at access level 0x40/0x80. The output
  length must be 0x18 or 0x28, otherwise 0x80010016. ur0 gets no ux0 32 MiB
  deduction. The reserve that devctl 0x3004 sets is never issued here.

**Implementation.**
- **Storage.** The `ur0.entries` metadata (version 3) holds `volume exfat
  <origin> <partition offset> <partition sectors> <bytes per sector> <sectors per
  cluster> <cluster count> <system clusters> <reserved root slots>`. It also
  holds the root's clusters and end marker, each entry's slot, and each
  directory's clusters and end marker, all under the D34 transactions. The three
  quantities stay distinct: partition bytes, usable heap bytes
  (`cluster count × cluster`) and free bytes (heap minus used clusters).
- **Virtual profile.** Today the only origin is `virtual`. A new console gets a
  2 GiB partition at sector 0x8000 (`run --ur0-partition-offset`,
  `--ur0-partition-sectors`), laid out by the audited formatter rules. A size the
  kernel would count differently from the formatter is refused.
  `scripts/ur0_volume.py show` prints the volume.
- **Migration.** `scripts/ur0_volume.py migrate` converts version 2 metadata,
  keeping every entry and object and the old file as `ur0.entries.v2`. It
  replays entry sets in creation order. The slots of earlier removals were never
  recorded, so they are not reconstructed. The runtime refuses version 2
  metadata.
- **Stops.**
  - Directory growth that fails stops (0x810123b2), because 3.74 leaves an
    unestablished partial entry set behind.
  - The long devctl form stops, because it needs the volume serial.
  - A caller below level 0x40 stops, because its self-capability check is not
    modelled.

The two existing consoles were migrated to the virtual profile on 2026-12-15.

### D36 — Internal network stack per logical console (approved 2026-12-15)

sceNetInit opens a SceNetPs socket and registers a loopback port through it, so
the firmware needs a network stack before NetCtl, SSL and HTTP start. The
maintainer approved one internal SceNetPs stack per logical console. It starts
disconnected and never touches the host network.
- **Selective HLE.** SceNetPs is modelled syscall by syscall from the audited
  3.74 code: sockets, descriptors, ioctls, states, events and error codes. An
  operation that has not been audited stops with a Fault.
- **Loopback.** 127.0.0.1, including the port 3658 registration made by
  sceNetInit, exists only inside the logical console. No host port is opened and
  no packet leaves the runtime.
- **NetCtl.** NetCtl reports the state that the console's own registry settings
  produce. A new console has no Wi-Fi configured.
- **Isolation and lifetime.** Each console and process owns its own sockets.
  They are released on close and when the process ends, as the firmware does.
- **Nothing is simulated.** There is no internet connection, PSN sign-in, Sony
  server or external service reply. Initialisation is never failed on purpose to
  skip a firmware service: sceNetInit, NetCtl, SSL and HTTP start whenever their
  original conditions hold.
- **Future host bridge.** The stack keeps one interface boundary, so optional
  host networking can be added later. That needs its own decision.

**NetCtl adhoc authentication (GcAuthMgr 3.74).** sceNetCtlInit calls
`_sceSblGcAuthMgrAdhocBB224Init` and stops with 0x804121af if the result is
negative.
- **Path.** The syscall (0x8100a470 -> 0x81007d60) ignores its arguments and
  checks no caller.
- **Body.** Under its mutex it returns 0 when the context flag (0x81014ac8) is
  set. Otherwise it zeroes 0x81014ac0 and keeps 20 bytes of SblSsMgr 0xac57f4f0
  at 0x81014b00. That call is 0x81003bb8: 64 hardware random bytes, the same
  generator SblSsMgr seeds its DRBG from.
- **Runtime.** The runtime keeps that kernel-private context once per boot. The
  host CSPRNG stands in for the hardware RNG, as it does for
  `_sceKernelGetRandomNumber`. No user memory is written.
- **Not modelled.** The other Adhoc BB224 syscalls that read the context are
  not modelled.

**Audit (SceNetPs 3.74).**
- **Descriptors.** One table of 1024 sockets (0x81031854) serves the whole
  console. The fd is the table index. Non-game processes take 128–1023
  round-robin from cursor 895, and games take 0–127. Each socket records its
  owner pid, and another process's fd is -9.
- **Per-process state.** The process-create handler 0x81001a78 gives each
  process a node and a P2P context: port 3658 in network order, a zero key and
  an empty peer list. Exit and kill (0x810019bc) close the pid's sockets and
  free both.
- **sceNetInit.** It needs three calls, and none depends on an interface,
  registry key or NetCtl:
  - socket(name, AF_INET, 6, 0): a NULL name is -22, no free fd is -24 and a type
    without a protosw is -43;
  - ioctl 0x802450c9: IN, 36 bytes. It stores bytes 16–31 as the process key and
    adds or refreshes the in-memory peer 127.0.0.1:3658. Nothing is copied out,
    and a caller without a context gets -28;
  - close: frees the socket. The key and peer survive until the process ends.
- **ioctl 0x802450c8** (0x81028000): IN, 36 bytes. It frees the process's peers of the kind
  in byte 35. All modelled peers are of kind 0.
- **Global control 0x20000020.** It stores a console word (0x8103119c) and
  returns 0.
- **Global control 0x20000019** (0x81008ad2) copies in its buffer and copies
  nothing out:
  - len below 12 is -22;
  - word 0 is a thread UID; a failed `kscePUIDtoGUID` is -22;
  - otherwise it sets +0x50 of that thread's SceNetPs record, created on first
    use, to word 2 (any value), and returns 0.
- **Global control 0x20000017** (0x81000b7c) stores its second word in the
  record of the process named by the first. A short buffer or an unknown
  process is -22.

  Libnet's NID 0x9dbd2f60 sends {thread, 0, 0 or 1}, and SceShell's NP worker
  threads exit when it fails. The flag is bookkeeping only: it creates no
  interface, route or network state. The following stop:
  - a NULL buffer;
  - buffers above 0x800 bytes;
  - a thread UID of another process.
- **Global events.** On 3.74, control 0x10000002 (0x81005638) finds a
  registered callback by UID, returns its pending 64-bit mask at offset 16 and
  the shared word at offset 24, then clears only that mask. Control 0x20000005
  (0x81005690) merges the mask and replaces the shared word only when nonzero.
  Both require at least 32 bytes (-22) and an active registration (-5).
- **ICM with no drivers.** sceNetSyscallIcmConnect (0x810062f0) looks up the
  caller's socket and checks the driver list at 0x81033194. Loopback does not
  register with this list. When empty, 0x81007984 marks the socket complete
  without waiting, connecting a transport or configuring a link. Driver
  selection and epoll notifications remain unsupported.
- **Loopback interface.** Module start attaches only lo0 (loopattach
  0x81010a84), with flags 0x8008 and the interface down. Network drivers attach
  the others. The 'i' ioctls run ifioctl on any socket type, with no privilege
  check:
  - an exact-name miss is -6;
  - SIOCGIFFLAGS copies the 32-byte request back with the flags at +16;
  - SIOCSIFFLAGS runs if_up and keeps the can't-change mask 0x18f52.
  SceShell brings lo0 up this way through a UDP socket. A UDP socket attaches
  and detaches like type 6, with its own pcb zone.
- **Addresses and routes.** SIOCDIFADDR and SIOCAIFADDR go through the UDP
  socket's PRU_CONTROL to in_control 0x8101ac44.
  - Deleting an address that does not exist is -49.
  - Adding 127.0.0.1/8 to lo0 appends an in_ifaddr. in_ifinit then sets UP,
    makes the destination equal the address, adds host route 127.0.0.1
    (flags 5, loopback mtu 0x81a8) and joins 224.0.0.1 without sending a
    packet.
  - A PF_ROUTE socket (17, 3) is connected and uses SO_USELOOPBACK.
  - Its RTM_ADD goes through sendto, route_output and rtrequest1:
    - checks: version 3 (43), sockaddr layout (22), type (45), gateway (22),
      ifa_ifwithnet (51) and an identical key and mask (17);
    - the gateway route takes the host route as its gwroute;
    - the call returns the message length;
    - the reply, flagged RTF_DONE or carrying rtm_errno, is queued on every
      route socket, the sender included;
    - close frees the queue, and the routes stay.
- **Interface list.** GetIfList returns the count for a NULL buffer and 0 for a
  zero count. Otherwise it writes n 320-byte records and returns the count. The
  lo0 record has its index, address, mask, flags and mtu.

**Implementation.**
- **State.** `KernelObjects::net` holds the console's descriptor table, cursors
  and control word. `Process::net` holds the per-process context.
- **Supported calls.** Socket, ioctl and close are modelled for AF_INET types 2
  and 6 and for PF_ROUTE raw sockets, along with the lo0 flag and address
  ioctls, route RTM_ADD and GetIfList. The state also keeps lo0's addresses and
  the inet routes.
- **Stops.** Other domains, types, protocols and ioctls stop. So do the
  32-socket privilege check and the abort calls.
- **No host network.** The runtime links no host socket API, and a repository
  test keeps it that way.

### D37 — Persistent writable vd0 per logical console (approved 2026-12-15)

SceShell keeps its saved interface statistics in `vd0:network/ifstat.bin`, and the
3.74 RegMgr keeps the registry under `vd0:/registry`. The maintainer approved
one writable, persistent vd0 for each logical console, following D34 and D35.
- **Shared machinery.** vd0 uses the generic IoFileMgr operations and the D34
  transactional storage, with the original error codes.
- **Audited first.** The original formatter, mount table, access checks and
  volume geometry are audited before any value becomes a parameter. Public
  documentation describes vd0 as FAT16 of about 31.95 MB. That is only a
  reference until the binaries confirm it.
- **First boot only.** vd0 starts empty only on the first boot of a console
  that has no earlier data. It persists across reboots, rebuilds and firmware
  updates, and it is never reinitialised automatically.
- **Nothing fabricated.** The firmware creates and manages its own files, such
  as `vd0:network` and the 192-byte `ifstat.bin`. No file, statistic or network
  setting is made up.
- **One registry.** The D10 registry stays the only source of truth. A direct
  access to `vd0:registry` stops with a Fault. No alias, case variant,
  normalised spelling or rename may create a second representation of it.
  Unifying D10 persistence with `vd0:/registry` waits until the original
  registry storage format is fully audited.
- **Isolation and import.** Each console owns its own vd0, outside Git. A real
  partition can be imported later through an explicit migration that keeps the
  existing data.

The 3.74 audit behind the implementation:
- **Mount and format.** vd0 is `exfatvd0` on `sdstor0:int-lp-ign-vshdata`,
  mounted read-write with device flags 0x106, like ur0. The safemode formatter
  writes FAT16 with 512-byte sectors, 4 KiB clusters, two FATs, 512 root
  entries, data aligned to 4 KiB in device sectors, and an empty root with no
  volume label. The partition size comes from the device's MBR and is in no
  binary, so the console's size is a virtual profile, labelled as such. The
  default is 32 MiB placed after the virtual ur0. Laid out by the formatter
  rules, it gives 8179 clusters (31.95 MiB), but that figure is not presented as
  a hardware measurement.
- **ud0.** `ud0:` is `exfatud0` on `sdstor0:int-lp-ign-updater`, with the same mount
  and device flags as vd0. SceShell creates `ud0:/PSP2UPDATE` itself. The formatter
  entry (code 0xb) differs only in its 16 KiB clusters, which are also its data
  alignment. Its size is a virtual profile too: 256 MiB after the virtual vd0.
- **Entry sets.** A valid upper-case 8.3 name takes one entry. Any other name
  takes one long-name entry per 13 UTF-16 units plus the 8.3 entry. A lossy name
  gets "~N", bumped past existing 8.3 entries, with the digits written least
  significant first. Names whose alias would take pseudo-random characters
  (non-ASCII, `+ , ; = [ ]`) stop. Placement is first fit, as on exFAT.
- **Directories.** The root has 512 fixed slots and never grows: a set that
  does not fit is ENOSPC. A subdirectory starts with "." and "..", and its size
  is its cluster chain.
- **Lookups.** A lookup folds ASCII a-z only and also matches 8.3 aliases. A
  lookup that would resolve through an alias stops.
- **Times.** File times use DOS fields without a time zone, from the same
  uninstalled time hook as exFAT, so they read as 2000-01-01.
- **Permissions.** Both mount roots carry ACMgr attribute 4, set at mount from
  the device mode 0x106. mkdir, remove, rmdir and open check the parent with
  mask 3, which the root grants only at system level.

The implementation:
- `WritableMount` carries a `fat16` volume line with the reserved sectors, FAT
  length and root entries, and each record's 8.3 alias.
- `psvn.py` provisions `vd0` and `ud0` per console through `scripts/vd0_volume.py`.
- The runtime routes ur0, vd0 and ud0 through the same IoFileMgr functions, and adds
  rmdir.
- Unestablished FAT16 branches stop: directory growth, a root set that only
  partly fits, gap writes, sync, and the buffer cache ioctl.

### D38 — String values in the D10 registry (approved 2026-12-15)

SceShell reads `/CONFIG/NET/primary_dns_for_3g` with `sceRegMgrGetKeyStr`, and
the D10 store held integers only. The maintainer approved extending D10 itself:
- **One registry.** D10 stays the only registry per console, shared by every
  process and launch path. The D37 `vd0:registry` guard stays, and no second
  representation is introduced.
- **Typed values.** Values are typed, as integers and strings now, and the store
  can take binary values later.
- **Audited behaviour.** RegMgr 3.74 is audited for string types, encoding,
  maximum lengths, termination, buffer checks, permissions and error codes.
  Then `sceRegMgrGetKeyStr` and `sceRegMgrSetKeyStr` are implemented, and so are
  string entries in GetKeys/SetKeys where they are verified.
- **Defaults.** Defaults come only from the user's firmware, with the model,
  product code, region overlays and attributes applied. The current PCH-1000
  UC2 configuration is kept.
- **Migration.** An integer-only store is migrated in one transaction. User
  settings and the initialisation state are kept.
- **Unchanged behaviour.** Persistence, volatile attributes, callbacks, process
  isolation and recovery from interrupted writes stay as they are.
- **Nothing fabricated.** No string, user name, network credential, console
  identity or unresolved default is made up. An empty string is valid only
  where the firmware establishes it.

Audit of RegMgr 3.74 strings:
- **Overlays.** REG-BAS creates records (0x81000f20). A region section re-parses
  all 17 fields into the existing record (0x81001ffe), so the whole record is
  replaced. The only string overlay is `/CONFIG/NP/env` in DEX/TOL, which retail
  never applies.
- **Defaults.** Field 2 is the RAM-cache flag. Field 14 selects the default
  source (0x81000220):
  - 1: the field 15 text plus NUL, stored as strlen+1 bytes;
  - 0 with text "0": the key size of zero bytes (0x810001cc);
  - 0x80: a user name generated on the console (0x8100bf38).
  Every integer has field 14 = 1. Field 1, the size, includes the NUL, and
  bytes are opaque: no encoding is checked.
- **GetKeyStr** (0x8100c908; category, name, buffer, size):
  1. system program (0x80010058);
  2. buffer, then name and category NULL (0x800d0004);
  3. the 256/26-byte name limits (0x800d000a/0x800d0014);
  4. size clamped to 0x800;
  5. class (0x800d0015), mode (0x800d000e), type (0x800d000b), and key size
     over `size` (0x800d000c).
  It copies all `size` bytes out of kernel scratch. Bytes past the stored length
  are stale scratch, and cached keys read `size` bytes of RAM slots.
- **SetKeyStr** (0x8100c80c):
  1. names NULL;
  2. the name limits;
  3. buffer NULL or size over 0x7c0 (0x800d0004);
  4. type (0x800d000b), size 0 or over the key size (0x800d000c), no NUL within
     `size` (0x800d001d).
  It stores exactly `size` bytes, bytes after the NUL included. An equal value
  is neither written nor notified. Persistence and callbacks are as for
  integers.
- **Mismatched type.** The integer API on a string key, and the reverse, return
  0x800d000b.
- **GetKeys/SetKeys.** String entries add their sizes to a 0x800-byte pool
  (0x800d000c), need a buffer (0x800d0004), and copy the caller's bytes in. A
  Get therefore returns the stored length over the caller's own bytes.

Implementation:
- **Defaults.** `registry_defaults.string_keys` resolves the non-ranged string
  keys of REG-BAS plus the retail region section. UC2 gives 65 keys. Most are
  key-size zero bytes; ten have text: the location, `PSP`, `us`, `np`, `en` and
  `account00`..`15`. Stores through version 4 lack the generated name. An absent value still stops.
- **First boot of new profiles only (approved 2026-12-19).** When RegMgr 3.74's
  generator, prefix, format and cache layout are verified, a new D10 store uses
  version 5. Its single source-0x80 string begins with an explicit `@80`
  request. Version 3 session attributes carry that path and preserve the
  firmware's cache allocation order. Existing stores receive no marker,
  including during v2/v3 migrations. A missing record never requests generation.
  - After validating the store and before guest threads start, the runtime
    samples the shared Vita process clock once. RegMgr 0x8100bf38 calls
    ProcessMgr 0x81006368 for the low 32 bits of elapsed process time. It
    formats the verified prefix followed by that value modulo 1000 in three
    decimal digits. The terminating NUL is stored.
  - The store swaps in the complete record before the value becomes available.
    A failed write leaves the explicit request for retry. Later launches keep
    the stored bytes and never regenerate them.
- **Store.** The store becomes `psvn-registry 3`. It adds
  `str <path> <hex of the stored bytes>` records beside the `int` records.
- **Attributes.** The attributes file becomes version 2, adding type, size and
  the RAM-cache flag.
- **Migration.** `psvn.py` migrates a version 2 store from the same defaults
  once:
  - it writes `registry.txt.v2` with fsync;
  - it keeps every integer record verbatim and adds the string defaults;
  - it swaps in the new store in one durable rename.
  An interrupted migration resumes. A different `.v2` file is never
  overwritten.
- **Pool.** The scratch is RegMgr's user data pool 0x8102c9b0: 0x800 bytes of
  bss, zero at boot. Each console models it once. These calls write it:
  - SetKeyStr copies `size` bytes in before its core checks (0x8100c8b6);
  - the GetKeys/SetKeys copy-in places each string entry at its running offset
    and keeps entries copied before a later failure;
  - reads write the stored length at the entry's position.
  GetKeyStr therefore returns `size` bytes of the pool, whatever earlier string
  calls left past the stored value. UtilityGetStr (0x8100deec) and UtilityGetBin
  (0x8100dfa4) select the verified path by ID and use the same typed read and pool.
- **Binary keys** (store version 4, `bin <path> <hex>`):
  - The reset writer takes defaults the same way for types 0..2 (0x81000164).
    Source 0 fills the key size with the record's byte value. Other sources,
    such as a generated serial (129), stay unresolved.
  - Version 3 and 2 stores migrate once: every record is kept, the binary
    defaults are added, and the old file stays as `.v3`/`.v2`. For example,
    `/CONFIG/NP/account_id` starts as eight zero bytes.
  - `sceRegMgrGetKeyBin` (0x8100cb08 -> 0x810076cc) does the GetKeyStr checks
    and copy-out, with entry type 2 for core 0x81004b58. Stored binary and
    string values read alike (0x810127d2).
  - `sceRegMgrGetKeys` snapshots up to 32 descriptors (0x8100c0da). Types 1 and
    2 share the 0x800-byte pool and copy the caller's buffers in (0x8100c15a).
    After every lookup succeeds, buffers return in descriptor order. The
    complete descriptor list returns last (0x8100c064, 0x8100c028), even if
    an output overlaps the list. SetKeys writes binary entries like strings, without
    the NUL check (0x81004708). SetKeyBin stops.
- **RAM-cached keys.** Record field 2 selects a cache kind (rec+0x15), and
  rec+0x12 bit 0x20 marks the copy valid.
  - String and binary keys get a slot in the 0x800-byte pool at 0x8101a690.
  - At boot, RegMgr opens the registry and preloads every cached key from it
    (0x81005554 -> 0x81002f54). Writes go to the database and then to the slot
    (0x81002d4c, 0x8100445c), so the cache is a write-through copy and its
    value is the store's. A string equal to its slot is not written (0x8100475c).
  - A cached read copies the caller's `size` bytes from the slot (0x810009ca).
    On v5 stores the runtime clears the 0x800-byte cache (0x810056b2) and
    assigns consecutive slots by declared size in REG-BAS order (0x8100192e).
    It preloads the stored lengths for active modes (0x81003220, 0x810032c0).
    Reads across slots stay inside the pool. Overlays on cached byte records
    prevent v5 creation until their layout is audited.
- **Stops.** The following paths remain unmodelled:
  - class-0x1000 keys, plus cached string access and reads across slots
    without a verified layout (v5 stores have one);
  - a SetKeyStr equality test decided by REG-BAS text that boot left in the
    scratch at 0x81019160. Bytes left there by later compares are tracked, and
    a byte outside that text's range (10-122) is known to differ.

### D39 — FIOS overlays and PFS redirect drives on ur0 (approved 2026-12-16)

SqliteVsh, loaded by SceShell's livespace_db, asks AppMgr for a work directory
with `_sceAppMgrWorkDirMount(0xc8)` and keeps its temporary SQLite files below
the returned name. The firmware builds that name from three layers. This
runtime models each layer in shared code, over the one D34 ur0.

- **FIOS overlays.** One list per console holds the records of every process.
  It is ordered by `order`, and a new record goes before equal orders. Ids come
  from one counter from 1 and are never reused. `dst` and `src` are stored
  normalised (`dev:` becomes `dev:/`). Errors (Fios2 0x81000a50):
  - type above 3 is 0x8082001a;
  - a normalised path of 0x124 bytes or more is 0x80820005;
  - more than 64 records below order 0x80, or 0x80 records for one process,
    is 0x80820019.
  Removing an unknown id is 0x8082001a.
- **Resolution** (0x8100135c). The path is normalised, then the caller's
  records are walked once in list order. A match is a byte-exact,
  case-sensitive `dst` prefix at a component boundary. It substitutes, and the
  scan continues on the new path. Only OPAQUE (type 0) is implemented: the
  TRANSLUCENT, WRITABLE and NEWER types probe the target and stop.
- **Where resolution applies.** `_sceAppMgrGetRawPath` resolves, and so do the
  IoFileMgr user path services. Those are open, getstat, mkdir, remove, rmdir,
  sync, and both paths of rename. Each copies the user path once (0x400 bytes)
  and resolves it before its own checks. A path whose device names no overlay
  of the caller keeps its bytes, so every earlier service result is unchanged.
- **PFS redirect drive** (PfsMgr kscePfsMount2 0x810000d0). Modes 0x15 and 0x16
  are a pass-through to their source, without a cipher or metadata files. Mode
  0x16 nodes carry attribute 4 (0x8100897c), which grants system levels the same
  rights. An access below level 0x40 stops.
  - IoFileMgr sees the drive as `<drive>0:`. `PD<h>d0:/X` becomes
    `ur0:/temp/sqlite/X`, so every alias reaches the same D34 entries. Files
    therefore keep one identity, one descriptor table, one flock record,
    ACMgr attributes, durability and persistence.
  - A drive holds 16 approved auth ids. A duplicate is 0x80010011 and a full
    list is 0x8001001c.
  - Mount errors: a drive of 0 or more than 0x1f bytes, or a source over 62
    bytes, is 0x80010016. An existing drive is 0x80010011.
  - Unmounting an unknown drive is 0x80010013.
  - An access by an unapproved auth id below level 0x80 would be 0x80010001.
    It stops, because the IoFileMgr result is not traced.
  - Other modes stop: the protected and encrypted modes, and 0x28. So does an unmount while a file below the source is open.
- **WorkDirMount(0xc8)** (AppMgr 0x81033d74, core 0x8101deb0, engine
  0x81019e94). It needs the caller's application slot (0x80801002), and only
  the declared shell slot's flags are audited.
  - It creates `ur0:temp` and `ur0:temp/sqlite` with mode 6 under permission
    0x80 when missing. EEXIST continues; any other error returns.
  - The name is `td` plus 12 lowercase hex digits plus `:`. A second call from
    the same process approves the caller again and returns 0x80800003 with the
    existing name.
  - A global node, keyed by id and source, holds up to 16 user auth ids
    (0x8080001e when full). A new node mounts drive `PD` plus 12 hex digits plus
    `d` in mode 0x15. It approves the caller and auth ids 0x2800000000000001,
    0x2800000000007001 and 0x280000000000002d.
  - It then adds an OPAQUE overlay of order 0x81 from `td<h>:` to `PD<h>d0:`.
    If that fails, the mount is released.
  - Random bytes come from the host CSPRNG, standing in for
    ksceSblRngPseudoRandomNumber. The 16-byte name is copied out zeroed on
    failure and whatever the result.
  - The id gate is 0xc8..0xce with mask 0x5f (otherwise 0x80800001). Ids other
    than 0xc8 stop: their sources, prefixes and the 0xca memory-card check are
    not audited.
- **Umount** (`_sceAppMgrUmount` 0x81034228, core 0x81019294). It copies 16
  name bytes: a null name is 0x80800001, a missing slot 0x80801002, and an
  unknown name 0x80800002.
  - It drops the caller's auth id from the node. The last user unmounts the
    drive: 0 or 0x80010013 frees the node, and any other error restores the
    slot and is returned.
  - It then removes the overlay and the process node.
- **Process exit.** Exit runs the AppMgr teardown (0x81018470), which releases
  only that process's mounts and overlays.
- **Unmounted names.** A `td<h>` name outside the caller's overlays, or a
  `PD<h>d0` device with no drive, misses IoFileMgr's case-sensitive mount
  lookup: 0x80010013. Getstat still copies out a zeroed stat.
- **Nothing is created in advance.** No database, directory or mount result
  exists before the guest asks for it. SqliteVsh, livespace_db and SceShell
  create their own files.

### D40 — Console update token absent from tm0 (approved 2026-12-16)

SceShell asks `sceSblQafMgrIsAllowNpTest`. In SblSsMgr 3.74 (0x810008c4 ->
0x810007a4), bit 0 of QA flag byte 15 allows NP test. Otherwise the result is
`ksceSysrootUtMgrHasNpTestFlag() != 0`. That calls the hook SblPostSsMgr
installs at start (0x8100b6b4, before it reads any token), which returns its
flag byte 0x81013a62.

Only the token parser sets that byte (0x8100b2fe, 0x8100b312), and it also
sets the store flag byte 0x81013951 (0x8100b23c). `ksceSblUtMgrHasStoreFlag`
(0x8100b89c) returns that byte. VshBridge's `vshSblUtMgrHasStoreFlag`
(0x81001d44) first does the system-program check (0x80010058) and then returns
`HasStoreFlag() != 0`. The parser (0x8100b13c) runs only after a token is read
and verified (0x8100b706), so the token state below decides both flags. SblPostSsMgr
opens `tm0:utoken/utoken.dat` (0x8100b5d8):
- Any open error becomes 0x80010002.
- The caller (0x8100b6da -> 0x8100b70c) then frees its buffer and returns 0, so
  start continues with every UT flag still zero.
- tm0 is FAT16 on SdStor `vtrm` (IoFileMgr's mount table and safemode 0x812cca60). A console whose D14
  map declares `vtrm` absent has no tm0, so the open fails with 0x80010013. A
  mounted tm0 without the file fails with 0x80010002. Both leave the flag clear.

The maintainer declared the token absent for the virtual PCH-1000 retail
profile. `psvn.py run --tm0` (default `.local/consoles/pch-1000/tm0/`) reads
`files.txt`:
- The first line is `psvn-tm0-files 1`.
- Each further line is a unique relative path followed by `absent`, at most 16
  lines.
- Declaring files in a tm0 whose `vtrm` is declared absent is refused.
- The runtime form is `psvn-tm0 1`.

How the result is derived. Nothing hardcodes it: it is the QA bit or the
derived flag.
- A declared `utoken/utoken.dat`, or `utoken` itself, means the open fails, so
  the flag is clear.
- An undeclared token stops.
- No token is created, read or verified. A real token would need utoken_sm
  verification, which is not implemented. A later legitimate import would
  replace the declaration.

### D41 — Console system software version (approved 2026-12-17)

`sceKernelGetSystemSwVersion` (SceModulemgr 0x810086e4) copies in the size
word only. The kernel function 0x81003d10 accepts size 0x28 alone and returns
0x80020005 for any other size. It copies a 0x28-byte cache, filled once from
`ksceKernelSysrootGetSystemSwVersion` (sysroot+0x398):
- +0x00: the size;
- +0x04: `"%d.%02d"` of the BCD major and minor (top 16 bits), in 0x1c
  zeroed bytes;
- +0x20: the version word;
- +0x24: 0.

On hardware, SceSblUpdateMgr registers that callback. It reads Syscon NVS
record 1, and falls back to its own constant when the read fails.

The word is one value per logical console, shared by all processes. `psvn.py`
determines it in this order:
1. Authentic SNVS data imported from the console (`--snvs`). Its record
   decoding is not audited yet, so an import stops.
2. Otherwise, the version of the firmware PUP the console was converted from.
   The PUP is found through `inventory.json`'s `pup_sha256` and the catalog
   record, and its SHA-256 is re-verified. The header word (+0x10, low 32
   bits) must be BCD and agree with the PUP's version.txt (entry 0x100,
   through the same parser as `inspect`).
3. Anything else stops: the runtime faults on the call rather than assume a
   version.

The run gets `system-version.txt`, with the word, its source (`pup` or `snvs`)
and the firmware SHA-256. The runtime faults on a malformed record.

Nothing hardcodes a version: a newer converted PUP yields its own word without
any source change. SNVS contents and any other Syscon state are not fabricated.
A NULL buffer stops, because its copy-in error is not audited.

The D19 system-data installation has an independent version. For the logical
console, `sceSblUsGetSpkgInfo` type 0x17 uses the component version at SPKG +0x10
in `firmware/sa0-<sha256>/PSP2UPDAT.PUP`. The launcher verifies the PUP digest,
BCD release and version.txt and binds the record to the sibling `sa0` mount.
All parts must agree on component version and cover one contiguous range.
The twelve parts in the 3.73 data PUP report 0x01000010. Passing the PUP
release number instead triggers Shell error 0x80af0002 at 0x8140b8fe.
A missing source stops the query. Type 1 (os0) reports the system version: the
launcher requires the os0 SPKG of the firmware PUP to carry the same word.
Other package types remain unaudited.
This models the installed data revision at the HLE boundary. Hardware
UpdateMgr 3.74 also consults the eMMC partition map and Syscon record 3
(offset 8), whose physical contents are outside this model.

### D42 — Three virtual user cores (approved 2026-12-21)

Guest threads run on three virtual user cores, sharing one host thread
and one scheduler. Each core holds the highest-priority ready thread its
affinity allows. Among equal priorities, the thread that has waited longest
runs first, and new threads queue last. Ready threads beyond the cores wait.
The cores take turns, one dispatch budget at a time, in least-recently-run
order. Exclusive monitors are still cleared on every switch.

Thread creation keeps affinity bits 16-18 as cores 0-2. Zero allows all
three. ThreadMgr 3.74 0x8100114c lets some budgets, and a game's common
dialog threads, name core 3. A fourth virtual core serves the threads that
name it alone, such as a dialog's worker; a mask that also names other cores
runs only on them (the Shell uses 0xf0000). The greedy core assignment is
inferred. ThreadMgr keeps a run queue per core, and its migration rules are
not modelled. Signalling a lightweight condition only wakes its waiter, which then competes
for the mutex again, so the signaller can take the mutex first.

Reason: InitialSetup's ScePafJobDefault (priority 160) never ran while its
main thread (147) rendered without blocking, so Paf's fade never advanced.
Cost: ready threads share host time, so rendering slows while other cores
have work. Host threads per core were rejected: guest atomics and kernel
state would then need host synchronization.

### D43 — Offline-decrypted pd0 applications (approved 2026-12-21)

InitialSetup mounts `pd0:/app/NPXS10007` with `_sceAppMgrGameDataMount`.
That pre-install title is PFS ciphertext, except `sce_sys/param.sfo`
and `sce_sys/clearsign`. Its license in `pd0:license/app/NPXS10007` has
account ID 0, and its key is encrypted. The PFS key also needs the
console's security processor, so neither this repository nor the pinned
Vita3K importer can decrypt it.

The maintainer approved this boundary:
- The user decrypts the title with their own external tools and supplies
  the plaintext tree. It mirrors the original's relative paths.
- Preparation binds that tree to the original installation by path set,
  file sizes and the byte-identical plain `param.sfo`. It records both
  hash sets. This is identity metadata, not signature or entitlement
  verification.
- At run time the encrypted PFS mount is a read-only pass-through to the
  bound plaintext. AppMgr reads the license file and derives its name
  with NpDrm (0x8101984c); those steps, and every other branch of
  0x8101b4c0, follow the firmware as audited. The license's signature
  and key, which PfsMgr checks inside the mount, are not verified: the
  bound tree stands in for that result.
- The runtime never holds keys, a license decrypter or a PFS cipher.
  Without a bound tree, the mount still stops.

Reason: the guide-title mount is on InitialSetup's path to LiveArea.
Cost: the user must decrypt the title themselves.
Rejected alternatives:
- Failing the mount would invent a console state that differs from the
  declared installation.
- Keys or a decrypter in the runtime would break the execution policy.

### D44 — Offline package installation (requested 2026-12-22)

`import <pkg> --license work.bin` installs a DRM type 2 package on the PC
(`scripts/package_install.py`). It amends D43 for retail packages only: the
importer holds the content key in memory while it works. The runtime still has
no keys, license decrypter or PFS cipher, and pd0 titles still need D43.

- Constants and layouts come from the user's own 3.74 modules at run time:
  npdrm and pfsmgr, plus kprx_auth_sm from the matching PUP. Those routines are
  the audited specification. They are reimplemented here, not executed.
- Only the 512-byte license with a plain content key and the fixed offline
  account is accepted. A license bound to an account needs a console
  activation, which this project never creates. Neither the license signature
  nor an entitlement is verified.
- The item table digest, the `files.db` tree and every file sector are checked
  before anything is published. Publication is all-or-nothing.
- A program finds packaged names without regard to case, as in the package itself: the
  names of PCSF00438's `files.db` tree are in order only when compared in upper case.
- The tree keeps the console's paths under `<ux0>/app`, `patch`, `addcont` and
  `license`. Converted ELFs, the receipt and `sce_pfs` stay outside it, in
  `<ux0>.records`. No key is written there.
- `<ux0>/license` holds an unchanged copy of the user's license file.

An installed application prepares like any other image, with three rules from
3.74:
- ModuleMgr preloads `app0:sce_module/libc.suprx` and `libfios2.suprx` for a game
  program before the firmware copies (0x81003494). Other packaged modules wait
  for an open.
- ThreadMgr copies the main module's TLS template to each new thread
  (0x81006ee8).
- An unresolved weak import (attribute bit 3) does not stop a module start
  (0x81008db0), so its references keep their linked value.

Preparing an application that has a patch installed still stops: the overlay
order is not implemented.

### D45 — Virtual memory card per logical console (approved 2026-12-22)

`mcd virtual` in the D13 slot file puts a virtual card in the memory card slot.
`ux0:` is then a writable exFAT volume with D34's rules, kept in
`<console>/ux0` and shared by every process, the Shell included.
`--memory-card` selects its folder. `--memory-card-sectors` sets its size when it
is created (default 0x1000000 sectors, 8 GiB), a virtual value rather than a
measured card. `mcd empty` still means a console without a card.

- devctl 0x3001 on `ux0:` holds back 32 MiB of the free space (0x81009a66).
- AppMgr prepares `ux0:user/<account>/savedata/<title>` in a `_TMP` folder and
  renames it when complete. An interrupted creation is discarded at the next start.
- A `gd` program gets that folder as `savedata0:`, a D39 redirect drive of mode 5.
- The drive stores plain files. `sealedkey`, `param.sfo` and `sce_pfs` need console
  keys (D43) and are not created, so a card is not interchangeable with a real one.
- Save slots and `DataSave` write through AppMgr's order. A save that comes close to
  `SAVEDATA_MAX_SIZE` stops: the space the real drive's metadata takes is not modelled.
- `GetSaveDataInfo` (0x81020da0) reports an existing save, which the Shell asks for before
  a game starts again. The owner comes from the console's account and the used size is the
  estimate of the quota check, because `param.sfo` and the drive's own files are missing.
- The media ID sector (`sdstor0:xmc-lp-act-mediaid`) is `<console>/ux0.mediaid`. A
  new card has none (0x80800085), and the Shell then has AppMgr generate one.
- AppDataMount 0x64, 0x69 and 0x6d mount `ux0:picture`, `ux0:music` and `ux0:video`
  as `photo0:`, `music0:` and `video0:` (mode 0x16). WorkDirMount 0xca mounts
  `ux0:pspemu` as `ms0:` (mode 0x15) for the programs ACMgr lists (0x81001001).
- The other raw card partitions, and an update of a save that keeps its own `param.sfo`
  (AppMgr 0x81017c74), still stop.

### D46 — Games launched by the original Shell (approved 2026-12-22)

Services such as NP and the dialogs are answered by the original SceShellSvc
server. A game that needs them is prepared with the original Shell
(`--linked-application`) and launched by it through AppMgr LaunchAppByPath4.

- `ur0_volume.py install` places the imported package (D44) on the virtual card
  (D45): `ux0:app/<title>`, `ux0:license/app/<title>` and `ux0:appmeta/<title>`.
  File data is hard-linked and copied on the first write.
- The Shell finds the game through its own database rebuild. An installation removes the
  card's `id.dat`, so that the next start sees another card and registers its games again.
- The other programs in the root of the package, those that export process parameters, are
  prepared with it. AppMgr LoadExec (3.74 0x8100f97c) ends the caller and starts one of
  them, with its arguments, in the same application entry.
- The package is mounted as `app0:` of the game's process, a D39 redirect drive of
  mode 2. It is read-only; `sce_sys` still stops for applications.
- A license file must exist, and AppMgr reads only its plain header. Its signature,
  account and key are not checked, and the key field stays zero.
- Trophy data mounts are D39 redirect drives of mode 6 under the account's folder.
- Patches, add-on content and retail LiveArea contents still stop.

### D47 — ATRAC9 decoding with LibAtrac9 (approved 2026-12-23)

`src/audiodec.cpp` implements the SceAvcodec 3.74 system calls behind SceAudiodec for
ATRAC9: library, create, decode, clear and delete. The codec processor's work is done
by the pinned MIT LibAtrac9 decoder.

- Decoders belong to the calling game process. Handles, limits, the table of accepted
  configurations and the errors follow the kernel module.
- One call decodes one frame; the last frame of a superframe also takes its padding.
- Other codecs and multi-frame calls stop; AAC is D48. A damaged frame
  stops when the decoder reports it, because the codec processor's error codes are not
  known. LibAtrac9 does not check every field, so damaged data can also read out of bounds.

`src/ngs.cpp` is the mixer of SceNgs 3.74, whose own processing runs on the codec processor.
Handles, sizes, parameter blocks, checks and errors follow the original library, and its
player, envelope, mixer and output values were compared with that library's own code.
Reverb, compressor, filter design and curved envelope segments follow the documented meaning
of their parameters, not the original arithmetic. The generator, pitch shift and delay
modules stop. So does ATRAC9 data that D47 does not decode.

### D48 — H.264 with OpenH264 and AAC with libxaac (approved 2026-12-23)

`src/videodec.cpp` implements the SceAvcodec 3.74 system calls behind SceVideodec and
SceAvcdec, and the codec memory calls of SceCodecEngineWrapper. `src/audiodec.cpp` adds
AAC decoders in caller memory. The original SceAvPlayer library plays films on top of
them. The codec processor's work is done by two pinned portable decoders, built from
source without assembly on every host: OpenH264 (BSD-2-Clause) and libxaac (Apache-2.0).

- Both carry a small own patch, kept beside them and pinned in `deps.lock.json`. With it,
  all 43 films of PCSB00503 decode to the same pictures as the Windows decoder, and their
  172 AAC tracks to samples within 7/32768 of it.
- Library, decoder and picture checks follow the kernel module. The frame memory size is
  asked of the codec processor on the console, so here it is inferred.
- A picture is handed out as soon as its display order is known.
- Codec memory stays mapped, while the console takes it from the process.
- MPEG-4 video, scaled pictures, picture formats other than two-plane 4:2:0, ADTS and SBR
  stop. So does a damaged unit, because the codec's error codes are not known.
- GXM samples YUV420P2 textures: each plane is filtered, then converted with the
  context's profile. The hardware's coefficients and rounding are not verified.

### D49 — GXM drawing on Vulkan (approved 2026-12-23)

`src/gxm_vulkan.cpp` draws SceGxm scenes with Vulkan 1.3 on Windows and Linux, and on macOS
through MoltenVK. It is the acceleration that D3 announced, not a second GXM:
`gxm_render.cpp` still owns the state, checks every draw and describes it, and rasterises it
itself when the GPU renderer declines it. A session uses it when the host has a usable device;
`--renderer software` or `vulkan` names one. The software renderer stays the reference.

- No effect is replaced. `scripts/spirv.py` turns the program that `usse.py` lowered into
  SPIR-V offline, next to its C++ form. The session compiles no shader language.
- Guest memory stays the home of every surface. An image drawn on the GPU marks its pages
  newer, and `Machine::ptr` brings them back before anyone else reads or writes them. Pages
  behind a texture are watched, so a write makes its image stale. A stored depth surface
  stays on the GPU for the scene that loads it or the texture that shows it; S8D24 depth is
  rounded to its 24 bits there. D16 is rounded to 16 bits for a texture, but a scene loads it
  from guest memory.
- One host helper thread, no guest core, records and submits the driver commands in the order of
  the draws, and copies their vertices and indices as the GPU would read them: before the end of
  the scene, a mid-scene flush, an unmap or the end of the process returns.
- Declined draws move the scene's samples, depth and stencil to the host and finish there:
  programs without a SPIR-V form, native color programs, two inputs routed to one output.
  `session.txt` counts them and names the first reason.
- Differences from the software renderer: F32 instead of double arithmetic, the host's
  filtering, edge and level-of-detail rules, seamless cube maps, and YUV pictures converted
  before they are filtered. A GPU cannot stop the session, so an unaudited value (NaN,
  infinity) follows IEEE there; rerun with the software renderer to look for one.

### D50 — Desktop launcher (requested 2026-12-24)

`launcher/` is boundary 1: a Qt 6 Quick program, adapted from psp-native's launcher (same
owner and license). It keeps a library of references and runs one job at a time. It links no
runtime code and draws no Vita screen; the home screen is the original Shell in the session
window. Builds without Qt 6 leave it out, and nothing else depends on it.

- `scripts/session.py` is its only backend and works alone from a command line. It reports
  the firmware, consoles, tools and prepared code as JSON, identifies files, installs a
  package (D44) and places it on a card (D46), and prepares and starts the Shell with one
  installed game, or a homebrew. All of it goes through `psvn.py`, so every check stays there.
  Its `setup` command does the first setup (D51).
- `scripts/shell_374.json` names the modules and entry points of the Shell of firmware 3.74.
  They are addresses and paths, bound to that firmware's inventory hash.
- Without a choice, the console is the one whose card holds the game. Only `setup` creates a
  console. An existing one is never repaired, replaced or changed to make a game fit.
- `Ready` compares the identity of the project's tools with the one in the artifact's receipt.
  Starting still verifies every input and the executable.
- `--seconds 0` lets a session last until its window closes or the software ends. The limit of
  300 seconds stays for timed runs. Closing from the launcher closes the session window, so
  the console state is written; the process is only ended by force after 20 seconds.
- The launcher, preparation and sessions share one code for Windows, Linux and macOS (D52).

### D51 — First setup from the user's own files (requested 2026-12-24)

`session.py setup`, also a page of the launcher, takes a checkout without local state to a
console that can start. `scripts/firmware_setup.py` does the work, and steps already done are
never repeated.

- The user brings two PUPs: the full 3.74 update, pinned by the SHA-256 the Shell's entry
  points belong to, and the `sa0` system data. The launcher links to Sony's files and does not
  fetch them. It keeps copies under `firmware/`, because D41 verifies them again.
- A third PUP, with the `pd0` preinstalled data, is optional. Only its `data/`, the system
  music, is extracted, since Welcome Park needs D43. A console created without it declares
  `pidata` absent (D14): the original InitialSetup and home screen run, without that music.
- A partition is the joined payload of its SPKG parts, a FAT16 image, or exFAT for `pd0`, that
  this module reads itself. Decryption stays in the external tools pinned by
  `firmware_inventory.py`, which install by themselves (D52); keys never enter this project.
- The extraction matches the earlier one by Vita3K in every file that one produced, and has 316
  files under `icudt40l` that it had left out. The `vs0_tarpatch` package, with files for some
  models such as the panorama camera modules, is not applied.
- A new console is a virtual PCH-1000 with an empty memory card. It declares absent the parts
  that D12, D14 and D40 declare absent for the project's own profiles. No factory data is made
  up. Its ConsoleId is the model followed by the word `VIRTUAL`, and its OpenPSID is random.
  Both belong to that console alone. Its first session runs the original initial setup.
- The NID database of vita-headers is part of the checkout, so preparation needs no VitaSDK.

### D52 — Self-installed tools and one host layer (requested 2026-12-24)

The user brings firmware and games; everything else installs by itself, in the same way on
every system. `scripts/toolchain.json` pins one official package of each tool per system by
address, size and SHA-256. `scripts/toolchain.py` unpacks them under `.local/tools`: no
installer, administrator rights or change to the system.

- LLVM 23.1.7, the version of x360-native, compiles the runtime, the translator and every
  prepared unit. It has no C++ library of its own on Windows, so Zig 0.17.1 supplies the C and
  C++ libraries and links. This replaces Visual C++ and the Windows SDK. LLVM publishes no
  macOS build that fits; Zig's own Clang compiles there. Of LLVM only the compiler and its
  headers are kept (150 MB of about 4 GB).
- Bodies are compiled with `-O2`. On one LEGO unit LLVM took 12.9 s and Zig 19.5 s; `-O1` took
  11.2 s, but its code ran about 14% slower in a small integer, memory and VFP loop.
- The runtime and the translator are built from the checkout's sources into `.local/native`,
  named by the hash of their inputs, and again when those change. CMake keeps building the same
  sources for the tests; a repository test compares both lists.
- Any controller SDL knows plays the buttons by position, and both of its trigger pairs are L
  and R. SDL gives one stick position, so the two calibrations of Ctrl 3.74 (modes 1 and 2)
  report the same values, as with the oldest sample formats. A tenth of the travel is rest.
- `src/host.cpp` is the only window, input and audio code. It loads SDL2 2.32.10 (zlib) at run
  time from beside the prepared program. It also holds the short waits of an idle
  session: covered windows of Windows 11 lose the 1 ms timer period, so they use a high-resolution timer.
- The launcher needs Python 3.11 or newer. Without one it downloads the pinned
  python-build-standalone release itself, then has `session.py setup` install the rest at its
  first start. Firmware files given meanwhile are converted afterwards.
- C++ libraries count file times from different years. A console's metadata always uses 100 ns
  units since 1601, so a console and its card move between systems.
- Paths are sorted in one case-insensitive order, because module addresses follow it.
- C libraries differ in details the guest can see: that of Zig on Windows drops the raised
  floating-point flags when the rounding changes, so x64 code changes MXCSR itself.
- There is no pinned SDL2 for Windows ARM64 yet, so games are refused there.

### D53 — Console models (requested 2026-12-29)

A console's `model.txt` names its hardware model, `pch-1000`, `pch-2000` or `vte-1000` (PlayStation TV); without the
file it is a PCH-1000. `session.py create-console MODEL` and the launcher's Console page create one. The model is fixed
when the console is created, and prepared code does not depend on it.

- KBL 3.74 (0x4002145e) maps hardware board byte 0x80 to `model_info` 0x10200 and 0x82 to 0x10220. Both share
  the PCH-1000's capability mask 0x604. The `pch-2000` profile is the 0x80 board, which keeps the motion sensor
  path of the PCH-1000 (SceMotion 0x81003ca4); no source here ties a board byte to a retail model number.
- Hardware flags 0 and 3 load `lcd.skprx` instead of `oled.skprx` (psp2bootconfig 0x8100009a). Flag 3 also swaps
  the display heads, so the profile sets flag 0 alone (inferred). Guest programs see capability 8, not 7.
- Touch, AVConfig, Bluetooth, controller ports, power modes and HDMI take the same branches on both models.
  VshBridge 0x810008ba leaves mode 0 of the PS button LED as given from board 0x80 on.
- The internal memory card (hardware-info bit 4) is the eMMC partition `userext`, which only a PCH-1000 declares
  absent (D14). SceShell opens it and the inserted card without reading them, and keeps `ux0:` on the card
  whenever one is inserted (0x811c8e92). A new console has a virtual card (D45), so that is its settled state.
  Without a card, `ux0:` would be the internal one: that stops, as does reading the raw partition.
- The internal card is formatted and empty. DbRecovery mounts it as `imc0:` (mount point 0xd00, 0x8100ccb6) at each
  start to read its `id.dat`, and unmounts it. Copying content to or from it is not implemented.
- The virtual ConsoleId and region are those of D51 for every model. LCD color is not simulated.

The `vte-1000` profile is board byte 0x70 (`model_info` 0x20100, capability mask 0x1232), the first of the boards that
Sysmem 0x8101f2bc calls a genuine Dolce. Again no source here ties the byte to a retail number. What it changes:

- `psp2config_dolce` loads the dummy touch, motion and camera drivers and adds ds3, usbaudio and umass. The dummies give
  the fixed answers of an untouched panel and a still, uncalibrated sensor, so the host's mouse does nothing.
- The host's controls are a wired, charged DualShock 4 on port 1 (declared). SceDs3 0x81002ca0 reports no built-in
  controls; ports 0 and 1 read the same buttons and ports 2 to 4 are empty. L2, R2, L3, R3 and the touch pad are not
  passed on.
- Display 0x810019e2 makes head 1, HDMI, the default one, and the host window shows that head. Programs other than games
  may use frame buffers up to 1920×1088 (0x8100417c).
- No television is described, because its EDID would be invented: AVConfig 0x81004954 then has no monitor information,
  resolutions are accepted without effect, and there are no CEC events. The picture therefore stays 960×544. The HDMI
  head reports itself off (0xc0290009), and the picture scale is only kept.
- The Shell turns a controller into a finger and hands it to touch_dummy (`_vshTouchSetTouchEmulationData`, 0x81002b2c),
  which serves it as a contact. One finger on the front panel is implemented; more, or the rear panel, stop.
- Only this Shell copies `vs0:data/internal/launch/list_launch_teleport.dat`, a signed package of type 27, and opens it
  with SceSblUpdateMgr. The launcher decrypts it with the setup tools, and the runtime, which holds no keys, returns that
  text for exactly this file. Any other package stops.
- `tm0:teleport` holds a newer list the Shell saved, and `force.dat` makes it drop that copy. At start the Shell only
  looks for `force.dat` (0x810a7178). tm0 is mounted like vd0 (D37) and formatted with the same 4 KiB clusters. `tm0/volume` holds a virtual 32 MiB volume beside the D40 declarations. Its other directories hold tokens,
  activation and pairing data that the volume does not have, so any path outside `tm0:teleport` stops.
- RegMgr 0x810021f0 applies `[REG-BAS_D`, and the registry runs in mode 4. AVConfig 0x81001708 takes the dimming time from
  the registry. Power 0x81005af6 adds the mode 0x10880.
- It has the internal memory card of the PCH-2000, with the same limits.

### Named kernel objects

`__sceKernelCreateLwMutex` (core 0x81022330) checks the name after the
work-area, attribute, option and count checks:
- a NULL name returns 0x80020006;
- otherwise it copies 0x20 bytes into obj+0x40 and clears obj+0x5f.

Longer names (np_manager uses a 37-character one) are therefore truncated to 31
characters, and empty names are kept.

ThreadMgr 3.74 condition variables are bound to a mutex.

**Create** (`_sceKernelCreateCond` 0x8102aacc -> 0x810200c4) checks, in order:
- name NULL: 0x80020006;
- an invalid mutex UID: 0xC0028141;
- user attributes outside 0x2080: 0x8002000E;
- option size above 4: 0x8002000B;
- 2048 conds per process: 0xC002450D.

Attribute 0x2000 queues waiters by priority, then by arrival; otherwise by
arrival only.

**Wait** (0x8101fab4) fixes the deadline first. It then releases one level of
the mutex (0x8100ee78); a mutex that reaches zero goes to its head waiter.
- Woken by a signal (0) or by the timeout (0x80028005), the thread takes the
  mutex back with count 1 (0x8100ec00), under the same rule as Lock.
- If it cannot take the mutex, it queues for it with no timeout and returns once
  the mutex is handed to it.
- The time left is recorded at the signal.

**Signal, SignalAll and SignalTo** never check the mutex:
- Signal wakes the queue head, and SignalAll every waiter; with no waiter both
  return 0.
- SignalTo checks thread 0 and the caller (0x80028022) and unknown threads
  (0xC0028021).

**Stops.** The following stop because they are not modelled:
- a SignalTo target that is not waiting (its result depends on the process SDK
  version);
- openable conds;
- waits by a non-owner of the mutex;
- zero timeouts;
- deleting a cond with waiters, or a mutex with bound conds.

ThreadMgr 3.74 opens objects by name through SysMem's published dictionary
(0x81002708). Only objects created with attribute 0x80 are published there, and
any process may open them.

The name copy (0x8102c478) reads at most 32 bytes:
- a null name is 0x80020006;
- no terminator within 32 bytes is 0xc0024002;
- an absent or unpublished name is 0x8002450a.

`_sceKernelCreateMutex` (0x8102a8c4, core 0x8100e018) checks, in order:
1. the 8-byte option copy `{size, ceiling}`;
2. the name, using the raw attributes (0x80020006; 0xc0024002 for a published
   name with no terminator in 32 bytes);
3. the user attribute mask 0x2086 (0x8002000e);
4. the option size, at most 8 (0x8002000b);
5. a ceiling without options (0x80020005);
6. the initial count (0x8002000f);
7. the per-process limits, 256 published and 2048 others (0xc002450d).

Attribute 0x80 publishes the name. Priority-ceiling mutexes stop.
`sceKernelOpenMutex` (0x8102d670) and `sceKernelCloseMutex` (0x8102c350) have
the semaphore shape.

`_sceKernelLockMutex` (0x8102a918, core 0x8100d79c) and `sceKernelUnlockMutex`
(0x8102d81c, 0x8100e6cc) wait like semaphores:
- The timeout word is copied in first and written back on every exit.
- A count of 0 or less, or above 1 on a non-recursive mutex, is 0x8002000f, checked
  before ownership. The owner adds to a recursive count (0x80028143 on overflow).
- The caller takes an unowned mutex when nobody waits, or under attribute 0x2000
  when it strictly outranks the head waiter. Otherwise it queues with its count.
- The queue position is fixed on entry: by priority then arrival with 0x2000,
  arrival otherwise (0x810100f8).
- Unlock to zero hands the mutex straight to the head waiter, with that waiter's
  count. It wakes with 0, and a timed waiter gets the time left.
- Expiry returns 0x80028005 with no time left; the rescan (0x8100d754) then
  hands an unowned mutex to the head waiter.
- No waiter raises the owner's priority.

Relocking an owned non-recursive mutex, unlocking by a non-owner and over-release
take 0x8002 or 0xc002 error forms by a TPIDRURO bit not audited, so they stop.
Exiting threads release their mutexes (0x8100dda0); that is not implemented, and
waiting on an exited owner stops. CB locks stop as unimplemented imports.

`sceKernelOpenMsgPipe` (0x81016340), `sceKernelOpenSema` (0x8102d468) and
`sceKernelOpenEventFlag` (0x8102d1a8) check:
- the exact class: another published class is 0x80024508 for a pipe and
  0x80028002 for a semaphore;
- the open count: 0x8002450c from 0xf0 when the creator set no limit.

They then return a new handle (PUID flag 0x80000) of the same object.
- Creation accepts no options, so the creator's ACMgr requirement never applies.
- `sceKernelCloseMsgPipe` (0x8102bfe0), `sceKernelCloseSema` (0x8102c2bc) and
  `sceKernelCloseEventFlag` (0x8102c228) release such a handle and drop the open count. Closing any other handle stops.
- Deleting or querying an object through, or while it has, opened handles stops.

`sceKernelGetMsgPipeCreatorId` (0x8102db04) takes a name, not a handle. It
returns obj+0x64, which CreateMsgPipe (0x8101604c) sets to the creating
process id.

`sceKernelRegisterProcessTerminationCallback` and its unregister counterpart
(ProcessMgr 0x81006b18 / 0x81006b24 -> 0x81000d44) check, in order:
1. pid and callback: zero is 0x80020005;
2. the process: unknown is 0x80029001;
3. the callback class: wrong is 0x80020005.

Registration pushes onto the target's list, with no permission, duplicate or
count check. Unregistration removes the first match, or returns 0x80029005 when
there is none. The process destructor (0x810011c0) notifies each callback with
the pid, newest first and before AppMgr's final event.

Path4 accepts system applications of class 0, such as Settings. An application takes
its launch strings one at a time with `_sceAppMgrGetAppParam` (0x81012324), oldest
first, and gets 0x80802015 when none is left.

An application process may call only the services in the child allow list and open
files only on vs0, sa0, pd0 and ur0. Anything else stops by name.

A started Path4 application ends by itself (`sceKernelExitProcess`) or through
`sceAppMgrDestroyAppByName` / `ByAppId` (AppMgr 0x8100fdd0, 0x8100fe64):
- The request returns the foreground to the Shell, marks the slot stopped
  (0x810014f4) and queues Shell event 3 (requested), plus 0x12 unless the
  application was suspended.
- ProcessMgr works asynchronously, so the scheduler ends the process outside
  any native batch: sockets, mounts, threads, the objects the pid created, its
  handles, audio ports and display planes, then its address space.
- The destroyed process publishes event 4 and frees the slot (0x81000860,
  0x8100aa10). A caller in another process then resumes.

- ScePower's exit and kill handlers return the pid's suspend locks (0x810025a4).
- IoFileMgr's handlers (0x810002c4, 0x81000354) run before AppMgr's: every descriptor left
  open gets the ordinary close (0x8100b080), and only then are the drives unmounted.
- A published object that another process has open outlives its creator until the
  last close, because delete and close are the same kscePUIDClose (0x8102c2bc).
  Opening such an object by name again stops.

Anything whose fate is not audited stops the run: a mutex held by a dead thread
that another process uses, a thread another process waits for, timers.

Application switching. `sceAppMgrDeactivateApp` (AppMgr 0x8100e5e0) gives the
input to the Shell at once. `sceAppMgrActivateApp` (0x8100e764) selects the
application again. Both leave the process to the ProcessMgr worker:
- Five milliseconds later the drivers are asked (0x81002248). A shared
  framebuffer client that is drawing postpones the answer. Then its turn is
  withdrawn, all threads of the process stop and its clock stands still.
- The resume (0x81003d70) returns the client to idle, sends the application
  event 0x10000003 and rebases the process clock. Timeouts of its waits keep running.
- The base plane has a separate owner (AppMgr +0x144). Activation sets it, and it stays
  with the application until `_sceAppMgrSetBackRenderPortOwner` or the process end.
- A process without the input still gets controller samples: bit 0x10000
  (intercepted) and no keys (SceCtrl 0x810040cc).

Pausing process timers is not implemented: no audited child may create one.

`_sceKernelGetThreadInfo` (ThreadMgr 0x810059cc) covers only the calling
thread. Its run clock and switch counters are measured by the scheduler
(host time, D11), not estimates of the console's values.

Timed semaphore waits (`_sceKernelWaitSema` 0x8102a710, core 0x81011bc0):
- The timeout is copied in before every other check and written back on every
  exit. It stays unchanged unless the wait blocked.
- A take that fits succeeds even with a zero timeout.
- Otherwise the deadline is system time plus the timeout, in microseconds
  (0x8101ade0).
- A grant writes back the time left (0x8101b032).
- Expiry (0x81010790) writes 0 and returns 0x80028005, removes the waiter from
  the queue and rescans it, granting the waiters behind it that now fit
  (0x81011944).
- A callback notify writes back the time left, and the re-entered wait keeps the
  same deadline.
- For semaphores and mutexes, a deadline equal to the current time expires
  immediately at compiled SDK 0x02100000 or later (ThreadMgr 0x8101ae88).
  Sysroot 0xCAE820B2 reads the calling process's SDK, copied by ModuleMgr from
  the main PSP2 parameter at load. A missing SDK or the earlier timer path
  still stops. An immediate take that fits needs no SDK lookup.

Timed event flag waits (`_sceKernelWaitEventFlag` 0x8102a39c, core 0x8100f0e4)
use the same deadline and write-back scheme:
- A wake by `SetEventFlag` writes the time left.
- Expiry writes 0, stores the pattern at expiry in the output (wake hook
  0x8100ef70) and returns 0x80028005, with no rescan.
- Deletion reports the pattern at deletion (destructor 0x8100efc4) and the time
  left. `_sceKernelCancelEventFlag` (core 0x8100fd04) sets the pattern, ends the waits
  the same way with 0x80028007 and reports their number.
- A deadline already reached when the wait would block (a zero timeout, or time spent in
  a callback) follows the semaphore rule. It reports the pattern and, on a single-waiter
  flag, leaves the thread as its owner until the thread ends (0x8101041e, 0x8100f584).

CreateMsgPipe (core 0x81015d10) accepts user attributes within 0x98f
(0x81015d52); other bits return 0x8002000e. The attributes live only in
obj[0x20]:
- 0x01 and 0x02 order the sender and receiver queues;
- 0x80 publishes the name;
- 0x100 auto-clears kernel event bits for event-API waiters;
- nothing in ThreadMgr reads 0x04 or 0x08.

SceNetCtl's `SceNetAdhocAuthMbx` (0x10c, 0x200 bytes) is therefore an ordinary
FIFO page-sized ring that cannot be opened by name. GetMsgPipeInfo on an
unpublished pipe stops: its attributes may gain 0x4000 from the creating thread
(thread[0xa8] bit 14), which is not audited.

Message pipes are byte rings (obj+0x38), with no message boundaries. The vector
syscalls (Send 0x8102ac94, TrySend 0x8102ad2c, TryReceive 0x8102ae0c) check, in
order:
1. the 16-byte option copy;
2. the handle (0xc0028221);
3. the vector (0x80020006), the count (0x8002000f) and the mode (0x80020010);
4. each entry's address (0x80020006), and its size and the running total against
   the capacity (0x8002000b).

Transfers:
- WAIT_ALL (bit 0) moves everything or nothing; ASAP moves what fits.
- Receive bit 0x100 peeks without consuming.
- A try call that moves nothing returns 0x80028222 (full) or 0x80028223 (empty).
- The moved count is written to the result pointer.

A blocking receive (0x8102ad74, core 0x8101456c) allows modes 0x111. It
behaves as follows:
- It first drains the ring into its vectors, even under WAIT_ALL, and writes the
  received count.
- It returns 0 once WAIT_ALL is complete, or as soon as ASAP has any data.
- Otherwise it queues, in arrival order or by priority with attribute 0x2.

A sender (core 0x81013dfc) serves the queued receivers first, in order:
- It copies straight into their vectors and updates each receiver's count.
- A WAIT_ALL receiver that is still short stays queued; the other receivers wake
  with 0.
- Only the remainder goes into the ring, so the ring is empty while receivers
  wait.

A receive that times out returns 0x80028005 with no time left, and keeps what it
already received.

`_sceKernelReceiveMsgPipeVectorCB` (0x8102adc0, body 0x8101533c with cb=1)
behaves the same, with callbacks:
- It runs the thread's pending callbacks first. Their return re-enters the call
  with the PC on the stub.
- A callback notification takes a queued receiver off the queue (0x800280a2)
  and writes the time left. The receiver runs its callbacks and re-enters
  against the same absolute deadline.
- A receiver that was already partly served when notified stops, because the
  dequeue hook 0x81013c30 is not modelled.

The following stop because they are not modelled:
- a blocking send that cannot complete (queued senders);
- a queued peeking receiver;
- a higher-priority receiver passing an unserved queued one;
- a zero timeout;
- deleting a pipe with receivers waiting;
- the asynchronous mode 0x10.

### Shared runtime execution

How a service call is dispatched. `Machine::service_call` resolves bindings
first, then the import at the PC, keeping its library and NID identity. It
copies the D39 user paths and resolves them through FIOS once. It then offers
the call to nine service groups, in the original branch order:
1. modules;
2. ThreadMgr objects;
3. ThreadMgr scheduling;
4. profile;
5. network;
6. application launches;
7. AppMgr and RegMgr;
8. libkernel and I/O;
9. process and devices.

Each group is a contiguous segment of the former single chain, moved verbatim.
Branches that share an import name with extra conditions (`sceIoOpen`, for
example) therefore keep their precedence. A group returns false when none of its
branches matches, and the call then stops as an unimplemented import.

A handled call ends in exactly one of these ways:
- it leaves `result` for the shared epilogue, which writes r0 and returns to LR;
- it sets `service_redirected` after `finish_service`, a wait or thread switch
  that parks the PC on the import stub, or a guest callback (`call_guest`); the
  epilogue then leaves PC, LR and the registers untouched;
- it faults.

Only `service_call` runs the epilogue. Keeping each group's chain short keeps
MSVC below its block-nesting limit (C1061).

The Windows runtime executes two unchanged VitaSDK homebrews through offline
native C++ generated from their original ARM/Thumb instructions. It owns one
application thread and separate dependency-initialization threads, memory regions,
module identities/imports/native export bindings, per-thread TLS, uncontended
mutex state, display, raw audio and controls. Generated execution dispatches by
prepared PC/mode to static native statements. Before each instruction it asks whether the PC is an import
or binding stub; a bitmap of the 4 KiB pages that hold one answers most queries without a map lookup, and
guest memory accesses try the last regions used before scanning every mapping. Neither changes behavior.
The stop evidence records host time per served import, drawing and idle scheduling; they are diagnostics,
not guest time. The runtime contains no decoder,
compiler or interpreter/JIT fallback. Unknown instructions, imports, addresses
and protected executable writes stop with local evidence. The emitter is own code;
only the pinned MIT decoder is adopted from vitarecomp.

Original 3.74 SceLibKernel initializes and executes in that same runtime with
both homebrews. Its SCE relocations are applied offline, then exact library/symbol
NIDs bind imports to prepared original exports. No firmware code is replaced at
specific addresses. TPIDRURO, the observed TLS layout, exclusive accesses and
barriers now have shared implementations and focused regressions.

Prepared modules receive UIDs from the shared kernel handle namespace.
sceKernelGetModuleList enumerates those registrations with the observed 3.74
load-class filters, count-query behavior and capacity truncation; ELF attributes
are not substituted for loader flags. Direct preparation currently loads modules
with flags zero. The original SceLibKernel process-exit path therefore observes
an empty 0x80 class, while ordinary enumeration returns actual module UIDs.
Guest exit is recorded separately from bounded-session termination, and its status
propagates to the host process result. Immediate null-framebuffer disable and
uncontended lwmutex deletion now allow both unchanged samples to finish cleanup.
This does not implement dynamic load/unload, module-info queries or shell return.

Message-pipe objects belong to the same Machine through a private KernelObjects
representation; they do not introduce another runtime or kernel owner. The observed
3.74 packed create-with-LR ABI, page-rounded kernel buffer allocation, UID registration,
complete info layout and deletion are implemented. Unsupported options, memory
types, partial info layouts and duplicate published names stop. Message transfer,
open/close handle lifetime and waiter scheduling remain unimplemented.

Semaphore creation also accepts the observed 3.74 packed maximum/options block
and openable attributes. Event flags register their actual initial/current pattern,
set by OR, clear by AND with the supplied keep mask, expose the complete info
layout and delete the registered object. Untimed event waits use scheduler
queues, returning the matched pattern before clearing bits. Published-name
handle aliases, callback-enabled waits, timeouts and cancellation still stop.
User UID errors retain the observed Threadmgr PUID error prefixes.

Threads have registered process ownership. Direct entry creates a process without
an AppMgr launch context. The audited raw status query for that calling process
returns NOT_FOUND and copies the original zero status block; a registered context
or named/permission-dependent query stops until its lifecycle/layout is supported.
No successful application status or IPC connection is invented.

Registry integer state can be initialized from an offline manifest derived from
the user's original registry.db0 and RegMgr parameter tables. Decoder keys remain
local and must be corroborated in the supplied original module. Preparation and
launch recompute the parsed values and verify source hashes; generated artifacts
contain the checked values, not keys. Only integer defaults that agree across
all supplied region/model/debug overlays are admitted without further context.
Missing, noninteger or context-dependent settings stop when requested; setters
and persistent user-registry overrides remain unimplemented. Bootstrap cannot
overwrite a setting or inject configuration after guest threads exist.

Process classification uses the original SELF AuthID, independently of its memory
budget class. Game and non-game queries reproduce the separate ACMgr predicates;
they are not complements. `--firmware-inventory` binds the converted root ELF to
the original SELF by path and hashes. Its encrypted optional capability record is
read offline using the same byte-verified external preparation tools. Both
capability and attribute bitsets are required and identity-bound in the receipt;
the runtime gets those permission bytes, never keys or a decrypter. VSH model queries check
the original system-program capability bit and retain the permission error.
This is metadata preparation, not signature authentication or entitlement success.

The initial D6 virtual model uses `model_info` 0x10100 and an original OLED panel
with no alternate-panel/connector flag. Model getters read the shared high half;
the audited KBL 3.74 model-capability mask combines the model base with panel flags.
The secondary hardware flag for capability 13 remains unknown and stops explicitly.
Other models cannot inherit this mask. This limited descriptor does not establish
physical reset, full boot parameters, panel-driver execution or host device readiness.
SblSsMgr 3.74 caches the 16-byte OpenPSID from KBL +0x70 at 0x81003100.
The ConsoleId (0x81003440) comes from a secure module instead.
The launcher accepts private `--open-psid` and `--console-id` files under `.local`
for this console.
All its processes read the same bytes. A missing file option leaves the identity
unspecified and stops a valid query. A session has no generation, IdStorage fallback
or writeback; only the first setup gives a new console a virtual identity (D51). Keep offline virtual test identities separate from real imports.

Keys inside the console's secure modules are never available here (D43).
`_vshSblSsDecryptWithPortability` keeps the original argument checks and the
unkeyed type 0. For key types 1-20 the secure module never starts, so the call
fails with SblSmComm's 0x800f0016 and returns the size with zeroed data; the
session receipt counts these as `secure_key_refusals`. SceShell asks for it while
signing the network clock request (`SceNpUpdateClock`), which it starts because
the network tick is invalid (D11).

The profile is retail, with all KBL DIP-switch and QA flags initially clear.
VshBridge 3.74 reads Syscon hardware-info bits 1 (WWAN) and 7 (IDU kiosk).
Both are clear on the retail [Wi-Fi PCH-1000](https://sonyinteractive.com/en/press-releases/2011/playstationvita-available-in-japan-on-december-17-2011/).
The PCH-1100 cellular variant needs its own descriptor. SblPostSsMgr 3.74 caches DIP
switch 98 as the PM current mode. The audited
3.74 Dolce query retains the VSH capability check and reads SDK DIP 152 as its
development override; an unknown product profile stops instead of inheriting the
PCH-1000 result. This does not emulate a development kit or validate its boot path.

Positive non-callback DelayThread requests suspend the actual guest thread until
its deadline, with the observed 200-microsecond minimum. The shared dispatcher
selects ready work by priority and rotates equals at bounded instruction quanta.
An initializer remains pending through its waits and completes only after its
original return/exit. Zero-delay and callback variants remain unsupported. This
scheduler delivers timer notifications to the registering callback's thread,
including CB semaphore wakeups. Repeats advance from the previous expiry
with a 200-microsecond minimum. Timer waits, multicore interrupt delivery and
hardware timing are not certified.
The uninitialized motion device reports not-ready; its observed failure state
retains the firmware error. Sampling/calibration and a physical sensor adapter
remain unimplemented, so no initialized sensor data is fabricated.

The process budget descriptor class is explicit run context (`--process-budget`
`full-game`, `other` or the default `unspecified`). The observed Processmgr 3.74
IsGameBudget contract compares the current descriptor to the built-in full-game
descriptor; unknown context stops. The original shell uses `other`, without a
title-name check or a second runtime. This classification does not establish the
descriptor's memory reservations or other budget fields; those contracts remain
unimplemented. The class is recorded in local stop/session evidence and is not
an offline specialization assumption.

This is not a complete Vita kernel: process isolation, preemptive scheduling/multicore,
interrupts, complete exclusive-monitor/coherence behavior, module generations,
remaining relocation forms, static TLS provider binding
and lifecycle remain required. Host time and bounded initial memory pools are
implementation limits, not hardware conformance evidence. Unsupported memory
types/options, contended synchronization and unimplemented FP paths stop.

The user's 3.74 PUP was extracted locally with a pinned external Vita3K CLI, then
original SELF modules were converted offline with pinned MIT sceutils. Extracted
originals and derivatives remain ignored. This preparation tool does not participate
in guest execution. The original SceShell inventory exposes function and variable
providers. Ordinary variable imports now bind offline to exact original library/NID
exports, including checked signed addends and zero-fill targets; static TLS imports
remain unsupported. Function-stub reference tables (stub word 3) are applied the same
way, with the stub address as the symbol, as audited in 3.74 ModuleMgr. Both observed SCE relocation section classes (0 and 0x10000)
are validated without stripping flags. Required services and CPU/GPU coverage remain
execution blockers. SceLibKernel execution does not establish SceShell startup.
The VELF loader preserves segment bit 27 in the inventory and original hashes.
Modulemgr 3.74 0x8100082a..0x81000836 copies only the low byte and bits 20..26
to its load record; this audited bit has no mapped permission effect. Host memory
receives the low three R/W/X bits. Other unknown attributes still stop, and
writable executable segments remain rejected. For RX and RW VELF segments, Modulemgr
3.74 computes the reservation before selecting the allocation type (0x8100018e–1b6).
Both paths (0x81000244, 0x81000334) add bits 20..26 in pages to the
page-rounded allocation and preserve the in-page offset. Offline placement
reserves this tail without extending the executable image. A zero-size LOAD at
address zero does not move the image base or map guest bytes. If it requests
extra pages, placement reserves them after the other segments. Relocations and AOT
references use each segment's final base. In libSceFt2 the 29 extra pages
move the following data segment from offset 0x51000 to 0x6e000.

The software GPU has one compiled shader catalog, sync handle allocator,
set of device counters and 128 MiB CDRAM budget. The selected process owns
its GXM initialization state, private virtual mappings, notification area,
contexts, targets, queue and display callback worker. ScePaf 3.74 at
0x81089228..0x8108927a requests flags 2 for a private parameter buffer and
shared sync support, or 6 for a shared buffer creator. Both clients may
allocate at the same CDRAM VA without sharing bytes or granting fence access.
Flag 8 allocates nothing and adds a reference to the console's shared parameter
buffer (0x8100cb78). Without a creator it returns 0x805b0017.

The shared Machine owns software GXM initialization, parameter-buffer
reservation in the same CDRAM allocator as kernel allocations, GPU mapping
permissions and linear ABGR8888 fills/copies (plus identical-format RAW32 copies).
Transfers affect the same guest memory used by the display; there are no replacement
shaders or separate GPU memory copies. Termination releases GPU mappings/reservation;
kernel free refuses still-mapped buffers. VSH initialization uses the same GXM
state, preserves its low-five-bit flag validation and supports shared parameter
buffer creation in CDRAM with one registered kernel UID and owning reference.
VSH sync publication and lookup use D22. Parameter-buffer open, LPDDR and extended formats
still stop; no private-handle fallback substitutes for shared resources. The observed transfer path completes
synchronously, and TransferFinish fences completed work. Scenes are also synchronous:
each Draw runs the offline-prepared original USSE programs and writes the guest color
surface before returning. Because of that, a scene whose fragment sync object
is still named by a pending display queue entry (old or new buffer) holds the caller in
BeginScene until that entry flips, in place of the GPU-side wait. The display queue runs as a
guest-scheduled driver thread (priority 64, 4096-byte stack) that calls the guest
callback and holds the caller when all slots are busy. Asynchronous transfer sync,
depth surface force load or store and other formats stop. With two-sided state the
front of a triangle is its counterclockwise side on the surface, inferred from the shadow
volumes of PCSF00438. Lines are drawn with polygon mode LINE; their last pixel and
other polygon modes stop. A precomputed draw replays its recorded state through the same path.
Offline USSE preparation (`scripts/usse.py`) decodes each primary word into its
fields, then lowers the program to straight-line C++ over the PA, SA and output
register files, four 4xF32 internal registers and temporaries. VMAD (vec4) and
VPCK between F16 and F32 are decoded generically: register banks, double-register
numbering, vec4 swizzles with constant lanes, write masks, abs/negate modifiers
and F16 half merges that preserve unwritten components. Each instruction reads all
operands before writing. VMAD lanes round once (fused). PHAS (one leading phase),
NOP and the final vertex EMIT lower to nothing. Reading an internal register,
temporary or output before it is written stops preparation. Predicates, repeats,
three-component VMAD, internal VPCK sources, Z/W writes to unified-store F32
destinations, other formats, banks and opcodes also stop and name the word and field.
Denormal, infinite and NaN operands and overflowing results stop at run time and name the
operands, except pow(0, y), whose LOG(0) is -infinity.
Programs come from every module and, for a linked application, from its data files; each is matched
at run time by its complete image. A program may use several uniform buffers. Those that GXP
+0x18 marks resident become secondary attributes. The others it reads from memory: a skinning program
computes the address of its bone rows from vertex attributes, and only the bytes its parameter table
declares are readable. A buffer may cross GPU mappings that follow each other. Products, sums of products and EXP
results below 2^-126 become zero with their sign (inferred, not hardware-verified).

Native color programs (GXP flags 0x40, 0x80 and 0x2000) read the pixel's stored U8x4 color
from O0 and leave their result there. SceGxm 3.74 ignores their blend info and appends no
output conversion (0x81016d84, 0x8101ee1c); programs that read the color must match the
requested MSAA mode through flags 0x300. SOP2, SOP2M and the U8 forms of VPCK cover the
drop-shadow and overlay programs of Paf. Their field layout comes from the Vita3K decoder,
and the single final rounding is not hardware-verified. F16 surfaces, multisampled scenes
and SOP2 operations other than sums stop.

`sceGxmDrawInstanced` restarts the index list after its 22-bit wrap count; streams with an
instance index source advance once per instance. Triangles that span two instances stop.
Vertex attributes may be F16, F32 or 8 and 16-bit integers. MSAA 4X scenes shade once per pixel and keep
coverage, depth, blending and storage per sample.

A linear mip chain stores its levels without padding between them; each level halves both
sizes and aligns its rows to eight texels. Trilinear sampling takes the level from the
longer screen-space derivative: exactly at the pixel for an iterated query, from the 2x2
quad's coordinate differences for one dependent read, or from the F32 level a program
supplies (replaced LOD), the only form a vertex program may use on a chain. The level's
precision is not hardware-verified. The texture's LOD bias counts eighths of a level (inferred).
The same level selects between the magnification and the reduction filter when they differ.
Minimum LOD, F16 coordinates or a bias with a replaced LOD, a chain without the mip filter,
paletted or non-power-of-two chains and a second dependent mip read stop.
Textures may be linear, strided or swizzled, and UBC1-3 blocks are decoded. Color surfaces and
textures of whole texels may also be tiled. Tiled F32M shadow maps can only be gathered; U16 ones are
filtered like any texture. A cube map holds one level of six swizzled faces, read by
three-coordinate queries and dependent reads; its face order and orientation are inferred.
Other layouts stop. Stencil values are kept per depth sample beside the scene's depth
and follow the surface's load and store flags. Color masks apply per channel on U8x4 surfaces.
A scene may have no color surface, as a shadow map pass: SceGxm 3.74 rejects one only when it has no
enabled depth surface either (0x81004be4). Its draws write depth alone, and the fragment program runs
only when it can discard. Window depth below 0 is clamped to 0 (inferred); above 1 it stops.

An HLE service may call a guest function on the calling thread, such as the shader
patcher's allocator callbacks. The service resumes when the function returns to a
reserved return address. Nested callbacks stop. Patcher objects, records and heap
nodes are guest memory obtained through those callbacks, in the original order and
sizes. Internal SceGxm code-pointer fields are left zero.
This timing is not hardware conformance. Full software GXM/USSE and original
LiveArea remain mandatory. One reviewed homebrew scene/shader pass exists (see
compatibility). Original LiveArea pixels exist since 2026-12-22; starting an
application from it is still missing.
