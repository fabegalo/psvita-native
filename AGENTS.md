# Maintainer instructions

Use Ponytail full. Read affected code and current status before editing.
Use English identifiers and Conventional Commits; communicate in the user's language.
Work on main unless instructed otherwise. Preserve concurrent changes and originals.

## Authorization and architecture

The initial request approves C++20/CMake, Windows x64 first, Linux x64 and macOS
Apple Silicon later, BSD-3-Clause own code, verified compatible dependencies,
generic offline AOT, three Vita model families, authentic LiveArea and the seven
logical boundaries in docs/architecture.md. It authorizes initial repository,
reference audit, documentation, tests and dependency/compatibility records.

The maintainer approved D1–D6 on 2026-12-07 with the conditions recorded in
docs/architecture.md: audited MIT offline components, homebrew first and original
LiveArea over faithful HLE, software GXM/USSE with offline shaders, one host console
process and shared guest scheduler/state, explicit dynamic-code misses, PCH-1000
first. D7 offline reachability preparation was also approved on 2026-12-07,
with explicit offline entry additions and no runtime fallback. Do not request
these approvals again. D8 module lifecycle work was authorized by the maintainer's
instruction to continue after the recorded proposal on 2026-12-07. On 2026-12-08
the maintainer approved D9 for an explicitly selected fresh direct-entry session.
On 2026-12-09 the maintainer approved D10, the persistent console registry store,
and D11, the persistent console wall clock, and later D12, the read-only
console IdStorage.
Before implementing another architectural choice,
present current behavior, proposal, alternatives, tradeoffs
and effect on shared state. Ask the maintainer to validate it and wait for that
decision. Record approvals in docs/architecture.md; do not ask again for settled
choices or routine fixes. Continue independent authorized work while waiting.

## Seven boundaries, one runtime

Launcher; content/catalog; offline preparation/native execution; compatibility
runtime/kernel/HLE; Original and Native/Enhanced GPU; original system/games;
supervisor/platform adapters. These are logical ownership boundaries, not seven
mandatory executables or runtimes. One console owns coherent CPU, memory, kernel,
GPU, audio, input, storage, clocks and session state. Direct launch and LiveArea
launch share them. Another repository's exceptions do not authorize a fake Vita UI,
copyleft integration, JIT or interpreter fallback here.

No per-title ports, address-specific logic replacements, fabricated service success,
missing effects, changed physics or silent fallback. Unknown code, shaders, imports,
devices or firmware behavior stop explicitly with module/revision and cause.
No compiler or guest CPU decoder inside an executing session. Preserve ARM/Thumb
mode, VFP/NEON/FPSCR behavior, atomics, memory permissions, relocations, module
generations, caches, callbacks, interrupts and guest-visible timing.

## Implementation and evidence

Fix shared components and add focused regressions. Carry functional tasks through
related blockers to observable original-software behavior or a precise real blocker.
Scaffolding, compilation, synthetic fixtures and reports do not establish execution
or gameplay. Distinguish physical reset, original shell over HLE and direct app
entry, plus pixels, PCM, audible playback, virtual/physical input, progression,
save/reload and suspend/resume. No model or platform inherits certification.

Use focused incremental checks; broaden only for changed integration boundaries.
Documentation changes need content/link/metadata checks, not game sessions.
Implement real C++20/CMake targets for the approved original-software path; do not
invent empty targets just to make CI green.

## Dependencies and content

deps.lock.json separates reference-only snapshots from integrated dependencies.
Verify immutable revisions, actual selected files, transitive sources and notices
before integration. Keep upstream credits and licenses; patches need base/result
and ordered patch hashes. No silent upstream edits or unpinned downloads.
Vita3K/Nativ GPL code is reference-only under the current policy. Do not presume
VitaRT is available or licensed. Do not run reference-provided scripts during audit.

Keep original software read-only. Firmware, games, keys, saves, RAM, captures and
proprietary generated translations stay local and ignored. Validate sizes, ranges,
paths, hashes and module identities at trust boundaries. Preserve Unicode paths,
user settings and persistent state. A process supervisor is not a security sandbox.
No fake entitlement, account or network success.

Use one incremental build and bounded diagnostics (1 GiB / 200 files by default).
Inspect capacity before large downloads; no duplicate content/toolchains, blanket
deletions, unsolicited installations, force-push, tags or releases. Update existing
authoritative docs instead of adding per-task reports. Publish only project-owned
sources and metadata authorized by the task.
