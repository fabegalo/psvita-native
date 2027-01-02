# Contributing

Read [AGENTS.md](AGENTS.md), the [architecture](docs/architecture.md) and
[current evidence](docs/compatibility.md). Validate the requested behavior
and report any remaining limitations. Use English Conventional
Commits, for example `docs(architecture): record approved firmware boundary`.

Architectural choices need maintainer validation before implementation. Fix
failures in shared AOT/runtime/device contracts rather than adding game ports or
substituting original logic. Preserve fidelity and all observable effects.

Use `./scripts/configure_windows.ps1` to prepare the pinned compiler and
Kitware CMake 4.5.2 for a Windows build. It puts CMake and CTest on the
current shell's PATH. On other hosts, prepare the same tools before configuring.

```sh
tools=$(python3 scripts/bootstrap_cmake.py) && export PATH="$tools:$PATH"
```

For offline builds, place the official archive in `.local/toolchains/` first.
The installed launcher builds native code with its own compiler, independently
of CMake.

Run `python -m unittest discover -s tests -v` for repository metadata changes.
Execution changes also need `cmake --build build` and `ctest --test-dir build
--output-on-failure`, plus the focused semantic regressions and authorized
software acceptance described in [testing](docs/testing.md). Report tests actually
run, exact revisions and missing coverage; builds do not establish compatibility.

Dependency additions need a full commit pin, selected-file and transitive license
review, notices and a recorded approval. Audit references are not build dependencies.
Never submit Sony SDKs, original games/firmware, keys, personal data, RAM, saves,
shader bytes or generated translations of proprietary code. Keep local originals
read-only. Report issues with sanitized steps, content hashes and diagnostics.
