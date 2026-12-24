# psvita-native

[Português (Brasil)](README.pt-BR.md) · [Setup guide](https://fabegalo.github.io/native-projects/tutorials/#psvita-native)

psvita-native compiles PlayStation Vita ARM and Thumb code ahead of time to run the original software on a PC.

<p align="center">
  <img src="docs/assets/sceshell-374.png" width="740" alt="Sony Interactive Entertainment wordmark during PS Vita startup" />
  <br />
  <sub>Original SceShell from firmware 3.74 running on Windows x64. The software GPU produced this 960 × 544 frame.</sub>
</p>

## What runs today

The original Vita shell reaches the home screen and **LiveArea** through direct entry and answers to touch. Start on a LiveArea opens the original Settings application. The PS button suspends it and returns to the shell, where it can be resumed or closed. A full power-on sequence and commercial gameplay remain unverified.

On Windows x64, two VitaSDK homebrews exercise controller input, framebuffer output and PCM audio. Both exit cleanly. A separate GXM sample draws a triangle through its original shaders. See [tested software and current limits](docs/compatibility.md).

## Build and run

Use a Windows x64 developer shell with CMake 3.24+, Ninja, Python 3.11+, a C++20 toolchain and `clang-cl` on PATH. From the checkout, build the runtime and run its tests.

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang-cl -DCMAKE_CXX_COMPILER=clang-cl
cmake --build build --parallel 3
ctest --test-dir build --output-on-failure
python -m unittest discover -s tests -v
```

To try a homebrew, replace `example.self` with your own authorized file. The preparation step reads the [pinned VitaSDK headers](docs/testing.md#local-corpus-and-preparation-tools) from `.local/audit/vita-headers/db/360` or `$VITASDK/share/vita-headers/db/360`.

```powershell
python scripts/psvn.py import content/homebrew/example.self
python scripts/psvn.py prepare content/homebrew/example.self
python scripts/psvn.py run content/homebrew/example.self --seconds 10
```

`run` checks the prepared artifact before execution. To reproduce the shell test, follow the separate [firmware preparation](docs/testing.md#original-pup-preparation) and [LiveArea integration](docs/testing.md#original-livearea-integration) instructions.

<details>
<summary>Controls and local files</summary>

With the window focused, use arrows for the D-pad, Z/X/C/V for Cross/Circle/Square/Triangle, Enter for Start, Space for Select, Q/E for L/R and Home for the PS button. The optional `--input-replay file` accepts ordered `milliseconds button_mask` pairs; an optional `@x,y` after a pair touches that point of the 960x544 screen until the next pair.

Keep your authorized inputs and state in `content/`, `firmware/`, `keys/` and `saves/`. The repository excludes firmware, games, keys, personal data and generated translations.

</details>

## Documentation and credits

[Architecture](docs/architecture.md) · [Testing](docs/testing.md) · [Reference audit](docs/reference-audit.md) · [Contributing](CONTRIBUTING.md)

Thanks to VitaSDK for its samples and headers, to vitarecomp for the MIT-licensed offline decoder to LibAtrac9 for the MIT-licensed ATRAC9 decoder, to Cisco's OpenH264 for the BSD-licensed H.264 decoder and to Ittiam's libxaac for the Apache-licensed AAC decoder. Original project code and documentation use [BSD-3-Clause](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md). This project is independent of Sony.
