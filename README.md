# psvita-native

[Português (Brasil)](README.pt-BR.md) · [Setup guide](https://fabegalo.github.io/native-projects/tutorials/#psvita-native)

psvita-native compiles PlayStation Vita ARM and Thumb code ahead of time to run the original software on a PC.

<p align="center">
  <img src="docs/assets/lego-the-hobbit.png" width="49%" alt="The first level of LEGO The Hobbit" />
  <img src="docs/assets/home-screen.png" width="49%" alt="Original PS Vita home screen with application icons" />
  <br />
  <sub>LEGO The Hobbit and the PS Vita home screen on Windows x64.</sub>
</p>

## What runs today

The original Vita shell reaches the home screen and **LiveArea** through direct entry and answers to touch. Start on a LiveArea opens the original Settings application. The PS button suspends it and returns to the shell, where it can be resumed or closed. An installed retail game has started from there and reached its first level. A full power-on sequence remains unverified, and no commercial game is certified.

On Windows x64, two VitaSDK homebrews exercise controller input, framebuffer output and PCM audio. Both exit cleanly. A separate GXM sample draws a triangle through its original shaders. See [tested software and current limits](docs/compatibility.md).

## Download

The [releases page](https://github.com/fabegalo/psvita-native/releases) has a technical preview for 64-bit Windows 10 and 11. Extract it to a folder where you can write and open `psvita-native.exe`; the launcher downloads its tools and guides you through the rest. Bring your own firmware files and games.

## Build and run

To develop, use CMake 3.24+, Ninja, Python 3.11+ and a C++20 toolchain; on Windows, a developer shell with `clang-cl` on PATH. From the checkout, build the tests and run them.

```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang-cl -DCMAKE_CXX_COMPILER=clang-cl
cmake --build build --parallel 3
ctest --test-dir build --output-on-failure
python -m unittest discover -s tests -v
```

To try a homebrew, replace `example.self` with your own authorized file. The first `prepare` downloads its own compiler and libraries into `.local/tools`: about 1 GB on Windows and 2.1 GB on Linux. Nothing is installed in the system.

```powershell
python scripts/psvn.py import content/homebrew/example.self
python scripts/psvn.py prepare content/homebrew/example.self
python scripts/psvn.py run content/homebrew/example.self --seconds 10
```

`run` checks the prepared artifact before execution. To reproduce the shell test, follow the separate [firmware preparation](docs/testing.md#original-pup-preparation) and [LiveArea integration](docs/testing.md#original-livearea-integration) instructions.

## Launcher

The desktop launcher keeps your games with their covers, installs a package with its license, prepares it and opens the original home screen with the game on the memory card. CMake builds it along with the runtime when it finds Qt 6.4 or newer; add `-DCMAKE_PREFIX_PATH=<Qt folder>` to the first command above and open `build/launcher/psvita-native.exe`. At its first start it installs every tool it needs by itself, Python included, inside the project folder. Its Console page guides you through the rest: it links to the firmware files at Sony, converts the ones you choose and creates a console with a memory card. Preparing a game takes a while the first time.

The same steps work from a terminal:

```powershell
python scripts/session.py setup PSVUPDAT.PUP SYSTEMDATA.PUP
python scripts/session.py install content/games/game.pkg
python scripts/session.py prepare PCSB00000
python scripts/session.py play PCSB00000
```

The first console is a PCH-1000. The Console page, or `python scripts/session.py create-console pch-2000` (or `vte-1000`), adds a PCH-2000 (Slim) or a PlayStation TV with its own memory card; `--console NAME` chooses the console to prepare and play on.

<details>
<summary>Controls and local files</summary>

A game controller works as soon as it is connected. On the keyboard, with the window focused, use WASD and IJKL for the sticks, arrows for the D-pad, Z/X/C/V for Cross/Circle/Square/Triangle, Enter for Start, Space for Select, Q/E for L/R and Home for the PS button. Any key or click wakes a sleeping console. The optional `--input-replay file` accepts ordered `milliseconds button_mask` pairs; an optional `@x,y` after a pair touches that point of the 960x544 screen until the next pair.

Keep your authorized inputs and state in `content/`, `firmware/`, `keys/` and `saves/`. The repository excludes firmware, games, keys, personal data and generated translations.

</details>

## Documentation and credits

[Architecture](docs/architecture.md) · [Testing](docs/testing.md) · [Reference audit](docs/reference-audit.md) · [Contributing](CONTRIBUTING.md)

Thanks to VitaSDK for its samples and headers, to vitarecomp for the MIT-licensed offline decoder, to LibAtrac9 for the MIT-licensed ATRAC9 decoder, to Cisco's OpenH264 for the BSD-licensed H.264 decoder and to Ittiam's libxaac for the Apache-licensed AAC decoder. The launcher uses Qt 6 under the LGPL-3.0. Original project code and documentation use [BSD-3-Clause](LICENSE). See [third-party notices](THIRD_PARTY_NOTICES.md). This project is independent of Sony.
