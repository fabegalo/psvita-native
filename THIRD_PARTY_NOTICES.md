# Third-party references and dependency policy

Own sources and documentation are BSD-3-Clause. Five third-party components are
integrated. The first is the MIT offline decoder `decode.c`/`decode.h` from vitarecomp at
`6ed4a5c59045706292c8ec03dfe5207ecc4033a4`. Its unchanged sources and complete
[MIT notice](third_party/vitarecomp/LICENSE) are retained; source/license SHA-256
values are checked at configure and in CI. No upstream runtime, analyzer, emitter,
game profile or shader corpus is integrated. Own emitter corrections wrap the
pristine decoder without silently editing it.

The second is the C ATRAC9 decoder of LibAtrac9 at
`efca2e3af35562a09a9bb6deed90e45b4b824dc4`, copyright 2018 Alex Barney, under its
[MIT notice](third_party/libatrac9/LICENSE). It is linked into the runtime (D47).
Its public API files `libatrac9.c`/`libatrac9.h` are left out; the other sources are
unchanged and hash-checked, behind the own adapter `src/at9_decoder.c`.

The third is the C++ H.264 decoder of OpenH264 2.7.0 at
`1bca62311e447fd9c39fc93de2c4b96cd5ce971c`, copyright 2013 Cisco Systems, under its
[BSD-2-Clause notice](third_party/openh264/LICENSE). The fourth is the C AAC decoder of
libxaac 0.1.14 at `2fbadd57bca46693b7a077bcf1513131106d960c`, from Ittiam Systems and
the Android Open Source Project, under the [Apache License 2.0](third_party/libxaac/LICENSE)
with its [notice file](third_party/libxaac/NOTICE). Both are linked into the runtime (D48)
behind the own adapters `src/avc_decoder.cpp` and `src/aac_decoder.c`. Encoders, assembly,
tests and build files are left out, and neither needs another library. Two OpenH264 files
and one libxaac file are modified. The patches are [OpenH264's](third_party/openh264/psvita-native.patch) and
[libxaac's](third_party/libxaac/psvita-native.patch), and the lock file pins the patch,
base and result hashes. These licenses do not settle patents on H.264 or AAC: Cisco's
patent coverage is for the binaries that it distributes itself, not for builds from source.

The fifth is the C headers of Vulkan-Headers 1.4.372 at
`b32b336a4e540ca06c830c48deee337b6f5bca20`, copyright The Khronos Group, which are
Apache-2.0 or MIT; they are used under the [Apache License 2.0](third_party/vulkan-headers/LICENSE).
They are unchanged and compiled into the GPU renderer (D49). The Vulkan loader and driver
are the host's own: they are opened at run time and nothing of them is distributed.

The sixth is the function name database of firmware 3.60 (`db/360`) of vita-headers at
`727e7aaf4ae9521e731fbdae89710dc454d0b2b8`, copyright 2017 vitasdk, under the
[MIT notice](third_party/vita-headers/LICENSE.md). Only line endings were changed. The offline
preparation reads it (D51); no header is included.

Python and Git are development tools, not bundled project dependencies. CI uses
the MIT-licensed actions/checkout action at the immutable `tooling` pin in the
lock file; no action code is redistributed with the project.

[deps.lock.json](deps.lock.json) records exact revisions consulted for the
[reference audit](docs/reference-audit.md). Its `dependencies` list records the
selected components approved under D1, D47, D48 and D49. Reference pins do not certify all
files and transitive licenses in an upstream project.

| Reference | Inspected license evidence | Current use |
| --- | --- | --- |
| sp00nznet/vitarecomp | Root LICENSE: MIT | Selected pristine offline decoder only, as above |
| Vita3K/Vita3K | COPYING.txt: GPLv2; inspected source headers permit v2 or later | Technical reference; separately downloaded portable CLI used only for local offline PUP extraction. No source/binary linked, copied into own code, bundled or used to execute guest sessions |
| TheLostPantheon/nativ | Root LICENSE: GPLv2 | Technical reference only; older architecture prose still mentions choosing a license |
| GOD-OF-WAR-HD-COLLECTION | No root license found in the inspected tree | Documentation and integration comparison only; no reuse permission assumed |
| luisxl15/vitaRT | Public lookup returned 404 | Availability/license unconfirmed; no dependency |
| Thealexbarney/LibAtrac9 | Root LICENSE: MIT | Selected pristine C decoder only, as above |
| cisco/openh264 | LICENSE: BSD-2-Clause | Selected decoder with one own patch, as above |
| ittiam-systems/libxaac | LICENSE: Apache-2.0, with NOTICE | Selected decoder with one own patch, as above |
| KhronosGroup/Vulkan-Headers | Header notices: Apache-2.0 OR MIT | Selected unchanged C headers, as above |
| vitasdk/vita-headers | LICENSE.md: MIT | Headers consulted locally; the NID database is the integrated dependency above |
| vitasdk/vita-toolchain | COPYING: MIT | Variable-import relocation layout reference and candidate host tools; own checked reader, no copied implementation; full SDK has separately licensed components |
| Princess-of-Sleeping/psp2rela | LICENSE: MIT | SCE compact-relocation layout reference only; own checked offline reader/writer, no copied or linked implementation |
| vitasdk/samples | README licenses code/build scripts CC0-1.0 | Unchanged audio/control corpus built and executed locally; no guest binary/source/assets redistributed |
| fabegalo native project family | Architecture and README review only | Shared boundaries; no imported implementation |

The desktop launcher (D50) is own code. It links Qt 6 (Core, Gui, Network, Qml, Quick, Quick Controls 2,
Svg) dynamically under the LGPL-3.0. Qt is installed by whoever builds it and the libraries can
be replaced; no Qt file is part of this repository. Release packages contain unmodified Qt 6.12.1
libraries with their license texts, notices and source addresses under `licenses/Qt`, pinned in
`deps.lock.json`, and the redistributable Microsoft C++ runtime.

The tools a preparation installs by itself (D52) come unmodified from their official releases, pinned
in `scripts/toolchain.json`, and are not redistributed here: LLVM 23.1.7 (Apache-2.0 with LLVM
exceptions), Zig 0.17.1 from the `ziglang` package (MIT; its bundled libc++, compiler-rt, mingw-w64,
glibc stubs and macOS headers keep their own notices), SDL2 2.32.10 from the `pysdl2-dll` package
(zlib; the other libraries in that package are not used) and python-build-standalone (PSF-2.0 and the
licences of its components). A prepared program contains parts of Zig's C and C++ libraries and
stays on the user's computer.

Before reuse, record immutable origin, source/license file hashes, chosen files,
transitive dependencies, modifications, build options and required notices.
For patches, pin ordered patch SHA-256 plus base/result hashes. Do not import GPL
code into a BSD-only representation or assume an absent license permits copying.
Permissive individual components inside another tree require their own provenance
and approval.

The sample debug font has a separate PSPSDK BSD notice naming Marcus R. Brown,
James Forshaw and John Kelley (2005). Newlib and the portable VitaSDK compiler
have their own licenses; the sample README does not relicense those components.
They remain local development/corpus inputs, with source and tool identities in
[testing](docs/testing.md). No SDK or generated guest translations are bundled.

Firmware preparation also used external `sceutils` 0.1.0, MIT (molecule, 2018),
including its bundled `unarzl`, and PyCryptodomex 3.24.2, BSD-2-Clause/public domain.
The wheels are pinned and byte-verified before use. They and all key data
remain local; none is an execution dependency or redistributed here. Our firmware
inventory driver invokes the separately supplied tool only during preparation.
