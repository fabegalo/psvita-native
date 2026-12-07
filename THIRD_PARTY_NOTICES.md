# Third-party references and dependency policy

Own sources and documentation are BSD-3-Clause. The only integrated third-party
component is the MIT offline decoder `decode.c`/`decode.h` from vitarecomp at
`6ed4a5c59045706292c8ec03dfe5207ecc4033a4`. Its unchanged sources and complete
[MIT notice](third_party/vitarecomp/LICENSE) are retained; source/license SHA-256
values are checked at configure and in CI. No upstream runtime, analyzer, emitter,
game profile or shader corpus is integrated. Own emitter corrections wrap the
pristine decoder without silently editing it.

Python and Git are development tools, not bundled project dependencies. CI uses
the MIT-licensed actions/checkout action at the immutable `tooling` pin in the
lock file; no action code is redistributed with the project.

[deps.lock.json](deps.lock.json) records exact revisions consulted for the
[reference audit](docs/reference-audit.md). Its `dependencies` list records the
selected decoder approved under D1. Reference pins do not certify all
files and transitive licenses in an upstream project.

| Reference | Inspected license evidence | Current use |
| --- | --- | --- |
| sp00nznet/vitarecomp | Root LICENSE: MIT | Selected pristine offline decoder only, as above |
| Vita3K/Vita3K | COPYING.txt: GPLv2; inspected source headers permit v2 or later | Technical reference; separately downloaded portable CLI used only for local offline PUP extraction. No source/binary linked, copied into own code, bundled or used to execute guest sessions |
| TheLostPantheon/nativ | Root LICENSE: GPLv2 | Technical reference only; older architecture prose still mentions choosing a license |
| GOD-OF-WAR-HD-COLLECTION | No root license found in the inspected tree | Documentation and integration comparison only; no reuse permission assumed |
| luisxl15/vitaRT | Public lookup returned 404 | Availability/license unconfirmed; no dependency |
| vitasdk/vita-headers | LICENSE.md: MIT | External local ABI/NID database for offline preparation, revision recorded in testing |
| vitasdk/vita-toolchain | COPYING: MIT | Variable-import relocation layout reference and candidate host tools; own checked reader, no copied implementation; full SDK has separately licensed components |
| Princess-of-Sleeping/psp2rela | LICENSE: MIT | SCE compact-relocation layout reference only; own checked offline reader/writer, no copied or linked implementation |
| vitasdk/samples | README licenses code/build scripts CC0-1.0 | Unchanged audio/control corpus built and executed locally; no guest binary/source/assets redistributed |
| fabegalo native project family | Architecture and README review only | Shared boundaries; no imported implementation |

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
including its bundled `unarzl`, and PyCryptodomex 3.23.0, BSD-2-Clause/public domain.
The Windows wheels are pinned and byte-verified before use. They and all key data
remain local; none is an execution dependency or redistributed here. Our firmware
inventory driver invokes the separately supplied tool only during preparation.
