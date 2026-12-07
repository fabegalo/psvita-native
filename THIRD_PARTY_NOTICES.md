# Third-party references and dependency policy

No third-party execution code, runtime library, shader corpus or binary is integrated or
redistributed in this initial revision. Own sources and documentation are BSD-3-Clause.
Python and Git are development tools, not bundled project dependencies. CI uses
the MIT-licensed actions/checkout action at the immutable `tooling` pin in the
lock file; no action code is redistributed with the project.

[deps.lock.json](deps.lock.json) records exact revisions consulted for the
[reference audit](docs/reference-audit.md). Its empty `dependencies` list is
intentional. Reference pins do not grant integration approval or certify all
files and transitive licenses in an upstream project.

| Reference | Inspected license evidence | Current use |
| --- | --- | --- |
| sp00nznet/vitarecomp | Root LICENSE: MIT | Candidate for selected offline components; not integrated |
| Vita3K/Vita3K | COPYING.txt: GPLv2; inspected source headers permit v2 or later | Technical reference only |
| TheLostPantheon/nativ | Root LICENSE: GPLv2 | Technical reference only; older architecture prose still mentions choosing a license |
| GOD-OF-WAR-HD-COLLECTION | No root license found in the inspected tree | Documentation and integration comparison only; no reuse permission assumed |
| luisxl15/vitaRT | Public lookup returned 404 | Availability/license unconfirmed; no dependency |
| vitasdk/vita-headers | LICENSE.md: MIT | Candidate ABI/NID metadata; not integrated |
| vitasdk/vita-toolchain | COPYING: MIT | Candidate host format tools/specification; full SDK has separately licensed components |
| vitasdk/samples | README licenses code/build scripts CC0-1.0 | Candidate authorized homebrew; assets and linked libraries need separate review |
| fabegalo native project family | Architecture and README review only | Shared boundaries; no imported implementation |

Before reuse, record immutable origin, source/license file hashes, chosen files,
transitive dependencies, modifications, build options and required notices.
For patches, pin ordered patch SHA-256 plus base/result hashes. Do not import GPL
code into a BSD-only representation or assume an absent license permits copying.
Permissive individual components inside another tree require their own provenance
and approval. No reference scripts, key extractors or installers were executed.
