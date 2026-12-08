# Inherited supply chain risk: prototype report

Collected 2026-12-08T14:19:30+00:00. Scorecard results dated 2026-08-24 to 2026-08-24.

**Sample.** Convenience sample: 5 widely used packages in each of 4 ecosystems (PyPI, npm, Cargo, Maven), at the version deps.dev marks as default. Chosen only to exercise the pipeline; it is not a representative sample and supports no ecosystem-wide conclusions. Dependency trees from Syft SBOMs; vulnerabilities, source repos and Scorecard results added by GUAC.

**Definitions.** Well-scored root: Scorecard score of 7.0 or more. Low-scoring dependency: score below 4.0. Failing check: check score 0 to 4 (checks Scorecard could not evaluate are left out). Vulnerable dependency: the exact resolved version has at least one public OSV advisory; advisories that are aliases of each other (GHSA, PYSEC, CVE) count once. Dependencies built from the root's own repo are first-party and left out of the risk counts.

## Q2. Hidden dependency risk

Of **8** well-scored root packages, **3** depend on at least one low-scoring package, **1** on at least one package version with a known public vulnerability, and **3** on either.

| Root | Version | Own score | Inherited deps (transitive) | Scored | Low-scoring (direct) | Vulnerable (distinct advisories) | Graph from |
|---|---|---|---|---|---|---|---|
| Cargo actix-web | 4.21.0 | 7.0 | 151 (118) | 88% | 26 (4) | 2 (2) | Syft SBOM in GUAC |
| Cargo clap | 4.6.10 | 5.7 | 12 (12) | 75% | 0 (0) | 0 (0) | Syft SBOM in GUAC |
| Cargo reqwest | 0.13.5 | 5.0 | 171 (141) | 77% | 23 (1) | 0 (0) | Syft SBOM in GUAC |
| Cargo serde_json | 1.0.157 | 6.3 | 10 (5) | 80% | 0 (0) | 0 (0) | Syft SBOM in GUAC |
| Cargo tokio | 1.54.1 | 6.9 | 1 (0) | 100% | 0 (0) | 0 (0) | Syft SBOM in GUAC |
| Maven com.fasterxml.jackson.core:jackson-databind | 2.23.0 | 7.8 | 6 (3) | 67% | 0 (0) | 0 (0) | Syft SBOM in GUAC |
| Maven com.google.guava:guava | 33.8.0-jre | 8.4 | 3 (0) | 67% | 0 (0) | 0 (0) | Syft SBOM in GUAC |
| PyPI django | 5.2.19 | 6.7 | 2 (0) | 100% | 0 (0) | 0 (0) | Syft SBOM in GUAC |
| PyPI fastapi | 0.162.4 | none | 10 (3) | 70% | 0 (0) | 0 (0) | Syft SBOM in GUAC |
| PyPI flask | 3.1.3 | 7.1 | 6 (0) | 83% | 0 (0) | 0 (0) | Syft SBOM in GUAC |
| PyPI requests | 2.34.2 | 8.2 | 4 (0) | 75% | 0 (0) | 0 (0) | Syft SBOM in GUAC |
| PyPI scrapy | 2.20.0 | 7.3 | 48 (22) | 75% | 0 (0) | 0 (0) | Syft SBOM in GUAC |
| npm axios | 1.21.1 | 7.7 | 26 (22) | 46% | 6 (1) | 0 (0) | Syft SBOM in GUAC |
| npm eslint | 10.14.0 | 6.3 | 78 (46) | 56% | 28 (10) | 1 (2) | Syft SBOM in GUAC |
| npm express | 5.3.0 | 8.5 | 64 (36) | 73% | 13 (4) | 0 (0) | Syft SBOM in GUAC |
| npm mongoose | 9.12.1 | none | 18 (11) | 72% | 5 (1) | 0 (0) | Syft SBOM in GUAC |
| npm webpack | 5.112.2 | 5.6 | 62 (45) | 85% | 30 (5) | 0 (0) | Syft SBOM in GUAC |

**Vulnerable dependencies found.** All advisories below are already public in OSV.

| Root | Dependency | Depth | Advisories |
|---|---|---|---|
| cargo/actix-web@4.21.0 | cargo/cookie@0.16.2 | 1 | CVE-2026-140014 |
| cargo/actix-web@4.21.0 | cargo/h2@0.3.27 | 2 | GHSA-q83h-524g-xf6h |
| npm/eslint@10.14.0 | npm/minimatch@10.2.6 | 1 | CVE-2026-118764, CVE-2026-140006 |

Caveat: deps.dev resolves each graph once and may not re-resolve it when a fix is released, while OSV is live. Several advisories above were published days before collection and already have a fixed release, so a fresh install may not be affected. Cargo graphs are resolved fresh at collection time, so they do not have this lag.

**Depth.** Across all root and dependency pairs:

| | Pairs | Scored | Low-scoring | Vulnerable |
|---|---|---|---|---|
| Direct | 208 | 152 | 26 (17% of scored) | 2 (1%) |
| Transitive | 464 | 358 | 105 (29% of scored) | 1 (0%) |

## Q1. Common security gaps

Share of scored repos failing each check. The unit is a unique source repo (roots and dependencies together), so a monorepo publishing many packages counts once.

| Check | PyPI (n=50) | npm (n=133) | Cargo (n=117) | Maven (n=8) | All (n=308) |
|---|---|---|---|---|---|
| CII-Best-Practices | 92% | 99% | 100% | 100% | 98% |
| Branch-Protection | 92% of 26 | 86% of 111 | 94% of 70 | 50% of 4 | 89% of 211 |
| Fuzzing | 48% | 98% | 71% | 62% | 79% |
| SAST | 72% | 72% of 132 | 91% | 50% | 79% of 307 |
| Pinned-Dependencies | 49% of 49 | 71% of 104 | 83% of 105 | 12% | 70% of 266 |
| Code-Review | 48% of 48 | 77% | 58% | 88% | 66% of 306 |
| Token-Permissions | 41% of 49 | 62% of 104 | 67% of 105 | 25% | 59% of 266 |
| Maintained | 22% | 71% | 46% | 0% | 52% |
| Signed-Releases | 50% of 16 | 0% of 2 | 100% of 2 | n/a | 50% of 20 |
| Security-Policy | 30% | 37% | 68% | 12% | 47% |
| License | 0% | 1% | 8% | 0% | 3% |
| Binary-Artifacts | 2% | 2% | 1% | 0% | 1% |
| Dangerous-Workflow | 0% of 49 | 0% of 104 | 0% of 105 | 0% | 0% of 266 |
| Packaging | 0% of 33 | 0% of 6 | 0% of 8 | 0% of 6 | 0% of 53 |

## Q3. Shared weak points

Dependencies grouped by source repo, ranked by how many root packages they put at risk (low score or a known vulnerability at the version that root resolves to). These are candidates for help, not a judgement of their maintainers: a low score often reflects missing repo settings or automation rather than unsafe code.

| Source repo | Ecosystem | Score | Roots using it | Roots at risk | Advisories | Packages |
|---|---|---|---|---|---|---|
| github.com/bluss/scopeguard | Cargo | 3.7 | 2 | 2 | 0 | scopeguard@1.2.0 |
| github.com/comex/rust-shlex | Cargo | 3.5 | 2 | 2 | 0 | shlex@2.0.1 |
| github.com/epoberezkin/fast-deep-equal | npm | 2.3 | 2 | 2 | 0 | fast-deep-equal@3.1.3 |
| github.com/epoberezkin/json-schema-traverse | npm | 3.0 | 2 | 2 | 0 | json-schema-traverse@0.4.1, json-schema-traverse@1.0.0 |
| github.com/hsivonen/utf8_iter | Cargo | 3.0 | 2 | 2 | 0 | utf8_iter@1.1.0 |
| github.com/hyperium/mime | Cargo | 3.0 | 2 | 2 | 0 | mime@0.3.18 |
| github.com/indexmap-rs/equivalent | Cargo | 3.3 | 2 | 2 | 0 | equivalent@1.0.3 |
| github.com/ljharb/get-intrinsic | npm | 3.8 | 2 | 2 | 0 | get-intrinsic@1.3.0 |
| github.com/ljharb/gopd | npm | 3.8 | 2 | 2 | 0 | gopd@1.2.0 |
| github.com/mathiasbynens/punycode.js | npm | 3.2 | 2 | 2 | 0 | punycode@2.3.1 |
| github.com/mystor/synstructure | Cargo | 3.5 | 2 | 2 | 0 | synstructure@0.14.0 |
| github.com/r-efi/r-efi | Cargo | 3.4 | 2 | 2 | 0 | r-efi@7.2.0 |

Most widely shared dependencies regardless of risk (concentration):

| Source repo | Ecosystem | Score | Roots using it |
|---|---|---|---|
| github.com/vercel/ms | npm | 5.0 | 4 |
| github.com/burntsushi/memchr | Cargo | none | 3 |
| github.com/definitelytyped/definitelytyped | npm | 6.5 | 3 |
| github.com/dtolnay/itoa | Cargo | 4.9 | 3 |
| github.com/dtolnay/proc-macro2 | Cargo | 5.4 | 3 |
| github.com/dtolnay/quote | Cargo | 5.0 | 3 |
| github.com/dtolnay/syn | Cargo | 5.7 | 3 |
| github.com/dtolnay/unicode-ident | Cargo | 4.1 | 3 |

## Open design questions: what this data says

**Thresholds.** How the headline answer moves with the low-score cut-off:

| Low-score cut-off | Inherited repos below it | Well-scored roots with at least one |
|---|---|---|
| below 3 | 39 of 296 (13%) | 3 of 8 |
| below 4 | 97 of 296 (33%) | 3 of 8 |
| below 5 | 154 of 296 (52%) | 4 of 8 |
| below 6 | 211 of 296 (71%) | 6 of 8 |

**Missing data.** Unique inherited package versions per ecosystem, by whether a Scorecard result could be attached:

| Ecosystem | Packages | Scored | Repo not scored | No repo link |
|---|---|---|---|---|
| PyPI | 64 | 75% | 22% | 3% |
| npm | 225 | 69% | 20% | 11% |
| Cargo | 248 | 79% | 20% | 0% |
| Maven | 9 | 67% | 22% | 11% |

**Stale scores.** 0 of 308 scored repos have a Scorecard result more than a year old (the repo has dropped out of the weekly scan).

Root packages skipped because no dependency graph was available: maven/org.springframework:spring-core@7.0.10, maven/org.apache.logging.log4j:log4j-core@2.25.5, maven/org.apache.httpcomponents.client5:httpclient5@5.6.5.
Root packages analysed at an older release because deps.dev had not yet resolved the newest one: pypi/django@5.2.19 (newest 6.1.4), pypi/fastapi@0.162.4 (newest 0.165.2), npm/axios@1.21.1 (newest 1.22.0), npm/eslint@10.14.0 (newest 10.16.0), npm/webpack@5.112.2 (newest 5.113.0), npm/mongoose@9.12.1 (newest 9.13.2).

