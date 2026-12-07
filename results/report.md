# Inherited supply chain risk: prototype report

Collected 2026-12-07T12:20:51+00:00. Scorecard results dated 2022-08-15 to 2026-12-07.

**Sample.** Convenience sample: 5 widely used packages in each of 4 ecosystems (PyPI, npm, Cargo, Maven), at the version deps.dev marks as default. Chosen only to exercise the pipeline; it is not a representative sample and supports no ecosystem-wide conclusions.

**Definitions.** Well-scored root: Scorecard score of 7.0 or more. Low-scoring dependency: score below 4.0. Failing check: check score 0 to 4 (checks Scorecard could not evaluate are left out). Vulnerable dependency: the exact resolved version has at least one public OSV advisory; advisories that are aliases of each other (GHSA, PYSEC, CVE) count once. Dependencies built from the root's own repo are first-party and left out of the risk counts.

## Q2. Hidden dependency risk

Of **9** well-scored root packages, **3** depend on at least one low-scoring package, **2** on at least one package version with a known public vulnerability, and **4** on either.

| Root | Version | Own score | Inherited deps (transitive) | Scored | Low-scoring (direct) | Vulnerable (distinct advisories) | Graph from |
|---|---|---|---|---|---|---|---|
| Cargo actix-web | 4.21.0 | 6.7 | 151 (118) | 87% | 25 (4) | 2 (2) | Cargo.lock |
| Cargo clap | 4.6.10 | 6.6 | 12 (12) | 75% | 0 (0) | 0 (0) | Cargo.lock |
| Cargo reqwest | 0.13.5 | 5.0 | 171 (141) | 77% | 23 (1) | 0 (0) | Cargo.lock |
| Cargo serde_json | 1.0.157 | 6.5 | 10 (5) | 80% | 0 (0) | 0 (0) | Cargo.lock |
| Cargo tokio | 1.54.1 | 6.7 | 1 (0) | 100% | 0 (0) | 0 (0) | Cargo.lock |
| Maven com.fasterxml.jackson.core:jackson-databind | 2.23.0 | 7.9 | 2 (0) | 100% | 0 (0) | 0 (0) | deps.dev |
| Maven com.google.guava:guava | 33.8.0-jre | 8.8 | 3 (0) | 100% | 0 (0) | 0 (0) | deps.dev |
| Maven org.apache.httpcomponents.client5:httpclient5 | 5.6.5 | none | 3 (0) | 0% | 0 (0) | 0 (0) | deps.dev |
| Maven org.apache.logging.log4j:log4j-core | 2.25.5 | 8.3 | 8 (2) | 50% | 0 (0) | 0 (0) | deps.dev |
| Maven org.springframework:spring-core | 7.0.10 | 6.2 | 2 (0) | 50% | 0 (0) | 0 (0) | deps.dev |
| PyPI django | 5.2.19 | 6.5 | 2 (0) | 100% | 0 (0) | 0 (0) | deps.dev |
| PyPI fastapi | 0.162.4 | none | 10 (3) | 70% | 0 (0) | 0 (0) | deps.dev |
| PyPI flask | 3.1.3 | 7.1 | 6 (0) | 50% | 0 (0) | 0 (0) | deps.dev |
| PyPI requests | 2.34.2 | 7.7 | 4 (0) | 100% | 0 (0) | 0 (0) | deps.dev |
| PyPI scrapy | 2.20.0 | 7.1 | 47 (23) | 83% | 0 (0) | 1 (30) | deps.dev |
| npm axios | 1.21.1 | 7.4 | 29 (25) | 69% | 14 (2) | 0 (0) | deps.dev |
| npm eslint | 10.14.0 | 6.6 | 76 (46) | 68% | 33 (12) | 2 (5) | deps.dev |
| npm express | 5.3.0 | 8.9 | 67 (39) | 78% | 20 (6) | 0 (0) | deps.dev |
| npm mongoose | 9.12.1 | 6.9 | 18 (11) | 83% | 4 (1) | 0 (0) | deps.dev |
| npm webpack | 5.112.2 | 7.1 | 62 (45) | 90% | 31 (5) | 1 (1) | deps.dev |

**Vulnerable dependencies found.** All advisories below are already public in OSV.

| Root | Dependency | Depth | Advisories |
|---|---|---|---|
| cargo/actix-web@4.21.0 | cargo/cookie@0.16.2 | 1 | CVE-2026-140014 |
| cargo/actix-web@4.21.0 | cargo/h2@0.3.27 | 2 | GHSA-q83h-524g-xf6h |
| npm/eslint@10.14.0 | npm/cross-spawn@7.0.6 | 1 | CVE-2026-137197, CVE-2026-137198, CVE-2026-137199 |
| npm/eslint@10.14.0 | npm/minimatch@10.2.6 | 1 | CVE-2026-118764, CVE-2026-140006 |
| npm/webpack@5.112.2 | npm/terser@5.51.2 | 2 | CVE-2026-140012 |
| pypi/scrapy@2.20.0 | pypi/filelock@4.2.10 | 2 | CVE-2026-144333, CVE-2026-144334, CVE-2026-144335 +27 |

Caveat: deps.dev resolves each graph once and may not re-resolve it when a fix is released, while OSV is live. Several advisories above were published days before collection and already have a fixed release, so a fresh install may not be affected. Cargo graphs are resolved fresh at collection time, so they do not have this lag.

**Depth.** Across all root and dependency pairs:

| | Pairs | Scored | Low-scoring | Vulnerable |
|---|---|---|---|---|
| Direct | 214 | 163 | 31 (19% of scored) | 3 (1%) |
| Transitive | 470 | 379 | 119 (31% of scored) | 3 (1%) |

## Q1. Common security gaps

Share of scored repos failing each check. The unit is a unique source repo (roots and dependencies together), so a monorepo publishing many packages counts once.

| Check | PyPI (n=51) | npm (n=158) | Cargo (n=112) | Maven (n=10) | All (n=331) |
|---|---|---|---|---|---|
| CII-Best-Practices | 86% | 99% | 100% | 100% | 97% |
| Branch-Protection | 86% of 35 | 88% of 129 | 93% of 70 | 75% of 4 | 89% of 238 |
| SAST | 66% of 50 | 75% of 154 | 95% of 111 | 80% | 81% of 325 |
| Fuzzing | 47% | 98% | 71% | 40% | 79% |
| Pinned-Dependencies | 50% of 50 | 65% of 118 | 86% of 99 | 20% | 68% of 277 |
| Code-Review | 41% | 77% | 61% | 80% | 66% |
| Token-Permissions | 42% of 50 | 58% of 118 | 65% of 99 | 40% | 57% of 277 |
| Maintained | 16% | 68% | 47% | 10% | 51% |
| Security-Policy | 31% | 41% | 68% | 10% | 48% |
| Signed-Releases | 44% of 16 | 0% of 2 | 100% of 2 | n/a | 45% of 20 |
| CI-Tests | 0% of 7 | 33% of 27 | 0% of 2 | 33% of 3 | 26% of 39 |
| Vulnerabilities | 12% of 8 | 21% of 28 | 33% of 3 | 0% of 3 | 19% of 42 |
| Dependency-Update-Tool | 12% of 8 | 4% of 28 | 50% of 2 | 0% of 3 | 7% of 41 |
| License | 0% | 2% | 8% | 0% | 4% |
| Binary-Artifacts | 2% | 1% | 1% | 10% | 2% |
| Dangerous-Workflow | 0% of 50 | 0% of 118 | 0% of 99 | 0% | 0% of 277 |
| Packaging | 0% of 33 | 0% of 15 | 0% of 9 | 0% of 5 | 0% of 62 |
| Contributors | 0% of 7 | 0% of 27 | 0% of 2 | 0% of 3 | 0% of 39 |

## Q3. Shared weak points

Dependencies grouped by source repo, ranked by how many root packages they put at risk (low score or a known vulnerability at the version that root resolves to). These are candidates for help, not a judgement of their maintainers: a low score often reflects missing repo settings or automation rather than unsafe code.

| Source repo | Ecosystem | Score | Roots using it | Roots at risk | Advisories | Packages |
|---|---|---|---|---|---|---|
| github.com/debug-js/debug | npm | 2.8 | 3 | 3 | 0 | debug@4.4.3 |
| github.com/bluss/scopeguard | Cargo | 3.7 | 2 | 2 | 0 | scopeguard@1.2.0 |
| github.com/comex/rust-shlex | Cargo | 3.5 | 2 | 2 | 0 | shlex@2.0.1 |
| github.com/epoberezkin/fast-deep-equal | npm | 2.3 | 2 | 2 | 0 | fast-deep-equal@3.1.3 |
| github.com/epoberezkin/json-schema-traverse | npm | 3.0 | 2 | 2 | 0 | json-schema-traverse@0.4.1, json-schema-traverse@1.0.0 |
| github.com/hyperium/mime | Cargo | 3.0 | 2 | 2 | 0 | mime@0.3.18 |
| github.com/indexmap-rs/equivalent | Cargo | 3.5 | 2 | 2 | 0 | equivalent@1.0.3 |
| github.com/inspect-js/has-symbols | npm | 3.8 | 2 | 2 | 0 | has-symbols@1.1.0 |
| github.com/inspect-js/hasown | npm | 3.8 | 2 | 2 | 0 | hasown@2.0.4 |
| github.com/ljharb/get-intrinsic | npm | 3.8 | 2 | 2 | 0 | get-intrinsic@1.3.1 |
| github.com/ljharb/gopd | npm | 3.8 | 2 | 2 | 0 | gopd@1.2.0 |
| github.com/mathiasbynens/punycode.js | npm | 3.2 | 2 | 2 | 0 | punycode@2.3.1 |

Most widely shared dependencies regardless of risk (concentration):

| Source repo | Ecosystem | Score | Roots using it |
|---|---|---|---|
| github.com/vercel/ms | npm | 5.0 | 4 |
| github.com/burntsushi/memchr | Cargo | none | 3 |
| github.com/debug-js/debug | npm | 2.8 | 3 |
| github.com/definitelytyped/definitelytyped | npm | 6.6 | 3 |
| github.com/dtolnay/itoa | Cargo | 5.0 | 3 |
| github.com/dtolnay/proc-macro2 | Cargo | 5.1 | 3 |
| github.com/dtolnay/quote | Cargo | 4.3 | 3 |
| github.com/dtolnay/syn | Cargo | 5.8 | 3 |

## Open design questions: what this data says

**Thresholds.** How the headline answer moves with the low-score cut-off:

| Low-score cut-off | Inherited repos below it | Well-scored roots with at least one |
|---|---|---|
| below 3 | 50 of 316 (16%) | 3 of 9 |
| below 4 | 110 of 316 (35%) | 3 of 9 |
| below 5 | 162 of 316 (51%) | 5 of 9 |
| below 6 | 221 of 316 (70%) | 7 of 9 |

**Missing data.** Unique inherited package versions per ecosystem, by whether a Scorecard result could be attached:

| Ecosystem | Packages | Scored | Repo not scored | No repo link |
|---|---|---|---|---|
| PyPI | 63 | 78% | 21% | 2% |
| npm | 226 | 79% | 21% | 0% |
| Cargo | 248 | 79% | 20% | 1% |
| Maven | 17 | 53% | 12% | 35% |

**Stale scores.** 6 of 331 scored repos have a Scorecard result more than a year old (the repo has dropped out of the weekly scan): github.com/apache/logging-log4j2 (2024-04-22), github.com/bitflags/bitflags (2025-01-27), github.com/dcodeio/long.js (2022-08-15), github.com/glyph/automat (2022-08-15), github.com/pillarjs/encodeurl (2025-12-01), gitlab.com/kornelski/dunce (2023-11-20).

Root packages skipped because no dependency graph was available: none.
Root packages analysed at an older release because deps.dev had not yet resolved the newest one: pypi/django@5.2.19 (newest 6.1.4), pypi/fastapi@0.162.4 (newest 0.165.2), npm/axios@1.21.1 (newest 1.22.0), npm/eslint@10.14.0 (newest 10.16.0), npm/webpack@5.112.2 (newest 5.113.0), npm/mongoose@9.12.1 (newest 9.13.2), maven/org.springframework:spring-core@7.0.10 (newest 7.1.0), maven/org.apache.logging.log4j:log4j-core@2.25.5 (newest 2.25.6).

