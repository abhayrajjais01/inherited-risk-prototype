# Inherited supply chain risk: a prototype

A small, working first pass at the question behind the OpenSSF BEAR mentorship project
[*Measuring Inherited Supply Chain Risk Across Open Source Ecosystems*](https://mentorship.linuxfoundation.org/programs/fa3d8ae0-1ee1-4589-9d9e-00a9b3edd61a):

> Do projects with good OpenSSF Scorecard scores still inherit risk from weak or vulnerable dependencies?

It takes 20 well-known packages across PyPI, npm, Cargo and Maven, resolves their full
dependency trees, attaches a Scorecard result and the known OSV vulnerabilities to every
dependency, and answers the project's three questions.

It does this twice, in two independent pipelines, and checks one against the other:

- **API pipeline:** dependency trees from deps.dev, scores from the Scorecard API,
  vulnerabilities from OSV. Report: [results/report.md](results/report.md).
- **Syft + GUAC pipeline:** the four tools the project names. Syft makes an SBOM of a real
  install of each package; GUAC loads the SBOMs and adds OSV vulnerabilities and Scorecard
  results. Report: [results/report_guac.md](results/report_guac.md).
- **Cross-check:** [results/crosscheck.md](results/crosscheck.md) compares the two, root by root.

This is an exploration made before the mentorship starts, to learn the tools and find out
where the data breaks. It is not the mentorship's deliverable: the sample is small and
hand-picked (see [Next steps](#next-steps)).

## How it works

```
                 API pipeline
sample.json ─► collect.py ─────────────────────────────► results/dataset.json ──────┬─► analyze.py ─► results/report.md
               deps.dev graphs (Cargo: Cargo.lock)                                   │
               deps.dev package → repo                                               ├─► compare.py ─► results/crosscheck.md
               Scorecard API, OSV                                                    │
                                                                                     │
                 Syft + GUAC pipeline (same roots, same versions)                    │
               sbom.py ─► results/sboms/*.cdx.json ─► guac_pipeline.py ─► results/dataset_guac.json ─┴─► analyze.py ─► results/report_guac.md
               real install per root,               GUAC (in memory):
               Syft scan, cleaned,                    --add-vuln-on-ingest     OSV
               CycloneDX 1.6                          --add-depsdev-on-ingest  repo + Scorecard
                                                    exported over GraphQL
```

| File | What it does |
|---|---|
| `clients.py` | Small clients for deps.dev, the Scorecard API and OSV, with an on-disk cache |
| `cargo_lock.py` | Builds Cargo dependency graphs from a real `Cargo.lock` (see the findings for why) |
| `collect.py` | API pipeline: collects everything for the sample into `results/dataset.json` |
| `sbom.py` | Builds a minimal real project per root (pip, npm, cargo, Maven POM), runs Syft, removes the probe project and Maven test-scope packages, writes CycloneDX 1.6 |
| `guac_pipeline.py` | Starts a local GUAC server, ingests the SBOMs with OSV and deps.dev enrichment, exports the graph over GraphQL into `results/dataset_guac.json` |
| `analyze.py` | Answers Q1 to Q3 from either dataset, with no network calls |
| `compare.py` | Cross-checks the two datasets: trees, versions, vulnerabilities, Scorecard results |
| `scripts/install-tools.sh` | Downloads pinned Syft (v1.57.2) and GUAC (v1.1.0) binaries and verifies their checksums |
| `tests/` | Offline unit tests (no network, no tools needed) |

Python 3.11+ standard library only. The Syft + GUAC pipeline also needs Linux x86-64,
`pip`, `npm` and `cargo`.

```bash
# API pipeline
python3 collect.py                 # about 2 minutes on a cold cache; re-runs are instant and identical
python3 analyze.py                 # add --low 5 to change the low-score cut-off

# Syft + GUAC pipeline
scripts/install-tools.sh           # once
python3 sbom.py                    # PyPI, npm and Cargo take minutes; Maven can take much longer (see findings)
python3 guac_pipeline.py           # about a minute
python3 analyze.py --data results/dataset_guac.json --report results/report_guac.md --summary results/summary_guac.json
python3 compare.py

python3 -m unittest discover -s tests -v
```

## Results on this sample

Definitions: a *well-scored* root scores 7.0 or more; a *low-scoring* dependency scores
below 4.0; a *vulnerable* dependency is an exact resolved version with a public OSV
advisory. Dependencies built from the root's own repo (for example `tokio-macros` in the
tokio repo) are first-party and are left out.

- **Q2, hidden dependency risk.** Of 9 well-scored roots, 3 depend on at least one low-scoring
  package and 2 on a package version with a known public vulnerability; 4 on either.
  Low scores are more common deeper in the tree: 31% of scored transitive dependencies are
  low-scoring, against 19% of direct ones.
- **Q1, common gaps.** Across 331 scored repos the most-failed checks are CII-Best-Practices
  (97%), Branch-Protection (89% of those Scorecard could evaluate), SAST (81%), Fuzzing (79%)
  and Pinned-Dependencies (68%). Ecosystems differ: Maintained fails for 68% of npm repos and
  16% of PyPI repos.
- **Q3, shared weak points.** The low-scoring packages that put the most roots at risk are small
  npm utilities (`debug`, `fast-deep-equal`, `get-intrinsic`, `hasown`, and others) and Rust
  crates (`scopeguard`, `shlex`, `mime`, `equivalent`). With 20 roots, no single package is
  shared by more than 4, so this question needs a much larger sample.

**Syft + GUAC pipeline.** It covers 17 of the 20 roots: Syft could not resolve spring-core,
log4j-core or httpclient5 within 20 minutes each (finding 12). On those 17 roots both
pipelines find 8 well-scored roots, 3 of them with a low-scoring dependency. The API pipeline
finds 2 with a vulnerable dependency, the GUAC pipeline 1, because fresh installs had already
picked up the fixes (finding 8). Of the 17 dependency trees, 12 contain the same packages in
both pipelines and 6 match down to the versions. The four most-failed Scorecard checks and
most of the shared weak points are the same. Details: [results/crosscheck.md](results/crosscheck.md).

These numbers describe this hand-picked sample only.

## What the data showed

These are the most useful outcomes so far. Each one bears on one of the project's open
design questions.

### From the API pipeline

1. **deps.dev's Cargo graphs include dev-dependencies.** `anyhow` has no runtime dependencies,
   but its deps.dev graph lists 42 of them. Many recent crates fail to resolve at all
   (`trybuild/^1.0.108: no candidates found`, where `trybuild` is a test-only tool). So for
   Cargo the prototype generates a real `Cargo.lock` and reads it, which is the same file an
   SBOM tool would scan. *(Missing data, SBOM quality)*
2. **The Scorecard API is case-sensitive, but deps.dev lowercases repo names.**
   `github.com/automattic/mongoose` returns 404, while `github.com/Automattic/mongoose` works.
   A naive join made 116 of 419 repos (28%) look unscored. Recovering the original spelling
   from package metadata brought that down to 88 (21%). *(Missing data)*
3. **About 1 in 5 dependency repos has no public Scorecard result at all**, for example
   `BurntSushi/memchr`, a widely used Rust crate. For Maven, 35% of dependencies have no
   source-repo link in deps.dev. *(Missing data)*
4. **The public Scorecard API leaves some checks out for most repos.** `Vulnerabilities`,
   `CI-Tests`, `Contributors` and `Dependency-Update-Tool` are present for only 39 to 42 of
   331 repos. That is one reason to join OSV directly rather than rely on Scorecard's own
   `Vulnerabilities` check. *(Thresholds: overall score or individual checks)*
5. **Some Scorecard results are years old.** 6 repos' latest result is more than a year old,
   including `apache/logging-log4j2` (April 2024), whose 8.3 counts as "well scored" here.
6. **Graph freshness and advisory freshness differ.** deps.dev resolved some graphs before a
   fix was released, while OSV is live. Both vulnerable dependencies behind the Q2 answer
   (`filelock` under scrapy, `terser` under webpack) have advisories published days before
   collection and already have a fixed release. *(Fair reporting)*
7. **The headline answer depends heavily on the cut-off.** "Well-scored roots with a
   low-scoring dependency" is 3 of 9 with a cut-off below 4, 5 of 9 below 5, and 7 of 9
   below 6. Any final report should show this sensitivity, not one number. *(Thresholds)*

### From adding Syft and GUAC

8. **Fresh installs confirm finding 6.** The API pipeline flags 3 dependencies as vulnerable
   that the Syft pipeline does not. In each case the fresh install resolved the fixed release:
   `filelock` 4.2.10 became 4.3.3 (fixed in 4.3.0), `terser` 5.51.2 became 5.51.4 (fixed in
   5.51.3), `cross-spawn` 7.0.6 became 7.1.2 (fixed in 7.1.1). Counting advisories against a
   stale graph overstates risk. *(Fair reporting)*
9. **GUAC merges every SBOM into one shared graph, so a root's tree must be read per SBOM.**
   `tokio` on its own has 1 dependency. Inside reqwest's SBOM more of tokio's features are on,
   so there it has more. Following GUAC's merged `IsDependency` edges from tokio gives 24
   dependencies; reading only the edges its own SBOM asserts (`HasSBOM.includedDependencies`)
   gives the correct 1. Any GUAC query for "the dependencies of X" has to choose which SBOM it
   means. *(Depth)*
10. **The same package has different dependency trees on different Python versions.** scrapy
    requires `backports-zstd` only on Python below 3.14. The real install (Python 3.12)
    includes it; deps.dev's tree does not. The sample needs a fixed target platform and
    interpreter, recorded with the dataset. *(Sampling, SBOM quality)*
11. **Tool versions do not line up.** Syft v1.57 writes CycloneDX 1.7 by default; GUAC v1.1.0
    cannot parse 1.7 and reports the document type as `UNKNOWN`. The prototype writes 1.6.
12. **Syft's Maven resolution is the weakest link.**
    - Maven Central (`repo1.maven.org`) answers Syft's resolver with a plain-text notice
      ("This tool has been identified as abusive and/or wasteful..."). Syft caches that notice
      as if it were the POM, and the affected packages silently get no dependencies at all
      (16 of the first 75 POMs). The prototype uses Google's mirror of Maven Central and
      checks the cache for non-POM files after every scan.
    - Syft also resolves every test-scope dependency of every dependency, then marks them as
      test: jackson-databind took 15 minutes and 1,261 resolved packages to end up with 6.
    - For spring-core, log4j-core and httpclient5 that walk did not finish within 20 minutes
      each, so those three roots have no SBOM and are missing from the GUAC pipeline.
    - Scope is stored on the package, not the dependency edge. `junit-jupiter-api` is `test`
      in jackson-databind's own POM but `compile` under `junit-jupiter`, so it is labelled
      `compile` and stays in jackson-databind's tree.

    A real Maven build (`mvn dependency:tree`, or the CycloneDX Maven plugin) would avoid all
    of these. *(Missing data, SBOM quality)*
13. **Where GUAC's Scorecard data comes from matters.** GUAC's built-in Scorecard certifier
    runs a full Scorecard scan of each repo against the GitHub API. For about 400 repos that
    means hours and GitHub rate limits, so the prototype uses `--add-depsdev-on-ingest`
    instead, which loads deps.dev's copy of Scorecard. That copy is a single snapshot dated
    24 August 2026: a median of 105 days old at collection, against 7 days for the Scorecard
    API. Where both have a score, 79 of 294 repos differ by half a point or more (for example
    `pallets/markupsafe`: 7.3 now, 5.6 in deps.dev's copy). That is enough to change which
    roots count as well scored: webpack is 7.1 in the API and 5.6 in deps.dev's copy, actix-web
    6.7 and 7.0. Any dataset must record the scan date next to every score.
    *(Thresholds, Missing data)*

## Next steps

These map onto the mentorship's weeks 1 to 8:

- **Sampling with Criticality Score** instead of a hand-picked list, stratified by ecosystem,
  with a fixed target platform and interpreter version for every install.
- **SBOMs from real project lockfiles** (the sampled projects' own `package-lock.json`,
  `Cargo.lock`, `poetry.lock` and so on) rather than probe installs, and a real Maven build
  for Java.
- **Fresher Scorecard data in GUAC:** load the Scorecard API's results as documents, and use
  GUAC's Scorecard certifier only for repos the API has not scored, within a GitHub API budget.
- **Ask the three questions as GUAC GraphQL queries** directly, scoped per SBOM, and keep
  `compare.py` as a regression check.
- **A persistent GUAC backend** (Postgres via `guac-postgres-compose.yaml`) so the dataset can
  be queried after the run.
- **Report fairly:** aggregate by default, frame shared weak points as "where help is needed",
  and check whether a fix already exists before counting an advisory.

## Known limitations

- Cargo graphs cover all target platforms (Cargo.lock does not filter by platform), so
  Windows- and WASM-only crates are included.
- Maven graphs from deps.dev may include optional or provided-scope dependencies
  (log4j-core lists OSGi annotation packages).
- When deps.dev had not resolved a root's newest release, an older release is analysed;
  the report lists which ones.
- Two roots (fastapi, httpclient5) have no Scorecard result themselves, so they are not
  counted as well-scored or otherwise.
- The Syft SBOMs come from probe installs on Linux x86-64 with Python 3.12 and wheels only,
  resolved at the time `sbom.py` ran, so their versions can differ from deps.dev's graphs.
- The GUAC pipeline gets package-to-repo links and Scorecard results from deps.dev through
  GUAC, so its scores are deps.dev's older copy (finding 13), not the live Scorecard API.
- GUAC runs with its in-memory store and is rebuilt on every run; nothing persists.
