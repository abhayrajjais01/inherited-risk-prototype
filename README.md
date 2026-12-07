# Inherited supply chain risk: a prototype

A small, working first pass at the question behind the OpenSSF BEAR mentorship project
[*Measuring Inherited Supply Chain Risk Across Open Source Ecosystems*](https://mentorship.linuxfoundation.org/programs/fa3d8ae0-1ee1-4589-9d9e-00a9b3edd61a):

> Do projects with good OpenSSF Scorecard scores still inherit risk from weak or vulnerable dependencies?

It takes 20 well-known packages across PyPI, npm, Cargo and Maven, resolves their full
dependency trees, attaches a Scorecard result and the known OSV vulnerabilities to every
dependency, and answers the project's three questions. The full output is in
[results/report.md](results/report.md).

This is an exploration made before the mentorship starts, to learn the data sources and
find out where they break. It is not the mentorship's deliverable: the sample is small and
hand-picked, and Syft and GUAC are not used yet (see [Next steps](#next-steps)).

## How it works

```
sample.json ─► collect.py ───────────────────────────────────────► results/dataset.json ─► analyze.py ─► results/report.md
               │ 1. dependency tree     deps.dev (Cargo: Cargo.lock)                                    results/summary.json
               │ 2. package → repo      deps.dev
               │ 3. repo → Scorecard    api.securityscorecards.dev
               │ 4. version → advisories OSV (aliases merged)
```

| File | What it does |
|---|---|
| `clients.py` | Small clients for deps.dev, the Scorecard API and OSV, with an on-disk cache |
| `cargo_lock.py` | Builds Cargo dependency graphs from a real `Cargo.lock` (see the first finding below for why) |
| `collect.py` | Collects everything for the sample into one portable `dataset.json` |
| `analyze.py` | Answers Q1 to Q3 from `dataset.json` alone, with no network calls |
| `tests/` | Offline unit tests for the graph, alias, Cargo.lock and analysis logic |

Python 3.11+ standard library only. `cargo` is optional and is used for Cargo graphs when present.

```bash
python3 collect.py        # about 2 minutes on a cold cache; re-runs are instant and identical
python3 analyze.py        # add --low 5 to change the low-score cut-off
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

These numbers describe this hand-picked sample only.

## What the data showed

These are the most useful outcomes so far. Each one bears on one of the project's open
design questions.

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

## Next steps

These map onto the mentorship's weeks 1 to 8:

- **Syft SBOMs in place of deps.dev graphs**, built from each project's real lockfiles, so
  dependency scope (runtime, dev, optional, platform) is explicit rather than inferred.
- **Ingest into GUAC** and run the three questions as GUAC queries, using this prototype's
  output as a cross-check.
- **Sampling with Criticality Score** instead of a hand-picked list, stratified by ecosystem.
- **Run the Scorecard CLI** for repos missing from the public API, and record the scan date
  next to every score.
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
