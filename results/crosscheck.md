# Cross-check: API pipeline vs Syft + GUAC pipeline

Both pipelines analyse the same 20 root packages at the same versions. The API pipeline takes dependency trees from deps.dev (Cargo: a generated Cargo.lock), Scorecard from the Scorecard API and vulnerabilities from OSV. The GUAC pipeline takes dependency trees from Syft SBOMs of real installs; GUAC adds OSV vulnerabilities, and source repos plus Scorecard results from deps.dev.

## Headline answer (Q2) from each pipeline

| | API pipeline, all 20 roots | API pipeline, same 17 roots as GUAC | GUAC pipeline |
|---|---|---|---|
| Well-scored roots | 9 | 8 | 8 |
| ...with a low-scoring dependency | 3 | 3 | 3 |
| ...with a vulnerable dependency | 2 | 2 | 1 |
| ...with either | 4 | 4 | 3 |

Not in the GUAC pipeline (no SBOM): maven/org.apache.httpcomponents.client5:httpclient5@5.6.5, maven/org.apache.logging.log4j:log4j-core@2.25.5, maven/org.springframework:spring-core@7.0.10.

## Dependency trees

Dependencies compared by package name; a name in both trees at different versions counts under 'Version differs'.

| Root | API | Syft | Only API | Only Syft | Version differs |
|---|---|---|---|---|---|
| pypi/requests@2.34.2 | 4 | 4 | 0 | 0 | 3 |
| pypi/flask@3.1.3 | 6 | 6 | 0 | 0 | 0 |
| pypi/django@5.2.19 | 2 | 2 | 0 | 0 | 0 |
| pypi/fastapi@0.162.4 | 10 | 10 | 0 | 0 | 5 |
| pypi/scrapy@2.20.0 | 47 | 48 | 0 | backports-zstd | 11 |
| npm/express@5.3.0 | 67 | 64 | async-function, async-generator-function, generator-function | 0 | 4 |
| npm/axios@1.21.1 | 29 | 26 | async-function, async-generator-function, generator-function | 0 | 2 |
| npm/eslint@10.14.0 | 74 | 75 | 0 | @isaacs/nonrecursive-glob-match | 7 |
| npm/webpack@5.112.2 | 62 | 62 | 0 | 0 | 16 |
| npm/mongoose@9.12.1 | 18 | 18 | 0 | 0 | 5 |
| cargo/serde_json@1.0.157 | 10 | 10 | 0 | 0 | 0 |
| cargo/tokio@1.54.1 | 1 | 1 | 0 | 0 | 0 |
| cargo/reqwest@0.13.5 | 167 | 167 | 0 | 0 | 5 |
| cargo/clap@4.6.10 | 14 | 14 | 0 | 0 | 0 |
| cargo/actix-web@4.21.0 | 153 | 153 | 0 | 0 | 1 |
| maven/com.google.guava:guava@33.8.0-jre | 5 | 5 | 0 | 0 | 0 |
| maven/com.fasterxml.jackson.core:jackson-databind@2.23.0 | 2 | 6 | 0 | org.apiguardian:apiguardian-api, org.junit.jupiter:junit-jupiter-api, org.junit.platform:junit-platform-commons +1 | 0 |
| maven/org.springframework:spring-core@7.0.10 | | | | | missing from GUAC |
| maven/org.apache.logging.log4j:log4j-core@2.25.5 | | | | | missing from GUAC |
| maven/org.apache.httpcomponents.client5:httpclient5@5.6.5 | | | | | missing from GUAC |

Of 17 trees in both pipelines, 12 contain the same package names and 6 are identical down to the versions.

## Vulnerable dependencies

| | Root and dependency pairs |
|---|---|
| Found by both | 3 |
| API pipeline only | npm/cross-spawn@7.0.6 (in npm/eslint@10.14.0), npm/terser@5.51.2 (in npm/webpack@5.112.2), pypi/filelock@4.2.10 (in pypi/scrapy@2.20.0) |
| GUAC pipeline only | none |

Where only one pipeline flags a dependency, the fresh install behind the Syft SBOM resolved a different version: npm/cross-spawn@7.0.6 became 7.1.2 in npm/eslint@10.14.0; npm/terser@5.51.2 became 5.51.4 in npm/webpack@5.112.2; pypi/filelock@4.2.10 became 4.3.3 in pypi/scrapy@2.20.0.

## Scorecard results

Repos scored by both: 294. Scored only via the Scorecard API: 37. Scored only via GUAC's deps.dev copy: 14.

Where both have a score, the median absolute difference is 0.20 points and 79 repos differ by half a point or more. The median result is 7 days old from the Scorecard API and 105 days old from deps.dev's copy.

| Repo | Scorecard API | deps.dev copy (GUAC) |
|---|---|---|
| github.com/jhpratt/deranged | 5.4 (2026-10-19) | 3.3 (2026-08-24) |
| github.com/hiddentao/fast-levenshtein | 4.1 (2026-11-30) | 2.1 (2026-08-24) |
| github.com/jsdom/tr46 | 5.7 (2026-11-09) | 3.8 (2026-08-24) |
| github.com/gulpjs/glob-parent | 5.6 (2026-11-30) | 3.7 (2026-08-24) |
| github.com/pallets/markupsafe | 7.3 (2026-11-30) | 5.6 (2026-08-24) |

