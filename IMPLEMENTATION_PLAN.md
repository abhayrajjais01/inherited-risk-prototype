# Implementation plan: measuring inherited supply chain risk

My plan for the OpenSSF BEAR mentorship project, Winter 2027. It is a starting point to
discuss with the mentors, not a fixed design.

**The question:** do projects with good Scorecard scores still inherit risk from weak or
vulnerable dependencies?

**Three things to find out:**

1. Which Scorecard checks fail most often, and does this differ between ecosystems?
2. How often do well-scored projects depend on low-scoring or vulnerable packages?
3. Do many projects rely on the same few weak packages?

## Where I am starting from

I built a [small first version](README.md) on 20 popular packages. It is too small to say
anything about a whole ecosystem, but it showed where the work is hard:

| What happened | What it means for the plan |
|---|---|
| With "weak" meaning a score under 4, 3 of 9 well-scored packages relied on something weak. Under 6, it was 7 | Always show more than one cut-off |
| Three dependencies flagged as vulnerable were already fixed in a fresh install | Install fresh, and check for a fix before raising a warning |
| Syft could not finish 3 of the 5 Java packages in time | Use a real Maven build for Java |
| The Scorecard data GUAC loaded was a median of 105 days old, against 7 days from the Scorecard API | Load fresh results and record the date of every score |
| Mixed-up capital letters in repository names made many projects look unscored | Check why data is missing before counting it as missing |

## Timeline

| Weeks | Work | What you get at the end |
|---|---|---|
| 1 to 4 | Set up Scorecard, Syft, GUAC and OSV. Read earlier research on Scorecard and vulnerabilities. Agree how to choose the sample | A written sampling method and the list of packages |
| 5 and 6 | Collect Scorecard results and SBOMs for the sample and its dependencies (due 26 February) | The raw data, with a note on every gap |
| 7 and 8 | Load everything into a lasting GUAC database and write queries for the three questions | First answers to all three |
| 9 to 11 | Study the patterns, test different cut-offs, publish the dataset | A public dataset that others can rerun |
| 12 | Write up | Short report, user guide and final presentation |

## The open design questions

**How to choose the sample.** Use Criticality Score to find important projects, then take a
set number from each ecosystem so that one does not crowd out the others. Record the
operating system and language versions used for every install.

**What counts as a good or low score.** Report the overall score at several cut-offs, and
look at individual checks too, because two projects with the same score can be weak in very
different ways.

**What to do with missing data.** Never treat "no score" as either good or bad. Report how
much is missing in each ecosystem, and why: no source repository found, no Scorecard result,
or an incomplete SBOM.

**How deep to go.** Follow the whole dependency tree, and report direct and indirect
dependencies separately.

**How to report fairly.** Share totals by default. Describe shared weak points as places
where help is needed, not as a list of bad maintainers. Report only vulnerabilities that are
already public in OSV, and send anything new privately to the maintainers.

## What could go wrong

| Risk | What I would do |
|---|---|
| Collecting data takes much longer than expected | Start with a smaller sample that still covers every ecosystem, then grow it |
| GitHub limits how many Scorecard scans can run | Use published Scorecard results first, and scan only what is missing |
| A tool cannot read another tool's output | Fix the versions of every tool and write them down with the data |

## How I will work

A short written update to the mentors each week, code and data in a public repository from
the start, and questions raised early rather than at the end.
