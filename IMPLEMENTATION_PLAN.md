## OpenSSF BEAR: Measuring Inherited Supply Chain Risk Across Open Source Ecosystems
**Applicant:** Abhayraj Jaiswal  
**GitHub:** [abhayrajjais01](https://github.com/abhayrajjais01)  
**Email:** abhayraj916146@gmail.com  
**Term:** LFX Mentorship, Winter 2027 (Jan–Apr 2027)  
**Mentors:** Ejiro Oghenekome, Sal Kimmich  

## Table of Contents
1. [Prior Work & What I Learned](#1-prior-work--what-i-learned)
2. [Understanding the Problem: Inherited Risk](#2-understanding-the-problem-inherited-risk)
3. [Proposed Design: The Data Pipeline](#3-proposed-design-the-data-pipeline)
4. [Action Plan: Sampling & Data Collection](#4-action-plan-sampling--data-collection)
5. [Action Plan: Analysis & Fair Reporting](#5-action-plan-analysis--fair-reporting)
6. [12-Week Implementation Plan](#6-12-week-implementation-plan)
7. [Testing & Validation Strategy](#7-testing--validation-strategy)
8. [Risks and Mitigations](#8-risks-and-mitigations)
9. [Core Deliverables & Stretch Goals](#9-core-deliverables--stretch-goals)

---

## 1. Prior Work & What I Learned

Before applying, I built a [small prototype](README.md) of this pipeline on 20 popular packages from PyPI, npm, Cargo and Maven. My other open source work also helps here:

*   **Prototype of this project:** Collected dependency trees, Scorecard results and known vulnerabilities, once through public APIs and once through Syft and GUAC, and compared the two.
*   **Security fixes in Hyperledger Cacti:** Added input validation to a transaction handler ([#4287](https://github.com/hyperledger-cacti/cacti/pull/4287)) and stopped admin endpoints from leaking stack traces ([#4300](https://github.com/hyperledger-cacti/cacti/pull/4300)).
*   **Go and Python contributions:** 15 merged pull requests in [Velero](https://github.com/velero-io/velero) and 2 in [GreedyBear](https://github.com/GreedyBear-Project/GreedyBear), among more than 70 merged pull requests across open source projects.

### Gaps I Found
The prototype is too small to say anything about a whole ecosystem, but it showed where the hard parts are. The first two matter most, because the results come out wrong without any error:

*   **GUAC merges every SBOM into one graph:** Asked what `tokio` depends on, the merged graph gave 24 packages. Tokio's own SBOM lists one.
*   **Maven Central blocks Syft:** It answered some of Syft's requests with a notice, which Syft saved as if it were package data. The affected Java packages then appeared to have no dependencies.
*   **The score cut-off changes the answer:** With "low" meaning under 4 out of 10, 3 of 9 well-scored packages depended on something low. Under 6, it was 7 of 9.
*   **Old data raises false alarms:** Three dependencies flagged as vulnerable had already been fixed in a fresh install.
*   **Missing scores:** About 1 in 5 dependency repositories had no public Scorecard result. Some only looked unscored because of capital letters in the repository name.
*   **Java tooling:** Syft could not finish 3 of the 5 Java packages within 20 minutes each.
*   **Stale scores in GUAC:** The Scorecard data GUAC loaded was a median of 105 days old, against 7 days from the Scorecard API.

---

## 2. Understanding the Problem: Inherited Risk

[OpenSSF Scorecard](https://github.com/ossf/scorecard) measures a project's own security practices. A project can score well and still depend on packages that are poorly maintained or have known vulnerabilities. Earlier research, such as [Zahan et al.](https://arxiv.org/abs/2210.14884), has looked at scores and vulnerabilities for npm and PyPI packages. This project builds on it by looking at whole dependency trees in more ecosystems.

The three questions to answer:

1.  **Common security gaps:** Which Scorecard checks fail most often, and does this differ between ecosystems?
2.  **Hidden dependency risk:** How often do well-scored projects depend on low-scoring or vulnerable packages?
3.  **Shared weak points:** Do many projects rely on the same few weak packages?

---

## 3. Proposed Design: The Data Pipeline

```mermaid
graph TD
    subgraph SG1 [Choose]
        CRIT[Criticality Score]
        SAMPLE[Agreed package sample]
    end

    subgraph SG2 [Collect and Link]
        SYFT[Syft SBOMs]
        CARD[Scorecard results]
        OSV[OSV vulnerabilities]
        GUAC[GUAC graph]
    end

    subgraph SG3 [Deliver]
        ANSWERS[Answers to the three questions]
        DATA[Public dataset]
        REPORT[Report and user guide]
    end

    CRIT --> SAMPLE
    SAMPLE --> SYFT
    SYFT --> GUAC
    CARD --> GUAC
    OSV --> GUAC
    GUAC --> ANSWERS
    GUAC --> DATA
    ANSWERS --> REPORT
```

### The "Show Your Gaps" Rule
Every number in the dataset and report will say where it came from, when it was collected and what is missing. A dependency with no score is never counted as safe or unsafe.

---

## 4. Action Plan: Sampling & Data Collection

### 4.1 Choosing a Fair Sample
*   **Criticality Score:** Use it to find important projects in each ecosystem.
*   **Balance:** Take the same number from each ecosystem so one does not crowd out the others. I suggest starting with about 50 packages each and adjusting with the mentors.
*   **Repeatable:** Record the exact package versions, operating system and language versions.

### 4.2 Collecting and Linking
*   **SBOMs:** Run Syft on a fresh install of each package, because that is what a new user gets. A library's own lockfile is normally ignored when someone installs it. Versions change over time, so record the install date. For Java, use a real Maven build.
*   **Scores:** Use published Scorecard results first, and run Scorecard only where none exists.
*   **Vulnerabilities:** Use OSV, so only publicly known issues are included.
*   **Linking:** Load everything into GUAC with a lasting database. Read each package's dependencies from its own SBOM, because GUAC merges all SBOMs into one graph.

---

## 5. Action Plan: Analysis & Fair Reporting

### 5.1 Answering the Questions
*   **Cut-offs:** Show results at several score cut-offs, not just one.
*   **Checks:** Look at individual Scorecard checks as well as the overall score.
*   **Depth:** Follow the whole dependency tree, and report direct and indirect dependencies separately.

### 5.2 Reporting Without Blame
*   **Totals first:** Share ecosystem-level results by default.
*   **Help, not shame:** Describe shared weak points as places where help is needed.
*   **Check for a fix:** Before raising a warning, check whether a fixed version already exists.
*   **Responsible disclosure:** Report only vulnerabilities already public in OSV, and send anything new privately to the maintainers.

---

## 6. 12-Week Implementation Plan

Dates assume week 1 starts on 18 January 2027, which puts the project's week 6 checkpoint on 26 February and the end of week 12 on 9 April.

```mermaid
gantt
    title Inherited Risk 12-Week Roadmap (2027)
    dateFormat YYYY-MM-DD
    axisFormat %d %b

    section Phase 1 Setup and Sample
    Tools and earlier research       :p1, 2027-01-18, 14d
    Agree the sample                 :p2, 2027-02-01, 14d
    Trial collection                 :p2b, 2027-02-01, 14d

    section Phase 2 Collect
    SBOMs, scores and vulnerabilities :p3, 2027-02-15, 14d

    section Phase 3 Link and Answer
    Load into GUAC and first answers :p4, 2027-03-01, 14d

    section Phase 4 Analyse and Deliver
    Analyse patterns                 :p5, 2027-03-15, 14d
    Publish the dataset              :p6, 2027-03-29, 7d
    Report and presentation          :p7, 2027-04-05, 5d
```

### Roadmap Summary

| Phase | Weeks | Focus Area | Key Deliverable |
| :--- | :--- | :--- | :--- |
| **Phase 1** | 1–4 | Setup & Sample | Sampling method and package list agreed with mentors, and a trial collection |
| **Phase 2** | 5–6 | Data Collection | Scorecard results and SBOMs for the sample and its dependencies |
| **Phase 3** | 7–8 | Linking & First Answers | Data linked in GUAC, first answers to all three questions |
| **Phase 4** | 9–12 | Analysis & Delivery | Public dataset, report, user guide and final presentation |

### Staying in Touch
*   **Weekly update:** Send the mentors a short written note on what is done, what is next and what is blocked.
*   **BEAR meetings:** Join the working group's meetings and share progress there.

---

### Phase 1: Setup and Sample

#### Weeks 1–2: Tools and Earlier Research
**Tasks:**
- Set up Scorecard, Syft, GUAC and OSV, with fixed tool versions.
- Read earlier research on Scorecard scores and vulnerabilities.
- Agree with the mentors what "well-scored", "low-scoring" and "vulnerable" mean.

**Deliverables:**
- A working setup that anyone can repeat.
- A short summary of earlier research and agreed definitions.

#### Weeks 3–4: Agreeing the Sample and a Trial Run
**Tasks:**
- Build a candidate list with Criticality Score.
- Run a trial collection on a few packages from each ecosystem. The prototype already runs, so this can start early.
- Use the trial to estimate how long the full collection will take.
- Settle the sample size and method with the mentors.

**Deliverables:**
- Written sampling method.
- Final package list.
- Trial dataset, with a time estimate for the full collection.

### Phase 2: Data Collection

#### Week 5: SBOMs
**Tasks:**
- Generate SBOMs for every package in the sample.
- Build Java packages with Maven.
- Check each SBOM for missing or test-only dependencies.

**Deliverables:**
- SBOMs for the whole sample, with failures listed.

#### Week 6: Scores and Vulnerabilities
**Tasks:**
- Match every dependency to its source repository.
- Collect Scorecard results and OSV vulnerabilities.
- Measure how much data is missing and why.

**Deliverables:**
- Raw dataset and a gap report (by 26 February).

### Phase 3: Linking and First Answers

#### Week 7: Loading into GUAC
**Tasks:**
- Load SBOMs, scores and vulnerabilities into GUAC.
- Compare a sample of GUAC's results with the raw data.

**Deliverables:**
- Linked graph that passes the comparison.

#### Week 8: First Answers
**Tasks:**
- Write a query for each of the three questions.
- Review the first results with the mentors.

**Deliverables:**
- First answers to all three questions.

### Phase 4: Analysis and Delivery

#### Weeks 9–10: Analysing Patterns
**Tasks:**
- Compare ecosystems.
- Test several score cut-offs and individual checks.
- Find the shared weak points.

**Deliverables:**
- Draft findings with charts.

#### Week 11: Publishing the Dataset
**Tasks:**
- Clean and document the dataset.
- Ask someone else to rerun the pipeline from the instructions.

**Deliverables:**
- Public dataset.

#### Week 12: Report and Presentation
**Tasks:**
- Write the short report and user guide.
- Prepare the final presentation for the BEAR community.

**Deliverables:**
- Report, user guide and final presentation.

---

## 7. Testing & Validation Strategy

1.  **Two ways, one answer:** Check a sample of results against a second source, as the prototype does, and explain every difference.
2.  **Automated tests:** Test the parsing and analysis code so that a tool upgrade cannot change results silently.
3.  **Repeatable runs:** Fix tool versions and record collection dates, so others can rerun the work.
4.  **Mentor review:** Discuss definitions and findings with the mentors before anything is published.

---

## 8. Risks and Mitigations

### 8.1 Collection Takes Too Long
*   **The Risk:** Large dependency trees and GitHub rate limits slow everything down.
*   **Mitigation:** Start with a smaller sample that covers every ecosystem, use published results first and save what has already been collected.
*   **Fallback:** Decide at the end of week 4, using the trial collection. If the full sample will not be ready by 26 February, cut it to 25 packages per ecosystem first. If that is still too slow, move Java (Maven) to a stretch goal.

### 8.2 Too Much Missing Data
*   **The Risk:** Gaps in scores or SBOMs make an ecosystem look safer or riskier than it is.
*   **Mitigation:** Report coverage next to every result and do not compare ecosystems where coverage is very uneven.

### 8.3 Tools Do Not Fit Together
*   **The Risk:** One tool cannot read another's output. In the prototype, GUAC could not read the newest SBOM format Syft writes.
*   **Mitigation:** Fix tool versions, convert formats where needed and add a test for each hand-over.

### 8.4 Findings Are Read as Blame
*   **The Risk:** A list of weak packages could be used against volunteer maintainers.
*   **Mitigation:** Report totals first and frame results around where help is needed.

---

## 9. Core Deliverables & Stretch Goals

### Core Deliverables
1.  **Pipeline:** Combines Scorecard, Syft, GUAC and OSV.
2.  **Public Dataset:** With sources, dates and gaps recorded.
3.  **Short Report:** Answers to the three questions.
4.  **User Guide:** How to rerun the work.
5.  **Final Presentation:** For the BEAR community.

### Stretch Goals
1.  **More ecosystems:** Add Go modules.
2.  **"Where help is needed" page:** A simple view of the most shared weak points.
