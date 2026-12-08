"""Step 2: answer the project's three questions from results/dataset.json.

  Q1 Common security gaps   Which Scorecard checks fail most often, and does
                            this differ between ecosystems?
  Q2 Hidden dependency risk How often do well-scored projects depend on
                            low-scoring or vulnerable packages?
  Q3 Shared weak points     Do many projects rely on the same few weak
                            packages?

Also reports data coverage (missing data) and how the answers move when the
"low score" threshold changes. Writes results/report.md and
results/summary.json. Makes no network calls.

Usage: python3 analyze.py [--data results/dataset.json] [--low 4.0]
"""

import argparse
import datetime
import json
from collections import Counter, defaultdict

# These cut-offs are choices, not facts. Scorecard has no official
# "pass" line, so the report shows how sensitive the answers are to them.
GOOD_ROOT = 7.0         # a root package whose repo scores >= this is "well scored"
LOW_DEP = 4.0           # a dependency whose repo scores < this is "low scoring"
CHECK_FAIL_BELOW = 5    # a single check scoring 0..4 counts as failing; -1 = not evaluated
THRESHOLDS = [3.0, 4.0, 5.0, 6.0]

ECOSYSTEM_NAMES = {"PYPI": "PyPI", "NPM": "npm", "CARGO": "Cargo", "MAVEN": "Maven"}


def eco(system):
    return ECOSYSTEM_NAMES.get(system, system)


# ------------------------------------------------------------------ records

def dependency_records(data, low=LOW_DEP):
    """One record per (root, dependency) pair, with everything Q2/Q3 need.

    Dependencies built from the root's own repo (for example tokio-macros
    inside the tokio repo) are first-party, not inherited, so they are kept
    but flagged and left out of the risk counts.
    """
    packages, repos = data["packages"], data["repos"]
    records = []
    for root in data["roots"]:
        if root.get("skipped"):
            continue
        root_pkg = packages[root["package"]]
        for dep in root["dependencies"]:
            pkg = packages[dep["package"]]
            card = repos.get(pkg["repo"]) if pkg["repo"] else None
            if not pkg["repo"]:
                coverage = "no repo link"
            elif card is None:
                coverage = "repo not scored"
            else:
                coverage = "scored"
            score = card["score"] if card else None
            records.append({
                "root": root["package"],
                "ecosystem": eco(root_pkg["system"]),
                "package": dep["package"],
                "repo": pkg["repo"],
                "depth": dep["depth"],
                "direct": dep["depth"] == 1,
                "first_party": bool(pkg["repo"]) and pkg["repo"] == root_pkg["repo"],
                "coverage": coverage,
                "score": score,
                "low": score is not None and score < low,
                "vulns": pkg["vulns"],
            })
    return records


def root_score(data, root):
    pkg = data["packages"][root["package"]]
    card = data["repos"].get(pkg["repo"]) if pkg["repo"] else None
    return card["score"] if card else None


# ----------------------------------------------------------------------- Q1

def check_failures(data):
    """Share of scored repos failing each check, per ecosystem and overall.

    The unit is a unique repo, so a monorepo that publishes 20 packages is
    counted once. A repo used in two ecosystems counts in both columns.
    """
    repos_by_eco = defaultdict(set)
    for pkg in data["packages"].values():
        if pkg["repo"] and data["repos"].get(pkg["repo"]):
            repos_by_eco[eco(pkg["system"])].add(pkg["repo"])
    repos_by_eco["All"] = set().union(*repos_by_eco.values()) if repos_by_eco else set()

    table = defaultdict(dict)
    for ecosystem, repo_ids in repos_by_eco.items():
        evaluated, failing = Counter(), Counter()
        for repo_id in repo_ids:
            for check, score in data["repos"][repo_id]["checks"].items():
                if score is None or score < 0:
                    continue
                evaluated[check] += 1
                failing[check] += score < CHECK_FAIL_BELOW
        for check in evaluated:
            table[check][ecosystem] = {
                "failing": failing[check],
                "evaluated": evaluated[check],
                "rate": failing[check] / evaluated[check],
            }
    counts = {e: len(r) for e, r in repos_by_eco.items()}
    return dict(table), counts


# ----------------------------------------------------------------------- Q2

def root_summaries(data, records):
    by_root = defaultdict(list)
    for r in records:
        by_root[r["root"]].append(r)

    rows = []
    for root in data["roots"]:
        if root.get("skipped"):
            continue
        deps = by_root[root["package"]]
        inherited = [d for d in deps if not d["first_party"]]
        low = [d for d in inherited if d["low"]]
        vulnerable = [d for d in inherited if d["vulns"]]
        pkg = data["packages"][root["package"]]
        rows.append({
            "root": root["package"],
            "ecosystem": eco(pkg["system"]),
            "name": pkg["name"],
            "version": pkg["version"],
            "score": root_score(data, root),
            "dependencies": len(deps),
            "first_party": len(deps) - len(inherited),
            "inherited": len(inherited),
            "transitive": sum(not d["direct"] for d in inherited),
            "scored": sum(d["coverage"] == "scored" for d in inherited),
            "low": len(low),
            "low_direct": sum(d["direct"] for d in low),
            "vulnerable": len(vulnerable),
            "distinct_vulns": len({v for d in vulnerable for v in d["vulns"]}),
            "graph_source": root.get("graph_source", "deps.dev"),
        })
    return rows


def hidden_risk_summary(rows):
    good = [r for r in rows if r["score"] is not None and r["score"] >= GOOD_ROOT]
    return {
        "roots": len(rows),
        "well_scored": len(good),
        "well_scored_with_low_dep": sum(r["low"] > 0 for r in good),
        "well_scored_with_vulnerable_dep": sum(r["vulnerable"] > 0 for r in good),
        "well_scored_with_either": sum(r["low"] > 0 or r["vulnerable"] > 0 for r in good),
        "all_with_low_dep": sum(r["low"] > 0 for r in rows),
        "all_with_vulnerable_dep": sum(r["vulnerable"] > 0 for r in rows),
    }


def depth_breakdown(records):
    """Is risk concentrated in direct or transitive dependencies?"""
    out = {}
    for label, is_direct in (("direct", True), ("transitive", False)):
        group = [r for r in records if not r["first_party"] and r["direct"] == is_direct]
        scored = [r for r in group if r["coverage"] == "scored"]
        out[label] = {
            "pairs": len(group),
            "scored": len(scored),
            "low": sum(r["low"] for r in scored),
            "vulnerable": sum(bool(r["vulns"]) for r in group),
        }
    return out


# ----------------------------------------------------------------------- Q3

def shared_weak_points(records):
    """Dependencies (grouped by source repo) ranked by how many roots they put at risk."""
    groups = {}
    for r in records:
        if r["first_party"]:
            continue
        key = r["repo"] or r["package"]
        g = groups.setdefault(key, {
            "repo": key, "score": r["score"], "ecosystems": set(),
            "roots": set(), "roots_at_risk": set(), "packages": set(), "vulns": set(),
        })
        g["ecosystems"].add(r["ecosystem"])
        g["roots"].add(r["root"])
        g["packages"].add(r["package"])
        g["vulns"].update(r["vulns"])
        if r["low"] or r["vulns"]:
            g["roots_at_risk"].add(r["root"])
    out = []
    for g in groups.values():
        out.append({
            "repo": g["repo"],
            "score": g["score"],
            "ecosystems": sorted(g["ecosystems"]),
            "roots": len(g["roots"]),
            "roots_at_risk": len(g["roots_at_risk"]),
            "packages": sorted(g["packages"]),
            "vulns": sorted(g["vulns"]),
        })
    out.sort(key=lambda g: (-g["roots_at_risk"], -g["roots"], g["repo"]))
    return out


# -------------------------------------------------------- design questions

def threshold_sensitivity(data, thresholds=THRESHOLDS):
    """How the Q2 answer moves as the 'low score' cut-off moves."""
    out = []
    for t in thresholds:
        records = dependency_records(data, low=t)
        rows = root_summaries(data, records)
        inherited_repos = {
            r["repo"]: r["score"] for r in records
            if not r["first_party"] and r["coverage"] == "scored"
        }
        summary = hidden_risk_summary(rows)
        out.append({
            "threshold": t,
            "scored_repos": len(inherited_repos),
            "repos_below": sum(s < t for s in inherited_repos.values()),
            "well_scored": summary["well_scored"],
            "well_scored_with_low_dep": summary["well_scored_with_low_dep"],
        })
    return out


def stale_scorecards(data, max_age_days=365):
    """Scorecard results older than max_age_days at collection time.

    The public Scorecard API serves the latest weekly scan, but some repos
    drop out of the scan list, so their last result can be years old.
    """
    collected = datetime.date.fromisoformat(data["collected_at"][:10])
    cutoff = (collected - datetime.timedelta(days=max_age_days)).isoformat()
    return sorted(
        (repo_id, card["date"][:10]) for repo_id, card in data["repos"].items()
        if card and card.get("date") and card["date"][:10] < cutoff
    )


def vulnerable_pairs(records):
    return sorted(
        ({"root": r["root"], "package": r["package"], "depth": r["depth"], "vulns": r["vulns"]}
         for r in records if r["vulns"] and not r["first_party"]),
        key=lambda v: (v["root"], v["package"]),
    )


def coverage_by_ecosystem(records):
    out = defaultdict(Counter)
    seen = set()
    for r in records:
        if r["first_party"] or (r["ecosystem"], r["package"]) in seen:
            continue
        seen.add((r["ecosystem"], r["package"]))
        out[r["ecosystem"]][r["coverage"]] += 1
    return {e: dict(c) for e, c in out.items()}


# ------------------------------------------------------------------ report

def pct(n, d):
    return f"{100 * n / d:.0f}%" if d else "n/a"


def fmt_score(s):
    return "none" if s is None else f"{s:.1f}"


def render(data, low=LOW_DEP, top=12):
    records = dependency_records(data, low)
    rows = root_summaries(data, records)
    hidden = hidden_risk_summary(rows)
    checks, repo_counts = check_failures(data)
    depth = depth_breakdown(records)
    shared = shared_weak_points(records)
    sensitivity = threshold_sensitivity(data)
    coverage = coverage_by_ecosystem(records)
    stale = stale_scorecards(data)
    vulnerable = vulnerable_pairs(records)
    ecosystems = [e for e in ECOSYSTEM_NAMES.values() if e in repo_counts]
    dates = sorted(c["date"][:10] for c in data["repos"].values() if c and c.get("date"))
    skipped = [r["package"] for r in data["roots"] if r.get("skipped")]
    walked_back = [r for r in data["roots"]
                   if not r.get("skipped") and r.get("newest_stable")
                   and not r["package"].endswith("@" + r["newest_stable"])]

    L = []
    w = L.append
    w("# Inherited supply chain risk: prototype report\n")
    w(f"Collected {data['collected_at']}. Scorecard results dated {dates[0]} to {dates[-1]}.\n")
    w(f"**Sample.** {data['sample_description']}\n")
    w(f"**Definitions.** Well-scored root: Scorecard score of {GOOD_ROOT} or more. "
      f"Low-scoring dependency: score below {low}. Failing check: check score 0 to "
      f"{CHECK_FAIL_BELOW - 1} (checks Scorecard could not evaluate are left out). "
      "Vulnerable dependency: the exact resolved version has at least one public OSV "
      "advisory; advisories that are aliases of each other (GHSA, PYSEC, CVE) count once. "
      "Dependencies built from the root's own repo are first-party and left out of the risk counts.\n")

    # Q2 first: it is the project's headline question
    w("## Q2. Hidden dependency risk\n")
    w(f"Of **{hidden['well_scored']}** well-scored root packages, "
      f"**{hidden['well_scored_with_low_dep']}** depend on at least one low-scoring package, "
      f"**{hidden['well_scored_with_vulnerable_dep']}** on at least one package version with a known "
      f"public vulnerability, and **{hidden['well_scored_with_either']}** on either.\n")
    w("| Root | Version | Own score | Inherited deps (transitive) | Scored | Low-scoring (direct) | Vulnerable (distinct advisories) | Graph from |")
    w("|---|---|---|---|---|---|---|---|")
    for r in sorted(rows, key=lambda r: (r["ecosystem"], r["name"])):
        w(f"| {r['ecosystem']} {r['name']} | {r['version']} | {fmt_score(r['score'])} | "
          f"{r['inherited']} ({r['transitive']}) | {pct(r['scored'], r['inherited'])} | "
          f"{r['low']} ({r['low_direct']}) | {r['vulnerable']} ({r['distinct_vulns']}) | {r['graph_source']} |")
    w("")
    w("**Vulnerable dependencies found.** All advisories below are already public in OSV.\n")
    w("| Root | Dependency | Depth | Advisories |")
    w("|---|---|---|---|")
    for v in vulnerable:
        ids = ", ".join(v["vulns"][:3]) + (f" +{len(v['vulns']) - 3}" if len(v["vulns"]) > 3 else "")
        w(f"| {v['root']} | {v['package']} | {v['depth']} | {ids} |")
    w("")
    w("Caveat: deps.dev resolves each graph once and may not re-resolve it when a fix is "
      "released, while OSV is live. Several advisories above were published days before "
      "collection and already have a fixed release, so a fresh install may not be affected. "
      "Cargo graphs are resolved fresh at collection time, so they do not have this lag.\n")
    w("**Depth.** Across all root and dependency pairs:\n")
    w("| | Pairs | Scored | Low-scoring | Vulnerable |")
    w("|---|---|---|---|---|")
    for label in ("direct", "transitive"):
        d = depth[label]
        w(f"| {label.title()} | {d['pairs']} | {d['scored']} | {d['low']} ({pct(d['low'], d['scored'])} of scored) "
          f"| {d['vulnerable']} ({pct(d['vulnerable'], d['pairs'])}) |")
    w("")

    w("## Q1. Common security gaps\n")
    w("Share of scored repos failing each check. The unit is a unique source repo "
      "(roots and dependencies together), so a monorepo publishing many packages counts once.\n")
    header = ["Check"] + [f"{e} (n={repo_counts[e]})" for e in ecosystems] + [f"All (n={repo_counts['All']})"]
    w("| " + " | ".join(header) + " |")
    w("|" + "---|" * len(header))
    order = sorted(checks, key=lambda c: -checks[c].get("All", {}).get("rate", 0))
    for check in order:
        cells = [check]
        for e in ecosystems + ["All"]:
            c = checks[check].get(e)
            if not c:
                cells.append("n/a")
            elif c["evaluated"] == repo_counts[e]:
                cells.append(pct(c["failing"], c["evaluated"]))
            else:  # Scorecard could not evaluate this check for some repos
                cells.append(f"{pct(c['failing'], c['evaluated'])} of {c['evaluated']}")
        w("| " + " | ".join(cells) + " |")
    w("")

    w("## Q3. Shared weak points\n")
    w("Dependencies grouped by source repo, ranked by how many root packages they put at "
      "risk (low score or a known vulnerability at the version that root resolves to). "
      "These are candidates for help, not a judgement of their maintainers: a low score "
      "often reflects missing repo settings or automation rather than unsafe code.\n")
    w("| Source repo | Ecosystem | Score | Roots using it | Roots at risk | Advisories | Packages |")
    w("|---|---|---|---|---|---|---|")
    for g in [g for g in shared if g["roots_at_risk"]][:top]:
        names = ", ".join(p.split("/", 1)[1] for p in g["packages"][:3])
        if len(g["packages"]) > 3:
            names += f" +{len(g['packages']) - 3}"
        w(f"| {g['repo']} | {', '.join(g['ecosystems'])} | {fmt_score(g['score'])} | {g['roots']} | "
          f"{g['roots_at_risk']} | {len(g['vulns'])} | {names} |")
    w("")
    w("Most widely shared dependencies regardless of risk (concentration):\n")
    w("| Source repo | Ecosystem | Score | Roots using it |")
    w("|---|---|---|---|")
    for g in sorted(shared, key=lambda g: (-g["roots"], g["repo"]))[:8]:
        w(f"| {g['repo']} | {', '.join(g['ecosystems'])} | {fmt_score(g['score'])} | {g['roots']} |")
    w("")

    w("## Open design questions: what this data says\n")
    w("**Thresholds.** How the headline answer moves with the low-score cut-off:\n")
    w("| Low-score cut-off | Inherited repos below it | Well-scored roots with at least one |")
    w("|---|---|---|")
    for s in sensitivity:
        w(f"| below {s['threshold']:g} | {s['repos_below']} of {s['scored_repos']} "
          f"({pct(s['repos_below'], s['scored_repos'])}) | {s['well_scored_with_low_dep']} of {s['well_scored']} |")
    w("")
    w("**Missing data.** Unique inherited package versions per ecosystem, by whether a "
      "Scorecard result could be attached:\n")
    w("| Ecosystem | Packages | Scored | Repo not scored | No repo link |")
    w("|---|---|---|---|---|")
    for e in ecosystems:
        c = coverage.get(e, {})
        n = sum(c.values())
        w(f"| {e} | {n} | {pct(c.get('scored', 0), n)} | {pct(c.get('repo not scored', 0), n)} "
          f"| {pct(c.get('no repo link', 0), n)} |")
    w("")
    w(f"**Stale scores.** {len(stale)} of {repo_counts.get('All', 0)} scored repos have a "
      "Scorecard result more than a year old (the repo has dropped out of the weekly scan)"
      + (": " + ", ".join(f"{r} ({d})" for r, d in stale) if stale else "") + ".\n")
    w(f"Root packages skipped because no dependency graph was available: "
      f"{', '.join(skipped) if skipped else 'none'}.")
    if walked_back:
        w("Root packages analysed at an older release because deps.dev had not yet resolved the newest one: "
          + ", ".join(f"{r['package']} (newest {r['newest_stable']})" for r in walked_back) + ".")
    w("")

    summary = {
        "hidden_risk": hidden, "roots": rows, "depth": depth,
        "check_failures": checks, "repo_counts": repo_counts,
        "shared_weak_points": [g for g in shared if g["roots_at_risk"]],
        "threshold_sensitivity": sensitivity, "coverage": coverage,
        "skipped_roots": skipped, "stale_scorecards": stale,
        "vulnerable_pairs": vulnerable,
    }
    return "\n".join(L), summary


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", default="results/dataset.json")
    parser.add_argument("--low", type=float, default=LOW_DEP,
                        help=f"low-score cut-off for dependencies (default {LOW_DEP})")
    parser.add_argument("--report", default="results/report.md")
    parser.add_argument("--summary", default="results/summary.json")
    args = parser.parse_args()

    with open(args.data) as f:
        data = json.load(f)
    report, summary = render(data, args.low)
    with open(args.report, "w") as f:
        f.write(report + "\n")
    with open(args.summary, "w") as f:
        json.dump(summary, f, indent=1, sort_keys=True)
    print(f"Wrote {args.report} and {args.summary}")


if __name__ == "__main__":
    main()
