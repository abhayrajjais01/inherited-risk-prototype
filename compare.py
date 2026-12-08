"""Cross-check the two pipelines against each other.

  API pipeline   collect.py        deps.dev graphs (Cargo.lock for Rust),
                                   Scorecard API, OSV API
  GUAC pipeline  sbom.py +         Syft SBOMs loaded into GUAC; GUAC adds OSV
                 guac_pipeline.py  vulnerabilities, and source repos plus
                                   Scorecard results from deps.dev

Same roots at the same versions, so differences come from the data sources,
not the sample. Writes results/crosscheck.md.

Usage: python3 compare.py
"""

import argparse
import datetime
import json
from statistics import median

import analyze


def name_of(key):
    return key.rsplit("@", 1)[0]


def deps_by_name(root):
    return {name_of(d["package"]): d["package"].rsplit("@", 1)[1] for d in root["dependencies"]}


def per_root(api, guac):
    guac_roots = {r["package"]: r for r in guac["roots"]}
    rows = []
    for a in api["roots"]:
        if a.get("skipped"):
            continue
        g = guac_roots.get(a["package"])
        if not g or g.get("skipped"):
            rows.append({"root": a["package"], "missing": True})
            continue
        da, dg = deps_by_name(a), deps_by_name(g)
        both = da.keys() & dg.keys()
        rows.append({
            "root": a["package"],
            "api": len(da), "guac": len(dg),
            "only_api": sorted(da.keys() - dg.keys()),
            "only_guac": sorted(dg.keys() - da.keys()),
            "version_differs": sorted(n for n in both if da[n] != dg[n]),
            "versions": {n: (da[n], dg[n]) for n in both if da[n] != dg[n]},
        })
    return rows


def vulnerable_set(data):
    out = set()
    for r in analyze.dependency_records(data):
        if r["vulns"] and not r["first_party"]:
            out.add((r["root"], r["package"]))
    return out


def age_days(date, now):
    return (now - datetime.date.fromisoformat(date[:10])).days


def scorecard_diffs(api, guac):
    now = datetime.date.fromisoformat(api["collected_at"][:10])
    pairs = []
    for repo_id, a in api["repos"].items():
        g = guac["repos"].get(repo_id)
        if a and g:
            pairs.append((repo_id, a, g))
    return {
        "both": len(pairs),
        "api_only": sum(1 for r, a in api["repos"].items() if a and not guac["repos"].get(r)),
        "guac_only": sum(1 for r, g in guac["repos"].items() if g and not api["repos"].get(r)),
        "differ_half_point": sum(1 for _, a, g in pairs if abs(a["score"] - g["score"]) >= 0.5),
        "median_abs_diff": median(abs(a["score"] - g["score"]) for _, a, g in pairs) if pairs else None,
        "median_age_api": median(age_days(a["date"], now) for _, a, _ in pairs) if pairs else None,
        "median_age_guac": median(age_days(g["date"], now) for _, _, g in pairs) if pairs else None,
        "largest": sorted(((r, a["score"], g["score"], a["date"][:10], g["date"][:10]) for r, a, g in pairs),
                          key=lambda x: -abs(x[1] - x[2]))[:5],
    }


def render(api, guac):
    rows = per_root(api, guac)
    # like-for-like: the API pipeline restricted to roots GUAC also has
    in_guac = {r["package"] for r in guac["roots"] if not r.get("skipped")}
    api_same = dict(api, roots=[r for r in api["roots"] if r["package"] in in_guac])
    hidden = {}
    for label, data in (("API", api), ("API same roots", api_same), ("GUAC", guac)):
        records = analyze.dependency_records(data)
        hidden[label] = analyze.hidden_risk_summary(analyze.root_summaries(data, records))
    vuln_api, vuln_guac = vulnerable_set(api), vulnerable_set(guac)
    sc = scorecard_diffs(api, guac)

    L = []
    w = L.append
    w("# Cross-check: API pipeline vs Syft + GUAC pipeline\n")
    w("Both pipelines analyse the same 20 root packages at the same versions. The API "
      "pipeline takes dependency trees from deps.dev (Cargo: a generated Cargo.lock), "
      "Scorecard from the Scorecard API and vulnerabilities from OSV. The GUAC pipeline takes "
      "dependency trees from Syft SBOMs of real installs; GUAC adds OSV vulnerabilities, and "
      "source repos plus Scorecard results from deps.dev.\n")

    w("## Headline answer (Q2) from each pipeline\n")
    w(f"| | API pipeline, all {hidden['API']['roots']} roots | API pipeline, same "
      f"{hidden['API same roots']['roots']} roots as GUAC | GUAC pipeline |")
    w("|---|---|---|---|")
    for key, label in (("well_scored", "Well-scored roots"),
                       ("well_scored_with_low_dep", "...with a low-scoring dependency"),
                       ("well_scored_with_vulnerable_dep", "...with a vulnerable dependency"),
                       ("well_scored_with_either", "...with either")):
        w(f"| {label} | {hidden['API'][key]} | {hidden['API same roots'][key]} | {hidden['GUAC'][key]} |")
    w("")
    missing = sorted(r["package"] for r in guac["roots"] if r.get("skipped"))
    if missing:
        w(f"Not in the GUAC pipeline (no SBOM): {', '.join(missing)}.\n")

    w("## Dependency trees\n")
    w("Dependencies compared by package name; a name in both trees at different versions "
      "counts under 'Version differs'.\n")
    w("| Root | API | Syft | Only API | Only Syft | Version differs |")
    w("|---|---|---|---|---|---|")
    for r in rows:
        if r.get("missing"):
            w(f"| {r['root']} | | | | | missing from GUAC |")
            continue
        def short(names):
            s = ", ".join(n.split("/", 1)[1] for n in names[:3])
            return s + (f" +{len(names) - 3}" if len(names) > 3 else "") if names else "0"
        w(f"| {r['root']} | {r['api']} | {r['guac']} | {short(r['only_api'])} | "
          f"{short(r['only_guac'])} | {len(r['version_differs'])} |")
    w("")
    compared = [r for r in rows if not r.get("missing")]
    same = sum(1 for r in compared if not r["only_api"] and not r["only_guac"])
    exact = sum(1 for r in compared if not r["only_api"] and not r["only_guac"] and not r["version_differs"])
    w(f"Of {len(compared)} trees in both pipelines, {same} contain the same package names and "
      f"{exact} are identical down to the versions.\n")

    w("## Vulnerable dependencies\n")
    w("| | Root and dependency pairs |")
    w("|---|---|")
    w(f"| Found by both | {len(vuln_api & vuln_guac)} |")
    w(f"| API pipeline only | {', '.join(f'{p} (in {r})' for r, p in sorted(vuln_api - vuln_guac)) or 'none'} |")
    w(f"| GUAC pipeline only | {', '.join(f'{p} (in {r})' for r, p in sorted(vuln_guac - vuln_api)) or 'none'} |")
    w("")
    guac_versions = {(r["root"], name): v for r in rows if not r.get("missing")
                     for name, (_, v) in r["versions"].items()}
    explained = [(root, pkg, guac_versions[(root, name_of(pkg))]) for root, pkg in sorted(vuln_api - vuln_guac)
                 if (root, name_of(pkg)) in guac_versions]
    if explained:
        w("Where only one pipeline flags a dependency, the fresh install behind the Syft SBOM "
          "resolved a different version: "
          + "; ".join(f"{pkg} became {v} in {root}" for root, pkg, v in explained) + ".\n")

    w("## Scorecard results\n")
    w(f"Repos scored by both: {sc['both']}. Scored only via the Scorecard API: {sc['api_only']}. "
      f"Scored only via GUAC's deps.dev copy: {sc['guac_only']}.\n")
    if sc["both"]:
        w(f"Where both have a score, the median absolute difference is {sc['median_abs_diff']:.2f} points "
          f"and {sc['differ_half_point']} repos differ by half a point or more. The median result is "
          f"{sc['median_age_api']:.0f} days old from the Scorecard API and {sc['median_age_guac']:.0f} days "
          "old from deps.dev's copy.\n")
        w("| Repo | Scorecard API | deps.dev copy (GUAC) |")
        w("|---|---|---|")
        for repo, a, g, da, dg in sc["largest"]:
            w(f"| {repo} | {a:.1f} ({da}) | {g:.1f} ({dg}) |")
        w("")
    return "\n".join(L), {"roots": rows, "hidden": hidden, "scorecard": sc,
                          "vulnerable_api_only": sorted(vuln_api - vuln_guac),
                          "vulnerable_guac_only": sorted(vuln_guac - vuln_api)}


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--api", default="results/dataset.json")
    parser.add_argument("--guac", default="results/dataset_guac.json")
    parser.add_argument("--out", default="results/crosscheck.md")
    args = parser.parse_args()
    with open(args.api) as f:
        api = json.load(f)
    with open(args.guac) as f:
        guac = json.load(f)
    report, _ = render(api, guac)
    with open(args.out, "w") as f:
        f.write(report + "\n")
    print(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
