"""Offline tests: no network, no cargo. Run with: python3 -m unittest -v"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import analyze  # noqa: E402
import cargo_lock  # noqa: E402
import clients  # noqa: E402
import collect  # noqa: E402


def pkg(system, name, version, repo, vulns=()):
    return {"system": system, "name": name, "version": version, "repo": repo,
            "vulns": list(vulns), "vuln_ids": list(vulns)}


def card(score, **checks):
    return {"name": "x", "score": score, "date": "2026-12-01", "checks": checks}


def tiny_dataset():
    """Two npm roots sharing one weak dependency, plus a first-party dep.

    app-a (score 8, well scored) -> weak@1 (score 2) -> deep@1 (vulnerable, no Scorecard)
                                 -> a-helper@1 (same repo as app-a: first-party)
    app-b (score 5)              -> weak@1
                                 -> nolink@1 (no repo link)
    """
    return {
        "collected_at": "2026-12-07T00:00:00+00:00",
        "sample_description": "test",
        "roots": [
            {"package": "npm/app-a@1", "graph_source": "deps.dev", "newest_stable": "1",
             "graph_errors": [],
             "dependencies": [
                 {"package": "npm/weak@1", "depth": 1},
                 {"package": "npm/deep@1", "depth": 2},
                 {"package": "npm/a-helper@1", "depth": 1},
             ]},
            {"package": "npm/app-b@1", "graph_source": "deps.dev", "newest_stable": "1",
             "graph_errors": [],
             "dependencies": [
                 {"package": "npm/weak@1", "depth": 1},
                 {"package": "npm/nolink@1", "depth": 1},
             ]},
        ],
        "packages": {
            "npm/app-a@1": pkg("NPM", "app-a", "1", "github.com/o/a"),
            "npm/a-helper@1": pkg("NPM", "a-helper", "1", "github.com/o/a"),
            "npm/app-b@1": pkg("NPM", "app-b", "1", "github.com/o/b"),
            "npm/weak@1": pkg("NPM", "weak", "1", "github.com/o/weak"),
            "npm/deep@1": pkg("NPM", "deep", "1", "github.com/o/deep", ["CVE-1"]),
            "npm/nolink@1": pkg("NPM", "nolink", "1", None),
        },
        "repos": {
            "github.com/o/a": card(8.0, **{"Code-Review": 10, "SAST": 0, "Fuzzing": -1}),
            "github.com/o/b": card(5.0, **{"Code-Review": 3, "SAST": 0, "Fuzzing": -1}),
            "github.com/o/weak": card(2.0, **{"Code-Review": 0, "SAST": 0, "Fuzzing": 0}),
            "github.com/o/deep": None,
        },
    }


class CollectTests(unittest.TestCase):
    def test_depth_is_shortest_path(self):
        # 0 -> 1 -> 2, and 0 -> 2 directly: node 2 is a direct dependency
        graph = {"edges": [{"fromNode": 0, "toNode": 1}, {"fromNode": 1, "toNode": 2},
                           {"fromNode": 0, "toNode": 2}, {"fromNode": 2, "toNode": 3}]}
        self.assertEqual(collect.depths_from_root(graph), {0: 0, 1: 1, 2: 1, 3: 2})

    def test_aliases_are_counted_once(self):
        groups = collect.group_aliases({
            "GHSA-aaaa": ["CVE-2026-1", "PYSEC-2026-9"],
            "PYSEC-2026-9": ["CVE-2026-1", "GHSA-aaaa"],
            "GHSA-bbbb": [],
        })
        self.assertEqual(groups["GHSA-aaaa"], "CVE-2026-1")
        self.assertEqual(groups["PYSEC-2026-9"], "CVE-2026-1")
        self.assertEqual(groups["GHSA-bbbb"], "GHSA-bbbb")


class ClientTests(unittest.TestCase):
    def test_prerelease_detection(self):
        for system, version in [("MAVEN", "3.0.0-beta3"), ("MAVEN", "7.1.0-RC2"),
                                ("MAVEN", "7.0.0-M1"), ("PYPI", "6.1a1"),
                                ("NPM", "5.0.0-next.1"), ("CARGO", "1.0.0-alpha.2")]:
            self.assertTrue(clients.is_prerelease(system, version), version)
        for system, version in [("MAVEN", "33.8.0-jre"), ("PYPI", "2.34.2"),
                                ("CARGO", "0.11.1+wasi-snapshot-preview1")]:
            self.assertFalse(clients.is_prerelease(system, version), version)

    def test_repo_url_parsing_keeps_case(self):
        self.assertEqual(clients.repo_from_url("git://github.com/Automattic/mongoose.git"),
                         "github.com/Automattic/mongoose")
        self.assertEqual(clients.repo_from_url("git@github.com:FasterXML/jackson-databind"),
                         "github.com/FasterXML/jackson-databind")
        self.assertEqual(clients.repo_from_url("https://github.com/o/r/tree/main/sub"),
                         "github.com/o/r")
        self.assertIsNone(clients.repo_from_url("https://example.com/o/r"))


class CargoLockTests(unittest.TestCase):
    def test_graph_from_lock(self):
        lock = {"package": [
            {"name": "irisk-probe", "version": "0.0.0", "dependencies": ["root"]},
            {"name": "dep", "version": "1.0.0"},
            {"name": "dep", "version": "2.0.0"},
            {"name": "root", "version": "0.5.0", "dependencies": ["dep 2.0.0", "leaf"]},
            {"name": "leaf", "version": "0.1.0",
             "dependencies": ["dep 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)"]},
        ]}
        graph = cargo_lock.graph_from_lock(lock, "root", "0.5.0")
        names = [(n["versionKey"]["name"], n["versionKey"]["version"]) for n in graph["nodes"]]
        self.assertEqual(names[0], ("root", "0.5.0"))
        self.assertNotIn(("irisk-probe", "0.0.0"), names)
        depth = collect.depths_from_root(graph)
        by_name = {names[i]: d for i, d in depth.items()}
        self.assertEqual(by_name[("dep", "2.0.0")], 1)
        self.assertEqual(by_name[("leaf", "0.1.0")], 1)
        self.assertEqual(by_name[("dep", "1.0.0")], 2)


class AnalyzeTests(unittest.TestCase):
    def setUp(self):
        self.data = tiny_dataset()
        self.records = analyze.dependency_records(self.data, low=4.0)

    def test_first_party_and_coverage(self):
        by_pkg = {(r["root"], r["package"]): r for r in self.records}
        self.assertTrue(by_pkg[("npm/app-a@1", "npm/a-helper@1")]["first_party"])
        self.assertEqual(by_pkg[("npm/app-a@1", "npm/deep@1")]["coverage"], "repo not scored")
        self.assertEqual(by_pkg[("npm/app-b@1", "npm/nolink@1")]["coverage"], "no repo link")
        self.assertTrue(by_pkg[("npm/app-a@1", "npm/weak@1")]["low"])

    def test_root_summary_excludes_first_party(self):
        rows = {r["name"]: r for r in analyze.root_summaries(self.data, self.records)}
        a = rows["app-a"]
        self.assertEqual((a["dependencies"], a["first_party"], a["inherited"]), (3, 1, 2))
        self.assertEqual((a["low"], a["low_direct"], a["vulnerable"]), (1, 1, 1))

    def test_hidden_risk_counts_only_well_scored_roots(self):
        rows = analyze.root_summaries(self.data, self.records)
        s = analyze.hidden_risk_summary(rows)
        self.assertEqual(s["well_scored"], 1)                 # only app-a scores >= 7
        self.assertEqual(s["well_scored_with_low_dep"], 1)
        self.assertEqual(s["well_scored_with_vulnerable_dep"], 1)
        self.assertEqual(s["all_with_low_dep"], 2)

    def test_check_failures_skip_unevaluated_and_count_repos_once(self):
        table, counts = analyze.check_failures(self.data)
        self.assertEqual(counts["npm"], 3)                     # a, b, weak (deep is unscored)
        self.assertEqual(table["SAST"]["npm"]["failing"], 3)
        self.assertEqual(table["Code-Review"]["npm"]["failing"], 2)  # b (3) and weak (0)
        self.assertEqual(table["Fuzzing"]["npm"]["evaluated"], 1)    # -1 is left out

    def test_shared_weak_points(self):
        shared = analyze.shared_weak_points(self.records)
        self.assertEqual(shared[0]["repo"], "github.com/o/weak")
        self.assertEqual(shared[0]["roots_at_risk"], 2)
        self.assertNotIn("github.com/o/a", [g["repo"] for g in shared])  # first-party

    def test_threshold_sensitivity_is_monotonic(self):
        rows = analyze.threshold_sensitivity(self.data, [1.0, 3.0, 9.0])
        below = [r["repos_below"] for r in rows]
        self.assertEqual(below, sorted(below))
        self.assertEqual(below, [0, 1, 1])

    def test_report_renders(self):
        report, summary = analyze.render(self.data)
        self.assertIn("## Q2. Hidden dependency risk", report)
        self.assertEqual(summary["vulnerable_pairs"][0]["package"], "npm/deep@1")


if __name__ == "__main__":
    unittest.main()
