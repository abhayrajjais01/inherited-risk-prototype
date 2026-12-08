"""Offline tests for the Syft + GUAC pipeline. Run with: python3 -m unittest -v"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import compare  # noqa: E402
import guac_pipeline  # noqa: E402
import sbom  # noqa: E402


def art(i, name, purl, scope=None):
    a = {"id": i, "name": name, "purl": purl}
    if scope:
        a["metadata"] = {"pomProperties": {"scope": scope}}
    return a


def dep(dependency, dependent):
    # Syft: "parent is a dependency of child"
    return {"parent": dependency, "child": dependent, "type": "dependency-of"}


class CleanSbomTests(unittest.TestCase):
    def maven_doc(self):
        # probe -> guava -> {failureaccess, error_prone}; error_prone -> junit (test) -> hamcrest
        return {
            "artifacts": [
                art("p", "irisk-probe", "pkg:maven/irisk/irisk-probe@0.0.0"),
                art("g", "guava", "pkg:maven/com.google.guava/guava@33.8.0-jre"),
                art("f", "failureaccess", "pkg:maven/com.google.guava/failureaccess@1.0.3"),
                art("e", "error_prone_annotations", "pkg:maven/com.google.errorprone/error_prone_annotations@2.52.0"),
                art("j", "junit", "pkg:maven/junit/junit@4.13.2", scope="test"),
                art("h", "hamcrest-core", "pkg:maven/org.hamcrest/hamcrest-core@1.3"),
            ],
            "artifactRelationships": [
                dep("g", "p"), dep("f", "g"), dep("e", "g"), dep("j", "e"), dep("h", "j"),
                {"parent": "g", "child": "file-1", "type": "evident-by"},
            ],
            "files": [{"id": "file-1"}],
        }

    def test_drops_probe_test_scope_and_what_only_it_reaches(self):
        cleaned, stats = sbom.clean_sbom(self.maven_doc(), "MAVEN", "com.google.guava:guava", "33.8.0-jre")
        kept = sorted(a["name"] for a in cleaned["artifacts"])
        self.assertEqual(kept, ["error_prone_annotations", "failureaccess", "guava"])
        self.assertEqual(stats["dropped_test_scope"], 1)
        self.assertEqual(stats["dropped_unreachable"], 1)  # hamcrest, reachable only via junit
        self.assertEqual(stats["syft_packages"], 5)        # probe not counted
        self.assertTrue(all(r["type"] == "dependency-of" for r in cleaned["artifactRelationships"]))
        self.assertEqual(cleaned["files"], [])

    def test_missing_root_is_an_error(self):
        with self.assertRaises(RuntimeError):
            sbom.clean_sbom(self.maven_doc(), "MAVEN", "com.google.guava:guava", "1.0")

    def test_root_purls(self):
        self.assertEqual(sbom.root_purl("PYPI", "Charset_Normalizer", "3.4.0"),
                         "pkg:pypi/charset-normalizer@3.4.0")
        self.assertEqual(sbom.root_purl("NPM", "@babel/core", "7.0.0"), "pkg:npm/%40babel/core@7.0.0")
        self.assertEqual(sbom.root_purl("MAVEN", "org.x:y", "1"), "pkg:maven/org.x/y@1")


class GuacMappingTests(unittest.TestCase):
    def pkg(self, type_, namespace, name, version=None):
        versions = [{"version": version}] if version is not None else []
        return {"type": type_, "namespaces": [{"namespace": namespace,
                                               "names": [{"name": name, "versions": versions}]}]}

    def test_flatten_package_matches_depsdev_spelling(self):
        f = guac_pipeline.flatten_package
        self.assertEqual(f(self.pkg("maven", "com.google.guava", "guava", "33.8.0-jre")),
                         ("MAVEN", "com.google.guava:guava", "33.8.0-jre"))
        self.assertEqual(f(self.pkg("npm", "@babel", "core", "7.0.0")), ("NPM", "@babel/core", "7.0.0"))
        self.assertEqual(f(self.pkg("pypi", "", "flask", "3.1.3")), ("PYPI", "flask", "3.1.3"))
        self.assertEqual(f(self.pkg("pypi", "", "flask")), ("PYPI", "flask", None))
        self.assertEqual(f(self.pkg("guac", "cdx", "flask", "")), (None, "flask", ""))

    def test_osv_id_restores_prefix_case(self):
        self.assertEqual(guac_pipeline.osv_id("ghsa-4grg-w6v8-c28g"), "GHSA-4grg-w6v8-c28g")
        self.assertEqual(guac_pipeline.osv_id("cve-2026-1"), "CVE-2026-1")
        self.assertEqual(guac_pipeline.osv_id("PYSEC-2026-9"), "PYSEC-2026-9")


class CompareTests(unittest.TestCase):
    def test_per_root_diff(self):
        api = {"roots": [{"package": "npm/a@1", "dependencies": [
            {"package": "npm/x@1", "depth": 1}, {"package": "npm/y@1", "depth": 1}]}]}
        guac = {"roots": [{"package": "npm/a@1", "dependencies": [
            {"package": "npm/x@2", "depth": 1}, {"package": "npm/z@1", "depth": 1}]}]}
        row = compare.per_root(api, guac)[0]
        self.assertEqual(row["only_api"], ["npm/y"])
        self.assertEqual(row["only_guac"], ["npm/z"])
        self.assertEqual(row["versions"], {"npm/x": ("1", "2")})


if __name__ == "__main__":
    unittest.main()
