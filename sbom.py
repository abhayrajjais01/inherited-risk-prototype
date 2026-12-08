"""Make a Syft SBOM for every root package in the dataset.

For each root (at the same version collect.py analysed), this builds the
smallest real project that depends on it, the way a user would install it,
and lets Syft catalogue what got resolved:

  PyPI   pip install --target site/ (wheels only, no build scripts run)
  npm    package.json + npm install --package-lock-only (no install scripts)
  Cargo  Cargo.toml + cargo generate-lockfile
  Maven  pom.xml, with Syft resolving transitive dependencies from Maven Central

Syft's raw output is then cleaned before it goes to GUAC:
  - the throwaway probe project is removed, so the root package is the top
  - Maven test- and provided-scope dependencies are removed: Syft's
    transitive resolution includes them (Guava pulls in junit through
    error_prone_annotations' test dependencies), but they never ship.
    Limitation: Syft records scope on the package, not on the edge, so a
    test dependency that is also reached through a compile path elsewhere
    is labelled compile and kept (jackson-databind keeps junit-jupiter-api)
  - anything no longer reachable from the root is removed

Writes results/sboms/<ecosystem>/<name>@<version>.cdx.json (CycloneDX, for
GUAC) and keeps Syft's own JSON under .work/ for debugging.

Usage: python3 sbom.py [--data results/dataset.json]
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from collections import deque

HERE = os.path.dirname(os.path.abspath(__file__))
SYFT = os.path.join(HERE, ".tools", "syft")
WORK = os.path.join(HERE, ".work", "sbom")
OUT = os.path.join(HERE, "results", "sboms")
SYFT_CACHE = os.path.join(HERE, ".work", "syft-cache")
PROBE = "irisk-probe"
DROPPED_MAVEN_SCOPES = {"test", "provided", "system"}
# Google's public mirror of Maven Central (listed in the Maven docs). Syft's
# resolver gets blocked by repo1.maven.org; see bad_cached_poms().
MAVEN_MIRROR = "https://maven-central.storage-download.googleapis.com/maven2"


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def run(cmd, cwd=None, env=None, timeout=None):
    try:
        result = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{os.path.basename(cmd[0])} did not finish within {timeout // 60} minutes")
    if result.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed:\n{result.stderr[-2000:]}")
    return result


# ------------------------------------------------------------ probe projects

def make_project(system, name, version, path):
    """Build a project that depends on name==version; return the dir to scan."""
    if os.path.exists(path):
        shutil.rmtree(path)
    os.makedirs(path)
    if system == "PYPI":
        site = os.path.join(path, "site")
        run([sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
             "--target", site, "--only-binary=:all:", "--no-compile", f"{name}=={version}"])
        return site
    if system == "NPM":
        with open(os.path.join(path, "package.json"), "w") as f:
            json.dump({"name": PROBE, "version": "0.0.0", "private": True}, f)
        run(["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit",
             "--no-fund", f"{name}@{version}"], cwd=path)
        return path
    if system == "CARGO":
        with open(os.path.join(path, "Cargo.toml"), "w") as f:
            f.write(f'[package]\nname = "{PROBE}"\nversion = "0.0.0"\nedition = "2021"\n'
                    f'[lib]\npath = "lib.rs"\n[dependencies]\n"{name}" = "={version}"\n')
        open(os.path.join(path, "lib.rs"), "w").close()
        run(["cargo", "generate-lockfile", "--quiet"], cwd=path)
        return path
    if system == "MAVEN":
        group, artifact = name.split(":")
        with open(os.path.join(path, "pom.xml"), "w") as f:
            f.write(
                '<project xmlns="http://maven.apache.org/POM/4.0.0">\n'
                f"  <modelVersion>4.0.0</modelVersion>\n"
                f"  <groupId>irisk</groupId><artifactId>{PROBE}</artifactId><version>0.0.0</version>\n"
                f"  <dependencies><dependency><groupId>{group}</groupId>"
                f"<artifactId>{artifact}</artifactId><version>{version}</version></dependency></dependencies>\n"
                "</project>\n"
            )
        return path
    raise ValueError(f"unsupported ecosystem {system}")


def bad_cached_poms():
    """POM files in Syft's cache that are not POMs.

    repo1.maven.org answers Syft's resolver with a short plain-text notice
    ("This tool has been identified as abusive and/or wasteful...") instead
    of the POM, and Syft caches that notice as if it were the file. The
    affected packages then silently get no dependencies at all.
    """
    bad = []
    for dirpath, _, files in os.walk(os.path.join(SYFT_CACHE, "java")):
        for f in files:
            if f.endswith(".pom"):
                path = os.path.join(dirpath, f)
                with open(path, errors="replace") as fh:
                    if "<project" not in fh.read(4096):
                        bad.append(path)
    return bad


def syft_env():
    return dict(os.environ,
                SYFT_CACHE_DIR=SYFT_CACHE,
                SYFT_JAVA_USE_NETWORK="true",
                SYFT_JAVA_RESOLVE_TRANSITIVE_DEPENDENCIES="true",
                SYFT_JAVA_MAVEN_URL=MAVEN_MIRROR,
                SYFT_CHECK_FOR_APP_UPDATE="false")


def syft_scan(target, out_json, name, version, timeout_min=30):
    # Syft's Maven resolver also walks every test-scope dependency of every
    # dependency: jackson-databind took 15 minutes and 1,261 packages to end
    # up with 6. Cap each scan so one root cannot stall the run.
    try:
        run([SYFT, "scan", f"dir:{target}", "-q", "-o", f"syft-json={out_json}",
             "--source-name", name, "--source-version", version],
            env=syft_env(), timeout=timeout_min * 60)
    except RuntimeError:
        if os.path.exists(out_json):
            os.remove(out_json)
        raise
    bad = bad_cached_poms()
    if bad:
        for path in bad:
            os.remove(path)
        raise RuntimeError(f"{len(bad)} POMs came back as non-POM responses; removed from cache, re-run to retry")


# ------------------------------------------------------------------ cleaning

def canonical_pypi(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def root_purl(system, name, version):
    if system == "PYPI":
        return f"pkg:pypi/{canonical_pypi(name)}@{version}"
    if system == "NPM":
        return f"pkg:npm/{name.replace('@', '%40', 1) if name.startswith('@') else name}@{version}"
    if system == "CARGO":
        return f"pkg:cargo/{name}@{version}"
    if system == "MAVEN":
        group, artifact = name.split(":")
        return f"pkg:maven/{group}/{artifact}@{version}"
    raise ValueError(system)


def maven_scope(artifact):
    meta = artifact.get("metadata")
    if not isinstance(meta, dict):
        return None
    return (meta.get("pomProperties") or {}).get("scope")


def clean_sbom(doc, system, name, version):
    """Keep only the root package and what it really depends on.

    Syft writes {"parent": A, "child": B, "type": "dependency-of"} to mean
    "A is a dependency of B". Walks from the root through those edges,
    skipping test/provided-scope Maven artifacts. Returns (doc, stats).
    """
    artifacts = {a["id"]: a for a in doc["artifacts"]}
    want = root_purl(system, name, version)
    roots = [i for i, a in artifacts.items() if (a.get("purl") or "").split("?")[0] == want]
    if not roots:
        raise RuntimeError(f"root {want} not found in Syft output")

    deps_of = {}
    for rel in doc.get("artifactRelationships", []):
        if rel["type"] == "dependency-of" and rel["parent"] in artifacts and rel["child"] in artifacts:
            deps_of.setdefault(rel["child"], set()).add(rel["parent"])

    dropped_scope = {i for i, a in artifacts.items()
                     if system == "MAVEN" and maven_scope(a) in DROPPED_MAVEN_SCOPES}
    keep = set(roots)
    queue = deque(roots)
    while queue:
        node = queue.popleft()
        for dep in deps_of.get(node, ()):
            if dep not in keep and dep not in dropped_scope:
                keep.add(dep)
                queue.append(dep)

    probes = {i for i, a in artifacts.items() if a.get("name") == PROBE}
    stats = {
        "syft_packages": len(artifacts) - len(probes),
        "kept": len(keep),
        "dropped_test_scope": len(dropped_scope),
        "dropped_unreachable": len(artifacts) - len(keep) - len(dropped_scope) - len(probes),
    }
    cleaned = dict(doc)
    cleaned["artifacts"] = [a for a in doc["artifacts"] if a["id"] in keep]
    cleaned["artifactRelationships"] = [
        r for r in doc.get("artifactRelationships", [])
        if r["type"] == "dependency-of" and r["parent"] in keep and r["child"] in keep
    ]
    cleaned["files"] = []
    return cleaned, stats


# ---------------------------------------------------------------------- main

def split_key(key):
    system, rest = key.split("/", 1)
    name, version = rest.rsplit("@", 1)
    return system.upper(), name, version


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", default="results/dataset.json")
    parser.add_argument("--only", help="only this ecosystem, e.g. maven")
    parser.add_argument("--root", help="only roots whose name contains this text, e.g. spring-core")
    parser.add_argument("--timeout-min", type=int, default=30,
                        help="give up on one Syft scan after this many minutes (default 30)")
    parser.add_argument("--convert-only", action="store_true",
                        help="rebuild the cleaned SBOMs and CycloneDX files from Syft's saved output, "
                             "without rescanning")
    args = parser.parse_args()
    if not os.path.exists(SYFT):
        sys.exit("Syft not found: run scripts/install-tools.sh first")

    with open(args.data) as f:
        data = json.load(f)
    summary_path = os.path.join(HERE, "results", "sbom_summary.json")
    previous = {}
    partial = args.only or args.root
    if (partial or args.convert_only) and os.path.exists(summary_path):
        with open(summary_path) as f:
            previous = {s["root"]: s for s in json.load(f)}
    summary = []
    for root in data["roots"]:
        if root.get("skipped"):
            continue
        system, name, version = split_key(root["package"])
        if (args.only and system.lower() != args.only.lower()) or (args.root and args.root not in name):
            if root["package"] in previous:
                summary.append(previous[root["package"]])
            continue
        slug = f"{name.replace(':', '_').replace('/', '_')}@{version}"
        work = os.path.join(WORK, system.lower(), slug)
        raw = os.path.join(WORK, system.lower(), slug + ".syft.json")
        out_dir = os.path.join(OUT, system.lower())
        os.makedirs(out_dir, exist_ok=True)
        clean_path = raw.replace(".syft.json", ".clean.syft.json")
        cdx_path = os.path.join(out_dir, slug + ".cdx.json")
        try:
            if args.convert_only:
                if not os.path.exists(raw):
                    # keep the reason the scan failed, if one was recorded
                    reason = previous.get(root["package"], {}).get("error")
                    raise RuntimeError(reason or "no saved Syft output: the scan failed or has not run")
                with open(raw) as f:
                    cleaned, stats = clean_sbom(json.load(f), system, name, version)
            else:
                # a failed scan must not leave an older result behind
                for stale in (raw, clean_path, cdx_path):
                    if os.path.exists(stale):
                        os.remove(stale)
                target = make_project(system, name, version, work)
                syft_scan(target, raw, name, version, args.timeout_min)
                with open(raw) as f:
                    cleaned, stats = clean_sbom(json.load(f), system, name, version)
            with open(clean_path, "w") as f:
                json.dump(cleaned, f)
            # CycloneDX 1.6, not Syft's default 1.7: GUAC v1.1.0 cannot parse
            # 1.7 and reports the document type as UNKNOWN.
            run([SYFT, "convert", clean_path, "-q", "-o", f"cyclonedx-json@1.6={cdx_path}"],
                env=syft_env())
        except Exception as e:  # keep going: one broken root should not stop the rest
            if os.path.exists(cdx_path):
                os.remove(cdx_path)
            log(f"  {system.lower():6} {name} {version}: FAILED {str(e).splitlines()[0][:150]}")
            summary.append({"root": root["package"], "error": str(e)[:500]})
            continue
        log(f"  {system.lower():6} {name} {version}: {stats['kept'] - 1} dependencies "
            f"(Syft found {stats['syft_packages']}, dropped {stats['dropped_test_scope']} test/provided-scope, "
            f"{stats['dropped_unreachable']} unreachable)")
        summary.append({"root": root["package"], **stats})

    with open(summary_path, "w") as f:
        json.dump(summary, f, indent=1)
    log(f"Wrote SBOMs to {os.path.relpath(OUT, HERE)}/")


if __name__ == "__main__":
    main()
