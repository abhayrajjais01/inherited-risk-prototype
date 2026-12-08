"""Load the Syft SBOMs into GUAC and export the linked graph for analysis.

Steps:
  1. start a local GUAC GraphQL server (guacgql, in-memory store)
  2. guacone collect files results/sboms
       --add-vuln-on-ingest     GUAC queries OSV for every package version
       --add-depsdev-on-ingest  GUAC asks deps.dev for each package's source
                                repo and deps.dev's copy of its Scorecard
  3. read back, through GUAC's GraphQL API: dependency edges (IsDependency),
     vulnerabilities (CertifyVuln), package -> repo links (HasSourceAt) and
     Scorecard results (scorecards)
  4. write results/dataset_guac.json in the same format collect.py writes,
     so analyze.py and compare.py work on it unchanged

Usage: python3 guac_pipeline.py [--port 8090]
"""

import argparse
import datetime
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections import deque
from concurrent.futures import ThreadPoolExecutor

import clients
import collect

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.join(HERE, ".tools")
WORK = os.path.join(HERE, ".work", "guac")

PURL_TYPE_TO_SYSTEM = {"pypi": "PYPI", "npm": "NPM", "cargo": "CARGO", "maven": "MAVEN"}
PKG_FIELDS = "type namespaces { namespace names { name versions { version } } }"
SRC_FIELDS = "type namespaces { namespace names { name } }"


def log(msg):
    print(msg, file=sys.stderr, flush=True)


# ------------------------------------------------------------------ server

class Guac:
    def __init__(self, port):
        self.url = f"http://localhost:{port}/query"
        self.port = port
        self.proc = None

    def __enter__(self):
        os.makedirs(WORK, exist_ok=True)
        self.logfile = open(os.path.join(WORK, "guacgql.log"), "w")
        self.proc = subprocess.Popen(
            [os.path.join(TOOLS, "guacgql"), "--gql-backend", "keyvalue",
             "--kv-store", "memmap", "--gql-listen-port", str(self.port)],
            stdout=self.logfile, stderr=subprocess.STDOUT)
        for _ in range(60):
            try:
                self.query("{ __typename }")
                return self
            except (urllib.error.URLError, ConnectionError):
                time.sleep(1)
        raise RuntimeError("guacgql did not start; see .work/guac/guacgql.log")

    def __exit__(self, *exc):
        self.proc.terminate()
        self.proc.wait(timeout=30)
        self.logfile.close()

    def query(self, q):
        req = urllib.request.Request(
            self.url, data=json.dumps({"query": q}).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=600) as resp:
            body = json.load(resp)
        if body.get("errors"):
            raise RuntimeError(f"GraphQL error: {body['errors'][:2]}")
        return body["data"]

    def ingest(self, path):
        cmd = [os.path.join(TOOLS, "guacone"), "collect", "files", path,
               "--gql-addr", self.url, "--add-vuln-on-ingest", "--add-depsdev-on-ingest"]
        result = subprocess.run(cmd, capture_output=True, text=True)
        with open(os.path.join(WORK, "ingest.log"), "w") as f:
            f.write(result.stdout + result.stderr)
        done = [line for line in (result.stdout + result.stderr).splitlines()
                if "completed ingesting" in line or "completed ingestion with error" in line]
        return done[-1] if done else "no completion message; see .work/guac/ingest.log"


# ---------------------------------------------------------------- mapping

def flatten_package(p):
    """GUAC's nested package trie -> (system, name, version or None).

    Names are spelled the way deps.dev spells them, so the keys match the
    API pipeline's: Maven 'group:artifact', scoped npm '@scope/name'.
    """
    ns = p["namespaces"][0]
    namespace, name = ns["namespace"], ns["names"][0]["name"]
    versions = ns["names"][0]["versions"]
    version = versions[0]["version"] if versions else None
    system = PURL_TYPE_TO_SYSTEM.get(p["type"])
    if system == "MAVEN":
        name = f"{namespace}:{name}"
    elif system == "NPM" and namespace:
        name = f"{namespace}/{name}"
    return system, name, version


def flatten_source(s):
    ns = s["namespaces"][0]
    return f"{ns['namespace']}/{ns['names'][0]['name']}"


def osv_id(guac_id):
    """GUAC stores vulnerability IDs lowercased; OSV wants 'GHSA-xxxx-...'."""
    prefix, _, rest = guac_id.partition("-")
    return f"{prefix.upper()}-{rest}" if rest else guac_id


# ----------------------------------------------------------------- export

def sbom_filename(system, name, version):
    """The file sbom.py wrote for a root, e.g. 'maven/org.x_y@1.cdx.json'."""
    return f"{system.lower()}/{name.replace(':', '_').replace('/', '_')}@{version}.cdx.json"


def export(guac, roots, sbom_dir):
    # Each root's dependency edges come only from that root's own SBOM.
    # GUAC merges all SBOMs into one graph, so a shared package such as
    # tokio carries edges from every SBOM it appears in: inside reqwest's
    # SBOM tokio has more features on, and so more dependencies, than when
    # tokio is installed on its own. Following the merged graph would give
    # tokio 24 dependencies instead of 1.
    sboms = guac.query(
        "{ HasSBOM(hasSBOMSpec: {}) { uri includedDependencies { justification "
        f"package {{ {PKG_FIELDS} }} dependencyPackage {{ {PKG_FIELDS} }} }} }} }}")["HasSBOM"]
    vulns = guac.query(
        "{ CertifyVuln(certifyVulnSpec: {}) { "
        f"package {{ {PKG_FIELDS} }} vulnerability {{ type vulnerabilityIDs {{ vulnerabilityID }} }} }} }}"
    )["CertifyVuln"]
    sources = guac.query(
        "{ HasSourceAt(hasSourceAtSpec: {}) { "
        f"package {{ {PKG_FIELDS} }} source {{ {SRC_FIELDS} }} }} }}")["HasSourceAt"]
    cards = guac.query(
        "{ scorecards(scorecardSpec: {}) { "
        f"source {{ {SRC_FIELDS} }} scorecard {{ aggregateScore timeScanned origin checks {{ check score }} }} }} }}"
    )["scorecards"]

    # per-SBOM dependency graphs between real packages; GUAC also adds edges
    # from a synthetic top-level node ('guac' type) to every package, skipped
    children_by_sbom = {}
    for s in sboms:
        children = children_by_sbom.setdefault(s["uri"], {})
        for e in s["includedDependencies"]:
            a, b = flatten_package(e["package"]), flatten_package(e["dependencyPackage"])
            if a[0] and b[0]:
                children.setdefault(a, set()).add(b)

    vuln_ids = {}
    for v in vulns:
        pkg = flatten_package(v["package"])
        ids = [osv_id(x["vulnerabilityID"]) for x in v["vulnerability"]["vulnerabilityIDs"]
               if v["vulnerability"]["type"] != "novuln" and x["vulnerabilityID"]]
        vuln_ids.setdefault(pkg, set()).update(ids)

    # HasSourceAt from deps.dev is recorded per package name (all versions)
    repo_of = {}
    for s in sources:
        system, name, _ = flatten_package(s["package"])
        repo_of[(system, name)] = flatten_source(s["source"])

    # several scorecards per repo are possible; keep the newest scan
    repos = {}
    for c in cards:
        repo_id = flatten_source(c["source"]).lower()
        sc = c["scorecard"]
        if repo_id in repos and repos[repo_id]["date"] >= sc["timeScanned"]:
            continue
        repos[repo_id] = {
            "name": flatten_source(c["source"]),
            "score": round(sc["aggregateScore"], 1),
            "date": sc["timeScanned"],
            "origin": sc["origin"],
            "checks": {ch["check"]: ch["score"] for ch in sc["checks"]},
        }

    packages, out_roots = {}, []

    def add_package(node):
        system, name, version = node
        key = collect.package_key(system, name, version)
        if key not in packages:
            repo = repo_of.get((system, name))
            packages[key] = {
                "system": system, "name": name, "version": version,
                "repo": repo.lower() if repo else None,
                "vuln_ids": sorted(vuln_ids.get(node, ())),
            }
        return key

    for root in roots:
        system, name, version = split_key(root["package"])
        start = (system, name, version)
        # GUAC records a CycloneDX SBOM under its serialNumber, not its path
        path = os.path.join(sbom_dir, sbom_filename(system, name, version))
        serial = None
        if os.path.exists(path):
            with open(path) as f:
                serial = json.load(f).get("serialNumber")
        if serial not in children_by_sbom:
            out_roots.append({"package": root["package"], "dependencies": [],
                              "graph_errors": ["no SBOM for this root in GUAC"], "skipped": True,
                              "graph_source": "Syft SBOM in GUAC"})
            continue
        children = children_by_sbom[serial]
        depth = {start: 0}
        queue = deque([start])
        while queue:
            node = queue.popleft()
            for child in children.get(node, ()):
                if child not in depth:
                    depth[child] = depth[node] + 1
                    queue.append(child)
        add_package(start)
        out_roots.append({
            "package": root["package"],
            "dependencies": [{"package": add_package(n), "depth": d}
                             for n, d in sorted(depth.items(), key=lambda x: (x[1], x[0])) if d > 0],
            "graph_errors": [],
            "graph_source": "Syft SBOM in GUAC",
            "newest_stable": root.get("newest_stable"),
        })

    # merge OSV aliases (GHSA / PYSEC / CVE ...) the same way collect.py does
    all_ids = sorted({i for p in packages.values() for i in p["vuln_ids"]})
    with ThreadPoolExecutor(8) as pool:
        aliases = dict(zip(all_ids, pool.map(clients.osv_aliases, all_ids)))
    group_of = collect.group_aliases(aliases)
    for p in packages.values():
        p["vulns"] = sorted({group_of[i] for i in p["vuln_ids"]})

    for repo_id in {p["repo"] for p in packages.values() if p["repo"]}:
        repos.setdefault(repo_id, None)
    return {"roots": out_roots, "packages": packages, "repos": repos}


def split_key(key):
    system, rest = key.split("/", 1)
    name, version = rest.rsplit("@", 1)
    return system.upper(), name, version


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", default="results/dataset.json",
                        help="API-pipeline dataset; gives the root packages and versions")
    parser.add_argument("--sboms", default="results/sboms")
    parser.add_argument("--out", default="results/dataset_guac.json")
    parser.add_argument("--port", type=int, default=8090)
    args = parser.parse_args()

    with open(args.data) as f:
        api_data = json.load(f)
    roots = [r for r in api_data["roots"] if not r.get("skipped")]

    with Guac(args.port) as guac:
        log("Ingesting SBOMs into GUAC (with OSV and deps.dev enrichment); this takes a few minutes")
        started = time.time()
        log("  " + guac.ingest(os.path.abspath(args.sboms))[-160:])
        log(f"  ingest took {time.time() - started:.0f}s; exporting from GraphQL")
        data = export(guac, roots, args.sboms)

    data.update({
        "collected_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "sample_description": api_data["sample_description"]
        + " Dependency trees from Syft SBOMs; vulnerabilities, source repos and Scorecard results added by GUAC.",
    })
    with open(args.out, "w") as f:
        json.dump(data, f, indent=1, sort_keys=True)
    scored = sum(1 for r in data["repos"].values() if r)
    log(f"Wrote {args.out}: {len(data['roots'])} roots, {len(data['packages'])} package versions, "
        f"{scored} of {len(data['repos'])} repos with a Scorecard result")


if __name__ == "__main__":
    main()
