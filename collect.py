"""Step 1: collect data for every package in the sample.

For each root package:
  1. resolve its full dependency tree with deps.dev
  2. map every package version in the tree to its source repo (deps.dev)
  3. fetch the OpenSSF Scorecard result for every repo
  4. look up known public vulnerabilities for every exact version in OSV

Writes everything to results/dataset.json. analyze.py reads only that file,
so the analysis can be re-run and changed without touching the network.

Usage: python3 collect.py [--sample sample.json] [--out results/dataset.json]
"""

import argparse
import datetime
import json
import sys
from collections import deque
from concurrent.futures import ThreadPoolExecutor

import cargo_lock
import clients


def package_key(system, name, version):
    return f"{system.lower()}/{name}@{version}"


def depths_from_root(graph):
    """Shortest number of hops from the root (node 0) to every node.

    1 = direct dependency, 2+ = transitive. A package can be reached by
    several paths; the shortest one is what makes it 'direct' or not.
    """
    children = {}
    for edge in graph.get("edges", []):
        children.setdefault(edge["fromNode"], []).append(edge["toNode"])
    depth = {0: 0}
    queue = deque([0])
    while queue:
        node = queue.popleft()
        for child in children.get(node, []):
            if child not in depth:
                depth[child] = depth[node] + 1
                queue.append(child)
    return depth


def group_aliases(aliases):
    """Group vulnerability IDs that OSV says are the same issue.

    aliases: {vuln_id: [alias_id, ...]}
    Returns {vuln_id: group_id}, where group_id is the alphabetically first
    ID in the group (a CVE ID when the group has one).
    """
    parent = {}

    def find(x):
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for vid, others in aliases.items():
        for other in others:
            a, b = find(vid), find(other)
            if a != b:
                parent[max(a, b)] = min(a, b)
    return {vid: find(vid) for vid in aliases}


def log(msg):
    print(msg, file=sys.stderr, flush=True)


def resolve_graph(system, name, candidates):
    """Dependency graph for the newest candidate version that has one.

    Returns (version, graph, source); version and graph are None when no
    candidate works. Cargo graphs come from a real Cargo.lock (see
    cargo_lock.py for why); everything else comes from deps.dev.
    """
    use_cargo = system == "CARGO" and cargo_lock.available()
    source = "Cargo.lock" if use_cargo else "deps.dev"
    for candidate in candidates:
        if use_cargo:
            graph = cargo_lock.dependency_graph(name, candidate)
        else:
            try:
                graph = clients.dependency_graph(system, name, candidate)
            except clients.NotFound:
                graph = {"error": "not resolved yet"}
        if graph.get("nodes"):
            return candidate, graph, source
        log(f"  {system.lower():6} {name} {candidate}: no graph ({graph.get('error', '')[:80]}), trying older")
    return None, None, source


def collect(sample, workers=8):
    roots = []
    packages = {}

    log(f"Resolving dependency trees for {len(sample['packages'])} root packages")
    for entry in sample["packages"]:
        system, name = entry["system"].upper(), entry["name"]
        candidates = [entry["version"]] if entry.get("version") else clients.recent_versions(system, name)
        version, graph, source = resolve_graph(system, name, candidates)
        if graph is None:
            log(f"  {system.lower():6} {name}: no usable graph in {len(candidates)} versions, skipping")
            roots.append({"package": package_key(system, name, candidates[0]),
                          "dependencies": [], "graph_errors": ["no usable graph"],
                          "graph_source": source, "skipped": True})
            continue
        depth = depths_from_root(graph)

        dependencies, errors = [], []
        for index, node in enumerate(graph["nodes"]):
            vk = node["versionKey"]
            key = package_key(vk["system"], vk["name"], vk["version"])
            packages.setdefault(key, {
                "system": vk["system"], "name": vk["name"], "version": vk["version"],
            })
            errors += node.get("errors") or []
            if index > 0:
                dependencies.append({"package": key, "depth": depth.get(index)})

        roots.append({
            "package": package_key(system, name, version),
            "dependencies": dependencies,
            "graph_errors": errors,
            "graph_source": source,
            "newest_stable": candidates[0],
        })
        log(f"  {system.lower():6} {name} {version}: {len(dependencies)} dependencies ({source})")

    log(f"Mapping {len(packages)} package versions to source repos")
    with ThreadPoolExecutor(workers) as pool:
        repos = pool.map(
            lambda p: clients.source_repo(p["system"], p["name"], p["version"]),
            packages.values(),
        )
        spellings = {}
        for pkg, (repo, names) in zip(packages.values(), repos):
            pkg["repo"] = repo
            if repo:
                spellings.setdefault(repo, set()).update(names)

    repo_ids = sorted(spellings)
    log(f"Fetching Scorecard results for {len(repo_ids)} repos")
    with ThreadPoolExecutor(workers) as pool:
        results = pool.map(lambda r: clients.scorecard(r, sorted(spellings[r])), repo_ids)
        scorecards = dict(zip(repo_ids, results))

    log("Querying OSV for known vulnerabilities")
    triples = [(p["system"], p["name"], p["version"]) for p in packages.values()]
    found = clients.osv_batch(triples)
    all_ids = sorted({vid for ids in found.values() for vid in ids})
    with ThreadPoolExecutor(workers) as pool:
        aliases = dict(zip(all_ids, pool.map(clients.osv_aliases, all_ids)))
    group_of = group_aliases(aliases)
    for pkg in packages.values():
        ids = found[(pkg["system"], pkg["name"], pkg["version"])]
        pkg["vulns"] = sorted({group_of[vid] for vid in ids})
        pkg["vuln_ids"] = ids

    return {
        "collected_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "sample_description": sample.get("description", ""),
        "roots": roots,
        "packages": packages,
        "repos": scorecards,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--sample", default="sample.json")
    parser.add_argument("--out", default="results/dataset.json")
    parser.add_argument("--workers", type=int, default=8)
    args = parser.parse_args()

    with open(args.sample) as f:
        sample = json.load(f)
    dataset = collect(sample, args.workers)
    with open(args.out, "w") as f:
        json.dump(dataset, f, indent=1, sort_keys=True)
    log(f"Wrote {args.out}")


if __name__ == "__main__":
    main()
