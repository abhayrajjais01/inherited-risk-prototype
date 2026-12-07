"""Cargo dependency graphs built from a real Cargo.lock.

Why not deps.dev for Cargo? Its Cargo graphs include dev-dependencies
(tools used only to test the crate, never shipped to users): anyhow has no
runtime dependencies, but its deps.dev graph lists 42 of them. It also
fails to resolve many recent crates ("trybuild/^1.0.108: no candidates
found", where trybuild is a dev-dependency).

Instead this module makes a throwaway crate that depends on the root
crate at an exact version, runs `cargo generate-lockfile` (which reads only
the crates.io index, no downloads) and reads the lockfile. That is the same
file an SBOM tool such as Syft would scan in a real Rust project.

The graph covers normal and build dependencies for the root's default
features, on all target platforms (Cargo.lock does not filter by platform).
It returns the same shape as deps.dev, so collect.py can use either.
"""

import json
import os
import shutil
import subprocess
import tempfile
import tomllib

from clients import CACHE_DIR

PROBE = "irisk-probe"


def available():
    return shutil.which("cargo") is not None


def dependency_graph(name, version):
    """{"nodes": [...], "edges": [...]} with the root crate as node 0."""
    cache = os.path.join(CACHE_DIR, "cargo", f"{name}@{version}.json")
    if os.path.exists(cache):
        with open(cache) as f:
            return json.load(f)

    with tempfile.TemporaryDirectory() as tmp:
        with open(os.path.join(tmp, "Cargo.toml"), "w") as f:
            f.write(
                f'[package]\nname = "{PROBE}"\nversion = "0.0.0"\nedition = "2021"\n'
                f'[lib]\npath = "lib.rs"\n'
                f'[dependencies]\n"{name}" = "={version}"\n'
            )
        open(os.path.join(tmp, "lib.rs"), "w").close()
        run = subprocess.run(
            ["cargo", "generate-lockfile", "--quiet"],
            cwd=tmp, capture_output=True, text=True,
        )
        if run.returncode != 0:
            return {"nodes": [], "edges": [], "error": run.stderr.strip()[-500:]}
        with open(os.path.join(tmp, "Cargo.lock"), "rb") as f:
            lock = tomllib.load(f)

    graph = graph_from_lock(lock, name, version)
    os.makedirs(os.path.dirname(cache), exist_ok=True)
    with open(cache, "w") as f:
        json.dump(graph, f)
    return graph


def graph_from_lock(lock, root_name, root_version):
    """Turn a parsed Cargo.lock into deps.dev-style nodes and edges."""
    packages = [p for p in lock["package"] if p["name"] != PROBE]
    packages.sort(key=lambda p: (p["name"], p["version"]) != (root_name, root_version))
    index = {(p["name"], p["version"]): i for i, p in enumerate(packages)}
    by_name = {}
    for p in packages:
        by_name.setdefault(p["name"], []).append(p["version"])

    def resolve(ref):
        # A lockfile reference is "name", "name version" or
        # "name version (source)"; the version is given only when
        # several versions of the same crate are in the lockfile.
        parts = ref.split(" ")
        version = parts[1] if len(parts) > 1 else by_name[parts[0]][0]
        return index[(parts[0], version)]

    nodes = [
        {"versionKey": {"system": "CARGO", "name": p["name"], "version": p["version"]},
         "errors": []}
        for p in packages
    ]
    edges = [
        {"fromNode": i, "toNode": resolve(ref)}
        for i, p in enumerate(packages)
        for ref in p.get("dependencies", [])
    ]
    return {"nodes": nodes, "edges": edges}
