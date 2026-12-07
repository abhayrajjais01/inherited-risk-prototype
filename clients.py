"""Small clients for the three public data sources the prototype uses.

- deps.dev     resolved dependency graphs and package -> source repo mapping
- Scorecard    OpenSSF Scorecard results for a source repo
- OSV          known public vulnerabilities for an exact package version

Every response is cached on disk (in .cache/) so a re-run makes no network
calls and gives the same answer. Delete .cache/ to fetch fresh data.
"""

import hashlib
import http.client
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

CACHE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".cache")
USER_AGENT = "inherited-risk-prototype/0.1"

DEPSDEV = "https://api.deps.dev/v3"
SCORECARD = "https://api.securityscorecards.dev"
OSV = "https://api.osv.dev/v1"

# deps.dev system name -> OSV ecosystem name
OSV_ECOSYSTEM = {
    "PYPI": "PyPI",
    "NPM": "npm",
    "CARGO": "crates.io",
    "MAVEN": "Maven",
    "NUGET": "NuGet",
    "GO": "Go",
}


class NotFound(Exception):
    """The source has no data for this item (HTTP 404)."""


def _cache_path(method, url, body):
    key = hashlib.sha256(f"{method} {url} {body or ''}".encode()).hexdigest()
    return os.path.join(CACHE_DIR, key[:2], key + ".json")


def request_json(url, body=None, retries=4):
    """GET (or POST when body is given) a JSON document, with disk cache.

    A 404 is cached too, and raised as NotFound, so missing data stays
    missing on re-runs instead of being fetched again.
    """
    method = "POST" if body is not None else "GET"
    data = json.dumps(body, sort_keys=True) if body is not None else None
    path = _cache_path(method, url, data)
    if os.path.exists(path):
        with open(path) as f:
            cached = json.load(f)
        if cached.get("status") == 404:
            raise NotFound(url)
        return cached["body"]

    req = urllib.request.Request(
        url,
        data=data.encode() if data else None,
        method=method,
        headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"},
    )
    for attempt in range(retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                result = {"status": resp.status, "body": json.load(resp)}
            break
        except urllib.error.HTTPError as e:
            if e.code == 404:
                result = {"status": 404, "body": None}
                break
            if e.code in (429, 500, 502, 503, 504) and attempt < retries:
                time.sleep(2 ** attempt)
                continue
            raise
        except (OSError, http.client.HTTPException):
            # network errors: timeouts, resets, dropped connections
            if attempt < retries:
                time.sleep(2 ** attempt)
                continue
            raise

    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(result, f)
    if result["status"] == 404:
        raise NotFound(url)
    return result["body"]


def _q(s):
    return urllib.parse.quote(s, safe="")


# ---------------------------------------------------------------- deps.dev

PRERELEASE = re.compile(r"(?i)alpha|beta|rc|dev|pre|snapshot|milestone|-m\d|\d[ab]\d")


def is_prerelease(system, version):
    version = version.split("+", 1)[0]  # drop semver build metadata, e.g. "+wasi-snapshot-preview1"
    if system in ("NPM", "CARGO") and "-" in version:  # semver pre-release
        return True
    return bool(PRERELEASE.search(version))


def recent_versions(system, name, limit=12):
    """Recent stable releases, newest first.

    Starts from the version deps.dev marks as default when that is a stable
    release. deps.dev has not resolved a dependency graph for every release
    yet, so the collector walks back through these until one has a graph.
    """
    doc = request_json(f"{DEPSDEV}/systems/{system}/packages/{_q(name)}")
    stable = [
        v for v in doc["versions"]
        if not v.get("isDeprecated") and not is_prerelease(system, v["versionKey"]["version"])
    ]
    stable.sort(key=lambda v: v.get("publishedAt", ""), reverse=True)
    default = next((v for v in stable if v.get("isDefault")), None)
    if default:
        cutoff = default.get("publishedAt", "")
        stable = [default] + [v for v in stable if v.get("publishedAt", "") < cutoff]
    return [v["versionKey"]["version"] for v in stable[:limit]]


def dependency_graph(system, name, version):
    """Resolved dependency graph: {"nodes": [...], "edges": [...]}.

    Node 0 is the package itself (relation SELF).
    """
    return request_json(
        f"{DEPSDEV}/systems/{system}/packages/{_q(name)}/versions/{_q(version)}:dependencies"
    )


REPO_URL = re.compile(r"(github\.com|gitlab\.com)[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?(?:[/#?].*)?$")


def repo_from_url(url):
    """'git+https://github.com/Owner/Repo.git' -> 'github.com/Owner/Repo'."""
    m = REPO_URL.search(url or "")
    return "/".join(m.groups()) if m else None


def source_repo(system, name, version):
    """The source repo of this package version: (repo_id, spellings).

    repo_id is deps.dev's lowercase project ID, used to group packages that
    share a repo. deps.dev lowercases IDs but the Scorecard API is
    case-sensitive ('Automattic/mongoose' works, 'automattic/mongoose'
    returns 404), so spellings lists the original-case names found in the
    package's own links, for the Scorecard lookup to try.

    deps.dev can list the same repo more than once with different evidence;
    a link backed by a publish attestation is preferred over one taken from
    unverified package metadata. Returns (None, []) when there is no link.
    """
    try:
        doc = request_json(
            f"{DEPSDEV}/systems/{system}/packages/{_q(name)}/versions/{_q(version)}"
        )
    except NotFound:
        return None, []
    links = [repo_from_url(l["url"]) for l in doc.get("links", []) if l.get("label") == "SOURCE_REPO"]
    links = [l for l in links if l]
    repos = [
        p for p in doc.get("relatedProjects", [])
        if p.get("relationType") == "SOURCE_REPO" and p["projectKey"].get("id")
    ]
    repos.sort(key=lambda p: p.get("relationProvenance") == "UNVERIFIED_METADATA")
    repo_id = repos[0]["projectKey"]["id"].lower() if repos else (links[0].lower() if links else None)
    spellings = [l for l in links if l.lower() == repo_id]
    return repo_id, spellings


# --------------------------------------------------------------- Scorecard

def scorecard_spelling_from_depsdev(repo_id):
    """The original-case repo name deps.dev recorded with its Scorecard copy."""
    try:
        doc = request_json(f"{DEPSDEV}/projects/{_q(repo_id)}")
    except NotFound:
        return None
    return ((doc.get("scorecard") or {}).get("repository") or {}).get("name")


def scorecard(repo_id, spellings=()):
    """Scorecard result for a repo, or None if Scorecard has not scored it.

    Tries each known spelling of the name, then the one deps.dev recorded,
    then the lowercase ID, because the Scorecard API is case-sensitive.
    Returns {"score", "date", "checks": {name: score}, "name"}.
    A check score of -1 means Scorecard could not evaluate it.
    """
    tried = []
    for name in list(spellings) + [lambda: scorecard_spelling_from_depsdev(repo_id), repo_id]:
        name = name() if callable(name) else name
        if not name or name in tried:
            continue
        tried.append(name)
        try:
            doc = request_json(f"{SCORECARD}/projects/{name}")
        except NotFound:
            continue
        return {
            "name": name,
            "score": doc.get("score"),
            "date": doc.get("date"),
            "checks": {c["name"]: c["score"] for c in doc.get("checks", [])},
        }
    return None


# --------------------------------------------------------------------- OSV

def osv_batch(packages, batch_size=500):
    """Known vulnerability IDs for many exact package versions.

    packages: list of (system, name, version)
    Returns {(system, name, version): [vuln_id, ...]}
    """
    out = {}
    for i in range(0, len(packages), batch_size):
        chunk = packages[i:i + batch_size]
        queries = [
            {"package": {"name": n, "ecosystem": OSV_ECOSYSTEM[s]}, "version": v}
            for s, n, v in chunk
        ]
        doc = request_json(f"{OSV}/querybatch", body={"queries": queries})
        for pkg, res in zip(chunk, doc["results"]):
            if res.get("next_page_token"):
                raise RuntimeError(f"OSV result for {pkg} is paginated; not handled")
            out[pkg] = sorted(v["id"] for v in res.get("vulns", []))
    return out


def osv_aliases(vuln_id):
    """Other IDs OSV lists for the same vulnerability (e.g. GHSA <-> PYSEC)."""
    doc = request_json(f"{OSV}/vulns/{_q(vuln_id)}")
    return doc.get("aliases", [])
