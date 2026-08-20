"""Fetch the real data and cache it as fixtures.

Two independent public sources, each doing exactly one job:

  deps.dev  -> the resolved dependency graph (who depends on what, at which
               concrete resolved version)
  OSV.dev   -> which of those exact resolved versions are vulnerable

Splitting them matters. We never interpret a version range ourselves; OSV's
`querybatch` is asked about each exact resolved version and its answer is what
lands in the graph.

Run once to refresh the cache; the analysis then runs offline and
deterministically:

    python -m blastradius fetch
"""

import json
import urllib.parse
import urllib.request

from . import fleet
from .model import affected_package_names, check_dependency_graph  # noqa: F401

DEPSDEV_DEPS = ("https://api.deps.dev/v3/systems/{system}/packages/{name}"
                "/versions/{version}:dependencies")
OSV_VULN = "https://api.osv.dev/v1/vulns/{id}"
OSV_QUERYBATCH = "https://api.osv.dev/v1/querybatch"

USER_AGENT = "dependency-blast-radius/0.1 (hackathon demo; contact via repo)"
TIMEOUT = 60


def _get(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return json.load(resp)


def _post(url: str, payload: dict) -> dict:
    body = json.dumps(payload).encode()
    req = urllib.request.Request(
        url, data=body,
        headers={"User-Agent": USER_AGENT, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        return json.load(resp)


def _write(path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=1, sort_keys=True), encoding="utf-8")


# --- deps.dev ----------------------------------------------------------------

def fetch_dependency_graphs(roots=fleet.FLEET, log=print) -> None:
    """Cache one resolved dependency graph per fleet root."""
    for name, version in roots:
        url = DEPSDEV_DEPS.format(system=fleet.ECOSYSTEM, name=urllib.parse.quote(
            name, safe=""), version=version)
        payload = _get(url)
        if payload.get("error"):
            raise RuntimeError(f"deps.dev error for {name}@{version}: "
                               f"{payload['error']}")

        # Per-node resolution failures. Checked before the write, so a defective
        # response is never cached and cannot be analysed later.
        check_dependency_graph(payload, f"{fleet.ECOSYSTEM}/{name}@{version}")

        _write(fleet.DEPSDEV_DIR / fleet.fixture_name(name, version), payload)
        log(f"  deps.dev  {name}@{version:<10} "
            f"{len(payload['nodes']):>5} nodes  {len(payload['edges']):>5} edges")


# --- OSV ---------------------------------------------------------------------

def fetch_advisory(advisory_id=fleet.ADVISORY_ID, log=print) -> dict:
    """Cache the advisory record and verify it really is the requested CVE."""
    payload = _get(OSV_VULN.format(id=advisory_id))

    aliases = payload.get("aliases", [])
    if fleet.CVE_ID not in aliases and payload.get("id") != fleet.CVE_ID:
        raise RuntimeError(
            f"{advisory_id} does not alias {fleet.CVE_ID} (aliases={aliases}). "
            "Refusing to cache an advisory that is not the one we claim.")

    packages = affected_package_names(payload)
    if not packages:
        raise RuntimeError(
            f"{advisory_id} carries no {fleet.ECOSYSTEM} package coordinate, so "
            "it cannot be joined to a dependency graph.")

    _write(fleet.OSV_DIR / f"{advisory_id}.json", payload)
    log(f"  OSV       {advisory_id}  aliases={aliases}  "
        f"{fleet.ECOSYSTEM} packages={sorted(packages)}")
    return payload


def fetch_version_verdicts(candidates, advisory_id=fleet.ADVISORY_ID,
                           log=print) -> dict:
    """Ask OSV whether each exact resolved version is affected.

    `candidates` is an iterable of (name, version). We do not evaluate the
    advisory's version ranges ourselves -- OSV does the matching and we record
    its verdict verbatim.
    """
    candidates = sorted(set(candidates))
    if not candidates:
        raise RuntimeError("no candidate versions to check")

    verdicts = {}
    raw_batches = []
    for start in range(0, len(candidates), 100):  # querybatch caps at 100
        chunk = candidates[start:start + 100]
        payload = _post(OSV_QUERYBATCH, {"queries": [
            {"package": {"ecosystem": fleet.ECOSYSTEM, "name": n}, "version": v}
            for n, v in chunk]})
        raw_batches.append({"queries": chunk, "response": payload})
        for (name, version), result in zip(chunk, payload.get("results", [])):
            ids = [v["id"] for v in (result.get("vulns") or [])]
            verdicts[fleet.coord(name, version)] = {
                "name": name, "version": version,
                "osv_ids": ids,
                "affected_by_advisory": advisory_id in ids,
            }

    _write(fleet.OSV_DIR / "querybatch.json",
           {"advisory_id": advisory_id, "batches": raw_batches,
            "verdicts": verdicts})

    hits = [c for c, v in verdicts.items() if v["affected_by_advisory"]]
    log(f"  OSV       querybatch {len(candidates)} exact version(s) -> "
        f"{len(hits)} affected by {advisory_id}: {sorted(hits)}")
    return verdicts


# --- orchestration -----------------------------------------------------------

def fetch_all(log=print) -> None:
    """Refresh every fixture. Requires network."""
    log("fetching dependency graphs from deps.dev")
    fetch_dependency_graphs(log=log)

    log("\nfetching advisory from OSV.dev")
    advisory = fetch_advisory(log=log)

    # Which exact versions to ask OSV about: every resolved version, in the
    # graphs we just cached, of every package the advisory names. Imported here
    # to keep the module import graph acyclic.
    from .model import load_dependency_graph

    graph = load_dependency_graph()
    names = affected_package_names(advisory)
    candidates = [(p.name, p.version) for p in graph.packages.values()
                  if p.name in names]
    log(f"\nresolved versions of {sorted(names)} present in the fleet: "
        f"{sorted(fleet.coord(n, v) for n, v in candidates)}")
    fetch_version_verdicts(candidates, log=log)
    log("\nfixtures written to " + str(fleet.FIXTURES))
