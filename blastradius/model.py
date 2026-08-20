"""Cached fixtures -> the node and edge lists that go into HydraDB.

This module reshapes real API responses. It does not traverse anything: it
reads deps.dev's `nodes`/`edges` arrays and OSV's verdicts, merges them on the
`name@version` coordinate, and assigns each distinct coordinate the
non-negative integer id HydraDB requires.

Edge direction convention: DEPENDS_ON points **dependent -> dependency**, so a
path reads `webpack@4.46.0 -> ... -> micromatch@3.1.10`.
"""

import json
from dataclasses import dataclass, field

from . import fleet

# Integer id blocks. HydraDB node identity *is* the integer, so a collision
# silently merges two package versions -- `assign_ids` asserts against that.
VULN_ID_BASE = 1
PACKAGE_ID_BASE = 1000


@dataclass(frozen=True)
class Package:
    """One resolved package version. One coordinate = one node."""
    id: int
    name: str
    version: str
    ecosystem: str
    # A fleet root: an npm package/version we report exposure for. Not a
    # deployed application or repository.
    is_project: bool

    @property
    def coord(self) -> str:
        return fleet.coord(self.name, self.version)


@dataclass(frozen=True)
class Vulnerability:
    id: int
    cve: str
    advisory_id: str
    summary: str
    severity: str


@dataclass
class Graph:
    """The whole ingest payload, keyed by coordinate."""
    packages: dict = field(default_factory=dict)          # coord -> Package
    depends_on: set = field(default_factory=set)          # (src coord, dst coord)
    vulnerability: Vulnerability = None
    affects: set = field(default_factory=set)             # coord of affected pkg
    roots: dict = field(default_factory=dict)             # coord -> Package
    sources: dict = field(default_factory=dict)           # provenance for the report

    @property
    def node_rows(self):
        """Batch rows for HydraDB node upsert, ordered by id for determinism."""
        return [{"id": p.id, "coord": p.coord, "name": p.name,
                 "version": p.version, "ecosystem": p.ecosystem}
                for p in sorted(self.packages.values(), key=lambda p: p.id)]

    @property
    def edge_rows(self):
        return sorted(
            ({"s": self.packages[s].id, "d": self.packages[d].id}
             for s, d in self.depends_on),
            key=lambda r: (r["s"], r["d"]))


class InvalidDependencyGraph(ValueError):
    """deps.dev could not fully resolve a dependency graph.

    A node carrying a non-empty `errors` array means deps.dev failed to resolve
    that package version. The edges beneath it are therefore *missing*, not
    absent -- and a graph with a hole in it is indistinguishable from a smaller
    one. Analysed anyway it yields fewer exposure paths, and this product would
    label that reduced count `exact`.

    So the whole response is refused rather than analysed around. This is a
    defensive check: the shipped fixtures carry 0 errors across 1384 nodes.
    """


class MissingVerdict(ValueError):
    """A version in the graph has no OSV ruling.

    Absence of a verdict is *unknown*, never *not affected*. Treating it as the
    latter turns a stale fixture into a silent false negative, which is the one
    failure mode a vulnerability tool must not have.
    """


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def check_dependency_graph(payload: dict, source: str) -> None:
    """Raise `InvalidDependencyGraph` unless every node resolved cleanly.

    Called at two independent points -- when a response is fetched, before it
    can be cached, and again when a cached fixture is loaded. The second is not
    redundant: a fixture can be hand-edited, truncated, or carried over from an
    older fetch that predated this check.
    """
    broken = []
    for node in payload.get("nodes", []):
        errors = node.get("errors") or []
        if errors:
            vk = node.get("versionKey") or {}
            broken.append((fleet.coord(vk.get("name", "<unknown>"),
                                       vk.get("version", "<unknown>")),
                           list(errors)))
    if not broken:
        return

    shown = "; ".join(f"{coord} -> {errors}" for coord, errors in broken[:5])
    if len(broken) > 5:
        shown += f"; and {len(broken) - 5} more"
    raise InvalidDependencyGraph(
        f"{source}: deps.dev could not resolve {len(broken)} node(s) in this "
        f"dependency graph -- {shown}. The graph is invalid: dependencies below "
        f"an unresolved node are missing, so any exposure count derived from it "
        f"would be too low while still being reported as exact. Refusing the "
        f"whole response rather than analysing an incomplete graph.")


def affected_package_names(advisory: dict) -> set:
    """Package names the advisory names in our ecosystem.

    An advisory with no package coordinate in this ecosystem cannot be joined
    to a dependency graph at all -- that is precisely why CVE-2024-3094 was
    rejected as the demo subject.
    """
    names = set()
    for entry in advisory.get("affected", []):
        pkg = entry.get("package") or {}
        if pkg.get("ecosystem", "").lower() == fleet.ECOSYSTEM:
            names.add(pkg["name"])
    return names


def _version_key(node):
    vk = node["versionKey"]
    return vk["name"], vk["version"], vk["system"].lower()


def load_graph(roots=fleet.FLEET) -> Graph:
    """The dependency graph plus the advisory. Needs every fixture."""
    graph = load_dependency_graph(roots)
    _load_vulnerability(graph)
    return graph


def load_dependency_graph(roots=fleet.FLEET) -> Graph:
    """Merge only the cached deps.dev graphs.

    Kept separate from `load_graph` because `fetch` needs the resolved versions
    in order to know what to ask OSV about, and that is strictly before any OSV
    fixture exists.

    Merging on the coordinate is the whole point: deps.dev resolves each root
    independently, so `chokidar@2.1.8` appears in several fixtures and must
    become one node. That dedup is what makes a shared vulnerable version
    reachable from several projects at once.
    """
    graph = Graph()
    coords_seen = {}      # coord -> (name, version, ecosystem)
    root_coords = set()
    per_root = {}

    for name, version in roots:
        path = fleet.DEPSDEV_DIR / fleet.fixture_name(name, version)
        if not path.exists():
            raise FileNotFoundError(
                f"missing fixture {path.name}; run `python -m blastradius fetch`")
        payload = _read(path)

        # Enforced here as well as at fetch time, because a cached fixture may
        # have been edited by hand or written before this check existed.
        check_dependency_graph(payload, path.name)

        local = []  # deps.dev edges reference node *indices* within one response
        for node in payload["nodes"]:
            n, v, eco = _version_key(node)
            c = fleet.coord(n, v)
            local.append(c)
            coords_seen.setdefault(c, (n, v, eco))

        declared_root = fleet.coord(name, version)
        selfs = [local[i] for i, node in enumerate(payload["nodes"])
                 if node.get("relation") == "SELF"]
        if selfs != [declared_root]:
            raise ValueError(
                f"{path.name}: expected exactly one SELF node {declared_root}, "
                f"got {selfs}")
        root_coords.add(declared_root)

        for edge in payload["edges"]:
            src, dst = local[edge["fromNode"]], local[edge["toNode"]]
            if src != dst:  # deps.dev does not emit self-loops; guard anyway
                graph.depends_on.add((src, dst))

        per_root[declared_root] = {"nodes": len(payload["nodes"]),
                                   "edges": len(payload["edges"])}

    assign_ids(graph, coords_seen, root_coords)
    graph.roots = {c: graph.packages[c] for c in sorted(root_coords)}
    graph.sources["depsdev"] = per_root
    return graph


def assign_ids(graph, coords_seen, root_coords) -> None:
    """Give every coordinate a stable non-negative integer id.

    Sorted order makes ids reproducible across runs, which keeps a failing test
    reproducible too. Uniqueness is asserted, not assumed: HydraDB would
    silently merge two package versions that collided on id.
    """
    for offset, c in enumerate(sorted(coords_seen)):
        name, version, ecosystem = coords_seen[c]
        graph.packages[c] = Package(
            id=PACKAGE_ID_BASE + offset, name=name, version=version,
            ecosystem=ecosystem, is_project=c in root_coords)

    ids = [p.id for p in graph.packages.values()]
    if len(set(ids)) != len(ids):
        raise ValueError("integer id collision: two package versions would "
                         "silently merge into one HydraDB node")


def _load_vulnerability(graph) -> None:
    """Attach the advisory and the exact versions OSV says it affects."""
    advisory_path = fleet.OSV_DIR / f"{fleet.ADVISORY_ID}.json"
    verdict_path = fleet.OSV_DIR / "querybatch.json"
    for p in (advisory_path, verdict_path):
        if not p.exists():
            raise FileNotFoundError(
                f"missing fixture {p.name}; run `python -m blastradius fetch`")

    advisory = _read(advisory_path)
    severity = "UNKNOWN"
    for db in (advisory.get("database_specific") or {},):
        severity = db.get("severity", severity)

    graph.vulnerability = Vulnerability(
        id=VULN_ID_BASE, cve=fleet.CVE_ID, advisory_id=advisory["id"],
        summary=advisory.get("summary", ""), severity=severity)

    verdicts = _read(verdict_path)["verdicts"]

    # Every version of every package the advisory names must have been ruled on
    # by OSV. A version the graph contains but the verdict file does not is
    # UNKNOWN -- refuse rather than let it default to "not affected".
    named = affected_package_names(advisory)
    unruled = sorted(c for c, p in graph.packages.items()
                     if p.name in named and c not in verdicts)
    if unruled:
        raise MissingVerdict(
            f"no OSV verdict for {unruled} -- these versions of "
            f"{sorted(named)} are in the dependency graph but were never "
            f"checked against {advisory['id']}. Their status is UNKNOWN, not "
            "'not affected'. Re-run `python -m blastradius fetch`.")

    for c, verdict in verdicts.items():
        if not verdict["affected_by_advisory"]:
            continue
        if c not in graph.packages:
            # OSV was asked about a version that is no longer in the graph.
            # Skipping keeps the graph and the advisory edges consistent.
            continue
        graph.affects.add(c)

    if not graph.affects:
        raise ValueError(
            f"{fleet.ADVISORY_ID} affects no version present in the fleet -- "
            "there is nothing to analyse. Re-run `fetch`.")

    graph.sources["osv"] = {
        "advisory_id": advisory["id"],
        "aliases": advisory.get("aliases", []),
        "affected_coords": sorted(graph.affects),
        "versions_checked": len(verdicts),
    }
