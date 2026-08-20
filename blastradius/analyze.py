"""Blast-radius analysis over the paths HydraDB returned.

Everything here operates on `traversal.PathSet` objects that HydraDB has
already produced. This module reads no edges and follows no relationships; it
counts, groups and labels. If HydraDB returns nothing, this module reports
nothing -- there is no fallback traversal, which is the point.
"""

from dataclasses import dataclass

from . import fleet, store, traversal

EXPOSED = "EXPOSED"
NOT_EXPOSED = "NOT EXPOSED"


@dataclass(frozen=True)
class ProjectExposure:
    project: dict
    path_sets: tuple      # one PathSet per affected version

    @property
    def status(self) -> str:
        return EXPOSED if self.path_count else NOT_EXPOSED

    @property
    def paths(self) -> tuple:
        """Every path to every affected version, shortest first."""
        merged = [p for ps in self.path_sets for p in ps.paths]
        merged.sort(key=lambda p: (p.hops, p.coords))
        return tuple(merged)

    @property
    def path_count(self) -> int:
        return len(self.paths)

    @property
    def exact(self) -> bool:
        """True only when every underlying traversal was proven complete."""
        return all(ps.exact for ps in self.path_sets)

    @property
    def bounded(self) -> bool:
        return not self.exact

    @property
    def bound_reasons(self) -> tuple:
        return tuple(sorted({ps.bound_reason for ps in self.path_sets
                             if ps.bound_reason}))

    @property
    def direct_paths(self) -> tuple:
        return tuple(p for p in self.paths if p.is_direct)

    @property
    def affected_versions(self) -> tuple:
        return tuple(sorted({ps.target for ps in self.path_sets if ps.paths}))

    @property
    def chokepoints(self) -> tuple:
        """Intermediate hops present on *every path this traversal returned*.

        A chokepoint is a single upgrade that closes the whole exposure. When
        there is none -- webpack's case -- each path has to be fixed on its
        own, which is the entire argument for counting paths rather than
        listing dependencies.

        Only a claim about the project when `exact`; over a bounded path set a
        path beyond the bound may miss the chokepoint entirely.
        """
        interiors = [set(p.coords[1:-1]) for p in self.paths]
        if len(interiors) < 2 or not all(interiors):
            return ()
        return tuple(sorted(set.intersection(*interiors)))


@dataclass(frozen=True)
class BlastRadius:
    cve: str
    advisory_id: str
    summary: str
    severity: str
    affected: tuple           # affected package versions, from HydraDB
    exposures: tuple          # one ProjectExposure per fleet project
    max_len: int
    path_count: int

    @property
    def exposed(self) -> tuple:
        return tuple(e for e in self.exposures if e.status == EXPOSED)

    @property
    def not_exposed(self) -> tuple:
        return tuple(e for e in self.exposures if e.status == NOT_EXPOSED)

    @property
    def total_paths(self) -> int:
        return sum(e.path_count for e in self.exposed)

    @property
    def exact(self) -> bool:
        """True only when every project's count is provably complete."""
        return all(e.exact for e in self.exposures)

    def for_project(self, coord: str) -> ProjectExposure:
        for e in self.exposures:
            if e.project["coord"] == coord:
                return e
        raise KeyError(f"{coord} is not in the fleet")


def analyse(sess, cve: str = fleet.CVE_ID,
            max_len: int = fleet.MAX_PATH_LEN,
            path_count: int = fleet.MAX_PATH_COUNT) -> BlastRadius:
    """Resolve the CVE to versions, then let HydraDB enumerate the paths."""
    affected = store.affected_versions(sess, cve)
    if not affected:
        raise ValueError(f"{cve} affects no version in the graph; run ingest")

    vuln = sess.run("MATCH (v:Vulnerability {cve: $cve}) RETURN v.advisory_id "
                    "AS advisory_id, v.summary AS summary, v.severity AS severity",
                    cve=cve).single()

    exposures = []
    for project in store.projects(sess):
        path_sets = tuple(
            traversal.exposure_paths(sess, project, version,
                                     max_len=max_len, path_count=path_count)
            for version in affected)
        exposures.append(ProjectExposure(project=project, path_sets=path_sets))

    # Exposed first, then by how many ways in -- the ranking a responder wants.
    exposures.sort(key=lambda e: (-e.path_count, e.project["coord"]))

    return BlastRadius(
        cve=cve, advisory_id=vuln["advisory_id"], summary=vuln["summary"],
        severity=vuln["severity"], affected=tuple(affected),
        exposures=tuple(exposures), max_len=max_len, path_count=path_count)
