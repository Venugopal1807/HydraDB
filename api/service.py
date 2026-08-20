"""Adapter between the blastradius core and the HTTP layer.

Two rules this module exists to keep:

  * it performs no analysis of its own -- every count, status and path comes
    out of `blastradius.*`;
  * the *graph layout* is computed here, in Python, from paths HydraDB already
    returned. The browser therefore receives finished coordinates and cannot
    derive reachability, convergence or path counts for itself.

Layout is not traversal. It assigns a column and a row to nodes that the
database already told us are on a path; it never decides which nodes those are.
"""

from contextlib import contextmanager

from blastradius import analyze, fleet, model, store, traversal


class BlastRadiusService:
    """Owns a pooled HydraDB driver and the cached fleet-level analysis.

    Startup does exactly what the CLI does: load the fixtures, ingest, verify
    the graph landed completely. If verification fails the service refuses to
    start, so the UI can never render a partially ingested graph.

    Sessions are per-operation, never held. An earlier version kept a single
    `Session` open for the process lifetime; a Session pins one Bolt
    connection, so once that connection went defunct -- which it did after
    roughly half an hour idle -- every subsequent request failed with
    `ServiceUnavailable: Failed to read from defunct connection`, permanently,
    even though HydraDB itself was healthy and serving new connections. The
    driver's pool discards dead connections, so taking a fresh session per
    request is both the fix and the ordinary way to use the driver.
    """

    def __init__(self, cve: str = fleet.CVE_ID,
                 max_len: int = fleet.MAX_PATH_LEN,
                 path_count: int = fleet.MAX_PATH_COUNT):
        self.cve = cve
        self.max_len = max_len
        self.path_count = path_count
        self._driver = None
        self._graph = None
        self._radius = None

    # --- lifecycle ----------------------------------------------------------

    def startup(self) -> None:
        self._graph = model.load_graph()
        self._driver = store.connect()
        with self.session() as sess:
            store.ingest(sess, self._graph)          # verifies on the way out
            self._radius = analyze.analyse(
                sess, cve=self.cve,
                max_len=self.max_len, path_count=self.path_count)

    def shutdown(self) -> None:
        if self._driver is not None:
            self._driver.close()
        self._driver = None

    @contextmanager
    def session(self):
        """A short-lived session from the pooled driver. Never cached."""
        if self._driver is None:
            raise RuntimeError("service not started")
        with store.session(self._driver) as sess:
            yield sess

    # --- endpoints ----------------------------------------------------------

    def health(self) -> dict:
        """Proves HydraDB is reachable and still holds exactly the source model."""
        with self.session() as sess:
            held = store.counts(sess)
        expected = store.expected_counts(self._graph)
        return {"status": "ok" if held == expected else "degraded",
                "hydradb_uri": fleet.HYDRA_URI,
                "graph": held,
                "expected": expected,
                "integrity": "verified" if held == expected else "mismatch"}

    def summary(self) -> dict:
        r = self._radius
        exposed = r.exposed
        bounded = [e for e in r.exposures if not e.exact]
        return {
            "cve": r.cve,
            "advisory_id": r.advisory_id,
            "summary": r.summary,
            "severity": r.severity,
            "affected_package": r.affected[0]["name"] if r.affected else None,
            "affected_versions": [a["coord"] for a in r.affected],
            "roots_total": len(r.exposures),
            "roots_exposed": len(exposed),
            "roots_not_exposed": len(r.not_exposed),
            "paths_total": r.total_paths,
            # `paths_total` is only a floor when any root is bounded. The UI
            # must render it as "at least" in that case.
            "paths_total_is_lower_bound": any(not e.exact for e in exposed),
            "results_exact": sum(1 for e in r.exposures if e.exact),
            "results_bounded": len(bounded),
            "bounded_roots": [e.project["coord"] for e in bounded],
            "max_len": r.max_len,
            "path_count": r.path_count,
            "engine_max_len": traversal.ENGINE_MAX_LEN,
            "sources": {
                "dependency_graph": "deps.dev (Google Open Source Insights)",
                "vulnerability": "OSV.dev / GitHub Advisory Database (CC-BY-4.0)",
                "traversal": "HydraDB algo.SPpaths",
            },
        }

    def projects(self) -> list:
        return [self._project_row(e) for e in self._radius.exposures]

    def _project_row(self, exposure) -> dict:
        return {
            "coord": exposure.project["coord"],
            "name": exposure.project["name"],
            "version": exposure.project["version"],
            "status": exposure.status,
            "exact": exposure.exact,
            "confidence": "EXACT" if exposure.exact else "LOWER BOUND",
            "path_count": exposure.path_count,
            # Pre-rendered so the UI cannot accidentally print a bounded count
            # as an exact one.
            "path_count_label": (
                f"{exposure.path_count} path{'' if exposure.path_count == 1 else 's'}"
                if exposure.exact
                else f"at least {exposure.path_count} paths"),
            "bound_reasons": list(exposure.bound_reasons),
            "affected_versions": list(exposure.affected_versions),
            "direct_paths": len(exposure.direct_paths),
            "transitive_paths": exposure.path_count - len(exposure.direct_paths),
            "chokepoints": list(exposure.chokepoints),
        }

    def paths(self, coord: str) -> dict:
        """Re-run the traversal in HydraDB, live, for one root.

        Deliberately not served from the cached analysis: selecting a root in
        the UI issues a real `algo.SPpaths` call.
        """
        exposure = self._radius.for_project(coord)   # validates the coord
        project = exposure.project

        with self.session() as sess:
            affected = store.affected_versions(sess, self.cve)
            path_sets = [
                traversal.exposure_paths(sess, project, version,
                                         max_len=self.max_len,
                                         path_count=self.path_count)
                for version in affected
            ]
        live = analyze.ProjectExposure(project=project,
                                       path_sets=tuple(path_sets))

        paths = [
            {
                "index": i,
                "hops": p.hops,
                "is_direct": p.is_direct,
                "nodes": [self._hop(c, j, p.coords) for j, c in enumerate(p.coords)],
                "target": p.coords[-1],
            }
            for i, p in enumerate(live.paths)
        ]

        return {
            **self._project_row(live),
            "paths": paths,
            "graph": self._layout(live.paths),
            "traversal": {
                "procedure": "algo.SPpaths",
                "max_len": self.max_len,
                "path_count": self.path_count,
                "engine_max_len": traversal.ENGINE_MAX_LEN,
                "live": True,
            },
        }

    def _hop(self, coord: str, index: int, coords: tuple) -> dict:
        name, _, version = coord.rpartition("@")
        return {
            "coord": coord,
            "name": name or coord,
            "version": version,
            "index": index,
            "is_root": index == 0,
            "is_target": index == len(coords) - 1,
        }

    # --- layout (presentation, not traversal) -------------------------------

    def _layout(self, paths) -> dict:
        """Turn already-computed paths into a layered left-to-right DAG.

        Column = the deepest position the node occupies on any path, so the
        vulnerable target always lands rightmost even when a direct dependency
        edge jumps straight to it. Rows are assigned per column in first-seen
        order, which keeps the picture stable between runs.
        """
        if not paths:
            return {"nodes": [], "edges": [], "columns": 0}

        depth, order = {}, []
        for path in paths:
            for i, coord in enumerate(path.coords):
                if coord not in depth:
                    order.append(coord)
                depth[coord] = max(depth.get(coord, 0), i)

        target = paths[0].coords[-1]
        depth[target] = max(depth.values())

        rows, nodes = {}, []
        for coord in order:
            column = depth[coord]
            row = rows.get(column, 0)
            rows[column] = row + 1
            name, _, version = coord.rpartition("@")
            nodes.append({
                "coord": coord, "name": name or coord, "version": version,
                "column": column, "row": row,
                "is_root": column == 0,
                "is_target": coord == target,
                "path_indices": sorted(
                    i for i, p in enumerate(paths) if coord in p.coords),
            })

        edges = {}
        for i, path in enumerate(paths):
            for src, dst in zip(path.coords, path.coords[1:]):
                edges.setdefault((src, dst), []).append(i)

        return {
            "nodes": nodes,
            "edges": [{"source": s, "target": t, "path_indices": idx}
                      for (s, t), idx in edges.items()],
            "columns": max(depth.values()) + 1,
            "rows": max(rows.values()) if rows else 0,
        }

    # --- version differentiation --------------------------------------------

    def versions(self) -> dict:
        """Every resolved version of the advisory's package, vulnerable or not.

        This is the evidence that the analysis keys on resolved versions rather
        than package names: the fleet contains the fixed version too, and OSV
        separates them.
        """
        advisory = model._read(
            fleet.OSV_DIR / f"{fleet.ADVISORY_ID}.json")
        names = model.affected_package_names(advisory)
        with self.session() as sess:
            vulnerable = {a["coord"]
                          for a in store.affected_versions(sess, self.cve)}

        rows = []
        for coord, pkg in sorted(self._graph.packages.items()):
            if pkg.name not in names:
                continue
            rows.append({
                "coord": coord, "name": pkg.name, "version": pkg.version,
                "status": "VULNERABLE" if coord in vulnerable else "FIXED",
                "ruled_by": "OSV.dev",
            })
        return {"package": sorted(names)[0] if names else None,
                "advisory_id": fleet.ADVISORY_ID, "versions": rows}
