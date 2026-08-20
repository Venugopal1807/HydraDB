"""Requirement 6: no graph traversal is silently performed outside HydraDB.

An audit built a working cheating traversal -- one that pulls every edge with a
single-hop Cypher query and enumerates paths in Python -- and checked which of
these tests caught it. It reproduced webpack's 3 paths exactly while passing:

  * a grep for the string "depends_on" (the cheat never types it);
  * an AST check for self-recursive functions (alias recursion and
    `self.method()` recursion are both invisible to it);
  * a check that `analyze.py` never constructs a Path (it never did anyway).

Those three tests were deleted. They asserted nothing an attacker or a careless
refactor could not walk straight past, and their presence made the suite look
stronger than it was.

What remains are the two checks that actually caught the cheat, plus the cheat
itself, kept permanently as a negative control -- if the requirement-6 tests
ever stop failing against a known-bad implementation, they have rotted.
"""

import ast
import pathlib
from collections import defaultdict

import pytest

from blastradius import analyze, fleet, store, traversal

PACKAGE = pathlib.Path(traversal.__file__).parent
MODULES = sorted(p for p in PACKAGE.glob("*.py") if p.name != "__init__.py")

# Libraries whose entire purpose is traversing a graph in-process.
GRAPH_LIBRARIES = {
    "networkx", "igraph", "python-igraph", "rustworkx", "retworkx",
    "graph_tool", "graphviz", "pygraphviz", "scipy", "numpy", "pandas",
    "neo4j.graph_algorithms", "sqlalchemy", "psycopg2", "psycopg", "sqlite3",
}

def _tree(path):
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _imported_roots(tree):
    roots = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            roots.add(node.module.split(".")[0])
    return roots


# --- static ------------------------------------------------------------------

@pytest.mark.parametrize("path", MODULES, ids=lambda p: p.name)
def test_no_graph_library_is_imported(path):
    offenders = _imported_roots(_tree(path)) & GRAPH_LIBRARIES
    assert not offenders, (
        f"{path.name} imports {sorted(offenders)}; the traversal must be "
        "HydraDB's, not a library's")


def test_the_only_path_procedure_is_hydradbs():
    """One path-enumerating Cypher statement in the whole package, in one module.

    Matches the call form `CALL algo.` rather than any mention of the name, so
    that prose naming the procedure -- the report footer does -- is not counted
    as an invocation.
    """
    holders = [p.name for p in MODULES
               if "CALL algo." in p.read_text(encoding="utf-8")]
    assert holders == ["traversal.py"]
    assert traversal.SPPATHS.count("CALL algo.") == 1
    assert "CALL algo.SPpaths" in traversal.SPPATHS


# --- behavioural -------------------------------------------------------------

class _SilencedPaths:
    """A session that answers HydraDB's path procedure with nothing.

    Everything else passes straight through, so the CVE still resolves and the
    fleet is still found -- only the traversal goes dark.
    """

    def __init__(self, sess):
        self._sess = sess
        self.silenced = 0

    def run(self, query, **kwargs):
        if "algo." in query:
            self.silenced += 1
            return iter(())
        return self._sess.run(query, **kwargs)


def test_analysis_finds_nothing_when_hydradb_is_silenced(sess):
    """The load-bearing test.

    If any part of the application were traversing the graph itself, webpack
    would still come back EXPOSED here. It must not.
    """
    silenced = _SilencedPaths(sess)
    radius = analyze.analyse(silenced)

    assert silenced.silenced > 0, "the analysis never asked HydraDB for a path"
    assert radius.affected, "non-traversal queries must still work"
    assert radius.total_paths == 0
    assert radius.exposed == ()
    for exposure in radius.exposures:
        assert exposure.status == analyze.NOT_EXPOSED


def test_hydradb_is_traversed_once_per_project_and_version(sess):
    """The path count is not assembled from a single query plus local work.

    One traversal per project/version pair, plus a second confirmation
    traversal at the engine's maximum depth for each pair whose result turns
    out to be exact (see `traversal.exposure_paths`). So the count sits between
    one and two per pair -- never one query total, which is what a Python
    enumerator would need.
    """
    counted = _CountingSession(sess)
    radius = analyze.analyse(counted)

    pairs = len(store.projects(sess)) * len(
        store.affected_versions(sess, fleet.CVE_ID))
    confirmed = sum(1 for e in radius.exposures if e.exact)

    assert counted.traversals == pairs + confirmed
    assert pairs <= counted.traversals <= 2 * pairs


class _CountingSession:
    def __init__(self, sess):
        self._sess = sess
        self.traversals = 0

    def run(self, query, **kwargs):
        if "algo." in query:
            self.traversals += 1
        return self._sess.run(query, **kwargs)


# --- permanent negative control ---------------------------------------------
# A deliberately cheating traversal: it pulls every edge out of HydraDB with a
# single-hop query and then enumerates the paths in Python. It produces the
# right answer, imports no graph library, never recurses by name, and never
# mentions the application-side edge set. The requirement-6 tests above MUST
# fail against it. If they ever stop failing, they have stopped testing
# anything.

def _cheating_paths_between(sess, source_id, target_id,
                            max_len=fleet.MAX_PATH_LEN,
                            path_count=fleet.MAX_PATH_COUNT):
    adj, coord = defaultdict(list), {}
    for r in sess.run("MATCH (a:Package)-[e:DEPENDS_ON]->(b:Package) "
                      "RETURN a.id AS s, b.id AS d"):
        adj[r["s"]].append(r["d"])
    for r in sess.run("MATCH (p:Package) RETURN p.id AS id, p.coord AS coord"):
        coord[r["id"]] = r["coord"]

    out, stack = [], [(source_id, [source_id], {source_id})]
    while stack and len(out) < path_count:
        node, path, seen = stack.pop()
        if len(path) - 1 >= max_len:
            continue
        for nxt in adj.get(node, ()):
            if nxt == target_id:
                out.append(tuple(path + [target_id]))
            elif nxt not in seen:
                stack.append((nxt, path + [nxt], seen | {nxt}))
    return tuple(traversal.Path(coords=tuple(coord[i] for i in p), node_ids=p)
                 for p in sorted(out, key=len))


@pytest.fixture
def cheating(monkeypatch):
    """Swap the real traversal for the cheat, for the duration of one test."""
    monkeypatch.setattr(traversal, "paths_between", _cheating_paths_between)


def test_the_cheat_would_otherwise_go_unnoticed(sess, cheating):
    """Establish that the cheat is a real threat: it gets the right answer."""
    exposure = analyze.analyse(sess).for_project("webpack@4.46.0")
    assert exposure.path_count == 3
    assert exposure.status == analyze.EXPOSED


def test_silencing_test_catches_the_cheat(sess, cheating):
    """The load-bearing test must fail against a Python traversal."""
    silenced = _SilencedPaths(sess)
    radius = analyze.analyse(silenced)

    # Exactly the assertions test_analysis_finds_nothing_when_hydradb_is_silenced
    # makes -- here we assert they would be violated.
    assert silenced.silenced == 0, "cheat never calls the path procedure"
    assert radius.total_paths > 0, "cheat still finds paths with HydraDB silenced"


def test_traversal_count_test_catches_the_cheat(sess, cheating):
    """The second real test must also fail against the cheat."""
    counted = _CountingSession(sess)
    analyze.analyse(counted)
    projects = len(store.projects(sess))
    versions = len(store.affected_versions(sess, fleet.CVE_ID))
    assert counted.traversals == 0
    assert counted.traversals != projects * versions
