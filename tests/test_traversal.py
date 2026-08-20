"""Requirement 3: HydraDB returns the expected paths.

These tests call `traversal` directly -- source id in, whole paths out -- so
they test the database's answer rather than the report's wording.
"""

import pytest

from blastradius import fleet, store, traversal

WEBPACK = "webpack@4.46.0"
MICROMATCH = "micromatch@3.1.10"

WEBPACK_PATHS = {
    ("webpack@4.46.0", "micromatch@3.1.10"),
    ("webpack@4.46.0", "watchpack@1.7.5", "watchpack-chokidar2@2.0.1",
     "chokidar@2.1.8", "anymatch@2.0.0", "micromatch@3.1.10"),
    ("webpack@4.46.0", "watchpack@1.7.5", "watchpack-chokidar2@2.0.1",
     "chokidar@2.1.8", "readdirp@2.2.1", "micromatch@3.1.10"),
}


@pytest.fixture(scope="module")
def ids(sess):
    """Coordinate -> HydraDB node id, for the nodes these tests traverse between."""
    out = {p["coord"]: p["id"] for p in store.projects(sess)}
    out.update({a["coord"]: a["id"]
                for a in store.affected_versions(sess, fleet.CVE_ID)})
    return out


def test_hydradb_enumerates_the_three_webpack_paths(sess, ids):
    paths = traversal.paths_between(sess, ids[WEBPACK], ids[MICROMATCH])
    assert {p.coords for p in paths} == WEBPACK_PATHS


def test_paths_are_well_formed(sess, ids):
    """Every returned path starts at the source, ends at the target, and every
    hop is distinct -- a cycle would inflate the count."""
    paths = traversal.paths_between(sess, ids[WEBPACK], ids[MICROMATCH])
    for p in paths:
        assert p.coords[0] == WEBPACK
        assert p.coords[-1] == MICROMATCH
        assert len(set(p.coords)) == len(p.coords), f"repeated hop in {p.coords}"
        assert p.hops == len(p.coords) - 1


def test_path_hops_are_real_edges(sess, ids, graph):
    """Each consecutive pair on a returned path must be a DEPENDS_ON edge that
    came from deps.dev. This is what rules out a path being assembled rather
    than traversed."""
    paths = traversal.paths_between(sess, ids[WEBPACK], ids[MICROMATCH])
    assert paths
    for p in paths:
        for src, dst in zip(p.coords, p.coords[1:]):
            assert (src, dst) in graph.depends_on


def test_traversal_reports_its_bounds(sess, ids):
    """A truncated result must be distinguishable from an exhaustive one."""
    tight = traversal.exposure_paths(
        sess, {"coord": WEBPACK, "id": ids[WEBPACK]},
        {"coord": MICROMATCH, "id": ids[MICROMATCH]}, path_count=1)
    assert len(tight) == 1
    assert not tight.exact
    assert tight.hit_path_count

    roomy = traversal.exposure_paths(
        sess, {"coord": WEBPACK, "id": ids[WEBPACK]},
        {"coord": MICROMATCH, "id": ids[MICROMATCH]}, path_count=64)
    assert len(roomy) == 3
    assert roomy.exact


def test_hop_bound_is_honoured_by_hydradb(sess, ids):
    """maxLen=1 must return only the direct dependency; the 5-hop paths are
    outside the bound."""
    short = traversal.paths_between(sess, ids[WEBPACK], ids[MICROMATCH],
                                    max_len=1)
    assert {p.coords for p in short} == {(WEBPACK, MICROMATCH)}


def test_direction_matters(sess, ids):
    """DEPENDS_ON points dependent -> dependency. Traversing from the
    vulnerable package to the project must find nothing in that direction."""
    backwards = traversal.paths_between(sess, ids[MICROMATCH], ids[WEBPACK])
    assert backwards == ()


def test_coordinates_come_from_the_database(sess, ids):
    """Path labels are read off the nodes HydraDB returned, not looked up in an
    application-side id table."""
    record = sess.run(traversal.SPPATHS, source=ids[WEBPACK],
                      target=ids[MICROMATCH], max_len=1, path_count=1).single()
    nodes = record["path"].nodes
    assert [n["coord"] for n in nodes] == [WEBPACK, MICROMATCH]


def test_gulp_has_the_six_validated_paths(sess, ids):
    paths = traversal.paths_between(sess, ids["gulp@4.0.2"], ids[MICROMATCH])
    assert {p.coords for p in paths} == {
        ("gulp@4.0.2", "glob-watcher@5.0.5", "anymatch@2.0.0",
         "micromatch@3.1.10"),
        ("gulp@4.0.2", "gulp-cli@2.3.0", "matchdep@2.0.0", "micromatch@3.1.10"),
        ("gulp@4.0.2", "glob-watcher@5.0.5", "chokidar@2.1.8", "anymatch@2.0.0",
         "micromatch@3.1.10"),
        ("gulp@4.0.2", "glob-watcher@5.0.5", "chokidar@2.1.8", "readdirp@2.2.1",
         "micromatch@3.1.10"),
        ("gulp@4.0.2", "gulp-cli@2.3.0", "liftoff@3.1.0", "findup-sync@3.0.0",
         "micromatch@3.1.10"),
        ("gulp@4.0.2", "gulp-cli@2.3.0", "matchdep@2.0.0", "findup-sync@2.0.0",
         "micromatch@3.1.10"),
    }
