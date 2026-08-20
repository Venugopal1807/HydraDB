"""A2: a count is only called exact when that has been established.

Ground truth, from independent brute-force enumeration over the raw deps.dev
fixtures during the audit:

    project           maxLen 8   maxLen 12   maxLen 16
    webpack@4.46.0           3           3           3
    gulp@4.0.2               6           6           6
    jest@26.6.3            105         194         194
    express@4.18.2           0           0           0
    eslint@7.32.0            0           0           0

The trap the old code fell into: `truncated` only checked whether the
*pathCount* bound was hit. At maxLen=8 with pathCount=200, jest returns 105 and
the old flag said "not truncated" -- presenting 105 as a complete answer while
89 real paths sat beyond the hop bound.
"""

import pytest

from blastradius import fleet, store, traversal

MICROMATCH = "micromatch@3.1.10"

# (project, maxLen) -> exact number of paths, established by brute force.
GROUND_TRUTH = {
    ("webpack@4.46.0", 8): 3, ("webpack@4.46.0", 12): 3, ("webpack@4.46.0", 16): 3,
    ("gulp@4.0.2", 8): 6, ("gulp@4.0.2", 12): 6, ("gulp@4.0.2", 16): 6,
    ("jest@26.6.3", 8): 105, ("jest@26.6.3", 12): 194, ("jest@26.6.3", 16): 194,
    ("express@4.18.2", 8): 0, ("express@4.18.2", 12): 0, ("express@4.18.2", 16): 0,
    ("eslint@7.32.0", 8): 0, ("eslint@7.32.0", 12): 0, ("eslint@7.32.0", 16): 0,
}


@pytest.fixture(scope="module")
def ids(sess):
    out = {p["coord"]: p["id"] for p in store.projects(sess)}
    out.update({a["coord"]: a["id"]
                for a in store.affected_versions(sess, fleet.CVE_ID)})
    return out


def _pathset(sess, ids, coord, max_len, path_count):
    return traversal.exposure_paths(
        sess, {"coord": coord, "id": ids[coord]},
        {"coord": MICROMATCH, "id": ids[MICROMATCH]},
        max_len=max_len, path_count=path_count)


# --- the counts themselves match independent ground truth --------------------

@pytest.mark.parametrize("coord,max_len,expected",
                         [(c, m, n) for (c, m), n in sorted(GROUND_TRUTH.items())])
def test_hydradb_matches_brute_force_ground_truth(sess, ids, coord, max_len,
                                                  expected):
    """With the enumeration bound raised out of the way, HydraDB is exact."""
    ps = _pathset(sess, ids, coord, max_len, path_count=5000)
    assert len(ps) == expected


# --- and the exactness flag is right about them -------------------------------

@pytest.mark.parametrize("coord", ["webpack@4.46.0", "gulp@4.0.2",
                                   "express@4.18.2", "eslint@7.32.0"])
@pytest.mark.parametrize("max_len", [8, 12, 16])
def test_stable_projects_are_reported_exact(sess, ids, coord, max_len):
    """These counts do not change with depth, so they may be called exact."""
    ps = _pathset(sess, ids, coord, max_len, path_count=5000)
    assert ps.exact, f"{coord} at maxLen={max_len}: {ps.bound_reason}"
    assert ps.bound_reason == ""
    assert len(ps) == GROUND_TRUTH[(coord, max_len)]


def test_jest_at_maxlen_8_is_never_called_exact(sess, ids):
    """The specific regression. 105 is a lower bound, not a count.

    Note the enumeration bound is raised to 5000 so pathCount is NOT what
    truncates -- only maxLen is. The old flag reported "not truncated" here.
    """
    ps = _pathset(sess, ids, "jest@26.6.3", max_len=8, path_count=5000)
    assert len(ps) == 105
    assert not ps.hit_path_count, "pathCount must not be the reason here"
    assert not ps.exact, "105 was presented as an exact count"
    assert ps.bound_reason


def test_jest_at_default_bounds_is_not_exact(sess, ids):
    ps = _pathset(sess, ids, "jest@26.6.3", max_len=fleet.MAX_PATH_LEN,
                  path_count=fleet.MAX_PATH_COUNT)
    assert len(ps) == fleet.MAX_PATH_COUNT
    assert ps.hit_path_count
    assert not ps.exact


def test_jest_at_engine_ceiling_is_exact(sess, ids):
    """At maxLen=16 with room to enumerate, jest's 194 IS the complete answer."""
    ps = _pathset(sess, ids, "jest@26.6.3", max_len=16, path_count=5000)
    assert len(ps) == 194
    assert ps.exact


def test_pathcount_bound_alone_defeats_exactness(sess, ids):
    """webpack's 3 is exact; artificially capping enumeration must undo that."""
    exact = _pathset(sess, ids, "webpack@4.46.0", 8, path_count=5000)
    assert exact.exact and len(exact) == 3

    capped = _pathset(sess, ids, "webpack@4.46.0", 8, path_count=2)
    assert len(capped) == 2
    assert capped.hit_path_count
    assert not capped.exact
    assert "pathCount" in capped.bound_reason


def test_shallow_maxlen_defeats_exactness_for_webpack(sess, ids):
    """maxLen=2 hides webpack's two 5-hop paths; the one found is a lower bound."""
    ps = _pathset(sess, ids, "webpack@4.46.0", max_len=2, path_count=5000)
    assert len(ps) == 1                      # only the direct dependency
    assert not ps.hit_path_count
    assert not ps.exact, "a depth-truncated result was called exact"


def test_engine_ceiling_is_enforced_before_the_query(sess, ids):
    with pytest.raises(ValueError, match="admission limit"):
        traversal.paths_between(sess, ids["webpack@4.46.0"], ids[MICROMATCH],
                                max_len=traversal.ENGINE_MAX_LEN + 1)


# --- and it survives into the analysis and the report -------------------------

def test_analysis_marks_only_jest_as_bounded(radius):
    assert radius.for_project("webpack@4.46.0").exact
    assert radius.for_project("gulp@4.0.2").exact
    assert radius.for_project("express@4.18.2").exact
    assert radius.for_project("eslint@7.32.0").exact
    assert not radius.for_project("jest@26.6.3").exact
    assert not radius.exact


def test_report_never_prints_a_bounded_count_as_a_count(radius):
    from blastradius import report

    text = report.render(radius)
    jest = text.split("jest@26.6.3", 1)[1].split(THIN := "-" * 72)[0]
    assert "at least 64" in jest
    assert "LOWER BOUND" in jest
    assert "Exposure paths: 64  (exact)" not in text

    webpack = text.split("webpack@4.46.0\nStatus:", 1)[1].split(THIN)[0]
    assert "Exposure paths: 3  (exact)" in webpack
