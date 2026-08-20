"""A1: ingestion must be repeatable on the same store.

Before the fix, `ingest()` always called `reset()`. `DETACH DELETE` over ~900
packages and ~1800 edges takes ~24s against HydraDB's hard 30s query timeout,
so the first run of the day worked and every later one was a coin flip:

    cycle 1 (fresh store)  1.64s   ok
    cycle 2               29.24s   ok
    cycle 3               30.80s   ok
    ...
    cycle 6               30.04s   FAILED -- query timeout after 29999 ms

Reset is now opt-in. These tests hold that line.
"""

import time

import pytest

from blastradius import analyze, store


def _snapshot(sess):
    """Everything a run is supposed to reproduce identically."""
    radius = analyze.analyse(sess)
    return {
        "counts": store.counts(sess),
        "exposures": {e.project["coord"]: (e.status, e.path_count, e.exact)
                      for e in radius.exposures},
        "webpack_paths": tuple(p.render() for p in
                               radius.for_project("webpack@4.46.0").paths),
    }


def test_reset_is_opt_in(driver, graph, monkeypatch):
    """The expensive delete must run only when explicitly asked for.

    `reset` is stubbed rather than executed: running it for real races
    HydraDB's 30s query timeout (documented in `store.reset`, measured at
    3-32s), which would make this test flaky. What is under test here is the
    control flow, and that is deterministic.
    """
    called = []
    monkeypatch.setattr(store, "reset", lambda s: called.append(1))
    with store.session(driver) as s:
        store.ingest(s, graph)
        assert called == [], "ingest() called reset() without being asked"

        store.ingest(s, graph, reset_first=True)
        assert called == [1], "reset_first=True did not call reset()"


def test_five_consecutive_ingests_all_succeed(driver, graph):
    """The exact scenario that used to fail: run it five times in a row."""
    timings, snapshots = [], []
    with store.session(driver) as s:
        store.ingest(s, graph)          # establish a populated store first
        for _ in range(5):
            start = time.time()
            store.ingest(s, graph)
            timings.append(time.time() - start)
            snapshots.append(_snapshot(s))

    assert all(snap == snapshots[0] for snap in snapshots), (
        "repeated ingestion changed the result")
    assert snapshots[0]["counts"] == store.expected_counts(graph)
    # Well clear of the 30s server-side timeout that used to be hit.
    assert max(timings) < 15, f"ingest is slow again: {timings}"


def test_repeated_ingest_does_not_duplicate_edges(driver, graph):
    """Idempotence is what makes skipping the reset safe."""
    with store.session(driver) as s:
        store.ingest(s, graph)
        first = store.counts(s)
        for _ in range(3):
            store.ingest(s, graph)
        assert store.counts(s) == first


def test_exposure_results_stable_across_reingest(sess, graph):
    before = _snapshot(sess)
    store.ingest(sess, graph)
    assert _snapshot(sess) == before
