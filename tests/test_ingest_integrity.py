"""B1: an interrupted ingest must fail loudly, never analyse.

Ingest is not transactional -- HydraDB rejects explicit transactions ("use
auto-commit RUN queries") -- so a partial graph is genuinely reachable: Ctrl-C,
the WSL VM idling down, a server-side query timeout.

The audit demonstrated the consequence: with half the edges written, webpack
reported 0 paths and NOT EXPOSED, the fleet read 1 EXPOSED / 4 NOT EXPOSED, and
nothing raised. A vulnerability tool that silently under-reports is worse than
one that crashes.
"""

import pytest

from blastradius import analyze, model, store


# Three real packages on webpack's two transitive paths. Removing them is a
# precise, fast stand-in for "the ingest died before writing these": the graph
# ends up genuinely short of nodes AND edges, exactly as an interrupted run
# leaves it.
MISSING = ["watchpack@1.7.5", "chokidar@2.1.8", "anymatch@2.0.0"]


@pytest.fixture
def partial_store(driver, graph):
    """Leave HydraDB incomplete for one test, then repair it.

    Repair is a plain additive ingest, not a reset: every write is idempotent,
    so re-ingesting restores exactly what was removed. That keeps the fixture
    off `reset()`, which races HydraDB's 30s query timeout.
    """
    with store.session(driver) as s:
        store.ingest(s, graph)
        for coord in MISSING:
            s.run("MATCH (n {id: $id}) DETACH DELETE n",
                  id=graph.packages[coord].id).consume()
        yield s
        store.ingest(s, graph)
        assert store.counts(s) == store.expected_counts(graph)


def test_expectations_come_from_the_model_not_the_database(graph):
    """The integrity check must have an independent expectation.

    Sourcing it from HydraDB would make it vacuous -- the database always
    agrees with itself.
    """
    expected = store.expected_counts(graph)
    assert expected == {"packages": len(graph.packages),
                        "projects": len(graph.roots),
                        "depends_on": len(graph.depends_on),
                        "affects": len(graph.affects)}
    assert expected["packages"] > 0 and expected["depends_on"] > 0


def test_partial_ingest_is_detected(partial_store, graph):
    with pytest.raises(store.IngestIncomplete) as exc:
        store.verify_complete(partial_store, graph)
    message = str(exc.value)
    assert "depends_on" in message and "packages" in message
    assert "under-report" in message


def test_analysis_cannot_proceed_on_a_partial_graph(partial_store, graph):
    """The whole point: refuse, rather than answer quietly and wrongly."""
    # What the partial graph WOULD have reported: webpack drops from 3 paths to
    # 1, still EXPOSED, still flagged "exact", with nothing to signal a problem.
    silently_wrong = analyze.analyse(partial_store).for_project("webpack@4.46.0")
    assert silently_wrong.path_count == 1
    assert silently_wrong.status == analyze.EXPOSED
    assert silently_wrong.exact, (
        "this is the trap: the wrong answer looks like a confident one")

    # The guard is what stops it reaching a user.
    with pytest.raises(store.IngestIncomplete):
        store.verify_complete(partial_store, graph)


def test_cli_report_refuses_a_partial_graph(partial_store, graph, monkeypatch):
    """`--no-ingest` must verify too, not just trust the store."""
    from blastradius import cli

    monkeypatch.setattr(store, "connect", lambda: _FakeDriver(partial_store))
    args = cli.build_parser().parse_args(["report", "--no-ingest"])
    with pytest.raises(store.IngestIncomplete):
        cli.cmd_report(args)


class _FakeDriver:
    """Hands the CLI the already-partial session instead of a fresh one."""

    def __init__(self, sess):
        self._sess = sess

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def session(self, **kw):
        return _NonClosing(self._sess)


class _NonClosing:
    def __init__(self, sess):
        self._sess = sess

    def __enter__(self):
        return self._sess

    def __exit__(self, *a):
        return False


def test_ingest_verifies_on_the_way_out(driver, graph):
    """A normal, complete ingest still succeeds and returns verified counts."""
    with store.session(driver) as s:
        written = store.ingest(s, graph)
    assert written == store.expected_counts(graph)


# --- true interruption, at several points through the edge phase -------------
# The damage-based fixture above proves the *detection*. These prove it against
# a genuine interruption of a real `ingest()` call, at five points, with no
# timing or sleeps involved -- a wrapper simply refuses the Nth edge batch.
#
# The five-point matrix is also run from a genuinely empty store by
# `validation/interrupt_matrix.py`; here it runs against a pre-damaged store so
# the suite does not need to pay for a full wipe.

class _Boom(RuntimeError):
    pass


class _InterruptingSession:
    """Passes everything through until the Nth DEPENDS_ON batch, then dies."""

    def __init__(self, sess, fail_at):
        self._sess = sess
        self._fail_at = fail_at
        self.edge_batches = 0

    def run(self, query, **kw):
        if "CREATE (a)-[:DEPENDS_ON]->(b)" in query:
            if self.edge_batches == self._fail_at:
                raise _Boom(f"simulated crash on edge batch {self._fail_at}")
            self.edge_batches += 1
        return self._sess.run(query, **kw)


@pytest.mark.parametrize("fail_at", [0, 1, 2, 3, 4])
def test_interrupted_ingest_at_each_edge_batch(driver, graph, fail_at):
    """Interrupt a real ingest partway; the graph must be rejected afterwards."""
    with store.session(driver) as s:
        store.ingest(s, graph)

        # Damage first, so the interrupted re-ingest has real work left to do.
        # The Vulnerability node is written *after* every edge batch, so any
        # interruption during the edge phase leaves it unrestored -- which makes
        # the partial state detectable at every one of the five points.
        s.run("MATCH (n {id: $id}) DETACH DELETE n",
              id=graph.vulnerability.id).consume()
        for coord in MISSING:
            s.run("MATCH (n {id: $id}) DETACH DELETE n",
                  id=graph.packages[coord].id).consume()

        try:
            with pytest.raises(_Boom):
                store.ingest(_InterruptingSession(s, fail_at), graph)

            with pytest.raises(store.IngestIncomplete) as exc:
                store.verify_complete(s, graph)
            assert "does not match the source model" in str(exc.value)

            # Analysis must not be able to produce a report either.
            with pytest.raises(ValueError, match="affects no version"):
                analyze.analyse(s)
        finally:
            store.ingest(s, graph)

        # Normal analysis works again once the graph is whole.
        assert store.counts(s) == store.expected_counts(graph)
        assert analyze.analyse(s).for_project("webpack@4.46.0").path_count == 3


def test_ingest_raises_if_the_model_and_store_disagree(driver, graph,
                                                       monkeypatch):
    """Inflate the expectation; a correct ingest must then be rejected."""
    real = store.expected_counts

    def inflated(g):
        counts = dict(real(g))
        counts["depends_on"] += 1
        return counts

    monkeypatch.setattr(store, "expected_counts", inflated)
    with store.session(driver) as s:
        with pytest.raises(store.IngestIncomplete):
            store.ingest(s, graph)
