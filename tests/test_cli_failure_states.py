"""Requirement: an operator error must arrive as guidance, never as a traceback.

Three states are genuinely different and need genuinely different advice:

  * HydraDB absent                -> start it
  * HydraDB present, cannot write -> the store is wedged; discard it
  * the graph landed incompletely -> `IngestIncomplete` already explains itself

The middle one is the trap. A wedged store still passes `/readyz`, still
answers reads, and only fails once a write is attempted -- part-way through
ingestion, as an opaque driver error. Before this was handled the CLI printed
a raw `neo4j.exceptions.DatabaseError` stack trace, which tells an operator
nothing about the one-line recovery.

These tests drive the failure through `cli`, so they need no database.
"""

import pytest
from neo4j.exceptions import (DatabaseError, ServiceUnavailable,
                              SessionExpired, WriteServiceUnavailable)

from blastradius import cli, store


class FakeSession:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeDriver:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def close(self):
        pass


@pytest.fixture
def offline(monkeypatch):
    """`cli` wired to a driver that connects but whose writes are broken."""
    monkeypatch.setattr(store, "connect", lambda *a, **k: FakeDriver())
    monkeypatch.setattr(store, "session",
                        lambda *a, **k: FakeSession())
    return monkeypatch


def report_args(**over):
    args = cli.build_parser().parse_args(["report"])
    for k, v in over.items():
        setattr(args, k, v)
    return args


# --- the wedged store ---------------------------------------------------------

WEDGED = [
    pytest.param(
        DatabaseError("internal query execution error"), id="opaque-db-error"),
    pytest.param(
        WriteServiceUnavailable("No write service available for pool"),
        id="no-writer-in-pool"),
]


@pytest.mark.parametrize("raised", WEDGED)
def test_a_store_that_cannot_write_is_explained_not_dumped(offline, raised):
    offline.setattr(store, "ingest",
                    lambda *a, **k: (_ for _ in ()).throw(raised))

    with pytest.raises(SystemExit) as caught:
        cli.cmd_report(report_args())

    message = str(caught.value)
    assert "cannot serve writes" in message
    assert "wedged" in message
    # The recovery has to be the one that actually works.
    assert "rm -rf" in message and "docker rm -f hydradb" in message
    # And must not send the operator to the one that cannot: reset is a write.
    assert "'--reset' cannot fix this" in message
    # Nothing raw from the driver.
    assert "Traceback" not in message
    assert "neo4j.exceptions" not in message


@pytest.mark.parametrize("raised", WEDGED)
def test_ingest_subcommand_explains_it_too(offline, raised):
    offline.setattr(store, "ingest",
                    lambda *a, **k: (_ for _ in ()).throw(raised))
    args = cli.build_parser().parse_args(["ingest"])

    with pytest.raises(SystemExit) as caught:
        cli.cmd_ingest(args)

    assert "cannot serve writes" in str(caught.value)


# --- the absent node ----------------------------------------------------------

def test_a_node_that_dies_mid_run_is_reported_as_unreachable(offline):
    """Distinct from the wedged store: this one is fixed by starting it."""
    offline.setattr(store, "ingest", lambda *a, **k: (_ for _ in ()).throw(
        ServiceUnavailable("Failed to read from defunct connection")))

    with pytest.raises(SystemExit) as caught:
        cli.cmd_report(report_args())

    message = str(caught.value)
    assert "not reachable" in message
    assert "cannot serve writes" not in message
    assert "Traceback" not in message


def test_a_session_expiring_mid_run_is_also_guidance(offline):
    offline.setattr(store, "ingest", lambda *a, **k: (_ for _ in ()).throw(
        SessionExpired("session expired")))

    with pytest.raises(SystemExit) as caught:
        cli.cmd_report(report_args())
    assert "not reachable" in str(caught.value)


def test_an_unreachable_node_at_connect_time_is_unchanged(monkeypatch):
    monkeypatch.setattr(store, "connect", lambda *a, **k: (_ for _ in ()).throw(
        ServiceUnavailable("Couldn't connect")))

    with pytest.raises(SystemExit) as caught:
        cli.cmd_report(report_args())

    message = str(caught.value)
    assert "not reachable" in message
    assert "start_hydradb.sh" in message


# --- what must NOT be swallowed ----------------------------------------------

def test_an_incomplete_ingest_keeps_its_own_message(offline):
    """`IngestIncomplete` names the exact shortfall. Do not replace it."""
    offline.setattr(store, "ingest", lambda *a, **k: (_ for _ in ()).throw(
        store.IngestIncomplete("HydraDB does not match the source model "
                               "(packages: expected 904, found 400).")))

    with pytest.raises(store.IngestIncomplete) as caught:
        cli.cmd_report(report_args())
    assert "expected 904, found 400" in str(caught.value)


def test_a_bad_max_len_is_refused_before_any_query(offline):
    offline.setattr(store, "ingest", lambda *a, **k: pytest.fail(
        "ingest must not run when --max-len is out of range"))

    with pytest.raises(SystemExit) as caught:
        cli.cmd_report(report_args(max_len=17))
    assert "exceeds HydraDB's admission limit" in str(caught.value)
