"""Regression: a dead Bolt connection must not take the API down permanently.

The original defect. `BlastRadiusService` opened one `Session` at startup and
kept it for the process lifetime. A Session pins a single Bolt connection, so
when that connection went defunct -- observed after ~29 minutes idle, with
HydraDB itself healthy and happily serving new connections -- every endpoint
that touched the database failed forever:

    GET /api/versions -> 500
    neo4j.exceptions.ServiceUnavailable: Failed to read from defunct connection
        IPv4Address(('127.0.0.1', 7687))

It was not the wedged store (proven experimentally: a fresh driver in another
process read the same graph correctly), not fixture loading, and not the import
path. It was a held session with no way to recover.

These tests fail against that design and pass against per-operation sessions.
"""

import pathlib

import pytest

pytest.importorskip("fastapi", reason="API extra not installed")

from fastapi.testclient import TestClient  # noqa: E402
from neo4j.exceptions import ServiceUnavailable  # noqa: E402

from blastradius import store  # noqa: E402
from api.main import app  # noqa: E402
from api.service import BlastRadiusService  # noqa: E402

ENDPOINTS = [
    "/api/health",
    "/api/summary",
    "/api/projects",
    "/api/versions",
    "/api/projects/webpack@4.46.0/paths",
]


@pytest.fixture(scope="module")
def client(driver):
    with TestClient(app) as c:
        yield c


# --- the service must not hold a session ------------------------------------

def test_service_holds_no_session(driver):
    """The root cause, asserted directly."""
    svc = BlastRadiusService()
    svc.startup()
    try:
        assert not hasattr(svc, "_session") or svc._session is None, (
            "the service is caching a Session again; one defunct connection "
            "would take every endpoint down permanently")
    finally:
        svc.shutdown()


def test_each_request_opens_its_own_session(client, monkeypatch):
    """Two requests must not share one Bolt connection."""
    opened = []
    real = store.session

    def counting(driver_, **kw):
        opened.append(1)
        return real(driver_, **kw)

    monkeypatch.setattr(store, "session", counting)

    client.get("/api/versions")
    after_first = len(opened)
    client.get("/api/versions")

    assert after_first >= 1, "the request reused a cached session"
    assert len(opened) > after_first, "the second request reused the first's session"


# --- the exact failure, reproduced ------------------------------------------

def test_defunct_connection_does_not_persist_across_requests(client, monkeypatch):
    """Reproduce the original 500, then prove the next request recovers.

    The first session handed out raises exactly what the live failure raised.
    Under the old design that session *was* the service's only session and the
    API never worked again; now the next request simply takes a healthy one.
    """
    real = store.session
    broken = {"count": 0}

    class DeadSession:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def run(self, *a, **kw):
            raise ServiceUnavailable(
                "Failed to read from defunct connection "
                "IPv4Address(('127.0.0.1', 7687))")

    def flaky(driver_, **kw):
        broken["count"] += 1
        if broken["count"] == 1:
            return DeadSession()
        return real(driver_, **kw)

    monkeypatch.setattr(store, "session", flaky)

    first = client.get("/api/versions")
    assert first.status_code == 503, (
        "a dead connection must surface as 503 with recovery guidance, "
        f"not {first.status_code}")
    body = first.json()
    assert body["error"] == "hydradb_unavailable"
    assert any("start_hydradb.sh" in step for step in body["recover"])

    # The connection was replaced, not remembered.
    second = client.get("/api/versions")
    assert second.status_code == 200
    assert {v["coord"]: v["status"] for v in second.json()["versions"]} == {
        "micromatch@3.1.10": "VULNERABLE", "micromatch@4.0.8": "FIXED"}


@pytest.mark.parametrize("endpoint", ENDPOINTS)
def test_every_endpoint_recovers_from_one_dead_connection(client, monkeypatch,
                                                          endpoint):
    """Not just /api/versions -- the defect hit anything touching HydraDB."""
    real = store.session
    seen = {"n": 0}

    class DeadSession:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def run(self, *a, **kw):
            raise ServiceUnavailable("Failed to read from defunct connection")

    def flaky(driver_, **kw):
        seen["n"] += 1
        return DeadSession() if seen["n"] == 1 else real(driver_, **kw)

    monkeypatch.setattr(store, "session", flaky)

    first = client.get(endpoint)
    # /api/summary is served from the cached analysis, so it never touches the
    # dead connection at all -- which is fine, and worth pinning.
    assert first.status_code in (200, 503)
    if first.status_code == 503:
        assert first.json()["error"] == "hydradb_unavailable"

    assert client.get(endpoint).status_code == 200, (
        f"{endpoint} did not recover after one dead connection")


# --- a dead database is reported, never faked -------------------------------

def test_unavailable_response_is_actionable(client, monkeypatch):
    class Dead:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def run(self, *a, **kw):
            raise ServiceUnavailable("Couldn't connect to 127.0.0.1:7687")

    monkeypatch.setattr(store, "session", lambda *a, **kw: Dead())

    res = client.get("/api/versions")
    assert res.status_code == 503
    body = res.json()
    assert fleet_uri_in(body["message"])
    assert "wedged" in " ".join(body["recover"])
    # No fabricated analysis while the database is down.
    assert "versions" not in body


def fleet_uri_in(message: str) -> bool:
    from blastradius import fleet
    return fleet.HYDRA_URI in message


# --- the recovery hint must be runnable, not just present -------------------
# Found while validating a wheel install: the hint was built as
# `Path(__file__).parent.parent / "start_hydradb.sh"`, which resolves to
# site-packages/start_hydradb.sh when installed from a wheel -- a file that is
# never shipped. A judge with HydraDB down would have been sent to a path that
# does not exist.

def test_recovery_hint_names_a_real_script_in_a_checkout():
    from blastradius import fleet

    hint = fleet.start_script_hint()
    assert hint.startswith("bash ")
    path = hint.split(" ", 1)[1].strip()
    assert path.endswith("start_hydradb.sh")
    assert pathlib.Path(path).exists(), (
        "in a source checkout the hint must name the real script")


def test_recovery_hint_degrades_when_the_script_is_not_installed(tmp_path):
    """Wheel installs do not ship the script; never name a missing file."""
    from blastradius import fleet

    hint = fleet.start_script_hint(tmp_path / "nope" / "start_hydradb.sh")
    assert "bash start_hydradb.sh" in hint
    assert "checkout" in hint
    assert str(tmp_path) not in hint, "named a path that does not exist"


def test_api_unavailable_payload_uses_the_safe_hint():
    from api.main import UNAVAILABLE

    assert UNAVAILABLE["recover"], "no recovery guidance at all"
    for step in UNAVAILABLE["recover"]:
        assert "start_hydradb.sh" in step
    # Whatever form it took, it must not name a non-existent absolute path.
    for step in UNAVAILABLE["recover"]:
        for token in step.split():
            if token.endswith("start_hydradb.sh") and token.startswith("/"):
                assert pathlib.Path(token).exists(), (
                    f"recovery text points at a missing file: {token}")


def test_health_reports_unavailable_rather_than_crashing(client, monkeypatch):
    class Dead:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def run(self, *a, **kw):
            raise ServiceUnavailable("defunct")

    monkeypatch.setattr(store, "session", lambda *a, **kw: Dead())
    res = client.get("/api/health")
    assert res.status_code == 503
    assert res.json()["status"] == "unavailable"
