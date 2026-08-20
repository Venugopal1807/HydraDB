"""The HTTP adapter must report exactly what the core reports.

These tests exist to catch the failure mode that matters for a demo: an API
layer that quietly diverges from the analysis it claims to expose. Every
assertion here is either cross-checked against `blastradius.*` directly, or
against a number the adversarial validation phase established independently.
"""

import pytest

pytest.importorskip("fastapi", reason="API extra not installed")

from fastapi.testclient import TestClient  # noqa: E402

from blastradius import analyze, fleet, traversal  # noqa: E402
from api.main import app  # noqa: E402


@pytest.fixture(scope="module")
def client(driver):
    """Starts the real service: real fixtures, real HydraDB, real traversal."""
    with TestClient(app) as c:
        yield c


# --- health ------------------------------------------------------------------

def test_health_reports_a_verified_graph(client):
    body = client.get("/api/health").json()
    assert body["status"] == "ok"
    assert body["integrity"] == "verified"
    assert body["graph"] == body["expected"]
    assert body["graph"]["packages"] == 904
    assert body["graph"]["depends_on"] == 1797


# --- summary -----------------------------------------------------------------

def test_summary_matches_the_real_advisory(client):
    s = client.get("/api/summary").json()
    assert s["cve"] == "CVE-2024-4067"
    assert s["advisory_id"] == "GHSA-952p-6rrq-rcjv"
    assert s["affected_package"] == "micromatch"
    assert s["affected_versions"] == ["micromatch@3.1.10"]
    # The real severity is MODERATE. Anything that renders "High" is fabricated.
    assert s["severity"] == "MODERATE"


def test_summary_counts_match_the_core(client, sess):
    s = client.get("/api/summary").json()
    radius = analyze.analyse(sess)
    assert s["roots_total"] == len(radius.exposures) == 5
    assert s["roots_exposed"] == len(radius.exposed) == 3
    assert s["roots_not_exposed"] == len(radius.not_exposed) == 2
    assert s["paths_total"] == radius.total_paths == 73
    assert s["results_exact"] == 4
    assert s["results_bounded"] == 1
    assert s["bounded_roots"] == ["jest@26.6.3"]


def test_summary_flags_the_total_as_a_lower_bound(client):
    """73 is a floor, because jest is bounded. The UI must be told."""
    s = client.get("/api/summary").json()
    assert s["paths_total_is_lower_bound"] is True
    assert s["engine_max_len"] == traversal.ENGINE_MAX_LEN == 16


# --- projects ----------------------------------------------------------------

def test_projects_lists_the_whole_fleet_including_negatives(client):
    rows = client.get("/api/projects").json()
    assert {r["coord"] for r in rows} == {
        "webpack@4.46.0", "gulp@4.0.2", "jest@26.6.3",
        "express@4.18.2", "eslint@7.32.0"}


@pytest.mark.parametrize("coord,status,exact,count", [
    ("webpack@4.46.0", "EXPOSED", True, 3),
    ("gulp@4.0.2", "EXPOSED", True, 6),
    ("jest@26.6.3", "EXPOSED", False, 64),
    ("express@4.18.2", "NOT EXPOSED", True, 0),
    ("eslint@7.32.0", "NOT EXPOSED", True, 0),
])
def test_project_rows_carry_the_verified_result(client, coord, status, exact,
                                                count):
    rows = {r["coord"]: r for r in client.get("/api/projects").json()}
    row = rows[coord]
    assert row["status"] == status
    assert row["exact"] is exact
    assert row["path_count"] == count
    assert row["confidence"] == ("EXACT" if exact else "LOWER BOUND")


def test_bounded_label_never_reads_as_an_exact_count(client):
    rows = {r["coord"]: r for r in client.get("/api/projects").json()}
    assert rows["jest@26.6.3"]["path_count_label"] == "at least 64 paths"
    assert rows["jest@26.6.3"]["bound_reasons"]
    assert rows["webpack@4.46.0"]["path_count_label"] == "3 paths"
    assert rows["webpack@4.46.0"]["bound_reasons"] == []


def test_negative_controls_are_present_and_clean(client):
    rows = {r["coord"]: r for r in client.get("/api/projects").json()}
    for coord in ("express@4.18.2", "eslint@7.32.0"):
        assert rows[coord]["status"] == "NOT EXPOSED"
        assert rows[coord]["path_count"] == 0
        assert rows[coord]["exact"] is True     # a real negative, not a bound
        assert rows[coord]["affected_versions"] == []


# --- paths -------------------------------------------------------------------

def test_webpack_paths_are_the_three_validated_ones(client):
    body = client.get("/api/projects/webpack@4.46.0/paths").json()
    assert body["path_count"] == 3
    assert body["exact"] is True
    rendered = [" -> ".join(n["coord"] for n in p["nodes"])
                for p in body["paths"]]
    assert rendered == [
        "webpack@4.46.0 -> micromatch@3.1.10",
        "webpack@4.46.0 -> watchpack@1.7.5 -> watchpack-chokidar2@2.0.1 -> "
        "chokidar@2.1.8 -> anymatch@2.0.0 -> micromatch@3.1.10",
        "webpack@4.46.0 -> watchpack@1.7.5 -> watchpack-chokidar2@2.0.1 -> "
        "chokidar@2.1.8 -> readdirp@2.2.1 -> micromatch@3.1.10",
    ]


def test_webpack_shows_one_direct_and_two_transitive(client):
    body = client.get("/api/projects/webpack@4.46.0/paths").json()
    assert body["direct_paths"] == 1
    assert body["transitive_paths"] == 2
    assert [p["is_direct"] for p in body["paths"]] == [True, False, False]
    assert [p["hops"] for p in body["paths"]] == [1, 5, 5]


def test_gulp_has_six_exact_paths(client):
    body = client.get("/api/projects/gulp@4.0.2/paths").json()
    assert body["path_count"] == 6
    assert body["exact"] is True
    assert body["confidence"] == "EXACT"
    assert len(body["paths"]) == 6


def test_jest_is_presented_as_a_lower_bound(client):
    body = client.get("/api/projects/jest@26.6.3/paths").json()
    assert body["exact"] is False
    assert body["confidence"] == "LOWER BOUND"
    assert body["path_count_label"].startswith("at least")


def test_negative_root_returns_no_paths(client):
    body = client.get("/api/projects/express@4.18.2/paths").json()
    assert body["status"] == "NOT EXPOSED"
    assert body["paths"] == []
    assert body["graph"]["nodes"] == []


def test_unknown_root_is_404(client):
    assert client.get("/api/projects/not-a-package@1.0.0/paths").status_code == 404


def test_every_hop_carries_its_resolved_version(client):
    body = client.get("/api/projects/webpack@4.46.0/paths").json()
    for path in body["paths"]:
        for node in path["nodes"]:
            assert node["version"], f"{node['coord']} has no resolved version"
            assert node["coord"] == f"{node['name']}@{node['version']}"
        assert path["nodes"][0]["is_root"] is True
        assert path["nodes"][-1]["is_target"] is True
        assert path["nodes"][-1]["coord"] == "micromatch@3.1.10"


# --- the layout the UI renders ----------------------------------------------

def test_layout_is_supplied_by_the_backend(client):
    """The browser must not have to work out convergence for itself."""
    g = client.get("/api/projects/webpack@4.46.0/paths").json()["graph"]
    coords = {n["coord"]: n for n in g["nodes"]}
    assert set(coords) == {
        "webpack@4.46.0", "micromatch@3.1.10", "watchpack@1.7.5",
        "watchpack-chokidar2@2.0.1", "chokidar@2.1.8", "anymatch@2.0.0",
        "readdirp@2.2.1"}
    # root leftmost, vulnerable target rightmost even though a direct edge
    # jumps straight to it
    assert coords["webpack@4.46.0"]["column"] == 0
    assert coords["webpack@4.46.0"]["is_root"] is True
    assert coords["micromatch@3.1.10"]["column"] == g["columns"] - 1 == 5
    assert coords["micromatch@3.1.10"]["is_target"] is True
    # the two 5-hop paths diverge at chokidar and reconverge on micromatch
    assert coords["anymatch@2.0.0"]["column"] == coords["readdirp@2.2.1"]["column"]
    assert coords["chokidar@2.1.8"]["path_indices"] == [1, 2]


def test_layout_edges_record_path_membership(client):
    g = client.get("/api/projects/webpack@4.46.0/paths").json()["graph"]
    edges = {(e["source"], e["target"]): e["path_indices"] for e in g["edges"]}
    assert edges[("webpack@4.46.0", "micromatch@3.1.10")] == [0]
    assert edges[("webpack@4.46.0", "watchpack@1.7.5")] == [1, 2]
    assert edges[("chokidar@2.1.8", "anymatch@2.0.0")] == [1]
    assert edges[("chokidar@2.1.8", "readdirp@2.2.1")] == [2]
    # every edge belongs to at least one backend-returned path
    assert all(e["path_indices"] for e in g["edges"])


def test_layout_invents_no_nodes_or_edges(client):
    """Everything drawn must come from a path HydraDB returned."""
    body = client.get("/api/projects/gulp@4.0.2/paths").json()
    from_paths = {n["coord"] for p in body["paths"] for n in p["nodes"]}
    assert {n["coord"] for n in body["graph"]["nodes"]} == from_paths

    real_edges = set()
    for p in body["paths"]:
        coords = [n["coord"] for n in p["nodes"]]
        real_edges |= set(zip(coords, coords[1:]))
    assert {(e["source"], e["target"]) for e in body["graph"]["edges"]} == real_edges


# --- version differentiation -------------------------------------------------

def test_versions_distinguish_vulnerable_from_fixed(client):
    body = client.get("/api/versions").json()
    assert body["package"] == "micromatch"
    rows = {v["coord"]: v["status"] for v in body["versions"]}
    assert rows == {"micromatch@3.1.10": "VULNERABLE",
                    "micromatch@4.0.8": "FIXED"}
    assert all(v["ruled_by"] == "OSV.dev" for v in body["versions"])


# --- the API adds nothing of its own -----------------------------------------

def test_api_path_counts_equal_the_core_path_counts(client, sess):
    """The adapter must not be able to drift from the analysis it exposes."""
    radius = analyze.analyse(sess)
    rows = {r["coord"]: r for r in client.get("/api/projects").json()}
    for exposure in radius.exposures:
        coord = exposure.project["coord"]
        assert rows[coord]["path_count"] == exposure.path_count
        assert rows[coord]["exact"] is exposure.exact
        assert rows[coord]["status"] == exposure.status


def test_paths_endpoint_runs_a_live_hydradb_traversal(client, monkeypatch):
    """Selecting a root must hit HydraDB, not a cached blob."""
    calls = []
    real = traversal.exposure_paths

    def counted(*args, **kwargs):
        calls.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(traversal, "exposure_paths", counted)
    body = client.get("/api/projects/webpack@4.46.0/paths").json()

    assert calls, "no traversal was performed for this request"
    assert body["traversal"]["procedure"] == "algo.SPpaths"
    assert body["traversal"]["live"] is True


def test_service_refuses_to_serve_an_unverified_graph(client, sess, graph):
    """If the graph is damaged, health must stop saying 'ok'."""
    from blastradius import store

    victim = graph.packages["watchpack@1.7.5"].id
    sess.run("MATCH (n {id: $id}) DETACH DELETE n", id=victim).consume()
    try:
        body = client.get("/api/health").json()
        assert body["status"] == "degraded"
        assert body["integrity"] == "mismatch"
    finally:
        store.ingest(sess, graph)
    assert client.get("/api/health").json()["status"] == "ok"
