"""Audit item B3: deps.dev node-level resolution errors must be rejected.

deps.dev reports per-node `errors`. A node carrying one failed to resolve, so
the dependencies beneath it are missing rather than absent. Adversarial
validation showed what happened when that field went unread: doctoring
`watchpack@1.7.5` -- a webpack-exclusive node -- with `errors: [...]` and
removing its 4 outgoing edges produced, from a clean store:

    load_graph()      ACCEPTED, 904 packages / 1793 edges
    verify_complete() PASSED
    analysis          webpack = 1 path, EXPOSED, exact=True

Ground truth is 3. Two real exposure paths vanished and the remainder was
labelled exact -- a silent false negative, the one failure mode this product
must not have.

These tests previously existed as `xfail(strict=True)` markers documenting the
hole. The hole is closed, so they are now ordinary regression tests: the
rejection is asserted at both enforcement points and end-to-end.
"""

import json
import shutil

import pytest

from blastradius import fetch, fleet, model

WEBPACK_FIXTURE = fleet.fixture_name("webpack", "4.46.0")
# Exclusive to webpack's fixture. A shared coordinate would have its edges
# merged back in by the other four fixtures, masking the damage -- which is
# exactly what happened on the first attempt, using chokidar@2.1.8.
EXCLUSIVE_NODE = "watchpack@1.7.5"


@pytest.fixture
def depsdev_dir(tmp_path, monkeypatch):
    """A writable copy of the real fixtures. The real dataset is never touched."""
    target = tmp_path / "depsdev"
    shutil.copytree(fleet.DEPSDEV_DIR, target)
    monkeypatch.setattr(fleet, "DEPSDEV_DIR", target)
    return target


def _load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _index_of(payload, coord):
    return next(i for i, n in enumerate(payload["nodes"])
                if fleet.coord(n["versionKey"]["name"],
                               n["versionKey"]["version"]) == coord)


def _doctor(payload, coord=EXCLUSIVE_NODE, drop_edges=True,
            errors=("synthetic failure: could not resolve",)):
    """Make one node look like a deps.dev resolution failure."""
    idx = _index_of(payload, coord)
    payload["nodes"][idx]["errors"] = list(errors)
    if drop_edges:
        payload["edges"] = [e for e in payload["edges"] if e["fromNode"] != idx]
    return payload


# --- the premise the other tests rest on -------------------------------------

def test_the_node_really_is_webpack_exclusive():
    """If this coordinate ever appears in another fixture, the other fixtures
    would merge its edges back in and these tests would stop measuring what
    they claim."""
    holders = []
    for name, version in fleet.FLEET:
        payload = _load(fleet.DEPSDEV_DIR / fleet.fixture_name(name, version))
        coords = {fleet.coord(n["versionKey"]["name"], n["versionKey"]["version"])
                  for n in payload["nodes"]}
        if EXCLUSIVE_NODE in coords:
            holders.append(fleet.coord(name, version))
    assert holders == ["webpack@4.46.0"]


# --- the real data still loads ------------------------------------------------

def test_clean_real_fixtures_still_load(graph):
    """The check must not reject the shipped dataset."""
    assert len(graph.packages) == 904
    assert len(graph.depends_on) == 1797


def test_shipped_fixtures_carry_no_node_errors():
    total = flagged = 0
    for name, version in fleet.FLEET:
        payload = _load(fleet.DEPSDEV_DIR / fleet.fixture_name(name, version))
        total += len(payload["nodes"])
        flagged += sum(1 for n in payload["nodes"] if n.get("errors"))
        model.check_dependency_graph(payload, f"{name}@{version}")  # must not raise
    assert (flagged, total) == (0, 1384)


# --- enforcement point 1: fetch, before anything is cached --------------------

def test_fetch_rejects_a_defective_response(depsdev_dir, monkeypatch):
    """A response with a flagged node must never reach the cache."""
    real = _load(fleet.DEPSDEV_DIR / WEBPACK_FIXTURE)
    monkeypatch.setattr(fetch, "_get", lambda url: _doctor(dict(real)))

    target = depsdev_dir / WEBPACK_FIXTURE
    before = target.read_bytes()

    with pytest.raises(model.InvalidDependencyGraph) as exc:
        fetch.fetch_dependency_graphs(roots=[("webpack", "4.46.0")],
                                      log=lambda *a: None)

    assert EXCLUSIVE_NODE in str(exc.value)
    assert target.read_bytes() == before, "defective response was cached"


def test_fetch_writes_nothing_at_all_for_a_new_defective_package(depsdev_dir,
                                                                 monkeypatch):
    """Nothing is written even when there is no prior fixture to compare to."""
    real = _load(fleet.DEPSDEV_DIR / WEBPACK_FIXTURE)
    monkeypatch.setattr(fetch, "_get", lambda url: _doctor(dict(real)))

    new_name = fleet.fixture_name("brand-new-pkg", "1.0.0")
    with pytest.raises(model.InvalidDependencyGraph):
        fetch.fetch_dependency_graphs(roots=[("brand-new-pkg", "1.0.0")],
                                      log=lambda *a: None)
    assert not (depsdev_dir / new_name).exists()


def test_fetch_still_accepts_a_clean_response(depsdev_dir, monkeypatch):
    """The fetch-time guard must not reject good data."""
    real = _load(fleet.DEPSDEV_DIR / WEBPACK_FIXTURE)
    monkeypatch.setattr(fetch, "_get", lambda url: real)
    fetch.fetch_dependency_graphs(roots=[("webpack", "4.46.0")],
                                  log=lambda *a: None)
    assert _load(depsdev_dir / WEBPACK_FIXTURE)["nodes"]


# --- enforcement point 2: load, for fixtures already on disk ------------------

def test_cached_defective_fixture_is_rejected_at_load(depsdev_dir):
    """Fetch-time validation is not assumed sufficient: a fixture edited by
    hand, or written before this check existed, must still be refused."""
    path = depsdev_dir / WEBPACK_FIXTURE
    path.write_text(json.dumps(_doctor(_load(path))), encoding="utf-8")

    with pytest.raises(model.InvalidDependencyGraph):
        model.load_dependency_graph()


def test_rejection_happens_even_without_edge_loss(depsdev_dir):
    """The flag alone is disqualifying. We do not try to judge whether a
    particular unresolved node happened to cost us any edges."""
    path = depsdev_dir / WEBPACK_FIXTURE
    path.write_text(json.dumps(_doctor(_load(path), drop_edges=False)),
                    encoding="utf-8")

    with pytest.raises(model.InvalidDependencyGraph):
        model.load_dependency_graph()


def test_a_flagged_node_in_any_fixture_is_caught(depsdev_dir):
    """Not just webpack's."""
    path = depsdev_dir / fleet.fixture_name("express", "4.18.2")
    payload = _load(path)
    payload["nodes"][3]["errors"] = ["synthetic failure"]
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(model.InvalidDependencyGraph) as exc:
        model.load_dependency_graph()
    assert "express" in str(exc.value)


# --- the message has to be usable --------------------------------------------

def test_error_identifies_coordinate_and_explains_the_problem(depsdev_dir):
    path = depsdev_dir / WEBPACK_FIXTURE
    path.write_text(json.dumps(_doctor(_load(path))), encoding="utf-8")

    with pytest.raises(model.InvalidDependencyGraph) as exc:
        model.load_dependency_graph()
    message = str(exc.value)

    assert WEBPACK_FIXTURE in message, "must name the offending fixture"
    assert EXCLUSIVE_NODE in message, "must name the offending coordinate"
    assert "could not resolve" in message
    assert "synthetic failure: could not resolve" in message, "must echo deps.dev"
    assert "invalid" in message and "missing" in message
    assert "too low" in message and "exact" in message


def test_error_lists_several_bad_nodes_but_stays_bounded(depsdev_dir):
    path = depsdev_dir / WEBPACK_FIXTURE
    payload = _load(path)
    for node in payload["nodes"][:9]:
        node["errors"] = ["synthetic failure"]
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(model.InvalidDependencyGraph) as exc:
        model.load_dependency_graph()
    message = str(exc.value)
    assert "9 node(s)" in message
    assert "and 4 more" in message, "long lists must be truncated"


# --- end to end: the original attack cannot reach analysis --------------------

def test_the_original_attack_is_now_refused_before_analysis(depsdev_dir):
    """The exact scenario that previously reported webpack = 1 path, exact=True.

    Correct behaviour is rejection, NOT a corrected count -- the input data is
    invalid, so there is no honest answer to give.
    """
    path = depsdev_dir / WEBPACK_FIXTURE
    # Count the real edges before doctoring: `fleet.DEPSDEV_DIR` is patched to
    # this copy, so re-reading it afterwards would read the doctored file.
    real_edges = len(_load(path)["edges"])
    doctored = _doctor(_load(path))
    path.write_text(json.dumps(doctored), encoding="utf-8")

    # It really is the damaging shape: 4 edges genuinely gone.
    assert real_edges == 667
    assert len(doctored["edges"]) == real_edges - 4

    with pytest.raises(model.InvalidDependencyGraph):
        model.load_graph()          # analysis can never be reached


def test_no_partial_graph_object_escapes(depsdev_dir):
    """Rejection happens during loading, so no caller can obtain the bad graph
    and analyse it regardless."""
    path = depsdev_dir / WEBPACK_FIXTURE
    path.write_text(json.dumps(_doctor(_load(path))), encoding="utf-8")

    for loader in (model.load_dependency_graph, model.load_graph):
        with pytest.raises(model.InvalidDependencyGraph):
            loader()
