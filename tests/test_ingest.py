"""Requirement 2: dependency relationships are ingested correctly.

Two halves: the fixture is faithfully turned into nodes and edges, and HydraDB
then holds exactly those nodes and edges.
"""

import json

import pytest

from blastradius import fleet, model, store


def _fixture(name, version):
    return json.loads(
        (fleet.DEPSDEV_DIR / fleet.fixture_name(name, version)).read_text(
            encoding="utf-8"))


@pytest.mark.parametrize("name,version,nodes,edges", [
    # The counts deps.dev actually returned, recorded in REAL_DATA_VALIDATION.md.
    ("gulp", "4.0.2", 333, 576),
    ("jest", "26.6.3", 482, 917),
    ("webpack", "4.46.0", 379, 667),
    ("express", "4.18.2", 71, 128),
    ("eslint", "7.32.0", 119, 144),
])
def test_fixtures_are_the_validated_graphs(name, version, nodes, edges):
    payload = _fixture(name, version)
    assert len(payload["nodes"]) == nodes
    assert len(payload["edges"]) == edges
    assert payload.get("error") == ""


def test_every_fixture_edge_survives_into_the_model(graph):
    """No dependency relationship may be dropped in translation."""
    for name, version in fleet.FLEET:
        payload = _fixture(name, version)
        coords = [fleet.coord(n["versionKey"]["name"], n["versionKey"]["version"])
                  for n in payload["nodes"]]
        for edge in payload["edges"]:
            src, dst = coords[edge["fromNode"]], coords[edge["toNode"]]
            assert (src, dst) in graph.depends_on, (
                f"{name}@{version}: lost edge {src} -> {dst}")


def test_the_model_invents_no_edges(graph):
    """Every DEPENDS_ON edge must be traceable to a line in some fixture."""
    from_fixtures = set()
    for name, version in fleet.FLEET:
        payload = _fixture(name, version)
        coords = [fleet.coord(n["versionKey"]["name"], n["versionKey"]["version"])
                  for n in payload["nodes"]]
        for edge in payload["edges"]:
            from_fixtures.add((coords[edge["fromNode"]], coords[edge["toNode"]]))

    assert graph.depends_on <= from_fixtures


def test_hero_relationships_come_from_the_data_not_from_code(graph):
    """The three hops the webpack story rests on are real deps.dev edges."""
    payload = _fixture("webpack", "4.46.0")
    coords = [fleet.coord(n["versionKey"]["name"], n["versionKey"]["version"])
              for n in payload["nodes"]]
    raw = {(coords[e["fromNode"]], coords[e["toNode"]]) for e in payload["edges"]}

    for src, dst in [
        ("webpack@4.46.0", "micromatch@3.1.10"),
        ("webpack@4.46.0", "watchpack@1.7.5"),
        ("watchpack@1.7.5", "watchpack-chokidar2@2.0.1"),
        ("watchpack-chokidar2@2.0.1", "chokidar@2.1.8"),
        ("chokidar@2.1.8", "anymatch@2.0.0"),
        ("chokidar@2.1.8", "readdirp@2.2.1"),
        ("anymatch@2.0.0", "micromatch@3.1.10"),
        ("readdirp@2.2.1", "micromatch@3.1.10"),
    ]:
        assert (src, dst) in raw, f"{src} -> {dst} is not in the deps.dev fixture"


def test_shared_versions_are_deduplicated_into_one_node(graph):
    """chokidar@2.1.8 appears in more than one fixture and must be one node.

    Without this, a shared vulnerable version could not be reachable from
    several projects at once, which is the whole premise.
    """
    appearances = 0
    for name, version in fleet.FLEET:
        payload = _fixture(name, version)
        coords = {fleet.coord(n["versionKey"]["name"], n["versionKey"]["version"])
                  for n in payload["nodes"]}
        appearances += "micromatch@3.1.10" in coords
    assert appearances > 1, "expected micromatch@3.1.10 in several fixtures"

    ids = [p.id for c, p in graph.packages.items() if c == "micromatch@3.1.10"]
    assert len(ids) == 1


def test_integer_ids_are_unique_and_non_negative(graph):
    ids = [p.id for p in graph.packages.values()] + [graph.vulnerability.id]
    assert len(set(ids)) == len(ids), "an id collision would merge two versions"
    assert all(i >= 0 for i in ids)


def test_roots_are_labelled_and_are_the_fleet(graph):
    assert set(graph.roots) == {fleet.coord(n, v) for n, v in fleet.FLEET}
    assert all(p.is_project for p in graph.roots.values())


def test_hydradb_holds_exactly_the_model(sess, graph):
    """The database's own counts, not the loader's."""
    held = store.counts(sess)
    assert held["packages"] == len(graph.packages)
    assert held["depends_on"] == len(graph.depends_on)
    assert held["projects"] == len(fleet.FLEET)
    assert held["affects"] == len(graph.affects)


def test_projects_read_back_from_hydradb(sess):
    coords = {p["coord"] for p in store.projects(sess)}
    assert coords == {fleet.coord(n, v) for n, v in fleet.FLEET}


def test_reingest_is_idempotent(driver, graph):
    """Ingesting twice must not duplicate edges -- otherwise path counts inflate."""
    with store.session(driver) as s:
        store.ingest(s, graph)
        first = store.counts(s)
        store.ingest(s, graph)
        assert store.counts(s) == first
