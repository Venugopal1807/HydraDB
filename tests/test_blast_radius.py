"""Requirements 4 and 5: webpack's validated exposure, and the real negatives.

These assert on the analysis and the rendered report -- the thing a user
actually sees.
"""

import pytest

from blastradius import analyze, fleet, report

WEBPACK = "webpack@4.46.0"


# --- requirement 4: webpack has the validated exposure paths -----------------

def test_webpack_is_exposed_by_three_paths(radius):
    exposure = radius.for_project(WEBPACK)
    assert exposure.status == analyze.EXPOSED
    assert exposure.path_count == 3
    assert exposure.exact, "3 paths must be a complete answer, not a bound"


def test_webpack_paths_are_exactly_the_validated_ones(radius):
    assert [p.render() for p in radius.for_project(WEBPACK).paths] == [
        "webpack@4.46.0 -> micromatch@3.1.10",
        "webpack@4.46.0 -> watchpack@1.7.5 -> watchpack-chokidar2@2.0.1 -> "
        "chokidar@2.1.8 -> anymatch@2.0.0 -> micromatch@3.1.10",
        "webpack@4.46.0 -> watchpack@1.7.5 -> watchpack-chokidar2@2.0.1 -> "
        "chokidar@2.1.8 -> readdirp@2.2.1 -> micromatch@3.1.10",
    ]


def test_webpack_has_one_direct_and_two_transitive_paths(radius):
    """The product thesis: the obvious fix closes one path and leaves two."""
    exposure = radius.for_project(WEBPACK)
    assert len(exposure.direct_paths) == 1
    assert exposure.path_count - len(exposure.direct_paths) == 2


def test_webpack_has_no_chokepoint(radius):
    """No single intermediate package sits on all three paths, so no single
    upgrade closes the exposure."""
    assert radius.for_project(WEBPACK).chokepoints == ()


def test_webpack_reaches_only_the_vulnerable_version(radius):
    assert radius.for_project(WEBPACK).affected_versions == ("micromatch@3.1.10",)


# --- requirement 5: non-exposed projects remain non-exposed ------------------

@pytest.mark.parametrize("coord", ["express@4.18.2", "eslint@7.32.0"])
def test_real_negatives_stay_negative(radius, coord):
    exposure = radius.for_project(coord)
    assert exposure.status == analyze.NOT_EXPOSED
    assert exposure.path_count == 0
    assert exposure.paths == ()


@pytest.mark.parametrize("coord", ["express@4.18.2", "eslint@7.32.0"])
def test_negatives_genuinely_lack_the_vulnerable_version(graph, coord):
    """The negative is a property of the data, not of the traversal bound: the
    vulnerable version is not in these projects' fixtures at all."""
    import json

    name, version = coord.split("@")
    payload = json.loads(
        (fleet.DEPSDEV_DIR / fleet.fixture_name(name, version)).read_text(
            encoding="utf-8"))
    coords = {fleet.coord(n["versionKey"]["name"], n["versionKey"]["version"])
              for n in payload["nodes"]}
    assert not (coords & graph.affects)


def test_the_negatives_are_not_empty_graphs(graph):
    """A project with no dependencies would be a vacuous negative."""
    import json

    for coord in ("express@4.18.2", "eslint@7.32.0"):
        name, version = coord.split("@")
        payload = json.loads(
            (fleet.DEPSDEV_DIR / fleet.fixture_name(name, version)).read_text(
                encoding="utf-8"))
        assert len(payload["nodes"]) > 50
        assert len(payload["edges"]) > 100


# --- the fleet as a whole ----------------------------------------------------

def test_fleet_splits_three_exposed_two_not(radius):
    assert {e.project["coord"] for e in radius.exposed} == {
        "gulp@4.0.2", "jest@26.6.3", WEBPACK}
    assert {e.project["coord"] for e in radius.not_exposed} == {
        "express@4.18.2", "eslint@7.32.0"}


def test_gulp_has_six_paths_and_no_chokepoint(radius):
    exposure = radius.for_project("gulp@4.0.2")
    assert exposure.path_count == 6
    assert exposure.exact
    assert exposure.chokepoints == ()


def test_jest_reports_its_result_as_a_bound(radius):
    """jest hits the enumeration bound, so its count must be presented as a
    lower bound rather than as an exhaustive answer."""
    exposure = radius.for_project("jest@26.6.3")
    assert exposure.status == analyze.EXPOSED
    assert not exposure.exact
    assert exposure.bound_reasons
    assert exposure.path_count == radius.path_count


def test_advisory_metadata_survives_to_the_analysis(radius):
    assert radius.cve == fleet.CVE_ID
    assert radius.advisory_id == fleet.ADVISORY_ID
    assert [a["coord"] for a in radius.affected] == ["micromatch@3.1.10"]


# --- the rendered output -----------------------------------------------------

def test_report_shows_the_required_lines(radius):
    text = report.render(radius)
    assert "CVE-2024-4067" in text
    assert "Affected package: micromatch" in text
    assert "Affected version: 3.1.10" in text
    assert "webpack@4.46.0\nStatus: EXPOSED\nExposure paths: 3" in text
    for path in radius.for_project(WEBPACK).paths:
        assert path.render() in text


def test_report_distinguishes_exposed_from_not_exposed(radius):
    text = report.render(radius)
    assert analyze.EXPOSED in text
    assert analyze.NOT_EXPOSED in text
    for coord in ("express@4.18.2", "eslint@7.32.0"):
        block = text.split(coord, 1)[1]
        assert block.lstrip().startswith("Status: NOT EXPOSED")


def test_report_never_claims_exhaustiveness(radius):
    text = report.render(radius)
    assert "maxLen=" in text and "pathCount=" in text
    # jest is the bounded one; it must be named as such in the footer.
    assert "lower bounds" in text
    assert "jest@26.6.3" in text.rsplit("Traversal:", 1)[1]


def test_display_cap_does_not_change_the_reported_count(radius):
    text = report.render(radius, max_paths_shown=2)
    assert "Exposure paths: 3" in text          # webpack's real count
    assert "further path(s) found but not printed" in text
