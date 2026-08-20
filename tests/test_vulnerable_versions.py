"""Requirement 1: vulnerable versions are represented correctly.

The claim under test is narrow and important: the graph marks as affected
exactly the versions OSV says are affected -- no more (we do not over-report by
package name) and no fewer.
"""

import json

import pytest

from blastradius import fleet, model, store


def test_advisory_is_the_cve_we_claim():
    advisory = json.loads(
        (fleet.OSV_DIR / f"{fleet.ADVISORY_ID}.json").read_text(encoding="utf-8"))
    assert advisory["id"] == fleet.ADVISORY_ID
    assert fleet.CVE_ID in advisory["aliases"], (
        f"{fleet.ADVISORY_ID} must actually alias {fleet.CVE_ID}")


def test_advisory_carries_an_npm_package_coordinate():
    """Without one there is nothing to join a dependency graph to.

    This is exactly the property CVE-2024-3094 lacked, which is why it is not
    the subject of this analysis.
    """
    from blastradius.fetch import affected_package_names

    advisory = json.loads(
        (fleet.OSV_DIR / f"{fleet.ADVISORY_ID}.json").read_text(encoding="utf-8"))
    assert affected_package_names(advisory) == {"micromatch"}


def test_affected_set_is_exactly_what_osv_returned(graph):
    """We record OSV's verdict; we never evaluate the version range ourselves."""
    verdicts = json.loads(
        (fleet.OSV_DIR / "querybatch.json").read_text(encoding="utf-8"))["verdicts"]

    osv_says_affected = {c for c, v in verdicts.items()
                         if v["affected_by_advisory"]}
    assert graph.affects == osv_says_affected
    assert graph.affects == {"micromatch@3.1.10"}


def test_fixed_version_present_and_not_flagged(graph):
    """micromatch@4.0.8 is the fixed version and is really in the fleet.

    It is the discriminator that proves the analysis keys on the exact resolved
    version rather than the package name.
    """
    assert "micromatch@4.0.8" in graph.packages
    assert "micromatch@4.0.8" not in graph.affects


def test_versions_are_distinct_nodes(graph):
    """One package version = one node. This is the schema decision that makes
    version differentiation possible at all."""
    vulnerable = graph.packages["micromatch@3.1.10"]
    fixed = graph.packages["micromatch@4.0.8"]
    assert vulnerable.id != fixed.id
    assert vulnerable.name == fixed.name == "micromatch"


def test_hydradb_holds_the_same_affected_set(sess):
    """Read it back out of the database, not out of the model object."""
    affected = store.affected_versions(sess, fleet.CVE_ID)
    assert [a["coord"] for a in affected] == ["micromatch@3.1.10"]
    assert affected[0]["name"] == "micromatch"
    assert affected[0]["version"] == "3.1.10"


def test_ingest_refuses_an_advisory_that_affects_nothing(monkeypatch, tmp_path):
    """A CVE with no affected version in the fleet must fail loudly rather than
    silently reporting a clean fleet."""
    verdicts = json.loads(
        (fleet.OSV_DIR / "querybatch.json").read_text(encoding="utf-8"))
    for v in verdicts["verdicts"].values():
        v["affected_by_advisory"] = False

    osv_dir = tmp_path / "osv"
    osv_dir.mkdir()
    (osv_dir / "querybatch.json").write_text(json.dumps(verdicts))
    (osv_dir / f"{fleet.ADVISORY_ID}.json").write_text(
        (fleet.OSV_DIR / f"{fleet.ADVISORY_ID}.json").read_text(encoding="utf-8"))
    monkeypatch.setattr(fleet, "OSV_DIR", osv_dir)

    with pytest.raises(ValueError, match="affects no version"):
        model.load_graph()
