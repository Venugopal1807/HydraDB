"""B2: a version with no OSV ruling is UNKNOWN, never "not affected".

`_load_vulnerability` used to iterate the verdict file and mark whatever it
found as affected. A version present in the dependency graph but absent from
the verdict file simply never came up -- so it silently defaulted to safe.

That turns a stale fixture into a false negative, which is the one failure mode
a vulnerability tool must not have. The real dataset is never modified here;
every test builds a doctored copy in a tmp directory.
"""

import json
import shutil

import pytest

from blastradius import fleet, model


@pytest.fixture
def osv_dir(tmp_path, monkeypatch):
    """A writable copy of the real OSV fixtures, swapped in for one test."""
    target = tmp_path / "osv"
    shutil.copytree(fleet.OSV_DIR, target)
    monkeypatch.setattr(fleet, "OSV_DIR", target)
    return target


def _verdicts(osv_dir):
    return json.loads((osv_dir / "querybatch.json").read_text(encoding="utf-8"))


def _save(osv_dir, payload):
    (osv_dir / "querybatch.json").write_text(json.dumps(payload), encoding="utf-8")


def test_baseline_copy_still_loads(osv_dir):
    """The doctoring, not the copying, must be what breaks the later tests."""
    graph = model.load_graph()
    assert graph.affects == {"micromatch@3.1.10"}


def test_missing_verdict_for_the_vulnerable_version_fails_loudly(osv_dir):
    payload = _verdicts(osv_dir)
    del payload["verdicts"]["micromatch@3.1.10"]
    _save(osv_dir, payload)

    with pytest.raises(model.MissingVerdict) as exc:
        model.load_graph()
    assert "micromatch@3.1.10" in str(exc.value)
    assert "UNKNOWN" in str(exc.value)


def test_missing_verdict_for_the_fixed_version_also_fails(osv_dir):
    """Removing the *clean* verdict must fail too.

    Otherwise "no ruling" is indistinguishable from "ruled not affected", which
    is exactly the confusion being removed.
    """
    payload = _verdicts(osv_dir)
    del payload["verdicts"]["micromatch@4.0.8"]
    _save(osv_dir, payload)

    with pytest.raises(model.MissingVerdict) as exc:
        model.load_graph()
    assert "micromatch@4.0.8" in str(exc.value)


def test_a_missing_verdict_never_becomes_not_affected(osv_dir):
    """The dangerous path, stated directly: it must raise, not return a graph
    in which the unruled version is quietly absent from `affects`."""
    payload = _verdicts(osv_dir)
    del payload["verdicts"]["micromatch@3.1.10"]
    _save(osv_dir, payload)

    try:
        graph = model.load_graph()
    except model.MissingVerdict:
        return  # correct
    pytest.fail(
        "load_graph() returned a graph with micromatch@3.1.10 unruled; "
        f"affects={graph.affects}. An unchecked version was treated as safe.")


def test_all_verdicts_present_is_the_normal_case(osv_dir):
    """Every micromatch version in the graph is ruled on by the real fixture."""
    graph = model.load_graph()
    advisory = json.loads(
        (osv_dir / f"{fleet.ADVISORY_ID}.json").read_text(encoding="utf-8"))
    named = model.affected_package_names(advisory)
    verdicts = _verdicts(osv_dir)["verdicts"]

    in_graph = {c for c, p in graph.packages.items() if p.name in named}
    assert in_graph == {"micromatch@3.1.10", "micromatch@4.0.8"}
    assert in_graph <= set(verdicts)


def test_guard_covers_versions_the_fetch_never_saw(osv_dir):
    """Simulate the real staleness hazard: the graph gains a version that the
    cached verdict file predates."""
    payload = _verdicts(osv_dir)
    payload["verdicts"] = {k: v for k, v in payload["verdicts"].items()
                           if k != "micromatch@4.0.8"}
    _save(osv_dir, payload)

    with pytest.raises(model.MissingVerdict, match="fetch"):
        model.load_graph()
