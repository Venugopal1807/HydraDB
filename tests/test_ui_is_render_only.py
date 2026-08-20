"""Requirement: the browser must not be able to compute or alter results.

The backend already guarantees that HydraDB performs the traversal. That
guarantee is worthless if the frontend can quietly recompute, re-layout or
re-count anything on the way to the screen. These are static checks over
`ui/src` and `ui/package.json` -- the frontend equivalent of
`test_no_local_traversal.py`.

They are deliberately narrow: they assert that the values which encode a
security result (`path_count`, `column`, `row`, `path_indices`, `exact`) are
only ever *read* from backend payloads in the UI, never produced by it.
"""

import json
import pathlib
import re

import pytest

UI = pathlib.Path(__file__).resolve().parent.parent / "ui"
SRC = UI / "src"

pytestmark = pytest.mark.skipif(not SRC.exists(), reason="ui/ not present")

SOURCES = sorted(p for p in SRC.rglob("*") if p.suffix in {".ts", ".tsx"})

# Libraries that would let the frontend lay out or traverse a graph itself.
FORBIDDEN_LIBS = {
    "cytoscape", "d3", "d3-hierarchy", "d3-force", "dagre", "dagre-d3",
    "elkjs", "graphlib", "reactflow", "react-flow-renderer", "@xyflow/react",
    "vis-network", "sigma", "graphology", "ngraph", "cola", "webcola",
    "@dagrejs/dagre", "@antv/g6", "vivagraphjs",
}

# Fields that carry a security result or its layout. The UI may read them.
RESULT_FIELDS = ["path_count", "path_indices", "column", "row", "hops",
                 "direct_paths", "transitive_paths"]


def test_there_are_sources_to_check():
    assert SOURCES, "no UI sources found -- this suite would vacuously pass"


def test_runtime_dependencies_are_react_only():
    pkg = json.loads((UI / "package.json").read_text(encoding="utf-8"))
    assert set(pkg["dependencies"]) == {"react", "react-dom"}, (
        "the UI gained a runtime dependency; if it draws graphs, it must not "
        "also be able to compute them")


def test_no_graph_library_anywhere_in_the_frontend():
    pkg = json.loads((UI / "package.json").read_text(encoding="utf-8"))
    declared = set(pkg.get("dependencies", {})) | set(pkg.get("devDependencies", {}))
    assert not (declared & FORBIDDEN_LIBS)

    for path in SOURCES:
        text = path.read_text(encoding="utf-8")
        for lib in FORBIDDEN_LIBS:
            assert f'"{lib}"' not in text and f"'{lib}'" not in text, (
                f"{path.name} references {lib}")


@pytest.mark.parametrize("field", RESULT_FIELDS)
def test_result_fields_are_never_assigned_in_the_ui(field):
    """`x.column` (a read) is fine. `column:` or `column =` (a write) is not.

    types.ts is exempt: it declares the shape of what the backend sends.
    """
    write = re.compile(rf"\b{field}\s*[:=](?!=)")
    for path in SOURCES:
        if path.name == "types.ts":
            continue
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            stripped = line.strip()
            if stripped.startswith("*") or stripped.startswith("//"):
                continue          # prose in a comment is not a computation
            assert not write.search(line), (
                f"{path.name}:{lineno} assigns {field} -- the UI must read "
                f"security results, never produce them:\n    {stripped}")


def test_path_counts_are_rendered_from_the_backend_label():
    """The bounded/exact wording is decided server-side.

    If the UI built its own count string it could print a lower bound as an
    exact number, which is precisely the failure the core was hardened against.
    """
    rendered = "".join(p.read_text(encoding="utf-8") for p in SOURCES
                       if p.name != "types.ts")
    assert "path_count_label" in rendered
    # No interpolation of the raw count next to the word "path". `at least 64`
    # printed as `64 paths` is exactly the regression this guards.
    assert not re.search(r"\{[^}]*path_count(?!_label)[^}]*\}\s*path", rendered)


def test_the_graph_component_only_maps_coordinates_to_pixels():
    """PathGraph may position nodes; it may not decide which nodes exist."""
    text = (SRC / "components" / "PathGraph.tsx").read_text(encoding="utf-8")
    # It reads the layout the backend assigned...
    assert "n.column" in text and "n.row" in text
    # ...and never derives one.
    for banned in ["Math.max(...nodes.map((n) => n.column",
                   "visited", "queue", "stack", "neighbors", "adjacency"]:
        assert banned not in text, f"PathGraph.tsx contains {banned!r}"


def test_a_failed_traversal_never_renders_as_zero_paths():
    """A backend failure must read as 'unknown', not as a clean result.

    The dangerous shape is `catch(() => setPaths({paths: []}))` or any default
    that lets an error path fall through into the normal renderer.
    """
    app = (SRC / "App.tsx").read_text(encoding="utf-8")
    assert "setPathsError" in app, "no distinct error state for a failed traversal"
    assert "Analysis unavailable" in app
    # The error branch must be checked before the success branch.
    assert app.index("pathsError ?") < app.index("paths ?"), (
        "the success renderer is reached before the error is checked")
    # No fabricated empty result on failure.
    assert "setPaths([])" not in app and "paths: []" not in app


def test_selecting_a_root_clears_the_previous_result():
    """Stale paths must never sit under a newly selected heading."""
    app = (SRC / "App.tsx").read_text(encoding="utf-8")
    effect = app.split("api\n      .paths(selected)")[0]
    assert "setPaths(undefined)" in effect, (
        "the previous root's paths are not cleared before the new request")


def test_path_display_cap_does_not_touch_the_count():
    """jest returns 64 paths; the UI folds the list but must not fold the count."""
    explorer = (SRC / "components" / "PathExplorer.tsx").read_text(encoding="utf-8")
    assert "PATHS_SHOWN" in explorer
    assert "data.paths.slice(0, PATHS_SHOWN)" in explorer
    # The header/aside reports the backend label, not the rendered row count.
    assert "path_count_label" in explorer
    assert "shown.length} path" not in explorer
    # The old "64+" phrasing the spec forbids must not come back.
    assert '"+"' not in explorer, "the '64+' phrasing is forbidden"


def test_negative_controls_render_their_own_panel():
    explorer = (SRC / "components" / "PathExplorer.tsx").read_text(encoding="utf-8")
    assert "Negative control" in explorer
    assert "Not exposed" in explorer


def test_no_fetch_outside_the_api_module():
    """All data enters through api.ts, so there is one place to audit."""
    for path in SOURCES:
        if path.name == "api.ts":
            continue
        text = path.read_text(encoding="utf-8")
        assert "fetch(" not in text, f"{path.name} fetches directly"
        assert "XMLHttpRequest" not in text


def test_a_bounded_direct_transitive_split_is_scoped():
    """`0 direct / 64 transitive` under `at least 64 paths` reads as a count.

    `direct_paths` and `transitive_paths` describe the paths HydraDB actually
    returned. For an exact result that is the whole set; for a bounded one it
    is a floor, and printing it bare re-introduces the exact failure the
    backend labels so carefully against. The numbers stay verbatim -- what
    must be present is a branch on `exact` that scopes them.
    """
    explorer = (SRC / "components" / "PathExplorer.tsx").read_text(encoding="utf-8")
    marker = 'className="verdict-split"'
    assert marker in explorer, "the direct/transitive split moved; re-point this test"

    block = explorer.split(marker, 1)[1].split("</div>", 1)[0]
    assert "direct_paths" in block and "transitive_paths" in block, (
        "this is no longer the block that renders the split")
    assert "data.exact" in block, (
        "the direct/transitive split is rendered without checking exactness; "
        "on a lower-bound result it presents a floor as a count")


def test_cached_figures_are_marked_while_a_live_traversal_is_failing():
    """A failed traversal must not leave stale figures reading as current.

    `/api/summary` and `/api/projects` are served from the analysis performed
    at API startup and keep answering 200 after HydraDB goes away, so the rail
    still shows `3 paths EXACT` beside the stage's "Analysis unavailable".
    That contradiction has to be labelled, or the screen claims a live result
    it does not have.
    """
    app = (SRC / "App.tsx").read_text(encoding="utf-8")
    assert "stale-banner" in app, "no marker for cached figures during a failure"

    banner = app.split("stale-banner", 1)[1][:600]
    assert "not from a live" in banner.lower() or "prior" in banner.lower(), (
        "the marker does not say the figures are not live")
    # It has to be tied to the failure state, not always on.
    before = app.split("stale-banner", 1)[0]
    assert "pathsError &&" in before, (
        "the stale marker is not conditional on a failed traversal")
