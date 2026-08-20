import { useEffect, useState } from "react";
import { api } from "./api";
import type {
  Health,
  PathsResponse,
  ProjectRow,
  Summary,
  VersionsResponse,
} from "./types";
import { RootList, Section, Versions } from "./components/Panels";
import { PathExplorer } from "./components/PathExplorer";

export default function App() {
  const [summary, setSummary] = useState<Summary>();
  const [projects, setProjects] = useState<ProjectRow[]>();
  const [versions, setVersions] = useState<VersionsResponse>();
  const [health, setHealth] = useState<Health>();
  const [selected, setSelected] = useState<string | null>(null);
  const [paths, setPaths] = useState<PathsResponse>();
  const [selectedPath, setSelectedPath] = useState<number | null>(null);
  const [error, setError] = useState<string>();
  const [pathsError, setPathsError] = useState<string>();

  // Initial load. The first exposed root is opened automatically so the demo
  // lands on something meaningful rather than an empty pane.
  useEffect(() => {
    Promise.all([api.summary(), api.projects(), api.versions(), api.health()])
      .then(([s, p, v, h]) => {
        setSummary(s);
        setProjects(p);
        setVersions(v);
        setHealth(h);
        const hero =
          p.find((r) => r.coord.startsWith("webpack@")) ??
          p.find((r) => r.status === "EXPOSED");
        if (hero) setSelected(hero.coord);
      })
      .catch((e: Error) => setError(e.message));
  }, []);

  // Every root selection triggers a live HydraDB traversal on the server.
  //
  // `setPaths(undefined)` before the request is deliberate: the previous root's
  // result must never linger under a newly selected heading. And a failure sets
  // `pathsError`, never an empty result -- "Analysis unavailable" is a true
  // statement, "0 paths" would be a false clean bill of health.
  useEffect(() => {
    if (!selected) return;
    let stale = false;
    setPaths(undefined);
    setPathsError(undefined);
    setSelectedPath(null);
    api
      .paths(selected)
      .then((p) => { if (!stale) setPaths(p); })
      .catch((e: Error) => { if (!stale) setPathsError(e.message); });
    return () => { stale = true; };
  }, [selected]);

  if (error) {
    return (
      <div className="error">
        <div className="lead">API unreachable</div>
        <h2>Cannot reach the analysis API</h2>
        <p>
          The interface renders results computed by the Python core, so it has
          nothing to show without it.
        </p>
        <pre>{error}</pre>
        <pre>
{`Start everything with:
    bash start_demo.sh

Or individually:
    bash start_hydradb.sh
    uvicorn api.main:app --port 8000
    npm --prefix ui run dev`}
        </pre>
      </div>
    );
  }

  if (!summary || !projects || !versions) {
    return <div className="loading">loading analysis…</div>;
  }

  const bounded = summary.results_bounded;

  return (
    <div className="app">
      <header className="masthead">
        <div className="brand">
          <h1>Supply Chain Blast Radius</h1>
          <span className="tag">
            Dependency-derived exposure: every path from an npm package root to
            a vulnerable resolved version, enumerated by HydraDB traversal.
          </span>
          {/* Health is read once, at load. While a traversal is failing this
              readout is known to be out of date, so it says so rather than
              continuing to assert "verified". */}
          <span className={`hydra${pathsError ? " stale" : ""}`}>
            <i className={`sq${
              pathsError ? " stale" : health?.status === "ok" ? "" : " bad"}`} />
            HydraDB <b>{health?.integrity ?? "unknown"}</b>
            {health
              ? ` · ${health.graph.packages} pkgs · ${health.graph.depends_on} edges`
              : ""}
            {pathsError ? " · checked at load" : ""}
          </span>
        </div>

        <div className="advisory">
          <div className="adv">
            <span className="k">Advisory</span>
            <span className="v">{summary.cve}</span>
          </div>
          <div className="adv">
            <span className="k">GHSA</span>
            <span className="v">{summary.advisory_id}</span>
          </div>
          <div className="adv">
            <span className="k">Affected package</span>
            <span className="v">{summary.affected_package}</span>
          </div>
          <div className="adv">
            <span className="k">Severity</span>
            <span className="v sev">{summary.severity}</span>
          </div>
          <div className="adv wide">
            <span className="k">OSV verdict</span>
            <span className="v">
              {summary.summary} — affects{" "}
              <b>{summary.affected_versions.join(", ")}</b>
            </span>
          </div>
        </div>
      </header>

      <div className="main">
        <aside className="rail">
          <Section
            title="Roots"
            note={pathsError
              ? <span className="stale-note">prior analysis</span>
              : `${summary.roots_total} analysed`}
          >
            {/* These figures were computed at startup. While a live traversal
                is failing they are still on screen, and an unmarked
                "3 paths EXACT" beside "Analysis unavailable" reads as a
                current result. Say which one it is. */}
            {pathsError && (
              <div className="stale-banner">
                The live traversal is failing. Everything below is from the
                analysis performed when the API started — not from a live
                HydraDB traversal, and not necessarily still true.
              </div>
            )}
            <RootList
              projects={projects}
              selected={selected}
              onSelect={setSelected}
            />
            <div className="tally">
              <b>{summary.roots_exposed}</b> exposed ·{" "}
              <b>{summary.roots_not_exposed}</b> not exposed ·{" "}
              <b>{summary.results_exact}</b> exact
              {bounded > 0
                ? ` · ${bounded} lower bound (${summary.bounded_roots.join(", ")})`
                : ""}
            </div>
          </Section>

          <Versions data={versions} />

          <div className="provenance">
            Dependency graphs from deps.dev. Vulnerability rulings from OSV.dev
            (GitHub Advisory Database, CC-BY-4.0). Roots are published npm
            package versions used as dependency-graph roots — not deployed
            applications or repositories.
          </div>
        </aside>

        <main className="stage">
          {pathsError ? (
            <div className="unavailable">
              <div className="lead">Analysis unavailable</div>
              <p>
                HydraDB did not return a traversal for{" "}
                <strong>{selected}</strong>, so there is no result to show. This
                is <em>not</em> a clean result — the exposure of this package is
                unknown until the traversal succeeds.
              </p>
              <pre>{pathsError}</pre>
              <button className="retry" onClick={() => {
                const again = selected;
                setSelected(null);
                setTimeout(() => setSelected(again), 0);
              }}>
                retry traversal
              </button>
            </div>
          ) : paths ? (
            <PathExplorer
              data={paths}
              selectedPath={selectedPath}
              onSelectPath={setSelectedPath}
            />
          ) : (
            <div className="loading">
              {selected
                ? `HydraDB traversal in progress — ${selected}…`
                : "select a root"}
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
