import { useEffect, useState } from "react";
import type { Hop, PathsResponse } from "../types";
import { Section } from "./Panels";
import { PathGraph } from "./PathGraph";

// How many paths to draw before folding the rest away. jest returns 64, which
// made the page four thousand pixels tall and buried everything else. This is
// a display cap only -- it never touches the count, which comes from the
// backend as `path_count_label`.
const PATHS_SHOWN = 12;

interface Props {
  data: PathsResponse;
  selectedPath: number | null;
  onSelectPath: (index: number | null) => void;
}

export function PathExplorer({ data, selectedPath, onSelectPath }: Props) {
  const exposed = data.status === "EXPOSED";
  const [showAll, setShowAll] = useState(false);

  // Collapse again when a different root is selected.
  useEffect(() => setShowAll(false), [data.coord]);

  const shown = showAll ? data.paths : data.paths.slice(0, PATHS_SHOWN);
  const hidden = data.paths.length - shown.length;

  return (
    <>
      {/* ------------------------------------------------------ verdict */}
      <div className="verdict">
        <div>
          <h2 className="verdict-coord">{data.coord}</h2>
          <div className="verdict-sub">
            npm package version · dependency-graph root
          </div>

          {/* Printed verbatim from the backend label so a bounded count can
              never lose its "at least". */}
          <div className={`verdict-count${exposed ? "" : " clean"}`}>
            {data.path_count_label}
          </div>
          <div className="verdict-to">
            {exposed
              ? `→ ${data.affected_versions.join(", ")}`
              : "no path reaches an affected version"}
          </div>
          {/* The split describes the paths HydraDB returned. When the count is
              a lower bound that is not the whole set, and an unqualified
              "64 transitive" beside "at least 64 paths" reads as a count.
              Both numbers stay verbatim; the scope is stated instead. */}
          {exposed && (
            <div className="verdict-split">
              {data.direct_paths} direct · {data.transitive_paths} transitive
              {data.exact ? null : (
                <span className="scope"> among the returned paths only</span>
              )}
            </div>
          )}
        </div>

        <div className="verdict-right">
          <span className={`state ${exposed ? "exposed" : "clean"}`}>
            {data.status}
          </span>
          <span className="conf">
            <span className={`conf-label${data.exact ? "" : " bounded"}`}>
              {data.confidence}
            </span>
            <span className="conf-note">
              {data.exact
                ? `enumeration confirmed complete to ${data.traversal.engine_max_len} hops`
                : "paths beyond the bound were not examined"}
            </span>
          </span>
        </div>
      </div>

      {/* ----------------------------------------------------- findings */}
      {(exposed || !data.exact) && (
        <Findings data={data} />
      )}

      {/* --------------------------------------------- negative control */}
      {!exposed && (
        <Section title="Negative control">
          <div className="neg">
            <div className="lead">Not exposed</div>
            <code>{data.coord}</code> does not depend on an affected version of
            micromatch at any depth HydraDB can search
            ({data.traversal.engine_max_len} hops). This is a property of the
            real dependency data, not an artefact of the traversal bound — the
            vulnerable version appears nowhere in this package's graph.
          </div>
        </Section>
      )}

      {exposed && (
        <>
          {/* --------------------------------------------------- graph */}
          <Section
            title="Dependency paths"
            note={
              selectedPath !== null
                ? `path ${selectedPath + 1} isolated · click again to clear`
                : "columns are hop depth · select a path to isolate it"
            }
          >
            <PathGraph
              nodes={data.graph.nodes}
              edges={data.graph.edges}
              columns={data.graph.columns}
              selectedPath={selectedPath}
            />
          </Section>

          {/* ----------------------------------------------- path list */}
          <Section title="Path enumeration" note={data.path_count_label}>
            <div className="paths">
              {shown.map((p) => {
                const open = selectedPath === p.index;
                return (
                  <button
                    key={p.index}
                    className={`path-row${open ? " selected" : ""}`}
                    onClick={() => onSelectPath(open ? null : p.index)}
                    aria-pressed={open}
                  >
                    <span className="path-idx">
                      {String(p.index + 1).padStart(2, "0")}
                    </span>
                    <span className={`path-kind${p.is_direct ? " direct" : ""}`}>
                      {p.is_direct ? "Direct" : "Transitive"}
                      <span className="hops">
                        {p.hops} hop{p.hops === 1 ? "" : "s"}
                      </span>
                    </span>
                    {open ? (
                      <Tree nodes={p.nodes} />
                    ) : (
                      <span className="path-chain">
                        {p.nodes.map((n, i) => (
                          <span key={n.coord + i}>
                            {i > 0 && <span className="sep">›</span>}
                            <span
                              className={
                                n.is_target
                                  ? "vuln"
                                  : n.is_root
                                  ? "root-node"
                                  : undefined
                              }
                            >
                              {n.coord}
                            </span>
                          </span>
                        ))}
                      </span>
                    )}
                  </button>
                );
              })}

              {hidden > 0 && (
                <button className="more" onClick={() => setShowAll(true)}>
                  show the remaining {hidden} returned path
                  {hidden === 1 ? "" : "s"}
                </button>
              )}
              {showAll && data.paths.length > PATHS_SHOWN && (
                <button className="more" onClick={() => setShowAll(false)}>
                  collapse to the first {PATHS_SHOWN}
                </button>
              )}
            </div>
          </Section>
        </>
      )}

      <div className="footnote">
        Traversal: HydraDB <code>{data.traversal.procedure}</code>, maxLen={" "}
        <code>{data.traversal.max_len}</code>, pathCount={" "}
        <code>{data.traversal.path_count}</code>. Selecting a root issues a live
        traversal against HydraDB; this interface performs no graph computation
        of its own. <code>EXACT</code> means confirmed complete to{" "}
        {data.traversal.engine_max_len} hops, HydraDB's maximum depth.
      </div>
    </>
  );
}

/* ----------------------------------------------------------------- findings */

/**
 * What the enumeration implies, as annotations on the verdict above.
 *
 * Aligned label column, hairline rows — these qualify one result, so they are
 * not four more panels.
 */
function Findings({ data }: { data: PathsResponse }) {
  const rows: React.ReactNode[] = [];

  if (data.direct_paths > 0 && data.transitive_paths > 0) {
    rows.push(
      <div className="finding alert" key="upgrade">
        <span className="finding-k">Upgrade</span>
        <span className="finding-v">
          <strong>A direct dependency upgrade is not sufficient.</strong>{" "}
          Bumping the direct dependency closes {data.direct_paths} of{" "}
          {data.path_count_label}. {data.transitive_paths} transitive path
          {data.transitive_paths === 1 ? "" : "s"} would remain open.
        </span>
      </div>,
    );
  }

  if (data.chokepoints.length > 0) {
    rows.push(
      <div className="finding" key="choke">
        <span className="finding-k">Chokepoint</span>
        <span className="finding-v">
          Every returned path runs through{" "}
          <strong>{data.chokepoints.join(", ")}</strong>.
          {data.exact
            ? " One upgrade closes all of them."
            : " Paths beyond the bound were not examined, so this is not a guarantee."}
        </span>
      </div>,
    );
  }

  if (!data.exact && data.bound_reasons.length > 0) {
    rows.push(
      <div className="finding bound" key="bound">
        <span className="finding-k">Lower bound</span>
        <span className="finding-v">
          This count is a <strong>lower bound</strong>, not a path count.
          Bounded by: {data.bound_reasons.join("; ")}.
        </span>
      </div>,
    );
  }

  if (!rows.length) return null;

  return (
    <Section title="Findings">
      <div className="findings">{rows}</div>
    </Section>
  );
}

/* --------------------------------------------------------------------- tree */

/**
 * The selected path, opened into its hop hierarchy.
 *
 * The list stays dense one-line chains; only the path under inspection pays
 * the vertical cost of indentation.
 */
function Tree({ nodes }: { nodes: Hop[] }) {
  return (
    <span className="path-tree">
      {nodes.map((n, i) => (
        <span className="hop" key={n.coord + i}>
          {i > 0 && (
            <span className="stem">
              {" ".repeat(2 + (i - 1) * 5)}
              └──{" "}
            </span>
          )}
          <span
            className={n.is_target ? "vuln" : n.is_root ? "root-node" : undefined}
          >
            {n.coord}
          </span>
          {n.is_target ? <span className="vuln">  ← VULNERABLE</span> : null}
        </span>
      ))}
    </span>
  );
}
