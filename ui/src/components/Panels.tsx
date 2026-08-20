import type { ProjectRow, VersionsResponse } from "../types";

/** A titled region of the console. A rule and a label, not a card. */
export function Section({ title, note, children }: {
  title: string; note?: React.ReactNode; children: React.ReactNode;
}) {
  return (
    <section className="sect">
      <header className="sect-head">
        <span className="sect-title">{title}</span>
        {note ? <span className="sect-note">{note}</span> : null}
      </header>
      {children}
    </section>
  );
}

/* ------------------------------------------------------------------ roots */

/**
 * The analysed roots, as an alignment table.
 *
 * Identifier on the left edge, verdict on the right edge, evidence on the
 * second line. Reading straight down the right-hand column answers "what is
 * exposed" without reading a single word of prose.
 */
export function RootList({ projects, selected, onSelect }: {
  projects: ProjectRow[];
  selected: string | null;
  onSelect: (coord: string) => void;
}) {
  return (
    <div className="roots">
      {projects.map((p) => {
        const exposed = p.status === "EXPOSED";
        return (
          <button
            key={p.coord}
            className={`root${selected === p.coord ? " selected" : ""}`}
            onClick={() => onSelect(p.coord)}
            aria-pressed={selected === p.coord}
          >
            <span className="root-coord">{p.coord}</span>
            <span className={`root-state ${exposed ? "exposed" : "clean"}`}>
              {p.status}
            </span>
            {/* Rendered from the backend label, so a bound keeps its wording. */}
            <span className="root-count">{p.path_count_label}</span>
            <span className={`root-conf${p.exact ? "" : " bounded"}`}>
              {p.confidence}
            </span>
          </button>
        );
      })}
    </div>
  );
}

/* --------------------------------------------------------------- versions */

/**
 * Both resolved versions of the advisory's package, side by side.
 *
 * This is the evidence that exposure keys on the resolved version rather than
 * the package name, so the two rulings are set against the same column edge.
 */
export function Versions({ data }: { data: VersionsResponse }) {
  return (
    <Section title="Resolved versions" note="OSV.dev ruling">
      <div className="vers">
        {data.versions.map((v) => {
          const vulnerable = v.status === "VULNERABLE";
          return (
            <div className={`ver ${vulnerable ? "vulnerable" : "fixed"}`} key={v.coord}>
              <span className="ver-coord">{v.coord}</span>
              <span className={`ver-state ${vulnerable ? "vulnerable" : "fixed"}`}>
                {v.status}
              </span>
            </div>
          );
        })}
      </div>
      <div className="note">
        Both versions of <code>{data.package}</code> are present in the analysed
        graphs. Exposure keys on the <strong>resolved package version</strong>,
        not the package name — the ruling for each exact version comes from
        OSV.dev.
      </div>
    </Section>
  );
}
