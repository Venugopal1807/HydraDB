import { useEffect, useRef, useState } from "react";
import type { GraphEdge, GraphNode } from "../types";

/**
 * Renders a layered dependency DAG.
 *
 * This component performs NO graph computation. Every node already carries the
 * `column` and `row` the Python backend assigned, and every edge already
 * carries the indices of the backend-returned paths it belongs to. All this
 * does is turn integers into pixels.
 *
 * Node width and column gap are fitted to the container before any scaling is
 * applied. That ordering matters: the node that matters most -- the vulnerable
 * target -- sits in the rightmost column, and shrinking the boxes keeps the
 * type legible far longer than shrinking the whole drawing does. jest lays out
 * eight columns and used to push the target off the panel entirely.
 */

const PAD = 16;
const RULER_H = 20;
const NODE_H = 38;
const ROW_GAP = 14;
const MIN_NODE_W = 92;
const MAX_NODE_W = 170;
const MIN_GAP = 18;
const MIN_SCALE = 0.7;
// Headroom for the arcs below, and how far they bow.
const ARC_ROOM = 26;
const ARC = NODE_H + 16;

interface Props {
  nodes: GraphNode[];
  edges: GraphEdge[];
  columns: number;
  selectedPath: number | null;
}

const clamp = (v: number, lo: number, hi: number) =>
  Math.min(hi, Math.max(lo, v));

function useContainerWidth() {
  const ref = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver(([entry]) =>
      setWidth(entry.contentRect.width),
    );
    ro.observe(el);
    setWidth(el.clientWidth);
    return () => ro.disconnect();
  }, []);
  return [ref, width] as const;
}

export function PathGraph({ nodes, edges, columns, selectedPath }: Props) {
  const [wrapRef, available] = useContainerWidth();

  if (!nodes.length) return null;

  const at = new Map(nodes.map((n) => [n.coord, n]));
  const lanes = Math.max(...nodes.map((n) => n.row)) + 1;

  // Fit the boxes to the panel, then the drawing to what is left over. The
  // gap target tightens as the graph gets wider, because at eight columns a
  // readable package name is worth more than breathing room between boxes.
  const room = available > 0 ? available : MAX_NODE_W * columns;
  const inner = room - PAD * 2;
  const gapTarget = clamp(52 - columns * 3, MIN_GAP, 44);
  const nodeW = clamp(
    (inner - (columns - 1) * gapTarget) / columns, MIN_NODE_W, MAX_NODE_W);
  const colGap = clamp(
    (inner - columns * nodeW) / Math.max(1, columns - 1), MIN_GAP, gapTarget);

  const naturalW = PAD * 2 + columns * nodeW + (columns - 1) * colGap;
  const naturalH =
    PAD * 2 + RULER_H + ARC_ROOM + lanes * NODE_H + (lanes - 1) * ROW_GAP;

  const scale = clamp(available > 0 ? available / naturalW : 1, MIN_SCALE, 1);
  const clipped = naturalW * scale > room + 1;

  // Pure coordinate mapping. Parameters are named so as not to shadow the
  // backend-assigned `column` / `row` fields these components may only read.
  const x = (colIndex: number) => PAD + colIndex * (nodeW + colGap);
  const y = (rowIndex: number) =>
    PAD + RULER_H + ARC_ROOM + rowIndex * (NODE_H + ROW_GAP);

  const onPath = (indices: number[]) =>
    selectedPath !== null && indices.includes(selectedPath);

  const nameChars = Math.floor((nodeW - 16) / 6.35);
  const versionChars = Math.floor((nodeW - 16) / 5.5);

  return (
    <>
      <div className="graph-wrap" ref={wrapRef}>
        <svg
          width={naturalW * scale}
          height={naturalH * scale}
          viewBox={`0 0 ${naturalW} ${naturalH}`}
          role="img"
          aria-label="Dependency paths from the selected root to the vulnerable package"
        >
          <defs>
            <marker id="ah" viewBox="0 0 8 8" refX="7" refY="4"
                    markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 0 L 8 4 L 0 8 z" fill="#3b4753" />
            </marker>
            <marker id="ah-on" viewBox="0 0 8 8" refX="7" refY="4"
                    markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 0 L 8 4 L 0 8 z" fill="#7c9bbb" />
            </marker>
          </defs>

          {/* Hop-depth scale. The columns already mean distance from the root;
              this says so. */}
          <g className="ruler">
            {Array.from({ length: columns }, (_, i) => (
              <text key={i} x={x(i)} y={11}>
                {i === 0 ? "0 ROOT" : i}
              </text>
            ))}
          </g>
          <line className="ruler-rule"
                x1={PAD} y1={17} x2={naturalW - PAD} y2={17} />

          {edges.map((e) => {
            const a = at.get(e.source);
            const b = at.get(e.target);
            if (!a || !b) return null;

            const x1 = x(a.column) + nodeW;
            const y1 = y(a.row) + NODE_H / 2;
            const x2 = x(b.column);
            const y2 = y(b.row) + NODE_H / 2;
            const mid = x1 + (x2 - x1) / 2;

            // An edge that jumps columns inside one lane would otherwise run
            // straight through every box between its ends -- which is exactly
            // what happened to the root's direct edge to the target, the one
            // edge nobody can afford to miss. Those arc over the top instead.
            const sameLane = a.row - b.row === 0;
            const arced = sameLane && b.column - a.column > 1;
            const d = arced
              ? `M ${x1} ${y1} Q ${mid} ${y1 - ARC}, ${x2} ${y2}`
              : `M ${x1} ${y1} C ${mid} ${y1}, ${mid} ${y2}, ${x2} ${y2}`;

            const active = onPath(e.path_indices);
            // A root edge landing straight on the target is the direct
            // dependency. Both flags come from the backend; this only styles
            // them -- and labels the edge in place, so the drawing needs no
            // colour key underneath it.
            const direct = a.is_root && b.is_target;
            const cls = [
              "gedge",
              direct ? "direct" : "",
              active ? "on" : selectedPath !== null ? "dim" : "",
            ].filter(Boolean).join(" ");
            return (
              <g key={`${e.source}->${e.target}`}>
                <path className={cls} d={d}
                      markerEnd={active ? "url(#ah-on)" : "url(#ah)"} />
                {direct && (
                  <text className={`gedge-label${active ? " on"
                                    : selectedPath !== null ? " dim" : ""}`}
                        x={mid} y={(arced ? y1 - ARC / 2 : Math.min(y1, y2)) - 6}>
                    DIRECT DEPENDENCY
                  </text>
                )}
              </g>
            );
          })}

          {nodes.map((n) => {
            const active = onPath(n.path_indices);
            const cls = [
              "gnode",
              n.is_root ? "root" : "",
              n.is_target ? "target" : "",
              active ? "on" : selectedPath !== null ? "dim" : "",
            ].filter(Boolean).join(" ");

            return (
              <g key={n.coord} className={cls}
                 transform={`translate(${x(n.column)},${y(n.row)})`}>
                <title>{n.coord}</title>
                {n.is_target && (
                  <text className="flag" x={0} y={-5}>VULNERABLE</text>
                )}
                <rect width={nodeW} height={NODE_H} />
                <text className="nm" x={9} y={16} fontSize={11}>
                  {truncate(n.name, nameChars)}
                </text>
                <text className="vs" x={9} y={29} fontSize={9.5}>
                  {truncate(n.version, versionChars)}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
      {clipped && (
        <div className="graph-hint">
          the graph is wider than the panel — scroll sideways to follow it
        </div>
      )}
    </>
  );
}

function truncate(s: string, n: number) {
  return s.length <= n ? s : s.slice(0, Math.max(1, n - 1)) + "…";
}
