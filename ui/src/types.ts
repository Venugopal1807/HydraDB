// Shapes returned by the Python API. Everything here is computed by the
// backend; nothing in this app derives reachability, path counts or layout.

export interface Summary {
  cve: string;
  advisory_id: string;
  summary: string;
  severity: string;
  affected_package: string | null;
  affected_versions: string[];
  roots_total: number;
  roots_exposed: number;
  roots_not_exposed: number;
  paths_total: number;
  paths_total_is_lower_bound: boolean;
  results_exact: number;
  results_bounded: number;
  bounded_roots: string[];
  max_len: number;
  path_count: number;
  engine_max_len: number;
  sources: Record<string, string>;
}

export interface ProjectRow {
  coord: string;
  name: string;
  version: string;
  status: "EXPOSED" | "NOT EXPOSED";
  exact: boolean;
  confidence: "EXACT" | "LOWER BOUND";
  path_count: number;
  /** Pre-rendered by the backend so a bounded count can never be printed bare. */
  path_count_label: string;
  bound_reasons: string[];
  affected_versions: string[];
  direct_paths: number;
  transitive_paths: number;
  chokepoints: string[];
}

export interface Hop {
  coord: string;
  name: string;
  version: string;
  index: number;
  is_root: boolean;
  is_target: boolean;
}

export interface PathRow {
  index: number;
  hops: number;
  is_direct: boolean;
  nodes: Hop[];
  target: string;
}

export interface GraphNode {
  coord: string;
  name: string;
  version: string;
  /** Layout assigned by the backend. */
  column: number;
  row: number;
  is_root: boolean;
  is_target: boolean;
  path_indices: number[];
}

export interface GraphEdge {
  source: string;
  target: string;
  path_indices: number[];
}

export interface PathsResponse extends ProjectRow {
  paths: PathRow[];
  graph: { nodes: GraphNode[]; edges: GraphEdge[]; columns: number; rows: number };
  traversal: {
    procedure: string;
    max_len: number;
    path_count: number;
    engine_max_len: number;
    live: boolean;
  };
}

export interface VersionRow {
  coord: string;
  name: string;
  version: string;
  status: "VULNERABLE" | "FIXED";
  ruled_by: string;
}

export interface VersionsResponse {
  package: string | null;
  advisory_id: string;
  versions: VersionRow[];
}

export interface Health {
  status: string;
  hydradb_uri: string;
  graph: Record<string, number>;
  expected: Record<string, number>;
  integrity: string;
}
