import type {
  Health,
  PathsResponse,
  ProjectRow,
  Summary,
  VersionsResponse,
} from "./types";

async function get<T>(path: string): Promise<T> {
  const res = await fetch(path, { headers: { Accept: "application/json" } });
  if (!res.ok) {
    throw new Error(
      `${path} -> ${res.status} ${res.statusText}. Is the API running ` +
        `(uvicorn api.main:app) and HydraDB up?`,
    );
  }
  return (await res.json()) as T;
}

export const api = {
  health: () => get<Health>("/api/health"),
  summary: () => get<Summary>("/api/summary"),
  projects: () => get<ProjectRow[]>("/api/projects"),
  versions: () => get<VersionsResponse>("/api/versions"),
  /** Each call triggers a live HydraDB traversal on the server. */
  paths: (coord: string) =>
    get<PathsResponse>(`/api/projects/${encodeURIComponent(coord)}/paths`),
};
