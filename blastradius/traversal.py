"""The graph traversal. This is the only module in the package that performs one.

Every dependency path reported by this product is enumerated by HydraDB's
native `algo.SPpaths` procedure. There is no NetworkX, no recursive descent, no
in-memory adjacency map, and no recursive CTE anywhere in this package -- the
application hands HydraDB a source id and a target id and receives whole paths
back.

Two HydraDB facts make that workable:

  * a reverse variable-length `MATCH` is rejected ("variable-length MATCH
    requires a fixed source id"), so reachability goes through the path
    procedure rather than a pattern;
  * the returned path objects carry node properties, so the human-readable
    coordinate on every hop comes out of the database too, not from an
    application-side id->name table.

EXACTNESS
---------
`algo.SPpaths` is bounded twice over, and *both* bounds can hide paths:

  `pathCount`  caps how many paths come back. Easy to detect: the result is
               full.
  `maxLen`     caps hop count. Hard to detect, and the naive check is wrong.
               "Did any returned path use the full hop budget?" is unsound: a
               graph with paths of 2 and 10 hops searched at maxLen=8 returns
               only the 2-hop path, so nothing reaches the budget even though a
               path was cut off.

So a result is only called exact when that has been *established*, by
re-running the search at `ENGINE_MAX_LEN` -- the deepest HydraDB will go -- and
confirming the answer does not grow. `PathSet.exact` therefore means:

    this is the complete set of paths of at most ENGINE_MAX_LEN hops,

which is the strongest claim the engine permits. Anything else is a lower
bound and says so. Nothing downstream may present a non-exact count as a count.
"""

from dataclasses import dataclass

from . import fleet

SPPATHS = (
    "CALL algo.SPpaths({sourceNode: $source, targetNode: $target, "
    "relTypes: ['DEPENDS_ON'], relDirection: 'outgoing', "
    "maxLen: $max_len, pathCount: $path_count}) YIELD path RETURN path")

# HydraDB admission control rejects anything deeper:
#   "native_path_max_len rejected by admission control: actual 17 exceeds limit 16"
# This is the hard ceiling on any exactness claim we can make.
ENGINE_MAX_LEN = 16


@dataclass(frozen=True)
class Path:
    """One dependency path, exactly as HydraDB returned it."""
    coords: tuple   # ('webpack@4.46.0', ..., 'micromatch@3.1.10')
    node_ids: tuple

    @property
    def hops(self) -> int:
        return len(self.coords) - 1

    @property
    def is_direct(self) -> bool:
        return self.hops == 1

    def render(self, sep=" -> ") -> str:
        return sep.join(self.coords)


@dataclass(frozen=True)
class PathSet:
    """Paths from one source to one target, and what is known about their bounds.

    `complete_to` is the hop depth this result has been *proven* complete to.
    Zero means nothing was proven and the count is a lower bound.
    """
    source: str
    target: str
    paths: tuple
    max_len: int
    path_count: int
    complete_to: int = 0

    def __len__(self):
        return len(self.paths)

    @property
    def hit_path_count(self) -> bool:
        """The enumeration bound was reached; there are at least this many."""
        return len(self.paths) >= self.path_count

    @property
    def reached_max_len(self) -> bool:
        """A returned path used the entire hop budget."""
        return any(p.hops >= self.max_len for p in self.paths)

    @property
    def exact(self) -> bool:
        """True only when this is provably every path within the engine's reach."""
        return self.complete_to >= ENGINE_MAX_LEN

    @property
    def bounded(self) -> bool:
        return not self.exact

    @property
    def bound_reason(self) -> str:
        """Why the count is a lower bound. Empty string when it is exact."""
        if self.exact:
            return ""
        reasons = []
        if self.hit_path_count:
            reasons.append(f"enumeration bound reached (pathCount={self.path_count})")
        if self.reached_max_len:
            reasons.append(f"a path used the full hop budget (maxLen={self.max_len})")
        if not reasons:
            reasons.append(
                f"deeper search to {ENGINE_MAX_LEN} hops found more paths")
        return "; ".join(reasons)


def paths_between(sess, source_id: int, target_id: int,
                  max_len: int = fleet.MAX_PATH_LEN,
                  path_count: int = fleet.MAX_PATH_COUNT) -> tuple:
    """Ask HydraDB to enumerate DEPENDS_ON paths from `source_id` to `target_id`.

    The application contributes two integers and reads back whole paths. It
    does not decide which edges to follow, in what order, or when to stop.
    """
    if max_len > ENGINE_MAX_LEN:
        raise ValueError(
            f"max_len={max_len} exceeds HydraDB's admission limit of "
            f"{ENGINE_MAX_LEN}; the engine rejects deeper traversals")

    found = []
    for record in sess.run(SPPATHS, source=source_id, target=target_id,
                           max_len=max_len, path_count=path_count):
        nodes = record["path"].nodes
        found.append(Path(
            coords=tuple(n["coord"] for n in nodes),
            node_ids=tuple(int(n.element_id) for n in nodes)))

    # Ordering is presentation, not traversal: shortest first, then
    # alphabetically, so the direct dependency leads and runs are reproducible.
    found.sort(key=lambda p: (p.hops, p.coords))
    return tuple(found)


def exposure_paths(sess, project, affected,
                   max_len: int = fleet.MAX_PATH_LEN,
                   path_count: int = fleet.MAX_PATH_COUNT) -> PathSet:
    """All paths from one project to one affected version, with exactness settled.

    When the shallow search looks complete, a second search at `ENGINE_MAX_LEN`
    confirms it. That confirmation is what licenses the word "exact"; without
    it the count is reported as a lower bound. The extra query is skipped
    whenever the result is already known to be bounded, which is the expensive
    case anyway.
    """
    paths = paths_between(sess, project["id"], affected["id"],
                          max_len=max_len, path_count=path_count)

    def result(complete_to):
        return PathSet(source=project["coord"], target=affected["coord"],
                       paths=paths, max_len=max_len, path_count=path_count,
                       complete_to=complete_to)

    # The enumeration bound truncates regardless of depth. Nothing to confirm.
    if len(paths) >= path_count:
        return result(0)

    if max_len >= ENGINE_MAX_LEN:
        # Searched as deep as the engine allows. Complete unless a path used
        # the full budget, in which case deeper paths may exist unreachably.
        return result(0 if any(p.hops >= max_len for p in paths)
                      else ENGINE_MAX_LEN)

    deeper = paths_between(sess, project["id"], affected["id"],
                           max_len=ENGINE_MAX_LEN, path_count=path_count)
    if len(deeper) >= path_count:
        return result(0)                      # the deep search itself truncated
    if len(deeper) != len(paths):
        return result(0)                      # maxLen really was hiding paths
    if any(p.hops >= ENGINE_MAX_LEN for p in deeper):
        return result(0)                      # even the deep search hit its wall
    return result(ENGINE_MAX_LEN)
