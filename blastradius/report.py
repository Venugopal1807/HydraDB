"""Render a BlastRadius as text. Formatting only."""

from . import analyze, fleet, traversal

RULE = "=" * 72
THIN = "-" * 72

# Display cap only. It never changes the reported path count -- when it bites,
# the line says so and gives the full count.
MAX_PATHS_SHOWN = 12


def render(radius, hero=fleet.HERO_PROJECT, show_all=True,
           max_paths_shown=MAX_PATHS_SHOWN) -> str:
    out = []
    w = out.append

    w(RULE)
    w(radius.cve)
    w(RULE)
    w(f"Advisory:  {radius.advisory_id}  ({radius.severity})")
    if radius.summary:
        w(f"Summary:   {radius.summary}")
    for a in radius.affected:
        w(f"Affected package: {a['name']}")
        w(f"Affected version: {a['version']}")
    w("")
    w("Scanned: real npm package/version roots. Each is a published package "
      "version whose")
    w("resolved dependency graph came from deps.dev -- not a deployed "
      "application or repo.")
    w("")

    hero_coord = fleet.coord(*hero)
    ordered = [radius.for_project(hero_coord)]
    if show_all:
        ordered += [e for e in radius.exposures
                    if e.project["coord"] != hero_coord]

    for exposure in ordered:
        w(_render_project(exposure, max_paths_shown))

    w(RULE)
    w(f"Scanned {len(radius.exposures)} npm package/version root(s)  |  "
      f"{len(radius.exposed)} EXPOSED  |  "
      f"{len(radius.not_exposed)} NOT EXPOSED  |  "
      f"{radius.total_paths} exposure path(s) total")
    w(f"Traversal: HydraDB algo.SPpaths, maxLen={radius.max_len}, "
      f"pathCount={radius.path_count} per project/version pair.")
    if radius.exact:
        w(f"All counts above are exact: every traversal was confirmed complete "
          f"to {traversal.ENGINE_MAX_LEN} hops, HydraDB's maximum depth.")
    else:
        bounded = [e.project["coord"] for e in radius.exposures if not e.exact]
        w(f"Exact for every project except {', '.join(bounded)}, whose counts "
          f"are lower bounds. 'Exact' means confirmed complete to "
          f"{traversal.ENGINE_MAX_LEN} hops, HydraDB's maximum depth.")
    w(RULE)
    return "\n".join(out)


def _render_project(exposure, max_paths_shown=MAX_PATHS_SHOWN) -> str:
    out = []
    w = out.append

    w(THIN)
    w(exposure.project["coord"])
    w(f"Status: {exposure.status}")

    if exposure.status == analyze.NOT_EXPOSED:
        if exposure.exact:
            w("Exposure paths: 0  (exact)")
            w(f"No DEPENDS_ON path reaches an affected version within "
              f"{traversal.ENGINE_MAX_LEN} hops, HydraDB's maximum depth.")
        else:
            w("Exposure paths: 0  (NOT EXACT -- traversal was cut off)")
            w(f"Bounded by: {'; '.join(exposure.bound_reasons)}.")
            w("A path may exist beyond the bound. This is not a clean result.")
        w("")
        return "\n".join(out)

    if exposure.exact:
        w(f"Exposure paths: {exposure.path_count}  (exact)")
    else:
        w(f"Exposure paths: at least {exposure.path_count}  "
          f"(LOWER BOUND -- not an exact count)")
        w(f"Bounded by: {'; '.join(exposure.bound_reasons)}.")
    w(f"Reaches: {', '.join(exposure.affected_versions)}")
    w("")

    shown = exposure.paths[:max_paths_shown]
    for i, path in enumerate(shown, 1):
        tag = "  [direct dependency]" if path.is_direct else ""
        w(f"Path {i}:{tag}")
        w(f"  {path.render()}")
    hidden = exposure.path_count - len(shown)
    if hidden:
        w(f"... {hidden} further path(s) found but not printed "
          f"(display cap {max_paths_shown}).")
    w("")

    direct = len(exposure.direct_paths)
    transitive = exposure.path_count - direct
    if direct and transitive:
        w(f"Bumping the direct dependency closes {direct} of "
          f"{exposure.path_count} path(s); {transitive} transitive path(s) "
          f"would remain open.")
    # A chokepoint claim is only as complete as the path set it was computed
    # over. Over a bounded set, a path beyond the bound may miss the
    # chokepoint, so the claim is scoped to what was actually returned.
    scope = (f"all {exposure.path_count}" if exposure.exact
             else f"the {exposure.path_count} path(s) returned")
    if exposure.chokepoints:
        w(f"Chokepoint: every path runs through "
          f"{', '.join(exposure.chokepoints)} -- one upgrade closes {scope}.")
        if not exposure.exact:
            w("Paths beyond the bound were not examined, so this is not a "
              "guarantee for the project as a whole.")
    elif exposure.path_count > 1:
        w(f"No single chokepoint: {scope} are independent and must each be "
          f"closed.")
    w("")
    return "\n".join(out)
