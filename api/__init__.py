"""HTTP adapter over the existing blastradius core.

This package contains no analysis. It calls `blastradius.model`,
`blastradius.store`, `blastradius.analyze` and `blastradius.traversal`, and
reshapes what they return into JSON. Every number the UI displays is computed
by the core; every dependency path is enumerated by HydraDB.
"""
