"""Dependency Blast Radius Intelligence.

Given a vulnerable package version, which real npm package/version roots are
exposed, and through how many independent dependency paths?

The graph traversal that answers the second half of that question is performed
by HydraDB. See `traversal.py` -- it is the only module in this package that
enumerates paths, and it does so exclusively through HydraDB's native
`algo.SPpaths` procedure.
"""

__version__ = "0.1.0"
