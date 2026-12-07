"""`python -m scanner` entry point.

Kept separate from `scanner.main` so the CLI can be driven in-process by tests
without the interpreter's `-m` wrapper.

Two invocation styles are supported:

- ``python -m scanner`` with the skill root on ``sys.path`` (the interpreter
  does this automatically when the cwd is the skill root): the relative
  import below works, and ``_bootstrap`` keeps the package importable even
  if the caller later mutates ``sys.path``.
- Script-style ``python .../scanner/__main__.py`` from any cwd (including the
  repo root): the module then runs without a known parent package, and the
  interpreter puts *this directory* at ``sys.path[0]`` — which would shadow
  stdlib modules named like ours (``types``!). The fallback therefore removes
  this directory from ``sys.path`` first, then heals it with the skill root
  and imports ``scanner.main`` absolutely.
"""
from __future__ import annotations

import sys

try:
    from . import _bootstrap  # noqa: F401  (path self-healing)
    from .main import main
except ImportError:  # script-style: no parent package on sys.path
    from pathlib import Path

    _this_dir = str(Path(__file__).resolve().parent)
    # Undo the script-mode sys.path[0] = <scanner dir>: our module names
    # (types.py) must never shadow stdlib modules of the same name.
    sys.path[:] = [p for p in sys.path if str(Path(p).resolve()) != _this_dir]

    _pkg_parent = str(Path(__file__).resolve().parent.parent)
    if _pkg_parent not in sys.path:
        sys.path.insert(0, _pkg_parent)
    from scanner.main import main  # absolute import; package now importable

if __name__ == "__main__":
    sys.exit(main())
