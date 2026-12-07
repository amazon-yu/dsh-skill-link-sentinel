"""`python -m scanner` and script-style entry point.

One code path for both invocation styles:

- ``python -m scanner`` — the interpreter puts the *skill root* on sys.path,
  so the relative import just works.
- ``python .../scanner/__main__.py`` — script mode puts the *scanner dir* at
  ``sys.path[0]``; that directory used to shadow stdlib modules named like
  ours (``types.py``!). The scanner dir is scrubbed from ``sys.path`` and
  healed with the skill root before the absolute import.

Both paths converge on ``scanner._bootstrap.ensure_importable()`` for the
path healing, so there is one definition of "make the package importable".
"""
from __future__ import annotations

import sys
from pathlib import Path

try:
    from . import _bootstrap  # noqa: F401  (path self-healing)
    from .main import main
except ImportError:  # script-style: no parent package on sys.path
    _this_dir = str(Path(__file__).resolve().parent)
    _pkg_parent = str(Path(__file__).resolve().parent.parent)
    # Undo the script-mode sys.path[0] = <scanner dir>: our module names
    # must never shadow stdlib modules of the same name. Healing the path is
    # exactly what _bootstrap does, but importing _bootstrap itself needs the
    # package importable first, so the skill root goes on sys.path here.
    sys.path[:] = [p for p in sys.path if str(Path(p).resolve()) != _this_dir]
    if _pkg_parent not in sys.path:
        sys.path.insert(0, _pkg_parent)
    from scanner.main import main  # absolute import; package now importable

if __name__ == "__main__":
    sys.exit(main())
