"""`python -m scanner` and script-style entry point."""
from __future__ import annotations

import sys
from pathlib import Path

PACKAGE_PARENT = Path(__file__).resolve().parent.parent


def ensure_importable() -> Path:
    """Put the skill root on sys.path (once) so `import scanner` works from any cwd."""
    rendered = str(PACKAGE_PARENT)
    if rendered not in sys.path:
        sys.path.insert(0, rendered)
    return PACKAGE_PARENT


try:
    ensure_importable()
    from .main import main
except ImportError:
    # Script mode puts the scanner dir at sys.path[0], which can shadow stdlib
    # modules; scrub it before doing the absolute import.
    _this_dir = str(Path(__file__).resolve().parent)
    sys.path[:] = [p for p in sys.path if str(Path(p).resolve()) != _this_dir]
    ensure_importable()
    from scanner.main import main

if __name__ == "__main__":
    sys.exit(main())
