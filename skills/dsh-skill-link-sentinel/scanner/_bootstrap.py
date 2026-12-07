"""sys.path self-healing so `python -m scanner` works from any cwd.

Historically, running ``python -m scanner`` only worked when the cwd was the
skill root (``skills/dsh-skill-link-sentinel/``) because that directory is
what CPython puts on ``sys.path`` for ``-m`` runs. Launching it from the repo
root raised ``No module named scanner``.

Importing this module (first thing ``scanner/__main__.py`` does) inserts the
package's parent directory into ``sys.path`` so the package can always locate
itself, regardless of where the interpreter was started. It also means an
invocation like ``python <skill-root>/scanner/__main__.py`` (script-style) can
find sibling modules that ``__main__.py`` imports with relative imports.
"""
from __future__ import annotations

import sys
from pathlib import Path

# The directory that must be importable for `import scanner` to succeed.
PACKAGE_PARENT = Path(__file__).resolve().parent.parent


def ensure_importable() -> Path:
    """Add the skill root to sys.path (once) and return it."""
    rendered = str(PACKAGE_PARENT)
    if rendered not in sys.path:
        # Prepend so this copy wins over a stale installed one.
        sys.path.insert(0, rendered)
    return PACKAGE_PARENT


ensure_importable()
