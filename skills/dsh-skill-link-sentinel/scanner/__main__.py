"""`python -m scanner` entry point.

Kept separate from `scanner.main` so the CLI can be driven in-process by tests
without the interpreter's `-m` wrapper.
"""
from __future__ import annotations

import sys

from .main import main

if __name__ == "__main__":
    sys.exit(main())
