#!/usr/bin/env python3
"""Cross-platform launcher for dsh-skill-link-sentinel's scanner.

Python is already a prerequisite for the scanner, so this launcher needs no
shell of its own: it puts the skill directory on ``sys.path`` and forwards
every argument to ``scanner.main``. It works from any working directory.

    python skills/dsh-skill-link-sentinel/scripts/run.py /path/to/skill-repo

Exit status is the scanner's own: 0 clean / 1 warn / 2 block / 3 error.
"""
from __future__ import annotations

import sys
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parent.parent
MIN_PYTHON = (3, 10)


def main(argv: list[str]) -> int:
    if sys.version_info < MIN_PYTHON:
        sys.stderr.write(
            "dsh-skill-link-sentinel needs Python %d.%d+ (found %d.%d).\n"
            % (*MIN_PYTHON, sys.version_info[0], sys.version_info[1])
        )
        return 3

    if str(SKILL_ROOT) not in sys.path:
        sys.path.insert(0, str(SKILL_ROOT))

    from scanner.main import main as scanner_main

    return scanner_main(argv)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
