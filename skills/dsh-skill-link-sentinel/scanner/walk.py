"""One bounded directory walk shared by every traversal site.

Four call sites (main._walk, egress._read_docs, egress.scan_egress,
provenance.build_skill_index) used to run their own ``rglob`` over the whole
tree with their own ad-hoc filters. This module gives every site one
primitive with one cap: the *collected* list is bounded at ``limit`` entries,
the overshoot is counted exactly (so reports can state the precise
truncation instead of a vague "more"), and files past the cap are never
read or analysed — only counted.
"""
from __future__ import annotations

from pathlib import Path
from typing import Callable, List, Optional, Tuple

#: Hard cap on the collected candidate list. Matching files past this are
#: counted and reported by the caller (``files_skipped_cap`` /
#: ``unknown-incomplete``), never processed.
MAX_WALK_FILES = 20_000


def collect(root: Path, *, keep: Optional[Callable[[Path], bool]] = None,
            limit: int = MAX_WALK_FILES) -> Tuple[List[Path], int]:
    """Return ``(files, skipped)`` for regular files under *root*.

    *files* holds at most *limit* entries passing *keep*, in sorted order
    (reports must stay byte-stable across runs, see tests.py t44). *skipped*
    is the exact number of matching files past the cap — the caller must
    surface it in its metrics or verdict, never drop it. An unreadable
    directory ends the walk with what was found so far; per-file errors
    remain the caller's business (its stat/read handling counts them).
    """
    files: List[Path] = []
    skipped = 0
    try:
        for p in sorted(root.rglob("*")):
            if not p.is_file():
                continue
            if keep is not None and not keep(p):
                continue
            if len(files) >= limit:
                skipped += 1
                continue
            files.append(p)
    except OSError:
        # An unreadable directory must not abort the whole walk; files found
        # so far are still audited.
        pass
    return files, skipped
