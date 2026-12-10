"""One bounded, symlink-safe directory walk shared by every traversal site.

Guarantees:
  * Bounded memory: at most ``limit`` matching paths are stored; extra matches
    are counted in ``skipped``, and total visited entries stop at ``max_entries``
    so adversarial/cyclic trees cannot exhaust memory.
  * Boundary safety: symlinks and Windows junctions that escape ``root`` (or
    form directory cycles) are rejected instead of followed.
  * No silent truncation: unreadable directories and enumeration-cap hits
    increment ``walk_errors`` so callers surface ``EXIT_SCAN_ERROR`` (3)
    instead of pretending the tree was clean.
  * Dependency hygiene: ``.git``, ``node_modules``, ``__pycache__`` and
    ``.venv`` are skipped by default.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Callable, FrozenSet, List, Optional, Tuple

MAX_WALK_FILES = 20_000
MAX_ENUMERATED_ENTRIES = 200_000
# Derived artifacts, not authored source. Auditing them double-counts the code
# they were generated from and — worse — audits a *stale* copy: a `build/lib`
# left over from an older layout still matches every sink regex the current
# source no longer contains, which is how the scanner came to convict its own
# rule tables and declare its audit incomplete.
# `dist/` is deliberately NOT here: it is the published artifact, so a host that
# only exists there is still something a reader can execute.
DEFAULT_SKIP_DIRS: FrozenSet[str] = frozenset({
    ".git", "node_modules", "__pycache__", ".venv",
    "build", ".hypothesis", ".tox", ".mypy_cache", ".pytest_cache",
})
# Directory *suffixes* that mark packaging metadata rather than source.
DEFAULT_SKIP_SUFFIXES: Tuple[str, ...] = (".egg-info",)


def _is_link_or_junction(path: str) -> bool:
    if os.path.islink(path):
        return True
    probe = getattr(os.path, "isjunction", None)
    return bool(probe and probe(path))


def _stays_within(real_target: Path, real_root: Path) -> bool:
    return real_target == real_root or real_root in real_target.parents


def collect_checked(
    root: Path,
    *,
    keep: Optional[Callable[[Path], bool]] = None,
    limit: int = MAX_WALK_FILES,
    skip_dirs: FrozenSet[str] = DEFAULT_SKIP_DIRS,
    max_entries: int = MAX_ENUMERATED_ENTRIES,
) -> Tuple[List[Path], int, int]:
    """Return ``(files, skipped, walk_errors)`` for regular files under *root*."""
    files: List[Path] = []
    skipped = 0
    walk_errors = 0
    seen_entries = 0

    try:
        real_root = Path(os.path.realpath(root))
    except OSError:
        return [], 0, 1

    if not root.exists():
        return [], 0, 1

    visited_real_dirs = {str(real_root)}

    def _on_error(_exc: OSError) -> None:
        nonlocal walk_errors
        walk_errors += 1

    eff_max = max(max_entries, limit * 4)
    try:
        for dirpath, dirnames, filenames in os.walk(
            root, topdown=True, followlinks=False, onerror=_on_error
        ):
            dirnames.sort()
            kept_dirs: List[str] = []
            for d in dirnames:
                if d in skip_dirs or d.endswith(DEFAULT_SKIP_SUFFIXES):
                    continue
                seen_entries += 1
                if seen_entries > eff_max:
                    walk_errors += 1
                    dirnames[:] = []
                    files.sort()
                    return files, skipped, walk_errors
                full_d = os.path.join(dirpath, d)
                if _is_link_or_junction(full_d):
                    # Never traverse symlink/junction directories: prevents both
                    # out-of-root escapes and infinite Windows junction cycles.
                    continue
                try:
                    real_d = Path(os.path.realpath(full_d))
                except OSError:
                    walk_errors += 1
                    continue
                if not _stays_within(real_d, real_root):
                    continue
                real_key = str(real_d)
                if real_key in visited_real_dirs:
                    continue
                visited_real_dirs.add(real_key)
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            filenames.sort()
            for fn in filenames:
                seen_entries += 1
                if seen_entries > eff_max:
                    walk_errors += 1
                    files.sort()
                    return files, skipped, walk_errors
                full_f = os.path.join(dirpath, fn)
                if _is_link_or_junction(full_f):
                    try:
                        real_f = Path(os.path.realpath(full_f))
                    except OSError:
                        walk_errors += 1
                        continue
                    if not _stays_within(real_f, real_root) or not real_f.is_file():
                        # Out-of-root file symlinks are rejected (prevents reading
                        # outside files into findings/reports on shared CI runners).
                        continue
                p = Path(full_f)
                try:
                    if not p.is_file():
                        continue
                except OSError:
                    walk_errors += 1
                    continue
                if keep is not None and not keep(p):
                    continue
                if len(files) >= limit:
                    skipped += 1
                    continue
                files.append(p)
    except OSError:
        walk_errors += 1

    files.sort()
    return files, skipped, walk_errors


def collect(
    root: Path,
    *,
    keep: Optional[Callable[[Path], bool]] = None,
    limit: int = MAX_WALK_FILES,
) -> Tuple[List[Path], int]:
    """Backwards-compatible ``(files, skipped)`` view over :func:`collect_checked`."""
    files, skipped, _errors = collect_checked(root, keep=keep, limit=limit)
    return files, skipped
