"""L2 independent oracle for I1 (report truthfulness) and I7 (path safety).

This module is deliberately a *second implementation*. It shares no regex, no
extraction helper and no normalisation function with ``extract.py`` — the point
of an oracle is that a bug in the scanner's extractor cannot also hide itself in
the verifier. It re-reads each reported ``source_file`` from the scanned tree
and proves, by a plain character scan, that the reported line:

* exists in the tree,
* lies inside the tree (no ``..`` escape, no absolute/UNC/drive path), and
* actually contains the reported host (or URL), optionally after stripping the
  same set of invisible Unicode characters the scanner documents.

Usage is opt-in via ``verify_report(report, root)``; it is *not* wired into the
hot scan path (that would double I/O). Tests and the survey post-pass call it.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

# --- I7: path-safety vocabulary (independent of scanner.walk) ---------------

_WIN_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")
_UNC = re.compile(r"^[\\/]{2}")
_DOTDOT = re.compile(r"(^|[\\/])\.\.($|[\\/])")


class OracleViolation(AssertionError):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(f"[{code}] {detail}")
        self.code = code
        self.detail = detail


def check_path_within(root: Path, relative: str) -> Path:
    """I7: resolve ``relative`` under ``root`` and prove it cannot escape."""
    if not isinstance(relative, str) or not relative:
        raise OracleViolation("I7", f"empty source_file: {relative!r}")
    if _WIN_DRIVE.match(relative) or _UNC.match(relative) or _DOTDOT.search(relative):
        raise OracleViolation("I7", f"unsafe source_file (drive/UNC/..): {relative!r}")
    if relative.startswith("/") or relative.startswith("\\"):
        raise OracleViolation("I7", f"absolute source_file: {relative!r}")
    root_r = root.resolve()
    target = (root / relative).resolve()
    try:
        target.relative_to(root_r)
    except ValueError:
        raise OracleViolation("I7", f"source_file escapes root: {relative!r}")
    return target


# --- I1: URL/host rediscovery by plain character scan ----------------------

# Invisible characters the scanner documents as stripped. Kept as an explicit
# tuple here (not imported) so a change to extract.py cannot silently disable
# the oracle.
_INVISIBLE = tuple(chr(c) for c in (
    0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD,
    *range(0x202A, 0x202F),          # bidi embedding/override
    *range(0xFE00, 0xFE10),          # variation selectors
))


def _strip_invisible(text: str) -> str:
    return "".join(ch for ch in text if ch not in _INVISIBLE)


def _scan_urls(text: str) -> List[Tuple[str, int, str]]:
    """Return (url, line_no, raw_slice) for every http(s) URL in ``text``.

    Character-by-character scan, not a regex: find ``http://``/``https://``
    (case-insensitive), then extend until whitespace or a markdown closer.
    ``line_no`` is 1-based. Invisible characters are NOT stripped here — they
    are stripped per-slice so positions stay correct.
    """
    lowered = text.lower()
    out: List[Tuple[str, int, str]] = []
    # Stop characters: markdown closers and sentence punctuation. `:` is
    # deliberately absent — it belongs to the scheme. `[` is allowed so the
    # common `example[.]com` defence survives to the host-normalisation step.
    _STOP = frozenset(' \t\r\n)]}>",;\'`')
    i, n = 0, len(text)
    while i < n:
        if lowered.startswith("http://", i) or lowered.startswith("https://", i):
            start = i
            j = i
            while j < n and text[j] not in _STOP:
                j += 1
            raw = text[start:j]
            line = text.count("\n", 0, start) + 1
            out.append((_strip_invisible(raw), line, raw))
            i = j
        else:
            i += 1
    return out


def _host_of(url: str) -> str:
    try:
        host = (urlsplit(url).hostname or "")
    except ValueError:
        return ""
    return host.lower().rstrip(".")


def _line_with_host(lines: Sequence[str], line_no: int, host: str) -> bool:
    """True when ``host`` appears in the reported line (1-based) or its URL."""
    if line_no < 1 or line_no > len(lines):
        return False
    line = _strip_invisible(lines[line_no - 1])
    # Host may be written with its port or uppercase in the source.
    return host in line.lower()


def verify_finding(finding: Dict[str, Any], root: Path) -> None:
    """I1+I7: prove one reported finding's file:line is real and within root."""
    src = finding.get("source_file")
    line_no = finding.get("line")
    host = (finding.get("host") or "").lower()
    url = finding.get("signal_url") or ""
    path = check_path_within(root, src)
    if not path.is_file():
        raise OracleViolation("I1", f"source_file not found: {src!r}")
    try:
        text = path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    # Primary check: host appears on the reported line.
    if host and _line_with_host(lines, int(line_no), host):
        return
    # Fallback: a URL on exactly that line resolves to the *reported* host.
    # The host must always agree — a matching URL with a different reported
    # host is an inconsistency, not a pass (that is exactly the tampering I1
    # is meant to catch).
    for u, ln, _raw in _scan_urls(text):
        if ln == int(line_no) and _host_of(u) == host:
            return
    raise OracleViolation(
        "I1",
        f"line {line_no} of {src!r} does not contain host {host!r} or URL {url!r}",
    )


def verify_report(report: Dict[str, Any], root: Path) -> Dict[str, int]:
    """Verify every finding in a built report; return counts, or raise.

    ``root`` is the directory the report was produced from. The caller supplies
    it because a serialised report does not carry an absolute root (I7 forbids
    leaking it). Raises ``OracleViolation`` with code I1 or I7 on the first
    mismatch.
    """
    findings = report.get("findings", [])
    if not isinstance(findings, list):
        raise OracleViolation("I1", "'findings' is not a list")
    for f in findings:
        verify_finding(f, root)
    # I7 is also checked against the aggregate metrics: no reported path may
    # carry a Windows drive, UNC prefix or ``..`` component.
    for f in findings:
        check_path_within(root, f.get("source_file", ""))
    return {"findings_verified": len(findings)}
