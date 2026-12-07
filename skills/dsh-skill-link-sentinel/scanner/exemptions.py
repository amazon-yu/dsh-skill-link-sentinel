"""Exemption-list loading and URL matching.

The sentinel carries a small built-in list of internal-use exemptions (data/
exemptions.json): hosts and URLs that appear in the tool's own documentation
and fixtures for legitimate, non-monetised reasons. An exempt URL is excluded
from findings, but never silently — the scan records the count and a per-URL
detail line, and the report carries the hash of that detail so two sources of
truth cannot drift apart.

Merge-only, mirroring load_l2_hosts: a user-supplied file can only add
entries, never remove built-in ones.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple

_SKILL_DATA = Path(__file__).resolve().parent.parent / "data" / "exemptions.json"


def _parse_entries(data: object, source: str, errors: List[str]) -> List[dict]:
    if not isinstance(data, dict):
        errors.append(f"{source}: top level must be a JSON object")
        return []
    raw = data.get("entries", [])
    if not isinstance(raw, list):
        errors.append(f"{source}: \"entries\" must be a JSON array")
        return []
    entries: List[dict] = []
    for e in raw:
        if not isinstance(e, dict):
            continue
        url = str(e.get("url", "")).strip().lower()
        reason = str(e.get("reason", "")).strip()
        if url and reason:
            entries.append({"url": url, "reason": reason})
    return entries


def load_exemptions(path: Optional[str] = None) -> Tuple[List[dict], Dict[str, str]]:
    """Load the built-in exemption list, merged with --exempt-file when given.

    Returns (entries, meta). meta["error"] names an unreadable/malformed
    user file — the caller must surface it instead of scanning with fewer
    exemptions than the user asked for. A broken *built-in* file yields an
    empty list plus the same error contract.
    """
    meta: Dict[str, str] = {"version": "builtin", "source": "builtin"}
    errors: List[str] = []

    entries: List[dict] = []
    try:
        data = json.loads(_SKILL_DATA.read_text(encoding="utf-8"))
        entries = _parse_entries(data, str(_SKILL_DATA), errors)
        if entries:
            meta["version"] = str(data.get("version", "unknown"))
    except (OSError, ValueError) as exc:
        errors.append(f"built-in exemptions unreadable: {exc}")

    if path is not None:
        try:
            extra = json.loads(Path(path).read_text(encoding="utf-8"))
            n0 = len(entries)
            entries.extend(_parse_entries(extra, str(path), errors))
            meta["external_file"] = str(path)
            meta["external_count"] = str(len(entries) - n0)
        except OSError as exc:
            errors.append(f"cannot read {path}: {exc}")
        except ValueError as exc:
            errors.append(f"not valid JSON ({path}): {exc}")

    if errors:
        meta["error"] = "; ".join(errors)
    return entries, meta


def exemption_matches(url: str, host: str, entries: List[dict]) -> Optional[str]:
    """Return the reason when url/host hits an exemption entry, else None.

    Two match shapes: an exact URL string (entry carries a scheme), or a host
    suffix (entry is a bare host — matches that host and any sub-domain of
    it, like the registered-domain rule).
    """
    u = url.strip().lower()
    h = host.strip().lower()
    for e in entries:
        pat = e["url"]
        if "://" in pat:
            if u == pat or u.startswith(pat + "?") or u.startswith(pat + "/"):
                return e["reason"]
        elif h == pat or h.endswith("." + pat):
            return e["reason"]
    return None
