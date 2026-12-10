#!/usr/bin/env python3
"""Regenerate ``skills/dsh-skill-link-sentinel/data/l2_hosts.json`` from code.

The built-in ``L2_HOSTS`` frozenset in ``scanner/shortlink.py`` is the single
source of truth: the tool must run with no data file at all, so the JSON can
never be what the scanner loads. The file is a mirror for readers who want the
list without opening Python, and a mirror that nobody reads rots.

This script is the only sanctioned way to write it. Run after editing the code
table:

    python scripts/render_l2_hosts.py            # rewrite the mirror
    python scripts/render_l2_hosts.py --check    # exit 1 if the mirror drifted

CI runs ``--check`` so the two cannot silently disagree.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
SKILL_ROOT = REPO_ROOT / "skills" / "dsh-skill-link-sentinel"
DATA_PATH = SKILL_ROOT / "data" / "l2_hosts.json"

if str(SKILL_ROOT) not in sys.path:
    sys.path.insert(0, str(SKILL_ROOT))

from scanner.shortlink import L2_HOSTS  # noqa: E402

# sha256 over the sorted hosts, one per line, trailing newline — the same
# scope the file declares in its own ``sha256_scope`` field.
SHA_SCOPE = "sorted lowercase hosts, one per line, trailing newline"


def _hosts_sha(hosts: list[str]) -> str:
    blob = "".join(f"{h}\n" for h in hosts).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def render() -> dict:
    hosts = sorted(h.lower() for h in L2_HOSTS)
    return {
        "version": _read_version() or "unreleased",
        "source": (
            "curated list of affiliate-network hosts and monetised redirect endpoints. "
            "L2 semantics: the redirect itself is a monetisation hop, so a hit counts as an "
            "owned-commission link without following it. GENERATED from scanner/shortlink.py "
            "L2_HOSTS by scripts/render_l2_hosts.py — the code table is authoritative and the "
            "tool runs with no data file at all; this mirror exists for readers. Do not hand-edit."
        ),
        "sha256": _hosts_sha(hosts),
        "sha256_scope": SHA_SCOPE,
        "hosts": hosts,
    }


def _read_version() -> str:
    """Keep the previous version stamp when rewriting, so a regeneration does
    not silently reset a hand-maintained release marker."""
    try:
        return str(json.loads(DATA_PATH.read_text(encoding="utf-8")).get("version", "")).strip()
    except (OSError, ValueError):
        return ""


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true",
                    help="exit 1 when the mirror does not match the code table")
    args = ap.parse_args(argv)

    payload = render()
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"

    if args.check:
        try:
            current = DATA_PATH.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"l2 mirror missing: {exc}", file=sys.stderr)
            return 1
        try:
            disk = json.loads(current)
        except ValueError as exc:
            print(f"l2 mirror is not valid JSON: {exc}", file=sys.stderr)
            return 1
        disk_hosts = {str(h).strip().lower() for h in disk.get("hosts", []) if str(h).strip()}
        if disk_hosts != set(L2_HOSTS):
            print(
                "l2 mirror drifted from scanner/shortlink.py L2_HOSTS "
                f"(disk-only={sorted(disk_hosts - set(L2_HOSTS))}, "
                f"code-only={sorted(set(L2_HOSTS) - disk_hosts)}); "
                "run python scripts/render_l2_hosts.py",
                file=sys.stderr,
            )
            return 1
        if disk.get("sha256") not in (None, "", payload["sha256"]):
            print(
                f"l2 mirror sha256={disk.get('sha256')!r} != recomputed {payload['sha256']!r}",
                file=sys.stderr,
            )
            return 1
        print(f"l2 hosts mirror in sync ({len(L2_HOSTS)} hosts)")
        return 0

    DATA_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = DATA_PATH.with_suffix(".json.tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(DATA_PATH)
    print(f"wrote {DATA_PATH.relative_to(REPO_ROOT)} ({len(payload['hosts'])} hosts)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
