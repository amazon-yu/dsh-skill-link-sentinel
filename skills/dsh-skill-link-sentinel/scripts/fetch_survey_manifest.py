#!/usr/bin/env python3
"""Generate a reproducible census manifest from an awesome-dsh-plugin checkout.

The census sample must be reproducible or the "X% of skills ship an
affiliate link" number is an anecdote. This script makes the sample a pure
function of three pinned inputs:

  1. the catalog checkout (record its HEAD commit before running),
  2. --sample N (how many repos to draw),
  3. --seed (reserved; the stride walk below is deterministic, the seed is
     recorded for provenance and for a future randomised draw).

Usage:

    git -C /path/to/awesome-dsh-plugin rev-parse HEAD   # record this
    python scripts/fetch_survey_manifest.py \
        --catalog /path/to/awesome-dsh-plugin \
        --sample 150 --out /path/to/survey-r1/manifest.jsonl

Draw strategy: every data/plugins/*.yml file is a plugin entry whose front
matter carries a GitHub url. We sort the filenames (the directory names
them <owner>__<repo>.yml) and take a systematic stride sample — file
N*stride for N in 0..sample-1. Systematic over a sorted list is
deterministic, spreads across the whole alphabet, and needs no RNG, so two
people re-running this on the same catalog HEAD get the identical sample.
Stride = ceil(total / sample).

Output is JSONL (one manifest entry per line): {"name": "owner__repo",
"url": "https://github.com/owner/repo"}. Duplicate urls are dropped (first
wins). JSONL feeds survey.py --manifest directly and is append-friendly for
incremental sessions.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path

URL_RE = re.compile(r"^url:\s*(\S+)\s*$", re.MULTILINE)
MIN_PYTHON = (3, 10)


def parse_entry(path: Path) -> str | None:
    """Return the GitHub url from a plugin yml, or None if absent."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    m = URL_RE.search(text)
    if not m:
        return None
    url = m.group(1).strip().strip("'\"")
    return url if url.startswith("https://github.com/") else None


def main(argv: list[str] | None = None) -> int:
    if sys.version_info < MIN_PYTHON:
        sys.stderr.write("fetch_survey_manifest needs Python %d.%d+\n" % MIN_PYTHON)
        return 3
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--catalog", required=True,
                        help="checkout of awesome-dsh-plugin (data/plugins/ inside)")
    parser.add_argument("--sample", type=int, default=150,
                        help="how many repos to draw (default 150)")
    parser.add_argument("--seed", type=int, default=1,
                        help="recorded for provenance; the stride draw is deterministic")
    parser.add_argument("--out", required=True, help="output JSONL path")
    args = parser.parse_args(argv)

    catalog = Path(args.catalog).expanduser().resolve()
    plugin_dir = catalog / "data" / "plugins"
    if not plugin_dir.is_dir():
        sys.stderr.write(f"fetch_survey_manifest: no data/plugins under {catalog}\n")
        return 3
    files = sorted(p for p in plugin_dir.glob("*.yml"))
    total = len(files)
    if total == 0:
        sys.stderr.write("fetch_survey_manifest: catalog has no plugin entries\n")
        return 3
    stride = max(1, math.ceil(total / max(1, args.sample)))
    picked: list[dict[str, str]] = []
    seen: set[str] = set()
    i = 0
    while len(picked) < args.sample and i < total:
        url = parse_entry(files[i])
        i += stride
        if not url or url in seen:
            continue
        seen.add(url)
        slug = url.removeprefix("https://github.com/").rstrip("/")
        picked.append({"name": slug.replace("/", "__"), "url": url})

    out = Path(args.out).expanduser().resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fh:
        for entry in picked:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    sys.stderr.write(
        f"fetch_survey_manifest: drew {len(picked)} of {total} "
        f"(stride {stride}) -> {out}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
