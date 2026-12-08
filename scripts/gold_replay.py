"""Gold replay for the I1 declaration lint (Doubao R9 acceptance, item 1).

Runs scanner.declaration_lint on the nine survey-r1 candidates whose manual
review is recorded in survey-r1/review.md and compares the lint verdict with
the human judgment: eight false positives must stay GREEN, the one
disclosure-granularity repo must be RED (a stale declaration would be GREY
only when its hits never leave vendored/fixtures paths).

Usage:
    D:/Python314/python.exe scripts/gold_replay.py --clones D:/workspace/survey-r1/clones

Exit 0 when every repo matches; 1 otherwise. No network.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE / "skills" / "dsh-skill-link-sentinel"))

from scanner.declaration_lint import lint_repo  # noqa: E402

# repo dir under --clones -> expected verdict (human review, survey-r1/review.md)
EXPECTED = {
    "ANetResearch_ANet": "GREEN",
    "baihui3311_dsh-ems": "GREEN",
    "bmhty123_dsh-comfyui-rp": "GREEN",
    "GeekRicardo_claude-in-dsh": "RED",
    "ITDanZF_dsh-hr-plugin": "GREEN",
    "linyu19872008_dsh-dr-panda-mcp": "GREEN",
    "techflag_workdsh": "GREEN",
    "xkshct198570_dsh-persona-hub": "GREEN",
    "zhangfac-888_personal-memory": "GREEN",
}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--clones", required=True, type=Path)
    args = ap.parse_args(argv[1:])
    bad = 0
    for name, want in EXPECTED.items():
        root = args.clones / name
        if not root.is_dir():
            print(f"MISS  {name}: clone not found at {root}")
            bad += 1
            continue
        r = lint_repo(root)
        mark = "ok  " if r.verdict == want else "FAIL"
        if r.verdict != want:
            bad += 1
        extra = ""
        if r.verdict == "RED":
            extra = f" missing={list(r.missing_hosts)}"
        elif r.verdict == "YELLOW":
            extra = f" stale={list(r.stale_hosts)}"
        print(f"{mark}  {name:34s} {r.verdict:7s} C={list(r.code_hosts)}{extra}")
    print(f"\n{len(EXPECTED) - bad}/{len(EXPECTED)} match the human review")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
