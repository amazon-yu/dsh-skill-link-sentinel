"""Gold replay for the I1 declaration lint (Doubao R10).

Runs scanner.declaration_lint on the nine survey-r1 candidates whose manual
review is recorded in survey-r1/review.md and prints, per repo, the verdict,
the evidence lines, and the dependency/false-positive splits.

R10 changed the contract: this script no longer asserts "9/9 match the human
review". A verdict is only trustworthy when it carries a file:line, so the
output is the audit trail a human checks, not a pass rate. Exit 0 when every
clone was linted; 1 when a clone is missing (unfinished beats wrong).

Usage:
    D:/Python314/python.exe scripts/gold_replay.py --clones D:/workspace/survey-r1/clones
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE / "scripts"))
sys.path.insert(0, str(HERE / "skills" / "dsh-skill-link-sentinel"))

from declaration_lint import lint_repo, render_dependency_section  # noqa: E402

# repo dir under --clones -> the human note it is being read against
CANDIDATES = {
    "ANetResearch_ANet": "w3.org 命名空间常量，无外发",
    "baihui3311_dsh-ems": "w3.org 命名空间常量，无外发",
    "bmhty123_dsh-comfyui-rp": "evil.example 占位域",
    "GeekRicardo_claude-in-dsh": "anthropic API 有功能披露、未点名 host",
    "ITDanZF_dsh-hr-plugin": "evil.example 占位域",
    "linyu19872008_dsh-dr-panda-mcp": "settings.example 占位域",
    "techflag_workdsh": "company.test / example.com 占位域",
    "xkshct198570_dsh-persona-hub": "evil.example 占位域",
    "zhangfac-888_personal-memory": "react.dev 错误文案 URL，无调用点",
}


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--clones", required=True, type=Path)
    args = ap.parse_args(argv[1:])
    missing = 0
    dist: Counter[str] = Counter()
    for name, note in CANDIDATES.items():
        root = args.clones / name
        if not root.is_dir():
            print(f"MISS  {name}: clone not found at {root}")
            missing += 1
            continue
        r = lint_repo(root)
        dist[r.verdict] += 1
        print(f"\n=== {name}  ->  {r.verdict}")
        print(f"    note: {note}")
        print(f"    code_hosts={list(r.code_hosts)} declared={list(r.declared_hosts)}")
        if r.missing_hosts:
            print(f"    missing={list(r.missing_hosts)}")
        if r.stale_hosts:
            print(f"    stale={list(r.stale_hosts)}")
        for line in r.evidence:
            print(f"    ev  {line}")
        for line in r.artifact_notes:
            print(f"    art {line}")
        for line in r.fp_notes:
            print(f"    fp  {line}")
        if r.excluded:
            print(f"    excluded={list(r.excluded)}")
        print("    " + render_dependency_section(r).replace("\n", "\n    "))

    print("\n--- distribution:", dict(dist))
    print(f"linted {len(CANDIDATES) - missing}/{len(CANDIDATES)} clones")
    return 0 if missing == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
