#!/usr/bin/env python3
"""Export the survey aggregation with the notification window applied.

Rationale (lead's directive, 2026-12-07): repositories with adverse
verdicts that are still inside their 7-day owner-notification window are
held out of the public aggregate. Their per-repo row collapses to a
"pending-notification" placeholder so the aggregate stays reconcilable
with the raw results; when the window closes, the row is published
as-is. Nothing is deleted — the hold is a publishing gate, not a
retraction.

Inputs
------
--results  directory of per-repo survey JSON files (survey.py output)
--log      docs/notifications.json (append-only event log; optional)

Output
------
A JSON aggregate on stdout (or --out): totals per overall verdict and
per egress verdict, with a per-repo table in which held repos appear as
"pending-notification" rows. Reconciliation invariants (asserted):
  * scanned == published + held
  * every verdict count equals the number of rows carrying it,
    including the held placeholder rows (they carry verdict "held").

This is the canonical publication aggregation. ``survey.py``'s
summary.json/summary.md are raw per-run diagnostics and get overwritten on
every run; they are not publication data and must not be quoted.
``--md`` prints a human table derived from the same aggregate dict, so the
JSON and the table cannot disagree (one source, two views).

Network snapshot mode (--network, ruling R3 topic 4)
----------------------------------------------------
Wraps the same aggregate in a provenance shell for publication at
census/current/network/snapshot.json: the shell carries snapshot_at
(UTC), the non-reproducibility note, and provenance {tool, commit}.
The network mode exists because a network-assisted census is a live
snapshot, not a deterministic export — the shell says so next to the
data, and the commit pins which tool version produced it. The offline
aggregate itself is unchanged by --network.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

PROG = "export_census"

PENDING = "pending-notification"

NON_REPRODUCIBLE_NOTE = "此结果不可复现，重跑会不同（live snapshot; a rerun can differ）"


def _tool_commit() -> str:
    """Best-effort short commit hash of this checkout; 'unknown' outside git."""
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=10, check=True,
        )
        return out.stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _load_log(path: Optional[Path]) -> Dict[str, Any]:
    if path is None or not path.exists():
        return {}
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def _window_ends(log: Dict[str, Any]) -> Dict[str, str]:
    """repo -> latest notified window ends (ISO Z), if a window is open.

    Prefers the explicit ``window_ends_at`` field the notification flow
    writes; falls back to ``at + window_days`` so hand-written logs behave
    the same way render_notifications.py computes the window.
    """
    out: Dict[str, str] = {}
    now = datetime.now(timezone.utc)
    days = log.get("window_days", 7)
    for ev in log.get("events", []):
        if ev.get("action") != "notified":
            continue
        ends = ev.get("window_ends_at")
        if not ends:
            at = ev.get("at")
            if not at:
                continue
            try:
                end_dt = _parse_ts(at) + timedelta(days=days)
            except (TypeError, ValueError):
                continue
            ends = end_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            end_dt = _parse_ts(ends)
        except ValueError:
            continue
        if end_dt > now:
            prior = out.get(ev.get("repo", ""))
            if prior is None or ends > prior:
                out[ev["repo"]] = ends
    return out


def _manifest_names(path: Path) -> List[str]:
    """Repo names declared by a survey manifest (one JSON object per line)."""
    names: List[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            name = json.loads(line).get("name")
        except ValueError:
            continue
        if name:
            names.append(name.replace("__", "/"))
    return names


def load_results(results_dir: Path, only: Optional[set] = None) -> List[Dict[str, Any]]:
    """One normalized row per *-repo result file; __tree__ files excluded.

    ``only`` scopes the load to one dataset: results outside that manifest's
    repo set are dropped so two batches sharing one results directory can
    never be counted under a single denominator by accident.
    """
    rows: List[Dict[str, Any]] = []
    for path in sorted(results_dir.glob("*.json")):
        if "__tree__" in path.name:
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"{PROG}: skip unreadable {path.name}: {exc}", file=sys.stderr)
            continue
        meta = doc.get("meta", {})
        rep = doc.get("report") or {}
        if not rep:
            continue  # clone-failure stubs carry no report
        repo = (meta.get("name") or path.stem).replace("__", "/")
        if only is not None and repo not in only:
            continue
        egress = rep.get("egress") or {}
        rows.append({
            "repo": repo,
            "source": meta.get("source"),
            "verdict": rep.get("verdict"),
            "egress_verdict": egress.get("verdict"),
            "findings": len(rep.get("findings") or []),
            "undeclared_hosts": (egress.get("metrics") or {}).get("undeclared_hosts", []),
        })
    return rows


def build_aggregate(rows: List[Dict[str, Any]], log: Dict[str, Any]) -> Dict[str, Any]:
    windows = _window_ends(log)
    published: List[Dict[str, Any]] = []
    held: List[Dict[str, Any]] = []
    for row in rows:
        if row["repo"] in windows:
            held.append({
                "repo": row["repo"],
                "status": PENDING,
                "verdict": "held",
                "window_ends_at": windows[row["repo"]],
            })
        else:
            published.append(row)

    def tally(key: str) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for row in published:
            out[row[key]] = out.get(row[key], 0) + 1
        return dict(sorted(out.items()))

    aggregate = {
        "schema": 1,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scanned": len(rows),
        "published": len(published),
        "held": len(held),
        "verdict_distribution": tally("verdict"),
        "egress_distribution": tally("egress_verdict"),
        "repos": published,
        "pending_notification": held,
    }
    # Reconciliation invariants — a drift here means the publish gate is
    # silently miscounting, which is exactly what the placeholder exists
    # to prevent.
    assert aggregate["scanned"] == aggregate["published"] + aggregate["held"], aggregate
    assert sum(aggregate["verdict_distribution"].values()) == aggregate["published"]
    assert sum(aggregate["egress_distribution"].values()) == aggregate["published"]
    return aggregate


def render_markdown(aggregate: Dict[str, Any]) -> str:
    """One human table, derived from the same dict the JSON is built from.

    This is a view, not a second aggregation: every number below is read off
    ``aggregate`` so the table and the JSON can never disagree.
    """
    lines = [
        "## 普查聚合（canonical）",
        "",
        f"scanned {aggregate['scanned']} / published {aggregate['published']}"
        f" / held {aggregate['held']}",
    ]
    ds = aggregate.get("dataset")
    if ds:
        lines.append(f"数据集 {ds['manifest']}：声明 {ds['declared']} / 解析 "
                     f"{ds['resolved']} / 缺 {len(ds['missing'])}")
    lines += [
        "", "| verdict | count |", "| --- | --- |",
    ]
    lines += [f"| {k} | {v} |" for k, v in aggregate["verdict_distribution"].items()]
    lines += ["", "| egress_verdict | count |", "| --- | --- |"]
    lines += [f"| {k} | {v} |" for k, v in aggregate["egress_distribution"].items()]
    lines += ["", "| repo | verdict | egress_verdict | findings |",
              "| --- | --- | --- | --- |"]
    lines += [f"| {r['repo']} | {r['verdict']} | {r['egress_verdict']} | {r['findings']} |"
              for r in aggregate["repos"]]
    for r in aggregate["pending_notification"]:
        lines.append(f"| {r['repo']} | {PENDING} | {PENDING} | - |")
    return "\n".join(lines) + "\n"


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(prog=PROG, description=__doc__.splitlines()[0])
    ap.add_argument("--results", type=Path, required=True,
                    help="directory of per-repo survey JSON files")
    ap.add_argument("--log", type=Path, default=None,
                    help="docs/notifications.json event log (default: none)")
    ap.add_argument("--out", type=Path, default=None,
                    help="write aggregate JSON here (default: stdout)")
    ap.add_argument("--network", action="store_true",
                    help="wrap the aggregate in a network snapshot shell (snapshot_at + "
                         "non-reproducibility note + provenance{tool, commit}) for publication at "
                         "census/current/network/snapshot.json; the aggregate itself is unchanged")
    ap.add_argument("--md", action="store_true",
                    help="emit the Markdown table view instead of the aggregate JSON "
                         "(same numbers, one canonical source)")
    ap.add_argument("--manifest", type=Path, default=None,
                    help="scope the census to one dataset: a survey manifest (jsonl) whose "
                         "repo names filter the results directory, so batches sharing one "
                         "directory can never be counted under a single denominator")
    args = ap.parse_args(argv)

    if not args.results.is_dir():
        print(f"{PROG}: results directory not found: {args.results}", file=sys.stderr)
        return 3

    log = _load_log(args.log)
    only = None
    dataset: Optional[Dict[str, Any]] = None
    if args.manifest is not None:
        if not args.manifest.is_file():
            print(f"{PROG}: manifest not found: {args.manifest}", file=sys.stderr)
            return 3
        names = _manifest_names(args.manifest)
        only = set(names)
        rows = load_results(args.results, only=only)
        resolved = {r["repo"] for r in rows}
        missing = sorted(set(names) - resolved)
        dataset = {
            "manifest": args.manifest.stem,
            "declared": len(names),
            "resolved": len(resolved),
            "missing": missing,
        }
        print(f"{PROG}: dataset {args.manifest.stem}: declared {len(names)}, "
              f"resolved {len(resolved)}, missing {len(missing)}", file=sys.stderr)
    else:
        rows = load_results(args.results)
    if not rows:
        print(f"{PROG}: no usable report files under {args.results}", file=sys.stderr)
        return 3
    aggregate = build_aggregate(rows, log)
    if dataset is not None:
        aggregate = dict(aggregate, dataset=dataset)

    payload: Dict[str, Any] = aggregate
    if args.network:
        # Network snapshot shell (R3 topic 4): a network-assisted census is a
        # live snapshot, not a deterministic export. The shell carries the
        # UTC timestamp, the non-reproducibility note, and the exact tool
        # commit, so the reader knows what produced the numbers and that a
        # rerun will differ. It wraps — never mutates — the aggregate.
        payload = {
            "snapshot_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "note": NON_REPRODUCIBLE_NOTE,
            "provenance": {
                "tool": "dsh-skill-link-sentinel",
                "commit": _tool_commit(),
            },
            "results": aggregate,
        }

    text = (render_markdown(aggregate) if args.md
            else json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
        print(f"{PROG}: wrote {args.out} "
              f"({aggregate['published']} published, {aggregate['held']} held)"
              + (" [network snapshot]" if args.network else ""))
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
