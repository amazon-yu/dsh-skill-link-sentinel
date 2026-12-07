#!/usr/bin/env python3
"""Render the README notification-status table from docs/notifications.json.

The notification log is append-only: every state change (notified, responded,
no-response, retracted) is a new event, never an edit or deletion. Retraction
carries a reason; the record stays. Evidence must be one of three verifiable
kinds — an issue/PR URL, an email Message-ID, or a commit SHA. "We told them
on WeChat" is not evidence and is rejected here, not argued about later.

Usage:
    python scripts/render_notifications.py [--check]

Default mode rewrites the block between the ``notifications:start`` and
``notifications:end`` markers in README.md. ``--check`` only verifies that the
README block already matches the log (exit 1 on drift), so CI can pin them
together later.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKILL_ROOT = HERE.parent
REPO_ROOT = SKILL_ROOT.parent.parent
LOG_PATH = REPO_ROOT / "docs" / "notifications.json"
README_PATH = REPO_ROOT / "README.md"

START = "<!-- notifications:start -->"
END = "<!-- notifications:end -->"

ACTION_KINDS = {"notified", "responded", "no-response", "retracted"}

_ISSUE_URL = re.compile(
    r"^https://github\.com/[^/\s]+/[^/\s]+/(issues|pull)/\d+$"
)
_MESSAGE_ID = re.compile(r"^<[^@\s]+@[^@\s]+>$")
_COMMIT_SHA = re.compile(r"^[0-9a-f]{7,40}$")


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _validate(log: dict) -> list[str]:
    errors = []
    if log.get("schema") != 1:
        errors.append("schema must be 1")
    window = log.get("window_days")
    if not isinstance(window, int) or window <= 0:
        errors.append("window_days must be a positive integer")
    for i, ev in enumerate(log.get("events", [])):
        where = f"events[{i}]"
        action = ev.get("action")
        if action not in ACTION_KINDS:
            errors.append(f"{where}: unknown action {action!r}")
        repo = ev.get("repo", "")
        if not re.match(r"^[^/\s]+/[^/\s]+$", repo):
            errors.append(f"{where}: repo must be owner/name, got {repo!r}")
        try:
            _parse_ts(ev["at"])
        except (KeyError, ValueError):
            errors.append(f"{where}: 'at' missing or not ISO-8601")
        evidence = ev.get("evidence", "")
        if not (
            _ISSUE_URL.match(evidence)
            or _MESSAGE_ID.match(evidence)
            or _COMMIT_SHA.match(evidence)
        ):
            errors.append(
                f"{where}: evidence must be an issue/PR URL, a Message-ID "
                f"like <id@host>, or a commit SHA — got {evidence!r}"
            )
    return errors


def repo_states(log: dict, now: datetime | None = None) -> list[dict]:
    """Fold the event log into one current row per repository."""
    now = now or datetime.now(timezone.utc)
    window_days = log.get("window_days", 7)
    rows: dict[str, dict] = {}
    for ev in log.get("events", []):
        row = rows.setdefault(ev["repo"], {"repo": ev["repo"]})
        at = _parse_ts(ev["at"])
        action = ev["action"]
        if action == "notified":
            ends = at.timestamp() + window_days * 86400
            row["notified_at"] = ev["at"]
            row["window_ends_at"] = datetime.fromtimestamp(
                ends, tz=timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
            row["evidence"] = ev.get("evidence", "")
            row["kind"] = ev.get("kind", "")
            row["open"] = ends > now.timestamp()
        elif action == "responded":
            row["open"] = False
            row["status"] = "已回应"
            row["evidence"] = ev.get("evidence", row.get("evidence", ""))
        elif action == "no-response":
            row["open"] = False
            row["status"] = "已通知未回应"
        elif action == "retracted":
            row["open"] = False
            row["status"] = "已撤回"
            row["retract_reason"] = ev.get("note", ev.get("reason", ""))
    out = []
    for row in rows.values():
        if "status" not in row:
            row["status"] = "窗口中" if row.get("open") else "已通知未回应"
        out.append(row)
    out.sort(key=lambda r: r["repo"])
    return out


def render_table(rows: list[dict]) -> str:
    lines = [
        "<!-- notifications:start -->",
        "## 仓主通知状态",
        "",
        "扫描命中经人工复核后，坐实或披露粒度类结论先开 issue 通知仓主，",
        f"默认 {7} 天窗口；窗口内逐仓处理，沉默不扣押其他仓的发布。",
        "事件日志 append-only：撤回也留记录（带原因），证据只认 issue/PR 链接、",
        "邮件 Message-ID、commit SHA 三种。日志：`docs/notifications.json`，",
        "本表由 `skills/dsh-skill-link-sentinel/scripts/render_notifications.py` 渲染。",
        "",
        "| 仓库 | 结论类型 | 状态 | 证据 | 通知时间 | 窗口至 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for r in rows:
        kind = r.get("kind", "-")
        status = r.get("status", "-")
        ev = r.get("evidence", "-")
        if ev and ev != "-":
            ev = f"[issue]({ev})" if _ISSUE_URL.match(ev) else f"`{ev}`"
        notified = (r.get("notified_at") or "-")[:10]
        ends = (r.get("window_ends_at") or "-")[:10]
        line = f"| {r['repo']} | {kind} | {status} | {ev} | {notified} | {ends} |"
        if r.get("retract_reason"):
            line += f"（撤回原因：{r['retract_reason']}）"
        lines.append(line)
    if len(rows) == 0:
        lines.append("| （尚无已通知仓库） | - | - | - | - | - |")
    lines.append("")
    lines.append("<!-- notifications:end -->")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check",
        action="store_true",
        help="verify README matches the log instead of rewriting it",
    )
    parser.add_argument(
        "--readme",
        type=Path,
        default=README_PATH,
        help="README path (default: repo root)",
    )
    args = parser.parse_args(argv)

    if not LOG_PATH.exists():
        sys.stderr.write(f"missing log: {LOG_PATH}\n")
        return 3
    log = json.loads(LOG_PATH.read_text(encoding="utf-8"))
    errors = _validate(log)
    if errors:
        for e in errors:
            sys.stderr.write(f"notifications.json: {e}\n")
        return 3

    rows = repo_states(log)
    block = render_table(rows)

    text = args.readme.read_text(encoding="utf-8")
    if START not in text or END not in text:
        sys.stderr.write(
            f"README is missing {START} / {END} markers; add them once, then rerun\n"
        )
        return 3
    pre = text[: text.index(START)]
    post = text[text.index(END) + len(END):]
    updated = pre + block + post

    if args.check:
        if updated == text:
            print("notifications table in sync")
            return 0
        sys.stderr.write("README notification table is out of date; rerun without --check\n")
        return 1
    args.readme.write_text(updated, encoding="utf-8")
    print(f"rendered {len(rows)} repo row(s) into {args.readme}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
