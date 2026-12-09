#!/usr/bin/env python3
"""Render the notification-status table in docs/notifications.md from docs/notifications.json.

The notification log is append-only: every state change (notified, responded,
no-response, retracted) is a new event, never an edit or deletion. Retraction
carries a reason; the record stays. Evidence must be one of three verifiable
kinds — an issue/PR URL, an email Message-ID, or a commit SHA. "We told them
on WeChat" is not evidence and is rejected here, not argued about later.

Usage:
    python scripts/render_notifications.py [--check]

Default mode rewrites the block between the ``notifications:start`` and
``notifications:end`` markers in docs/notifications.md. ``--check`` only
verifies that the rendered block already matches the log (exit 1 on drift),
so CI can pin them together later.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent
LOG_PATH = REPO_ROOT / "docs" / "notifications.json"
README_PATH = REPO_ROOT / "docs" / "notifications.md"

START = "<!-- notifications:start -->"
END = "<!-- notifications:end -->"

ACTION_KINDS = {"notified", "responded", "no-response", "retracted"}
STATUS_DONE = "已通知未回应"

_ISSUE_URL = re.compile(r"^https://github\.com/[^/\s]+/[^/\s]+/(issues|pull)/\d+$")
_MESSAGE_ID = re.compile(r"^<[^@\s]+@[^@\s]+>$")
_COMMIT_SHA = re.compile(r"^[0-9a-f]{7,40}$")
_REPO = re.compile(r"^[^/\s]+/[^/\s]+$")


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _is_evidence(value: str) -> bool:
    return bool(_ISSUE_URL.match(value) or _MESSAGE_ID.match(value)
                or _COMMIT_SHA.match(value))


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
        if not _REPO.match(repo):
            errors.append(f"{where}: repo must be owner/name, got {repo!r}")
        try:
            _parse_ts(ev["at"])
        except (KeyError, ValueError):
            errors.append(f"{where}: 'at' missing or not ISO-8601")
        if not _is_evidence(ev.get("evidence", "")):
            errors.append(
                f"{where}: evidence must be an issue/PR URL, a Message-ID "
                f"like <id@host>, or a commit SHA -- got {ev.get('evidence', '')!r}")
    return errors


def repo_states(log: dict, now: datetime | None = None) -> list[dict]:
    """Fold the event log into one current row per repository."""
    now = now or datetime.now(timezone.utc)
    days = log.get("window_days", 7)
    rows: dict[str, dict] = {}
    for ev in log.get("events", []):
        row = rows.setdefault(ev["repo"], {"repo": ev["repo"]})
        action = ev["action"]
        if action == "notified":
            ends = _parse_ts(ev["at"]).timestamp() + days * 86400
            row.update(
                notified_at=ev["at"],
                window_ends_at=datetime.fromtimestamp(
                    ends, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                evidence=ev.get("evidence", ""), kind=ev.get("kind", ""),
                open=ends > now.timestamp())
        elif action == "responded":
            row.update(open=False, status="已回应",
                       evidence=ev.get("evidence", row.get("evidence", "")))
        elif action == "no-response":
            row.update(open=False, status=STATUS_DONE)
        elif action == "retracted":
            row.update(open=False, status="已撤回",
                       retract_reason=ev.get("note", ev.get("reason", "")))
    out = []
    for row in rows.values():
        if "status" not in row:
            row["status"] = "窗口中" if row.get("open") else STATUS_DONE
        out.append(row)
    out.sort(key=lambda r: r["repo"])
    return out


def _cell(value) -> str:
    """Make any remark safe for one table cell: escape pipes, flatten
    newlines. A retraction reason is free text from the log, so it must not
    be able to split the row or open a new cell (P-Status-Cell)."""
    text = " ".join(str(value).replace("|", r"\|").split())
    return text


def render_table(rows: list[dict], window_days: int = 7) -> str:
    lines = [
        START,
        "## 仓主通知状态",
        "",
        "扫描命中经人工复核后，坐实或披露粒度类结论先开 issue 通知仓主，",
        f"默认 {window_days} 天窗口；窗口内逐仓处理，沉默不扣押其他仓的发布。",
        "事件日志 append-only：撤回也留记录（带原因），证据只认 issue/PR 链接、",
        "邮件 Message-ID、commit SHA 三种。日志：`docs/notifications.json`，",
        "本表由 `scripts/render_notifications.py` 渲染。",
        "",
        "| 仓库 | 结论类型 | 状态 | 证据 | 通知时间 | 窗口至 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    if not rows:
        lines.append("| （尚无已通知仓库） | - | - | - | - | - |")
    for r in rows:
        ev = r.get("evidence", "-")
        if ev and ev != "-":
            ev = f"[issue]({ev})" if _ISSUE_URL.match(ev) else f"`{ev}`"
        status = r.get("status", "-")
        if r.get("retract_reason"):
            status = f"{status}（原因：{r['retract_reason']}）"
        status = _cell(status)
        lines.append(f"| {_cell(r['repo'])} | {_cell(r.get('kind', '-'))} | {status} "
                     f"| {_cell(ev or '-')} "
                     f"| {(r.get('notified_at') or '-')[:10]} "
                     f"| {(r.get('window_ends_at') or '-')[:10]} |")
    lines += ["", END]
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true",
                    help="verify target doc matches the log instead of rewriting it")
    ap.add_argument("--readme", type=Path, default=README_PATH,
                    help="target markdown path (default: docs/notifications.md)")
    args = ap.parse_args(argv)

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
    block = render_table(rows, log.get("window_days", 7))
    text = args.readme.read_text(encoding="utf-8")
    if START not in text or END not in text:
        sys.stderr.write(
            f"README is missing {START} / {END} markers; add them once, then rerun\n")
        return 3
    updated = text[: text.index(START)] + block + text[text.index(END) + len(END):]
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
