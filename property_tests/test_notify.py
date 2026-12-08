# P-Window / P-Status-Cell — notification table contract (Doubao R8 ruling).
#
# Two bugfixes landed in R7 without property tests: the header printed a
# hardcoded "7 天窗口" and a retraction reason was appended after the row's
# closing pipe, emitting a malformed Markdown row. Synthetic examples only
# prove those two inputs, so both are promoted to properties here:
#
#   P-Window-Header: for every log, the prose window count == log.window_days.
#   P-Status-Cell:   for every retraction reason (any unicode, pipes,
#                    newlines, whitespace), the row stays one line with six
#                    cells, the reason stays inside the status cell.
#
# A violation means a regression of the "output changed" class: the table is
# published text and must remain a legal Markdown table for arbitrary notes.
import re
import sys
from pathlib import Path

from hypothesis import given, settings, strategies as st

from harness import Property

_SCRIPTS = (Path(__file__).resolve().parent.parent
            / "skills" / "dsh-skill-link-sentinel" / "scripts")
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))

import render_notifications as rn  # noqa: E402

_NOW = rn._parse_ts("2099-01-03T00:00:00Z")
_ISSUE = "https://github.com/a/b/issues/1"


def _log(window_days: int, note: str) -> dict:
    return {"schema": 1, "window_days": window_days, "events": [
        {"repo": "a/b", "action": "notified", "kind": "egress",
         "at": "2099-01-01T00:00:00Z", "evidence": _ISSUE},
        {"repo": "a/b", "action": "retracted", "at": "2099-01-02T00:00:00Z",
         "evidence": _ISSUE, "note": note},
    ]}


def _row_lines(block: str) -> list[str]:
    return [ln for ln in block.splitlines() if ln.startswith("| a/b |")]


def _cells(row: str) -> list[str]:
    # Split on pipes that are NOT backslash-escaped: a reason containing a
    # literal "|" must be escaped by the renderer, not split the row.
    parts = re.split(r"(?<!\\)\|", row)
    return [p.strip() for p in parts[1:-1]]


@given(st.integers(min_value=1, max_value=60))
@settings(max_examples=60, deadline=None)
def _window_header_equals_log(days):
    rows = rn.repo_states(_log(days, ""), now=_NOW)
    block = rn.render_table(rows, days)
    found = re.findall(r"默认 (\d+) 天窗口", block)
    assert found == [str(days)], (
        f"header says {found}, log window_days is {days}")


@given(st.text(max_size=80))
@settings(max_examples=150, deadline=None)
def _retraction_reason_stays_in_status_cell(note):
    rows = rn.repo_states(_log(7, note), now=_NOW)
    block = rn.render_table(rows, 7)
    lines = _row_lines(block)
    assert len(lines) == 1, (
        f"reason split the table row into {len(lines)} lines: {note!r}")
    cells = _cells(lines[0])
    assert len(cells) == 6, f"row has {len(cells)} cells: {lines[0]!r}"
    # An empty note is "no reason recorded": the log's retract action with a
    # blank note renders the bare status. Any real text must stay in the cell.
    if note.strip():
        assert "原因：" in cells[2], f"reason not in status cell: {cells[2]!r}"
    assert lines[0].rstrip().endswith("|"), "row must end on a cell boundary"


PROPERTIES = [
    Property("P-Window-Header", _window_header_equals_log),
    Property("P-Status-Cell", _retraction_reason_stays_in_status_cell),
]
