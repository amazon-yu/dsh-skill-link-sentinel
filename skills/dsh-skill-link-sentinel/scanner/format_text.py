"""Human-readable rendering of a scan report.

The machine contract stays in :mod:`report` (stable JSON, byte-identical for
identical trees). Everything here is presentation only: it reads the finished
report dict and draws text. It never re-derives a verdict, so a bug here can
never change what a CI gate decides.
"""
from __future__ import annotations

from typing import Dict, List, Optional

# --- palette -----------------------------------------------------------------
# ANSI colours used only when stdout is a TTY. Downstream pipes and CI logs get
# plain text, so grep/jq keep working.
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_RED = "\033[31m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_BLUE = "\033[34m"

_VERDICT_STYLE = {
    # (colour, symbol) — colour names the *answer*, the symbol survives NO_COLOR.
    "clean": (_GREEN, "OK"),
    "notes": (_YELLOW, "!!"),
    "monetised": (_RED, "XX"),
    "unresolved": (_YELLOW, "??"),
    "egress": (_RED, "XX"),
    "error": (_RED, "##"),
}

_SEV_STYLE = {
    "high": (_RED, "HIGH"),
    "medium": (_YELLOW, "MED "),
    "low": (_BLUE, "LOW "),
    "info": (_DIM, "INFO"),
}


def _use_color(no_color: bool) -> bool:
    if no_color:
        return False
    import sys
    return sys.stdout.isatty()


def _paint(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{_RESET}" if enabled else text


def _verdict_badge(verdict: str, color: bool) -> str:
    col, sym = _VERDICT_STYLE.get(verdict, (_DIM, "??"))
    label = {"clean": "clean", "notes": "notes", "monetised": "monetised",
             "unresolved": "unresolved", "egress": "EGRESS", "error": "scan-error"}.get(verdict, verdict)
    return _paint(f"[{sym} {label}]", col, color)


def _sev_tag(sev: str, color: bool) -> str:
    col, label = _SEV_STYLE.get(sev, (_DIM, sev.upper()[:4]))
    return _paint(label, col, color)


def format_report_text(report: Dict, *, top: int = 20, no_color: bool = False) -> str:
    """Render the report dict as a short, readable summary.

    Layout:
        [OK clean]  dsh-skill-link-sentinel  root=…  files=12
        links: 54 scanned · 0 monetised · A0 B0 C0 · egress n/a
    or, with findings, a severity-tagged table capped at `top` rows plus a
    trailing "… N more (use --top)" line.
    """
    color = _use_color(no_color)
    out: List[str] = []

    verdict = report.get("verdict", "error")
    summary = report.get("summary", {})
    det = (report.get("metrics", {}).get("deterministic") or {})
    net = (report.get("metrics", {}).get("network_dependent") or {})

    # --- headline -------------------------------------------------------------
    files = det.get("files_scanned", 0)
    out.append(f"{_verdict_badge(verdict, color)}  dsh-skill-link-sentinel  files={files}")
    out.append(_DIM + "-" * 58 + _RESET if color else "-" * 58)

    # --- link audit one-liner --------------------------------------------------
    findings = report.get("findings", []) or []
    grades = summary.get("by_grade", {})
    # Read the count report.py already decided. Recomputing it here is how the
    # text render came to disagree with the verdict: this file used its own
    # `grade == "A" or basis == "code_block_monetised_exec"` rule, which counts
    # a Grade B context-param finding as not monetised while verdict_of counts
    # it as monetised.
    monetised = summary.get("monetised")
    if monetised is None:
        monetised = sum(
            1 for f in findings
            if f.get("grade") == "A"
            or (f.get("evidence") or {}).get("severity_basis") == "code_block_monetised_exec"
        )
    suppressed = summary.get("suppressed", 0) or 0
    net_part = f"resolved {net.get('shortlink_resolved', 0)}/{net.get('shortlink_attempted', 0)}" \
        if report.get("network_enabled") else "offline"
    out.append(
        f"links: {det.get('candidates_raw', 0)} scanned · {monetised} monetised · "
        f"A{grades.get('A', 0)} B{grades.get('B', 0)} C{grades.get('C', 0)} · {net_part}"
    )
    # SUPPRESS rows are recorded but never counted, and they no longer live in
    # `findings`. Say how many were withheld so a clean verdict never reads as
    # "nothing was there at all" — the rows are in the JSON under
    # suppressed_findings.
    if suppressed:
        out.append(f"  {_paint('note:', _YELLOW, color)} {suppressed} suppressed row(s) "
                   f"recorded but not counted (see suppressed_findings in the JSON report)")

    # --- findings table --------------------------------------------------------
    if findings:
        shown = findings[:top]
        for f in shown:
            loc = f"{f.get('source_file', '?')}:{f.get('line', 0)}"
            host = f.get("host") or ""
            occ = f.get("occurrence_count") or 0
            extra = f"  ×{occ}" if occ > 1 else ""
            params = ",".join(f.get("evidence", {}).get("observed", {}).get("matched_params", []) or [])
            tail = f" ({params})" if params else ""
            out.append(f"  {_sev_tag(f.get('severity', 'info'), color)} {loc}  {host}{tail}{extra}")
            msg = (f.get("message") or "").strip()
            if msg:
                out.append(f"        {msg}")
            if occ > 2:
                spots = f.get("occurrences") or []
                more = ", ".join(f"{s['file']}:{s['line']}" for s in spots[1:6])
                if len(spots) > 6:
                    more += f", … {occ - 6} more"
                out.append(f"        also at {more}")
        if len(findings) > len(shown):
            out.append(f"  … {len(findings) - len(shown)} more (raise --top)")

    # --- warnings --------------------------------------------------------------
    for w in (summary.get("warnings") or []):
        out.append(f"  {_paint('note:', _YELLOW, color)} {w}")

    # --- egress section ----------------------------------------------------------
    egress = report.get("egress")
    if egress is not None:
        out.append("")
        out.append(_paint("egress audit", _BOLD, color))
        ev = egress.get("verdict", "no-egress")
        if ev == "no-egress":
            body = "no code path reads local data and sends it anywhere"
        elif ev == "declared-explicit":
            hosts = ", ".join(egress.get("metrics", {}).get("hosts_declared_explicit", [])) or "none"
            body = (f"code sends data out, and the docs say so with the same "
                    f"host and a stated purpose ({hosts})")
        elif ev == "declared-mention":
            hosts = ", ".join(egress.get("metrics", {}).get("hosts_declared_mention", [])) or "none"
            body = (f"code sends data out to {hosts}; the docs name the host "
                    f"but never state what it is used for")
        elif ev == "unknown-incomplete":
            errs = egress.get("metrics", {}).get("scan_errors", 0)
            aliases = egress.get("metrics", {}).get("static_limitations_hit") or []
            if errs > 0:
                body = (f"egress audit incomplete ({errs} unreadable or oversize file(s), "
                        f"or walk cap hit) — fix read access and rerun; this is not a clean bill")
            elif aliases:
                body = ("egress audit incomplete: client alias(es) "
                        f"{', '.join(aliases)} were called, but alias method calls "
                        f"are not attributed to a client type — read those call sites")
            else:
                body = ("egress audit incomplete: at least one outbound sink has a dynamic "
                        "or unattributed host — inspect the flagged call site(s); this is not a clean bill")
        else:
            undeclared = ", ".join(egress.get("metrics", {}).get("undeclared_hosts", [])) or "unknown"
            body = (f"code reads local data and sends it to {undeclared}, "
                    f"which the repository does not disclose")
        col = _VERDICT_STYLE.get(
            {"undeclared-egress": "egress",
             "declared-explicit": "clean",
             "declared-mention": "notes",
             "unknown-incomplete": "notes"}.get(ev, ev), (_DIM, ""))[0]
        out.append(f"  {_paint(ev, col, color)}: {body}")
        ef = egress.get("findings") or []
        if ef:
            for f in ef[:top]:
                out.append(f"  {_sev_tag(f.get('severity', 'info'), color)} "
                           f"{f.get('file', '?')}:{f.get('line', 0)}  {f.get('kind', '')}")
        # Alias breadcrumb (R6): visible even when the verdict is clean.
        if egress.get("metrics", {}).get("alias_present") and ev not in ("unknown-incomplete",):
            n = len(egress.get("metrics", {}).get("static_limitations_hit") or [])
            out.append(f"  notes: detected client alias(es) in this tree; "
                       f"type inference not performed — {n} alias method call(s) unattributed")

    # Scope reminder: every text render ends by naming what this tool is not,
    # so a declared verdict is never misread as a malware all-clear.
    out.append("")
    out.append(_paint("not a malware check: for malicious-code review use "
                      "SkillSpector or similar", _DIM, color))

    return "\n".join(out)


def format_summary_line(report: Dict) -> str:
    """One CI-friendly line: ``sentinel: clean (54 links, 0 monetised, egress=declared)``."""
    verdict = report.get("verdict", "error")
    det = (report.get("metrics", {}).get("deterministic") or {})
    summary = report.get("summary", {}) or {}
    findings = report.get("findings", []) or []
    # Same single source as the text render: report.py already decided both
    # numbers, so read them instead of re-deriving a third definition here.
    monetised = summary.get("monetised")
    flagged = summary.get("findings")
    if monetised is None:
        monetised = sum(
            1 for f in findings
            if f.get("grade") == "A"
            or (f.get("evidence") or {}).get("severity_basis") == "code_block_monetised_exec"
        )
    if flagged is None:
        flagged = len(findings)
    extra = f", {flagged} flagged" if (flagged and monetised == 0) else ""
    egress = report.get("egress")
    egress_part = f"egress={egress['verdict']}" if egress else "egress=n/a"
    return (f"sentinel: {verdict} ({det.get('candidates_raw', 0)} links, "
            f"{monetised} monetised{extra}, {egress_part})")
