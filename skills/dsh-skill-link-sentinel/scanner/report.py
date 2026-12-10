"""Deterministic report assembly.

Nothing here may change a finding. Only ordering, aggregation and serialisation.
Everything that touches the network is reported under `network`; the `det`
block must stay byte-identical between two runs on the same tree.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Dict, Iterable, List, Optional

from . import __version__
from .egress import EgressResult, egress_findings_to_dict, severity_for
from .rules import sort_findings
from .models import DISPOSITION_RANK, Disposition, Finding, Grade, Metrics

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_BLOCK = 2
EXIT_SCAN_ERROR = 3

_ORDERED_GRADES = (Grade.A, Grade.B, Grade.C)

_GATE_RANK = {"low": 1, "warn": 2, "block": 3}          # Disposition rank floor by --fail-on
_GATE_DISPO = {"low": Disposition.NOTE, "warn": Disposition.WARN, "block": Disposition.BLOCK}
_DISP_RANK = DISPOSITION_RANK

# Egress verdicts that must outrank a passing link verdict, and the word /
# exit code each one promotes to. `error` and `unresolved` are statements
# about the scan itself, so they are handled before this table ever runs.
_EGRESS_PROMOTION = {
    "undeclared-egress": ("egress", EXIT_FINDINGS),
    "unknown-incomplete": ("unresolved", EXIT_SCAN_ERROR),
}


def findings_by_grade(findings: Iterable[Finding]) -> Dict[str, int]:
    counts = {"A": 0, "B": 0, "C": 0}
    for f in findings:
        counts[f.grade.value] = counts.get(f.grade.value, 0) + 1
    return counts


def findings_by_disposition(findings: Iterable[Finding]) -> Dict[str, int]:
    counts = {"block": 0, "warn": 0, "note": 0, "suppress": 0}
    for f in findings:
        counts[f.disposition.value] = counts.get(f.disposition.value, 0) + 1
    return counts


def _finding_to_dict(f: Finding) -> Dict[str, object]:
    prov = f.provenance
    evidence = {
        "observed": {
            "matched_params": list(f.matched_params),
            "tier": f.tier,
            "tier_upgraded_from": f.tier_upgraded_from,
            "nested_affiliate": f.nested_affiliate,
            # `reference_file` = reached from its own skill's SKILL.md, which is
            # the normal case for anything under references/. Reporting that as
            # "unknown" would make every nested file look untraced and hide the
            # real `vendored` verdict.
            "provenance": ("authored" if (prov and prov.authored) else
                           ("vendored" if (prov and prov.vendored) else
                            ("reference_file" if (prov and prov.hops > 0) else "unknown"))),
            "hops": list(prov.chain) if prov else [],
        },
        "severity_basis": f.severity_basis,
        "shortlink_resolved_to": f.shortlink_resolved_to,
    }
    out = {
        "primary_key": f.primary_key,
        "signal_url": f.signal_url,
        "host": f.host,
        "source_file": f.source_file,
        "line": f.line,
        "grade": f.grade.value,
        "severity": f.severity.value,
        "disposition": f.disposition.value,
        "message": f.message,
        "evidence": evidence,
        "context_downgraded": f.context_downgraded,
    }
    if f.occurrences:
        out["occurrences"] = [
            {"file": file, "line": line} for file, line in f.occurrences
        ]
        out["occurrence_count"] = len(f.occurrences)
        out["urls"] = list(f.urls)
    return out


def overall_verdict(link_verdict: str, egress_verdict: Optional[str] = None) -> str:
    """Fold the egress answer into the link answer without hiding either.

    Two audits report on two different questions, so there is no honest way to
    average them. `error` and `unresolved` are statements about the *scan*
    (something was not inspected), so they outrank any finding. A *declared*
    egress changes nothing — the repository already told the reader where the
    data goes, and the `egress` block still carries the detail. When no egress
    audit ran, the link verdict is returned untouched, which is what keeps
    reports from earlier versions byte-identical.
    """
    if link_verdict not in ("error", "unresolved") and egress_verdict in _EGRESS_PROMOTION:
        return _EGRESS_PROMOTION[egress_verdict][0]
    return link_verdict


def active_findings(findings: Iterable[Finding]) -> List[Finding]:
    """Findings that count toward the verdict, the exit code and the totals.

    SUPPRESS is the one disposition whose whole meaning is "recorded, never
    counted": rules.py emits it for bookkeeping rows (an unresolved short link
    inside a document SKILL.md does not reference). Counting those made a repo
    with nothing to report still exit 1 and read as `notes`, so every consumer
    below filters through here instead of deciding for itself.
    """
    return [f for f in findings if f.disposition is not Disposition.SUPPRESS]


def is_monetised(f: Finding) -> bool:
    """The single definition of "this finding is real monetisation evidence".

    Excludes unresolved-shortlink bookkeeping notes and plain non-affiliate
    `code_block_exec` shell URLs. Every consumer (verdict, exit code, JSON
    summary, text render, CI summary line) must ask this one function, so a
    report can never say "1 monetised" in one place and "0 monetised" in
    another.
    """
    if f.severity_basis.startswith("shortlink_unresolved"):
        return False
    if f.severity_basis == "code_block_exec":
        return False
    return True


def monetised_count(findings: Iterable[Finding]) -> int:
    return sum(1 for f in active_findings(findings) if is_monetised(f))


def verdict_of(findings: List[Finding], metrics: Metrics, *, fail_on: str = "warn") -> str:
    """One word that answers "can I trust this result?".

    `clean` is only ever emitted when nothing was found AND nothing was left
    uninspected. An unresolved short link means the destination was never seen,
    so the scan is `unresolved`, not clean — that distinction is the whole
    reason the tool exists.
    """
    if metrics.scan_errors > 0 or metrics.warnings:
        return "error"
    active = active_findings(findings)
    gate_rank = _GATE_RANK.get(fail_on, _GATE_RANK["warn"])
    # A confirmed monetisation finding at or above the gate outranks an
    # unresolved shortlink count, while bookkeeping notes (shortlink_unresolved*)
    # and plain non-affiliate shell URLs (code_block_exec) must never label a
    # repo "monetised".
    if any(_DISP_RANK[f.disposition] >= gate_rank and is_monetised(f) for f in active):
        return "monetised"
    if (metrics.network.offline_unresolved_candidates > 0
            or getattr(metrics.network, "unresolved_shortlinks", 0) > 0):
        return "unresolved"
    if active:
        return "notes"
    return "clean"


def build_report(findings: List[Finding], metrics: Metrics, *, network_enabled: bool = False,
                 fail_on: str = "warn",
                 egress: Optional[EgressResult] = None,
                 out: Optional[str] = None) -> Dict[str, object]:
    ordered = sort_findings(findings)
    det = metrics.det
    net = metrics.network
    warnings: List[str] = list(metrics.warnings)
    if net.budget_exhausted_high_priority > 0:
        warnings.append(
            f"{net.budget_exhausted_high_priority} high-priority short link(s) were not resolved "
            f"because the request budget ran out; raise --max-requests to classify them"
        )
    if net.per_host_skipped > 0:
        warnings.append(
            f"{net.per_host_skipped} short link(s) were skipped because a single host hit the "
            f"per-host budget; raise --per-host to inspect them"
        )
    if det.provenance_cycles > 0:
        warnings.append(f"{det.provenance_cycles} reference cycle(s) detected; lowest provenance in each cycle wins")
    if getattr(det, "provenance_truncated", 0) > 0:
        warnings.append(f"{det.provenance_truncated} reference chain(s) exceeded depth 3 and were truncated")
    if net.shortlink_unresolved_count > 0 and not network_enabled:
        warnings.append(
            f"{net.shortlink_unresolved_count} short link candidate(s) stayed unresolved in offline mode; "
            f"they are reported as note, not as cleared"
        )
    if net.offline_unresolved_candidates > 0:
        warnings.append(
            f"{net.offline_unresolved_candidates} short link destination(s) were never inspected (offline); "
            f"this scan is NOT a clean result — rerun with --resolve-shortlinks to classify them"
        )
    if network_enabled:
        # Provisional flag (--network ruling): a network-assisted scan
        # incorporates live HTTP responses, so the exact report cannot be
        # reproduced later — link targets and redirects change. The exit
        # code is untouched (it already runs on the offline gate); this
        # label only keeps the reader from mistaking a live snapshot for a
        # deterministic result.
        warnings.append(
            "network-assisted scan (--network/--resolve-shortlinks): this result is provisional and NOT "
            "reproducible — a rerun can differ because live link targets and redirects change"
        )

    lv = verdict_of(ordered, metrics, fail_on=fail_on)
    active = active_findings(ordered)
    report = {
        "tool": "dsh-skill-link-sentinel",
        "version": __version__,
        "network_enabled": network_enabled,
        # verdict_scope: what the verdict is entitled to claim. An offline
        # scan can only judge the offline verdict — egress unknown-incomplete
        # and offline-unresolved shortlinks make it a lower bound, never a
        # clean pass. network_dependent: whether any finding/severity in this
        # report depended on a network step (shortlink resolution).
        "verdict_scope": "network-assisted" if network_enabled else "offline",
        "network_dependent": metrics.network.shortlink_attempted > 0,
        # provisional: the complement of deterministic for the report as a
        # whole. Offline runs are byte-for-byte reproducible (tests pin
        # this); network-assisted runs are not, and say so at the top level.
        "provisional": network_enabled,
        "verdict": overall_verdict(lv, egress.verdict if egress else None),
        "summary": {
            "link_verdict": lv,
            "findings": len(active),
            "monetised": monetised_count(ordered),
            "suppressed": len(ordered) - len(active),
            "by_grade": findings_by_grade(active),
            "by_disposition": findings_by_disposition(ordered),
            "warnings": warnings,
        },
        "metrics": {
            "deterministic": {
                "files_scanned": det.files_scanned,
                "candidates_raw": det.candidates_raw,
                "excluded_code_block": det.excluded_code_block,
                "excluded_code_executable": det.excluded_code_executable,
                "excluded_code_mention": det.excluded_code_mention,
                "excluded_exempt": getattr(det, "excluded_exempt", 0),
                "exempt_truncated": getattr(det, "exempt_truncated", False),
                "excluded_placeholder": det.excluded_placeholder,
                "excluded_example_domain": det.excluded_example_domain,
                "excluded_image_url": det.excluded_image_url,
                "signals_after_exclusion": det.signals_after_exclusion,
                "commission_param_count": det.commission_param_count,
                "commission_hit_urls": det.commission_hit_urls,
                "context_param_count": det.context_param_count,
                "attribution_param_count": det.attribution_param_count,
                "vendored_hit_count": det.vendored_hit_count,
                "files_skipped_cap": det.files_skipped_cap,
                "read_errors": det.read_errors,
                "provenance_cycles": det.provenance_cycles,
                "provenance_truncated": getattr(det, "provenance_truncated", 0),
            },
            "network_dependent": {
                "shortlink_attempted": net.shortlink_attempted,
                "shortlink_resolved": net.shortlink_resolved,
                "shortlink_unresolved_count": net.shortlink_unresolved_count,
                "budget_exhausted_high_priority": net.budget_exhausted_high_priority,
                "budget_exhausted_low_priority": net.budget_exhausted_low_priority,
                "per_host_skipped": getattr(net, "per_host_skipped", 0),
                "ssrf_blocked_count": net.ssrf_blocked_count,
                "precheck_blocked_count": getattr(net, "precheck_blocked_count", 0),
                "unwrap_hit_count": net.unwrap_hit_count,
                "chain_capped": net.chain_capped,
                "offline_unresolved_candidates": net.offline_unresolved_candidates,
                "unresolved_shortlinks": getattr(net, "unresolved_shortlinks", 0),
            },
        },
        # `findings` carries only the rows that count, so len(report["findings"])
        # always equals summary.findings. SUPPRESS rows move to their own key:
        # keeping them in `findings` let a machine consumer read one row out of
        # a report whose summary said 0 and whose exit code was 0, which is the
        # same shape of contradiction this change set exists to remove. Nothing
        # is discarded — suppressed_findings still records every row and its
        # disposition.
        "findings": [_finding_to_dict(f) for f in active],
        "suppressed_findings": [_finding_to_dict(f) for f in ordered
                                if f.disposition is Disposition.SUPPRESS],
        "egress": _egress_block(egress),
    }
    if out:
        # The per-URL exemption detail is written next to the report as
        # <report-stem>.exemptions.json (never bare exemptions.json, which
        # would overwrite a user's exemption config or collide across reports).
        details = list(getattr(metrics.det, "exempt_details", []) or [])
        canon = json.dumps(details, ensure_ascii=False, indent=2, sort_keys=True)
        report["exemptions_sha"] = hashlib.sha256(canon.encode("utf-8")).hexdigest()
        out_p = Path(out)
        out_p.with_name(f"{out_p.stem}.exemptions.json").write_text(canon + "\n", encoding="utf-8")
    return report


def _egress_block(egress: Optional[EgressResult]) -> Optional[Dict[str, object]]:
    """Serialise the egress result, or None when that audit did not run.

    None rather than an empty block, so a consumer can tell "nothing leaves the
    machine" apart from "nobody looked". Conflating those two is how a scan
    turns into a false clean.
    """
    if egress is None:
        return None
    m = egress.metrics
    out = {
        "verdict": egress.verdict,
        "findings": egress_findings_to_dict(egress.findings),
        "metrics": {
            "files_scanned": m.files_scanned,
            "sinks_found": m.sinks_found,
            "content_reads_found": m.content_reads_found,
            "tree_walks_found": m.tree_walks_found,
            "incremental_markers": m.incremental_markers,
            "findings_by_kind": dict(m.findings_by_kind),
            "hosts_in_code": list(m.hosts_in_code),
            "hosts_declared": list(m.hosts_declared),
            "undeclared_hosts": list(m.undeclared_hosts),
            "disclosure_found": m.disclosure_found,
            "docs_scanned": m.docs_scanned,
            "scan_errors": m.scan_errors,
            "truncated_note": m.truncated_note,
        },
    }
    # Five-state fields: additive, so old consumers reading the existing keys
    # keep working and new consumers get the host-level picture.
    out["metrics"]["disclosed_use"] = m.disclosed_use
    out["metrics"]["prose_mentions_networking"] = m.prose_mentions_networking
    out["metrics"]["disclosure_heading_found"] = m.disclosure_heading_found
    out["metrics"]["inferred"] = m.inferred
    out["metrics"]["hosts_declared_explicit"] = list(m.hosts_declared_explicit)
    out["metrics"]["hosts_declared_mention"] = list(m.hosts_declared_mention)
    # Alias tracking (R6): additive fields, see egress.py EgressMetrics.
    out["metrics"]["alias_present"] = m.alias_present
    out["metrics"]["static_limitations_hit"] = list(m.static_limitations_hit)
    # Disclosure granularity (R3): fixed at generation time in scan_egress,
    # rendered read-only here. severity is the deterministic verdict x
    # granularity lookup from data/severity-map.json; "N/A" is the explicit
    # value for combinations that cannot arise (a declared verdict with no
    # host naming), never an empty cell.
    out["metrics"]["granularity"] = m.granularity
    out["metrics"]["disclosure_quote"] = m.disclosure_quote
    out["metrics"]["disclosure_source"] = m.disclosure_source
    out["metrics"]["match_rule"] = m.match_rule
    try:
        out["severity"] = severity_for(egress.verdict, m.granularity)
    except KeyError:
        out["severity"] = "N/A"
    out["host_disclosures"] = [
        {"host": d.host, "kind": d.kind, "inferred": d.inferred, "negated": d.negated}
        for d in m.host_disclosures
    ]
    return out


def emit_report(findings: List[Finding], metrics: Metrics, out: Optional[str] = None, *, network_enabled: bool = False,
                fail_on: str = "warn", egress: Optional[EgressResult] = None,
                compact: bool = False) -> str:
    """Serialise the report.

    The default is the pretty two-space-indented form. `compact=True` emits a
    single-line JSON object for CI logs, where multi-line records scatter
    across the build output. Both carry identical data; only whitespace
    differs.
    """
    report = build_report(findings, metrics, network_enabled=network_enabled, fail_on=fail_on,
                          egress=egress, out=out)
    if compact:
        text = json.dumps(report, ensure_ascii=False, separators=(",", ":"), sort_keys=False)
    else:
        text = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False)
    if out:
        Path(out).write_text(text + "\n", encoding="utf-8")
    return text


def _looks_like_sentinel_report(path: Path) -> bool:
    try:
        if path.stat().st_size > 16 * 1024 * 1024:
            return False
        head = path.read_text(encoding="utf-8", errors="replace")[:512]
    except OSError:
        return False
    return '"tool"' in head and "dsh-skill-link-sentinel" in head


def _sidecar_matches_report(report_path: Path, sidecar_path: Path) -> bool:
    """True only when an existing sidecar is cryptographically bound to our report."""
    try:
        if sidecar_path.stat().st_size > 16 * 1024 * 1024:
            return False
        report = json.loads(report_path.read_text(encoding="utf-8"))
        details = json.loads(sidecar_path.read_text(encoding="utf-8"))
        expected = report.get("exemptions_sha") if isinstance(report, dict) else None
        if not isinstance(expected, str):
            return False
        canon = json.dumps(details, ensure_ascii=False, indent=2, sort_keys=True)
        return hashlib.sha256(canon.encode("utf-8")).hexdigest() == expected
    except (OSError, ValueError, TypeError):
        return False


def validate_json_out(out: Optional[str], root: Optional[Path] = None) -> Optional[str]:
    """Return an error string if ``out`` is unsafe or unwritable, else None."""
    if not out:
        return None
    try:
        out_p = Path(out).expanduser()
        parent = out_p.parent if str(out_p.parent) != "" else Path(".")
        if not parent.exists():
            return f"cannot write JSON report to {out}: parent directory does not exist"
        if not parent.is_dir():
            return f"cannot write JSON report to {out}: parent path is not a directory"
        if out_p.exists() and out_p.is_dir():
            return f"cannot write JSON report to {out}: target path is a directory"
        sidecar_p = out_p.with_name(f"{out_p.stem}.exemptions.json")
        if sidecar_p.exists() and sidecar_p.is_dir():
            return f"cannot write exemptions sidecar {sidecar_p}: target path is a directory"
        if out_p.is_symlink() or sidecar_p.is_symlink():
            return f"refusing to write through a symlink report path: {out}"
        if root is not None and root.exists():
            real_root = root.resolve()
            lexical_out = Path(os.path.abspath(out_p))
            lexical_sidecar = Path(os.path.abspath(sidecar_p))
            real_out = out_p.resolve()
            real_sidecar = sidecar_p.resolve()
            out_lexically_inside = lexical_out == real_root or real_root in lexical_out.parents
            sidecar_lexically_inside = lexical_sidecar == real_root or real_root in lexical_sidecar.parents
            if out_lexically_inside and real_out != real_root and real_root not in real_out.parents:
                return f"refusing report path that escapes scan root through a symlink: {out}"
            if sidecar_lexically_inside and real_sidecar != real_root and real_root not in real_sidecar.parents:
                return f"refusing exemptions sidecar path that escapes scan root through a symlink: {sidecar_p}"
            if real_out == real_root:
                return f"cannot write JSON report to {out}: points to scan root"
            if real_root in real_out.parents and out_p.exists():
                if not _looks_like_sentinel_report(out_p):
                    return f"refusing to overwrite existing repository file: {out}"
            if sidecar_p.exists() and not _sidecar_matches_report(out_p, sidecar_p):
                return f"refusing to overwrite existing exemptions sidecar: {sidecar_p}"
        elif sidecar_p.exists() and not _sidecar_matches_report(out_p, sidecar_p):
            return f"refusing to overwrite existing exemptions sidecar: {sidecar_p}"
    except (OSError, RuntimeError, ValueError) as exc:
        return f"invalid JSON report path {out}: {exc}"
    return None


def exit_code_for(findings: List[Finding], *, fail_on: str = "warn", scan_error: bool = False,
                  egress: Optional[EgressResult] = None,
                  online_unresolved: bool = False,
                  strict_egress: bool = False) -> int:
    egress_scan_error = (
        egress is not None
        and getattr(getattr(egress, "metrics", None), "scan_errors", 0) > 0
    )
    if scan_error or online_unresolved or egress_scan_error:
        return EXIT_SCAN_ERROR
    gate_rank = _GATE_RANK.get(fail_on, _GATE_RANK["warn"])
    # Findings below the gate still exit 1 rather than 0: the report contains
    # something the reader may want to look at, and a zero would say otherwise.
    # SUPPRESS rows are filtered first so a bookkeeping-only report exits 0.
    active = active_findings(findings)
    worst = EXIT_FINDINGS if active else EXIT_OK
    for f in active:
        if _DISP_RANK[f.disposition] >= gate_rank:
            # Reaching the caller's chosen gate IS an exit-2 gate trip,
            # including `--fail-on low` matching NOTE findings.
            worst = EXIT_BLOCK
            break
    if egress is not None and worst < EXIT_SCAN_ERROR:
        promotion = _EGRESS_PROMOTION.get(egress.verdict)
        if promotion is not None:
            # Monotone join: an egress promotion raises the floor, never lowers it.
            worst = max(worst, promotion[1])
        elif strict_egress and egress.verdict == "declared-mention":
            worst = max(worst, EXIT_FINDINGS)
    return worst
