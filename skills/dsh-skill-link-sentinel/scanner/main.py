"""CLI entry point: orchestrate driver (collect) and business (judge/report)."""
from __future__ import annotations

import argparse
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from .doc_refs import build_skill_index, resolve_provenance
from .egress import scan_egress
from .exemptions import exemption_matches, load_exemptions
from .extract import extract_links
from .format_text import format_report_text, format_summary_line
from .models import (
    DetMetrics,
    Finding,
    LinkSignal,
    Metrics,
    NetworkMetrics,
    ParamClass,
    Tier,
)
from .params import classify_params
from .report import (
    EXIT_SCAN_ERROR,
    build_report,
    emit_report,
    exit_code_for,
    findings_by_grade,
    overall_verdict,
    validate_json_out,
    verdict_of,
)
from .rules import make_finding, make_unresolved_finding, merge_findings, sort_findings
from .shortlink import (
    decide_tier,
    load_l2_hosts,
    resolve_shortlink,
    resolve_shortlinks_batch,
)
from . import walk as walk_mod

_TEXT_SUFFIXES = {".md", ".markdown", ".mdown", ".txt", ".rst"}
_MAX_BYTES = 2 * 1024 * 1024
_MAX_FILES = 20_000
EXEMPT_DETAIL_CAP = 200

_EXTRACT_COUNTERS = (
    "candidates_raw", "excluded_code_block", "excluded_code_executable",
    "excluded_code_mention", "excluded_placeholder",
    "excluded_example_domain", "excluded_image_url",
)
_PROV_COUNTERS = (
    ("cycle_detected", "provenance_cycles"),
    ("depth_truncated", "provenance_truncated"),
    ("vendored", "vendored_hit_count"),
)


def _walk(root: Path, *, skip_self: bool = False) -> Tuple[List[Path], int, int, int]:
    """Collect candidate text files capped at _MAX_FILES; oversize/stat errors counted."""
    self_dir = _self_dir(root) if skip_self else None

    def keep(p: Path) -> bool:
        if self_dir is not None and self_dir in p.parents:
            return False
        return p.suffix.lower() in _TEXT_SUFFIXES

    files, cap_skipped, walk_errors = walk_mod.collect_checked(root, keep=keep, limit=_MAX_FILES)
    seen = len(files)
    errors = cap_skipped + walk_errors
    kept: List[Path] = []
    for p in files:
        try:
            if p.stat().st_size > _MAX_BYTES:
                errors += 1
                continue
        except OSError:
            errors += 1
            continue
        kept.append(p)
    return kept, seen, errors, cap_skipped


def _read_text(p: Path) -> Optional[str]:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _early_exit_metrics(*, allow_follow: bool, warnings: List[str]) -> Metrics:
    return Metrics(det=DetMetrics(), network=NetworkMetrics(), network_enabled=allow_follow,
                   findings_by_grade={}, scan_errors=1, warnings=warnings)


def _classify_signal(sig: LinkSignal, root: Path, index, l2_hosts,
                     exempt_entries, det: DetMetrics) -> Optional[LinkSignal]:
    """Apply exemptions, code filter, doc-ref tracing, param classification, and tier."""
    reason = exemption_matches(sig.url, sig.host, exempt_entries)
    if reason is not None:
        det.excluded_exempt += 1
        if len(det.exempt_details) < EXEMPT_DETAIL_CAP:
            det.exempt_details.append(
                {"url": sig.url, "file": sig.source_file, "line": sig.line, "reason": reason}
            )
        else:
            det.exempt_truncated = True
        return None
    if (sig.in_code_block or sig.placeholder or sig.example_domain or sig.image) and not sig.code_exec:
        return None
    prov = resolve_provenance(sig, root, index)
    params = classify_params(sig.url)
    query = sig.url.split("?", 1)[1] if "?" in sig.url else ""
    sig = replace(
        sig,
        params=params,
        tier=decide_tier(sig.host, sig.path, params, l2_hosts=l2_hosts, query=query),
        provenance=prov,
        resolved=None,
    )
    for flag, counter in _PROV_COUNTERS:
        if getattr(prov, flag):
            setattr(det, counter, getattr(det, counter) + 1)
    if any(prm.param_class is ParamClass.COMMISSION for prm in params) or sig.tier is Tier.L2:
        det.commission_hit_urls += 1
    for prm in params:
        if prm.param_class is ParamClass.COMMISSION:
            det.commission_param_count += 1
        elif prm.param_class is ParamClass.CONTEXT:
            det.context_param_count += 1
        elif prm.param_class is ParamClass.ATTRIBUTION:
            det.attribution_param_count += 1
    return sig


def _collect_signals(
    root: Path, *, l2_hosts, exempt_entries, skip_self: bool
) -> Tuple[List[LinkSignal], DetMetrics, int]:
    """Pass 1 (driver): walk text files, extract links, and enrich signals."""
    index = build_skill_index(root)
    det = DetMetrics()
    files, _seen, read_errors, cap_skipped = _walk(root, skip_self=skip_self)
    det.read_errors = read_errors
    det.files_skipped_cap = cap_skipped
    scan_errors = read_errors

    signals: List[LinkSignal] = []
    for p in files:
        text = _read_text(p)
        if text is None:
            scan_errors += 1
            continue
        det.files_scanned += 1
        rel = p.relative_to(root).as_posix()
        try:
            found, counters = extract_links(text, rel)
        except Exception:
            scan_errors += 1
            continue
        for key in _EXTRACT_COUNTERS:
            setattr(det, key, getattr(det, key) + counters.get(key, 0))
        det.signals_after_exclusion += len(found)
        for sig in found:
            enriched = _classify_signal(sig, root, index, l2_hosts, exempt_entries, det)
            if enriched is not None:
                signals.append(enriched)
    return signals, det, scan_errors


def _build_findings(
    signals: Sequence[LinkSignal],
    resolved_map: Dict[int, object],
    net: NetworkMetrics,
    *,
    allow_follow: bool,
    l2_hosts,
    strict: bool = False,
) -> List[Finding]:
    """Judge every signal into findings and account for unresolved shortlinks."""
    findings: List[Finding] = []
    covered: set = set()
    unwrap_hits = 0
    for sig in signals:
        f = make_finding(sig, resolved_map.get(id(sig)), l2_hosts=l2_hosts, strict=strict)
        if f is not None:
            findings.append(f)
            covered.add(id(sig))
            if f.nested_affiliate:
                unwrap_hits += 1
    net.unwrap_hit_count = unwrap_hits

    unresolved_offline = 0
    unresolved_total = 0
    for sig in signals:
        res = resolved_map.get(id(sig))
        if res is not None and res.status == "resolved":
            continue
        if sig.tier is Tier.L2:
            if allow_follow:
                unresolved_total += 1
            continue
        if sig.tier not in (Tier.L1, Tier.L3):
            continue
        unresolved_total += 1
        if not allow_follow:
            unresolved_offline += 1
        if id(sig) in covered:
            continue
        if not allow_follow:
            reason = "offline"
        elif res is None or res.status in ("budget_skipped", "budget_exhausted"):
            reason = "budget"
        elif getattr(res, "ssrf_blocked", False) or res.status == "ssrf_blocked":
            reason = "ssrf"
        elif res.status == "precheck_blocked":
            reason = "precheck"
        else:
            reason = "unresolved"
        findings.append(make_unresolved_finding(sig, reason))
    net.offline_unresolved_candidates = unresolved_offline
    net.unresolved_shortlinks = unresolved_total
    return sort_findings(merge_findings(findings))


def scan(root: Path, *, follow: bool = False, max_requests: int = 60, per_host: int = 4,
         l2_path: Optional[str] = None, allow_follow: bool = False,
         skip_self: bool = False, exempt_path: Optional[str] = None,
         strict: bool = False) -> Tuple[List[Finding], Metrics]:
    eff_follow = bool(allow_follow or follow)
    if not root.is_dir():
        return [], _early_exit_metrics(allow_follow=False, warnings=[])
    l2_hosts, l2_meta = load_l2_hosts(l2_path)
    if l2_meta.get("error"):
        return [], _early_exit_metrics(allow_follow=eff_follow, warnings=[l2_meta["error"]])
    if l2_meta.get("drift"):
        # The built-in table is authoritative, so drift never changes the
        # verdict or the exit code — but a mirror nobody reads rots, so say so.
        print(f"::warning::l2 hosts: {l2_meta['drift']}", file=sys.stderr)
    if l2_meta.get("sha256_mismatch"):
        print(f"::warning::l2 hosts: {l2_meta['sha256_mismatch']}", file=sys.stderr)
    exempt_entries, exempt_meta = load_exemptions(exempt_path)
    if exempt_meta.get("error"):
        return [], _early_exit_metrics(allow_follow=eff_follow, warnings=[exempt_meta["error"]])

    signals, det, scan_errors = _collect_signals(
        root, l2_hosts=l2_hosts, exempt_entries=exempt_entries, skip_self=skip_self
    )
    resolved_map, net = resolve_shortlinks_batch(
        signals,
        max_requests=max_requests,
        per_host=per_host,
        l2_hosts=l2_hosts,
        allow_follow=eff_follow,
        resolve_fn=resolve_shortlink,
    )
    findings = _build_findings(
        signals, resolved_map, net, allow_follow=eff_follow, l2_hosts=l2_hosts, strict=strict
    )
    metrics = Metrics(
        det=det,
        network=net,
        network_enabled=eff_follow,
        findings_by_grade=findings_by_grade(findings),
        scan_errors=scan_errors,
    )
    return findings, metrics


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="dsh-skill-link-sentinel",
        description="Scan SKILL.md trees for affiliate/commission links",
        epilog="exit codes: 0 no findings · 1 findings below the gate (also: unresolved "
               "short links offline, undeclared egress) · 2 gate reached (--fail-on) · "
               "3 scan error. 'verdict' in the report says whether the result is "
               "trustworthy: unresolved != clean.",
    )
    p.add_argument("root", nargs="?", default=".", help="skill root directory (default: .)")
    p.add_argument("--json", dest="json_out", default=None, help="write JSON report to this path")
    p.add_argument("--fail-on", choices=("low", "warn", "block"), default="warn", help="exit gate (default: warn)")
    p.add_argument("--resolve-shortlinks", "--network", action="store_true", dest="allow_follow",
                   help="enable network short-link resolution (default: off; --network is an alias)")
    p.add_argument("--max-requests", type=int, default=60, help="total budget for short-link requests")
    p.add_argument("--per-host", type=int, default=4, help="per-host budget for short-link requests")
    table_help = ("path to an extra {name}; its entries are merged over the built-in list "
                  "(never replacing it); an unreadable or malformed file aborts with exit code 3")
    p.add_argument("--l2-hosts", default=None, help=table_help.format(name="l2_hosts.json"))
    p.add_argument("--exempt-file", default=None, help=table_help.format(name="exemptions.json"))
    p.add_argument("--self-exclude", action="store_true", dest="self_exclude",
                   help="skip this tool's own skill directory when scanning a repo that ships it")
    p.add_argument("--audit-egress", action="store_true", dest="audit_egress",
                   help="statically audit outbound code hosts against repo docs (default: off)")
    p.add_argument("--strict", action="store_true",
                   help="strict policy: vendored monetised links trip warn (exit 2) and declared-mention egress exits 1")
    p.add_argument("--strict-egress", action="store_true", dest="strict_egress",
                   help="treat declared-mention egress (host named without outbound purpose) as exit 1")
    p.add_argument("--format", choices=("json", "text"), default="json",
                   help="output style: json (default) or text (human-readable summary)")
    p.add_argument("--top", type=int, default=20, metavar="N",
                   help="max findings shown in --format text (default: 20)")
    p.add_argument("--no-color", action="store_true", dest="no_color",
                   help="disable ANSI colours in --format text even on a TTY")
    p.add_argument("--compact", action="store_true",
                   help="JSON output as one line; implies --format json")
    p.add_argument("--summary", action="store_true", dest="summary_line",
                   help="print one CI-friendly line instead of the full report")
    p.add_argument("--quiet", action="store_true", help="only print the summary line")
    return p


def _self_dir(root: Path) -> Optional[Path]:
    from .egress import _is_own_rule_table

    here = Path(__file__).resolve().parent
    own = here.parent if here.name == "scanner" else here
    if own == root or root in own.parents:
        return own
    for cand in (root / "dsh-skill-link-sentinel", root / "skills" / "dsh-skill-link-sentinel"):
        # Directory shape alone is forgeable: anyone who can drop a directory
        # into the scanned repo can create `dsh-skill-link-sentinel/SKILL.md`
        # plus an empty `scanner/` and have --self-exclude skip their entire
        # payload, turning a monetised tree into `clean`/exit 0. Require the
        # genuine rule table, verified by realpath or SHA-256 — the same check
        # the egress side has always used.
        probe = cand / "scanner" / "egress_probe.py"
        if (cand / "SKILL.md").is_file() and probe.is_file() and _is_own_rule_table(probe):
            return cand.resolve()
    return own


def _emit_output(args, findings, metrics, egress, text: str, verdict: str) -> None:
    if getattr(args, "summary_line", False):
        report = build_report(findings, metrics, network_enabled=args.allow_follow,
                              fail_on=args.fail_on, egress=egress)
        report["verdict"] = verdict
        print(format_summary_line(report))
    elif args.quiet:
        counts = metrics.findings_by_grade
        suffix = "" if verdict == "clean" else f" verdict={verdict}"
        line = f"findings={len(findings)} A={counts.get('A',0)} B={counts.get('B',0)} C={counts.get('C',0)}{suffix}"
        if egress is not None:
            line += f" egress={egress.verdict} egress_findings={len(egress.findings)}"
        print(line)
    elif args.format == "text":
        report = build_report(findings, metrics, network_enabled=args.allow_follow,
                              fail_on=args.fail_on, egress=egress)
        report["verdict"] = verdict
        print(format_report_text(report, top=max(1, args.top), no_color=args.no_color))
    else:
        print(text)

    if egress is not None and egress.verdict.startswith("declared-") and not egress.metrics.disclosed_use:
        mention = ", ".join(egress.metrics.hosts_declared_mention)
        detail = (f"docs name {mention} but never state the purpose"
                  if mention else
                  "docs mention the code's destination without a paired purpose statement")
        print(f"::warning::egress {egress.verdict}: {detail} — "
              f"declared, not proven; read the report before trusting it",
              file=sys.stderr)


def _ensure_utf8_stdio() -> None:
    """Reconfigure legacy non-UTF-8 stdio (e.g. Windows cp936/cp1252 pipes) so
    non-ASCII findings never raise UnicodeEncodeError (which exits 1 and
    collides with EXIT_FINDINGS)."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if not callable(reconfigure):
            continue
        enc = (getattr(stream, "encoding", None) or "").lower().replace("-", "").replace("_", "")
        if enc != "utf8":
            try:
                reconfigure(encoding="utf-8", errors="backslashreplace")
            except (OSError, ValueError):
                pass


def main(argv: Optional[Sequence[str]] = None) -> int:
    _ensure_utf8_stdio()
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    root = Path(args.root).expanduser().resolve()
    out_err = validate_json_out(args.json_out, root)
    if out_err is not None:
        print(f"dsh-skill-link-sentinel: error: {out_err}", file=sys.stderr)
        return EXIT_SCAN_ERROR
    egress = None
    egress_pool = None
    if getattr(args, "audit_egress", False):
        egress_pool = ThreadPoolExecutor(max_workers=1)
        egress_future = egress_pool.submit(
            scan_egress, root,
            skip_self=getattr(args, "self_exclude", False),
            self_dir=_self_dir(root),
        )
    findings, metrics = scan(
        root,
        allow_follow=args.allow_follow,
        max_requests=args.max_requests,
        per_host=args.per_host,
        l2_path=args.l2_hosts,
        skip_self=getattr(args, "self_exclude", False),
        exempt_path=getattr(args, "exempt_file", None),
        strict=bool(getattr(args, "strict", False)),
    )
    if egress_pool is not None:
        egress = egress_future.result()
        egress_pool.shutdown(wait=False)
    compact = bool(getattr(args, "compact", False))
    if compact:
        args.format = "json"
    try:
        text = emit_report(
            findings, metrics, args.json_out,
            network_enabled=args.allow_follow,
            fail_on=args.fail_on,
            egress=egress,
            compact=compact,
        )
    except OSError as exc:
        print(f"dsh-skill-link-sentinel: error: cannot write report: {exc}", file=sys.stderr)
        return EXIT_SCAN_ERROR
    verdict = overall_verdict(
        verdict_of(findings, metrics, fail_on=args.fail_on),
        egress.verdict if egress else None,
    )
    _emit_output(args, findings, metrics, egress, text, verdict)
    return exit_code_for(
        findings,
        fail_on=args.fail_on,
        scan_error=(metrics.scan_errors > 0
                    or bool(metrics.warnings)
                    or (egress is not None and egress.metrics.scan_errors > 0)),
        egress=egress,
        # Exit 3 means "the audit could not finish": the *global* request
        # budget ran out before the high-priority (L2) candidates were
        # inspected. A single link that failed to resolve, a per-host budget
        # skip, an SSRF refusal, or a dead host is a *finding* — it is already
        # in the report, forces exit 1 through the unresolved finding, and
        # must not be reported as a failed scan. Conflating the two made any
        # repo with more short links than --per-host exit 3 by construction.
        online_unresolved=(
            args.allow_follow
            and metrics.network.budget_exhausted_high_priority > 0
        ),
        strict_egress=bool(getattr(args, "strict", False) or getattr(args, "strict_egress", False)),
    )


if __name__ == "__main__":
    sys.exit(main())
