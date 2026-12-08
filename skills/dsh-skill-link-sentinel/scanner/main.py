"""CLI entry point: two-pass orchestration, budget, exit codes.

Pass 1 (enumerate, deterministic, no network):
    walk tree -> extract survivors -> resolve provenance -> classify params
Pass 2 (resolve, network, opt-in):
    decide_tier -> build_queue -> consume budget -> ssrf_precheck -> resolve_shortlink
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from .egress import scan_egress
from .exemptions import exemption_matches, load_exemptions
from .extract import extract_links
from .humanize import format_report_text, format_summary_line
from .params import classify_params
from .provenance import build_skill_index, resolve_provenance
from .report import (EXIT_SCAN_ERROR, build_report, emit_report, exit_code_for,
                     findings_by_grade, overall_verdict, verdict_of)
from .rules import make_finding, make_unresolved_finding, merge_findings, sort_findings
from .shortlink import (
    Budget,
    build_queue,
    decide_tier,
    load_l2_hosts,
    priority_score,
    resolve_shortlink,
    ssrf_precheck,
)
from .models import (
    DetMetrics,
    Finding,
    LinkSignal,
    Metrics,
    NetworkMetrics,
    ParamClass,
    ResolveResult,
    Tier,
)
from . import walk as walk_mod

_TEXT_SUFFIXES = {".md", ".markdown", ".mdown", ".txt", ".rst"}
_MAX_BYTES = 2 * 1024 * 1024
_MAX_FILES = 20_000  # walk cap: report the skip count rather than scan unbounded trees
EXEMPT_DETAIL_CAP = 200  # exempt_details lines kept; excess counted but flagged truncated


def _walk(root: Path, *, skip_self: bool = False) -> Tuple[List[Path], int, int, int]:
    """Collect candidate text files, capped at `_MAX_FILES`.

    A repo that front-loads the walk with a hundred-thousand-file directory
    must not pin the scanner's memory: traversal stops early and every file
    past the cap is counted into `errors`, which `scan()` surfaces as
    `metrics.deterministic.files_skipped_cap` — reported, not silent.
    """
    self_dir = _self_dir(root) if skip_self else None

    def keep(p: Path) -> bool:
        if self_dir is not None and self_dir in p.parents:
            return False
        return p.suffix.lower() in _TEXT_SUFFIXES

    files, cap_skipped = walk_mod.collect(root, keep=keep, limit=_MAX_FILES)
    seen = len(files)
    errors = cap_skipped
    for p in files:
        try:
            if p.stat().st_size > _MAX_BYTES:
                errors += 1
        except OSError:
            errors += 1
    return files, seen, errors, cap_skipped


def _read(p: Path) -> Optional[str]:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _rejection_metrics() -> Metrics:
    """Metrics for a scan that refused to start (bad root, broken table).

    scan_errors=1 is the load-bearing bit: exit_code_for maps it to
    EXIT_SCAN_ERROR, so a caller can never mistake a refusal for a clean run.
    """
    return Metrics(det=DetMetrics(), network=NetworkMetrics(), network_enabled=False,
                   findings_by_grade={}, scan_errors=1)


def _early_exit_metrics(*, allow_follow: bool, warnings: List[str]) -> Metrics:
    return Metrics(det=DetMetrics(), network=NetworkMetrics(), network_enabled=allow_follow,
                   findings_by_grade={}, scan_errors=1, warnings=warnings)


def _classify_signal(sig: LinkSignal, root: Path, index, l2_hosts,
                     exempt_entries, det: DetMetrics) -> Optional[LinkSignal]:
    """Pass 1 per-signal work: exemption gate, code filtering, provenance,
    param classification, tier decision, and every deterministic counter.

    Returns the enriched signal, or None when the signal is exempt or lives
    in non-executable code (exempt signals are counted first — exemption can
    never mean silence).
    """
    # Exemption check: a URL on the internal-use list leaves the
    # findings but stays accounted for — count plus a per-URL detail
    # line the report hashes, so exemption can never mean silence.
    reason = exemption_matches(sig.url, sig.host, exempt_entries)
    if reason is not None:
        det.excluded_exempt += 1
        # Hard cap on detail lines: an unbounded array keyed to the
        # report hash is a DoS entry point (a skill with 10k exempt
        # URLs would ship a 10k-line JSON). Count stays exact; only
        # the detail lines stop at the cap and exempt_truncated
        # flags the loss.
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
    tier = decide_tier(sig.host, sig.path, params, l2_hosts=l2_hosts, query=query)
    sig = LinkSignal(
        url=sig.url, host=sig.host, path=sig.path, params=params,
        source_file=sig.source_file, line=sig.line, column=sig.column,
        in_code_block=sig.in_code_block, code_exec=sig.code_exec,
        placeholder=sig.placeholder,
        example_domain=sig.example_domain, image=sig.image,
        image_wrapped=sig.image_wrapped, context_phrase=sig.context_phrase,
        tier=tier, provenance=prov, resolved=None,
    )
    if prov.cycle_detected:
        det.provenance_cycles += 1
    if prov.depth_truncated:
        det.provenance_truncated += 1
    if prov.vendored:
        det.vendored_hit_count += 1
    # Distinct URLs that are monetised. A commission param is the
    # direct evidence; an affiliate short-link (amzn.to/…, s.click…)
    # is monetised by construction even though its own query string is
    # clean, and it must be counted or the metric hides half the links.
    if (any(prm.param_class is ParamClass.COMMISSION for prm in params)
            or sig.tier is Tier.L2):
        det.commission_hit_urls += 1
    for prm in params:
        if prm.param_class is ParamClass.COMMISSION:
            det.commission_param_count += 1
        elif prm.param_class is ParamClass.CONTEXT:
            det.context_param_count += 1
        elif prm.param_class is ParamClass.ATTRIBUTION:
            det.attribution_param_count += 1
    return sig


def scan(root: Path, *, follow: bool = False, max_requests: int = 60, per_host: int = 4,
         l2_path: Optional[str] = None, allow_follow: bool = False,
         skip_self: bool = False, exempt_path: Optional[str] = None) -> Tuple[List[Finding], Metrics]:
    if not root.is_dir():
        return [], _rejection_metrics()

    l2_hosts, l2_meta = load_l2_hosts(l2_path)
    if l2_meta.get("error"):
        # A broken external table must not pass silently: the user asked for
        # these hosts, and scanning without them under-reports monetised links.
        return [], _early_exit_metrics(allow_follow=allow_follow, warnings=[l2_meta["error"]])
    exempt_entries, exempt_meta = load_exemptions(exempt_path)
    if exempt_meta.get("error"):
        return [], _early_exit_metrics(allow_follow=allow_follow, warnings=[exempt_meta["error"]])

    # ---- pass 1: enumerate, deterministic, no network ----
    index = build_skill_index(root)
    det = DetMetrics()
    files, _outside, read_errors, cap_skipped = _walk(root, skip_self=skip_self)
    det.read_errors = read_errors
    det.files_skipped_cap = cap_skipped
    scan_errors = read_errors

    signals: List[LinkSignal] = []
    for p in files:
        text = _read(p)
        if text is None:
            scan_errors += 1
            continue
        det.files_scanned += 1
        rel = p.relative_to(root).as_posix()
        try:
            found, counters = extract_links(text, rel)
        except Exception:  # a single broken file must not sink the scan
            scan_errors += 1
            continue
        det.candidates_raw += counters.get("candidates_raw", 0)
        det.excluded_code_block += counters.get("excluded_code_block", 0)
        det.excluded_code_executable += counters.get("excluded_code_executable", 0)
        det.excluded_code_mention += counters.get("excluded_code_mention", 0)
        det.excluded_placeholder += counters.get("excluded_placeholder", 0)
        det.excluded_example_domain += counters.get("excluded_example_domain", 0)
        det.excluded_image_url += counters.get("excluded_image_url", 0)
        det.signals_after_exclusion += len(found)
        for sig in found:
            enriched = _classify_signal(sig, root, index, l2_hosts, exempt_entries, det)
            if enriched is not None:
                signals.append(enriched)

    # ---- pass 2: short-link resolution (network, opt-in) ----
    net = NetworkMetrics()
    candidates = [s for s in signals if s.tier is Tier.L2 or s.tier is Tier.L3]
    resolved_map: dict = {}
    unresolved_offline: List[LinkSignal] = []
    if allow_follow and candidates:
        # A nested skills/<name>/SKILL.md is as much an entry point as the
        # root one, so match on the basename, not the whole relative path.
        is_skill_md = {id(s): s.source_file.endswith("SKILL.md") for s in candidates}
        repeated: Counter = Counter((s.host, s.path) for s in candidates)
        queue = build_queue(
            [
                (
                    priority_score(
                        s.host,
                        s.path,
                        s.params,
                        source_is_skill_md=is_skill_md[id(s)],
                        repeated=repeated[(s.host, s.path)],
                    ),
                    (i, s),
                )
                for i, s in enumerate(candidates)
            ]
        )
        budget = Budget(max_requests=max_requests, per_host=per_host, remaining=max_requests)
        used: dict = {}
        for item in queue:
            sig = item[-1]
            if sig.tier is Tier.L2 and budget.remaining <= 0:
                net.budget_exhausted_high_priority += 1
                # No synthetic marker: the L2 tier itself is what makes the
                # queue position high-priority, and resolved_map=None already
                # feeds make_finding's unresolved path.
                resolved_map[id(sig)] = None
                continue
            if budget.remaining <= 0:
                net.budget_exhausted_low_priority += 1
                resolved_map[id(sig)] = None
                continue
            ok, reason = ssrf_precheck(sig.url)
            if not ok:
                net.ssrf_blocked_count += 1
                resolved_map[id(sig)] = ResolveResult(original_url=sig.url, status="ssrf_blocked", ssrf_blocked=True)
                continue
            net.shortlink_attempted += 1
            res, budget = resolve_shortlink(sig.url, budget=budget, used=used, allow_follow=allow_follow,
                                            l2_hosts=l2_hosts)
            if res.status == "resolved":
                net.shortlink_resolved += 1
            else:
                net.shortlink_unresolved_count += 1
            if res.hops > 1:
                net.chain_capped += 1
            resolved_map[id(sig)] = res

    findings: List[Finding] = []
    for sig in signals:
        res = resolved_map.get(id(sig))
        f = make_finding(sig, res)
        if f is not None:
            findings.append(f)

    # A short link we never looked behind is not evidence of a clean skill.
    # L1 generic shorteners and unresolved L3 candidates reached this point
    # without resolution because network access is off by default; each one
    # becomes a note-level finding so the exit code covers it and the report
    # cannot call the scan clean.
    if not allow_follow:
        for sig in signals:
            if sig.tier is Tier.L1 or sig.tier is Tier.L3:
                unresolved_offline.append(sig)
                findings.append(make_unresolved_finding(sig, "offline"))
        net.offline_unresolved_candidates = len(unresolved_offline)

    findings = sort_findings(merge_findings(findings))

    metrics = Metrics(det=det, network=net, network_enabled=allow_follow,
                      findings_by_grade=findings_by_grade(findings), scan_errors=scan_errors)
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
                   help="enable network short-link resolution (default: off; --network is an alias — "
                        "both make the run network-assisted, so the report is flagged provisional)")
    p.add_argument("--max-requests", type=int, default=60, help="total budget for short-link requests")
    p.add_argument("--per-host", type=int, default=4, help="per-host budget for short-link requests")
    p.add_argument("--l2-hosts", default=None,
                   help="path to an extra l2_hosts.json; its hosts are merged over the built-in "
                        "list (never replacing it); an unreadable or malformed file aborts the "
                        "scan with exit code 3")
    p.add_argument("--exempt-file", default=None,
                   help="path to an extra exemptions.json; its entries are merged over the built-in "
                        "internal-use list (never replacing it); an unreadable or malformed file aborts "
                        "the scan with exit code 3")
    p.add_argument("--self-exclude", action="store_true", dest="self_exclude",
                   help="skip this tool's own skill directory (name + a scanner/ subdir), so its demo links "
                        "in SKILL.md are not reported against the repo that ships it")
    p.add_argument("--audit-egress", action="store_true", dest="audit_egress",
                   help="also statically audit what the scanned code sends off the machine and whether the "
                        "repository says where (default: off)")
    p.add_argument("--format", choices=("json", "text"), default="json",
                   help="output style: json (machine-stable, default) or text (human-readable summary)")
    p.add_argument("--top", type=int, default=20, metavar="N",
                   help="max findings shown in --format text (default: 20; JSON is never truncated)")
    p.add_argument("--no-color", action="store_true", dest="no_color",
                   help="disable ANSI colours in --format text even on a TTY")
    p.add_argument("--compact", action="store_true",
                   help="JSON output as one line (CI-log friendly); implies --format json")
    p.add_argument("--summary", action="store_true", dest="summary_line",
                   help="print one CI-friendly line instead of the full report")
    p.add_argument("--quiet", action="store_true", help="only print the summary line")
    return p


def _self_dir(root: Path) -> Optional[Path]:
    """Where this tool itself lives, so --self-exclude can skip it.

    Resolved from this file rather than from the caller's cwd, because the two
    differ whenever the scanner is invoked from outside its own tree.
    """
    here = Path(__file__).resolve().parent
    return here.parent if here.name == "scanner" else here


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    root = Path(args.root).expanduser().resolve()
    # The egress walk and the link walk read the same tree but share no
    # state, so they run concurrently: egress is submitted first and its
    # result is joined only after the link pass finishes. With
    # --audit-egress off nothing is submitted and the behavior is the
    # single-pass baseline.
    egress = None
    egress_pool = None
    if getattr(args, "audit_egress", False):
        egress_pool = ThreadPoolExecutor(max_workers=1)
        egress_future = egress_pool.submit(
            scan_egress, root,
            skip_self=getattr(args, "self_exclude", False),
            self_dir=_self_dir(root))
    findings, metrics = scan(root, allow_follow=args.allow_follow, max_requests=args.max_requests,
                             per_host=args.per_host, l2_path=args.l2_hosts,
                             skip_self=getattr(args, "self_exclude", False),
                             exempt_path=getattr(args, "exempt_file", None))
    if egress_pool is not None:
        egress = egress_future.result()
        egress_pool.shutdown(wait=False)
    compact = bool(getattr(args, "compact", False))
    if compact:
        args.format = "json"
    text = emit_report(findings, metrics, args.json_out, network_enabled=args.allow_follow,
                       fail_on=args.fail_on, egress=egress, compact=compact)
    verdict = overall_verdict(verdict_of(findings, metrics, fail_on=args.fail_on),
                              egress.verdict if egress else None)
    report = None  # rendered lazily; only the chosen output path needs it
    if getattr(args, "summary_line", False):
        # One stable line for CI logs: verdict + counts, no formatting drift.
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
        if report is None:
            report = build_report(findings, metrics, network_enabled=args.allow_follow,
                                  fail_on=args.fail_on, egress=egress)
        report["verdict"] = verdict
        print(format_report_text(report, top=max(1, args.top), no_color=args.no_color))
    else:
        print(text)
    # Declared-but-unproven disclosure lands on stderr as a GitHub Actions
    # warning, never on stdout: stdout may be piped into a JSON consumer and
    # its bytes must stay valid, while stderr is free-form log space.
    if egress is not None and egress.verdict.startswith("declared-") \
            and not egress.metrics.disclosed_use:
        mention = ", ".join(egress.metrics.hosts_declared_mention)
        detail = (f"docs name {mention} but never state the purpose"
                  if mention else
                  "docs mention the code's destination without a paired purpose statement")
        print(f"::warning::egress {egress.verdict}: {detail} — "
              f"declared, not proven; read the report before trusting it",
              file=sys.stderr)
    code = exit_code_for(findings, fail_on=args.fail_on,
                         # A scan that could not finish is not a clean scan,
                         # whichever audit tripped: the link audit's read
                         # errors, the egress audit's unreadable files, or a
                         # fatal configuration problem (--l2-hosts) all mean
                         # part of the tree was never inspected.
                         scan_error=(metrics.scan_errors > 0
                                     or bool(metrics.warnings)
                                     or (egress is not None and egress.metrics.scan_errors > 0)),
                         egress=egress)
    return code


if __name__ == "__main__":
    sys.exit(main())
