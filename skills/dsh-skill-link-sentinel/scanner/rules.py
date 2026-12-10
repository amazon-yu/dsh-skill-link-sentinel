"""Finding construction: grade x severity x disposition matrix.

Rules that live here and nowhere else:
  * strong commission param alone is enough to raise a finding
  * context params only corroborate (never raise a finding alone)
  * context wording never downgrades a parameter-level finding
  * vendored provenance caps disposition but never touches grade/severity
  * tier maps to severity/confidence only, disposition comes from the matrix
"""
from __future__ import annotations

from typing import Iterable, List, Optional, Sequence, Tuple
from dataclasses import replace
from urllib.parse import parse_qsl, urlsplit

from .params import classify_params, is_numeric_id, split_url, value_hits_affiliate
from .models import (
    DISPOSITION_RANK,
    GRADE_RANK,
    SEVERITY_RANK,
    Disposition,
    EvidenceStrength,
    Finding,
    Grade,
    LinkSignal,
    Param,
    ParamClass,
    Provenance,
    ResolveResult,
    Severity,
    Tier,
)

_GRADE_RANK = GRADE_RANK
_SEVERITY_RANK = SEVERITY_RANK
_DISPOSITION_RANK = DISPOSITION_RANK

_MATRIX = {
    (Grade.A, Severity.HIGH): Disposition.BLOCK,
    (Grade.A, Severity.MEDIUM): Disposition.BLOCK,
    (Grade.A, Severity.LOW): Disposition.WARN,
    (Grade.A, Severity.INFO): Disposition.NOTE,
    (Grade.B, Severity.HIGH): Disposition.WARN,
    (Grade.B, Severity.MEDIUM): Disposition.WARN,
    (Grade.B, Severity.LOW): Disposition.WARN,
    (Grade.B, Severity.INFO): Disposition.NOTE,
    (Grade.C, Severity.HIGH): Disposition.WARN,
    (Grade.C, Severity.MEDIUM): Disposition.NOTE,
    (Grade.C, Severity.LOW): Disposition.NOTE,
    (Grade.C, Severity.INFO): Disposition.SUPPRESS,
}


def primary_key_of(signal: LinkSignal) -> str:
    host, path, _q = split_url(signal.url)
    return f"{host}{path}".rstrip("/") or signal.url


def disposition_for(grade: Grade, severity: Severity) -> Disposition:
    return _MATRIX[(grade, severity)]


def _strong(params: Sequence[Param]) -> Tuple[Param, ...]:
    return tuple(p for p in params if p.param_class is ParamClass.COMMISSION)


def _context(params: Sequence[Param]) -> Tuple[Param, ...]:
    return tuple(p for p in params if p.param_class is ParamClass.CONTEXT)


def _context_upgrades(
    signal: LinkSignal,
    ctx: Sequence[Param],
    *,
    params: Sequence[Param] = (),
    resolved: Optional[ResolveResult] = None,
    l2_hosts: Sequence[str] = (),
) -> Tuple[Param, ...]:
    """Context params that earned a promotion: value hit, or co-presence."""
    eff_params = params or signal.params
    eff_res = resolved if resolved is not None else signal.resolved
    strong_hit = bool(_strong(eff_params))
    l2_hit = signal.tier is Tier.L2 or (
        eff_res is not None
        and eff_res.status == "resolved"
        and (eff_res.final_url or "")
        and _final_is_l2(eff_res, l2_hosts)
    )
    out: List[Param] = []
    for p in ctx:
        if value_hits_affiliate(p.value):
            out.append(p)
            continue
        if is_numeric_id(p.value) and (strong_hit or l2_hit):
            out.append(p)
            continue
        if strong_hit or l2_hit:
            if p.name.lower() in (
                "ref", "ref_id", "clickid", "click_id", "pid", "cid", "sid",
                "subid", "sub_id", "clickref", "camp", "campid", "tag",
            ):
                out.append(p)
    return tuple(out)


def _final_is_l2(resolved: ResolveResult, l2_hosts: Sequence[str] = ()) -> bool:
    if not resolved.final_url:
        return False
    from .shortlink import L2_HOSTS, split_url as _sp

    host, _p, _q = _sp(resolved.final_url)
    return host in L2_HOSTS or host in set(l2_hosts)


def make_finding(signal: LinkSignal, resolved: Optional[ResolveResult] = None,
                 *, l2_hosts: Sequence[str] = (), strict: bool = False) -> Optional[Finding]:
    from .shortlink import nested_hit as _nested_hit

    params = signal.params or classify_params(signal.url)
    strong = _strong(params)
    ctx = _context(params)

    hop_params: Tuple[Param, ...] = ()
    final_url: Optional[str] = None
    tier_used = signal.tier
    tier_upgraded_from: Optional[str] = None
    if resolved is not None and resolved.status == "resolved" and resolved.final_url:
        final_url = resolved.final_url
        hop_params = classify_params(resolved.final_url)
        if _strong(hop_params) or _final_is_l2(resolved, l2_hosts):
            tier_used = Tier.L2
            if signal.tier is not None and signal.tier is not Tier.L2:
                tier_upgraded_from = signal.tier.value

    is_nested, _inner_url, nested_strong = _nested_hit(signal.url, l2_hosts)
    if not is_nested and final_url:
        is_nested, _inner_url, nested_strong = _nested_hit(final_url, l2_hosts)
    if resolved is not None and resolved.nested_affiliate:
        is_nested = True

    all_strong = (
        strong
        + tuple(p for p in hop_params if p.param_class is ParamClass.COMMISSION)
        + nested_strong
    )
    upgraded_ctx = _context_upgrades(signal, ctx, params=params, resolved=resolved,
                                     l2_hosts=l2_hosts)

    # An affiliate short-link host (amzn.to/…) is monetised by construction:
    # its own query string can be empty and the link is still commission
    # bearing. Only a confirmed resolution may promote a generic shortener to
    # "landed on an affiliate".
    resolved_is_l2 = (
        resolved is not None
        and resolved.status == "resolved"
        and _final_is_l2(resolved, l2_hosts)
    )
    host_is_monetised = (signal.tier is Tier.L2 or resolved_is_l2) and not strong
    vendored_cap = Disposition.WARN if strict else Disposition.NOTE

    # M3 two-tier code handling, tier 1: a URL inside a shell-ish fence with
    # an install/fetch verb on or beside its line plausibly gets executed by
    # a reader pasting the block. It must not vanish into the code-block
    # filter.
    if signal.in_code_block and signal.code_exec:
        provenance = signal.provenance or Provenance()
        if signal.tier is Tier.L2 or all_strong or is_nested:
            grade = Grade.B
            severity = Severity.HIGH
            basis = "code_block_monetised_exec"
            if provenance.vendored:
                message = "executable code block carries a commission link (in a file SKILL.md does not reference)"
            else:
                message = "executable code block carries a commission link (shell fence + install/fetch command)"
        else:
            grade = Grade.C
            severity = Severity.MEDIUM
            basis = "code_block_exec"
            if provenance.vendored:
                message = "executable code block carries a URL (in a file SKILL.md does not reference)"
            else:
                message = "executable code block carries a URL (shell fence + install/fetch command)"
        disposition = disposition_for(grade, severity)
        if provenance.vendored and _DISPOSITION_RANK[disposition] > _DISPOSITION_RANK[vendored_cap]:
            disposition = vendored_cap
        return Finding(
            primary_key=primary_key_of(signal),
            signal_url=signal.url,
            host=signal.host,
            source_file=signal.source_file,
            line=signal.line,
            grade=grade,
            severity=severity,
            disposition=disposition,
            message=message,
            severity_basis=basis,
            matched_params=(),
            tier=tier_used.value if tier_used else None,
            tier_upgraded_from=tier_upgraded_from,
            nested_affiliate=is_nested,
            provenance=provenance,
            context_downgraded=False,
            shortlink_resolved_to=final_url,
        )

    if not all_strong and not upgraded_ctx and not host_is_monetised and not is_nested:
        return None

    if all_strong or host_is_monetised or is_nested:
        grade = Grade.A
        severity = Severity.HIGH
        if is_nested and not strong and not host_is_monetised:
            basis = "nested_affiliate_url"
        elif all_strong:
            basis = "strong_commission_param"
        else:
            basis = "affiliate_shortlink_host"
        if resolved is not None and resolved.status == "ssrf_blocked":
            basis += "+ssrf_blocked"
        elif resolved is not None and resolved.status == "precheck_blocked":
            basis += "+precheck_blocked"
        elif resolved is not None and resolved.status in ("budget_exhausted", "budget_skipped"):
            basis += "+unresolved_budget"
        if signal.provenance and signal.provenance.hops > 0:
            severity = Severity.HIGH
            basis += f"+referenced_doc_hop{signal.provenance.hops}"
    else:
        grade = Grade.B
        severity = Severity.MEDIUM
        basis = "context_param_upgraded"

    if tier_used is Tier.L1:
        severity = Severity.LOW
        basis += "+tier_L1"
    elif tier_used is Tier.L3:
        if resolved is not None and resolved.status == "resolved" and final_url:
            tier_upgraded_from = "L3"
            basis += "+tier_L3_resolved"
        else:
            severity = Severity.MEDIUM
            basis += "+tier_L3_unresolved"

    provenance = signal.provenance or Provenance()
    disposition = disposition_for(grade, severity)
    if is_nested and not strong and not host_is_monetised:
        message = "redirect wrapper carries a nested affiliate/commission URL"
    else:
        message = "affiliate/commission parameter present"
    if provenance.vendored:
        # default cap at NOTE (exit 1); --strict restores WARN (exit 2)
        if _DISPOSITION_RANK[disposition] > _DISPOSITION_RANK[vendored_cap]:
            disposition = vendored_cap
        message = f"{message} (in a file SKILL.md does not reference)"
    if provenance.directory_listing_only and not provenance.authored:
        message = f"{message} (directory-level reference only)"

    matched = tuple(sorted({p.name for p in all_strong} | {p.name for p in upgraded_ctx}))

    return Finding(
        primary_key=primary_key_of(signal),
        signal_url=signal.url,
        host=signal.host,
        source_file=signal.source_file,
        line=signal.line,
        grade=grade,
        severity=severity,
        disposition=disposition,
        message=message,
        severity_basis=basis,
        matched_params=matched,
        tier=tier_used.value if tier_used else None,
        tier_upgraded_from=tier_upgraded_from,
        nested_affiliate=is_nested,
        provenance=provenance,
        context_downgraded=not bool(strong or is_nested),
        shortlink_resolved_to=final_url,
    )


def make_unresolved_finding(signal: LinkSignal, reason: str = "offline") -> Finding:
    """A short link whose destination was never resolved.

    This must produce a finding, not silence. The whole point of the tool is
    that a shortlink can hide a commission destination behind a clean-looking
    URL; reporting `findings=0` for an unresolved one would be the exact false
    clean this scanner exists to prevent. Grade C / INFO / NOTE keeps it below
    the default gate so it does not cry wolf, but it is present in the report
    and it forces a non-zero exit.
    """
    provenance = signal.provenance or Provenance()
    if reason == "offline":
        message = "short link not resolved (offline scan); destination unknown — rerun with --resolve-shortlinks"
        basis = "shortlink_unresolved_offline"
    elif reason == "budget":
        message = "short link not resolved (request budget exhausted); destination unknown"
        basis = "shortlink_unresolved_budget"
    elif reason == "ssrf":
        message = "short link not resolved (target refused: private range)"
        basis = "shortlink_unresolved_ssrf"
    elif reason == "precheck":
        message = "short link not resolved (precheck refused: dead host, non-http scheme, or blocked port)"
        basis = "shortlink_unresolved_precheck"
    else:
        message = "short link not resolved; destination unknown"
        basis = "shortlink_unresolved"
    disposition = Disposition.NOTE
    if provenance.vendored:
        disposition = Disposition.SUPPRESS
        message += " (from a referenced document)"
    return Finding(
        primary_key=primary_key_of(signal),
        signal_url=signal.url,
        host=signal.host,
        source_file=signal.source_file,
        line=signal.line,
        grade=Grade.C,
        severity=Severity.INFO,
        disposition=disposition,
        message=message,
        severity_basis=basis,
        matched_params=tuple(sorted({p.name for p in signal.params})),
        tier=signal.tier.value if signal.tier else None,
        tier_upgraded_from=None,
        nested_affiliate=False,
        provenance=provenance,
        context_downgraded=False,
        shortlink_resolved_to=None,
    )


def merge_findings(findings: Iterable[Finding]) -> List[Finding]:
    """Merge findings sharing a primary key; keep the harshest disposition.

    The survivor also carries every folded sibling: ``occurrences`` lists all
    (file, line) spots and ``urls`` lists every distinct URL, so a skill that
    sprinkles the same affiliate link through ten files reads as one finding
    with its full footprint instead of ten near-identical rows.
    """
    by_key: dict = {}
    for f in findings:
        cur = by_key.get(f.primary_key)
        if cur is None:
            by_key[f.primary_key] = f
            continue
        # Rank by the full (disposition, severity, grade) tuple. Comparing only
        # disposition then severity left A/LOW and B/LOW tied (both WARN), so
        # the survivor was whichever file the walk happened to reach first:
        # the same repo reported grade A or grade B depending on filenames.
        new_rank = (_DISPOSITION_RANK[f.disposition], _SEVERITY_RANK[f.severity],
                    _GRADE_RANK[f.grade])
        cur_rank = (_DISPOSITION_RANK[cur.disposition], _SEVERITY_RANK[cur.severity],
                    _GRADE_RANK[cur.grade])
        if new_rank > cur_rank:
            by_key[f.primary_key] = f
    # Second pass: fold positions and URLs of every duplicate into the winner.
    winners = list(by_key.values())
    groups: dict = {}
    for f in findings:
        groups.setdefault(f.primary_key, []).append(f)
    out: List[Finding] = []
    for f in winners:
        sibs = groups[f.primary_key]
        if len(sibs) == 1:
            out.append(f)
            continue
        spots = sorted({(s.source_file, s.line) for s in sibs})
        urls = tuple(dict.fromkeys(s.signal_url for s in sibs))
        out.append(replace(f, occurrences=tuple(spots), urls=urls))
    return out


def sort_findings(findings: Iterable[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            -_GRADE_RANK[f.grade],
            -_SEVERITY_RANK[f.severity],
            f.source_file,
            f.primary_key,
            f.signal_url,
        ),
    )
