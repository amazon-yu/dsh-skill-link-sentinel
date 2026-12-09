"""Static egress audit: assemble graded findings, disclosure verdict, and report dicts.

Driver/collection lives in egress_probe.py; disclosure pairing and severity-map
lookup live in egress_match.py. This module grades hits, runs scan_egress(),
and serialises findings.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from .egress_match import (  # noqa: F401  (re-exported for tests/lint)
    SEVERITY_MAP,
    _BARE_HOST,
    _DISCLOSURE_HEADING,
    _DISCLOSURE_PHRASE,
    _INTENT_VERB,
    _PUBLIC_SUFFIXES,
    _SEVERITY_MAP_PATH,
    _granularity_of,
    _host_like,
    _load_severity_map as _load_severity_map_from,
    _normalize_host,
    _scan_disclosures,
    severity_for,
)


def _load_severity_map() -> Dict[str, Dict[str, str]]:
    return _load_severity_map_from(_SEVERITY_MAP_PATH)
from .egress_probe import (  # noqa: F401  (re-exported for tests/lint)
    FAMILY_TITLES,
    SINK_DOC_BEGIN,
    SINK_DOC_END,
    SINK_FAMILIES,
    EgressHit,
    EgressKind,
    _LOCAL_HOSTS,
    _SINKS,
    _analyse_file,
    _collect_aliases,
    _first_match,
    _in_scope,
    _read_docs,
    _read_lines,
    render_sink_table,
    sink_rows,
    sink_sites,
)
from .models import GRADE_RANK, SEVERITY_RANK, Disposition, Grade, Severity
from .rules import disposition_for
from .walk import MAX_WALK_FILES, collect as walk_collect

_OWN_RULE_FILES = frozenset({"egress.py", "egress_probe.py"})
_TEST_FILE = re.compile(r"(^|[/\\])(tests?\.py|conftest\.py|test_[^/\\]*\.py)$")
_SELF_TEST_MARKER = "skill-link-sentinel"


@dataclass(frozen=True)
class EgressFinding:
    """One graded finding, as it appears in the JSON report."""

    kind: str
    file: str
    line: int
    grade: Grade
    severity: Severity
    disposition: Disposition
    message: str
    severity_basis: str
    rule: str
    evidence: str
    host: Optional[str] = None
    related_line: Optional[int] = None
    related_rule: str = ""


@dataclass(frozen=True)
class HostDisclosure:
    """How one declared host's disclosure was established, for the report."""

    host: str
    kind: str               # "explicit" | "mention"
    inferred: str = "none"  # none | subdomain | wildcard
    negated: bool = False


@dataclass
class EgressMetrics:
    files_scanned: int = 0
    sinks_found: int = 0
    content_reads_found: int = 0
    tree_walks_found: int = 0
    incremental_markers: int = 0
    findings_by_kind: Tuple[Tuple[str, int], ...] = ()
    hosts_in_code: Tuple[str, ...] = ()
    hosts_declared: Tuple[str, ...] = ()
    undeclared_hosts: Tuple[str, ...] = ()
    disclosure_found: bool = False
    docs_scanned: int = 0
    scan_errors: int = 0
    hosts_declared_explicit: Tuple[str, ...] = ()
    hosts_declared_mention: Tuple[str, ...] = ()
    disclosed_use: bool = False
    prose_mentions_networking: bool = False
    disclosure_heading_found: bool = False
    host_disclosures: Tuple[HostDisclosure, ...] = ()
    inferred: str = "none"
    alias_present: bool = False
    static_limitations_hit: Tuple[str, ...] = ()
    truncated_note: str = ""
    granularity: str = "none"
    disclosure_quote: Optional[str] = None
    match_rule: str = "none"


@dataclass
class EgressResult:
    verdict: str = "no-egress"
    findings: List[EgressFinding] = field(default_factory=list)
    metrics: EgressMetrics = field(default_factory=EgressMetrics)


_GRADE_TABLE: Dict[str, Tuple[Grade, Severity, str]] = {
    EgressKind.CONTENT_EGRESS: (Grade.A, Severity.HIGH, "content_read_feeds_network_sink"),
    EgressKind.INCREMENTAL_RESEND: (Grade.B, Severity.MEDIUM, "resend_without_user_action"),
    EgressKind.OPT_OUT_GAP: (Grade.B, Severity.MEDIUM, "egress_enabled_by_default"),
    EgressKind.EXCLUSION_GAP: (Grade.C, Severity.LOW, "walk_keeps_version_control"),
    EgressKind.REMOTE_OVER_LOCAL: (Grade.C, Severity.LOW, "remote_path_chosen_next_to_local_capability"),
}
_TREE_ONLY_OVERRIDE = (Grade.B, Severity.MEDIUM, "tree_walk_feeds_network_sink")


def _grade_for(kind: str, *, tree_only: bool = False) -> Tuple[Grade, Severity, str]:
    if kind == EgressKind.CONTENT_EGRESS and tree_only:
        return _TREE_ONLY_OVERRIDE
    return _GRADE_TABLE[kind]


def _is_own_rule_table(p: Path) -> bool:
    return p.parent.name == "scanner" and p.name in _OWN_RULE_FILES


def _tree_claims_this_tool(root: Path) -> bool:
    for name in ("README.md", "SKILL.md", "readme.md", "skill.md"):
        doc = root / name
        try:
            if doc.is_file() and _SELF_TEST_MARKER in doc.read_text(encoding="utf-8", errors="replace"):
                return True
        except OSError:
            continue
    return False


def _grade_hits(hits: Sequence[EgressHit]) -> Tuple[List[EgressFinding], Dict[str, int]]:
    by_kind: Dict[str, int] = {}
    findings: List[EgressFinding] = []
    for h in hits:
        grade, severity, basis = _grade_for(h.kind, tree_only=h.tree_only)
        findings.append(EgressFinding(
            kind=h.kind, file=h.file, line=h.line, grade=grade, severity=severity,
            disposition=disposition_for(grade, severity), message=h.detail,
            severity_basis=basis, rule=h.rule, evidence=h.evidence, host=h.host,
            related_line=h.related_line, related_rule=h.related_rule,
        ))
        by_kind[h.kind] = by_kind.get(h.kind, 0) + 1
    findings.sort(key=lambda f: (-GRADE_RANK[f.grade], -SEVERITY_RANK[f.severity], f.file, f.line))
    return findings, by_kind


def scan_egress(root: Path, *, skip_self: bool = False,
                self_dir: Optional[Path] = None) -> EgressResult:
    if not root.is_dir():
        return EgressResult(verdict="unknown-incomplete", findings=[],
                            metrics=EgressMetrics(scan_errors=1))

    det = EgressMetrics()
    hits: List[EgressHit] = []
    # Computed once per scan (no module-level cache that could go stale across runs).
    tree_claims = _tree_claims_this_tool(root)

    def _in_audit(p: Path) -> bool:
        if not _in_scope(p):
            return False
        if skip_self and self_dir is not None and self_dir in p.parents:
            return False
        if _is_own_rule_table(p):
            return False
        if tree_claims and _TEST_FILE.search(p.name):
            return False
        return True

    files, files_skipped_cap = walk_collect(root, keep=_in_audit, limit=MAX_WALK_FILES)
    alias_defined: set = set()
    alias_called: set = set()
    if files_skipped_cap:
        det.scan_errors += 1
        det.truncated_note = f"{files_skipped_cap} file(s) past the {MAX_WALK_FILES}-file cap were not audited"

    for p in files:
        lines = _read_lines(p)
        if lines is None:
            det.scan_errors += 1
            continue
        det.files_scanned += 1
        rel = p.relative_to(root).as_posix()
        try:
            file_hits, counters = _analyse_file(rel, lines)
        except Exception:
            det.scan_errors += 1
            continue
        det.sinks_found += counters["sinks"]
        det.content_reads_found += counters["content_reads"]
        det.tree_walks_found += counters["tree_walks"]
        det.incremental_markers += counters["incremental"]
        hits.extend(file_hits)
        a_def, a_call = _collect_aliases(lines)
        alias_defined |= a_def
        alias_called |= a_call

    findings, by_kind = _grade_hits(hits)
    det.findings_by_kind = tuple(sorted(by_kind.items()))

    code_hosts = sorted({_normalize_host(f.host) for f in findings if f.host})
    doc_text, docs_scanned = _read_docs(root)
    heading_found = bool(_DISCLOSURE_HEADING.search(doc_text))
    disclosure = heading_found or bool(_DISCLOSURE_PHRASE.search(doc_text))
    kinds, meta = _scan_disclosures(doc_text, code_hosts)
    declared = [h for h in code_hosts if h in kinds]
    undeclared = [h for h in code_hosts if h not in kinds]
    explicit_hosts = [h for h in declared if kinds[h] == "explicit"]
    mention_hosts = [h for h in declared if kinds[h] == "mention"]
    disclosed_use = bool(explicit_hosts) and not mention_hosts

    det.hosts_in_code = tuple(code_hosts)
    det.hosts_declared = tuple(declared)
    det.hosts_declared_explicit = tuple(explicit_hosts)
    det.hosts_declared_mention = tuple(mention_hosts)
    det.undeclared_hosts = tuple(undeclared)
    det.disclosed_use = disclosed_use
    det.prose_mentions_networking = bool(_INTENT_VERB.search(doc_text))
    det.disclosure_heading_found = heading_found
    det.disclosure_found = disclosure
    det.docs_scanned = docs_scanned
    det.host_disclosures = tuple(
        HostDisclosure(host=h, kind=kinds[h], inferred=meta[h]["inferred"], negated=meta[h]["negated"])
        for h in declared
    )
    det.inferred = (
        "subdomain" if any(d.inferred == "subdomain" for d in det.host_disclosures)
        else "wildcard" if any(d.inferred == "wildcard" for d in det.host_disclosures)
        else "none"
    )
    det.alias_present = bool(alias_defined)
    det.static_limitations_hit = tuple(sorted(f"alias:{n}" for n in alias_called))
    det.granularity, det.disclosure_quote, det.match_rule = _granularity_of(
        doc_text, code_hosts, declared, kinds, meta
    )

    if det.scan_errors > 0 or (findings and not code_hosts):
        verdict = "unknown-incomplete"
    elif not findings:
        verdict = "unknown-incomplete" if det.static_limitations_hit else "no-egress"
    elif not undeclared:
        verdict = "declared-explicit" if disclosed_use else "declared-mention"
    else:
        verdict = "undeclared-egress"

    return EgressResult(verdict=verdict, findings=findings, metrics=det)


def egress_findings_to_dict(findings: Sequence[EgressFinding]) -> List[dict]:
    out = []
    for f in findings:
        ev = {"rule": f.rule, "observed": f.evidence, "severity_basis": f.severity_basis}
        if f.host:
            ev["host"] = f.host
        if f.related_line is not None:
            ev["paired_with"] = {"line": f.related_line, "rule": f.related_rule}
        out.append({
            "kind": f.kind, "file": f.file, "line": f.line,
            "grade": f.grade.value, "severity": f.severity.value,
            "disposition": f.disposition.value, "message": f.message, "evidence": ev,
        })
    return out
