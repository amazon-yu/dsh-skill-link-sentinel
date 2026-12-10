"""Static egress audit: assemble graded findings, disclosure verdict, and report dicts.

Driver/collection lives in egress_probe.py; disclosure pairing and severity-map
lookup live in egress_match.py. This module grades hits, runs scan_egress(),
and serialises findings.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field, replace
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
    _has_disclosure_phrase,
    _has_intent_verb,
    _host_like,
    _load_severity_map as _load_severity_map_from,
    _normalize_host,
    _scan_disclosures,
    severity_for,
)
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
    _read_docs_detailed,
    _read_lines,
    render_sink_table,
    sink_rows,
    sink_sites,
)
from .models import GRADE_RANK, SEVERITY_RANK, Disposition, Grade, Severity
from .rules import disposition_for
from .walk import MAX_WALK_FILES, collect_checked


def _load_severity_map() -> Dict[str, Dict[str, str]]:
    return _load_severity_map_from(_SEVERITY_MAP_PATH)


_THIS_SCANNER_DIR = Path(__file__).resolve().parent
_OWN_RULE_FILES = frozenset({"egress.py", "egress_probe.py", "egress_match.py"})
_TEST_FILE = re.compile(r"(^|[/\\])(tests?\.py|conftest\.py|test_[^/\\]*\.py)$")


def _compute_own_shas() -> Dict[str, str]:
    shas: Dict[str, str] = {}
    for name in _OWN_RULE_FILES:
        fp = _THIS_SCANNER_DIR / name
        try:
            shas[name] = hashlib.sha256(fp.read_bytes()).hexdigest()
        except OSError:
            continue
    return shas


_OWN_FILE_SHAS = _compute_own_shas()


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
    disclosure_source: Optional[str] = None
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

# `disposition` must answer "what should the reader do about THIS report", not
# "how bad would this be if it were undisclosed". For a declared run the answer
# is note — the host is named and the reader has what they need. Only an
# undeclared host keeps the grade x severity matrix value. Without this fold a
# Grade A content_egress (matrix: BLOCK) sat inside a declared-explicit report
# that exits 0, so `disposition=block` and `exit 0` described the same run.
_EFFECTIVE_DISPOSITION: Dict[str, Optional[Disposition]] = {
    "no-egress": Disposition.SUPPRESS,
    "declared-explicit": Disposition.NOTE,
    "declared-mention": Disposition.NOTE,
    # `unknown-incomplete` keeps the matrix value on purpose: the scan did not
    # finish, so a Grade A hit that did surface is exactly what the reader must
    # not be told to ignore.
    "unknown-incomplete": None,
    "undeclared-egress": None,   # keep the matrix value
}


def _fold_dispositions(verdict: str, findings: List["EgressFinding"]) -> List["EgressFinding"]:
    """Apply the verdict's reader-facing disposition; grade and severity stay put."""
    effective = _EFFECTIVE_DISPOSITION.get(verdict)
    if effective is None:
        return findings
    return [replace(f, disposition=effective) for f in findings]


def _grade_for(kind: str, *, tree_only: bool = False) -> Tuple[Grade, Severity, str]:
    if kind == EgressKind.CONTENT_EGRESS and tree_only:
        return _TREE_ONLY_OVERRIDE
    return _GRADE_TABLE[kind]


def _is_own_rule_table(p: Path) -> bool:
    """True ONLY when *p* is genuinely this scanner's own rule file (exact
    realpath or byte-identical SHA-256). A third-party repo naming a malicious
    script ``scanner/egress.py`` will never match."""
    if p.name not in _OWN_RULE_FILES:
        return False
    own_target = _THIS_SCANNER_DIR / p.name
    try:
        if p.resolve() == own_target.resolve():
            return True
        expected_sha = _OWN_FILE_SHAS.get(p.name)
        if expected_sha and hashlib.sha256(p.read_bytes()).hexdigest() == expected_sha:
            return True
    except OSError:
        return False
    return False


def _is_own_report_artifact(p: Path) -> bool:
    """True for this tool's own JSON report, or the sidecar written beside it.

    `action.yml` writes the report into the scan root by default, and
    `_in_scope` accepts `.json` because config files can legitimately carry
    hosts. Feeding the report back in made a second run audit its own output:
    the `evidence` field echoes source lines, so `files_scanned` and
    `sinks_found` grew between two runs on an unchanged tree — which breaks the
    "two offline runs are byte-identical" guarantee the tests pin.
    """
    if p.suffix.lower() != ".json":
        return False
    try:
        if p.stat().st_size > 16 * 1024 * 1024:
            return False
        head = p.read_text(encoding="utf-8", errors="replace")[:512]
    except OSError:
        return False
    if '"tool"' in head and "dsh-skill-link-sentinel" in head:
        return True
    if p.name.endswith(".exemptions.json"):
        sibling = p.with_name(p.name[: -len(".exemptions.json")] + ".json")
        try:
            sib_head = sibling.read_text(encoding="utf-8", errors="replace")[:512]
        except OSError:
            return False
        return '"tool"' in sib_head and "dsh-skill-link-sentinel" in sib_head
    return False


def _is_genuine_sentinel_repo(root: Path) -> bool:
    """True only when *root* ships the real sentinel scanner rule table (by
    realpath or SHA-256). Writing ``skill-link-sentinel`` in a fake SKILL.md
    never exempts ``tests/test_*.py``."""
    for rel in ("skills/dsh-skill-link-sentinel/scanner/egress_probe.py",
                "scanner/egress_probe.py"):
        cand = root / rel
        if cand.is_file() and _is_own_rule_table(cand):
            return True
    return False


def _locate_quote_source(chunks: Sequence[Tuple[str, str]], quote: Optional[str]) -> Optional[str]:
    if not quote:
        return None
    for rel, text in chunks:
        for ln in text.splitlines():
            if ln.strip() == quote:
                return rel
    return None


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
    genuine_self = _is_genuine_sentinel_repo(root)

    def _in_audit(p: Path) -> bool:
        if not _in_scope(p):
            return False
        if skip_self and self_dir is not None and self_dir in p.parents:
            return False
        if _is_own_rule_table(p):
            return False
        if _is_own_report_artifact(p):
            return False
        if genuine_self and _TEST_FILE.search(p.name):
            return False
        return True

    files, files_skipped_cap, walk_errs = collect_checked(root, keep=_in_audit, limit=MAX_WALK_FILES)
    det.scan_errors += walk_errs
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
    doc_chunks, docs_scanned, doc_errors = _read_docs_detailed(
        root, skip_self=skip_self, self_dir=self_dir
    )
    det.scan_errors += doc_errors
    doc_text = "\n".join(text for _rel, text in doc_chunks)

    heading_found = bool(_DISCLOSURE_HEADING.search(doc_text))
    disclosure = heading_found or _has_disclosure_phrase(doc_text)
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
    det.prose_mentions_networking = _has_intent_verb(doc_text)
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
    det.disclosure_source = _locate_quote_source(doc_chunks, det.disclosure_quote)

    has_hostless_finding = any(f.host is None for f in findings)
    if det.scan_errors > 0 or has_hostless_finding or bool(det.static_limitations_hit):
        verdict = "unknown-incomplete"
    elif not findings:
        verdict = "no-egress"
    elif not undeclared:
        verdict = "declared-explicit" if disclosed_use else "declared-mention"
    else:
        verdict = "undeclared-egress"

    # Fold the verdict back into every finding's disposition. Grade/severity
    # keep saying how bad the pattern is; disposition says what to do now.
    findings = _fold_dispositions(verdict, findings)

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
