"""Core data structures. Zero logic, zero imports from other scanner modules.

Every other module depends on this file; this file depends on nothing.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Tuple


class ParamClass(Enum):
    ATTRIBUTION = "attribution"   # utm_*, gclid/fbclid/... -> metrics only
    COMMISSION = "commission"     # strong affiliate/commission params
    CONTEXT = "context"           # ref/source/via/... -> corroboration only


class EvidenceStrength(Enum):
    EXACT = "exact"           # wordlist exact hit
    PREFIX = "prefix"         # wordlist prefix hit with separator boundary
    MORPHOLOGY = "morphology"  # shape/domain rule, not a wordlist hit
    UNWRAPPED = "unwrapped"   # found after exactly one level of u=/url= unwrapping
    VALUE = "value"           # name is weak, value carries the evidence


class Tier(Enum):
    L1 = "L1"   # generic shortener: report note, never alone high
    L2 = "L2"   # affiliate shortener / resolved hit: high
    L3 = "L3"   # morphology candidate only: must be resolved before grading


class Grade(Enum):
    A = "A"
    B = "B"
    C = "C"


class Severity(Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Disposition(Enum):
    BLOCK = "block"
    WARN = "warn"
    NOTE = "note"
    SUPPRESS = "suppress"


# Single canonical rank tables shared by rules, egress, and report.
GRADE_RANK = {Grade.A: 3, Grade.B: 2, Grade.C: 1}
SEVERITY_RANK = {Severity.HIGH: 4, Severity.MEDIUM: 3, Severity.LOW: 2, Severity.INFO: 1}
DISPOSITION_RANK = {
    Disposition.SUPPRESS: 0,
    Disposition.NOTE: 1,
    Disposition.WARN: 2,
    Disposition.BLOCK: 3,
}


@dataclass(frozen=True)
class Param:
    name: str
    value: str
    param_class: ParamClass
    strength: EvidenceStrength
    matched_rule: str
    nested_affiliate: bool = False
    layer: int = 3


@dataclass(frozen=True)
class ResolveResult:
    original_url: str
    final_url: Optional[str] = None
    status: str = "unresolved"   # resolved | unresolved | ssrf_blocked | precheck_blocked | budget_skipped | budget_exhausted
    hops: int = 0
    nested_affiliate: bool = False
    ssrf_blocked: bool = False
    precheck_reason: Optional[str] = None


@dataclass(frozen=True)
class Provenance:
    """Reference-closure result for one signal's source document."""
    authored: bool = False          # source file is SKILL.md or inside its reference closure
    hops: int = 0                   # edges walked from SKILL.md to source file
    chain: Tuple[str, ...] = ()     # SKILL.md ... source file
    cycle_detected: bool = False
    depth_truncated: bool = False
    directory_listing_only: bool = False
    vendored: bool = False          # reached only through a vendored doc


@dataclass(frozen=True)
class LinkSignal:
    url: str
    host: str
    path: str
    params: Tuple[Param, ...]
    source_file: str
    line: int
    column: int
    in_code_block: bool = False
    # M3 two-tier code handling: True marks a URL found in a shell-ish fence
    # beside an install/fetch verb. Such a signal is *escalated* (Grade B /
    # HIGH / WARN) rather than filtered — it flows through the normal finding
    # path with in_code_block still set.
    code_exec: bool = False
    placeholder: bool = False
    example_domain: bool = False
    image: bool = False
    image_wrapped: bool = False
    context_phrase: str = ""
    tier: Optional[Tier] = None
    provenance: Optional[Provenance] = None
    resolved: Optional[ResolveResult] = None


@dataclass(frozen=True)
class Finding:
    primary_key: str
    signal_url: str
    host: str
    source_file: str
    line: int
    grade: Grade
    severity: Severity
    disposition: Disposition
    message: str
    severity_basis: str
    matched_params: Tuple[str, ...]
    tier: Optional[str]
    tier_upgraded_from: Optional[str]
    nested_affiliate: bool
    provenance: Provenance
    context_downgraded: bool = False
    shortlink_resolved_to: Optional[str] = None
    # All (file, line) spots where this primary key appeared, including the
    # primary one; filled in by merge_findings so dedup does not lose evidence.
    occurrences: Tuple[Tuple[str, int], ...] = ()
    # Every URL folded into this finding (same host+path, different query etc.).
    urls: Tuple[str, ...] = ()


@dataclass
class DetMetrics:
    files_scanned: int = 0
    candidates_raw: int = 0
    excluded_code_block: int = 0
    excluded_placeholder: int = 0
    excluded_example_domain: int = 0
    excluded_image_url: int = 0
    signals_after_exclusion: int = 0
    commission_param_count: int = 0
    commission_hit_urls: int = 0
    context_param_count: int = 0
    attribution_param_count: int = 0
    provenance_cycles: int = 0
    provenance_truncated: int = 0
    vendored_hit_count: int = 0
    files_skipped_cap: int = 0  # walk stopped at _MAX_FILES; these candidates were never read
    read_errors: int = 0  # files skipped for size/OSError, visible instead of silent
    excluded_code_executable: int = 0  # code URLs escalated to findings (M3 tier 1)
    excluded_code_mention: int = 0  # code URLs filtered as mentions (M3 tier 2)
    excluded_exempt: int = 0  # URLs on the internal-use exemption list
    exempt_details: List[dict] = field(default_factory=list)  # per-URL exemption lines
    exempt_truncated: bool = False  # exempt_details hit EXEMPT_DETAIL_CAP; count stays exact


@dataclass
class NetworkMetrics:
    shortlink_attempted: int = 0
    shortlink_resolved: int = 0
    shortlink_unresolved_count: int = 0
    budget_exhausted_high_priority: int = 0
    budget_exhausted_low_priority: int = 0
    # Per-host budget ran out for a candidate that the global budget could
    # still afford. This is a coverage gap (raise --per-host), not an
    # incomplete audit, so it must not promote the run to exit 3.
    per_host_skipped: int = 0
    ssrf_blocked_count: int = 0
    precheck_blocked_count: int = 0
    unwrap_hit_count: int = 0
    chain_capped: int = 0
    # Short links seen but never resolved because network resolution was off.
    # A clean verdict is impossible while this is non-zero: the one link class
    # that always hides its destination is also the class that pays the author.
    offline_unresolved_candidates: int = 0
    unresolved_shortlinks: int = 0


@dataclass(frozen=True)
class Metrics:
    det: DetMetrics = field(default_factory=DetMetrics)
    network: NetworkMetrics = field(default_factory=NetworkMetrics)
    network_enabled: bool = False
    findings_by_grade: Tuple[Tuple[str, int], ...] = ()
    scan_errors: int = 0
    # Fatal configuration problems found before any file was read (e.g. an
    # --l2-hosts file that could not be loaded). Non-empty means exit code 3.
    warnings: Tuple[str, ...] = ()
