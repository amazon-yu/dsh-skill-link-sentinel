"""Runtime invariant self-checks (R6, doubao ruling L1 layer).

These are the "same piece of data is internally consistent" checks that a
test-suite fixture cannot cover: they run against the *real* report / summary
about to be emitted, on every scan. Each check is a pure function that either
passes silently or raises InvariantViolation with a machine-readable code.

Covered here (doubao R6 section 2, L1 row):
  I4   exemption explainability — excluded_exempt N <=> N detail rows and sha
  I5   exit-code contract — 0/1/2/3 mapping, provisional never changes exit
  I11  dual-audit join — overall_verdict monotone / idempotent / non-hiding
  I12  four-number accounting — total = scanned + failed + skipped, disjoint

Design notes
------------
* No I/O, no mutation, no dependency on network state. A check reads only the
  objects it is handed, so calling it twice is free and side-effect free.
* Violations are raised, not logged. A broken invariant means the report would
  lie; emitting it with a warning would still be a lie. Callers may downgrade a
  violation to a warning only for *forward-compatibility* probes (see
  ``check_all``), never for a genuinely impossible state.
* The functions deliberately accept plain dicts / primitives rather than the
  dataclasses, so survey.py (which builds summary dicts) and report.py (which
  builds report dicts) can both call them without circular imports.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple


class InvariantViolation(AssertionError):
    """Raised when an emitted artifact would violate a declared invariant."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"[{code}] {detail}")


# ---------------------------------------------------------------------------
# I4 — exemption explainability
# ---------------------------------------------------------------------------
def check_exemptions(
    *,
    excluded_exempt: int,
    exempt_details: Sequence[Mapping[str, Any]],
    exemptions_sha: Optional[str],
    exempt_truncated: bool = False,
) -> None:
    """excluded_exempt N <=> exactly N detail rows; sha == canon(details).

    When the detail list was capped (exempt_truncated), the count stays exact
    but the persisted detail file holds fewer rows — that is the one sanctioned
    exception, and it must be flagged, not silently accepted.
    """
    n = int(excluded_exempt or 0)
    rows = list(exempt_details or [])
    if n < 0:
        raise InvariantViolation("I4", f"excluded_exempt is negative: {n}")
    if not exempt_truncated and len(rows) != n:
        raise InvariantViolation(
            "I4",
            f"excluded_exempt={n} but exemptions.json has {len(rows)} detail rows",
        )
    if exempt_truncated and len(rows) > n:
        raise InvariantViolation(
            "I4", f"truncated detail rows ({len(rows)}) exceed counted exemptions ({n})"
        )
    if exemptions_sha is not None:
        canon = json.dumps(rows, ensure_ascii=False, indent=2, sort_keys=True)
        expected = hashlib.sha256(canon.encode("utf-8")).hexdigest()
        if exemptions_sha != expected:
            raise InvariantViolation(
                "I4",
                f"exemptions_sha={exemptions_sha!r} != sha256(canon(details))={expected!r}",
            )


# ---------------------------------------------------------------------------
# I5 — exit-code contract
# ---------------------------------------------------------------------------
EXIT_OK, EXIT_FINDINGS, EXIT_BLOCK, EXIT_SCAN_ERROR = 0, 1, 2, 3
_SEVERITY_RANK = {"suppress": 0, "note": 1, "warn": 2, "block": 3}
_GATE_RANK = {"low": 1, "warn": 2, "block": 3}


def expected_exit_code(
    *,
    dispositions: Sequence[str],
    fail_on: str = "warn",
    scan_error: bool = False,
    egress_verdict: Optional[str] = None,
    online_unresolved: bool = False,
) -> int:
    """Second, independent computation of exit_code_for()'s contract.

    Kept deliberately simple (no shared helpers with report.py) so a bug in
    report.py's table-driven implementation cannot hide behind the same bug
    here. The two must agree; ``check_exit_code`` asserts exactly that.

    ``dispositions`` are the raw disposition values of the findings (strings
    like "block"/"warn"/"note"), so callers pass ``[f.disposition.value ...]``
    without needing the Finding dataclass to be a Mapping.
    """
    if scan_error or online_unresolved:
        return EXIT_SCAN_ERROR
    gate = _GATE_RANK.get(fail_on, _GATE_RANK["warn"])
    worst = EXIT_FINDINGS if dispositions else EXIT_OK
    for disp in dispositions:
        rank = _SEVERITY_RANK.get(str(disp), 0)
        if rank >= gate:
            worst = EXIT_BLOCK
            break
    if egress_verdict == "unknown-incomplete":
        return EXIT_SCAN_ERROR
    if egress_verdict == "undeclared-egress" and worst < EXIT_SCAN_ERROR:
        return max(worst, EXIT_FINDINGS)
    return worst


def check_exit_code(
    *,
    actual: int,
    dispositions: Sequence[str],
    fail_on: str = "warn",
    scan_error: bool = False,
    egress_verdict: Optional[str] = None,
    provisional: bool = False,
    online_unresolved: bool = False,
) -> None:
    """Assert the emitted exit code equals the independent contract value.

    ``provisional`` (network-assisted scan) is accepted as a label only: it
    must never alter the exit code. Passing it here documents that promise and
    lets a future refactor that accidentally couples them get caught.
    """
    expected = expected_exit_code(
        dispositions=dispositions, fail_on=fail_on, scan_error=scan_error,
        egress_verdict=egress_verdict, online_unresolved=online_unresolved,
    )
    if int(actual) != expected:
        raise InvariantViolation(
            "I5",
            f"exit code {actual} != contract {expected} "
            f"(fail_on={fail_on}, findings={len(dispositions)}, "
            f"egress={egress_verdict!r}, provisional={provisional}, "
            f"online_unresolved={online_unresolved})",
        )


# ---------------------------------------------------------------------------
# I11 — dual-audit join (overall_verdict)
# ---------------------------------------------------------------------------
_SCAN_LEVEL = ("error", "unresolved")
_PROMOTION = {
    "undeclared-egress": "egress",
    "unknown-incomplete": "unresolved",
}
_VERDICT_BADNESS = {
    "clean": 0, "notes": 1, "monetised": 2, "egress": 3, "unresolved": 4, "error": 5,
}


def join_verdict(link_verdict: str, egress_verdict: Optional[str]) -> str:
    """Independent restatement of report.overall_verdict's join rule."""
    if link_verdict in _SCAN_LEVEL:
        return link_verdict
    promoted = _PROMOTION.get(egress_verdict or "")
    return promoted if promoted else link_verdict


def check_dual_audit_join(
    *,
    link_verdict: str,
    egress_verdict: Optional[str],
    overall_verdict: str,
) -> None:
    """The join must be correct, idempotent, monotone and non-hiding.

    * correct      — equals the independently computed join
    * idempotent   — joining the result with the same egress changes nothing
    * monotone     — a worse egress verdict cannot produce a better result
    * non-hiding   — an egress scan-level verdict is never diluted by a calm
                     link verdict (and vice versa)
    """
    expected = join_verdict(link_verdict, egress_verdict)
    if overall_verdict != expected:
        raise InvariantViolation(
            "I11",
            f"overall_verdict={overall_verdict!r} != join({link_verdict!r},"
            f" {egress_verdict!r})={expected!r}",
        )
    # Idempotence: join(join(a, e), e) == join(a, e).
    again = join_verdict(expected, egress_verdict)
    if again != expected:
        raise InvariantViolation(
            "I11", f"join is not idempotent: {expected!r} -> {again!r}"
        )
    # Non-hiding: either input's scan-level verdict must survive the join.
    if link_verdict in _SCAN_LEVEL and overall_verdict != link_verdict:
        raise InvariantViolation(
            "I11", f"link scan verdict {link_verdict!r} was hidden by {overall_verdict!r}"
        )
    if egress_verdict == "unknown-incomplete" and overall_verdict == "clean":
        raise InvariantViolation("I11", "incomplete egress audit was hidden by a clean verdict")
    # Monotonicity over the declared badness order, for the common promotion
    # states (declared egress states intentionally leave the verdict untouched).
    if egress_verdict in _PROMOTION:
        if _VERDICT_BADNESS.get(overall_verdict, -1) < _VERDICT_BADNESS.get(link_verdict, -1):
            raise InvariantViolation(
                "I11", f"join was not monotone: {link_verdict!r} -> {overall_verdict!r}"
            )


# ---------------------------------------------------------------------------
# I12 — four-number accounting
# ---------------------------------------------------------------------------
def check_summary_accounting(
    *,
    repos_total: int,
    repos_scanned: int,
    repos_failed: int,
    skipped: int = 0,
    rate_limited: int = 0,
    verdict_distribution: Optional[Mapping[str, int]] = None,
    monetised_share: Optional[str] = None,
) -> None:
    """total = scanned + failed + skipped, disjoint; rates use scanned only.

    ``rate_limited`` is a separate axis (a repo can be both rate-limited and
    failed); the invariant is that it is never *counted as* a failure. Here we
    only assert it never inflates the four-number sum.
    """
    total, scanned, failed, skip = (
        int(repos_total), int(repos_scanned), int(repos_failed), int(skipped)
    )
    if min(total, scanned, failed, skip) < 0:
        raise InvariantViolation("I12", "negative census number")
    if total != scanned + failed + skip:
        raise InvariantViolation(
            "I12",
            f"repos_total={total} != scanned({scanned}) + failed({failed}) + skipped({skip})",
        )
    if int(rate_limited or 0) > total:
        raise InvariantViolation(
            "I12", f"rate_limited={rate_limited} exceeds repos_total={total}"
        )
    if verdict_distribution is not None:
        denom = sum(int(v) for v in verdict_distribution.values())
        if denom != scanned:
            raise InvariantViolation(
                "I12",
                f"verdict_distribution sums to {denom} != repos_scanned={scanned}",
            )
    if monetised_share is not None:
        parts = str(monetised_share).split("/")
        if len(parts) != 2 or parts[1] != str(scanned):
            raise InvariantViolation(
                "I12", f"monetised_share={monetised_share!r} has denominator != {scanned}"
            )


# ---------------------------------------------------------------------------
# Convenience: run every applicable check against an emitted report/summary.
# ---------------------------------------------------------------------------
def check_report(report: Mapping[str, Any], *, detail_rows: Optional[Sequence[Mapping[str, Any]]] = None) -> List[str]:
    """Run all report-side checks (I4, I11). Returns the codes that passed."""
    passed: List[str] = []
    det = (report.get("metrics") or {}).get("deterministic") or {}
    egress = report.get("egress") or {}
    egress_metrics = egress.get("metrics") or {}

    check_exemptions(
        excluded_exempt=int(det.get("excluded_exempt") or 0),
        exempt_details=detail_rows or [],
        exemptions_sha=report.get("exemptions_sha"),
        exempt_truncated=bool(det.get("exempt_truncated", False)),
    )
    passed.append("I4")

    check_dual_audit_join(
        link_verdict=_link_verdict_of(report),
        egress_verdict=egress.get("verdict"),
        overall_verdict=str(report.get("verdict", "")),
    )
    passed.append("I11")
    return passed


def _link_verdict_of(report: Mapping[str, Any]) -> str:
    """Recover the link-only verdict from an emitted report.

    The report stores only the joined verdict plus the egress verdict. Inverting
    the join is exact for the scan-level states; for promotion states the
    pre-join value is not recoverable, so the check treats the joined value as
    the link value (which is the conservative, idempotent case).
    """
    verdict = str(report.get("verdict", "clean"))
    egress = (report.get("egress") or {}).get("verdict")
    if verdict in _PROMOTION.values() and egress in _PROMOTION:
        return "clean"
    return verdict


def check_summary(summary: Mapping[str, Any]) -> List[str]:
    """Run summary-side checks (I12). Returns the codes that passed."""
    check_summary_accounting(
        repos_total=summary.get("repos_total", 0),
        repos_scanned=summary.get("repos_scanned", 0),
        repos_failed=summary.get("repos_failed", 0),
        skipped=summary.get("skipped", 0),
        rate_limited=summary.get("rate_limited", 0),
        verdict_distribution=summary.get("verdict_distribution"),
        monetised_share=summary.get("monetised_share"),
    )
    return ["I12"]
