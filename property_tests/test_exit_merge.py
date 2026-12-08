# P-Exit / P-Merge — four-code contract + dual-audit join law (I5 / I11).
#
# These are the two blind spots lead missed in R6 v1 (豆包 E1/E2 + I11):
#   * exit code is FOUR-valued (0 ok / 1 findings / 2 block / 3 scan-error),
#     not three — conflating 1 with 0 hides low-level findings from CI;
#   * overall_verdict is a join of two independent audits, which must be
#     correct / idempotent / monotone / non-hiding.
#
# L4 "穷举/差分" layer: disposition x fail_on is only 4 x 3 combinations, and
# the join domain is 6 x 7 values — small enough to enumerate exhaustively
# rather than sample. This is stronger than hypothesis sampling, so no @given
# here on purpose (豆包 R6 Q2: L4 = exhaustive/differential).
import itertools

from harness import Property

from scanner.invariant_check import (
    check_dual_audit_join, check_exit_code, expected_exit_code, join_verdict,
)
from scanner.models import Disposition
from scanner.report import (
    EXIT_BLOCK, EXIT_FINDINGS, EXIT_OK, EXIT_SCAN_ERROR,
    exit_code_for, overall_verdict,
)

_EXIT_CODES = (EXIT_OK, EXIT_FINDINGS, EXIT_BLOCK, EXIT_SCAN_ERROR)
_FAIL_ON = ("low", "warn", "block")
_DISPOSITIONS = tuple(d.value for d in Disposition) + ("suppress", "note", "warn", "block")
_LINK_VERDICTS = ("clean", "notes", "monetised", "egress", "unresolved", "error")
_EGRESS_VERDICTS = (
    None, "declared-explicit", "declared-mention", "no-egress",
    "undeclared-egress", "unknown-incomplete",
)


# ---- P-Exit: the four-code contract under exhaustive enumeration ----------

def test_exit_code_contract_exhaustive():
    """Every (disposition set, fail_on, scan_error, egress) -> code agrees."""
    # Exhaustive over single-disposition sets (the interesting boundary), plus
    # empty and mixed sets; each cross fail_on x scan_error x egress.
    disp_sets = [()] + [(d,) for d in _DISPOSITIONS]
    disp_sets += [
        ("note", "block"), ("warn", "note"), ("suppress", "warn"),
        ("block", "warn", "note"),
    ]
    for disps, gate, scan_err, eg in itertools.product(
        disp_sets, _FAIL_ON, (False, True), _EGRESS_VERDICTS
    ):
        independent = expected_exit_code(
            dispositions=disps, fail_on=gate, scan_error=scan_err,
            egress_verdict=eg,
        )
        assert independent in _EXIT_CODES
        # The runtime check accepts exactly the contract value and rejects all
        # other codes — proving the gate is real, not decorative.
        check_exit_code(actual=independent, dispositions=disps, fail_on=gate,
                        scan_error=scan_err, egress_verdict=eg)
        for wrong in _EXIT_CODES:
            if wrong == independent:
                continue
            try:
                check_exit_code(actual=wrong, dispositions=disps, fail_on=gate,
                                scan_error=scan_err, egress_verdict=eg)
            except AssertionError:
                pass
            else:
                raise AssertionError(
                    f"I5 gate missed wrong code {wrong} for {disps}/{gate}/{scan_err}/{eg}"
                )


def test_exit_code_for_matches_contract_on_real_findings():
    """report.exit_code_for (table-driven) == independent contract, by diff."""
    class _F:
        def __init__(self, disp):
            self.disposition = Disposition(disp)

    class _E:
        def __init__(self, verdict):
            self.verdict = verdict

    for disps, gate, scan_err, eg in itertools.product(
        [(), ("note",), ("warn",), ("block",), ("note", "block")],
        _FAIL_ON, (False, True), _EGRESS_VERDICTS,
    ):
        findings = [_F(d) for d in disps]
        egress_obj = _E(eg) if eg is not None else None
        actual = exit_code_for(findings, fail_on=gate, scan_error=scan_err,
                               egress=egress_obj)
        contract = expected_exit_code(
            dispositions=disps, fail_on=gate, scan_error=scan_err, egress_verdict=eg,
        )
        assert actual == contract, (
            f"exit_code_for={actual} != contract={contract} for {disps}/{gate}/{scan_err}/{eg}"
        )


# ---- P-Merge: dual-audit join law under exhaustive enumeration ------------

def test_join_is_correct_idempotent_monotone_non_hiding():
    """For all 6 link x 7 egress states, the join obeys all four laws."""
    for link, eg in itertools.product(_LINK_VERDICTS, _EGRESS_VERDICTS):
        expected = join_verdict(link, eg)
        actual = overall_verdict(link, eg)
        assert actual == expected, (
            f"overall_verdict({link},{eg})={actual} != oracle {expected}"
        )
        # idempotence + non-hiding + monotonicity, checked by the runtime gate
        check_dual_audit_join(link_verdict=link, egress_verdict=eg,
                              overall_verdict=actual)
        # A hiding join (e.g. always claiming clean) must be rejected.
        try:
            check_dual_audit_join(link_verdict=link, egress_verdict=eg,
                                  overall_verdict="clean")
        except AssertionError:
            pass
        else:
            if expected != "clean":
                raise AssertionError(f"I11 gate missed hiding for {link}/{eg}")


def test_join_monotonicity_over_badness_order():
    """A worse link verdict never yields a better joined verdict."""
    badness = {"clean": 0, "notes": 1, "monetised": 2,
               "egress": 3, "unresolved": 4, "error": 5}
    for eg in _EGRESS_VERDICTS:
        ordered = sorted(_LINK_VERDICTS, key=lambda v: badness[v])
        joined = [badness[join_verdict(v, eg)] for v in ordered]
        assert joined == sorted(joined), (
            f"join not monotone over link badness for egress={eg}: {joined}"
        )


PROPERTIES = [
    Property("P-Exit.code-contract-exhaustive", test_exit_code_contract_exhaustive),
    Property("P-Exit.code-for-matches-contract", test_exit_code_for_matches_contract_on_real_findings),
    Property("P-Merge.join-laws-exhaustive", test_join_is_correct_idempotent_monotone_non_hiding),
    Property("P-Merge.join-monotone", test_join_monotonicity_over_badness_order),
]
