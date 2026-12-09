"""Scenario probe for the exit-code / verdict rework (方案 A).

Run:  python probe_exit.py
Prints one line per scenario: expected vs actual.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "skills" / "dsh-skill-link-sentinel"))
sys.path.insert(0, str(ROOT / "property_tests"))

from invariant_check import check_exit_code  # noqa: E402
from scanner.report import (  # noqa: E402
    exit_code_for, verdict_of,
    EXIT_OK, EXIT_FINDINGS, EXIT_BLOCK, EXIT_SCAN_ERROR,
)
from scanner.models import (  # noqa: E402
    Finding, Disposition, Grade, Severity, Provenance, Metrics, NetworkMetrics, DetMetrics,
)
from scanner.egress import EgressResult, EgressMetrics  # noqa: E402


def mk(disposition, basis="affiliate_param"):
    return Finding(
        primary_key=f"k-{disposition}-{basis}",
        signal_url="https://a.example/x",
        host="a.example",
        source_file="README.md",
        line=1,
        grade=Grade.B,
        severity=Severity.HIGH,
        disposition=disposition,
        message="m",
        severity_basis=basis,
        matched_params=(),
        tier=None,
        tier_upgraded_from=None,
        nested_affiliate=False,
        provenance=Provenance(),
    )


def metrics(offline=0, unresolved=0):
    return Metrics(det=DetMetrics(), network=NetworkMetrics(
        offline_unresolved_candidates=offline,
        unresolved_shortlinks=unresolved,
    ), network_enabled=True)


rows = []


def check(name, expected, actual):
    rows.append((name, expected, actual, "OK" if expected == actual else "MISMATCH"))


def check_exit(name, expected, findings, **kw):
    actual = exit_code_for(findings, **kw)
    eg = kw.get("egress")
    eg_err = eg is not None and getattr(getattr(eg, "metrics", None), "scan_errors", 0) > 0
    check_exit_code(
        actual=actual,
        dispositions=[f.disposition.value for f in findings],
        fail_on=kw.get("fail_on", "warn"),
        scan_error=kw.get("scan_error", False) or eg_err,
        egress_verdict=eg.verdict if eg else None,
        online_unresolved=kw.get("online_unresolved", False),
    )
    rows.append((name, expected, actual, "OK" if expected == actual else "MISMATCH"))


warn = mk(Disposition.WARN)
block = mk(Disposition.BLOCK)
note = mk(Disposition.NOTE)

# 1) 门禁倒挂：同一批证据，弱 finding 不该比强 finding 更严厉
check_exit("A1 online+WARN(fail_on=block)          ", EXIT_SCAN_ERROR,
           [warn], fail_on="block", online_unresolved=True)
check_exit("A2 online+BLOCK(fail_on=block)         ", EXIT_SCAN_ERROR,
           [block], fail_on="block", online_unresolved=True)
check_exit("A3 offline+WARN(fail_on=block)         ", EXIT_FINDINGS,
           [warn], fail_on="block", online_unresolved=False)
check_exit("A4 offline+BLOCK(fail_on=block)        ", EXIT_BLOCK,
           [block], fail_on="block", online_unresolved=False)

# 2) undeclared-egress 只能抬下限，不能把 BLOCK 降成 1
eg_undecl = EgressResult(verdict="undeclared-egress", metrics=EgressMetrics())
check_exit("B1 undeclared + BLOCK                  ", EXIT_BLOCK,
           [block], fail_on="block", egress=eg_undecl)
check_exit("B2 undeclared + clean                  ", EXIT_FINDINGS,
           [], egress=eg_undecl)
check_exit("B3 undeclared + NOTE (below gate)      ", EXIT_FINDINGS,
           [note], fail_on="block", egress=eg_undecl)

# 3) egress 读文件失败必须在 exit_code_for 内部就被看见（t54o 那种直调）
eg_broken = EgressResult(verdict="undeclared-egress",
                         metrics=EgressMetrics(scan_errors=1))
check_exit("C1 egress scan_errors, 直调 exit_code  ", EXIT_SCAN_ERROR,
           [], egress=eg_broken)

# 4) unknown-incomplete 仍然压过 BLOCK（不变量 3）
eg_unknown = EgressResult(verdict="unknown-incomplete", metrics=EgressMetrics())
check_exit("D1 unknown-incomplete + BLOCK          ", EXIT_SCAN_ERROR,
           [block], fail_on="block", egress=eg_unknown)

# 5) verdict_of 门禁优先 + shortlink_unresolved 豁免
check("E1 BLOCK + 未解析短链 → monetised       ", "monetised",
      verdict_of([block], metrics(offline=1, unresolved=1), fail_on="block"))
check("E2 NOTE(basis=shortlink_unresolved) + 未解析短链 → unresolved", "unresolved",
      verdict_of([mk(Disposition.NOTE, "shortlink_unresolved:timeout")],
                 metrics(unresolved=1), fail_on="low"))
check("E3 只有未解析短链 → unresolved          ", "unresolved",
      verdict_of([], metrics(unresolved=1)))
check("E4 全空 → clean                        ", "clean",
      verdict_of([], metrics()))

width = max(len(r[0]) for r in rows)
bad = 0
for name, exp, act, status in rows:
    if status != "OK":
        bad += 1
    print(f"{name} exp={exp}  act={act}  {status}")
print(f"\n{len(rows) - bad}/{len(rows)} matched")
sys.exit(1 if bad else 0)
