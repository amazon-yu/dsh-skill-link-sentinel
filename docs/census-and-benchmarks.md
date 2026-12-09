# Census Round 1 & Measured Performance Notes

Archived engineering notes moved out of the top-level README.

## 1. Round-1 Census (2026-12-07, commit `9eae91f`)

Audited 149 repositories from [awesome-dsh-plugin](https://github.com/yumingxuan675-droid/awesome-dsh-plugin) via shallow clone (1 repo deleted, 148 scanned; offline mode, no shortlink resolution). Dataset definitions live in [census-datasets.md](census-datasets.md).

- Static `undeclared-egress` candidates: 9 / 148 (6.1% of all scanned; 12.7% of the 71 repos with a determinate egress verdict).
- `clean`: 60 / 148 (40.5%); `unresolved`: 80 / 148 (54.1%, of which 77 came from `unknown-incomplete` due to hostless structural findings or read errors).

Manual line-by-line review of all 9 static candidates:

| Classification | Count | Notes |
| --- | --- | --- |
| Confirmed hidden egress | 0 | 0 / 148 after manual review |
| Disclosure granularity | 1 | `GeekRicardo/claude-in-dsh`: README documented the usage feature, omitted `api.anthropic.com` ([issue #1](https://github.com/GeekRicardo/claude-in-dsh/issues/1)) |
| False positive | 8 | Placeholder/loopback hosts (6), XML namespace constants (2), security-test dummy origins (3); repos overlapped |

## 2. I1 Declaration Lint Replay (`scripts/gold_replay.py`)

Running `scripts/declaration_lint.py` (see [declaration-lint.md](declaration-lint.md)) on the same 9 clones:

| Verdict | Count | Summary |
| --- | --- | --- |
| `GREEN` | 7 | Source matches docs (placeholders and XML namespaces excluded) |
| `RED` | 1 | `GeekRicardo/claude-in-dsh`: `api.anthropic.com @ lib/index.js:3989` |
| `FP` | 1 | `zhangfac-888/personal-memory`: `react.dev` error-message string in bundle, no call site |

## 3. Measured Performance & Reduction Notes

- Path-resolution caching in `doc_refs.py` (`Path.resolve()` avoidance on Windows): 61-repo census dropped from 9.02s to 2.98s (3.03x) with byte-identical JSON output.
- Process-pool concurrency (`scripts/survey.py --jobs 4`): 1.42x speedup (~35% parallel efficiency).
- Line-count reduction analysis: see [r7-compression-report.md](r7-compression-report.md).
