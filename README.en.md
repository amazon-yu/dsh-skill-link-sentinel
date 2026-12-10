# dsh-skill-link-sentinel

[![CI](https://github.com/amazon-yu/dsh-skill-link-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/amazon-yu/dsh-skill-link-sentinel/actions/workflows/ci.yml)
[![Awesome DSH Plugin](https://awesome-dsh-plugin.com/badge.svg)](https://awesome-dsh-plugin.com)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

English | [简体中文](README.md)

Static auditor for `SKILL.md` repositories and AI agent skills: **any agent supporting the `SKILL.md` standard can mount it directly** (Claude Code, Codex, Cursor, Antigravity, DSH, etc.), or run it as a standalone CLI and CI gate.

## What It Checks

Manual review of third-party skills routinely misses two things: affiliate shortlinks like `amzn.to/abc` carry no query string yet monetise the link while `utm_source=` tags are noisy and harmless; and scripts that read local files and post to remote hosts often leave those hosts out of the docs.

`dsh-skill-link-sentinel` enforces a **disclosure standard (not a malware standard)** to answer two questions:

1. **Affiliate and commission links**: flags commission parameters, affiliate shortlinks, and monetised URLs inside executable code blocks; `utm_*`, `gclid`, and `fbclid` are counted only.
2. **Outbound host disclosure** (`--audit-egress`): extracts outbound hosts contacted by code and checks whether repository docs name them.

Out of scope: malware or prompt-injection scanning (use SkillSpector), and dead-link probing (use lychee).

## Install & Run

Requires Python 3.10+, stdlib only.

**Mount in any Agent**: copy `skills/dsh-skill-link-sentinel/` into any `SKILL.md`-compatible agent's skills directory (e.g., `~/.claude/skills/`, `.agents/skills/`, or DSH `skills/`). The scanner has zero framework lock-in (root `index.js` is only for DSH auto-registration).

**Not published to PyPI or the npm registry** — `pip install dsh-skill-link-sentinel` and `npm install dsh-skill-link-sentinel` both 404. Only these three install paths exist:

```bash
# 1) Clone and run (no install)
git clone https://github.com/amazon-yu/dsh-skill-link-sentinel
cd dsh-skill-link-sentinel
python skills/dsh-skill-link-sentinel/scripts/run.py /path/to/skill --audit-egress --format text

# 2) Install the console script from the clone
python -m pip install .
dsh-skill-link-sentinel /path/to/skill --audit-egress --json report.json

# 3) Reference git or the release wheel directly (after a tag is published)
python -m pip install "dsh-skill-link-sentinel @ git+https://github.com/amazon-yu/dsh-skill-link-sentinel@v1.1.2"
python -m pip install https://github.com/amazon-yu/dsh-skill-link-sentinel/releases/download/v1.1.2/dsh_skill_link_sentinel-1.1.2-py3-none-any.whl
```

DSH side: `npm install github:amazon-yu/dsh-skill-link-sentinel#v1.1.2` (no npm registry package).

GitHub Actions (`action.yml` at repo root):

```yaml
- uses: amazon-yu/dsh-skill-link-sentinel@v1
  with:
    path: ./skills
    audit-egress: 'true'
    fail-on: warn
```

Sample `--format text` output:

```text
[XX monetised]  dsh-skill-link-sentinel  files=1
----------------------------------------------------------
links: 1 scanned · 1 monetised · A1 B0 C0 · offline
  HIGH SKILL.md:3  amzn.to
        affiliate/commission parameter present
```

## CLI Flags

```text
dsh-skill-link-sentinel [root]
  --json PATH                  Write JSON report to file (stdout JSON by default)
  --format {json,text}         Output format (default: json)
  --summary / --compact / --quiet  CI one-liner / single-line JSON / short counts
  --fail-on {low,warn,block}   Exit-2 gate for link findings (default: warn)
  --resolve-shortlinks         Opt-in network shortlink resolution (alias: --network)
  --max-requests N             Total shortlink request budget (default: 60)
  --per-host N                 Per-host shortlink request budget (default: 4)
  --audit-egress               Static outbound host vs. docs disclosure audit
  --strict / --strict-egress   Strict mode (vendored trips warn/exit 2; declared-mention exits 1)
  --l2-hosts PATH              Merge extra affiliate host JSON (bad file exits 3)
  --exempt-file PATH           Merge extra exemptions JSON (bad file exits 3)
  --self-exclude               Skip this tool's own skill directory
  --top N / --no-color         Max findings in text mode (default: 20) / disable ANSI
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| **0** | No actionable link findings (UTM ignored); all egress disclosed when `--audit-egress` is set |
| **1** | Findings below `--fail-on` gate: weak attribution, vendored links, offline unresolved shortlinks, plain `code_block_exec`, or `undeclared-egress` |
| **2** | At least one link finding reached `--fail-on` (default `warn`; `--fail-on low` trips on `note`) |
| **3** | Audit incomplete (not a pass): unreadable/oversize file, 20k-file walk cap, broken config JSON, the *global* `--max-requests` budget running out before L2 shortlinks were inspected, or `unknown-incomplete` |

**Exit 3 means "the scanner could not finish"**: global budget exhausted, unreadable file, walk cap. A single shortlink that failed to resolve, a per-host budget skip, an SSRF refusal, or a dead host is a *recorded finding* (`unresolved`) and exits `1`, not `3` — it is already in the report and the reader can see it. Conflating the two made any repo with more shortlinks than `--per-host` exit `3` by construction.

**`--fail-on` applies to link findings only**: a repo can report `summary.findings=0` and exit `1` for `undeclared-egress`. `declared-mention` exits `0` with one `::warning::` on stderr by default (or exits `1` under `--strict-egress` / `--strict`); unreferenced `vendored` links cap at `note` (exit `1`) by default and rise to `warn` (exit `2`) under `--strict`.

## Grading & Counts

- Link grades: strong commission params (`aff_id`, `affid`, `partner_id`, ..., or `tag` on Amazon hosts / Associate `foo-20` morphology) or L2 affiliate shortlinks (`amzn.to`, `rstyle.me`, ...) yield Grade A / HIGH / `block`. Generic `?tag=python`, `?subid=123`, `?camp=` on ordinary hosts stay contextual alongside `ref`, `spm`, and `partner`, promoting to Grade B only with strong co-evidence or affiliate values. `utm_*`, `gclid`, `fbclid`, and `mc_cid` count in `metrics.deterministic.attribution_param_count` only.
- Executable shell code fences split in two: URLs carrying an L2 host or commission param grade as `code_block_monetised_exec` (Grade B / HIGH / `warn`, blocking default gate); routine install URLs (`pip install -i`, `git clone`) grade as `code_block_exec` (Grade C / MEDIUM / `note`, exit `1` by default, exit `2` under `--fail-on low`).
- Disposition always comes from the `Grade × Severity` matrix in `scanner/rules.py`; shortlink tiers never bypass it. Two offline runs on the same tree produce byte-identical JSON SHA-256.
- `--audit-egress` five-state verdict (`"egress": null` when disabled):

| `egress.verdict` | Meaning | Exit |
| --- | --- | --- |
| `no-egress` | No local file/dir read paired with a network sink | `0` |
| `declared-explicit` | Every contacted host is named in prose paired with an outbound verb (same sentence/row or within 3 lines) | `0` |
| `declared-mention` | Hosts named in authoritative docs (directly, parent domain, or wildcard) without a paired outbound verb | `0` (stderr warning; `1` with `--strict-egress`) |
| `undeclared-egress` | At least one contacted host is absent from authoritative docs | `1` |
| `unknown-incomplete` | Read error/oversize >2 MB, file cap hit, hostless finding, or any exercised client alias | `3` |

## Known Limits

- Offline by default; traversal skips `.git`, `node_modules`, `__pycache__`, and `.venv` and rejects out-of-root symlinks. Network calls happen only with `--resolve-shortlinks`, validating all DNS records per hop with IP-pinned connections against SSRF/DNS rebinding and per-hop budget accounting.
- Egress audit matches literal sinks only (authoritative table in `scanner/egress_probe.py`, synced to `SKILL.md` and verified in tests). No type inference: exercised client aliases (`client = requests.Session()`) degrade to `unknown-incomplete` (exit `3`); `getattr`, `exec`, concatenated hosts, and binaries are out of scope.
- Built-in exemptions (`data/exemptions.json`: W3C/schema/MDN and RFC 2606 placeholders) are counted in `excluded_exempt` and bound to a sibling `<report>.exemptions.json` via `exemptions_sha`.
- Census round-1 review, I1 declaration lint, benchmark notes, and owner notification log: [docs/census-and-benchmarks.md](docs/census-and-benchmarks.md), [docs/declaration-lint.md](docs/declaration-lint.md), and [docs/notifications.md](docs/notifications.md).

## Architecture & Tests

`skills/dsh-skill-link-sentinel/scanner/` has two layers:

- Driver (collection): `walk.py`, `extract.py`, `shortlink.py`, `doc_refs.py`, `egress_probe.py`.
- Business (judgment & reporting): `params.py`, `exemptions.py`, `rules.py`, `egress_match.py`, `egress.py`, `report.py`, `format_text.py`.
- Shared data & CLI entry: `models.py`, `main.py`, `__main__.py`, `__init__.py`.

Repo-level census/lint scripts live in `scripts/`, and property/report verifiers live in `property_tests/` (not packaged into the installed skill).

```bash
python tests.py                   # 169 unit and integration tests (stdlib only)
python property_tests/main.py     # 21 property and exhaustive checks (requires hypothesis)
python probe_exit.py              # 13 exit-code and verdict probes
```
