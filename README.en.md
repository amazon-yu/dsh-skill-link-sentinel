# dsh-skill-link-sentinel

[![CI](https://github.com/yumingxuan675-droid/dsh-skill-link-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/yumingxuan675-droid/dsh-skill-link-sentinel/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

**English** | [简体中文](README.md)

A deterministic, zero-dependency static auditor for `SKILL.md` agent skill repositories and DSH plugins. It answers two questions that malware scanners and link checkers leave open:

1. **Who gets paid when you click this skill's links?** — separates real affiliate/commission payouts (`?aff_id=`, `amzn.to/…`, `rstyle.me/…`) from harmless marketing noise (`?utm_source=`, `gclid`).
2. **Does the code read your local files and send them out — and did the README say where?** (`--audit-egress`) — graded on **disclosure, not malice**.

---

## Why This Exists (and Why It Doesn't Collide with Existing Tools)

Security scanners ask *"is this malicious?"* Link checkers ask *"does this URL return 200?"* Neither answers *"is this documentation secretly a monetisation funnel, and do its outbound hosts match what the README discloses?"*

| Tool | What it checks |
|---|---|
| [NVIDIA SkillSpector](https://github.com/NVIDIA/skillspector) / SkillsGuard / SkillScan | Malware, prompt injection, leaked secrets |
| `lychee` / `markdown-link-check` | Broken / dead URL liveness |
| DSH Official Marketplace | Post-install dynamic behaviour |
| **`dsh-skill-link-sentinel`** | **Monetisation attribution (who profits) + egress disclosure verification (code hosts vs. README prose)** |

Complementary by design: a repository can be `declared-explicit` here (honest about what it connects to) and still be rejected by SkillSpector for prompt injection — or have zero affiliate links while silently posting local files to an undisclosed host.

---

## Three Non-Negotiable Invariants

1. **Shortlink tiers never bypass the disposition matrix.** Affiliate shortlink hosts (`L2`, like `amzn.to`) convict on their own without needing query parameters; morphology-only hosts (`L3`) must resolve to a destination before conviction; disposition (`block` / `warn` / `note` / `suppress`) is always decided by `grade × severity` in [`scanner/rules.py`](skills/dsh-skill-link-sentinel/scanner/rules.py).
2. **`report.py` never mutates findings.** Two runs on the same repository produce byte-identical deterministic JSON — auditable as evidence.
3. **Exit `3` over a fake `0`.** An unreadable file, an oversize file, hitting the 20,000-file walk cap, an unresolved shortlink during `--resolve-shortlinks`, or an unattributable client alias (`client = requests.Session()`) all exit `3`. Even if a `BLOCK` finding is already confirmed, an incomplete audit still exits `3` — the tool never pretends it saw what it couldn't inspect.

---

## Quickstart

Zero third-party dependencies. Requires Python 3.10+.

### CLI (clone & run, or `pip install`)

```bash
git clone https://github.com/yumingxuan675-droid/dsh-skill-link-sentinel.git
cd dsh-skill-link-sentinel

# Human-readable audit (links + egress disclosure)
python skills/dsh-skill-link-sentinel/scripts/run.py /path/to/skill --audit-egress --format text

# Machine-readable JSON report for CI
python skills/dsh-skill-link-sentinel/scripts/run.py /path/to/skill --audit-egress --json report.json

# One-line CI summary
python skills/dsh-skill-link-sentinel/scripts/run.py /path/to/skill --audit-egress --summary
```

Or install globally as a console script:

```bash
python -m pip install .
dsh-skill-link-sentinel /path/to/skill --audit-egress --format text
```

### GitHub Action (Drop-In CI Gate)

```yaml
# .github/workflows/skill-audit.yml
name: Skill Attribution & Disclosure Audit
on: [push, pull_request]

jobs:
  sentinel:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: yumingxuan675-droid/dsh-skill-link-sentinel@main
        with:
          path: ./skills
          audit-egress: 'true'
          fail-on: warn
```

The action publishes a readable Job Summary, emits `::warning::` annotations for mention-only disclosures, exposes `verdict`, `egress-verdict`, `exit-code`, and `report-path` outputs, and fails the job with the scanner's exact exit code.

---

## Sample Output (`--format text`)

```text
[XX monetised]  dsh-skill-link-sentinel  files=2
----------------------------------------------------------
links: 4 scanned · 2 monetised · A2 B0 C0 · offline
  HIGH SKILL.md:3  amzn.to
        affiliate/commission parameter present
  HIGH references/tools.md:12  shop.example-aff.com (aff_id)
        affiliate/commission parameter present

egress audit
  undeclared-egress: code reads local data and sends it to telemetry.acme-corp.net, which the repository does not disclose
  HIGH sync.py:4  content_egress

not a malware check: for malicious-code review use SkillSpector or similar
```

---

## Exit Codes

| Code | Meaning |
|---|---|
| `0` | Clean — nothing monetised (UTM noise ignored) and all egress (if audited) is disclosed (`no-egress`, `declared-explicit`, or `declared-mention`) |
| `1` | Findings below the `--fail-on` gate: weak attribution, monetised links in unreferenced vendored docs, **uninspected shortlinks when resolution is off**, or `undeclared-egress` |
| `2` | At least one link finding reached the `--fail-on` gate (default `warn`) |
| `3` | **Audit incomplete — NOT a pass.** Unreadable/oversize file, walk cap exceeded, bad `--l2-hosts`, unresolved/budget-exhausted shortlink under `--resolve-shortlinks`, or `unknown-incomplete` egress audit |

> **Note:** `--fail-on` governs link findings only, not egress. A repository can exit `1` for `undeclared-egress` while `summary.findings` is `0`. `declared-mention` (host named in docs without a paired outbound verb) exits `0` with a `::warning::` on stderr.

---

## Five-State Egress Disclosure (`--audit-egress`)

Purely static — never executes scanned code, never opens sockets.

| `egress.verdict` | Meaning | Exit |
|---|---|---|
| `no-egress` | No local-data read paired with a network sink | `0` |
| `declared-explicit` | Every contacted host is named in prose **paired with an outbound purpose verb** (same sentence, table row, list item, or within 3 lines; negated claims like *"never sends to..."* are demoted) | `0` |
| `declared-mention` | Hosts are named (directly, via parent domain, or `*.wildcard`) without a paired purpose verb — public suffixes (`github.io`, `pages.dev`, …) block cross-registrant inference | `0` + `::warning::` |
| `undeclared-egress` | Code contacts at least one remote host that the repository never mentions | `1` |
| `unknown-incomplete` | Tree not fully covered (file cap, read errors, hostless findings, or an exercised client alias such as `client = requests.Session()` with no attributed finding) | `3` |

---

## Real-World Ecosystem Census & Radical Honesty

We audited **148 real DSH plugin repositories** from [`awesome-dsh-plugin`](https://github.com/yumingxuan675-droid/awesome-dsh-plugin) (offline mode) and manually inspected every single `undeclared-egress` hit (9/148 static hits, 6.1%):

- **Confirmed hidden exfiltration:** **0 / 148**
- **Disclosure granularity advisory:** **1** ([`GeekRicardo/claude-in-dsh#1`](https://github.com/GeekRicardo/claude-in-dsh/issues/1) — feature documented in README, official `api.anthropic.com` endpoint not named)
- **False positives:** **8** — handled structurally through R10's layered declaration lint (`scanner/declaration_lint.py`: dependency / artifact / grey / FP layering + `scripts/gold_replay.py`) and data-driven exemptions (`data/exemptions.json`, including RFC 2606 placeholder domains, counted with per-URL detail rows and SHA-256 binding via `exemptions_sha`).

---

## Explicit Boundaries & Non-Goals

- **Offline by default.** Network access happens *only* with `--resolve-shortlinks`, subject to per-hop SSRF prechecks (blocking private/loopback/link-local/cloud-metadata `169.254.169.254`, non-safe ports) and total/per-host request budgets.
- **Not a dead-link checker.** Off-list normal hosts with no commission params and no shortlink morphology (e.g. a broken docs URL) are intentionally left untouched rather than burning shortlink budgets — use `lychee` for liveness.
- **No type inference.** Aliased clients (`client = requests.Session()`) are tracked via `alias_present` / `static_limitations_hit` and degrade honestly to `unknown-incomplete` (exit `3`) when exercised without attributable findings. Dynamic dispatch (`getattr`, `exec`, string-concatenated hosts, native binaries) is outside static regex scope and documented with negative fixtures.

---

## Running Tests

No pytest required — stdlib test runner only:

```bash
python tests.py                # 140 unit, invariant & end-to-end tests
python probe_exit.py           # 13 exit-code & verdict invariant probes
python property_tests/main.py  # 21 property-based & exhaustive checks (requires hypothesis)
```

For full Chinese documentation, architecture breakdown, and the owner-notification table, see [README.md](README.md).

## License

[MIT](LICENSE)
