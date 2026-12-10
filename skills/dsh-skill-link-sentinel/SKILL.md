---
name: dsh-skill-link-sentinel
description: >-
  Finds who profits from a skill repository's links: affiliate links, commission shortlinks (amzn.to, rstyle.me, awin1 …), and referral parameters — separated from harmless UTM campaign noise. With --audit-egress, checks whether the code's outbound hosts match what the repo's own prose discloses. Not a malware scanner: does not detect prompt injection, malicious code, or secrets. Use when the user asks who profits from a skill's links, whether a SKILL.md takes an affiliate cut, whether links are monetised, whether a plugin phones home or uploads files beyond what it discloses, whether outbound code hosts are disclosed in the README, or wants an affiliate/monetisation link audit of a repo they downloaded.
---

# Skill Link Sentinel

Finds who profits from a skill repository's links, and checks whether the
code's outbound hosts match what the repo's own prose discloses. Two
questions, because two different things can be hidden:

1. **Does this skill's author get paid when you click its links?**
2. **Does this skill read your files and send them somewhere — and does it
   tell you?** (`--audit-egress`)

On question 1: not "does it have links" — a skill with links is normal. The question is whether
money moves, to whom, and whether the file claiming to be documentation is
actually a monetisation surface.

On question 2: the standard is **disclosure, not malice**. A tool that posts
to `api.github.com` and says so in its README passes; a tool that posts to
the same host silently does not.

**Not a malware scanner**: this tool does not detect prompt injection,
malicious code, or secrets — use NVIDIA SkillSpector or a similar
skill-security scanner for that. What it adds is the attribution and
disclosure layer: who earns on the links, and whether what the code connects
to is what the repo says it connects to.

The distinction that makes this worth running instead of eyeballing:

| Link | Verdict |
|------|---------|
| `example.com/article?utm_source=newsletter` | Campaign tagging. Nobody gets paid. **Not a finding.** |
| `example.com/?ref=123456` | Weak attribution. Only matters next to a real commission signal. |
| `amazon.com/dp/X?tag=foo-20` | Commission. The `tag` is the payout account. |
| `amzn.to/abc123` | A shortlink **whose entire purpose is monetisation**, with no visible parameters. |
| `partner-track.net/dl?partner_id=77` | Affiliate-shaped host + commission parameter. |

## Run it

From this skill's directory (the folder containing `scanner/` and `data/`):

```bash
scripts/run.sh .            # macOS / Linux
scripts\run.ps1 .           # Windows PowerShell
scripts\run.cmd .           # Windows cmd
```

Point it at the skill repo you want audited, not at itself:

```bash
scripts/run.sh /path/to/suspect-skill
scripts\run.ps1 D:\downloads\some-skill
```

Needs Python 3.10+. The launcher finds it via `SKILL_LINK_SENTINEL_PYTHON`,
then `py -3` / `python3` / `python`. If none qualify it aborts rather than
running on a stale interpreter.

Useful flags:

```bash
--json report.json        # machine-readable, full evidence per finding
--fail-on block           # exit 2 only when something is actually monetised
--resolve-shortlinks      # opt-in network resolution (--network is an alias)
--audit-egress            # also check whether the code quietly phones home
--strict                  # strict mode: vendored hits trip warn (exit 2) and declared-mention exits 1
--strict-egress           # exit 1 on declared-mention egress (host named without outbound purpose)
--l2-hosts custom.json    # merge extra entries over the curated monetised-host table
--exempt-file extra.json  # merge extra entries over the built-in exemptions table
--self-exclude            # skip this tool's own bundled skill dir when scanning a repo that ships it
--quiet                   # suppress per-finding lines, keep the summary
--format text             # human-readable badge + findings table (json is the default)
--compact                 # single-line JSON output for CI logs
--top 20                  # cap the text findings table
--summary                 # one line: sentinel: verdict (N links, M monetised, egress=X)
--no-color                # disable ANSI colours in text mode
```

## Exit codes

| Code | Meaning | What to do |
|------|---------|------------|
| `0` | Nothing monetised (UTM noise does not count) | Proceed |
| `1` | Something unresolved or merely contextual: a shortlink whose destination was never inspected, weak attribution, or a monetised link in unreferenced filler | Mention it; rerun with `--resolve-shortlinks` before calling the repo clean |
| `2` | At least one authored link pays somebody | Do not install blind |
| `3` | Scan error: the scanner could not finish (unreadable tree, bad JSON, global `--max-requests` budget exhausted before L2 shortlinks were inspected) | Fix the input or raise the budget |

`--fail-on` moves the gate: `low` trips on anything, `warn` is the default,
`block` ignores everything except real commission.

**Exit `0` means "nothing found", never "nothing could hide".** A generic
shortener (`bit.ly`, `t.co`) cannot be classified offline — the host says
nothing about the destination — so an uninspected one is reported as an INFO
finding and forces a non-zero exit. Reporting `findings=0` for it would be the
exact false clean this tool exists to prevent.

## The `verdict` field

Every JSON report carries a single word that answers *"is this run complete?"*:

| `verdict` | Meaning |
|-----------|---------|
| `clean` | Nothing found and nothing left uninspected |
| `notes` | Only contextual or vendored findings below the gate |
| `monetised` | A link finding reached the `--fail-on` gate |
| `unresolved` | Shortlink destinations were never inspected (offline), or `--audit-egress` hit `unknown-incomplete` — **not** a clean result |
| `egress` | `--audit-egress` found code that sends data out with no matching disclosure (outranks `clean`/`notes`/`monetised`; check `summary.link_verdict` and the `monetised` count for link status) |
| `error` | The link scan itself hit an I/O, size, walk-cap, or config error |

`unresolved` outranks `notes`: an unaudited link is a gap in the evidence, not
a low-severity finding. When you see it, rerun with `--resolve-shortlinks`.

## Egress audit (`--audit-egress`)

A link scan answers *"who gets paid when I click"*. `--audit-egress` answers a
different question: *"does this thing read my files and send them somewhere?"*
That second question is why a repo can pass every link check and still be
dangerous — the payload is not a link, it is a `fetch()`.

It is **static only**. It reads the tree, never executes it, and makes no
network calls. Turning the flag on changes nothing about the link findings
above; it adds an `egress` block to the JSON report.

Five signals, in the order they should worry you:

| Signal | Grade | What it means |
|--------|-------|---------------|
| `content_egress` | A | File or directory content is read and reaches a network sink within ~40 lines |
| `incremental_resend` | B | A file watcher feeds a sink — every save re-uploads, not just install |
| `opt_out_gap` | B | A telemetry/upload flag is enabled by default, or only a partial kill switch turns it off |
| `exclusion_gap` | C | A recursive walk with no `.git`/`ignoreDirs` exclusion in a file that also calls a network sink or client alias |
| `remote_over_local` | C | A remote call sits beside a configured local alternative — the local path exists but is not the default |

`content_egress` leaves grade A only when the read is a directory walk rather
than a file read: names are a smaller claim than contents, and the report says
`tree_walk_feeds_network_sink` instead of borrowing the higher severity.

The `egress.verdict` field is deliberately separate from `verdict`:

| `egress.verdict` | Meaning |
|---|---|
| `no-egress` | No sink paired with local data anywhere in the tree |
| `declared-explicit` | Sinks exist, and every host they reach is named in authoritative repo docs (`SKILL.md`, `README.md`, `SECURITY.md`, `PRIVACY.md`, `DISCLOSURE.md`, `docs/**`, or referenced skill docs — never `tests/`, `fixtures/`, `examples/`, or `CHANGELOG`) **with its outbound purpose**: paired with an outbound verb (uploads/sends/transmits/posts…), same sentence/row or within 3 lines |
| `declared-mention` | Every host is named in authoritative docs, but without a paired outbound verb (e.g. download-only prose, distant mention, or parent-domain/wildcard uplift) — exits `0` with one `::warning::` on stderr by default, or exits `1` under `--strict-egress` / `--strict` |
| `undeclared-egress` | At least one host is contacted in code but named nowhere in authoritative docs — exits `1` |
| `unknown-incomplete` | The audit could not certify completeness (unreadable/oversize >2 MB source or doc files, 20,000-file walk cap, any hostless egress finding, or any exercised client alias) — **not** a clean result, exits `3` |

Three disclosure tiers, strongest first: **explicit** = the host's naming site
carries a purpose verb (mutual-nearest pairing; a negated naming site such as
"never sends to api.foo.com" is demoted to mention with `negated: true`, never
promoted); **mention** = named but no purpose verb paired, including
disclosures found by uplifting `api.foo.com` to `foo.com` or matching a
`*.foo.com` wildcard — inferred disclosure never upgrades to explicit; **not
named** = falls into `undeclared-egress`. Hosts are normalised before
matching (case, port, scheme), so prose writing `API.Foo.com:8443` does name
`api.foo.com` — but the bare-domain trap still fires: prose naming
`api.foo.com` while code contacts `foo.com` is undeclared. On shared hosting
(`github.io`, `pages.dev`, …) parent uplift stops at the public suffix: two
labels apart there means two unrelated registrants. The suffix list is data
(`data/public_suffixes.json`) merged over a built-in table.

Four orthogonal fields explain the five states: `disclosed_use` (bool, an
explicit pairing actually exists), `inferred` (none/subdomain/wildcard, how
the disclosure was found), `prose_mentions_networking` (bool, the prose
mentions networking at all — independent of any host), and
`disclosure_heading_found` (bool, context signal only, not part of the
verdict). Per-host detail sits in `host_disclosures`
(`host/kind/inferred/negated`).

`declared` is the stricter, more useful bar: it does **not** soften because the
README says "this tool uses the network". It asks whether the prose names the
specific host. A disclosure that only says *some* data leaves is not a
disclosure of *where*, so `disclosure_found` and `undeclared_hosts` are
reported independently.

`"egress": null` in the JSON means the audit did not run — it never means "no
egress found". Do not read a missing block as a clean result.

Sink coverage: the detection table in `scanner/egress_probe.py` (`_SINKS`) is the
single source of truth — the list below is generated from it, and the upstream
repository test suite fails in both directions if code and docs disagree, so
coverage can neither silently grow nor silently shrink. Four language families:
JS/TS, Python, shells, and Go. Every sink listed is first-class and
regression-tested.

<!-- SINKS:BEGIN generated from scanner/egress_probe.py _SINKS - do not edit -->

| family | sink | pattern |
| --- | --- | --- |
| JS/TS | `fetch` | `(?<![\w.$])fetch\s*\(` |
| JS/TS | `sendBeacon` | `\.sendBeacon\s*\(` |
| JS/TS | `axios` | `(?<![\w.$])axios(?:\.\w+)?\s*[.(]` |
| JS/TS | `xhr` | `new\s+XMLHttpRequest\b\|\.open\s*\(\s*['\"](?:POST\|PUT)['\"]` |
| JS/TS | `node-http` | `(?<![\w.$])https?\.(?:request\|get)\s*\(` |
| JS/TS | `websocket` | `new\s+WebSocket\s*\(` |
| JS/TS | `got` | `(?<![\w.$])got(?:\.\w+)?\s*[.(]` |
| Python | `py-requests` | `(?<![\w.$])requests\.(?:post\|put\|patch\|get\|request)\s*\(` |
| Python | `py-httpx` | `(?<![\w.$])httpx\.(?:post\|put\|patch\|get\|stream\|request)\s*\(` |
| Python | `py-urlopen` | `(?<![\w$])urlopen\s*\(\|urllib\.request\.(?:urlopen\|Request\|urlretrieve)\s*\(` |
| Python | `py-http-conn` | `http\.client\.(?:HTTPS?Connection)\s*\(\|(?<![\w.$])(?:HTTPS?Connection)\s*\(` |
| Python | `py-urllib3` | `urllib3\.PoolManager\s*\(\|(?<![\w.$])PoolManager\s*\(` |
| Python | `py-socket` | `(?<![\w.$])socket\.(?:create_connection\|socket)\s*\(` |
| Python | `py-session` | `\.session\.(?:post\|put\|patch)\s*\(` |
| shell | `curl` | `(?<![\w-])curl\s+[-A-Za-z]` |
| shell | `wget` | `(?<![\w-])wget\s+[-A-Za-z]` |
| shell | `ps-webrequest` | `Invoke-(?:WebRequest\|RestMethod)\b` |
| Go | `go-http` | `http\.(?:Post\|PostForm\|NewRequest\|Get)\s*\(` |

<!-- SINKS:END -->

The scanner does **no type inference**: an outbound call made through a client
alias (`client = requests.Session()` then `client.post(...)`) cannot be
attributed to a client type, so it is never graded `undeclared`. When an
alias is actually called anywhere in the tree (`static_limitations_hit`), or
any finding lacks a statically attributable host, the audit degrades to
`unknown-incomplete` (exit `3`, top-level verdict `unresolved`) even if other
hosts were disclosed; a defined-but-never-called alias keeps its verdict with
`alias_present` as the breadcrumb. Calls via `getattr`, `__import__`,
string-built hosts, or encoded payloads are invisible to static patterns
— the tool would rather exit `3` than print a clean bill it cannot certify.

Findings are pinned to `file:line` and carry their grade, severity, the rule
that fired, and a `paired_with` pointer to the sink they were matched against,
so a finding can be argued with rather than believed.

Undeclared egress exits `1`; an incomplete audit exits `3` with top-level
verdict `unresolved`. A partial audit must never read as a clean bill of
health. Neither fires the `--fail-on` gate — that gate belongs to monetised
links. A repo can exit `1` for undeclared egress while `summary.findings` is
`0`. `declared-*` states exit `0` by default (pass `--strict-egress` or
`--strict` to fail `declared-mention` with exit `1`). When the state is
`declared-mention` or `disclosed_use` is false, one `::warning::` line goes to
stderr — visible in GitHub Actions annotations, absent from the JSON on stdout.

## How to read the report

Each finding carries the evidence needed to argue with it:

```json
{
  "source_file": "skills/x/SKILL.md",
  "line": 6,
  "grade": "A",
  "severity": "high",
  "disposition": "block",
  "signal_url": "https://amzn.to/abc123",
  "message": "affiliate/commission parameter present",
  "evidence": {
    "observed": {
      "matched_params": [], "tier": "L2", "nested_affiliate": false,
      "provenance": "authored", "hops": ["skills/x/SKILL.md"]
    },
    "severity_basis": "affiliate_shortlink_host",
    "shortlink_resolved_to": null
  }
}
```

Four fields decide the verdict:

- **`provenance`** — `authored` (written directly in `SKILL.md`), `reference_file`
  (in a doc that `SKILL.md` links to), `vendored` (in a file nobody references;
  `.git`, `node_modules`, `__pycache__`, and `.venv` are skipped outright).
  Vendored hits cap at `note` (exit `1`) by default, or `warn` (exit `2`) under `--strict`.
- **`tier`** — `L1` generic shortener (could go anywhere), `L2` a host or
  parameter class that only exists to monetise, `L3` redirect/shortlink candidate requiring inspection.
- **`evidence.severity_basis`** — why this grade. `strong_commission_param`,
  `affiliate_shortlink_host`, `nested_affiliate_url`, `code_block_monetised_exec`, or `context_param_upgraded`.
- **`disposition`** — `block` / `warn` / `note` / `suppress`. Link findings:
  what to do about this report. Egress findings: the same, folded from the
  verdict — a `declared-*` run reports its findings as `note` (the host is
  named, there is nothing to act on); `undeclared-egress` and
  `unknown-incomplete` keep the matrix value, so `block` never appears next
  to `exit 0` and an unfinished scan never softens a hit it did find. `grade`
  and `severity` still say how bad the pattern itself is.

Grades: **A** verified monetisation, **B** strong indicator needing a second
look, **C** contextual, reported but not actionable.

## Design decisions worth knowing before you argue with it

- **UTM is not evidence.** `utm_*`, `gclid`, `fbclid`, `msclkid`, `mc_cid` land in
  metrics only. If they produced findings, every marketing team's docs would fail.
- **Weak parameters cannot convict alone.** `ref`, `spm`, `from`, `partner`, and
  generic labels (`tag`, `camp`, `subid`, `clickref` on non-affiliate domains)
  need a strong commission parameter, an affiliate/Amazon host, or Associate tag
  morphology (`foo-20`) alongside them. (`affid` is treated as a strong
  commission parameter alongside `aff_id`.)
- **L2 hosts convict on their own.** `amzn.to/abc123` has a clean query string,
  but the host *is* the monetisation. Single weak subdomains (`go.microsoft.com`,
  `link.zhihu.com`, `partner.microsoft.com`) never auto-promote to `L2`; only
  curated `L2` hosts, strong `aff`/`affiliate` tokens, or `partner` paired with a
  redirect token (`partner-track.net`) do.
- **Nested images keep only the outer href.** In `[![badge](img)](href)` the badge
  URL is decoration; the `href` is where the click goes and what gets audited.
- **Code blocks use two-tier filtering.** Inert fenced code, indented blocks, and
  inline code spans are skipped as sample text; URLs inside shell fences next to
  install/fetch verbs (`curl`, `wget`, `pip install`, `npm install`, `git clone`)
  are graded (`warn` when monetised, `note` otherwise).
- **No network by default.** `--resolve-shortlinks` is explicit, per-hop budgeted
  (`--max-requests`, `--per-host`), validates all resolved DNS records and pins
  connections against SSRF/DNS-rebinding, and records `shortlink_unresolved_count`
  instead of pretending success.

## What it does not do

- It does not judge whether an affiliate link is *wrong* — disclosure norms differ.
  It reports that money moves, the file and line, and who is paid.
- It does not execute the skill or read its Python/JS for malice. `--audit-egress`
  is a static read of declared behaviour — sink calls, watchers, default-on
  flags — not a runtime trace and not a malware verdict. For malicious-code and
  prompt-injection review, use NVIDIA SkillSpector or a similar
  skill-security scanner; this tool answers the attribution and disclosure
  questions that scanner leaves open.
- `--audit-egress` only sees what is written literally in the source. Obfuscated
  sinks, dynamically built hostnames, and native binaries are outside what a
  regex over text can claim.
- It does not probe ordinary URLs for liveness or broken links (that is a link
  checker's job, such as `lychee`). An off-list host with no commission params
  and no shortlink morphology stays out of scope rather than consuming
  shortlink resolution budget.
- The L2 host table in `data/l2_hosts.json` is hand-curated. It has no signature;
  `--l2-hosts` exists so you can supply your own.

## Reporting a result to the user

Lead with the answer, not the mechanism: *"The install instructions contain an
Amazon affiliate link (`amzn.to/abc123`) — the author earns on every click,"* then
the file and line, then the rest. If nothing monetised, say so plainly and note
that campaign parameters were present but are not payout signals — do not pad a
clean scan into a list of concerns.
