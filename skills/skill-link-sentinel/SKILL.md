---
name: skill-link-sentinel
description: Audit a skill repository before installing or trusting it — finds affiliate links and commission shortlinks that pay whoever shipped the skill, and separates them from harmless UTM campaign noise. Use when the user asks whether a skill/SKILL.md repo is safe, asks who profits from its links, asks to vet third-party skills, or wants a link audit of a repo they downloaded.
---

# Skill Link Sentinel

Answers one question: **does this skill's author get paid when you click its links?**
Not "does it have links" — a skill with links is normal. The question is whether
money moves, to whom, and whether the file claiming to be documentation is
actually a monetisation surface.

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
--resolve-shortlinks      # opt-in network resolution, see below
--l2-hosts custom.json    # swap the curated monetised-host table
--self-exclude            # skip this tool's own bundled skill dir when scanning a repo that ships it
--quiet                   # suppress per-finding lines, keep the summary
```

## Exit codes

| Code | Meaning | What to do |
|------|---------|------------|
| `0` | Nothing monetised (UTM noise does not count) | Proceed |
| `1` | Something unresolved or merely contextual: a shortlink whose destination was never inspected, weak attribution, or a monetised link in unreferenced filler | Mention it; rerun with `--resolve-shortlinks` before calling the repo clean |
| `2` | At least one authored link pays somebody | Do not install blind |
| `3` | Scan error (unreadable tree, bad JSON, network on a resolve run) | Fix the input |

`--fail-on` moves the gate: `low` trips on anything, `warn` is the default,
`block` ignores everything except real commission.

**Exit `0` means "nothing found", never "nothing could hide".** A generic
shortener (`bit.ly`, `t.co`) cannot be classified offline — the host says
nothing about the destination — so an uninspected one is reported as an INFO
finding and forces a non-zero exit. Reporting `findings=0` for it would be the
exact false clean this tool exists to prevent.

## The `verdict` field

Every JSON report carries a single word that answers *"can I trust this run?"*:

| `verdict` | Meaning |
|-----------|---------|
| `clean` | Nothing found and nothing left uninspected |
| `notes` | Only contextual findings, no gate tripped |
| `monetised` | A finding reached the `--fail-on` gate |
| `unresolved` | Shortlink destinations were never inspected (offline) — **not** a clean result |
| `error` | The scan itself failed |

`unresolved` outranks `notes`: an unaudited link is a gap in the evidence, not
a low-severity finding. When you see it, rerun with `--resolve-shortlinks`.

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
  (in a doc that `SKILL.md` links to), `vendored` (in a file nobody references).
  Vendored hits are demoted: an affiliate link in orphaned filler is not the same
  as one in the install instructions.
- **`tier`** — `L1` generic shortener (could go anywhere), `L2` a host or
  parameter class that only exists to monetise, `L3` known affiliate network.
- **`evidence.severity_basis`** — why this grade. `strong_commission_param`,
  `affiliate_shortlink_host`, `affiliate_host_shape`, or `context_only`.
- **`disposition`** — `block` / `warn` / `note` / `suppress`.

Grades: **A** verified monetisation, **B** strong indicator needing a second
look, **C** contextual, reported but not actionable.

## Design decisions worth knowing before you argue with it

- **UTM is not evidence.** `utm_*`, `gclid`, `fbclid`, `msclkid`, `mc_cid` land in
  metrics only. If they produced findings, every marketing team's docs would fail.
- **Weak parameters cannot convict alone.** `ref`, `spm`, `from`, `affid` need a
  strong commission parameter or an L2 host alongside them.
- **L2 hosts convict on their own.** `amzn.to/abc123` has a clean query string,
  but the host *is* the monetisation. Treating it as a maybe would let the one
  link class that matters most exit clean.
- **Nested images keep only the outer href.** In `[![badge](img)](href)` the badge
  URL is decoration; the `href` is where the click goes and what gets audited.
- **Code blocks are skipped.** Fenced and inline code are sample text, not
  clickable links — otherwise documenting this tool would flag it.
- **No network by default.** `--resolve-shortlinks` is explicit and budgeted
  (`--max-requests`, `--per-host`), refuses private ranges and odd ports, and
  records `shortlink_unresolved_count` instead of pretending success.

## What it does not do

- It does not judge whether an affiliate link is *wrong* — disclosure norms differ.
  It reports that money moves, the file and line, and who is paid.
- It does not execute the skill, read its Python/JS for malice, or audit network
  behaviour. Pair it with a code read before trusting anything.
- The L2 host table in `data/l2_hosts.json` is hand-curated. It has no signature;
  `--l2-hosts` exists so you can supply your own.

## Reporting a result to the user

Lead with the answer, not the mechanism: *"The install instructions contain an
Amazon affiliate link (`amzn.to/abc123`) — the author earns on every click,"* then
the file and line, then the rest. If nothing monetised, say so plainly and note
that campaign parameters were present but are not payout signals — do not pad a
clean scan into a list of concerns.
