# P-Codeblock — code-block two-tier law (I5 / 529e7ce).
#
# Claim: inside a markdown file, a URL in a shell-ish fence within ±1 line
# of an install/fetch verb (curl|wget|iwr|invoke-webrequest|npm i(nstall)|
# pip install|git clone) MUST escalate to an executable signal
# (code_exec=True, in_code_block=True); a URL in ANY other code context
# (other fence languages, indented blocks, bash fence far from any verb)
# MUST NEVER produce code_exec=True — it may vanish from the signal list
# entirely, but when it survives it is a mention, not an executable.
#
# Two failure modes this property kills (both bit us in R1–R5):
#   1. over-escalation — a fenced URL on its own line in a bash block, or a
#      URL in a python/json fence, judged executable (false HIGH verdicts);
#   2. under-escalation / vanishing — an executable URL reported as a plain
#      mention or dropped without the counters recording why (the M3 audit
#      hole: a返佣短链 hidden in a bash fence would leave no trace).
#
# The property therefore asserts on three layers at once:
#   signals (code_exec flags), counters (excluded_code_executable /
#   excluded_code_mention bookkeeping), and non-negativity of the whole
#   accounting: every URL position is counted exactly once.
import sys
import tempfile
from pathlib import Path

from hypothesis import given, settings, strategies as st

from harness import Property

from scanner.extract import extract_links

# The exact verb list from scanner.extract._EXEC_VERB_RE, restated here so a
# future widening of the scanner's verb table flips these properties loudly.
_VERBS = (
    "curl", "wget", "iwr", "invoke-webrequest",
    "npm i", "npm install", "pip install", "git clone",
)

_URL = "https://aff-tracker.example/click?ref=agent"
# NB: `.example` is NOT in the scanner's excluded-host set (that set covers
# example.com/org/net/edu, localhost, *.test, *.invalid, *.localhost) — a bare
# occurrence of _URL outside code survives as a normal signal (verified
# empirically). What this suite pins is the earlier layer: the code-block tier
# decision is made inside emit() before any host exclusion.

_FENCE_LANGS_EXEC = ("bash", "sh", "shell", "zsh", "powershell", "pwsh", "ps", "cmd", "bat", "console")
# No empty lang here (豆包 R6-A ruling, expectation fix): an unlabeled fence is
# conservatively treated as a command block by scanner design
# (_span_is_executable: lang == "" -> executable), so it belongs to the EXEC
# family. The old list put "" in the inert set and produced a false red.
_FENCE_LANGS_INERT = ("python", "py", "json", "yaml", "js", "ts", "markdown", "md", "sql", "toml")


def _write(tmpdir: Path, text: str) -> Path:
    f = tmpdir / "SKILL.md"
    f.write_text(text, encoding="utf-8")
    return f


# ---- strategy: random verb + random executable fence lang + random filler --

_fence_exec = st.sampled_from(_FENCE_LANGS_EXEC)
_verb = st.sampled_from(_VERBS)
_filler = st.sampled_from(["", "echo ok\n", "# comment\n", "\n"])


@st.composite
def _exec_block(draw) -> str:
    lang = draw(_fence_exec)
    verb = draw(_verb)
    pre = draw(_filler)
    post = draw(_filler)
    url_line = draw(st.sampled_from([
        f"{verb} {_URL}",          # URL same line as verb
        f"{verb} something-else\n{_URL}",   # URL next line after verb
        f"{_URL}\n{verb} x",       # URL line before verb
    ]))
    return f"```{lang}\n{pre}{url_line}\n{post}```"


@st.composite
def _inert_block(draw) -> str:
    lang = draw(st.sampled_from(_FENCE_LANGS_INERT))
    verb = draw(_verb)
    body = draw(st.sampled_from([
        f"{_URL}",                          # URL alone, any language
        f"{_URL}  # just a link",
        f"x = '{_URL}'",
    ]))
    return f"```{lang}\n{verb} --help  # verb present but NOT adjacent\n{body}\n```"


@st.composite
def _bash_far_block(draw) -> str:
    # bash fence but URL ≥2 lines away from the only verb — mention, not exec.
    gap = draw(st.integers(min_value=2, max_value=6))
    filler = "\n".join(f"echo line{i}" for i in range(gap))
    return f"```bash\nnpm install\n{filler}\n{_URL}\n```"


# ---- P1: executable context MUST escalate --------------------------------

@settings(max_examples=40, deadline=None)
@given(st.data())
def prop_exec_context_escalates(data):
    block = data.draw(_exec_block())
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        f = _write(Path(td), block)
        signals, counters = extract_links(f.read_text(encoding="utf-8"), str(f))
    exec_hits = [s for s in signals if s.code_exec]
    assert len(exec_hits) == 1, f"expected exactly 1 exec signal, got {len(exec_hits)} in {block!r}"
    h = exec_hits[0]
    assert h.in_code_block and h.host == "aff-tracker.example"
    assert counters["excluded_code_executable"] == 1
    assert counters["excluded_code_mention"] == 0


# ---- P2: inert context MUST NEVER escalate -------------------------------

@settings(max_examples=40, deadline=None)
@given(st.data())
def prop_inert_context_never_exec(data):
    block = data.draw(_inert_block())
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        f = _write(Path(td), block)
        signals, counters = extract_links(f.read_text(encoding="utf-8"), str(f))
    assert not [s for s in signals if s.code_exec], f"inert block escalated: {block!r}"
    # the URL is either dropped or a mention — never an executable
    if counters.get("excluded_code_mention", 0):
        assert counters["excluded_code_executable"] == 0
    else:
        assert not signals, f"URL vanished without mention accounting: {block!r}"


# ---- P3: bash fence, URL far from verb -> mention --------------------------

@settings(max_examples=25, deadline=None)
@given(st.data())
def prop_bash_far_url_is_mention(data):
    block = data.draw(_bash_far_block())
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        f = _write(Path(td), block)
        signals, counters = extract_links(f.read_text(encoding="utf-8"), str(f))
    assert not [s for s in signals if s.code_exec], f"far URL escalated: {block!r}"
    assert counters["excluded_code_mention"] == 1


# ---- P4: accounting exactness — every fenced URL counted once -------------
# Each block carries a UNIQUE url (host encoded with its index) because the
# scanner dedups repeats within one tier (post-FIX-B3 key is the (url, kind,
# in_code) triple); unique urls make the "counted exactly once" claim exact.

@settings(max_examples=30, deadline=None)
@given(st.data())
def prop_accounting_exact(data):
    n_exec = data.draw(st.integers(min_value=1, max_value=3))
    n_mention = data.draw(st.integers(min_value=0, max_value=3))
    parts = [_exec_block_no_draw()] * 0  # placeholder, replaced below
    exec_blocks = []
    for i in range(n_exec):
        u = f"https://aff-tracker-{i}.example/click?ref=agent"
        exec_blocks.append("```bash\ncurl " + u + "\n```")
    mention_blocks = []
    for j in range(n_mention):
        u = f"https://aff-mention-{j}.example/click?ref=agent"
        mention_blocks.append("```python\n" + u + "\n```")
    text = "\n\n".join(exec_blocks + mention_blocks)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        f = _write(Path(td), text)
        signals, counters = extract_links(f.read_text(encoding="utf-8"), str(f))
    assert counters["excluded_code_executable"] == n_exec
    assert counters["excluded_code_mention"] == n_mention
    assert len([s for s in signals if s.code_exec]) == n_exec
    # nothing escaped the accounting: every code-block URL is in one bucket
    assert counters["excluded_code_block"] == n_exec + n_mention


def _exec_block_no_draw():  # keeps P4 readable; unused strategy
    return None


# ---- P5: FIX-B3 spec — tiered dedup, the exec signal must never be swallowed
# Regression spec for the seen-set hole: the same URL appearing first in an
# inert block and later in an exec context MUST yield the exec signal. Under
# the pre-fix `url in seen` dedup the first (mention) sighting swallowed the
# later one — excluded_code_executable came out 0. Red today; flips green
# exactly when FIX-B3 (key = (url, exec_kind, in_code)) lands.

@settings(max_examples=30, deadline=None)
@given(st.data())
def prop_seen_dedup_does_not_swallow_exec(data):
    inert_lang = data.draw(st.sampled_from(_FENCE_LANGS_INERT))
    exec_lang = data.draw(st.sampled_from(_FENCE_LANGS_EXEC))
    verb = data.draw(_verb)
    text = f"```{inert_lang}\n{_URL}\n```\n\n```{exec_lang}\n{verb} {_URL}\n```"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        f = _write(Path(td), text)
        signals, counters = extract_links(f.read_text(encoding="utf-8"), str(f))
    exec_hits = [s for s in signals if s.code_exec]
    assert len(exec_hits) == 1, (
        f"exec signal swallowed by cross-block dedup (FIX-B3 not landed): "
        f"{len(exec_hits)} exec hits for {text!r}")
    assert counters["excluded_code_executable"] == 1
    assert counters["excluded_code_mention"] == 1


# ---- P6: repeat URL inside ONE tier still dedups (no double counting) -----

@settings(max_examples=15, deadline=None)
@given(st.data())
def prop_same_tier_repeats_still_dedup(data):
    block = "```bash\ncurl " + _URL + "\n```\n\n```bash\ncurl " + _URL + "\n```"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        f = _write(Path(td), block)
        signals, counters = extract_links(f.read_text(encoding="utf-8"), str(f))
    assert len([s for s in signals if s.code_exec]) == 1
    assert counters["excluded_code_executable"] == 1


PROPERTIES = [
    Property(name="P-Codeblock.exec-context-escalates", fn=prop_exec_context_escalates),
    Property(name="P-Codeblock.inert-context-never-exec", fn=prop_inert_context_never_exec),
    Property(name="P-Codeblock.bash-far-url-is-mention", fn=prop_bash_far_url_is_mention),
    Property(name="P-Codeblock.accounting-exact", fn=prop_accounting_exact),
    Property(name="P-Codeblock.seen-dedup-does-not-swallow-exec", fn=prop_seen_dedup_does_not_swallow_exec),
    Property(name="P-Codeblock.same-tier-repeats-still-dedup", fn=prop_same_tier_repeats_still_dedup),
]
