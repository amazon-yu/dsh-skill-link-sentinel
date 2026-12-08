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
# .example is in the scanner's excluded-host set, so a bare (non-code) URL
# would be dropped as example_domain — but the code-block tier decision is
# made BEFORE host exclusion (extract.py: emit() returns inside the in_code
# branch first), which is exactly the layer this suite pins.

_FENCE_LANGS_EXEC = ("bash", "sh", "shell", "zsh", "powershell", "pwsh", "ps", "cmd", "bat", "console")
_FENCE_LANGS_INERT = ("python", "py", "json", "yaml", "js", "ts", "markdown", "md", "sql", "toml", "")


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
    with tempfile.TemporaryDirectory() as td:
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
    with tempfile.TemporaryDirectory() as td:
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
    with tempfile.TemporaryDirectory() as td:
        f = _write(Path(td), block)
        signals, counters = extract_links(f.read_text(encoding="utf-8"), str(f))
    assert not [s for s in signals if s.code_exec], f"far URL escalated: {block!r}"
    assert counters["excluded_code_mention"] == 1


# ---- P4: accounting exactness — every fenced URL counted once -------------

@settings(max_examples=30, deadline=None)
@given(st.data())
def prop_accounting_exact(data):
    n_exec = data.draw(st.integers(min_value=1, max_value=3))
    n_mention = data.draw(st.integers(min_value=0, max_value=3))
    parts = [_exec_block_no_draw()] * 0  # placeholder, replaced below
    exec_blocks = []
    for _ in range(n_exec):
        exec_blocks.append("```bash\ncurl " + _URL + "\n```")
    mention_blocks = []
    for _ in range(n_mention):
        mention_blocks.append("```python\n" + _URL + "\n```")
    text = "\n\n".join(exec_blocks + mention_blocks)
    with tempfile.TemporaryDirectory() as td:
        f = _write(Path(td), text)
        signals, counters = extract_links(f.read_text(encoding="utf-8"), str(f))
    assert counters["excluded_code_executable"] == n_exec
    assert counters["excluded_code_mention"] == n_mention
    assert len([s for s in signals if s.code_exec]) == n_exec
    # nothing escaped the accounting: every code-block URL is in one bucket
    assert counters["excluded_code_block"] == n_exec + n_mention


def _exec_block_no_draw():  # keeps P4 readable; unused strategy
    return None


PROPERTIES = [
    Property(name="P-Codeblock.exec-context-escalates", fn=prop_exec_context_escalates),
    Property(name="P-Codeblock.inert-context-never-exec", fn=prop_inert_context_never_exec),
    Property(name="P-Codeblock.bash-far-url-is-mention", fn=prop_bash_far_url_is_mention),
    Property(name="P-Codeblock.accounting-exact", fn=prop_accounting_exact),
]
