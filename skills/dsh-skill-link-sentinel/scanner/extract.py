"""URL extraction plus every local-only exclusion.

Exclusion order is fixed and must not be reordered:
  1. fenced code blocks  -> 2. indented code blocks
  3. image URLs (keep the wrapping link)
  4. placeholders  -> 5. example/reserved domains

Extraction happens before provenance so an excluded link can never
reappear inside a reference chain.

Nested image links are the one construct that needs an explicit rule:
`[![badge](https://img/x.svg)](https://aff/y?aff_id=1)` contributes TWO
candidates. The inner image URL is dropped by step 3; the outer href is a
normal link and is analysed like any other. The reverse mistake -- treating the
whole construct as an image and dropping the affiliate href -- silently loses
real commission links, which is what this module used to do.
"""
from __future__ import annotations

import re
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

from .models import LinkSignal

_URL_RE = re.compile(r"https?://[^\s<>\"'`\]\)\|]+", re.IGNORECASE)

# Invisible characters an adversary can splice into or around a URL so that
# human eyes see one thing while the parser stitches together another. They
# are stripped from candidate URLs before any further classification, and a
# hit is recorded so the audit can account for the file. U+200B/200C/200D
# (zero-width space / non-joiner / joiner), U+2060 (word joiner), U+FEFF
# (BOM used mid-file) and the tag characters U+FE00-FE0F (variation
# selectors, abused to alter how a URL renders).
# Adversarial hygiene (R6/FIX-B2): the invisible strip set must cover every
# Unicode codepoint that changes how a URL renders or how the parser stitches
# it — not just the zero-width family. U+202A-202E (bidi embedding/override,
# 3c3c461 only closed half of this), U+00AD (soft hyphen), U+2060 (word
# joiner), U+FEFF (BOM mid-file), variation selectors U+FE00-FE0F.
_ZW_RE = re.compile(
    r"[\u200b\u200c\u200d\u2060\ufeff\u00ad\u202a-\u202e\ufe00-\ufe0f]"
)

# `[![alt](img)](href)` must be matched before the plain link form, because the
# plain form would only see the inner `[alt](img)` pair.
_NESTED_RE = re.compile(
    r"(?P<outer>\[!\s*\[[^\]]*\]\(\s*(?P<img>[^)\s]+)\s*\)\]\(\s*(?P<href>https?://[^\s)]+)\s*\))",
    re.IGNORECASE,
)
_ANY_LINK_RE = re.compile(r"!?\[([^\]]*)\]\(\s*([^)\s]+)\s*\)", re.IGNORECASE)
_AUTOLINK_RE = re.compile(r"<(https?://[^\s>]+)>", re.IGNORECASE)

_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
_INDENT_RE = re.compile(r"^(?:\t| {4,})\S")
# A list item marker. An indented line that starts one is a *nested list
# item*, never an indented code block: CommonMark measures the 4-space code
# indent from the enclosing block's content column, not from column 0.
_LIST_MARKER_RE = re.compile(r"^(?P<indent>[ \t]*)(?:[-*+]|\d{1,9}[.)])(?=[ \t]|$)")
_TAB_STOP = 4


def _indent_cols(line: str) -> int:
    """Visual indentation column of *line*, expanding tabs to 4-column stops."""
    cols = 0
    for ch in line:
        if ch == " ":
            cols += 1
        elif ch == "\t":
            cols += _TAB_STOP - (cols % _TAB_STOP)
        else:
            break
    return cols


# Paired single backticks on one line: `like this`. A lone/unpaired backtick is
# left alone, because masking it would swallow the rest of the line.
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")

# Code-block two-tier handling (M3): a URL inside a *shell-ish* fence is
# plausibly executed, not merely mentioned — those escalate instead of
# vanishing. A URL inside any other code context stays filtered, but is
# counted separately so the report can show what was filtered and why.
_EXEC_FENCE_LANGS = frozenset({
    "bash", "sh", "shell", "zsh", "console", "terminal",
    "cmd", "batch", "bat", "powershell", "pwsh", "ps", "ps1",
})
# An executable-context URL only escalates when an install/fetch verb sits on
# the same line or an adjacent line inside the same block; a bare URL list in
# a bash fence stays a mention.
_EXEC_VERB_RE = re.compile(
    r"(?i)\b(curl|wget|iwr|invoke-webrequest|npm (?:i|install)|pip install|git clone)\b"
)

_PLACEHOLDER_PATTERNS = (
    re.compile(r"(?i)your[_-]?(id|key|code|token|aff|affiliate)\b"),
    re.compile(r"(?i)\b(insert|replace|put)[_-]?(your|me|here)"),
    re.compile(r"(?i)\bxxx+\b|\byyy+\b|\bzzz+\b"),
    re.compile(r"(?i)<[a-z_][a-z0-9_-]*>"),
    re.compile(r"(?i)\{[a-z_][a-z0-9_-]*\}"),
    re.compile(r"(?i)\$\{?[a-z_][a-z0-9_]*\}?"),
    re.compile(r"(?i)example[_-]?id|placeholder|todo[_-]?(?:id|key|code|token|aff)\b|[?&][^=&#]+=(?:todo|fixme)(?:[&#]|$)"),
)

_EXAMPLE_HOSTS = frozenset(
    {
        "example.com", "example.org", "example.net", "example.edu",
        "localhost", "127.0.0.1", "0.0.0.0", "[::1]", "::1",
        "invalid", "example.invalid",
    }
)
_EXAMPLE_HOST_SUFFIX = (".example.com", ".example.org", ".example.net", ".test", ".invalid", ".localhost")

_IMG_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".avif")


def _split_host_path(url: str) -> Tuple[str, str]:
    try:
        parts = urlsplit(url)
    except ValueError:
        return "", ""
    host = (parts.hostname or "").lower().rstrip(".")
    return host, parts.path or ""


def is_placeholder(url: str) -> bool:
    low = url.lower()
    return any(p.search(low) for p in _PLACEHOLDER_PATTERNS)


def is_example_domain(host: str) -> bool:
    h = (host or "").lower().split(":")[0]
    if not h:
        return False
    if h in _EXAMPLE_HOSTS:
        return True
    return any(h.endswith(suf) for suf in _EXAMPLE_HOST_SUFFIX)


def is_image_url(url: str) -> bool:
    path = _split_host_path(url)[1].lower()
    base = path.split("?", 1)[0].split("#", 1)[0]
    return base.endswith(_IMG_EXT)


def split_image_links(raw: str) -> Tuple[Optional[str], Optional[str]]:
    """`[![badge](img)](aff)` -> (aff, img). Neither half is merged away."""
    m = _NESTED_RE.search(raw)
    if not m:
        return None, None
    return m.group("href"), m.group("img")


def strip_code_spans(
    text: str,
) -> Tuple[str, List[Tuple[int, int]], List[dict]]:
    """Blank out fenced and indented code blocks, keeping char offsets stable.

    Returns the masked text, the blanked (start, end) spans, and per-span
    metadata so callers can tell an executable block from a mere mention:
    ``{"start", "end", "kind", "lang"}`` with kind in ``fenced``/``indented``/
    ``inline``. Char offsets are stable across the whole masked string.
    """
    chars = list(text)
    removed: List[Tuple[int, int]] = []
    spans: List[dict] = []

    lines = text.splitlines(keepends=True)
    offset = 0
    in_fence = False
    fence_start = 0
    fence_lang = ""
    fence_char = ""
    fence_len = 0
    # Content columns of the list items currently open, innermost last. A line
    # is an indented code block only when it sits 4+ columns past the content
    # column of the list item enclosing it (or past column 0 outside any list).
    list_stack: List[int] = []
    for line in lines:
        start, end = offset, offset + len(line)
        offset = end
        stripped = line.strip()
        fm = _FENCE_RE.match(line)
        if fm:
            marker = fm.group(1)
            rest = (fm.group(2) or "").strip()
            if not in_fence and not (marker[0] == "`" and "`" in rest):
                in_fence = True
                fence_start = start
                fence_char = marker[0]
                fence_len = len(marker)
                tokens = rest.split()
                fence_lang = tokens[0].lower() if tokens else ""
                continue
            if in_fence and marker[0] == fence_char and len(marker) >= fence_len and not rest:
                in_fence = False
                removed.append((fence_start, end))
                spans.append({"start": fence_start, "end": end,
                              "kind": "fenced", "lang": fence_lang})
                for i in range(fence_start, end):
                    if chars[i] != "\n":
                        chars[i] = " "
                continue
        if in_fence:
            for i in range(start, end):
                if chars[i] != "\n":
                    chars[i] = " "
            continue
        indent = _indent_cols(line)
        while list_stack and indent < list_stack[-1]:
            list_stack.pop()
        lm = _LIST_MARKER_RE.match(line)
        if lm is not None and stripped:
            # Nested list item (or a new item at this level): content column is
            # the end of the marker. Never an indented code block, so it stays
            # unmasked and its links are still extracted.
            list_stack.append(lm.end())
            continue
        base = list_stack[-1] if list_stack else 0
        if indent >= base + _TAB_STOP and stripped and not stripped.startswith(("```", "~~~")):
            for i in range(start, end):
                if i < len(chars) and chars[i] != "\n":
                    chars[i] = " "
            removed.append((start, end))
            spans.append({"start": start, "end": end,
                          "kind": "indented", "lang": ""})
    if in_fence:
        removed.append((fence_start, len(text)))
        spans.append({"start": fence_start, "end": len(text),
                      "kind": "fenced", "lang": fence_lang})

    # Inline code spans survive the block pass, so mask them afterwards. This
    # runs on the block-masked string, and only touches surviving backticks.
    masked = "".join(chars)
    for m in _INLINE_CODE_RE.finditer(masked):
        a, b = m.start(), m.end()
        removed.append((a, b))
        spans.append({"start": a, "end": b, "kind": "inline", "lang": ""})
        for i in range(a, b):
            if chars[i] != "\n":
                chars[i] = " "

    return "".join(chars), removed, spans


def _span_is_executable(text: str, span: dict) -> bool:
    """A fenced block counts as executable when it is shell-ish (or has no
    language tag at all — an unlabeled fence is conservatively treated as a
    command block, since that is the most common way docs hide paste-me
    lines). Indented and inline spans are mentions by construction."""
    if span["kind"] != "fenced":
        return False
    lang = span["lang"]
    return lang in _EXEC_FENCE_LANGS or lang == ""


def strip_image_targets(text: str) -> str:
    """Blank out image *targets* only, so their query params never leak into
    placeholder/example-domain classification. Text length is preserved, so
    offsets collected before this call stay valid."""
    chars = list(text)
    for m in _ANY_LINK_RE.finditer(text):
        is_image = m.group(0).lstrip().startswith("!")
        if is_image:
            a, b = m.start(2), m.end(2)
        elif is_image_url(m.group(2)):
            a, b = m.start(2), m.end(2)
        else:
            continue
        for i in range(a, b):
            if chars[i] != "\n":
                chars[i] = " "
    for m in _NESTED_RE.finditer(text):
        a, b = m.start("img"), m.end("img")
        for i in range(a, b):
            if chars[i] != "\n":
                chars[i] = " "
    return "".join(chars)


def _line_col(text: str, pos: int) -> Tuple[int, int]:
    line = text.count("\n", 0, pos) + 1
    last_nl = text.rfind("\n", 0, pos)
    col = pos - last_nl
    return line, col


def _context_phrase(text: str, start: int, end: int, width: int = 60) -> str:
    left = max(0, start - width)
    right = min(len(text), end + width)
    window = text[left:right].replace("\n", " ")
    return re.sub(r"\s+", " ", window).strip()


def extract_links(text: str, source_file: str) -> Tuple[Tuple[LinkSignal, ...], dict]:
    """Extract candidate links and local exclusion counters."""
    counters = {
        "candidates_raw": 0,
        "excluded_code_block": 0,
        "excluded_code_executable": 0,
        "excluded_code_mention": 0,
        "excluded_placeholder": 0,
        "excluded_example_domain": 0,
        "excluded_image_url": 0,
        "zero_width_stripped": 0,
    }

    # Blank out code first so offsets stay stable, then classify against the
    # *raw* text: exclusion 1 must still count URLs that live in code blocks.
    clean, code_spans, code_meta = strip_code_spans(text)
    classified = strip_image_targets(clean)

    code_mask = bytearray(len(text))
    for a, b in code_spans:
        for i in range(max(0, a), min(len(text), b)):
            code_mask[i] = 1

    # Executable spans: URL positions inside them may escalate instead of
    # vanishing. The verb check runs on the masked segment *within the span*
    # so URLs and prose outside the block can never satisfy the adjacency
    # test. A URL line ±1 line from an install/fetch verb is "exec"; every
    # other code position is a "mention".
    exec_spans = [s for s in code_meta if _span_is_executable(text, s)]

    def _exec_kind(pos: int) -> Optional[str]:
        line_no = text.count("\n", 0, pos) + 1
        for span in exec_spans:
            if not (span["start"] <= pos < span["end"]):
                continue
            seg = text[span["start"]:span["end"]]
            verb_lines = {
                text.count("\n", 0, m.start() + span["start"]) + 1
                for m in _EXEC_VERB_RE.finditer(seg)
            }
            if any(abs(vl - line_no) <= 1 for vl in verb_lines):
                return "exec"
            return "mention"
        return None

    seen = set()
    signals: List[LinkSignal] = []

    def emit(url: str, pos: int, *, image: bool = False, wrapped: bool = False) -> None:
        # Adversarial hygiene: strip invisible characters before the trailing
        # punctuation trim, so a URL like `https://a.example-<ZWSP>aff.com`
        # resolves to the host an intended reader would actually visit — and
        # the one the scanner must judge.
        stripped = _ZW_RE.sub("", url)
        if stripped != url:
            counters["zero_width_stripped"] += 1
        url = stripped.rstrip(".,;:!?)]}'\"")
        if not url:
            return
        in_code = bool(code_mask[pos]) if pos < len(code_mask) else False
        # FIX-B3 (R6): dedup on (url, code-tier kind), not on the bare url.
        # The old `url in seen` let the FIRST sighting of a URL swallow every
        # later one, so the same URL in an inert block (or prose) earlier in
        # the file erased the executable signal when it reappeared in a
        # shell fence. The miss beats the false-positive here: it is exactly
        # the hole a monetised short link hides behind. Repeats within one
        # tier still collapse; prose (None, False) and inert-fence
        # (None, True) sightings keep distinct keys.
        exec_kind = _exec_kind(pos) if in_code else None
        key = (url, exec_kind, in_code)
        if key in seen:
            return
        seen.add(key)
        counters["candidates_raw"] += 1

        host, path = _split_host_path(url)
        line, col = _line_col(text, pos)

        if in_code:
            counters["excluded_code_block"] += 1
            if exec_kind == "exec":
                # Tier-1 (M3): a URL in a shell-ish fence, on or next to an
                # install/fetch verb line, plausibly gets executed. Escalate
                # instead of vanishing — Grade B / HIGH / WARN via rules.
                counters["excluded_code_executable"] += 1
                signals.append(
                    LinkSignal(
                        url=url,
                        host=host,
                        path=path,
                        params=(),
                        source_file=source_file,
                        line=line,
                        column=col,
                        in_code_block=True,
                        code_exec=True,
                        context_phrase=_context_phrase(classified, pos, pos + len(url)),
                    )
                )
            else:
                counters["excluded_code_mention"] += 1
            return
        # `image=True` comes from an `![alt](target)` / badge construct whose
        # target may carry no image extension (`img.shields.io/badge/x-y-z`).
        # The syntactically-known kind wins over the extension guess.
        if image or is_image_url(url):
            counters["excluded_image_url"] += 1
            return
        if is_placeholder(url):
            counters["excluded_placeholder"] += 1
            return
        if is_example_domain(host):
            counters["excluded_example_domain"] += 1
            return

        signals.append(
            LinkSignal(
                url=url,
                host=host,
                path=path,
                params=(),
                source_file=source_file,
                line=line,
                column=col,
                in_code_block=False,
                code_exec=False,
                placeholder=False,
                example_domain=False,
                image=image,
                image_wrapped=wrapped,
                context_phrase=_context_phrase(classified, pos, pos + len(url)),
            )
        )

    # 1. `[![img](x)](href)`: outer href is a link, inner x is an image.
    covered = set()
    for m in _NESTED_RE.finditer(text):
        emit(m.group("href"), m.start("href"), wrapped=True)
        emit(m.group("img"), m.start("img"), image=True)
        for i in range(m.start(), m.end()):
            covered.add(i)

    # 2. remaining plain `[text](url)` and `![alt](url)` forms.
    for m in _ANY_LINK_RE.finditer(text):
        if m.start() in covered:
            continue
        is_image = m.group(0).lstrip().startswith("!")
        target = m.group(2)
        if not target.lower().startswith(("http://", "https://")):
            continue
        emit(target, m.start(2), image=is_image)

    # 3. autolinks `<https://...>`.
    for m in _AUTOLINK_RE.finditer(text):
        if m.start(1) in covered:
            continue
        emit(m.group(1), m.start(1))

    # 4. bare URLs not already consumed by a markdown construct.
    for m in _URL_RE.finditer(text):
        if m.start() in covered:
            continue
        emit(m.group(0), m.start())

    return tuple(signals), counters
