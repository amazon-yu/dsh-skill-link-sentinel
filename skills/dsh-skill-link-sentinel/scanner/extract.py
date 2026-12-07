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

from .types import LinkSignal

_URL_RE = re.compile(r"https?://[^\s<>\"'`\]\)\|]+", re.IGNORECASE)

# `[![alt](img)](href)` must be matched before the plain link form, because the
# plain form would only see the inner `[alt](img)` pair.
_NESTED_RE = re.compile(
    r"(?P<outer>\[!\s*\[[^\]]*\]\(\s*(?P<img>[^)\s]+)\s*\)\]\(\s*(?P<href>https?://[^\s)]+)\s*\))",
    re.IGNORECASE,
)
_ANY_LINK_RE = re.compile(r"!?\[([^\]]*)\]\(\s*([^)\s]+)\s*\)", re.IGNORECASE)
_AUTOLINK_RE = re.compile(r"<(https?://[^\s>]+)>", re.IGNORECASE)

_FENCE_RE = re.compile(r"^\s*(```+|~~~+)")
_INDENT_RE = re.compile(r"^(?:\t| {4,})\S")
# Paired single backticks on one line: `like this`. A lone/unpaired backtick is
# left alone, because masking it would swallow the rest of the line.
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")

_PLACEHOLDER_PATTERNS = (
    re.compile(r"(?i)your[_-]?(id|key|code|token|aff|affiliate)\b"),
    re.compile(r"(?i)\b(insert|replace|put)[_-]?(your|me|here)"),
    re.compile(r"(?i)\bxxx+\b|\byyy+\b|\bzzz+\b"),
    re.compile(r"(?i)<[a-z_][a-z0-9_-]*>"),
    re.compile(r"(?i)\{[a-z_][a-z0-9_-]*\}"),
    re.compile(r"(?i)\$\{?[a-z_][a-z0-9_]*\}?"),
    re.compile(r"(?i)example[_-]?id|placeholder|todo"),
)

_EXAMPLE_HOSTS = frozenset(
    {
        "example.com", "example.org", "example.net", "example.edu",
        "localhost", "127.0.0.1", "0.0.0.0", "[::1]", "::1",
        "test.com", "test.org", "invalid", "example.invalid",
    }
)
_EXAMPLE_HOST_SUFFIX = (".example.com", ".example.org", ".example.net", ".test", ".invalid", ".localhost")

_IMG_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".bmp", ".avif")


def _split_host_path(url: str) -> Tuple[str, str]:
    try:
        without_scheme = url.split("://", 1)[1]
    except IndexError:
        return "", ""
    host_path = without_scheme.split("#", 1)[0]
    if "/" in host_path:
        host, path = host_path.split("/", 1)
        return host.lower(), "/" + path
    return host_path.lower(), ""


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


def strip_code_spans(text: str) -> Tuple[str, List[Tuple[int, int]]]:
    """Blank out fenced and indented code blocks, keeping char offsets stable."""
    chars = list(text)
    removed: List[Tuple[int, int]] = []

    lines = text.splitlines(keepends=True)
    offset = 0
    in_fence = False
    fence_start = 0
    for line in lines:
        start, end = offset, offset + len(line)
        offset = end
        stripped = line.strip()
        if _FENCE_RE.match(line):
            if not in_fence:
                in_fence = True
                fence_start = start
            else:
                in_fence = False
                removed.append((fence_start, end))
                for i in range(fence_start, end):
                    if chars[i] != "\n":
                        chars[i] = " "
            continue
        if in_fence:
            for i in range(start, end):
                if chars[i] != "\n":
                    chars[i] = " "
            continue
        if _INDENT_RE.match(line) and not stripped.startswith("```"):
            for i in range(start, end):
                if i < len(chars) and chars[i] != "\n":
                    chars[i] = " "
            removed.append((start, end))
    if in_fence:
        removed.append((fence_start, len(text)))

    # Inline code spans survive the block pass, so mask them afterwards. This
    # runs on the block-masked string, and only touches surviving backticks.
    masked = "".join(chars)
    for m in _INLINE_CODE_RE.finditer(masked):
        a, b = m.start(), m.end()
        removed.append((a, b))
        for i in range(a, b):
            if chars[i] != "\n":
                chars[i] = " "

    return "".join(chars), removed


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
        "excluded_placeholder": 0,
        "excluded_example_domain": 0,
        "excluded_image_url": 0,
    }

    # Blank out code first so offsets stay stable, then classify against the
    # *raw* text: exclusion 1 must still count URLs that live in code blocks.
    clean, code_spans = strip_code_spans(text)
    classified = strip_image_targets(clean)

    code_mask = bytearray(len(text))
    for a, b in code_spans:
        for i in range(max(0, a), min(len(text), b)):
            code_mask[i] = 1

    seen = set()
    signals: List[LinkSignal] = []

    def emit(url: str, pos: int, *, image: bool = False, wrapped: bool = False) -> None:
        url = url.rstrip(".,;:!?)]}'\"")
        if not url:
            return
        if url in seen:
            return
        seen.add(url)
        counters["candidates_raw"] += 1

        host, path = _split_host_path(url)
        line, col = _line_col(text, pos)

        in_code = bool(code_mask[pos]) if pos < len(code_mask) else False
        if in_code:
            counters["excluded_code_block"] += 1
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
