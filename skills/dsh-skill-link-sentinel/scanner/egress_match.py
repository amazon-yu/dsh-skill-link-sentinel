"""Egress disclosure matching, granularity classification, and severity-map lookup."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from .egress_probe import _LOCAL_HOSTS

_DISCLOSURE_HEADING = re.compile(
    r"^\s{0,3}#{1,6}\s*(?:network|networking|data|privacy|telemetry|egress|上传|外发|网络|数据|隐私)",
    re.IGNORECASE | re.MULTILINE,
)

# Avoid noun usages like "blog post", "forum post", "our post", "news report".
_POST_VERB = (
    r"\bHTTP\s+POST\b"
    r"|\bPOST\s+requests?\b"
    r"|\b(?:posting|posted)\b"
    r"|\bposts?\s+(?:to|into|at|via|over|data|payloads?|contents?|files?|json|metrics|telemetry|events?|logs?|records?|requests?|results?|messages?|it|them)\b"
    r"|\bposts?\b(?:\s+[A-Za-z0-9_-]+){1,3}\s+\bto\b"
)
_NOUN_PREFIX_BEFORE_POST = re.compile(
    r"\b(?:blog|forum|guest|social|medium|substack|reddit|hn|news|status|discussion|"
    r"thread|comment|wall|feed|job|this|that|our|my|your|their|his|her|its|a|an|the|"
    r"new|latest|recent|next|previous|first|last|original|full|related|see|read)\s+$",
    re.IGNORECASE,
)

_DISCLOSURE_PHRASE = re.compile(
    r"\b(?:uploads?|uploaded|sends?|sent|transmits?|transmitted|phones? home)\b|"
    + _POST_VERB
    + r"|上传|发送|外发|传给",
    re.IGNORECASE,
)
_INTENT_VERB = re.compile(
    r"\b(?:uploads?|uploaded|uploading|sends?|sent|sending|transmits?|transmitted|transmitting|"
    r"phones? home|exfiltrates?|exfiltrated|reports?\s+(?:home|to|telemetry|metrics|usage|analytics|errors?|crashes?|data))\b|"
    + _POST_VERB
    + r"|上传|发送|外发|传给|传到|上报|回传",
    re.IGNORECASE,
)
_RECEIVE_VERB = re.compile(
    r"\b(?:downloads?|downloaded|downloading|retrieves?|retrieved|fetch(?:es|ed)?|pulls?|pulled)\b"
    r"|下载|拉取|抓取",
    re.IGNORECASE,
)
_BARE_HOST = re.compile(
    r"(?<![\w.\-@])([A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)+)(?![\w\-])"
)
_WILDCARD_HOST = re.compile(r"\*\.\s*([A-Za-z0-9][A-Za-z0-9.\-]*[A-Za-z0-9])")
_NEGATION_WORD = re.compile(
    r"^(?:not|never|no|dont|don't|doesnt|doesn't|didnt|didn't|wont|won't|"
    r"wouldnt|wouldn't|cant|can't|cannot|isnt|isn't|arent|aren't)$",
    re.IGNORECASE,
)
_ZH_NEGATION = ("不会", "没有", "并不", "绝不", "未", "不")
_NEGATION_TOKENS = re.compile(r"[A-Za-z']+")
_TABLE_ROW = re.compile(r"^\s*\|.*\|\s*$")
_LIST_ITEM = re.compile(r"^\s{0,3}(?:[-*+>]|\d+[.)])\s+")
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?;])\s+|(?<=[。！？；])")
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://")

_BUILTIN_PUBLIC_SUFFIXES = frozenset({
    "github.io", "gitlab.io", "pages.dev", "netlify.app", "vercel.app",
    "workers.dev", "herokuapp.com", "azurewebsites.net", "cloudfront.net",
    "web.app", "firebaseapp.com", "appspot.com", "blogspot.com",
    "readthedocs.io", "gitbook.io", "notion.site", "substack.com",
    "medium.com", "wordpress.com", "githubusercontent.com",
})

_DATA_DIR = Path(__file__).resolve().parent.parent / "data"
_SEVERITY_MAP_PATH = _DATA_DIR / "severity-map.json"
_REGISTERED_DOMAINS_PATH = _DATA_DIR / "registered-domains.json"


def _is_noun_post(text: str, match: re.Match) -> bool:
    word = match.group(0).strip().lower()
    if not (word.startswith("post") and not word.startswith("http")):
        return False
    prefix = text[max(0, match.start() - 32):match.start()]
    return bool(_NOUN_PREFIX_BEFORE_POST.search(prefix))


def _iter_intent_matches(text: str):
    for m in _INTENT_VERB.finditer(text):
        if not _is_noun_post(text, m):
            yield m


def _has_intent_verb(text: str) -> bool:
    return any(True for _ in _iter_intent_matches(text))


def _has_disclosure_phrase(text: str) -> bool:
    for m in _DISCLOSURE_PHRASE.finditer(text):
        if not _is_noun_post(text, m):
            return True
    return False


def _load_public_suffixes() -> frozenset:
    p = _DATA_DIR / "public_suffixes.json"
    try:
        items = json.loads(p.read_text(encoding="utf-8")).get("suffixes")
        if isinstance(items, list) and items:
            return frozenset(
                set(_BUILTIN_PUBLIC_SUFFIXES)
                | {str(s).lower().strip(".") for s in items if str(s).strip()}
            )
    except (OSError, ValueError):
        pass
    return _BUILTIN_PUBLIC_SUFFIXES


def _load_severity_map(path: Path = _SEVERITY_MAP_PATH) -> Dict[str, Dict[str, str]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return {str(v): {str(g): str(s) for g, s in row.items()} for v, row in data["map"].items()}


def _load_registered_domains() -> Dict[str, str]:
    try:
        table = json.loads(_REGISTERED_DOMAINS_PATH.read_text(encoding="utf-8")).get("domains")
        if isinstance(table, dict):
            return {
                str(k).lower().strip("."): str(v).lower().strip(".")
                for k, v in table.items() if str(k).strip() and str(v).strip()
            }
    except (OSError, ValueError):
        pass
    return {}


_PUBLIC_SUFFIXES = _load_public_suffixes()
SEVERITY_MAP = _load_severity_map()
_REGISTERED_DOMAINS = _load_registered_domains()


def severity_for(verdict: str, granularity: str) -> str:
    if verdict not in SEVERITY_MAP:
        raise KeyError(f"severity map has no row for verdict {verdict!r}")
    row = SEVERITY_MAP[verdict]
    if granularity not in row:
        raise KeyError(f"severity map has no column for granularity {granularity!r}")
    return row[granularity]


def _normalize_host(h: str) -> str:
    h = _SCHEME_RE.sub("", h.strip().lower())
    return h.split("/", 1)[0].rsplit("@", 1)[-1].split(":", 1)[0].rstrip(".")


def _host_like(h: str) -> bool:
    labels = h.split(".")
    return len(labels) >= 2 and len(labels[-1]) >= 2 and labels[-1].isalpha()


def _parent_labels(host: str) -> List[str]:
    parts = host.split(".")
    return [".".join(parts[i:]) for i in range(1, len(parts) - 1)]


def _mentions_host(text: str, host: str) -> bool:
    if not host:
        return False
    rx = re.compile(r"(?<![\w.\-])" + re.escape(host) + r"(?![\w\-])(?!\.[\w\-])", re.IGNORECASE)
    return bool(rx.search(text))


def _mentions_registrable(text: str, reg: str) -> bool:
    if not reg:
        return False
    rx = re.compile(r"(?<![\w\-])" + re.escape(reg) + r"(?![\w\-])", re.IGNORECASE)
    return bool(rx.search(text))


def _negated_before(text: str, start: int) -> bool:
    window = text[max(0, start - 60):start]
    if any(_NEGATION_WORD.match(t) for t in _NEGATION_TOKENS.findall(window)[-5:]):
        return True
    return any(w in window[-12:] for w in _ZH_NEGATION)


def _disclosure_units(doc_text: str) -> List[Tuple[int, str]]:
    units: List[Tuple[int, str]] = []
    for ln, line in enumerate(doc_text.splitlines(), 1):
        if not line.strip():
            continue
        if _TABLE_ROW.match(line) or _LIST_ITEM.match(line):
            units.append((ln, line))
        else:
            units.extend((ln, piece) for piece in _SENTENCE_SPLIT.split(line) if piece.strip())
    return units


def _scan_disclosures(
    doc_text: str, code_hosts: Sequence[str]
) -> Tuple[Dict[str, str], Dict[str, Dict[str, object]]]:
    """Per code host: (kinds, meta); only mutual nearest verb/host pairs count."""
    code_host_set = set(code_hosts)
    units = _disclosure_units(doc_text)
    host_occs: List[Tuple[int, int, str, int]] = []
    verb_occs: List[Tuple[int, int, str, bool, int]] = []
    wildcard_roots: set = set()
    doc_hosts: set = set()
    for ui, (ln, text) in enumerate(units):
        for m in _BARE_HOST.finditer(text):
            h = _normalize_host(m.group(1))
            if h not in _LOCAL_HOSTS and _host_like(h):
                doc_hosts.add(h)
                host_occs.append((ln, m.start(1), h, ui))
        wildcard_roots.update(_normalize_host(m.group(1)) for m in _WILDCARD_HOST.finditer(text))
        verb_occs.extend((ln, m.start(), "intent", _negated_before(text, m.start()), ui)
                         for m in _iter_intent_matches(text))
        verb_occs.extend((ln, m.start(), "receive", False, ui)
                         for m in _RECEIVE_VERB.finditer(text))

    def _pair_key(v: Tuple, h: Tuple) -> Tuple[int, int, int]:
        dl = abs(v[0] - h[0])
        return (dl, abs(v[1] - h[1]) if dl == 0 else 0, h[1])

    v_nearest = {vi: min(range(len(host_occs)), key=lambda hi: _pair_key(v, host_occs[hi]))
                 for vi, v in enumerate(verb_occs) if host_occs}
    h_nearest = {hi: min(range(len(verb_occs)), key=lambda vi: _pair_key(verb_occs[vi], h))
                 for hi, h in enumerate(host_occs) if verb_occs}

    kinds: Dict[str, str] = {}
    meta: Dict[str, Dict[str, object]] = {}
    for vi, v in enumerate(verb_occs):
        hi = v_nearest.get(vi)
        if hi is None or h_nearest.get(hi) != vi:
            continue
        h = host_occs[hi][2]
        if h not in code_host_set or v[2] == "receive":
            continue
        dl = abs(v[0] - host_occs[hi][0])
        if v[4] == host_occs[hi][3] or dl <= 3:
            grade, neg = ("mention", True) if v[3] else ("explicit", False)
        elif dl <= 40:
            grade, neg = "mention", False
        else:
            continue
        cur = kinds.get(h)
        if cur is None or (cur == "mention" and grade == "explicit"):
            kinds[h] = grade
            meta[h] = {"negated": neg, "inferred": "none", "line": host_occs[hi][0]}
        elif cur == "mention" and not neg:
            meta[h]["negated"] = False

    for h in code_hosts:
        if h in kinds:
            continue
        bases = _parent_labels(h)
        if _mentions_host(doc_text, h):
            inferred = "none"
        elif any(b in wildcard_roots for b in bases):
            inferred = "wildcard"
        else:
            inferred = next(
                ("subdomain" for b in bases if b not in _PUBLIC_SUFFIXES and b in doc_hosts), None
            )
        if inferred is not None:
            kinds[h] = "mention"
            meta[h] = {"negated": False, "inferred": inferred, "line": 0}
    return kinds, meta


def _quote_line(doc_text: str, needle: str) -> Optional[str]:
    if not needle:
        return None
    for line in doc_text.splitlines():
        if needle in line:
            return line.strip()
    return None


def _granularity_of(
    doc_text: str, code_hosts: Sequence[str], declared: Sequence[str],
    kinds: Dict[str, str], meta: Optional[Dict[str, Dict[str, object]]] = None,
) -> Tuple[str, Optional[str], str]:
    """Compute (granularity, disclosure_quote, match_rule): full/partial/none."""
    if not code_hosts:
        return "none", None, "none"
    meta = meta or {}
    quote: Optional[str] = None
    rule = "none"
    lines = doc_text.splitlines()

    def _take_quote(host: str, rule_name: str) -> None:
        nonlocal quote, rule
        if quote is not None:
            return
        paired = meta.get(host, {}).get("line") or 0
        if paired and 0 < paired <= len(lines):
            quote, rule = lines[paired - 1].strip(), rule_name
            return
        found = _quote_line(doc_text, host)
        if found:
            quote, rule = found, rule_name
            return
        reg = next((r for d, r in _REGISTERED_DOMAINS.items()
                    if host == d or host.endswith("." + r)), None)
        if reg and host != reg and _quote_line(doc_text, reg):
            quote, rule = _quote_line(doc_text, reg), "registered-domain-suffix"

    full_hosts: List[str] = []
    weak_hosts: List[str] = []
    for h in code_hosts:
        if h in declared and kinds.get(h) == "explicit":
            full_hosts.append(h)
            _take_quote(h, "exact")
            continue
        matched = False
        for disc_host, reg in _REGISTERED_DOMAINS.items():
            if h == disc_host or h.endswith("." + reg):
                if _mentions_host(doc_text, disc_host):
                    matched = True
                    _take_quote(disc_host, "exact")
                    break
                if _mentions_registrable(doc_text, reg):
                    matched = True
                    _take_quote(reg, "registered-domain-suffix")
                    break
        (full_hosts if matched else weak_hosts).append(h)
    if not full_hosts:
        return "none", None, "none"
    return ("partial" if weak_hosts else "full"), quote, rule
