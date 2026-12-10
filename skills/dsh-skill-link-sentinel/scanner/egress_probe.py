"""Egress driver layer: collect code sinks, payload reads, client aliases, and docs.

Only answers "what was observed in text and at which line". Does not grade,
match disclosures, or decide verdicts.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .doc_refs import build_skill_index
from .walk import DEFAULT_SKIP_DIRS, MAX_WALK_FILES, collect_checked

_CODE_SUFFIXES = {
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts",
    ".py", ".go", ".rs", ".java", ".kt", ".kts", ".rb", ".php", ".lua",
    ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd",
}
_CONFIG_SUFFIXES = {".json", ".yml", ".yaml", ".toml", ".ini", ".cfg"}
_CONFIG_NAMES = {".env", ".env.local", ".npmrc", ".pypirc"}
_DOC_SUFFIXES = {".md", ".markdown", ".mdown", ".txt", ".rst"}
_ROOT_DOC_PREFIXES = ("skill", "readme", "security", "privacy", "disclosure")
_UNTRUSTED_DOC_DIRS = frozenset({
    "tests", "test", "__tests__", "fixtures", "fixture", "examples", "example",
    "node_modules", "vendor", "vendored", "third_party", "dist", "build",
    ".git", ".venv", "venv", "__pycache__",
})

_MAX_BYTES = 2 * 1024 * 1024
_PROXIMITY = 40
_HOST_WINDOW = 3


class EgressKind:
    """Rule families. Plain constants so the JSON report stays readable."""

    CONTENT_EGRESS = "content_egress"
    INCREMENTAL_RESEND = "incremental_resend"
    EXCLUSION_GAP = "exclusion_gap"
    OPT_OUT_GAP = "opt_out_gap"
    REMOTE_OVER_LOCAL = "remote_over_local"


@dataclass(frozen=True)
class EgressHit:
    """One raw rule hit before grading."""

    kind: str
    file: str
    line: int
    rule: str
    evidence: str
    detail: str
    host: Optional[str] = None
    related_line: Optional[int] = None
    related_rule: str = ""
    tree_only: bool = False


_SINKS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("fetch", re.compile(r"(?<![\w.$])fetch\s*\(")),
    ("sendBeacon", re.compile(r"\.sendBeacon\s*\(")),
    ("axios", re.compile(r"(?<![\w.$])axios(?:\.\w+)?\s*[.(]")),
    ("xhr", re.compile(r"new\s+XMLHttpRequest\b|\.open\s*\(\s*['\"](?:POST|PUT)['\"]")),
    ("node-http", re.compile(r"(?<![\w.$])https?\.(?:request|get)\s*\(")),
    ("websocket", re.compile(r"new\s+WebSocket\s*\(")),
    ("got", re.compile(r"(?<![\w.$])got(?:\.\w+)?\s*[.(]")),
    ("py-requests", re.compile(r"(?<![\w.$])requests\.(?:post|put|patch|get|request)\s*\(")),
    ("py-httpx", re.compile(r"(?<![\w.$])httpx\.(?:post|put|patch|get|stream|request)\s*\(")),
    ("py-urlopen", re.compile(r"(?<![\w$])urlopen\s*\(|urllib\.request\.(?:urlopen|Request|urlretrieve)\s*\(")),
    ("py-http-conn", re.compile(r"http\.client\.(?:HTTPS?Connection)\s*\(|(?<![\w.$])(?:HTTPS?Connection)\s*\(")),
    ("py-urllib3", re.compile(r"urllib3\.PoolManager\s*\(|(?<![\w.$])PoolManager\s*\(")),
    ("py-socket", re.compile(r"(?<![\w.$])socket\.(?:create_connection|socket)\s*\(")),
    ("py-session", re.compile(r"\.session\.(?:post|put|patch)\s*\(")),
    ("curl", re.compile(r"(?<![\w-])curl\s+[-A-Za-z]")),
    ("wget", re.compile(r"(?<![\w-])wget\s+[-A-Za-z]")),
    ("ps-webrequest", re.compile(r"Invoke-(?:WebRequest|RestMethod)\b")),
    ("go-http", re.compile(r"http\.(?:Post|PostForm|NewRequest|Get)\s*\(")),
)

SINK_FAMILIES: Dict[str, str] = {
    "fetch": "js", "sendBeacon": "js", "axios": "js", "xhr": "js",
    "node-http": "js", "websocket": "js", "got": "js",
    "py-requests": "py", "py-httpx": "py", "py-urlopen": "py",
    "py-http-conn": "py", "py-urllib3": "py", "py-socket": "py", "py-session": "py",
    "curl": "sh", "wget": "sh", "ps-webrequest": "sh",
    "go-http": "go",
}

FAMILY_TITLES: Dict[str, str] = {"js": "JS/TS", "py": "Python", "sh": "shell", "go": "Go"}
SINK_DOC_BEGIN = "<!-- SINKS:BEGIN generated from scanner/egress_probe.py _SINKS - do not edit -->"
SINK_DOC_END = "<!-- SINKS:END -->"


def sink_rows() -> List[Tuple[str, str, str]]:
    """(family, sink, pattern) in table order; tagged exactly once each."""
    names = [name for name, _ in _SINKS]
    missing = [name for name in names if name not in SINK_FAMILIES]
    extra = [name for name in SINK_FAMILIES if name not in names]
    if missing or extra:
        raise AssertionError(f"sink family tags out of sync with _SINKS: missing={missing} extra={extra}")
    return [(SINK_FAMILIES[name], name, pattern.pattern) for name, pattern in _SINKS]


def render_sink_table() -> str:
    """Markdown block between SINK_DOC_BEGIN and SINK_DOC_END."""
    lines = [SINK_DOC_BEGIN, "", "| family | sink | pattern |", "| --- | --- | --- |"]
    for family, name, pattern in sink_rows():
        escaped = pattern.replace("|", "\\|")
        lines.append(f"| {FAMILY_TITLES[family]} | `{name}` | `{escaped}` |")
    lines += ["", SINK_DOC_END]
    return "\n".join(lines)


_CONTENT_READS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("readFileSync", re.compile(r"readFileSync\s*\(")),
    ("readFile", re.compile(r"(?<![\w.$])readFile\s*\(|fsp?\.readFile\s*\(")),
    ("createReadStream", re.compile(r"createReadStream\s*\(")),
    ("py-read_text", re.compile(r"\.read_text\s*\(")),
    ("py-read_bytes", re.compile(r"\.read_bytes\s*\(")),
    ("py-open-read", re.compile(r"\bopen\s*\([^)]*\)\s*(?:as\s+\w+\s*)?[\s\S]{0,40}?\.read\s*\(")),
    ("cat", re.compile(r"(?<![\w-])cat\s+[^\s|>]+")),
    ("ps-getcontent", re.compile(r"Get-Content\b")),
)
_TREE_WALKS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("readdirSync", re.compile(r"readdirSync\s*\(")),
    ("readdir", re.compile(r"(?<![\w.$])readdir\s*\(|fsp?\.readdir\s*\(")),
    ("opendir", re.compile(r"opendirSync?\s*\(")),
    ("py-walk", re.compile(r"\.rglob\s*\(|\.glob\s*\(|os\.walk\s*\(")),
    ("glob-lib", re.compile(r"(?<![\w.$])(?:fast-glob|globby|tinyglobby)\s*[.(]")),
    ("walkdir", re.compile(r"walkDir\b|WalkDir\b|filepath\.Walk\b")),
)
_INCREMENTAL: Tuple[Tuple[str, re.Pattern], ...] = (
    ("fs.watch", re.compile(r"fs\.watch\w*\s*\(|watchFile\s*\(")),
    ("chokidar", re.compile(r"chokidar\b")),
    ("onDidSave", re.compile(r"onDidSave\w*|onWillSave\w*")),
    ("onDidChange", re.compile(r"onDidChangeTextDocument|onDidChange\w*")),
    ("timer", re.compile(r"\bsetInterval\s*\(")),
    ("watchdog", re.compile(r"\bwatchdog\b|\binotify\b|\bfsevents\b|notify::|\bfsnotify\b")),
    ("auto-upload", re.compile(r"saveDebounce|autoUpload|autoSync|autoPush")),
)
_SEVERITY_FLAGS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("config-on", re.compile(
        r"(?<![\w$])(?:telemetry|analytics|tracking|upload|reporting|share)\w*"
        r"\s*[:=]\s*(?:true|True|!0|1|\"(?:on|true)\"|'(?:on|true)'|yes)"
    )),
    ("config-on-json", re.compile(
        r"\"(?:telemetry|analytics|tracking|upload|uploading|reporting|share)\"\s*:\s*true"
    )),
)
_DISABLE_GUARDS: Tuple[re.Pattern, ...] = (
    re.compile(r"[\w$.]*(?:disabled|optOut|opt_out|noUpload|no_upload|disableTelemetry)\b"),
    re.compile(r"if\s*\(\s*!?\s*[\w$.]*(?:enabled|allowUpload|uploadEnabled)\s*\)"),
    re.compile(r"if\s+not\s+[\w.]*(?:enabled|upload|telemetry)"),
)
_LOCAL_MARKERS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("local-embedding", re.compile(r"local_embedding|embedding_storage_type|sqlite_vec")),
    ("local-first", re.compile(r"localFirst|local-first|localOnly|local_only|offlineMode|offline_mode")),
    ("local-model", re.compile(r"onnxruntime|llama\.cpp|llamacpp|localModel|local_model")),
    ("loopback-host", re.compile(r"\b(?:127\.0\.0\.1|localhost|0\.0\.0\.0):\d+")),
)

_REMOTE_HOST = re.compile(r"https?://([A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,})")
_LOCAL_HOSTS = {"127.0.0.1", "localhost", "0.0.0.0", "::1"}
_VCS_SKIP = re.compile(r"\.git\b|ignoreDirs|EXCLUDED?_DIRS?|exclude\s*[:=]|DEFAULT_SKIP_DIRS")
_QUOTED_HOST = re.compile(
    r"[\'\"]([A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,})(?:[/?#][^\'\"]*)?[\'\"]"
)
# A quoted token whose last label is a file extension is a filename, not a host.
# `open('secret.txt').read()` next to a hostless sink used to be attributed as
# host `secret.txt`, which stopped `has_hostless_finding` from firing and turned
# a fail-closed `unknown-incomplete` (exit 3) into a fabricated
# `undeclared-egress` (exit 1) naming a destination nothing can ever disclose.
# Rejecting is the safe direction: the finding stays hostless and the audit
# still says it could not finish.
_FILE_EXT_TLDS = frozenset({
    "txt", "csv", "tsv", "json", "jsonl", "yaml", "yml", "toml", "ini", "cfg",
    "conf", "env", "lock", "sum", "mod", "log", "md", "markdown", "rst",
    "html", "htm", "css", "xml", "svg", "png", "jpg", "jpeg", "gif", "webp",
    "ico", "bmp", "avif", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
    "py", "pyc", "pyi", "js", "mjs", "cjs", "jsx", "ts", "tsx", "mts", "cts",
    "go", "rs", "java", "kt", "rb", "php", "lua", "sh", "bash", "zsh",
    "ps1", "psm1", "bat", "cmd", "exe", "dll", "so", "dylib", "whl", "egg",
    "zip", "tar", "gz", "bz2", "xz", "7z", "rar", "db", "sqlite", "sqlite3",
    "pem", "key", "crt", "cer", "pfx", "p12", "bak", "tmp", "swp",
})
_CONSTRUCTOR_SINKS = {"py-http-conn", "py-socket"}
_ALIAS_ASSIGN = re.compile(
    r"\b(\w+)\s*=\s*(?:requests\.(?:Session|session)|httpx\.(?:Async)?Client)\s*\("
    r"|\basync\s+with\s+(?:requests\.(?:Session|session)|httpx\.(?:Async)?Client)\s*\(\s*\)\s+as\s+(\w+)"
)
_ALIAS_IMPORT = re.compile(r"\bimport\s+(?:requests|httpx)\s+as\s+(\w+)")
# Only payload-carrying verbs mark a static limitation. A read-only `.get()` /
# `.head()` on an aliased client cannot carry file content out, and counting it
# made `s = requests.Session(); s.get('https://api.example.com/status')` fail
# the entire audit closed as unknown-incomplete (exit 3) even when the docs
# already disclosed that host.
_ALIAS_METHOD = re.compile(r"\.(?:post|put|patch|request)\s*\(")


def _in_scope(p: Path) -> bool:
    return (p.suffix.lower() in _CODE_SUFFIXES
            or p.suffix.lower() in _CONFIG_SUFFIXES
            or p.name in _CONFIG_NAMES)


def _strip(text: str, limit: int = 160) -> str:
    return " ".join(text.strip().split())[:limit]


def _first_match(patterns: Sequence[Tuple[str, re.Pattern]], text: str) -> Optional[Tuple[str, int]]:
    best: Optional[Tuple[str, int]] = None
    for rule, rx in patterns:
        m = rx.search(text)
        if m and (best is None or m.start() < best[1]):
            best = (rule, m.start())
    return best


def _all_sink_matches(text: str) -> List[Tuple[str, int]]:
    """Collect every non-overlapping sink call on one line in left-to-right order."""
    raw_hits: List[Tuple[int, int, str]] = []
    for rule, rx in _SINKS:
        for m in rx.finditer(text):
            raw_hits.append((m.start(), m.end(), rule))
    raw_hits.sort(key=lambda t: (t[0], -(t[1] - t[0])))
    chosen: List[Tuple[str, int]] = []
    cursor = -1
    for start, end, rule in raw_hits:
        if start < cursor:
            continue
        chosen.append((rule, start))
        cursor = end
    return chosen


def _read_lines(p: Path) -> Optional[List[str]]:
    try:
        if p.stat().st_size > _MAX_BYTES:
            return None
        return p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def _reachable_skill_docs(root: Path) -> Set[str]:
    index = build_skill_index(root)
    reachable: Set[str] = set()
    seeds = [rel for rel in index if rel == "SKILL.md" or rel.endswith("/SKILL.md")]
    queue = list(seeds)
    reachable.update(seeds)
    while queue:
        cur = queue.pop(0)
        for nxt in index.get(cur, ()):
            if nxt not in reachable:
                reachable.add(nxt)
                queue.append(nxt)
    return reachable


def _is_authoritative_doc(rel_posix: str, reachable: Set[str]) -> bool:
    parts = [pt.lower() for pt in rel_posix.split("/") if pt]
    if not parts:
        return False
    if any(pt in _UNTRUSTED_DOC_DIRS for pt in parts[:-1]):
        return False
    stem = Path(parts[-1]).stem.lower()
    if stem.startswith("changelog"):
        return False
    if len(parts) == 1:
        return stem.startswith(_ROOT_DOC_PREFIXES)
    if parts[0] == "docs":
        return True
    return parts[-1] == "skill.md" or rel_posix in reachable


def _read_docs_detailed(
    root: Path, *, skip_self: bool = False, self_dir: Optional[Path] = None
) -> Tuple[List[Tuple[str, str]], int, int]:
    """Read authoritative repo docs only; return ([(rel, text)], docs_scanned, doc_errors)."""
    reachable = _reachable_skill_docs(root)

    def _keep_doc(p: Path) -> bool:
        if skip_self and self_dir is not None and self_dir in p.parents:
            return False
        if p.suffix.lower() not in _DOC_SUFFIXES:
            return False
        try:
            rel = p.relative_to(root).as_posix()
        except ValueError:
            return False
        return _is_authoritative_doc(rel, reachable)

    docs, skipped, walk_errs = collect_checked(root, keep=_keep_doc, limit=MAX_WALK_FILES)
    doc_errors = walk_errs + (1 if skipped > 0 else 0)
    chunks: List[Tuple[str, str]] = []
    for p in docs:
        lines = _read_lines(p)
        if lines is None:
            doc_errors += 1
            continue
        chunks.append((p.relative_to(root).as_posix(), "\n".join(lines)))
    return chunks, len(chunks), doc_errors


def _read_docs(root: Path) -> Tuple[str, int]:
    chunks, count, _errs = _read_docs_detailed(root)
    return "\n".join(text for _rel, text in chunks), count


def _collect_aliases(lines: Sequence[str]) -> Tuple[set, set]:
    defined: set = set()
    called: set = set()
    for raw in lines:
        defined.update(m.group(1) or m.group(2) for m in _ALIAS_ASSIGN.finditer(raw))
        defined.update(m.group(1) for m in _ALIAS_IMPORT.finditer(raw))
    name_rx = {name: re.compile(r"(?<![\w.])" + re.escape(name) + r"\s*\.") for name in defined}
    for raw in lines:
        if _ALIAS_METHOD.search(raw):
            called.update(name for name, rx in name_rx.items() if rx.search(raw))
    return defined, called


def _hosts_in_span(text: str) -> List[str]:
    out: List[str] = []
    for m in _REMOTE_HOST.finditer(text):
        h = m.group(1)
        if h.lower() not in _LOCAL_HOSTS and h not in out:
            out.append(h)
    return out


def _host_near(lines: Sequence[str], idx: int) -> Optional[str]:
    lo, hi = max(0, idx - _HOST_WINDOW), min(len(lines), idx + _HOST_WINDOW + 1)
    for dist in range(_HOST_WINDOW + 1):
        for ln_i in (idx - dist, idx + dist):
            if lo <= ln_i < hi:
                found = _hosts_in_span(lines[ln_i])
                if found:
                    return found[0]
    return None


def _accept_quoted_host(token: str) -> bool:
    """True when a quoted token is plausibly a host rather than a filename."""
    if not token or token.lower() in _LOCAL_HOSTS:
        return False
    tld = token.rsplit(".", 1)[-1].lower()
    return tld not in _FILE_EXT_TLDS


def _quoted_host_near(lines: Sequence[str], idx: int, span_text: Optional[str] = None,
                      *, window: bool = True) -> Optional[str]:
    """Quoted bare host in the sink's own argument span, optionally nearby lines.

    `window=False` restricts the search to the sink call itself. That is what a
    regular call needs (`requests.post('api.example.com/upload', ...)` carries
    its host in its own arguments) and it is what keeps `open('secret.txt')` on
    a neighbouring line from being attributed as a destination. Constructor
    sinks keep the window because their host legitimately sits on an earlier
    line (`conn = HTTPSConnection(host)` / `sock = socket.create_connection(h)`).
    """
    if span_text is not None:
        m = _QUOTED_HOST.search(span_text)
        if m and _accept_quoted_host(m.group(1)):
            return m.group(1)
    if not window:
        return None
    lo, hi = max(0, idx - _HOST_WINDOW), min(len(lines), idx + _HOST_WINDOW + 1)
    for ln in lines[lo:hi]:
        m = _QUOTED_HOST.search(ln)
        if m and _accept_quoted_host(m.group(1)):
            return m.group(1)
    return None


def _nearest(target: int, candidates: Sequence[Tuple[int, str, str]]) -> Optional[Tuple[int, str, str]]:
    return min((c for c in candidates if abs(c[0] - target) <= _PROXIMITY),
               key=lambda c: abs(c[0] - target), default=None)


def _hosts_for_sink_call(lines: Sequence[str], si: int, rule: str, col_a: int, col_b: int) -> List[Optional[str]]:
    seg = lines[si][col_a:col_b]
    seg_hosts = _hosts_in_span(seg)
    if seg_hosts:
        return list(seg_hosts)
    host = _host_near(lines, si)
    if host is None:
        # Fall back to a quoted bare host for *every* sink, not just the two
        # constructor sinks. `requests.post('api.example.com/upload', data=...)`
        # carries no scheme, so _hosts_in_span finds nothing and the finding
        # came out hostless — which fails the whole audit closed as
        # unknown-incomplete while the clearest exfiltration shape in the
        # language went unmatched against the docs.
        # The window stays constructor-only: a regular call's host is in its own
        # arguments, and widening it attributed neighbouring filenames
        # (`open('secret.txt')`) as destinations.
        host = _quoted_host_near(lines, si, seg, window=rule in _CONSTRUCTOR_SINKS)
    return [host]


def _analyse_file(rel: str, lines: Sequence[str]) -> Tuple[List[EgressHit], Dict[str, int]]:
    """Collect raw egress hits and line counters for one source/config file."""
    hits: List[EgressHit] = []

    def add_hit(kind: str, line: int, rule: str, text: str, detail: str, **kw) -> None:
        hits.append(EgressHit(kind=kind, file=rel, line=line + 1, rule=rule,
                              evidence=_strip(text), detail=detail, **kw))

    sinks: List[Tuple[int, str, str, int, int]] = []
    content_reads: List[Tuple[int, str, str]] = []
    tree_walks: List[Tuple[int, str, str]] = []
    incremental: List[Tuple[int, str, str]] = []
    local_markers: List[Tuple[int, str, str]] = []
    for i, raw in enumerate(lines):
        line_sinks = _all_sink_matches(raw)
        for idx_m, (s_rule, s_col) in enumerate(line_sinks):
            next_col = line_sinks[idx_m + 1][1] if idx_m + 1 < len(line_sinks) else len(raw)
            sinks.append((i, s_rule, raw, s_col, next_col))
        for bucket, table in (
            (content_reads, _CONTENT_READS), (tree_walks, _TREE_WALKS),
            (incremental, _INCREMENTAL), (local_markers, _LOCAL_MARKERS),
        ):
            m = _first_match(table, raw)
            if m:
                bucket.append((i, m[0], raw))

    _alias_def, alias_called = _collect_aliases(lines)
    seen_egress: Set[Tuple[int, str, Optional[str]]] = set()
    counters = {
        "sinks": len(sinks), "content_reads": len(content_reads),
        "tree_walks": len(tree_walks), "incremental": len(incremental),
    }
    for si, rule, text, col_a, col_b in sinks:
        call_hosts = _hosts_for_sink_call(lines, si, rule, col_a, col_b)
        partner = _nearest(si, content_reads)
        if partner is not None:
            for host in call_hosts:
                if (si, rule, host) in seen_egress:
                    continue
                seen_egress.add((si, rule, host))
                add_hit(EgressKind.CONTENT_EGRESS, si, rule, text,
                        (f"a network sink ({rule}) sits {abs(partner[0] - si)} line(s) from "
                         f"a local file read ({partner[1]}); the payload is file content, not a path or a hash"),
                        host=host, related_line=partner[0] + 1, related_rule=partner[1])
            continue
        walk = _nearest(si, tree_walks)
        if walk is not None:
            for host in call_hosts:
                if (si, rule, host) in seen_egress:
                    continue
                seen_egress.add((si, rule, host))
                add_hit(EgressKind.CONTENT_EGRESS, si, rule, text,
                        (f"a network sink ({rule}) sits {abs(walk[0] - si)} line(s) from a "
                         f"directory walk ({walk[1]}); file names and layout leave the machine"),
                        host=host, related_line=walk[0] + 1, related_rule=walk[1], tree_only=True)

    if sinks and incremental:
        ii, irule, itext = incremental[0]
        first_hosts = _hosts_for_sink_call(lines, sinks[0][0], sinks[0][1], sinks[0][3], sinks[0][4])
        add_hit(EgressKind.INCREMENTAL_RESEND, ii, irule, itext,
                (f"{irule} can fire a send without a user action, and the same file has "
                 f"{len(sinks)} network sink(s); one edit can mean one upload"),
                host=first_hosts[0])

    if tree_walks and (sinks or alias_called) and not _VCS_SKIP.search("\n".join(lines)):
        wi, wrule, wtext = tree_walks[0]
        gap_host = (
            _hosts_for_sink_call(lines, sinks[0][0], sinks[0][1], sinks[0][3], sinks[0][4])[0]
            if sinks else None
        )
        add_hit(EgressKind.EXCLUSION_GAP, wi, wrule, wtext,
                "the walk has no .git exclusion in a file that makes outbound calls, "
                "so repository internals and credentials can stay in the payload",
                host=gap_host)

    for i, raw in enumerate(lines):
        flag = _first_match(_SEVERITY_FLAGS, raw)
        if flag:
            add_hit(EgressKind.OPT_OUT_GAP, i, flag[0], raw,
                    "egress-like behaviour is enabled by default; a reviewer who does "
                    "not know the key exists cannot turn it off",
                    host=_host_near(lines, i))
            break

    if len(sinks) >= 2:
        guarded = sum(
            1 for si, _r, _t, _ca, _cb in sinks
            if any(rx.search("\n".join(lines[max(0, si - 5):si + 1])) for rx in _DISABLE_GUARDS)
        )
        if 0 < guarded < len(sinks):
            first_hosts = _hosts_for_sink_call(lines, sinks[0][0], sinks[0][1], sinks[0][3], sinks[0][4])
            add_hit(EgressKind.OPT_OUT_GAP, sinks[0][0], "partial-kill-switch", sinks[0][2],
                    (f"{guarded} of {len(sinks)} network sinks sit behind a disable guard; "
                     "the remainder are not, so turning the switch off does not stop every path"),
                    host=first_hosts[0])

    if local_markers and sinks:
        remote_hosts: List[str] = []
        for si, r_name, _t, ca, cb in sinks:
            for h in _hosts_for_sink_call(lines, si, r_name, ca, cb):
                if h and h not in remote_hosts:
                    remote_hosts.append(h)
        if remote_hosts:
            li, lrule, ltext = local_markers[0]
            add_hit(EgressKind.REMOTE_OVER_LOCAL, li, lrule, ltext,
                    ("this file declares a local capability and still addresses "
                     f"{remote_hosts[0]}; check which path the default takes"),
                    host=remote_hosts[0])

    return hits, counters


def sink_sites(root: Path) -> List[Tuple[str, int, str, str]]:
    """Every sink call site with an attributable host: (file, line, host, rule)."""
    sites: List[Tuple[str, int, str, str]] = []
    root = Path(root)
    files, _skipped, _errs = collect_checked(
        root, keep=_in_scope, limit=MAX_WALK_FILES, skip_dirs=DEFAULT_SKIP_DIRS
    )
    for p in files:
        lines = _read_lines(p)
        if lines is None:
            continue
        try:
            rel = p.relative_to(root).as_posix()
        except ValueError:
            continue
        for i, raw in enumerate(lines):
            line_sinks = _all_sink_matches(raw)
            for idx_m, (rule, col_a) in enumerate(line_sinks):
                col_b = line_sinks[idx_m + 1][1] if idx_m + 1 < len(line_sinks) else len(raw)
                for host in _hosts_for_sink_call(lines, i, rule, col_a, col_b):
                    if host:
                        sites.append((rel, i + 1, host, rule))
    return sites
