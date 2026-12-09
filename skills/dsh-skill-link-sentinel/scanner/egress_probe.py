"""Egress driver layer: collect code sinks, payload reads, client aliases, and docs.

Only answers "what was observed in text and at which line". Does not grade,
match disclosures, or decide verdicts.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from .walk import MAX_WALK_FILES, collect as walk_collect

_CODE_SUFFIXES = {
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts",
    ".py", ".go", ".rs", ".java", ".kt", ".kts", ".rb", ".php", ".lua",
    ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd",
}
_CONFIG_SUFFIXES = {".json", ".yml", ".yaml", ".toml", ".ini", ".cfg"}
_CONFIG_NAMES = {".env", ".env.local", ".npmrc", ".pypirc"}
_DOC_SUFFIXES = {".md", ".markdown", ".txt", ".rst"}

_MAX_BYTES = 1024 * 1024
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
        raise AssertionError(
            f"sink family tags out of sync with _SINKS: missing={missing} extra={extra}"
        )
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
_VCS_SKIP = re.compile(r"\.git\b|ignoreDirs|EXCLUDED?_DIRS?|exclude\s*[:=]")
_QUOTED_HOST = re.compile(r"[\'\"]([A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,})[\'\"]")
_CONSTRUCTOR_SINKS = {"py-http-conn", "py-socket"}

_ALIAS_ASSIGN = re.compile(
    r"\b(\w+)\s*=\s*(?:requests\.(?:Session|session)|httpx\.(?:Async)?Client)\s*\("
    r"|\basync\s+with\s+(?:requests\.(?:Session|session)|httpx\.(?:Async)?Client)\s*\(\s*\)\s+as\s+(\w+)"
)
_ALIAS_IMPORT = re.compile(r"\bimport\s+(?:requests|httpx)\s+as\s+(\w+)")
_ALIAS_METHOD = re.compile(r"\.(?:get|post|put|delete|patch|head|request)\s*\(")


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


def _read_lines(p: Path) -> Optional[List[str]]:
    try:
        if p.stat().st_size > _MAX_BYTES:
            return None
        return p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def _read_docs(root: Path) -> Tuple[str, int]:
    """Read all repo markdown/text prose for disclosure matching."""
    docs, _skipped = walk_collect(
        root, keep=lambda p: p.suffix.lower() in _DOC_SUFFIXES, limit=MAX_WALK_FILES
    )
    texts = ["\n".join(lines) for lines in (_read_lines(p) for p in docs) if lines is not None]
    return "\n".join(texts), len(texts)


def _collect_aliases(lines: Sequence[str]) -> Tuple[set, set]:
    """Return (alias names defined, alias names with a method call seen)."""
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


def _host_near(lines: Sequence[str], idx: int) -> Optional[str]:
    """Same line first, then outward rings so the sink line's own URL wins."""
    lo, hi = max(0, idx - _HOST_WINDOW), min(len(lines), idx + _HOST_WINDOW + 1)
    for dist in range(_HOST_WINDOW + 1):
        for ln_i in (idx - dist, idx + dist):
            if lo <= ln_i < hi:
                for m in _REMOTE_HOST.finditer(lines[ln_i]):
                    host = m.group(1)
                    if host.lower() not in _LOCAL_HOSTS:
                        return host
    return None


def _quoted_host_near(lines: Sequence[str], idx: int) -> Optional[str]:
    lo, hi = max(0, idx - _HOST_WINDOW), min(len(lines), idx + _HOST_WINDOW + 1)
    for ln in lines[lo:hi]:
        m = _QUOTED_HOST.search(ln)
        if m and m.group(1).lower() not in _LOCAL_HOSTS:
            return m.group(1)
    return None


def _nearest(target: int, candidates: Sequence[Tuple[int, str, str]]) -> Optional[Tuple[int, str, str]]:
    return min((c for c in candidates if abs(c[0] - target) <= _PROXIMITY),
               key=lambda c: abs(c[0] - target), default=None)


def _analyse_file(rel: str, lines: Sequence[str]) -> Tuple[List[EgressHit], Dict[str, int]]:
    """Collect raw egress hits and line counters for one source/config file."""
    hits: List[EgressHit] = []

    def add_hit(kind: str, line: int, rule: str, text: str, detail: str, **kw) -> None:
        hits.append(EgressHit(kind=kind, file=rel, line=line + 1, rule=rule,
                              evidence=_strip(text), detail=detail, **kw))

    sinks: List[Tuple[int, str, str]] = []
    content_reads: List[Tuple[int, str, str]] = []
    tree_walks: List[Tuple[int, str, str]] = []
    incremental: List[Tuple[int, str, str]] = []
    local_markers: List[Tuple[int, str, str]] = []

    for i, raw in enumerate(lines):
        for bucket, table in (
            (sinks, _SINKS), (content_reads, _CONTENT_READS),
            (tree_walks, _TREE_WALKS), (incremental, _INCREMENTAL),
            (local_markers, _LOCAL_MARKERS),
        ):
            m = _first_match(table, raw)
            if m:
                bucket.append((i, m[0], raw))

    counters = {
        "sinks": len(sinks), "content_reads": len(content_reads),
        "tree_walks": len(tree_walks), "incremental": len(incremental),
    }

    for si, rule, text in sinks:
        host = _host_near(lines, si)
        if host is None and rule in _CONSTRUCTOR_SINKS:
            host = _quoted_host_near(lines, si)
        partner = _nearest(si, content_reads)
        if partner is not None:
            add_hit(EgressKind.CONTENT_EGRESS, si, rule, text,
                    (f"a network sink ({rule}) sits {abs(partner[0] - si)} line(s) from "
                     f"a local file read ({partner[1]}); the payload is file content, not a path or a hash"),
                    host=host, related_line=partner[0] + 1, related_rule=partner[1])
            continue
        walk = _nearest(si, tree_walks)
        if walk is not None:
            add_hit(EgressKind.CONTENT_EGRESS, si, rule, text,
                    (f"a network sink ({rule}) sits {abs(walk[0] - si)} line(s) from a "
                     f"directory walk ({walk[1]}); file names and layout leave the machine"),
                    host=host, related_line=walk[0] + 1, related_rule=walk[1], tree_only=True)

    if sinks and incremental:
        ii, irule, itext = incremental[0]
        add_hit(EgressKind.INCREMENTAL_RESEND, ii, irule, itext,
                (f"{irule} can fire a send without a user action, and the same file has "
                 f"{len(sinks)} network sink(s); one edit can mean one upload"),
                host=_host_near(lines, sinks[0][0]))

    if tree_walks and not _VCS_SKIP.search("\n".join(lines)):
        wi, wrule, wtext = tree_walks[0]
        add_hit(EgressKind.EXCLUSION_GAP, wi, wrule, wtext,
                "the walk has no .git exclusion, so repository internals and any "
                "credential material kept there stay in the payload")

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
            1 for si, _rule, _text in sinks
            if any(rx.search("\n".join(lines[max(0, si - 5):si + 1])) for rx in _DISABLE_GUARDS)
        )
        if 0 < guarded < len(sinks):
            add_hit(EgressKind.OPT_OUT_GAP, sinks[0][0], "partial-kill-switch", sinks[0][2],
                    (f"{guarded} of {len(sinks)} network sinks sit behind a disable guard; "
                     "the remainder are not, so turning the switch off does not stop every path"),
                    host=_host_near(lines, sinks[0][0]))

    if local_markers and sinks:
        remote_hosts = [h for h in (_host_near(lines, si) for si, _r, _t in sinks) if h]
        if remote_hosts:
            li, lrule, ltext = local_markers[0]
            add_hit(EgressKind.REMOTE_OVER_LOCAL, li, lrule, ltext,
                    ("this file declares a local capability and still addresses "
                     f"{remote_hosts[0]}; check which path the default takes"),
                    host=remote_hosts[0])

    return hits, counters


def sink_sites(root: Path) -> List[Tuple[str, int, str, str]]:
    """Every sink line with an attributable host: (file, line, host, rule)."""
    sites: List[Tuple[str, int, str, str]] = []
    root = Path(root)
    files, _skipped = walk_collect(root, keep=_in_scope, limit=MAX_WALK_FILES)
    for p in files:
        lines = _read_lines(p)
        if lines is None:
            continue
        try:
            rel = p.relative_to(root).as_posix()
        except ValueError:
            continue
        for i, raw in enumerate(lines):
            m = _first_match(_SINKS, raw)
            if not m:
                continue
            rule = m[0]
            host = _host_near(lines, i)
            if host is None and rule in _CONSTRUCTOR_SINKS:
                host = _quoted_host_near(lines, i)
            if host:
                sites.append((rel, i + 1, host, rule))
    return sites
