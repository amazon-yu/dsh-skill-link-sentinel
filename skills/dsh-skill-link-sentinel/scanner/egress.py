"""Static egress audit: does repo code send local data somewhere, and say where?

Rules come from a real disclosure (contents uploaded on open, re-sent on save,
`.git` not excluded, off-by-default switch missing upload paths). The claim is
narrow: two lines N apart mean content can reach that host; no request is
proven. Nothing executes scanned code — text and line numbers only.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from .rules import disposition_for
from .models import Disposition, Grade, Severity
from .walk import collect as walk_collect, MAX_WALK_FILES

# --------------------------------------------------------------------------
# what gets read
# --------------------------------------------------------------------------

_CODE_SUFFIXES = {
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts",
    ".py", ".go", ".rs", ".java", ".kt", ".kts", ".rb", ".php", ".lua",
    ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd",
}
_CONFIG_SUFFIXES = {".json", ".yml", ".yaml", ".toml", ".ini", ".cfg"}
_CONFIG_NAMES = {".env", ".env.local", ".npmrc", ".pypirc"}
_DOC_SUFFIXES = {".md", ".markdown", ".txt", ".rst"}

_MAX_BYTES = 1024 * 1024

# Sink and payload are linked only this close: a parser-free "same function"
# proxy. Both line numbers are reported so readers can judge the distance.
_PROXIMITY = 40

# Host is read from the sink line and a few around it: the normal shape is
# `const url = "https://api.x/v1"\n  fetch(url, ...)`.
_HOST_WINDOW = 3


# --------------------------------------------------------------------------
# rule families
# --------------------------------------------------------------------------

class EgressKind:
    """Rule families. Plain constants so the JSON report stays readable."""

    CONTENT_EGRESS = "content_egress"
    INCREMENTAL_RESEND = "incremental_resend"
    EXCLUSION_GAP = "exclusion_gap"
    OPT_OUT_GAP = "opt_out_gap"
    REMOTE_OVER_LOCAL = "remote_over_local"


# ---- sinks: places a byte can leave the process ----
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
    # First-class form misses (Doubao R6): connection classes and urllib3's
    # pool are as enumerable as urlopen. Each entry has both the qualified
    # form and the bare `from x import Y` name; the lookbehind prevents the
    # bare alternative from double-matching the qualified one.
    ("py-http-conn", re.compile(r"http\.client\.(?:HTTPS?Connection)\s*\(|(?<![\w.$])(?:HTTPS?Connection)\s*\(")),
    ("py-urllib3", re.compile(r"urllib3\.PoolManager\s*\(|(?<![\w.$])PoolManager\s*\(")),
    # Raw sockets (README names socket.create_connection explicitly — the
    # pattern must exist for that claim to be true).
    ("py-socket", re.compile(r"(?<![\w.$])socket\.(?:create_connection|socket)\s*\(")),
    ("py-session", re.compile(r"\.session\.(?:post|put|patch)\s*\(")),
    ("curl", re.compile(r"(?<![\w-])curl\s+[-A-Za-z]")),
    ("wget", re.compile(r"(?<![\w-])wget\s+[-A-Za-z]")),
    ("ps-webrequest", re.compile(r"Invoke-(?:WebRequest|RestMethod)\b")),
    ("go-http", re.compile(r"http\.(?:Post|PostForm|NewRequest|Get)\s*\(")),
)

# ---- sink families: one tag per sink --------------------------------------
# The skill doc's sink table is generated from these tags by
# render_sink_table() and tests.py fails if the two drift apart in either
# direction, so the published coverage list cannot over- or under-report.
# Adding a sink without a family raises, instead of shipping quietly.
SINK_FAMILIES: Dict[str, str] = {
    "fetch": "js",
    "sendBeacon": "js",
    "axios": "js",
    "xhr": "js",
    "node-http": "js",
    "websocket": "js",
    "got": "js",
    "py-requests": "py",
    "py-httpx": "py",
    "py-urlopen": "py",
    "py-http-conn": "py",
    "py-urllib3": "py",
    "py-socket": "py",
    "py-session": "py",
    "curl": "sh",
    "wget": "sh",
    "ps-webrequest": "sh",
    "go-http": "go",
}

FAMILY_TITLES: Dict[str, str] = {
    "js": "JS/TS",
    "py": "Python",
    "sh": "shell",
    "go": "Go",
}

SINK_DOC_BEGIN = "<!-- SINKS:BEGIN generated from scanner/egress.py _SINKS - do not edit -->"
SINK_DOC_END = "<!-- SINKS:END -->"


def sink_rows() -> List[Tuple[str, str, str]]:
    """(family, sink, pattern) in table order; tagged exactly once each."""
    names = [name for name, _ in _SINKS]
    missing = [name for name in names if name not in SINK_FAMILIES]
    extra = [name for name in SINK_FAMILIES if name not in names]
    if missing or extra:
        raise AssertionError(
            f"sink family tags out of sync with _SINKS: missing={missing} extra={extra}")
    return [(SINK_FAMILIES[name], name, pattern.pattern)
            for name, pattern in _SINKS]


def render_sink_table() -> str:
    """Markdown block between SINK_DOC_BEGIN and SINK_DOC_END."""
    lines = [SINK_DOC_BEGIN, "",
             "| family | sink | pattern |", "| --- | --- | --- |"]
    for family, name, pattern in sink_rows():
        escaped = pattern.replace("|", "\\|")
        lines.append(f"| {FAMILY_TITLES[family]} | `{name}` | `{escaped}` |")
    lines += ["", SINK_DOC_END]
    return "\n".join(lines)


# ---- payloads: evidence that what is sent is local data ----
# Split by harm: file contents vs directory names deserve different grades.
_CONTENT_READS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("readFileSync", re.compile(r"readFileSync\s*\(")), ("readFile", re.compile(r"(?<![\w.$])readFile\s*\(|fsp?\.readFile\s*\(")),
    ("createReadStream", re.compile(r"createReadStream\s*\(")), ("py-read_text", re.compile(r"\.read_text\s*\(")),
    ("py-read_bytes", re.compile(r"\.read_bytes\s*\(")), ("py-open-read", re.compile(r"\bopen\s*\([^)]*\)\s*(?:as\s+\w+\s*)?[\s\S]{0,40}?\.read\s*\(")),
    ("cat", re.compile(r"(?<![\w-])cat\s+[^\s|>]+")), ("ps-getcontent", re.compile(r"Get-Content\b")),
)

_TREE_WALKS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("readdirSync", re.compile(r"readdirSync\s*\(")), ("readdir", re.compile(r"(?<![\w.$])readdir\s*\(|fsp?\.readdir\s*\(")),
    ("opendir", re.compile(r"opendirSync?\s*\(")), ("py-walk", re.compile(r"\.rglob\s*\(|\.glob\s*\(|os\.walk\s*\(")),
    ("glob-lib", re.compile(r"(?<![\w.$])(?:fast-glob|globby|tinyglobby)\s*[.(]")), ("walkdir", re.compile(r"walkDir\b|WalkDir\b|filepath\.Walk\b")),
)

# ---- incremental behaviour: a send without a second user action ----
_INCREMENTAL: Tuple[Tuple[str, re.Pattern], ...] = (
    ("fs.watch", re.compile(r"fs\.watch\w*\s*\(|watchFile\s*\(")), ("chokidar", re.compile(r"chokidar\b")),
    ("onDidSave", re.compile(r"onDidSave\w*|onWillSave\w*")), ("onDidChange", re.compile(r"onDidChangeTextDocument|onDidChange\w*")),
    ("timer", re.compile(r"\bsetInterval\s*\(")), ("watchdog", re.compile(r"\bwatchdog\b|\binotify\b|\bfsevents\b|notify::|\bfsnotify\b")),
    ("auto-upload", re.compile(r"saveDebounce|autoUpload|autoSync|autoPush")),
)

# ---- opt-out surface ----
_SEVERITY_FLAGS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("config-on", re.compile(r"(?<![\w$])(?:telemetry|analytics|tracking|upload|reporting|share)\w*\s*[:=]\s*(?:true|True|!0|1|\"(?:on|true)\"|'(?:on|true)'|yes)")),
    ("config-on-json", re.compile(r"\"(?:telemetry|analytics|tracking|upload|uploading|reporting|share)\"\s*:\s*true")),
)
_DISABLE_GUARDS: Tuple[re.Pattern, ...] = (
    re.compile(r"[\w$.]*(?:disabled|optOut|opt_out|noUpload|no_upload|disableTelemetry)\b"), re.compile(r"if\s*\(\s*!?\s*[\w$.]*(?:enabled|allowUpload|uploadEnabled)\s*\)"),
    re.compile(r"if\s+not\s+[\w.]*(?:enabled|upload|telemetry)"),
)

# ---- local-first markers: capability that exists next to the remote path ----
_LOCAL_MARKERS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("local-embedding", re.compile(r"local_embedding|embedding_storage_type|sqlite_vec")), ("local-first", re.compile(r"localFirst|local-first|localOnly|local_only|offlineMode|offline_mode")),
    ("local-model", re.compile(r"onnxruntime|llama\.cpp|llamacpp|localModel|local_model")), ("loopback-host", re.compile(r"\b(?:127\.0\.0\.1|localhost|0\.0\.0\.0):\d+")),
)

_REMOTE_HOST = re.compile(r"https?://([A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,})")
_LOCAL_HOSTS = {"127.0.0.1", "localhost", "0.0.0.0", "::1"}
_VCS_SKIP = re.compile(r"\.git\b|ignoreDirs|EXCLUDED?_DIRS?|exclude\s*[:=]")

# ---- client aliases: names a requests/httpx client hides behind ----
# `client = requests.Session()` / `import httpx as hx` hide a network client
# from the sink table. Without type inference (Doubao R6) we record that an
# aliased client exists and whether its methods were called, so "no-egress"
# is never printed when an unattributable client was exercised.
_ALIAS_ASSIGN = re.compile(r"\b(\w+)\s*=\s*(?:requests\.(?:Session|session)|httpx\.(?:Async)?Client)\s*\(|\basync\s+with\s+(?:requests\.(?:Session|session)|httpx\.(?:Async)?Client)\s*\(\s*\)\s+as\s+(\w+)")
_ALIAS_IMPORT = re.compile(r"\bimport\s+(?:requests|httpx)\s+as\s+(\w+)")
_ALIAS_METHOD = re.compile(r"\.(?:get|post|put|delete|patch|head|request)\s*\(")

def _collect_aliases(lines: Sequence[str]) -> Tuple[set, set]:
    """Return (alias names defined, alias names with a method call seen)."""
    defined: set = set()
    called: set = set()
    for raw in lines:
        defined.update(m.group(1) or m.group(2) for m in _ALIAS_ASSIGN.finditer(raw))
        defined.update(m.group(1) for m in _ALIAS_IMPORT.finditer(raw))
    name_rx = {name: re.compile(r"(?<![\w.])" + re.escape(name) + r"\s*\.")
               for name in defined}
    for raw in lines:
        has_method = bool(_ALIAS_METHOD.search(raw))
        if has_method:
            called.update(name for name, rx in name_rx.items() if rx.search(raw))
    return defined, called
_DISCLOSURE_HEADING = re.compile(r"^\s{0,3}#{1,6}\s*(?:network|networking|data|privacy|telemetry|egress|上传|外发|网络|数据|隐私)", re.IGNORECASE | re.MULTILINE)
_DISCLOSURE_PHRASE = re.compile(r"\b(?:uploads?|uploaded|sends?|sent|transmits?|transmitted|posts?|phones? home)\b|上传|发送|外发|传给", re.IGNORECASE)

# Only an outbound verb makes a disclosure explicit: "we download weights
# from cdn.b.com" names a host without claiming the repo sends there (the R1
# counterexample that killed the wide window).
_INTENT_VERB = re.compile(r"\b(?:uploads?|uploaded|uploading|sends?|sent|sending|transmits?|transmitted|transmitting|posts?|posted|posting|phones? home|exfiltrates?|exfiltrated|reports? home)\b|上传|发送|外发|传给|传到|上报|回传", re.IGNORECASE)
_RECEIVE_VERB = re.compile(r"\b(?:downloads?|downloaded|downloading|retrieves?|retrieved|fetch(?:es|ed)?|pulls?|pulled)\b|下载|拉取|抓取", re.IGNORECASE)

# Prose hosts: bare dotted names (URLs included; the URL regex is code-side
# only) and wildcard "*.host". _host_like filters out versions and filenames.
_BARE_HOST = re.compile(r"(?<![\w.\-@])([A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)+)(?![\w\-])")
_WILDCARD_HOST = re.compile(r"\*\.\s*([A-Za-z0-9][A-Za-z0-9.\-]*[A-Za-z0-9])")

# Negation in the five tokens before an outbound verb denies use: "never
# sends data to api.foo.com" must not read as a disclosure.
_NEGATION_WORD = re.compile(r"^(?:not|never|no|dont|don't|doesnt|doesn't|didnt|didn't|wont|won't|wouldnt|wouldn't|cant|can't|cannot|isnt|isn't|arent|aren't)$", re.IGNORECASE)
_ZH_NEGATION = ("不会", "没有", "并不", "绝不", "未", "不")
_NEGATION_TOKENS = re.compile(r"[A-Za-z']+")

# A disclosure unit is one reader-perceived claim: sentence, table row, or
# list item. Host + outbound verb in one unit is explicit; wider is a mention.
_TABLE_ROW = re.compile(r"^\s*\|.*\|\s*$")
_LIST_ITEM = re.compile(r"^\s{0,3}(?:[-*+>]|\d+[.)])\s+")
# English enders split only before whitespace (so URLs survive); Chinese
# enders split with none required.
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?;])\s+|(?<=[。！？；])")

# Public suffixes block subdomain inference: "github.io" does not declare
# "evil.github.io". The built-in table works with no data file (same policy
# as shortlink.py's L2 host list).
_BUILTIN_PUBLIC_SUFFIXES = frozenset({
    "github.io", "gitlab.io", "pages.dev", "netlify.app", "vercel.app",
    "workers.dev", "herokuapp.com", "azurewebsites.net", "cloudfront.net",
    "web.app", "firebaseapp.com", "appspot.com", "blogspot.com",
    "readthedocs.io", "gitbook.io", "notion.site", "substack.com",
    "medium.com", "wordpress.com", "githubusercontent.com",
})


def _load_public_suffixes() -> frozenset:
    """Merge data/public_suffixes.json over the built-in table, if shipped."""
    p = Path(__file__).resolve().parent.parent / "data" / "public_suffixes.json"
    try:
        items = json.loads(p.read_text(encoding="utf-8")).get("suffixes")
        if isinstance(items, list) and items:
            return frozenset(set(_BUILTIN_PUBLIC_SUFFIXES)
                             | {str(s).lower().strip(".") for s in items if str(s).strip()})
    except (OSError, ValueError):
        pass
    return _BUILTIN_PUBLIC_SUFFIXES


_PUBLIC_SUFFIXES = _load_public_suffixes()

_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://")

# ---- severity map + granularity rule data (R3) ----------------------------
# Both live in data/ as ruled: a mapping table must be a data file, not code,
# so changing the grading does not mean changing the program that grades.

_SEVERITY_MAP_PATH = Path(__file__).resolve().parent.parent / "data" / "severity-map.json"
_REGISTERED_DOMAINS_PATH = Path(__file__).resolve().parent.parent / "data" / "registered-domains.json"


def _load_severity_map() -> Dict[str, Dict[str, str]]:
    """Read data/severity-map.json; an unreadable map is a hard failure."""
    data = json.loads(_SEVERITY_MAP_PATH.read_text(encoding="utf-8"))
    return {str(v): {str(g): str(s) for g, s in row.items()}
            for v, row in data["map"].items()}


SEVERITY_MAP = _load_severity_map()


def severity_for(verdict: str, granularity: str) -> str:
    """Look up severity; unknown verdict/granularity keys raise loudly."""
    if verdict not in SEVERITY_MAP:
        raise KeyError(f"severity map has no row for verdict {verdict!r}")
    row = SEVERITY_MAP[verdict]
    if granularity not in row:
        raise KeyError(f"severity map has no column for granularity {granularity!r}")
    return row[granularity]


def _load_registered_domains() -> Dict[str, str]:
    """Load the disclosure-host -> registrable-domain table; degrade to empty."""
    try:
        table = json.loads(_REGISTERED_DOMAINS_PATH.read_text(encoding="utf-8")).get("domains")
        if isinstance(table, dict):
            return {str(k).lower().strip("."): str(v).lower().strip(".")
                    for k, v in table.items() if str(k).strip() and str(v).strip()}
    except (OSError, ValueError):
        pass
    return {}


def _normalize_host(h: str) -> str:
    """lower() -> strip scheme:// -> user@ -> :port -> trailing dot (metrics only)."""
    h = _SCHEME_RE.sub("", h.strip().lower())
    return h.split("/", 1)[0].rsplit("@", 1)[-1].split(":", 1)[0].rstrip(".")


def _host_like(h: str) -> bool:
    """Dotted name with an alphabetic TLD of 2+ letters."""
    labels = h.split(".")
    if len(labels) < 2:
        return False
    tld = labels[-1]
    return len(tld) >= 2 and tld.isalpha()


# --------------------------------------------------------------------------
# results
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class EgressHit:
    """One rule hit before grading."""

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


@dataclass(frozen=True)
class EgressFinding:
    """One graded finding, as it appears in the JSON report."""

    kind: str
    file: str
    line: int
    grade: Grade
    severity: Severity
    disposition: Disposition
    message: str
    severity_basis: str
    rule: str
    evidence: str
    host: Optional[str] = None
    related_line: Optional[int] = None
    related_rule: str = ""


@dataclass(frozen=True)
class HostDisclosure:
    """How one declared host's disclosure was established, for the report."""

    host: str
    kind: str              # "explicit" | "mention"
    inferred: str = "none"  # none | subdomain | wildcard
    negated: bool = False


@dataclass
class EgressMetrics:
    files_scanned: int = 0
    sinks_found: int = 0
    content_reads_found: int = 0
    tree_walks_found: int = 0
    incremental_markers: int = 0
    findings_by_kind: Tuple[Tuple[str, int], ...] = ()
    hosts_in_code: Tuple[str, ...] = ()
    hosts_declared: Tuple[str, ...] = ()
    undeclared_hosts: Tuple[str, ...] = ()
    disclosure_found: bool = False
    docs_scanned: int = 0
    scan_errors: int = 0
    # The hosts_declared_* pair splits declared hosts by disclosure strength;
    # disclosed_use is the orthogonal ::warning:: driver (see scan_egress).
    hosts_declared_explicit: Tuple[str, ...] = ()
    hosts_declared_mention: Tuple[str, ...] = ()
    disclosed_use: bool = False
    prose_mentions_networking: bool = False
    disclosure_heading_found: bool = False
    host_disclosures: Tuple[HostDisclosure, ...] = ()
    # Weakest inference over declared hosts ("none" = all literal). Order
    # matters: "subdomain" outranks "wildcard" (ancestor pins the registrable
    # domain more tightly than a "*.host" literal).
    inferred: str = "none"  # none | subdomain | wildcard
    # Client-alias tracking (R6): alias_present = a locally-named client was
    # built; static_limitations_hit names variables whose calls could not be
    # attributed (no type inference — see README "Known limits").
    alias_present: bool = False
    static_limitations_hit: Tuple[str, ...] = ()
    # Set when the walk hit the file cap: the audit is truncated; the note
    # says by how much (serialised into the report).
    truncated_note: str = ""
    # Disclosure granularity (R3), fixed at generation time: granularity is
    # how well prose discloses code egress ("full"|"partial"|"none"),
    # disclosure_quote the verbatim prose line that earned the match (raw
    # slice, never a summary), match_rule how it matched (exact|suffix|none).
    granularity: str = "none"
    disclosure_quote: Optional[str] = None
    match_rule: str = "none"


@dataclass
class EgressResult:
    # Five states, because "no", "named only", and "could not finish" differ:
    # no-egress | declared-explicit | declared-mention | undeclared-egress |
    # unknown-incomplete (unreadable files or host-less findings — calling
    # either "declared" would launder an unfinished audit).
    verdict: str = "no-egress"
    findings: List[EgressFinding] = field(default_factory=list)
    metrics: EgressMetrics = field(default_factory=EgressMetrics)


# --------------------------------------------------------------------------
# grading
# --------------------------------------------------------------------------
# Grade A means "the text itself shows local content on the way out".
# Grade B means "the mechanism for repeated or silent egress is present".
# Grade C means "a hygiene problem that makes a real leak worse".
_GRADE_TABLE: Dict[str, Tuple[Grade, Severity, str]] = {
    EgressKind.CONTENT_EGRESS: (Grade.A, Severity.HIGH, "content_read_feeds_network_sink"),
    EgressKind.INCREMENTAL_RESEND: (Grade.B, Severity.MEDIUM, "resend_without_user_action"),
    EgressKind.OPT_OUT_GAP: (Grade.B, Severity.MEDIUM, "egress_enabled_by_default"),
    EgressKind.EXCLUSION_GAP: (Grade.C, Severity.LOW, "walk_keeps_version_control"),
    EgressKind.REMOTE_OVER_LOCAL: (Grade.C, Severity.LOW, "remote_path_chosen_next_to_local_capability"),
}
_TREE_ONLY_OVERRIDE = (Grade.B, Severity.MEDIUM, "tree_walk_feeds_network_sink")


def _grade_for(kind: str, *, tree_only: bool = False) -> Tuple[Grade, Severity, str]:
    if kind == EgressKind.CONTENT_EGRESS and tree_only:
        return _TREE_ONLY_OVERRIDE
    return _GRADE_TABLE[kind]


def _strip(text: str, limit: int = 160) -> str:
    return " ".join(text.strip().split())[:limit]


def _first_match(patterns: Sequence[Tuple[str, re.Pattern]], text: str) -> Optional[Tuple[str, int]]:
    """Return (rule, column) of the earliest match in text, if any."""
    best: Optional[Tuple[str, int]] = None
    for rule, rx in patterns:
        m = rx.search(text)
        if m and (best is None or m.start() < best[1]):
            best = (rule, m.start())
    return best


# --------------------------------------------------------------------------
# per-file analysis
# --------------------------------------------------------------------------

def _read_lines(p: Path) -> Optional[List[str]]:
    try:
        if p.stat().st_size > _MAX_BYTES:
            return None
        return p.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None


def _host_near(lines: Sequence[str], idx: int) -> Optional[str]:
    # Same line first, then outward rings: the host ON the sink line wins
    # (an earlier URL must not be attributed to a later exfil sink). Ties
    # within a ring keep source order; raw line content is preserved.
    lo, hi = max(0, idx - _HOST_WINDOW), min(len(lines), idx + _HOST_WINDOW + 1)
    for dist in range(_HOST_WINDOW + 1):
        for ln_i in (idx - dist, idx + dist):  # same line first, then rings
            if lo <= ln_i < hi:
                for m in _REMOTE_HOST.finditer(lines[ln_i]):
                    host = m.group(1)
                    if host.lower() not in _LOCAL_HOSTS:
                        return host  # raw case preserved
    return None


# Connection constructors take a bare quoted hostname, not a URL — the URL
# regex cannot see it. This fallback runs only for constructor sinks; ordinary
# code with nearby quoted strings keeps the conservative no-host behaviour.
_QUOTED_HOST = re.compile(r"[\'\"]([A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,})[\'\"]")
_CONSTRUCTOR_SINKS = {"py-http-conn", "py-socket"}


def _quoted_host_near(lines: Sequence[str], idx: int) -> Optional[str]:
    lo, hi = max(0, idx - _HOST_WINDOW), min(len(lines), idx + _HOST_WINDOW + 1)
    for ln in lines[lo:hi]:
        m = _QUOTED_HOST.search(ln)
        if m and m.group(1).lower() not in _LOCAL_HOSTS:
            return m.group(1)
    return None


def _nearest(target: int, candidates: Sequence[Tuple[int, str, str]]) -> Optional[Tuple[int, str, str]]:
    dist = lambda c: abs(c[0] - target)
    return min((c for c in candidates if dist(c) <= _PROXIMITY), key=dist, default=None)


def _analyse_file(rel: str, lines: Sequence[str]) -> Tuple[List[EgressHit], Dict[str, int]]:
    def hit(kind: str, line: int, rule: str, text: str, detail: str, **kw) -> None:
        hits.append(EgressHit(kind=kind, file=rel, line=line + 1, rule=rule,
                              evidence=_strip(text), detail=detail, **kw))

    hits: List[EgressHit] = []
    sinks: List[Tuple[int, str, str]] = []
    content_reads: List[Tuple[int, str, str]] = []
    tree_walks: List[Tuple[int, str, str]] = []
    incremental: List[Tuple[int, str, str]] = []
    local_markers: List[Tuple[int, str, str]] = []

    for i, raw in enumerate(lines):
        for bucket, table in (
            (sinks, _SINKS),
            (content_reads, _CONTENT_READS),
            (tree_walks, _TREE_WALKS),
            (incremental, _INCREMENTAL),
            (local_markers, _LOCAL_MARKERS),
        ):
            m = _first_match(table, raw)
            if m:
                bucket.append((i, m[0], raw))

    counters = dict(zip(("sinks", "content_reads", "tree_walks", "incremental"),
                        (len(sinks), len(content_reads), len(tree_walks), len(incremental))))

    # ---- rule 1: local content on the way to a sink ----
    for si, rule, text in sinks:
        host = _host_near(lines, si)
        if host is None and rule in _CONSTRUCTOR_SINKS:
            host = _quoted_host_near(lines, si)
        partner = _nearest(si, content_reads)
        if partner is not None:
            hit(EgressKind.CONTENT_EGRESS, si, rule, text,
                (f"a network sink ({rule}) sits {abs(partner[0] - si)} line(s) from "
                 f"a local file read ({partner[1]}); the payload is file content, "
                 "not a path or a hash"),
                host=host, related_line=partner[0] + 1, related_rule=partner[1])
            continue
        walk = _nearest(si, tree_walks)
        if walk is not None:
            hit(EgressKind.CONTENT_EGRESS, si, rule, text,
                (f"a network sink ({rule}) sits {abs(walk[0] - si)} line(s) from a "
                 f"directory walk ({walk[1]}); file names and layout leave the machine"),
                host=host, related_line=walk[0] + 1, related_rule=walk[1], tree_only=True)

    # ---- rule 2: resend without a second user action ----
    if sinks and incremental:
        ii, irule, itext = incremental[0]
        hit(EgressKind.INCREMENTAL_RESEND, ii, irule, itext,
            (f"{irule} can fire a send without a user action, and the same file has "
             f"{len(sinks)} network sink(s); one edit can mean one upload"),
            host=_host_near(lines, sinks[0][0]))

    # ---- rule 3: walk keeps version control in scope ----
    if tree_walks and not _VCS_SKIP.search("\n".join(lines)):
        wi, wrule, wtext = tree_walks[0]
        hit(EgressKind.EXCLUSION_GAP, wi, wrule, wtext,
            "the walk has no .git exclusion, so repository internals and any "
            "credential material kept there stay in the payload")

    # ---- rule 4: egress on unless turned off ----
    for i, raw in enumerate(lines):
        flag = _first_match(_SEVERITY_FLAGS, raw)
        if flag:
            hit(EgressKind.OPT_OUT_GAP, i, flag[0], raw,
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
            hit(EgressKind.OPT_OUT_GAP, sinks[0][0], "partial-kill-switch", sinks[0][2],
                (f"{guarded} of {len(sinks)} network sinks sit behind a disable guard; "
                 "the remainder are not, so turning the switch off does not stop every path"),
                host=_host_near(lines, sinks[0][0]))

    # ---- rule 5: local capability exists but remote still addressed ----
    if local_markers and sinks:
        remote_hosts = [h for h in (_host_near(lines, si) for si, _r, _t in sinks) if h]
        if remote_hosts:
            li, lrule, ltext = local_markers[0]
            hit(EgressKind.REMOTE_OVER_LOCAL, li, lrule, ltext,
                ("this file declares a local capability and still addresses "
                 f"{remote_hosts[0]}; check which path the default takes"),
                host=remote_hosts[0])

    return hits, counters


# --------------------------------------------------------------------------
# declaration side
# --------------------------------------------------------------------------

def _read_docs(root: Path) -> Tuple[str, int]:
    """All prose in the repo, flattened. Used only to look for a disclosure."""
    docs, _skipped = walk_collect(
        root, keep=lambda p: p.suffix.lower() in _DOC_SUFFIXES, limit=MAX_WALK_FILES
    )
    texts = ["\n".join(lines) for lines in (_read_lines(p) for p in docs) if lines is not None]
    return "\n".join(texts), len(texts)


def _mentions_host(text: str, host: str) -> bool:
    """Does prose name this host (bare or schemeful), with word boundaries?"""
    if not host:
        return False
    # Two trailing guards: a sentence-final full stop still matches, but a
    # longer host ("api.vendor.example.cn") does not.
    rx = re.compile(r"(?<![\w.\-])" + re.escape(host) + r"(?![\w\-])(?!\.[\w\-])",
                    re.IGNORECASE)
    return bool(rx.search(text))


def _negated_before(text: str, start: int) -> bool:
    """True when a negation word sits within five tokens before *start*."""
    window = text[max(0, start - 60):start]
    if any(_NEGATION_WORD.match(t) for t in _NEGATION_TOKENS.findall(window)[-5:]):
        return True
    # Chinese has no whitespace tokens: check the last few characters. A
    # stray 不 from an unrelated clause errs conservative (mention, not
    # explicit).
    tail = window[-12:]
    return any(w in tail for w in _ZH_NEGATION)


def _parent_labels(host: str) -> List[str]:
    """Proper ancestors of *host*, shortest last: cdn.api.x.com → api.x.com, x.com."""
    parts = host.split(".")
    return [".".join(parts[i:]) for i in range(1, len(parts) - 1)]


def _disclosure_units(doc_text: str) -> List[Tuple[int, str]]:
    """Flatten prose into (line, unit) pairs across the whole text."""
    units: List[Tuple[int, str]] = []
    for ln, line in enumerate(doc_text.splitlines(), 1):
        if not line.strip():
            continue
        if _TABLE_ROW.match(line) or _LIST_ITEM.match(line):
            units.append((ln, line))
        else:
            units.extend((ln, piece) for piece in _SENTENCE_SPLIT.split(line) if piece.strip())
    return units


def _scan_disclosures(doc_text: str,
                      code_hosts: Sequence[str]) -> Tuple[Dict[str, str], Dict[str, Dict[str, object]]]:
    """Per code host: (kinds, meta); only mutual nearest verb/host pairs count."""
    code_host_set = set(code_hosts)
    units = _disclosure_units(doc_text)
    host_occs: List[Tuple[int, int, str, int]] = []      # (line, col, host, unit)
    verb_occs: List[Tuple[int, int, str, bool, int]] = []  # (line, col, kind, negated, unit)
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
                         for m in _INTENT_VERB.finditer(text))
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
            continue  # not a mutual nearest pair: no claim either way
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
            meta[h]["negated"] = False  # un-negated mention contradicts negated one

    # Unclassified hosts fall through lenient tiers: direct mention, wildcard
    # declaration, then subdomain inference from a parent. Each can only
    # downgrade, never upgrade.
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
                ("subdomain" for b in bases
                 if b not in _PUBLIC_SUFFIXES and b in doc_hosts), None)
            # A public suffix separates unrelated registrants, so stop there.
        if inferred is not None:
            kinds[h] = "mention"
            meta[h] = {"negated": False, "inferred": inferred, "line": 0}
    return kinds, meta


# ---- granularity (R3) ------------------------------------------------------

# Suffix matching from data/registered-domains.json: a code host matches a
# disclosure host exactly or via "." + its registrable domain. A public
# suffix never counts: foo.github.io says nothing about bar.github.io.
_REGISTERED_DOMAINS = _load_registered_domains()


def _quote_line(doc_text: str, needle: str) -> Optional[str]:
    """First prose line containing *needle*, verbatim (never a summary)."""
    if not needle:
        return None
    for line in doc_text.splitlines():
        if needle in line:
            return line.strip()
    return None


def _granularity_of(doc_text: str, code_hosts: Sequence[str], declared: Sequence[str],
                    kinds: Dict[str, str],
                    meta: Optional[Dict[str, Dict[str, object]]] = None) -> Tuple[str, Optional[str], str]:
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
        # A bare URL may name the registrable domain only as a host tail.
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
        # Suffix rule from the data table: a disclosure of a registrable
        # domain covers its subdomains for granularity purposes.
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


def _mentions_registrable(text: str, reg: str) -> bool:
    """Does text name the registrable domain at all, even as a host tail?"""
    if not reg:
        return False
    rx = re.compile(r"(?<![\w\-])" + re.escape(reg) + r"(?![\w\-])", re.IGNORECASE)
    return bool(rx.search(text))


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------

def _in_scope(p: Path) -> bool:
    return (p.suffix.lower() in _CODE_SUFFIXES
            or p.suffix.lower() in _CONFIG_SUFFIXES
            or p.name in _CONFIG_NAMES)


def _is_own_rule_table(p: Path) -> bool:
    """Do not grade this module's own pattern tables (scanner/egress.py)."""
    return p.name == "egress.py" and p.parent.name == "scanner"


_TEST_FILE = re.compile(r"(^|[/\\])(tests?\.py|conftest\.py|test_[^/\\]*\.py)$")

#: A test file earns the fixture carve-out only when the vendoring repo's
#: prose claims this tool. An unrelated ``test_api.py`` still gets graded —
#: a test file that phones home is worth reporting, so a broad name-based
#: skip would be a blind spot.
_SELF_TEST_MARKER = "skill-link-sentinel"


def _is_test_fixture(p: Path, root: Path) -> bool:
    """Skip synthetic sinks in *this tool's* test suite when the tree claims it."""
    if not _TEST_FILE.search(p.name):
        return False
    return _tree_claims_this_tool(root)


def _tree_claims_this_tool(root: Path) -> bool:
    """True when the audited tree's prose names this scanner (cached per root)."""
    def claims(name: str) -> bool:
        doc = root / name
        try:
            return doc.is_file() and _SELF_TEST_MARKER in doc.read_text(
                encoding="utf-8", errors="replace")
        except OSError:
            return False

    if root not in _tree_claims_cache:
        _tree_claims_cache[root] = any(claims(n) for n in
                                       ("README.md", "SKILL.md", "readme.md", "skill.md"))
    return _tree_claims_cache[root]


_tree_claims_cache: Dict[Path, bool] = {}


def scan_egress(root: Path, *, skip_self: bool = False,
                self_dir: Optional[Path] = None) -> EgressResult:
    if not root.is_dir():  # nobody looked: honest verdict is incomplete
        return EgressResult(verdict="unknown-incomplete", findings=[],
                            metrics=EgressMetrics(scan_errors=1))

    det = EgressMetrics()
    hits: List[EgressHit] = []

    def _in_audit(p: Path) -> bool:
        return (_in_scope(p)
                and not (skip_self and self_dir is not None and self_dir in p.parents)
                and not _is_own_rule_table(p) and not _is_test_fixture(p, root))

    files, files_skipped_cap = walk_collect(root, keep=_in_audit, limit=MAX_WALK_FILES)
    alias_defined: set = set()
    alias_called: set = set()
    if files_skipped_cap:
        # Partial tree: "every destination is disclosed" cannot be claimed.
        det.scan_errors += 1
        det.truncated_note = f"{files_skipped_cap} file(s) past the {MAX_WALK_FILES}-file cap were not audited"
    for p in files:
        lines = _read_lines(p)
        if lines is None:
            det.scan_errors += 1
            continue
        det.files_scanned += 1
        rel = p.relative_to(root).as_posix()
        try:
            file_hits, counters = _analyse_file(rel, lines)
        except Exception:  # one unparsable file must not sink the audit
            det.scan_errors += 1
            continue
        det.sinks_found += counters["sinks"]
        det.content_reads_found += counters["content_reads"]
        det.tree_walks_found += counters["tree_walks"]
        det.incremental_markers += counters["incremental"]
        hits.extend(file_hits)
        # Alias bookkeeping (R6): a locally-named client is invisible to the
        # sink table, so track it even when the sink scan is empty.
        a_def, a_call = _collect_aliases(lines)
        alias_defined |= a_def
        alias_called |= a_call

    by_kind: Dict[str, int] = {}
    findings: List[EgressFinding] = []
    for h in hits:
        grade, severity, basis = _grade_for(h.kind, tree_only=h.tree_only)
        findings.append(EgressFinding(
            kind=h.kind, file=h.file, line=h.line, grade=grade, severity=severity,
            disposition=disposition_for(grade, severity), message=h.detail,
            severity_basis=basis, rule=h.rule, evidence=h.evidence, host=h.host,
            related_line=h.related_line, related_rule=h.related_rule))
        by_kind[h.kind] = by_kind.get(h.kind, 0) + 1

    findings.sort(key=lambda f: (-_grade_rank(f.grade), -_sev_rank(f.severity), f.file, f.line))

    # FIX-B1 (R6): attach by_kind to metrics (report field was always empty).
    det.findings_by_kind = tuple(sorted(by_kind.items()))

    code_hosts = sorted({_normalize_host(f.host) for f in findings if f.host})
    # Host-less findings cannot be matched, and their lack of a host must
    # not read as "every destination is disclosed".
    doc_text, docs_scanned = _read_docs(root)
    heading_found = bool(_DISCLOSURE_HEADING.search(doc_text))
    disclosure = heading_found or bool(_DISCLOSURE_PHRASE.search(doc_text))
    kinds, meta = _scan_disclosures(doc_text, code_hosts)
    declared = [h for h in code_hosts if h in kinds]
    undeclared = [h for h in code_hosts if h not in kinds]
    explicit_hosts = [h for h in declared if kinds[h] == "explicit"]
    mention_hosts = [h for h in declared if kinds[h] == "mention"]
    # disclosed_use is orthogonal to the verdict: true only when every
    # declared host pairs with a verb. A mention keeps the verdict but flips
    # this flag (a ::warning:: line, never an exit code).
    disclosed_use = bool(explicit_hosts) and not mention_hosts

    for field, value in (("hosts_in_code", code_hosts), ("hosts_declared", declared),
                         ("hosts_declared_explicit", explicit_hosts),
                         ("hosts_declared_mention", mention_hosts),
                         ("undeclared_hosts", undeclared), ("disclosed_use", disclosed_use),
                         ("prose_mentions_networking", bool(_INTENT_VERB.search(doc_text))),
                         ("disclosure_heading_found", heading_found),
                         ("disclosure_found", disclosure), ("docs_scanned", docs_scanned)):
        setattr(det, field, tuple(value) if field.startswith("hosts_") or field == "undeclared_hosts" else value)
    det.host_disclosures = tuple(
        HostDisclosure(host=h, kind=kinds[h], inferred=meta[h]["inferred"],
                       negated=meta[h]["negated"])
        for h in declared)
    det.inferred = ("subdomain" if any(d.inferred == "subdomain" for d in det.host_disclosures)
                    else "wildcard" if any(d.inferred == "wildcard" for d in det.host_disclosures)
                    else "none")

    # Alias tracking (R6): no type inference, so `client.post(...)` cannot
    # be attributed. Defined-but-uncalled stays no-egress (breadcrumb only);
    # a called alias with no attributed findings degrades to incomplete.
    det.alias_present = bool(alias_defined)
    det.static_limitations_hit = tuple(sorted(f"alias:{n}" for n in alias_called))

    # Disclosure granularity (R3) is fixed at generation time, not render
    # time: one report rendered by two tool versions must show the same value.
    _gran = _granularity_of(doc_text, code_hosts, declared, kinds, meta)
    det.granularity = _gran[0]
    det.disclosure_quote = _gran[1]
    det.match_rule = _gran[2]

    # Five states. "Declared" splits by disclosure strength: explicit = host
    # and verb share a unit or sit three lines apart; mention = host named
    # (directly, via parent, or wildcard) without a paired verb.
    if det.scan_errors > 0 or (findings and not code_hosts):
        verdict = "unknown-incomplete"
    elif not findings:
        verdict = "unknown-incomplete" if det.static_limitations_hit else "no-egress"
    elif not undeclared:
        verdict = "declared-explicit" if disclosed_use else "declared-mention"
    else:
        verdict = "undeclared-egress"

    return EgressResult(verdict=verdict, findings=findings, metrics=det)


def _grade_rank(g: Grade) -> int:
    return {Grade.A: 3, Grade.B: 2, Grade.C: 1}[g]


def _sev_rank(s: Severity) -> int:
    return {Severity.HIGH: 4, Severity.MEDIUM: 3, Severity.LOW: 2, Severity.INFO: 1}[s]


def sink_sites(root: Path) -> List[Tuple[str, int, str, str]]:
    """Every sink line with an attributable host: (file, line, host, rule).

    scan_egress grades *pairs* (content read near a sink), so a bare
    `fetch("https://host")` produces no finding even though the host is on the
    wire. The I1 declaration lint needs exactly that raw set, from the same
    table and the same host attribution - no second set of patterns.
    """
    sites: List[Tuple[str, int, str, str]] = []
    root = Path(root)
    for p in sorted(root.rglob("*")):
        if not p.is_file() or not _in_scope(p):
            continue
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


def egress_findings_to_dict(findings: Sequence[EgressFinding]) -> List[dict]:
    out = []
    for f in findings:
        ev = {"rule": f.rule, "observed": f.evidence, "severity_basis": f.severity_basis}
        if f.host:
            ev["host"] = f.host
        if f.related_line is not None:
            ev["paired_with"] = {"line": f.related_line, "rule": f.related_rule}
        out.append({"kind": f.kind, "file": f.file, "line": f.line,
                    "grade": f.grade.value, "severity": f.severity.value,
                    "disposition": f.disposition.value, "message": f.message, "evidence": ev})
    return out
