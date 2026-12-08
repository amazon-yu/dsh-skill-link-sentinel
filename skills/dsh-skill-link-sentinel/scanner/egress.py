"""Static egress audit: does this repository's code send local data somewhere,
and does it tell you where?

The rules below come from a real disclosure. A desktop agent uploaded project
files the moment a project was opened, sent the file *contents* rather than
paths or hashes, re-sent an increment within seconds of every save, excluded
``node_modules`` but not ``.git``, and shipped a kill switch that was off by
default and did not cover every upload path.

Each of those is a checkable property of source text, so each one is a rule
rather than an opinion. The claim this module makes is deliberately narrow:
"these two lines in this file, N lines apart, mean *this* file's content can
reach *that* host." It never claims a request happened, because static text
cannot prove that.

Nothing here executes the scanned code, opens a socket, or reads a scanned
file into a request of its own. It only reads text and reports line numbers,
because a claim you cannot point a line at is not evidence.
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

# A sink and the payload it carries are only linked when they sit this close
# together. It is a proxy for "same function" that costs no parser and never
# overstates the relationship: both line numbers go into the report, so a
# reader can see the distance and disagree with it.
_PROXIMITY = 40

# A host is read from the sink line and a couple of lines around it, because
# `const url = "https://api.x/v1"\n  fetch(url, ...)` is the normal shape.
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
    # First-class form misses (Doubao review R6): the standard library's
    # connection classes and urllib3's pool are just as enumerable as
    # urlopen was. Each entry carries both the fully-qualified form and the
    # bare name left by `from x import Y` — the lookbehind keeps the bare
    # alternative from double-matching the qualified one.
    ("py-http-conn", re.compile(r"http\.client\.(?:HTTPS?Connection)\s*\(|(?<![\w.$])(?:HTTPS?Connection)\s*\(")),
    ("py-urllib3", re.compile(r"urllib3\.PoolManager\s*\(|(?<![\w.$])PoolManager\s*\(")),
    # Raw sockets (README's scannable list names socket.create_connection
    # explicitly — the pattern must exist for that claim to be true).
    ("py-socket", re.compile(r"(?<![\w.$])socket\.(?:create_connection|socket)\s*\(")),
    ("py-session", re.compile(r"\.session\.(?:post|put|patch)\s*\(")),
    ("curl", re.compile(r"(?<![\w-])curl\s+[-A-Za-z]")),
    ("wget", re.compile(r"(?<![\w-])wget\s+[-A-Za-z]")),
    ("ps-webrequest", re.compile(r"Invoke-(?:WebRequest|RestMethod)\b")),
    ("go-http", re.compile(r"http\.(?:Post|PostForm|NewRequest|Get)\s*\(")),
)

# ---- payloads: evidence that what is being sent is local data ----
# Split in two because "sent a file's contents" and "sent the names in a
# directory" are different amounts of harm and deserve different severities.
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

# ---- incremental behaviour: a second send without a second user action ----
_INCREMENTAL: Tuple[Tuple[str, re.Pattern], ...] = (
    ("fs.watch", re.compile(r"fs\.watch\w*\s*\(|watchFile\s*\(")),
    ("chokidar", re.compile(r"chokidar\b")),
    ("onDidSave", re.compile(r"onDidSave\w*|onWillSave\w*")),
    ("onDidChange", re.compile(r"onDidChangeTextDocument|onDidChange\w*")),
    ("timer", re.compile(r"\bsetInterval\s*\(")),
    ("watchdog", re.compile(r"\bwatchdog\b|\binotify\b|\bfsevents\b|notify::|\bfsnotify\b")),
    ("auto-upload", re.compile(r"saveDebounce|autoUpload|autoSync|autoPush")),
)

# ---- opt-out surface ----
_SEVERITY_FLAGS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("config-on", re.compile(
        r"(?<![\w$])(?:telemetry|analytics|tracking|upload|reporting|share)\w*"
        r"\s*[:=]\s*(?:true|True|!0|1|\"(?:on|true)\"|'(?:on|true)'|yes)")),
    ("config-on-json", re.compile(
        r"\"(?:telemetry|analytics|tracking|upload|uploading|reporting|share)\"\s*:\s*true")),
)
_DISABLE_GUARDS: Tuple[re.Pattern, ...] = (
    re.compile(r"[\w$.]*(?:disabled|optOut|opt_out|noUpload|no_upload|disableTelemetry)\b"),
    re.compile(r"if\s*\(\s*!?\s*[\w$.]*(?:enabled|allowUpload|uploadEnabled)\s*\)"),
    re.compile(r"if\s+not\s+[\w.]*(?:enabled|upload|telemetry)"),
)

# ---- local-first markers: capability that exists next to the remote path ----
_LOCAL_MARKERS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("local-embedding", re.compile(r"local_embedding|embedding_storage_type|sqlite_vec")),
    ("local-first", re.compile(r"localFirst|local-first|localOnly|local_only|offlineMode|offline_mode")),
    ("local-model", re.compile(r"onnxruntime|llama\.cpp|llamacpp|localModel|local_model")),
    ("loopback-host", re.compile(r"\b(?:127\.0\.0\.1|localhost|0\.0\.0\.0):\d+")),
)

_REMOTE_HOST = re.compile(r"https?://([A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,})")
_LOCAL_HOSTS = {"127.0.0.1", "localhost", "0.0.0.0", "::1"}
_VCS_SKIP = re.compile(r"\.git\b|ignoreDirs|EXCLUDED?_DIRS?|exclude\s*[:=]")

# ---- client aliases: names a requests/httpx client hides behind ----
# `client = requests.Session()` and `import httpx as hx` both put a network
# client behind a name the sink table cannot recognise. We do not do type
# inference (Doubao R6 ruling): we record that an aliased client exists and
# whether its methods were called, so "no-egress" is never printed when an
# unattributable client was actually exercised.
_ALIAS_ASSIGN = re.compile(
    r"\b(\w+)\s*=\s*(?:requests\.(?:Session|session)|httpx\.(?:Async)?Client)\s*\("
    r"|\basync\s+with\s+(?:requests\.(?:Session|session)|httpx\.(?:Async)?Client)\s*\(\s*\)\s+as\s+(\w+)")
_ALIAS_IMPORT = re.compile(r"\bimport\s+(?:requests|httpx)\s+as\s+(\w+)")
_ALIAS_METHOD = re.compile(r"\.(?:get|post|put|delete|patch|head|request)\s*\(")


def _collect_aliases(lines: Sequence[str]) -> Tuple[set, set]:
    """Return (alias names defined, alias names with a method call seen)."""
    defined: set = set()
    called: set = set()
    for raw in lines:
        for m in _ALIAS_ASSIGN.finditer(raw):
            defined.add(m.group(1) or m.group(2))
        for m in _ALIAS_IMPORT.finditer(raw):
            defined.add(m.group(1))
    for raw in lines:
        for name in defined:
            if re.search(r"(?<![\w.])" + re.escape(name) + r"\s*\.", raw) and \
                    _ALIAS_METHOD.search(raw):
                called.add(name)
    return defined, called
_DISCLOSURE_HEADING = re.compile(
    r"^\s{0,3}#{1,6}\s*(?:network|networking|data|privacy|telemetry|egress|上传|外发|网络|数据|隐私)",
    re.IGNORECASE | re.MULTILINE)
_DISCLOSURE_PHRASE = re.compile(
    r"\b(?:uploads?|uploaded|sends?|sent|transmits?|transmitted|posts?|phones? home)\b"
    r"|上传|发送|外发|传给",
    re.IGNORECASE)

# An outbound verb says data moves *away*; a receive verb says it arrives.
# Only an outbound verb can make a disclosure explicit, because "we download
# model weights from cdn.b.com" names the host without claiming the repo
# sends anything there — the R1 counterexample that killed the wide window.
_INTENT_VERB = re.compile(
    r"\b(?:uploads?|uploaded|uploading|sends?|sent|sending|transmits?|transmitted|transmitting|"
    r"posts?|posted|posting|phones? home|exfiltrates?|exfiltrated|reports? home)\b"
    r"|上传|发送|外发|传给|传到|上报|回传",
    re.IGNORECASE)
_RECEIVE_VERB = re.compile(
    r"\b(?:downloads?|downloaded|downloading|retrieves?|retrieved|fetch(?:es|ed)?|pulls?|pulled)\b"
    r"|下载|拉取|抓取",
    re.IGNORECASE)

# Host shapes in prose: a bare dotted name (covers URLs too — the URL regex
# below is only for the code side) and an explicit wildcard "*.host". Bare
# matches are filtered by _host_like so version numbers and file names do not
# become fake hosts.
_BARE_HOST = re.compile(
    r"(?<![\w.\-@])([A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)+)"
    r"(?![\w\-])")
_WILDCARD_HOST = re.compile(r"\*\.\s*([A-Za-z0-9][A-Za-z0-9.\-]*[A-Za-z0-9])")

# Negation within the five tokens before an outbound verb denies use:
# "This skill never sends data to api.foo.com" must not read as a disclosure.
_NEGATION_WORD = re.compile(
    r"^(?:not|never|no|dont|don't|doesnt|doesn't|didnt|didn't|wont|won't|"
    r"wouldnt|wouldn't|cant|can't|cannot|isnt|isn't|arent|aren't)$", re.IGNORECASE)
_ZH_NEGATION = ("不会", "没有", "并不", "绝不", "未", "不")
_NEGATION_TOKENS = re.compile(r"[A-Za-z']+")

# Disclosure units. A unit is the smallest stretch a reader treats as one
# claim: a sentence, a table row, or a list item. Host and outbound verb in
# one unit is the explicit shape; anything wider is only a mention.
_TABLE_ROW = re.compile(r"^\s*\|.*\|\s*$")
_LIST_ITEM = re.compile(r"^\s{0,3}(?:[-*+>]|\d+[.)])\s+")
# English sentence enders split only when whitespace follows, so
# "api.vendor.example" survives; Chinese enders split with none required.
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?;])\s+|(?<=[。！？；])")

# Public suffixes block subdomain inference: a mention of "github.io" does
# not declare somebody else's "evil.github.io". The built-in table stays
# authoritative so the tool runs with no data file at all — the same policy
# as the L2 host list in shortlink.py.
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
        data = json.loads(p.read_text(encoding="utf-8"))
        items = data.get("suffixes")
        if isinstance(items, list) and items:
            merged = set(_BUILTIN_PUBLIC_SUFFIXES)
            merged.update(str(s).lower().strip(".") for s in items if str(s).strip())
            return frozenset(merged)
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
    """Read data/severity-map.json; an unreadable map is a hard failure.

    This table is the grading contract shared by the report and the
    notification renderer. Silently falling back to a built-in copy would let
    the two surfaces disagree while both look authoritative, so a broken map
    raises instead of degrading.
    """
    data = json.loads(_SEVERITY_MAP_PATH.read_text(encoding="utf-8"))
    return {str(v): {str(g): str(s) for g, s in row.items()}
            for v, row in data["map"].items()}


SEVERITY_MAP = _load_severity_map()


def severity_for(verdict: str, granularity: str) -> str:
    """Look up the severity for a verdict x granularity combination.

    Total by construction: the map enumerates every combination and marks the
    impossible ones with the explicit string "N/A". An unknown verdict or
    granularity (a new state added without updating the map) raises — the
    ruling requires that adding a verdict breaks loudly, never grades quietly.
    """
    if verdict not in SEVERITY_MAP:
        raise KeyError(f"severity map has no row for verdict {verdict!r}")
    row = SEVERITY_MAP[verdict]
    if granularity not in row:
        raise KeyError(f"severity map has no column for granularity {granularity!r}")
    return row[granularity]


def _load_registered_domains() -> Dict[str, str]:
    """Load the disclosure-host -> registrable-domain table from data/.

    Matching a code host against a disclosure by registrable-domain suffix is
    a rule, and per the ruling the rule lives in a data file, not hardcoded in
    the matching function: editing the table edits the rule, no code release.
    Missing file or malformed entry degrades to an empty table (exact-name
    matching still works; only suffix matching is lost), mirroring the
    merge-file policy of public_suffixes and the L2 host list.
    """
    try:
        data = json.loads(_REGISTERED_DOMAINS_PATH.read_text(encoding="utf-8"))
        table = data.get("domains")
        if isinstance(table, dict):
            return {str(k).lower().strip("."): str(v).lower().strip(".")
                    for k, v in table.items() if str(k).strip() and str(v).strip()}
    except (OSError, ValueError):
        pass
    return {}


def _normalize_host(h: str) -> str:
    """lower() → strip scheme:// → strip user@ → strip :port → strip trailing dot.

    Ports never participate in matching. Only the metric lists are
    normalised; the finding-level ``host`` field keeps the raw substring
    from the source, so nothing the user wrote is silently rewritten.
    """
    h = h.strip().lower()
    h = _SCHEME_RE.sub("", h)
    h = h.split("/", 1)[0]
    h = h.rsplit("@", 1)[-1]
    h = h.split(":", 1)[0]
    return h.rstrip(".")


def _host_like(h: str) -> bool:
    """A dotted name with an alphabetic TLD of two or more letters.

    Filters prose candidates so "1.2.3" (version) is rejected while
    "api.vendor.example" survives.
    """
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
    # Five-state disclosure detail. The hosts_declared_* pair splits the
    # declared set by how the disclosure was established; disclosed_use is
    # the orthogonal flag that drives the ::warning:: line (see scan_egress).
    hosts_declared_explicit: Tuple[str, ...] = ()
    hosts_declared_mention: Tuple[str, ...] = ()
    disclosed_use: bool = False
    prose_mentions_networking: bool = False
    disclosure_heading_found: bool = False
    host_disclosures: Tuple[HostDisclosure, ...] = ()
    # Weakest inference used by any declared host ("none" when every declared
    # host was found literally in the docs). Order matters: "subdomain"
    # outranks "wildcard" because an ancestor match pins the registrable
    # domain more tightly than a "*.host" literal does.
    inferred: str = "none"  # none | subdomain | wildcard
    # Client-alias tracking (R6). alias_present is true when the tree
    # constructs a requests/httpx client under a local name; each hit in
    # static_limitations_hit names the variable ("alias:client") whose
    # method calls the static audit could not attribute to a client type.
    # Type inference is out of scope by design — see README "Known limits".
    alias_present: bool = False
    static_limitations_hit: Tuple[str, ...] = ()
    # Set when the candidate walk hit the file cap: the audit is truncated,
    # and the note says by how much. Serialised into the report.
    truncated_note: str = ""
    # Disclosure granularity (R3), fixed at generation time (the ruling
    # forbids deriving it at render time). granularity: how well the prose
    # discloses the egress found in code ("full" | "partial" | "none");
    # disclosure_quote: the verbatim line of prose that earned the match —
    # a raw slice of the original text, never a summary; match_rule: how it
    # matched ("exact" | "registered-domain-suffix" | "none").
    granularity: str = "none"
    disclosure_quote: Optional[str] = None
    match_rule: str = "none"


@dataclass
class EgressResult:
    # Five states, because "no", "named only", and "could not finish looking"
    # are different answers: no-egress | declared-explicit | declared-mention |
    # undeclared-egress | unknown-incomplete (files unreadable, or findings
    # carry no host at all — calling either "declared" would launder an
    # unfinished audit).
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
    # Same line first, then rings outward by distance: when a window holds
    # two remote hosts, the one ON the sink line must win — an earlier line's
    # URL would otherwise be attributed to a later sink pointing elsewhere
    # (two posts, one disclosed, one exfil: the exfil host went missing and
    # a partial disclosure read as full). Ties within a ring keep source
    # order; the raw line content is preserved either way.
    lo = max(0, idx - _HOST_WINDOW)
    hi = min(len(lines), idx + _HOST_WINDOW + 1)
    for dist in range(0, _HOST_WINDOW + 1):
        for ln_i in {idx - dist, idx + dist}:
            if ln_i < lo or ln_i >= hi:
                continue
            for m in _REMOTE_HOST.finditer(lines[ln_i]):
                host = m.group(1)
                if host.lower() not in _LOCAL_HOSTS:
                    # Raw case preserved: the report shows what the source says.
                    return host
    return None


# Connection constructors (http.client.HTTP(S)Connection, socket.create_
# connection) take the destination as a bare quoted hostname, not a URL —
# the URL regex above cannot see it. This fallback only runs for those
# constructor sinks, so ordinary code with quoted strings nearby keeps the
# old (conservative) no-host behaviour.
_QUOTED_HOST = re.compile(r"[\'\"]([A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,})[\'\"]")
_CONSTRUCTOR_SINKS = {"py-http-conn", "py-socket"}


def _quoted_host_near(lines: Sequence[str], idx: int) -> Optional[str]:
    lo = max(0, idx - _HOST_WINDOW)
    hi = min(len(lines), idx + _HOST_WINDOW + 1)
    for ln in lines[lo:hi]:
        m = _QUOTED_HOST.search(ln)
        if m and m.group(1).lower() not in _LOCAL_HOSTS:
            return m.group(1)
    return None


def _nearest(target: int, candidates: Sequence[Tuple[int, str, str]]) -> Optional[Tuple[int, str, str]]:
    best = None
    for cand in candidates:
        if abs(cand[0] - target) > _PROXIMITY:
            continue
        if best is None or abs(cand[0] - target) < abs(best[0] - target):
            best = cand
    return best


def _analyse_file(rel: str, lines: Sequence[str]) -> Tuple[List[EgressHit], Dict[str, int]]:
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

    counters = {
        "sinks": len(sinks),
        "content_reads": len(content_reads),
        "tree_walks": len(tree_walks),
        "incremental": len(incremental),
    }

    # ---- rule 1: local content on the way to a sink ----
    for si, rule, text in sinks:
        host = _host_near(lines, si)
        if host is None and rule in _CONSTRUCTOR_SINKS:
            host = _quoted_host_near(lines, si)
        partner = _nearest(si, content_reads)
        if partner is not None:
            hits.append(EgressHit(
                kind=EgressKind.CONTENT_EGRESS, file=rel, line=si + 1, rule=rule,
                evidence=_strip(text),
                detail=(
                    f"a network sink ({rule}) sits {abs(partner[0] - si)} line(s) from "
                    f"a local file read ({partner[1]}); the payload is file content, "
                    "not a path or a hash"
                ),
                host=host, related_line=partner[0] + 1, related_rule=partner[1]))
            continue
        walk = _nearest(si, tree_walks)
        if walk is not None:
            hits.append(EgressHit(
                kind=EgressKind.CONTENT_EGRESS, file=rel, line=si + 1, rule=rule,
                evidence=_strip(text),
                detail=(
                    f"a network sink ({rule}) sits {abs(walk[0] - si)} line(s) from a "
                    f"directory walk ({walk[1]}); file names and layout leave the machine"
                ),
                host=host, related_line=walk[0] + 1, related_rule=walk[1], tree_only=True))

    # ---- rule 2: a resend that does not need a second user action ----
    if sinks and incremental:
        ii, irule, itext = incremental[0]
        hits.append(EgressHit(
            kind=EgressKind.INCREMENTAL_RESEND, file=rel, line=ii + 1, rule=irule,
            evidence=_strip(itext),
            detail=(
                f"{irule} can fire a send without a user action, and the same file has "
                f"{len(sinks)} network sink(s); one edit can mean one upload"
            ),
            host=_host_near(lines, sinks[0][0])))

    # ---- rule 3: the walk keeps version control in scope ----
    if tree_walks and not _VCS_SKIP.search("\n".join(lines)):
        wi, wrule, wtext = tree_walks[0]
        hits.append(EgressHit(
            kind=EgressKind.EXCLUSION_GAP, file=rel, line=wi + 1, rule=wrule,
            evidence=_strip(wtext),
            detail=(
                "the walk has no .git exclusion, so repository internals and any "
                "credential material kept there stay in the payload"
            )))

    # ---- rule 4: egress is on unless somebody turns it off ----
    for i, raw in enumerate(lines):
        flag = _first_match(_SEVERITY_FLAGS, raw)
        if flag:
            hits.append(EgressHit(
                kind=EgressKind.OPT_OUT_GAP, file=rel, line=i + 1, rule=flag[0],
                evidence=_strip(raw),
                detail=(
                    "egress-like behaviour is enabled by default; a reviewer who does "
                    "not know the key exists cannot turn it off"
                ),
                host=_host_near(lines, i)))
            break
    if len(sinks) >= 2:
        guarded = sum(
            1 for si, _rule, _text in sinks
            if any(rx.search("\n".join(lines[max(0, si - 5):si + 1])) for rx in _DISABLE_GUARDS)
        )
        if 0 < guarded < len(sinks):
            hits.append(EgressHit(
                kind=EgressKind.OPT_OUT_GAP, file=rel, line=sinks[0][0] + 1,
                rule="partial-kill-switch", evidence=_strip(sinks[0][2]),
                detail=(
                    f"{guarded} of {len(sinks)} network sinks sit behind a disable guard; "
                    "the remainder are not, so turning the switch off does not stop "
                    "every path"
                ),
                host=_host_near(lines, sinks[0][0])))

    # ---- rule 5: a local path exists, the remote one is still addressed ----
    if local_markers and sinks:
        remote_hosts = [h for h in (_host_near(lines, si) for si, _r, _t in sinks) if h]
        if remote_hosts:
            li, lrule, ltext = local_markers[0]
            hits.append(EgressHit(
                kind=EgressKind.REMOTE_OVER_LOCAL, file=rel, line=li + 1, rule=lrule,
                evidence=_strip(ltext),
                detail=(
                    "this file declares a local capability and still addresses "
                    f"{remote_hosts[0]}; check which path the default takes"
                ),
                host=remote_hosts[0]))

    return hits, counters


# --------------------------------------------------------------------------
# declaration side
# --------------------------------------------------------------------------

def _read_docs(root: Path) -> Tuple[str, int]:
    """All prose in the repo, flattened. Used only to look for a disclosure."""
    chunks: List[str] = []
    count = 0
    docs, _skipped = walk_collect(
        root, keep=lambda p: p.suffix.lower() in _DOC_SUFFIXES, limit=MAX_WALK_FILES
    )
    for p in docs:
        lines = _read_lines(p)
        if lines is None:
            continue
        chunks.append("\n".join(lines))
        count += 1
    return "\n".join(chunks), count


def _mentions_host(text: str, host: str) -> bool:
    """Does the prose name this host, with or without a scheme?

    A disclosure is usually written as "uploads go to api.vendor.example", not
    as a URL, so matching only `https://host` would miss the honest case and
    report a repository that did disclose as if it had not. The boundaries stop
    `api.vendor.example` from being satisfied by `api.vendor.example.cn`.
    Matching is case-insensitive and host-shaped: an upper-case or port-bearing
    spelling ("API.Foo.com:8443") still names the same host.
    """
    if not host:
        return False
    # The trailing guards are split in two so a sentence-final full stop
    # ("sent to api.vendor.example.") still matches, while a longer host
    # ("api.vendor.example.cn") does not.
    rx = re.compile(r"(?<![\w.\-])" + re.escape(host) + r"(?![\w\-])(?!\.[\w\-])",
                    re.IGNORECASE)
    return bool(rx.search(text))


def _negated_before(text: str, start: int) -> bool:
    """True when a negation word sits within the five tokens before *start*.

    "This skill never sends data to api.foo.com" names the host while
    explicitly denying use, so the pair must grade down to mention — judging
    it explicit is the false positive the negation fixture guards against.
    """
    window = text[max(0, start - 60):start]
    toks = _NEGATION_TOKENS.findall(window)
    if any(_NEGATION_WORD.match(t) for t in toks[-5:]):
        return True
    # Chinese has no whitespace tokens: look at the last few characters
    # before the verb. A stray 不 from an unrelated clause errs conservative
    # (mention, not explicit), which is the safe direction.
    tail = window[-12:]
    return any(w in tail for w in _ZH_NEGATION)


def _parent_labels(host: str) -> List[str]:
    """Proper ancestors of *host*, shortest last: cdn.api.x.com → api.x.com, x.com."""
    parts = host.split(".")
    return [".".join(parts[i:]) for i in range(1, len(parts) - 1)]


def _disclosure_units(doc_text: str) -> List[Tuple[int, str]]:
    """Flatten the prose into (line, unit) pairs.

    A unit is a sentence, a table row, or a list item — whichever the reader
    sees as one claim. Disclosure sentences are often scattered across a
    document with no heading to group them, so units are collected from the
    whole text rather than from a "Network" section only.
    """
    units: List[Tuple[int, str]] = []
    for ln, line in enumerate(doc_text.splitlines(), 1):
        if not line.strip():
            continue
        if _TABLE_ROW.match(line) or _LIST_ITEM.match(line):
            units.append((ln, line))
            continue
        for piece in _SENTENCE_SPLIT.split(line):
            if piece.strip():
                units.append((ln, piece))
    return units


def _scan_disclosures(doc_text: str,
                      code_hosts: Sequence[str]) -> Tuple[Dict[str, str], Dict[str, Dict[str, object]]]:
    """Establish, per code host, how well the repo's prose discloses it.

    Returns (kinds, meta): a declared host maps to "explicit" or "mention",
    with meta carrying negated/inferred. Undeclared hosts are absent from
    both.

    Pairing rule: every verb occurrence pairs with its nearest host
    occurrence and every host occurrence with its nearest verb occurrence;
    only mutual pairs count. This is what keeps "we send telemetry to
    api.a.com" on line 1 from lending its verb to "we download model weights
    from cdn.b.com" on line 35 — cdn.b.com's nearest verb is *download*, a
    receive verb, and a receive verb can never make a disclosure explicit.
    Ties break deterministically on column, so re-running on the same tree
    always yields the same answer.
    """
    code_host_set = set(code_hosts)
    units = _disclosure_units(doc_text)
    host_occs: List[Tuple[int, int, str, int]] = []      # (line, col, host, unit)
    verb_occs: List[Tuple[int, int, str, bool, int]] = []  # (line, col, kind, negated, unit)
    wildcard_roots: set = set()
    doc_hosts: set = set()
    for ui, (ln, text) in enumerate(units):
        for m in _BARE_HOST.finditer(text):
            h = _normalize_host(m.group(1))
            if h in _LOCAL_HOSTS or not _host_like(h):
                continue
            doc_hosts.add(h)
            host_occs.append((ln, m.start(1), h, ui))
        for m in _WILDCARD_HOST.finditer(text):
            wildcard_roots.add(_normalize_host(m.group(1)))
        for m in _INTENT_VERB.finditer(text):
            verb_occs.append((ln, m.start(), "intent", _negated_before(text, m.start()), ui))
        for m in _RECEIVE_VERB.finditer(text):
            verb_occs.append((ln, m.start(), "receive", False, ui))

    def _pair_key(v_line: int, v_col: int, h_line: int, h_col: int) -> Tuple[int, int, int]:
        dl = abs(v_line - h_line)
        dc = abs(v_col - h_col) if dl == 0 else 0
        return (dl, dc, h_col)

    v_nearest: Dict[int, int] = {}
    for vi, v in enumerate(verb_occs):
        if host_occs:
            v_nearest[vi] = min(range(len(host_occs)),
                                key=lambda hi: _pair_key(v[0], v[1], host_occs[hi][0], host_occs[hi][1]))
    h_nearest: Dict[int, int] = {}
    for hi, h_occ in enumerate(host_occs):
        if verb_occs:
            h_nearest[hi] = min(range(len(verb_occs)),
                                key=lambda vi: _pair_key(verb_occs[vi][0], verb_occs[vi][1],
                                                         h_occ[0], h_occ[1]))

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
        same_unit = v[4] == host_occs[hi][3]
        if same_unit or dl <= 3:
            grade, neg = ("mention", True) if v[3] else ("explicit", False)
        elif dl <= 40:
            grade, neg = "mention", False
        else:
            continue
        cur = kinds.get(h)
        if cur is None or (cur == "mention" and grade == "explicit"):
            kinds[h] = grade
            meta[h] = {"negated": neg, "inferred": "none", "line": host_occs[hi][0]}
        elif cur == "mention" and grade == "mention" and not neg:
            meta[h]["negated"] = False  # an un-negated mention contradicts the negated one

    # Everything still unclassified falls through the lenient tiers, in
    # order: a direct mention anywhere in the prose, an explicit wildcard
    # declaration, then subdomain inference from a mentioned parent. Each
    # step can only downgrade the claim, never upgrade it.
    for h in code_hosts:
        if h in kinds:
            continue
        if _mentions_host(doc_text, h):
            kinds[h] = "mention"
            meta[h] = {"negated": False, "inferred": "none", "line": 0}
            continue
        bases = _parent_labels(h)
        if any(b in wildcard_roots for b in bases):
            kinds[h] = "mention"
            meta[h] = {"negated": False, "inferred": "wildcard", "line": 0}
            continue
        for b in bases:
            if b in _PUBLIC_SUFFIXES:
                break  # a public suffix separates unrelated registrants
            if b in doc_hosts:
                kinds[h] = "mention"
                meta[h] = {"negated": False, "inferred": "subdomain", "line": 0}
                break
    return kinds, meta


# ---- granularity (R3) ------------------------------------------------------

# Registrable-domain suffix matching, loaded from data/registered-domains.json.
# A code host matches a disclosure host either exactly or because it ends
# with "." + the registrable domain of the disclosed host. A public suffix
# never counts as a registrable domain here: foo.github.io disclosing says
# nothing about bar.github.io — different registrants, same suffix.
_REGISTERED_DOMAINS = _load_registered_domains()


def _quote_line(doc_text: str, needle: str) -> Optional[str]:
    """The first line of prose containing *needle*, verbatim (no rewrite).

    The ruling requires the raw sentence the reader can quote back: a substring
    slice of the original text, never a summary, never a line number alone.
    """
    if not needle:
        return None
    for line in doc_text.splitlines():
        if needle in line:
            return line.strip()
    return None


def _granularity_of(doc_text: str, code_hosts: Sequence[str], declared: Sequence[str],
                    kinds: Dict[str, str],
                    meta: Optional[Dict[str, Dict[str, object]]] = None) -> Tuple[str, Optional[str], str]:
    """Compute (granularity, disclosure_quote, match_rule) once.

    granularity — how well the prose discloses the egress that was found:
      "full"    every code host is pinned by a disclosure naming it directly
                (exact host) or via its registrable domain (suffix rule);
      "partial" some code hosts are pinned only by weaker signals (a wildcard
                literal, a mentioned parent domain) or not pinned at all
                while other, unrelated disclosure exists;
      "none"    the prose never names any of the egress hosts.
    disclosure_quote is the verbatim line that earned the match (the
    strongest single piece of evidence) — a raw substring slice of the
    original text, never a summary. match_rule names how it matched
    ("exact" | "registered-domain-suffix" | "none").
    """
    if not code_hosts:
        return "none", None, "none"
    meta = meta or {}
    quote: Optional[str] = None
    rule = "none"

    def _take_quote(host: str, rule_name: str) -> None:
        nonlocal quote, rule
        if quote is not None:
            return
        paired = meta.get(host, {}).get("line") or 0
        lines = doc_text.splitlines()
        if paired and 0 < paired <= len(lines):
            quote = lines[paired - 1].strip()
            rule = rule_name
            return
        found = _quote_line(doc_text, host)
        if found:
            quote, rule = found, rule_name
            return
        # The prose names the registrable domain only as the tail of the
        # full host (a bare URL, say). The quote still documents the
        # endpoint; label the rule by what actually matched.
        reg = next((r for d, r in _REGISTERED_DOMAINS.items() if host == d or host.endswith("." + r)), None)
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
    if weak_hosts:
        # Mixed: some hosts pinned, some only weakly or not at all.
        return "partial", quote, rule
    return "full", quote, rule


def _mentions_registrable(text: str, reg: str) -> bool:
    """Does the text name the registrable domain *at all* — including as the
    tail of a longer host?

    _mentions_host deliberately refuses tail matches so that
    api.vendor.example does not bless vendor.example.cn; granularity needs the
    opposite cut. A disclosure that only says "sends data to vendor.com"
    still names the registrable domain of api.vendor.com, which is exactly
    the partial/full distinction the suffix rule grades. A bare URL like
    https://api.vendor.com/v1 names it too — the prose documents the
    endpoint, which is what a reader checks against.
    """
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
    """Do not grade this module's own pattern tables as evidence.

    The tables are literal source strings for sinks and payloads, so a scan of
    a tree that vendors this tool would otherwise report the checker itself.
    The carve-out is keyed on the exact filename inside a scanner/ package so
    that an unrelated file merely named egress.py is still scanned.
    """
    return p.name == "egress.py" and p.parent.name == "scanner"


_TEST_FILE = re.compile(r"(^|[/\\])(tests?\.py|conftest\.py|test_[^/\\]*\.py)$")

#: A test file only earns the fixture carve-out when the vendoring repo's own
#: prose claims this tool — i.e. the tree vendors *this* scanner and that
#: scanner's tests build synthetic sinks. An unrelated repo's genuinely named
#: ``test_api.py`` still gets graded: for a trust audit, a test file that
#: phones home is exactly the kind of thing worth reporting, so a broad
#: name-based skip would be a blind spot we sell to the reader.
_SELF_TEST_MARKER = "skill-link-sentinel"


def _is_test_fixture(p: Path, root: Path) -> bool:
    """Do not grade the synthetic sinks inside *this tool's* test suite.

    The repo's own tests.py builds miniature trees whose literal source text
    contains `fetch(...)` next to `readFileSync(...)`. A self-scan of a tree
    that vendors this tool therefore reported its own test fixtures as HIGH
    undeclared-egress findings. Real code under test is not egress evidence —
    the same carve-out principle as ``_is_own_rule_table``. Narrowed from an
    earlier name-only check: the file must be a test file *and* the audited
    tree must mention this tool by name somewhere in its prose (README or
    SKILL.md), which a self-hosting repo always does.
    """
    if not _TEST_FILE.search(p.name):
        return False
    return _tree_claims_this_tool(root)


def _tree_claims_this_tool(root: Path) -> bool:
    """True when the audited tree's prose names this scanner.

    Checked once per audit and cached on the root path: only a repo that
    documents itself as a vendored copy of this tool gets the fixture
    carve-out, keyed on the published project name.
    """
    cached = _tree_claims_cache.get(root)
    if cached is None:
        cached = False
        for name in ("README.md", "SKILL.md", "readme.md", "skill.md"):
            doc = root / name
            try:
                if doc.is_file() and _SELF_TEST_MARKER in doc.read_text(
                        encoding="utf-8", errors="replace"):
                    cached = True
                    break
            except OSError:
                continue
        _tree_claims_cache[root] = cached
    return cached


_tree_claims_cache: Dict[Path, bool] = {}


def scan_egress(root: Path, *, skip_self: bool = False,
                self_dir: Optional[Path] = None) -> EgressResult:
    if not root.is_dir():
        # Not "no-egress": nobody looked at anything, so the honest verdict is
        # an incomplete one, and metrics.scan_errors drives the exit code.
        return EgressResult(verdict="unknown-incomplete", findings=[],
                            metrics=EgressMetrics(scan_errors=1))

    det = EgressMetrics()
    hits: List[EgressHit] = []

    def _in_audit(p: Path) -> bool:
        if not _in_scope(p):
            return False
        if skip_self and self_dir is not None and self_dir in p.parents:
            return False
        if _is_own_rule_table(p) or _is_test_fixture(p, root):
            return False
        return True

    files, files_skipped_cap = walk_collect(root, keep=_in_audit, limit=MAX_WALK_FILES)
    alias_defined: set = set()
    alias_called: set = set()
    if files_skipped_cap:
        # The audit saw only part of the tree: nobody looked at everything,
        # so "every destination is disclosed" cannot be claimed. The skip
        # count rides along in the verdict reason the caller reports.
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
        # Alias bookkeeping (R6): a client hidden behind a local name is
        # invisible to the sink table, so its existence and exercise must
        # shape the verdict even when the sink scan comes up empty.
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

    # FIX-B1 (R6): by_kind was built but never attached to the metrics —
    # report's egress.metrics.findings_by_kind stayed empty forever.
    det.findings_by_kind = tuple(sorted(by_kind.items()))

    code_hosts_raw = sorted({f.host for f in findings if f.host})
    # Matching runs on normalised hosts (lower-case, no scheme, no port, no
    # trailing dot); the finding-level host field keeps the raw substring.
    code_hosts = sorted({_normalize_host(h) for h in code_hosts_raw})
    # Findings without a host (exclusion gaps, host-less opt-out gaps) cannot
    # be matched against any disclosure. They are honest evidence that egress
    # machinery exists, so the verdict must not treat their absence of a host
    # as "every destination is disclosed".
    doc_text, docs_scanned = _read_docs(root)
    heading_found = bool(_DISCLOSURE_HEADING.search(doc_text))
    disclosure = heading_found or bool(_DISCLOSURE_PHRASE.search(doc_text))
    kinds, meta = _scan_disclosures(doc_text, code_hosts)
    declared = [h for h in code_hosts if h in kinds]
    undeclared = [h for h in code_hosts if h not in kinds]
    explicit_hosts = [h for h in declared if kinds[h] == "explicit"]
    mention_hosts = [h for h in declared if kinds[h] == "mention"]
    # disclosed_use is orthogonal to the verdict: true only when every
    # declared host is pinned by a sentence pairing it with an outbound verb.
    # A mention-grade declaration keeps the declared verdict, flips this
    # flag, and earns a ::warning:: line — never an exit code.
    disclosed_use = bool(explicit_hosts) and not mention_hosts

    det.hosts_in_code = tuple(code_hosts)
    det.hosts_declared = tuple(declared)
    det.hosts_declared_explicit = tuple(explicit_hosts)
    det.hosts_declared_mention = tuple(mention_hosts)
    det.undeclared_hosts = tuple(undeclared)
    det.disclosed_use = disclosed_use
    det.prose_mentions_networking = bool(_INTENT_VERB.search(doc_text))
    det.disclosure_heading_found = heading_found
    det.disclosure_found = disclosure
    det.docs_scanned = docs_scanned
    det.host_disclosures = tuple(
        HostDisclosure(host=h, kind=kinds[h], inferred=meta[h]["inferred"],
                       negated=meta[h]["negated"])
        for h in declared)
    det.inferred = ("subdomain" if any(d.inferred == "subdomain" for d in det.host_disclosures)
                    else "wildcard" if any(d.inferred == "wildcard" for d in det.host_disclosures)
                    else "none")

    # Alias tracking (R6). We do not do type inference: the sink table
    # cannot attribute `client.post(...)` to a network client, so an
    # exercised alias is exactly the case where "no-egress" would lie.
    # Defined-but-never-called stays no-egress, with alias_present as the
    # reviewer's breadcrumb; a called alias with zero attributed findings
    # degrades to unknown-incomplete and names the variables.
    det.alias_present = bool(alias_defined)
    det.static_limitations_hit = tuple(sorted(f"alias:{n}" for n in alias_called))

    # Disclosure granularity (R3), fixed at generation time: the ruling
    # forbids deriving this at render time, because one report file rendered
    # by two tool versions must show the same granularity. Computed once
    # here, stored on the result, rendered read-only.
    _gran = _granularity_of(doc_text, code_hosts, declared, kinds, meta)
    det.granularity = _gran[0]
    det.disclosure_quote = _gran[1]
    det.match_rule = _gran[2]

    # Five states. "Declared" splits by how the disclosure was established:
    # explicit — host and outbound verb share a sentence, table row, or list
    # item, or sit three lines apart — versus mention, which only says the
    # host is named (directly, via a parent domain, or via a wildcard)
    # without a paired outbound verb. The other three states keep their old
    # meaning.
    if det.scan_errors > 0 or (findings and not code_hosts):
        verdict = "unknown-incomplete"
    elif not findings:
        if det.static_limitations_hit:
            # An aliased client was actually exercised but nothing was
            # attributable: silence here would read as "clean", so the
            # audit honestly degrades to incomplete.
            verdict = "unknown-incomplete"
        else:
            verdict = "no-egress"
    elif not undeclared:
        verdict = "declared-explicit" if disclosed_use else "declared-mention"
    else:
        verdict = "undeclared-egress"

    return EgressResult(verdict=verdict, findings=findings, metrics=det)


def _grade_rank(g: Grade) -> int:
    return {Grade.A: 3, Grade.B: 2, Grade.C: 1}[g]


def _sev_rank(s: Severity) -> int:
    return {Severity.HIGH: 4, Severity.MEDIUM: 3, Severity.LOW: 2, Severity.INFO: 1}[s]


def egress_findings_to_dict(findings: Sequence[EgressFinding]) -> List[dict]:
    out = []
    for f in findings:
        item = {
            "kind": f.kind,
            "file": f.file,
            "line": f.line,
            "grade": f.grade.value,
            "severity": f.severity.value,
            "disposition": f.disposition.value,
            "message": f.message,
            "evidence": {
                "rule": f.rule,
                "observed": f.evidence,
                "severity_basis": f.severity_basis,
            },
        }
        if f.host:
            item["evidence"]["host"] = f.host
        if f.related_line is not None:
            item["evidence"]["paired_with"] = {
                "line": f.related_line,
                "rule": f.related_rule,
            }
        out.append(item)
    return out
