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
    ("py-urlopen", re.compile(r"(?<![\w.$])urlopen\s*\(|urllib\.request\.Request\s*\(")),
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

# ---- declaration side: does the repo's own prose mention the destination ----
_DISCLOSURE_HEADING = re.compile(
    r"^\s{0,3}#{1,6}\s*(?:network|networking|data|privacy|telemetry|egress|上传|外发|网络|数据|隐私)",
    re.IGNORECASE | re.MULTILINE)
_DISCLOSURE_PHRASE = re.compile(
    r"\b(?:uploads?|uploaded|sends?|sent|transmits?|transmitted|posts?|phones? home)\b"
    r"|上传|发送|外发|传给",
    re.IGNORECASE)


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
    # Set when the candidate walk hit the file cap: the audit is truncated,
    # and the note says by how much. Serialised into the report.
    truncated_note: str = ""


@dataclass
class EgressResult:
    # Four states, because "no" and "could not finish looking" are different
    # answers: no-egress | declared-egress | undeclared-egress |
    # unknown-incomplete (files unreadable, or findings carry no host at all —
    # calling either of those "declared" would launder an unfinished audit).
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
    lo = max(0, idx - _HOST_WINDOW)
    hi = min(len(lines), idx + _HOST_WINDOW + 1)
    for ln in lines[lo:hi]:
        for m in _REMOTE_HOST.finditer(ln):
            host = m.group(1).lower()
            if host not in _LOCAL_HOSTS:
                return host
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


def _hosts_in_text(text: str) -> set:
    out = set()
    for m in _REMOTE_HOST.finditer(text):
        host = m.group(1).lower()
        if host not in _LOCAL_HOSTS:
            out.add(host)
    return out


def _mentions_host(text: str, host: str) -> bool:
    """Does the prose name this host, with or without a scheme?

    A disclosure is usually written as "uploads go to api.vendor.example", not
    as a URL, so matching only `https://host` would miss the honest case and
    report a repository that did disclose as if it had not. The boundaries stop
    `api.vendor.example` from being satisfied by `api.vendor.example.cn`.
    """
    if not host:
        return False
    # The trailing guards are split in two so a sentence-final full stop
    # ("sent to api.vendor.example.") still matches, while a longer host
    # ("api.vendor.example.cn") does not.
    rx = re.compile(r"(?<![\w.\-])" + re.escape(host) + r"(?![\w\-])(?!\.[\w\-])",
                    re.IGNORECASE)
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

    code_hosts = sorted({f.host for f in findings if f.host})
    # Findings without a host (exclusion gaps, host-less opt-out gaps) cannot
    # be matched against any disclosure. They are honest evidence that egress
    # machinery exists, so the verdict must not treat their absence of a host
    # as "every destination is disclosed".
    doc_text, docs_scanned = _read_docs(root)
    doc_hosts = _hosts_in_text(doc_text)
    disclosure = bool(_DISCLOSURE_HEADING.search(doc_text)) or bool(_DISCLOSURE_PHRASE.search(doc_text))
    declared = [h for h in code_hosts if h in doc_hosts or _mentions_host(doc_text, h)]
    undeclared = [h for h in code_hosts if h not in declared]

    det.hosts_in_code = tuple(code_hosts)
    det.hosts_declared = tuple(declared)
    det.undeclared_hosts = tuple(undeclared)
    det.disclosure_found = disclosure
    det.docs_scanned = docs_scanned

    # "Declared" is the lenient branch, so it is held to a stricter test: every
    # host the code addresses must appear in the repo's own prose. A generic
    # sentence such as "this skill may access the network" is not a disclosure
    # of *where*. And "declared" may only be claimed when the audit itself was
    # complete: findings that carry no host, or files that could not be read,
    # leave the question partially unanswered, which is its own verdict.
    if det.scan_errors > 0 or (findings and not code_hosts):
        verdict = "unknown-incomplete"
    elif not findings:
        verdict = "no-egress"
    elif not undeclared:
        verdict = "declared-egress"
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
