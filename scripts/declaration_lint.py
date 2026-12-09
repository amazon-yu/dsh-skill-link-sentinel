"""I1 declaration lint: does the repo's documentation name every host its code
reaches, and only hosts it actually reaches?

Definition (Doubao R9 + R10):

    C(R)  = hosts hit by the egress sink table, source files only
    D(R)  = hosts named in the declaration surface (SKILL.md authoritative,
            README secondary), literal host or closed-set alias only

    RED    exists s in C(R), not excluded, host(s) not in D(R)
    YELLOW exists h in D(R) in a declaration sentence, h not in C(R)
           -- stale or overstated claim; reported, never fails CI
    GREY   every judged hit comes from fixtures/examples, or from a build
           artifact whose payload is reachable from a call site
           -> human queue (same family as unresolved; never counted clean)
    FP     artifact-only hit with no call site: the scanner saw a string, not
           an egress path (React's error-message URLs are the canonical case)
    GREEN  everything else

Layers (R10): dependencies (node_modules/vendor/third_party) are never judged
but are always listed in their own report section; build artifacts (dist/build/
out) are deduped against source hits and then resolved by payload reachability.

Every verdict must carry an evidence line (file:line + reachability + missing
host). No new regular expressions in this module: egress.py owns the patterns
(enforced by t_i1_has_no_new_regex).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Sequence, Set, Tuple

from scanner import egress

# ---- closed alias table ---------------------------------------------------
ALIASES: Tuple[Tuple[str, str, str], ...] = (
    ("openai api", "api.openai.com", "README: 'all calls go to the OpenAI API'"),
    ("anthropic api", "api.anthropic.com", "README: 'usage is read via the Anthropic API'"),
    ("gemini api", "generativelanguage.googleapis.com", "README: 'requests the Gemini API'"),
)

# ---- excluded classes -----------------------------------------------------
_PLACEHOLDER_TLDS = frozenset({"test", "invalid", "example", "localhost"})
_PLACEHOLDER_HOSTS = frozenset({"example.com", "example.org", "example.net"})
_NAMESPACE_HOSTS = frozenset({
    "www.w3.org", "w3.org", "schemas.xmlsoap.org", "json-schema.org",
    "ns.adobe.com", "purl.org", "xmlns.com", "ogp.me",
})

_KNOWN_TLDS = frozenset({
    "com", "org", "net", "edu", "gov", "mil", "int", "io", "ai", "dev",
    "app", "co", "me", "sh", "xyz", "top", "info", "tech", "cloud", "site",
    "online", "shop", "store", "run", "page", "blog", "news", "pro", "biz",
    "name", "mobi", "asia", "vip", "cc", "tv", "fm", "gg", "so", "ws",
})

# ---- path layers ----------------------------------------------------------
# Dependencies speak for their authors, not for the repo: never judged, always
# reported ("dependency egress (not judged)"), so a reader still sees who the
# runtime talks to.
_DEPENDENCY_DIR_PARTS = frozenset({
    "node_modules", "vendor", "vendored", "third_party", "third-party",
})
# Build artifacts duplicate their source; a dist-only hit has to justify
# itself by payload reachability before it counts as a question for a human.
_ARTIFACT_DIR_PARTS = frozenset({"dist", "build", "out"})
# Fixtures and examples are grey: they exercise the repo, but a hit there is a
# question for a human, not a verdict.
_GREY_DIR_PARTS = frozenset({"fixtures", "testdata", "examples", "example",
                             "samples", "demo", "bench"})
_GREY_FILE_MARKERS = ("_test.go", ".spec.", ".test.", "test_", "_test.",
                      "_spec.", ".min.js")

# Function names that can put a host literal on the wire. Used only to decide
# whether an artifact-only hit sits inside a call argument; deliberately a
# closed list, matching the sink table's vocabulary.
_CALL_TOKENS: Tuple[str, ...] = (
    "fetch(", "sendBeacon(", "new XMLHttpRequest", "axios", "got(", "WebSocket(",
    "https.request(", "http.request(", "https.get(", "http.get(",
    "requests.", "httpx.", "urlopen(", "urllib.request.", "HTTPSConnection(",
    "HTTPConnection(", "PoolManager(", "socket.create_connection(",
    "Invoke-WebRequest", "Invoke-RestMethod", "http.Post(", "http.Get(",
    "http.NewRequest(", "curl ", "wget ",
)

_REACH_WINDOW = 200  # chars of prefix searched for a call token


@dataclass(frozen=True)
class LintResult:
    verdict: str                     # RED | YELLOW | GREY | FP | GREEN
    code_hosts: Tuple[str, ...] = ()      # C(R), source hits only
    declared_hosts: Tuple[str, ...] = ()  # D(R) literal+alias
    missing_hosts: Tuple[str, ...] = ()   # RED evidence
    stale_hosts: Tuple[str, ...] = ()     # YELLOW evidence
    excluded: Tuple[Tuple[str, str], ...] = ()   # (host, reason)
    grey_files: Tuple[str, ...] = ()      # why GREY / partial grey
    evidence: Tuple[str, ...] = ()        # one line per judged host
    dependency_hosts: Tuple[Tuple[str, int], ...] = ()  # (host, file count)
    artifact_notes: Tuple[str, ...] = ()  # dist-only reachability notes
    fp_notes: Tuple[str, ...] = ()        # scanner false positives


def _is_placeholder(host: str) -> bool:
    h = egress._normalize_host(host)
    if h in _PLACEHOLDER_HOSTS:
        return True
    return h.rsplit(".", 1)[-1] in _PLACEHOLDER_TLDS


def _is_loopback(host: str) -> bool:
    return egress._normalize_host(host) in egress._LOCAL_HOSTS


def _is_namespace(host: str) -> bool:
    return egress._normalize_host(host) in _NAMESPACE_HOSTS


def exclusion_reason(host: str) -> str | None:
    if _is_loopback(host):
        return "loopback"
    if _is_placeholder(host):
        return "placeholder"
    if _is_namespace(host):
        return "namespace"
    return None


def _registrable(host: str) -> str:
    h = egress._normalize_host(host)
    labels = h.split(".")
    suffixes = egress._PUBLIC_SUFFIXES
    for i in range(len(labels)):
        cand = ".".join(labels[i:])
        if cand in suffixes and i + 1 < len(labels):
            return ".".join(labels[i - 1:]) if i >= 1 else cand
    return ".".join(labels[-2:]) if len(labels) >= 2 else h


def _same_host(a: str, b: str) -> bool:
    return egress._normalize_host(a) == egress._normalize_host(b)


def _strip_noise(line: str) -> str:
    """Drop markdown link targets and inline code spans."""
    out = []
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "`":
            j = line.find("`", i + 1)
            i = len(line) if j < 0 else j + 1
            continue
        if ch == "]" and i + 1 < len(line) and line[i + 1] == "(":
            j = line.find(")", i + 2)
            i = len(line) if j < 0 else j + 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _hosts_in(text: str) -> Set[str]:
    """Host literals in prose. Reuses egress's compiled bare-host pattern."""
    found: Set[str] = set()
    for m in egress._BARE_HOST.finditer(_strip_noise(text)):
        host = m.group(1)
        if not egress._host_like(host):
            continue
        tld = host.rsplit(".", 1)[-1].lower()
        if tld not in _KNOWN_TLDS and len(tld) != 2:
            continue
        found.add(egress._normalize_host(host))
    return found


def _declared(root: Path) -> Tuple[Set[str], Set[str], Dict[str, str]]:
    """Return (all hosts named, hosts named in a declaration sentence, where).

    SKILL.md is authoritative; README secondary. Declaration sentences are the
    units that already carry outbound intent in egress's disclosure model.
    """
    authoritative: List[Tuple[str, int, str]] = []
    secondary: List[Tuple[str, int, str]] = []
    for name in ("SKILL.md", "skill.md"):
        p = root / name
        if p.exists():
            for ln, line in enumerate(
                    p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                authoritative.append((name, ln, line))
    for name in ("README.md", "readme.md", "README.MD"):
        p = root / name
        if p.exists():
            for ln, line in enumerate(
                    p.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                secondary.append((name, ln, line))
    any_hosts: Set[str] = set()
    declared_hosts: Set[str] = set()
    where: Dict[str, str] = {}
    in_net_section = False
    for fname, ln, line in authoritative + secondary:
        low = line.strip()
        if low.startswith("#"):
            in_net_section = bool(egress._DISCLOSURE_HEADING.search(line))
        hosts = _hosts_in(line)
        any_hosts |= hosts
        outbound = bool(egress._INTENT_VERB.search(line))
        if hosts and (outbound or in_net_section):
            declared_hosts |= hosts
            for h in hosts:
                where.setdefault(h, f"{fname}:{ln}")
    joined = "\n".join(line for _f, _l, line in authoritative + secondary).lower()
    for phrase, host, _sample in ALIASES:
        if phrase in joined:
            any_hosts.add(host)
            declared_hosts.add(host)
            where.setdefault(host, f"alias:{phrase}")
    return any_hosts, declared_hosts, where


def _path_kind(rel: str) -> str:
    """Return 'dependency', 'artifact', 'grey' or 'source' for one path."""
    parts = rel.replace("\\", "/").split("/")
    dirs = parts[:-1]
    if any(p in _DEPENDENCY_DIR_PARTS for p in dirs):
        return "dependency"
    if any(p in _ARTIFACT_DIR_PARTS for p in dirs):
        return "artifact"
    if any(p in _GREY_DIR_PARTS for p in dirs):
        return "grey"
    base = parts[-1].lower()
    if any(marker in base for marker in _GREY_FILE_MARKERS):
        return "grey"
    return "source"


def _line_of(root: Path, rel: str, lineno: int) -> str:
    try:
        with (root / rel).open(encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, 1):
                if i == lineno:
                    return line.rstrip("\n")
    except OSError:
        return ""
    return ""


def payload_reachable(root: Path, rel: str, lineno: int, host: str) -> bool:
    """Is *host* inside a call argument on this line?

    A built bundle can carry a URL that is never fetched (React's
    "https://react.dev/errors/<n>" is used only to format an error message).
    The test is deliberately textual: nearest call token within the window
    before the host, and an unclosed "(" between them.
    """
    line = _line_of(root, rel, lineno)
    if not line:
        return False
    i = line.lower().find(host.lower())
    if i < 0:
        i = line.lower().find(_registrable(host))
        if i < 0:
            return False
    prefix = line[max(0, i - _REACH_WINDOW):i]
    best = -1
    for tok in _CALL_TOKENS:
        j = prefix.rfind(tok)
        if j > best:
            best = j
    if best < 0:
        return False
    tail = prefix[best:]  # from the token itself: "fetch(" carries its own "("
    return tail.count("(") - tail.count(")") > 0


def _evidence_line(kind: str, host: str, where: str, extra: str = "") -> str:
    return f"{kind} {host} @ {where}{(' ' + extra) if extra else ''}"


def lint_repo(root: Path) -> LintResult:
    """Classify one repository: RED / YELLOW / GREY / FP / GREEN."""
    root = Path(root)
    sites = egress.sink_sites(root)

    code: Set[str] = set()
    excluded: List[Tuple[str, str]] = []
    grey_hits: List[str] = []
    real_hits = 0
    dep_files: Dict[str, Set[str]] = {}
    art_hits: List[Tuple[str, str, int]] = []  # host, file, line
    evidence: List[str] = []
    fp_notes: List[str] = []
    artifact_notes: List[str] = []
    first_hit: Dict[str, str] = {}
    seen_sites: Set[Tuple[str, str, int]] = set()

    for file, line, raw_host, _rule in sites:
        host = egress._normalize_host(raw_host)
        if not host or (host, file, line) in seen_sites:
            continue
        seen_sites.add((host, file, line))
        reason = exclusion_reason(host)
        if reason == "namespace" and payload_reachable(root, file, line, host):
            # R10: exclusion is context, not domain. An XML namespace literal
            # is not egress; fetch("https://www.w3.org/...") is.
            reason = None
        if reason:
            excluded.append((host, reason))
            continue
        kind = _path_kind(file)
        if kind == "dependency":
            dep_files.setdefault(host, set()).add(file)
            continue
        if kind == "artifact":
            art_hits.append((host, file, line))
            continue
        if kind == "grey":
            grey_hits.append(file)
            continue
        real_hits += 1
        code.add(host)
        first_hit.setdefault(host, f"{file}:{line}")

    # dist-only hits: dedupe against source, then ask whether the string is
    # actually wired into a call. Reachable -> GREY question; unreachable ->
    # scanner false positive, never counted clean.
    for host, file, line in sorted(set(art_hits)):
        if any(_same_host(host, c) for c in code):
            continue
        if payload_reachable(root, file, line, host):
            grey_hits.append(file)
            artifact_notes.append(_evidence_line("GREY", host, f"{file}:{line}",
                                                 "artifact_reachable"))
        else:
            fp_notes.append(_evidence_line("FP", host, f"{file}:{line}",
                                           "artifact_unreachable"))

    any_hosts, declared_hosts, where = _declared(root)

    def disclosed(host: str) -> bool:
        for d in any_hosts:
            if _same_host(host, d) or _registrable(host) == _registrable(d):
                return True
        return False

    missing = tuple(sorted(h for h in code if not disclosed(h)))
    stale = tuple(sorted(h for h in declared_hosts
                         if not any(_same_host(h, c) or _registrable(h) == _registrable(c)
                                    for c in code)))

    # Evidence: every judged host gets a file:line, not just a count.
    for h in missing:
        evidence.append(_evidence_line("RED", h, first_hit.get(h, "?"), "undeclared"))
    for h in stale:
        evidence.append(_evidence_line("YELLOW", h, where.get(h, "declared"), "no-code-hit"))

    if missing:
        verdict = "RED"
    elif stale:
        verdict = "YELLOW"
    elif grey_hits and real_hits == 0:
        verdict = "GREY"
    elif fp_notes and real_hits == 0:
        verdict = "FP"
    else:
        verdict = "GREEN"
    return LintResult(
        verdict=verdict,
        code_hosts=tuple(sorted(code)),
        declared_hosts=tuple(sorted(declared_hosts)),
        missing_hosts=missing,
        stale_hosts=stale,
        excluded=tuple(sorted(set(excluded))),
        grey_files=tuple(sorted(set(grey_hits)))[:20],
        evidence=tuple(evidence),
        dependency_hosts=tuple(sorted((h, len(fs)) for h, fs in dep_files.items())),
        artifact_notes=tuple(artifact_notes),
        fp_notes=tuple(fp_notes),
    )


def render_dependency_section(result: LintResult) -> str:
    """Markdown section for dependency egress (not judged); empty prints too."""
    lines = ["### dependency egress (not judged)", "",
             "| host | files |", "| --- | --- |"]
    if not result.dependency_hosts:
        lines.append("| _(none)_ | 0 |")
    else:
        for host, n in result.dependency_hosts:
            lines.append(f"| {host} | {n} |")
    return "\n".join(lines)
