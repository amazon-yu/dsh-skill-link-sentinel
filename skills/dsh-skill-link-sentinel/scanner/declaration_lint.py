"""I1 declaration lint: does the repo's documentation name every host its code
reaches, and only hosts it actually reaches?

Definition (Doubao R9, verifiable form):

    C(R)  = hosts hit by the egress sink table (full host and eTLD+1, both keys)
    D(R)  = hosts named in the declaration surface (SKILL.md authoritative,
            README secondary), literal host or closed-set alias only

    RED    exists s in C(R), not excluded, host(s) not in D(R)
    YELLOW exists h in D(R) in a declaration sentence, h not in C(R)
           -- stale or overstated claim; reported, never fails CI
    GREY   every hit comes from vendored/, fixtures/, examples/ or test files
           -> human queue, no verdict
    GREEN  everything else

No semantic expansion: sentences such as "the plugin talks to the network" are
not disclosures; only host literals and the closed alias table count. No new
regular expressions in this module: the patterns live in egress.py and are
reused, so a second detector cannot grow here (enforced by
tests.test_declaration_lint_has_no_new_regex).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Sequence, Set, Tuple

from . import egress

# ---- closed alias table ---------------------------------------------------
# Each alias carries the positive sample used by the test suite. The table is
# deliberately tiny: an alias that is not here means "host not declared".
ALIASES: Tuple[Tuple[str, str, str], ...] = (
    ("openai api", "api.openai.com", "README: 'all calls go to the OpenAI API'"),
    ("anthropic api", "api.anthropic.com", "README: 'usage is read via the Anthropic API'"),
    ("gemini api", "generativelanguage.googleapis.com", "README: 'requests the Gemini API'"),
)

# ---- excluded classes -----------------------------------------------------
# Not real egress targets, or documentation constants that only look like one.
_PLACEHOLDER_TLDS = frozenset({"test", "invalid", "example", "localhost"})
_PLACEHOLDER_HOSTS = frozenset({"example.com", "example.org", "example.net"})
# XML/schema namespaces: identifiers, never fetched at runtime.
_NAMESPACE_HOSTS = frozenset({
    "www.w3.org", "w3.org", "schemas.xmlsoap.org", "json-schema.org",
    "ns.adobe.com", "purl.org", "xmlns.com", "ogp.me",
})

# Real TLDs we accept in prose. A token whose last label is not here is a
# dotted identifier or a filename ("systemPrompt.section", "notes.html"),
# not a host. ccTLDs two letters wide are accepted separately.
_KNOWN_TLDS = frozenset({
    "com", "org", "net", "edu", "gov", "mil", "int", "io", "ai", "dev",
    "app", "co", "me", "sh", "xyz", "top", "info", "tech", "cloud", "site",
    "online", "shop", "store", "run", "page", "blog", "news", "pro", "biz",
    "name", "mobi", "asia", "vip", "cc", "tv", "fm", "gg", "so", "ws",
})

# ---- grey paths -----------------------------------------------------------
# Artifacts duplicate their source; counting them would report the same hit
# twice (a built bundle and the file it was built from) and would let a
# vendored dependency speak for the repo.
_ARTIFACT_DIR_PARTS = frozenset({
    "vendored", "vendor", "third_party", "third-party", "node_modules",
    "dist", "build", "out",
})
# Examples and fixtures are grey: they exercise the repo, but a hit there is
# a question for a human, not a verdict.
_GREY_DIR_PARTS = frozenset({"fixtures", "testdata", "examples", "example",
                             "samples", "demo", "bench"})
_GREY_FILE_MARKERS = ("_test.go", ".spec.", ".test.", "test_", "_test.",
                      "_spec.", ".min.js")


@dataclass(frozen=True)
class LintResult:
    verdict: str                     # RED | YELLOW | GREY | GREEN
    code_hosts: Tuple[str, ...] = ()      # C(R), after normalization
    declared_hosts: Tuple[str, ...] = ()  # D(R) literal+alias
    missing_hosts: Tuple[str, ...] = ()   # RED evidence
    stale_hosts: Tuple[str, ...] = ()     # YELLOW evidence
    excluded: Tuple[Tuple[str, str], ...] = ()  # (host, reason)
    grey_files: Tuple[str, ...] = ()      # why GREY / partial grey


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
    """eTLD+1 for double-key comparison, using egress's suffix table."""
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
    """Drop markdown link targets and inline code spans.

    A host inside `](https://github.com/...)` is a reference; a host inside
    backticks is an API identifier. Only prose hosts are declarations.
    """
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


def _declared(root: Path) -> Tuple[Set[str], Set[str]]:
    """Return (all hosts named, hosts named in a declaration sentence).

    SKILL.md is authoritative; README is secondary. Declaration sentences are
    the units that already carry outbound intent in egress's disclosure model,
    so links and badges do not become "declarations" just by being hosts.
    """
    authoritative = []
    secondary = []
    for name in ("SKILL.md", "skill.md"):
        p = root / name
        if p.exists():
            authoritative.extend(p.read_text(encoding="utf-8", errors="replace").splitlines())
    for name in ("README.md", "readme.md", "README.MD"):
        p = root / name
        if p.exists():
            secondary.extend(p.read_text(encoding="utf-8", errors="replace").splitlines())
    any_hosts: Set[str] = set()
    declared_hosts: Set[str] = set()
    in_net_section = False
    for line in authoritative + secondary:
        low = line.strip()
        if low.startswith("#"):
            in_net_section = bool(egress._DISCLOSURE_HEADING.search(line))
        hosts = _hosts_in(line)
        any_hosts |= hosts
        outbound = bool(egress._INTENT_VERB.search(line))
        if hosts and (outbound or in_net_section):
            declared_hosts |= hosts
    for phrase, host, _sample in ALIASES:
        joined = "\n".join(authoritative + secondary).lower()
        if phrase in joined:
            any_hosts.add(host)
            declared_hosts.add(host)
    return any_hosts, declared_hosts


def _path_kind(rel: str) -> str:
    """Return 'artifact', 'grey' or 'source' for one repo-relative path."""
    parts = rel.replace("\\", "/").split("/")
    if any(p in _ARTIFACT_DIR_PARTS for p in parts[:-1]):
        return "artifact"
    if any(p in _GREY_DIR_PARTS for p in parts[:-1]):
        return "grey"
    base = parts[-1].lower()
    if any(marker in base for marker in _GREY_FILE_MARKERS):
        return "grey"
    return "source"


def lint_repo(root: Path) -> LintResult:
    """Classify one repository: RED / YELLOW / GREY / GREEN."""
    root = Path(root)
    result = egress.scan_egress(root)
    code: Set[str] = set()
    excluded: List[Tuple[str, str]] = []
    grey_hits: List[str] = []
    real_hits = 0
    for f in result.findings:
        if not f.host:
            continue
        host = egress._normalize_host(f.host)
        reason = exclusion_reason(host)
        if reason:
            excluded.append((host, reason))
            continue
        if _path_kind(f.file) == "artifact":
            continue
        if _path_kind(f.file) == "grey":
            grey_hits.append(f.file)
            continue
        real_hits += 1
        code.add(host)

    any_hosts, declared_hosts = _declared(root)

    def disclosed(host: str) -> bool:
        for d in any_hosts:
            if _same_host(host, d) or _registrable(host) == _registrable(d):
                return True
        return False

    missing = tuple(sorted(h for h in code if not disclosed(h)))
    stale = tuple(sorted(h for h in declared_hosts
                         if not any(_same_host(h, c) or _registrable(h) == _registrable(c)
                                    for c in code)))

    if missing:
        verdict = "RED"
    elif stale:
        verdict = "YELLOW"
    elif grey_hits and real_hits == 0:
        verdict = "GREY"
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
    )
