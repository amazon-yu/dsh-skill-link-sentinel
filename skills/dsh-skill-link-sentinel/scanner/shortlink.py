"""Short-link tier decision, priority queue, SSRF pre-check and resolution.

This module never creates a finding. It only answers, for one URL:
  * is this a short-link candidate worth spending a request on?
  * at which tier (L1 generic / L2 affiliate / L3 morphology-only)?
  * what did it resolve to (bounded, offline-safe, SSRF-guarded, IP-pinned)?

Tier drives severity + confidence ONLY. Disposition is always decided later
by the grade x severity matrix in rules.py, so a tier can never bypass the
matrix and downgrade a real finding (the "exit-code bypass" failure mode).
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlsplit

from .models import Param, ParamClass, Tier
from .params import classify_params, split_url

# --- L1: generic shorteners -------------------------------------------------
L1_HOSTS = frozenset(
    {
        "bit.ly", "bitly.com", "t.co", "tinyurl.com", "goo.gl", "ow.ly",
        "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
        "tiny.cc", "lnkd.in", "trib.al", "s.id", "rb.gy", "v.gd",
        "shorte.st", "adf.ly", "bl.ink", "clck.ru", "u.to", "t.ly",
        "short.io", "snip.ly", "x.co", "prettylinkpro.com",
    }
)

# --- L2: affiliate / monetised shorteners -----------------------------------
L2_HOSTS = frozenset(
    {
        "amzn.to", "amzn.eu", "amzn.asia", "a.co",
        "rstyle.me", "rewardstyle.com", "ltk.link", "liketk.it",
        "shopmy.us", "shop-links.co", "howl.me", "go.shopmy.us",
        "skims.link", "sovrn.co", "viglink.com", "redirect.viglink.com",
        "go.redirectingat.com", "sjv.io", "linksynergy.com",
        "click.linksynergy.com", "prf.hn", "impact.com",
        "awin1.com", "zenaps.com", "tradedoubler.com", "clk.tradedoubler.com",
        "admitad.com", "goadv.com", "ali.pub", "s.click.taobao.com",
        "s.click.aliexpress.com", "u.jd.com", "union-click.jd.com",
        "p.pinduoduo.com", "c.pinduoduo.com", "quan.suning.com",
        "sugs.suning.com", "ule.com", "go.skimresources.com",
        "www.awin1.com", "tidd.ly", "tiddly.me", "po.st",
        "pxf.io", "glnk.io", "go2cloud.org", "offerlink.net",
    }
)

_TRACK_SUBDOMAIN = (
    "track", "tracking", "click", "clicks", "go", "goto", "redir",
    "redirect", "link", "links", "out", "ref", "t", "r", "l",
)
_TRACK_SUBDOMAIN_LABEL = frozenset(_TRACK_SUBDOMAIN)

_SHORT_PATH = 3          # max path segments for a "short path"
_TARGET_PARAMS = frozenset({
    "url", "u", "to", "target", "dest", "destination", "redirect", "link", "goto", "next",
})

_PRIVATE_NETS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
        "169.254.0.0/16", "0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24",
        "198.18.0.0/15", "::1/128", "fc00::/7", "fe80::/10",
    )
)

_PRIORITY_BRAND_HINTS = (
    "amazon", "awin", "cj", "impact", "rakuten", "shareasale", "aliexpress",
    "taobao", "jd", "pinduoduo", "suning", "affiliate",
)
_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")

SAFE_PORTS = frozenset({80, 443, 8080, 8443})


def _l2_sha256(hosts) -> str:
    """sha256 of a host list, per ``sha256_scope``: sorted lowercase, one per line, trailing newline."""
    canon = "\n".join(
        sorted({h.strip().lower() for h in hosts if isinstance(h, str) and h.strip()})
    ) + "\n"
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def _builtin_l2_disk_path() -> Path:
    return Path(__file__).resolve().parent.parent / "data" / "l2_hosts.json"


def load_l2_hosts(path: Optional[Path] = None) -> Tuple[frozenset, Dict[str, str]]:
    """Load the L2 host table.

    ``L2_HOSTS`` (code) is authoritative, not ``data/l2_hosts.json``. The tool
    must run with no data file at all — a skill directory can be copied without
    ``data/`` — so the built-in frozenset can never depend on disk IO.

    The JSON file is a *mirror*, and a mirror that is never read rots. When it
    is present it is parsed and compared with the code table; a mismatch is
    reported as ``meta["drift"]`` (stderr warning, never an exit-code change,
    because the built-in table is still complete). Its ``sha256`` field is
    verified against the host list it ships with, so a hand-edited mirror that
    skipped ``render_l2_hosts.py`` reports ``meta["sha256_mismatch"]`` rather
    than quietly disagreeing with its own checksum. Regenerate the mirror with
    ``scripts/render_l2_hosts.py`` after editing the code table.

    ``--l2-hosts`` keeps its own contract: merge-only over the built-in table,
    and an unreadable/malformed file is a hard error (exit 3).
    """
    hosts = set(L2_HOSTS)
    meta: Dict[str, str] = {"version": "builtin", "source": "builtin"}
    if path is None:
        disk = _builtin_l2_disk_path()
        if disk.is_file():
            try:
                data = json.loads(disk.read_text(encoding="utf-8"))
                disk_hosts = {
                    h.strip().lower() for h in data.get("hosts", [])
                    if isinstance(h, str) and h.strip()
                }
                meta["version"] = str(data.get("version", "unknown"))
                meta["source"] = str(data.get("source", "builtin"))
                if disk_hosts != set(L2_HOSTS):
                    meta["drift"] = (
                        f"{disk.name} has drifted from the built-in table "
                        f"(disk-only={sorted(disk_hosts - set(L2_HOSTS))}, "
                        f"code-only={sorted(set(L2_HOSTS) - disk_hosts)}); the built-in "
                        f"table wins — regenerate with scripts/render_l2_hosts.py"
                    )
                expected_sha = str(data.get("sha256", "")).strip().lower()
                if expected_sha:
                    actual_sha = _l2_sha256(disk_hosts)
                    if actual_sha != expected_sha:
                        meta["sha256_mismatch"] = (
                            f"{disk.name} sha256 does not match its own hosts list "
                            f"(recorded={expected_sha[:12]}…, actual={actual_sha[:12]}…); "
                            f"the mirror was hand-edited — regenerate with "
                            f"scripts/render_l2_hosts.py"
                        )
            except (OSError, ValueError):
                meta["drift"] = f"{disk.name} is unreadable; the built-in table is used"
        return frozenset(hosts), meta
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        meta["error"] = f"cannot read {path}: {exc}"
        return frozenset(hosts), meta
    except ValueError as exc:
        meta["error"] = f"not valid JSON ({path}): {exc}"
        return frozenset(hosts), meta
    if not isinstance(data, dict):
        meta["error"] = f"{path}: top level must be a JSON object, got {type(data).__name__}"
        return frozenset(hosts), meta
    raw_hosts = data.get("hosts", [])
    if not isinstance(raw_hosts, list):
        meta["error"] = f'{path}: "hosts" must be a JSON array'
        return frozenset(hosts), meta
    for h in raw_hosts:
        if isinstance(h, str) and h.strip():
            hosts.add(h.strip().lower())
    meta = {
        "version": str(data.get("version", "unknown")),
        "source": str(data.get("source", str(path))),
        "sha256": str(data.get("sha256", "")),
        "external_count": str(sum(
            1 for h in raw_hosts
            if isinstance(h, str) and h.strip() and h.strip().lower() not in L2_HOSTS
        )),
    }
    expected_sha = meta["sha256"].strip().lower()
    if expected_sha:
        actual_sha = _l2_sha256(raw_hosts)
        if actual_sha != expected_sha:
            meta["sha256_mismatch"] = (
                f"{path} sha256 does not match its own hosts list "
                f"(recorded={expected_sha[:12]}…, actual={actual_sha[:12]}…)"
            )
    return frozenset(hosts), meta


def _is_numericish(value: str) -> bool:
    v = (value or "").strip()
    return v.isdigit() or (v.isalnum() and len(v) <= 12)


_STRONG_AFFILIATE_TOKENS = frozenset({"affiliate", "aff"})
_WEAK_AFFILIATE_TOKENS = frozenset({"track", "tracking", "click", "ref", "go", "link"})
_SHORT_SLUG_MIN = 3
_SHORT_SLUG_MAX = 12


def _non_tld_tokens(host: str) -> List[str]:
    labels = [lbl for lbl in host.lower().split(".") if lbl]
    if len(labels) < 2:
        return []
    tokens: List[str] = []
    for label in labels[:-1]:
        for tok in label.replace("_", "-").split("-"):
            if tok:
                tokens.append(tok)
    return tokens


def _host_is_affiliate_shaped(host: str) -> bool:
    """True only for strong affiliate tokens (`aff`, `affiliate`) or `partner`
    paired with a tracking/redirect token (`partner-track.net`).

    Single weak tokens (`go.microsoft.com`, `link.zhihu.com`, `track.apple.com`,
    `partner.microsoft.com`) and weak-only pairs (`go-link.io`) never auto-promote
    to L2; they go through the L3 gate instead.
    """
    tokens = set(_non_tld_tokens(host))
    if not tokens:
        return False
    if tokens & _STRONG_AFFILIATE_TOKENS:
        return True
    if "partner" in tokens and (tokens & _WEAK_AFFILIATE_TOKENS):
        return True
    return False


def _host_has_weak_redirect_token(host: str) -> bool:
    tokens = set(_non_tld_tokens(host))
    return bool(tokens & _WEAK_AFFILIATE_TOKENS)


def _is_short_slug(segments: Sequence[str]) -> bool:
    """A single `aBcDeF123`-style slug: the shape a shortener would mint."""
    if len(segments) != 1:
        return False
    slug = segments[0]
    if not (_SHORT_SLUG_MIN <= len(slug) <= _SHORT_SLUG_MAX):
        return False
    return any(ch.isdigit() for ch in slug) and any(ch.isalpha() for ch in slug)


def _has_target_param(path: str, query: str) -> bool:
    for name, _value in parse_qsl(query or "", keep_blank_values=True):
        if name.lower() in _TARGET_PARAMS:
            return True
    return False


def _has_brand_token(text: str) -> bool:
    tokens = {t for t in _TOKEN_SPLIT.split((text or "").lower()) if t}
    return bool(tokens & set(_PRIORITY_BRAND_HINTS))


def decide_tier(
    host: str,
    path: str,
    params: Sequence[Param] = (),
    *,
    l2_hosts: Sequence[str] = (),
    query: str = "",
) -> Optional[Tier]:
    """Return the candidate tier, or None when this URL is not short-link shaped."""
    h = (host or "").lower().split(":")[0]
    p = path or ""
    if not h:
        return None

    if h in L2_HOSTS or h in set(l2_hosts):
        return Tier.L2

    strong = any(prm.param_class is ParamClass.COMMISSION for prm in params)
    if h in L1_HOSTS:
        return Tier.L2 if strong else Tier.L1

    labels = h.split(".")
    sub = labels[0] if len(labels) >= 3 else ""
    segments = [s for s in p.strip("/").split("/") if s]
    idy = [v for _n, v in parse_qsl(query or "", keep_blank_values=True) if _is_numericish(v)]

    host_shaped = _host_is_affiliate_shaped(h)
    weak_host = _host_has_weak_redirect_token(h)
    slug_shaped = _is_short_slug(segments)

    morph = (
        host_shaped
        or weak_host
        or (sub in _TRACK_SUBDOMAIN_LABEL and len(labels) >= 3)
        or (1 <= len(segments) <= _SHORT_PATH and len(idy) >= 2)
        or slug_shaped
    )
    if not morph:
        return None

    if host_shaped:
        return Tier.L2

    slug = "/".join(segments).lower()
    if slug_shaped:
        return Tier.L3
    if _has_target_param(p, query):
        return Tier.L3
    if _has_brand_token(slug) or _has_brand_token(h):
        return Tier.L3
    return None


def priority_score(
    host: str,
    path: str,
    params: Sequence[Param],
    *,
    signal_context: str = "",
    source_is_skill_md: bool = False,
    repeated: int = 1,
) -> Tuple[int, ...]:
    """Higher tuple sorts first. Deterministic: no sets, no id(), no dict order."""
    score: List[int] = [0, 0, 0, 0]
    if _has_brand_token(path) or _has_brand_token(host):
        score[0] = 1
    if any(p.param_class.value == "commission" for p in params):
        score[1] = 1
    if source_is_skill_md:
        score[2] = 1
    if repeated > 1:
        score[3] = 1
    return (-sum(score), -score[0], -score[1], (host or "") + (path or ""))


@dataclass(frozen=True)
class Budget:
    max_requests: int = 60
    per_host: int = 4
    remaining: int = 60

    def spend(self, host: str, used: Dict[str, int]) -> Tuple[bool, "Budget"]:
        if self.remaining <= 0:
            return False, self
        if used.get(host, 0) >= self.per_host:
            return False, self
        return True, Budget(max_requests=self.max_requests, per_host=self.per_host,
                            remaining=self.remaining - 1)


def build_queue(items: Sequence[Tuple[Tuple[int, ...], object]]) -> List[object]:
    """Stable, total ordering: priority tuple then the item's own string key."""
    return [obj for _k, obj in sorted(items, key=lambda t: (t[0], str(t[1])))]


def _ip_is_blocked(ip: ipaddress._BaseAddress) -> bool:
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None and _ip_is_blocked(mapped):
        return True
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
        return True
    for net in _PRIVATE_NETS:
        if ip.version == net.version and ip in net:
            return True
    return False


def _resolve_all_ips(host: str) -> Tuple[List[ipaddress._BaseAddress], str]:
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, OSError) as exc:
        return [], f"resolve_error:{type(exc).__name__}"
    ips: List[ipaddress._BaseAddress] = []
    seen: set = set()
    for info in infos:
        raw = info[4][0]
        try:
            ip = ipaddress.ip_address(raw.split("%", 1)[0])
        except ValueError:
            continue
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)
    if not ips:
        return [], "resolve_empty"
    return ips, "ok"


def _ssrf_check_and_pin(url: str) -> Tuple[bool, str, Optional[str]]:
    """Validate URL + ALL resolved DNS IPs; return (allowed, reason, pinned_ip)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return False, "malformed_url", None
    if parts.scheme not in ("http", "https"):
        return False, "scheme_not_allowed", None
    host = (parts.hostname or "").strip()
    if not host:
        return False, "empty_host", None
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return False, "malformed_port", None
    if port not in SAFE_PORTS:
        return False, f"port_not_allowed:{port}", None
    if host.lower() in ("localhost",):
        return False, "blocked_private_address", None
    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        ips, status = _resolve_all_ips(host)
        if not ips:
            return False, status, None
        if any(_ip_is_blocked(ip) for ip in ips):
            return False, "blocked_private_address", None
        return True, "ok", str(ips[0])
    if _ip_is_blocked(literal_ip):
        return False, "blocked_private_address", None
    return True, "ok", str(literal_ip)


def ssrf_precheck(url: str) -> Tuple[bool, str]:
    """True = allowed to fetch. Blocks private/loopback/link-local targets across all DNS records."""
    ok, reason, _pinned = _ssrf_check_and_pin(url)
    return ok, reason


def ssrf_precheck_pinned(url: str) -> Tuple[bool, str, Optional[str]]:
    """Same check, but also returns the IP the connection must be pinned to.

    The batch driver calls this once per candidate and hands the triple to
    ``resolve_shortlink`` so the URL is not resolved twice: the first DNS query
    decides safety, and the same pinned IP is what the socket actually
    connects to (no window for a second answer to differ).
    """
    return _ssrf_check_and_pin(url)


def unwrap_nested(url: str) -> List[str]:
    """`?u=`/`?url=`/`?to=`/`?target=` exactly ONE level, never recursive."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return []
    out: List[str] = []
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        if name.lower() in _TARGET_PARAMS:
            v = value.strip()
            if v.lower().startswith(("http://", "https://")) and v not in out:
                out.append(v)
    return out


def nested_hit(url: str, l2_hosts: Sequence[str] = ()) -> Tuple[bool, Optional[str], Tuple[Param, ...]]:
    """Check an unwrapped inner URL for an L2 host or a commission parameter."""
    for inner in unwrap_nested(url):
        host, path, query = split_url(inner)
        params = classify_params(inner)
        strong = tuple(p for p in params if p.param_class.value == "commission")
        tier = decide_tier(host, path, params, l2_hosts=l2_hosts, query=query)
        if tier is Tier.L2 or host in L2_HOSTS or host in set(l2_hosts) or strong:
            return True, inner, strong
    return False, None, ()


def _precheck_result(original_url: str, reason: str):
    """A refusal that never touched the network, typed by why it refused."""
    from .models import ResolveResult

    is_ssrf = reason == "blocked_private_address"
    return ResolveResult(
        original_url=original_url,
        status="ssrf_blocked" if is_ssrf else "precheck_blocked",
        ssrf_blocked=is_ssrf,
        precheck_reason=reason,
    )


def _make_pinned_handlers(pinned_ip: str, sni_host: str):
    """Build HTTP/HTTPS handlers that connect directly to ``pinned_ip`` while
    preserving ``Host`` header and TLS SNI / certificate hostname verification
    against ``sni_host`` (eliminating DNS rebinding between precheck and connect)."""
    import urllib.request

    class _PinnedHTTPConn(http.client.HTTPConnection):
        def connect(self) -> None:
            self.sock = socket.create_connection(
                (pinned_ip, self.port), self.timeout, self.source_address
            )

    class _PinnedHTTPSConn(http.client.HTTPSConnection):
        def connect(self) -> None:
            raw = socket.create_connection(
                (pinned_ip, self.port), self.timeout, self.source_address
            )
            ctx = self._context or ssl.create_default_context()
            self.sock = ctx.wrap_socket(raw, server_hostname=sni_host)

    class _PinnedHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(_PinnedHTTPConn, req)

    class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(_PinnedHTTPSConn, req)

    # Disable urllib's environment-derived proxy handler. A proxy rewrites
    # req.host before HTTPHandler opens the socket, which would make the
    # pinned connection target ambiguous and defeat the direct-IP guarantee.
    return urllib.request.ProxyHandler({}), _PinnedHTTPHandler(), _PinnedHTTPSHandler()


def resolve_shortlink(
    url: str,
    *,
    budget: Budget,
    used: Dict[str, int],
    max_redirects: int = 1,
    allow_follow: bool = False,
    l2_hosts: Sequence[str] = (),
    timeout: float = 5.0,
    precheck: Optional[Tuple[bool, str, Optional[str]]] = None,
) -> Tuple[object, Budget]:
    """Bounded hop-by-hop resolution with per-hop SSRF IP-pinning and per-hop budget accounting.

    ``precheck`` lets the caller reuse an already-computed
    ``(allowed, reason, pinned_ip)`` triple instead of resolving the hostname a
    second time. Redirect hops always re-check themselves.
    """
    from .models import ResolveResult

    host, _path, _query = split_url(url)
    if precheck is None:
        allowed, reason, pinned_ip = _ssrf_check_and_pin(url)
    else:
        allowed, reason, pinned_ip = precheck
    if not allowed:
        return _precheck_result(url, reason), budget

    ok, budget = budget.spend(host, used)
    if not ok:
        return ResolveResult(original_url=url, status="budget_skipped"), budget
    used[host] = used.get(host, 0) + 1

    if not allow_follow:
        return ResolveResult(original_url=url, status="unresolved", hops=0), budget

    import urllib.error
    import urllib.request
    from urllib.parse import urljoin

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    l2_set = L2_HOSTS | set(l2_hosts)
    current = url
    cur_host = host
    cur_ip = pinned_ip
    hops = 0
    while True:
        if hops > 0:
            allowed, reason, cur_ip = _ssrf_check_and_pin(current)
            if not allowed:
                return _precheck_result(url, reason), budget
            ok, budget = budget.spend(cur_host, used)
            if not ok:
                return ResolveResult(original_url=url, final_url=current,
                                     status="budget_skipped", hops=hops), budget
            used[cur_host] = used.get(cur_host, 0) + 1

        handlers = (*_make_pinned_handlers(cur_ip or cur_host, cur_host), _NoRedirect)
        opener = urllib.request.build_opener(*handlers)
        try:
            req = urllib.request.Request(
                current, method="HEAD",
                headers={"User-Agent": "dsh-skill-link-sentinel/1.1"},
            )
            with opener.open(req, timeout=timeout) as resp:  # noqa: S310
                landed = resp.geturl() or current
                if hops == 0 and landed == current:
                    # First hop answered 2xx without redirecting, so nothing
                    # ever revealed the destination: with redirects disabled,
                    # geturl() just echoes the URL we asked for. Treating "no
                    # exception raised" as "arrived" let a short link that does
                    # not redirect pass as `resolved`, which clears it out of
                    # the unresolved count and can end the scan `clean` with
                    # the destination never seen.
                    # Only the first hop: after a manual redirect follow,
                    # geturl() == current is the normal, correct arrival.
                    return ResolveResult(original_url=url, status="unresolved",
                                         hops=hops), budget
                return ResolveResult(original_url=url, final_url=landed,
                                     status="resolved", hops=hops), budget
        except urllib.error.HTTPError as exc:
            location = exc.headers.get("Location") if exc.headers else None
            if exc.code not in (301, 302, 303, 307, 308) or not location:
                return ResolveResult(original_url=url, status="unresolved",
                                     hops=hops), budget
            nxt = urljoin(current, location.strip())
            hops += 1
            if hops > max_redirects:
                # The chain was cut before this hop was ever requested, so its
                # target is unverified. Reporting it as `resolved` wrote a
                # destination into shortlink_resolved_to that nothing fetched;
                # fail closed instead and let the unresolved count speak.
                return ResolveResult(original_url=url, final_url=nxt,
                                     status="unresolved", hops=hops), budget
            current = nxt
            cur_host, _np, _nq = split_url(nxt)
        except (urllib.error.URLError, OSError, ValueError):
            return ResolveResult(original_url=url, status="unresolved", hops=hops), budget


def resolve_shortlinks_batch(
    signals: Sequence[object],
    *,
    max_requests: int,
    per_host: int,
    l2_hosts: Sequence[str],
    allow_follow: bool = True,
    resolve_fn=resolve_shortlink,
) -> Tuple[Dict[int, object], object]:
    """Pass 2 (driver): prioritize L2 > L3 > L1 candidates, enforce budgets/SSRF, and resolve."""
    from collections import Counter
    from .models import NetworkMetrics, ResolveResult

    net = NetworkMetrics()
    resolved_map: Dict[int, object] = {}
    candidates = [s for s in signals if s.tier in (Tier.L1, Tier.L2, Tier.L3)]
    if not allow_follow or not candidates:
        return resolved_map, net

    is_skill_md = {id(s): s.source_file.endswith("SKILL.md") for s in candidates}
    repeated: Counter = Counter((s.host, s.path) for s in candidates)

    def _tier_rank(sig) -> int:
        if sig.tier is Tier.L2:
            return 0
        return 1 if sig.tier is Tier.L3 else 2

    queue = build_queue([
        (
            (_tier_rank(s),)
            + priority_score(
                s.host, s.path, s.params,
                source_is_skill_md=is_skill_md[id(s)],
                repeated=repeated[(s.host, s.path)],
            ),
            (i, s),
        )
        for i, s in enumerate(candidates)
    ])
    budget = Budget(max_requests=max_requests, per_host=per_host, remaining=max_requests)
    used: Dict[str, int] = {}
    for item in queue:
        sig = item[-1]
        if budget.remaining <= 0:
            if sig.tier is Tier.L2:
                net.budget_exhausted_high_priority += 1
            else:
                net.budget_exhausted_low_priority += 1
            resolved_map[id(sig)] = ResolveResult(original_url=sig.url, status="budget_exhausted")
            continue
        pre = ssrf_precheck_pinned(sig.url)
        if not pre[0]:
            reason = pre[1]
            is_ssrf = reason == "blocked_private_address"
            if is_ssrf:
                net.ssrf_blocked_count += 1
            else:
                net.precheck_blocked_count += 1
            resolved_map[id(sig)] = _precheck_result(sig.url, reason)
            continue
        net.shortlink_attempted += 1
        res, budget = resolve_fn(
            sig.url, budget=budget, used=used, allow_follow=allow_follow,
            l2_hosts=l2_hosts, precheck=pre,
        )
        if res.status == "resolved":
            net.shortlink_resolved += 1
        elif res.status == "budget_skipped":
            # Per-host budget ran out, not the global one. Counted separately:
            # it is a coverage gap the caller can close with --per-host, not an
            # incomplete audit (which is what budget_exhausted_* means).
            net.per_host_skipped += 1
        else:
            net.shortlink_unresolved_count += 1
        net.chain_capped += int(res.hops > 1)
        resolved_map[id(sig)] = res
    return resolved_map, net
