"""Short-link tier decision, priority queue, SSRF pre-check and resolution.

This module never creates a finding. It only answers, for one URL:
  * is this a short-link candidate worth spending a request on?
  * at which tier (L1 generic / L2 affiliate / L3 morphology-only)?
  * what did it resolve to (bounded, offline-safe, SSRF-guarded)?

Tier drives severity + confidence ONLY. Disposition is always decided later
by the grade x severity matrix in rules.py, so a tier can never bypass the
matrix and downgrade a real finding (the "exit-code bypass" failure mode).
"""
from __future__ import annotations

import ipaddress
import json
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from .params import classify_params, split_url
from .models import Param, ParamClass, Tier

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
_TARGET_PARAMS = frozenset({"url", "u", "to", "target", "dest", "destination", "redirect", "link", "goto", "next"})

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
    "taobao", "jd", "pinduoduo", "suning", "affiliate", "partner", "ref",
)

SAFE_PORTS = frozenset({80, 443, 8080, 8443})


def load_l2_hosts(path: Optional[Path] = None) -> Tuple[frozenset, Dict[str, str]]:
    """Load an external L2 host list: {"version":..., "source":..., "hosts":[...]}.

    The returned hosts are always a UNION over the built-in table: an external
    file can only add hosts, never remove built-in ones. On an unreadable or
    malformed file the built-in table alone is returned and ``meta["error"]``
    names what went wrong, so the caller can surface it instead of silently
    scanning with fewer hosts than the user asked for.
    """
    hosts = set(L2_HOSTS)
    meta: Dict[str, str] = {"version": "builtin", "source": "builtin"}
    if path is None:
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
        meta["error"] = f"{path}: \"hosts\" must be a JSON array"
        return frozenset(hosts), meta
    for h in raw_hosts:
        if isinstance(h, str) and h.strip():
            hosts.add(h.strip().lower())
    meta = {
        "version": str(data.get("version", "unknown")),
        "source": str(data.get("source", str(path))),
        "sha256": str(data.get("sha256", "")),
        "external_count": str(sum(1 for h in raw_hosts if isinstance(h, str) and h.strip()
                                  and h.strip().lower() not in L2_HOSTS)),
    }
    return frozenset(hosts), meta


def _is_numericish(value: str) -> bool:
    v = (value or "").strip()
    return v.isdigit() or (v.isalnum() and len(v) <= 12)


_AFFILIATE_HOST_TOKENS = frozenset(
    {"partner", "affiliate", "aff", "track", "tracking", "click", "ref", "go", "link"}
)
_SHORT_SLUG_MIN = 3
_SHORT_SLUG_MAX = 12


def _host_is_affiliate_shaped(host: str) -> bool:
    """`partner-track.net` / `go-link.io`: a host built from affiliate words.

    This is morphology only. It never overrides an explicit L1 listing, and it
    is deliberately conservative: the token must be one of a small closed set
    and appear as its own label or as a `-`-separated word inside a label.
    """
    labels = [l for l in host.lower().split(".") if l]
    if len(labels) < 2:
        return False
    for label in labels[:-1]:  # the TLD-ish tail carries no signal
        for token in label.replace("_", "-").split("-"):
            if token and token in _AFFILIATE_HOST_TOKENS:
                return True
    return False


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

    # An L1 shortener carrying a commission parameter is still a monetised
    # hop: the tier records that, the grade x severity matrix still decides.
    strong = any(prm.param_class is ParamClass.COMMISSION for prm in params)
    if h in L1_HOSTS:
        return Tier.L2 if strong else Tier.L1

    # morphology: tracking subdomain OR short path with >=2 id-ish params
    labels = h.split(".")
    sub = labels[0] if len(labels) >= 3 else ""
    segments = [s for s in p.strip("/").split("/") if s]
    idy = [v for _n, v in parse_qsl(query or "", keep_blank_values=True) if _is_numericish(v)]

    host_shaped = _host_is_affiliate_shaped(h)
    slug_shaped = _is_short_slug(segments)

    morph = False
    if host_shaped:
        morph = True
    if sub in _TRACK_SUBDOMAIN_LABEL and len(labels) >= 3:
        morph = True
    elif 1 <= len(segments) <= _SHORT_PATH and len(idy) >= 2:
        morph = True
    elif slug_shaped:
        morph = True

    if not morph:
        return None

    # Affiliate-shaped hosts are recorded as L2 (they are monetised by
    # construction); everything else still needs the L3 gate below.
    if host_shaped:
        return Tier.L2

    # L3 gate: a bare /go/ prefix is NOT enough. Need an off-site target
    # parameter OR a slug that carries a brand/product hint, or a slug that is
    # itself id-shaped (what a shortener mints).
    slug = "/".join(segments).lower()
    if slug_shaped:
        return Tier.L3
    if _has_target_param(p, query):
        return Tier.L3
    if any(b in slug for b in _PRIORITY_BRAND_HINTS) or any(b in h for b in _PRIORITY_BRAND_HINTS):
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
    slug_host = ((path or "") + "/" + (host or "")).lower()
    if any(b in slug_host for b in _PRIORITY_BRAND_HINTS):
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


def _resolve_ip(host: str) -> Tuple[Optional[ipaddress._BaseAddress], str]:
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError, OSError) as exc:
        return None, f"resolve_error:{type(exc).__name__}"
    for info in infos:
        raw = info[4][0]
        try:
            ip = ipaddress.ip_address(raw.split("%", 1)[0])
        except ValueError:
            continue
        return ip, "ok"
    return None, "resolve_empty"


def ssrf_precheck(url: str) -> Tuple[bool, str]:
    """True = allowed to fetch. Blocks private/loopback/link-local targets."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return False, "malformed_url"
    if parts.scheme not in ("http", "https"):
        return False, "scheme_not_allowed"
    host = (parts.hostname or "").strip()
    if not host:
        return False, "empty_host"
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if port not in SAFE_PORTS:
        return False, f"port_not_allowed:{port}"
    if host.lower() in ("localhost",):
        return False, "blocked_private_address"
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip, status = _resolve_ip(host)
        if ip is None:
            return False, status
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
        return False, "blocked_private_address"
    for net in _PRIVATE_NETS:
        if ip.version == net.version and ip in net:
            return False, "blocked_private_address"
    return True, "ok"


def unwrap_nested(url: str) -> List[str]:
    """`?u=`/`?url=`/`?to=`/`?target=` exactly ONE level, never recursive."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return []
    out: List[str] = []
    for name, value in parse_qsl(parts.query, keep_blank_values=True):
        if name.lower() in ("u", "url", "to", "target", "dest", "destination", "redirect"):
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
        if host in L2_HOSTS or host in set(l2_hosts) or strong:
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


def resolve_shortlink(
    url: str,
    *,
    budget: Budget,
    used: Dict[str, int],
    max_redirects: int = 1,
    allow_follow: bool = False,
    l2_hosts: Sequence[str] = (),
    timeout: float = 5.0,
) -> Tuple[object, Budget]:
    """One-hop resolution with SSRF checks on *every* hop. Never raises."""
    from .models import ResolveResult

    host, path, query = split_url(url)
    allowed, reason = ssrf_precheck(url)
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
        # `urlopen` follows redirects internally before our loop can precheck
        # them (SSRF bypass to 169.254.169.254) and collapses hops into one URL.
        # Returning None surfaces every 3xx as an HTTPError we validate hop by hop.
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    l2_set = L2_HOSTS | set(l2_hosts)
    current = url
    hops = 0
    while True:
        allowed, reason = ssrf_precheck(current)
        if not allowed:
            return _precheck_result(url, reason), budget
        try:
            req = urllib.request.Request(
                current, method="HEAD",
                headers={"User-Agent": "dsh-skill-link-sentinel/1.0"})
            with opener.open(req, timeout=timeout) as resp:  # noqa: S310
                landed = resp.geturl() or current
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
                fh, _fp, _fq = split_url(nxt)
                if fh in l2_set:
                    return ResolveResult(original_url=url, final_url=nxt,
                                         status="resolved", hops=hops), budget
                # Still inside the shortener network — destination was never seen.
                return ResolveResult(original_url=url, final_url=nxt,
                                     status="unresolved", hops=hops), budget
            current = nxt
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
        ok, reason = ssrf_precheck(sig.url)
        if not ok:
            is_ssrf = reason == "blocked_private_address"
            if is_ssrf:
                net.ssrf_blocked_count += 1
            else:
                net.precheck_blocked_count += 1
            resolved_map[id(sig)] = _precheck_result(sig.url, reason)
            continue
        net.shortlink_attempted += 1
        res, budget = resolve_fn(
            sig.url, budget=budget, used=used, allow_follow=allow_follow, l2_hosts=l2_hosts
        )
        if res.status == "resolved":
            net.shortlink_resolved += 1
        else:
            net.shortlink_unresolved_count += 1
        net.chain_capped += int(res.hops > 1)
        resolved_map[id(sig)] = res
    return resolved_map, net
