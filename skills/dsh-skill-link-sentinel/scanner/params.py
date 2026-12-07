"""Three-layer parameter tables plus the per-URL classifier.

Layer 1 ATTRIBUTION: utm_*, gclid/fbclid/msclkid/ttclid.
    -> metrics only. Never a finding on their own.
Layer 2 COMMISSION: strong affiliate/commission parameter names.
    -> a hit alone is enough to raise a finding.
Layer 3 CONTEXT: ref/source/via/spm/clickid/from/partner/ref_id ...
    -> metrics by default; only upgraded with evidence (value hit, or
       co-presence with a commission hit / L2 domain hit on the same URL).

Evidence power = name strength x value evidence.
A weak name NEVER produces a finding by itself.
"""
from __future__ import annotations

import re
from typing import Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, urlsplit

from .models import EvidenceStrength, Param, ParamClass

# --- layer 1: attribution ---------------------------------------------------
_ATTRIBUTION_PREFIX = ("utm_",)
_ATTRIBUTION_EXACT = frozenset(
    {
        "gclid", "gclsrc", "dclid", "fbclid", "msclkid", "ttclid",
        "twclid", "yclid", "wbraid", "gbraid", "igshid", "li_fat_id",
        "epik", "s_kwcid", "ef_id",
    }
)

# --- layer 2: commission ----------------------------------------------------
_COMMISSION_EXACT = frozenset(
    {
        "aff", "aff_id", "affid", "affcode", "aff_code",
        "affiliate", "affiliate_id", "affiliateid", "affiliate_code",
        "partner_id", "partnerid",
        "referral", "referral_code", "referral_id",
        "invite", "invite_code", "invite_code_id",
        "ref_id", "subid", "sub_id", "clickref", "irclickid", "zanpid",
        "tag", "ascsubtag", "linkcode", "camp", "campid", "mkcid",
    }
)
_COMMISSION_PREFIX = (
    "aff", "affiliate", "partner", "referral", "invite",
    "irclick", "ascsub", "mkcli",
)

# --- layer 3: context -------------------------------------------------------
_CONTEXT_EXACT = frozenset(
    {
        "ref", "referrer", "source", "src", "via", "from", "partner",
        "spm", "clickid", "click_id", "cid", "pid", "sid", "uid",
        "share", "sharefrom", "share_from", "channel", "medium",
    }
)
_CONTEXT_PREFIX = ("spm", "share")

_NUMERIC_ID = re.compile(r"^\d{5,12}$")

# value patterns that lift a context param on their own
_AFFILIATE_VALUE_PATTERNS = (
    re.compile(r"(?i)amazonassociates|amzn\.to|amazon\.(com|co\.uk|de|co\.jp)"),
    re.compile(r"(?i)awin1?\.com|awinmid|awinaffid"),
    re.compile(r"(?i)linksynergy\.com|click\.linksynergy"),
    re.compile(r"(?i)cj\.com|cjaffiliate|anrdoezrs|dpbolvw|jdoqocy|kqzyfj|tkqlhce"),
    re.compile(r"(?i)shareasale\.com|shareasale"),
    re.compile(r"(?i)impact\.com|impactradius|prf\.hn"),
    re.compile(r"(?i)tradedoubler|tradedoubler\.com"),
    re.compile(r"(?i)rakuten|linksynergy|admitad|admitad\.com"),
    re.compile(r"(?i)partner\.googleadservices|gclid=.*aff"),
    re.compile(r"(?i)affiliate|aff_id|affid|partner_id|referral_code|invite_code"),
)


def _split_values(raw_query: str) -> List[Tuple[str, str]]:
    """parse_qsl with keep_blank_values and *all* duplicates preserved."""
    if not raw_query:
        return []
    return [(k, v) for k, v in parse_qsl(raw_query, keep_blank_values=True)]


def match_prefix_boundary(name: str, prefix: str) -> bool:
    """`affiliate_id` hits prefix `affiliate`; `affiliatexyz` does not.

    A prefix that already ends in a separator (`utm_`) needs no further
    boundary: the separator *is* the boundary, so `utm_source` matches.
    """
    if name == prefix:
        return True
    if not name.startswith(prefix):
        return False
    if prefix.endswith(("_", "-")):
        return True
    rest = name[len(prefix):]
    return rest[0] in "_-" if rest else True


def _value_hits_affiliate(value: str) -> bool:
    if not value:
        return False
    return any(p.search(value) for p in _AFFILIATE_VALUE_PATTERNS)


def classify_one(name: str, value: str) -> Optional[Param]:
    """Classify a single (name, value) pair. Returns None for unrelated params."""
    k = name.strip().lower()
    if not k:
        return None

    # layer 1
    if k in _ATTRIBUTION_EXACT:
        return Param(name=name, value=value, param_class=ParamClass.ATTRIBUTION,
                     strength=EvidenceStrength.EXACT, matched_rule=k, layer=1)
    for p in _ATTRIBUTION_PREFIX:
        if match_prefix_boundary(k, p):
            return Param(name=name, value=value, param_class=ParamClass.ATTRIBUTION,
                         strength=EvidenceStrength.EXACT, matched_rule=p + "*", layer=1)

    # layer 2
    if k in _COMMISSION_EXACT:
        return Param(name=name, value=value, param_class=ParamClass.COMMISSION,
                     strength=EvidenceStrength.EXACT, matched_rule=k, layer=2)
    for p in _COMMISSION_PREFIX:
        if match_prefix_boundary(k, p) and k not in _CONTEXT_EXACT:
            return Param(name=name, value=value, param_class=ParamClass.COMMISSION,
                         strength=EvidenceStrength.PREFIX, matched_rule=p + "*", layer=2)

    # layer 3
    if k in _CONTEXT_EXACT:
        strength = EvidenceStrength.EXACT
        if value and _value_hits_affiliate(value):
            strength = EvidenceStrength.VALUE
        return Param(name=name, value=value, param_class=ParamClass.CONTEXT,
                     strength=strength, matched_rule=k, layer=3)
    for p in _CONTEXT_PREFIX:
        if match_prefix_boundary(k, p):
            strength = EvidenceStrength.PREFIX
            if value and _value_hits_affiliate(value):
                strength = EvidenceStrength.VALUE
            return Param(name=name, value=value, param_class=ParamClass.CONTEXT,
                         strength=strength, matched_rule=p + "*", layer=3)

    return None


def classify_pairs(pairs: Iterable[Tuple[str, str]]) -> Tuple[Param, ...]:
    out: List[Param] = []
    for name, value in pairs:
        p = classify_one(name, value)
        if p is not None:
            out.append(p)
    return tuple(out)


def classify_params(url: str) -> Tuple[Param, ...]:
    """Classify every query parameter of `url`, preserving duplicates."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ()
    return classify_pairs(_split_values(parts.query))


def split_url(url: str) -> Tuple[str, str, str]:
    """Return (host_lower, path, query) tolerating malformed URLs."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "", "", ""
    host = (parts.hostname or "").lower()
    return host, parts.path or "", parts.query or ""


def is_numeric_id(value: str) -> bool:
    return bool(_NUMERIC_ID.match(value or ""))


def value_hits_affiliate(value: str) -> bool:
    return _value_hits_affiliate(value)
