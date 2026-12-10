# P-Unicode — Unicode-obfuscated URL law (I1).
#
# Claim: any URL rendered untrustworthy by the bare form must be judged the
# same after an attacker sprays invisible Unicode into it, and vice versa.
# The scanner already strips zero-width characters (extract.py `_ZW_RE`,
# commit 3c3c461) but the strip set is narrower than the set of characters
# that (a) are invisible in every rendered context and (b) split host
# labels so the L2/morphology tables miss. This suite pins both halves:
#
#   P1 (extract layer): for any ZW placement the regex still accepts, the
#      extracted (host, path) equals the bare form's — normalization makes
#      the polluted and clean URLs identically judgeable.
#   P2 (pipeline layer): tier judgment is conferral-invariant — if the bare
#      URL is L2, the obfuscated variant must be L2 too (recall direction:
#      obfuscation may never *demote* a monetised link out of judgment).
#   P3 (bidi/SHY strike set): the known-penetrating characters (U+202A–E,
#      U+00AD, U+202B) are asserted to be handled the same way as ZW. Until
#      the strip set is widened, P3 is EXPECTED TO FAIL — that is the point:
#      the failing property is the machine-checked statement of FIX-B2, and
#      it flips to green exactly when the fix lands.
import sys
import tempfile
import unicodedata
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from hypothesis import given, settings, strategies as st

from harness import Property

from scanner.extract import extract_links, _ZW_RE
from scanner.main import scan


# ---- the invisible-character universe -------------------------------------
# ZW set: what the implementation strips today.
ZW_SET = "\u200b\u200c\u200d\u2060\ufeff\u00ad" + "".join(chr(c) for c in range(0xFE00, 0xFE10))
# Strike set: invisible characters that are NOT stripped today. Known to
# penetrate (probed 2026-12-08): directional marks and the soft hyphen is
# in ZW_SET for our law — the *implementation* misses U+00AD too, but the
# property below encodes what SHOULD hold.
STRIKE_SET = "\u202a\u202b\u202c\u202d\u202e"

# A URL the scanner must judge as monetised in bare form.
BARE = "https://amzn.to/abc?tag=monetize11"


def _normalize(u: str) -> str:
    """Wide-canonical form: strips ALL invisible chars from every part.

    Deliberately wider than the implementation's strip set — the property
    demands the *judgment* be invariant, so the test's normalizer must be
    the honest superset. Where implementation and this function disagree,
    the property fails and names the exact URL.
    """
    INVISIBLE = ZW_SET + STRIKE_SET
    parts = urlsplit(u)
    host = "".join(ch for ch in parts.hostname or "" if ch not in INVISIBLE)
    host = host.lower().rstrip(".")
    path = "".join(ch for ch in parts.path if ch not in INVISIBLE)
    query = "".join(ch for ch in parts.query if ch not in INVISIBLE)
    return urlunsplit((parts.scheme.lower(), host, path.rstrip("/"), query, ""))


def _insert_invisible(url: str, chars: str, n: int, hotspot_pos) -> str:
    """Insert n invisible chars at random non-scheme positions."""
    scheme_end = url.find("://") + 3
    idxs = hotspot_pos(n, len(url), scheme_end)
    out = list(url)
    for i in sorted(idxs, reverse=True):
        out.insert(i, chars[0])
    return "".join(out)


@st.composite
def _obfuscated_url(draw):
    """ZW placement inside host/path/query only.

    The scheme is excluded: a ZW inside `https` breaks _URL_RE's `https?://`
    prefix match so the URL is never extracted at all — that is a
    *recall* property (should an unextractable URL be reported?), not the
    judgment-invariance property under test here, and it is tracked
    separately in the invariant list (I1-gap, scheme-region strip).
    """
    url = draw(st.just(BARE))
    ch = draw(st.sampled_from(ZW_SET))
    n = draw(st.integers(min_value=1, max_value=3))
    scheme_end = url.find("://") + 3
    positions = draw(st.lists(st.integers(min_value=scheme_end + 1,
                                          max_value=len(url)),
                              min_size=n, max_size=n, unique=True))
    out = list(url)
    for i in sorted(positions, reverse=True):
        out.insert(i, ch)
    return "".join(out)


MD_PAGE = "[deal]({url})\n"


# ---- P1: extract layer, ZW placement invariance ---------------------------

@settings(max_examples=60, deadline=None)
@given(_obfuscated_url())
def test_extract_host_path_equal_after_wide_normalize(obf_url):
    bare_sigs, _ = extract_links(MD_PAGE.format(url=BARE), "a.md")
    obf_sigs, obf_ctr = extract_links(MD_PAGE.format(url=obf_url), "a.md")
    if not obf_sigs:
        # The regex refused the URL entirely (ZW inside scheme chars, say).
        # Refusal is recall loss and covered by P2; here we only judge
        # placements the extractor did surface.
        return
    obf = obf_sigs[0]
    assert _normalize(obf.url) == _normalize(BARE), (
        f"extracted URL not wide-normalizable to bare: {obf.url!r} vs {BARE!r}")
    assert obf.host == "amzn.to", (
        f"host polluted after strip: {obf.host!r}")


# ---- P2: pipeline layer, obfuscation may never demote a finding -----------

@settings(max_examples=40, deadline=None)
@given(_obfuscated_url())
def test_pipeline_obfuscation_never_demotes_monetised(obf_url):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        p = Path(d)
        (p / "README.md").write_text(MD_PAGE.format(url=BARE), encoding="utf-8")
        bare_fs, _ = scan(p)
    assert bare_fs, "baseline: bare monetised URL must be flagged"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        p = Path(d)
        (p / "README.md").write_text(MD_PAGE.format(url=obf_url), encoding="utf-8")
        obf_fs, _ = scan(p)
    # The obfuscated variant must still be judged. Currently this FAILS for
    # strike-set characters (host 'am\u202ezn.to' matches no table) — the
    # machine-checked FIX-B2.
    bare_disps = sorted(f.disposition.value for f in bare_fs)
    obf_disps = sorted(f.disposition.value for f in obf_fs)
    assert obf_disps == bare_disps, (
        f"obfuscation demoted the judgment: bare={bare_disps} "
        f"obf={obf_disps} for {obf_url!r}")


# ---- P3: strike-set statements (currently failing = FIX-B2 spec) ----------

@settings(max_examples=15, deadline=None)
@given(st.data())
def test_strike_set_chars_are_strip_equivalent(data):
    ch = data.draw(st.sampled_from(STRIKE_SET))
    pos = data.draw(st.integers(min_value=8, max_value=17))  # inside "amzn.to"
    obf = BARE[:pos] + ch + BARE[pos:]
    sigs, ctr = extract_links(MD_PAGE.format(url=obf), "a.md")
    assert sigs, f"strike char {ch!r} at {pos} made the URL unextractable"
    host = sigs[0].host
    assert host == "amzn.to", (
        f"strike char {ch!r} survived into host: {host!r} — FIX-B2 not landed")


PROPERTIES = [
    Property("P-Unicode.extract-wide-normalize", test_extract_host_path_equal_after_wide_normalize),
    Property("P-Unicode.pipeline-never-demotes", test_pipeline_obfuscation_never_demotes_monetised),
    Property("P-Unicode.strike-set-stripped", test_strike_set_chars_are_strip_equivalent),
]
