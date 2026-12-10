"""Reference-closure tracing between documents inside a skill directory.

Positive edge rule (the one the spec needed and only stated negatively):

    An edge P -> Q exists when P's body text contains an explicit reference
    to Q as a path or link, AND Q resolves to an existing file.
    Accepted forms: markdown link `[x](path)`, inline code `path`,
    plain text relative path, and a frontmatter `references: [...]` entry.
    Anchors (`#section`) are ignored for edge identity.
    A directory-level listing ("see references/") does NOT create an edge:
    it only sets directory_listing_only.

Depth cap is 3 (SKILL.md -> ... -> source). Cycles are detected and stop
expansion, keeping the lowest provenance found in the cycle.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .models import LinkSignal, Provenance

_MD_LINK = re.compile(r"\[[^\]]*\]\(\s*([^)\s]+)\s*\)")
_INLINE_CODE = re.compile(r"`([^`\n]+)`")
_FRONTMATTER_REF = re.compile(r"(?im)^\s*references\s*:\s*\[([^\]]*)\]")
_PLAIN_PATH = re.compile(r"(?<![\w/`\[])((?:\.{0,2}/)?[\w./-]+\.md)(?![\w])")
_CLAUSE_SPLIT = re.compile(r"[，。；、,.;\n]|(?:^|\s)[-*+]\s")

_ADOPT_ZH = ("安装", "装好", "装上", "开通", "激活", "下载", "购买", "下单", "订阅", "注册", "使用", "接入", "配置", "启用")
_ADOPT_EN = re.compile(r"(?i)\b(install\w*|download|activate|purchase|buy|subscribe|sign\s*-?\s*up|signup|register|setup|set\s+up|configure|enable|use)\b")
_NEGATION = ("并非", "不是", "不要", "切勿", "禁止", "别", "勿", "仅作参考", "仅供参考", "转引", "转述")
_NEGATION_EN = re.compile(r"(?i)\b(not|never|do\s+not|don't|avoid|merely|only referenced)\b")


_MAX_DOC_BYTES = 2 * 1024 * 1024


def _read_text(path: Path) -> str:
    try:
        if path.stat().st_size > _MAX_DOC_BYTES:
            return ""
    except OSError:
        return ""
    for enc in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            return path.read_text(encoding=enc)
        except (UnicodeDecodeError, OSError):
            continue
    return ""


_RESOLVED_ROOTS: Dict[str, Path] = {}
_RESOLVED_DIRS: Dict[str, str] = {}


def _resolved_root(root: Path) -> Path:
    """Resolve the scan root once per process.

    ``Path.resolve()`` on Windows walks every path component through
    ``nt._getfinalpathname``; ``_norm`` resolved the same root for every
    reference, which was 88% of a small scan's wall time (cProfile).
    The root cannot change mid-scan, so the resolved form is cached.
    """
    key = str(root)
    hit = _RESOLVED_ROOTS.get(key)
    if hit is None:
        hit = root.resolve()
        _RESOLVED_ROOTS[key] = hit
    return hit


def _is_junction(path: str) -> bool:
    """True for Windows directory junctions (3.12+ exposes isjunction)."""
    probe = getattr(os.path, "isjunction", None)
    return bool(probe and probe(path))


def _resolve_leaf(p: Path) -> Path:
    """Resolve ``p`` without walking every component again.

    The parent chain is resolved once and cached; only the final component
    needs a link check. For a non-link leaf this is exactly
    ``p.resolve()``, because a canonical parent joined with a plain name is
    already canonical. A link leaf falls back to a full ``realpath``.
    Odd leaves ("", ".", "..") also take the exact path.
    """
    name = p.name
    if not name or name in (".", ".."):
        return p.resolve()
    parent = str(p.parent)
    rparent = _RESOLVED_DIRS.get(parent)
    if rparent is None:
        rparent = str(p.parent.resolve())
        _RESOLVED_DIRS[parent] = rparent
    joined = os.path.join(rparent, name)
    if os.path.islink(joined) or _is_junction(joined):
        return Path(os.path.realpath(joined))
    return Path(joined)


def _norm(root: Path, rel: str) -> str:
    p = _resolve_leaf(root / rel)
    try:
        return p.relative_to(_resolved_root(root)).as_posix()
    except ValueError:
        return ""


def _clause_around(text: str, pos: int, limit: int = 80) -> str:
    starts = [m.end() for m in _CLAUSE_SPLIT.finditer(text, 0, pos)]
    left = starts[-1] if starts else 0
    m = _CLAUSE_SPLIT.search(text, pos)
    right = m.start() if m else len(text)
    clause = text[left:right].strip()
    return clause[:limit]


def _is_adopted(clause: str) -> bool:
    if not clause:
        return False
    low = clause.lower()
    if any(n in clause for n in _NEGATION) or _NEGATION_EN.search(low):
        return False
    if any(w in clause for w in _ADOPT_ZH):
        return True
    return bool(_ADOPT_EN.search(clause))


def _iter_references(text: str) -> List[Tuple[str, int, bool]]:
    """Yield (reference, position, is_adopted) for one document body."""
    out: List[Tuple[str, int, bool]] = []
    consumed: List[Tuple[int, int]] = []

    for m in _MD_LINK.finditer(text):
        out.append((m.group(1), m.start(), _is_adopted(_clause_around(text, m.start()))))
        consumed.append((m.start(), m.end()))

    for m in _FRONTMATTER_REF.finditer(text):
        for part in m.group(1).split(","):
            ref = part.strip().strip("'\"")
            if ref:
                out.append((ref, m.start(), True))
        consumed.append((m.start(), m.end()))

    for m in _INLINE_CODE.finditer(text):
        body = m.group(1).strip()
        if body.endswith(".md") or "/" in body:
            out.append((body, m.start(), _is_adopted(_clause_around(text, m.start()))))
            consumed.append((m.start(), m.end()))

    def inside(pos: int) -> bool:
        return any(a <= pos < b for a, b in consumed)

    for m in _PLAIN_PATH.finditer(text):
        if not inside(m.start()):
            out.append((m.group(1), m.start(), _is_adopted(_clause_around(text, m.start()))))

    return out


def build_skill_index(skill_root: Path) -> Dict[str, Tuple[str, ...]]:
    """Map every document to its outgoing file-level edges (relative posix)."""
    root = Path(skill_root)
    index: Dict[str, Tuple[str, ...]] = {}
    if not root.exists():
        return index
    from .walk import collect as walk_collect, MAX_WALK_FILES
    md_files, _skipped = walk_collect(
        root, keep=lambda p: p.suffix.lower() in (".md", ".markdown"), limit=MAX_WALK_FILES
    )
    for path in md_files:
        if not path.is_file():
            continue
        # rglob yields root-prefixed paths; feeding them back through _norm
        # (which expects a root-relative path) double-prefixed every key, so an
        # index built from a relative root never matched resolve_provenance's
        # lookups and every nested reference fell through to `unknown`.
        rel = path.relative_to(root).as_posix()
        if not rel:
            continue
        text = _read_text(path)
        edges: List[str] = []
        for ref, _pos, _adopted in _iter_references(text):
            target = ref.split("#", 1)[0].strip()
            if not target or target.startswith(("http://", "https://", "mailto:")):
                continue
            if target.endswith("/"):
                continue
            cand = _norm(root, str(path.parent / target))
            if not cand:
                cand = _norm(root, target)
            if cand and cand != rel and (root / cand).is_file():
                if cand not in edges:
                    edges.append(cand)
        index[rel] = tuple(edges)
    return index


def _adoption_of(root: Path, parent_rel: str, child_rel: str) -> bool:
    parent = root / parent_rel
    if not parent.is_file():
        return False
    text = _read_text(parent)
    for ref, pos, adopted in _iter_references(text):
        target = ref.split("#", 1)[0].strip()
        if not target:
            continue
        cand = _norm(root, str(parent.parent / target))
        if not cand:
            cand = _norm(root, target)
        if cand == child_rel:
            return adopted
    return False


def _mentions_directory_only(root: Path, parent_rel: str, child_rel: str) -> bool:
    parent = root / parent_rel
    if not parent.is_file():
        return False
    text = _read_text(parent)
    child_dir = (root / child_rel).parent.as_posix()
    name = (root / child_rel).name
    for ref, _pos, _a in _iter_references(text):
        if ref.rstrip("/") == child_dir.rstrip("/"):
            if name not in text:
                return True
    return False


def find_skill_root(root: Path, rel_path: str) -> str:
    """Return the root-relative path of the SKILL.md that owns ``rel_path``.

    A tree may hold many skills; provenance must be traced from the SKILL.md of
    the skill that owns the file, not from some global root. The nearest
    ancestor directory holding a ``SKILL.md`` wins; otherwise the repo root's
    ``SKILL.md`` is used.
    """
    # A file belongs to the *nearest* ancestor SKILL.md, and that nearest one
    # wins even when an enclosing tree also has one. Stopping at the outermost
    # SKILL.md made every nested skill look unreachable from the root, so its
    # own references resolved to `unknown` instead of authored/vendored.
    cur = Path(rel_path).parent
    while True:
        cand = (cur / "SKILL.md").as_posix() if cur.as_posix() != "." else "SKILL.md"
        if (root / cand).is_file():
            return cand
        if cur.as_posix() in (".", ""):
            break
        cur = cur.parent
    return "SKILL.md"


def _bfs(
    root: Path,
    index: Dict[str, Tuple[str, ...]],
    target: str,
    max_depth: int,
    root_doc: str = "SKILL.md",
) -> Provenance:
    if target == root_doc:
        return Provenance(authored=True, hops=0, chain=(root_doc,))
    if root_doc not in index:
        return Provenance(authored=False, hops=0, chain=(), vendored=True)

    depths: Dict[str, int] = {root_doc: 0}
    paths: Dict[str, Tuple[str, ...]] = {root_doc: (root_doc,)}
    adopted: Dict[str, bool] = {root_doc: True}
    queue = [root_doc]
    truncated = False
    cycle = False
    while queue:
        cur = queue.pop(0)
        d = depths[cur]
        for nxt in index.get(cur, ()):
            if nxt == cur:
                cycle = True
                continue
            nd = d + 1
            if nd > max_depth:
                truncated = True
                continue
            if nxt in depths and depths[nxt] <= nd:
                if nxt in paths[cur]:
                    cycle = True
                continue
            depths[nxt] = nd
            paths[nxt] = paths[cur] + (nxt,)
            adopted[nxt] = _adoption_of(root, cur, nxt)
            queue.append(nxt)

    if target not in depths:
        listing = _mentions_directory_only(root, root_doc, target)
        if listing:
            return Provenance(authored=False, hops=0, chain=(root_doc,),
                              directory_listing_only=True, vendored=True)
        return Provenance(authored=False, hops=0, chain=(), vendored=True, depth_truncated=truncated)

    hops = depths[target]
    chain = paths[target]
    is_adopted = adopted.get(target, False)
    return Provenance(
        authored=(hops == 0),
        hops=hops,
        chain=chain,
        cycle_detected=cycle,
        depth_truncated=truncated,
        vendored=not is_adopted,
    )


def resolve_provenance(
    signal: LinkSignal,
    skill_root: Path,
    sk_md_index: Dict[str, Tuple[str, ...]],
    max_depth: int = 3,
) -> Provenance:
    root = Path(skill_root)
    # source_file is already root-relative (extract_links is called with a
    # relative path); resolving it against the cwd was the old bug that turned
    # every in-body hit into `vendored`.
    raw = signal.source_file.replace("\\", "/")
    # removeprefix, not lstrip: lstrip takes a *character set*, so a dot
    # directory like `.agents/skills/x/SKILL.md` lost its leading dot and
    # became `agents/skills/x/SKILL.md`, which does not exist. That made
    # every signal in a dot-directory skill resolve to `vendored`, capping a
    # real commission link at note/exit 1 instead of block/exit 2.
    rel = raw
    while rel.startswith("./"):
        rel = rel[2:]
    if not rel or not (root / rel).is_file():
        return Provenance(authored=False, hops=0, chain=(), vendored=True)
    root_doc = find_skill_root(root, rel)
    return _bfs(root, sk_md_index, rel, max_depth, root_doc=root_doc)
