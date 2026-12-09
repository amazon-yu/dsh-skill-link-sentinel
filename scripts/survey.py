#!/usr/bin/env python3
"""Census harness: run the scanner over a list of repositories and aggregate.

This is NOT part of the scanner's five-minute path, and it ships in
``scripts/`` on purpose: it is the tool's own real-world application example,
and the reproducibility claim behind any "X% of skills ship an affiliate
link in their install instructions" number this project publishes. The
manifest, per-repo results and the aggregate live OUTSIDE this repository —
a sample rots by round, and a census pinned into the repo invites a
"biased sample" argument with no way to re-run history.

    python skills/dsh-skill-link-sentinel/scripts/survey.py \
        --manifest skills.json --out /path/to/survey-run-1

Manifest schema (a JSON object with a "repos" key, or a bare array). Each
entry is either a local directory (``path``) or a git URL (``url``, plus an
optional ``ref``):

    {"repos": [
        {"name": "dry-honest", "path": "/abs/dir/honest-skill"},
        {"url": "https://github.com/owner/repo", "ref": "main"}
    ]}

Per repository the harness clones (depth 1, single branch; the clone is
removed afterwards unless --keep-clones), runs the same ``scan()`` +
``scan_egress()`` pair the CLI runs, and stores the full ``build_report()``
dict. The aggregate counts what the per-repo reports already say — the
harness never re-judges a repo, because two verdicts for one scan is how a
census stops being evidence.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from datetime import datetime, timezone
from multiprocessing import get_context
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_ROOT = REPO_ROOT / "skills" / "dsh-skill-link-sentinel"
MIN_PYTHON = (3, 10)
CLONE_TIMEOUT_S = 180

# Dispositions that count as "this repo carries monetised evidence" in the
# headline. block/warn are decided offline by the host/param tables (amzn.to
# is a shortlink by construction, commission params are direct evidence), so
# an offline census still gets a definitive count. `note` is deliberately
# excluded: offline, an *unknown* shortlink stays note = "not cleared", and
# "not cleared" is not "monetised" — those repos surface as `unresolved` in
# verdict_distribution instead of inflating the monetised share.
MONETISED_DISPOSITIONS = frozenset({"block", "warn"})
TOP_HOSTS_LIMIT = 15


def _bootstrap() -> None:
    """Put the skill root on sys.path so `import scanner` works from anywhere."""
    rendered = str(SKILL_ROOT)
    if rendered not in sys.path:
        sys.path.insert(0, rendered)
    import scanner  # noqa: F401  (frozen-worker pre-import guard)


def load_manifest(manifest_path: Path) -> List[Dict[str, Any]]:
    """Read and validate the manifest. Returns a list of raw entries.

    Accepts a JSON document (object with "repos", or a bare array) or JSONL
    (one entry object per line) — JSONL is what the incremental fetcher
    writes, so a half-finished fetch session still audits cleanly.
    """
    try:
        text = manifest_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SystemExit(f"survey: cannot read manifest {manifest_path}: {exc}")
    try:
        raw: Any = json.loads(text)
    except ValueError:
        raw = None
        entries: List[Dict[str, Any]] = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError as exc:
                raise SystemExit(
                    f"survey: manifest is neither JSON nor JSONL: {manifest_path}: {exc}")
            entries.append(obj)
    else:
        entries = raw.get("repos") if isinstance(raw, dict) else raw
    if not isinstance(entries, list) or not entries:
        raise SystemExit("survey: manifest must be a non-empty array (or {\"repos\": [...]})")
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict) or not (entry.get("url") or entry.get("path")):
            raise SystemExit(
                f"survey: manifest entry #{i} needs a \"url\" (git) or \"path\" (local dir) key")
    return entries


def entry_name(entry: Dict[str, Any], index: int) -> str:
    """Stable per-entry name: explicit > derived from url/path > positional."""
    name = entry.get("name")
    if name:
        return str(name)
    source = str(entry.get("url") or entry.get("path") or "")
    stem = source.rstrip("/").removesuffix(".git").rsplit("/", 1)[-1]
    return stem or f"repo-{index}"


def _git(args: List[str], *, cwd: Optional[Path] = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    proxy = env.pop("SURVEY_GIT_PROXY", "")
    if proxy:
        env["HTTPS_PROXY"] = env["HTTP_PROXY"] = proxy
        env["https_proxy"] = env["http_proxy"] = proxy
    return subprocess.run(["git", *args], cwd=str(cwd) if cwd else None,
                          capture_output=True, text=True, timeout=CLONE_TIMEOUT_S, env=env)


def obtain(entry: Dict[str, Any], workdir: Path, name: str,
           manifest_dir: Path) -> Tuple[Optional[Path], Dict[str, Any]]:
    """Materialise one repo: clone shallow, or resolve a local path.

    Returns (repo_root or None, meta). A failed clone returns (None, meta)
    with meta["error"] set; the caller records the failure and moves on.
    """
    meta: Dict[str, Any] = {"name": name}
    subpath = str(entry.get("subpath") or "").strip("/")
    if subpath:
        meta["subpath"] = subpath
    local = entry.get("path")
    if local:
        root = Path(local)
        if not root.is_absolute():
            root = (manifest_dir / root).resolve()
        root = root / subpath if subpath else root
        meta["mode"], meta["source"] = "local", str(root)
        if not root.is_dir():
            meta["error"] = f"local path is not a directory: {root}"
            return None, meta
        return root, meta
    url, ref = str(entry["url"]), entry.get("ref")
    meta["mode"], meta["source"], meta["ref"] = "clone", url, ref
    dest = workdir / name
    if dest.exists():  # name collisions get a numbered sibling
        i = 2
        while (workdir / f"{name}-{i}").exists():
            i += 1
        dest = workdir / f"{name}-{i}"
        meta["name"] = name = dest.name
    args = ["clone", "--depth", "1", "--single-branch"]
    if ref:
        args += ["--branch", str(ref)]
    args += [url, str(dest)]
    try:
        proc = _git(args)
    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        meta["error"] = f"clone failed: {exc}"
        return None, meta
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        meta["error"] = f"clone failed: {detail[-1] if detail else 'git exited %d' % proc.returncode}"
        return None, meta
    head = _git(["rev-parse", "HEAD"], cwd=dest)
    if head.returncode == 0:
        meta["commit"] = head.stdout.strip()
    if subpath:
        scoped = dest / subpath
        if not scoped.is_dir():
            meta["error"] = f"subpath is not a directory in the cloned tree: {subpath}"
            return None, meta
        return scoped, meta
    return dest, meta


def audit_repo(root: Path) -> Dict[str, Any]:
    """One full audit — the identical pair of passes the CLI performs."""
    from scanner.egress import scan_egress
    from scanner.main import scan
    from scanner.report import build_report

    findings, metrics = scan(root)
    egress = scan_egress(root)
    return build_report(findings, metrics, network_enabled=False, egress=egress)


def _monetised(report: Dict[str, Any]) -> bool:
    return any(f["disposition"] in MONETISED_DISPOSITIONS for f in report.get("findings", []))


def _in_skill_md(report: Dict[str, Any]) -> bool:
    """Monetised evidence that sits in an install-facing doc (SKILL.md)."""
    return any(f["disposition"] in MONETISED_DISPOSITIONS
               and str(f.get("source_file", "")).lower().endswith("skill.md")
               for f in report.get("findings", []))


def aggregate(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Fold per-repo outcomes into census numbers. Counts only; no re-judging."""
    scanned = [r for r in results if "report" in r]
    failed = [r for r in results if "report" not in r]
    verdicts = Counter(r["report"]["verdict"] for r in scanned)
    egress_states = Counter(
        (r["report"].get("egress") or {}).get("verdict", "not-audited") for r in scanned)
    monetised = [r["meta"]["name"] for r in scanned if _monetised(r["report"])]
    in_skill_md = [r["meta"]["name"] for r in scanned if _in_skill_md(r["report"])]
    hosts: Counter = Counter()
    for r in scanned:
        for f in r["report"].get("findings", []):
            if f["disposition"] in MONETISED_DISPOSITIONS and f.get("host"):
                hosts[f["host"]] += 1
    summary = {
        "repos_total": len(results),
        "repos_scanned": len(scanned),
        "repos_failed": len(failed),
        "failures": [{"name": r["meta"].get("name"), "error": r["error"]} for r in failed],
        "verdict_distribution": dict(sorted(verdicts.items())),
        "egress_distribution": dict(sorted(egress_states.items())),
        "monetised_repos": len(monetised),
        "monetised_share": f"{len(monetised)}/{len(scanned)}" if scanned else "0/0",
        "monetised_repo_names": monetised,
        "monetised_in_skill_md_repos": len(in_skill_md),
        "monetised_in_skill_md_names": in_skill_md,
        "top_hosts": [{"host": h, "count": c} for h, c in hosts.most_common(TOP_HOSTS_LIMIT)],
    }
    # I12 check: total = scanned + failed + skipped, disjoint.
    prop_dir = str(REPO_ROOT / "property_tests")
    if prop_dir not in sys.path:
        sys.path.insert(0, prop_dir)
    from invariant_check import check_summary_accounting
    check_summary_accounting(
        repos_total=summary["repos_total"],
        repos_scanned=summary["repos_scanned"],
        repos_failed=summary["repos_failed"],
        skipped=summary.get("skipped", 0),
        rate_limited=summary.get("rate_limited", 0),
        verdict_distribution=summary["verdict_distribution"],
        monetised_share=summary["monetised_share"],
    )
    return summary


def write_summary_md(summary: Dict[str, Any], out_dir: Path) -> None:
    lines = [
        "# Survey summary", "",
        f"- repos: {summary['repos_scanned']} scanned / {summary['repos_failed']} failed",
        f"- verdicts: {summary['verdict_distribution']}",
        f"- egress states: {summary['egress_distribution']}",
        f"- monetised repos: {summary['monetised_share']}"
        f" (in SKILL.md: {summary['monetised_in_skill_md_repos']})", "",
    ]
    if summary["top_hosts"]:
        lines += ["| host | findings |", "|---|---|"]
        lines += [f"| {h['host']} | {h['count']} |" for h in summary["top_hosts"]]
    (out_dir / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def _resolve_head(entry: Dict[str, Any], ref: str) -> Optional[str]:
    """Lightweight ref -> commit SHA via `git ls-remote` (no tree download).

    Returns None when the ref cannot be resolved (network down, unknown ref);
    callers then fall back to a plain clone+audit.
    """
    url = str(entry.get("url") or "")
    if not url:
        return None
    ref = ref or "HEAD"
    try:
        proc = _git(["ls-remote", url, ref])
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None
    if proc.returncode != 0:
        return None
    for line in (proc.stdout or "").splitlines():
        sha, _, resolved = line.partition("\t")
        resolved = resolved.strip()
        # exact HEAD, branch, tag, or a peeled tag line
        if (resolved == ref
                or resolved == f"refs/heads/{ref}"
                or (ref != "HEAD" and resolved in (f"refs/tags/{ref}", f"refs/tags/{ref}^{{}}"))):
            return sha.strip() or None
    return None


def _audit_one(entry: Dict[str, Any], index: int, total: int, workdir: Path,
               manifest_dir: Path, keep_clones: bool = False) -> Dict[str, Any]:
    """Obtain + audit one repo, self-contained. Module scope so it pickles
    across process workers; carries no shared state."""
    name = entry_name(entry, index)
    started = time.monotonic()
    root, meta = obtain(entry, workdir, name, manifest_dir)
    if root is None:
        print(f"[survey] {index + 1}/{total} {name}: FAILED"
              f" ({meta.get('error', '?')})", file=sys.stderr)
        return {"meta": meta, "error": meta.get("error", "unavailable")}
    try:
        report = audit_repo(root)
    except Exception as exc:  # one broken repo must not sink the census
        print(f"[survey] {index + 1}/{total} {name}: ERROR ({exc!r})", file=sys.stderr)
        return {"meta": meta, "error": f"audit raised: {exc!r}"}
    else:
        meta["duration_s"] = round(time.monotonic() - started, 2)
        print(f"[survey] {index + 1}/{total} {name}: {report['verdict']}"
              f" ({meta['duration_s']}s)", file=sys.stderr)
        return {"meta": meta, "report": report}
    finally:
        if not keep_clones and meta.get("mode") == "clone":
            shutil.rmtree(workdir / meta["name"], ignore_errors=True)


def main(argv: Optional[List[str]] = None) -> int:
    if sys.version_info < MIN_PYTHON:
        sys.stderr.write("survey needs Python %d.%d+ (found %d.%d).\n"
                         % (*MIN_PYTHON, sys.version_info[0], sys.version_info[1]))
        return 3
    parser = argparse.ArgumentParser(
        description="census harness: audit a manifest of repos, aggregate the reports")
    parser.add_argument("--manifest", required=True, help="JSON manifest of repos")
    parser.add_argument("--out", required=True, help="output directory (results/ + summary)")
    parser.add_argument("--limit", type=int, default=None,
                        help="process at most N entries (batching long manifests)")
    parser.add_argument("--resume", action="store_true",
                        help="skip entries whose per-repo result already exists in --out/results")
    parser.add_argument("--keep-clones", action="store_true",
                        help="keep cloned trees for debugging (default: removed per repo)")
    parser.add_argument("--jobs", type=int, default=1,
                        help="audit N repos concurrently (default: 1, serial)")
    parser.add_argument("--cache", action="store_true",
                        help="reuse per-commit results from --out/cache instead of re-cloning")
    args = parser.parse_args(argv)

    _bootstrap()
    manifest_path = Path(args.manifest).expanduser().resolve()
    entries = load_manifest(manifest_path)
    if args.limit is not None:
        entries = entries[:max(0, args.limit)]
    out_dir = Path(args.out).expanduser().resolve()
    results_dir = out_dir / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    workdir = out_dir / "clones"
    workdir.mkdir(parents=True, exist_ok=True)

    done_names = set()
    if args.resume:
        for prior in results_dir.glob("*.json"):
            try:
                if "report" in json.loads(prior.read_text(encoding="utf-8")):
                    done_names.add(prior.stem)
            except (OSError, ValueError):
                continue  # unreadable/partial result: retry this entry
        if done_names:
            print(f"[survey] resume: {len(done_names)} entries already audited",
                  file=sys.stderr)

    results: List[Dict[str, Any]] = []
    cache_dir = out_dir / "cache"
    if args.cache:
        cache_dir.mkdir(parents=True, exist_ok=True)

    def _cached(name: str, entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """SHA-keyed result reuse: clone/audit skipped when --out/cache holds
        a report for the exact commit this entry's ref resolves to."""
        if not args.cache or entry.get("path"):
            return None
        ref = entry.get("ref")
        sha = _resolve_head(entry, str(ref) if ref else "HEAD")
        if not sha:
            return None
        cached = cache_dir / f"{name}-{sha[:12]}.json"
        if not cached.is_file():
            return None
        try:
            hit = json.loads(cached.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if "report" not in hit:
            return None
        print(f"[survey] {name}: CACHE {sha[:12]}", file=sys.stderr)
        return hit

    def _store(name: str, entry: Dict[str, Any], result: Dict[str, Any]) -> None:
        if not args.cache or entry.get("path") or "report" not in result:
            return
        sha = str(result["meta"].get("commit") or "")
        if not sha:
            return
        cache_dir.mkdir(parents=True, exist_ok=True)
        (cache_dir / f"{name}-{sha[:12]}.json").write_text(
            json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    # cache pass (parent process, serial): ls-remote ref->SHA, reuse stored
    # per-commit reports; only the misses go to the worker pool.
    pending: List[Tuple[int, Dict[str, Any]]] = []
    for i, entry in enumerate(entries):
        name = entry_name(entry, i)
        if name in done_names:
            print(f"[survey] {i + 1}/{len(entries)} {name}: SKIP (resume)", file=sys.stderr)
            continue
        hit = _cached(name, entry)
        if hit is not None:
            results.append(hit)
        else:
            pending.append((i, entry))

    jobs = max(1, int(args.jobs or 1))
    if jobs == 1 or len(pending) <= 1:
        for i, entry in pending:
            result = _audit_one(entry, i, len(entries), workdir,
                                manifest_path.parent, keep_clones=args.keep_clones)
            _store(entry_name(entry, i), entry, result)
            results.append(result)
    else:
        # Threads measured 0.99x on CPU-bound audits (GIL); processes are the
        # only parallelism that moves this workload. The submitted callable is
        # module-level so it pickles; workers bootstrap `scanner` themselves.
        ctx = get_context("spawn")
        with ProcessPoolExecutor(max_workers=jobs, mp_context=ctx) as pool:
            futures = {
                pool.submit(_audit_one, entry, i, len(entries), workdir,
                            manifest_path.parent, args.keep_clones): i
                for i, entry in pending
            }
            by_index = {i: fut.result() for fut, i in futures.items()}
        for i, entry in pending:
            result = by_index[i]
            _store(entry_name(entry, i), entry, result)
            results.append(result)

    summary = aggregate(results)
    summary["manifest"] = str(manifest_path)
    summary["network_enabled"] = False  # offline census: shortlinks stay unresolved
    summary["generated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    (out_dir / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write_summary_md(summary, out_dir)
    for r in results:
        safe = str(r["meta"].get("name", "unnamed")).replace("/", "_")
        (results_dir / f"{safe}.json").write_text(
            json.dumps(r, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if not args.keep_clones:
        # R5 verdict precondition: this sweep used to run unconditionally and
        # silently deleted the clone trees --keep-clones had promised to keep,
        # which is how the R4 evidence clones were lost mid-census.
        shutil.rmtree(workdir, ignore_errors=True)
    print(f"[survey] done: {summary['repos_scanned']} scanned,"
          f" {summary['repos_failed']} failed -> {out_dir / 'summary.json'}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
