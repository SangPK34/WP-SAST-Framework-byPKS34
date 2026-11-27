#!/usr/bin/env python3
"""
Lightweight WordPress.org Plugin Surface Discovery & Safe In-Memory Archive Sieve.
Zero external dependencies (Python 3 standard library only).

Capabilities:
1. Parallel WordPress.org Plugin API v1.2 Discovery (`ThreadPoolExecutor`):
   Queries plugins concurrently across `--focus` (`balanced`, `mvdp`, `bac`, `xss`),
   `--browse`, `--tag`, or `--search` filters while enforcing active-install and age gates.
2. Zip-Slip Safe In-Memory Extraction (`selective_safe_extract`):
   Streams plugin archives into `io.BytesIO`, enforces strict path containment via
   `Path.relative_to()`, and strips bloat (`vendor/`, `node_modules/`, images, fonts,
   translation `.po/.mo` files) in RAM before touching disk.
3. Static Surface Ranking (`--sieve N`):
   Runs `scan_surface.scan_tree()` offline on extracted source trees inside `<workspace>/targets`
   to rank plugins by `audit_priority_score`, `direct_input_hotspots`, and `bac_alerts_count`.

Usage:
  python scripts/wp_discovery.py --focus bac --limit 15
  python scripts/wp_discovery.py --browse updated --sieve 5 --min-installs 1000
"""

from __future__ import annotations

import argparse
import concurrent.futures
import io
import json
import os
import re
import shutil
import sys
import urllib.parse
import urllib.request
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

from scan_surface import (  # noqa: E402
    MAX_ACTIVE_PLUGIN_AGE_DAYS,
    SCANNER_USER_AGENT,
    configure_utf8_stdio,
    parse_wporg_updated_dt,
    resolve_workspace_dir,
    scan_tree,
)

ZIP_SKIP_DIR_PARTS = frozenset({
    "vendor", "node_modules", "freemius", "action-scheduler", "bower_components",
    "languages", "lang", "i18n", ".git", ".github", "tests", "test", "playwright-report",
})
ZIP_SKIP_SUBPATHS = (
    "assets/images/", "assets/img/", "assets/fonts/", "assets/screenshots/",
)
ZIP_ALLOWED_EXTS = frozenset({
    ".php", ".inc", ".phtml", ".js", ".twig", ".mustache", ".hbs",
    ".txt", ".md", ".json", ".html",
})
FOCUS_SEARCH_TOPICS: dict[str, tuple[str, ...]] = {
    "balanced": ("booking calendar", "custom table", "frontend upload", "rest api"),
    "mvdp": ("woocommerce checkout", "booking calendar", "membership", "lms course"),
    "bac": ("rest api", "user profile", "role editor", "frontend submission"),
    "xss": ("shortcode", "gutenberg blocks", "directory listing", "ajax search"),
}
SLUG_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,80}$")


def query_wp_org(
    search: str | None = None,
    browse: str | None = None,
    tag: str | None = None,
    page: int = 1,
    per_page: int = 50,
) -> dict[str, Any]:
    """Query the public WordPress.org Plugin Information API v1.2."""
    params: dict[str, str] = {
        "action": "query_plugins",
        "request[page]": str(max(1, page)),
        "request[per_page]": str(min(100, max(1, per_page))),
        "request[fields][active_installs]": "1",
        "request[fields][last_updated]": "1",
        "request[fields][version]": "1",
        "request[fields][short_description]": "1",
        "request[fields][closed]": "1",
    }
    if tag:
        params["request[tag]"] = tag
    elif browse:
        params["request[browse]"] = browse
    elif search:
        params["request[search]"] = search
    url = "https://api.wordpress.org/plugins/info/1.2/?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"User-Agent": SCANNER_USER_AGENT})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.load(resp)


def selective_safe_extract(zf: zipfile.ZipFile, dest_root: Path) -> int:
    """Extract source/template files safely while blocking Zip-Slip traversal and skipping third-party/binary bloat."""
    dest_resolved = dest_root.resolve()
    extracted_count = 0
    for info in zf.infolist():
        if info.is_dir():
            continue
        raw_name = info.filename.replace("\\", "/")
        if raw_name.startswith("/") or ":" in raw_name.split("/")[0]:
            continue
        parts = [p for p in raw_name.lstrip("/").split("/") if p]
        if not parts or ".." in parts or "." in parts:
            continue
        low_name = "/".join(parts).lower()
        if set(low_name.split("/")[:-1]) & ZIP_SKIP_DIR_PARTS:
            continue
        if any(sub in low_name for sub in ZIP_SKIP_SUBPATHS):
            continue
        if Path(low_name).suffix.lower() not in ZIP_ALLOWED_EXTS:
            continue
        out_file = (dest_resolved / "/".join(parts)).resolve()
        try:
            out_file.relative_to(dest_resolved)
        except ValueError:
            continue
        out_file.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info, "r") as src_f, open(out_file, "wb") as dst_f:
            shutil.copyfileobj(src_f, dst_f)
        extracted_count += 1
    return extracted_count


def download_plugin_archive(slug: str, targets_dir: Path, force: bool = False) -> Path | None:
    """Download latest-stable plugin archive from WordPress.org into targets_dir/<slug> safely."""
    clean_slug = slug.strip().lower()
    if not SLUG_RE.match(clean_slug):
        raise ValueError(f"Invalid WordPress.org plugin slug: {slug!r}")
    targets_dir.mkdir(parents=True, exist_ok=True)
    target_dir = targets_dir / clean_slug
    if force and target_dir.is_dir():
        shutil.rmtree(target_dir, ignore_errors=True)
    if not target_dir.is_dir():
        url = f"https://downloads.wordpress.org/plugin/{clean_slug}.latest-stable.zip"
        req = urllib.request.Request(url, headers={"User-Agent": SCANNER_USER_AGENT})
        with urllib.request.urlopen(req, timeout=45) as resp:
            zbytes = resp.read()
        with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
            selective_safe_extract(zf, targets_dir)
    return target_dir if target_dir.is_dir() else None


def download_and_index_plugin(slug: str, wporg_meta: dict[str, Any], workspace_dir: Path) -> dict[str, Any] | None:
    """Download plugin archive into memory, extract to <workspace>/targets/<slug>, and run static surface indexing."""
    targets_dir = workspace_dir / "targets"
    state_dir = workspace_dir / "state"
    try:
        target_dir = download_plugin_archive(slug, targets_dir)
    except Exception as exc:  # noqa: BLE001
        print(f"  [WARN] Download/extract failed for {slug}: {exc}", file=sys.stderr)
        return None
    if target_dir is None:
        return None

    scan_result = scan_tree(target_dir, wporg_meta=wporg_meta, fetch_live_scope=False, workspace_dir=workspace_dir)
    out_file = state_dir / slug.lower() / "raw_candidates.json"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(scan_result, indent=2, ensure_ascii=False), encoding="utf-8")
    return scan_result["summary"]


def discover_candidates(
    focus: str,
    browse: str,
    tags: list[str],
    searches: list[str],
    pages: int,
    min_installs: int,
    max_installs: int,
    max_age_days: int,
    max_workers: int = 6,
) -> list[dict[str, Any]]:
    """Run parallel WordPress.org metadata queries and deduplicate eligible open-source plugins."""
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=max_age_days)
    jobs: list[tuple[dict[str, Any], str]] = []

    if tags:
        jobs = [({"tag": tg, "page": pg}, f"tag:{tg}") for tg in tags for pg in range(1, pages + 1)]
    elif searches:
        jobs = [({"search": kw, "page": pg}, f"search:{kw}") for kw in searches for pg in range(1, pages + 1)]
    else:
        for pg in range(1, pages + 1):
            jobs.append(({"browse": browse, "page": pg, "per_page": 60}, f"browse:{browse}_p{pg}"))
        for kw in FOCUS_SEARCH_TOPICS.get(focus, FOCUS_SEARCH_TOPICS["balanced"]):
            jobs.append(({"search": kw, "page": 1, "per_page": 40}, f"focus:{kw}"))

    pool: dict[str, dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, max_workers)) as executor:
        fut_map = {executor.submit(query_wp_org, **kwargs): label for kwargs, label in jobs}
        for fut in concurrent.futures.as_completed(fut_map):
            label = fut_map[fut]
            try:
                payload = fut.result()
            except Exception as exc:  # noqa: BLE001
                print(f"[WARN] API query {label} failed: {exc}", file=sys.stderr)
                continue
            for item in payload.get("plugins") or []:
                slug = str(item.get("slug") or "").strip()
                if not slug or item.get("closed"):
                    continue
                installs = int(item.get("active_installs") or 0)
                if not (min_installs <= installs <= max_installs):
                    continue
                last_upd = str(item.get("last_updated") or "")
                upd_dt = parse_wporg_updated_dt(last_upd)
                if upd_dt is None or upd_dt < cutoff:
                    continue
                key = slug.lower()
                if key not in pool:
                    pool[key] = {
                        "slug": slug,
                        "name": str(item.get("name") or slug),
                        "version": str(item.get("version") or "unknown"),
                        "active_installs": installs,
                        "last_updated": upd_dt.strftime("%Y-%m-%d"),
                        "last_updated_raw": last_upd,
                        "age_days": (now - upd_dt).days,
                        "sources": [label],
                        "short_description": str(item.get("short_description") or "")[:100],
                    }
                elif label not in pool[key]["sources"]:
                    pool[key]["sources"].append(label)

    return sorted(
        pool.values(),
        key=lambda r: (-len(r["sources"]), r["age_days"], -r["active_installs"], r["slug"]),
    )


def run_discovery(args: argparse.Namespace) -> int:
    workspace_dir = resolve_workspace_dir(getattr(args, "workspace", None))
    state_dir = workspace_dir / "state"
    state_dir.mkdir(parents=True, exist_ok=True)

    tags = [t.strip() for t in args.tag.split(",") if t.strip()]
    searches = [s.strip() for s in args.search.split(",") if s.strip()]
    rows = discover_candidates(
        focus=args.focus,
        browse=args.browse,
        tags=tags,
        searches=searches,
        pages=max(1, args.pages),
        min_installs=args.min_installs,
        max_installs=args.max_installs,
        max_age_days=args.max_age_days,
        max_workers=args.workers,
    )
    print(f"Discovered {len(rows)} active plugin candidate(s) [focus={args.focus}].")

    if args.sieve > 0:
        ranked: list[dict[str, Any]] = []
        for cand in rows[: max(args.sieve * 2, args.sieve)]:
            if len(ranked) >= args.sieve:
                break
            wp_meta = {
                "ok": True,
                "closed": False,
                "active_installs": cand["active_installs"],
                "last_updated": cand["last_updated_raw"],
                "age_days": cand["age_days"],
                "wporg_version": cand["version"],
                "error": None,
            }
            summary = download_and_index_plugin(cand["slug"], wp_meta, workspace_dir)
            if not summary:
                continue
            base = int(summary.get("audit_priority_score", 0))
            if args.focus == "bac":
                base += int(summary.get("bac_alerts_count", 0)) * 25 + int(summary.get("bac_hotspots_count", 0)) * 15
            elif args.focus == "xss":
                base += int(summary.get("xss_hotspots_count", 0)) * 20 + int(summary.get("js_dom_hotspots_count", 0)) * 25
            cand["audit_priority_score"] = base
            cand["direct_input_hotspots"] = summary.get("direct_input_hotspots", 0)
            cand["bac_alerts_count"] = summary.get("bac_alerts_count", 0)
            cand["audit_hard_sink_hotspots"] = summary.get("audit_hard_sink_hotspots", 0)
            ranked.append(cand)

        ranked.sort(key=lambda x: (-x["audit_priority_score"], -x["direct_input_hotspots"], -x["bac_alerts_count"]))
        print(f"\n{'SLUG':<32} {'VER':<10} {'INSTALLS':>9} {'SCORE':>6} {'DIR_IN':>6} {'BAC':>4} {'HOTSPOTS':>8}")
        print("-" * 82)
        for item in ranked:
            print(
                f"{item['slug']:<32} {item['version']:<10} {item['active_installs']:>9} "
                f"{item['audit_priority_score']:>6} {item['direct_input_hotspots']:>6} "
                f"{item['bac_alerts_count']:>4} {item['audit_hard_sink_hotspots']:>8}"
            )
        out_sieve = state_dir / f"wp_discovery_ranked_{args.focus}.json"
        out_sieve.write_text(json.dumps(ranked, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\nSaved ranked surface report to: {out_sieve.as_posix()}")
        return 0

    for cand in rows[: args.limit]:
        print(
            f"{cand['active_installs']:>9} installs | {cand['last_updated']} | "
            f"v{cand['version']:<10} | {cand['slug']:<34} | {','.join(cand['sources'][:2])}"
        )
    out_meta = state_dir / f"wp_discovery_{args.focus}.json"
    out_meta.write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"Saved candidate metadata to: {out_meta.as_posix()}")
    return 0


def main() -> int:
    configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Parallel WordPress.org plugin metadata discovery & Zip-Slip safe static surface sieve."
    )
    parser.add_argument("--focus", choices=["balanced", "mvdp", "bac", "xss"], default="balanced")
    parser.add_argument("--browse", choices=["updated", "popular", "new"], default="updated")
    parser.add_argument("--tag", default="", help="Comma-separated WordPress.org plugin tags")
    parser.add_argument("--search", default="", help="Comma-separated search keywords")
    parser.add_argument("--pages", type=int, default=1, help="Pages per query source (default: 1)")
    parser.add_argument("--min-installs", type=int, default=1000)
    parser.add_argument("--max-installs", type=int, default=5_000_000)
    parser.add_argument("--max-age-days", type=int, default=MAX_ACTIVE_PLUGIN_AGE_DAYS)
    parser.add_argument("--limit", type=int, default=15, help="Max metadata rows to print (default: 15)")
    parser.add_argument("--sieve", type=int, default=0, help="Download and statically score top N candidates")
    parser.add_argument("--workers", type=int, default=6, help="ThreadPoolExecutor worker count")
    parser.add_argument("--workspace", help="Working directory for targets/ and state/ (default: ./workspace or WP_SAST_WORKSPACE)")
    return run_discovery(parser.parse_args())


if __name__ == "__main__":
    raise SystemExit(main())
