#!/usr/bin/env python3
"""
Unified Cross-Platform CLI for WP-SAST-Framework (Zero External Dependencies).

Run directly without installation:
  python wp_sast.py demo
  python wp_sast.py scan ./my-plugin --diff-prev
  python wp_sast.py scan contact-form-7 --download
  python wp_sast.py verify examples/state/demo-booking-portal
  python wp_sast.py discover --focus bac --limit 15
  python wp_sast.py cvss "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"

Or install editable CLI entrypoint (`pip install -e .`):
  wp-sast demo
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

REPO_ROOT = Path(__file__).resolve().parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import scan_surface  # noqa: E402
import verify_handoff  # noqa: E402
import wp_discovery  # noqa: E402
import llm_triage  # noqa: E402


def _format_display_path(path: Path, base: Path | None = None) -> str:
    for anchor in ([base] if base else []) + [Path.cwd(), REPO_ROOT]:
        if anchor is None:
            continue
        try:
            return path.resolve().relative_to(anchor.resolve()).as_posix()
        except ValueError:
            continue
    return path.as_posix()


def cmd_demo(args: argparse.Namespace) -> int:
    """Run 1-click offline end-to-end SAST + Patch-Diff + Ground-Truth Verifier demonstration."""
    workspace_dir = scan_surface.resolve_workspace_dir(args.workspace)
    demo_target = REPO_ROOT / "examples" / "targets" / "demo-booking-portal"
    demo_prev = REPO_ROOT / "examples" / "prev" / "demo-booking-portal"
    demo_state = REPO_ROOT / "examples" / "state" / "demo-booking-portal"

    if not demo_target.is_dir() or not demo_state.is_dir():
        print("[ERROR] Built-in demo fixtures under examples/ were not found.", file=sys.stderr)
        return 1

    out_raw = workspace_dir / "state" / "demo-booking-portal" / "raw_candidates.json"
    out_raw.parent.mkdir(parents=True, exist_ok=True)

    print("=" * 78)
    print(" WP-SAST-FRAMEWORK | 1-CLICK OFFLINE END-TO-END DEMO (demo-booking-portal)")
    print("=" * 78)
    print("[1/2] Running Deterministic SAST Pre-Scanner + Patch-Diff (v1.0.0 -> v1.1.0)...")

    result = scan_surface.scan_tree(
        demo_target,
        diff_prev_ver="1.0.0",
        fetch_live_scope=False,
        prev_dir_override=demo_prev,
        workspace_dir=workspace_dir,
    )
    out_raw.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    s = result["summary"]
    pda = result.get("patch_diff_analysis") or {}
    ctrl_diff = next(
        (m for m in (pda.get("modified_files") or []) if m.get("file") == "includes/class-booking-controller.php"),
        {},
    )
    print(
        f"  -> Indexed {s['total_php_files']} PHP files + JS assets | Hooks: {s['total_hooks_found']} "
        f"(P0={s['p0_unauth_candidates']}, P1={s['p1_needs_read']}, P3_Admin_Guarded={s['p3_likely_admin_guarded']})"
    )
    print(
        f"  -> BAC / Leaked-Nonce Alerts: {s['bac_alerts_count']} | "
        f"Hard-Sink Hotspots: {s['audit_hard_sink_hotspots']} (SQLi, OptionWrite, JS_DOM)"
    )
    if ctrl_diff:
        print(
            f"  -> Patch-Diff Sibling Asymmetry ({ctrl_diff['file']}):\n"
            f"       Patched in v1.1.0 : {', '.join(ctrl_diff.get('patched_functions') or [])}\n"
            f"       Unpatched siblings: {', '.join((ctrl_diff.get('unpatched_sibling_functions') or [])[:5])}"
        )
    print(f"  -> Saved scan index: {_format_display_path(out_raw)}")

    print("\n[2/2] Running Ground-Truth File:Line:Code, Anti-Wrapper-Sink & CVSS v3.1 Verifier...")
    rc = verify_handoff.verify_close_gate(
        demo_state,
        source_root_override=str(demo_target),
        workspace_dir=workspace_dir,
    )
    if rc != 0:
        return rc

    print("\n" + "-" * 78)
    print(" DEMO SUMMARY: ALL CHECKS PASSED (100% OFFLINE)")
    print("   - EP-001: Subscriber Broken Access Control via Leaked Nonce  [CONFIRMED | CVSS 6.5]")
    print("   - EP-002: Unauthenticated REST SQL Injection (esc_sql/ORDER) [CONFIRMED | CVSS 8.6]")
    print("   - EP-003: Unpatched Patch-Diff Sibling Bulk Booking Delete   [CONFIRMED | CVSS 6.5]")
    print("   - P3 Control (ajax_purge_logs): Verified manage_options guard -> Skipped cleanly")
    print("=" * 78)
    return 0


def cmd_scan(args: argparse.Namespace) -> int:
    """Scan a local plugin directory or download and scan a plugin slug from WordPress.org."""
    workspace_dir = scan_surface.resolve_workspace_dir(args.workspace)
    raw_target = args.target.strip()
    wporg_meta = None

    if args.download:
        if args.offline:
            print("[ERROR] Cannot combine --download with --offline.", file=sys.stderr)
            return 1
        slug = Path(raw_target).name.lower()
        targets_root = workspace_dir / "targets"
        print(f"[DOWNLOAD] Fetching '{slug}' from WordPress.org into {_format_display_path(targets_root / slug)}...")
        try:
            wporg_meta = scan_surface.fetch_wporg_plugin_meta(slug)
            if wporg_meta.get("closed") is True:
                print(f"[WARN] Plugin '{slug}' is marked closed on WordPress.org.", file=sys.stderr)
            target_dir = wp_discovery.download_plugin_archive(slug, targets_root, force=args.force_download)
        except Exception as exc:  # noqa: BLE001
            print(f"[ERROR] Failed to download '{slug}': {exc}", file=sys.stderr)
            return 1
        if target_dir is None or not target_dir.is_dir():
            print(f"[ERROR] Archive extracted cleanly, but plugin folder '{slug}' was not found.", file=sys.stderr)
            return 1
    else:
        cand = Path(raw_target).expanduser()
        if cand.is_dir():
            target_dir = cand.resolve()
        elif (workspace_dir / "targets" / raw_target).is_dir():
            target_dir = (workspace_dir / "targets" / raw_target).resolve()
        else:
            hint = f" (Tip: pass '--download' to fetch slug '{raw_target}' from WordPress.org)" if wp_discovery.SLUG_RE.match(raw_target) else ""
            print(f"[ERROR] Local target directory not found: {raw_target}{hint}", file=sys.stderr)
            return 1

    slug = target_dir.name
    out_path = Path(args.out).expanduser().resolve() if args.out else (workspace_dir / "state" / slug / "raw_candidates.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    prev_dir_override = Path(args.prev_dir).expanduser().resolve() if args.prev_dir else None

    result = scan_surface.scan_tree(
        target_dir,
        diff_prev_ver=args.diff_prev,
        wporg_meta=wporg_meta,
        fetch_live_scope=not args.offline,
        prev_dir_override=prev_dir_override,
        workspace_dir=workspace_dir,
        auth_helpers=args.auth_helpers,
    )
    out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    scan_surface.print_scan_report(result, slug, _format_display_path(out_path), quiet=args.quiet)
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    """Verify handoff JSON artifacts, state/<slug> close-gates, or packaged advisory directories."""
    workspace_dir = scan_surface.resolve_workspace_dir(args.workspace)
    target_path = Path(args.path).expanduser()
    if not target_path.exists():
        cand_ws = workspace_dir / "state" / args.path
        if cand_ws.exists():
            target_path = cand_ws
        else:
            print(f"[FAIL] Path not found: {args.path}", file=sys.stderr)
            return 1

    if args.finding_dir or (target_path.is_dir() and (target_path / "REPORT.md").is_file()):
        return verify_handoff.verify_finding_dir(
            target_path,
            slug=args.target_slug,
            source_root_override=args.source_root,
            workspace_dir=workspace_dir,
        )
    if target_path.is_dir():
        return verify_handoff.verify_close_gate(
            target_path,
            source_root_override=args.source_root,
            workspace_dir=workspace_dir,
        )
    return verify_handoff.verify_single_file(
        target_path,
        source_root_override=args.source_root,
        workspace_dir=workspace_dir,
    )


def cmd_discover(args: argparse.Namespace) -> int:
    """Discover and optionally surface-rank active WordPress.org plugins."""
    return wp_discovery.run_discovery(args)


def cmd_cvss(args: argparse.Namespace) -> int:
    """Compute exact FIRST.org CVSS v3.1 Base Score and Severity from vector string(s)."""
    rc = 0
    for raw_vec in args.vectors:
        score = verify_handoff.compute_cvss31_score(raw_vec)
        if score is None:
            print(f"[ERROR] Invalid CVSS v3.1 vector: {raw_vec}", file=sys.stderr)
            rc = 1
        else:
            sev = verify_handoff.cvss31_severity(score)
            norm_vec = raw_vec.strip()
            if not norm_vec.startswith("CVSS:3."):
                norm_vec = "CVSS:3.1/" + norm_vec
            thresh = "TRACK-1 (>= 6.0)" if score >= 6.0 else ("TRACK-2 (4.0-5.9)" if score >= 4.0 else "BELOW-FLOOR (< 4.0)")
            print(f"{norm_vec} => {score} ({sev}) [{thresh}]")
    return rc


def cmd_triage(args: argparse.Namespace) -> int:
    """Run headless 2-stage LLM triage (dataflow-tracer -> devils-advocate -> verify_handoff)."""
    return llm_triage.run_triage(
        args.target,
        dry_run=args.dry_run,
        max_candidates=args.max_candidates,
        source_root_override=args.source_root,
        workspace=args.workspace,
    )


def build_parser() -> argparse.ArgumentParser:
    ws_parent = argparse.ArgumentParser(add_help=False)
    ws_parent.add_argument(
        "--workspace",
        default=None,
        help="Working directory for targets/, prev/, and state/ (default: ./workspace or $WP_SAST_WORKSPACE).",
    )

    parser = argparse.ArgumentParser(
        prog="wp-sast",
        description="WP-SAST-Framework: Zero-Dependency WordPress Static Surface Analyzer & Ground-Truth Verifier.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Quick Examples:\n"
            "  python wp_sast.py demo\n"
            "  python wp_sast.py scan examples/targets/demo-booking-portal --offline --diff-prev 1.0.0\n"
            "  python wp_sast.py scan contact-form-7 --download --diff-prev\n"
            "  python wp_sast.py verify examples/state/demo-booking-portal\n"
            "  python wp_sast.py discover --focus bac --limit 15\n"
            '  python wp_sast.py cvss "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"'
        ),
    )
    parser.add_argument(
        "--workspace",
        default=None,
        help="Working directory for targets/, prev/, and state/ (default: ./workspace or $WP_SAST_WORKSPACE).",
    )
    subparsers = parser.add_subparsers(dest="command", metavar="<subcommand>", required=True)

    # 1. demo
    p_demo = subparsers.add_parser(
        "demo",
        parents=[ws_parent],
        help="Run 1-click offline showcase (SAST scan + v1.0.0->v1.1.0 patch-diff + ground-truth verification).",
    )
    p_demo.set_defaults(func=cmd_demo)

    # 2. scan
    p_scan = subparsers.add_parser(
        "scan",
        parents=[ws_parent],
        help="Scan a local plugin folder or download & scan a plugin slug from WordPress.org.",
    )
    p_scan.add_argument("target", help="Local plugin directory path (e.g. ./my-plugin) or WordPress.org slug with --download.")
    p_scan.add_argument("-d", "--download", action="store_true", help="Download latest-stable zip from WordPress.org into <workspace>/targets/<slug>.")
    p_scan.add_argument("--force-download", action="store_true", help="Re-download even if <workspace>/targets/<slug> already exists.")
    p_scan.add_argument("--diff-prev", nargs="?", const="auto", default=None, help="Compare against previous version (auto-detect from changelog or pass version).")
    p_scan.add_argument("--prev-dir", help="Explicit directory containing previous plugin version for --diff-prev.")
    p_scan.add_argument("--offline", "--no-scope-check", dest="offline", action="store_true", help="Run strictly offline without network metadata/diff requests.")
    p_scan.add_argument("--auth-helpers", default=None, help="Comma-separated enterprise RBAC guard helpers (e.g. AuthGuard::requireAdmin,check_enterprise_role).")
    p_scan.add_argument("--out", help="Custom output JSON path (default: <workspace>/state/<slug>/raw_candidates.json).")
    p_scan.add_argument("-q", "--quiet", action="store_true", help="Print compact single-line summary.")
    p_scan.set_defaults(func=cmd_scan)

    # 3. verify
    p_ver = subparsers.add_parser(
        "verify",
        parents=[ws_parent],
        help="Verify surface_map/trace/verdict JSON schemas, verbatim disk citations, and CVSS v3.1 math.",
    )
    p_ver.add_argument("path", help="Path to state/<slug> directory, handoff .json file, or advisory folder.")
    p_ver.add_argument("--source-root", help="Plugin source directory (auto-inferred in <workspace>/targets or examples/targets if omitted).")
    p_ver.add_argument("--finding-dir", action="store_true", help="Treat <path> as a packaged security advisory directory.")
    p_ver.add_argument("--target-slug", help="Expected plugin slug when validating an advisory directory.")
    p_ver.set_defaults(func=cmd_verify)

    # 4. discover
    p_disc = subparsers.add_parser(
        "discover",
        parents=[ws_parent],
        help="Query WordPress.org Plugin API in parallel and optionally rank plugin attack surface.",
    )
    p_disc.add_argument("--focus", choices=["balanced", "mvdp", "bac", "xss"], default="balanced", help="Surface ranking focus profile.")
    p_disc.add_argument("--browse", choices=["updated", "popular", "new"], default="updated")
    p_disc.add_argument("--tag", default="", help="Comma-separated WordPress.org tags.")
    p_disc.add_argument("--search", default="", help="Comma-separated search keywords.")
    p_disc.add_argument("--pages", type=int, default=1, help="Pages per query source (default: 1).")
    p_disc.add_argument("--min-installs", type=int, default=1000)
    p_disc.add_argument("--max-installs", type=int, default=5_000_000)
    p_disc.add_argument("--max-age-days", type=int, default=scan_surface.MAX_ACTIVE_PLUGIN_AGE_DAYS)
    p_disc.add_argument("--limit", type=int, default=15, help="Max candidate rows to display (default: 15).")
    p_disc.add_argument("--sieve", type=int, default=0, help="Download and statically score top N plugins into <workspace>.")
    p_disc.add_argument("--workers", type=int, default=6, help="Parallel API worker count.")
    p_disc.set_defaults(func=cmd_discover)

    # 5. cvss
    p_cvss = subparsers.add_parser(
        "cvss",
        parents=[ws_parent],
        help="Calculate exact FIRST.org CVSS v3.1 Base Score and Severity from vector string(s).",
    )
    p_cvss.add_argument("vectors", nargs="+", metavar="VECTOR", help="One or more CVSS v3.1 vector strings.")
    p_cvss.set_defaults(func=cmd_cvss)

    # 6. triage
    p_tri = subparsers.add_parser(
        "triage",
        parents=[ws_parent],
        help="Run headless 2-stage LLM triage (tracer -> devils-advocate -> ground-truth verifier).",
    )
    p_tri.add_argument("target", help="Path to state/<slug> dir, surface_map.json, raw_candidates.json, or plugin dir.")
    p_tri.add_argument("--dry-run", action="store_true", help="Inspect skill routing and prompt bundle sizes offline without an API key.")
    p_tri.add_argument("--max-candidates", type=int, default=3, help="Maximum P0/P1 entry points to process (default: 3).")
    p_tri.add_argument("--source-root", help="Optional plugin source directory override.")
    p_tri.set_defaults(func=cmd_triage)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    scan_surface.configure_utf8_stdio()
    parser = build_parser()
    # Allow top-level --workspace before subcommand without being shadowed by subcommand default=None
    raw_args = list(argv) if argv is not None else sys.argv[1:]
    parsed = parser.parse_args(raw_args)
    if parsed.workspace is None and "--workspace" in raw_args:
        idx = raw_args.index("--workspace")
        if idx + 1 < len(raw_args):
            parsed.workspace = raw_args[idx + 1]
    return int(parsed.func(parsed))


if __name__ == "__main__":
    raise SystemExit(main())
