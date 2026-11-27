#!/usr/bin/env python3
"""
Deterministic Schema, Ground-Truth File:Line:Code, Anti-Wrapper-Sink & FIRST.org CVSS v3.1 Verifier.
Zero external dependencies (Python 3 standard library only).

Enforced Invariants:
1. Schema validation for `surface_map/v1`, `trace/v1`, and `verdict/v1`.
2. Ground-Truth Citation Verification (Rules R1/R3/R4):
   Opens target source files on disk and checks every cited `file` + `line` + verbatim `code`
   excerpt. Exact matches pass directly; minor line drift within `+-6` lines is auto-healed;
   citations outside `+-6` lines or paraphrased/fabricated code excerpts fail immediately.
3. Evidence-Before-Verdict Key Ordering (Rule R5):
   `flow[]` must precede `verdict` and `cvss` in `trace/v1`; `verification_layers[]` must
   precede `verdict` and `cvss_recalc` in `verdict/v1`.
4. Anti-Wrapper-Sink Invariant:
   Final `sink` nodes in `flow[]` cannot stop at internal `$this->` / `self::` / `static::`
   method wrappers without reaching a concrete PHP or WordPress execution primitive.
5. Exact FIRST.org CVSS v3.1 Vector Mathematics & Report Hygiene (`--finding-dir`).

Usage:
  python scripts/verify_handoff.py examples/state/demo-booking-portal --source-root examples/targets/demo-booking-portal
  python scripts/verify_handoff.py --cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N"
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
import re
import sys
import zipfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKSPACE_ROOT = REPO_ROOT
LINE_DRIFT_WINDOW = 6


def configure_utf8_stdio() -> None:
    """Configure UTF-8 output safely across Windows PowerShell, macOS, and Linux terminals."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                pass


def resolve_workspace_dir(workspace: str | Path | None = None) -> Path:
    """Resolve active working directory from explicit arg, WP_SAST_WORKSPACE env var, or ./workspace."""
    raw = workspace or os.environ.get("WP_SAST_WORKSPACE")
    if raw:
        return Path(raw).expanduser().resolve()
    return (Path.cwd() / "workspace").resolve()


def norm_ws(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def detect_target_version(
    src_root: Path | None,
    slug: str | None = None,
    state_dir: Path | None = None,
    workspace_dir: Path | None = None,
) -> str | None:
    ws = workspace_dir or resolve_workspace_dir()
    if state_dir is not None:
        rc_local = state_dir / "raw_candidates.json"
        if rc_local.is_file():
            try:
                rc = json.loads(rc_local.read_text(encoding="utf-8"))
                v = (rc.get("summary") or {}).get("plugin_version")
                if v:
                    return str(v).strip()
            except Exception:  # noqa: BLE001
                pass
    if slug:
        for rc_path in (ws / "state" / slug / "raw_candidates.json", REPO_ROOT / "state" / slug / "raw_candidates.json"):
            if rc_path.is_file():
                try:
                    rc = json.loads(rc_path.read_text(encoding="utf-8"))
                    v = (rc.get("summary") or {}).get("plugin_version")
                    if v:
                        return str(v).strip()
                except Exception:  # noqa: BLE001
                    pass
    if not src_root or not src_root.is_dir():
        return None
    for rname in ("readme.txt", "README.txt", "README.md"):
        rp = src_root / rname
        if rp.is_file():
            try:
                txt = rp.read_text(encoding="utf-8", errors="replace")[:4000]
                m = re.search(r"(?im)^\s*Stable\s+tag\s*:\s*([0-9][0-9A-Za-z._-]*)", txt)
                if m and m.group(1).lower() != "trunk":
                    return m.group(1).strip()
            except OSError:
                pass
    for tp in sorted(src_root.glob("*.php")):
        try:
            hdr = tp.read_text(encoding="utf-8", errors="replace")[:4000]
            m = re.search(r"(?im)^\s*(?:\*\s*)?Version\s*:\s*([0-9][0-9A-Za-z._-]*)", hdr)
            if m:
                return m.group(1).strip()
        except OSError:
            pass
    return None


def roundup_cvss(val: float) -> float:
    """Official FIRST.org CVSS v3.1 Roundup function (round up to nearest tenth)."""
    int_input = round(val * 100000)
    if (int_input % 10000) == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def compute_cvss31_score(vector: str) -> float | None:
    """Compute exact CVSS v3.1 Base Score from a vector string like CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H."""
    if not isinstance(vector, str):
        return None
    v_str = vector.strip()
    if v_str.startswith("AV:"):
        v_str = "CVSS:3.1/" + v_str
    if not v_str.startswith("CVSS:3."):
        return None
    parts = v_str.split("/")
    metrics: dict[str, str] = {}
    for p in parts[1:]:
        if ":" in p:
            k, v = p.split(":", 1)
            metrics[k] = v

    req = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    if not req.issubset(metrics.keys()):
        return None

    av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
    ac_map = {"L": 0.77, "H": 0.44}
    ui_map = {"N": 0.85, "R": 0.62}
    s_val = metrics["S"]
    pr_map_u = {"N": 0.85, "L": 0.62, "H": 0.27}
    pr_map_c = {"N": 0.85, "L": 0.68, "H": 0.50}
    cia_map = {"N": 0.0, "L": 0.22, "H": 0.56}

    try:
        av = av_map[metrics["AV"]]
        ac = ac_map[metrics["AC"]]
        ui = ui_map[metrics["UI"]]
        pr = (pr_map_c if s_val == "C" else pr_map_u)[metrics["PR"]]
        c = cia_map[metrics["C"]]
        i = cia_map[metrics["I"]]
        a = cia_map[metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    if iss <= 0.0:
        return 0.0

    if s_val == "U":
        impact = 6.42 * iss
    elif s_val == "C":
        impact = 7.52 * (iss - 0.029) - 3.25 * math.pow(iss - 0.02, 15)
    else:
        return None

    exploitability = 8.22 * av * ac * pr * ui
    if s_val == "U":
        return roundup_cvss(min(impact + exploitability, 10.0))
    return roundup_cvss(min(1.08 * (impact + exploitability), 10.0))


def cvss31_severity(score: float) -> str:
    """Return official FIRST.org CVSS v3.1 Qualitative Severity Rating."""
    if score <= 0.0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


TRACK2_ALLOWED_CLASSES = frozenset({
    "payment_price_bypass", "payment_bypass", "price_manipulation",
    "cross_user_idor", "idor", "bac", "broken_access_control",
    "priv_state_mutation", "auth_bypass", "privesc", "option_write",
    "xss", "sqli", "file_op", "lfi", "rce", "ssrf", "deserialization", "csrf",
})
TRIVIAL_MEDIUM_BLOCK_RE = re.compile(
    r"(?:\bdismiss[_ ]?notice\b|\bnotice[_ ]?dismissal\b|\bhide[_ ]?banner\b"
    r"|\bonboarding[_ ]?dismiss\b|\brating[_ ]?prompt\b|\bmissing[_ ]?rate[_ ]?limit\b"
    r"|\bblind[_ ]?ssrf\b|\bself-xss\b|\bparameterless[_ ]?csrf\b"
    r"|\bpath[_ ]?disclosure\b|\bversion[_ ]?leak\b|\bAC:H\b"
    r"|\bcoming[-_ ]?soon[-_ ]?bypass\b|\bunder[-_ ]?construction[-_ ]?bypass\b"
    r"|\bsplash[-_ ]?(?:screen[-_ ]?|overlay[-_ ]?)?bypass\b|\bsite[-_ ]?offline[-_ ]?bypass\b)",
    re.IGNORECASE,
)
SPLASH_OVERLAY_BYPASS_BLOCK_RE = re.compile(
    r"(?:\bcoming[-_ ]?soon[-_ ]?(?:mode[-_ ]?|splash[-_ ]?|page[-_ ]?|screen[-_ ]?)?bypass\b"
    r"|\bunder[-_ ]?construction[-_ ]?(?:mode[-_ ]?|splash[-_ ]?|page[-_ ]?|screen[-_ ]?)?bypass\b"
    r"|\bsplash[-_ ]?(?:screen[-_ ]?|overlay[-_ ]?|gate[-_ ]?)?bypass\b"
    r"|\bsite[-_ ]?offline[-_ ]?(?:mode[-_ ]?|screen[-_ ]?)?bypass\b"
    r"|\bbypass(?:es|ing)?\s+(?:the\s+)?(?:coming[-_ ]soon|under[-_ ]construction|site[-_ ]offline|age[-_ ]gate)\s+(?:mode|screen|page|lock|gate|splash|overlay)\b)",
    re.IGNORECASE,
)
TRACK2_ACCEPTED_CLASS_RE = re.compile(
    r"(?:\bpayment\b|\bprice\b|\bcheckout\b|\bbooking\b|\bticket\b|\border\b"
    r"|\bcourse\b|\benrollment\b|\bidor\b|\bbroken access control\b|\bauthorization\b"
    r"|\bcross-site scripting\b|\bxss\b|\bsql injection\b|\bsqli\b"
    r"|\barbitrary file\b|\blfi\b|\bcsrf\b|\binformation disclosure\b|\bprivileged\b|\boption\b)",
    re.IGNORECASE,
)
SHORTCODE_EXTERNAL_FEED_RE = re.compile(
    r"\[[a-z0-9_-]+[^\]]*(?:https?://[^\s\"'\]]*(?:webhook\.site|attacker|evil|malicious|interactsh|oast\.)"
    r"|(?:import_file|feed_url|rss_url|csv_url|json_url|xml_url|playlist|source_url|remote_url)\s*=\s*[\"']https?://[^\"']*(?:webhook\.site|attacker|evil|malicious))",
    re.IGNORECASE,
)
INTERNAL_METHOD_CALL_RE = re.compile(
    r"(?:\$this\s*->|(?:self|static|parent)\s*::)\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\("
)
NATIVE_SINK_PRIMITIVE_RE = re.compile(
    r"(?:\$wpdb\s*->\s*(?:query|get_results|get_row|get_var|get_col|insert|update|delete|replace|prepare)\s*\("
    r"|\b(?:mysqli_query|update_option|add_option|delete_option|update_site_option|delete_site_option|get_option"
    r"|update_user_meta|add_user_meta|delete_user_meta|get_user_meta|update_post_meta|add_post_meta|delete_post_meta|get_post_meta"
    r"|update_metadata|add_metadata|delete_metadata|get_metadata"
    r"|get_userdata|get_user_by|get_users|get_post|get_posts|wp_insert_user|wp_update_user|wp_delete_user|wp_set_password"
    r"|wp_set_auth_cookie|wp_set_current_user|wp_signon|wp_insert_post|wp_update_post|wp_delete_post|wp_trash_post"
    r"|wp_insert_comment|wp_update_comment|wp_delete_comment|wp_mail|wp_localize_script|wp_add_inline_script|register_rest_field"
    r"|wc_get_order|wc_create_order|unlink|wp_delete_file|rmdir|file_put_contents|file_get_contents|fwrite|fputs|fopen"
    r"|readfile|fpassthru|move_uploaded_file|wp_handle_upload|wp_handle_sideload|media_handle_sideload|media_sideload_image"
    r"|download_url|copy|rename|load_template|extractTo|unserialize|maybe_unserialize|extract|parse_str"
    r"|simplexml_load_string|simplexml_load_file|loadXML"
    r"|call_user_func|call_user_func_array|eval|exec|shell_exec|system|passthru|proc_open|popen"
    r"|wp_remote_get|wp_remote_post|wp_remote_request|wp_safe_remote_get|wp_safe_remote_post|curl_exec"
    r"|do_shortcode|apply_filters|do_action|wp_redirect|wp_safe_redirect|header|setcookie"
    r"|wp_send_json|wp_send_json_success|rest_ensure_response"
    r"|print_r|var_dump|var_export|printf|vprintf)\s*\("
    r"|\bWP_REST_Response\b"
    r"|\b(?:include|include_once|require|require_once|echo|print)\b|<\?="
    r"|->\s*(?:set_role|add_role|remove_role|add_cap|remove_cap|update_status|payment_complete|set_total|calculate_totals|update_meta_data|save_meta_data|delete_meta_data|loadXML)\s*\("
    r"|\.innerHTML|\.outerHTML|\.html\s*\(|insertAdjacentHTML\s*\(|\|\s*raw\b|\{\{\{)"
)


class Verifier:
    def __init__(self, source_root: Path | None, slug: str | None = None, drift_window: int = LINE_DRIFT_WINDOW) -> None:
        self.source_root = source_root
        self.slug = slug or (source_root.name if source_root else None)
        self.drift_window = max(0, drift_window)
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.auto_healed: list[str] = []
        self._file_cache: dict[Path, list[str]] = {}

    def err(self, msg: str) -> None:
        self.errors.append(msg)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)

    def _read_lines(self, rel_file: str) -> list[str] | None:
        if not self.source_root:
            self.err(f"Cannot verify file '{rel_file}': source_root is unknown.")
            return None
        if Path(rel_file).is_absolute() or "\\" in rel_file:
            self.err(f"Rule R4 violation: path '{rel_file}' must be relative with forward slashes.")
            return None
        full = (self.source_root / rel_file).resolve()
        try:
            full.relative_to(self.source_root.resolve())
        except ValueError:
            self.err(f"Rule R4 violation: path '{rel_file}' escapes source_root.")
            return None
        if full not in self._file_cache:
            if not full.is_file():
                slug_prefix = self.source_root.name + "/"
                if rel_file.startswith(slug_prefix):
                    alt_rel = rel_file[len(slug_prefix) :]
                    alt_full = (self.source_root / alt_rel).resolve()
                    if alt_full.is_file():
                        self._file_cache[full] = alt_full.read_text(encoding="utf-8", errors="replace").splitlines()
                        return self._file_cache[full]
                self.err(f"Rule R1 violation: cited file does not exist on disk: {rel_file} (resolved: {full})")
                return None
            self._file_cache[full] = full.read_text(encoding="utf-8", errors="replace").splitlines()
        return self._file_cache[full]

    def verify_cite(self, ctx: str, obj: dict[str, Any], require_code: bool = True) -> None:
        if obj.get("verified") is False:
            return
        rel_file = obj.get("file")
        line_no = obj.get("line")
        code = obj.get("code")

        if not isinstance(rel_file, str) or not rel_file.strip() or rel_file == "…":
            self.err(f"{ctx}: invalid or placeholder 'file': {rel_file!r}")
            return
        if "\\" in rel_file or (self.source_root and rel_file.startswith(self.source_root.name + "/")):
            clean_rel = rel_file.replace("\\", "/")
            if self.source_root and clean_rel.startswith(self.source_root.name + "/"):
                clean_rel = clean_rel[len(self.source_root.name) + 1 :]
            if self.source_root and not Path(clean_rel).is_absolute() and (self.source_root / clean_rel).is_file():
                obj["file"] = clean_rel
                rel_file = clean_rel
                self.auto_healed.append(f"{ctx}: normalized file path -> {clean_rel}")
        if not isinstance(line_no, int) or line_no < 1:
            self.err(f"{ctx}: 'line' must be a positive integer, got {line_no!r}")
            return
        if require_code and (not isinstance(code, str) or not code.strip() or code.strip() == "…"):
            self.err(f"{ctx}: missing or placeholder verbatim 'code' excerpt at {rel_file}:{line_no}")
            return

        lines = self._read_lines(rel_file)
        if lines is None:
            return
        if not require_code:
            if line_no > len(lines):
                self.err(f"{ctx}: cited line {line_no} exceeds file length ({len(lines)} lines) in {rel_file}")
            return

        assert isinstance(code, str)
        code_norm = norm_ws(code)
        raw_code_lines = [cl for cl in code.strip().splitlines() if norm_ws(cl)]
        span_len = max(1, len(raw_code_lines))

        # 1. Exact check at cited line_no
        if line_no <= len(lines):
            exact_slice = norm_ws(" ".join(lines[line_no - 1 : min(len(lines), line_no - 1 + span_len)]))
            if code_norm and code_norm in exact_slice:
                return

        # 2. Bounded auto-heal within [line_no - drift_window, line_no + drift_window]
        win_start = max(1, line_no - self.drift_window)
        win_end = min(len(lines), line_no + self.drift_window)
        if win_start <= win_end and len(code_norm) >= 4:
            for check_span in (span_len, max(span_len, 3)):
                candidates_idx: list[int] = []
                for cand_ln in range(win_start, win_end + 1):
                    disk_slice = norm_ws(" ".join(lines[cand_ln - 1 : min(len(lines), cand_ln - 1 + check_span)]))
                    if disk_slice and code_norm in disk_slice:
                        candidates_idx.append(cand_ln)
                if candidates_idx:
                    best_line = min(candidates_idx, key=lambda x: abs(x - line_no))
                    if best_line != line_no:
                        obj["line"] = best_line
                        self.auto_healed.append(
                            f"{ctx}: auto-healed drifted line {rel_file}:{line_no} -> {best_line} (within +-{self.drift_window})"
                        )
                    return

        if line_no > len(lines):
            self.err(f"{ctx}: cited line {line_no} exceeds file length ({len(lines)} lines) in {rel_file}")
            return
        actual_preview = " | ".join(
            f"L{i}: {lines[i - 1].strip()}" for i in range(max(1, line_no - 2), min(len(lines), line_no + 2) + 1)
        )
        self.err(
            f"{ctx}: R1/R3 ground-truth mismatch at {rel_file}:{line_no} (not found within +-{self.drift_window} lines)!\n"
            f"    Cited code : {code.strip()!r}\n"
            f"    Actual disk: {actual_preview}"
        )

    def verify_cvss_object(
        self,
        ctx: str,
        cvss_obj: dict[str, Any],
        min_score: float = 4.0,
        parent_data: dict[str, Any] | None = None,
    ) -> None:
        score = cvss_obj.get("score")
        vector = cvss_obj.get("vector")
        if not isinstance(score, (int, float)):
            self.err(f"{ctx}: 'score' must be a number, got {score!r}")
            return
        if not isinstance(vector, str) or not (vector.startswith("CVSS:3.") or vector.startswith("AV:")):
            self.err(f"{ctx}: 'vector' must be a valid CVSS v3.1 string ('CVSS:3.1/AV:...'), got {vector!r}")
            return
        calc = compute_cvss31_score(vector)
        if calc is None:
            self.err(f"{ctx}: malformed CVSS v3.1 vector '{vector}'")
            return
        if abs(float(score) - calc) > 0.01:
            self.err(
                f"{ctx}: CVSS arithmetic mismatch! Claimed score={score}, but vector '{vector}' "
                f"mathematically computes to {calc}. Fix either the vector or the score."
            )
        if min_score > 0 and calc < min_score:
            self.err(
                f"{ctx}: CVSS score ({calc}) is below the >= {min_score:.1f} floor. "
                "Drop or evaluate multi-step chaining via skills/chain-builder/SKILL.md."
            )
            return
        if calc < 6.0 and parent_data is not None:
            track = str(parent_data.get("acceptance_track") or "")
            v_class = str(parent_data.get("vuln_class") or "").strip().lower()
            ctx_blob = json.dumps(parent_data, ensure_ascii=False)
            trivial_hit = TRIVIAL_MEDIUM_BLOCK_RE.search(ctx_blob)
            if trivial_hit:
                self.err(
                    f"{ctx}: CVSS {calc} (4.0-5.9 Track 2) rejected due to disqualified low-impact pattern '{trivial_hit.group(0)}'."
                )
            if ctx.startswith("verdict/") and track != "Track2_Valid_Medium":
                self.err(
                    f"{ctx}: CVSS {calc} (< 6.0) requires acceptance_track='Track2_Valid_Medium' confirming a hard-boundary security impact."
                )
            elif ctx.startswith("trace/") and track != "Track2_Valid_Medium" and v_class not in TRACK2_ALLOWED_CLASSES:
                self.err(
                    f"{ctx}: CVSS {calc} (< 6.0) requires acceptance_track='Track2_Valid_Medium' or an explicit Track-2 vuln_class."
                )

    def verify_surface_map(self, data: dict[str, Any]) -> None:
        eps = data.get("entry_points")
        if not isinstance(eps, list):
            self.err("surface_map/v1: 'entry_points' must be a list.")
            return
        for i, ep in enumerate(eps):
            ctx = f"entry_points[{i}] ({ep.get('id', '?')})"
            for req in ("id", "kind", "hook", "handler", "privilege", "priority"):
                if req not in ep:
                    self.err(f"{ctx}: missing required key '{req}'")
            handler = ep.get("handler") or {}
            if isinstance(handler, dict) and handler.get("file"):
                self.verify_cite(f"{ctx}.handler", handler, require_code=False)
            for j, p in enumerate(ep.get("params_in") or []):
                self.verify_cite(f"{ctx}.params_in[{j}]", p, require_code=True)
            for j, a in enumerate(ep.get("auth_checks_present") or []):
                self.verify_cite(f"{ctx}.auth_checks_present[{j}]", a, require_code=True)
            for j, s in enumerate(ep.get("sink_hints") or []):
                self.verify_cite(f"{ctx}.sink_hints[{j}]", s, require_code=True)
        for i, sk in enumerate(data.get("skipped") or []):
            if isinstance(sk, dict) and sk.get("file") and sk.get("line"):
                self.verify_cite(f"skipped[{i}] ({sk.get('hook', '?')})", sk, require_code=bool(sk.get("code")))

    def verify_trace(self, data: dict[str, Any]) -> None:
        for req in ("entry_point_id", "flow", "sanitizers_seen", "guards_seen", "wp_implicit_checks", "gaps", "verdict"):
            if req not in data:
                self.err(f"trace/v1: missing required key '{req}'")

        keys = list(data.keys())
        if "flow" in keys:
            if "verdict" in keys and keys.index("verdict") < keys.index("flow"):
                self.err(
                    "trace/v1 key-order violation: 'verdict' appears BEFORE 'flow'. "
                    "Evidence keys MUST precede 'verdict' and 'cvss'."
                )
            if "cvss" in keys and keys.index("cvss") < keys.index("flow"):
                self.err(
                    "trace/v1 key-order violation: 'cvss' appears BEFORE 'flow'. "
                    "Evidence keys MUST precede 'verdict' and 'cvss'."
                )

        flow = data.get("flow") or []
        if not isinstance(flow, list) or not flow:
            self.err("trace/v1: 'flow' must be a non-empty list.")
        for i, node in enumerate(flow):
            self.verify_cite(f"flow[{i}] (step {node.get('step')})", node, require_code=True)

        sink_nodes = [n for n in flow if isinstance(n, dict) and n.get("role") == "sink"]
        if sink_nodes:
            last_sink = sink_nodes[-1]
            sink_code = str(last_sink.get("code") or "")
            m_wrap = INTERNAL_METHOD_CALL_RE.search(sink_code)
            if m_wrap and not NATIVE_SINK_PRIMITIVE_RE.search(sink_code):
                self.err(
                    f"trace/v1 anti-wrapper-sink violation at {last_sink.get('file')}:{last_sink.get('line')}: "
                    f"final sink node only calls internal method '{m_wrap.group(0).strip()}' without any native PHP/WP execution primitive. "
                    f"Trace at least 1 level deeper into '{m_wrap.group(1)}()'!"
                )

        for i, san in enumerate(data.get("sanitizers_seen") or []):
            self.verify_cite(f"sanitizers_seen[{i}]", san, require_code=False)

        for i, gd in enumerate(data.get("guards_seen") or []):
            self.verify_cite(f"guards_seen[{i}]", gd, require_code=False)
            if gd.get("kind") == "nonce" and gd.get("effective") is False:
                ns = gd.get("nonce_source")
                if not isinstance(ns, dict) or not ns.get("file") or not ns.get("line"):
                    self.err(
                        f"guards_seen[{i}]: Nonce marked effective:false WITHOUT 'nonce_source' (file+line+code where "
                        "wp_create_nonce/wp_nonce_field exposes this nonce to an unprivileged caller)."
                    )
                else:
                    self.verify_cite(f"guards_seen[{i}].nonce_source", ns, require_code=True)

        wp_checks = data.get("wp_implicit_checks")
        if not isinstance(wp_checks, dict):
            self.err("trace/v1: 'wp_implicit_checks' must be an object checking wp_magic_quotes and prepared_statements.")
        else:
            for k in ("wp_magic_quotes_status", "sink_uses_prepared_values"):
                if k not in wp_checks:
                    self.err(f"trace/v1.wp_implicit_checks: missing '{k}'")

        pivots = data.get("pivot_checks")
        verdict = data.get("verdict")
        gaps = data.get("gaps") or []

        if verdict == "vulnerable":
            if gaps:
                self.err("trace/v1: verdict is 'vulnerable' but 'gaps' is non-empty. A chain with gaps MUST be 'inconclusive'.")
            if any(n.get("verified") is False for n in flow):
                self.err("trace/v1: verdict is 'vulnerable' but one or more flow nodes have verified:false.")
            if not any(n.get("role") == "sink" or "sink" in str(n.get("source", "")).lower() for n in flow):
                self.err("trace/v1: verdict is 'vulnerable' but flow[] has no node with role:'sink'.")
            cvss = data.get("cvss") or {}
            self.verify_cvss_object("trace/v1.cvss", cvss, min_score=4.0, parent_data=data)
            trace_blob = json.dumps(data, ensure_ascii=False)
            splash_hit = SPLASH_OVERLAY_BYPASS_BLOCK_RE.search(trace_blob)
            if splash_hit:
                self.err(
                    f"trace/v1: Disqualified by General False-Positive Policy (matched '{splash_hit.group(0)}'): "
                    "read-only splash / coming-soon overlay bypasses do not cross a server-side security boundary."
                )

        elif verdict == "safe":
            eff_san = [s for s in (data.get("sanitizers_seen") or []) if s.get("effective") is True]
            eff_gd = [g for g in (data.get("guards_seen") or []) if g.get("effective") is True]
            if not eff_san and not eff_gd:
                self.err("trace/v1: verdict is 'safe' without any effective:true sanitizer or guard. Use 'inconclusive' if unproven.")
            if not isinstance(pivots, dict) or not pivots.get("sibling_endpoints_checked"):
                self.warn(
                    "trace/v1: verdict is 'safe' without 'pivot_checks.sibling_endpoints_checked'. "
                    "Always verify sibling AJAX/REST/switch branches calling the same model/sink before closing!"
                )

    def verify_verdict(self, data: dict[str, Any]) -> None:
        for req in ("entry_point_id", "claim_under_test", "verdict"):
            if req not in data:
                self.err(f"verdict/v1: missing required key '{req}'")

        layers_key = (
            "verification_layers"
            if "verification_layers" in data
            else ("attacks" if "attacks" in data else None)
        )
        if layers_key is None:
            self.err("verdict/v1: missing required key 'verification_layers'")

        keys = list(data.keys())
        if layers_key and layers_key in keys:
            if "verdict" in keys and keys.index("verdict") < keys.index(layers_key):
                self.err(f"verdict/v1 key-order violation: 'verdict' must appear AFTER '{layers_key}[]'.")
            if "cvss_recalc" in keys and keys.index("cvss_recalc") < keys.index(layers_key):
                self.err(f"verdict/v1 key-order violation: 'cvss_recalc' must appear AFTER '{layers_key}[]'.")
            if "cvss" in keys and keys.index("cvss") < keys.index(layers_key):
                self.err(f"verdict/v1 key-order violation: 'cvss' must appear AFTER '{layers_key}[]'.")

        layers = (data.get(layers_key) if layers_key else None) or []
        if layers_key and not isinstance(data.get(layers_key), list):
            self.err(f"verdict/v1: '{layers_key}' must be a list.")
            layers = []
        for i, lyr in enumerate(layers):
            if lyr.get("result") != "unverifiable" and lyr.get("file"):
                self.verify_cite(f"{layers_key}[{i}] ({lyr.get('layer')})", lyr, require_code=True)

        verdict = data.get("verdict")
        if verdict == "CONFIRMED":
            if len(layers) < 3:
                self.err(
                    f"verdict/v1: 'CONFIRMED' requires at least 3 distinct falsification layers in '{layers_key or 'verification_layers'}[]' "
                    f"(got {len(layers)})."
                )
            for lyr in layers:
                res = str(lyr.get("result", ""))
                if res.startswith("neutralizes"):
                    self.err(f"verdict/v1: 'CONFIRMED' contradicts verification layer '{lyr.get('layer')}' with result='{res}'.")
            triage_gate = data.get("triage_gate")
            if not isinstance(triage_gate, dict) or len(triage_gate) < 7:
                self.warn(
                    "verdict/v1: 'triage_gate' (Q1-Q7 explicit answers) should be included on all CONFIRMED verdicts."
                )
            cvss_recalc = data.get("cvss_recalc")
            if not isinstance(cvss_recalc, dict):
                self.err("verdict/v1: 'cvss_recalc' is required when verdict is 'CONFIRMED'.")
            else:
                self.verify_cvss_object("verdict/v1.cvss_recalc", cvss_recalc, min_score=4.0, parent_data=data)
            verdict_blob = json.dumps(data, ensure_ascii=False)
            if SHORTCODE_EXTERNAL_FEED_RE.search(verdict_blob):
                self.err(
                    "verdict/v1: 'CONFIRMED' rejected — administrator-configured shortcode pointing to external feed URL."
                )
            splash_hit = SPLASH_OVERLAY_BYPASS_BLOCK_RE.search(verdict_blob)
            if splash_hit:
                self.err(
                    f"verdict/v1: 'CONFIRMED' disqualified by General False-Positive Policy (matched '{splash_hit.group(0)}')."
                )
        elif verdict == "REJECTED":
            if not data.get("kill_reason"):
                self.err("verdict/v1: 'REJECTED' requires a non-null 'kill_reason'.")
        elif verdict == "NEEDS_EVIDENCE":
            if not data.get("required_next_evidence"):
                self.err("verdict/v1: 'NEEDS_EVIDENCE' requires non-empty 'required_next_evidence[]'.")


def infer_slug_from_path(jpath: Path) -> str | None:
    resolved = jpath.resolve()
    parts = list(resolved.parts)
    for idx, part in enumerate(parts):
        if part.lower() == "state" and idx + 1 < len(parts):
            cand = parts[idx + 1]
            if not cand.endswith(".json"):
                return cand
    return None


def _is_valid_rel_source_root(val: str) -> bool:
    if not val or "\\" in val or Path(val).is_absolute():
        return False
    parts = val.split("/")
    return ".." not in parts and ("targets" in parts)


def _infer_source_root(
    slug: str | None,
    src_root_hint: str | None,
    source_root_override: str | None,
    workspace_dir: Path,
) -> Path | None:
    if source_root_override:
        cand = Path(source_root_override).expanduser()
        if cand.is_dir():
            return cand.resolve()
        if not cand.is_absolute() and (REPO_ROOT / cand).is_dir():
            return (REPO_ROOT / cand).resolve()
        return cand.resolve()

    candidates: list[Path] = []
    if src_root_hint:
        hint_p = Path(src_root_hint)
        if not hint_p.is_absolute():
            candidates.extend([workspace_dir / hint_p, Path.cwd() / hint_p, REPO_ROOT / hint_p])
        else:
            candidates.append(hint_p)
    if slug:
        candidates.extend([
            workspace_dir / "targets" / slug,
            Path.cwd() / "targets" / slug,
            REPO_ROOT / "targets" / slug,
            REPO_ROOT / "examples" / "targets" / slug,
        ])
    for cand in candidates:
        if cand.is_dir():
            return cand.resolve()
    if slug:
        return (workspace_dir / "targets" / slug).resolve()
    return None


def verify_single_file(
    jpath: Path,
    source_root_override: str | None = None,
    write_auto_heal: bool = True,
    workspace_dir: Path | None = None,
) -> int:
    ws = workspace_dir or resolve_workspace_dir()
    if not jpath.is_file():
        print(f"[FAIL] File not found: {jpath}", file=sys.stderr)
        return 1

    try:
        raw = jpath.read_text(encoding="utf-8")
        data = json.loads(raw)
    except Exception as exc:
        print(f"[FAIL] Invalid JSON in {jpath}: {exc}", file=sys.stderr)
        return 1

    schema = data.get("schema")
    inferred_slug = infer_slug_from_path(jpath)
    target_field = data.get("target")
    slug: str | None = inferred_slug
    src_root_hint: str | None = None
    if isinstance(target_field, dict):
        slug = str(target_field.get("slug") or inferred_slug or "").strip() or None
        raw_sr = target_field.get("source_root")
        src_root_hint = str(raw_sr).strip() if raw_sr else None
    elif isinstance(target_field, str) and target_field.strip():
        t_clean = target_field.strip().replace("\\", "/")
        if "targets/" in t_clean:
            slug = slug or t_clean.split("targets/", 1)[1].split("/")[0]
            src_root_hint = t_clean
        else:
            slug = slug or t_clean

    src_root = _infer_source_root(slug, src_root_hint, source_root_override, ws)
    v = Verifier(src_root, slug=slug)
    disk_ver = detect_target_version(src_root, slug, workspace_dir=ws)

    if slug and not isinstance(target_field, dict):
        data["target"] = {
            "slug": slug,
            "version": disk_ver or "unknown",
            "source_root": f"targets/{slug}",
        }
        target_field = data["target"]
        v.auto_healed.append(f"target: converted string/missing target -> dict ({slug} v{disk_ver})")
    elif isinstance(target_field, dict) and slug:
        cur_sr = str(target_field.get("source_root") or "")
        if not _is_valid_rel_source_root(cur_sr):
            target_field["source_root"] = f"targets/{slug}"
            v.auto_healed.append(f"target.source_root: normalized -> targets/{slug}")

    if isinstance(target_field, dict) and slug and disk_ver:
        file_ver = str(target_field.get("version") or "").strip()
        if file_ver and file_ver.lower() not in ("unknown", "none") and file_ver != disk_ver:
            v.err(
                f"[STALE-VERSION] {jpath.name} was generated for v{file_ver}, but source root for '{slug}' is v{disk_ver}!"
            )
        elif not file_ver or file_ver.lower() in ("unknown", "none"):
            target_field["version"] = disk_ver
            v.auto_healed.append(f"target.version: populated missing version -> {disk_ver}")

    if schema == "surface_map/v1":
        v.verify_surface_map(data)
    elif schema == "trace/v1":
        v.verify_trace(data)
    elif schema == "verdict/v1":
        v.verify_verdict(data)
    else:
        v.err(f"Unknown or missing 'schema' field: {schema!r}")

    if write_auto_heal and v.auto_healed and not v.errors:
        try:
            jpath.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
            print(f"[AUTO-HEALED] {jpath.as_posix()}: applied {len(v.auto_healed)} automatic fix(es) ({'; '.join(v.auto_healed[:4])})")
        except OSError:
            pass

    for w in v.warnings:
        print(f"[WARN] {w}")

    if v.errors:
        print(f"[FAIL] {jpath.as_posix()} failed verification with {len(v.errors)} error(s):", file=sys.stderr)
        for e in v.errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"[PASS] {jpath.as_posix()} ({schema}) -- all citations, CVSS v3.1 math, and invariants verified against disk.")
    return 0


def verify_close_gate(
    state_dir: Path,
    source_root_override: str | None = None,
    workspace_dir: Path | None = None,
) -> int:
    """Enforce Full-Surface Close Gate across surface_map.json, traces/*.trace.json, and verdicts/*.verdict.json."""
    ws = workspace_dir or resolve_workspace_dir()
    map_path = state_dir / "surface_map.json"
    raw_path = state_dir / "raw_candidates.json"
    slug = state_dir.resolve().name
    if not map_path.is_file():
        print(
            f"[CLOSE-GATE FAIL] {state_dir.as_posix()} has NO surface_map.json!",
            file=sys.stderr,
        )
        return 1

    rc = verify_single_file(map_path, source_root_override, workspace_dir=ws)
    if rc != 0:
        return rc

    needs_trace = False
    reason = ""
    raw_has_surface = False
    raw_data: dict[str, Any] = {}
    if raw_path.is_file():
        try:
            raw_data = json.loads(raw_path.read_text(encoding="utf-8"))
            summary = raw_data.get("summary") or {}
            hs = int(summary.get("audit_hard_sink_hotspots") or 0)
            p0 = int(summary.get("p0_unauth_candidates") or 0)
            chg = int(summary.get("recent_security_changelog_hits") or 0)
            new_s = int(summary.get("newly_added_with_sinks_count") or 0)
            if hs > 0 or p0 > 0 or chg > 0 or new_s > 0:
                raw_has_surface = True
                reason = f"raw_candidates.json has p0={p0}, hard_sinks={hs}, changelog_hits={chg}, new_surface_sinks={new_s}"
        except Exception:  # noqa: BLE001
            pass

    map_data = json.loads(map_path.read_text(encoding="utf-8"))
    eps = map_data.get("entry_points") or []
    skipped = map_data.get("skipped") or []
    p0_p1_eps = [ep for ep in eps if str(ep.get("priority", "")).upper() in ("P0", "P1")]

    if p0_p1_eps:
        needs_trace = True
        reason = f"surface_map.json has {len(p0_p1_eps)} active P0/P1 entry point(s) requiring trace"
    elif raw_has_surface and not skipped and not eps:
        needs_trace = True
        reason = f"{reason}, and surface_map.json has 0 entry_points and 0 verified skipped[] guards"

    traces_dir = state_dir / "traces"
    trace_files = sorted(traces_dir.glob("*.trace.json")) if traces_dir.is_dir() else []
    if needs_trace and not trace_files:
        print(
            f"[CLOSE-GATE FAIL] {state_dir.as_posix()} cannot be closed ({reason}) "
            f"without tracing active P0/P1 entry_points or documenting verified guards in skipped[]!",
            file=sys.stderr,
        )
        return 1

    covered_ep_ids: set[str] = set()
    traced_files_low: set[str] = set()
    unreviewed_vuln_traces: list[str] = []
    verdicts_dir = state_dir / "verdicts"
    for tf in trace_files:
        if verify_single_file(tf, source_root_override, workspace_dir=ws) != 0:
            return 1
        try:
            tdata = json.loads(tf.read_text(encoding="utf-8"))
            epid = str(tdata.get("entry_point_id") or "").strip()
            if epid:
                covered_ep_ids.add(epid.upper())
            covers_txt = str(tdata.get("covers") or "") + " " + tf.stem
            for m_ep in re.findall(r"\bEP-\d+[A-Za-z]?\b", covers_txt, re.IGNORECASE):
                covered_ep_ids.add(m_ep.upper())
            for node in (tdata.get("flow") or []):
                if isinstance(node, dict) and node.get("file"):
                    traced_files_low.add(str(node["file"]).replace("\\", "/").lower())
            if tdata.get("verdict") == "vulnerable":
                expected_vf = verdicts_dir / tf.name.replace(".trace.json", ".verdict.json")
                alt_vf = verdicts_dir / f"{epid}.verdict.json" if epid else expected_vf
                if not expected_vf.is_file() and not alt_vf.is_file():
                    unreviewed_vuln_traces.append(tf.name)
                else:
                    vf_to_check = expected_vf if expected_vf.is_file() else alt_vf
                    if verify_single_file(vf_to_check, source_root_override, workspace_dir=ws) != 0:
                        return 1
        except Exception:  # noqa: BLE001
            pass

    if unreviewed_vuln_traces:
        print(
            f"[CLOSE-GATE FAIL] {state_dir.as_posix()} has 'vulnerable' trace(s) with NO devils-advocate verdict.json: "
            f"{unreviewed_vuln_traces}!",
            file=sys.stderr,
        )
        return 1

    if p0_p1_eps:
        missing_eps = [
            str(ep.get("id"))
            for ep in p0_p1_eps
            if str(ep.get("id") or "").upper() not in covered_ep_ids
        ]
        if missing_eps:
            print(
                f"[CLOSE-GATE FAIL] {state_dir.as_posix()} has untraced P0/P1 entry_points in surface_map.json: "
                f"{missing_eps} (traced: {sorted(covered_ep_ids)}).",
                file=sys.stderr,
            )
            return 1

    raw_summary = (raw_data.get("summary") or {}) if raw_data else {}
    enforce_full_coverage = bool(
        raw_data
        and (
            "specialist_hotspots_count" in raw_summary
            or "newly_added_surface_count" in raw_summary
            or bool((raw_data.get("patch_diff_analysis") or {}).get("newly_added_functions_and_hooks"))
        )
    )
    if enforce_full_coverage:
        cited_files_low = {
            str(sk.get("file") or "").replace("\\", "/").lower()
            for sk in skipped
            if isinstance(sk, dict) and sk.get("file")
        } | traced_files_low
        for ep in eps:
            if isinstance(ep, dict):
                h_ep = ep.get("handler") or {}
                if isinstance(h_ep, dict) and h_ep.get("file"):
                    cited_files_low.add(str(h_ep.get("file")).replace("\\", "/").lower())
                for sh in (ep.get("sink_hints") or []):
                    if isinstance(sh, dict) and sh.get("file"):
                        cited_files_low.add(str(sh.get("file")).replace("\\", "/").lower())

        is_oos_skip = any(str(sk.get("hook") or "") == "target_scope_gate" for sk in skipped if isinstance(sk, dict))
        if not is_oos_skip:
            unreviewed_items: list[str] = []
            seen_files: set[str] = set()

            for hs in (raw_data.get("hard_sink_hotspots") or [])[:12]:
                hfile = str(hs.get("file") or "").replace("\\", "/")
                hfile_low = hfile.lower()
                if not hfile_low or hfile_low in seen_files or any(tp in hfile_low for tp in ("vendor/", "freemius/", "action-scheduler/", "node_modules/")):
                    continue
                if hfile_low not in cited_files_low:
                    seen_files.add(hfile_low)
                    unreviewed_items.append(
                        f"[{hs.get('category')}] {hfile}:{hs.get('line')} (fn {hs.get('enclosing_function')})"
                    )

            hard_sink_types = {"sql_raw", "sql_mut", "option_write", "role_mutation", "file_op", "deserialization", "code_exec", "xss_echo", "payment_order", "state_or_post_mut", "ssrf"}
            for cand in (raw_data.get("candidates") or [])[:12]:
                if cand.get("triage_hint") not in ("P0_UNAUTH_CANDIDATE", "P1_OR_P0_NEEDS_READ"):
                    continue
                sinks = [
                    s.get("type", "")
                    for s in (cand.get("sinks_in_window") or [])
                    if str(s.get("type") or "").replace("_2hop", "") in hard_sink_types
                ]
                if not sinks:
                    continue
                h_obj = cand.get("handler") if isinstance(cand.get("handler"), dict) else {}
                r_obj = cand.get("registered_at") if isinstance(cand.get("registered_at"), dict) else {}
                cfile = str(h_obj.get("file") or r_obj.get("file") or "").replace("\\", "/")
                cfile_low = cfile.lower()
                cline = h_obj.get("line") or r_obj.get("line")
                if not cfile_low or cfile_low in seen_files:
                    continue
                if cfile_low not in cited_files_low:
                    seen_files.add(cfile_low)
                    unreviewed_items.append(
                        f"[{cand.get('triage_hint')} {cand.get('hook')}] {cfile}:{cline} (sinks={','.join(sinks[:2])})"
                    )

            pdiff = raw_data.get("patch_diff_analysis") or {}
            for pf in (pdiff.get("modified_files") or [])[:6]:
                sibs = pf.get("unpatched_sibling_functions") or pf.get("unpatched_sibling_functions_in_same_file") or []
                pfile = str(pf.get("file") or "").replace("\\", "/")
                pfile_low = pfile.lower()
                if sibs and pfile_low and pfile_low not in cited_files_low and pfile_low not in seen_files:
                    seen_files.add(pfile_low)
                    sib_names = ", ".join(str(s) for s in sibs[:3])
                    unreviewed_items.append(f"[PATCH-DIFF SIBLINGS] {pfile} (unpatched siblings: {sib_names})")

            if unreviewed_items:
                print(
                    f"[CLOSE-GATE FAIL] Surface coverage incomplete on {state_dir.as_posix()}: "
                    f"{len(unreviewed_items)} hotspot/handler file(s) not cited in entry_points[] or skipped[]:\n  - "
                    + "\n  - ".join(unreviewed_items[:12]),
                    file=sys.stderr,
                )
                return 1

    src_root = _infer_source_root(slug, None, source_root_override, ws)
    disk_ver = detect_target_version(src_root if (src_root and src_root.is_dir()) else None, slug, state_dir=state_dir, workspace_dir=ws)
    mode_label = "FAST-TRIAGE MAP-LEVEL" if not trace_files else f"FULL-TRACE ({len(trace_files)} trace(s))"

    # Record state lock only when operating inside workspace state/<slug> (never dirty examples/)
    ws_state_dir = (ws / "state").resolve()
    if state_dir.resolve().parent == ws_state_dir:
        update_active_registry(slug, "CLOSED", disk_ver, mode_label, workspace_dir=ws)

    print(
        f"[CLOSE-GATE PASS] {state_dir.as_posix()} [{mode_label}] (v{disk_ver or 'unknown'}) -- verified surface_map.json "
        f"(entry_points={len(eps)}, skipped={len(skipped)}) and {len(trace_files)} trace(s)."
    )
    return 0


def update_active_registry(
    slug: str,
    status: str,
    version: str | None,
    detail: str = "",
    workspace_dir: Path | None = None,
) -> None:
    ws = workspace_dir or resolve_workspace_dir()
    active_file = ws / "state" / "active_targets.json"
    active_file.parent.mkdir(parents=True, exist_ok=True)
    reg: dict[str, Any] = {}
    if active_file.is_file():
        try:
            reg = json.loads(active_file.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            reg = {}
    reg[slug] = {
        "status": status,
        "version": version,
        "detail": detail,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    active_file.write_text(json.dumps(reg, indent=2, ensure_ascii=False), encoding="utf-8")


def handle_claim(slug: str, force: bool = False, max_concurrent: int = 3, workspace_dir: Path | None = None) -> int:
    ws = workspace_dir or resolve_workspace_dir()
    active_file = ws / "state" / "active_targets.json"
    slug = slug.strip().lower()
    src_root = _infer_source_root(slug, None, None, ws)
    disk_ver = detect_target_version(src_root if (src_root and src_root.is_dir()) else None, slug, workspace_dir=ws)

    reg: dict[str, Any] = {}
    if active_file.is_file():
        try:
            reg = json.loads(active_file.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            reg = {}
    entry = reg.get(slug) or {}
    if not force and entry.get("status") == "CLOSED" and (not disk_ver or entry.get("version") == disk_ver):
        print(f"[SKIP-ALREADY-CLOSED] {slug} (v{disk_ver}) is already CLOSED ({entry.get('detail')}).")
        return 2
    if not force and entry.get("status") == "IN_FLIGHT" and (not disk_ver or entry.get("version") == disk_ver):
        try:
            dt = datetime.fromisoformat(str(entry.get("updated_at")))
            age_min = (datetime.now(timezone.utc) - dt).total_seconds() / 60.0
            if age_min < 25:
                print(f"[SKIP-IN-FLIGHT] {slug} (v{disk_ver}) is already IN_FLIGHT ({age_min:.1f}m ago).")
                return 3
        except Exception:  # noqa: BLE001
            pass

    active_others: list[str] = []
    for other_slug, oentry in reg.items():
        if other_slug == slug or not isinstance(oentry, dict):
            continue
        if oentry.get("status") == "IN_FLIGHT":
            try:
                dt = datetime.fromisoformat(str(oentry.get("updated_at")))
                age_min = (datetime.now(timezone.utc) - dt).total_seconds() / 60.0
                if age_min < 25:
                    active_others.append(f"{other_slug} ({age_min:.1f}m)")
            except Exception:  # noqa: BLE001
                pass

    if not force and max_concurrent > 0 and len(active_others) >= max_concurrent:
        print(
            f"[CONCURRENCY-GATE BLOCKED] {len(active_others)}/{max_concurrent} concurrent subagent slots already active: {active_others}.",
            file=sys.stderr,
        )
        return 4

    update_active_registry(slug, "IN_FLIGHT", disk_ver, "mapper_dispatched", workspace_dir=ws)
    print(f"[CLAIMED] {slug} (v{disk_ver or 'unknown'}) marked IN_FLIGHT ({len(active_others) + 1}/{max_concurrent}).")
    return 0


def handle_release(slug: str, workspace_dir: Path | None = None) -> int:
    ws = workspace_dir or resolve_workspace_dir()
    active_file = ws / "state" / "active_targets.json"
    slug = slug.strip().lower()
    if not active_file.is_file():
        return 0
    try:
        reg = json.loads(active_file.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return 0
    if slug in reg and reg[slug].get("status") == "IN_FLIGHT":
        reg.pop(slug, None)
        active_file.write_text(json.dumps(reg, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"[RELEASED] Cleared IN_FLIGHT lock for {slug}.")
    return 0


AI_TELL_PATTERNS = (
    "Scope note",
    "honest note",
    "Scope note (honest)",
    "(honest)",
    "Disclosure note (honest)",
    "reporting floor",
    "above the reporting floor",
    "scope-unchanged variant",
    "Subscriber self-fire",
    "self-fire",
    "\u2014",
    "\u2192",
)
AI_TELL_REGEXES = (
    re.compile(r"\bconservative\s+\w+\s+reading\b", re.IGNORECASE),
)
CVSS_VECTOR_IN_TEXT_RE = re.compile(
    r"(?:CVSS:3\.[01]/)?AV:[NALP]/AC:[LH]/PR:[NLH]/UI:[NR]/S:[UC]/C:[NLH]/I:[NLH]/A:[NLH]"
)
PHP_FUNC_DEF_RE = re.compile(r"\bfunction\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
BACKTICK_PHP_CALL_RE = re.compile(r"`([a-z][a-z0-9_]{5,})\(\)`")
GENERIC_PHP_WP_SYMBOLS = frozenset({
    "add_action", "add_filter", "do_action", "apply_filters", "add_shortcode", "do_shortcode",
    "wp_ajax", "register_rest_route", "wp_remote_get", "wp_safe_remote_get", "download_url",
    "media_sideload_image", "wp_remote_retrieve_body", "wp_insert_user", "wp_update_user",
    "wp_set_auth_cookie", "wp_verify_nonce", "check_ajax_referer", "check_admin_referer",
    "current_user_can", "is_user_logged_in", "get_current_user_id", "update_option", "get_option",
    "update_user_meta", "get_user_meta", "update_post_meta", "get_post_meta", "sanitize_text_field",
    "esc_html", "esc_attr", "esc_url", "esc_sql", "wp_kses_post", "wp_kses", "stripslashes",
    "html_entity_decode", "rawurldecode", "urldecode", "unserialize", "maybe_unserialize",
    "parse_str", "extract", "print_r", "var_dump", "var_export", "json_encode", "json_decode",
    "file_get_contents", "file_put_contents", "move_uploaded_file", "wp_check_filetype_and_ext",
    "wp_handle_upload", "wp_delete_file", "unlink", "rmdir", "simplexml_load_string",
    "add_query_arg", "remove_query_arg", "admin_url", "rest_url", "wp_create_nonce", "wp_localize_script",
    "wp_send_json", "wp_send_json_success", "wp_send_json_error", "die", "wp_die",
    "get_results", "get_row", "get_var", "get_col", "prepare", "insert", "update", "query",
    "set_role", "add_role", "get_header", "get_footer", "get_param", "get_params", "get_json_params",
    "get_url_params", "get_body", "empty", "isset", "intval", "absint", "trim", "explode", "implode",
    "hash_equals", "post_password_required", "is_post_publicly_viewable", "filter_input",
})


def _diff_added_lines(diff_text: str) -> str:
    return "\n".join(
        line[1:] for line in diff_text.splitlines() if line.startswith("+") and not line.startswith("+++")
    )


def _find_text_hygiene_hits(text: str, is_diff: bool = False) -> list[str]:
    body = _diff_added_lines(text) if is_diff else text
    hits: list[str] = [p for p in AI_TELL_PATTERNS if p in body]
    for pat in AI_TELL_REGEXES:
        m = pat.search(body)
        if m:
            hits.append(m.group(0))
    return hits


def _validate_cvss_mentions(label: str, text: str) -> list[str]:
    errors: list[str] = []
    for m in CVSS_VECTOR_IN_TEXT_RE.finditer(text):
        vec = m.group(0)
        calc = compute_cvss31_score(vec)
        if calc is None:
            errors.append(f"{label}: malformed CVSS vector '{vec}'")
            continue
        if calc < 4.0:
            errors.append(f"{label}: vector '{vec}' computes to {calc} (< 4.0 floor)")
        line_start = text.rfind("\n", 0, m.start()) + 1
        line_end = text.find("\n", m.end())
        if line_end == -1:
            line_end = len(text)
        line_txt = text[line_start:line_end]
        rel_start = m.start() - line_start
        score_candidates: list[float] = []
        for pat in (
            re.compile(r"CVSS(?:\s+v?3\.[01]|\s+Score)?\s*[:=\-]\s*(?!3\.[01]/)(\*?\*?\d+\.\d\*?\*?)", re.IGNORECASE),
            re.compile(r"(\d+\.\d)\s*\((?:None|Low|Medium|High|Critical)\)", re.IGNORECASE),
            re.compile(r'"score"\s*:\s*(\d+\.\d)'),
        ):
            for sm in pat.finditer(line_txt):
                if abs(sm.start() - rel_start) <= 80:
                    raw_num = sm.group(1).strip("*")
                    score_candidates.append(float(raw_num))
        for claimed in dict.fromkeys(score_candidates):
            if abs(claimed - calc) > 0.01:
                errors.append(
                    f"{label}: CVSS mismatch claimed={claimed} vs vector '{vec}' computes={calc}"
                )
    return list(dict.fromkeys(errors))


def _index_php_functions(src_root: Path) -> set[str]:
    funcs: set[str] = set()
    for p in src_root.rglob("*.php"):
        try:
            txt = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        funcs.update(PHP_FUNC_DEF_RE.findall(txt))
    return funcs


def verify_finding_dir(
    fdir: Path,
    slug: str | None,
    source_root_override: str | None = None,
    workspace_dir: Path | None = None,
) -> int:
    """Validate a packaged security advisory directory: structure, prose hygiene, CVSS math, and evidence hashes."""
    ws = workspace_dir or resolve_workspace_dir()
    checks: list[tuple[str, bool, str]] = []
    name = fdir.name

    def add(label: str, ok: bool, detail: str = "") -> None:
        checks.append((label, ok, detail))

    add("folder-name not KILLED", "_KILLED_" not in name, name)
    m = re.match(r"^(\d+)_(?:VALIDATED_)?(?:HUMAN_REVIEW_)?(.+?)-v([\d.]+)-(.+)_([\d.]+)$", name)
    folder_score: float | None = None
    if m:
        add("folder-name NN_slug-vver-class_score format", True, name)
        folder_score = float(m.group(5))
        add("folder-name CVSS >= 4.0", folder_score >= 4.0, f"score={folder_score}")
    else:
        add("folder-name NN_slug-vver-class_score format", False, name)

    fslug = m.group(2) if m else slug or ""
    if slug:
        add("slug matches folder", fslug.lower() == slug.lower(), f"{fslug} vs {slug}")

    report = fdir / "REPORT.md"
    submission = fdir / "SUBMISSION.md"
    evidence = fdir / "evidence"
    manifest = evidence / "manifest.json"

    add("REPORT.md exists", report.is_file())
    add("evidence/ dir exists", evidence.is_dir())
    ev_all = [
        p for p in (sorted(evidence.iterdir()) if evidence.is_dir() else [])
        if p.is_file() and p.name != "manifest.json"
    ]
    add("evidence/ contains >= 1 verification artifact", len(ev_all) >= 1, f"{len(ev_all)} file(s)")

    src_funcs: set[str] = set()
    src_candidates: list[Path] = []
    if source_root_override:
        src_candidates.append(Path(source_root_override))
    if fslug:
        src_candidates.append(ws / "targets" / fslug)
        src_candidates.append(REPO_ROOT / "targets" / fslug)
        src_candidates.append(REPO_ROOT / "examples" / "targets" / fslug)
    for sc in src_candidates:
        if sc.is_dir():
            src_funcs.update(_index_php_functions(sc))

    doc_vectors: list[tuple[str, str]] = []
    combined_doc_text: list[str] = []
    for label, path in (("REPORT.md", report), ("SUBMISSION.md", submission)):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        combined_doc_text.append(text)
        hits = _find_text_hygiene_hits(text, is_diff=False)
        add(f"{label} zero AI-tell/unicode-punctuation notes", not hits, ", ".join(hits))
        add(f"{label} mentions CVSS", "CVSS" in text or bool(CVSS_VECTOR_IN_TEXT_RE.search(text)))
        cvss_errs = _validate_cvss_mentions(label, text)
        add(f"{label} CVSS vectors valid & >= 4.0", not cvss_errs, "; ".join(cvss_errs))
        for vec in CVSS_VECTOR_IN_TEXT_RE.findall(text):
            doc_vectors.append((label, vec))
        if src_funcs:
            prefix_candidates = [
                fn for fn in BACKTICK_PHP_CALL_RE.findall(text)
                if fn not in GENERIC_PHP_WP_SYMBOLS and "_" in fn
            ]
            missing_fns = sorted({
                fn for fn in prefix_candidates
                if fn not in src_funcs and not fn.startswith((
                    "wp_", "wc_", "bp_", "get_", "is_", "has_", "the_", "esc_",
                    "sanitize_", "check_", "current_", "add_", "do_", "apply_",
                    "register_", "admin_", "rest_", "update_", "delete_",
                    "media_", "fetch_", "parse_", "base64_", "preg_", "array_",
                    "json_", "mysqli_", "curl_", "strip_", "set_",
                ))
            })
            if missing_fns:
                add(f"{label} cited PHP functions exist in source", False, f"not found: {', '.join(missing_fns[:5])}")

    eff_scores = [s for s in (compute_cvss31_score(v) for _, v in doc_vectors) if s is not None]
    merged_docs = "\n".join(combined_doc_text) + "\n" + name
    splash_pkg_hit = SPLASH_OVERLAY_BYPASS_BLOCK_RE.search(merged_docs)
    add(
        "NO client-facing splash / coming-soon overlay bypass",
        not splash_pkg_hit,
        f"matched '{splash_pkg_hit.group(0)}'" if splash_pkg_hit else "",
    )
    ach_vectors = [f"{lbl}:{v}" for lbl, v in doc_vectors if "/AC:H/" in v]
    add("NO AC:H high-complexity precondition vector", not ach_vectors, ", ".join(ach_vectors))

    is_medium_track = (
        (folder_score is not None and 4.0 <= folder_score < 6.0)
        or any(4.0 <= s < 6.0 for s in eff_scores)
    )
    if is_medium_track:
        merged = "\n".join(combined_doc_text)
        triv_hit = TRIVIAL_MEDIUM_BLOCK_RE.search(merged)
        class_ok = bool(TRACK2_ACCEPTED_CLASS_RE.search(merged))
        add("Track-2 (4.0-5.9) NOT trivial/notice/rate-limit/self-XSS", not triv_hit, triv_hit.group(0) if triv_hit else "")
        add("Track-2 (4.0-5.9) belongs to hard-boundary security allowlist", class_ok)

    if manifest.is_file():
        try:
            mdata = json.loads(manifest.read_text(encoding="utf-8", errors="replace"))
            add("manifest.json parses as JSON", True)
            listed = mdata.get("files") or mdata.get("artifacts") or mdata.get("evidence") or []
            listed_names = [
                (item.get("file") or item.get("name")) if isinstance(item, dict) else str(item)
                for item in listed
            ]
            listed_names = [n for n in listed_names if n]
            if listed_names:
                missing = [n for n in listed_names if not (evidence / Path(n).name).is_file()]
                add("manifest lists every entry present on disk", not missing, ", ".join(missing) or "all present")
        except (ValueError, OSError) as exc:
            add("manifest.json parses as JSON", False, str(exc))

    if evidence.is_dir():
        ev_hashes: dict[str, str] = {}
        dup_ev: list[str] = []
        tiny_pngs: list[str] = []
        for ef in sorted(evidence.iterdir()):
            if not ef.is_file() or ef.name == "manifest.json":
                continue
            eb = ef.read_bytes()
            if ef.suffix.lower() == ".png" and len(eb) < 2000:
                tiny_pngs.append(f"{ef.name} ({len(eb)}B)")
            eh = hashlib.sha256(eb).hexdigest()
            if eh in ev_hashes:
                dup_ev.append(f"{ef.name} == {ev_hashes[eh]}")
            else:
                ev_hashes[eh] = ef.name
        add("evidence/ files have unique SHA256", not dup_ev, "; ".join(dup_ev))
        add("evidence/*.png screenshots non-blank (>= 2KB)", not tiny_pngs, "; ".join(tiny_pngs))

    zips = [p for p in fdir.glob("*.zip")]
    if zips:
        try:
            with zipfile.ZipFile(zips[0]) as zf:
                members = [x.replace("\\", "/") for x in zf.namelist()]
                has_report = any(x.endswith("REPORT.md") for x in members)
                has_ev = any("evidence/" in x and not x.endswith("/") for x in members)
                bad_trace = any(re.search(r"(surface_map|trace|verdict|raw_candidates)\.json$", x) for x in members)
                add("zip contains REPORT.md", has_report)
                add("zip contains evidence/ artifacts", has_ev)
                add("zip excludes internal pipeline .json files", not bad_trace)
        except (OSError, zipfile.BadZipFile) as exc:
            add("zip readable", False, str(exc))

    fails = [(lbl, det) for lbl, ok, det in checks if not ok]
    for label, ok, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}" + (f" -- {detail}" if detail and not ok else ""))
    if fails:
        print(f"VERIFY_HANDOFF: FAIL ({len(fails)} failed) {fdir.name}")
        return 1
    print(f"VERIFY_HANDOFF: PASS {fdir.name}")
    return 0


def main() -> int:
    configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Verify handoff JSON schemas, FIRST.org CVSS v3.1 math, ground-truth file:line:code citations, or close-gate directories."
    )
    parser.add_argument("json_file", nargs="?", help="Path to surface_map.json, trace.json, verdict.json, or state/<slug> directory")
    parser.add_argument("--source-root", help="Override target.source_root directory")
    parser.add_argument(
        "--workspace",
        help="Working directory for targets/ and state/ (default: ./workspace or WP_SAST_WORKSPACE)",
    )
    parser.add_argument("--claim", metavar="SLUG", help="Claim a target slug in <workspace>/state/active_targets.json")
    parser.add_argument("--release", metavar="SLUG", help="Release an IN_FLIGHT lock in <workspace>/state/active_targets.json")
    parser.add_argument("--cvss", nargs="+", metavar="VECTOR", help="Compute exact FIRST.org CVSS v3.1 Base Score & Severity")
    parser.add_argument("--finding-dir", metavar="PATH", help="Validate a packaged advisory directory")
    parser.add_argument("--target-slug", metavar="SLUG", help="Expected plugin slug inside --finding-dir")
    parser.add_argument("--force", action="store_true", help="Force claim even if concurrency slots are occupied")
    parser.add_argument("--max-concurrent", type=int, default=3, help="Max concurrent IN_FLIGHT targets (0 = unlimited)")
    parser.add_argument("--status", action="store_true", help="Print IN_FLIGHT and CLOSED target counts")
    args = parser.parse_args()
    workspace_dir = resolve_workspace_dir(args.workspace)

    if args.cvss:
        rc = 0
        for raw_vec in args.cvss:
            score = compute_cvss31_score(raw_vec)
            if score is None:
                print(f"[ERROR] Invalid CVSS v3.1 vector: {raw_vec}", file=sys.stderr)
                rc = 1
            else:
                sev = cvss31_severity(score)
                norm_vec = raw_vec.strip()
                if not norm_vec.startswith("CVSS:3."):
                    norm_vec = "CVSS:3.1/" + norm_vec
                thresh = "TRACK-1 (>= 6.0)" if score >= 6.0 else ("TRACK-2 (4.0-5.9)" if score >= 4.0 else "BELOW-FLOOR (< 4.0)")
                print(f"{norm_vec} => {score} ({sev}) [{thresh}]")
        return rc

    if args.finding_dir:
        return verify_finding_dir(Path(args.finding_dir), args.target_slug, args.source_root, workspace_dir=workspace_dir)

    if args.status:
        active_file = workspace_dir / "state" / "active_targets.json"
        if not active_file.is_file():
            print("No active_targets.json recorded in workspace yet.")
            return 0
        reg = json.loads(active_file.read_text(encoding="utf-8"))
        in_flight = [k for k, v in reg.items() if isinstance(v, dict) and v.get("status") == "IN_FLIGHT"]
        closed = [k for k, v in reg.items() if isinstance(v, dict) and v.get("status") == "CLOSED"]
        print(f"IN_FLIGHT ({len(in_flight)}): {in_flight}")
        print(f"CLOSED ({len(closed)} total, last 15): {closed[-15:]}")
        return 0

    if args.release:
        return handle_release(args.release, workspace_dir=workspace_dir)

    if args.claim:
        return handle_claim(args.claim, force=args.force, max_concurrent=args.max_concurrent, workspace_dir=workspace_dir)

    if not args.json_file:
        parser.error("json_file is required unless --cvss, --finding-dir, --claim, --release, or --status is passed")

    jpath = Path(args.json_file)
    if jpath.is_dir():
        return verify_close_gate(jpath, args.source_root, workspace_dir=workspace_dir)
    return verify_single_file(jpath, args.source_root, workspace_dir=workspace_dir)


if __name__ == "__main__":
    raise SystemExit(main())
