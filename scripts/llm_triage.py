#!/usr/bin/env python3
"""
Zero-Dependency Stdlib Multi-Agent LLM Orchestrator (dataflow-tracer -> devils-advocate).
Uses only Python 3 stdlib (urllib.request, ssl, json, os) + verify_handoff.py.

Environment variables (required for live API runs; omitted under --dry-run):
  LLM_API_BASE  OpenAI-compatible base URL (default: https://api.openai.com/v1)
  LLM_API_KEY   Bearer token for chat completions
  LLM_MODEL     Model identifier (default: gpt-4o-mini)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import ssl
import sys
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import scan_surface  # noqa: E402
import verify_handoff  # noqa: E402

SINK_TO_SKILL: dict[str, str] = {
    "sql_raw": "skills/hunt-sqli/SKILL.md",
    "sql_prepare": "skills/hunt-sqli/SKILL.md",
    "sql_mut": "skills/hunt-sqli/SKILL.md",
    "option_write": "skills/hunt-auth-privesc/SKILL.md",
    "role_mutation": "skills/hunt-auth-privesc/SKILL.md",
    "file_op": "skills/hunt-file-lfi-rce/SKILL.md",
    "code_exec": "skills/hunt-file-lfi-rce/SKILL.md",
    "deserialization": "skills/hunt-deser-var-overwrite/SKILL.md",
    "xss_echo": "skills/hunt-xss-ssrf/SKILL.md",
    "ssrf": "skills/hunt-xss-ssrf/SKILL.md",
}


def select_skills_for_item(item: dict[str, Any]) -> list[str]:
    skills: list[str] = list(item.get("recommended_skills") or [])
    if str(item.get("kind") or "") in ("ajax_priv", "ajax_nopriv", "wc_ajax", "rest_route") or item.get("auth_checks_present"):
        skills.append("skills/hunt-idor-bac/SKILL.md")
    for sh in (item.get("sink_hints") or item.get("sinks_in_window") or []):
        st = str(sh.get("type") or "").replace("_2hop", "")
        if st in SINK_TO_SKILL:
            skills.append(SINK_TO_SKILL[st])
    return list(dict.fromkeys(skills or ["skills/chain-builder/SKILL.md"]))[:2]


def _extract_source_context(src_root: Path | None, rel_file: str, center_line: int, radius: int = 45) -> str:
    if not src_root or not rel_file or not (src_root / rel_file).is_file():
        return ""
    lines = (src_root / rel_file).read_text(encoding="utf-8", errors="replace").splitlines()
    s, e = max(1, center_line - radius), min(len(lines), center_line + radius)
    return f"--- {rel_file} (L{s}-L{e}) ---\n" + "\n".join(f"L{i}: {lines[i - 1]}" for i in range(s, e + 1))


def call_openai_compatible(system_prompt: str, user_prompt: str, api_base: str, api_key: str, model: str) -> dict[str, Any]:
    payload = {
        "model": model,
        "temperature": 0.0,
        "response_format": {"type": "json_object"},
        "messages": [{"role": "system", "content": system_prompt}, {"role": "user", "content": user_prompt}],
    }
    req = urllib.request.Request(
        api_base.rstrip("/") + "/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=90, context=ssl.create_default_context()) as resp:
        body = json.loads(resp.read().decode("utf-8", errors="replace"))
    raw = body["choices"][0]["message"]["content"].strip()
    m = re.match(r"^```(?:json)?\s*(.*?)\s*```$", raw, re.DOTALL | re.IGNORECASE)
    return json.loads(m.group(1).strip() if m else raw)


def _sync_cvss(obj: dict[str, Any], key: str) -> None:
    blk = obj.get(key)
    if isinstance(blk, dict) and blk.get("vector"):
        calc = verify_handoff.compute_cvss31_score(str(blk["vector"]))
        if calc is not None:
            blk["score"] = calc


def run_triage(
    target_or_state: str | Path,
    dry_run: bool = False,
    max_candidates: int = 3,
    source_root_override: str | None = None,
    workspace: str | Path | None = None,
) -> int:
    ws = scan_surface.resolve_workspace_dir(workspace)
    inp = Path(target_or_state).expanduser().resolve()
    if not inp.exists():
        print(f"[ERROR] Target or state path not found: {target_or_state}", file=sys.stderr)
        return 1

    state_dir = inp.parent if inp.is_file() else inp
    smap_p = inp if inp.name == "surface_map.json" else (state_dir / "surface_map.json")
    raw_p = inp if inp.name == "raw_candidates.json" else (state_dir / "raw_candidates.json")
    if not smap_p.is_file() and not raw_p.is_file():
        state_dir = ws / "state" / inp.name
        raw_p = state_dir / "raw_candidates.json"
        raw_p.parent.mkdir(parents=True, exist_ok=True)
        res = scan_surface.scan_tree(inp, fetch_live_scope=False, workspace_dir=ws)
        raw_p.write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")

    items: list[dict[str, Any]] = []
    slug, src_hint, nonce_blob = state_dir.name, None, "[]"
    if smap_p.is_file():
        smap = json.loads(smap_p.read_text(encoding="utf-8"))
        t_obj = smap.get("target") or {}
        slug, src_hint = str(t_obj.get("slug") or slug), t_obj.get("source_root")
        items = [ep for ep in (smap.get("entry_points") or []) if str(ep.get("priority", "")).upper() in ("P0", "P1")]
    if raw_p.is_file():
        raw_d = json.loads(raw_p.read_text(encoding="utf-8"))
        nonce_blob = json.dumps(raw_d.get("nonce_sources") or [], indent=2)
        if not items:
            src_hint = raw_d.get("target_root")
            cands = [c for c in (raw_d.get("candidates") or []) if c.get("triage_hint") in ("P0_UNAUTH_CANDIDATE", "P1_OR_P0_NEEDS_READ")]
            items = [{**c, "id": f"EP-{i:03d}"} for i, c in enumerate(cands, start=1)]

    src_root = verify_handoff._infer_source_root(slug, src_hint, source_root_override, ws)
    selected = items[: max(1, max_candidates)]
    if not selected:
        print(f"[TRIAGE] 0 P0/P1 entry points queued for '{slug}'.")
        return 0

    api_base = os.environ.get("LLM_API_BASE", "https://api.openai.com/v1")
    api_key = os.environ.get("LLM_API_KEY", "").strip()
    model = os.environ.get("LLM_MODEL", "gpt-4o-mini")
    if not dry_run and not api_key:
        print("[ERROR] Set LLM_API_KEY (and optional LLM_API_BASE, LLM_MODEL) or pass --dry-run.", file=sys.stderr)
        return 1

    tracer_md = (REPO_ROOT / "agents" / "dataflow-tracer.md").read_text(encoding="utf-8")
    da_md = (REPO_ROOT / "agents" / "devils-advocate.md").read_text(encoding="utf-8")
    triage_md = (REPO_ROOT / "skills" / "triage-validation" / "SKILL.md").read_text(encoding="utf-8")
    schema_md = (REPO_ROOT / "schemas" / "handoff-v1.md").read_text(encoding="utf-8")
    out_state = (ws / "state" / slug) if "examples" in state_dir.parts else state_dir

    for ep in selected:
        ep_id = str(ep.get("id") or ep.get("candidate_id") or "EP-001")
        skills = select_skills_for_item(ep)
        skill_md = "\n\n".join((REPO_ROOT / sk).read_text(encoding="utf-8") for sk in skills if (REPO_ROOT / sk).is_file())
        h_info = ep.get("handler") or {}
        ctx_code = _extract_source_context(src_root, str(h_info.get("file") or ""), int(h_info.get("line") or 1))
        sys_1 = f"{tracer_md}\n\n{schema_md}\n\n{skill_md}"
        usr_1 = f"Target: {slug}\nCandidate ({ep_id}):\n{json.dumps(ep, indent=2)}\nNonces:\n{nonce_blob}\n{ctx_code}"

        if dry_run:
            rel_sr = src_root.name if src_root else "unresolved"
            if src_root and src_root.is_relative_to(REPO_ROOT):
                rel_sr = src_root.relative_to(REPO_ROOT).as_posix()
            print(f"[DRY-RUN] {slug} :: {ep_id} ({ep.get('hook')}) -> handler={h_info.get('file')}:{h_info.get('line')}")
            print(f"          Routed skills : {', '.join(skills)}")
            print(f"          Prompt bundle : stage1_chars={len(sys_1) + len(usr_1)}, source_root={rel_sr}")
            continue

        trace_obj = call_openai_compatible(sys_1, usr_1, api_base, api_key, model)
        _sync_cvss(trace_obj, "cvss")
        trace_file = out_state / "traces" / f"{ep_id}.trace.json"
        trace_file.parent.mkdir(parents=True, exist_ok=True)
        trace_file.write_text(json.dumps(trace_obj, indent=2, ensure_ascii=False), encoding="utf-8")
        if verify_handoff.verify_single_file(trace_file, str(src_root) if src_root else None, workspace_dir=ws) != 0:
            return 1

        if trace_obj.get("verdict") == "vulnerable":
            verdict_obj = call_openai_compatible(f"{da_md}\n\n{triage_md}\n\n{schema_md}", f"Trace ({ep_id}):\n{json.dumps(trace_obj, indent=2)}\n\n{ctx_code}", api_base, api_key, model)
            _sync_cvss(verdict_obj, "cvss_recalc")
            verdict_file = out_state / "verdicts" / f"{ep_id}.verdict.json"
            verdict_file.parent.mkdir(parents=True, exist_ok=True)
            verdict_file.write_text(json.dumps(verdict_obj, indent=2, ensure_ascii=False), encoding="utf-8")
            if verify_handoff.verify_single_file(verdict_file, str(src_root) if src_root else None, workspace_dir=ws) != 0:
                return 1
    return 0


def main() -> int:
    scan_surface.configure_utf8_stdio()
    ap = argparse.ArgumentParser(description="Stdlib 2-stage LLM triage orchestrator.")
    ap.add_argument("target", help="Path to state/<slug>, surface_map.json, raw_candidates.json, or plugin source dir.")
    ap.add_argument("--dry-run", action="store_true", help="Print routed skills and prompt metadata offline.")
    ap.add_argument("--max-candidates", type=int, default=3)
    ap.add_argument("--source-root", help="Optional plugin source directory override.")
    ap.add_argument("--workspace", help="Working directory (default: ./workspace or WP_SAST_WORKSPACE).")
    a = ap.parse_args()
    return run_triage(a.target, dry_run=a.dry_run, max_candidates=a.max_candidates, source_root_override=a.source_root, workspace=a.workspace)


if __name__ == "__main__":
    raise SystemExit(main())
