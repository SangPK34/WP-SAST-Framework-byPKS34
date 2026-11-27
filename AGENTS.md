# WP-SAST Multi-Agent Architecture & Operating Guide

## Role & Scope (Application Security QA & Static Analysis)

This repository implements an **Evidence-First WordPress Static Application Security Testing (SAST) & Multi-Agent Verification Framework** for authorized source-code review, regression auditing, and security quality assurance of PHP/WordPress extensions.

- **Deterministic Pre-Indexing First:** Always index target source trees with `scripts/scan_surface.py` before invoking LLM reasoning agents so line numbers, brace-counted PHP function spans, frontend nonce exposure maps, and patch-diff hunks are anchored to disk truth.
- **Disk-Backed Handoffs (`schemas/handoff-v1.md`):** Specialist agents communicate through structured JSON artifacts (`surface_map/v1`, `trace/v1`, `verdict/v1`) verified deterministically by `scripts/verify_handoff.py`.
- **Isolated Local Verification Only:** Any dynamic regression verification must run strictly inside isolated local loopback environments (`127.0.0.1` / `localhost`) using synthetic `@example.com` fixtures and benign diagnostic markers (`QA_CANARY_OK`).

---

## 1. Multi-Agent Pipeline Overview

| Stage | Component / Agent | Spec / Script | Artifact Produced | Core Responsibility |
|---|---|---|---|---|
| **Stage 1** | Deterministic Pre-Scanner | `scripts/scan_surface.py` | `state/<slug>/raw_candidates.json` | Zero-dependency PHP lexical & hook slicing, PSR-12 multi-line statement folding, BAC/nonce-leak correlation, bottom-up sink detection, and `--diff-prev` cross-version patch diffing. |
| **Stage 2** | `surface-mapper` | `agents/surface-mapper.md` | `state/<slug>/surface_map.json` | Maps reachable unprivileged/low-privilege entry points (`P0`/`P1`) vs. verified capability-guarded endpoints (`skipped[]`), enforcing 100% hotspot file coverage. |
| **Stage 3** | `dataflow-tracer` | `agents/dataflow-tracer.md` | `state/<slug>/traces/<EP-ID>.trace.json` | Traces untrusted inputs past internal `$this->` / `self::` wrappers down to native PHP/WordPress execution primitives, recording sanitizers, implicit guards, and 4 mandatory pivot checks. |
| **Stage 4** | `devils-advocate` | `agents/devils-advocate.md` | `state/<slug>/verdicts/<EP-ID>.verdict.json` | Challenges every `"vulnerable"` trace across `>= 3` independent falsification layers, evaluates the 7-Question Triage Gate (`Q1`–`Q7`), and verifies FIRST.org CVSS v3.1 mathematics. |
| **Gate** | Ground-Truth Verifier | `scripts/verify_handoff.py` | Exit code `0` (`[CLOSE-GATE PASS]`) | Verifies verbatim `file:line:code` citations against disk (`+-6` line drift auto-heal), evidence-before-verdict key order, anti-wrapper-sink rules, and CVSS v3.1 scores. |

---

## 2. Dynamic Skill Router (Load 1–2 Playbooks per Trace)

`scripts/scan_surface.py` annotates every candidate and hotspot with `recommended_skills` so tracing agents load only the domain-specific static analysis decision tree needed for that code path:

| Detected Surface / Hotspot Category | Primary Playbook | Secondary Playbook |
|---|---|---|
| `$wpdb->query / get_results / prepare`, `sql_raw`, `AUDIT_SQLI_INTERPOLATED` | `skills/hunt-sqli/SKILL.md` | `skills/chain-builder/SKILL.md` |
| `wp_set_auth_cookie`, `wp_insert_user`, `update_user_meta`, `update_option`, `AUDIT_AUTH_BYPASS_PRIVESC`, `AUDIT_ARBITRARY_OPTION_WRITE` | `skills/hunt-auth-privesc/SKILL.md` | `skills/chain-builder/SKILL.md` |
| `register_rest_route`, `wc_ajax_*`, `wp_ajax_*`, `AUDIT_MISSING_CAP_OR_LEAKED_NONCE_BAC`, `AUDIT_CONDITIONAL_NONCE_OR_WEAK_AUTH` | `skills/hunt-idor-bac/SKILL.md` | `skills/chain-builder/SKILL.md` |
| `AUDIT_POST_RENDER_SHORTCODE_OR_DECODE_XSS`, `AUDIT_TEMPLATE_MULTISOURCE_RAW_XSS`, `AUDIT_UNAUTH_REFLECTED_OR_STORED_XSS`, `AUDIT_JS_DOM_OR_TOOLTIP_XSS`, `xss_echo`, `ssrf` | `skills/hunt-xss-ssrf/SKILL.md` | `skills/chain-builder/SKILL.md` |
| `move_uploaded_file`, `file_put_contents`, `unlink`, `wp_delete_file`, `extractTo`, `include`, `AUDIT_FILE_UPLOAD_DELETE_LFI`, `AUDIT_BASE64_OR_UNCHECKED_UPLOAD` | `skills/hunt-file-lfi-rce/SKILL.md` | `skills/chain-builder/SKILL.md` |
| `unserialize`, `maybe_unserialize`, `extract()`, 1-arg `parse_str()`, `AUDIT_OBJECT_INJECTION_VAR_OVERWRITE` | `skills/hunt-deser-var-overwrite/SKILL.md` | `skills/chain-builder/SKILL.md` |
| `patch_diff_analysis`, `unpatched_sibling_functions`, `recent_security_changelog` | `skills/patch-diff-variant-hunter/SKILL.md` | `skills/chain-builder/SKILL.md` |
| **Adversarial Falsification & 7-Question Triage Gate (Stage 4)** | `skills/triage-validation/SKILL.md` | `skills/chain-builder/SKILL.md` |

---

## 3. General WordPress Triage & False-Positive Elimination Rules

To maintain high signal-to-noise precision in Application Security QA, both `dataflow-tracer` and `devils-advocate` enforce eight general architectural classification rules before confirming any defect:

| Rule ID | Architectural Pattern | False-Positive Disqualification Criteria | True-Positive Security Boundary Exception |
|---|---|---|---|
| **FP-01** | **Unpublished / Draft Content Metadata Exposure** | Endpoints returning only non-sensitive post/catalog metadata (titles, excerpts, SKUs) of draft or password-protected posts without exposing private user data. | Exposes cross-account financial/order/booking PII, password hashes, active API credentials, or constitutes an incomplete fix of an existing CVE in the same component. |
| **FP-02** | **Client-Facing Splash / Coming-Soon Overlay Bypass** | Read-only visitor bypasses of UI splash screens, coming-soon banners, under-construction overlays, or age-gate modals to view public content. | Unprivileged server-side database configuration or migration state mutation via `update_option()` or `$wpdb->update()`. |
| **FP-03** | **Administrator-Configured External Resource URLs** | Template, feed, or import sinks that only process an external URL explicitly configured by a privileged Administrator (`AC:H`). | An unprivileged caller directly supplies or overrides the remote URL/source parameter on a default installation (`AC:L`). |
| **FP-04** | **Transient Operational Artifacts** | Temporary migration, staging, or export helper files that exist only mid-operation rather than on a resting default installation. | Permanently registered hook, REST route, or script reachable on a standard resting installation (`AC:L`). |
| **FP-05** | **Explicit Admin Role Delegation & Non-Persisting Overrides** | Capabilities or nonces exposed only after an Administrator explicitly grants access in a role-delegation setting, splitting multiple actions behind one shared secret into duplicate findings, or parameter overrides discarded before persistence. | An untouched default `Unauthenticated`, `Subscriber`, or `Customer` role reaches the privileged sink and persists unauthorized state changes. |
| **FP-06** | **Multi-Precondition Feature Stacking** | Chains requiring multiple non-default administrative builder configurations plus custom visibility states to become reachable (`AC:H`), or HTML-only injection that cannot execute same-origin JavaScript. | Zero-precondition default route (`AC:L`) with verified same-origin DOM/script execution or direct server-side impact. |
| **FP-07** | **Public Author / Display Identity Metadata** |Read-only enumeration of `user_login`, `display_name`, `user_nicename`, or role labels without sensitive credentials or unauthorized writes. | Exposes active bearer/API tokens, `user_pass` hashes, `user_activation_key` reset tokens, or cross-user private customer records. |
| **FP-08** | **Credential-Dependent Secondary Checks & Trivial Noise** | Secondary-factor bypasses requiring prior knowledge of the victim's primary password, notice-dismissal toggles, missing rate limits, blind SSRF without internal pivot, or self-XSS. | Passwordless authentication boundary bypass (`AC:L`) or chained server-side impact (`CVSS >= 6.0` Track 1, or verified hard-boundary `4.0–5.9` Track 2). |

---

## 4. Core Engineering Invariants

1. **Full-Surface Coverage (`entry_points[] U skipped[]`):**
   Every high-signal hotspot, P0/P1 candidate with hard sinks, and `--diff-prev` file with `unpatched_sibling_functions` in `raw_candidates.json` must either be promoted into `entry_points[]` (and traced) or documented in `skipped[]` with a disk-verified guard citation (`file:line:code`). Never pad `entry_points[]` with guarded `current_user_can('manage_options')` handlers.
2. **Anti-Wrapper-Sink Law:**
   Never terminate a `flow[]` trace at an internal `$this->method()`, `self::method()`, or `static::method()` wrapper. Always trace into the concrete native PHP/WordPress execution primitive (`$wpdb->get_results`, `update_option`, `unlink`, `innerHTML`, etc.).
3. **Nonce-Source Proof Law:**
   Marking a WordPress nonce check (`check_ajax_referer` / `wp_verify_nonce`) as `"effective": false` requires citing the exact `nonce_source` (`file`, `line`, `code`) proving where `wp_create_nonce` or `wp_nonce_field` exposes that token to an unprivileged caller.
4. **Evidence-Before-Verdict Key Ordering:**
   In `trace/v1` and `verdict/v1`, all evidence arrays (`flow[]`, `sanitizers_seen[]`, `guards_seen[]`, `wp_implicit_checks`, `pivot_checks`, `triage_gate`, `verification_layers[]`) must appear **before** `verdict` and `cvss` / `cvss_recalc` so concrete code lines and permission checks are written out before the final conclusion.
