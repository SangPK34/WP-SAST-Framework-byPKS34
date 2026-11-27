---
name: triage-validation
description: >
  Mandatory 7-Question Triage & Falsification Gate (Q1-Q7) + General WordPress
  False-Positive Elimination Rules (FP-01..FP-08). Loaded by devils-advocate in
  Stage 4 before confirming any finding.
---

# Skill: `triage-validation` — 7-Question Falsification Gate & CVSS Calibration

Every `"vulnerable"` trace must survive all **7 sequential validation questions (`Q1`–`Q7`)** and **at least 3 independent code-verified `verification_layers[]`**. A single `FAIL` on `Q1`–`Q7` results in `verdict: "REJECTED"` with an explicit `kill_reason`.

---

## The 7-Question Triage Gate (`triage_gate`)

### Q1 (`Q1_concrete_http_poc`): Is the code path reachable via a concrete HTTP entry point?
- Verify the active hook registration (`add_action`, `register_rest_route`, `add_shortcode`, `register_block_type`), HTTP method, action/route name, and parameter path.
- **Reject if:** Dead/unreferenced helper method, CLI-only script, or test fixture never loaded at runtime.

### Q2 (`Q2_class_scope`): Does the defect belong to a genuine security vulnerability class?
- Accepted classes: SQL Injection, Broken Access Control / Missing Authorization, Authentication Bypass / Privilege Escalation, Arbitrary Option/State Mutation, Cross-Account IDOR, Same-Origin Reflected/Stored/DOM XSS, Arbitrary File Upload/Delete/Read/LFI, PHP Object Injection / Variable Overwrite, Full-Read SSRF, and high-impact CSRF.
- **Reject if:** Code quality nitpick, missing rate limit, version disclosure, or UI-only cosmetic quirk.

### Q3 (`Q3_in_scope_asset`): Is the root cause in first-party shipped code of the target version?
- Confirm `file` is first-party code (not dev-only tests) and `target.version` matches the source root on disk.

### Q4 (`Q4_prereqs_actor`): Is it reachable on a default installation (`AC:L`) by the claimed role?
- Verify that an ordinary untouched default caller (`Unauthenticated`, `Subscriber`, `Customer`) reaches the sink without requiring non-default administrator delegation (`FP-05`), administrator-configured external feed URLs (`FP-03`), or transient mid-migration files (`FP-04`).
- If a nonce check is bypassed via frontend exposure, verify `nonce_source` (`file:line:code`) is genuinely rendered to that caller role.

### Q5 (`Q5_implicit_guards_concrete_sink`): Does tainted data survive WordPress implicit guards down to a native sink?
- Confirm `wp_magic_quotes()`, `$wpdb->prepare()`, `kses_init_filters()`, `wp_http_validate_url()`, and concrete driver path checks do **not** neutralize the input.
- Confirm `flow[]` traces all the way into a native PHP/WordPress primitive (zero `$this->` / `self::` wrapper stops).

### Q6 (`Q6_boundary_escape`): Does the impact cross a real security boundary (`FP-01`–`FP-08`)?
- Cross-check against all eight **General WordPress False-Positive Rules (`FP-01`–`FP-08`)** in `AGENTS.md`:
  - Reject standalone draft/private post title/SKU metadata reads (`FP-01`), splash/coming-soon overlay bypasses (`FP-02`), public user display-name enumeration (`FP-07`), and non-persisting parameter overrides (`FP-05`).

### Q7 (`Q7_threshold_and_fp_rules`): Is the FIRST.org CVSS v3.1 score exact and above threshold?
- Compute the score deterministically via `python scripts/verify_handoff.py --cvss "<VECTOR>"` (zero mental arithmetic):
  - **Track 1 (`CVSS >= 6.0`):** Primary high/critical security boundary defects (`acceptance_track: "Track1_6plus"`).
  - **Track 2 (`CVSS 4.0–5.9`):** Valid only for verified hard-boundary impacts (e.g., scoped cross-account booking/order IDOR or unauthorized persistent plugin state mutation) with `acceptance_track: "Track2_Valid_Medium"`.
  - **Below `4.0`:** Strictly rejected.
