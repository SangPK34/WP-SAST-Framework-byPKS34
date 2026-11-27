---
name: chain-builder
description: >
  Multi-Step Taint Chaining & Pivot Discipline Playbook. Load to connect low-severity
  primitives (frontend nonce exposure, weak token generation, prefixed option/meta
  writes, or shortcode bridges) into verified end-to-end security defects.
---

# Skill: `chain-builder` — Multi-Step Chaining & 4-Pivot Discipline

## 1. The 4 Mandatory Pivot Checks (`pivot_checks`)
Before closing an ambiguous candidate as `"safe"`, verify and record all four pivots:
1. **Sibling Endpoint & Patch-Diff Asymmetry:** Inspect sibling AJAX/REST routes, `nopriv` twins, `switch`/`case` branches, and `unpatched_sibling_functions` in the same class that invoke the same service or database sink.
2. **Nonce & Token Source Correlation:** Whenever an endpoint checks a nonce or custom token, locate every producer (`wp_create_nonce`, `wp_localize_script`, weak `uniqid()`/`md5()` generator) to determine whether an unprivileged caller can obtain it.
3. **Second-Order Storage Bridges (`second_order_bridges` & `do_shortcode_bridges`):** If Handler A writes to a prefixed option, post meta, user meta, or custom table, trace all `get_option` / `get_post_meta` / `get_user_meta` readers that feed `include()`, `unserialize()`, `$wpdb->query()`, `do_shortcode()`, or unescaped HTML output.
4. **Parameter Source & Method Drift:** Verify whether a guard inspects `$_GET['id']` while the downstream sink reads `$_REQUEST['id']`, `$_POST['id']`, or JSON body parameters.

## 2. Canonical WordPress `A -> B` Static Chain Patterns

| Primitive A (Initial Lead) | Target B (Downstream Consumer) | Resulting End-to-End Defect |
|---|---|---|
| **Frontend Nonce Exposure** (`wp_localize_script` outputs `wp_create_nonce('act')` on `wp_enqueue_scripts`) | `wp_ajax_<act>` checking only `check_ajax_referer('act')` without `current_user_can()` | **Authenticated (Subscriber+) Broken Access Control (`CVSS 6.5–8.8`)** |
| **Prefixed Option / Meta Write** (`update_option('plugin_' . $k, $v)` or `update_user_meta`) | Reader passing `get_option()` / `get_user_meta()` into role assignment, SQL query, template include, or unescaped admin table | **Second-Order Privilege Escalation / Stored XSS / SQLi (`CVSS 6.5–8.8`)** |
| **Non-Executable File Upload** (`.txt`, `.jpg`, `.zip` uploaded to predictable path) | Path-traversal `include` / `require` sink or unfiltered `ZipArchive::extractTo()` | **Chained Local File Inclusion / Arbitrary File Write (`CVSS 8.8–9.8`)** |
| **Predictable Token Leak** (`uniqid()` / `md5($id)` exposed in public response) | Password-reset, booking-management, or record-export endpoint trusting that token | **Cross-Account Takeover / Unauthorized Data Access (`CVSS 7.5–9.8`)** |

## 3. Evidence Rule for Chained Traces
- Never speculate that *"Primitive A might chain with B"*. Both Hop A and Hop B must appear in `flow[]` with `"verified": true` and exact `file:line:code` citations verified on disk by `scripts/verify_handoff.py`.
