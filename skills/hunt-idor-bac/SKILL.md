---
name: hunt-idor-bac
description: >
  Static Analysis Decision Tree for Broken Access Control (BAC), Frontend Nonce
  Leaks, REST permission_callback Flaws, and Cross-Account IDOR. Load when
  tracing AJAX/REST handlers or AUDIT_MISSING_CAP_OR_LEAKED_NONCE_BAC /
  AUDIT_CONDITIONAL_NONCE_OR_WEAK_AUTH hotspots.
---

# Skill: `hunt-idor-bac` — Broken Access Control, Nonce & REST Boundary Analysis

## 1. WordPress AJAX (`wp_ajax_*` / `wp_ajax_nopriv_*` / `wc_ajax_*`) Authorization Matrix

```text
[Handler registered on wp_ajax_<act>, wp_ajax_nopriv_<act>, or wc_ajax_<act>]
   |
   +-> Case 1: Zero capability check (`current_user_can`) AND zero nonce check:
   |     - `wp_ajax_nopriv_<act>` or `wc_ajax_<act>` -> Reachable by Unauthenticated visitors (`PR:N`).
   |     - `wp_ajax_<act>` -> Reachable by any logged-in Subscriber/Customer (`PR:L`).
   |     - Pitfall: `is_admin()` returns `true` for ALL requests hitting `/wp-admin/admin-ajax.php` and
   |       `/wp-admin/admin-post.php`, even for unauthenticated visitors! `is_admin()` is NEVER an auth check.
   |
   +-> Case 2: Verifies Nonce (`check_ajax_referer('X')` / `wp_verify_nonce(..., 'X')`) WITHOUT `current_user_can()`:
   |     - First check conditional / no-op nonce bugs (`AUDIT_CONDITIONAL_NONCE_OR_WEAK_AUTH`):
   |       1. `if ( isset($_POST['nonce']) && ! wp_verify_nonce(...) )` -> Omitting `nonce` bypasses verification.
   |       2. `check_ajax_referer('X', 'nonce', false);` without checking its return value -> 3rd argument `false`
   |          disables `wp_die()`, turning the call into a no-op!
   |     - Next inspect `nonce_sources` in `raw_candidates.json`:
   |       * If `'X'` is emitted via `wp_localize_script` / `wp_nonce_field` on `wp_enqueue_scripts`, `wp_footer`,
   |         shortcodes, blocks, or unguarded `admin_enqueue_scripts` (accessible on `/wp-admin/profile.php`):
   |         -> Nonce is **ineffective** as an authorization boundary (`effective: false`). Cite `nonce_source`!
   |       * If `'X'` is ONLY generated inside an Administrator-gated dashboard page (`manage_options`):
   |         -> Unprivileged users cannot obtain `'X'`; mark guard `effective: true` (`"safe"`).
   |
   +-> Case 3: Has `current_user_can($cap)`:
         - Capabilities `'read'`, `'exist'`, and `'level_0'` are held by default `Subscriber` accounts (`PR:L`).
         - Verify that negative checks (`if ( ! current_user_can('manage_options') )`) actually terminate control
           flow (`wp_send_json_error()`, `wp_die()`, `return`, or `exit`).
```

## 2. REST API (`register_rest_route` & `register_rest_field`) Pitfalls

1. **Public Callback:** `'permission_callback' => '__return_true'` exposes the route to `PR:N`.
2. **Header-Presence-Only Check:** Checking `$request->get_header('x_wp_nonce') !== null` without calling `wp_verify_nonce()` accepts any arbitrary header string.
3. **Truthy Return Value:** Returning a non-empty string or array instead of `false` / `WP_Error` from `permission_callback` evaluates as truthy in `WP_REST_Server`, granting access!
4. **Parameter Source Drift (IDOR):** `permission_callback` validates ownership of `$request->get_url_params()['id']`, whereas `callback` updates or deletes `$request->get_json_params()['id']` or `$_POST['id']`.
5. **Unrestricted `register_rest_field`:** Omitting `'context' => ['edit']` on `get_callback` or omitting `current_user_can('edit_post', $object->ID)` on `update_callback`.

## 3. Remediation Pattern
- Pair CSRF nonce verification with an explicit capability check (`current_user_can('manage_options')`) or strict object-ownership verification (`(int) $record->user_id === get_current_user_id()`).
