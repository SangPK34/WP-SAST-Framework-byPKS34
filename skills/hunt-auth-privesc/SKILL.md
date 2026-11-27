---
name: hunt-auth-privesc
description: >
  Static Analysis Decision Tree for Authentication Bypass, Session Forgery,
  Role Mass-Assignment, and Unauthorized Option Updates. Load when sink_hints
  or hotspots contain option_write, role_mutation, AUDIT_AUTH_BYPASS_PRIVESC,
  or AUDIT_ARBITRARY_OPTION_WRITE.
---

# Skill: `hunt-auth-privesc` — Authentication & Privilege Boundary Analysis

## 1. Session & Authentication Boundary Sinks (`wp_set_auth_cookie` / `wp_set_current_user`)

```text
[Handler invokes wp_set_auth_cookie($user_id) or wp_set_current_user($user_id)]
   |
   +-> Check 1 (Unverified Identity Lookup):
   |     Does an OAuth/SSO callback, checkout helper, or OTP handler resolve `$user_id` from client-supplied
   |     `user_id` or `email` parameters without verifying a server-signed token or cryptographic secret?
   |     -> CRITICAL Authentication Bypass (CVSS 9.8).
   |
   +-> Check 2 (Empty / Predictable / Loose Token Validation):
         - Token generated from predictable entropy (`uniqid()`, `mt_rand()`, `time()`, `md5($email . time())`).
         - Empty meta comparison: `get_user_meta($uid, 'reset_token', true)` returns `""` when unset; check if
           supplying `token=""` satisfies `$token === $stored` or loose `$token == $stored`.
         - Unverified JWT payload decoding (`json_decode(base64_decode(...))` without signature verification).
```

## 2. Privilege Escalation via Role / User-Meta Mass Assignment

```text
[Handler invokes wp_insert_user($data), wp_update_user($data), $user->set_role($r), or update_user_meta()]
   |
   +-> Check 1 (`wp_parse_args` / `array_merge` Argument Order):
   |     In `wp_parse_args($args, $defaults)`, keys in `$args` OVERWRITE `$defaults`!
   |     If `$args` comes from `$_POST` / `$_REQUEST`, passing `role=administrator` overrides `'role' => 'subscriber'`.
   |
   +-> Check 2 (Unrestricted User-Meta Key Loop):
         Looping `foreach ($_POST['meta'] as $key => $val) update_user_meta($uid, $key, $val)` without an explicit
         key allowlist permits writing `wp_capabilities` or `wp_user_level`.
```

## 3. Unauthorized Option Mutation (`update_option` / `delete_option` / `update_site_option`)

- **Arbitrary Key Control (`update_option($key, $value)`):** Controlling `$key` allows an unprivileged caller to modify core WordPress options (`users_can_register`, `default_role`, `admin_email`, `active_plugins`), resulting in full site privilege escalation (`CVSS 8.8–9.8`).
- **Fixed / Prefixed Plugin Settings Key (`update_option('plugin_settings', $settings)`):** Trace what keys inside `$settings` control (role mappings, auto-approval rules, webhook secrets, allowed upload extensions, or rendered templates) to assess integrity/confidentiality impact accurately (`CVSS 6.5–8.8`).

## 4. Remediation Pattern
- Enforce explicit capability checks (`current_user_can('manage_options')` or `current_user_can('promote_users')`) alongside `check_ajax_referer()` / REST `permission_callback`, and allowlist permitted option and user-meta keys.
