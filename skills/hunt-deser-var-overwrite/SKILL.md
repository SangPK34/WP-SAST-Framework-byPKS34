---
name: hunt-deser-var-overwrite
description: >
  Static Analysis Decision Tree for PHP Object Injection (unserialize /
  maybe_unserialize) and Local Scope Variable Overwrite (extract / 1-arg parse_str).
  Load when hotspots contain deserialization or AUDIT_OBJECT_INJECTION_VAR_OVERWRITE.
---

# Skill: `hunt-deser-var-overwrite` — Deserialization & Variable Overwrite Analysis

## 1. PHP Object Injection (`unserialize` / `maybe_unserialize`)

```text
[Sink calls unserialize($input) or maybe_unserialize($input)]
   |
   +-> Step 1 (Distinguish Trusted DB Reads from Untrusted Inputs):
   |     - WordPress `get_option()`, `get_post_meta()`, and `get_user_meta()` invoke `maybe_unserialize()` internally.
   |       Passing a standard `get_option('fixed_key')` result is SAFE unless an unprivileged caller can store a
   |       serialized string that gets unserialized a second time.
   |     - Check whether `$input` originates from `$_GET`, `$_POST`, `$_COOKIE`, `php://input`, or uploaded files.
   |
   +-> Step 2 (Slashing & Class Allowance Check):
         - Does `unserialize($input, ['allowed_classes' => false])` block object instantiation? If `false`, SAFE.
         - If `$input` comes from `$_GET`/`$_POST`/`$_COOKIE`, check whether `wp_unslash()`, `stripslashes()`, or
           `base64_decode()` runs prior to `unserialize()` (otherwise `wp_magic_quotes()` corrupts quoted property strings).
         - Untrusted + unslashed/decoded + `allowed_classes` unrestricted -> VULNERABLE (`CVSS 8.8–9.8`).
```

## 2. Local Scope Variable Overwrite (`extract` & Single-Argument `parse_str`)

```text
[Function calls extract($array) or parse_str($query_string) without a 2nd output array argument]
   |
   +-> Step 1 (Extraction Flags):
   |     - `extract($arr)` defaults to `EXTR_OVERWRITE`, overwriting any existing local variable in scope!
   |     - `extract($arr, EXTR_SKIP)` preserves initialized variables, EXCEPT variables that are only conditionally
   |       defined (`if ($check) { $authorized = true; }`) and otherwise unset.
   |     - `parse_str($str)` with 1 argument unconditionally overwrites local variables in PHP 7.x (removed in PHP 8.0+).
   |
   +-> Step 2 (Downstream Variable Collision):
         Inspect all lines from `extract()` to the end of the enclosing function span:
         - Can an attacker overwrite `$is_admin`, `$user_id`, `$role`, `$table`, or `$template_path` before an
           authorization check, `$wpdb` query, or `include` statement?
```

## 3. Remediation Guidance
- Replace `unserialize()` / `maybe_unserialize()` on external data with `json_decode($raw, true)`, pass `['allowed_classes' => false]` when PHP serialization cannot be avoided, never call `extract()` on untrusted arrays, and always pass a second target array to `parse_str($str, $parsed)`.
