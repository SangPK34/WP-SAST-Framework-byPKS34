---
name: hunt-sqli
description: >
  Static Analysis Decision Tree for SQL Injection (SQLi) in WordPress ($wpdb).
  Load when sink_hints or hard_sink_hotspots contain sql_raw, sql_prepare,
  or AUDIT_SQLI_INTERPOLATED.
---

# Skill: `hunt-sqli` — WordPress `$wpdb` SQL Injection Analysis

## 1. Fast Elimination Gate (False-Positive Filter)
- **Mark `"safe"` immediately if:**
  1. The sink is `$wpdb->insert($table, $data)` or `$wpdb->update($table, $data, $where)` and untrusted input only populates *values* inside `$data` or `$where` (WordPress core parameterizes values internally).
  2. The sink uses `$wpdb->prepare($query, $args)` AND `$query` contains zero interpolated PHP variables (or interpolates only trusted `$wpdb->prefix` / hardcoded table constants) and zero unquoted `%1s` placeholders.
  3. The variable is strictly cast via `(int)`, `intval()`, `absint()`, `floatval()`, or validated against a strict `in_array($val, ['ASC', 'DESC'], true)` allowlist prior to concatenation.

## 2. Source-to-Sink Taint Decision Tree

```text
[Untrusted input $X reaches SQL string in $wpdb->query / get_results / get_row / get_var / get_col / prepare]
   |
   +-> BRANCH A: Is $X interpolated OUTSIDE single/double quotes?
   |     Examples:
   |       - WHERE status_id = $X   or   IN ($X)   or   LIMIT $X
   |       - ORDER BY $order_by $dir  (even inside $wpdb->prepare!)
   |       - WHERE id = " . esc_sql($X)   (unquoted esc_sql!)
   |     +-> `wp_magic_quotes()` DOES NOT neutralize unquoted SQL positions (no quote breakout needed).
   |     +-> Check applied sanitizers:
   |           - `esc_sql($X)` or `sanitize_text_field($X)` -> INEFFECTIVE outside quotes (expressions without quotes or HTML tags pass intact).
   |           - `sanitize_key($X)` -> EFFECTIVE (restricts characters to `[a-z0-9_-]`, blocking whitespace, commas, and parentheses).
   |
   +-> BRANCH B: Is $X interpolated INSIDE single/double quotes (`WHERE code = '$X'`)?
         |
         +-> B1: Input source is `$request->get_json_params()`, `php://input`, external API body, or secondary DB row:
         |     - `wp_magic_quotes()` NEVER runs on JSON request bodies or raw `php://input`.
         |     - If `$wpdb->prepare()` and `esc_sql()` are absent -> VULNERABLE.
         |
         +-> B2: Input source is `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, or `$_SERVER`:
               - WordPress `wp_magic_quotes()` applies `addslashes()` to all five superglobals at bootstrap (`wp-includes/load.php`).
               - Check whether the code applies an unslashing or decoding transform BEFORE query construction:
                 * `wp_unslash()` / `stripslashes()` / `stripslashes_deep()`
                 * `json_decode()` / `base64_decode()` / `urldecode()` / `rawurldecode()`
               - If unslashed/decoded without subsequent `$wpdb->prepare()` or `esc_sql()` -> VULNERABLE.
               - Otherwise -> SAFE (neutralized by `wp_magic_quotes()`).
```

## 3. Subtle `$wpdb->prepare()` Pitfalls
- **Double `prepare()` Interpolation:** Building `$clause = $wpdb->prepare("name = %s", $input)` and concatenating `$clause` into a second `$wpdb->prepare(...)` call re-parses `%s` / `%1$s` tokens inside `$input`.
- **Unquoted `%1s` / Identifier Placeholders:** Using `%1s` for `ORDER BY %1s` or column identifiers strips quotes in `vsprintf`, leaving identifier injection reachable.

## 4. Remediation & QA Verification Guidance
- Replace string concatenation and unquoted `esc_sql()` with `$wpdb->prepare()` value placeholders (`%d`, `%s`, `%f`) and strict `in_array(..., true)` allowlists for `ORDER BY` / column identifiers.
- During local loopback QA verification, confirm behavior using benign read-only expressions (e.g., boolean sort/filter ordering or `$wpdb->queries` inspection with `SAVEQUERIES`), never extracting user credential hashes.
