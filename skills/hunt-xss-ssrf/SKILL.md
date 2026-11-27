---
name: hunt-xss-ssrf
description: >
  Static Analysis Decision Tree for Reflected, Stored, and Frontend DOM Cross-Site
  Scripting (XSS) and Server-Side Request Forgery (SSRF) in WordPress. Load when
  hotspots contain xss_echo, ssrf, AUDIT_JS_DOM_OR_TOOLTIP_XSS,
  AUDIT_POST_RENDER_SHORTCODE_OR_DECODE_XSS, or AUDIT_UNAUTH_REFLECTED_OR_STORED_XSS.
---

# Skill: `hunt-xss-ssrf` — Output Encoding, Frontend DOM Sinks & SSRF Analysis

## 1. High-Signal WordPress XSS Archetypes

### Archetype A: Sanitizer-Order Inversion & Post-Escape Decoding
- **Inline Decode After Escape:** Calling `urldecode(esc_attr($val))`, `rawurldecode($val)`, or `html_entity_decode(wp_kses_post($val))` prior to `echo` re-introduces raw angle brackets and attribute delimiters after escaping.
- **Mixed-Segment `echo`:** Statements such as `echo '<div class="' . esc_attr($cls) . '">' . $label . '</div>';` escape one segment while leaving `$label` unescaped (`has_unescaped_var_in_echo()`).

### Archetype B: Frontend `.js` DOM & Tooltip Entity Auto-Decode (`AUDIT_JS_DOM_OR_TOOLTIP_XSS`)
- When PHP renders `data-tooltip="<?php echo esc_attr($note); ?>"`, browser JavaScript reading `el.dataset.tooltip` or `el.getAttribute('data-tooltip')` automatically decodes HTML entities back into raw characters.
- If client-side code passes that string into `.innerHTML`, `insertAdjacentHTML()`, `.html()`, jQuery selector constructors `$(el.dataset.target)`, or tooltip libraries configured with `allowHTML: true` / `contentAsHTML: true` / `html: true` **without** server-side `wp_kses_post()`, arbitrary HTML/JS executes in the site origin.

### Archetype C: Shortcode & Block Rendering Order (`do_blocks` Prio 9 -> `do_shortcode` Prio 11)
- On `the_content`, Gutenberg blocks render at priority `9` before `do_shortcode` runs at priority `11`. If a public block echoes unencoded query parameters into HTML text nodes without escaping `[` and `]` (`&#091;` / `&#093;`), `do_shortcode` evaluates visitor-supplied shortcodes.
- Similarly, `do_shortcode(str_replace($placeholders, $untrusted_values, $template))` evaluates injected shortcodes when replacement occurs before `do_shortcode()`.

### Archetype D: Custom Table & Post/User Meta Storage (`second_order_bridges`)
- WordPress `kses_init_filters()` sanitizes `post_title`, `post_content`, and `post_excerpt` during `wp_insert_post()`, **not** `update_post_meta()`, `update_user_meta()`, or `$wpdb->insert()` into custom plugin tables. Trace stored guest/subscriber fields to Admin `WP_List_Table` columns and frontend widgets.

## 2. Server-Side Request Forgery (`SSRF`) Analysis
- **Safe Core Wrappers:** `wp_safe_remote_get()`, `wp_safe_remote_post()`, `download_url()`, and `media_sideload_image()` invoke `wp_http_validate_url()`, which blocks loopback (`127.0.0.0/8`), RFC1918 private ranges, and link-local metadata (`169.254.169.254`) by default unless `http_request_host_is_external` is overridden.
- **Vulnerable Raw Fetchers:** Unvalidated caller URLs passed into `wp_remote_get()`, `wp_remote_post()`, `curl_exec()`, or `file_get_contents($url)` where the response body is reflected or stored (`Full-Read SSRF`). Do not report blind SSRF standalone (`< 6.0`) unless chained to a concrete internal primitive.

## 3. Remediation Guidance
- Apply context-appropriate output encoding at render time (`esc_html()`, `esc_attr()`, `esc_url()`, `wp_json_encode()`, `wp_kses_post()`), use `.textContent` instead of `.innerHTML` in frontend scripts, and replace `wp_remote_get()` with `wp_safe_remote_get()`.
