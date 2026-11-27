---
name: patch-diff-variant-hunter
description: >
  Variant Analysis & Patch-Diffing Playbook. Load whenever scan_surface.py reports
  patch_diff_analysis, unpatched_sibling_functions, or recent_security_changelog
  entries to audit incomplete fixes and sibling handler asymmetries.
---

# Skill: `patch-diff-variant-hunter` — Patch-Diff & Variant Analysis Playbook

Empirical security engineering studies show that targeted patches frequently remediate only the single reported endpoint while leaving sibling methods, alternate transports, or mismatched sanitizers vulnerable.

## The 5 Variant-Analysis Axes

### Axis 1: Horizontal Sibling Function Asymmetry (`unpatched_sibling_functions`)
Inspect every entry in `patch_diff_analysis.modified_files` from `raw_candidates.json`:
- **Single vs. Bulk / Batch Operations:** Developer adds `current_user_can('manage_options')` to `ajax_delete_item()`, but forgets `ajax_bulk_delete_items()`, `ajax_trash_item()`, or `ajax_export_items()` in the same controller class.
- **Format / Parser Siblings:** Developer sanitizes `import_rss()` while leaving `import_json()`, `import_csv()`, or `import_xml()` feeding the same template or DB sink unpatched.
- **Lifecycle Siblings:** Developer patches `publish_entry()` while missing `save_draft()`, `preview_entry()`, or `duplicate_entry()`.
- **Transport Twins:** Developer adds capability checks to the `wp_ajax_*` callback while leaving a `register_rest_route` or `admin_post_*` wrapper calling the same underlying service method unguarded.

### Axis 2: Cross-Adapter / Module Guard Drift
- In plugins with modular integrations (`includes/integrations/*.php` or `modules/*.php`), grep for the patched sink across all sibling modules. Compare role allowlists vs. incomplete blocklists (e.g., blocking `administrator` while overlooking custom elevated roles).

### Axis 3: Sanitizer-Sink Mismatch in Newly Added Lines (`sample_added_security_lines`)
Verify that newly added security lines actually neutralize the underlying sink primitive:
- `esc_sql()` or `sanitize_text_field()` added before an **unquoted** SQL clause (`WHERE id = ` or `ORDER BY `) -> **Incomplete fix (still SQLi).**
- `sanitize_text_field()` added before `unlink()`, `readfile()`, or `include()` -> **Incomplete fix (`../` survives `sanitize_text_field()`).**
- `check_ajax_referer('nonce')` added **without** `current_user_can()` -> Check `nonce_sources`; if the nonce is localized on public frontend pages, low-privilege users still reach the sink.

### Axis 4: Guard-to-Consumer Parameter Drift
- Confirm the patched guard validates the *exact* parameter consumed by the sink (`$request->get_url_params()['id']` vs. `$request->get_json_params()['id']`).

### Axis 5: Fail-Open Validation & Loose Comparisons
- Check whether newly added validation helpers return `WP_Error` or `null` on failure while the caller only checks `if ( $res === false )`, allowing invalid inputs to fall through.
