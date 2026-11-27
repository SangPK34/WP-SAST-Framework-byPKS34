# Empirical Benchmarks & Static Slicer Trade-offs

This document records live measurements of `wp_sast.py scan <slug> --download` against three production WordPress.org plugins ranging from ~25K to 283K+ lines of PHP, along with the architectural trade-offs observed in practice.

## 1. Test Methodology & Environment

- **Runtime:** Python `3.11.9` (64-bit, standard library only — zero native C extensions or third-party packages).
- **Invocation:**
  ```bash
  python wp_sast.py scan contact-form-7 --download --quiet
  python wp_sast.py scan wp-statistics --download --quiet
  python wp_sast.py scan elementor --download --quiet
  ```
- **What is measured:**
  - **First-Party PHP / JS Files:** Extracted into `./workspace/targets/<slug>` after `wp_discovery.selective_safe_extract()` strips `vendor/`, `node_modules/`, translation `.po/.mo` catalogs, images, and fonts in memory. Minified `*.min.js`, `/admin/` scripts, and JS bundles exceeding `260 KB` are skipped by the client-side DOM sink pass.
  - **Local Static Scan (`s`):** Pure CPU wall-clock duration of `scan_surface.scan_tree(..., fetch_live_scope=False)` on the extracted source tree.
  - **End-to-End Download + Scan (`s`):** Includes WordPress.org Plugin API lookup, archive download over HTTPS, in-memory selective ZIP extraction, and full static indexing.

---

## 2. Live WordPress.org Corpus Results

| Plugin (`slug` & version) | PHP Files | Non-Min JS Files | PHP LOC | Local Static Scan | Download + Extract + Scan | Hooks / Routes Found | `P0` / `P1` Queued | `P3` Admin Guard Suppressed | Nonce Sources (Frontend) | Sink Hotspots |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`contact-form-7`** (`v6.2.6`) | 89 | 6 | 24,690 | **1.61 s** | 5.66 s | 23 | 6 / 17 | 0 | 12 (5) | 25 |
| **`wp-statistics`** (`v14.17.0`) | 741 | 73 | 99,579 | **8.62 s** | 16.42 s | 64 | 17 / 47 | 0 | 23 (12) | 116 |
| **`elementor`** (`v4.4.2`) | 1,909 | 322 | 283,254 | **24.65 s** | 32.39 s | 220 | 39 / 155 | **23** | 67 (37) | 216 |

**Throughput observation:** Across `elementor` (`283,254` lines of PHP across `1,909` files), the pure-Python lexical span slicer, 2-hop callee resolver, nonce correlator, and folded statement scanner run at roughly **11,490 PHP LOC/second** in a single thread without external binaries.

---

## 3. Honest Observations & Architectural Trade-offs

### 3.1. Conservative `P3_LIKELY_ADMIN_GUARDED` Noise Suppression
Notice the difference in `P3` suppression between `elementor` (`23` admin handlers automatically suppressed) and `wp-statistics` (`0` suppressed at Stage 1, leaving `47` in `P1_OR_P0_NEEDS_READ`):
- `_has_top_level_terminating_admin_guard()` intentionally marks a handler `P3_LIKELY_ADMIN_GUARDED` **only** when it proves an unconditional `current_user_can('manage_options')` (or equivalent core admin capability) exits at brace depth 1—or inside a direct `check*/auth*/verify*` helper within 2 hops.
- Plugins like `wp-statistics` wrap authorization inside custom domain classes and dynamic capability settings (`Option::get('manage_capability')`) rather than literal capability strings. Rather than guessing that a custom wrapper is safe and risking a false negative, Stage 1 keeps those `47` handlers in `P1` so Stage 2 (`surface-mapper`) reads the wrapper class once and records verified guards in `skipped[]`.

### 3.2. Pure-Python Lexical Slicer vs. Full AST (`nikic/php-parser` / `tree-sitter`)
- **Why stdlib lexical slicing:** Requiring a local PHP runtime (`nikic/php-parser`) or C-compiled wheels (`tree-sitter-php`) breaks zero-setup portability across locked-down corporate laptops, CI runners, and differing Python minor versions—and slows down bulk triage across dozens of freshly updated plugins.
- **What the lexical slicer handles well:** Standard OOP/procedural PHP, multi-line PSR-12 statements, PHP 8 `#[Attributes]`, inline HTML template switches (`?> ... <?php` / `<?=`), alternative `if (...): ... endif;` blocks, and Heredoc/Nowdoc strings (`<<<SQL ... SQL;`).
- **Where static precision stops (and agentic reading takes over):**
  1. **Dynamic Dispatch & Reflection:** Variable method calls (`$handler->$action()`), service-container indirection, and closures bound dynamically at runtime cannot be resolved by 2-hop name matching.
  2. **Deep Class Hierarchies Across Files:** Method resolution prioritizes same-file definitions and class-name hints rather than full PSR-4 namespace/composer type resolution.
  3. **Custom Sanitizer Equivalences:** Non-standard sanitization helpers or type constraints enforced inside database ORM layers require `dataflow-tracer` and `devils-advocate` to read the callee body directly.
