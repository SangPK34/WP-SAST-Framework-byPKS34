# Empirical Benchmarks & Static Slicer Trade-offs

This document records live measurements of `wp_sast.py scan <slug> --download` against three production WordPress.org plugins ranging from ~25K to 283K+ lines of PHP, along with the architectural trade-offs observed in practice.

## 1. Test Methodology & Environment

- **Runtime:** Python `3.11.9` (64-bit, standard library only — zero native C extensions or third-party packages).
- **Invocation:**
  ```bash
  python wp_sast.py scan contact-form-7 --download --quiet
  python wp_sast.py scan wp-statistics --download --quiet
  python wp_sast.py scan wp-statistics --offline --auth-helpers User::Access --quiet
  python wp_sast.py scan elementor --download --quiet
  ```
- **What is measured:**
  - **First-Party PHP / JS Files:** Extracted into `./workspace/targets/<slug>` after `wp_discovery.selective_safe_extract()` strips `vendor/`, `node_modules/`, translation `.po/.mo` catalogs, images, and fonts in memory. Minified `*.min.js`, `/admin/` scripts, and JS bundles exceeding `260 KB` are skipped by the client-side DOM sink pass.
  - **Local Static Scan (`s`):** Pure CPU wall-clock duration of `scan_surface.scan_tree(..., fetch_live_scope=False)`—including Pass 1 project-wide OOP class/guard indexing (`OopGuardIndex`) and Pass 2 cross-file guard propagation.
  - **End-to-End Download + Scan (`s`):** Includes WordPress.org Plugin API lookup, archive download over HTTPS, in-memory selective ZIP extraction, and full 2-pass static indexing.

---

## 2. Live WordPress.org Corpus Results

| Plugin (`slug` & version) | PHP Files | Non-Min JS Files | PHP LOC | Local Static Scan | Download + Extract + Scan | Hooks / Routes Found | `P0` / `P1` Queued | `P3` Admin Guard Suppressed | Cross-File / RBAC Resolved | Nonce Sources (Frontend) | Sink Hotspots |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`contact-form-7`** (`v6.2.6`) | 89 | 6 | 24,690 | **1.42 s** | 5.55 s | 23 | 5 / 16 | **2** | 0 | 12 (5) | 24 |
| **`wp-statistics`** (`v14.17.0`, default) | 741 | 73 | 99,579 | **7.98 s** | 13.49 s | 64 | 17 / 47 | 0 | 0 | 23 (12) | 116 |
| **`wp-statistics`** (`+ --auth-helpers User::Access`) | 741 | 73 | 99,579 | **7.98 s** | — | 64 | 17 / 39 | **8** | **8** | 23 (12) | 116 |
| **`elementor`** (`v4.4.2`) | 1,909 | 322 | 283,254 | **22.29 s** | 29.89 s | 220 | 36 / 149 | **33** | **4** | 67 (37) | 214 |

**Throughput observation:** Across `elementor` (`283,254` lines of PHP across `1,909` files), the pure-Python lexical span slicer, 2-pass OOP inheritance/guard summary (`OopGuardIndex`), 2-hop callee resolver, nonce correlator, and folded statement scanner execute at roughly **12,700 PHP LOC/second** in a single thread without external binaries.

---

## 3. Honest Observations & Architectural Trade-offs

### 3.1. 2-Pass Cross-File OOP Guard Resolution vs. Custom Enterprise RBAC (`--auth-helpers`)
Comparing the single-pass baseline against the 2-pass inter-procedural guard summary (`OopGuardIndex`, bounded at 3 inheritance/call hops) illustrates both where static OOP propagation succeeds automatically and where explicit auditor configuration is safer:
- **Zero-config PSR-4 inheritance & helper resolution (`elementor` & `contact-form-7`):** On `elementor`, `P3_LIKELY_ADMIN_GUARDED` suppression rose from `23` to **`33` routes** (reducing `P0`/`P1` review candidates from `194` to `185`), automatically resolving cross-file controller permission callbacks such as `Controller::get_permission_callback`, `Dashboard_Overview_Block::should_render`, and `User::is_current_user_can_upload_json` with explicit `"guard_resolved_via": "cross_file:<Class::method>"` provenance. On `contact-form-7`, `2` Editor-capability routes (`edit_pages` / `publish_pages`) moved cleanly into `P3`.
- **Rejection of weak nonce-only helpers:** Helpers in other files that only call `check_ajax_referer()`, `wp_verify_nonce()`, `is_user_logged_in()`, or `is_admin()` without an elevated capability check are never added to `OopGuardIndex.guards`, preventing Broken Access Control (BAC) routes from being falsely suppressed.
- **Configurable enterprise RBAC (`wp-statistics` & corporate codebases):** In `wp-statistics`, `User::Access()` resolves required capability names dynamically from database options (`Option::get(...)`) across multiple access modes. In zero-config mode, Pass 1 intentionally leaves all `47` routes in `P1` rather than guessing what runtime option values allow. When an auditor confirms a custom RBAC gate and passes `--auth-helpers User::Access` (or `--auth-helpers AuthGuard::requireAdmin,check_enterprise_role` on internal enterprise plugins), Pass 2 resolves all **`8` cross-file guarded endpoints** into `P3_LIKELY_ADMIN_GUARDED` (`"guard_resolved_via": "custom_rbac:User::Access"`).

### 3.2. Pure-Python Lexical Slicer vs. Full AST (`nikic/php-parser` / `tree-sitter`)
- **Why stdlib lexical slicing:** Requiring a local PHP runtime (`nikic/php-parser`) or C-compiled wheels (`tree-sitter-php`) breaks zero-setup portability across locked-down corporate laptops, CI runners, and differing Python minor versions—and slows down bulk triage across dozens of freshly updated plugins.
- **What the lexical slicer + Pass 2 handle statically:** Standard OOP/procedural PHP, PSR-4 `namespace` / `use` imports, `extends` class inheritance and cross-file auth helpers up to 3 hops, multi-line PSR-12 statements, PHP 8 `#[Attributes]`, inline HTML template switches (`?> ... <?php` / `<?=`), alternative `if (...): ... endif;` blocks, and Heredoc/Nowdoc strings (`<<<SQL ... SQL;`).
- **Where static precision stops (and agentic reading takes over):**
  1. **Dynamic Runtime Dispatch & DI Containers:** Variable method invocations (`$container->get($service)->$method()`), `__call` magic routers, and callbacks assembled dynamically at runtime cannot be resolved statically and are handed off to Stage 2/3 semantic reading.
  2. **Inheritance Chains Deeper Than 3 Hops:** Class/helper guard propagation stops at 3 hops to guarantee bounded, cycle-free indexing time on large monorepos.
  3. **Custom Sanitizer Equivalences:** Non-standard sanitization helpers or type constraints enforced inside database ORM layers require `dataflow-tracer` and `devils-advocate` to inspect the callee body directly.
