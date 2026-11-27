# WP-SAST-Framework

**Zero-Dependency PHP/WordPress Lexical Surface Slicer, Multi-Agent Triage Pipeline & Ground-Truth Citation Verifier**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B%20%28stdlib%20only%29-3776AB)](https://docs.python.org/3/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![CI](https://img.shields.io/badge/Dependencies-Zero%20External%20Packages-2EA44F)](#30-second-quickstart-zero-dependencies)
[![Cross-Platform](https://img.shields.io/badge/OS-Windows%20%7C%20macOS%20%7C%20Linux-0A66C2)](#cli-reference-wp_sastpy)

`WP-SAST-Framework` is a static analysis pre-scanner and multi-agent code review verifier for WordPress plugins, built exclusively with the **Python 3.10+ Standard Library**. It narrows large PHP codebases down to concrete unprivileged/low-privilege entry points before any LLM is invoked, then enforces disk-verified `file:line:code` citations and exact FIRST.org CVSS v3.1 arithmetic on every output artifact.

---

## Background & Real-World Track Record

This repository is a **sanitized open-source release** extracted from an internal security auditing toolkit—which is why the public Git history starts cleanly at `v1.0` after removing local plugin mirrors, private triage logs, and vendor disclosure reports.

The underlying scanner rules, nonce-exposure correlator, cross-version diffing workflow, and false-positive filters (`FP-01` through `FP-08`) were iteratively refined across hundreds of live WordPress.org plugin reviews, contributing to a **Top 17 Security Researcher ranking on the Patchstack Leaderboard (2026 — 250 XP)**.

---

## 30-Second Quickstart (Zero Dependencies)

No `pip install`, PHP binary, or API keys are required to run the static scanner, verifier, and offline demo on Windows, macOS, or Linux:

```bash
# 1. Run the built-in offline demo (static scan + v1.0.0->v1.1.0 patch diff + ground-truth verify)
python wp_sast.py demo

# 2. Download & scan any open-source plugin from WordPress.org (writes to ./workspace/)
python wp_sast.py scan contact-form-7 --download

# 3. Verify JSON handoff citations on disk, preview LLM skill routing, or compute CVSS v3.1
python wp_sast.py verify examples/state/demo-booking-portal
python wp_sast.py triage examples/state/demo-booking-portal --dry-run
python wp_sast.py cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
```

> **Optional CLI Entrypoint:** Run `pip install -e .` inside a virtual environment to expose the `wp-sast` command globally. Downloaded archives and scan outputs default to `./workspace/` (overridable via `--workspace` or `WP_SAST_WORKSPACE`), keeping the repository working tree clean.

---

## Real-World Performance Benchmarks

Measured with Python `3.11.9` (single-threaded standard library execution) via `python wp_sast.py scan <slug> --download --quiet`. Full methodology and reproduction notes are documented in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md):

| WordPress.org Plugin | PHP Files | Non-Min JS Files | PHP LOC | Local Static Scan | Download + Extract + Scan | Hooks / Routes Found | `P0` / `P1` Queued | `P3` Admin Guard Suppressed | Sink Hotspots |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`contact-form-7`** (`v6.2.6`) | 89 | 6 | 24,690 | **1.61 s** | 5.66 s | 23 | 6 / 17 | 0 | 25 |
| **`wp-statistics`** (`v14.17.0`) | 741 | 73 | 99,579 | **8.62 s** | 16.42 s | 64 | 17 / 47 | 0 | 116 |
| **`elementor`** (`v4.4.2`) | 1,909 | 322 | 283,254 | **24.65 s** | 32.39 s | 220 | 39 / 155 | **23** | 216 |

*Note on `P3` suppression:* `elementor` handlers with direct `current_user_can('manage_options')` checks (`23` routes) are suppressed automatically at Stage 1, whereas `wp-statistics` wraps capability checks inside custom option-backed helper classes—so Stage 1 conservatively leaves those `47` routes in `P1` for Stage 2 (`surface-mapper`) inspection rather than risking a false negative.

---

## CLI Reference (`wp_sast.py`)

| Subcommand | Example | Description |
|---|---|---|
| `demo` | `python wp_sast.py demo` | Runs an offline end-to-end scan, `v1.0.0 -> v1.1.0` patch diff, and ground-truth verification on `demo-booking-portal`. |
| `scan` | `python wp_sast.py scan ./my-plugin --diff-prev`<br/>`python wp_sast.py scan wp-statistics --download` | Scans a local directory—or downloads and safely extracts a WordPress.org plugin into `<workspace>/targets/`—writing `raw_candidates.json`. |
| `verify` | `python wp_sast.py verify examples/state/demo-booking-portal` | Checks `surface_map/v1`, `trace/v1`, and `verdict/v1` schemas, verbatim `file:line:code` excerpts on disk, and FIRST.org CVSS v3.1 scores. |
| `triage` | `python wp_sast.py triage examples/state/demo-booking-portal --dry-run` | Runs the headless 2-stage stdlib LLM orchestrator (`LLM_API_BASE` / `LLM_API_KEY` / `LLM_MODEL`) and validates outputs via `verify_handoff.py`. |
| `discover` | `python wp_sast.py discover --focus bac --limit 15` | Queries the WordPress.org Plugin API concurrently (`balanced`, `mvdp`, `bac`, `xss`) and optionally ranks surface with `--sieve N`. |
| `cvss` | `python wp_sast.py cvss "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N"` | Computes exact FIRST.org CVSS v3.1 Base Score and qualitative severity rating. |

---

## Pipeline Architecture

```mermaid
flowchart TD
    subgraph S1["1. Static Pre-Indexing (Python Stdlib)"]
        CLI["wp_sast.py<br/>Unified CLI"]
        DISC["wp_discovery.py<br/>Parallel WP.org API + Safe ZIP Filter"]
        SCAN["scan_surface.py<br/>Zero-Dependency PHP Lexical & Hook Slicer<br/>Nonce Correlator + Cross-Version Patch Diffing"]
        RAW[("raw_candidates.json")]
        CLI --> DISC & SCAN
        DISC --> SCAN --> RAW
    end

    subgraph S2["2. Structured Multi-Agent Review (llm_triage.py / IDE Subagents)"]
        MAP["surface-mapper<br/>(agents/surface-mapper.md)"]
        SMAP[("surface_map.json")]
        TRACE["dataflow-tracer<br/>(agents/dataflow-tracer.md)"]
        SKILLS["Targeted Playbooks<br/>(skills/*/SKILL.md)"]
        TRJSON[("EP-XXX.trace.json")]
        DA["devils-advocate<br/>(agents/devils-advocate.md)"]
        VDJSON[("EP-XXX.verdict.json")]

        RAW --> MAP --> SMAP --> TRACE
        SKILLS -. "1-2 playbooks" .-> TRACE
        TRACE --> TRJSON --> DA --> VDJSON
    end

    subgraph S3["3. Ground-Truth Verification Gate"]
        VER["verify_handoff.py<br/>Disk File:Line:Code Check (+-6 Line Auto-Heal)<br/>Wrapper-Sink Block + Key Order + CVSS v3.1"]
        PASS(["Verified Finding / Clean Close Gate"])
        SMAP & TRJSON & VDJSON --> VER --> PASS
    end
```

### Core Technical Mechanisms

1. **Zero-Dependency PHP Lexical & Hook Slicer (`scripts/scan_surface.py`):**
   - Tracks single/double-quoted strings, `//` / `#` / `/*...*/` comments, PHP 8 `#[Attributes]`, inline HTML mode switches (`?> ... <?php` / `<?=`), and Heredoc/Nowdoc blocks (`<<<SQL ... SQL;`) to compute `(start_line, end_line, func_name)` spans without bleeding across adjacent methods.
   - Folds multi-line PSR-12 statements (`$wpdb->get_results(...)`, `register_rest_route(...)`), unrolls `foreach` hook registration loops, and follows up to 45 2-hop callees per entry point.
2. **Broken Access Control (BAC) & Nonce-Leak Correlation:**
   - Indexes `wp_create_nonce` / `wp_nonce_field` calls rendered on `wp_enqueue_scripts`, `wp_footer`, shortcodes, blocks, or unguarded `admin_enqueue_scripts` hooks, then flags AJAX/REST handlers that verify those frontend-obtainable nonces without checking `current_user_can()`, or that rely solely on `is_admin()` (which returns `true` on `admin-ajax.php` for unauthenticated requests).
3. **Cross-Version Patch Diffing (`--diff-prev`):**
   - Uses `difflib.SequenceMatcher` between `prev/<slug>` and `targets/<slug>` to list functions modified in a security update (`patched_functions`) alongside sibling methods in the same file that were left untouched (`unpatched_sibling_functions`).
4. **Deterministic Ground-Truth Verifier (`scripts/verify_handoff.py`):**
   - **Verbatim Disk Citations (`R1`/`R3`):** Verifies every cited `file`, `line`, and `code` snippet against the actual source file on disk (auto-healing minor `+-6` line drift and rejecting fabricated or out-of-range citations).
   - **Evidence-Before-Verdict Key Ordering (`R5`):** Requires `flow[]` and `guards_seen[]` to appear before `verdict` and `cvss` in JSON outputs, forcing the LLM to list concrete source lines and authorization checks before writing its conclusion.
   - **Anti-Wrapper-Sink Check (`R6`):** Rejects traces whose final `sink` node stops at an internal `$this->` / `self::` / `static::` wrapper rather than tracing down to a native PHP or WordPress execution primitive.
   - **Nonce-Source Proof (`R6`) & CVSS v3.1 Math (`R7`):** Requires a verified `nonce_source` citation whenever a nonce check is marked ineffective, and recomputes FIRST.org CVSS v3.1 vectors to reject score mismatches (`> 0.01`).

---

## Known Limitations & Design Trade-offs

Choosing a pure-Python lexical slicer instead of `nikic/php-parser` (requires a PHP CLI runtime) or `tree-sitter` (requires compiled C extensions) was a deliberate trade-off to keep installation friction at zero and sustain ~11.5K PHP LOC/second when triaging large batches of plugins. Engineers extending or evaluating this tool should note its static boundaries:

- **Dynamic Dispatch & Service Containers:** Variable method calls (`$controller->$method()`), `__call` magic routers, and dependency-injection container bindings cannot be resolved statically by 2-hop function-name matching.
- **Multi-File Inheritance & Trait Resolution:** Callback resolution matches same-file methods and class-name hints rather than building a full PSR-4 inheritance graph; verifying overridden methods across parent/child classes relies on the Stage 2/3 agent reading the referenced class files.
- **Custom Authorization Wrappers:** Stage 1 only auto-suppresses handlers (`P3_LIKELY_ADMIN_GUARDED`) when it sees standard WordPress capability primitives (`manage_options`, `activate_plugins`, etc.). Plugins using custom permission managers remain queued in `P1` until verified by `surface-mapper` or a human reviewer.
- **Large Frontend Bundles:** To keep scan times predictable on page-builder plugins, minified `*.min.js` files and unminified JS bundles larger than `260 KB` are skipped during the client-side DOM sink scan.

---

## Benchmark Fixture (`demo-booking-portal`) & Test Suite

The included synthetic fixture (`examples/targets/demo-booking-portal/`, 179 lines of PHP + JS) exercises four representative cases (`EP-001` leaked-nonce `update_option` BAC, `EP-002` multi-line unquoted `esc_sql` + `ORDER BY` SQLi, `ajax_purge_logs` `P3` admin-guarded control, and `EP-003` unpatched sibling `ajax_bulk_delete_bookings` vs `v1.0.0`).

Run the full 35-test standard-library unit, CLI, mock-triage, and path-portability suite offline:

```bash
python -m unittest discover -s tests -v
```

---

## Responsible Use & License

Released under the [MIT License](LICENSE). Intended strictly for **authorized source-code auditing, defensive Application Security QA, secure coding review, and local regression testing**. Always obtain explicit permission before testing any system you do not own.
