# WP-SAST-Framework

**Zero-Dependency PHP/WordPress Static Surface Analyzer, Multi-Agent Taint Tracer & Ground-Truth Verifier**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B%20%28stdlib%20only%29-3776AB)](https://docs.python.org/3/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero%20External%20Packages-2EA44F)](#%EF%B8%8F-30-second-quickstart-zero-dependencies)
[![Cross-Platform](https://img.shields.io/badge/OS-Windows%20%7C%20macOS%20%7C%20Linux-0A66C2)](#unified-cli-reference-wp_sastpy)

`WP-SAST-Framework` is a cross-platform Static Application Security Testing (SAST) and multi-agent code review verification framework built with the **Python 3.10+ Standard Library only**. It pairs **deterministic AST-lite PHP/JS surface indexing** with **disk-backed multi-agent taint analysis** and a **strict Ground-Truth `file:line:code` + FIRST.org CVSS v3.1 verifier** to eliminate hallucinated citations and false positives.

---

## ⚡ 30-Second Quickstart (Zero Dependencies)

No `pip install` or API keys required—clone the repository on Windows, macOS, or Linux and run immediately:

```bash
# 1. Run the built-in 1-click offline demo (SAST scan + v1.0.0->v1.1.0 patch-diff + ground-truth verify)
python wp_sast.py demo

# 2. Download & scan any open-source plugin from WordPress.org (or pass a local folder path)
python wp_sast.py scan <plugin-slug> --download --diff-prev

# 3. Verify handoff JSON citations on disk & compute exact FIRST.org CVSS v3.1 scores
python wp_sast.py verify examples/state/demo-booking-portal
python wp_sast.py cvss "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
```

> **Optional Global / Virtualenv CLI Install:** Run `pip install -e .` to register the `wp-sast` command (`wp-sast demo`, `wp-sast scan ./my-plugin`, `wp-sast discover --focus bac --limit 15`). All runtime downloads and scan artifacts default to `./workspace/` (configurable via `--workspace` or `WP_SAST_WORKSPACE`) so your repository stays clean.

---

## Unified CLI Reference (`wp_sast.py`)

| Subcommand | Example Invocation | Purpose |
|---|---|---|
| `demo` | `python wp_sast.py demo` | Runs an instant offline end-to-end showcase on `examples/targets/demo-booking-portal` (`v1.1.0` vs `v1.0.0`) and verifies `EP-001..003`. |
| `scan` | `python wp_sast.py scan ./my-plugin --diff-prev`<br/>`python wp_sast.py scan contact-form-7 --download` | Indexes a local plugin folder—or safely downloads and extracts a WordPress.org slug into `<workspace>/targets/`—and writes `<workspace>/state/<slug>/raw_candidates.json`. |
| `verify` | `python wp_sast.py verify examples/state/demo-booking-portal` | Validates `surface_map/v1`, `trace/v1`, and `verdict/v1` schemas, verbatim `file:line:code` excerpts (auto-inferring `--source-root`), and CVSS v3.1 math. |
| `discover` | `python wp_sast.py discover --focus bac --limit 15` | Queries the WordPress.org Plugin API concurrently (`balanced`, `mvdp`, `bac`, `xss`) and optionally ranks static surface with `--sieve N`. |
| `cvss` | `python wp_sast.py cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"` | Computes exact FIRST.org CVSS v3.1 Base Score, qualitative severity rating, and triage track. |

---

## System Architecture

```mermaid
flowchart TD
    subgraph S1["1. Deterministic Static Indexing (Zero LLM Tokens)"]
        CLI["wp_sast.py / wp-sast<br/>Unified Cross-Platform CLI"]
        DISC["wp_discovery.py<br/>Parallel WP.org API + Zip-Slip Safe Sieve"]
        SCAN["scan_surface.py<br/>Brace-Counted PHP Spans + PSR-12 Folder<br/>BAC/Nonce-Leak Correlator + SequenceMatcher Diff"]
        RAW[("raw_candidates.json")]
        CLI --> DISC & SCAN
        DISC --> SCAN --> RAW
    end

    subgraph S2["2. Disk-Backed Multi-Agent Analysis (schemas/handoff-v1.md)"]
        MAP["surface-mapper<br/>(agents/surface-mapper.md)"]
        SMAP[("surface_map.json<br/>entry_points[] U skipped[]")]
        TRACE["dataflow-tracer<br/>(agents/dataflow-tracer.md)"]
        SKILLS["Dynamic Playbooks<br/>(skills/*/SKILL.md)"]
        TRJSON[("EP-XXX.trace.json<br/>Evidence-First Flow")]
        DA["devils-advocate<br/>(agents/devils-advocate.md)"]
        VDJSON[("EP-XXX.verdict.json<br/>Q1-Q7 + 3+ Falsification Layers")]

        RAW --> MAP --> SMAP --> TRACE
        SKILLS -. "1-2 targeted skills" .-> TRACE
        TRACE --> TRJSON --> DA --> VDJSON
    end

    subgraph S3["3. Deterministic Ground-Truth Gate"]
        VER["verify_handoff.py<br/>Verbatim File:Line:Code Verifier (+-6 Auto-Heal)<br/>Anti-Wrapper-Sink + Key-Order + FIRST.org CVSS v3.1"]
        PASS(["Verified QA Finding / Clean Close Gate"])
        SMAP & TRJSON & VDJSON --> VER --> PASS
    end
```

---

## Engineering Deep Dive

### 1. Deterministic Static Pre-Scanner (`scripts/scan_surface.py`)
LLM context windows degrade rapidly on large PHP codebases when forced to locate hooks manually. `scan_surface.py` pre-computes an AST-lite structural index across four engines:

1. **Brace-Counted PHP Span & PSR-12 Statement Engine (`_compute_php_func_spans`, `_build_logical_statements`):**
   - Strips single-line (`//`, `#`), block (`/* ... */`), and string-embedded braces while preserving PHP 8 `#[Attribute]` syntax to compute exact `(start_line, end_line, func_name)` boundaries—preventing sink attribution from spilling into neighboring class methods.
   - Folds multi-line PSR-12 statements (such as multi-line `$wpdb->get_results(...)` concatenations and nested `register_rest_route(...)` arrays) into single logical statements anchored to exact source lines, unrolls dynamic `foreach` hook loops (`_extract_loop_action_array`), and resolves up to 45 2-hop callees per entry point.
2. **Broken Access Control (BAC) & Nonce-Leak Auto-Correlator:**
   - WordPress nonces (`wp_create_nonce` / `check_ajax_referer`) protect against CSRF, **not** vertical privilege escalation, whenever the nonce is exposed to low-privilege users.
   - Indexes every nonce producer across `wp_enqueue_scripts`, `wp_footer`, shortcodes, Gutenberg blocks, and unguarded `admin_enqueue_scripts` hooks, then automatically cross-correlates `obtainable_nonces` against AJAX/REST handlers that omit `current_user_can()` or rely solely on `is_admin()` (which returns `true` on `admin-ajax.php` even for unauthenticated visitors).
   - Classifies handlers protected by unconditional top-level capability guards (`_has_top_level_terminating_admin_guard`) as `P3_LIKELY_ADMIN_GUARDED` to suppress false positives.
3. **Bottom-Up Hard-Sink, Mixed-Echo & Frontend `.js` DOM XSS Scanner:**
   - Detects unquoted `esc_sql()` interpolations, dynamic `ORDER BY` clauses, arbitrary `update_option` writes, archive Zip-Slip (`extractTo`), PHP object deserialization, expression-level mixed-segment `echo`/`printf` XSS (`has_unescaped_var_in_echo`), and client-side `.js` DOM sinks (`dataset.*` HTML entity auto-decode into `.innerHTML` / tooltip gadgets).
4. **Patch-Diff Sibling Asymmetry Engine (`--diff-prev`):**
   - Applies `difflib.SequenceMatcher` opcodes between `prev/<slug>` and `targets/<slug>` to pinpoint which functions received security checks (`patched_functions`) alongside every sibling method in the same controller that remained untouched (`unpatched_sibling_functions`).

### 2. Multi-Agent Disk Handoff & Dynamic Playbooks (`agents/`, `schemas/`, `skills/`)
Each reasoning stage writes schema-validated JSON artifacts governed by [`schemas/handoff-v1.md`](schemas/handoff-v1.md):

- **`surface-mapper` ([`agents/surface-mapper.md`](agents/surface-mapper.md)):** Consumes `raw_candidates.json` and enforces **Full-Surface Coverage**—every high-signal hotspot and patch-diff file must appear in either `entry_points[]` (active `P0`/`P1` targets) or `skipped[]` (backed by a disk-verified guard citation).
- **`dataflow-tracer` ([`agents/dataflow-tracer.md`](agents/dataflow-tracer.md)):** Loads 1–2 targeted static analysis decision trees from [`skills/`](skills/) (SQLi, Auth/Privesc, IDOR/BAC, XSS/SSRF, File/LFI, Deserialization, Patch-Diff Variant Analysis, Chain Builder) to trace untrusted data to native PHP/WordPress execution primitives while evaluating `wp_magic_quotes()`, `$wpdb->prepare()`, and 4 mandatory pivot checks.
- **`devils-advocate` ([`agents/devils-advocate.md`](agents/devils-advocate.md)):** Assumes every trace is a false positive until it survives **3+ independent code-verified falsification layers**, the **7-Question Triage Gate (`Q1`–`Q7`)**, and the **8 General WordPress False-Positive Elimination Rules (`FP-01`–`FP-08`)** codified in [`AGENTS.md`](AGENTS.md) and [`skills/triage-validation/SKILL.md`](skills/triage-validation/SKILL.md).

### 3. Deterministic Ground-Truth Verifier (`scripts/verify_handoff.py`)

| Invariant | Failure Mode Prevented | Mechanism |
|---|---|---|
| **Ground-Truth Citations (`R1`/`R3`)** | Hallucinated line numbers or paraphrased code snippets | Opens actual files under `--source-root`, verifies verbatim whitespace-normalized `code` excerpts, auto-heals minor line drift within `+-6` lines, and rejects mismatches outside `+-6` lines. |
| **Evidence-First Ordering (`R5`)** | Autoregressive verdict lock-in before reasoning | Enforces that `flow[]` precedes `verdict`/`cvss` in `trace/v1`, and `verification_layers[]` precedes `cvss_recalc`/`verdict` in `verdict/v1`. |
| **Anti-Wrapper-Sink (`R6`)** | Stopping traces at `$this->save_data()` helper wrappers | Rejects final `sink` nodes that invoke `$this->` / `self::` / `static::` methods without reaching a concrete PHP/WordPress primitive. |
| **Nonce-Source Proof (`R6`)** | Assuming a CSRF nonce is obtainable without evidence | Requires a disk-verified `nonce_source` (`file:line:code`) whenever a `nonce` guard is marked `"effective": false`. |
| **Exact FIRST.org CVSS v3.1 (`R7`)** | LLM mental-math CVSS score hallucinations | Implements the official FIRST.org CVSS v3.1 Base Score equations and `Roundup()` function, rejecting `> 0.01` deviations. |

---

## Benchmark Fixture Walkthrough (`demo-booking-portal`)

The included synthetic fixture (`examples/targets/demo-booking-portal/`, 179 lines of PHP + JS) demonstrates four realistic audit scenarios simultaneously:

| Component | Location | Defect / Control Class | Expected Scanner & Verifier Outcome |
|---|---|---|---|
| `ajax_update_portal_settings()` | `includes/class-booking-controller.php:24` | **Broken Access Control** (`wp_localize_script` leaks `demo_booking_nonce` on `wp_enqueue_scripts`; handler omits `current_user_can()`) | Flagged as `P0_UNAUTH_CANDIDATE` + `NONCE_WITHOUT_CAP_LEAKED`; verified in `EP-001` (`CVSS 6.5`). |
| `rest_list_bookings()` | `includes/class-booking-controller.php:57` | **SQL Injection** (multi-line `$wpdb->get_results()` concatenating unquoted `esc_sql()` and dynamic `ORDER BY`) | Folded across lines 63–67 and flagged as `AUDIT_SQLI_INTERPOLATED`; verified in `EP-002` (`CVSS 8.6`). |
| `ajax_purge_logs()` | `includes/class-booking-controller.php:75` | **Properly Guarded Admin Control** (`if ( ! current_user_can( 'manage_options' ) ) { wp_send_json_error(...); }`) | Classified as `P3_LIKELY_ADMIN_GUARDED` (`bac_alert: null`); recorded in `surface_map.json` `skipped[]`. |
| `ajax_bulk_delete_bookings()` | `includes/class-booking-controller.php:105` | **Patch-Diff Sibling Asymmetry** (`v1.1.0` patched `ajax_delete_booking()` at L89, but missed sibling `ajax_bulk_delete_bookings()`) | Highlighted under `unpatched_sibling_functions` by `--diff-prev 1.0.0`; verified in `EP-003` (`CVSS 6.5`). |

---

## Running the Offline Test Suite

```bash
python -m unittest discover -s tests -v
```

Runs **29 unit, CLI integration, and cross-platform portability tests** in `< 0.2s` using the Python standard library only (zero network access).

---

## Repository Structure

```text
WP-SAST-Framework-byPKS34/
├── wp_sast.py                       # Unified cross-platform CLI (demo, scan, verify, discover, cvss)
├── pyproject.toml                   # Optional pip install -e . metadata (`wp-sast` console script)
├── LICENSE                          # MIT License
├── AGENTS.md                        # Multi-agent pipeline & FP-01..FP-08 triage rules
├── README.md                        # Quickstart & architecture documentation
├── agents/                          # Specialist agent specifications
├── schemas/handoff-v1.md            # surface_map/v1, trace/v1, verdict/v1 JSON contracts
├── scripts/                         # Core static scanner, ground-truth verifier & discovery modules
├── skills/                          # 9 modular static-analysis decision trees
├── examples/                        # Self-contained v1.0.0 -> v1.1.0 benchmark plugin & verified state
└── tests/test_framework.py          # 29 offline stdlib unit, CLI & portability tests
```

---

## Responsible Use & License

Released under the [MIT License](LICENSE). This framework is engineered strictly for **defensive Application Security QA, static source-code analysis, secure code review education, and authorized vulnerability regression testing** on local development environments.
