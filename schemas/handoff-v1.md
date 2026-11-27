# Handoff Contract v1 — Disk-Backed & Evidence-First Schema Specification

Specialist agents communicate through **disk-persisted JSON artifacts in `state/<slug>/`** (or `examples/state/<slug>/`) paired with deterministic ground-truth verification via `scripts/verify_handoff.py`.

## Non-Negotiable Schema Rules (`R1`–`R7`)

| Rule | Invariant Enforced by `scripts/verify_handoff.py` |
|---|---|
| **R1** | **Ground-Truth Line Anchoring:** Every `file` and `line` MUST originate from `scripts/scan_surface.py` or a direct read of the target source file. Never guess line numbers. |
| **R2** | **Explicit Gap Disclosure:** Any unread or unresolved call hop MUST set `"verified": false` and append a description to `gaps[]`. A trace with non-empty `gaps[]` cannot be marked `"vulnerable"`. |
| **R3** | **Verbatim Code Excerpts:** Every `code` excerpt must match the actual source text on disk verbatim (whitespace-normalized). Minor line drift within `+-6` lines is auto-healed; anything outside `+-6` lines or paraphrased fails verification. |
| **R4** | **Relative POSIX Paths:** All `file` paths inside JSON must be relative to `target.source_root` using forward slashes (`includes/class-booking-controller.php`), with zero `..` traversal or drive prefixes. |
| **R5** | **Evidence-Before-Verdict Key Ordering:** In `trace/v1`, `flow[]` MUST precede `verdict` and `cvss`. In `verdict/v1`, `verification_layers[]` MUST precede `cvss_recalc` and `verdict`, requiring every source line and guard check to be listed before the final conclusion. |
| **R6** | **Anti-Wrapper-Sink & Nonce-Source Proof:** Final `sink` nodes in `flow[]` must reach a native PHP/WordPress primitive (never stopping at `$this->` / `self::` / `static::` helpers). Any `nonce` guard marked `"effective": false` MUST include a verified `nonce_source` (`file`, `line`, `code`). |
| **R7** | **Deterministic FIRST.org CVSS v3.1 Math:** Scores must match `python scripts/verify_handoff.py --cvss "<VECTOR>"` within `0.01`. Track 1 (`>= 6.0`) and verified hard-boundary Track 2 (`4.0–5.9` with `acceptance_track: "Track2_Valid_Medium"`) are enforced; `< 4.0` is rejected. |

---

## 1. `surface_map/v1` (`state/<slug>/surface_map.json`)

Produced by `surface-mapper` (`agents/surface-mapper.md`):

```json
{
  "schema": "surface_map/v1",
  "target": {
    "slug": "demo-booking-portal",
    "version": "1.1.0",
    "source_root": "examples/targets/demo-booking-portal"
  },
  "entry_points": [
    {
      "id": "EP-001",
      "kind": "ajax_priv",
      "hook": "wp_ajax_demo_update_settings",
      "handler": {
        "class": "Demo_Booking_Controller",
        "function": "ajax_update_portal_settings",
        "file": "includes/class-booking-controller.php",
        "line": 24
      },
      "privilege": "subscriber",
      "params_in": [
        {
          "name": "auto_approve_role",
          "superglobal": "$_POST",
          "file": "includes/class-booking-controller.php",
          "line": 27,
          "code": "$role  = isset( $_POST['auto_approve_role'] ) ? sanitize_key( wp_unslash( $_POST['auto_approve_role'] ) ) : 'subscriber';"
        }
      ],
      "auth_checks_present": [
        {
          "kind": "nonce",
          "file": "includes/class-booking-controller.php",
          "line": 25,
          "code": "check_ajax_referer( 'demo_booking_nonce', 'nonce' );"
        }
      ],
      "sink_hints": [
        {
          "type": "option_write",
          "file": "includes/class-booking-controller.php",
          "line": 34,
          "code": "update_option( 'demo_booking_portal_settings', $settings );"
        }
      ],
      "priority": "P0",
      "why_interesting": "Verifies frontend-leaked demo_booking_nonce without current_user_can() before updating plugin settings.",
      "gaps": []
    }
  ],
  "skipped": [
    {
      "hook": "wp_ajax_demo_purge_logs",
      "reason": "Top-level current_user_can('manage_options') guard terminates unprivileged callers with 403.",
      "file": "includes/class-booking-controller.php",
      "line": 76,
      "code": "if ( ! current_user_can( 'manage_options' ) ) {"
    }
  ],
  "gaps": []
}
```

---

## 2. `trace/v1` (`state/<slug>/traces/<EP-ID>.trace.json`)

Produced by `dataflow-tracer` (`agents/dataflow-tracer.md`). Keys MUST follow Evidence-First order (`flow` -> `sanitizers_seen` -> `guards_seen` -> `wp_implicit_checks` -> `pivot_checks` -> `gaps` -> **`verdict`** -> **`vuln_class`** -> **`cvss`**):

```json
{
  "schema": "trace/v1",
  "entry_point_id": "EP-001",
  "target": {
    "slug": "demo-booking-portal",
    "version": "1.1.0",
    "source_root": "examples/targets/demo-booking-portal"
  },
  "flow": [
    {
      "step": 1,
      "role": "source",
      "file": "includes/class-booking-controller.php",
      "line": 27,
      "code": "$role  = isset( $_POST['auto_approve_role'] ) ? sanitize_key( wp_unslash( $_POST['auto_approve_role'] ) ) : 'subscriber';",
      "verified": true,
      "note": "Authenticated Subscriber supplies auto_approve_role and notification_email in POST body."
    },
    {
      "step": 2,
      "role": "sink",
      "file": "includes/class-booking-controller.php",
      "line": 34,
      "code": "update_option( 'demo_booking_portal_settings', $settings );",
      "verified": true,
      "note": "Persists plugin configuration in wp_options without any current_user_can() capability check."
    }
  ],
  "sanitizers_seen": [
    {
      "fn": "sanitize_key",
      "file": "includes/class-booking-controller.php",
      "line": 27,
      "effective": false,
      "why": "Sanitizes string format but does not enforce authorization before modifying administrative plugin settings."
    }
  ],
  "guards_seen": [
    {
      "kind": "nonce",
      "file": "includes/class-booking-controller.php",
      "line": 25,
      "effective": false,
      "why": "demo_booking_nonce is localized on public frontend pages via wp_enqueue_scripts, so any logged-in Subscriber can read it.",
      "nonce_source": {
        "file": "demo-booking-portal.php",
        "line": 32,
        "code": "wp_localize_script( 'demo-booking-widget', 'demoBookingCfg', array( 'nonce' => wp_create_nonce( 'demo_booking_nonce' ) ) );"
      }
    }
  ],
  "wp_implicit_checks": {
    "wp_magic_quotes_status": "not_applicable_bac_option_write",
    "sink_uses_prepared_values": true,
    "notes": "Defect is Missing Authorization (Broken Access Control) on update_option(); SQL escaping does not prevent unauthorized option mutation."
  },
  "pivot_checks": {
    "sibling_endpoints_checked": "Checked ajax_purge_logs (guarded by manage_options) and ajax_delete_booking (patched in v1.1.0); ajax_bulk_delete_bookings also remains unpatched.",
    "param_source_drift": "No drift; $_POST fields flow directly into $settings array.",
    "second_order_or_consumer": "demo_booking_portal_settings controls portal role approval and webhook configuration."
  },
  "bypass_conditions": "Logged-in Subscriber extracts demoBookingPortal.nonce from any frontend page and sends POST /wp-admin/admin-ajax.php?action=demo_update_settings.",
  "prereqs": ["Standard WordPress Subscriber account"],
  "impact": "Unauthorized modification of plugin administrative configuration in wp_options.",
  "gaps": [],
  "confidence": "high",
  "verdict": "vulnerable",
  "vuln_class": "broken_access_control",
  "cvss": {
    "score": 6.5,
    "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N"
  }
}
```

---

## 3. `verdict/v1` (`state/<slug>/verdicts/<EP-ID>.verdict.json`)

Produced by `devils-advocate` (`agents/devils-advocate.md`). `triage_gate` and `verification_layers[]` MUST precede `cvss_recalc` and `verdict`:

```json
{
  "schema": "verdict/v1",
  "entry_point_id": "EP-001",
  "target": {
    "slug": "demo-booking-portal",
    "version": "1.1.0",
    "source_root": "examples/targets/demo-booking-portal"
  },
  "claim_under_test": "Authenticated (Subscriber+) Broken Access Control in Demo_Booking_Controller::ajax_update_portal_settings via leaked frontend demo_booking_nonce",
  "triage_gate": {
    "Q1_concrete_http_poc": "PASS - POST /wp-admin/admin-ajax.php with action=demo_update_settings&nonce=<token>.",
    "Q2_class_scope": "PASS - Missing authorization on administrative settings persistence (Broken Access Control).",
    "Q3_in_scope_asset": "PASS - First-party controller includes/class-booking-controller.php in v1.1.0.",
    "Q4_prereqs_actor": "PASS - Default Subscriber role; nonce is unconditionally localized on wp_enqueue_scripts.",
    "Q5_implicit_guards_concrete_sink": "PASS - Native update_option() sink verified directly; no upstream capability check.",
    "Q6_boundary_escape": "PASS - Crosses Subscriber-to-Administrator configuration boundary with persistent DB write.",
    "Q7_threshold_and_fp_rules": "PASS - CVSS 6.5 >= 6.0; clear of FP-01..FP-08 false-positive patterns."
  },
  "verification_layers": [
    {
      "layer": "capability_or_ownership_guard",
      "target_step": 2,
      "file": "includes/class-booking-controller.php",
      "line": 24,
      "code": "public function ajax_update_portal_settings() {",
      "result": "does_not_neutralize",
      "why": "Read entire method and constructor; zero current_user_can() checks execute on this AJAX action."
    },
    {
      "layer": "nonce_reachability",
      "target_step": 1,
      "file": "demo-booking-portal.php",
      "line": 32,
      "code": "wp_localize_script( 'demo-booking-widget', 'demoBookingCfg', array( 'nonce' => wp_create_nonce( 'demo_booking_nonce' ) ) );",
      "result": "does_not_neutralize",
      "why": "enqueue_public_assets() runs on wp_enqueue_scripts for all frontend visitors and Subscribers."
    },
    {
      "layer": "persistence_and_sink_primitive",
      "target_step": 2,
      "file": "includes/class-booking-controller.php",
      "line": 34,
      "code": "update_option( 'demo_booking_portal_settings', $settings );",
      "result": "does_not_neutralize",
      "why": "Directly persists caller-supplied settings array into wp_options."
    }
  ],
  "cvss_recalc": {
    "score": 6.5,
    "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
    "delta_from_claim": 0.0,
    "rationale": "Network-reachable by low-privilege Subscriber (PR:L) with no user interaction (UI:N), compromising administrative plugin settings integrity (I:H)."
  },
  "acceptance_track": "Track1_6plus",
  "kill_reason": null,
  "required_next_evidence": [],
  "verdict": "CONFIRMED"
}
```
