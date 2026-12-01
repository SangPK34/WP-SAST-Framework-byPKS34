#!/usr/bin/env python3
"""
Offline Unit, CLI Integration & Cross-Platform Portability Test Suite for WP-SAST-Framework.
Uses Python 3 standard library only (`unittest`, `tempfile`, `zipfile`, `io`, `json`, `contextlib`).

Run:
  python -m unittest discover -s tests -v
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import re
import sys
import tempfile
import unittest
from unittest import mock
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
for _p in (str(REPO_ROOT), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import llm_triage  # noqa: E402
import scan_surface  # noqa: E402
import verify_handoff  # noqa: E402
import wp_discovery  # noqa: E402
import wp_sast  # noqa: E402

DEMO_TARGET_DIR = REPO_ROOT / "examples" / "targets" / "demo-booking-portal"
DEMO_PREV_DIR = REPO_ROOT / "examples" / "prev" / "demo-booking-portal"
DEMO_STATE_DIR = REPO_ROOT / "examples" / "state" / "demo-booking-portal"


class TestPhpParserAndStatementEngines(unittest.TestCase):
    """Engine 1 & 3 unit tests: brace-counted PHP spans, PSR-12 folding, loop unrolling, mixed-echo XSS."""

    def test_01_compute_php_func_spans_ignores_braces_in_strings_and_comments(self) -> None:
        php_src = [
            "<?php",
            "class Sample_Service {",
            "    abstract public function contract_only( $a );",
            "    #[Route('/demo')]",
            "    public function first_action( $x ) {",
            "        $tpl = '{ fake } \"still_str {\"'; // trailing { brace in comment",
            "        /* multi-line comment with {{{ braces",
            "           and closing }}} */",
            "        if ( $x ) {",
            "            return $tpl;",
            "        }",
            "    }",
            "    public function second_action() {",
            "        return true;",
            "    }",
            "}",
        ]
        spans = scan_surface._compute_php_func_spans(php_src)
        by_name = {name: (start, end) for start, end, name in spans}
        self.assertEqual(by_name["contract_only"], (3, 3))
        self.assertEqual(by_name["first_action"], (5, 12))
        self.assertEqual(by_name["second_action"], (13, 15))

    def test_02_build_logical_statements_folds_multiline_psr12(self) -> None:
        lines = [
            "<?php",
            "$rows = $wpdb->get_results(",
            '    "SELECT * FROM {$wpdb->prefix}items WHERE status = "',
            "    . esc_sql( $status )",
            '    . " ORDER BY " . $sort_col',
            ");",
            "return $rows;",
        ]
        stmts = scan_surface._build_logical_statements(lines)
        sql_stmts = [(ln, txt) for ln, txt in stmts if "get_results" in txt]
        self.assertEqual(len(sql_stmts), 1)
        start_ln, folded = sql_stmts[0]
        self.assertEqual(start_ln, 2)
        self.assertIn("esc_sql( $status )", folded)
        self.assertIn("ORDER BY", folded)

    def test_03_dynamic_loop_hook_unrolling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "loop-plugin"
            root.mkdir()
            (root / "loop-plugin.php").write_text(
                "<?php\n"
                "/* Plugin Name: Loop Plugin\n * Version: 1.0.0\n */\n"
                "class Loop_Router {\n"
                "    protected $public_actions = array( 'export_records', 'sync_profile' );\n"
                "    public function register() {\n"
                "        foreach ( $this->public_actions as $act ) {\n"
                "            add_action( 'wp_ajax_nopriv_' . $act, array( $this, 'ajax_' . $act ) );\n"
                "        }\n"
                "    }\n"
                "    public function ajax_export_records() {\n"
                "        global $wpdb;\n"
                "        $id = $_GET['id'];\n"
                '        return $wpdb->get_results( "SELECT * FROM {$wpdb->prefix}rows WHERE id = " . $id );\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            res = scan_surface.scan_tree(root, fetch_live_scope=False)
            hooks = {c["hook"]: c for c in res["candidates"]}
            self.assertIn("wp_ajax_nopriv_export_records", hooks)
            self.assertEqual(hooks["wp_ajax_nopriv_export_records"]["callback_name"], "ajax_export_records")
            self.assertEqual(hooks["wp_ajax_nopriv_export_records"]["triage_hint"], "P0_UNAUTH_CANDIDATE")

    def test_04_mixed_echo_xss_analyzer(self) -> None:
        vuln_stmt = """echo '<div class="' . esc_attr( $cls ) . '">' . $raw_title . '</div>';"""
        self.assertTrue(scan_surface.has_unescaped_var_in_echo(vuln_stmt))

        vuln_printf = """printf( '<a href="%s">%s</a>', esc_url( $link ), $raw_caption );"""
        self.assertTrue(scan_surface.has_unescaped_var_in_echo(vuln_printf))

        safe_stmt = """echo '<div class="' . esc_attr( $cls ) . '">' . esc_html( $raw_title ) . '</div>';"""
        self.assertFalse(scan_surface.has_unescaped_var_in_echo(safe_stmt))

    def test_05_top_level_terminating_admin_guard(self) -> None:
        guarded_fn = [
            "public function ajax_admin_reset() {",
            "    if ( ! current_user_can( 'manage_options' ) ) {",
            "        wp_send_json_error( 'Denied', 403 );",
            "    }",
            "    update_option( 'demo_cfg', $_POST['cfg'] );",
            "}",
        ]
        self.assertTrue(scan_surface._has_top_level_terminating_admin_guard(guarded_fn, 4))

        weak_is_admin_fn = [
            "public function ajax_fake_guard() {",
            "    if ( ! is_admin() ) {",
            "        wp_die();",
            "    }",
            "    update_option( 'demo_cfg', $_POST['cfg'] );",
            "}",
        ]
        self.assertFalse(scan_surface._has_top_level_terminating_admin_guard(weak_is_admin_fn, 4))

    def test_05b_span_slicer_handles_inline_html_mode_switches(self) -> None:
        php_src = [
            "<?php",
            "function render_widget_box( $title ) {",
            "    if ( ! empty( $title ) ) { // inline close ?>",
            '        <div class="widget" data-json="{unbalanced">',
            "            <style>.widget { display: block; }</style>",
            "            <script>function clientOnly() { if (true) {</script>",
            "            <?= esc_html( $title ) ?>",
            "        </div>",
            "    <?php }",
            "    return true;",
            "}",
            "function sibling_after_html() {",
            "    return 1;",
            "}",
        ]
        spans = scan_surface._compute_php_func_spans(php_src)
        by_name = {name: (start, end) for start, end, name in spans}
        self.assertNotIn("clientOnly", by_name)
        self.assertEqual(by_name["render_widget_box"], (2, 11))
        self.assertEqual(by_name["sibling_after_html"], (12, 14))

    def test_05c_span_slicer_handles_alternative_colon_endif_syntax(self) -> None:
        php_src = [
            "<?php",
            "function render_notice_list( $ok, $rows ) {",
            "    if ( $ok ):",
            "        foreach ( $rows as $row ): ?>",
            '            <li data-meta="{raw_open"><?php echo esc_html( $row ); ?></li>',
            "        <?php endforeach;",
            "    endif;",
            "}",
            "function after_alt_syntax() {",
            "    return false;",
            "}",
        ]
        spans = scan_surface._compute_php_func_spans(php_src)
        by_name = {name: (start, end) for start, end, name in spans}
        self.assertEqual(by_name["render_notice_list"], (2, 8))
        self.assertEqual(by_name["after_alt_syntax"], (9, 11))

    def test_05d_span_slicer_handles_heredoc_and_nowdoc_blocks(self) -> None:
        php_src = [
            "<?php",
            "function build_reporting_query( $tbl ) {",
            "    $sql = <<<SQL",
            "        SELECT * FROM {$tbl}",
            "        WHERE note = 'unbalanced quote { and ?> fake close'",
            "    SQL;",
            "    $tmpl = <<<'NOWDOC'",
            '        function not_a_func() { return "{still_inside";',
            "NOWDOC;",
            "    return array( $sql, $tmpl );",
            "}",
            "function after_heredoc() {",
            "    return 200;",
            "}",
        ]
        spans = scan_surface._compute_php_func_spans(php_src)
        by_name = {name: (start, end) for start, end, name in spans}
        self.assertNotIn("not_a_func", by_name)
        self.assertEqual(by_name["build_reporting_query"], (2, 11))
        self.assertEqual(by_name["after_heredoc"], (12, 14))


class TestDemoBookingPortalScanAndDiff(unittest.TestCase):
    """Integration tests on examples/targets/demo-booking-portal & examples/prev/demo-booking-portal."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.scan_result = scan_surface.scan_tree(
            DEMO_TARGET_DIR,
            diff_prev_ver="1.0.0",
            fetch_live_scope=False,
        )

    def test_06_detects_frontend_leaked_nonce_and_bac_correlation(self) -> None:
        summary = self.scan_result["summary"]
        self.assertEqual(summary["frontend_obtainable_nonces_count"], 1)
        nonces = self.scan_result["nonce_sources"]
        self.assertEqual(len(nonces), 1)
        self.assertTrue(nonces[0]["frontend_obtainable"])

        by_hook = {c["hook"]: c for c in self.scan_result["candidates"]}
        ep_settings = by_hook["wp_ajax_demo_update_settings"]
        self.assertEqual(ep_settings["triage_hint"], "P0_UNAUTH_CANDIDATE")
        self.assertIn("NONCE_WITHOUT_CAP_LEAKED", ep_settings["bac_alert"] or "")

    def test_07_detects_unquoted_esc_sql_and_order_by_sqli(self) -> None:
        sqli_hotspots = [
            hs for hs in self.scan_result["hard_sink_hotspots"]
            if hs["category"] == "AUDIT_SQLI_INTERPOLATED" and hs["enclosing_function"] == "rest_list_bookings"
        ]
        self.assertEqual(len(sqli_hotspots), 1)
        self.assertEqual(sqli_hotspots[0]["file"], "includes/class-booking-controller.php")
        self.assertEqual(sqli_hotspots[0]["line"], 63)

    def test_08_classifies_guarded_admin_endpoints_as_p3_without_false_positive(self) -> None:
        by_hook = {c["hook"]: c for c in self.scan_result["candidates"]}
        purge = by_hook["wp_ajax_demo_purge_logs"]
        self.assertEqual(purge["triage_hint"], "P3_LIKELY_ADMIN_GUARDED")
        self.assertIsNone(purge["bac_alert"])

        single_del = by_hook["wp_ajax_demo_delete_booking"]
        self.assertEqual(single_del["triage_hint"], "P3_LIKELY_ADMIN_GUARDED")
        self.assertIsNone(single_del["bac_alert"])

    def test_09_detects_frontend_js_dom_xss_hotspot(self) -> None:
        js_hotspots = [
            hs for hs in self.scan_result["hard_sink_hotspots"]
            if hs["category"] == "AUDIT_JS_DOM_OR_TOOLTIP_XSS"
        ]
        self.assertEqual(len(js_hotspots), 1)
        self.assertEqual(js_hotspots[0]["file"], "assets/js/portal-widget.js")
        self.assertIn("innerHTML", js_hotspots[0]["code"])

    def test_10_patch_diff_catches_unpatched_sibling_function(self) -> None:
        pda = self.scan_result["patch_diff_analysis"]
        self.assertIsNotNone(pda)
        self.assertEqual(pda["status"], "ok")
        mod_by_file = {m["file"]: m for m in pda["modified_files"]}
        self.assertIn("includes/class-booking-controller.php", mod_by_file)
        ctrl_diff = mod_by_file["includes/class-booking-controller.php"]
        self.assertIn("ajax_delete_booking", ctrl_diff["patched_functions"])
        siblings_joined = " | ".join(ctrl_diff["unpatched_sibling_functions"])
        self.assertIn("ajax_bulk_delete_bookings", siblings_joined)

    def test_11_all_recommended_skill_playbooks_exist_on_disk(self) -> None:
        for cat, skill_list in scan_surface.HS_SKILL_MAP.items():
            for rel_skill in skill_list:
                skill_path = REPO_ROOT / rel_skill
                self.assertTrue(skill_path.is_file(), f"Missing skill playbook for {cat}: {rel_skill}")


class TestVerifyHandoffInvariants(unittest.TestCase):
    """Ground-truth citation, anti-wrapper-sink, key-order, CVSS v3.1, and close-gate verifier tests."""

    def setUp(self) -> None:
        self.valid_trace = json.loads((DEMO_STATE_DIR / "traces" / "EP-001.trace.json").read_text(encoding="utf-8"))
        self.valid_verdict = json.loads((DEMO_STATE_DIR / "verdicts" / "EP-001.verdict.json").read_text(encoding="utf-8"))

    def test_12_demo_booking_portal_state_passes_close_gate_100_percent(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            rc = verify_handoff.verify_close_gate(DEMO_STATE_DIR, str(DEMO_TARGET_DIR))
        self.assertEqual(rc, 0)

    def test_13_catches_wrong_line_number_outside_drift_window(self) -> None:
        bad = copy.deepcopy(self.valid_trace)
        bad["flow"][0]["line"] = 95  # Actual code is at line 27 (> +-6 drift window)
        v = verify_handoff.Verifier(DEMO_TARGET_DIR, slug="demo-booking-portal")
        v.verify_trace(bad)
        self.assertTrue(any("R1/R3 ground-truth mismatch" in e for e in v.errors), v.errors)

    def test_14_catches_fabricated_code_excerpt_at_valid_line(self) -> None:
        bad = copy.deepcopy(self.valid_trace)
        bad["flow"][2]["code"] = "update_option( 'non_existent_option_name', $fake );"
        v = verify_handoff.Verifier(DEMO_TARGET_DIR, slug="demo-booking-portal")
        v.verify_trace(bad)
        self.assertTrue(any("R1/R3 ground-truth mismatch" in e for e in v.errors), v.errors)

    def test_15_auto_heals_minor_line_drift_within_6_lines(self) -> None:
        drifted = copy.deepcopy(self.valid_trace)
        drifted["flow"][2]["line"] = 31  # Actual line is 34 (drift of 3 <= 6)
        v = verify_handoff.Verifier(DEMO_TARGET_DIR, slug="demo-booking-portal")
        v.verify_trace(drifted)
        self.assertEqual(v.errors, [])
        self.assertEqual(drifted["flow"][2]["line"], 34)
        self.assertTrue(any("auto-healed drifted line" in msg for msg in v.auto_healed))

    def test_16_catches_anti_wrapper_sink_violation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_dir = Path(tmp)
            (src_dir / "controller.php").write_text(
                "<?php\n"
                "class Wrapper_Demo {\n"
                "    public function handle() {\n"
                "        $val = $_POST['val'];\n"
                "        $this->save_internal_state( $val );\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            bad_trace = {
                "schema": "trace/v1",
                "entry_point_id": "EP-099",
                "flow": [
                    {
                        "step": 1,
                        "role": "source",
                        "file": "controller.php",
                        "line": 4,
                        "code": "$val = $_POST['val'];",
                        "verified": True,
                    },
                    {
                        "step": 2,
                        "role": "sink",
                        "file": "controller.php",
                        "line": 5,
                        "code": "$this->save_internal_state( $val );",
                        "verified": True,
                    },
                ],
                "sanitizers_seen": [],
                "guards_seen": [],
                "wp_implicit_checks": {
                    "wp_magic_quotes_status": "not_applicable",
                    "sink_uses_prepared_values": False,
                },
                "gaps": [],
                "verdict": "vulnerable",
                "vuln_class": "bac",
                "cvss": {
                    "score": 6.5,
                    "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
                },
            }
            v = verify_handoff.Verifier(src_dir, slug="wrapper-demo")
            v.verify_trace(bad_trace)
            self.assertTrue(any("anti-wrapper-sink violation" in e for e in v.errors), v.errors)

    def test_17_catches_reversed_verdict_and_cvss_key_order(self) -> None:
        reversed_trace = {
            "schema": "trace/v1",
            "entry_point_id": "EP-001",
            "verdict": "vulnerable",
            "cvss": self.valid_trace["cvss"],
            "flow": self.valid_trace["flow"],
            "sanitizers_seen": self.valid_trace["sanitizers_seen"],
            "guards_seen": self.valid_trace["guards_seen"],
            "wp_implicit_checks": self.valid_trace["wp_implicit_checks"],
            "gaps": [],
        }
        v_trace = verify_handoff.Verifier(DEMO_TARGET_DIR, slug="demo-booking-portal")
        v_trace.verify_trace(reversed_trace)
        self.assertTrue(any("key-order violation" in e for e in v_trace.errors), v_trace.errors)

        reversed_verdict = {
            "schema": "verdict/v1",
            "entry_point_id": "EP-001",
            "claim_under_test": "Test key order",
            "verdict": "CONFIRMED",
            "verification_layers": self.valid_verdict["verification_layers"],
            "cvss_recalc": self.valid_verdict["cvss_recalc"],
        }
        v_verd = verify_handoff.Verifier(DEMO_TARGET_DIR, slug="demo-booking-portal")
        v_verd.verify_verdict(reversed_verdict)
        self.assertTrue(any("key-order violation" in e for e in v_verd.errors), v_verd.errors)

    def test_18_requires_nonce_source_when_nonce_marked_ineffective(self) -> None:
        bad = copy.deepcopy(self.valid_trace)
        bad["guards_seen"][0].pop("nonce_source", None)
        v = verify_handoff.Verifier(DEMO_TARGET_DIR, slug="demo-booking-portal")
        v.verify_trace(bad)
        self.assertTrue(any("WITHOUT 'nonce_source'" in e for e in v.errors), v.errors)

    def test_19_cvss31_exact_mathematics_and_mismatch_detection(self) -> None:
        self.assertEqual(
            verify_handoff.compute_cvss31_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            9.8,
        )
        self.assertEqual(
            verify_handoff.compute_cvss31_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
            10.0,
        )
        self.assertEqual(
            verify_handoff.compute_cvss31_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
            0.0,
        )
        self.assertEqual(
            verify_handoff.compute_cvss31_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"),
            5.4,
        )
        self.assertIsNone(verify_handoff.compute_cvss31_score("CVSS:3.1/AV:N/INVALID"))

        bad_math = copy.deepcopy(self.valid_trace)
        bad_math["cvss"]["score"] = 7.9  # Vector actually computes to 6.5
        v = verify_handoff.Verifier(DEMO_TARGET_DIR, slug="demo-booking-portal")
        v.verify_trace(bad_math)
        self.assertTrue(any("CVSS arithmetic mismatch" in e for e in v.errors), v.errors)

    def test_20_blocks_splash_coming_soon_overlay_bypass_false_positive(self) -> None:
        bad = copy.deepcopy(self.valid_trace)
        bad["impact"] = "Visitor triggers a coming-soon-bypass to view published landing pages."
        v = verify_handoff.Verifier(DEMO_TARGET_DIR, slug="demo-booking-portal")
        v.verify_trace(bad)
        self.assertTrue(any("General False-Positive Policy" in e for e in v.errors), v.errors)

    def test_21_finding_dir_hygiene_validator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fdir = Path(tmp) / "01_demo-booking-portal-v1.1.0-bac_6.5"
            ev_dir = fdir / "evidence"
            ev_dir.mkdir(parents=True)
            (fdir / "REPORT.md").write_text(
                "# Security Advisory: Demo Booking Portal <= 1.1.0\n\n"
                "- **CVSS v3.1:** 6.5 (Medium) - `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N`\n"
                "- **Affected Method:** `ajax_update_portal_settings()`\n",
                encoding="utf-8",
            )
            (ev_dir / "01-verification-log.txt").write_text("HTTP/1.1 200 OK\nQA_CANARY_OK\n", encoding="utf-8")
            (ev_dir / "manifest.json").write_text(
                json.dumps({"files": ["01-verification-log.txt"]}),
                encoding="utf-8",
            )
            with contextlib.redirect_stdout(io.StringIO()):
                rc = verify_handoff.verify_finding_dir(
                    fdir,
                    slug="demo-booking-portal",
                    source_root_override=str(DEMO_TARGET_DIR),
                )
            self.assertEqual(rc, 0)


class TestWpDiscoverySafeArchiveExtraction(unittest.TestCase):
    """Tests Zip-Slip containment and in-memory vendor/binary filtering in wp_discovery.py."""

    def test_22_selective_safe_extract_blocks_zip_slip_and_bloat(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("../../escaped_outside.php", "<?php // traversal attempt")
            zf.writestr("/absolute_path.php", "<?php // absolute path attempt")
            zf.writestr("sample-plugin/vendor/autoload.php", "<?php // third-party vendor")
            zf.writestr("sample-plugin/node_modules/pkg/index.js", "console.log(1);")
            zf.writestr("sample-plugin/assets/fonts/icons.woff2", b"\x00\x01\x02\x03")
            zf.writestr("sample-plugin/sample-plugin.php", "<?php\n/* Plugin Name: Sample */\n")
            zf.writestr("sample-plugin/assets/js/widget.js", "console.log('ok');\n")
            zf.writestr("sample-plugin/readme.txt", "=== Sample ===\nStable tag: 1.0.0\n")

        buf.seek(0)
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "extracted"
            dest.mkdir()
            with zipfile.ZipFile(buf, "r") as zf_in:
                count = wp_discovery.selective_safe_extract(zf_in, dest)

            self.assertEqual(count, 3)
            self.assertFalse((Path(tmp) / "escaped_outside.php").exists())
            self.assertFalse((dest / "sample-plugin" / "vendor").exists())
            self.assertFalse((dest / "sample-plugin" / "node_modules").exists())
            self.assertFalse((dest / "sample-plugin" / "assets" / "fonts").exists())
            self.assertTrue((dest / "sample-plugin" / "sample-plugin.php").is_file())
            self.assertTrue((dest / "sample-plugin" / "assets" / "js" / "widget.js").is_file())
            self.assertTrue((dest / "sample-plugin" / "readme.txt").is_file())

    def test_23_wp_discovery_module_stays_within_350_lines(self) -> None:
        line_count = len((SCRIPTS_DIR / "wp_discovery.py").read_text(encoding="utf-8").splitlines())
        self.assertLessEqual(line_count, 350, f"wp_discovery.py has {line_count} lines (> 350 limit)")


class TestUnifiedCliWpSast(unittest.TestCase):
    """End-to-end tests for the unified wp_sast.py CLI entrypoint."""

    def test_24_cli_demo_subcommand_runs_offline_into_temp_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc = wp_sast.main(["demo", "--workspace", tmp])
            self.assertEqual(rc, 0)
            self.assertIn("DEMO SUMMARY: ALL CHECKS PASSED", out_buf.getvalue())
            self.assertTrue((Path(tmp) / "state" / "demo-booking-portal" / "raw_candidates.json").is_file())

    def test_25_cli_scan_local_folder_respects_wp_sast_workspace_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "custom_ws"
            plugin_dir = Path(tmp) / "mini-portal"
            plugin_dir.mkdir()
            (plugin_dir / "mini-portal.php").write_text(
                "<?php\n"
                "/* Plugin Name: Mini Portal\n * Version: 2.0.1\n */\n"
                "add_action( 'wp_ajax_nopriv_mini_ping', 'mini_ping_cb' );\n"
                "function mini_ping_cb() {\n"
                "    update_option( 'mini_flag', sanitize_text_field( $_POST['flag'] ) );\n"
                "}\n",
                encoding="utf-8",
            )
            old_env = os.environ.get("WP_SAST_WORKSPACE")
            os.environ["WP_SAST_WORKSPACE"] = str(ws_dir)
            try:
                out_buf = io.StringIO()
                with contextlib.redirect_stdout(out_buf):
                    rc = wp_sast.main(["scan", str(plugin_dir), "--offline", "--quiet"])
            finally:
                if old_env is None:
                    os.environ.pop("WP_SAST_WORKSPACE", None)
                else:
                    os.environ["WP_SAST_WORKSPACE"] = old_env

            self.assertEqual(rc, 0)
            raw_json = ws_dir / "state" / "mini-portal" / "raw_candidates.json"
            self.assertTrue(raw_json.is_file())
            parsed = json.loads(raw_json.read_text(encoding="utf-8"))
            self.assertEqual(parsed["summary"]["plugin_version"], "2.0.1")
            self.assertEqual(parsed["summary"]["p0_unauth_candidates"], 1)

    def test_26_cli_verify_auto_infers_source_root(self) -> None:
        # 1. Auto-infer examples/targets/demo-booking-portal when --source-root is omitted
        with contextlib.redirect_stdout(io.StringIO()):
            rc_demo = wp_sast.main(["verify", str(DEMO_STATE_DIR)])
        self.assertEqual(rc_demo, 0)

        # 2. Auto-infer <workspace>/targets/<slug> when --source-root is omitted
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            t_dir = ws_dir / "targets" / "guarded-plugin"
            s_dir = ws_dir / "state" / "guarded-plugin"
            t_dir.mkdir(parents=True)
            s_dir.mkdir(parents=True)
            (t_dir / "guarded-plugin.php").write_text(
                "<?php\n"
                "/* Plugin Name: Guarded Plugin\n * Version: 1.0.0\n */\n"
                "function gp_admin_only() {\n"
                "    if ( ! current_user_can( 'manage_options' ) ) {\n"
                "        wp_send_json_error();\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (s_dir / "surface_map.json").write_text(
                json.dumps({
                    "schema": "surface_map/v1",
                    "target": {
                        "slug": "guarded-plugin",
                        "version": "1.0.0",
                        "source_root": "targets/guarded-plugin",
                    },
                    "entry_points": [],
                    "skipped": [
                        {
                            "hook": "wp_ajax_gp_admin",
                            "reason": "Requires manage_options",
                            "file": "guarded-plugin.php",
                            "line": 5,
                            "code": "if ( ! current_user_can( 'manage_options' ) ) {",
                        }
                    ],
                    "gaps": [],
                }),
                encoding="utf-8",
            )
            with contextlib.redirect_stdout(io.StringIO()):
                rc_ws = wp_sast.main(["verify", str(s_dir), "--workspace", str(ws_dir)])
            self.assertEqual(rc_ws, 0)

    def test_27_cli_cvss_subcommand(self) -> None:
        out_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf):
            rc = wp_sast.main(["cvss", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"])
        self.assertEqual(rc, 0)
        self.assertIn("8.8 (High)", out_buf.getvalue())

        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc_bad = wp_sast.main(["cvss", "CVSS:3.1/BAD_VECTOR"])
        self.assertEqual(rc_bad, 1)

    def test_27b_cli_triage_dry_run_offline(self) -> None:
        old_key = os.environ.pop("LLM_API_KEY", None)
        try:
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc = wp_sast.main(["triage", str(DEMO_STATE_DIR), "--dry-run", "--max-candidates", "2"])
        finally:
            if old_key is not None:
                os.environ["LLM_API_KEY"] = old_key
        self.assertEqual(rc, 0)
        txt = out_buf.getvalue()
        self.assertIn("[DRY-RUN] demo-booking-portal :: EP-001", txt)
        self.assertIn("skills/hunt-idor-bac/SKILL.md", txt)
        self.assertIn("skills/hunt-sqli/SKILL.md", txt)

    def test_27c_llm_triage_mocked_two_stage_pipeline_verifies_on_disk(self) -> None:
        sample_trace = json.loads((DEMO_STATE_DIR / "traces" / "EP-001.trace.json").read_text(encoding="utf-8"))
        sample_verdict = json.loads((DEMO_STATE_DIR / "verdicts" / "EP-001.verdict.json").read_text(encoding="utf-8"))
        # Intentionally perturb score to confirm llm_triage recalculates CVSS v3.1 before verify_handoff
        sample_verdict["cvss_recalc"]["score"] = 0.0

        responses = [
            json.dumps({"choices": [{"message": {"content": "```json\n" + json.dumps(sample_trace) + "\n```"}}]}).encode("utf-8"),
            json.dumps({"choices": [{"message": {"content": json.dumps(sample_verdict)}}]}).encode("utf-8"),
        ]

        class _FakeHTTPResp:
            def __init__(self, payload: bytes) -> None:
                self._payload = payload

            def read(self) -> bytes:
                return self._payload

            def __enter__(self) -> "_FakeHTTPResp":
                return self

            def __exit__(self, *args: object) -> None:
                return None

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch("urllib.request.urlopen", side_effect=[_FakeHTTPResp(r) for r in responses]):
                with mock.patch.dict(os.environ, {"LLM_API_KEY": "test-local-token", "LLM_MODEL": "mock-model"}):
                    out_buf = io.StringIO()
                    with contextlib.redirect_stdout(out_buf):
                        rc = wp_sast.main(["triage", str(DEMO_STATE_DIR), "--max-candidates", "1", "--workspace", tmp])
            self.assertEqual(rc, 0)
            written_verdict = Path(tmp) / "state" / "demo-booking-portal" / "verdicts" / "EP-001.verdict.json"
            self.assertTrue(written_verdict.is_file())
            v_data = json.loads(written_verdict.read_text(encoding="utf-8"))
            self.assertEqual(v_data["cvss_recalc"]["score"], 6.5)

    def test_27d_llm_triage_module_stays_within_210_lines(self) -> None:
        line_count = len((SCRIPTS_DIR / "llm_triage.py").read_text(encoding="utf-8").splitlines())
        self.assertLessEqual(line_count, 210, f"llm_triage.py has {line_count} lines (> 210 limit)")


class TestPortabilityAndCleanPaths(unittest.TestCase):
    """Ensures zero machine-specific absolute paths or obfuscated hex decoders exist across the repository."""

    WIN_DRIVE_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:(?:\\|/(?!/))")
    POSIX_HOME_PATH_RE = re.compile(r"/(?:Users|home)/[A-Za-z0-9_.-]+")
    HEX_DECODER_RE = re.compile(r"\bfrom" r"hex\b")

    def test_28_portability_regexes_detect_platform_specific_paths(self) -> None:
        self.assertIsNotNone(self.WIN_DRIVE_PATH_RE.search("D" + ":\\workspace\\project"))
        self.assertIsNotNone(self.WIN_DRIVE_PATH_RE.search("C" + ":/temp/file.php"))
        self.assertIsNotNone(self.POSIX_HOME_PATH_RE.search("/" + "Users/alice/project"))
        self.assertIsNotNone(self.POSIX_HOME_PATH_RE.search("/" + "home/ubuntu/repo"))
        self.assertIsNone(self.WIN_DRIVE_PATH_RE.search("https://api.wordpress.org/plugins/info/1.2/"))

    def test_29_repository_contains_zero_hardcoded_machine_paths_or_hex_obfuscation(self) -> None:
        skip_dirs = {
            ".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
            ".venv", "venv", "env", "workspace", "build", "dist",
        }
        scanned_files = 0
        violations: list[str] = []

        for path in sorted(REPO_ROOT.rglob("*")):
            if not path.is_file():
                continue
            if any(part in skip_dirs or part.endswith(".egg-info") for part in path.parts):
                continue
            scanned_files += 1
            rel = path.relative_to(REPO_ROOT).as_posix()
            raw = path.read_bytes()
            if b"\0" in raw:
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue

            m_win = self.WIN_DRIVE_PATH_RE.search(text)
            if m_win:
                violations.append(f"{rel}: hardcoded Windows drive path '{m_win.group(0)}'")

            m_posix = self.POSIX_HOME_PATH_RE.search(text)
            if m_posix:
                violations.append(f"{rel}: hardcoded POSIX user home path '{m_posix.group(0)}'")

            if rel.startswith("tests/") and self.HEX_DECODER_RE.search(text):
                violations.append(f"{rel}: disallowed hex decoder call in test suite")

        self.assertGreaterEqual(scanned_files, 35)
        self.assertEqual(violations, [], "Portability check failed:\n" + "\n".join(violations))


class TestCrossFileOopGuardResolution(unittest.TestCase):
    """Tests for 2-pass cross-file OOP inheritance/helper guard resolution and --auth-helpers RBAC flags."""

    def test_30_cross_file_inherited_rest_permission_callback_resolved_as_p3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "oop-rest-plugin"
            (root / "src" / "Base").mkdir(parents=True)
            (root / "src" / "Controllers").mkdir(parents=True)

            (root / "src" / "Base" / "AbstractAdminController.php").write_text(
                "<?php\n"
                "namespace Acme\\Portal\\Base;\n"
                "abstract class AbstractAdminController extends \\WP_REST_Controller {\n"
                "    public function check_custom_access( $request ) {\n"
                "        return current_user_can( 'manage_options' );\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "src" / "Controllers" / "ReportsController.php").write_text(
                "<?php\n"
                "namespace Acme\\Portal\\Controllers;\n"
                "use Acme\\Portal\\Base\\AbstractAdminController;\n"
                "class ReportsController extends AbstractAdminController {\n"
                "    public function register_routes() {\n"
                "        register_rest_route( 'acme/v1', '/reports', array(\n"
                "            'methods'             => 'POST',\n"
                "            'callback'            => array( $this, 'save_report' ),\n"
                "            'permission_callback' => array( $this, 'check_custom_access' ),\n"
                "        ) );\n"
                "    }\n"
                "    public function save_report( $request ) {\n"
                "        update_option( 'acme_report_cfg', sanitize_text_field( $request->get_param( 'cfg' ) ) );\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            res = scan_surface.scan_tree(root, fetch_live_scope=False)
            by_hook = {c["hook"]: c for c in res["candidates"]}
            cand = by_hook["POST acme/v1/reports"]
            self.assertEqual(cand["triage_hint"], "P3_LIKELY_ADMIN_GUARDED")
            self.assertEqual(cand["guard_resolved_via"], "cross_file:AbstractAdminController::check_custom_access")
            self.assertIsNone(cand["bac_alert"])
            self.assertEqual(res["summary"]["cross_file_resolved_guards"], 1)

    def test_31_cross_file_ajax_oop_enforcer_and_multihop_parent_resolved_as_p3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "oop-ajax-plugin"
            (root / "includes").mkdir(parents=True)

            (root / "includes" / "class-admin-gate.php").write_text(
                "<?php\n"
                "class AdminGate {\n"
                "    public static function enforce_super_or_admin() {\n"
                "        if ( ! is_super_admin() && ! current_user_can( 'manage_options' ) ) {\n"
                "            wp_send_json_error( 'Forbidden', 403 );\n"
                "        }\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "includes" / "class-base-ajax.php").write_text(
                "<?php\n"
                "abstract class BaseAjaxHandler {\n"
                "    protected function require_admin_session() {\n"
                "        AdminGate::enforce_super_or_admin();\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "includes" / "class-settings-ajax.php").write_text(
                "<?php\n"
                "class SettingsAjaxHandler extends BaseAjaxHandler {\n"
                "    public function boot() {\n"
                "        add_action( 'wp_ajax_acme_save_settings', array( $this, 'handle_save' ) );\n"
                "    }\n"
                "    public function handle_save() {\n"
                "        parent::require_admin_session();\n"
                "        update_option( 'acme_opt', sanitize_text_field( $_POST['val'] ) );\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            res = scan_surface.scan_tree(root, fetch_live_scope=False)
            by_hook = {c["hook"]: c for c in res["candidates"]}
            cand = by_hook["wp_ajax_acme_save_settings"]
            self.assertEqual(cand["triage_hint"], "P3_LIKELY_ADMIN_GUARDED")
            self.assertEqual(cand["guard_resolved_via"], "cross_file:AdminGate::enforce_super_or_admin")
            self.assertIsNone(cand["bac_alert"])

    def test_32_fake_cross_file_nonce_only_wrapper_stays_in_p1_not_suppressed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "fake-guard-plugin"
            (root / "includes").mkdir(parents=True)

            (root / "includes" / "class-nonce-helper.php").write_text(
                "<?php\n"
                "class NonceOnlyHelper {\n"
                "    public static function verify_request() {\n"
                "        if ( ! is_admin() || ! check_ajax_referer( 'acme_sec', 'nonce', false ) ) {\n"
                "            wp_send_json_error( 'Invalid nonce' );\n"
                "        }\n"
                "        return true;\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "includes" / "class-ajax-worker.php").write_text(
                "<?php\n"
                "class AjaxWorker {\n"
                "    public function register() {\n"
                "        add_action( 'wp_ajax_acme_weak_update', array( $this, 'handle_weak' ) );\n"
                "    }\n"
                "    public function handle_weak() {\n"
                "        NonceOnlyHelper::verify_request();\n"
                "        update_option( 'acme_weak_opt', sanitize_text_field( $_POST['v'] ) );\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            res = scan_surface.scan_tree(root, fetch_live_scope=False)
            by_hook = {c["hook"]: c for c in res["candidates"]}
            cand = by_hook["wp_ajax_acme_weak_update"]
            self.assertEqual(cand["triage_hint"], "P1_OR_P0_NEEDS_READ")
            self.assertIsNone(cand["guard_resolved_via"])
            self.assertEqual(res["summary"]["p3_likely_admin_guarded"], 0)

    def test_33_custom_rbac_auth_helpers_flag_works_in_cli_and_scanner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            plugin_dir = Path(tmp) / "enterprise-rbac"
            plugin_dir.mkdir(parents=True)

            (plugin_dir / "enterprise-rbac.php").write_text(
                "<?php\n"
                "/* Plugin Name: Enterprise RBAC\n * Version: 3.1.0\n */\n"
                "class BillingController {\n"
                "    public function init() {\n"
                "        add_action( 'wp_ajax_ent_sync_ledger', array( $this, 'ajax_sync' ) );\n"
                "        register_rest_route( 'ent/v1', '/ledger', array(\n"
                "            'methods'             => 'POST',\n"
                "            'callback'            => array( $this, 'rest_sync' ),\n"
                "            'permission_callback' => 'check_enterprise_role',\n"
                "        ) );\n"
                "    }\n"
                "    public function ajax_sync() {\n"
                "        AuthGuard::requireAdmin();\n"
                "        update_option( 'ent_ledger_sync', sanitize_text_field( $_POST['ts'] ) );\n"
                "    }\n"
                "    public function rest_sync( $req ) {\n"
                "        update_option( 'ent_ledger_sync', sanitize_text_field( $req->get_param( 'ts' ) ) );\n"
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            # Without --auth-helpers, custom enterprise guards are unknown and must NOT be auto-suppressed
            res_default = scan_surface.scan_tree(plugin_dir, fetch_live_scope=False)
            self.assertEqual(res_default["summary"]["p3_likely_admin_guarded"], 0)

            # With --auth-helpers via wp_sast.py scan CLI, both AJAX and REST routes resolve cleanly to P3
            with contextlib.redirect_stdout(io.StringIO()):
                rc = wp_sast.main([
                    "scan",
                    str(plugin_dir),
                    "--offline",
                    "--quiet",
                    "--workspace",
                    str(ws_dir),
                    "--auth-helpers",
                    "AuthGuard::requireAdmin,check_enterprise_role",
                ])
            self.assertEqual(rc, 0)
            parsed = json.loads((ws_dir / "state" / "enterprise-rbac" / "raw_candidates.json").read_text(encoding="utf-8"))
            self.assertEqual(parsed["summary"]["p3_likely_admin_guarded"], 2)
            by_hook = {c["hook"]: c for c in parsed["candidates"]}
            self.assertEqual(by_hook["wp_ajax_ent_sync_ledger"]["guard_resolved_via"], "custom_rbac:AuthGuard::requireAdmin")
            self.assertEqual(by_hook["POST ent/v1/ledger"]["guard_resolved_via"], "custom_rbac:check_enterprise_role")
            oop_src = Path(scan_surface.__file__).read_text(encoding="utf-8")
            oop_block = oop_src[oop_src.index("class OopGuardIndex:") : oop_src.index("def scan_tree(")].strip().splitlines()
            self.assertLessEqual(len(oop_block), 140, f"OopGuardIndex has {len(oop_block)} lines (> 140 limit)")


if __name__ == "__main__":
    unittest.main(verbosity=2)
