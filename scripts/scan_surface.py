#!/usr/bin/env python3
"""
Deterministic WordPress / PHP Static Surface Analyzer, BAC/Nonce-Leak Correlator,
PSR-12 Multi-Line Statement Folder, Frontend DOM-Sink Scanner & Patch-Diff Engine.

Core Engines:
1. Top-Down Hook & Route Discovery:
   Scans PHP files for WordPress hooks (AJAX, REST routes, WP_REST_Controller CRUD,
   loop-registered dynamic hooks, shortcodes, Gutenberg blocks, admin_post, lifecycle
   and query/auth filters), computes exact brace-counted PHP function spans
   (`_compute_php_func_spans`), folds multi-line PSR-12 statements, and extracts
   untrusted inputs, split capability checks (`STRONG_CAP_RE` vs `WEAK_OR_FAKE_AUTH_RE`),
   and sensitive sinks across the handler and up to 45 2-hop callees.
2. BAC & Nonce-Leak Auto-Correlator:
   Correlates `wp_create_nonce` / `wp_nonce_field` / `wp_nonce_url` tokens exposed on
   public frontend hooks or unguarded `admin_enqueue_scripts` callbacks with handlers
   that omit `current_user_can()` or rely solely on `is_admin()`, `is_user_logged_in()`,
   `current_user_can('read')`, or frontend-obtainable nonces.
3. Bottom-Up Hard-Sink & Frontend `.js` DOM XSS Scanner:
   Scans folded logical PHP statements for SQLi (unquoted `esc_sql()`, `implode()` in
   `IN (...)`, dynamic `ORDER BY`), arbitrary option/role mutations, file upload/LFI/Zip-Slip,
   object deserialization, expression-level mixed-echo XSS, and `.js` DOM/tooltip sinks,
   paired with brace-aware top-level capability guard verification.
4. Patch-Diff & Sibling Asymmetry Engine (`--diff-prev`):
   Uses `difflib.SequenceMatcher` against `prev/<slug>` (or `examples/prev/<slug>`) to
   pinpoint `patched_functions`, `unpatched_sibling_functions`, and newly added surface.

Usage:
  python scripts/scan_surface.py targets/<slug> [--out state/<slug>/raw_candidates.json] [--no-scope-check] [--diff-prev [VER]]
"""

from __future__ import annotations

import argparse
import difflib
import io
import json
import os
import re
import sys
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKSPACE_ROOT = REPO_ROOT

MAX_ACTIVE_PLUGIN_AGE_DAYS = 1095
MIN_STANDARD_INSTALLS = 1000
SCANNER_USER_AGENT = "wp-sast-framework/1.0"


def configure_utf8_stdio() -> None:
    """Configure UTF-8 output safely across Windows PowerShell, macOS, and Linux terminals."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                pass


def resolve_workspace_dir(workspace: str | Path | None = None) -> Path:
    """Resolve active working directory from explicit arg, WP_SAST_WORKSPACE env var, or ./workspace."""
    raw = workspace or os.environ.get("WP_SAST_WORKSPACE")
    if raw:
        return Path(raw).expanduser().resolve()
    return (Path.cwd() / "workspace").resolve()

_WPORG_CACHE: dict[str, dict[str, Any]] = {}

HOOK_PATTERNS = [
    ("ajax_nopriv", re.compile(r"""add_action\s*\(\s*['"](wp_ajax_nopriv_[^'"]+)['"]\s*,\s*((?:[^()]|\([^()]*\))+)\)""")),
    ("ajax_priv", re.compile(r"""add_action\s*\(\s*['"](wp_ajax_(?!nopriv_)[^'"]+)['"]\s*,\s*((?:[^()]|\([^()]*\))+)\)""")),
    ("wc_ajax", re.compile(r"""add_action\s*\(\s*['"](wc_ajax_[^'"]+)['"]\s*,\s*((?:[^()]|\([^()]*\))+)\)""")),
    ("admin_post_nopriv", re.compile(r"""add_action\s*\(\s*['"](admin_post_nopriv_[^'"]+)['"]\s*,\s*((?:[^()]|\([^()]*\))+)\)""")),
    ("admin_post", re.compile(r"""add_action\s*\(\s*['"](admin_post_(?!nopriv_)[^'"]+)['"]\s*,\s*((?:[^()]|\([^()]*\))+)\)""")),
    ("wc_api", re.compile(r"""add_action\s*\(\s*['"](woocommerce_api_[^'"]+)['"]\s*,\s*((?:[^()]|\([^()]*\))+)\)""")),
    ("elementor_ajax", re.compile(r"""->\s*register_ajax_action\s*\(\s*['"]([^'"]+)['"]\s*,\s*((?:[^()]|\([^()]*\))+)\)""")),
    ("shortcode", re.compile(r"""add_shortcode\s*\(\s*['"]([^'"]+)['"]\s*,\s*((?:[^()]|\([^()]*\))+)\)""")),
    ("auth_hook", re.compile(r"""(?:add_action|add_filter)\s*\(\s*['"](authenticate|determine_current_user|wp_authenticate|wp_authenticate_user|rest_authentication_errors|wp_login|user_register|profile_update|lostpassword_post|validate_password_reset|xmlrpc_login_error|xmlrpc_methods)['"]\s*,\s*((?:[^()]|\([^()]*\))+)\)""")),
    ("query_or_rest_filter", re.compile(r"""(?:add_action|add_filter)\s*\(\s*['"](pre_get_posts|parse_query|posts_where|posts_orderby|posts_join|posts_clauses|rest_pre_dispatch|rest_request_after_callbacks|the_content|get_the_excerpt|the_excerpt|render_block|the_posts|template_include|single_template|page_template|archive_template|taxonomy_template|woocommerce_store_api_checkout_update_order_from_request)['"]\s*,\s*((?:[^()]|\([^()]*\))+)\)""")),
    ("lifecycle_hook", re.compile(r"""add_action\s*\(\s*['"](init|wp_loaded|template_redirect|admin_init|admin_enqueue_scripts|wp_enqueue_scripts|parse_request|wp|plugins_loaded|current_screen)['"]\s*,\s*((?:[^()]|\([^()]*\))+)\)""")),
]

DYNAMIC_HOOK_PATTERNS = [
    ("dynamic_ajax_nopriv", re.compile(r"""add_action\s*\(\s*(?:['"]wp_ajax_nopriv_[^'"]*['"]\s*\.\s*([^\s,]+)|"wp_ajax_nopriv_([^"]*\$[^"]+)")\s*,\s*((?:[^()]|\([^()]*\))+)\)""")),
    ("dynamic_ajax_priv", re.compile(r"""add_action\s*\(\s*(?:['"]wp_ajax_(?!nopriv_)[^'"]*['"]\s*\.\s*([^\s,]+)|"wp_ajax_(?!nopriv_)([^"]*\$[^"]+)")\s*,\s*((?:[^()]|\([^()]*\))+)\)""")),
    ("dynamic_wc_ajax", re.compile(r"""add_action\s*\(\s*(?:['"]wc_ajax_[^'"]*['"]\s*\.\s*([^\s,]+)|"wc_ajax_([^"]*\$[^"]+)")\s*,\s*((?:[^()]|\([^()]*\))+)\)""")),
    ("dynamic_wc_api", re.compile(r"""add_action\s*\(\s*(?:['"]woocommerce_api_[^'"]*['"]\s*\.\s*([^\s,]+)|"woocommerce_api_([^"]*\$[^"]+)")\s*,\s*((?:[^()]|\([^()]*\))+)\)""")),
]

CLASS_DEF_RE = re.compile(r"""\b(?:class|trait)\s+([a-zA-Z0-9_]+)(?:\s+extends\s+([a-zA-Z0-9_\\]+))?""")
FUNC_DEF_RE = re.compile(r"""function\s+&?\s*([a-zA-Z0-9_]+)\s*\(""")
SUPERGLOBAL_RE = re.compile(
    r"""(\$_POST|\$_GET|\$_REQUEST|\$_FILES|\$_COOKIE|php://input|->get_param\b|->get_params\b|->get_json_params\b|->get_body_params\b|->get_url_params\b|->get_query_params\b|->get_file_params\b|\bfilter_input\s*\()"""
)
UNSLASH_RE = re.compile(r"""\b(wp_unslash|stripslashes|stripslashes_deep|urldecode|rawurldecode|base64_decode|json_decode)\s*\(""")

CONTRIBUTOR_CAP_RE = re.compile(
    r"""\bcurrent_user_can\s*\(\s*['"](?:edit_posts|delete_posts|edit_post|delete_post|level_1|contributor)['"]"""
    r"""|\buser_can\s*\(\s*[^,]+,\s*['"](?:edit_posts|delete_posts|edit_post|delete_post|level_1|contributor)['"]"""
)
STRONG_CAP_RE = re.compile(
    r"""\bcurrent_user_can\s*\(\s*['"](?!(?:read|read_post|exist|level_0|level_1|subscriber|customer|contributor|edit_posts|delete_posts|edit_post|delete_post)['"])[a-zA-Z0-9_]+['"]"""
    r"""|\buser_can\s*\(\s*[^,]+,\s*['"](?!(?:read|read_post|exist|level_0|level_1|subscriber|customer|contributor|edit_posts|delete_posts|edit_post|delete_post)['"])[a-zA-Z0-9_]+['"]"""
    r"""|\bwc_rest_check_[a-z0-9_]+_permissions\s*\("""
)
WEAK_OR_FAKE_AUTH_RE = re.compile(
    r"""\b(?:is_admin|is_user_logged_in)\s*\("""
    r"""|\bcurrent_user_can\s*\(\s*['"](?:read|read_post|exist|level_0|subscriber|customer)['"]"""
    r"""|\b(?:check_ajax_referer|check_admin_referer|wp_verify_nonce)\s*\("""
)
AUTH_CHECK_RE = re.compile(
    r"""\b(current_user_can|user_can|check_ajax_referer|check_admin_referer|wp_verify_nonce|is_user_logged_in|is_admin|permission_callback)\b"""
)
ADMIN_CAP_RE = re.compile(
    r"""(?:!\s*|false\s*===\s*|!\s*\(\s*)current_user_can\s*\(\s*['"](manage_options|administrator|activate_plugins|install_plugins|edit_theme_options|edit_users|delete_users|promote_users|manage_woocommerce|manage_network)['"]"""
)
POSITIVE_ADMIN_CAP_RE = re.compile(
    r"""\bcurrent_user_can\s*\(\s*['"](manage_options|administrator|activate_plugins|install_plugins|edit_theme_options|edit_users|delete_users|promote_users|manage_woocommerce|manage_network)['"]"""
)
ELEVATED_NON_SUB_NEG_CAP_RE = re.compile(
    r"""(?:!\s*|false\s*===\s*|!\s*\(\s*)(?:current_user_can\s*\(\s*['"](?!(?:read|exist|level_0|subscriber|customer)['"])[a-zA-Z0-9_]+['"]|user_can\s*\(\s*[^,]+,\s*['"](?!(?:read|exist|level_0|subscriber|customer)['"])[a-zA-Z0-9_]+['"])"""
)
POSITIVE_ELEVATED_NON_SUB_CAP_RE = re.compile(
    r"""\b(?:current_user_can\s*\(\s*['"](?!(?:read|exist|level_0|subscriber|customer)['"])[a-zA-Z0-9_]+['"]|user_can\s*\(\s*[^,]+,\s*['"](?!(?:read|exist|level_0|subscriber|customer)['"])[a-zA-Z0-9_]+['"])"""
)
FLOW_TERMINATOR_RE = re.compile(
    r"""\b(?:return|wp_die|die|exit|wp_send_json_error|wp_send_json|wp_safe_redirect|wp_redirect|throw)\b"""
)
ABORT_TERMINATOR_RE = re.compile(
    r"""\b(?:wp_die|die|exit|wp_send_json_error|wp_send_json|wp_safe_redirect|wp_redirect|throw)\b"""
)
OOP_ADMIN_CAP_NAMES = (
    "manage_options|administrator|activate_plugins|install_plugins|update_plugins|delete_plugins|"
    "edit_plugins|edit_theme_options|switch_themes|edit_users|delete_users|create_users|promote_users|"
    "manage_woocommerce|view_woocommerce_reports|manage_network|manage_sites|edit_others_posts|"
    "delete_others_posts|edit_pages|edit_others_pages|publish_pages|delete_pages|moderate_comments|"
    "manage_categories|unfiltered_html"
)
OOP_ELEVATED_CAP_RE = re.compile(
    rf"""\b(?:current_user_can\s*\(\s*['"](?:{OOP_ADMIN_CAP_NAMES})['"]"""
    rf"""|user_can\s*\(\s*[^,]+,\s*['"](?:{OOP_ADMIN_CAP_NAMES})['"]"""
    rf"""|is_super_admin\s*\(|wc_rest_check_[a-z0-9_]+_permissions\s*\()"""
)
OOP_DEFAULT_ADMIN_CAP_LIT_RE = re.compile(rf"""['"](?:{OOP_ADMIN_CAP_NAMES})['"]""")
OOP_LOW_CAP_CALL_RE = re.compile(
    r"""\b(?:current_user_can|user_can)\s*\([^;)]*['"](?:read|read_post|exist|level_0|level_1|subscriber|customer|contributor|edit_posts|delete_posts|edit_post|delete_post)['"]"""
)
OOP_CALL_SITE_RE = re.compile(
    r"""(?:\$(this|[a-zA-Z0-9_]+)(?:\s*->\s*([a-zA-Z0-9_]+))?\s*->\s*([a-zA-Z0-9_]+)|(\\?[a-zA-Z0-9_\\]+)\s*::\s*([a-zA-Z0-9_]+)|(?<![>$:a-zA-Z0-9_\\])([a-zA-Z_][a-zA-Z0-9_]*))\s*\("""
)
NONCE_VERIFY_EXTRACT_RE = re.compile(
    r"""\bcheck_(?:ajax|admin)_referer\s*\(\s*(?:['"]([^'"]+)['"]|((?:\\?[A-Za-z_][A-Za-z0-9_\\]*::|(?:self|static)::)[A-Za-z_][A-Za-z0-9_]*|[A-Z][A-Z0-9_]{3,}))"""
    r"""|\bwp_verify_nonce\s*\([^,]+,\s*(?:['"]([^'"]+)['"]|((?:\\?[A-Za-z_][A-Za-z0-9_\\]*::|(?:self|static)::)[A-Za-z_][A-Za-z0-9_]*|[A-Z][A-Z0-9_]{3,}))"""
)
NONCE_CONST_TOKEN_RE = re.compile(
    r"""^(?:(\\?[A-Za-z_][A-Za-z0-9_\\]*|self|static)::([A-Za-z_][A-Za-z0-9_]*)|([A-Z][A-Z0-9_]{3,}))$"""
)

SINK_PATTERNS = [
    ("sql_raw", re.compile(r"""\$wpdb\s*->\s*(query|get_results|get_row|get_var|get_col)\s*\(""")),
    ("sql_mut", re.compile(r"""\$wpdb\s*->\s*(insert|update|delete|replace)\s*\(""")),
    ("sql_prepare", re.compile(r"""\$wpdb\s*->\s*prepare\s*\(""")),
    ("option_write", re.compile(r"""\b(update_option|delete_option|add_option|update_site_option|update_user_meta|wp_update_user|wp_insert_user|wp_set_password|wp_set_auth_cookie|wp_set_current_user|wp_signon)\s*\(""")),
    ("role_mutation", re.compile(r"""(->set_role\s*\(|->add_role\s*\(|->add_cap\s*\(|['"]role['"]\s*=>)""")),
    (
        "file_op",
        re.compile(
            r"""\b(unlink|wp_delete_file|file_put_contents|fwrite|move_uploaded_file|wp_handle_upload|wp_handle_sideload|media_handle_sideload|media_sideload_image|download_url|copy|rename|include|include_once|require|require_once|load_template|readfile|fpassthru|extractTo)\s*\("""
            r"""|\bwp_mail\s*\((?:[^,()]+|\([^()]*\)){4},"""
        ),
    ),
    ("deserialization", re.compile(r"""\b(unserialize|maybe_unserialize|extract|parse_str)\s*\(""")),
    ("ssrf", re.compile(r"""\b(wp_remote_get|wp_remote_post|wp_remote_request|wp_safe_remote_get|wp_safe_remote_post|download_url|media_sideload_image|media_handle_sideload|wp_handle_sideload|curl_exec|file_get_contents)\s*\(""")),
    ("code_exec", re.compile(r"""\b(call_user_func|call_user_func_array|eval|exec|shell_exec|system|passthru|proc_open|popen)\s*\(""")),
    ("payment_order", re.compile(r"""(->update_status\s*\(|->payment_complete\s*\(|wc_get_order\s*\(|->get_total\s*\(|->process_payment\s*\(|->set_total\s*\()""")),
    ("state_or_post_mut", re.compile(r"""\b(wp_update_post|wp_delete_post|wp_trash_post|wp_insert_post|update_post_meta|delete_post_meta|delete_user_meta)\s*\(""")),
    ("idor_or_secret_read", re.compile(r"""\b(wc_get_product|get_post_meta|get_user_meta|get_post|get_userdata|wp_localize_script|wp_add_inline_script)\s*\(|->\s*(?:post_excerpt|post_content)\b""")),
    (
        "xss_echo",
        re.compile(
            r"""\b(?:print_r|var_dump|var_export)\s*\((?![^;]*,\s*true\s*\))[^;]*\$[a-zA-Z_]"""
            r"""|\b(?:rawurldecode|urldecode|html_entity_decode|wp_specialchars_decode)\s*\(\s*(?:esc_attr|esc_html|esc_url|wp_kses)"""
            r"""|\bdo_shortcode\s*\(\s*(?:render_block|do_blocks)\b"""
        ),
    ),
]

HARD_SINK_TYPES = frozenset({
    "sql_raw", "sql_mut", "option_write", "role_mutation", "file_op",
    "deserialization", "code_exec", "xss_echo", "payment_order",
    "state_or_post_mut", "idor_or_secret_read", "ssrf",
})
SENSITIVE_BAC_SINK_TYPES = frozenset({
    "sql_raw", "sql_mut", "option_write", "role_mutation", "file_op",
    "deserialization", "code_exec", "payment_order", "state_or_post_mut", "ssrf",
})
HIGH_THREAT_CATEGORIES = frozenset({
    "AUDIT_SQLI_INTERPOLATED",
    "AUDIT_AUTH_BYPASS_PRIVESC",
    "AUDIT_ARBITRARY_OPTION_WRITE",
    "AUDIT_BASE64_OR_UNCHECKED_UPLOAD",
    "AUDIT_FILE_UPLOAD_DELETE_LFI",
    "AUDIT_OBJECT_INJECTION_VAR_OVERWRITE",
})

HARD_SINK_GLOBAL_PATTERNS = [
    (
        "AUDIT_SQLI_INTERPOLATED",
        re.compile(
            r"""\$wpdb\s*->\s*(?:query|get_results|get_row|get_var|get_col)\s*\(\s*(?!\$wpdb\s*->\s*prepare\b)(?:"[^"]*\$[a-zA-Z_]|\$[a-zA-Z_][a-zA-Z0-9_]*\b|(?:"[^"]*"|'[^']*')\s*\.\s*(?:\$|esc_sql|implode|sanitize_text_field))"""
            r"""|\$wpdb\s*->\s*prepare\s*\(\s*(?:"[^"]*\$[a-zA-Z_]|(?:"[^"]*"|'[^']*')\s*\.\s*(?:\$|esc_sql|implode|sanitize_text_field)|\$[a-zA-Z_][a-zA-Z0-9_]*\s*,|(?:"[^"]*|'[^']*)(?:%(?:\d+\$)?[1-9]s\b|ORDER\s+BY\s+%s\b))"""
            r"""|(?:WHERE|AND|OR|ORDER\s+BY|IN\s*\()[^;]{0,120}(?:["']\s*\.\s*esc_sql\s*\(|\bimplode\s*\([^;]*\$|\bORDER\s+BY\s+["']?\s*\.?\s*(?:\$[a-zA-Z_]|sanitize_text_field\s*\())""",
            re.IGNORECASE,
        ),
    ),
    (
        "AUDIT_BASE64_OR_UNCHECKED_UPLOAD",
        re.compile(
            r"""data:image\\?/(?:\(\?:)?(?:\w+|\*|\[\^;\]\+|\[a-zA-Z0-9\+/-\]\+)\)?\s*;base64"""
            r"""|\bfile_put_contents\s*\([^;]*\bbase64_decode\s*\("""
            r"""|->\s*extractTo\s*\("""
            r"""|->\s*extract\s*\([^;]*PCLZIP_OPT_PATH"""
            r"""|\b(?:wp_handle_upload|wp_handle_sideload)\s*\([^;]*['"]test_type['"]\s*=>\s*false"""
            r"""|\bmove_uploaded_file\s*\(\s*\$_FILES""",
            re.IGNORECASE,
        ),
    ),
    (
        "AUDIT_DYNAMIC_TAG_OR_SHORTCODE_XSS",
        re.compile(
            r"""<\s*['"]?\s*\.\s*\$(?:atts|settings|instance|args|attributes|data|item)\s*\[\s*['"][^'"]*tag[^'"]*['"]\s*\](?![^;]*\btag_escape\b)"""
            r"""|<\?(?:php\s+echo|=)\s+\$(?:atts|settings|instance|args|attributes)\s*\[\s*['"][^'"]*tag[^'"]*['"]\s*\]"""
            r"""|\s[a-zA-Z-]+=(?!['"])['"]\s*\.\s*\$(?:atts|settings|instance|args|attributes|_[A-Z]+)\b(?![^;]*\besc_attr\b)""",
            re.IGNORECASE,
        ),
    ),
    (
        "AUDIT_SSRF_OR_SIDELOAD",
        re.compile(
            r"""\b(?:download_url|media_sideload_image|media_handle_sideload|wp_handle_sideload|wp_remote_get|wp_remote_post|wp_remote_request|curl_exec)\s*\(\s*(?:\$_(?:POST|GET|REQUEST)\b|\$[a-zA-Z_][a-zA-Z0-9_>-]*(?:\s*\[|\s*,|\s*\))|\$request\s*->\s*get_param)""",
            re.IGNORECASE,
        ),
    ),
    (
        "AUDIT_CONDITIONAL_NONCE_OR_WEAK_AUTH",
        re.compile(
            r"""\bif\s*\(\s*(?:isset|!\s*empty)\s*\(\s*\$_(?:POST|GET|REQUEST)\s*\[\s*['"][^'"]*nonce[^'"]*['"]\s*\]\s*\)\s*(?:&&|\))\s*(?:!\s*wp_verify_nonce|\{\s*(?:if\s*\(\s*!\s*wp_verify_nonce|check_ajax_referer))"""
            r"""|\bcheck_ajax_referer\s*\([^;]+,\s*[^;]+,\s*false\s*\)\s*;"""
            r"""|\bcurrent_user_can\s*\(\s*['"](?:read|exist|level_0)['"]\s*\)"""
            r"""|(?:\$(?:token|sig|signature|hash|api_key|secret|otp|verify_code)[a-zA-Z0-9_]*|\b(?:md5|sha1)\s*\([^)]+\))\s*==(?!=)\s*\$"""
            r"""|->\s*get_header\s*\(\s*['"]x[-_]wp[-_]nonce['"]\s*\)(?![^;]*\bwp_verify_nonce\b)"""
            r"""|\bregister_rest_field\s*\((?![^;]*['"]context['"]\s*=>\s*(?:\[\s*['"]edit['"]\s*\]|array\s*\(\s*['"]edit['"]\s*\)))""",
            re.IGNORECASE,
        ),
    ),
    (
        "AUDIT_AUTH_BYPASS_PRIVESC",
        re.compile(
            r"""\b(?:wp_set_auth_cookie|wp_set_current_user|wp_signon)\s*\("""
            r"""|\b(?:wp_insert_user|wp_update_user)\s*\(\s*(?:\$|\[|array\s*\()[^;]*(?:['"]role['"]\s*=>\s*\$|\$_(?:POST|GET|REQUEST))"""
            r"""|\b(?:wp_insert_user|wp_update_user)\s*\(\s*\$"""
            r"""|\bwp_set_password\s*\(\s*[^,]+,\s*\$"""
            r"""|\bupdate_user_meta\s*\([^,]+,\s*(?:\$[a-zA-Z_]|['"][^'"]*capabilit|['"]role['"]|['"]wp_user_level['"])"""
            r"""|->set_role\s*\(\s*\$|\$(?:blocked|restricted|disallowed)_roles\b|\bin_array\s*\([^)]*['"]administrator['"]""",
            re.IGNORECASE,
        ),
    ),
    (
        "AUDIT_ARBITRARY_OPTION_WRITE",
        re.compile(
            r"""\b(?:update_option|delete_option|update_site_option)\s*\(\s*(?:\$[a-zA-Z_]|['"][a-zA-Z0-9_-]*['"]\s*\.\s*\$)|update_option\s*\(\s*['"](?:users_can_register|default_role|active_plugins|admin_email)['"]"""
            r"""|\b(?:update_option|delete_option)\s*\(\s*['"][a-zA-Z0-9_-]*(?:setting|option|config|token|key|secret|auth|api|cred|crm|mail|smtp|ai|role|access|perm|sync|integration|domain)[a-zA-Z0-9_-]*['"]\s*,\s*\$"""
            r"""|\bfilter_input\s*\(\s*INPUT_(?:GET|POST|REQUEST)\s*,\s*['"][^'"]*(?:migrat|upgrad|install|reset|sync|import|export|restore|action)[^'"]*['"]""",
            re.IGNORECASE,
        ),
    ),
    (
        "AUDIT_ADMIN_SCRIPT_SECRET_OR_NONCE_LEAK",
        re.compile(
            r"""\b(?:wp_localize_script|wp_add_inline_script)\s*\([^;]*(?:secret|api_key|private_key|access_token|auth_token|client_secret|auth_nonce|admin_nonce)"""
            r"""|['"][a-zA-Z0-9_]*(?:secret_key|app_secret|client_secret|private_key|api_secret|auth_token)[a-zA-Z0-9_]*['"]\s*=>\s*\$"""
            r"""|\$_GET\s*\[\s*['"](?:post_type|page|post)['"]\s*\][^;]*(?:===|==)""",
            re.IGNORECASE,
        ),
    ),
    (
        "AUDIT_FILE_UPLOAD_DELETE_LFI",
        re.compile(
            r"""\b(?:move_uploaded_file|extractTo|wp_delete_file|unlink|readfile|fpassthru|load_template)\s*\(\s*\$|\bfile_put_contents\s*\(\s*\$[^,]+,|\b(?:include|include_once|require|require_once)\s*\(?\s*\$[a-zA-Z0-9_>-]+\s*(?:\.\s*\$|\.\s*['"]|\))""",
            re.IGNORECASE,
        ),
    ),
    (
        "AUDIT_OBJECT_INJECTION_VAR_OVERWRITE",
        re.compile(
            r"""\b(?:unserialize|maybe_unserialize)\s*\(\s*(?:\$_(?:POST|GET|REQUEST|COOKIE)|(?:wp_unslash|stripslashes|base64_decode)\s*\(|\$[a-zA-Z0-9_>-]+)|\bextract\s*\(\s*\$|\bparse_str\s*\(\s*[^,)]+\s*\)""",
            re.IGNORECASE,
        ),
    ),
    (
        "AUDIT_BACKUP_DB_SECRET_LEAK",
        re.compile(
            r"""\b(?:SHOW\s+CREATE\s+TABLE|INSERT\s+INTO\s+[`'"\$]|mysqldump|user_pass\b|Content-Disposition:\s*attachment;\s*filename=.*\.(?:sql|zip|csv|json|log))""",
            re.IGNORECASE,
        ),
    ),
    (
        "AUDIT_POST_RENDER_SHORTCODE_OR_DECODE_XSS",
        re.compile(
            r"""\bdo_shortcode\s*\(\s*(?:render_block|do_blocks|ob_get_clean|ob_get_contents|\$this\s*->\s*[a-zA-Z0-9_]*replace[a-zA-Z0-9_]*|str_replace|preg_replace|strtr)\s*\("""
            r"""|\bapply_filters\s*\(\s*['"]the_content['"]\s*,\s*(?:render_block|do_blocks)\s*\("""
            r"""|\b(?:rawurldecode|urldecode|html_entity_decode|wp_specialchars_decode)\s*\(\s*(?:esc_attr|esc_html|esc_url|esc_url_raw|wp_kses|wp_kses_post|sanitize_text_field)\s*\("""
            r"""|data-(?:tooltip|tippy-content|tooltip-content|content|html|title|caption)\s*=\s*["'][^"']*?\besc_attr\s*\((?![^;]*\bwp_kses)"""
            r"""|\b(?:wp_register_script|wp_enqueue_script|register_script)\s*\([^;]*(?:bootstrap\.(?:affix|scrollspy|tooltip|popover)|lottie-player|prettyPhoto)""",
            re.IGNORECASE,
        ),
    ),
    (
        "AUDIT_PROTECTED_POST_EXCERPT_OR_RESTRICTION_LEAK",
        re.compile(
            r"""\$[a-zA-Z0-9_]*post[a-zA-Z0-9_]*\s*->\s*(?:post_excerpt|post_content)\b""",
            re.IGNORECASE,
        ),
    ),
    (
        "AUDIT_TEMPLATE_MULTISOURCE_RAW_XSS",
        re.compile(
            r"""(?:\|\s*raw\b|\{\{&[^}]+\}\}|\{!![^!]+!!\}|['"]autoescape['"]\s*=>\s*false|->createTemplate\s*\(|Twig_Loader_String|fetch_feed\s*\(|simplexml_load_(?:string|file)\s*\(|wp_remote_retrieve_body\s*\(|fgetcsv\s*\(|str_getcsv\s*\(|str_replace\s*\(\s*['"]\{\{|getRepeaterItems_(?:json|xml|csv|rss))""",
            re.IGNORECASE,
        ),
    ),
    (
        "AUDIT_EDITOR_BACKBONE_TEMPLATE",
        re.compile(
            r"""^(?!.*\btitle_field\b\s*=>).*\{\{\{[^}]+\}\}\}""",
            re.IGNORECASE,
        ),
    ),
    (
        "AUDIT_UNAUTH_REFLECTED_OR_STORED_XSS",
        re.compile(
            r"""\bsprintf\s*\(\s*['"][^'"]*%s[^'"]*['"]\s*,\s*(?:\$_(?:GET|POST|REQUEST)\b|\$action\b)"""
            r"""|\bwp_parse_args\s*\(\s*\$_(?:REQUEST|GET|POST)\b"""
            r"""|\b(?:print_r|var_dump|var_export)\s*\((?![^;]*,\s*true\s*\))[^;]*\$_(?:POST|GET|REQUEST|COOKIE)\b"""
            r"""|(?:["']\s*\.\s*\$[a-zA-Z0-9_>-]*->(?:display_name|nickname)\b|\bget_the_author_meta\s*\(\s*['"](?:display_name|nickname)['"](?![^;]*\besc_))""",
            re.IGNORECASE,
        ),
    ),
]

HS_SKILL_MAP: dict[str, list[str]] = {
    "AUDIT_SQLI_INTERPOLATED": ["skills/hunt-sqli/SKILL.md", "skills/chain-builder/SKILL.md"],
    "AUDIT_BASE64_OR_UNCHECKED_UPLOAD": ["skills/hunt-file-lfi-rce/SKILL.md", "skills/chain-builder/SKILL.md"],
    "AUDIT_DYNAMIC_TAG_OR_SHORTCODE_XSS": ["skills/hunt-xss-ssrf/SKILL.md", "skills/chain-builder/SKILL.md"],
    "AUDIT_SSRF_OR_SIDELOAD": ["skills/hunt-xss-ssrf/SKILL.md", "skills/hunt-file-lfi-rce/SKILL.md"],
    "AUDIT_MISSING_CAP_OR_LEAKED_NONCE_BAC": ["skills/hunt-idor-bac/SKILL.md", "skills/hunt-auth-privesc/SKILL.md"],
    "AUDIT_CONDITIONAL_NONCE_OR_WEAK_AUTH": ["skills/hunt-idor-bac/SKILL.md", "skills/hunt-auth-privesc/SKILL.md"],
    "AUDIT_AUTH_BYPASS_PRIVESC": ["skills/hunt-auth-privesc/SKILL.md", "skills/chain-builder/SKILL.md"],
    "AUDIT_ARBITRARY_OPTION_WRITE": ["skills/hunt-auth-privesc/SKILL.md", "skills/chain-builder/SKILL.md"],
    "AUDIT_ADMIN_SCRIPT_SECRET_OR_NONCE_LEAK": ["skills/hunt-idor-bac/SKILL.md", "skills/chain-builder/SKILL.md"],
    "AUDIT_FILE_UPLOAD_DELETE_LFI": ["skills/hunt-file-lfi-rce/SKILL.md", "skills/chain-builder/SKILL.md"],
    "AUDIT_OBJECT_INJECTION_VAR_OVERWRITE": ["skills/hunt-deser-var-overwrite/SKILL.md", "skills/chain-builder/SKILL.md"],
    "AUDIT_BACKUP_DB_SECRET_LEAK": ["skills/hunt-idor-bac/SKILL.md", "skills/hunt-file-lfi-rce/SKILL.md"],
    "AUDIT_POST_RENDER_SHORTCODE_OR_DECODE_XSS": ["skills/hunt-xss-ssrf/SKILL.md", "skills/chain-builder/SKILL.md"],
    "AUDIT_PROTECTED_POST_EXCERPT_OR_RESTRICTION_LEAK": ["skills/hunt-idor-bac/SKILL.md", "skills/triage-validation/SKILL.md"],
    "AUDIT_TEMPLATE_MULTISOURCE_RAW_XSS": ["skills/hunt-xss-ssrf/SKILL.md", "skills/patch-diff-variant-hunter/SKILL.md"],
    "AUDIT_UNAUTH_REFLECTED_OR_STORED_XSS": ["skills/hunt-xss-ssrf/SKILL.md", "skills/chain-builder/SKILL.md"],
    "AUDIT_JS_DOM_OR_TOOLTIP_XSS": ["skills/hunt-xss-ssrf/SKILL.md", "skills/triage-validation/SKILL.md"],
}

ADMIN_MENU_REG_RE = re.compile(
    r"\b(add_menu_page|add_submenu_page|add_options_page|add_management_page|add_theme_page|add_plugins_page|add_users_page)\s*\("
)
ADMIN_MENU_CAP_ARG_RE = re.compile(
    r"""['"](?:manage_options|administrator|activate_plugins|install_plugins|edit_theme_options|edit_users|delete_users|promote_users|manage_woocommerce|manage_network)['"]"""
)

DO_SHORTCODE_RE = re.compile(
    r"""\bdo_shortcode\s*\(\s*(\$[^)]+)|\bapply_filters\s*\(\s*['"]the_content['"]\s*,\s*(\$[^)]+)"""
)
META_OPT_WRITE_RE = re.compile(
    r"""\b(update_user_meta|add_user_meta|update_post_meta|add_post_meta)\s*\([^,]+,\s*['"]([a-zA-Z0-9_:-]+)['"]\s*,\s*([^)]+)"""
    r"""|\b(update_option|add_option)\s*\(\s*['"]([a-zA-Z0-9_:-]+)['"]\s*,\s*([^)]+)"""
)
META_OPT_READ_RE = re.compile(
    r"""\b(get_user_meta|get_post_meta)\s*\([^,]+,\s*['"]([a-zA-Z0-9_:-]+)['"]"""
    r"""|\b(get_option)\s*\(\s*['"]([a-zA-Z0-9_:-]+)['"]"""
)

VENDOR_SKIP_PARTS = {
    "node_modules", ".git", "freemius", "vendor", "bower_components",
    "tests", "test", "playwright-report",
}

callee_re = re.compile(r"""(?:\$this|[a-zA-Z0-9_\\]+)\s*(?:->|::)\s*([a-zA-Z0-9_]+)\s*\(""")
plain_func_call_re = re.compile(r"""(?<![a-zA-Z0-9_>$\:])\b([a-zA-Z_][a-zA-Z0-9_]{3,})\s*\(""")

IGN_CALLEES = {
    "__construct", "get_param", "get_params", "get_json_params", "get_body_params",
    "get_header", "prepare", "query", "get_results", "get_row", "get_var", "get_col",
    "get_user_by", "get_current_user_id", "__", "_e", "esc_html__", "esc_attr__",
    "esc_html_e", "esc_attr_e", "esc_html", "esc_attr", "esc_url", "esc_js",
    "sanitize_text_field", "sanitize_key", "sanitize_email", "absint", "intval",
    "is_wp_error", "isset", "empty", "array", "in_array", "is_array", "count",
    "trim", "sprintf", "printf", "implode", "explode", "str_replace", "preg_match",
    "preg_replace", "json_encode", "wp_json_encode", "json_decode", "wp_unslash",
    "wp_send_json", "wp_send_json_success", "wp_send_json_error", "wp_die",
    "add_action", "add_filter", "apply_filters", "do_action", "current_user_can",
    "wp_verify_nonce", "check_ajax_referer", "get_option", "update_option",
    "delete_option", "get_post_meta", "update_post_meta", "get_user_meta", "update_user_meta",
}

NONCE_CREATE_RE = re.compile(r"""\b(wp_create_nonce|wp_nonce_field|wp_nonce_url)\s*\(""")

ECHO_STMT_RE = re.compile(r"""(?:\b(?:echo|print)\b|<\?=)\s*(.+?)\s*;?\s*$""", re.DOTALL)
PRINTF_STMT_RE = re.compile(r"""\bprintf\s*\(\s*(.+)\)\s*;?\s*$""", re.DOTALL)
SAFE_OUTER_ESCAPERS_RE = re.compile(
    r"""^(?:\(\s*(?:int|integer|float|double|bool|boolean)\s*\)\s*"""
    r"""|(?:esc_html|esc_attr|esc_url|esc_js|esc_textarea|esc_html__|esc_attr__|tag_escape|sanitize_key|sanitize_html_class|wp_kses|wp_kses_post|wp_kses_data|absint|intval|floatval|boolval|count|strlen|wp_json_encode|json_encode|number_format|number_format_i18n|wp_create_nonce|wp_nonce_field|checked|selected|disabled|readonly)\s*\()"""
)
SAFE_ECHO_VAR_EXACT_RE = re.compile(
    r"""^\$(?:wpdb\s*->\s*(?:prefix|base_prefix)|table_name|id|post_id|user_id|count|total|index|i|j|k)\b"""
)
ECHO_UNTRUSTED_HINT_RE = re.compile(
    r"""(?:\$_(?:GET|POST|REQUEST|SERVER|COOKIE)\b|->get_param|\b(?:add_query_arg|remove_query_arg|rawurldecode|urldecode|html_entity_decode|wp_specialchars_decode|get_post_meta|get_user_meta|get_option)\s*\(|\$(?:atts|settings|instance|args|attributes|data)\s*\[)"""
)
WPDB_SAFE_PROP_RE = re.compile(
    r"\{\s*\$wpdb->(?:prefix|base_prefix|posts|postmeta|users|usermeta|options|terms|term_taxonomy|term_relationships|comments|commentmeta)\b\s*\}?"
    r"|\$wpdb->(?:prefix|base_prefix|posts|postmeta|users|usermeta|options|terms|term_taxonomy|term_relationships|comments|commentmeta)\b"
)


def rel_posix(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


HEREDOC_OPEN_RE = re.compile(
    r"^<<<[ \t]*(?:'([A-Za-z_][A-Za-z0-9_]*)'|\"([A-Za-z_][A-Za-z0-9_]*)\"|([A-Za-z_][A-Za-z0-9_]*))[ \t\r]*$"
)


def _scan_php_structural_line(
    line: str,
    in_block_comment: bool = False,
    in_str: str | None = None,
    in_php: bool = True,
    heredoc_id: str | None = None,
) -> tuple[str, bool, str | None, bool, str | None]:
    """Strip inline HTML (`?>...<?php`), heredoc/nowdoc bodies, string contents, and comments while keeping PHP structural tokens."""
    out: list[str] = []
    i = 0
    n = len(line)

    if heredoc_id is not None:
        m_close = re.match(rf"^[ \t]*{re.escape(heredoc_id)}(?![A-Za-z0-9_])", line)
        if not m_close:
            return "", in_block_comment, in_str, in_php, heredoc_id
        i = m_close.end()
        heredoc_id = None

    while i < n:
        if not in_php:
            m_open = re.search(r"<\?(?:php\b|=)", line[i:], re.IGNORECASE)
            if not m_open:
                return "".join(out), in_block_comment, in_str, False, heredoc_id
            i += m_open.end()
            in_php = True
            out.append(" ")
            continue

        if in_block_comment:
            end_c = line.find("*/", i)
            if end_c == -1:
                return "".join(out), True, in_str, in_php, heredoc_id
            i = end_c + 2
            in_block_comment = False
            continue

        ch = line[i]
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
                out.append(ch)
            i += 1
            continue

        if ch in ("'", '"'):
            in_str = ch
            out.append(ch)
            i += 1
        elif ch == "?" and i + 1 < n and line[i + 1] == ">":
            in_php = False
            out.append(" ")
            i += 2
        elif ch == "<" and line[i : i + 3] == "<<<":
            m_hd = HEREDOC_OPEN_RE.match(line[i:])
            if m_hd:
                heredoc_id = m_hd.group(1) or m_hd.group(2) or m_hd.group(3)
                out.append("''")
                break
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and line[i + 1] == "/":
            close_idx = line.find("?>", i + 2)
            if close_idx != -1:
                in_php = False
                i = close_idx + 2
                continue
            break
        elif ch == "#":
            if i + 1 < n and line[i + 1] == "[":
                out.append(ch)
                i += 1
            else:
                close_idx = line.find("?>", i + 1)
                if close_idx != -1:
                    in_php = False
                    i = close_idx + 2
                    continue
                break
        elif ch == "/" and i + 1 < n and line[i + 1] == "*":
            in_block_comment = True
            i += 2
        else:
            out.append(ch)
            i += 1

    return "".join(out), in_block_comment, in_str, in_php, heredoc_id


def _strip_php_comments_and_strings_line(
    line: str,
    in_block_comment: bool,
    in_str: str | None = None,
) -> tuple[str, bool, str | None]:
    """Replace strings with quote markers and strip //, #, /*...*/ comments while preserving { } ( ) ; tokens."""
    cleaned, in_blk, in_s, _in_php, _hd = _scan_php_structural_line(
        line,
        in_block_comment=in_block_comment,
        in_str=in_str,
        in_php=True,
        heredoc_id=None,
    )
    return cleaned, in_blk, in_s


def _strip_line_comment_keep_code(
    line: str,
    in_block_comment: bool,
    in_str: str | None = None,
) -> tuple[str, bool, str | None]:
    """Strip PHP comments from a line while keeping string contents and multi-line string state intact."""
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        if in_block_comment:
            end_c = line.find("*/", i)
            if end_c == -1:
                return "".join(out).strip(), True, in_str
            i = end_c + 2
            in_block_comment = False
            continue
        ch = line[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(line[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"'):
            in_str = ch
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        elif ch == "#" and not (i + 1 < n and line[i + 1] == "["):
            break
        elif ch == "/" and i + 1 < n and line[i + 1] == "*":
            in_block_comment = True
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out).strip(), in_block_comment, in_str


def _compute_php_func_spans(lines: list[str]) -> list[tuple[int, int, str]]:
    """Compute exact 1-based (start_line, end_line, func_name) spans via lexical brace counting."""
    n = len(lines)
    clean_lines: list[str] = []
    in_blk = False
    in_str: str | None = None
    in_php = True
    for raw_probe in lines:
        stripped_probe = raw_probe.lstrip()
        if stripped_probe:
            if stripped_probe.startswith("<") and not stripped_probe.startswith("<?"):
                in_php = False
            break

    heredoc_id: str | None = None
    for ln in lines:
        if len(ln) > 4000:
            clean_lines.append("")
            in_str = None
            continue
        cl, in_blk, in_str, in_php, heredoc_id = _scan_php_structural_line(
            ln,
            in_block_comment=in_blk,
            in_str=in_str,
            in_php=in_php,
            heredoc_id=heredoc_id,
        )
        clean_lines.append(cl)

    fn_decls: list[tuple[int, int, str]] = []
    for idx0, orig_ln in enumerate(lines):
        if len(orig_ln) > 4000 or "function" not in orig_ln:
            continue
        cl = clean_lines[idx0]
        for m in FUNC_DEF_RE.finditer(cl):
            fn_decls.append((idx0 + 1, m.start(), m.group(1)))

    spans: list[tuple[int, int, str]] = []
    for start_ln, col_start, fn_name in fn_decls:
        brace_depth = 0
        paren_depth = 0
        opened_body = False
        end_ln = start_ln
        max_scan = min(n, start_ln + 2000)
        for ln_1 in range(start_ln, max_scan + 1):
            cl = clean_lines[ln_1 - 1]
            seg = cl[col_start:] if ln_1 == start_ln else cl
            stopped = False
            for ch in seg:
                if not opened_body:
                    if ch == "(":
                        paren_depth += 1
                    elif ch == ")":
                        paren_depth = max(0, paren_depth - 1)
                    elif ch == "{" and paren_depth == 0:
                        opened_body = True
                        brace_depth = 1
                    elif ch == ";" and paren_depth == 0:
                        end_ln = ln_1
                        stopped = True
                        break
                else:
                    if ch == "{":
                        brace_depth += 1
                    elif ch == "}":
                        brace_depth -= 1
                        if brace_depth <= 0:
                            end_ln = ln_1
                            stopped = True
                            break
            if stopped:
                break
            end_ln = ln_1
        spans.append((start_ln, end_ln, fn_name))
    return spans


def _build_logical_statements(
    lines: list[str],
    start_1based: int = 1,
    end_1based: int | None = None,
) -> list[tuple[int, str]]:
    """Fold multi-line PSR-12 PHP statements into (start_line_1based, normalized_stmt)."""
    total = len(lines)
    s_idx = max(1, start_1based)
    e_idx = min(total, end_1based if end_1based is not None else total)
    results: list[tuple[int, str]] = []

    in_blk = False
    strip_in_str: str | None = None
    buf: list[str] = []
    stmt_start = s_idx
    paren_depth = 0
    in_str: str | None = None

    for ln_1 in range(s_idx, e_idx + 1):
        raw = lines[ln_1 - 1]
        if len(raw) > 2500:
            if buf:
                results.append((stmt_start, " ".join(buf)))
                buf = []
                paren_depth = 0
                in_str = None
            strip_in_str = None
            continue

        cleaned, in_blk, strip_in_str = _strip_line_comment_keep_code(raw, in_blk, strip_in_str)
        if not cleaned or cleaned in ("<?php", "?>"):
            continue

        if not buf:
            stmt_start = ln_1
        buf.append(cleaned)

        i = 0
        cn = len(cleaned)
        ended_stmt = False
        while i < cn:
            ch = cleaned[i]
            if in_str:
                if ch == "\\" and i + 1 < cn:
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
            else:
                if ch in ("'", '"'):
                    in_str = ch
                elif ch in ("(", "["):
                    paren_depth += 1
                elif ch in (")", "]"):
                    paren_depth = max(0, paren_depth - 1)
                elif ch == ";" and paren_depth == 0:
                    ended_stmt = True
                elif ch in ("{", "}") and paren_depth == 0 and i == cn - 1:
                    ended_stmt = True
            i += 1

        if ended_stmt or (len(buf) >= 12 and strip_in_str is None) or len(buf) >= 24:
            results.append((stmt_start, " ".join(buf)))
            buf = []
            paren_depth = 0
            if strip_in_str is None:
                in_str = None

    if buf:
        results.append((stmt_start, " ".join(buf)))
    return results


def _read_php_balanced_call(text: str, open_paren_idx: int) -> str:
    """Return substring inside (...) starting right after '(' at open_paren_idx."""
    depth = 1
    i = open_paren_idx + 1
    n = len(text)
    in_str: str | None = None
    while i < n and depth > 0:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
        else:
            if ch in ("'", '"'):
                in_str = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return text[open_paren_idx + 1 : i]
        i += 1
    return text[open_paren_idx + 1 :]


def _split_top_level_args(inner: str) -> list[str]:
    args: list[str] = []
    cur: list[str] = []
    depth = 0
    in_str: str | None = None
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if in_str:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(inner[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
        else:
            if ch in ("'", '"'):
                in_str = ch
                cur.append(ch)
            elif ch in ("(", "["):
                depth += 1
                cur.append(ch)
            elif ch in (")", "]"):
                depth = max(0, depth - 1)
                cur.append(ch)
            elif ch == "," and depth == 0:
                args.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
        i += 1
    if cur:
        args.append("".join(cur).strip())
    return args


def _split_echo_segments(expr: str) -> list[str]:
    """Split PHP echo/print expression at top-level '.' or ',' operators."""
    segs: list[str] = []
    cur: list[str] = []
    depth = 0
    in_str: str | None = None
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if in_str:
            cur.append(ch)
            if ch == "\\" and i + 1 < n:
                cur.append(expr[i + 1])
                i += 2
                continue
            if ch == in_str:
                in_str = None
        else:
            if ch in ("'", '"'):
                in_str = ch
                cur.append(ch)
            elif ch in ("(", "["):
                depth += 1
                cur.append(ch)
            elif ch in (")", "]"):
                depth = max(0, depth - 1)
                cur.append(ch)
            elif ch in (".", ",") and depth == 0:
                is_float_dot = (
                    ch == "."
                    and i > 0
                    and i + 1 < n
                    and expr[i - 1].isdigit()
                    and expr[i + 1].isdigit()
                )
                if not is_float_dot:
                    s = "".join(cur).strip()
                    if s:
                        segs.append(s)
                    cur = []
                else:
                    cur.append(ch)
            else:
                cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        segs.append(tail)
    return segs


def _segment_is_unescaped_var(seg: str) -> bool:
    s = seg.strip()
    if not s or "$" not in s:
        return False
    while s.startswith("(") and s.endswith(")") and not SAFE_OUTER_ESCAPERS_RE.match(s):
        inner = _read_php_balanced_call(s, 0)
        if len(inner) == len(s) - 2:
            s = inner.strip()
        else:
            break
    if "$" not in s or s.startswith("'"):
        return False
    if SAFE_OUTER_ESCAPERS_RE.match(s):
        return False
    if "?" in s:
        q_pos = s.find("?")
        rhs = s[q_pos + 1 :]
        if rhs.startswith("?"):
            lhs = s[:q_pos].strip()
            alt = rhs[1:].strip()
            return _segment_is_unescaped_var(lhs) or _segment_is_unescaped_var(alt)
        if ":" in rhs:
            t_branch, f_branch = rhs.split(":", 1)
            return _segment_is_unescaped_var(t_branch) or _segment_is_unescaped_var(f_branch)
    if SAFE_ECHO_VAR_EXACT_RE.match(s) and "[" not in s:
        return False
    if s.startswith('"'):
        return bool(re.search(r"\$[a-zA-Z_]", s))
    return bool(re.search(r"\$[a-zA-Z_]", s))


def has_unescaped_var_in_echo(stmt: str) -> bool:
    """Expression-level echo/print/printf analyzer: catches mixed-echo XSS where another segment used esc_attr()."""
    if "echo" not in stmt and "print" not in stmt and "<?=" not in stmt:
        return False
    pm = PRINTF_STMT_RE.search(stmt)
    if pm:
        pargs = _split_top_level_args(pm.group(1))
        if len(pargs) >= 2:
            fmt = pargs[0]
            if "%s" in fmt or "$" in fmt:
                return any(_segment_is_unescaped_var(a) for a in pargs[1:])
        return False

    em = ECHO_STMT_RE.search(stmt)
    if not em:
        return False
    rhs = em.group(1).strip()
    if rhs.endswith("?>"):
        rhs = rhs[:-2].strip()
    for seg in _split_echo_segments(rhs):
        if _segment_is_unescaped_var(seg):
            return True
    return False


def _has_top_level_terminating_admin_guard(fn_lines: list[str], sink_rel_offset: int) -> bool:
    """Return True ONLY if fn_lines[0..sink_rel_offset] has an unconditional top-level admin cap exit or wraps sink inside positive admin cap."""
    if not fn_lines or sink_rel_offset <= 0:
        return False
    limit = min(len(fn_lines), sink_rel_offset + 1)
    in_blk = False
    in_str: str | None = None
    in_php = True
    heredoc_id: str | None = None
    body_opened = False
    brace_depth = 0
    positive_guard_depths: list[int] = []

    for idx0 in range(limit):
        raw_ln = fn_lines[idx0]
        cl, in_blk, in_str, in_php, heredoc_id = _scan_php_structural_line(
            raw_ln, in_blk, in_str, in_php, heredoc_id
        )
        depth_at_line_start = brace_depth

        if body_opened and in_php and heredoc_id is None and depth_at_line_start == 1 and ADMIN_CAP_RE.search(raw_ln):
            lookahead = "\n".join(fn_lines[idx0 : min(len(fn_lines), idx0 + 7)])
            if FLOW_TERMINATOR_RE.search(lookahead):
                return True

        if body_opened and in_php and heredoc_id is None and POSITIVE_ADMIN_CAP_RE.search(raw_ln) and not ADMIN_CAP_RE.search(raw_ln) and "if" in cl:
            positive_guard_depths.append(depth_at_line_start + 1)

        for ch in cl:
            if ch == "{":
                if not body_opened:
                    body_opened = True
                    brace_depth = 1
                else:
                    brace_depth += 1
            elif ch == "}":
                if body_opened:
                    brace_depth = max(0, brace_depth - 1)
                    positive_guard_depths = [d for d in positive_guard_depths if d <= brace_depth]

    return bool(positive_guard_depths)


def _has_top_level_terminating_elevated_guard(fn_lines: list[str], sink_rel_offset: int) -> bool:
    """Return True if fn_lines[0..sink_rel_offset] blocks Unauthenticated/Subscriber/Customer via Contributor+ or Admin+ capability."""
    if not fn_lines or sink_rel_offset <= 0:
        return False
    limit = min(len(fn_lines), sink_rel_offset + 1)
    in_blk = False
    in_str: str | None = None
    in_php = True
    heredoc_id: str | None = None
    body_opened = False
    brace_depth = 0
    positive_guard_depths: list[int] = []

    for idx0 in range(limit):
        raw_ln = fn_lines[idx0]
        cl, in_blk, in_str, in_php, heredoc_id = _scan_php_structural_line(
            raw_ln, in_blk, in_str, in_php, heredoc_id
        )
        depth_at_line_start = brace_depth

        if body_opened and depth_at_line_start == 1 and ELEVATED_NON_SUB_NEG_CAP_RE.search(raw_ln):
            lookahead = "\n".join(fn_lines[idx0 : min(len(fn_lines), idx0 + 7)])
            if FLOW_TERMINATOR_RE.search(lookahead):
                return True

        if (
            body_opened
            and POSITIVE_ELEVATED_NON_SUB_CAP_RE.search(raw_ln)
            and not ELEVATED_NON_SUB_NEG_CAP_RE.search(raw_ln)
            and "if" in cl
        ):
            positive_guard_depths.append(depth_at_line_start + 1)

        for ch in cl:
            if ch == "{":
                if not body_opened:
                    body_opened = True
                    brace_depth = 1
                else:
                    brace_depth += 1
            elif ch == "}":
                if body_opened:
                    brace_depth = max(0, brace_depth - 1)
                    positive_guard_depths = [d for d in positive_guard_depths if d <= brace_depth]

    return bool(positive_guard_depths)


def extract_callback_info(raw_cb: str) -> tuple[str | None, str | None]:
    """Return (callback_func_name, class_or_var_hint) from PHP callback expressions."""
    s = raw_cb.strip()
    pair_m = re.search(
        r"""(?:array\s*\(|\[)\s*([^,\]\)]+?)\s*,\s*['"]([a-zA-Z0-9_]+)['"]\s*(?:\)|\])""",
        s,
        re.IGNORECASE,
    )
    if pair_m:
        return pair_m.group(2), pair_m.group(1).strip()
    dbl_m = re.search(r"""['"]([a-zA-Z0-9_\\]+)::([a-zA-Z0-9_]+)['"]""", s)
    if dbl_m:
        return dbl_m.group(2), dbl_m.group(1)
    matches = re.findall(r"""['"]([a-zA-Z0-9_]+)['"]""", s)
    if matches:
        return matches[-1], None
    return None, None


def extract_callback_name(raw_cb: str) -> str | None:
    cb, _ = extract_callback_info(raw_cb)
    return cb


def _read_assoc_value(text: str, start_idx: int) -> str:
    """Read PHP array value after '=>' up to top-level ',' or enclosing ')' / ']'."""
    depth = 0
    in_str: str | None = None
    i = start_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
        else:
            if ch in ("'", '"'):
                in_str = ch
            elif ch in ("(", "[", "{"):
                depth += 1
            elif ch in (")", "]", "}"):
                if depth == 0:
                    return text[start_idx:i].strip()
                depth -= 1
            elif ch == "," and depth == 0:
                return text[start_idx:i].strip()
        i += 1
    return text[start_idx:].strip()


def _enclosing_array_slice(text: str, pos: int) -> str:
    """Find the immediate enclosing [...] or array(...) block around pos."""
    depth = 0
    i = pos - 1
    start = 0
    while i >= 0:
        ch = text[i]
        if ch in (")", "]"):
            depth += 1
        elif ch in ("(", "["):
            if depth == 0:
                start = i
                break
            depth -= 1
        i -= 1
    depth = 0
    j = pos
    n = len(text)
    end = n
    while j < n:
        ch = text[j]
        if ch in ("(", "["):
            depth += 1
        elif ch in (")", "]"):
            if depth == 0:
                end = j + 1
                break
            depth -= 1
        j += 1
    return text[start:end]


def _clean_route_expr(expr: str) -> str:
    s = re.sub(r"""['"]\s*\.\s*['"]""", "", expr.strip())
    s = re.sub(r"""\s*\.\s*""", "", s)
    s = s.strip("'\" ")
    return s[:90] if s else "?"


def parse_rest_route_entries(lines: list[str], idx_1based: int) -> list[dict[str, Any]]:
    """Parse all HTTP method handlers from a register_rest_route(...) call starting at idx_1based."""
    chunk = "\n".join(lines[idx_1based - 1 : min(len(lines), idx_1based + 85)])
    m = re.search(r"""\bregister_rest_route\s*\(""", chunk)
    if not m:
        return []
    open_p = m.end() - 1
    inner = _read_php_balanced_call(chunk, open_p)
    top_args = _split_top_level_args(inner)
    if len(top_args) < 2:
        return []
    ns_str = _clean_route_expr(top_args[0])
    rt_str = _clean_route_expr(top_args[1]).lstrip("/")
    base_route = f"{ns_str}/{rt_str}"
    defs_blob = top_args[2] if len(top_args) >= 3 else ""
    if "callback" not in defs_blob:
        pre_chunk = "\n".join(lines[max(0, idx_1based - 30) : idx_1based - 1])
        defs_blob = pre_chunk + "\n" + defs_blob

    entries: list[dict[str, Any]] = []
    for cb_m in re.finditer(r"""(?<!permission_)['"]callback['"]\s*=>\s*""", defs_blob):
        raw_cb = _read_assoc_value(defs_blob, cb_m.end())
        cb_name, cb_hint = extract_callback_info(raw_cb)
        block = _enclosing_array_slice(defs_blob, cb_m.start())
        meth_m = re.search(r"""['"]methods['"]\s*=>\s*""", block)
        meth_raw = _read_assoc_value(block, meth_m.end()) if meth_m else "GET"
        meth_clean = (
            meth_raw.replace("WP_REST_Server::", "")
            .replace("\\WP_REST_Server::", "")
            .strip("'\" ")
        )[:32]
        perm_m = re.search(r"""['"]permission_callback['"]\s*=>\s*""", block)
        if not perm_m:
            perm_m = re.search(r"""['"]permission_callback['"]\s*=>\s*""", defs_blob)
            perm_raw = _read_assoc_value(defs_blob, perm_m.end()) if perm_m else ""
        else:
            perm_raw = _read_assoc_value(block, perm_m.end())

        rest_is_public = False
        perm_cb_name: str | None = None
        perm_cb_hint: str | None = None
        if not perm_raw or "__return_true" in perm_raw:
            rest_is_public = True
        elif "function" in perm_raw and "{" in perm_raw:
            if not STRONG_CAP_RE.search(perm_raw) and not OOP_ELEVATED_CAP_RE.search(perm_raw):
                rest_is_public = True
        else:
            perm_cb_name, perm_cb_hint = extract_callback_info(perm_raw)

        hook_label = f"{meth_clean} {base_route}" if meth_clean and meth_clean != "READABLE" else base_route
        entries.append({
            "hook_name": hook_label,
            "cb_name": cb_name,
            "cb_hint": cb_hint,
            "perm_cb_name": perm_cb_name,
            "perm_cb_hint": perm_cb_hint,
            "perm_raw": perm_raw[:140],
            "rest_is_public": rest_is_public,
        })

    if not entries:
        entries.append({
            "hook_name": base_route,
            "cb_name": None,
            "cb_hint": None,
            "perm_cb_name": None,
            "perm_cb_hint": None,
            "perm_raw": "",
            "rest_is_public": "__return_true" in defs_blob,
        })
    return entries


def is_first_party_file(rel: str) -> bool:
    parts = {p.lower() for p in Path(rel).parts}
    return not bool(parts & VENDOR_SKIP_PARTS)


def parse_wporg_updated_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    s = str(raw).strip()
    for fmt in ("%Y-%m-%d %I:%M%p", "%Y-%m-%d"):
        try:
            cleaned = s.replace(" GMT", "").strip()
            return datetime.strptime(cleaned, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def fetch_wporg_plugin_meta(slug: str, timeout: int = 8) -> dict[str, Any]:
    """Fetch open/closed status, active_installs, and last_updated from WP.org plugins/info/1.2."""
    key = slug.strip().lower()
    if key in _WPORG_CACHE:
        return dict(_WPORG_CACHE[key])

    url = (
        "https://api.wordpress.org/plugins/info/1.2/?action=plugin_information"
        f"&request[slug]={key}"
        "&request[fields][active_installs]=1"
        "&request[fields][last_updated]=1"
        "&request[fields][version]=1"
        "&request[fields][closed]=1"
    )
    try:
        req = urllib.request.Request(url, headers={"User-Agent": SCANNER_USER_AGENT})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        err_msg = f"HTTP {exc.code}"
        closed_flag: bool | None = None
        try:
            body = exc.read().decode("utf-8", errors="replace")
            if "closed" in body.lower() or "not_found" in body.lower():
                closed_flag = True
                err_msg = "closed"
        except Exception:  # noqa: BLE001
            pass
        res_err = {
            "ok": False,
            "closed": closed_flag,
            "active_installs": None,
            "last_updated": None,
            "age_days": None,
            "wporg_version": None,
            "error": err_msg,
        }
        if closed_flag is True:
            _WPORG_CACHE[key] = res_err
        return res_err
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "closed": None,
            "active_installs": None,
            "last_updated": None,
            "age_days": None,
            "wporg_version": None,
            "error": str(exc),
        }

    if not isinstance(data, dict):
        return {
            "ok": False,
            "closed": None,
            "active_installs": None,
            "last_updated": None,
            "age_days": None,
            "wporg_version": None,
            "error": "invalid_json",
        }

    err_str = str(data.get("error") or "").strip()
    is_closed = bool(data.get("closed")) or ("closed" in err_str.lower())
    installs_raw = data.get("active_installs")
    installs = int(installs_raw) if installs_raw is not None else None
    last_upd = data.get("last_updated")
    dt = parse_wporg_updated_dt(last_upd)
    age_days = (datetime.now(timezone.utc) - dt).days if dt else None
    res = {
        "ok": not bool(err_str),
        "closed": is_closed,
        "active_installs": installs,
        "last_updated": last_upd,
        "age_days": age_days,
        "wporg_version": data.get("version"),
        "error": err_str or None,
    }
    _WPORG_CACHE[key] = res
    return dict(res)


def evaluate_repository_scope(
    slug: str,
    wporg_meta: dict[str, Any] | None = None,
    offline: bool = False,
) -> dict[str, Any]:
    """Evaluate repository status (open on WP.org, actively maintained <= 1095d, active_installs)."""
    meta = wporg_meta or {}
    closed = meta.get("closed")
    installs = meta.get("active_installs")
    last_upd = meta.get("last_updated")
    age_days = meta.get("age_days")
    if age_days is None and last_upd:
        dt = parse_wporg_updated_dt(last_upd)
        if dt:
            age_days = (datetime.now(timezone.utc) - dt).days

    in_scope: bool | None
    if offline and not meta:
        status = "OFFLINE_SKIPPED"
        in_scope = None
        reason = "Offline mode (--offline / --no-scope-check); live repository metadata check skipped."
    elif closed is True:
        status = "OUT_OF_SCOPE_CLOSED"
        in_scope = False
        reason = "Plugin is closed on WordPress.org."
    elif age_days is not None and age_days > MAX_ACTIVE_PLUGIN_AGE_DAYS:
        status = "OUT_OF_SCOPE_STALE"
        in_scope = False
        reason = f"Last updated {last_upd} ({age_days}d > {MAX_ACTIVE_PLUGIN_AGE_DAYS}d threshold)."
    elif installs is None:
        status = "UNVERIFIED_METADATA"
        in_scope = None
        reason = "WordPress.org metadata unavailable; verify open status and update freshness window manually."
    elif installs < MIN_STANDARD_INSTALLS:
        status = "LOW_INSTALL_FOOTPRINT"
        in_scope = False
        reason = f"Active installs ({installs}) below standard {MIN_STANDARD_INSTALLS} threshold."
    else:
        status = "IN_SCOPE_ACTIVE"
        in_scope = True
        reason = f"Open and actively maintained ({installs} active installs, updated {last_upd})."

    return {
        "slug": slug,
        "status": status,
        "in_scope": in_scope,
        "active_installs": installs,
        "last_updated": last_upd,
        "age_days": age_days,
        "closed": closed,
        "reason": reason,
    }


def _resolve_local_prev_dir(
    root: Path,
    slug: str,
    prev_dir_override: Path | None = None,
    workspace_dir: Path | None = None,
) -> Path | None:
    ws = workspace_dir or resolve_workspace_dir()
    candidates: list[Path] = []
    if prev_dir_override is not None:
        candidates.append(prev_dir_override)
    # Support sibling prev/<slug> relative to targets/<slug> or examples/targets/<slug>
    if root.parent.name == "targets":
        candidates.append(root.parent.parent / "prev" / slug)
    candidates.append(ws / "prev" / slug)
    candidates.append(REPO_ROOT / "prev" / slug)
    candidates.append(REPO_ROOT / "examples" / "prev" / slug)
    for cand in candidates:
        if cand.is_dir():
            return cand.resolve()
    return None


def compute_prev_version_diff(
    root: Path,
    slug: str,
    prev_ver: str,
    file_lines_cache: dict[str, list[str]],
    file_func_spans: dict[str, list[tuple[int, int, str]]],
    prev_dir_override: Path | None = None,
    offline: bool = False,
    workspace_dir: Path | None = None,
) -> dict[str, Any]:
    """Compare current source against local prev/<slug> or downloads.wordpress.org using SequenceMatcher opcodes."""
    old_files: dict[str, list[str]] = {}
    local_prev_dir = _resolve_local_prev_dir(root, slug, prev_dir_override, workspace_dir=workspace_dir)
    if local_prev_dir is not None:
        for p in sorted(local_prev_dir.rglob("*.php")):
            rel = p.relative_to(local_prev_dir).as_posix()
            if not is_first_party_file(rel):
                continue
            try:
                old_files[rel] = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:  # noqa: BLE001
                continue
    elif offline:
        return {
            "prev_version": prev_ver,
            "status": "offline_prev_not_found",
            "modified_files": [],
            "newly_added_functions_and_hooks": [],
        }
    else:
        url = f"https://downloads.wordpress.org/plugin/{slug}.{prev_ver}.zip"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": SCANNER_USER_AGENT})
            with urllib.request.urlopen(req, timeout=30) as resp:
                zbytes = resp.read()
            zf = zipfile.ZipFile(io.BytesIO(zbytes))
        except Exception as exc:  # noqa: BLE001
            return {
                "prev_version": prev_ver,
                "status": f"download_failed: {exc}",
                "modified_files": [],
                "newly_added_functions_and_hooks": [],
            }

        prefix = f"{slug}/"
        for name in zf.namelist():
            if not name.endswith(".php"):
                continue
            rel = name[len(prefix) :] if name.startswith(prefix) else name
            if not is_first_party_file(rel):
                continue
            try:
                old_files[rel] = zf.read(name).decode("utf-8", errors="replace").splitlines()
            except Exception:  # noqa: BLE001
                continue

    modified_reports: list[dict[str, Any]] = []
    newly_added_surface: list[dict[str, Any]] = []
    new_hook_re = re.compile(r"\b(?:add_action|register_rest_route|add_shortcode|register_ajax_action)\b")

    for rel, new_lines in file_lines_cache.items():
        if not is_first_party_file(rel):
            continue
        spans = file_func_spans.get(rel, [])

        if rel not in old_files:
            file_blob = "\n".join(new_lines)
            has_in = bool(SUPERGLOBAL_RE.search(file_blob))
            has_sk = any(s_re.search(file_blob) for _, s_re in SINK_PATTERNS) or has_unescaped_var_in_echo(file_blob)
            hooks_in_new = [
                f"L{idx}: {ln.strip()[:120]}"
                for idx, ln in enumerate(new_lines, start=1)
                if new_hook_re.search(ln)
            ][:6]
            if hooks_in_new or has_in or has_sk:
                newly_added_surface.append({
                    "kind": "new_php_file",
                    "file": rel,
                    "functions": [fn for _, _, fn in spans[:10]],
                    "hooks_added": hooks_in_new,
                    "has_user_input": has_in,
                    "has_sink": has_sk,
                })
            continue

        old_lines = old_files[rel]
        if old_lines == new_lines:
            continue

        old_fn_names = {m.group(1) for oln in old_lines if "function" in oln for m in FUNC_DEF_RE.finditer(oln)}

        matcher = difflib.SequenceMatcher(None, old_lines, new_lines)
        added_lines: list[tuple[int, str]] = []
        for tag, _i1, _i2, j1, j2 in matcher.get_opcodes():
            if tag in ("insert", "replace"):
                for idx0 in range(j1, j2):
                    s = new_lines[idx0].strip()
                    if len(s) > 3 and not s.startswith(("//", "#", "/*", "*")):
                        added_lines.append((idx0 + 1, s[:150]))

        patched_funcs: list[str] = []
        new_funcs_in_file: list[str] = []
        for s_ln, e_ln, fn_name in spans:
            if fn_name not in old_fn_names:
                new_funcs_in_file.append(fn_name)
                fn_blob = "\n".join(new_lines[max(0, s_ln - 1) : min(len(new_lines), e_ln)])
                has_in = bool(SUPERGLOBAL_RE.search(fn_blob))
                has_sk = any(s_re.search(fn_blob) for _, s_re in SINK_PATTERNS)
                if has_in or has_sk:
                    newly_added_surface.append({
                        "kind": "new_function",
                        "file": rel,
                        "line": s_ln,
                        "function": fn_name,
                        "has_user_input": has_in,
                        "has_sink": has_sk,
                    })

        for ln_no, txt in added_lines:
            if new_hook_re.search(txt):
                newly_added_surface.append({
                    "kind": "new_hook_registration",
                    "file": rel,
                    "line": ln_no,
                    "code": txt,
                    "has_user_input": True,
                    "has_sink": False,
                })
            for s_ln, e_ln, fn_name in spans:
                if s_ln <= ln_no <= e_ln and fn_name not in new_funcs_in_file and fn_name not in patched_funcs:
                    patched_funcs.append(fn_name)

        unpatched_siblings = [
            f"{fn_name} (L{s_ln})"
            for s_ln, _e_ln, fn_name in spans
            if fn_name not in patched_funcs and fn_name not in new_funcs_in_file and fn_name != "__construct"
        ]
        if added_lines:
            modified_reports.append({
                "file": rel,
                "patched_functions": patched_funcs,
                "unpatched_sibling_functions": unpatched_siblings[:15],
                "unpatched_sibling_functions_in_same_file": unpatched_siblings[:15],
                "sample_added_security_lines": [f"L{ln}: {txt}" for ln, txt in added_lines[:10]],
            })

    rel_prev_root: str | None = None
    if local_prev_dir is not None:
        for anchor in ([workspace_dir] if workspace_dir else []) + [REPO_ROOT, Path.cwd()]:
            try:
                rel_prev_root = local_prev_dir.resolve().relative_to(anchor.resolve()).as_posix()
                break
            except ValueError:
                continue
        if rel_prev_root is None:
            rel_prev_root = local_prev_dir.name

    return {
        "prev_version": prev_ver,
        "previous_root": rel_prev_root,
        "status": "ok",
        "total_modified_php_files": len(modified_reports),
        "modified_files": modified_reports[:20],
        "newly_added_functions_and_hooks": newly_added_surface[:30],
    }


def _extract_loop_action_array(lines: list[str], idx_1based: int, file_all_lines: list[str] | None = None) -> list[str]:
    """Scan backwards from a foreach dynamic hook loop (and class properties) to recover concrete action/method names."""
    back_chunk = "\n".join(lines[max(0, idx_1based - 35) : idx_1based])
    fe_m = re.search(r"""foreach\s*\(\s*(\$[a-zA-Z0-9_>-]+)\s+as\b""", back_chunk)
    candidates: list[str] = []
    search_blobs = [back_chunk]
    if fe_m and file_all_lines:
        var_tok = fe_m.group(1).split("->")[-1].lstrip("$")
        if var_tok:
            search_blobs.append("\n".join(file_all_lines[: min(160, len(file_all_lines))]))
    for blob in search_blobs:
        for tok in re.findall(r"""['"]([a-zA-Z0-9_-]{3,60})['"]""", blob):
            clean = tok.replace("-", "_")
            if clean not in candidates and not clean.startswith(("wp_ajax", "wc_ajax", "woocommerce_api")):
                candidates.append(tok)
    return candidates[:40]


class OopGuardIndex:
    """2-Pass cross-file PHP class inheritance and capability-helper guard summary (max 3 hops)."""
    _PHP_KW = {"if", "elseif", "while", "for", "foreach", "switch", "return", "array", "isset", "empty", "unset", "function", "catch", "match"}

    def __init__(self, file_lines: dict[str, list[str]], file_spans: dict[str, list[tuple[int, int, str]]], auth_helpers: str | list[str] | tuple[str, ...] | None = None) -> None:
        self.custom_methods, self.custom_funcs = {}, {}
        for tok in (t.strip().rstrip("()") for ch in ([auth_helpers] if isinstance(auth_helpers, str) else list(auth_helpers or [])) for t in ch.split(",") if t.strip()):
            if "::" in tok:
                c_p, m_p = tok.split("::", 1)
                self.custom_methods[(c_p.lstrip("\\").split("\\")[-1].strip().lower(), m_p.strip().lower())] = f"{c_p.lstrip(chr(92)).strip()}::{m_p.strip()}"
            else:
                self.custom_funcs[tok.lstrip("\\").split("\\")[-1].lower()] = tok
        self.class_parents: dict[str, list[str]] = {}
        self.short_map: dict[str, list[str]] = {}
        self.class_orig, self.file_ns, self.file_uses, self.file_cls_spans, self.guards = {}, {}, {}, {}, {}
        self._build_pass1(file_lines, file_spans)

    @staticmethod
    def _rbac(lbl: str, rel: str, ln: int) -> dict[str, Any]:
        return {"bool": True, "abort": True, "via_kind": "custom_rbac", "label": lbl, "origin_file": rel, "line": ln}

    def _qualify(self, raw_cls: str, rel: str) -> str:
        clean = re.sub(r"(?:^new\s+|::class$|\(\)$)", "", raw_cls.strip()).strip()
        if clean.startswith("\\"):
            return fq if (fq := clean.lstrip("\\").lower()) in self.class_orig else fq.split("\\")[-1]
        seg0, uses, ns = clean.split("\\")[0].lower(), self.file_uses.get(rel, {}), self.file_ns.get(rel, "")
        if seg0 in uses:
            return f"{uses[seg0]}\\{clean.split(chr(92), 1)[1].lower()}" if "\\" in clean else uses[seg0]
        if ns and f"{ns}\\{clean.lower()}" in self.class_orig:
            return f"{ns}\\{clean.lower()}"
        return cands[0] if len(cands := self.short_map.get(clean.split("\\")[-1].lower(), [])) == 1 else clean.split("\\")[-1].lower()

    def lookup(self, cb_name: str | None, cb_hint: str | None, rel: str, line_no: int = 1) -> dict[str, Any] | None:
        if not cb_name:
            return None
        fn_low, hint = cb_name.strip().lower(), (cb_hint or "").strip()
        encl = ([c_k for c_ln, c_k, _ in self.file_cls_spans.get(rel, []) if c_ln <= line_no] or [""])[-1]
        short_hint, start_cls = "", ""
        if hint.lower() == "parent":
            start_cls = (self.class_parents.get(encl) or [""])[0]
        elif hint and hint.lower().lstrip("$") in ("this", "self", "static", "__class__"):
            start_cls = encl
        elif hint:
            tail = hint.split("->")[-1].lstrip("$").strip()
            short_hint = re.sub(r"(?:^new\s+|::class$|\(\)$)", "", tail).lstrip("\\").split("\\")[-1].strip().lower()
            start_cls = self._qualify(tail, rel)
        if start_cls or short_hint:
            frontier, seen = ([start_cls] if start_cls else []), ({start_cls} if start_cls else set())
            for _ in range(4):
                for c_key in frontier:
                    if (lbl := self.custom_methods.get((c_key.split("\\")[-1], fn_low))):
                        return self._rbac(lbl, rel, line_no)
                    if (c_key, fn_low) in self.guards:
                        return self.guards[(c_key, fn_low)]
                if not (frontier := [p for c_k in frontier for p in self.class_parents.get(c_k, []) if p not in seen]):
                    break
                seen.update(frontier)
            return self._rbac(self.custom_methods[(short_hint, fn_low)], rel, line_no) if short_hint and (short_hint, fn_low) in self.custom_methods else None
        return self._rbac(self.custom_funcs[fn_low], rel, line_no) if fn_low in self.custom_funcs else self.guards.get(("", fn_low))

    def eval_body(self, rel: str, s_ln: int, fn_lines: list[str], limit_offset: int | None = None, full_fn: bool = False, default_label: str = "") -> dict[str, Any] | None:
        if not fn_lines:
            return None
        fn_txt = "\n".join(fn_lines)
        allow_var = full_fn and len(fn_lines) <= 65 and bool(OOP_DEFAULT_ADMIN_CAP_LIT_RE.search(fn_txt)) and not OOP_LOW_CAP_CALL_RE.search(fn_txt) and not SUPERGLOBAL_RE.search(fn_txt)
        in_blk, in_str, in_php, hdoc, opened, depth = False, None, True, None, False, 0
        pos_guards, unguarded_true, bool_ret = [], False, None

        def _expr_guard(expr: str, ln_no: int) -> dict[str, Any] | None:
            if OOP_ELEVATED_CAP_RE.search(expr) or (allow_var and re.search(r"\b(?:current_user_can|user_can)\s*\(", expr)):
                return {"bool": True, "abort": False, "via_kind": "cross_file", "label": default_label, "origin_file": rel, "line": ln_no}
            for m in OOP_CALL_SITE_RE.finditer(expr):
                cb, h = (m.group(3), m.group(2) or f"${m.group(1)}") if m.group(3) else ((m.group(5), m.group(4)) if m.group(5) else (m.group(6), None))
                if cb and (h is not None or cb.lower() not in self._PHP_KW) and (g := self.lookup(cb, h, rel, ln_no)):
                    return g
            return None

        for idx0 in range(len(fn_lines) if limit_offset is None else min(len(fn_lines), max(1, limit_offset + 1))):
            ln_no, raw = s_ln + idx0, fn_lines[idx0]
            cl, in_blk, in_str, in_php, hdoc = _scan_php_structural_line(raw, in_blk, in_str, in_php, hdoc)
            cl_rem, raw_ev = (cl.split("{", 1)[1], raw.split("{", 1)[1] if "{" in raw else raw) if (idx0 == 0 and not opened and "{" in cl) else (cl, raw)
            if idx0 == 0 and not opened and "{" in cl:
                opened, depth = True, 1
            d0 = depth
            if opened and in_php and hdoc is None and raw_ev.strip():
                win2 = " ".join(s.strip() for s in ([raw_ev] + fn_lines[idx0 + 1 : min(len(fn_lines), idx0 + 3)]))
                win7 = "\n".join([raw_ev] + fn_lines[idx0 + 1 : min(len(fn_lines), idx0 + 7)])
                is_neg, g_hit = bool(re.search(r"(?:!\s*|false\s*===\s*|is_wp_error\s*\()", win2)), _expr_guard(win2, ln_no)
                if d0 == 1 and "if" in cl_rem and is_neg and g_hit and g_hit["bool"]:
                    if ABORT_TERMINATOR_RE.search(win7) or (not full_fn and FLOW_TERMINATOR_RE.search(win7)):
                        return {**g_hit, "bool": True, "abort": True}
                    if full_fn and re.search(r"\breturn\b", win7):
                        return {**g_hit, "bool": True, "abort": False}
                elif d0 == 1 and "if" not in cl_rem and "?" not in cl_rem and not cl_rem.lstrip().startswith("return") and (g_ln := _expr_guard(raw_ev, ln_no)) and g_ln["abort"]:
                    return g_ln
                elif "if" in cl_rem and not is_neg and g_hit and g_hit["bool"]:
                    pos_guards.append((d0 + 1, g_hit))
                if full_fn and re.search(r"\breturn\b", cl_rem):
                    if re.search(r"\breturn\s+true\b", raw_ev, re.I) and not pos_guards:
                        unguarded_true = True
                    elif (rm := re.search(r"\breturn\s+(.+?);", win2)) and not re.search(r"!\s*\(?\s*(?:current_user_can|user_can|is_super_admin|\$|self::|static::|parent::)", rm.group(1)):
                        parts = [_expr_guard(p, ln_no) for p in re.split(r"\|\||\bor\b", rm.group(1))]
                        if parts and all(p and p["bool"] for p in parts):
                            bool_ret = parts[0]
            for ch in cl_rem:
                if ch in ("{", "}"):
                    opened, depth = (True, 1 if not opened else depth + 1) if ch == "{" else (opened, max(0, depth - 1) if opened else 0)
                    pos_guards = [pg for pg in pos_guards if pg[0] <= depth] if ch == "}" else pos_guards
        return pos_guards[0][1] if (not full_fn and pos_guards) else (bool_ret if (full_fn and bool_ret and not unguarded_true) else None)

    def _build_pass1(self, file_lines: dict[str, list[str]], file_spans: dict[str, list[tuple[int, int, str]]]) -> None:
        raw_parents, methods = [], []
        for rel, lines in file_lines.items():
            if not is_first_party_file(rel):
                continue
            head = "\n".join(lines[:80])
            ns = m.group(1).strip("\\").lower() if (m := re.search(r"(?m)^\s*namespace\s+([a-zA-Z0-9_\\]+)\s*;", head)) else ""
            self.file_ns[rel] = ns
            self.file_uses[rel] = {(um.group(2) or um.group(1).strip("\\").split("\\")[-1]).lower(): um.group(1).strip("\\").lower() for um in re.finditer(r"(?m)^\s*use\s+([a-zA-Z0-9_\\]+)(?:\s+as\s+([a-zA-Z0-9_]+))?\s*;", head)}
            cls_spans: list[tuple[int, str, str]] = []
            for idx, line in enumerate(lines, start=1):
                for cm in (CLASS_DEF_RE.finditer(line) if len(line) <= 2500 else ()):
                    orig_c, fq_c = cm.group(1), (f"{ns}\\{cm.group(1).lower()}" if ns else cm.group(1).lower())
                    self.class_orig[fq_c] = orig_c
                    self.short_map.setdefault(orig_c.lower(), []).append(fq_c)
                    cls_spans.append((idx, fq_c, orig_c))
                    if cm.group(2):
                        raw_parents.append((fq_c, cm.group(2), rel))
            self.file_cls_spans[rel] = cls_spans
            for s_ln, e_ln, fn_name in file_spans.get(rel, []):
                encl = [(c_fq, c_orig) for c_ln, c_fq, c_orig in cls_spans if c_ln <= s_ln]
                methods.append((rel, encl[-1][0] if encl else "", encl[-1][1] if encl else "", fn_name, s_ln, e_ln))
        for fq_c, par_raw, rel in raw_parents:
            self.class_parents.setdefault(fq_c, []).append(self._qualify(par_raw, rel))
        for _ in range(4):
            added = sum(1 for rel, cls_fq, cls_orig, fn_name, s_ln, e_ln in methods if (cls_fq, fn_name.lower()) not in self.guards and (g := self.eval_body(rel, s_ln, file_lines[rel][s_ln - 1 : e_ln], full_fn=True, default_label=f"{cls_orig}::{fn_name}" if cls_orig else fn_name)) and not self.guards.update({(cls_fq, fn_name.lower()): g}))
            if not added:
                break


def scan_tree(
    root: Path,
    diff_prev_ver: str | None = None,
    wporg_meta: dict[str, Any] | None = None,
    fetch_live_scope: bool = True,
    prev_dir_override: Path | None = None,
    workspace_dir: Path | None = None,
    auth_helpers: str | list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    php_files: list[Path] = []
    skip_walk_dirs = {
        "node_modules", ".git", "bower_components", "tests", "test",
        "playwright-report", "freemius", "action-scheduler",
    }
    for p in sorted(root.rglob("*.php")):
        parts = {part.lower() for part in p.parts}
        if parts & skip_walk_dirs:
            continue
        php_files.append(p)

    func_index: dict[str, list[tuple[str, int, str]]] = {}
    span_lookup: dict[tuple[str, int], int] = {}
    file_classes: dict[str, list[str]] = {}
    rest_controller_files: list[tuple[str, str]] = []
    file_func_spans: dict[str, list[tuple[int, int, str]]] = {}
    file_stmts_cache: dict[str, list[tuple[int, str]]] = {}
    file_lines_cache: dict[str, list[str]] = {}
    nonce_sources: list[dict[str, Any]] = []
    do_shortcode_bridges: list[dict[str, Any]] = []
    caller_map: dict[str, list[tuple[str, int, str]]] = {}
    meta_writes: dict[str, list[dict[str, Any]]] = {}
    meta_reads: dict[str, list[dict[str, Any]]] = {}

    def _normalize_nonce_action_keys(raw_expr: str, ctx_file: str) -> list[str]:
        expr = raw_expr.strip()
        lit_m = re.match(r"""^['"]([^'"]+)['"]$""", expr)
        if lit_m:
            return [lit_m.group(1)]
        cm = NONCE_CONST_TOKEN_RE.match(expr)
        if not cm:
            return []
        scope_tok, const_name, global_const = cm.group(1), cm.group(2), cm.group(3)
        if global_const:
            return [global_const]
        keys_out: list[str] = []
        if scope_tok in ("self", "static"):
            f_classes = file_classes.get(ctx_file, [])
            if f_classes:
                for fc in f_classes:
                    keys_out.append(f"{fc}::{const_name}")
            else:
                keys_out.append(f"{ctx_file}::{const_name}")
            keys_out.append(f"{ctx_file}::{scope_tok}::{const_name}")
        elif scope_tok:
            short_cls = scope_tok.lstrip("\\").split("\\")[-1].lower()
            keys_out.append(f"{short_cls}::{const_name}")
        return list(dict.fromkeys(keys_out))

    for fpath in php_files:
        rel = rel_posix(fpath, root)
        try:
            text = fpath.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        file_lines_cache[rel] = lines

        spans = _compute_php_func_spans(lines)
        file_func_spans[rel] = spans
        for s_ln, e_ln, fn_name in spans:
            sig = lines[s_ln - 1].strip()[:160] if s_ln <= len(lines) else fn_name
            func_index.setdefault(fn_name, []).append((rel, s_ln, sig))
            span_lookup[(rel, s_ln)] = e_ln

        cls_names: list[str] = []
        for line in lines:
            if len(line) > 2500:
                continue
            for cm_cls in CLASS_DEF_RE.finditer(line):
                cname_orig = cm_cls.group(1)
                cls_names.append(cname_orig.lower())
                parent_cls = (cm_cls.group(2) or "").lower()
                if "rest_controller" in parent_cls or "rest_posts_controller" in parent_cls:
                    rest_controller_files.append((rel, cname_orig))
        if cls_names:
            file_classes[rel] = cls_names

        if is_first_party_file(rel):
            folded_stmts = _build_logical_statements(lines)
            file_stmts_cache[rel] = folded_stmts
            for st_ln, stmt in folded_stmts:
                orig_code = lines[st_ln - 1].strip()[:160] if st_ln <= len(lines) else stmt[:160]
                for nm in NONCE_CREATE_RE.finditer(stmt):
                    fn_n = nm.group(1)
                    inner_n = _read_php_balanced_call(stmt, nm.end() - 1)
                    n_args = _split_top_level_args(inner_n)
                    if fn_n == "wp_nonce_url":
                        raw_act = n_args[1].strip() if len(n_args) >= 2 else "'-1'"
                    else:
                        raw_act = n_args[0].strip() if n_args else "'-1'"
                    act_keys = _normalize_nonce_action_keys(raw_act, rel)
                    nonce_sources.append({
                        "fn": fn_n,
                        "action_arg": raw_act[:80],
                        "action_keys": act_keys,
                        "file": rel,
                        "line": st_ln,
                        "code": orig_code,
                    })
                for dsm in DO_SHORTCODE_RE.finditer(stmt):
                    do_shortcode_bridges.append({
                        "file": rel,
                        "line": st_ln,
                        "arg": (dsm.group(1) or dsm.group(2) or "").strip()[:80],
                        "code": orig_code,
                    })
                for mw in META_OPT_WRITE_RE.finditer(stmt):
                    fn_w = mw.group(1) or mw.group(4)
                    key_w = mw.group(2) or mw.group(5)
                    val_w = (mw.group(3) or mw.group(6) or "").strip()
                    if key_w and not re.match(r"^(?:absint|intval|\(int\)|true|false|[0-9]+|['\"][a-zA-Z0-9_-]*['\"])$", val_w):
                        meta_writes.setdefault(key_w, []).append({
                            "fn": fn_w,
                            "file": rel,
                            "line": st_ln,
                            "code": orig_code,
                        })
                for mr in META_OPT_READ_RE.finditer(stmt):
                    fn_r = mr.group(1) or mr.group(3)
                    key_r = mr.group(2) or mr.group(4)
                    if key_r:
                        meta_reads.setdefault(key_r, []).append({
                            "fn": fn_r,
                            "file": rel,
                            "line": st_ln,
                            "code": orig_code,
                        })

    oop_guards = OopGuardIndex(file_lines_cache, file_func_spans, auth_helpers=auth_helpers)

    def resolve_callback_def(
        reg_file: str,
        cb_name: str | None,
        cb_hint: str | None = None,
        prefer_public: bool = False,
    ) -> tuple[str, int, str] | None:
        if not cb_name:
            return None
        defs = func_index.get(cb_name, [])
        if not defs:
            return None
        if not cb_hint or any(k in cb_hint.lower() for k in ("this", "self", "static", "__class__")):
            for d in defs:
                if d[0] == reg_file:
                    return d
        if cb_hint:
            tok = re.sub(r"[^a-zA-Z0-9_]", " ", cb_hint).strip().split()
            hint_toks = [
                t.lower().lstrip("$")
                for t in tok
                if len(t) >= 3 and t.lower() not in ("this", "self", "static", "class", "new", "get_instance", "instance")
            ]
            if hint_toks:
                for d in defs:
                    d_cls = " ".join(file_classes.get(d[0], []))
                    d_path = d[0].lower()
                    if any(ht in d_cls or ht in d_path for ht in hint_toks):
                        return d
        for d in defs:
            if d[0] == reg_file:
                return d
        if prefer_public and len(defs) > 1:
            non_admin = [d for d in defs if "/admin/" not in ("/" + d[0].lower())]
            if non_admin:
                return non_admin[0]
        return defs[0]

    def enclosing_func(rel: str, line_no: int) -> str:
        for s_ln, e_ln, fn_name in file_func_spans.get(rel, []):
            if s_ln <= line_no <= e_ln:
                return fn_name
        return "<top_level>"

    def enclosing_span(rel: str, line_no: int) -> tuple[int, int, str]:
        for s_ln, e_ln, fn_name in file_func_spans.get(rel, []):
            if s_ln <= line_no <= e_ln:
                return (s_ln, e_ln, fn_name)
        return (max(1, line_no - 20), line_no + 60, "<top_level>")

    second_order_bridges: list[dict[str, Any]] = []
    for key, writes in meta_writes.items():
        reads = meta_reads.get(key, [])
        if not reads:
            continue
        interesting_readers: list[dict[str, Any]] = []
        for rd in reads[:8]:
            r_file = rd["file"]
            r_line = rd["line"]
            _s_ln, e_ln, r_fn = enclosing_span(r_file, r_line)
            r_lines = file_lines_cache.get(r_file, [])
            r_stmts = _build_logical_statements(r_lines, r_line, e_ln)
            sinks_after_read: list[str] = []
            for actual_ln, st_txt in r_stmts:
                for s_type, s_re in SINK_PATTERNS:
                    if s_re.search(st_txt):
                        sinks_after_read.append(f"{s_type}@L{actual_ln}")
                if has_unescaped_var_in_echo(st_txt):
                    sinks_after_read.append(f"raw_echo@L{actual_ln}")
                if DO_SHORTCODE_RE.search(st_txt):
                    sinks_after_read.append(f"do_shortcode@L{actual_ln}")
            if sinks_after_read:
                interesting_readers.append({
                    "reader_func": r_fn,
                    "file": r_file,
                    "line": r_line,
                    "sinks_in_reader": sinks_after_read[:5],
                    "code": rd["code"],
                })
        if interesting_readers:
            second_order_bridges.append({
                "key": key,
                "writers": writes[:4],
                "readers_with_sinks": interesting_readers[:4],
            })

    for rel, lines in file_lines_cache.items():
        if not is_first_party_file(rel):
            continue
        for idx, line in enumerate(lines, start=1):
            if len(line) > 2500:
                continue
            seen_on_line: set[str] = set()
            for cm in callee_re.finditer(line):
                seen_on_line.add(cm.group(1))
            for pm in plain_func_call_re.finditer(line):
                fn_cand = pm.group(1)
                if fn_cand in func_index:
                    seen_on_line.add(fn_cand)
            for cname in seen_on_line:
                if cname in IGN_CALLEES:
                    continue
                caller_fn = enclosing_func(rel, idx)
                if caller_fn != cname:
                    lst = caller_map.setdefault(cname, [])
                    if len(lst) < 15:
                        lst.append((rel, idx, caller_fn))

    admin_menu_render_callbacks: set[tuple[str, str]] = set()
    non_menu_hooked_callbacks: set[tuple[str, str]] = set()
    non_menu_hook_re = re.compile(
        r"\b(?:add_action|add_filter|add_shortcode|register_rest_route|register_rest_field|register_ajax_action|register_block_type(?:_from_metadata)?)\b"
    )
    for rel, lines in file_lines_cache.items():
        if not is_first_party_file(rel):
            continue
        for idx, line in enumerate(lines, start=1):
            if len(line) > 2500:
                continue
            mm = ADMIN_MENU_REG_RE.search(line)
            if mm:
                fn_kind = mm.group(1)
                m_chunk = "\n".join(lines[idx - 1 : min(len(lines), idx + 20)])
                m_call = ADMIN_MENU_REG_RE.search(m_chunk)
                if m_call:
                    m_inner = _read_php_balanced_call(m_chunk, m_call.end() - 1)
                    m_args = _split_top_level_args(m_inner)
                    cap_i, cb_i = (3, 5) if fn_kind == "add_submenu_page" else (2, 4)
                    if len(m_args) > cb_i and ADMIN_MENU_CAP_ARG_RE.search(m_args[cap_i]):
                        m_cb, m_hint = extract_callback_info(m_args[cb_i])
                        if m_cb:
                            m_def = resolve_callback_def(rel, m_cb, cb_hint=m_hint)
                            if m_def:
                                admin_menu_render_callbacks.add((m_def[0], m_cb))
            if non_menu_hook_re.search(line) and "admin_menu" not in line and "network_admin_menu" not in line:
                h_win = " ".join(s.strip() for s in lines[idx - 1 : min(len(lines), idx + 5)])
                if "admin_menu" not in h_win and "network_admin_menu" not in h_win:
                    h_cb, h_hint = extract_callback_info(h_win)
                    if h_cb:
                        h_def = resolve_callback_def(rel, h_cb, cb_hint=h_hint)
                        if h_def:
                            non_menu_hooked_callbacks.add((h_def[0], h_cb))

    hard_sink_hotspots: list[dict[str, Any]] = []
    for rel, lines in file_lines_cache.items():
        if not is_first_party_file(rel):
            continue
        folded_stmts = file_stmts_cache.get(rel) or _build_logical_statements(lines)
        for st_ln, stmt in folded_stmts:
            stmt_clean = WPDB_SAFE_PROP_RE.sub("WPDB_TBL", stmt)
            matched_cat: str | None = None

            for hs_type, hs_re in HARD_SINK_GLOBAL_PATTERNS:
                if hs_type == "AUDIT_SQLI_INTERPOLATED":
                    if "$wpdb" not in stmt and "esc_sql" not in stmt and "ORDER BY" not in stmt.upper():
                        continue
                    if hs_re.search(stmt_clean):
                        matched_cat = hs_type
                        break
                else:
                    if hs_re.search(stmt):
                        matched_cat = hs_type
                        break

            if matched_cat is None and ECHO_UNTRUSTED_HINT_RE.search(stmt) and has_unescaped_var_in_echo(stmt):
                matched_cat = "AUDIT_UNAUTH_REFLECTED_OR_STORED_XSS"

            if not matched_cat:
                continue

            s_span, e_span, encl = enclosing_span(rel, st_ln)
            if (
                encl != "<top_level>"
                and (rel, encl) in admin_menu_render_callbacks
                and (rel, encl) not in non_menu_hooked_callbacks
            ):
                continue
            func_defs = [d for d in func_index.get(encl, []) if d[0] == rel and d[1] == s_span]
            if not func_defs:
                func_defs = [d for d in func_index.get(encl, []) if d[0] == rel]
            f_start = func_defs[0][1] if func_defs else s_span

            if encl != "<top_level>":
                fn_slice = lines[max(0, f_start - 1) : min(len(lines), e_span)]
                if _has_top_level_terminating_admin_guard(fn_slice, st_ln - f_start):
                    continue
                if oop_guards.eval_body(rel, f_start, fn_slice, limit_offset=st_ln - f_start, full_fn=False):
                    continue

            if matched_cat == "AUDIT_PROTECTED_POST_EXCERPT_OR_RESTRICTION_LEAK":
                full_fn_window = "\n".join(lines[max(0, f_start - 1) : min(len(lines), e_span)])
                if (
                    "post_password_required" in full_fn_window
                    or "edit_post" in full_fn_window
                    or "/admin/" in ("/" + rel.lower())
                ):
                    continue

            early_window = "\n".join(lines[max(0, f_start - 1) : min(len(lines), st_ln)])
            has_direct_input = bool(
                SUPERGLOBAL_RE.search(early_window)
                or SUPERGLOBAL_RE.search(stmt)
                or matched_cat in (
                    "AUDIT_CONDITIONAL_NONCE_OR_WEAK_AUTH",
                    "AUDIT_POST_RENDER_SHORTCODE_OR_DECODE_XSS",
                    "AUDIT_DYNAMIC_TAG_OR_SHORTCODE_XSS",
                )
            )
            callers_1hop = caller_map.get(encl, [])[:5]
            reverse_chain = []
            for c_file, c_line, c_fn in callers_1hop:
                callers_2hop = caller_map.get(c_fn, [])[:3]
                hop2_str = [f"{h2[2]}@{h2[0]}:{h2[1]}" for h2 in callers_2hop]
                reverse_chain.append({
                    "caller_func": c_fn,
                    "file": c_file,
                    "line": c_line,
                    "called_by": hop2_str,
                })
            orig_line = lines[st_ln - 1].strip() if st_ln <= len(lines) else stmt
            hard_sink_hotspots.append({
                "hotspot_id": "HS-000",
                "category": matched_cat,
                "direct_input": has_direct_input,
                "file": rel,
                "line": st_ln,
                "enclosing_function": encl,
                "function_start_line": f_start,
                "code": (orig_line or stmt)[:160],
                "reverse_callers": reverse_chain,
                "recommended_skills": HS_SKILL_MAP.get(matched_cat, ["skills/chain-builder/SKILL.md"]),
            })

    JS_DOM_SINK_RE = re.compile(
        r"""(?:jQuery|\$)\s*\(\s*(?:String\s*\(\s*)?(?:jQuery|\$)\s*\([^)]+\)\s*\.\s*(?:data|attr)\s*\("""
        r"""|(?:\.innerHTML|\.outerHTML)\s*\+?=\s*(?![\s'"]*['"]\s*[;,\)])"""
        r"""|\binsertAdjacentHTML\s*\("""
        r"""|\b(?:tippy|tooltipster)\s*\([^)]*(?:allowHTML|contentAsHTML)\s*:\s*(?:true|!0|1)"""
        r"""|\.\s*(?:tooltip|popover)\s*\(\s*\{[^}]*\bhtml\s*:\s*(?:true|!0|1)""",
        re.IGNORECASE,
    )
    JS_TAINT_SOURCE_RE = re.compile(
        r"""(?:\bdataset\b|\bgetAttribute\s*\(\s*['"]data-|\.\s*(?:data|attr)\s*\(\s*['"](?:data-|tooltip|tippy|title|caption|content|target|msg|html)|\blocation\s*\.\s*(?:search|hash|href)\b|\bURLSearchParams\b|\bdecodeURIComponent\s*\()""",
        re.IGNORECASE,
    )
    js_dom_hotspots_count = 0
    for jp in sorted(root.rglob("*.js")):
        jrel = rel_posix(jp, root)
        if not is_first_party_file(jrel):
            continue
        jlow = jrel.lower()
        if jlow.endswith(".min.js") or "/admin/" in ("/" + jlow) or "/backend/" in ("/" + jlow):
            continue
        try:
            if jp.stat().st_size > 260_000:
                continue
            jlines = jp.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for jidx, jline in enumerate(jlines, start=1):
            if len(jline) > 1200:
                continue
            jstrip = jline.strip()
            if not jstrip or jstrip.startswith(("//", "/*", "*")):
                continue
            if JS_DOM_SINK_RE.search(jstrip):
                jwin = "\n".join(jlines[max(0, jidx - 8) : min(len(jlines), jidx + 6)])
                has_js_src = bool(JS_TAINT_SOURCE_RE.search(jwin))
                if has_js_src or "jQuery(" in jstrip or "$(" in jstrip or "allowHTML" in jstrip or "contentAsHTML" in jstrip:
                    js_dom_hotspots_count += 1
                    hard_sink_hotspots.append({
                        "hotspot_id": "HS-000",
                        "category": "AUDIT_JS_DOM_OR_TOOLTIP_XSS",
                        "direct_input": has_js_src,
                        "file": jrel,
                        "line": jidx,
                        "enclosing_function": "<js_frontend>",
                        "function_start_line": max(1, jidx - 8),
                        "code": jstrip[:160],
                        "reverse_callers": [],
                        "recommended_skills": HS_SKILL_MAP["AUDIT_JS_DOM_OR_TOOLTIP_XSS"],
                    })
                    if js_dom_hotspots_count >= 25:
                        break
        if js_dom_hotspots_count >= 25:
            break

    TPL_RAW_RE = re.compile(r"(\|\s*raw\b|\{\{\{[^}]+\}\}\}|\{\{&[^}]+\}\})")
    for ext in ("*.twig", "*.mustache", "*.hbs"):
        for tp in sorted(root.rglob(ext)):
            trel = rel_posix(tp, root)
            if not is_first_party_file(trel):
                continue
            try:
                tlines = tp.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            for tidx, tline in enumerate(tlines, start=1):
                if TPL_RAW_RE.search(tline):
                    hard_sink_hotspots.append({
                        "hotspot_id": "HS-000",
                        "category": "AUDIT_TEMPLATE_MULTISOURCE_RAW_XSS",
                        "direct_input": False,
                        "file": trel,
                        "line": tidx,
                        "enclosing_function": "<template>",
                        "function_start_line": max(1, tidx - 10),
                        "code": tline.strip()[:160],
                        "reverse_callers": [],
                        "recommended_skills": HS_SKILL_MAP["AUDIT_TEMPLATE_MULTISOURCE_RAW_XSS"],
                    })

    frontend_hooked_funcs: set[str] = set()
    subscriber_admin_enqueue_funcs: set[str] = set()
    hook_trigger_re = re.compile(
        r"\b(?:add_action|add_filter|add_shortcode|register_rest_route|register_rest_field|register_ajax_action|register_block_type(?:_from_metadata)?)\b"
    )
    for rel, lines in file_lines_cache.items():
        if not is_first_party_file(rel):
            continue
        for idx, line in enumerate(lines, start=1):
            if len(line) > 2500 or not hook_trigger_re.search(line):
                continue
            win = " ".join(s.strip() for s in lines[idx - 1 : min(len(lines), idx + 5)])
            if any(fk in win for fk in ("wp_enqueue_scripts", "wp_footer", "wp_head", "add_shortcode", "register_block_type", "the_content", "wp_ajax_nopriv_", "wc_ajax_")):
                cb_f = extract_callback_name(win)
                if cb_f:
                    frontend_hooked_funcs.add(cb_f)
            if "admin_enqueue_scripts" in win:
                cb_f = extract_callback_name(win)
                if cb_f:
                    subscriber_admin_enqueue_funcs.add(cb_f)

    obtainable_nonces: dict[str, dict[str, Any]] = {}
    for ns in nonce_sources:
        nfile = ns["file"]
        nline = ns["line"]
        s_sp, e_sp, nfn = enclosing_span(nfile, nline)
        nlines = file_lines_cache.get(nfile, [])
        fn_txt = "\n".join(nlines[max(0, s_sp - 1) : min(len(nlines), e_sp)])
        in_admin_dir = "/admin/" in ("/" + nfile.lower()) or nfile.lower().startswith("admin/")
        has_cap_or_screen_guard = bool(
            STRONG_CAP_RE.search(fn_txt)
            or "get_current_screen" in fn_txt
            or "hook_suffix" in fn_txt
            or "$_GET['page']" in fn_txt
            or '$_GET["page"]' in fn_txt
        )
        is_front = (
            not in_admin_dir
            or nfn in frontend_hooked_funcs
            or (nfn in subscriber_admin_enqueue_funcs and not has_cap_or_screen_guard)
        )
        ns["frontend_obtainable"] = is_front
        for akey in ns.get("action_keys") or []:
            if is_front and akey and akey not in obtainable_nonces:
                obtainable_nonces[akey] = ns
        ns.pop("action_keys", None)

    if wporg_meta is None and fetch_live_scope:
        wporg_meta = fetch_wporg_plugin_meta(root.name)

    raw_hooks: list[dict[str, Any]] = []
    seen_hook_keys: set[tuple[str, str, str | None]] = set()
    ep_counter = 0

    all_hook_sites: list[tuple[str, int, str, list[tuple[str, str, str | None, str | None, str | None, str | None, str, bool]]]] = []

    for rel, lines in file_lines_cache.items():
        if not is_first_party_file(rel):
            continue
        for idx, line in enumerate(lines, start=1):
            if len(line) > 2500 or not hook_trigger_re.search(line):
                continue

            parsed_specs: list[tuple[str, str, str | None, str | None, str | None, str | None, str, bool]] = []
            if "register_rest_route" in line:
                for re_ent in parse_rest_route_entries(lines, idx):
                    parsed_specs.append((
                        "rest_route",
                        re_ent["hook_name"],
                        re_ent["cb_name"],
                        re_ent["cb_hint"],
                        re_ent["perm_cb_name"],
                        re_ent.get("perm_cb_hint"),
                        re_ent.get("perm_raw", ""),
                        bool(re_ent["rest_is_public"]),
                    ))
            elif "register_rest_field" in line:
                rf_stmt = "\n".join(lines[idx - 1 : min(len(lines), idx + 25)])
                rf_args = _split_top_level_args(_read_php_balanced_call(rf_stmt, rf_stmt.find("("))) if "(" in rf_stmt else []
                rf_name = _clean_route_expr(rf_args[1]) if len(rf_args) >= 2 else "field"
                gcb_m = re.search(r"""['"]get_callback['"]\s*=>\s*""", rf_stmt)
                ucb_m = re.search(r"""['"]update_callback['"]\s*=>\s*""", rf_stmt)
                has_edit_only_ctx = bool(re.search(r"""['"]context['"]\s*=>\s*(?:\[\s*['"]edit['"]\s*\]|array\s*\(\s*['"]edit['"]\s*\))""", rf_stmt))
                if gcb_m:
                    g_cb, g_hint = extract_callback_info(_read_assoc_value(rf_stmt, gcb_m.end()))
                    parsed_specs.append(("rest_route", f"rest_field_get:{rf_name}", g_cb, g_hint, None, None, "", not has_edit_only_ctx))
                if ucb_m:
                    u_cb, u_hint = extract_callback_info(_read_assoc_value(rf_stmt, ucb_m.end()))
                    parsed_specs.append(("rest_route", f"rest_field_update:{rf_name}", u_cb, u_hint, None, None, "", True))
            elif "register_block_type" in line:
                blk_stmt = "\n".join(lines[idx - 1 : min(len(lines), idx + 35)])
                rcb_m = re.search(r"""['"]render_callback['"]\s*=>\s*""", blk_stmt)
                if rcb_m:
                    rcb_raw = _read_assoc_value(blk_stmt, rcb_m.end())
                    b_cb, b_hint = extract_callback_info(rcb_raw)
                    bn_m = re.search(r"""register_block_type(?:_from_metadata)?\s*\(\s*(['"][^'"]+['"]|\$[a-zA-Z0-9_>-]+)""", blk_stmt)
                    b_name = bn_m.group(1).strip("'\" ") if bn_m else "block"
                    parsed_specs.append(("shortcode", f"block:{b_name}", b_cb, b_hint, None, None, "", False))

            window_6line = " ".join(s.strip() for s in lines[idx - 1 : min(len(lines), idx + 6)])
            for kind, regex in HOOK_PATTERNS + DYNAMIC_HOOK_PATTERNS:
                m = regex.search(window_6line)
                if not m:
                    continue
                if kind.startswith("dynamic_"):
                    dyn_expr = (m.group(1) or m.group(2) or "").strip()
                    raw_cb_expr = m.group(3)
                    cb_name, cb_hint = extract_callback_info(raw_cb_expr)
                    unrolled_any = False
                    loop_tokens = _extract_loop_action_array(lines, idx, lines)
                    base_kind = kind.replace("dynamic_", "")
                    prefix_m = re.search(r"""['"]((?:wp_ajax_(?:nopriv_)?|wc_ajax_|woocommerce_api_)[a-zA-Z0-9_-]*)['"]""", window_6line)
                    hook_prefix = prefix_m.group(1) if prefix_m else ("wp_ajax_nopriv_" if "nopriv" in kind else "wp_ajax_")
                    for tok in loop_tokens:
                        cand_methods = [tok, tok.replace("-", "_"), f"ajax_{tok.replace('-', '_')}", f"handle_{tok.replace('-', '_')}"]
                        if cb_name and cb_name in func_index:
                            cand_methods.insert(0, cb_name)
                        for cmeth in cand_methods:
                            if cmeth in func_index:
                                parsed_specs.append((base_kind, f"{hook_prefix}{tok}", cmeth, cb_hint or "$this", None, None, "", False))
                                unrolled_any = True
                                break
                    if not unrolled_any:
                        if not cb_name:
                            cb_name = re.sub(r"[^a-zA-Z0-9_]", "", dyn_expr) or None
                        parsed_specs.append((kind, f"DYNAMIC({dyn_expr[:50]})", cb_name, cb_hint, None, None, "", False))
                else:
                    hook_name = m.group(1)
                    cb_name, cb_hint = extract_callback_info(m.group(2))
                    parsed_specs.append((kind, hook_name, cb_name, cb_hint, None, None, "", False))

            if parsed_specs:
                all_hook_sites.append((rel, idx, line.strip()[:160], parsed_specs))

    rest_crud_map = [
        ("GET", "get_items", "get_items_permissions_check"),
        ("GET_ITEM", "get_item", "get_item_permissions_check"),
        ("POST", "create_item", "create_item_permissions_check"),
        ("PUT", "update_item", "update_item_permissions_check"),
        ("DELETE", "delete_item", "delete_item_permissions_check"),
    ]
    for rc_file, rc_cls in rest_controller_files:
        if not is_first_party_file(rc_file):
            continue
        rc_lines = file_lines_cache.get(rc_file, [])
        file_funcs = {fn: s_ln for s_ln, _e_ln, fn in file_func_spans.get(rc_file, [])}
        c_specs: list[tuple[str, str, str | None, str | None, str | None, str | None, str, bool]] = []
        for verb, m_fn, p_fn in rest_crud_map:
            if m_fn in file_funcs:
                has_p_fn = p_fn in file_funcs or oop_guards.lookup(p_fn, rc_cls, rc_file, 1) is not None
                p_cb = p_fn if has_p_fn else None
                c_specs.append(("rest_route", f"{verb} {rc_cls}::{m_fn}", m_fn, rc_cls, p_cb, rc_cls if p_cb else None, "", p_cb is None))
        if c_specs:
            ln_cls = file_funcs.get("register_routes", 1)
            code_cls = rc_lines[ln_cls - 1].strip()[:160] if ln_cls <= len(rc_lines) else f"class {rc_cls}"
            all_hook_sites.append((rc_file, ln_cls, code_cls, c_specs))

    for rel, idx, reg_code, parsed_specs in all_hook_sites:
        for kind, hook_name, cb_name, cb_hint, perm_cb_name, perm_cb_hint, perm_raw, rest_is_public in parsed_specs:
            dedup_key = (rel, hook_name, cb_name)
            if dedup_key in seen_hook_keys:
                continue
            seen_hook_keys.add(dedup_key)

            ep_counter += 1
            ep_id = f"CAND-{ep_counter:03d}"

            prefer_pub = rest_is_public or kind in (
                "ajax_nopriv", "wc_ajax", "admin_post_nopriv", "wc_api",
                "dynamic_ajax_nopriv", "dynamic_wc_ajax", "dynamic_wc_api",
                "rest_route", "shortcode", "elementor_ajax",
            )
            chosen_def = resolve_callback_def(rel, cb_name, cb_hint=cb_hint, prefer_public=prefer_pub)

            handler_info = None
            params_found: list[dict[str, Any]] = []
            auth_found: list[dict[str, Any]] = []
            sinks_found: list[dict[str, Any]] = []
            unslash_found: list[dict[str, Any]] = []
            has_strong_cap = False
            has_contrib_cap = False
            has_early_admin_cap = False
            guard_resolved_via: str | None = None
            verified_nonce_actions: list[str] = []

            def _record_verified_nonce(m_obj: re.Match[str], src_file: str) -> None:
                lit_v = m_obj.group(1) or m_obj.group(3)
                const_v = m_obj.group(2) or m_obj.group(4)
                if lit_v:
                    verified_nonce_actions.append(lit_v)
                elif const_v:
                    for k_n in _normalize_nonce_action_keys(const_v, src_file):
                        verified_nonce_actions.append(k_n)

            if kind == "rest_route":
                if perm_cb_name and not rest_is_public:
                    oop_perm = oop_guards.lookup(perm_cb_name, perm_cb_hint, rel, idx)
                    if oop_perm and oop_perm["bool"]:
                        has_strong_cap = True
                        has_early_admin_cap = True
                        if oop_perm["via_kind"] == "custom_rbac" or oop_perm["origin_file"] != rel:
                            guard_resolved_via = f"{oop_perm['via_kind']}:{oop_perm['label']}"
                        auth_found.append({
                            "file": oop_perm["origin_file"],
                            "line": oop_perm["line"],
                            "code": f"[perm_cb {oop_perm['label']}] resolved via 2-pass guard summary",
                        })
                    else:
                        p_def = resolve_callback_def(rel, perm_cb_name, cb_hint=perm_cb_hint, prefer_public=False)
                        if p_def:
                            p_file, p_line, _ = p_def
                            p_lines = file_lines_cache.get(p_file, [])
                            p_end = min(len(p_lines), span_lookup.get((p_file, p_line), p_line + 80), p_line + 200)
                            p_stmts = _build_logical_statements(p_lines, p_line, p_end)
                            perm_has_strong = False
                            perm_has_contrib = False
                            for p_ln, p_st in p_stmts:
                                p_orig = p_lines[p_ln - 1].strip()[:140] if p_ln <= len(p_lines) else p_st[:140]
                                if AUTH_CHECK_RE.search(p_st):
                                    auth_found.append({"file": p_file, "line": p_ln, "code": f"[perm_cb {perm_cb_name}()] {p_orig}"})
                                if STRONG_CAP_RE.search(p_st) or OOP_ELEVATED_CAP_RE.search(p_st):
                                    perm_has_strong = True
                                    has_strong_cap = True
                                elif CONTRIBUTOR_CAP_RE.search(p_st):
                                    perm_has_contrib = True
                                    has_contrib_cap = True
                                if POSITIVE_ADMIN_CAP_RE.search(p_st) or ADMIN_CAP_RE.search(p_st) or OOP_ELEVATED_CAP_RE.search(p_st):
                                    has_early_admin_cap = True
                                for nm_v in NONCE_VERIFY_EXTRACT_RE.finditer(p_st):
                                    _record_verified_nonce(nm_v, p_file)
                            if not perm_has_strong and not perm_has_contrib:
                                rest_is_public = True
                elif perm_raw and "function" in perm_raw and "{" in perm_raw:
                    if OOP_ELEVATED_CAP_RE.search(perm_raw) or STRONG_CAP_RE.search(perm_raw):
                        rest_is_public = False
                        has_strong_cap = True
                        has_early_admin_cap = True
                    else:
                        clos_guard = oop_guards.eval_body(rel, idx, perm_raw.splitlines(), full_fn=True, default_label="closure")
                        if clos_guard and clos_guard["bool"]:
                            rest_is_public = False
                            has_strong_cap = True
                            has_early_admin_cap = True
                            guard_resolved_via = f"{clos_guard['via_kind']}:{clos_guard['label']}"

            if chosen_def:
                h_file, h_line, h_sig = chosen_def
                h_lines = file_lines_cache.get(h_file, [])
                exact_end = span_lookup.get((h_file, h_line), min(len(h_lines), h_line + 175))
                end_scan = min(len(h_lines), exact_end, h_line + 450)
                handler_info = {
                    "function": cb_name,
                    "file": h_file,
                    "line": h_line,
                    "code": h_sig,
                    "suggested_read_range": [max(1, h_line - 5), end_scan],
                }
                callees_seen: list[str] = []
                h_stmts = _build_logical_statements(h_lines, h_line, end_scan)
                fn_slice_h = h_lines[h_line - 1 : end_scan]

                for st_ln, st_txt in h_stmts:
                    b_orig = h_lines[st_ln - 1].strip()[:160] if st_ln <= len(h_lines) else st_txt[:160]
                    if SUPERGLOBAL_RE.search(st_txt):
                        params_found.append({"file": h_file, "line": st_ln, "code": b_orig})
                    if UNSLASH_RE.search(st_txt):
                        unslash_found.append({"file": h_file, "line": st_ln, "code": b_orig})
                    if AUTH_CHECK_RE.search(st_txt):
                        auth_found.append({"file": h_file, "line": st_ln, "code": b_orig})
                    if STRONG_CAP_RE.search(st_txt):
                        has_strong_cap = True
                    elif CONTRIBUTOR_CAP_RE.search(st_txt):
                        has_contrib_cap = True
                    for nm_v in NONCE_VERIFY_EXTRACT_RE.finditer(st_txt):
                        _record_verified_nonce(nm_v, h_file)

                    for sink_type, sink_re in SINK_PATTERNS:
                        if sink_re.search(st_txt):
                            sinks_found.append({
                                "type": sink_type,
                                "file": h_file,
                                "line": st_ln,
                                "code": b_orig,
                            })
                    if has_unescaped_var_in_echo(st_txt) and not any(s["line"] == st_ln and s["type"] == "xss_echo" for s in sinks_found):
                        sinks_found.append({
                            "type": "xss_echo",
                            "file": h_file,
                            "line": st_ln,
                            "code": b_orig,
                        })

                    for cm in callee_re.finditer(st_txt):
                        cname = cm.group(1)
                        if cname != cb_name and cname not in IGN_CALLEES and cname not in callees_seen:
                            callees_seen.append(cname)
                    for pm in plain_func_call_re.finditer(st_txt):
                        cname = pm.group(1)
                        if cname != cb_name and cname in func_index and cname not in IGN_CALLEES and cname not in callees_seen:
                            callees_seen.append(cname)

                if _has_top_level_terminating_admin_guard(fn_slice_h, len(fn_slice_h) - 1):
                    has_early_admin_cap = True

                for cname in callees_seen[:45]:
                    c_def = resolve_callback_def(h_file, cname, cb_hint=cb_hint, prefer_public=prefer_pub)
                    if not c_def:
                        continue
                    c_file, c_line, _ = c_def
                    c_lines = file_lines_cache.get(c_file, [])
                    c_exact_end = span_lookup.get((c_file, c_line), min(len(c_lines), c_line + 135))
                    c_end = min(len(c_lines), c_exact_end, c_line + 450)
                    c_stmts = _build_logical_statements(c_lines, c_line, c_end)
                    is_auth_helper = any(k in cname.lower() for k in ("check", "verify", "auth", "perm", "access", "guard", "validate_request"))
                    for c_st_ln, c_st_txt in c_stmts:
                        c_orig = c_lines[c_st_ln - 1].strip()[:140] if c_st_ln <= len(c_lines) else c_st_txt[:140]
                        if AUTH_CHECK_RE.search(c_st_txt) and is_auth_helper:
                            auth_found.append({"file": c_file, "line": c_st_ln, "code": f"[via {cname}()] {c_orig}"})
                        if STRONG_CAP_RE.search(c_st_txt) and is_auth_helper:
                            has_strong_cap = True
                            if POSITIVE_ADMIN_CAP_RE.search(c_st_txt) or ADMIN_CAP_RE.search(c_st_txt):
                                has_early_admin_cap = True
                        elif CONTRIBUTOR_CAP_RE.search(c_st_txt) and is_auth_helper:
                            has_contrib_cap = True
                        for nm_v in NONCE_VERIFY_EXTRACT_RE.finditer(c_st_txt):
                            _record_verified_nonce(nm_v, c_file)
                        if SUPERGLOBAL_RE.search(c_st_txt) and len(params_found) < 22:
                            params_found.append({"file": c_file, "line": c_st_ln, "code": f"[via {cname}()] {c_orig}"})
                        for sink_type, sink_re in SINK_PATTERNS:
                            if sink_re.search(c_st_txt):
                                sinks_found.append({
                                    "type": f"{sink_type}_2hop",
                                    "file": c_file,
                                    "line": c_st_ln,
                                    "code": f"[via {cname}()] {c_orig}",
                                })
                        if has_unescaped_var_in_echo(c_st_txt):
                            sinks_found.append({
                                "type": "xss_echo_2hop",
                                "file": c_file,
                                "line": c_st_ln,
                                "code": f"[via {cname}()] {c_orig}",
                            })

            if chosen_def and not guard_resolved_via:
                h_file, h_line, _ = chosen_def
                h_lines_chk = file_lines_cache.get(h_file, [])
                h_end_chk = min(len(h_lines_chk), span_lookup.get((h_file, h_line), min(len(h_lines_chk), h_line + 175)), h_line + 450)
                fn_slice_chk = h_lines_chk[h_line - 1 : h_end_chk]
                direct_sink_lns = [s["line"] for s in sinks_found if s["file"] == h_file]
                lim_off = (max(direct_sink_lns) - h_line) if direct_sink_lns else (len(fn_slice_chk) - 1)
                h_guard = oop_guards.eval_body(h_file, h_line, fn_slice_chk, limit_offset=lim_off, full_fn=False)
                if h_guard and (h_guard["abort"] or h_guard["bool"]):
                    has_strong_cap = True
                    has_early_admin_cap = True
                    if kind == "rest_route" and h_guard["abort"]:
                        rest_is_public = False
                    if h_guard["via_kind"] == "custom_rbac" or h_guard["origin_file"] != h_file:
                        guard_resolved_via = f"{h_guard['via_kind']}:{h_guard['label']}"
                        auth_found.append({
                            "file": h_guard["origin_file"],
                            "line": h_guard["line"],
                            "code": f"[guard_summary {h_guard['label']}] resolved via 2-pass OOP index",
                        })

            sink_types_set = {s["type"].replace("_2hop", "") for s in sinks_found}
            sensitive_sinks_here = sorted(sink_types_set & SENSITIVE_BAC_SINK_TYPES)
            bac_alert: str | None = None

            if has_contrib_cap and not has_strong_cap:
                if sensitive_sinks_here:
                    bac_alert = (
                        f"CONTRIBUTOR_CAP_ONLY: {kind} '{hook_name}' checks Contributor capability only "
                        f"before sensitive sinks {sensitive_sinks_here}."
                    )
                else:
                    has_strong_cap = True

            bac_eligible_kind = (
                kind in (
                    "ajax_priv", "ajax_nopriv", "wc_ajax", "admin_post", "admin_post_nopriv",
                    "rest_route", "elementor_ajax", "dynamic_ajax_priv", "dynamic_ajax_nopriv", "dynamic_wc_ajax",
                )
                or (kind == "lifecycle_hook" and hook_name in ("init", "wp_loaded", "admin_init", "template_redirect", "parse_request"))
            )
            if bac_alert is None and bac_eligible_kind and sensitive_sinks_here and not has_strong_cap:
                leaked_matches = [obtainable_nonces[act] for act in verified_nonce_actions if act in obtainable_nonces]
                only_is_admin = any("is_admin" in a["code"] for a in auth_found) and not verified_nonce_actions
                if not verified_nonce_actions and (params_found or kind in ("ajax_priv", "ajax_nopriv", "wc_ajax", "rest_route", "admin_post", "admin_post_nopriv")):
                    fake_note = " (relies ONLY on is_admin() which returns TRUE on admin-ajax.php/admin-post.php!)" if only_is_admin else ""
                    bac_alert = (
                        f"MISSING_CAP_AND_NONCE: {kind} '{hook_name}' reaches sensitive sinks {sensitive_sinks_here} "
                        f"with ZERO current_user_can() capability check and ZERO nonce verification{fake_note}."
                    )
                elif leaked_matches:
                    ns0 = leaked_matches[0]
                    bac_alert = (
                        f"NONCE_WITHOUT_CAP_LEAKED: {kind} '{hook_name}' reaches {sensitive_sinks_here} with NO current_user_can(), "
                        f"guarded only by nonce {ns0['action_arg']} which is obtainable at {ns0['file']}:{ns0['line']}!"
                    )
                elif kind in ("ajax_priv", "elementor_ajax", "admin_post") and verified_nonce_actions:
                    bac_alert = (
                        f"NONCE_ONLY_NO_CAP_CHECK: {kind} '{hook_name}' checks nonce {verified_nonce_actions[:2]} "
                        f"but omits current_user_can() before {sensitive_sinks_here}; verify whether unprivileged users can obtain nonce."
                    )

            if bac_alert and ("MISSING_CAP_AND_NONCE" in bac_alert or "NONCE_WITHOUT_CAP_LEAKED" in bac_alert):
                triage_hint = "P0_UNAUTH_CANDIDATE"
                if handler_info:
                    hard_sink_hotspots.append({
                        "hotspot_id": "HS-000",
                        "category": "AUDIT_MISSING_CAP_OR_LEAKED_NONCE_BAC",
                        "direct_input": True,
                        "file": handler_info["file"],
                        "line": handler_info["line"],
                        "enclosing_function": cb_name or "<handler>",
                        "function_start_line": handler_info["line"],
                        "code": handler_info["code"][:160],
                        "reverse_callers": [{"caller_func": f"{kind}:{hook_name}", "file": rel, "line": idx, "called_by": [bac_alert[:120]]}],
                        "recommended_skills": HS_SKILL_MAP["AUDIT_MISSING_CAP_OR_LEAKED_NONCE_BAC"],
                    })
            elif bac_alert and bac_alert.startswith("CONTRIBUTOR_CAP_ONLY:"):
                triage_hint = "P1_OR_P0_NEEDS_READ"
            elif has_early_admin_cap and kind not in ("ajax_nopriv", "wc_ajax", "admin_post_nopriv", "dynamic_ajax_nopriv", "dynamic_wc_ajax", "auth_hook") and not rest_is_public:
                triage_hint = "P3_LIKELY_ADMIN_GUARDED"
            elif rest_is_public or kind in ("ajax_nopriv", "wc_ajax", "admin_post_nopriv", "wc_api", "dynamic_ajax_nopriv", "dynamic_wc_ajax", "dynamic_wc_api", "auth_hook"):
                triage_hint = "P0_UNAUTH_CANDIDATE"
            elif bac_alert or kind in ("ajax_priv", "dynamic_ajax_priv", "elementor_ajax", "rest_route", "shortcode", "lifecycle_hook", "query_or_rest_filter"):
                triage_hint = "P1_OR_P0_NEEDS_READ"
            else:
                triage_hint = "P2_CHECK"

            rec_skills: list[str] = []
            if bac_alert:
                rec_skills.append("skills/hunt-idor-bac/SKILL.md")
            if sink_types_set & {"sql_raw", "sql_mut", "sql_prepare"} or kind == "query_or_rest_filter":
                rec_skills.append("skills/hunt-sqli/SKILL.md")
            if sink_types_set & {"option_write", "role_mutation"} or kind == "auth_hook":
                rec_skills.append("skills/hunt-auth-privesc/SKILL.md")
            if sink_types_set & {"file_op", "code_exec"}:
                rec_skills.append("skills/hunt-file-lfi-rce/SKILL.md")
            if "deserialization" in sink_types_set:
                rec_skills.append("skills/hunt-deser-var-overwrite/SKILL.md")
            if sink_types_set & {"xss_echo", "ssrf"}:
                rec_skills.append("skills/hunt-xss-ssrf/SKILL.md")
            if kind in ("rest_route", "ajax_priv", "ajax_nopriv", "wc_ajax", "elementor_ajax", "dynamic_ajax_priv", "dynamic_ajax_nopriv", "dynamic_wc_ajax") and "skills/hunt-idor-bac/SKILL.md" not in rec_skills:
                rec_skills.append("skills/hunt-idor-bac/SKILL.md")
            rec_skills = list(dict.fromkeys(rec_skills))[:2]

            raw_hooks.append({
                "candidate_id": ep_id,
                "kind": kind,
                "hook": hook_name,
                "registered_at": {"file": rel, "line": idx, "code": reg_code},
                "callback_name": cb_name,
                "handler": handler_info,
                "triage_hint": triage_hint,
                "guard_resolved_via": guard_resolved_via,
                "bac_alert": bac_alert,
                "recommended_skills": rec_skills,
                "params_in_window": params_found,
                "unslash_in_window": unslash_found,
                "auth_in_window": auth_found,
                "sinks_in_window": sinks_found,
            })

    editor_backbone_count = sum(1 for hs in hard_sink_hotspots if hs.get("category") == "AUDIT_EDITOR_BACKBONE_TEMPLATE")
    dedup_hs: list[dict[str, Any]] = []
    seen_hs_loc: set[tuple[str, int, str]] = set()
    for hs in hard_sink_hotspots:
        if hs.get("category") == "AUDIT_EDITOR_BACKBONE_TEMPLATE":
            continue
        hk = (hs["file"], int(hs["line"]), hs["category"])
        if hk not in seen_hs_loc:
            seen_hs_loc.add(hk)
            dedup_hs.append(hs)
    hard_sink_hotspots = dedup_hs

    total_raw_hotspots = len(hard_sink_hotspots)
    by_cat: dict[str, list[dict[str, Any]]] = {}
    for hs in hard_sink_hotspots:
        if not hs.get("direct_input"):
            by_cat.setdefault(hs["category"], []).append(hs)
    for lst in by_cat.values():
        lst.sort(key=lambda h: not bool(h.get("reverse_callers")))

    sg_hotspots = [hs for hs in hard_sink_hotspots if hs.get("direct_input")]
    sg_hotspots.sort(
        key=lambda h: (
            0 if h["category"] == "AUDIT_MISSING_CAP_OR_LEAKED_NONCE_BAC" else (1 if h["category"] in HIGH_THREAT_CATEGORIES else 2),
            not bool(h.get("reverse_callers")),
        )
    )
    ordered_hotspots: list[dict[str, Any]] = list(sg_hotspots)
    cat_names = sorted(by_cat.keys())
    idx_pos = 0
    max_len = max((len(v) for v in by_cat.values()), default=0)
    while len(ordered_hotspots) < 150 and idx_pos < max_len:
        for cname in cat_names:
            lst = by_cat[cname]
            if idx_pos < len(lst):
                ordered_hotspots.append(lst[idx_pos])
                if len(ordered_hotspots) >= 150:
                    break
        idx_pos += 1

    hard_sink_hotspots = ordered_hotspots[:150]
    for i, hs in enumerate(hard_sink_hotspots, start=1):
        hs["hotspot_id"] = f"HS-{i:03d}"

    local_plugin_ver: str | None = None
    recent_security_changelog: list[str] = []
    changelog_versions_seen: list[str] = []
    sec_kw_re = re.compile(
        r"\b(security|vulnerab|cve-|xss|sql\s*injection|sqli|csrf|ssrf|idor|"
        r"privilege|escalation|bypass|unauthenticated|unauthorized|arbitrary|sanitiz|escap|nonce|traversal)\b",
        re.IGNORECASE,
    )
    for readme_name in ("readme.txt", "README.txt", "README.md", "changelog.txt", "CHANGELOG.md"):
        rp = root / readme_name
        if rp.is_file():
            try:
                rtext = rp.read_text(encoding="utf-8", errors="replace")
                if not local_plugin_ver:
                    stm = re.search(r"(?im)^\s*Stable\s+tag\s*:\s*([0-9][0-9A-Za-z._-]*)", rtext[:4000])
                    if stm and stm.group(1).lower() != "trunk":
                        local_plugin_ver = stm.group(1).strip()
                in_changelog = readme_name.lower().startswith("changelog")
                current_ver = ""
                for rline in rtext.splitlines():
                    sline = rline.strip()
                    if re.match(r"^==\s*Changelog\s*==", sline, re.IGNORECASE):
                        in_changelog = True
                        continue
                    if in_changelog:
                        vm_hdr = re.match(r"^=+\s*([^=]+?)\s*=+$|^#{1,3}\s+(.+)$", sline)
                        if vm_hdr:
                            current_ver = (vm_hdr.group(1) or vm_hdr.group(2) or "").strip()
                            ver_num_m = re.search(r"\b(\d+\.\d+(?:\.\d+)*)\b", current_ver)
                            if ver_num_m:
                                vn = ver_num_m.group(1)
                                if vn not in changelog_versions_seen:
                                    changelog_versions_seen.append(vn)
                        elif sline.startswith(("*", "-")) and sec_kw_re.search(sline):
                            entry = f"[{readme_name} :: {current_ver}] {sline[:180]}"
                            if entry not in recent_security_changelog and len(recent_security_changelog) < 15:
                                recent_security_changelog.append(entry)
            except OSError:
                pass

    if not local_plugin_ver:
        for top_php in sorted(root.glob("*.php")):
            try:
                hdr = top_php.read_text(encoding="utf-8", errors="replace")[:4000]
                vm_php = re.search(r"(?im)^\s*(?:\*\s*)?Version\s*:\s*([0-9][0-9A-Za-z._-]*)", hdr)
                if vm_php:
                    local_plugin_ver = vm_php.group(1).strip()
                    break
            except OSError:
                pass
    if not local_plugin_ver and changelog_versions_seen:
        local_plugin_ver = changelog_versions_seen[0]

    patch_diff_analysis: dict[str, Any] | None = None
    if diff_prev_ver is not None:
        target_prev = diff_prev_ver
        if target_prev == "auto":
            target_prev = changelog_versions_seen[1] if len(changelog_versions_seen) >= 2 else "prev"
        if target_prev:
            patch_diff_analysis = compute_prev_version_diff(
                root,
                root.name,
                target_prev,
                file_lines_cache,
                file_func_spans,
                prev_dir_override=prev_dir_override,
                offline=not fetch_live_scope,
                workspace_dir=workspace_dir,
            )

    repository_scope = evaluate_repository_scope(root.name, wporg_meta=wporg_meta, offline=not fetch_live_scope)
    repository_scope["plugin_version"] = local_plugin_ver

    direct_input_hotspots = sum(1 for hs in hard_sink_hotspots if hs.get("direct_input"))
    high_threat_hotspots = sum(1 for hs in hard_sink_hotspots if hs.get("category") in HIGH_THREAT_CATEGORIES)
    p0_with_hard_sinks = sum(
        1
        for h in raw_hooks
        if h["triage_hint"] in ("P0_UNAUTH_CANDIDATE", "P1_OR_P0_NEEDS_READ")
        and any(s["type"].replace("_2hop", "") in HARD_SINK_TYPES for s in h["sinks_in_window"])
    )
    xss_hotspots = sum(
        1
        for hs in hard_sink_hotspots
        if hs.get("category") in (
            "AUDIT_TEMPLATE_MULTISOURCE_RAW_XSS",
            "AUDIT_UNAUTH_REFLECTED_OR_STORED_XSS",
            "AUDIT_POST_RENDER_SHORTCODE_OR_DECODE_XSS",
            "AUDIT_DYNAMIC_TAG_OR_SHORTCODE_XSS",
            "AUDIT_JS_DOM_OR_TOOLTIP_XSS",
        )
    )
    specialist_hotspots = sum(
        1
        for hs in hard_sink_hotspots
        if hs.get("category") in (
            "AUDIT_MISSING_CAP_OR_LEAKED_NONCE_BAC",
            "AUDIT_CONDITIONAL_NONCE_OR_WEAK_AUTH",
            "AUDIT_POST_RENDER_SHORTCODE_OR_DECODE_XSS",
            "AUDIT_DYNAMIC_TAG_OR_SHORTCODE_XSS",
            "AUDIT_BASE64_OR_UNCHECKED_UPLOAD",
            "AUDIT_PROTECTED_POST_EXCERPT_OR_RESTRICTION_LEAK",
            "AUDIT_JS_DOM_OR_TOOLTIP_XSS",
        )
    )
    bac_hotspots = sum(
        1
        for hs in hard_sink_hotspots
        if hs.get("category") in (
            "AUDIT_MISSING_CAP_OR_LEAKED_NONCE_BAC",
            "AUDIT_CONDITIONAL_NONCE_OR_WEAK_AUTH",
            "AUDIT_ADMIN_SCRIPT_SECRET_OR_NONCE_LEAK",
            "AUDIT_ARBITRARY_OPTION_WRITE",
            "AUDIT_AUTH_BYPASS_PRIVESC",
        )
    )
    xss_handlers = sum(
        1
        for h in raw_hooks
        if h["triage_hint"] in ("P0_UNAUTH_CANDIDATE", "P1_OR_P0_NEEDS_READ")
        and any(s["type"].replace("_2hop", "") == "xss_echo" for s in h["sinks_in_window"])
    )
    newly_added_items = (patch_diff_analysis or {}).get("newly_added_functions_and_hooks") or []
    newly_added_with_sinks = sum(1 for item in newly_added_items if item.get("has_sink") or item.get("has_user_input"))

    audit_priority_score = (
        (direct_input_hotspots * 15)
        + (specialist_hotspots * 14)
        + (min(total_raw_hotspots, 80) * 3)
        + (min(p0_with_hard_sinks, 40) * 5)
        + (min(len(second_order_bridges), 25) * 4)
        + (min(newly_added_with_sinks, 10) * 18)
    )

    try:
        rel_target_root = root.resolve().relative_to(WORKSPACE_ROOT.resolve()).as_posix()
    except ValueError:
        rel_target_root = root.name

    summary = {
        "plugin_version": local_plugin_ver,
        "repository_scope": repository_scope,
        "recent_security_changelog_hits": len(recent_security_changelog),
        "changelog_versions_recent": changelog_versions_seen[:5],
        "newly_added_surface_count": len(newly_added_items),
        "newly_added_with_sinks_count": newly_added_with_sinks,
        "total_php_files": len(php_files),
        "total_hooks_found": len(raw_hooks),
        "p0_unauth_candidates": sum(1 for h in raw_hooks if h["triage_hint"] == "P0_UNAUTH_CANDIDATE"),
        "p1_needs_read": sum(1 for h in raw_hooks if h["triage_hint"] == "P1_OR_P0_NEEDS_READ"),
        "p3_likely_admin_guarded": sum(1 for h in raw_hooks if h["triage_hint"] == "P3_LIKELY_ADMIN_GUARDED"),
        "cross_file_resolved_guards": sum(1 for h in raw_hooks if h.get("guard_resolved_via")),
        "handlers_with_sinks": sum(1 for h in raw_hooks if h["sinks_in_window"]),
        "p0_p1_with_hard_sinks": p0_with_hard_sinks,
        "audit_hard_sink_hotspots": total_raw_hotspots,
        "high_threat_hotspots_count": high_threat_hotspots,
        "specialist_hotspots_count": specialist_hotspots,
        "bac_hotspots_count": bac_hotspots,
        "bac_alerts_count": sum(1 for h in raw_hooks if h.get("bac_alert")),
        "js_dom_hotspots_count": js_dom_hotspots_count,
        "xss_hotspots_count": xss_hotspots,
        "xss_handlers_count": xss_handlers,
        "editor_backbone_templates_count": editor_backbone_count,
        "second_order_bridges_count": len(second_order_bridges),
        "do_shortcode_bridges_count": len(do_shortcode_bridges),
        "direct_input_hotspots": direct_input_hotspots,
        "audit_priority_score": audit_priority_score,
        "total_nonce_sources": len(nonce_sources),
        "frontend_obtainable_nonces_count": len(obtainable_nonces),
    }

    return {
        "target_root": rel_target_root,
        "summary": summary,
        "recent_security_changelog": recent_security_changelog,
        "patch_diff_analysis": patch_diff_analysis,
        "hard_sink_hotspots": hard_sink_hotspots[:150],
        "second_order_bridges": second_order_bridges[:40],
        "do_shortcode_bridges": do_shortcode_bridges[:40],
        "candidates": raw_hooks,
        "nonce_sources": nonce_sources,
    }


def print_scan_report(result: dict[str, Any], slug: str, out_display: str, quiet: bool = False) -> None:
    s = result["summary"]
    repo_scope = s.get("repository_scope") or {}
    if quiet:
        print(
            f"[SAST-INDEX] {slug} v{s['plugin_version']} | scope={repo_scope.get('status')} "
            f"| hooks={s['total_hooks_found']} (P0={s['p0_unauth_candidates']}, P1={s['p1_needs_read']}, P3={s['p3_likely_admin_guarded']}, bac_alerts={s['bac_alerts_count']}) "
            f"| hotspots={s['audit_hard_sink_hotspots']} (direct_input={s['direct_input_hotspots']}, bac={s['bac_hotspots_count']}, new_surf={s['newly_added_surface_count']}) -> {out_display}"
        )
        return

    print(f"=== SAST PRE-SCAN COMPLETE: {slug} (v{s['plugin_version']}) ===")
    print(f"Repository Scope : [{repo_scope.get('status', 'UNKNOWN')}] in_scope={repo_scope.get('in_scope')} | {repo_scope.get('reason', '')}")
    print(f"PHP files: {s['total_php_files']} | Hooks: {s['total_hooks_found']} | Nonces: {s['total_nonce_sources']} (frontend obtainable={s['frontend_obtainable_nonces_count']})")
    print(f"  -> P0 (unauth / BAC):      {s['p0_unauth_candidates']}")
    print(f"  -> P1 (needs read):        {s['p1_needs_read']}")
    print(f"  -> P3 (admin guarded):     {s['p3_likely_admin_guarded']} (cross-file/RBAC={s.get('cross_file_resolved_guards', 0)})")
    print(f"  -> BAC / Nonce Alerts:     {s['bac_alerts_count']}")
    print(f"  -> Handlers w/ sinks:      {s['handlers_with_sinks']}")
    print(f"  -> P0/P1 w/ HARD sinks:    {s['p0_p1_with_hard_sinks']}")
    print(f"  -> AUDIT HARD HOTSPOTS:    {s['audit_hard_sink_hotspots']} (HighThreat={s['high_threat_hotspots_count']}, BAC={s['bac_hotspots_count']}, JS_DOM={s['js_dom_hotspots_count']})")
    print(f"  -> SECOND-ORDER BRIDGES:   {s['second_order_bridges_count']}")
    print(f"  -> DO_SHORTCODE BRIDGES:   {s['do_shortcode_bridges_count']}")
    print(f"  -> NEWLY ADDED SURFACE:    {s['newly_added_surface_count']} (w/ sinks={s['newly_added_with_sinks_count']})")
    print(f"  -> direct_input_hotspots:  {s['direct_input_hotspots']}")
    print(f"  -> AUDIT PRIORITY SCORE:   {s['audit_priority_score']}")
    print(f"Saved full index to: {out_display}")

    pda = result.get("patch_diff_analysis") or {}
    if pda.get("modified_files"):
        print(f"\n=== PATCH-DIFF ASYMMETRY vs v{pda['prev_version']} ({pda['total_modified_php_files']} PHP files changed) ===")
        for mf in pda["modified_files"][:8]:
            print(f"  [DIFF] {mf['file']}")
            print(f"         Patched funcs     : {', '.join(mf['patched_functions']) or 'top-level'}")
            print(f"         Unpatched siblings: {', '.join(mf['unpatched_sibling_functions'][:6]) or 'none'}")
    if pda.get("newly_added_functions_and_hooks"):
        print(f"\n=== NEWLY ADDED FUNCTIONS & HOOKS vs v{pda['prev_version']} ===")
        for nf in pda["newly_added_functions_and_hooks"][:10]:
            print(f"  [NEW] {nf['kind']} @ {nf['file']} -> {nf.get('function') or nf.get('code') or nf.get('functions')} (input={nf.get('has_user_input')}, sink={nf.get('has_sink')})")
    if result.get("hard_sink_hotspots"):
        print("\nTop Audit Hard-Sink Hotspots:")
        for hs in result["hard_sink_hotspots"][:15]:
            callers_s = ", ".join(f"{rc['caller_func']}({rc['file']}:{rc['line']})" for rc in hs["reverse_callers"][:3]) or "direct/hook"
            print(f"  [{hs['hotspot_id']}] {hs['category']} at {hs['file']}:{hs['line']} in {hs['enclosing_function']}() <- [{callers_s}]")
            print(f"           code: {hs['code']}")
    print("\nTop P0/P1 candidates with sinks, BAC alerts, or params:")
    shown = 0
    for c in result["candidates"]:
        if c["triage_hint"] in ("P0_UNAUTH_CANDIDATE", "P1_OR_P0_NEEDS_READ") and (c["sinks_in_window"] or c["params_in_window"] or c.get("bac_alert")):
            h = c["handler"]
            loc = f"{h['file']}:{h['line']} (L{h['suggested_read_range'][0]}-{h['suggested_read_range'][1]})" if h else "unresolved"
            sinks_str = ",".join(sorted({sk["type"] for sk in c["sinks_in_window"]})) or "none"
            bac_tag = f" | BAC={c['bac_alert'][:75]}" if c.get("bac_alert") else ""
            print(f"  [{c['candidate_id']}] {c['kind']} '{c['hook']}' -> {loc} | params={len(c['params_in_window'])} sinks={sinks_str}{bac_tag}")
            shown += 1
            if shown >= 25:
                break


def main() -> int:
    configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        description="Static surface analyzer for PHP/WordPress plugins: hooks, BAC/nonce-leak correlation, hard sinks, and patch diffs."
    )
    parser.add_argument("target_dir", help="Path to target plugin source root (e.g. examples/targets/demo-booking-portal)")
    parser.add_argument("--out", help="Output JSON path (default: <workspace>/state/<slug>/raw_candidates.json)")
    parser.add_argument(
        "--workspace",
        help="Working directory for state/, targets/, and prev/ (default: ./workspace or WP_SAST_WORKSPACE)",
    )
    parser.add_argument(
        "--diff-prev",
        nargs="?",
        const="auto",
        default=None,
        help="Compare against previous version in prev/<slug> (or examples/prev/<slug> or WP.org) using SequenceMatcher.",
    )
    parser.add_argument(
        "--prev-dir",
        help="Explicit directory containing the previous version of the plugin for --diff-prev.",
    )
    parser.add_argument(
        "--offline",
        "--no-scope-check",
        dest="offline",
        action="store_true",
        help="Run strictly offline without querying WordPress.org metadata or downloading archives.",
    )
    parser.add_argument(
        "--auth-helpers",
        default=None,
        help="Comma-separated custom RBAC guards (e.g. AuthGuard::requireAdmin,check_enterprise_role).",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Write raw_candidates.json and print a compact single-line SAST summary.",
    )
    args = parser.parse_args()

    root = Path(args.target_dir).expanduser().resolve()
    if not root.is_dir():
        print(f"[ERROR] Target directory not found: {root}", file=sys.stderr)
        return 1

    workspace_dir = resolve_workspace_dir(args.workspace)
    slug = root.name
    out_path = Path(args.out).expanduser().resolve() if args.out else (workspace_dir / "state" / slug / "raw_candidates.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    prev_dir_override = Path(args.prev_dir).expanduser().resolve() if args.prev_dir else None

    result = scan_tree(
        root,
        diff_prev_ver=args.diff_prev,
        fetch_live_scope=not args.offline,
        prev_dir_override=prev_dir_override,
        workspace_dir=workspace_dir,
        auth_helpers=args.auth_helpers,
    )
    out_path.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")

    try:
        out_display = out_path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        out_display = out_path.as_posix()

    print_scan_report(result, slug, out_display, quiet=args.quiet)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
