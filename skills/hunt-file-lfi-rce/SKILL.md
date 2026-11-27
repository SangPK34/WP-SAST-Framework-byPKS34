---
name: hunt-file-lfi-rce
description: >
  Static Analysis Decision Tree for Arbitrary File Upload, Archive Zip-Slip,
  Path Traversal File Deletion/Read, and Local File Inclusion (LFI). Load when
  hotspots contain file_op, code_exec, AUDIT_BASE64_OR_UNCHECKED_UPLOAD, or
  AUDIT_FILE_UPLOAD_DELETE_LFI.
---

# Skill: `hunt-file-lfi-rce` — Filesystem, Upload & Inclusion Boundary Analysis

## 1. File Upload & Archive Extraction (`move_uploaded_file` / `file_put_contents` / `extractTo`)

```text
[Untrusted input reaches move_uploaded_file(), file_put_contents(), wp_handle_upload(), or ZipArchive::extractTo()]
   |
   +-> Check 1 (Extension & MIME Validation):
   |     - Relying solely on client-controlled `$_FILES['file']['type']` or client-side checks is ineffective.
   |     - Default `wp_handle_upload()` / `wp_check_filetype()` enforces `get_allowed_mime_types()` (blocks `.php`),
   |       UNLESS `'test_type' => false` is passed, `upload_mimes` is widened, or the file is renamed to a
   |       caller-supplied filename after validation.
   |     - Base64 image decoders (`data:image/(.*);base64,...`) extracting the extension via regex wildcard `(\w+)`
   |       into `file_put_contents()` allow `.php` / `.phtml` writes if no strict allowlist (`png|jpg|gif|webp`) is enforced.
   |
   +-> Check 2 (Archive Zip-Slip & Unfiltered Extraction):
         - Calling `$zip->extractTo($dest)` or `PclZip::extract()` on an untrusted archive without iterating entries
           to reject `../` path traversal and executable extensions (`.php`, `.phtml`, `.phar`) permits arbitrary file write.
```

## 2. Arbitrary File Deletion (`unlink` / `wp_delete_file`)
- **Critical Sanitizer Mismatch:** `sanitize_text_field()` does **NOT** strip `../` directory traversal sequences!
- WordPress core `wp_delete_file($path)` is a thin wrapper around `@unlink(apply_filters('wp_delete_file', $path))` and performs **no** path containment by itself (`wp_delete_file_from_directory()` does).
- Verify whether `basename()`, `sanitize_file_name()`, or `realpath()` prefix containment blocks `../` before `unlink()` / `wp_delete_file()`.

## 3. Arbitrary File Read & Local File Inclusion (`readfile` / `file_get_contents` / `include`)
- **Trace Concrete Drivers:** Always read concrete filesystem helper methods (`realpath`, prefix check) rather than stopping at `$this->storage->read($path)`.
- **Path Traversal Read:** Unconstrained `../` in `readfile()` / `file_get_contents()` echoed to HTTP responses exposes `wp-config.php` (`DB_PASSWORD`, authentication salts).
- **Template Inclusion (`include` / `require` / `load_template`):** Check whether `$template` allows `../` traversal or arbitrary stream/upload paths versus `in_array($tpl, $allowed_templates, true)` + ` sanitize_file_name()`.

## 4. Remediation Guidance
- Canonicalize paths with `realpath()`, enforce strict directory containment (`str_starts_with($real_file, $real_base_dir . DIRECTORY_SEPARATOR)`), apply `sanitize_file_name()`, and validate extensions via `wp_check_filetype_and_ext()`.
