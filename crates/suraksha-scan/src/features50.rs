//! v0.4.0 "features 50" additions, Agent B (Scan/Malware 11–20 + Network
//! 21–30). Where each feature lives:
//! - 11 download guard ......... `suraksha-realtime::features50`
//! - 12 ransomware rollback .... here ([`create_snapshot`]/[`restore_snapshot`])
//! - 13 APK analyzer ........... here ([`analyze_apk`])
//! - 14 PDF / Office deep scan . here ([`analyze_pdf`], [`analyze_office_external_links`])
//! - 15 (not Agent B) .......... elsewhere
//! - 16 .eml parser ............ here ([`parse_eml`])
//! - 17 crypto-miner detector .. here ([`assess_miner`])
//! - 18 spyware indicators ..... here ([`assess_spyware`])
//! - 19 boot scan .............. here ([`autostart_registration`], builders only)
//! - 20 idle scheduler ......... `suraksha-realtime::features50`
//! - 21–30 network ............. `suraksha-firewall::features50`
//!
//! Honest limits: these are heuristic/static checks. APK permission
//! extraction reads printable strings from the (binary) AndroidManifest.xml
//! string pool — it is not a full AXML parser, so obfuscated/encoded
//! manifests can hide permissions. PDF checks scan raw bytes and do not
//! decompress object streams, so compressed content can hide markers.
//! Nothing here executes, deletes, or quarantines anything; snapshot
//! restore only writes files the caller explicitly asked to restore and
//! never overwrites unless `overwrite` is set.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};

// =====================================================================
// 12. Ransomware rollback snapshot engine
// =====================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotConfig {
    /// Hard cap on total bytes copied into one snapshot.
    pub max_total_bytes: u64,
    /// Files larger than this are skipped (and recorded), not copied.
    pub max_file_bytes: u64,
    pub max_files: usize,
}

impl Default for SnapshotConfig {
    fn default() -> Self {
        SnapshotConfig {
            max_total_bytes: 2 * 1024 * 1024 * 1024,
            max_file_bytes: 256 * 1024 * 1024,
            max_files: 50_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotFile {
    /// Path relative to the protected folder, `/`-separated.
    pub rel_path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotManifest {
    pub id: String,
    pub created_unix: u64,
    pub source: String,
    pub files: Vec<SnapshotFile>,
    pub total_bytes: u64,
    /// Files not copied, with the reason (cap, symlink, read error...).
    /// A snapshot with entries here is partial — the UI must say so.
    pub skipped: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RestoreReport {
    pub restored: usize,
    pub bytes_restored: u64,
    /// Existing files left untouched because `overwrite` was false.
    pub skipped_existing: Vec<String>,
    /// Files whose snapshot copy failed hash verification or IO.
    pub failed: Vec<String>,
}

fn valid_snapshot_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Create a versioned copy of `source` under `backup_root/<id>/`
/// (`files/` tree + `manifest.json` with per-file SHA-256).
/// Refuses a backup root inside the source tree (that would recurse and
/// ransomware would encrypt the backup along with the originals).
pub fn create_snapshot(
    source: &Path,
    backup_root: &Path,
    id: &str,
    config: &SnapshotConfig,
) -> std::io::Result<SnapshotManifest> {
    if !valid_snapshot_id(id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "snapshot id must be 1-64 chars of [A-Za-z0-9_-]",
        ));
    }
    let source_abs = std::fs::canonicalize(source)?;
    if !source_abs.is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "snapshot source is not a directory",
        ));
    }
    std::fs::create_dir_all(backup_root)?;
    let backup_abs = std::fs::canonicalize(backup_root)?;
    if backup_abs.starts_with(&source_abs) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "backup root must not be inside the protected folder",
        ));
    }
    let snap_dir = backup_abs.join(id);
    if snap_dir.exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("snapshot {id} already exists"),
        ));
    }
    let files_root = snap_dir.join("files");
    std::fs::create_dir_all(&files_root)?;

    // Collect first (sorted, deterministic), then copy under caps.
    let mut rel_files: Vec<PathBuf> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    collect_files(&source_abs, &source_abs, &mut rel_files, &mut skipped);
    rel_files.sort();

    let mut manifest = SnapshotManifest {
        id: id.to_string(),
        created_unix: now_unix(),
        source: source_abs.to_string_lossy().to_string(),
        files: Vec::new(),
        total_bytes: 0,
        skipped,
    };

    for rel in rel_files {
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if manifest.files.len() >= config.max_files {
            manifest
                .skipped
                .push(format!("{rel_str}: file-count cap reached"));
            continue;
        }
        let src = source_abs.join(&rel);
        let size = match std::fs::metadata(&src) {
            Ok(m) => m.len(),
            Err(e) => {
                manifest.skipped.push(format!("{rel_str}: {e}"));
                continue;
            }
        };
        if size > config.max_file_bytes {
            manifest.skipped.push(format!(
                "{rel_str}: {size} bytes exceeds per-file cap {}",
                config.max_file_bytes
            ));
            continue;
        }
        if manifest.total_bytes.saturating_add(size) > config.max_total_bytes {
            manifest.skipped.push(format!(
                "{rel_str}: snapshot total-size cap {} would be exceeded",
                config.max_total_bytes
            ));
            continue;
        }
        let dst = files_root.join(&rel);
        let copied = (|| -> std::io::Result<String> {
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::copy(&src, &dst)?;
            crate::hash::sha256_file_hex(&dst)
        })();
        match copied {
            Ok(sha256) => {
                manifest.total_bytes += size;
                manifest.files.push(SnapshotFile {
                    rel_path: rel_str,
                    size,
                    sha256,
                });
            }
            Err(e) => manifest.skipped.push(format!("{rel_str}: copy failed: {e}")),
        }
    }

    let json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    std::fs::write(snap_dir.join("manifest.json"), json)?;
    Ok(manifest)
}

fn collect_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<PathBuf>,
    skipped: &mut Vec<String>,
) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(err) => {
            skipped.push(format!("{}: {err}", dir.display()));
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
        match entry.file_type() {
            Ok(ft) if ft.is_symlink() => {
                // Never follow symlinks out of the protected tree.
                skipped.push(format!(
                    "{}: symlink not followed",
                    rel.to_string_lossy().replace('\\', "/")
                ));
            }
            Ok(ft) if ft.is_dir() => collect_files(root, &path, out, skipped),
            Ok(ft) if ft.is_file() => out.push(rel),
            _ => {}
        }
    }
}

pub fn load_manifest(snapshot_dir: &Path) -> std::io::Result<SnapshotManifest> {
    let text = std::fs::read_to_string(snapshot_dir.join("manifest.json"))?;
    serde_json::from_str(&text)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Snapshot ids under `backup_root` that have a readable manifest,
/// oldest first (by manifest creation time, then id).
pub fn list_snapshots(backup_root: &Path) -> Vec<SnapshotManifest> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(backup_root) {
        for entry in entries.flatten() {
            if entry.path().is_dir() {
                if let Ok(m) = load_manifest(&entry.path()) {
                    out.push(m);
                }
            }
        }
    }
    out.sort_by(|a, b| {
        a.created_unix
            .cmp(&b.created_unix)
            .then_with(|| a.id.cmp(&b.id))
    });
    out
}

/// Restore a snapshot into `dest`. Each file's snapshot copy is
/// hash-verified against the manifest before copying; a mismatch is
/// reported in `failed` and that file is not restored. Existing files
/// are kept unless `overwrite` is true. Nothing is deleted.
pub fn restore_snapshot(
    snapshot_dir: &Path,
    dest: &Path,
    overwrite: bool,
) -> std::io::Result<RestoreReport> {
    let manifest = load_manifest(snapshot_dir)?;
    let files_root = snapshot_dir.join("files");
    let mut report = RestoreReport::default();
    for f in &manifest.files {
        // Manifest paths must stay inside dest (defence vs tampered manifest).
        if f.rel_path.contains("..") || Path::new(&f.rel_path).is_absolute() {
            report.failed.push(format!("{}: unsafe path in manifest", f.rel_path));
            continue;
        }
        let src = files_root.join(&f.rel_path);
        let dst = dest.join(&f.rel_path);
        if dst.exists() && !overwrite {
            report.skipped_existing.push(f.rel_path.clone());
            continue;
        }
        match crate::hash::sha256_file_hex(&src) {
            Ok(h) if h == f.sha256 => {}
            Ok(_) => {
                report
                    .failed
                    .push(format!("{}: snapshot copy hash mismatch", f.rel_path));
                continue;
            }
            Err(e) => {
                report.failed.push(format!("{}: {e}", f.rel_path));
                continue;
            }
        }
        let res = (|| -> std::io::Result<u64> {
            if let Some(parent) = dst.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::copy(&src, &dst)
        })();
        match res {
            Ok(n) => {
                report.restored += 1;
                report.bytes_restored += n;
            }
            Err(e) => report.failed.push(format!("{}: {e}", f.rel_path)),
        }
    }
    Ok(report)
}

/// Delete all but the newest `keep` snapshots under `backup_root`.
/// Only directories with a readable manifest are ever removed.
/// Returns the ids removed.
pub fn prune_snapshots(backup_root: &Path, keep: usize) -> std::io::Result<Vec<String>> {
    let snaps = list_snapshots(backup_root);
    let mut removed = Vec::new();
    if snaps.len() <= keep {
        return Ok(removed);
    }
    for m in &snaps[..snaps.len() - keep] {
        if valid_snapshot_id(&m.id) {
            std::fs::remove_dir_all(backup_root.join(&m.id))?;
            removed.push(m.id.clone());
        }
    }
    Ok(removed)
}

// =====================================================================
// 13. APK analyzer
// =====================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApkReport {
    pub is_zip: bool,
    /// Zip + AndroidManifest.xml + at least one classes*.dex.
    pub looks_like_apk: bool,
    pub entries: Vec<String>,
    pub permissions: Vec<String>,
    /// (permission, plain-language why it matters)
    pub dangerous_permissions: Vec<(String, String)>,
    pub dex_count: usize,
    pub native_libs: Vec<String>,
    pub has_signing_cert: bool,
    /// 0..=100 heuristic score; not a malware verdict.
    pub risk_score: u32,
    pub findings: Vec<String>,
}

/// Permissions that deserve a plain-language warning, with weight.
const DANGEROUS_PERMISSIONS: &[(&str, u32, &str)] = &[
    ("SEND_SMS", 20, "can send SMS (premium-number fraud risk)"),
    ("READ_SMS", 18, "can read SMS including OTPs"),
    ("RECEIVE_SMS", 15, "can intercept incoming SMS/OTPs"),
    ("BIND_ACCESSIBILITY_SERVICE", 25, "accessibility access can read screen and tap for you"),
    ("BIND_DEVICE_ADMIN", 20, "device-admin can block uninstall and wipe/lock device"),
    ("SYSTEM_ALERT_WINDOW", 18, "can draw overlays over other apps (fake login screens)"),
    ("REQUEST_INSTALL_PACKAGES", 18, "can install other apps"),
    ("READ_CALL_LOG", 12, "can read call history"),
    ("RECORD_AUDIO", 12, "can use the microphone"),
    ("ACCESS_FINE_LOCATION", 10, "precise location tracking"),
    ("ACCESS_BACKGROUND_LOCATION", 14, "location even when app is closed"),
    ("READ_CONTACTS", 10, "can read contacts"),
    ("CAMERA", 8, "can use the camera"),
    ("READ_EXTERNAL_STORAGE", 6, "can read shared files"),
    ("MANAGE_EXTERNAL_STORAGE", 14, "broad access to all shared files"),
    ("QUERY_ALL_PACKAGES", 8, "can see every installed app"),
    ("RECEIVE_BOOT_COMPLETED", 5, "starts automatically on boot"),
    ("FOREGROUND_SERVICE", 4, "can keep running in the background"),
];

/// Printable ASCII runs (>=4) plus UTF-16LE runs (>=4 chars) — the two
/// encodings used in the binary AndroidManifest.xml string pool.
pub fn extract_printable_strings(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    for &b in data {
        if (0x20..0x7f).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= 4 {
                out.push(String::from_utf8_lossy(&cur).to_string());
            }
            cur.clear();
        }
    }
    if cur.len() >= 4 {
        out.push(String::from_utf8_lossy(&cur).to_string());
    }
    // UTF-16LE: printable byte followed by 0x00.
    let mut cur16: Vec<u8> = Vec::new();
    let mut i = 0;
    while i + 1 < data.len() {
        let (b, z) = (data[i], data[i + 1]);
        if z == 0 && (0x20..0x7f).contains(&b) {
            cur16.push(b);
            i += 2;
        } else {
            if cur16.len() >= 4 {
                out.push(String::from_utf8_lossy(&cur16).to_string());
            }
            cur16.clear();
            i += 1;
        }
    }
    if cur16.len() >= 4 {
        out.push(String::from_utf8_lossy(&cur16).to_string());
    }
    out
}

fn permissions_from_strings(strings: &[String]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for s in strings {
        for token in s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '_')) {
            if let Some(rest) = token.strip_prefix("android.permission.") {
                if !rest.is_empty()
                    && rest
                        .chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                {
                    set.insert(token.to_string());
                }
            }
        }
    }
    set.into_iter().collect()
}

pub fn analyze_apk(data: &[u8]) -> ApkReport {
    let mut report = ApkReport::default();
    let Ok(mut archive) = zip::ZipArchive::new(std::io::Cursor::new(data)) else {
        report.findings.push("Not a zip/APK container.".into());
        return report;
    };
    report.is_zip = true;
    let mut manifest_bytes: Vec<u8> = Vec::new();
    for i in 0..archive.len() {
        let Ok(mut entry) = archive.by_index(i) else {
            continue;
        };
        let name = entry.name().to_string();
        let lower = name.to_ascii_lowercase();
        if lower == "androidmanifest.xml" {
            // Cap manifest read at 8 MiB regardless of declared size.
            let _ = (&mut entry).take(8 * 1024 * 1024).read_to_end(&mut manifest_bytes);
        }
        if lower.starts_with("classes") && lower.ends_with(".dex") {
            report.dex_count += 1;
        }
        if lower.starts_with("lib/") && lower.ends_with(".so") {
            report.native_libs.push(name.clone());
        }
        if lower.starts_with("meta-inf/")
            && (lower.ends_with(".rsa") || lower.ends_with(".dsa") || lower.ends_with(".ec"))
        {
            report.has_signing_cert = true;
        }
        if lower.starts_with("assets/")
            && [".exe", ".sh", ".bat", ".ps1", ".dex", ".jar"]
                .iter()
                .any(|e| lower.ends_with(e))
        {
            report.findings.push(format!(
                "Executable payload hidden in assets: {name}"
            ));
            report.risk_score += 20;
        }
        report.entries.push(name);
    }
    let has_manifest = report
        .entries
        .iter()
        .any(|e| e.eq_ignore_ascii_case("AndroidManifest.xml"));
    report.looks_like_apk = has_manifest && report.dex_count > 0;
    if !has_manifest {
        report.findings.push("No AndroidManifest.xml — not a normal APK.".into());
    }
    if report.dex_count == 0 {
        report.findings.push("No classes.dex — no Dalvik code found.".into());
    }
    if !report.has_signing_cert {
        report
            .findings
            .push("No META-INF signing certificate found (unsigned or v2/v3-only signing block, which this static check cannot read).".into());
        report.risk_score += 5;
    }
    if report.dex_count > 3 {
        report.findings.push(format!(
            "{} dex files — large app or packed payloads.",
            report.dex_count
        ));
        report.risk_score += 5;
    }

    let strings = extract_printable_strings(&manifest_bytes);
    report.permissions = permissions_from_strings(&strings);
    for perm in &report.permissions {
        let short = perm.trim_start_matches("android.permission.");
        if let Some((_, weight, why)) =
            DANGEROUS_PERMISSIONS.iter().find(|(n, _, _)| *n == short)
        {
            report
                .dangerous_permissions
                .push((perm.clone(), why.to_string()));
            report.risk_score += weight;
        }
    }
    // Classic OTP-stealer combo.
    let has = |p: &str| {
        report
            .permissions
            .iter()
            .any(|x| x == &format!("android.permission.{p}"))
    };
    if (has("READ_SMS") || has("RECEIVE_SMS")) && has("INTERNET") {
        report.findings.push(
            "SMS access + INTERNET: OTPs could be read and sent out. Only trust if this is your SMS/banking app from an official store.".into(),
        );
        report.risk_score += 15;
    }
    if has("BIND_ACCESSIBILITY_SERVICE") && has("SYSTEM_ALERT_WINDOW") {
        report.findings.push(
            "Accessibility + overlay together is a common banking-trojan pattern.".into(),
        );
        report.risk_score += 15;
    }
    report.risk_score = report.risk_score.min(100);
    report
}

// =====================================================================
// 14. PDF deep scan + Office external links
// =====================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PdfReport {
    pub is_pdf: bool,
    pub javascript_actions: usize,
    pub open_action: bool,
    pub additional_actions: bool,
    pub embedded_files: usize,
    pub launch_actions: usize,
    pub acroform: bool,
    pub rich_media: bool,
    pub encrypted: bool,
    /// Extracted /URI link targets (raw-byte scan; see module limits).
    pub uri_links: Vec<String>,
    pub risk_score: u32,
    pub findings: Vec<String>,
}

fn count_occurrences(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    haystack
        .windows(needle.len())
        .filter(|w| *w == needle)
        .count()
}

/// Extract PDF literal strings `( ... )` following each `/URI` key,
/// handling `\(` `\)` `\\` escapes. Hex-string URIs are reported as-is
/// with a `hex:` prefix rather than silently dropped.
fn extract_pdf_uris(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let text = String::from_utf8_lossy(data);
    let bytes = text.as_bytes();
    let mut search_from = 0usize;
    while let Some(pos) = text[search_from..].find("/URI") {
        let start = search_from + pos + 4;
        // Skip whitespace and an optional `<<` dict opener before the value;
        // also handle `/URI (...)` and `/S /URI /URI (...)` shapes by
        // scanning a short window for '(' or '<' hex string.
        let window_end = (start + 200).min(bytes.len());
        let mut i = start;
        let mut found = None;
        while i < window_end {
            match bytes[i] {
                b'(' => {
                    let mut s = String::new();
                    let mut depth = 1i32;
                    i += 1;
                    while i < bytes.len() && depth > 0 {
                        match bytes[i] {
                            b'\\' if i + 1 < bytes.len() => {
                                s.push(bytes[i + 1] as char);
                                i += 2;
                            }
                            b'(' => {
                                depth += 1;
                                s.push('(');
                                i += 1;
                            }
                            b')' => {
                                depth -= 1;
                                if depth > 0 {
                                    s.push(')');
                                }
                                i += 1;
                            }
                            c => {
                                s.push(c as char);
                                i += 1;
                            }
                        }
                    }
                    found = Some(s);
                    break;
                }
                b'<' if i + 1 < bytes.len() && bytes[i + 1] != b'<' => {
                    if let Some(end) = text[i..].find('>') {
                        let hex = &text[i + 1..i + end];
                        if hex.chars().all(|c| c.is_ascii_hexdigit() || c.is_whitespace())
                            && !hex.trim().is_empty()
                        {
                            found = Some(format!("hex:{}", hex.trim()));
                        }
                    }
                    break;
                }
                b'/' => break, // next key; no value here
                _ => i += 1,
            }
        }
        if let Some(uri) = found {
            if !uri.is_empty() && !out.contains(&uri) {
                out.push(uri);
            }
        }
        search_from = start;
    }
    out
}

pub fn analyze_pdf(data: &[u8]) -> PdfReport {
    let mut r = PdfReport::default();
    r.is_pdf = data.starts_with(b"%PDF-");
    if !r.is_pdf {
        r.findings.push("No %PDF- header — not a PDF.".into());
        return r;
    }
    r.javascript_actions =
        count_occurrences(data, b"/JavaScript") + count_occurrences(data, b"/JS ");
    r.open_action = count_occurrences(data, b"/OpenAction") > 0;
    r.additional_actions = count_occurrences(data, b"/AA") > 0;
    r.embedded_files = count_occurrences(data, b"/EmbeddedFile");
    r.launch_actions = count_occurrences(data, b"/Launch");
    r.acroform = count_occurrences(data, b"/AcroForm") > 0;
    r.rich_media = count_occurrences(data, b"/RichMedia") > 0;
    r.encrypted = count_occurrences(data, b"/Encrypt") > 0;
    r.uri_links = extract_pdf_uris(data);

    if r.javascript_actions > 0 {
        r.findings.push(format!(
            "{} JavaScript action(s) — PDFs with scripts are a classic malware carrier.",
            r.javascript_actions
        ));
        r.risk_score += 35;
    }
    if r.open_action {
        r.findings
            .push("OpenAction present: something runs/opens automatically when the PDF opens.".into());
        r.risk_score += 20;
    }
    if r.launch_actions > 0 {
        r.findings
            .push("Launch action present: the PDF tries to start an external program/file.".into());
        r.risk_score += 35;
    }
    if r.embedded_files > 0 {
        r.findings.push(format!(
            "{} embedded file(s) inside the PDF — check attachments before opening.",
            r.embedded_files
        ));
        r.risk_score += 20;
    }
    if r.additional_actions {
        r.risk_score += 10;
        r.findings.push("Additional-actions (/AA) triggers present.".into());
    }
    if r.rich_media {
        r.risk_score += 10;
        r.findings.push("RichMedia (embedded media/Flash-style) content present.".into());
    }
    if r.encrypted {
        r.findings.push(
            "Encrypted PDF: content checks are limited until it is unlocked.".into(),
        );
    }
    for uri in &r.uri_links {
        let lower = uri.to_ascii_lowercase();
        if lower.starts_with("file:") || lower.starts_with("\\\\") {
            r.findings
                .push(format!("Link points to a local/network file: {uri}"));
            r.risk_score += 25;
        } else if lower.contains(".exe") || lower.contains(".scr") || lower.contains(".bat") {
            r.findings
                .push(format!("Link points to a downloadable program: {uri}"));
            r.risk_score += 20;
        }
    }
    r.risk_score = r.risk_score.min(100);
    r
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExternalLink {
    /// The .rels part it came from, e.g. `word/_rels/document.xml.rels`.
    pub source_part: String,
    pub target: String,
    pub rel_type: String,
    /// `http`, `https`, `file`, `unc`, or `other`.
    pub scheme: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OfficeLinksReport {
    pub is_zip: bool,
    pub external_links: Vec<ExternalLink>,
    pub risk_score: u32,
    pub findings: Vec<String>,
}

fn xml_attr(tag: &str, name: &str) -> Option<String> {
    // Attribute order in .rels is not fixed; search both quote styles.
    for quote in ['"', '\''] {
        let pat = format!("{name}={quote}");
        if let Some(pos) = tag.find(&pat) {
            let rest = &tag[pos + pat.len()..];
            if let Some(end) = rest.find(quote) {
                return Some(rest[..end].to_string());
            }
        }
    }
    None
}

/// Scan an OOXML package (docx/xlsx/pptx) for external relationships:
/// linked templates/images/OLE objects that fetch content when opened.
pub fn analyze_office_external_links(data: &[u8]) -> OfficeLinksReport {
    let mut report = OfficeLinksReport::default();
    let Ok(mut archive) = zip::ZipArchive::new(std::io::Cursor::new(data)) else {
        report.findings.push("Not a zip/OOXML container.".into());
        return report;
    };
    report.is_zip = true;
    for i in 0..archive.len() {
        let Ok(mut entry) = archive.by_index(i) else {
            continue;
        };
        let name = entry.name().to_string();
        if !name.to_ascii_lowercase().ends_with(".rels") {
            continue;
        }
        let mut buf = Vec::new();
        if (&mut entry).take(2 * 1024 * 1024).read_to_end(&mut buf).is_err() {
            continue;
        }
        let xml = String::from_utf8_lossy(&buf);
        for tag in xml.split("<Relationship").skip(1) {
            let tag = tag.split('>').next().unwrap_or("");
            let mode = xml_attr(tag, "TargetMode").unwrap_or_default();
            let Some(target) = xml_attr(tag, "Target") else {
                continue;
            };
            if !mode.eq_ignore_ascii_case("External") {
                continue;
            }
            let rel_type = xml_attr(tag, "Type").unwrap_or_default();
            let lower = target.to_ascii_lowercase();
            let scheme = if lower.starts_with("https://") {
                "https"
            } else if lower.starts_with("http://") {
                "http"
            } else if lower.starts_with("file:") {
                "file"
            } else if target.starts_with("\\\\") {
                "unc"
            } else {
                "other"
            }
            .to_string();
            match scheme.as_str() {
                "file" | "unc" => {
                    report.risk_score += 30;
                    report.findings.push(format!(
                        "External link to local/network path ({scheme}): {target} — classic template-injection / credential-leak pattern."
                    ));
                }
                "http" => {
                    report.risk_score += 15;
                    report.findings.push(format!(
                        "External link over plain HTTP: {target}"
                    ));
                }
                _ => {
                    report.risk_score += 5;
                }
            }
            if rel_type.contains("attachedTemplate") || rel_type.contains("oleObject") {
                report.risk_score += 20;
                report.findings.push(format!(
                    "External {} relationship: {target}",
                    if rel_type.contains("attachedTemplate") {
                        "attached-template"
                    } else {
                        "OLE object"
                    }
                ));
            }
            report.external_links.push(ExternalLink {
                source_part: name.clone(),
                target,
                rel_type,
                scheme,
            });
        }
    }
    report.risk_score = report.risk_score.min(100);
    report
}

// =====================================================================
// 16. .eml parser
// =====================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmlAttachment {
    pub filename: Option<String>,
    pub content_type: String,
    pub transfer_encoding: Option<String>,
    /// Bytes of the encoded body as it appears in the message.
    pub encoded_bytes: usize,
    /// Decoded size when base64 decoding succeeded.
    pub decoded_size: Option<usize>,
    pub sha256: Option<String>,
    pub risky: bool,
    pub risk_reason: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EmlReport {
    /// (name, value) with folded continuation lines unfolded.
    pub headers: Vec<(String, String)>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub subject: Option<String>,
    pub date: Option<String>,
    pub message_id: Option<String>,
    pub reply_to: Option<String>,
    pub authentication_results: Option<String>,
    pub attachments: Vec<EmlAttachment>,
    /// http(s) URLs found in text bodies.
    pub urls: Vec<String>,
    pub risk_score: u32,
    pub findings: Vec<String>,
}

impl EmlReport {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn parse_header_block(text: &str) -> (Vec<(String, String)>, usize) {
    // Returns headers + byte offset where the body starts.
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        offset += line.len();
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if (trimmed.starts_with(' ') || trimmed.starts_with('\t')) && !headers.is_empty() {
            let last = headers.last_mut().unwrap();
            last.1.push(' ');
            last.1.push_str(trimmed.trim());
            continue;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            headers.push((name.trim().to_string(), value.trim().to_string()));
        }
    }
    (headers, offset.min(text.len()))
}

fn header_param(value: &str, param: &str) -> Option<String> {
    // e.g. attachment; filename="invoice.pdf.exe"  /  boundary=----=_Part_1
    let lower = value.to_ascii_lowercase();
    let pat = format!("{}=", param.to_ascii_lowercase());
    let pos = lower.find(&pat)?;
    let rest = value[pos + pat.len()..].trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        Some(stripped[..end].to_string())
    } else {
        let end = rest.find([';', ' ', '\t']).unwrap_or(rest.len());
        Some(rest[..end].trim().to_string())
    }
}

/// Standard base64 decode (whitespace-tolerant, padding optional).
/// Returns None on any invalid character — never guesses.
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let cleaned: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let mut out = Vec::with_capacity(cleaned.len() * 3 / 4);
    for chunk in cleaned.chunks(4) {
        if chunk.len() < 2 {
            return if chunk.is_empty() { Some(out) } else { None };
        }
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        if pad > 2 {
            return None;
        }
        let mut acc: u32 = 0;
        for (i, &c) in chunk.iter().enumerate() {
            let v = if c == b'=' { 0 } else { val(c)? };
            acc |= v << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 && pad < 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 && pad < 1 {
            out.push(acc as u8);
        }
    }
    Some(out)
}

const RISKY_ATTACHMENT_EXTS: &[&str] = &[
    "exe", "scr", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "hta", "jar", "msi",
    "com", "pif", "lnk", "reg", "docm", "xlsm", "pptm", "iso", "img", "apk",
];

fn attachment_risk(filename: &str) -> Option<String> {
    let lower = filename.to_ascii_lowercase();
    let parts: Vec<&str> = lower.rsplit('.').collect();
    let ext = parts.first().copied().unwrap_or("");
    // Double extension: invoice.pdf.exe
    if parts.len() >= 3 && RISKY_ATTACHMENT_EXTS.contains(&ext) {
        return Some(format!(
            "double extension (.{}.{}) disguises a program as a document",
            parts[1], ext
        ));
    }
    if RISKY_ATTACHMENT_EXTS.contains(&ext) {
        return Some(format!(".{ext} attachment can run code"));
    }
    if ext == "html" || ext == "htm" {
        return Some("HTML attachment — common credential-phishing carrier".into());
    }
    if ["zip", "rar", "7z"].contains(&ext) {
        return Some(format!(
            ".{ext} archive attachment — scan contents before opening"
        ));
    }
    None
}

fn domain_of_address(addr: &str) -> Option<String> {
    let at = addr.rfind('@')?;
    let rest = &addr[at + 1..];
    let domain: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .collect();
    if domain.contains('.') {
        Some(domain.to_ascii_lowercase())
    } else {
        None
    }
}

pub fn parse_eml(data: &[u8]) -> EmlReport {
    let text = String::from_utf8_lossy(data).to_string();
    let (headers, body_start) = parse_header_block(&text);
    let mut report = EmlReport {
        from: header_value(&headers, "From"),
        to: header_value(&headers, "To"),
        subject: header_value(&headers, "Subject"),
        date: header_value(&headers, "Date"),
        message_id: header_value(&headers, "Message-ID"),
        reply_to: header_value(&headers, "Reply-To"),
        authentication_results: header_value(&headers, "Authentication-Results"),
        headers,
        ..Default::default()
    };
    let body = &text[body_start.min(text.len())..];

    // Collect every MIME boundary mentioned anywhere (nested multiparts).
    let mut boundaries: Vec<String> = Vec::new();
    for (_, v) in &report.headers {
        if let Some(b) = header_param(v, "boundary") {
            boundaries.push(b);
        }
    }
    for line in body.lines() {
        if line.to_ascii_lowercase().contains("boundary=") {
            if let Some(b) = header_param(line, "boundary") {
                if !boundaries.contains(&b) {
                    boundaries.push(b);
                }
            }
        }
    }

    // Split into parts on any known boundary line.
    let mut parts: Vec<String> = vec![body.to_string()];
    for b in &boundaries {
        let marker = format!("--{b}");
        let mut next = Vec::new();
        for part in parts {
            for chunk in part.split(&marker) {
                let chunk = chunk.trim_start_matches(['\r', '\n']);
                if !chunk.trim().is_empty() && chunk.trim() != "--" {
                    next.push(chunk.to_string());
                }
            }
        }
        parts = next;
    }

    for part in &parts {
        let (ph, pbody_start) = parse_header_block(part);
        if ph.is_empty() {
            extract_urls(part, &mut report.urls);
            continue;
        }
        let pbody = &part[pbody_start.min(part.len())..];
        let content_type = header_value(&ph, "Content-Type")
            .unwrap_or_else(|| "text/plain".into());
        let disposition = header_value(&ph, "Content-Disposition").unwrap_or_default();
        let filename = header_param(&disposition, "filename")
            .or_else(|| header_param(&content_type, "name"));
        let is_attachment = disposition.to_ascii_lowercase().contains("attachment")
            || filename.is_some();
        if is_attachment {
            let encoding = header_value(&ph, "Content-Transfer-Encoding");
            let decoded = match encoding.as_deref() {
                Some(e) if e.eq_ignore_ascii_case("base64") => base64_decode(pbody),
                _ => None,
            };
            let (risky, reason) = match &filename {
                Some(name) => match attachment_risk(name) {
                    Some(r) => (true, Some(r)),
                    None => (false, None),
                },
                None => (false, None),
            };
            if risky {
                report.risk_score += 30;
                report.findings.push(format!(
                    "Risky attachment {}: {}",
                    filename.as_deref().unwrap_or("(unnamed)"),
                    reason.as_deref().unwrap_or("")
                ));
            }
            report.attachments.push(EmlAttachment {
                filename,
                content_type: content_type
                    .split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string(),
                transfer_encoding: encoding,
                encoded_bytes: pbody.trim().len(),
                decoded_size: decoded.as_ref().map(|d| d.len()),
                sha256: decoded.as_ref().map(|d| crate::hash::sha256_hex(d)),
                risky,
                risk_reason: reason,
            });
        } else {
            extract_urls(pbody, &mut report.urls);
        }
    }

    // Header-level phishing heuristics.
    if let (Some(from), Some(reply)) = (&report.from, &report.reply_to) {
        if let (Some(fd), Some(rd)) = (domain_of_address(from), domain_of_address(reply)) {
            if fd != rd {
                report.risk_score += 20;
                report.findings.push(format!(
                    "Reply-To domain ({rd}) differs from From domain ({fd}) — replies go elsewhere."
                ));
            }
        }
    }
    if let Some(auth) = &report.authentication_results {
        let lower = auth.to_ascii_lowercase();
        for check in ["spf=fail", "dkim=fail", "dmarc=fail", "spf=softfail"] {
            if lower.contains(check) {
                report.risk_score += 15;
                report
                    .findings
                    .push(format!("Authentication check failed: {check}"));
            }
        }
    }
    report.risk_score = report.risk_score.min(100);
    report
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

fn extract_urls(text: &str, out: &mut Vec<String>) {
    for token in text.split(|c: char| c.is_whitespace() || c == '"' || c == '<' || c == '>') {
        let t = token.trim_end_matches(['.', ',', ')', ']', ';']);
        if (t.starts_with("http://") || t.starts_with("https://")) && !out.contains(&t.to_string())
        {
            out.push(t.to_string());
        }
    }
}

// =====================================================================
// 17. Crypto-miner detector (pure logic)
// =====================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MinerInput {
    pub process_name: String,
    pub command_line: String,
    /// Sustained CPU use of this process, percent of one core (can be >100).
    pub cpu_percent: f64,
    /// Remote hostnames/IPs this process is connected to.
    pub connections: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MinerVerdict {
    Clean,
    Suspicious,
    LikelyMiner,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MinerAssessment {
    pub process_name: String,
    pub score: u32,
    pub verdict: MinerVerdict,
    pub reasons: Vec<String>,
}

const MINER_PROCESS_NAMES: &[&str] = &[
    "xmrig", "cpuminer", "minerd", "ethminer", "gminer", "lolminer", "nbminer",
    "phoenixminer", "t-rex", "trex", "nanominer", "xmr-stak", "cgminer", "bfgminer",
    "nicehash", "claymore", "ewbf", "ccminer", "sgminer", "kawpowminer", "wildrig",
    "srbminer", "teamredminer", "bzminer", "rigel", "onezerominer",
];

const MINING_POOL_MARKERS: &[&str] = &[
    "pool.", "miningpool", "nanopool", "ethermine", "f2pool", "antpool", "viabtc",
    "supportxmr", "minexmr", "hashvault", "herominers", "2miners", "unmineable",
    "stratum", "xmrig", "nicehash", "poolin", "btc.com", "slushpool", "braiins",
    "kryptex", "minergate", "c3pool", "moneroocean", "gulf.monero",
];

const MINER_CMDLINE_MARKERS: &[&str] = &[
    "stratum+tcp", "stratum+ssl", "--donate-level", "--coin", "--algo", "randomx",
    "--cpu-priority", "--threads=", "-o pool", "--pool", "wallet", "--user=",
    "cryptonight", "ethash", "kawpow", "--api-port",
];

pub fn assess_miner(input: &MinerInput) -> MinerAssessment {
    let mut score: u32 = 0;
    let mut reasons = Vec::new();
    let name = input
        .process_name
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let stem = name.trim_end_matches(".exe");
    if MINER_PROCESS_NAMES.contains(&stem) {
        score += 55;
        reasons.push(format!("Known miner program name: {stem}"));
    } else if MINER_PROCESS_NAMES.iter().any(|m| stem.contains(m)) {
        score += 40;
        reasons.push(format!("Process name resembles a miner: {stem}"));
    }
    let cmd = input.command_line.to_ascii_lowercase();
    let mut cmd_hits = 0;
    for marker in MINER_CMDLINE_MARKERS {
        if cmd.contains(marker) {
            cmd_hits += 1;
            if cmd_hits <= 3 {
                reasons.push(format!("Miner-style command-line flag: {marker}"));
            }
        }
    }
    score += (cmd_hits * 12).min(36);
    for conn in &input.connections {
        let c = conn.to_ascii_lowercase();
        if MINING_POOL_MARKERS.iter().any(|m| c.contains(m)) {
            score += 35;
            reasons.push(format!("Connected to a mining pool: {conn}"));
            break;
        }
    }
    // High CPU alone is weak evidence (compilers/games do this too).
    if input.cpu_percent >= 90.0 {
        score += 10;
        reasons.push(format!(
            "Sustained high CPU ({:.0}% of a core)",
            input.cpu_percent
        ));
    } else if input.cpu_percent >= 60.0 {
        score += 5;
        reasons.push(format!("Elevated CPU ({:.0}% of a core)", input.cpu_percent));
    }
    let score = score.min(100);
    let verdict = if score >= 60 {
        MinerVerdict::LikelyMiner
    } else if score >= 30 {
        MinerVerdict::Suspicious
    } else {
        MinerVerdict::Clean
    };
    MinerAssessment {
        process_name: input.process_name.clone(),
        score,
        verdict,
        reasons,
    }
}

/// Assess many processes; returns only Suspicious-or-worse, worst first.
pub fn scan_for_miners(inputs: &[MinerInput]) -> Vec<MinerAssessment> {
    let mut out: Vec<_> = inputs
        .iter()
        .map(assess_miner)
        .filter(|a| a.verdict != MinerVerdict::Clean)
        .collect();
    out.sort_by(|a, b| b.score.cmp(&a.score));
    out
}

// =====================================================================
// 18. Spyware / stalkerware indicator scoring (pure logic)
// =====================================================================

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SpywareInput {
    pub app_name: String,
    /// Android-style permission names or plain capability labels.
    pub permissions: Vec<String>,
    pub accessibility_service: bool,
    pub device_admin: bool,
    pub overlay_permission: bool,
    pub hidden_icon: bool,
    pub installed_from_unknown_source: bool,
    pub autostart: bool,
    /// App claims to be a system service / calculator / etc. but is not
    /// from the OS vendor (caller-determined).
    pub disguised_as_system_app: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpywareVerdict {
    Low,
    Elevated,
    High,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpywareAssessment {
    pub app_name: String,
    pub score: u32,
    pub verdict: SpywareVerdict,
    pub indicators: Vec<String>,
    pub advice: String,
}

/// Names strongly associated with stalkerware / covert monitoring.
const STALKERWARE_NAMES: &[&str] = &[
    "mspy", "flexispy", "spyzie", "cocospy", "hoverwatch", "kidsguard", "spyera",
    "thetruthspy", "spyhuman", "xnspy", "minspy", "spyic", "letmespy", "spyine",
    "phonsee", "eyezy", "spyapps", "trackview", "cerberus", "prey",
];

pub fn assess_spyware(input: &SpywareInput) -> SpywareAssessment {
    let mut score: u32 = 0;
    let mut indicators: Vec<String> = Vec::new();
    let name_lower = input.app_name.to_ascii_lowercase();
    if STALKERWARE_NAMES.iter().any(|n| name_lower.contains(n)) {
        score += 45;
        indicators.push("Name matches known covert-monitoring software".into());
    }
    let has_perm = |needle: &str| {
        input
            .permissions
            .iter()
            .any(|p| p.to_ascii_uppercase().contains(needle))
    };
    let mut add = |points: u32, label: &str, score: &mut u32| {
        *score += points;
        indicators.push(label.to_string());
    };
    if input.accessibility_service {
        add(20, "Accessibility service enabled (can read screen, capture typed text)", &mut score);
    }
    if input.device_admin {
        add(15, "Device-admin active (can resist uninstall)", &mut score);
    }
    if input.overlay_permission {
        add(12, "Overlay permission (can draw fake screens over apps)", &mut score);
    }
    if input.hidden_icon {
        add(20, "App icon hidden from launcher", &mut score);
    }
    if input.disguised_as_system_app {
        add(18, "Disguised as a system app but not from the OS vendor", &mut score);
    }
    if input.installed_from_unknown_source {
        add(10, "Installed from outside an official app store", &mut score);
    }
    if input.autostart {
        add(5, "Starts automatically on boot", &mut score);
    }
    if has_perm("READ_SMS") || has_perm("RECEIVE_SMS") {
        add(12, "Can read/intercept SMS (including OTPs)", &mut score);
    }
    if has_perm("READ_CALL_LOG") {
        add(8, "Can read call history", &mut score);
    }
    if has_perm("ACCESS_BACKGROUND_LOCATION") || has_perm("ACCESS_FINE_LOCATION") {
        add(8, "Location access", &mut score);
    }
    if has_perm("RECORD_AUDIO") {
        add(10, "Microphone access", &mut score);
    }
    if has_perm("CAMERA") {
        add(6, "Camera access", &mut score);
    }
    if has_perm("READ_CONTACTS") {
        add(6, "Contacts access", &mut score);
    }
    // Combination bonuses: individually explainable, together classic spyware.
    if input.hidden_icon && (has_perm("READ_SMS") || input.accessibility_service) {
        score += 15;
        indicators.push("Hidden app with SMS/accessibility access — covert monitoring pattern".into());
    }
    if input.accessibility_service && input.overlay_permission {
        score += 10;
        indicators.push("Accessibility + overlay — banking-trojan / keylogging pattern".into());
    }
    let score = score.min(100);
    let (verdict, advice) = if score >= 60 {
        (
            SpywareVerdict::High,
            "Treat as possible spyware. If someone else may have installed this, do not delete it yet if you need evidence/safety planning — contact a trusted person or a support helpline first, then remove device-admin/accessibility access and uninstall.",
        )
    } else if score >= 30 {
        (
            SpywareVerdict::Elevated,
            "Several monitoring indicators. Check who installed this app and whether you recognise it; remove permissions you did not grant.",
        )
    } else {
        (
            SpywareVerdict::Low,
            "Few monitoring indicators. Legitimate apps (password managers, parental controls you installed) can still score here — context matters.",
        )
    };
    SpywareAssessment {
        app_name: input.app_name.clone(),
        score,
        verdict,
        indicators,
        advice: advice.to_string(),
    }
}

// =====================================================================
// 19. Boot scan config + autostart registration command builders
// =====================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootScanConfig {
    pub enabled: bool,
    /// Wait this long after logon before scanning (0 = immediately).
    pub delay_secs: u64,
    /// `quick` / `full` (kept as a label; coordinator maps to ScanKind).
    pub scan_kind: String,
    pub only_on_ac_power: bool,
    /// Skip if a scan already ran within this many hours.
    pub skip_if_scanned_within_hours: u64,
}

impl Default for BootScanConfig {
    fn default() -> Self {
        BootScanConfig {
            enabled: true,
            delay_secs: 300,
            scan_kind: "quick".into(),
            only_on_ac_power: true,
            skip_if_scanned_within_hours: 20,
        }
    }
}

impl BootScanConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.delay_secs > 3600 {
            return Err("boot-scan delay must be <= 3600 seconds".into());
        }
        if !matches!(self.scan_kind.as_str(), "quick" | "full") {
            return Err("scan_kind must be \"quick\" or \"full\"".into());
        }
        Ok(())
    }

    /// Should a boot-triggered scan actually run now?
    pub fn should_run_at_boot(
        &self,
        last_scan_unix: Option<u64>,
        now_unix: u64,
        on_ac_power: Option<bool>,
    ) -> bool {
        if !self.enabled {
            return false;
        }
        if self.only_on_ac_power && on_ac_power == Some(false) {
            return false;
        }
        match last_scan_unix {
            None => true,
            Some(last) => {
                now_unix.saturating_sub(last)
                    >= self.skip_if_scanned_within_hours.saturating_mul(3600)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OsKind {
    Windows,
    MacOs,
    Linux,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutostartRegistration {
    pub os: OsKind,
    pub mechanism: String,
    /// Command that registers the autostart entry. Builder output only —
    /// this crate never runs it; the caller shows/runs it explicitly.
    pub install_command: String,
    pub uninstall_command: String,
    /// File to write first, where the mechanism is file-based.
    pub file_path: Option<String>,
    pub file_contents: Option<String>,
    pub note: String,
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Build the per-OS autostart registration for `<exe> --boot-scan`.
/// Pure string building (cfg-labelled by `os`, testable on any host).
pub fn autostart_registration(
    os: OsKind,
    exe_path: &str,
    config: &BootScanConfig,
) -> AutostartRegistration {
    match os {
        OsKind::Windows => {
            // schtasks /DELAY is mmmm:ss, max 9999:59.
            let delay = format!("{:04}:{:02}", config.delay_secs / 60, config.delay_secs % 60);
            AutostartRegistration {
                os,
                mechanism: "Task Scheduler (ONLOGON)".into(),
                install_command: format!(
                    "schtasks /Create /TN \"SurakshaAI Boot Scan\" /TR \"\\\"{exe_path}\\\" --boot-scan\" /SC ONLOGON /DELAY {delay} /RL LIMITED /F"
                ),
                uninstall_command:
                    "schtasks /Delete /TN \"SurakshaAI Boot Scan\" /F".into(),
                file_path: None,
                file_contents: None,
                note: "Runs at user logon with limited rights; no admin needed for a per-user task.".into(),
            }
        }
        OsKind::MacOs => {
            let label = "cloud.bharatbox.surakshaai.bootscan";
            let plist = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                 <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
                 <plist version=\"1.0\">\n<dict>\n\
                 \x20 <key>Label</key><string>{label}</string>\n\
                 \x20 <key>ProgramArguments</key>\n\
                 \x20 <array><string>{}</string><string>--boot-scan</string></array>\n\
                 \x20 <key>RunAtLoad</key><true/>\n\
                 </dict>\n</plist>\n",
                xml_escape(exe_path)
            );
            AutostartRegistration {
                os,
                mechanism: "launchd LaunchAgent".into(),
                install_command: format!(
                    "launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/{label}.plist"
                ),
                uninstall_command: format!(
                    "launchctl bootout gui/$(id -u)/{label}; rm ~/Library/LaunchAgents/{label}.plist"
                ),
                file_path: Some(format!("~/Library/LaunchAgents/{label}.plist")),
                file_contents: Some(plist),
                note: format!(
                    "Write the plist first, then run the install command. Delay of {}s is applied by the app itself (launchd has no logon delay).",
                    config.delay_secs
                ),
            }
        }
        OsKind::Linux => {
            let unit = format!(
                "[Unit]\nDescription=SurakshaAI boot scan\nAfter=graphical-session.target\n\n\
                 [Service]\nType=oneshot\nExecStartPre=/bin/sleep {}\nExecStart={} --boot-scan\n\n\
                 [Install]\nWantedBy=default.target\n",
                config.delay_secs,
                shell_quote(exe_path)
            );
            AutostartRegistration {
                os,
                mechanism: "systemd user service".into(),
                install_command:
                    "systemctl --user daemon-reload && systemctl --user enable surakshaai-bootscan.service"
                        .into(),
                uninstall_command:
                    "systemctl --user disable surakshaai-bootscan.service; rm ~/.config/systemd/user/surakshaai-bootscan.service"
                        .into(),
                file_path: Some(
                    "~/.config/systemd/user/surakshaai-bootscan.service".into(),
                ),
                file_contents: Some(unit),
                note: "Write the unit file first. On non-systemd distros use an XDG autostart .desktop entry instead.".into(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "suraksha-f50-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            for (name, data) in entries {
                w.start_file(*name, opts).unwrap();
                w.write_all(data).unwrap();
            }
            w.finish().unwrap();
        }
        buf.into_inner()
    }

    fn utf16le(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    // ---- 12 snapshot ----
    #[test]
    fn snapshot_create_restore_roundtrip_and_caps() {
        let root = temp_dir("snap");
        let src = root.join("docs");
        std::fs::create_dir_all(src.join("sub")).unwrap();
        std::fs::write(src.join("a.txt"), b"hello").unwrap();
        std::fs::write(src.join("sub/b.txt"), b"world!").unwrap();
        std::fs::write(src.join("big.bin"), vec![7u8; 100]).unwrap();
        let backup = root.join("backup");
        let cfg = SnapshotConfig {
            max_total_bytes: 10_000,
            max_file_bytes: 50, // big.bin skipped
            max_files: 100,
        };
        let m = create_snapshot(&src, &backup, "snap-1", &cfg).unwrap();
        assert_eq!(m.files.len(), 2);
        assert_eq!(m.skipped.len(), 1);
        assert!(m.skipped[0].contains("big.bin"));

        // Simulate ransomware damage, then restore without overwrite.
        std::fs::write(src.join("a.txt"), b"ENCRYPTED").unwrap();
        std::fs::remove_file(src.join("sub/b.txt")).unwrap();
        let report = restore_snapshot(&backup.join("snap-1"), &src, false).unwrap();
        assert_eq!(report.restored, 1); // only missing b.txt
        assert_eq!(report.skipped_existing, vec!["a.txt".to_string()]);
        assert_eq!(std::fs::read(src.join("sub/b.txt")).unwrap(), b"world!");

        let report = restore_snapshot(&backup.join("snap-1"), &src, true).unwrap();
        assert_eq!(report.restored, 2);
        assert_eq!(std::fs::read(src.join("a.txt")).unwrap(), b"hello");

        // Backup inside source is refused; duplicate id refused.
        assert!(create_snapshot(&src, &src.join("backup"), "x", &cfg).is_err());
        assert!(create_snapshot(&src, &backup, "snap-1", &cfg).is_err());
        assert!(create_snapshot(&src, &backup, "../evil", &cfg).is_err());

        create_snapshot(&src, &backup, "snap-2", &cfg).unwrap();
        assert_eq!(list_snapshots(&backup).len(), 2);
        let removed = prune_snapshots(&backup, 1).unwrap();
        assert_eq!(removed.len(), 1);
        assert_eq!(list_snapshots(&backup).len(), 1);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn snapshot_restore_detects_tampered_copy() {
        let root = temp_dir("tamper");
        let src = root.join("docs");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.txt"), b"original").unwrap();
        let backup = root.join("backup");
        create_snapshot(&src, &backup, "s1", &SnapshotConfig::default()).unwrap();
        std::fs::write(backup.join("s1/files/a.txt"), b"tampered!").unwrap();
        let dest = root.join("restore");
        let report = restore_snapshot(&backup.join("s1"), &dest, true).unwrap();
        assert_eq!(report.restored, 0);
        assert_eq!(report.failed.len(), 1);
        std::fs::remove_dir_all(&root).ok();
    }

    // ---- 13 APK ----
    #[test]
    fn apk_analyzer_extracts_permissions_and_flags_combo() {
        let mut manifest = vec![0x03, 0x00, 0x08, 0x00]; // binary AXML magic-ish
        manifest.extend(utf16le("android.permission.READ_SMS"));
        manifest.extend([0, 0, 0, 0]);
        manifest.extend(utf16le("android.permission.INTERNET"));
        manifest.extend([0, 0]);
        manifest.extend(b"android.permission.CAMERA\0");
        let apk = make_zip(&[
            ("AndroidManifest.xml", &manifest),
            ("classes.dex", b"dex\n035\0fake"),
            ("lib/arm64-v8a/libx.so", b"\x7fELF"),
            ("META-INF/CERT.RSA", b"cert"),
            ("assets/payload.exe", b"MZ"),
        ]);
        let r = analyze_apk(&apk);
        assert!(r.is_zip && r.looks_like_apk);
        assert_eq!(r.dex_count, 1);
        assert_eq!(r.native_libs.len(), 1);
        assert!(r.has_signing_cert);
        assert!(r.permissions.contains(&"android.permission.READ_SMS".into()));
        assert!(r.permissions.contains(&"android.permission.CAMERA".into()));
        assert!(!r.dangerous_permissions.is_empty());
        assert!(r.findings.iter().any(|f| f.contains("OTP")));
        assert!(r.findings.iter().any(|f| f.contains("assets")));
        assert!(r.risk_score >= 50);

        let not_apk = analyze_apk(b"not a zip at all");
        assert!(!not_apk.is_zip && !not_apk.looks_like_apk);
    }

    // ---- 14 PDF + Office ----
    #[test]
    fn pdf_deep_scan_flags_actions_and_links() {
        let pdf = b"%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 2 0 R /AcroForm 3 0 R >> endobj\n\
            2 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj\n\
            4 0 obj << /Type /Filespec /EF << /F 5 0 R >> /EmbeddedFile true >> endobj\n\
            6 0 obj << /S /URI /URI (https://evil.example/payload.exe) >> endobj\n\
            7 0 obj << /S /URI /URI (file:///C:/Windows/System32/calc.exe) >> endobj\n%%EOF";
        let r = analyze_pdf(pdf);
        assert!(r.is_pdf && r.open_action && r.acroform);
        assert_eq!(r.javascript_actions, 2); // /JavaScript + /JS
        assert_eq!(r.embedded_files, 1);
        assert_eq!(r.uri_links.len(), 2);
        assert!(r.risk_score >= 80);

        let clean = analyze_pdf(b"%PDF-1.4\n1 0 obj << /Type /Page >> endobj\n%%EOF");
        assert_eq!(clean.risk_score, 0);
        assert!(!analyze_pdf(b"hello").is_pdf);
    }

    #[test]
    fn office_external_links_detected() {
        let rels = br#"<?xml version="1.0"?>
        <Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
          <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="\\attacker\share\template.dotm" TargetMode="External"/>
          <Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://example.com" TargetMode="External"/>
          <Relationship Id="rId3" Type="x" Target="styles.xml"/>
        </Relationships>"#;
        let docx = make_zip(&[
            ("word/document.xml", b"<w:document/>"),
            ("word/_rels/document.xml.rels", rels),
        ]);
        let r = analyze_office_external_links(&docx);
        assert!(r.is_zip);
        assert_eq!(r.external_links.len(), 2);
        assert_eq!(r.external_links[0].scheme, "unc");
        assert!(r.risk_score >= 50);
    }

    // ---- 16 eml ----
    #[test]
    fn eml_parser_headers_attachment_hash_and_phishing_flags() {
        // "hello" base64 = aGVsbG8= ; sha256("hello") known value.
        let eml = concat!(
            "From: Bank Alerts <alerts@bank.example>\r\n",
            "Reply-To: help@evil.example\r\n",
            "To: user@example.com\r\n",
            "Subject: Urgent: verify\r\n\t your account\r\n",
            "Authentication-Results: mx; spf=fail dkim=fail\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/mixed; boundary=\"BOUNDARY\"\r\n",
            "\r\n",
            "--BOUNDARY\r\n",
            "Content-Type: text/plain\r\n\r\n",
            "Click https://evil.example/login now.\r\n",
            "--BOUNDARY\r\n",
            "Content-Type: application/octet-stream; name=\"invoice.pdf.exe\"\r\n",
            "Content-Disposition: attachment; filename=\"invoice.pdf.exe\"\r\n",
            "Content-Transfer-Encoding: base64\r\n\r\n",
            "aGVsbG8=\r\n",
            "--BOUNDARY--\r\n",
        );
        let r = parse_eml(eml.as_bytes());
        assert_eq!(r.subject.as_deref(), Some("Urgent: verify your account"));
        assert_eq!(r.attachments.len(), 1);
        let att = &r.attachments[0];
        assert_eq!(att.filename.as_deref(), Some("invoice.pdf.exe"));
        assert_eq!(att.decoded_size, Some(5));
        assert_eq!(
            att.sha256.as_deref(),
            Some("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
        );
        assert!(att.risky);
        assert!(r.urls.iter().any(|u| u.contains("evil.example/login")));
        assert!(r.findings.iter().any(|f| f.contains("Reply-To")));
        assert!(r.findings.iter().any(|f| f.contains("spf=fail")));
        assert!(r.risk_score >= 60);
        assert_eq!(base64_decode("aGVsbG8="), Some(b"hello".to_vec()));
        assert_eq!(base64_decode("!!!"), None);
    }

    // ---- 17 miner ----
    #[test]
    fn miner_detector_scores() {
        let miner = MinerInput {
            process_name: "xmrig.exe".into(),
            command_line: "xmrig -o stratum+tcp://pool.supportxmr.com:3333 --donate-level 1".into(),
            cpu_percent: 380.0,
            connections: vec!["pool.supportxmr.com:3333".into()],
        };
        let a = assess_miner(&miner);
        assert_eq!(a.verdict, MinerVerdict::LikelyMiner);

        let compiler = MinerInput {
            process_name: "rustc".into(),
            command_line: "rustc main.rs".into(),
            cpu_percent: 95.0,
            connections: vec![],
        };
        assert_eq!(assess_miner(&compiler).verdict, MinerVerdict::Clean);

        let flagged = scan_for_miners(&[compiler, miner]);
        assert_eq!(flagged.len(), 1);
    }

    // ---- 18 spyware ----
    #[test]
    fn spyware_indicator_scoring() {
        let bad = SpywareInput {
            app_name: "System Service".into(),
            permissions: vec![
                "android.permission.READ_SMS".into(),
                "android.permission.ACCESS_FINE_LOCATION".into(),
            ],
            accessibility_service: true,
            device_admin: true,
            overlay_permission: true,
            hidden_icon: true,
            installed_from_unknown_source: true,
            autostart: true,
            disguised_as_system_app: true,
        };
        let a = assess_spyware(&bad);
        assert_eq!(a.verdict, SpywareVerdict::High);
        assert!(a.indicators.len() >= 6);

        let benign = SpywareInput {
            app_name: "Notes".into(),
            permissions: vec!["android.permission.INTERNET".into()],
            ..Default::default()
        };
        assert_eq!(assess_spyware(&benign).verdict, SpywareVerdict::Low);
    }

    // ---- 19 boot scan ----
    #[test]
    fn boot_scan_config_and_autostart_builders() {
        let cfg = BootScanConfig::default();
        assert!(cfg.validate().is_ok());
        assert!(cfg.should_run_at_boot(None, 1_000_000, Some(true)));
        assert!(!cfg.should_run_at_boot(Some(999_000), 1_000_000, Some(true)));
        assert!(!cfg.should_run_at_boot(None, 1_000_000, Some(false)));

        let win = autostart_registration(OsKind::Windows, r"C:\Program Files\SurakshaAI\suraksha.exe", &cfg);
        assert!(win.install_command.contains("schtasks /Create"));
        assert!(win.install_command.contains("/SC ONLOGON"));
        assert!(win.install_command.contains("/DELAY 0005:00"));
        assert!(win.uninstall_command.contains("/Delete"));

        let mac = autostart_registration(OsKind::MacOs, "/Applications/SurakshaAI.app/Contents/MacOS/suraksha", &cfg);
        assert!(mac.file_contents.as_deref().unwrap().contains("RunAtLoad"));
        assert!(mac.install_command.contains("launchctl bootstrap"));

        let linux = autostart_registration(OsKind::Linux, "/usr/bin/suraksha", &cfg);
        let unit = linux.file_contents.as_deref().unwrap();
        assert!(unit.contains("--boot-scan"));
        assert!(unit.contains("sleep 300"));
        assert!(linux.install_command.contains("systemctl --user enable"));
    }
}
