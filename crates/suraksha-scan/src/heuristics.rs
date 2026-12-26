//! Heuristic checks. Each returns at most weak/medium evidence on its own;
//! the Brain combines signals. Heuristics alone never delete/quarantine.

use crate::pe;
use std::io::Read;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct HeuristicHit {
    pub kind: &'static str,
    pub severity: f64,
    pub confidence: f64,
    pub evidence: String,
}

fn hit(kind: &'static str, severity: f64, confidence: f64, evidence: String) -> HeuristicHit {
    HeuristicHit { kind, severity, confidence, evidence }
}

const EXECUTABLE_EXTS: &[&str] = &[
    "exe", "scr", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "msi", "com", "pif", "jar",
    "hta", "lnk", "dll", "sys",
];
const DOCUMENT_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif",
    "mp3", "mp4", "zip", "rtf", "csv", "html",
];
pub const SCRIPT_EXTS: &[&str] = &["ps1", "bat", "cmd", "vbs", "js", "jse", "wsf", "hta"];

pub fn extension_of(name: &str) -> String {
    name.rsplit('.').next().unwrap_or("").to_ascii_lowercase()
}

/// e.g. `invoice.pdf.exe` — a document-looking name hiding an executable.
pub fn double_extension(file_name: &str) -> Option<HeuristicHit> {
    let parts: Vec<&str> = file_name.split('.').collect();
    if parts.len() < 3 {
        return None;
    }
    let last = parts[parts.len() - 1].to_ascii_lowercase();
    let prev = parts[parts.len() - 2].to_ascii_lowercase();
    if EXECUTABLE_EXTS.contains(&last.as_str()) && DOCUMENT_EXTS.contains(&prev.as_str()) {
        Some(hit(
            "heuristic_double_extension",
            65.0,
            0.8,
            format!("File name '{file_name}' hides a .{last} executable behind a .{prev} document extension."),
        ))
    } else {
        None
    }
}

/// Right-to-left override / other bidi controls used to spoof extensions.
pub fn unicode_spoof(file_name: &str) -> Option<HeuristicHit> {
    if file_name.chars().any(|c| ('\u{202a}'..='\u{202e}').contains(&c) || c == '\u{2066}') {
        Some(hit(
            "heuristic_unicode_spoof",
            70.0,
            0.85,
            "File name contains Unicode direction-override characters that can disguise its real extension.".into(),
        ))
    } else {
        None
    }
}

/// Obfuscation indicators in script files: very long base64 blobs, eval-style
/// dynamic execution, char-code construction, download cradles.
pub fn script_obfuscation(file_name: &str, data: &[u8]) -> Vec<HeuristicHit> {
    let ext = extension_of(file_name);
    if !SCRIPT_EXTS.contains(&ext.as_str()) {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(data).to_ascii_lowercase();
    let mut hits = Vec::new();

    let longest_b64 = longest_base64_run(&text);
    if longest_b64 >= 200 {
        hits.push(hit(
            "heuristic_script_base64_blob",
            55.0,
            0.65,
            format!("Script contains a {longest_b64}-character base64-like blob, a common obfuscation technique."),
        ));
    }
    // Patterns split via concat! so this source file does not itself match
    // the bundled download-and-execute rules.
    let eval_patterns: &[&str] = &[
        concat!("ev", "al("),
        concat!("invoke-ex", "pression"),
        concat!("iex", " "),
        concat!("frombase64", "string"),
        concat!("download", "string"),
        concat!("wscript", ".shell"),
        concat!("shell", "code"),
        concat!("-encoded", "command"),
        concat!("cert", "util"),
        concat!("bits", "admin"),
        "virtualalloc",
        "createremotethread",
    ];
    let found: Vec<&str> = eval_patterns
        .iter()
        .filter(|p| text.contains(**p))
        .copied()
        .collect();
    if found.len() >= 2 {
        hits.push(hit(
            "heuristic_script_dynamic_exec",
            65.0,
            0.7,
            format!(
                "Script uses {} dynamic-execution/download patterns ({}).",
                found.len(),
                found.join(", ")
            ),
        ));
    } else if found.len() == 1 && longest_b64 >= 100 {
        hits.push(hit(
            "heuristic_script_dynamic_exec",
            55.0,
            0.6,
            format!("Script combines a base64 blob with a dynamic-execution pattern ({}).", found[0]),
        ));
    }
    // Dense char-code construction, e.g. [char]72+[char]101+...
    if text.matches("[char]").count() >= 8 || text.matches("chr(").count() >= 12 {
        hits.push(hit(
            "heuristic_script_charcode",
            50.0,
            0.6,
            "Script builds strings from many character codes, a common obfuscation technique.".into(),
        ));
    }
    hits
}

fn longest_base64_run(text: &str) -> usize {
    let mut best = 0usize;
    let mut cur = 0usize;
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' {
            cur += 1;
            best = best.max(cur);
        } else {
            cur = 0;
        }
    }
    best
}

/// PE structural heuristics (packed-looking sections, W+X, overlay, entry point).
pub fn pe_heuristics(data: &[u8]) -> Vec<HeuristicHit> {
    let Some(info) = pe::parse_pe(data) else {
        return Vec::new();
    };
    let mut hits = Vec::new();
    if let Some(s) = info
        .sections
        .iter()
        .filter(|s| s.raw_size >= 4096 && s.entropy > 7.2)
        .max_by(|a, b| a.entropy.partial_cmp(&b.entropy).unwrap())
    {
        hits.push(hit(
            "heuristic_pe_high_entropy_section",
            45.0,
            0.55,
            format!(
                "Executable section '{}' has very high entropy ({:.2}/8), which can indicate packing or encryption. Some legitimate installers also look like this.",
                s.name, s.entropy
            ),
        ));
    }
    if info.sections.iter().any(|s| s.is_executable() && s.is_writable()) {
        hits.push(hit(
            "heuristic_pe_writable_executable",
            50.0,
            0.6,
            "Executable has a section that is both writable and executable, unusual for normal software.".into(),
        ));
    }
    if info.overlay_size > 1024 && info.overlay_size as f64 > 0.25 * data.len() as f64 {
        hits.push(hit(
            "heuristic_pe_large_overlay",
            40.0,
            0.5,
            format!(
                "{} bytes of extra data are appended after the executable's sections (overlay).",
                info.overlay_size
            ),
        ));
    }
    if info.import_dll_count == Some(0) && !info.is_dll {
        hits.push(hit(
            "heuristic_pe_no_imports",
            45.0,
            0.55,
            "Executable imports no Windows libraries, which is unusual and can indicate a packed or hand-crafted binary.".into(),
        ));
    }
    hits
}

/// Office macro detection: OOXML (docx/xlsx/pptx and macro variants) are zip
/// containers; presence of vbaProject.bin means macros are embedded.
pub fn office_macro(file_name: &str, data: &[u8]) -> Option<HeuristicHit> {
    let ext = extension_of(file_name);
    if !matches!(
        ext.as_str(),
        "docx" | "docm" | "xlsx" | "xlsm" | "pptx" | "pptm" | "dotm" | "xltm"
    ) {
        return None;
    }
    let entries = list_zip_entries(data)?;
    if entries
        .iter()
        .any(|e| e.to_ascii_lowercase().ends_with("vbaproject.bin"))
    {
        let macro_enabled_ext = matches!(ext.as_str(), "docm" | "xlsm" | "pptm" | "dotm" | "xltm");
        Some(hit(
            "heuristic_office_macro",
            if macro_enabled_ext { 55.0 } else { 75.0 },
            0.85,
            if macro_enabled_ext {
                format!("Document contains embedded VBA macros (vbaProject.bin). Only enable macros if you fully trust the sender.")
            } else {
                format!("A .{ext} document should not contain macros, but this one embeds vbaProject.bin — a strong sign of a disguised macro document.")
            },
        ))
    } else {
        None
    }
}

pub fn list_zip_entries(data: &[u8]) -> Option<Vec<String>> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(data)).ok()?;
    let mut names = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        if let Ok(f) = archive.by_index(i) {
            names.push(f.name().to_string());
        }
    }
    Some(names)
}

#[derive(Debug, Clone)]
pub struct ArchiveLimits {
    pub max_entries: usize,
    pub max_entry_bytes: u64,
    pub max_total_bytes: u64,
    pub max_depth: usize,
    /// Reject (flag, don't expand) if uncompressed/compressed exceeds this.
    pub max_compression_ratio: f64,
}

impl Default for ArchiveLimits {
    fn default() -> Self {
        ArchiveLimits {
            max_entries: 1000,
            max_entry_bytes: 64 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_depth: 3,
            max_compression_ratio: 100.0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ArchiveEntryData {
    pub name: String,
    pub data: Vec<u8>,
}

/// Extract zip entries in memory under hard caps (zip-bomb guard).
/// Returns (entries, guard_hits). Entries over caps are skipped, not read.
pub fn read_zip_entries(
    data: &[u8],
    limits: &ArchiveLimits,
) -> (Vec<ArchiveEntryData>, Vec<HeuristicHit>) {
    let mut hits = Vec::new();
    let mut out = Vec::new();
    let Ok(mut archive) = zip::ZipArchive::new(std::io::Cursor::new(data)) else {
        return (out, hits);
    };
    if archive.len() > limits.max_entries {
        hits.push(hit(
            "heuristic_archive_too_many_entries",
            40.0,
            0.6,
            format!(
                "Archive contains {} entries (scan limit {}); only the first {} were inspected.",
                archive.len(),
                limits.max_entries,
                limits.max_entries
            ),
        ));
    }
    let mut total: u64 = 0;
    for i in 0..archive.len().min(limits.max_entries) {
        let Ok(mut entry) = archive.by_index(i) else {
            continue;
        };
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().to_string();
        let size = entry.size();
        let compressed = entry.compressed_size().max(1);
        if size as f64 / compressed as f64 > limits.max_compression_ratio && size > 1024 * 1024 {
            hits.push(hit(
                "heuristic_archive_bomb_ratio",
                60.0,
                0.7,
                format!(
                    "Archive entry '{name}' expands {:.0}x when uncompressed, resembling a zip bomb; it was not expanded.",
                    size as f64 / compressed as f64
                ),
            ));
            continue;
        }
        if size > limits.max_entry_bytes || total.saturating_add(size) > limits.max_total_bytes {
            hits.push(hit(
                "heuristic_archive_entry_too_large",
                30.0,
                0.5,
                format!("Archive entry '{name}' ({size} bytes) exceeded scan size limits and was not inspected."),
            ));
            continue;
        }
        let mut buf = Vec::with_capacity(size as usize);
        // Read with a hard cap regardless of the declared size.
        let mut limited = (&mut entry).take(limits.max_entry_bytes + 1);
        if limited.read_to_end(&mut buf).is_ok() && (buf.len() as u64) <= limits.max_entry_bytes {
            total += buf.len() as u64;
            out.push(ArchiveEntryData { name, data: buf });
        }
    }
    (out, hits)
}

pub fn is_archive_name(name: &str) -> bool {
    matches!(
        extension_of(name).as_str(),
        "zip" | "jar" | "docx" | "docm" | "xlsx" | "xlsm" | "pptx" | "pptm" | "apk" | "epub"
    )
}

pub fn file_name_of(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default()
}
