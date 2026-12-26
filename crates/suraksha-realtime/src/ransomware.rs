//! Ransomware *behaviour* detection: pure logic over timestamped file
//! events. No file is touched here; output is `Vec<Signal>` for the Brain.
//!
//! Rules (each fires once when its threshold is crossed, then cools down
//! until the window clears, so one incident doesn't spam the Brain):
//! - mass rename rate, mass deletion rate
//! - extension-change bursts (documents -> .locked/.encrypted/unknown ext)
//! - high-entropy content writes (encrypted/compressed-looking payloads)
//! - ransom-note filenames (immediate, single file)
//!
//! False positives exist: bulk photo imports, archivers, build tools and
//! backup/sync jobs can rename/write many files. That is why severities are
//! graded and the Brain combines independent signals instead of any single
//! rule auto-blocking.

use crate::watcher::{FileEventKind, TimedFileEvent};
use crate::{signal, Signal, TargetKind};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RansomwareConfig {
    /// Sliding window for rate rules.
    pub window_ms: u64,
    pub mass_rename_threshold: usize,
    pub mass_delete_threshold: usize,
    pub extension_burst_threshold: usize,
    pub high_entropy_threshold: usize,
    /// Shannon entropy (bits/byte) at/above which a write looks encrypted.
    pub entropy_cutoff: f64,
}

impl Default for RansomwareConfig {
    fn default() -> Self {
        Self {
            window_ms: 60_000,
            mass_rename_threshold: 20,
            mass_delete_threshold: 20,
            extension_burst_threshold: 10,
            high_entropy_threshold: 10,
            entropy_cutoff: 7.5,
        }
    }
}

/// Shannon entropy in bits per byte (0.0 for empty/constant, ~8.0 for random).
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Extensions ransomware families append/replace with.
const RANSOM_EXTS: &[&str] = &[
    "locked", "encrypted", "enc", "crypt", "crypto", "crypted", "lock", "pay", "ransom",
    "lockedfile", "encry", "zzzzz", "micro", "ttt", "xxx", "cerber", "locky", "zepto", "odin",
    "aesir", "thor", "wallet", "onion", "fun", "gws", "sage", "arena", "cobra", "dharma",
    "phobos", "makop", "stop", "djvu", "ryuk", "conti", "hive", "blackcat", "alphv",
];

/// Extensions a normal document/photo/archive legitimately ends up with.
/// Renaming a known document to something outside this set counts toward the
/// extension-burst rule; renaming to a ransom extension always counts.
const KNOWN_EXTS: &[&str] = &[
    "txt", "md", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "jpg", "jpeg", "png", "gif",
    "bmp", "webp", "mp3", "mp4", "mov", "avi", "zip", "rar", "7z", "tar", "gz", "csv", "json",
    "xml", "html", "htm", "exe", "dll", "msi", "bat", "ps1", "tmp", "bak", "log", "db", "sqlite",
    "odt", "ods", "rtf", "heic", "svg", "wav", "flac", "mkv", "iso", "img", "lnk", "url",
];

fn extension_of(path: &Path) -> Option<String> {
    path.extension()
        .map(|e| e.to_string_lossy().to_lowercase())
}

/// Does this event look like a document being turned into an encrypted blob?
pub fn is_suspicious_extension_change(from: Option<&Path>, to: &Path) -> bool {
    let Some(new_ext) = extension_of(to) else { return false };
    if RANSOM_EXTS.contains(&new_ext.as_str()) {
        return true;
    }
    // doc.docx -> doc.docx.<random>  (appended unknown extension)
    if let Some(stem) = to.file_stem() {
        if let Some(inner) = extension_of(Path::new(stem)) {
            if KNOWN_EXTS.contains(&inner.as_str()) && !KNOWN_EXTS.contains(&new_ext.as_str()) {
                return true;
            }
        }
    }
    // doc.docx -> doc.<unknown>
    if let Some(from) = from {
        if let Some(old_ext) = extension_of(from) {
            if KNOWN_EXTS.contains(&old_ext.as_str())
                && !KNOWN_EXTS.contains(&new_ext.as_str())
                && old_ext != new_ext
            {
                return true;
            }
        }
    }
    false
}

/// Ransom-note filename patterns. Deliberately requires a decrypt/recover
/// flavour so a plain `README.txt` in a software folder stays quiet.
pub fn is_ransom_note_name(file_name: &str) -> bool {
    let name = file_name.to_lowercase();
    let stem = name.rsplit_once('.').map(|(s, _)| s).unwrap_or(&name);
    const STRONG: &[&str] = &[
        "readme_decrypt", "readme-decrypt", "how_to_decrypt", "how-to-decrypt",
        "how to decrypt", "decrypt_instructions", "decrypt-instructions",
        "instructions_decrypt", "restore_files", "restore-files", "recover_files",
        "recover-files", "files_encrypted", "your_files", "ransom_note", "ransom-note",
        "help_decrypt", "help-decrypt", "decrypt_files", "unlock_files", "readme_for_decrypt",
        "how_to_recover", "how_to_restore", "attention_readme", "!readme!", "_readme",
        "readme!!!", "decryption_instructions", "what_happened_to_my_files",
    ];
    if STRONG.iter().any(|p| stem.contains(p)) {
        return true;
    }
    // e.g. "DECRYPT_ME.txt", "RECOVER_YOUR_FILES.html"
    (stem.contains("decrypt") || stem.contains("ransom"))
        && (name.ends_with(".txt") || name.ends_with(".html") || name.ends_with(".hta") || name.ends_with(".png"))
}

#[derive(Debug, Default)]
struct RuleState {
    times: VecDeque<u64>,
    fired: bool,
}

impl RuleState {
    /// Record an occurrence; return true exactly when the threshold is
    /// crossed (and not again until the window drains below it).
    fn record(&mut self, at_ms: u64, window_ms: u64, threshold: usize) -> bool {
        while let Some(&front) = self.times.front() {
            if at_ms.saturating_sub(front) > window_ms {
                self.times.pop_front();
            } else {
                break;
            }
        }
        if self.times.len() < threshold {
            self.fired = false;
        }
        self.times.push_back(at_ms);
        if self.times.len() >= threshold && !self.fired {
            self.fired = true;
            return true;
        }
        false
    }
    fn count(&self) -> usize {
        self.times.len()
    }
}

#[derive(Debug)]
pub struct RansomwareDetector {
    cfg: RansomwareConfig,
    renames: RuleState,
    deletes: RuleState,
    ext_changes: RuleState,
    high_entropy: RuleState,
    notes_seen: Vec<String>,
}

impl Default for RansomwareDetector {
    fn default() -> Self {
        Self::new(RansomwareConfig::default())
    }
}

impl RansomwareDetector {
    pub fn new(cfg: RansomwareConfig) -> Self {
        Self {
            cfg,
            renames: RuleState::default(),
            deletes: RuleState::default(),
            ext_changes: RuleState::default(),
            high_entropy: RuleState::default(),
            notes_seen: Vec::new(),
        }
    }

    pub fn config(&self) -> &RansomwareConfig {
        &self.cfg
    }

    /// Ingest one event; returns any signals this event triggered.
    pub fn ingest(&mut self, tev: &TimedFileEvent) -> Vec<Signal> {
        let ev = &tev.event;
        let at = tev.at_ms;
        let w = self.cfg.window_ms;
        let mut out = Vec::new();
        let target = Some(ev.path.display().to_string());

        // Ransom note: single file is enough.
        if matches!(ev.kind, FileEventKind::Created | FileEventKind::Renamed) {
            if let Some(name) = ev.path.file_name().map(|n| n.to_string_lossy().to_string()) {
                let key = ev.path.display().to_string();
                if is_ransom_note_name(&name) && !self.notes_seen.contains(&key) {
                    self.notes_seen.push(key);
                    out.push(signal(
                        "ransom_note",
                        92.0,
                        0.9,
                        format!("A file named like a ransom note appeared: {name}. Ransomware often leaves decryption instructions in every folder it encrypts."),
                        target.clone(),
                        Some(TargetKind::File),
                    ));
                }
            }
        }

        match ev.kind {
            FileEventKind::Renamed => {
                if self.renames.record(at, w, self.cfg.mass_rename_threshold) {
                    out.push(signal(
                        "mass_rename",
                        80.0,
                        0.8,
                        format!(
                            "{} files were renamed within {} seconds. Mass-renaming is a classic ransomware behaviour.",
                            self.renames.count(),
                            w / 1000
                        ),
                        target.clone(),
                        Some(TargetKind::File),
                    ));
                }
            }
            FileEventKind::Removed => {
                if self.deletes.record(at, w, self.cfg.mass_delete_threshold) {
                    out.push(signal(
                        "mass_delete",
                        75.0,
                        0.75,
                        format!(
                            "{} files were deleted within {} seconds, which can mean files are being destroyed or replaced with encrypted copies.",
                            self.deletes.count(),
                            w / 1000
                        ),
                        target.clone(),
                        Some(TargetKind::File),
                    ));
                }
            }
            _ => {}
        }

        if matches!(ev.kind, FileEventKind::Renamed | FileEventKind::Created)
            && is_suspicious_extension_change(ev.from.as_deref(), &ev.path)
            && self.ext_changes.record(at, w, self.cfg.extension_burst_threshold)
        {
            out.push(signal(
                "extension_change_burst",
                90.0,
                0.88,
                format!(
                    "{} files were changed to encrypted-looking extensions (like .locked) within {} seconds.",
                    self.ext_changes.count(),
                    w / 1000
                ),
                target.clone(),
                Some(TargetKind::File),
            ));
        }

        if matches!(ev.kind, FileEventKind::Created | FileEventKind::Modified) {
            if let Some(e) = tev.entropy {
                if e >= self.cfg.entropy_cutoff
                    && self.high_entropy.record(at, w, self.cfg.high_entropy_threshold)
                {
                    out.push(signal(
                        "high_entropy_writes",
                        78.0,
                        0.72,
                        format!(
                            "{} files were written with encrypted-looking (high-entropy) content within {} seconds.",
                            self.high_entropy.count(),
                            w / 1000
                        ),
                        target,
                        Some(TargetKind::File),
                    ));
                }
            }
        }
        out
    }

    /// Convenience: ingest a batch, collecting all signals.
    pub fn ingest_all(&mut self, events: &[TimedFileEvent]) -> Vec<Signal> {
        events.iter().flat_map(|e| self.ingest(e)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watcher::FileEvent;
    use std::path::PathBuf;

    fn rename(i: usize, at: u64) -> TimedFileEvent {
        FileEvent::renamed(
            format!("/docs/file{i}.docx"),
            format!("/docs/file{i}.docx.locked"),
        )
        .timed(at)
    }

    #[test]
    fn entropy_sanity() {
        assert_eq!(entropy(b""), 0.0);
        assert!(entropy(b"aaaaaaaaaaaaaaaa") < 0.1);
        assert!(entropy(b"the quick brown fox jumps over the lazy dog") < 5.0);
        let randomish: Vec<u8> = (0..4096u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        assert!(entropy(&randomish) > 7.5, "got {}", entropy(&randomish));
    }

    #[test]
    fn ransom_note_names() {
        for n in [
            "README_DECRYPT.txt", "HOW_TO_DECRYPT.html", "_README.txt",
            "restore_files.txt", "DECRYPT_ME.txt", "your_files_are_encrypted.txt",
        ] {
            assert!(is_ransom_note_name(n), "{n}");
        }
        for n in ["README.txt", "readme.md", "notes.txt", "decrypt.py", "photo.jpg"] {
            assert!(!is_ransom_note_name(n), "{n}");
        }
    }

    #[test]
    fn extension_change_classification() {
        let p = |s: &str| PathBuf::from(s);
        assert!(is_suspicious_extension_change(Some(&p("/a.docx")), &p("/a.locked")));
        assert!(is_suspicious_extension_change(Some(&p("/a.docx")), &p("/a.docx.xyz123")));
        assert!(is_suspicious_extension_change(Some(&p("/a.docx")), &p("/a.qwerty")));
        assert!(!is_suspicious_extension_change(Some(&p("/a.docx")), &p("/a.pdf")));
        assert!(!is_suspicious_extension_change(Some(&p("/a.txt")), &p("/b.txt")));
        assert!(!is_suspicious_extension_change(None, &p("/photo.jpg")));
        assert!(is_suspicious_extension_change(None, &p("/photo.jpg.encrypted")));
    }

    #[test]
    fn mass_rename_and_extension_burst_fire_once() {
        let mut det = RansomwareDetector::default();
        let mut signals = Vec::new();
        for i in 0..30 {
            signals.extend(det.ingest(&rename(i, 1_000 + i as u64 * 100)));
        }
        let kinds: Vec<&str> = signals.iter().map(|s| s.kind.as_str()).collect();
        assert_eq!(kinds.iter().filter(|k| **k == "mass_rename").count(), 1);
        assert_eq!(kinds.iter().filter(|k| **k == "extension_change_burst").count(), 1);
        // Brain verdict on the combined evidence: dangerous.
        assert!(crate::evaluate_risk(signals).score >= 70);
    }

    #[test]
    fn slow_normal_activity_is_quiet() {
        let mut det = RansomwareDetector::default();
        let mut signals = Vec::new();
        // A few renames spread over an hour: outside the 60s window.
        for i in 0..10 {
            signals.extend(det.ingest(
                &FileEvent::renamed(format!("/docs/a{i}.txt"), format!("/docs/b{i}.txt"))
                    .timed(i as u64 * 600_000),
            ));
        }
        assert!(signals.is_empty());
    }

    #[test]
    fn high_entropy_and_delete_and_note_rules() {
        let mut det = RansomwareDetector::default();
        let mut signals = Vec::new();
        for i in 0..12 {
            signals.extend(det.ingest(
                &FileEvent::new(format!("/docs/f{i}.bin"), FileEventKind::Modified)
                    .timed(5_000 + i as u64 * 50)
                    .with_entropy(7.9),
            ));
        }
        for i in 0..25 {
            signals.extend(det.ingest(
                &FileEvent::new(format!("/docs/d{i}.docx"), FileEventKind::Removed)
                    .timed(10_000 + i as u64 * 50),
            ));
        }
        signals.extend(det.ingest(
            &FileEvent::new("/docs/README_DECRYPT.txt", FileEventKind::Created).timed(20_000),
        ));
        // Same note again: no duplicate.
        signals.extend(det.ingest(
            &FileEvent::new("/docs/README_DECRYPT.txt", FileEventKind::Created).timed(21_000),
        ));
        let kinds: Vec<&str> = signals.iter().map(|s| s.kind.as_str()).collect();
        assert!(kinds.contains(&"high_entropy_writes"));
        assert!(kinds.contains(&"mass_delete"));
        assert_eq!(kinds.iter().filter(|k| **k == "ransom_note").count(), 1);
    }
}
