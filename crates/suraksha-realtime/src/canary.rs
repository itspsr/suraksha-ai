//! Canary (honeypot) files in protected folders. Ransomware that sweeps a
//! folder will encrypt/rename/delete a canary like any other document; a
//! tampered canary is therefore a high-confidence signal. Canary content is
//! deterministic filler with a known SHA-256 — no personal data.
//!
//! Limits: canaries only help if placed where the malware goes and checked
//! (or watched) promptly; malware that skips hidden/small files, or targets
//! only specific extensions, may miss them. Use several names/extensions.

use crate::hash::sha256_hex;
use crate::watcher::{FileEvent, FileEventKind};
use crate::{signal, Result, Signal, TargetKind};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Extensions ransomware commonly targets; rotate through them.
const CANARY_EXTS: [&str; 6] = ["docx", "xlsx", "pdf", "jpg", "txt", "pptx"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryFile {
    pub path: PathBuf,
    /// SHA-256 hex of the exact expected content.
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanaryStatus {
    Intact,
    /// Content changed (encrypted/overwritten).
    Modified,
    /// Gone, and no same-content file found beside it.
    Missing,
    /// Gone from its path, but identical content found at `found_at`
    /// (classic mass-rename).
    Renamed { found_at: PathBuf },
}

pub fn canary_name(index: usize) -> String {
    // Hidden-ish on Unix (dotfile); innocuous-looking document name.
    format!(".suraksha-canary-{index}.{}", CANARY_EXTS[index % CANARY_EXTS.len()])
}

/// Deterministic filler content for canary `index` (~2 KiB of varied text so
/// it does not look like an empty/zero file to a sweeper).
pub fn canary_content(index: usize) -> Vec<u8> {
    let mut out = String::new();
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15 ^ (index as u64).wrapping_mul(0x2545_f491);
    while out.len() < 2048 {
        // xorshift64* — content only needs to be stable, not secret.
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let n = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        out.push_str(&format!(
            "SurakshaAI canary {index}: integrity check file, do not edit. Ref {n:016x}. \
             If this file changes unexpectedly, something may be encrypting this folder.\n"
        ));
    }
    out.into_bytes()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CanaryManager {
    pub canaries: Vec<CanaryFile>,
}

impl CanaryManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Create `count` canaries in `dir` (created if needed). Existing intact
    /// canaries are adopted; a pre-existing *different* file at a canary path
    /// is never overwritten — that slot is skipped and reported in the count
    /// difference. Returns how many canaries are now tracked for `dir`.
    pub fn create_in(&mut self, dir: &Path, count: usize) -> Result<usize> {
        std::fs::create_dir_all(dir)?;
        let mut tracked = 0;
        for i in 0..count {
            let path = dir.join(canary_name(i));
            let content = canary_content(i);
            let hash = sha256_hex(&content);
            match std::fs::read(&path) {
                Ok(existing) if sha256_hex(&existing) == hash => {}
                Ok(_) => continue, // someone else's file: never clobber
                Err(_) => std::fs::write(&path, &content)?,
            }
            if !self.canaries.iter().any(|c| c.path == path) {
                self.canaries.push(CanaryFile {
                    path,
                    sha256: hash,
                    size: content.len() as u64,
                });
            }
            tracked += 1;
        }
        Ok(tracked)
    }

    /// Create canaries in every protected folder.
    pub fn create_in_all(&mut self, dirs: &[PathBuf], count_per_dir: usize) -> Result<usize> {
        let mut total = 0;
        for d in dirs {
            total += self.create_in(d, count_per_dir)?;
        }
        Ok(total)
    }

    pub fn status_of(&self, canary: &CanaryFile) -> CanaryStatus {
        match std::fs::read(&canary.path) {
            Ok(bytes) => {
                if sha256_hex(&bytes) == canary.sha256 {
                    CanaryStatus::Intact
                } else {
                    CanaryStatus::Modified
                }
            }
            Err(_) => {
                // Renamed? Look for identical content among siblings.
                if let Some(parent) = canary.path.parent() {
                    if let Ok(entries) = std::fs::read_dir(parent) {
                        for e in entries.flatten() {
                            let p = e.path();
                            if p != canary.path && p.is_file() {
                                if let Ok(bytes) = std::fs::read(&p) {
                                    if bytes.len() as u64 == canary.size
                                        && sha256_hex(&bytes) == canary.sha256
                                    {
                                        return CanaryStatus::Renamed { found_at: p };
                                    }
                                }
                            }
                        }
                    }
                }
                CanaryStatus::Missing
            }
        }
    }

    /// Check every canary; one Signal per tampered canary.
    pub fn check(&self) -> Vec<Signal> {
        self.canaries
            .iter()
            .filter_map(|c| match self.status_of(c) {
                CanaryStatus::Intact => None,
                status => Some(tamper_signal(c, &status)),
            })
            .collect()
    }

    pub fn is_canary(&self, path: &Path) -> bool {
        self.canaries.iter().any(|c| c.path == path)
    }

    /// Fast path from the file watcher: a modify/remove/rename touching a
    /// canary path is a signal without waiting for the next full check.
    /// (Creation is expected — that's us planting it.)
    pub fn handle_event(&self, ev: &FileEvent) -> Option<Signal> {
        let touched = self
            .canaries
            .iter()
            .find(|c| c.path == ev.path || ev.from.as_deref() == Some(c.path.as_path()))?;
        match ev.kind {
            FileEventKind::Created => None,
            FileEventKind::Modified => Some(tamper_signal(touched, &CanaryStatus::Modified)),
            FileEventKind::Removed => Some(tamper_signal(touched, &CanaryStatus::Missing)),
            FileEventKind::Renamed => Some(tamper_signal(
                touched,
                &CanaryStatus::Renamed { found_at: ev.path.clone() },
            )),
        }
    }

    /// Remove canary files we planted (e.g. user disables protection).
    /// Only deletes files whose content still matches — never user data.
    pub fn remove_all(&mut self) -> usize {
        let mut removed = 0;
        for c in &self.canaries {
            if self.status_of(c) == CanaryStatus::Intact && std::fs::remove_file(&c.path).is_ok() {
                removed += 1;
            }
        }
        self.canaries.clear();
        removed
    }
}

fn tamper_signal(canary: &CanaryFile, status: &CanaryStatus) -> Signal {
    let (kind, severity, evidence) = match status {
        CanaryStatus::Modified => (
            "canary_modified",
            95.0,
            format!(
                "A protected canary file was modified ({}). Something may be encrypting or overwriting files in this folder.",
                canary.path.display()
            ),
        ),
        CanaryStatus::Missing => (
            "canary_deleted",
            90.0,
            format!(
                "A protected canary file was deleted ({}). Something may be destroying files in this folder.",
                canary.path.display()
            ),
        ),
        CanaryStatus::Renamed { found_at } => (
            "canary_renamed",
            95.0,
            format!(
                "A protected canary file was renamed to {}. Mass-renaming is a classic ransomware behaviour.",
                found_at.display()
            ),
        ),
        CanaryStatus::Intact => unreachable!("intact canaries produce no signal"),
    };
    signal(
        kind,
        severity,
        0.95,
        evidence,
        Some(canary.path.display().to_string()),
        Some(TargetKind::File),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evaluate_risk;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "suraksha-canary-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn intact_canaries_are_quiet_and_tamper_alerts() {
        let dir = temp_dir("tamper");
        let mut mgr = CanaryManager::new();
        assert_eq!(mgr.create_in(&dir, 3).unwrap(), 3);
        assert!(mgr.check().is_empty());

        // Simulate encryption overwrite.
        std::fs::write(&mgr.canaries[0].path, b"garbled-bytes").unwrap();
        // Simulate deletion.
        std::fs::remove_file(&mgr.canaries[1].path).unwrap();
        // Simulate mass-rename.
        let renamed = mgr.canaries[2].path.with_extension("pdf.locked");
        std::fs::rename(&mgr.canaries[2].path, &renamed).unwrap();

        let signals = mgr.check();
        assert_eq!(signals.len(), 3);
        let kinds: Vec<&str> = signals.iter().map(|s| s.kind.as_str()).collect();
        assert!(kinds.contains(&"canary_modified"));
        assert!(kinds.contains(&"canary_deleted"));
        assert!(kinds.contains(&"canary_renamed"));
        // Brain must treat this as dangerous.
        assert!(evaluate_risk(signals).score >= 70);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn never_clobbers_existing_user_file() {
        let dir = temp_dir("clobber");
        let path = dir.join(canary_name(0));
        std::fs::write(&path, b"user data").unwrap();
        let mut mgr = CanaryManager::new();
        assert_eq!(mgr.create_in(&dir, 2).unwrap(), 1); // slot 0 skipped
        assert_eq!(std::fs::read(&path).unwrap(), b"user data");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn watcher_event_on_canary_alerts() {
        let dir = temp_dir("event");
        let mut mgr = CanaryManager::new();
        mgr.create_in(&dir, 1).unwrap();
        let p = mgr.canaries[0].path.clone();
        assert!(mgr.handle_event(&FileEvent::new(&p, FileEventKind::Created)).is_none());
        let s = mgr
            .handle_event(&FileEvent::renamed(&p, p.with_extension("docx.locked")))
            .unwrap();
        assert_eq!(s.kind, "canary_renamed");
        assert!(mgr
            .handle_event(&FileEvent::new(dir.join("other.txt"), FileEventKind::Modified))
            .is_none());
        assert_eq!(mgr.remove_all(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }
}
