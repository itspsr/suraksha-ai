//! v0.4.0 "features 50" additions, Agent B. This crate owns:
//! - 11 download guard ([`assess_new_download`]) — it belongs with the
//!   file watcher: a new file appearing in a download location is a
//!   real-time event, and the decision here is "scan it now / wait until
//!   the browser finishes / ignore", never "block/delete it".
//! - 20 idle-aware scheduler ([`should_run`]) — pure decision logic the
//!   coordinator polls; it does not spawn scans itself.
//! (12–14, 16–19 live in `suraksha-scan::features50`;
//!  21–30 live in `suraksha-firewall::features50`.)

use serde::{Deserialize, Serialize};
use std::path::Path;

// =====================================================================
// 11. Download guard
// =====================================================================

/// Suffixes browsers use while a download is still in flight.
const PARTIAL_SUFFIXES: &[&str] = &[
    ".crdownload", // Chrome/Edge
    ".part",       // Firefox
    ".download",   // Safari
    ".opdownload", // Opera
    ".tmp",
];

const EXECUTABLE_EXTS: &[&str] = &[
    "exe", "msi", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse",
    "wsf", "wsh", "hta", "jar", "lnk", "reg", "apk", "dmg", "pkg", "deb", "rpm",
    "appimage", "sh", "run", "iso", "img",
];

const DOCUMENT_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pptm", "rtf",
    "odt", "ods", "zip", "rar", "7z", "tar", "gz",
];

/// Normalize a path for comparison: forward slashes, lowercase, no
/// trailing slash. (Windows paths are case-insensitive; on Linux this
/// can over-match `Downloads` vs `downloads`, which for a *scan*
/// decision is the safe direction.)
fn normalize_path(p: &str) -> String {
    p.replace('\\', "/")
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

/// Is `path` inside one of `download_dirs`, or inside any folder
/// literally named `Downloads`/`Download`?
pub fn is_download_path(path: &Path, download_dirs: &[String]) -> bool {
    let p = normalize_path(&path.to_string_lossy());
    for dir in download_dirs {
        let d = normalize_path(dir);
        if !d.is_empty() && (p == d || p.starts_with(&format!("{d}/"))) {
            return true;
        }
    }
    p.split('/').any(|c| c == "downloads" || c == "download")
}

pub fn is_partial_download(path: &Path) -> bool {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    PARTIAL_SUFFIXES.iter().any(|s| name.ends_with(s))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DownloadDecision {
    /// Not a download / nothing to do.
    Ignore,
    /// Browser still writing it; re-check when the partial suffix goes.
    WaitForComplete,
    /// Finished download of a type worth scanning before opening.
    ScanNow,
    /// Scan, and warn the user even before results (disguised program etc).
    ScanAndWarn,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadAssessment {
    pub decision: DownloadDecision,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadGuardConfig {
    pub enabled: bool,
    /// Known download folders (from the OS); `Downloads` name match is
    /// always applied as a fallback.
    pub download_dirs: Vec<String>,
    /// Also scan finished documents/archives, not just programs.
    pub scan_documents: bool,
}

impl Default for DownloadGuardConfig {
    fn default() -> Self {
        DownloadGuardConfig {
            enabled: true,
            download_dirs: Vec::new(),
            scan_documents: true,
        }
    }
}

/// Decide what to do about a newly-seen file. Pure logic; the caller
/// (watcher/coordinator) acts on the decision.
pub fn assess_new_download(path: &Path, config: &DownloadGuardConfig) -> DownloadAssessment {
    let mut reasons = Vec::new();
    if !config.enabled {
        return DownloadAssessment {
            decision: DownloadDecision::Ignore,
            reasons: vec!["Download guard disabled".into()],
        };
    }
    if !is_download_path(path, &config.download_dirs) {
        return DownloadAssessment {
            decision: DownloadDecision::Ignore,
            reasons: vec!["Not in a download folder".into()],
        };
    }
    if is_partial_download(path) {
        return DownloadAssessment {
            decision: DownloadDecision::WaitForComplete,
            reasons: vec!["Download still in progress (partial-file suffix)".into()],
        };
    }
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let parts: Vec<&str> = name.rsplit('.').collect();
    let ext = parts.first().copied().unwrap_or("");
    // invoice.pdf.exe — document-looking middle extension, program at end.
    if parts.len() >= 3
        && EXECUTABLE_EXTS.contains(&ext)
        && DOCUMENT_EXTS.contains(&parts[1])
    {
        reasons.push(format!(
            "Double extension .{}.{} disguises a program as a document",
            parts[1], ext
        ));
        return DownloadAssessment {
            decision: DownloadDecision::ScanAndWarn,
            reasons,
        };
    }
    if EXECUTABLE_EXTS.contains(&ext) {
        reasons.push(format!("Downloaded program/script (.{ext})"));
        return DownloadAssessment {
            decision: DownloadDecision::ScanNow,
            reasons,
        };
    }
    if DOCUMENT_EXTS.contains(&ext) {
        if config.scan_documents {
            reasons.push(format!("Downloaded document/archive (.{ext})"));
            return DownloadAssessment {
                decision: DownloadDecision::ScanNow,
                reasons,
            };
        }
        reasons.push("Document scanning disabled in config".into());
        return DownloadAssessment {
            decision: DownloadDecision::Ignore,
            reasons,
        };
    }
    reasons.push(format!("Low-risk file type (.{ext})"));
    DownloadAssessment {
        decision: DownloadDecision::Ignore,
        reasons,
    }
}

// =====================================================================
// 20. Idle-aware scheduler (pure logic)
// =====================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdleSchedulerConfig {
    pub enabled: bool,
    /// Minimum seconds between runs.
    pub interval_secs: u64,
    /// User must have been idle at least this long.
    pub min_idle_secs: u64,
    /// If a run is overdue by more than this, run even if the user is
    /// active (0 = never force). Battery/window rules still apply.
    pub max_defer_secs: u64,
    /// Local-hour window [start, end) in which runs may start;
    /// wraps past midnight when start > end. `None` = any time.
    pub allowed_hours: Option<(u8, u8)>,
    pub require_ac_power: bool,
}

impl Default for IdleSchedulerConfig {
    fn default() -> Self {
        IdleSchedulerConfig {
            enabled: true,
            interval_secs: 24 * 3600,
            min_idle_secs: 300,
            max_defer_secs: 3 * 24 * 3600,
            allowed_hours: None,
            require_ac_power: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SchedulerState {
    pub last_run_unix: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchedulerDecision {
    Run,
    /// Overdue beyond max_defer: run despite user activity.
    RunOverdue,
    Disabled,
    NotDue,
    NotIdle,
    OnBattery,
    OutsideWindow,
}

impl SchedulerDecision {
    pub fn should_run_now(&self) -> bool {
        matches!(self, SchedulerDecision::Run | SchedulerDecision::RunOverdue)
    }
}

fn hour_in_window(hour: u8, window: (u8, u8)) -> bool {
    let (start, end) = (window.0 % 24, window.1 % 24);
    if start == end {
        return true; // degenerate window = all day
    }
    if start < end {
        hour >= start && hour < end
    } else {
        hour >= start || hour < end
    }
}

/// Decide whether a scheduled job should run now. `local_hour` is
/// supplied by the caller (this crate does not guess timezones);
/// `on_ac_power: None` means unknown and does not block.
pub fn should_run(
    now_unix: u64,
    local_hour: u8,
    idle_secs: u64,
    on_ac_power: Option<bool>,
    config: &IdleSchedulerConfig,
    state: &SchedulerState,
) -> SchedulerDecision {
    if !config.enabled || config.interval_secs == 0 {
        return SchedulerDecision::Disabled;
    }
    let due_since = match state.last_run_unix {
        None => now_unix, // never ran: due immediately, not "overdue"
        Some(last) => last.saturating_add(config.interval_secs),
    };
    if now_unix < due_since {
        return SchedulerDecision::NotDue;
    }
    if let Some(window) = config.allowed_hours {
        if !hour_in_window(local_hour % 24, window) {
            return SchedulerDecision::OutsideWindow;
        }
    }
    if config.require_ac_power && on_ac_power == Some(false) {
        return SchedulerDecision::OnBattery;
    }
    if idle_secs >= config.min_idle_secs {
        return SchedulerDecision::Run;
    }
    let overdue_by = now_unix.saturating_sub(due_since);
    if config.max_defer_secs > 0
        && state.last_run_unix.is_some()
        && overdue_by >= config.max_defer_secs
    {
        return SchedulerDecision::RunOverdue;
    }
    SchedulerDecision::NotIdle
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn download_guard_decisions() {
        let cfg = DownloadGuardConfig::default();
        let dl = |n: &str| PathBuf::from(format!("/home/user/Downloads/{n}"));

        assert!(is_download_path(&dl("x.exe"), &[]));
        assert!(is_download_path(
            &PathBuf::from(r"C:\Users\me\Downloads\setup.exe"),
            &[]
        ));
        assert!(!is_download_path(&PathBuf::from("/home/user/Documents/x.exe"), &[]));
        assert!(is_download_path(
            &PathBuf::from("/data/incoming/x.exe"),
            &["/data/incoming".to_string()]
        ));

        assert_eq!(
            assess_new_download(&dl("setup.exe.crdownload"), &cfg).decision,
            DownloadDecision::WaitForComplete
        );
        assert_eq!(
            assess_new_download(&dl("invoice.pdf.exe"), &cfg).decision,
            DownloadDecision::ScanAndWarn
        );
        assert_eq!(
            assess_new_download(&dl("setup.exe"), &cfg).decision,
            DownloadDecision::ScanNow
        );
        assert_eq!(
            assess_new_download(&dl("report.pdf"), &cfg).decision,
            DownloadDecision::ScanNow
        );
        assert_eq!(
            assess_new_download(&dl("photo.jpg"), &cfg).decision,
            DownloadDecision::Ignore
        );
        assert_eq!(
            assess_new_download(&PathBuf::from("/home/user/Documents/setup.exe"), &cfg)
                .decision,
            DownloadDecision::Ignore
        );
    }

    #[test]
    fn idle_scheduler_decisions() {
        let cfg = IdleSchedulerConfig {
            interval_secs: 3600,
            min_idle_secs: 300,
            max_defer_secs: 7200,
            allowed_hours: Some((22, 6)), // night window, wraps
            require_ac_power: true,
            ..Default::default()
        };
        let state = SchedulerState {
            last_run_unix: Some(0),
        };
        // Not due yet.
        assert_eq!(should_run(1000, 23, 9999, Some(true), &cfg, &state), SchedulerDecision::NotDue);
        // Due, idle, in window, on AC -> run.
        assert_eq!(should_run(3600, 23, 600, Some(true), &cfg, &state), SchedulerDecision::Run);
        // Due but user active -> wait.
        assert_eq!(should_run(3600, 23, 10, Some(true), &cfg, &state), SchedulerDecision::NotIdle);
        // Way overdue + active -> forced run.
        assert_eq!(
            should_run(3600 + 7200, 23, 10, Some(true), &cfg, &state),
            SchedulerDecision::RunOverdue
        );
        // Battery blocks even when idle/overdue.
        assert_eq!(
            should_run(3600 + 7200, 23, 600, Some(false), &cfg, &state),
            SchedulerDecision::OnBattery
        );
        // Daytime is outside the night window.
        assert_eq!(
            should_run(3600, 12, 600, Some(true), &cfg, &state),
            SchedulerDecision::OutsideWindow
        );
        // Never ran + idle -> run (not "overdue").
        let fresh = SchedulerState::default();
        assert_eq!(should_run(5000, 2, 600, None, &cfg, &fresh), SchedulerDecision::Run);
        // Disabled.
        let off = IdleSchedulerConfig { enabled: false, ..cfg.clone() };
        assert_eq!(should_run(99999, 23, 600, Some(true), &off, &state), SchedulerDecision::Disabled);
    }
}
