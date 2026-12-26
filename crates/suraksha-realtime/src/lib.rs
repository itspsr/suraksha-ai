//! Agent 2 — Real-time Protection for SurakshaAI.
//!
//! User-mode only: no kernel driver, no minifilter, no ETW/AMSI. This crate
//! *observes* (file events, canaries, processes, persistence) and emits
//! [`Signal`]s for the Brain (`suraksha_core::evaluate_risk`); it never
//! deletes, quarantines or blocks anything itself. Windows Defender stays on.
//!
//! Honest limits:
//! - A watcher sees events after the fact; fast ransomware can encrypt files
//!   before a threshold fires. Canaries + behaviour signals are an early
//!   warning to warn the user / trigger quarantine via the Brain, not a
//!   guarantee of prevention.
//! - Registry / `schtasks` / CIM process enumeration are Windows-only. On
//!   other platforms those readers return an explicit "unsupported" note
//!   (plus whatever cross-platform data exists, e.g. the Startup/autostart
//!   folder and `/proc`), never fabricated data.
//! - Process command lines of other users / elevated processes may be
//!   unreadable without elevation; those processes are reported name-only.

pub mod canary;
pub mod features50;
pub mod config;
pub mod hash;
pub mod persistence;
pub mod process;
pub mod ransomware;
pub mod startup;
pub mod tasks;
pub mod watcher;

pub use canary::{CanaryManager, CanaryStatus};
pub use config::ProtectedFoldersConfig;
pub use persistence::{diff_snapshots, PersistenceSnapshot};
pub use process::{classify_command_line, list_processes, scan_processes, ProcessFlag, ProcessInfo};
pub use ransomware::{entropy, is_ransom_note_name, RansomwareConfig, RansomwareDetector};
pub use startup::{
    parse_crontab, read_startup_entries, startup_folders_for, StartupEntry, StartupReport,
    StartupScope, StartupSource,
};
pub use tasks::{parse_schtasks_csv, query_scheduled_tasks, ScheduledTask};
pub use watcher::{FileEvent, FileEventKind, FileWatcher, TimedFileEvent};

pub use suraksha_core::{evaluate_risk, AgentId, Signal, TargetKind};

use std::fmt;

#[derive(Debug)]
pub enum RealtimeError {
    Io(std::io::Error),
    Json(serde_json::Error),
    Watch(notify::Error),
    /// Feature exists only on another OS; carries a plain-language reason.
    Unsupported(String),
    Invalid(String),
}

impl fmt::Display for RealtimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "io error: {e}"),
            Self::Json(e) => write!(f, "json error: {e}"),
            Self::Watch(e) => write!(f, "file watcher error: {e}"),
            Self::Unsupported(m) => write!(f, "unsupported on this platform: {m}"),
            Self::Invalid(m) => write!(f, "invalid input: {m}"),
        }
    }
}
impl std::error::Error for RealtimeError {}
impl From<std::io::Error> for RealtimeError {
    fn from(e: std::io::Error) -> Self { Self::Io(e) }
}
impl From<serde_json::Error> for RealtimeError {
    fn from(e: serde_json::Error) -> Self { Self::Json(e) }
}
impl From<notify::Error> for RealtimeError {
    fn from(e: notify::Error) -> Self { Self::Watch(e) }
}

pub type Result<T> = std::result::Result<T, RealtimeError>;

/// Build a Brain signal from this agent. Severity 0..=100, confidence 0..=1
/// (the Brain clamps, but keep values honest here too).
pub(crate) fn signal(
    kind: &str,
    severity: f64,
    confidence: f64,
    evidence: String,
    target: Option<String>,
    target_kind: Option<TargetKind>,
) -> Signal {
    Signal {
        agent: AgentId::Realtime,
        kind: kind.to_string(),
        severity: severity.clamp(0.0, 100.0),
        confidence: confidence.clamp(0.0, 1.0),
        evidence,
        target,
        target_kind,
    }
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
