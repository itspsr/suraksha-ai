//! Persistence diffing: snapshot startup entries + scheduled tasks, then
//! diff a later snapshot against it. New/changed persistence is how malware
//! survives reboot, so it is signalled for the Brain (never auto-removed).
//! Legitimate installers also add startup entries — hence graded severity
//! and "review this" wording, not a malware verdict.

use crate::startup::{read_startup_entries, StartupEntry};
use crate::tasks::{query_scheduled_tasks, ScheduledTask};
use crate::{now_ms, signal, Result, Signal, TargetKind};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistenceSnapshot {
    pub taken_at_ms: u64,
    pub startup: Vec<StartupEntry>,
    pub tasks: Vec<ScheduledTask>,
    /// Notes about sources that could not be read (e.g. schtasks off Windows),
    /// so an empty task list is never mistaken for "no tasks exist".
    #[serde(default)]
    pub notes: Vec<String>,
}

impl PersistenceSnapshot {
    pub fn new(startup: Vec<StartupEntry>, tasks: Vec<ScheduledTask>) -> Self {
        Self { taken_at_ms: now_ms(), startup, tasks, notes: Vec::new() }
    }

    /// Capture the current machine state. Unavailable sources are noted,
    /// not faked.
    pub fn capture() -> Self {
        let report = read_startup_entries();
        let mut notes = report.notes;
        let tasks = match query_scheduled_tasks() {
            Ok(t) => t,
            Err(e) => {
                notes.push(e.to_string());
                Vec::new()
            }
        };
        Self {
            taken_at_ms: now_ms(),
            startup: report.entries,
            tasks,
            notes,
        }
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn from_json(s: &str) -> Result<Self> {
        Ok(serde_json::from_str(s)?)
    }
}

/// Diff `old` -> `new`: signals for new or changed startup entries and
/// scheduled tasks. Removals are not signalled (usually uninstalls).
pub fn diff_snapshots(old: &PersistenceSnapshot, new: &PersistenceSnapshot) -> Vec<Signal> {
    let mut out = Vec::new();

    let old_startup: HashMap<String, &StartupEntry> =
        old.startup.iter().map(|e| (e.key(), e)).collect();
    for entry in &new.startup {
        match old_startup.get(&entry.key()) {
            None => out.push(signal(
                "new_startup_entry",
                65.0,
                0.7,
                format!(
                    "A new program will start automatically with Windows: {} ({:?}). If you did not install it, review it.",
                    entry.name, entry.source
                ),
                Some(entry.command.clone()),
                Some(TargetKind::File),
            )),
            Some(prev) if prev.command != entry.command => out.push(signal(
                "changed_startup_entry",
                78.0,
                0.8,
                format!(
                    "The automatic-start command for {} changed. Hijacking an existing startup entry is a known persistence trick.",
                    entry.name
                ),
                Some(entry.command.clone()),
                Some(TargetKind::File),
            )),
            _ => {}
        }
    }

    let old_tasks: HashMap<String, &ScheduledTask> =
        old.tasks.iter().map(|t| (t.key(), t)).collect();
    for task in &new.tasks {
        match old_tasks.get(&task.key()) {
            None => {
                // Microsoft's own tasks churn with updates; still note them
                // at lower severity rather than hiding them.
                let microsoft = task.name.to_lowercase().starts_with(r"\microsoft\\");
                out.push(signal(
                    "new_scheduled_task",
                    if microsoft { 35.0 } else { 62.0 },
                    0.65,
                    format!(
                        "A new scheduled task was created: {}. Scheduled tasks can relaunch malware after reboot.",
                        task.name
                    ),
                    task.command.clone().or_else(|| Some(task.name.clone())),
                    Some(TargetKind::File),
                ));
            }
            Some(prev) if prev.command != task.command && task.command.is_some() => {
                out.push(signal(
                    "changed_scheduled_task",
                    75.0,
                    0.78,
                    format!(
                        "The command run by scheduled task {} changed.",
                        task.name
                    ),
                    task.command.clone(),
                    Some(TargetKind::File),
                ));
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::startup::{StartupScope, StartupSource};

    fn entry(name: &str, cmd: &str) -> StartupEntry {
        StartupEntry {
            name: name.into(),
            command: cmd.into(),
            source: StartupSource::RegistryRun,
            scope: StartupScope::User,
        }
    }
    fn task(name: &str, cmd: &str) -> ScheduledTask {
        ScheduledTask {
            name: name.into(),
            status: "Ready".into(),
            next_run_time: None,
            last_run_time: None,
            command: Some(cmd.into()),
            author: None,
        }
    }

    #[test]
    fn diff_flags_new_and_changed_only() {
        let old = PersistenceSnapshot::new(
            vec![entry("OneDrive", "onedrive.exe"), entry("Teams", "teams.exe")],
            vec![task(r"\GoogleUpdate", "googleupdate.exe")],
        );
        let new = PersistenceSnapshot::new(
            vec![
                entry("OneDrive", "onedrive.exe"),
                entry("Teams", "powershell -w hidden -enc AAAA"), // hijacked
                entry("Evil", "evil.exe"),                       // new
            ],
            vec![
                task(r"\GoogleUpdate", "googleupdate.exe"),
                task(r"\EvilTask", "evil.exe"), // new
            ],
        );
        let signals = diff_snapshots(&old, &new);
        let kinds: Vec<&str> = signals.iter().map(|s| s.kind.as_str()).collect();
        assert_eq!(signals.len(), 3);
        assert!(kinds.contains(&"changed_startup_entry"));
        assert!(kinds.contains(&"new_startup_entry"));
        assert!(kinds.contains(&"new_scheduled_task"));
        // Identical snapshots: quiet. Removals: quiet.
        assert!(diff_snapshots(&new, &new).is_empty());
        assert!(diff_snapshots(&new, &old).iter().all(|s| !s.kind.starts_with("new_")));
    }

    #[test]
    fn snapshot_json_round_trip() {
        let snap = PersistenceSnapshot::new(vec![entry("A", "a.exe")], vec![task(r"\T", "t.exe")]);
        let back = PersistenceSnapshot::from_json(&snap.to_json().unwrap()).unwrap();
        assert_eq!(back.startup, snap.startup);
        assert_eq!(back.tasks, snap.tasks);
    }

    #[test]
    fn capture_notes_unavailable_sources() {
        let snap = PersistenceSnapshot::capture();
        if !cfg!(windows) {
            assert!(snap.notes.iter().any(|n| n.contains("registry") || n.contains("schtasks")));
            assert!(snap.tasks.is_empty());
        }
    }
}
