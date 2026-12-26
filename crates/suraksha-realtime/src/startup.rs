//! Startup (persistence) entries: Windows registry Run/RunOnce keys plus
//! the Startup folder. On non-Windows the registry part is honestly reported
//! as unsupported and the XDG autostart folder is listed instead, so the
//! diffing logic can still be exercised.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupSource {
    RegistryRun,
    RegistryRunOnce,
    StartupFolder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupScope {
    User,
    Machine,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupEntry {
    pub name: String,
    /// Command line (registry value) or file path (Startup folder).
    pub command: String,
    pub source: StartupSource,
    pub scope: StartupScope,
}

impl StartupEntry {
    /// Stable identity for diffing: same slot, possibly new command.
    pub fn key(&self) -> String {
        format!("{:?}/{:?}/{}", self.source, self.scope, self.name.to_lowercase())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartupReport {
    pub entries: Vec<StartupEntry>,
    /// True only where the registry was actually read (Windows).
    pub registry_available: bool,
    /// Plain-language notes about anything that could not be read.
    pub notes: Vec<String>,
}

/// List a Startup/autostart folder. Cross-platform and pure-ish (fs read).
pub fn list_startup_folder(dir: &Path, scope: StartupScope) -> Vec<StartupEntry> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let path = e.path();
            if path.is_file() {
                if let Some(name) = path.file_name().map(|n| n.to_string_lossy().to_string()) {
                    if name.eq_ignore_ascii_case("desktop.ini") {
                        continue;
                    }
                    out.push(StartupEntry {
                        name,
                        command: path.display().to_string(),
                        source: StartupSource::StartupFolder,
                        scope,
                    });
                }
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Startup folders for this OS (user + machine where applicable).
pub fn startup_folders() -> Vec<(PathBuf, StartupScope)> {
    let mut out = Vec::new();
    if cfg!(windows) {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            out.push((
                PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
                StartupScope::User,
            ));
        }
        if let Some(pd) = std::env::var_os("ProgramData") {
            out.push((
                PathBuf::from(pd).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"),
                StartupScope::Machine,
            ));
        }
    } else if let Some(home) = std::env::var_os("HOME") {
        // XDG autostart: the Linux equivalent of the Startup folder.
        out.push((PathBuf::from(home).join(".config/autostart"), StartupScope::User));
        out.push((PathBuf::from("/etc/xdg/autostart"), StartupScope::Machine));
    }
    out
}

#[cfg(windows)]
fn read_registry_entries(report: &mut StartupReport) {
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
    use winreg::RegKey;

    let hives = [
        (HKEY_CURRENT_USER, StartupScope::User),
        (HKEY_LOCAL_MACHINE, StartupScope::Machine),
    ];
    let keys = [
        (r"Software\Microsoft\Windows\CurrentVersion\Run", StartupSource::RegistryRun),
        (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", StartupSource::RegistryRunOnce),
        // 32-bit view on 64-bit Windows, machine hive only in practice.
        (r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", StartupSource::RegistryRun),
    ];
    for (hive, scope) in hives {
        let root = RegKey::predef(hive);
        for (subkey, source) in &keys {
            if scope == StartupScope::User && subkey.contains("WOW6432Node") {
                continue;
            }
            match root.open_subkey(subkey) {
                Ok(key) => {
                    for item in key.enum_values() {
                        if let Ok((name, _value)) = item {
                            // String values are the norm; fall back to a
                            // placeholder rather than dropping the entry.
                            let command = key
                                .get_value::<String, _>(&name)
                                .unwrap_or_else(|_| "<non-string registry value>".to_string());
                            report.entries.push(StartupEntry {
                                name,
                                command,
                                source: *source,
                                scope,
                            });
                        }
                    }
                }
                Err(e) => report
                    .notes
                    .push(format!("Could not read registry key {subkey} ({scope:?}): {e}")),
            }
        }
    }
    report.registry_available = true;
}

/// Read all startup entries available on this platform.
pub fn read_startup_entries() -> StartupReport {
    let mut report = StartupReport::default();
    #[cfg(windows)]
    read_registry_entries(&mut report);
    #[cfg(not(windows))]
    report.notes.push(
        "Windows registry Run/RunOnce keys are not available on this operating system; \
         only the autostart folder was checked."
            .to_string(),
    );
    for (dir, scope) in startup_folders() {
        report.entries.extend(list_startup_folder(&dir, scope));
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_startup_folder_skipping_desktop_ini() {
        let dir = std::env::temp_dir().join(format!("suraksha-startup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("MyApp.lnk"), b"x").unwrap();
        std::fs::write(dir.join("desktop.ini"), b"x").unwrap();
        let entries = list_startup_folder(&dir, StartupScope::User);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "MyApp.lnk");
        assert_eq!(entries[0].source, StartupSource::StartupFolder);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_folder_is_empty_not_error() {
        assert!(list_startup_folder(Path::new("/nonexistent-suraksha-dir"), StartupScope::User).is_empty());
    }

    #[test]
    fn report_is_honest_about_registry() {
        let report = read_startup_entries();
        if cfg!(windows) {
            assert!(report.registry_available);
        } else {
            assert!(!report.registry_available);
            assert!(report.notes.iter().any(|n| n.contains("registry")));
        }
    }
}
