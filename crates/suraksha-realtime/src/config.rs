//! Protected-folders configuration: which folders get watched + canaries,
//! persisted as JSON.

use crate::ransomware::RansomwareConfig;
use crate::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectedFoldersConfig {
    pub folders: Vec<PathBuf>,
    #[serde(default = "default_canary_count")]
    pub canary_count_per_folder: usize,
    #[serde(default = "default_true")]
    pub watch_recursively: bool,
    #[serde(default)]
    pub ransomware: RansomwareConfig,
}

fn default_canary_count() -> usize { 3 }
fn default_true() -> bool { true }

impl Default for ProtectedFoldersConfig {
    fn default() -> Self {
        Self {
            folders: Self::default_folders(),
            canary_count_per_folder: default_canary_count(),
            watch_recursively: true,
            ransomware: RansomwareConfig::default(),
        }
    }
}

impl ProtectedFoldersConfig {
    /// Documents / Desktop / Pictures under the user's home, when a home
    /// directory is known. Only existing folders are returned.
    pub fn default_folders() -> Vec<PathBuf> {
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from);
        match home {
            Some(h) => ["Documents", "Desktop", "Pictures"]
                .iter()
                .map(|d| h.join(d))
                .filter(|p| p.is_dir())
                .collect(),
            None => Vec::new(),
        }
    }

    pub fn new(folders: Vec<PathBuf>) -> Self {
        Self { folders, ..Self::default() }
    }

    /// Folders that currently exist (watch/canary targets); missing ones are
    /// skipped rather than created silently in the user's profile.
    pub fn existing_folders(&self) -> Vec<PathBuf> {
        self.folders.iter().filter(|p| p.is_dir()).cloned().collect()
    }

    pub fn add_folder(&mut self, folder: PathBuf) {
        if !self.folders.contains(&folder) {
            self.folders.push(folder);
        }
    }

    pub fn remove_folder(&mut self, folder: &Path) {
        self.folders.retain(|p| p != folder);
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn from_json(s: &str) -> Result<Self> {
        Ok(serde_json::from_str(s)?)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, self.to_json()?)?;
        Ok(())
    }

    /// Load from `path`; a missing file yields defaults (first run), a
    /// corrupt file is an error so the user learns their config broke.
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(s) => Self::from_json(&s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_round_trip_and_defaults() {
        let mut cfg = ProtectedFoldersConfig::new(vec![PathBuf::from("/home/u/Documents")]);
        cfg.add_folder(PathBuf::from("/home/u/Desktop"));
        cfg.add_folder(PathBuf::from("/home/u/Desktop")); // no duplicate
        assert_eq!(cfg.folders.len(), 2);
        let back = ProtectedFoldersConfig::from_json(&cfg.to_json().unwrap()).unwrap();
        assert_eq!(back.folders, cfg.folders);
        assert_eq!(back.canary_count_per_folder, 3);
        assert!(back.watch_recursively);

        // Minimal JSON gets defaults for the rest.
        let minimal = ProtectedFoldersConfig::from_json(r#"{"folders":["/tmp"]}"#).unwrap();
        assert_eq!(minimal.canary_count_per_folder, 3);
        assert_eq!(minimal.ransomware.mass_rename_threshold, 20);
    }

    #[test]
    fn save_load_and_missing_file_defaults() {
        let dir = std::env::temp_dir().join(format!("suraksha-cfg-{}", std::process::id()));
        let path = dir.join("protected.json");
        let cfg = ProtectedFoldersConfig::new(vec![PathBuf::from("/data")]);
        cfg.save(&path).unwrap();
        assert_eq!(ProtectedFoldersConfig::load(&path).unwrap().folders, cfg.folders);
        let missing = ProtectedFoldersConfig::load(&dir.join("nope.json")).unwrap();
        assert_eq!(missing.canary_count_per_folder, 3);
        std::fs::remove_dir_all(&dir).ok();
    }
}
