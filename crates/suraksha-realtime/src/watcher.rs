//! File watcher wrapper over `notify` (inotify on Linux, ReadDirectoryChangesW
//! on Windows, FSEvents on macOS). Emits simplified [`FileEvent`]s on a
//! channel, or to a callback. Access/open events are dropped as noise.

use crate::{now_ms, Result};
use notify::event::{EventKind, ModifyKind, RenameMode};
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher as _};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FileEventKind {
    Created,
    Modified,
    Removed,
    Renamed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEvent {
    pub path: PathBuf,
    pub kind: FileEventKind,
    /// Previous path, when the OS reported a rename pair.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<PathBuf>,
}

impl FileEvent {
    pub fn new(path: impl Into<PathBuf>, kind: FileEventKind) -> Self {
        Self { path: path.into(), kind, from: None }
    }
    pub fn renamed(from: impl Into<PathBuf>, to: impl Into<PathBuf>) -> Self {
        Self { path: to.into(), kind: FileEventKind::Renamed, from: Some(from.into()) }
    }
    pub fn timed(self, at_ms: u64) -> TimedFileEvent {
        TimedFileEvent { event: self, at_ms, entropy: None }
    }
    pub fn timed_now(self) -> TimedFileEvent {
        let at = now_ms();
        self.timed(at)
    }
}

/// A file event with a timestamp and, when the caller sampled the written
/// content, its Shannon entropy (bits/byte, 0..=8). The ransomware detector
/// consumes these; timestamps are caller-supplied so its logic is pure and
/// unit-testable without sleeping.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimedFileEvent {
    pub event: FileEvent,
    pub at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entropy: Option<f64>,
}

impl TimedFileEvent {
    pub fn with_entropy(mut self, entropy: f64) -> Self {
        self.entropy = Some(entropy);
        self
    }
    /// Sample up to `max_bytes` of the file (if it still exists) and attach
    /// its entropy. Returns `self` unchanged if the file can't be read.
    pub fn sample_entropy(mut self, max_bytes: usize) -> Self {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open(&self.event.path) {
            let mut buf = vec![0u8; max_bytes.min(1 << 20)];
            if let Ok(n) = f.read(&mut buf) {
                if n > 0 {
                    self.entropy = Some(crate::ransomware::entropy(&buf[..n]));
                }
            }
        }
        self
    }
}

/// Map one `notify` event to zero or more simplified events. Pure; tested.
pub fn map_notify_event(ev: &Event) -> Vec<FileEvent> {
    let kind = match ev.kind {
        EventKind::Create(_) => FileEventKind::Created,
        EventKind::Remove(_) => FileEventKind::Removed,
        EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => {
            // paths = [from, to]
            if ev.paths.len() >= 2 {
                return vec![FileEvent::renamed(ev.paths[0].clone(), ev.paths[1].clone())];
            }
            FileEventKind::Renamed
        }
        EventKind::Modify(ModifyKind::Name(_)) => FileEventKind::Renamed,
        EventKind::Modify(_) => FileEventKind::Modified,
        // Access / Any / Other: not actionable for protection.
        _ => return Vec::new(),
    };
    ev.paths
        .iter()
        .map(|p| FileEvent::new(p.clone(), kind))
        .collect()
}

/// Owns the OS watcher; dropping it stops watching.
pub struct FileWatcher {
    inner: RecommendedWatcher,
    pub watched: Vec<PathBuf>,
}

impl FileWatcher {
    /// Watch `dirs` (recursively) and stream events on the returned channel.
    pub fn start(dirs: &[PathBuf]) -> Result<(Self, Receiver<FileEvent>)> {
        let (tx, rx) = channel::<FileEvent>();
        let watcher = Self::start_with_callback(dirs, move |ev| {
            let _ = tx.send(ev);
        })?;
        Ok((watcher, rx))
    }

    /// Watch `dirs` (recursively), invoking `callback` per event. The
    /// callback runs on notify's thread: keep it fast, hand off to a queue.
    pub fn start_with_callback<F>(dirs: &[PathBuf], callback: F) -> Result<Self>
    where
        F: Fn(FileEvent) + Send + 'static,
    {
        let mut inner = notify::recommended_watcher(move |res: notify::Result<Event>| {
            if let Ok(ev) = res {
                for fe in map_notify_event(&ev) {
                    callback(fe);
                }
            }
        })?;
        let mut watched = Vec::new();
        for dir in dirs {
            // A missing protected folder must not kill protection for the rest.
            if dir.is_dir() {
                inner.watch(dir, RecursiveMode::Recursive)?;
                watched.push(dir.clone());
            }
        }
        Ok(Self { inner, watched })
    }

    pub fn watch_dir(&mut self, dir: &Path) -> Result<()> {
        self.inner.watch(dir, RecursiveMode::Recursive)?;
        self.watched.push(dir.to_path_buf());
        Ok(())
    }

    pub fn unwatch_dir(&mut self, dir: &Path) -> Result<()> {
        self.inner.unwatch(dir)?;
        self.watched.retain(|p| p != dir);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use notify::event::{AccessKind, CreateKind, RemoveKind};

    #[test]
    fn maps_create_remove_modify() {
        let ev = Event::new(EventKind::Create(CreateKind::File)).add_path("/tmp/a.txt".into());
        assert_eq!(map_notify_event(&ev)[0].kind, FileEventKind::Created);
        let ev = Event::new(EventKind::Remove(RemoveKind::File)).add_path("/tmp/a.txt".into());
        assert_eq!(map_notify_event(&ev)[0].kind, FileEventKind::Removed);
        let ev = Event::new(EventKind::Modify(ModifyKind::Any)).add_path("/tmp/a.txt".into());
        assert_eq!(map_notify_event(&ev)[0].kind, FileEventKind::Modified);
    }

    #[test]
    fn maps_rename_pair_and_drops_access() {
        let ev = Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::Both)))
            .add_path("/tmp/a.docx".into())
            .add_path("/tmp/a.docx.locked".into());
        let mapped = map_notify_event(&ev);
        assert_eq!(mapped.len(), 1);
        assert_eq!(mapped[0].kind, FileEventKind::Renamed);
        assert_eq!(mapped[0].from.as_deref(), Some(Path::new("/tmp/a.docx")));
        assert_eq!(mapped[0].path, PathBuf::from("/tmp/a.docx.locked"));

        let ev = Event::new(EventKind::Access(AccessKind::Any)).add_path("/tmp/a.txt".into());
        assert!(map_notify_event(&ev).is_empty());
    }
}
