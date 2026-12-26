//! SurakshaAI Scan Engine (Agent 1).
//!
//! Produces `suraksha_core::Signal`s for the Brain; it never decides or
//! acts on its own. Scanning NEVER deletes or quarantines — quarantine is
//! an explicit call in [`quarantine`] after a Brain/user decision.
//!
//! Layers per file: SHA-256 blocklist, EICAR content check, YARA-style
//! subset rules, heuristics (double extension, script obfuscation, PE
//! structure, Office macros), archive entry inspection under zip-bomb
//! caps, and ClamAV subprocess when installed (honest NotInstalled else).
//! ML: PE static features are extracted ([`pe::extract_pe_features`]) but
//! NO production model is trained yet — see ml/MODEL_CARD.md. No ML signal
//! is emitted until a validated model exists.

pub mod clamav;
pub mod features50;
pub mod hash;
pub mod heuristics;
pub mod pe;
pub mod quarantine;
pub mod rules;
pub mod update;
pub mod usb;

use heuristics::ArchiveLimits;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use suraksha_core::{AgentId, Signal, TargetKind};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanKind {
    /// Known hotspots: Downloads/Desktop/temp/startup locations.
    Quick,
    /// Whole filesystem roots for the OS (coordinator may narrow).
    Full,
    Custom(Vec<PathBuf>),
    /// Removable/USB mount paths supplied by the caller.
    Usb(Vec<PathBuf>),
    /// Same targets as `inner`, run because a schedule was due.
    Scheduled(Box<ScanKind>),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleConfig {
    pub enabled: bool,
    pub interval_hours: u64,
    pub kind: ScanKind,
    pub last_run_unix: Option<u64>,
}

impl ScheduleConfig {
    pub fn is_due(&self, now_unix: u64) -> bool {
        if !self.enabled || self.interval_hours == 0 {
            return false;
        }
        match self.last_run_unix {
            None => true,
            Some(last) => now_unix.saturating_sub(last) >= self.interval_hours * 3600,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanConfig {
    /// Content checks (rules/heuristics/archives) read at most this many
    /// bytes per file; hashing always streams the whole file.
    pub max_content_bytes: usize,
    pub max_depth: usize,
    /// Directory names skipped anywhere (e.g. node_modules, .git).
    pub skip_dir_names: Vec<String>,
    pub archive_limits: ArchiveLimits,
    pub use_clamav: bool,
    pub inspect_archives: bool,
}

impl Default for ScanConfig {
    fn default() -> Self {
        ScanConfig {
            max_content_bytes: 32 * 1024 * 1024,
            max_depth: 64,
            skip_dir_names: vec![
                ".git".into(),
                "node_modules".into(),
                "target".into(),
                "$Recycle.Bin".into(),
                "System Volume Information".into(),
            ],
            archive_limits: ArchiveLimits::default(),
            use_clamav: true,
            inspect_archives: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub path: String,
    pub sha256: Option<String>,
    pub signals: Vec<Signal>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanError {
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub kind: ScanKind,
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub findings: Vec<Finding>,
    pub errors: Vec<ScanError>,
    pub duration: Duration,
    pub clamav: clamav::ClamAvStatus,
}

#[derive(Debug, Clone)]
pub struct Progress {
    pub files_scanned: usize,
    pub findings_so_far: usize,
    pub current_path: PathBuf,
}

pub trait ScanProgress {
    fn on_progress(&self, progress: &Progress);
}
impl<F: Fn(&Progress)> ScanProgress for F {
    fn on_progress(&self, progress: &Progress) {
        self(progress)
    }
}
pub struct NoProgress;
impl ScanProgress for NoProgress {
    fn on_progress(&self, _progress: &Progress) {}
}

pub struct ScanEngine {
    pub config: ScanConfig,
    pub blocklist: hash::Blocklist,
    pub rules: rules::RuleSet,
}

impl Default for ScanEngine {
    fn default() -> Self {
        ScanEngine {
            config: ScanConfig::default(),
            blocklist: hash::Blocklist::bundled(),
            rules: rules::RuleSet::bundled(),
        }
    }
}

fn signal(kind: &str, severity: f64, confidence: f64, evidence: String, target: &str) -> Signal {
    Signal {
        agent: AgentId::Scan,
        kind: kind.to_string(),
        severity: severity.clamp(0.0, 100.0),
        confidence: confidence.clamp(0.0, 1.0),
        evidence,
        target: Some(target.to_string()),
        target_kind: Some(TargetKind::File),
    }
}

impl ScanEngine {
    pub fn new(config: ScanConfig) -> Self {
        ScanEngine { config, ..Default::default() }
    }

    /// Roots for a scan kind on this OS.
    pub fn roots_for(&self, kind: &ScanKind) -> Vec<PathBuf> {
        match kind {
            ScanKind::Quick => quick_scan_hotspots(),
            ScanKind::Full => full_scan_roots(),
            ScanKind::Custom(p) | ScanKind::Usb(p) => p.clone(),
            ScanKind::Scheduled(inner) => self.roots_for(inner),
        }
    }

    pub fn scan(&self, kind: ScanKind, progress: &dyn ScanProgress) -> ScanReport {
        let started = Instant::now();
        let roots = self.roots_for(&kind);
        let mut report = ScanReport {
            kind,
            files_scanned: 0,
            bytes_scanned: 0,
            findings: Vec::new(),
            errors: Vec::new(),
            duration: Duration::ZERO,
            clamav: clamav::detect(),
        };
        for root in &roots {
            self.walk(root, 0, progress, &mut report);
        }
        report.duration = started.elapsed();
        report
    }

    fn walk(&self, path: &Path, depth: usize, progress: &dyn ScanProgress, report: &mut ScanReport) {
        if depth > self.config.max_depth {
            return;
        }
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) => {
                report.errors.push(ScanError {
                    path: path.display().to_string(),
                    message: e.to_string(),
                });
                return;
            }
        };
        if meta.file_type().is_symlink() {
            return; // never follow symlinks (loop/escape guard)
        }
        if meta.is_file() {
            report.bytes_scanned += meta.len();
            match self.scan_file(path) {
                Ok(signals) => {
                    report.files_scanned += 1;
                    if !signals.is_empty() {
                        report.findings.push(Finding {
                            path: path.display().to_string(),
                            sha256: hash::sha256_file_hex(path).ok(),
                            signals,
                        });
                    }
                }
                Err(e) => report.errors.push(ScanError {
                    path: path.display().to_string(),
                    message: e,
                }),
            }
            progress.on_progress(&Progress {
                files_scanned: report.files_scanned,
                findings_so_far: report.findings.len(),
                current_path: path.to_path_buf(),
            });
            return;
        }
        if meta.is_dir() {
            let name = heuristics::file_name_of(path);
            if depth > 0 && self.config.skip_dir_names.iter().any(|s| s == &name) {
                return;
            }
            match std::fs::read_dir(path) {
                Ok(entries) => {
                    let mut paths: Vec<PathBuf> =
                        entries.flatten().map(|e| e.path()).collect();
                    paths.sort();
                    for p in paths {
                        self.walk(&p, depth + 1, progress, report);
                    }
                }
                Err(e) => report.errors.push(ScanError {
                    path: path.display().to_string(),
                    message: e.to_string(),
                }),
            }
        }
    }

    /// Scan one file; returns its signals (empty = no findings).
    pub fn scan_file(&self, path: &Path) -> Result<Vec<Signal>, String> {
        let target = path.display().to_string();
        let name = heuristics::file_name_of(path);
        let sha = hash::sha256_file_hex(path).map_err(|e| e.to_string())?;
        let data = read_capped(path, self.config.max_content_bytes)
            .map_err(|e| e.to_string())?;
        let mut signals = self.scan_bytes(&name, &data, &target, Some(&sha), 0);

        if self.config.use_clamav {
            match clamav::scan_file(path) {
                clamav::ClamAvResult::Infected { detection } => signals.push(signal(
                    "clamav_detection",
                    95.0,
                    0.97,
                    format!("ClamAV detected '{detection}' in this file."),
                    &target,
                )),
                clamav::ClamAvResult::Error { message } => signals.push(signal(
                    "clamav_error",
                    5.0,
                    0.5,
                    format!("ClamAV could not scan this file: {message}"),
                    &target,
                )),
                clamav::ClamAvResult::Clean | clamav::ClamAvResult::NotInstalled => {}
            }
        }
        Ok(signals)
    }

    /// Core byte-level checks; also used for archive entries (depth > 0).
    /// `sha256` is the hash of the full file when known (archive entries
    /// hash their extracted bytes).
    pub fn scan_bytes(
        &self,
        file_name: &str,
        data: &[u8],
        target: &str,
        sha256: Option<&str>,
        depth: usize,
    ) -> Vec<Signal> {
        let mut signals = Vec::new();
        let sha = sha256
            .map(|s| s.to_string())
            .unwrap_or_else(|| hash::sha256_hex(data));

        if let Some(name) = self.blocklist.lookup(&sha) {
            // kind/severity/confidence trip the Brain's confirmed-hash floor.
            signals.push(signal(
                "hash_match",
                99.0,
                0.999,
                format!("File hash matches known-bad entry '{name}' (SHA-256 {sha})."),
                target,
            ));
        }
        if hash::contains_eicar(data) {
            signals.push(signal(
                "eicar_test_file",
                90.0,
                0.99,
                "File contains the EICAR anti-malware test string. It is a harmless test file, detected to prove scanning works.".into(),
                target,
            ));
        }
        for m in self.rules.scan(data) {
            // The EICAR rule duplicates the dedicated EICAR signal.
            if m.rule == "Eicar_Test_File_Content" && hash::contains_eicar(data) {
                continue;
            }
            signals.push(signal(
                "rule_match",
                m.severity,
                0.8,
                format!(
                    "Rule '{}' matched ({}). {}",
                    m.rule,
                    m.matched_strings.join(", "),
                    m.description.unwrap_or_default()
                ),
                target,
            ));
        }
        if let Some(h) = heuristics::double_extension(file_name) {
            signals.push(signal(h.kind, h.severity, h.confidence, h.evidence, target));
        }
        if let Some(h) = heuristics::unicode_spoof(file_name) {
            signals.push(signal(h.kind, h.severity, h.confidence, h.evidence, target));
        }
        for h in heuristics::script_obfuscation(file_name, data) {
            signals.push(signal(h.kind, h.severity, h.confidence, h.evidence, target));
        }
        for h in heuristics::pe_heuristics(data) {
            signals.push(signal(h.kind, h.severity, h.confidence, h.evidence, target));
        }
        if let Some(h) = heuristics::office_macro(file_name, data) {
            signals.push(signal(h.kind, h.severity, h.confidence, h.evidence, target));
        }

        if self.config.inspect_archives
            && depth < self.config.archive_limits.max_depth
            && heuristics::is_archive_name(file_name)
            && data.starts_with(b"PK")
        {
            let (entries, guard_hits) =
                heuristics::read_zip_entries(data, &self.config.archive_limits);
            for h in guard_hits {
                signals.push(signal(h.kind, h.severity, h.confidence, h.evidence, target));
            }
            for entry in entries {
                let entry_target = format!("{target}!/{}", entry.name);
                let entry_name = entry
                    .name
                    .rsplit('/')
                    .next()
                    .unwrap_or(&entry.name)
                    .to_string();
                signals.extend(self.scan_bytes(
                    &entry_name,
                    &entry.data,
                    &entry_target,
                    None,
                    depth + 1,
                ));
            }
        }
        signals
    }
}

fn read_capped(path: &Path, cap: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    f.by_ref().take(cap as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

/// Quick-scan hotspots per OS: Downloads/Desktop/Documents plus that OS's
/// user persistence folder (Startup / LaunchAgents / autostart + systemd
/// user units), via `suraksha_core::platform`. Only paths that exist are
/// returned.
pub fn quick_scan_hotspots() -> Vec<PathBuf> {
    let os = suraksha_core::platform::OperatingSystem::current();
    let home = std::env::var_os(os.home_env_var())
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    let mut candidates = suraksha_core::platform::quick_scan_hotspots(os, home.as_deref());
    if cfg!(windows) {
        // Env-var locations can differ from the home-derived path (roaming
        // profiles); include both, dedup below handles overlap.
        if let Some(appdata) = std::env::var_os("APPDATA") {
            candidates.push(
                PathBuf::from(&appdata)
                    .join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
            );
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            candidates.push(PathBuf::from(local).join("Temp"));
        }
    }
    candidates.push(std::env::temp_dir());
    candidates.retain(|p| p.exists());
    candidates.sort();
    candidates.dedup();
    candidates
}

pub fn full_scan_roots() -> Vec<PathBuf> {
    if cfg!(windows) {
        // Existing fixed-drive roots C:..Z: (coordinator may refine).
        ('C'..='Z')
            .map(|d| PathBuf::from(format!("{d}:\\")))
            .filter(|p| p.exists())
            .collect()
    } else {
        vec![PathBuf::from("/")]
    }
}
