//! ClamAV integration: detect `clamscan` / `freshclam`, run as subprocess.
//! Honest states: if ClamAV is not installed we say so — we never fake a
//! ClamAV result. No network, no daemon requirement (clamscan CLI only).

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClamAvStatus {
    NotInstalled,
    Installed { clamscan: PathBuf, freshclam: Option<PathBuf> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClamAvResult {
    NotInstalled,
    Clean,
    Infected { detection: String },
    Error { message: String },
}

fn find_in_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn common_locations(exe: &str) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if cfg!(windows) {
        for base in [
            r"C:\Program Files\ClamAV",
            r"C:\Program Files (x86)\ClamAV",
            r"C:\ClamAV",
        ] {
            v.push(Path::new(base).join(exe));
        }
    } else {
        for base in ["/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"] {
            v.push(Path::new(base).join(exe));
        }
    }
    v
}

pub fn find_binary(stem: &str) -> Option<PathBuf> {
    let names: Vec<String> = if cfg!(windows) {
        vec![format!("{stem}.exe"), stem.to_string()]
    } else {
        vec![stem.to_string()]
    };
    let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
    if let Some(p) = find_in_path(&refs) {
        return Some(p);
    }
    for name in &names {
        for candidate in common_locations(name) {
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn detect() -> ClamAvStatus {
    match find_binary("clamscan") {
        Some(clamscan) => ClamAvStatus::Installed {
            clamscan,
            freshclam: find_binary("freshclam"),
        },
        None => ClamAvStatus::NotInstalled,
    }
}

/// freshclam hook: path to freshclam if present (for definition updates).
/// Actually running it (network + write to ClamAV db dir) is the
/// coordinator's explicit, user-approved action — not done implicitly here.
pub fn freshclam_path() -> Option<PathBuf> {
    find_binary("freshclam")
}

/// Parse one line of clamscan output:
///   `/path/file: Win.Trojan.Example FOUND`
///   `/path/file: OK`
///   `/path/file: Access denied ERROR`
pub fn parse_clamscan_line(line: &str) -> Option<ClamAvResult> {
    let line = line.trim();
    if let Some(rest) = line.strip_suffix(" FOUND") {
        let detection = rest.rsplit(": ").next().unwrap_or(rest).trim().to_string();
        return Some(ClamAvResult::Infected { detection });
    }
    if line.ends_with(": OK") {
        return Some(ClamAvResult::Clean);
    }
    if line.ends_with(" ERROR") {
        return Some(ClamAvResult::Error { message: line.to_string() });
    }
    None
}

pub fn parse_clamscan_output(stdout: &str) -> ClamAvResult {
    let mut saw_clean = false;
    for line in stdout.lines() {
        match parse_clamscan_line(line) {
            Some(ClamAvResult::Infected { detection }) => {
                return ClamAvResult::Infected { detection }
            }
            Some(ClamAvResult::Clean) => saw_clean = true,
            Some(ClamAvResult::Error { message }) => {
                return ClamAvResult::Error { message }
            }
            _ => {}
        }
    }
    if saw_clean {
        ClamAvResult::Clean
    } else {
        ClamAvResult::Error {
            message: "clamscan produced no recognisable result".into(),
        }
    }
}

/// Scan one file with clamscan if installed. Exit codes per ClamAV docs:
/// 0 = clean, 1 = virus found, 2 = error.
pub fn scan_file(path: &Path) -> ClamAvResult {
    let ClamAvStatus::Installed { clamscan, .. } = detect() else {
        return ClamAvResult::NotInstalled;
    };
    match Command::new(&clamscan)
        .arg("--no-summary")
        .arg("--stdout")
        .arg(path)
        .output()
    {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            match out.status.code() {
                Some(0) => ClamAvResult::Clean,
                Some(1) => parse_clamscan_output(&stdout),
                _ => {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    ClamAvResult::Error {
                        message: format!(
                            "clamscan exit {:?}: {}",
                            out.status.code(),
                            stderr.trim()
                        ),
                    }
                }
            }
        }
        Err(e) => ClamAvResult::Error { message: format!("failed to run clamscan: {e}") },
    }
}
