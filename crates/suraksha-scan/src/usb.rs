//! USB auto-scan support (v0.3.0): `autorun.inf` parsing and removable-
//! drive path abstraction. Mirrors `src/lib/usb.ts` — keep both in sync.
//!
//! Honest scope: detecting drive insertion and scanning it is the desktop
//! core service's job (this crate's scan engine does the scanning). This
//! module is the pure, testable logic: given the text of an `autorun.inf`
//! found at a drive root, decide how suspicious it is. It never executes
//! anything the file references.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AutorunReport {
    /// An `[autorun]` section was present.
    pub present: bool,
    pub open: Option<String>,
    pub shellexecute: Option<String>,
    pub icon: Option<String>,
    pub label: Option<String>,
    pub action: Option<String>,
    /// Executable/script targets referenced by open/shellexecute/icon/shell.
    pub executable_targets: Vec<String>,
    pub risks: Vec<String>,
    /// 0..=95 heuristic score (never 100 — a parser is not proof).
    pub score: u8,
    /// "Safe" | "Suspicious" | "Dangerous"
    pub verdict: String,
}

const EXEC_EXTS: &[&str] = &[
    "exe", "scr", "bat", "cmd", "ps1", "vbs", "js", "jse", "jar", "msi", "dll", "com", "hta",
    "lnk", "pif",
];

fn references_executable(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    EXEC_EXTS.iter().any(|ext| {
        let needle = format!(".{ext}");
        lower.match_indices(&needle).any(|(i, _)| {
            let after = &lower[i + needle.len()..];
            after.is_empty()
                || after.starts_with(|c: char| c.is_whitespace() || c == '"' || c == ',')
        })
    })
}

/// Parse `autorun.inf` content. Pure; tolerant of comments, quoting,
/// casing and CRLF line endings.
pub fn parse_autorun_inf(text: &str) -> AutorunReport {
    let mut report = AutorunReport::default();
    let mut in_autorun = false;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_autorun = line[1..line.len() - 1].trim().eq_ignore_ascii_case("autorun");
            if in_autorun {
                report.present = true;
            }
            continue;
        }
        if !in_autorun {
            continue;
        }
        let Some(eq) = line.find('=') else { continue };
        let key = line[..eq].trim().to_ascii_lowercase();
        let value = line[eq + 1..]
            .trim()
            .trim_matches('"')
            .to_string();
        if value.is_empty() {
            continue;
        }
        match key.as_str() {
            "open" => report.open = Some(value),
            "shellexecute" => report.shellexecute = Some(value),
            "icon" => report.icon = Some(value),
            "label" => report.label = Some(value),
            "action" => report.action = Some(value),
            k if k.starts_with("shell\\") && k.ends_with("\\command") => {
                report.risks.push(format!(
                    "Right-click menu se program chalane wala command hai ({k}) — USB worm ki pehchan."
                ));
                if references_executable(&value) {
                    report.executable_targets.push(value);
                }
            }
            _ => {}
        }
    }

    for (name, value) in [("open", &report.open), ("shellexecute", &report.shellexecute)] {
        if let Some(v) = value {
            if references_executable(v) {
                report.executable_targets.push(v.clone());
                report.risks.push(format!(
                    "USB lagte hi '{v}' chalane ki koshish ({name}=) — ye USB virus/worm ka sabse bada ishara hai. Drive mat kholo, pehle scan karo."
                ));
            } else {
                report.risks.push(format!(
                    "USB lagte hi kuch khulne ko kaha gaya hai ({name}={v}) — savdhaan raho."
                ));
            }
        }
    }
    if let Some(icon) = &report.icon {
        if references_executable(icon) {
            report.executable_targets.push(icon.clone());
            report.risks.push(format!(
                "Icon ke bhesh me program hai (icon={icon}) — folder jaisa dikhne wala virus aise hi chhupta hai."
            ));
        }
    }
    if report.present && report.risks.is_empty() {
        report.risks.push(
            "autorun.inf hai lekin usme program chalane wala command nahi mila — phir bhi USB scan karke hi kholo."
                .to_string(),
        );
    }

    report.score = if !report.executable_targets.is_empty() {
        (80 + report.executable_targets.len() * 5).min(95) as u8
    } else if report.present {
        35
    } else {
        0
    };
    report.verdict = if report.score >= 70 {
        "Dangerous"
    } else if report.score >= 30 {
        "Suspicious"
    } else {
        "Safe"
    }
    .to_string();
    report
}

/// Where removable drives appear, per OS (abstraction for the desktop core).
pub fn removable_path_candidates(os: &str, username: &str) -> Vec<String> {
    match os {
        "windows" => ["D:\\", "E:\\", "F:\\", "G:\\", "H:\\"]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        "linux" => vec![
            format!("/media/{username}"),
            format!("/run/media/{username}"),
            "/mnt".to_string(),
        ],
        "macos" => vec!["/Volumes".to_string()],
        _ => Vec::new(),
    }
}

pub fn is_removable_path(path: &str, os: &str) -> bool {
    let p = path.trim();
    match os {
        "windows" => {
            let bytes = p.as_bytes();
            bytes.len() >= 3
                && (b'd'..=b'z').contains(&bytes[0].to_ascii_lowercase())
                && bytes[1] == b':'
                && bytes[2] == b'\\'
        }
        "linux" => {
            p.starts_with("/media/") || p.starts_with("/run/media/") || p.starts_with("/mnt/")
        }
        "macos" => p.starts_with("/Volumes/") && p != "/Volumes/Macintosh HD",
        _ => false,
    }
}

/// Scan-on-insert preference (desktop core enforces it; browser cannot
/// detect insertion at all).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsbScanConfig {
    pub scan_on_insert: bool,
    pub ask_first: bool,
    pub check_autorun: bool,
}

impl Default for UsbScanConfig {
    fn default() -> Self {
        Self {
            scan_on_insert: true,
            ask_first: true,
            check_autorun: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worm_autorun_is_dangerous() {
        let r = parse_autorun_inf("[autorun]\nopen=virus.exe\nicon=folder.ico\nlabel=My Drive\n");
        assert!(r.present);
        assert_eq!(r.verdict, "Dangerous");
        assert_eq!(r.executable_targets, vec!["virus.exe".to_string()]);
        assert!(r.score >= 80);
    }

    #[test]
    fn shellexecute_and_shell_command_flagged() {
        let r = parse_autorun_inf(
            "[AutoRun]\r\nshellexecute=setup.scr\r\nshell\\open\\command=evil.bat\r\n",
        );
        assert_eq!(r.verdict, "Dangerous");
        assert_eq!(r.executable_targets.len(), 2);
    }

    #[test]
    fn icon_executable_flagged() {
        let r = parse_autorun_inf("[autorun]\nicon=photo.jpg.exe,0\n");
        assert_eq!(r.verdict, "Dangerous");
    }

    #[test]
    fn benign_autorun_is_suspicious_not_dangerous() {
        let r = parse_autorun_inf("[autorun]\nlabel=Photos\nicon=photos.ico\n");
        assert!(r.present);
        assert_eq!(r.verdict, "Suspicious");
        assert!(r.executable_targets.is_empty());
    }

    #[test]
    fn no_autorun_section_is_safe() {
        let r = parse_autorun_inf("[other]\nopen=virus.exe\n");
        assert!(!r.present);
        assert_eq!(r.score, 0);
        assert_eq!(r.verdict, "Safe");
    }

    #[test]
    fn removable_paths_per_os() {
        assert!(is_removable_path("E:\\", "windows"));
        assert!(!is_removable_path("C:\\Users", "windows"));
        assert!(is_removable_path("/media/pratik/USB", "linux"));
        assert!(is_removable_path("/run/media/pratik/USB", "linux"));
        assert!(!is_removable_path("/home/pratik", "linux"));
        assert!(is_removable_path("/Volumes/USB", "macos"));
        assert!(!is_removable_path("/Volumes/Macintosh HD", "macos"));
        assert_eq!(removable_path_candidates("linux", "pratik")[0], "/media/pratik");
        assert!(removable_path_candidates("plan9", "x").is_empty());
    }
}
