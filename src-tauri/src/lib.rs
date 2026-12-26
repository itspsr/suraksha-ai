//! SurakshaAI Tauri shell (v0.3.0, cross-platform + Top-10 features).
//!
//! IPC surface: status, Brain scoring, scan, quarantine, temp locations.
//! Rules that never bend: Defender stays on, scanning never deletes or
//! quarantines by itself, restore/permanent-delete require an explicit
//! `confirmed: true` from the UI confirmation dialog, and scanned content
//! is untrusted data (never instructions).

use serde::Serialize;
use std::path::PathBuf;
use suraksha_core::{evaluate_risk, RiskAssessment, Signal};
use suraksha_scan::quarantine::Quarantine;
use suraksha_scan::{Progress, ScanEngine, ScanKind};
use tauri::Emitter;

#[derive(Serialize)]
struct AppStatus {
    version: &'static str,
    os: &'static str,
    arch: &'static str,
    /// Agent crates compiled into this build. "Active" here means the code
    /// is present and callable; real-time/firewall enforcement still needs
    /// the Windows service/admin steps documented in docs/PHASES_REPORT.md.
    core_modules_active: Vec<&'static str>,
}

#[tauri::command]
fn get_app_status() -> AppStatus {
    AppStatus {
        version: env!("CARGO_PKG_VERSION"),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        core_modules_active: vec![
            "brain",
            "scan",
            "realtime",
            "firewall",
            "web",
            "ai-defence",
        ],
    }
}

#[tauri::command]
fn evaluate_risk_cmd(signals: Vec<Signal>) -> RiskAssessment {
    evaluate_risk(signals)
}

/// Per-user app data dir without extra deps: %APPDATA% on Windows,
/// ~/.local/share elsewhere.
fn app_data_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata).join("SurakshaAI");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(home).join(".local/share/suraksha-ai")
}

fn quarantine() -> Result<Quarantine, String> {
    Quarantine::new(app_data_dir().join("quarantine")).map_err(|e| e.to_string())
}

/// Run a scan synchronously, emitting `scan-progress` events.
/// Returns a human summary; findings are reported, never auto-acted on.
#[tauri::command]
fn start_scan(app: tauri::AppHandle, scan_type: String, paths: Vec<String>) -> Result<String, String> {
    let kind = match scan_type.to_lowercase().as_str() {
        "quick" => ScanKind::Quick,
        "full" => ScanKind::Full,
        "usb" => ScanKind::Usb(paths.iter().map(PathBuf::from).collect()),
        "scheduled" => ScanKind::Scheduled(Box::new(ScanKind::Quick)),
        _ => ScanKind::Custom(paths.iter().map(PathBuf::from).collect()),
    };
    let engine = ScanEngine::default();
    let progress = |p: &Progress| {
        let _ = app.emit(
            "scan-progress",
            serde_json::json!({
                "files_scanned": p.files_scanned,
                "findings_so_far": p.findings_so_far,
                "current_path": p.current_path.display().to_string(),
            }),
        );
    };
    let report = engine.scan(kind, &progress);
    let dangerous = report
        .findings
        .iter()
        .filter(|f| evaluate_risk(f.signals.clone()).score >= 70)
        .count();
    Ok(format!(
        "Scan complete: {} files, {} findings ({} dangerous), {} errors, ClamAV: {:?}. Kuch bhi auto-delete/quarantine nahi hua — findings review karke khud faisla karo.",
        report.files_scanned,
        report.findings.len(),
        dangerous,
        report.errors.len(),
        report.clamav
    ))
}

#[tauri::command]
fn quarantine_list() -> Result<Vec<serde_json::Value>, String> {
    let items = quarantine()?.list().map_err(|e| e.to_string())?;
    Ok(items
        .iter()
        .map(|i| {
            let name = PathBuf::from(&i.original_path)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| i.original_path.clone());
            serde_json::json!({ "id": i.id, "name": name, "score": 0, "reason": i.reason })
        })
        .collect())
}

#[tauri::command]
fn quarantine_restore(id: String, confirmed: bool) -> Result<String, String> {
    if !confirmed {
        return Err("Restore ke liye user confirmation zaroori hai.".to_string());
    }
    let path = quarantine()?
        .restore(&id, false)
        .map_err(|e| e.to_string())?;
    Ok(format!("Restored: {}", path.display()))
}

#[tauri::command]
fn quarantine_delete(id: String, confirmed: bool) -> Result<String, String> {
    if !confirmed {
        return Err("Permanent delete ke liye user confirmation zaroori hai.".to_string());
    }
    quarantine()?
        .delete_permanent(&id)
        .map_err(|e| e.to_string())?;
    Ok("Permanently deleted (user-confirmed).".to_string())
}

/// Temp/cache locations with sizes for the privacy cleaner. Listing only —
/// deletion is a separate, user-confirmed action (not in v0.3.0 IPC).
#[tauri::command]
fn list_temp_locations() -> Vec<String> {
    let mut out = Vec::new();
    let mut candidates = vec![std::env::temp_dir()];
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        candidates.push(PathBuf::from(local).join("Temp"));
    }
    for dir in candidates {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            let mut count = 0usize;
            let mut bytes = 0u64;
            for e in entries.flatten() {
                count += 1;
                if let Ok(m) = e.metadata() {
                    bytes += m.len();
                }
            }
            out.push(format!(
                "{} — {} items, {:.1} MB (top-level only)",
                dir.display(),
                count,
                bytes as f64 / 1_048_576.0
            ));
        }
    }
    if out.is_empty() {
        out.push("Koi temp location padh nahi paye.".to_string());
    }
    out
}

pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_app_status,
            evaluate_risk_cmd,
            start_scan,
            quarantine_list,
            quarantine_restore,
            quarantine_delete,
            list_temp_locations
        ])
        .run(tauri::generate_context!())
        .expect("error while running SurakshaAI");
}
