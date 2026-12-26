//! SurakshaAI Tauri shell (Phase 1).
//! IPC surface is deliberately tiny: status + Brain scoring. Privileged
//! work (scan/firewall) arrives with the core service in later phases;
//! the UI never gets raw filesystem or firewall handles.

use serde::Serialize;
use suraksha_core::{evaluate_risk, RiskAssessment, Signal};

#[derive(Serialize)]
struct AppStatus {
    version: &'static str,
    os: &'static str,
    arch: &'static str,
    /// Honest list: empty in Phase 1. UI must not claim protection.
    core_modules_active: Vec<&'static str>,
}

#[tauri::command]
fn get_app_status() -> AppStatus {
    AppStatus {
        version: env!("CARGO_PKG_VERSION"),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        core_modules_active: vec![],
    }
}

#[tauri::command]
fn evaluate_risk_cmd(signals: Vec<Signal>) -> RiskAssessment {
    evaluate_risk(signals)
}

pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![get_app_status, evaluate_risk_cmd])
        .run(tauri::generate_context!())
        .expect("error while running SurakshaAI");
}
