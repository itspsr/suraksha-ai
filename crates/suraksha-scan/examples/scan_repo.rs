//! False-positive / performance smoke tool: scan a directory of clean files
//! and report findings + timing. Usage:
//!   cargo run -p suraksha-scan --example scan_repo -- <dir>
//! Excludes the bundled rules file's own directory content is the caller's
//! job (rules match themselves by design); point it at source trees.

use std::path::PathBuf;
use suraksha_scan::{NoProgress, ScanEngine, ScanKind};

fn main() {
    let dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let engine = ScanEngine::default();
    let report = engine.scan(ScanKind::Custom(vec![dir.clone()]), &NoProgress);
    println!("scanned dir: {}", dir.display());
    println!("files_scanned: {}", report.files_scanned);
    println!("bytes_scanned: {}", report.bytes_scanned);
    println!("findings: {}", report.findings.len());
    for f in &report.findings {
        println!("  FINDING {} ({} signals)", f.path, f.signals.len());
        for s in &f.signals {
            println!("    [{}] {}", s.kind, s.evidence);
        }
    }
    println!("errors: {}", report.errors.len());
    println!("clamav: {:?}", report.clamav);
    println!("duration_ms: {}", report.duration.as_millis());
}
