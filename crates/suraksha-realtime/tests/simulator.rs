//! Harmless simulators: temp-dir files only, no real malware behaviour
//! beyond renaming our own dummy files and overwriting our own canaries.

use std::path::PathBuf;
use std::time::Duration;
use suraksha_realtime::watcher::FileEventKind;
use suraksha_realtime::{
    evaluate_risk, CanaryManager, FileEvent, FileWatcher, ProtectedFoldersConfig,
    RansomwareDetector,
};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "suraksha-sim-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn mass_rename_simulator_trips_detector_and_canary() {
    let dir = temp_dir("ransom");
    let cfg = ProtectedFoldersConfig::new(vec![dir.clone()]);
    let mut canaries = CanaryManager::new();
    canaries
        .create_in_all(&cfg.existing_folders(), cfg.canary_count_per_folder)
        .unwrap();

    // Dummy user documents.
    let mut docs = Vec::new();
    for i in 0..30 {
        let p = dir.join(format!("document{i}.docx"));
        std::fs::write(&p, format!("dummy document {i}")).unwrap();
        docs.push(p);
    }

    // Simulated sweep: rename everything (canaries included) to .locked,
    // drop a ransom note. Events are what a watcher would report.
    let mut detector = RansomwareDetector::new(cfg.ransomware.clone());
    let mut signals = Vec::new();
    let mut at = 1_000u64;
    let mut sweep: Vec<PathBuf> = docs.clone();
    sweep.extend(canaries.canaries.iter().map(|c| c.path.clone()));
    for p in &sweep {
        let to = p.with_extension(format!(
            "{}.locked",
            p.extension().unwrap().to_string_lossy()
        ));
        std::fs::rename(p, &to).unwrap();
        at += 100;
        signals.extend(detector.ingest(&FileEvent::renamed(p.clone(), to).timed(at)));
    }
    let note = dir.join("README_DECRYPT.txt");
    std::fs::write(&note, "dummy note").unwrap();
    signals.extend(detector.ingest(&FileEvent::new(&note, FileEventKind::Created).timed(at + 100)));

    // Canary check after the sweep.
    let canary_signals = canaries.check();
    assert_eq!(canary_signals.len(), cfg.canary_count_per_folder);
    signals.extend(canary_signals);

    let kinds: Vec<&str> = signals.iter().map(|s| s.kind.as_str()).collect();
    for expected in ["mass_rename", "extension_change_burst", "ransom_note", "canary_renamed"] {
        assert!(kinds.contains(&expected), "missing {expected}: {kinds:?}");
    }
    let assessment = evaluate_risk(signals);
    assert!(assessment.score >= 70, "score {}", assessment.score);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn watcher_reports_real_file_creation() {
    let dir = temp_dir("watch");
    let (_watcher, rx) = FileWatcher::start(std::slice::from_ref(&dir)).unwrap();
    // Give the OS watcher a moment to arm, then create a file.
    std::thread::sleep(Duration::from_millis(200));
    let target = dir.join("hello.txt");
    std::fs::write(&target, "hello").unwrap();

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut seen = false;
    while std::time::Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(ev) if ev.path == target => {
                seen = true;
                break;
            }
            Ok(_) => continue,
            Err(_) => continue,
        }
    }
    assert!(seen, "watcher never reported {}", target.display());
    std::fs::remove_dir_all(&dir).ok();
}
