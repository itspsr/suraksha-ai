//! Integration tests. Fixtures are synthetic/benign only; the sole
//! "malware-like" fixture is the standard harmless EICAR test string.

use std::io::Write;
use std::path::{Path, PathBuf};
use suraksha_scan::clamav::{parse_clamscan_output, ClamAvResult};
use suraksha_scan::hash::{contains_eicar, eicar_test_string, sha256_hex, Blocklist, EICAR_SHA256};
use suraksha_scan::heuristics;
use suraksha_scan::pe::{extract_pe_features, parse_pe, FEATURE_NAMES};
use suraksha_scan::quarantine::Quarantine;
use suraksha_scan::rules::RuleSet;
use suraksha_scan::update::{verify_manifest, ManifestFile, ManifestVerdict, UpdateManifest};
use suraksha_scan::{NoProgress, ScanConfig, ScanEngine, ScanKind, ScheduleConfig};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "suraksha-scan-test-{}-{}",
        tag,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn engine_no_clamav() -> ScanEngine {
    let mut config = ScanConfig::default();
    config.use_clamav = false; // deterministic regardless of host install
    ScanEngine::new(config)
}

/// Minimal synthetic PE32+ with one .text section. Not a real executable.
fn synthetic_pe(section_data: &[u8], section_chars: u32, name: &[u8; 8]) -> Vec<u8> {
    let pe_off = 0x80usize;
    let opt_size = 240usize; // PE32+ with 16 data directories
    let headers_len = pe_off + 4 + 20 + opt_size + 40;
    let raw_ptr = 0x200usize;
    let mut data = vec![0u8; raw_ptr + section_data.len()];
    data[0..2].copy_from_slice(b"MZ");
    data[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
    data[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    let coff = pe_off + 4;
    data[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // x86-64
    data[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    data[coff + 4..coff + 8].copy_from_slice(&1_700_000_000u32.to_le_bytes());
    data[coff + 16..coff + 18].copy_from_slice(&(opt_size as u16).to_le_bytes());
    let opt = coff + 20;
    data[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
    data[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // entry RVA
    data[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // size of image
    data[opt + 60..opt + 64].copy_from_slice(&(headers_len as u32).to_le_bytes());
    data[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // console subsystem
    let sec = opt + opt_size;
    data[sec..sec + 8].copy_from_slice(name);
    data[sec + 8..sec + 12].copy_from_slice(&(section_data.len() as u32).to_le_bytes());
    data[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    data[sec + 16..sec + 20].copy_from_slice(&(section_data.len() as u32).to_le_bytes());
    data[sec + 20..sec + 24].copy_from_slice(&(raw_ptr as u32).to_le_bytes());
    data[sec + 36..sec + 40].copy_from_slice(&section_chars.to_le_bytes());
    data[raw_ptr..raw_ptr + section_data.len()].copy_from_slice(section_data);
    data
}

fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut zw = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, data) in entries {
            zw.start_file(*name, opts).unwrap();
            zw.write_all(data).unwrap();
        }
        zw.finish().unwrap();
    }
    buf
}

#[test]
fn eicar_hash_and_content_detection() {
    let eicar = eicar_test_string();
    assert_eq!(eicar.len(), 68);
    assert_eq!(sha256_hex(&eicar), EICAR_SHA256);
    assert!(contains_eicar(&eicar));
    assert!(!contains_eicar(b"perfectly benign text"));

    let dir = temp_dir("eicar");
    let path = dir.join("eicar.com");
    std::fs::write(&path, &eicar).unwrap();
    let signals = engine_no_clamav().scan_file(&path).unwrap();
    let kinds: Vec<&str> = signals.iter().map(|s| s.kind.as_str()).collect();
    assert!(kinds.contains(&"hash_match"), "kinds: {kinds:?}");
    assert!(kinds.contains(&"eicar_test_file"), "kinds: {kinds:?}");
    // Brain integration: confirmed hash floor => Dangerous + Quarantine.
    let assessment = suraksha_core::evaluate_risk(signals);
    assert_eq!(assessment.verdict, suraksha_core::Verdict::Dangerous);
    assert_eq!(assessment.action, suraksha_core::Action::Quarantine);
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn clean_files_produce_no_findings() {
    let dir = temp_dir("clean");
    std::fs::write(dir.join("notes.txt"), b"Meeting notes: buy milk, call home.").unwrap();
    std::fs::write(dir.join("report.pdf"), b"%PDF-1.4 fake but benign content").unwrap();
    std::fs::write(dir.join("script.ps1"), b"Write-Host 'hello world'\nGet-Date\n").unwrap();
    std::fs::write(dir.join("data.csv"), b"a,b,c\n1,2,3\n").unwrap();
    std::fs::create_dir(dir.join("sub")).unwrap();
    std::fs::write(dir.join("sub/photo.jpg"), [0xff, 0xd8, 0xff, 0xe0, 1, 2, 3]).unwrap();

    let report = engine_no_clamav().scan(ScanKind::Custom(vec![dir.clone()]), &NoProgress);
    assert_eq!(report.files_scanned, 5);
    assert!(report.findings.is_empty(), "false positives: {:?}", report.findings);
    assert!(report.errors.is_empty());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn repo_source_files_are_not_flagged() {
    // False-positive check against our own Rust sources (rules file itself
    // is excluded: any rule file necessarily contains its own patterns).
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let core = Path::new(env!("CARGO_MANIFEST_DIR")).join("../suraksha-core/src");
    let report = engine_no_clamav().scan(ScanKind::Custom(vec![src, core]), &NoProgress);
    assert!(report.files_scanned >= 8);
    assert!(report.findings.is_empty(), "false positives: {:?}", report.findings);
}

#[test]
fn blocklist_user_file_loader() {
    let mut bl = Blocklist::bundled();
    assert_eq!(bl.lookup(EICAR_SHA256), Some("EICAR-Test-File"));
    let (added, skipped) = bl.load_str(
        "# comment\n\
         aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  Test.Bad\n\
         not-a-hash  whatever\n\n",
    );
    assert_eq!((added, skipped), (1, 1));
    assert_eq!(
        bl.lookup("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        Some("Test.Bad")
    );
}

#[test]
fn rule_engine_subset() {
    let rules = RuleSet::parse(
        r#"
        rule Demo {
            meta:
                description = "demo"
                severity = 42
            strings:
                $a = "Hello" nocase
                $b = { 4D 5A ?? 00 }
                $c = "world"
            condition:
                2 of them
        }
        rule ExprDemo {
            strings:
                $x = "alpha"
                $y = "beta"
            condition:
                $x and not $y
        }
        "#,
    )
    .unwrap();
    let hits = rules.scan(b"say HELLO to the MZ\x90\x00 world");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].rule, "Demo");
    assert_eq!(hits[0].severity, 42.0);
    assert_eq!(hits[0].matched_strings.len(), 3);
    assert_eq!(rules.scan(b"alpha only").len(), 1);
    assert!(rules.scan(b"alpha beta").is_empty());
    assert!(rules.scan(b"nothing here").is_empty());
    // Unsupported syntax is an error, never a silent mis-match.
    assert!(RuleSet::parse("rule R { strings: $a = /regex/ condition: $a }").is_err());
    assert!(RuleSet::parse("rule R { strings: $a = \"x\" condition: filesize > 10 }").is_err());
    // Bundled rules parse and the EICAR rule fires on the test string.
    let bundled = RuleSet::bundled();
    assert_eq!(bundled.rules.len(), 4);
    assert!(bundled
        .scan(&eicar_test_string())
        .iter()
        .any(|m| m.rule == "Eicar_Test_File_Content"));
}

#[test]
fn heuristics_double_extension_and_script() {
    assert!(heuristics::double_extension("invoice.pdf.exe").is_some());
    assert!(heuristics::double_extension("photo.jpg").is_none());
    assert!(heuristics::double_extension("archive.tar.gz").is_none());

    let blob = "QUJD".repeat(80); // 320-char base64-like run
    let script = format!("$x = \"{blob}\"; iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($x)))");
    let hits = heuristics::script_obfuscation("run.ps1", script.as_bytes());
    assert!(hits.len() >= 2, "hits: {hits:?}");
    assert!(heuristics::script_obfuscation("notes.txt", script.as_bytes()).is_empty());
    assert!(heuristics::script_obfuscation("ok.ps1", b"Write-Host hi").is_empty());
}

#[test]
fn pe_parser_and_features_on_synthetic_bytes() {
    // Executable+readable .text with low-entropy content.
    let pe = synthetic_pe(&[0x90; 512], 0x6000_0000, b".text\0\0\0");
    let info = parse_pe(&pe).expect("synthetic PE must parse");
    assert!(info.is_64bit && !info.is_dll);
    assert_eq!(info.sections.len(), 1);
    assert_eq!(info.sections[0].name, ".text");
    assert!(info.sections[0].entropy < 0.1);
    assert_eq!(info.import_dll_count, Some(0));

    let features = extract_pe_features(&pe).unwrap();
    assert_eq!(features.to_vec().len(), FEATURE_NAMES.len());
    assert_eq!(features.num_sections, 1.0);
    assert_eq!(features.executable_sections, 1.0);
    assert_eq!(features.writable_executable_sections, 0.0);

    assert!(parse_pe(b"not a pe at all, just text........").is_none());
    assert!(parse_pe(&[]).is_none());
    let mut truncated = pe.clone();
    truncated.truncate(100);
    assert!(parse_pe(&truncated).is_none());

    // High-entropy writable+executable section trips PE heuristics.
    let mut rng_state = 0x12345678u32;
    let random: Vec<u8> = (0..8192)
        .map(|_| {
            rng_state ^= rng_state << 13;
            rng_state ^= rng_state >> 17;
            rng_state ^= rng_state << 5;
            (rng_state >> 24) as u8
        })
        .collect();
    let packed = synthetic_pe(&random, 0xe000_0000, b"UPX1\0\0\0\0");
    let kinds: Vec<&str> = heuristics::pe_heuristics(&packed)
        .iter()
        .map(|h| h.kind)
        .collect();
    assert!(kinds.contains(&"heuristic_pe_high_entropy_section"), "{kinds:?}");
    assert!(kinds.contains(&"heuristic_pe_writable_executable"), "{kinds:?}");
}

#[test]
fn office_macro_and_archive_entry_scan() {
    let docx = make_zip(&[
        ("word/document.xml", b"<xml>hi</xml>"),
        ("word/vbaProject.bin", b"fake macro bytes"),
    ]);
    assert!(heuristics::office_macro("letter.docx", &docx).is_some());
    let clean_docx = make_zip(&[("word/document.xml", b"<xml>hi</xml>")]);
    assert!(heuristics::office_macro("letter.docx", &clean_docx).is_none());

    // EICAR nested inside a zip (and a zip inside that zip) is found.
    let inner = make_zip(&[("eicar.com", &eicar_test_string())]);
    let outer = make_zip(&[("readme.txt", b"hello"), ("inner.zip", &inner)]);
    let signals = engine_no_clamav().scan_bytes("outer.zip", &outer, "outer.zip", None, 0);
    assert!(
        signals.iter().any(|s| s.kind == "eicar_test_file"
            && s.target.as_deref() == Some("outer.zip!/inner.zip!/eicar.com")),
        "signals: {signals:?}"
    );
    // Clean archive: no findings.
    let clean = make_zip(&[("a.txt", b"hello"), ("b.txt", b"world")]);
    assert!(engine_no_clamav()
        .scan_bytes("clean.zip", &clean, "clean.zip", None, 0)
        .is_empty());
}

#[test]
fn quarantine_round_trip_and_guards() {
    let dir = temp_dir("quarantine");
    let qdir = dir.join("vault");
    let original = dir.join("suspicious.bin");
    std::fs::write(&original, b"pretend bad bytes \x00\x01\x02").unwrap();

    let q = Quarantine::new(&qdir).unwrap();
    let item = q.quarantine_file(&original, "test").unwrap();
    assert!(!original.exists(), "original must be moved out");
    let blob = std::fs::read(qdir.join(format!("{}.bin", item.id))).unwrap();
    assert!(!blob.windows(7).any(|w| w == b"pretend"), "stored encrypted");
    assert_eq!(q.list().unwrap().len(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(qdir.join("quarantine.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // Restore refuses to overwrite an existing file unless forced.
    std::fs::write(&original, b"someone recreated this").unwrap();
    assert!(q.restore(&item.id, false).is_err());
    let restored = q.restore(&item.id, true).unwrap();
    assert_eq!(std::fs::read(&restored).unwrap(), b"pretend bad bytes \x00\x01\x02");
    assert!(q.list().unwrap().is_empty());

    // Permanent delete.
    let again = dir.join("again.bin");
    std::fs::write(&again, b"x").unwrap();
    let item2 = q.quarantine_file(&again, "test").unwrap();
    q.delete_permanent(&item2.id).unwrap();
    assert!(q.list().unwrap().is_empty());
    assert!(q.delete_permanent("../etc/passwd").is_err());
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn signed_update_manifest_verification() {
    use ed25519_dalek::{Signer, SigningKey};
    let dir = temp_dir("update");
    let payload = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  Test.Bad\n";
    std::fs::write(dir.join("blocklist.txt"), payload).unwrap();
    let mut manifest = UpdateManifest {
        version: "2026.12.27.1".into(),
        created_at_unix: 1_700_000_000,
        files: vec![ManifestFile {
            path: "blocklist.txt".into(),
            sha256: sha256_hex(payload),
            size_bytes: payload.len() as u64,
        }],
        signature: None,
    };
    // Unsigned: integrity ok but explicitly Unverified.
    assert!(matches!(
        verify_manifest(&manifest, None, Some(&dir)),
        ManifestVerdict::IntegrityOkButUnverified { .. }
    ));
    // Signed with a test key (seed fixed for the test only).
    let signing = SigningKey::from_bytes(&[7u8; 32]);
    let sig = signing.sign(&manifest.canonical_bytes());
    manifest.signature = Some(suraksha_scan::hash::hex_encode(&sig.to_bytes()));
    let pubkey = suraksha_scan::hash::hex_encode(signing.verifying_key().as_bytes());
    assert_eq!(
        verify_manifest(&manifest, Some(&pubkey), Some(&dir)),
        ManifestVerdict::Verified
    );
    // Tamper after signing: verification must fail.
    manifest.version = "9999.0".into();
    assert!(matches!(
        verify_manifest(&manifest, Some(&pubkey), Some(&dir)),
        ManifestVerdict::Failed { .. }
    ));
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn clamav_output_parsing() {
    assert_eq!(
        parse_clamscan_output("/tmp/x: Win.Test.EICAR_HDB-1 FOUND\n"),
        ClamAvResult::Infected { detection: "Win.Test.EICAR_HDB-1".into() }
    );
    assert_eq!(parse_clamscan_output("/tmp/x: OK\n"), ClamAvResult::Clean);
    assert!(matches!(
        parse_clamscan_output("/tmp/x: Access denied ERROR\n"),
        ClamAvResult::Error { .. }
    ));
    // Detection never panics; state is whatever the host has.
    let _ = suraksha_scan::clamav::detect();
}

#[test]
fn schedule_due_logic_and_progress_callback() {
    let mut sched = ScheduleConfig {
        enabled: true,
        interval_hours: 24,
        kind: ScanKind::Quick,
        last_run_unix: None,
    };
    assert!(sched.is_due(1_000_000));
    sched.last_run_unix = Some(1_000_000);
    assert!(!sched.is_due(1_000_000 + 3600));
    assert!(sched.is_due(1_000_000 + 24 * 3600));
    sched.enabled = false;
    assert!(!sched.is_due(u64::MAX / 2));

    let dir = temp_dir("progress");
    std::fs::write(dir.join("a.txt"), b"hello").unwrap();
    let seen = std::cell::Cell::new(0usize);
    let cb = |p: &suraksha_scan::Progress| seen.set(p.files_scanned);
    let report = engine_no_clamav().scan(ScanKind::Usb(vec![dir.clone()]), &cb);
    assert_eq!(report.files_scanned, 1);
    assert_eq!(seen.get(), 1);
    std::fs::remove_dir_all(dir).ok();
}
