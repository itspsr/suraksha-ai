# suraksha-scan — Scan Engine (Agent 1)

Produces `suraksha_core::Signal`s for the Brain. Scanning never deletes or
quarantines; quarantine is an explicit call after a Brain/user decision.

```rust
use suraksha_scan::{ScanEngine, ScanKind, NoProgress};
let engine = ScanEngine::default(); // bundled blocklist + rules, ClamAV if installed
let report = engine.scan(ScanKind::Quick, &NoProgress);
// report: files_scanned, bytes_scanned, findings (path+sha256+signals),
//         errors, duration, clamav status
let signals = engine.scan_file(path)?;        // Vec<Signal> for one file
let assessment = suraksha_core::evaluate_risk(signals);
```

## Modules
- `lib.rs` — `ScanEngine`, `ScanKind::{Quick,Full,Custom,Usb,Scheduled}`,
  `ScheduleConfig::is_due`, `ScanReport`, `ScanProgress` trait (closures work),
  recursive walker (no symlink following, skip-dir list, depth cap).
- `hash.rs` — SHA-256, `Blocklist` (bundled: EICAR only; `load_file` for
  user/update lists, format `<sha256>  <name>`), EICAR content check.
- `clamav.rs` — detects `clamscan`/`freshclam` (PATH + common locations),
  subprocess scan, output parser, honest `NotInstalled`.
- `rules.rs` + `rules/bundled.yar-subset` — YARA-**style subset** (text
  `nocase`/`wide`, hex with `??`, `any/all/N of them`, boolean `$a and not $b`).
  Not full YARA: no regex/modules/offsets/filesize; unsupported syntax errors.
- `heuristics.rs` — double extension, Unicode bidi spoof, script obfuscation
  (.ps1/.bat/.vbs/.js…), PE structure, Office `vbaProject.bin` macros,
  zip entry inspection with entry/size/ratio/depth caps (zip-bomb guard).
- `pe.rs` — bounds-checked MZ/PE parser, section entropy, 18 ML features
  (`extract_pe_features` → `to_vec()`, order = `FEATURE_NAMES`).
- `quarantine.rs` — AES-256-GCM, per-install key (0600 on Unix; Windows ACL
  TODO), `<id>.bin`+`<id>.json`, restore refuses overwrite unless forced,
  explicit permanent delete.
- `update.rs` — Ed25519-signed update manifest verification (real
  ed25519-dalek), file hash/size checks, `IntegrityOkButUnverified` for
  unsigned manifests, freshclam detection.

## Honest limits
- Bundled hash list is tiny (EICAR test file only) — real coverage needs
  signed update packs and/or ClamAV definitions.
- No production ML model trained yet; no ML signal is emitted
  (see `../../ml/MODEL_CARD.md`).
- Content checks read up to `max_content_bytes` (default 32 MiB) per file;
  hashing always streams the whole file. Archive entries are capped.
- The bundled rules file itself matches its own rules if scanned (true of
  any rule file); exclude the install/rules directory from scans.
- Windows paths/ACLs are written but untested on Windows (developed on Linux).
