# suraksha-realtime (Agent 2 — Real-time Protection)

User-mode observation only: emits `suraksha_core::Signal`s for the Brain
(`evaluate_risk`); never deletes/blocks anything itself. No kernel driver.

## Modules / API

- `watcher` — `FileWatcher::start(dirs) -> (FileWatcher, Receiver<FileEvent>)`
  or `start_with_callback`; `FileEvent { path, kind: Created|Modified|Removed|Renamed, from }`;
  `TimedFileEvent` adds timestamp + optional sampled entropy.
- `canary` — `CanaryManager::create_in(dir, count)` / `create_in_all`,
  `check() -> Vec<Signal>` (modified/deleted/renamed, SHA-256 integrity),
  `handle_event(&FileEvent)` fast path, `remove_all()`.
- `ransomware` — `RansomwareDetector::ingest(&TimedFileEvent) -> Vec<Signal>`:
  mass rename/delete, extension-change bursts (.locked/.encrypted/unknown),
  high-entropy writes (`entropy(&[u8])`), ransom-note names
  (`is_ransom_note_name`). Thresholds in `RansomwareConfig`.
- `config` — `ProtectedFoldersConfig { folders, canary_count_per_folder, … }`
  with JSON `load`/`save`; defaults Documents/Desktop/Pictures.
- `startup` — `read_startup_entries() -> StartupReport` (Windows registry
  Run/RunOnce incl. WOW6432Node via `winreg`, Startup folder; non-Windows:
  registry honestly unsupported + XDG autostart listed).
- `tasks` — `query_scheduled_tasks()` (Windows `schtasks /query /fo CSV /v`;
  `Unsupported` elsewhere), pure `parse_schtasks_csv`.
- `process` — `list_processes()` (Linux `/proc`; Windows CIM JSON, tasklist
  fallback), pure `classify_command_line` (encoded command, IEX/download
  cradle, hidden window, bypass execution policy, LOLBin download),
  `scan_processes -> Vec<Signal>`.
- `persistence` — `PersistenceSnapshot::capture()`, JSON round-trip,
  `diff_snapshots(old, new) -> Vec<Signal>` for new/changed entries.

## Honest limits

- Events are seen after the fact; fast ransomware may encrypt files before a
  threshold fires. Canaries/behaviour are early warning, not prevention.
- Windows registry/schtasks/CIM paths are `cfg(windows)` and were **not**
  compiled or run on the Linux dev machine (parsers are fixture-tested).
- Other-user/elevated process command lines may be unreadable unelevated.
- Bulk imports/archivers/sync jobs can resemble mass-rename; severities are
  graded for the Brain to combine, no single rule auto-blocks.

## Tests

`cargo test` in this crate: unit tests per module (parsers with fixtures,
classifier cases, canary tamper, detector rules) + `tests/simulator.rs`
(harmless temp-dir mass-rename sweep + live watcher). No real malware.
