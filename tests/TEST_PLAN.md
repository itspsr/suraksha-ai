# Testing plan

- Detection tests use **only the EICAR test file** and harmless simulators
  (e.g. mass-rename in a sandbox folder). Never download/create real malware.
- False positives measured on clean, signed, popular software before release.
- CPU/RAM measured during Quick + Full scans and idle real-time monitoring.
- Every report states plainly what is and is not detected.
- Phase 1 automated tests: `npm test` (Brain scoring, scam/URL rules,
  password checker) and `cargo test -p suraksha-core` (Rust Brain).
