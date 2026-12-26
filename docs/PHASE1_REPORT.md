# Phase 1 report — Architecture + UI shell (2026-12-27)

## Plan (as approved to start)
Brain + 5 agents, each agent emits signals, only the Brain scores/decides.
Build order: 1 architecture/UI → 2 scan+quarantine → 3 real-time →
4 firewall → 5 web/scam → 6 AI defence → 7 testing/installer/docs.
Approval gate after every phase.

## What works (verified)
- React+TS+Tailwind+Framer Motion UI, 9 screens, dark/light, Beginner/Advanced,
  glass cards, animations. `npm run build` passes (tsc + vite).
- Brain scoring in TS and Rust (identical logic): signals → 0–100 score,
  Safe/Suspicious/Dangerous, allow/warn/block/quarantine, reasons.
  **11/11 Vitest tests pass; 4/4 Rust `cargo test` pass.**
- Real on-device Web Shield preview: URL checker (look-alike bank domains,
  punycode, IP host, '@' trick, no-HTTPS) + SMS/WhatsApp scam checker
  (OTP, UPI collect, KYC urgency, AnyDesk, prize-fee; EN + Hinglish).
- Scan queue, preferences, activity log, status-report JSON download,
  local password-strength checker — all persisted locally, all buttons work.
- Tauri 2 shell config + IPC commands (`get_app_status`, `evaluate_risk_cmd`),
  app icons, SQLite schema v1, architecture/API/threat-model docs.

## What is weak / not done yet (honest)
- **No protection yet.** Scan, real-time, firewall, cloud web checks and AI
  defence are Phases 2–6. The UI says so everywhere; Defender stays the
  actual protection for now. Security score shows "—", not a fake number.
- Windows installer not built/verified here (this machine is Linux, no
  MSVC/WebView2). `npm run tauri build` on Windows is the Phase 7 gate;
  Tauri config JSON is validated, Rust core compiles and tests pass.
- `npm audit` endpoint was blocked by the package registry policy here;
  dependency audit moves to CI in Phase 7.
- UI preferences live in localStorage; they migrate to SQLite with the
  core service in Phase 2.

## Next: Phase 2 (needs approval)
Scan engine: Quick/Full/Custom/USB/scheduled, SHA-256 + ClamAV + YARA +
heuristics, archive/script/macro scanning, encrypted quarantine with
restore/delete, signed signature updates, EICAR-only detection tests.
