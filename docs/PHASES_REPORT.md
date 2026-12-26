# SurakshaAI v0.2.0 — Phases 1–7 report (2026-12-27)

All 7 phases are **code-complete and tested on Linux**. The Windows
installer and Windows-only enforcement paths are **not yet verified on a
real Windows machine** — that is the next gate, stated plainly everywhere.
Windows Defender stays ON; SurakshaAI never auto-deletes.

## Test totals (this machine)
- TypeScript: **27/27 Vitest** (Brain, URL/scam/UPI/QR rules, password).
- Rust workspace: **120/120 cargo tests** — Brain 4, Scan 12, Real-time 33,
  Firewall 35, Web 15, AI Defence 21.
- Frontend production build (`tsc + vite`) passes.
- Tauri shell: `cargo check` on this Linux VM stops at missing GTK/WebKit
  system libraries (`gdk-3.0`), so the Tauri command layer is **not yet
  compile-verified**; it is wired to the tested crates and must be checked
  with `npm run tauri build` on Windows (NSIS/MSI config already present).

## Per phase — what works / what is weak
1. **Architecture + UI** — 9 screens, dark/light, Beginner/Advanced, Brain
   scoring TS+Rust identical. Weak: browser mode is a labelled fallback.
2. **Scan** — walker (Quick/Full/Custom/USB/Scheduled), SHA-256 blocklist
   (bundled = EICAR only), EICAR, ClamAV subprocess when installed (honest
   NotInstalled here), YARA-style subset rules (not full YARA), heuristics
   (double-ext, script obfuscation, PE/entropy, Office macros, nested zip
   with zip-bomb caps), AES-256-GCM quarantine (restore/delete explicit,
   never auto), Ed25519-signed update manifest verification, PE feature
   extractor. ML: training script + model card; **no production model, no
   accuracy claimed, no ML signal emitted**.
3. **Real-time** — notify watcher, canary files, ransomware behaviour
   detector (mass rename/delete, extension bursts, entropy, ransom notes),
   protected folders, startup entries (Windows registry cfg-gated), schtasks
   parser, suspicious PowerShell classifier, persistence diffing. Weak:
   user-mode only, no kernel driver — early warning, not prevention;
   Windows registry/schtasks/CIM code uncompiled on Linux.
4. **Firewall** — per-app rule model + netsh command generation (execute
   only on Windows, admin honestly required), Feodo Tracker blocklist
   (CIDR/domain, cached, offline-stale flagged), netstat/ss connection
   parsers, risky-port exposure, Wi-Fi security (netsh/nmcli parsers).
   Weak: no WFP kernel callouts in v1; Windows execution untested here.
5. **Web & Scam** — TS+Rust look-alike/UPI/QR/scam checkers (EN+HI),
   Safe Browsing / VirusTotal / HIBP clients with env-only keys, rate-limit
   cache+backoff, RDAP domain age, openssl SSL check, MV3 browser extension
   (local rules, sponsor link). Weak: no live API keys tested; extension
   not on Chrome Web Store; fetch via system curl (keys via stdin config).
6. **AI Defence** — AI-phishing patterns, prompt-injection detector with
   guardrail tests (injected "disable protection/mark safe" can only raise
   risk, never lower it), deepfake metadata heuristics with confidence +
   explicit limits, template Hinglish explainer (not an LLM).
7. **Testing/installer/docs** — EICAR + harmless simulators only; CI
   workflow (npm + cargo on Ubuntu/Windows); Tauri NSIS/MSI config verified
   as config, installer not built (Linux VM).

## False-positive + performance smoke (clean files)
- `website/` (7 files): **0 findings**. `crates/suraksha-core/src`: **0**.
- Own detector source (`src/App.tsx`, realtime parsers, bundled rules file)
  **does trigger pattern rules** — the strings being detected literally
  appear in the detector/tests. Known FP class for security tools; the
  install/rules directory should be excluded from scans, and findings are
  warn/quarantine-by-user-decision, never auto-delete.
- Scan of `crates/` (46 files, 386 KB): 278 ms, ~11 MB peak RSS (debug
  build, this VM). ClamAV not installed here, so that layer was inactive.

## Honest limits summary
Bundled hash blocklist is tiny (EICAR only) until signed update packs /
ClamAV signatures are in place; heuristic/ML verdicts can false-positive;
deepfake/AI-authorship detection is probabilistic; cloud checks need the
user's own API keys; nothing here replaces Windows Defender in v0.2.0.
