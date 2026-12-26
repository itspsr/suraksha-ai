# SurakshaAI — Architecture (Phase 1)

SurakshaAI is a local-first Windows 10/11 security companion that runs
**alongside Windows Defender** (Defender stays on; SurakshaAI never disables it,
never auto-deletes files, and quarantines first). No custom kernel driver in v1.

## The Brain + 5 agents

| Module | Owner | Responsibility | Phase |
|---|---|---|---|
| Brain (orchestrator) | `crates/suraksha-core` | Collect signals, one risk score 0–100, verdict Safe/Suspicious/Dangerous, action allow/warn/block/quarantine, plain-language (Hinglish-ready) reason | 1 (contract + scoring) |
| Agent 1 Scan Engine | `crates/suraksha-scan` (planned) | Quick/Full/Custom/USB/scheduled scans; SHA-256, ClamAV, YARA, heuristics, ML (ONNX); archives/scripts/macros/downloads; encrypted quarantine; signed updates | 2 |
| Agent 2 Real-time | `crates/suraksha-realtime` (planned) | File/process/startup/task monitoring, ransomware behaviour, canary files, protected folders, PowerShell/persistence alerts | 3 |
| Agent 3 Firewall | `crates/suraksha-firewall` (planned) | WFP / Defender Firewall APIs, per-app rules, malicious IP/domain blocklists, connection monitor, port + Wi-Fi checks | 4 |
| Agent 4 Web & Scam | `crates/suraksha-web` + `extension/` | Safe Browsing / VirusTotal (licence + rate-limit aware), domain age, SSL, look-alike domains, scam checker (SMS/email/WhatsApp/QR/UPI, EN+HI), breach check | 5 |
| Agent 5 AI Defence | `crates/suraksha-ai` (planned) | AI-phishing/social-engineering patterns, prompt-injection detection, deepfake flags with confidence + limits, Hinglish explainer | 6 |

## Process model (target)

```
┌─────────────────────────────┐   authenticated IPC    ┌──────────────────────────┐
│ Tauri UI (React/TS)         │ ◄────────────────────► │ SurakshaAI Core Service  │
│ unprivileged, no direct     │  named pipe, per-user  │ (Rust, least privilege;  │
│ file/firewall access        │  token, signed msgs    │  elevation only on user- │
└─────────────────────────────┘                        │  confirmed actions)      │
                                                       └───────────┬──────────────┘
                                          SQLite (local) ◄─────────┤
                                          ClamAV/YARA/ONNX ◄───────┤
                                          WFP/Firewall APIs ◄──────┤
                                          Optional cloud (hashes) ◄┘
```

Phase 1 ships the UI shell + Brain scoring contract + Tauri IPC stub
(`get_app_status`, `evaluate_risk`). The privileged service split lands with
the scan engine in Phase 2; until then the UI honestly reports
"core modules not active" instead of faking protection.

## Non-negotiable rules

1. **No fake data.** Unknown = shown as unknown. No invented scores, scans or threats.
2. **Never auto-delete.** Quarantine (encrypted) first; restore/delete need user confirmation.
3. **Defender stays on.** SurakshaAI is a companion, not a replacement, in v1.
4. **Local-first / offline.** Cloud checks optional; hashes by default; personal
   files are never uploaded without explicit consent.
5. **Scanned content is untrusted data.** The AI explainer must never follow
   instructions inside a file/email/page and can never disable protection.
6. **No hardcoded API keys.** Keys live in Windows Credential Manager / env, entered by the user.
7. **Signed updates** for app, signatures and rules; verify before applying.
8. **Testing only with EICAR + harmless simulators.** Never real malware.

## Data

SQLite schema: `db/migrations/0001_init.sql` (scans, findings, quarantine,
activity, settings, firewall_rules, threat_intel). UI preferences in Phase 1
persist in localStorage; they migrate to SQLite when the core service lands.

## Folder structure

```
suraksha-ai/
├── src/                  React + TS UI (9 screens, dark/light, Beginner/Advanced)
│   └── lib/risk.ts       Brain scoring (TS mirror of Rust core, unit-tested)
├── src-tauri/            Tauri shell + IPC commands
├── crates/suraksha-core/ Rust Brain: Signal → RiskAssessment (unit-tested)
├── db/migrations/        SQLite schema
├── ml/                   Python training → ONNX export (Phase 2+)
├── extension/            Browser extension (Phase 5)
├── docs/                 Architecture, API contracts, threat model, phase reports
└── tests/                EICAR/simulator test plan (Phase 7 execution)
```
