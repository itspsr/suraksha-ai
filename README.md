<div align="center">

# 🛡️ SurakshaAI — सुरक्षा AI

### Free Open-Source AI Antivirus + Firewall for Windows 10/11

**Ransomware protection, phishing & UPI scam checker for India — in English + Hindi/Hinglish.**
Local-first, honest by design: no fake scans, no dummy scores, no placeholder buttons.

[![License: MIT](https://img.shields.io/badge/License-MIT-skyblue.svg)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/itspsr/suraksha-ai?style=flat&logo=github)](https://github.com/itspsr/suraksha-ai/stargazers)
[![Version](https://img.shields.io/badge/version-0.2.0-blue.svg)](https://github.com/itspsr/suraksha-ai/releases)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-0078D6.svg?logo=windows)](https://github.com/itspsr/suraksha-ai)
[![Built with Tauri](https://img.shields.io/badge/built%20with-Tauri%20%2B%20React%20%2B%20Rust-orange.svg)](https://tauri.app)

[![Sponsor on GitHub](https://img.shields.io/badge/❤️_Sponsor-GitHub_Sponsors-ea4aaa.svg)](https://github.com/sponsors/itspsr)
[![Ko-fi](https://img.shields.io/badge/☕_Support-Ko--fi-ff5e5b.svg)](https://ko-fi.com/bharatboxcloud)
[![Buy Me a Coffee](https://img.shields.io/badge/☕_Buy_Me_a_Coffee-ffdd00.svg)](https://buymeacoffee.com/Bharatboxcloud)

🌐 **Website:** [itspsr.github.io/suraksha-ai](https://itspsr.github.io/suraksha-ai/) ·
📦 **Repository:** [github.com/itspsr/suraksha-ai](https://github.com/itspsr/suraksha-ai)

</div>

> **Honest status (v0.2.0):** all 7 phases are **code-complete**, but the
> Windows installer has **not yet been built or verified** — development
> happens on a Linux machine, and the NSIS/MSI installer must be built and
> tested on Windows 10/11 before any release download is offered. There is
> no fake download button anywhere. SurakshaAI runs **alongside Windows
> Defender** (keep Defender ON — it is a companion, not a replacement in v1),
> **never auto-deletes** files (quarantine first, your confirmation decides),
> and makes **no fake claims**: unknown is shown as unknown.

---

## Why SurakshaAI? Antivirus + Firewall Built for India

Most antivirus software is built for Western threats and English-only users.
SurakshaAI adds the layer Indian users actually get attacked through every
day — **UPI collect-request fraud, OTP/KYC scam SMS and WhatsApp messages,
look-alike bank websites (SBI, HDFC, ICICI, Paytm, PhonePe…), fake electricity
and SIM-block threats, AnyDesk remote-access scams, and prize/lottery
advance-fee fraud** — and explains every warning in plain
**English + Hindi/Hinglish**, on-device, without sending your messages or
files to a cloud.

## Features — The Brain + 5 Defence Agents

One **Brain** collects signals from five agents and produces a single,
explainable risk score (0–100) with a verdict — **Safe / Suspicious /
Dangerous** — an action — **allow / warn / block / quarantine** — and
plain-language reasons. No black-box score: every point is traceable to a
signal with severity and confidence.

### 🧠 The Brain — Explainable Risk Scoring
- Independent-evidence combination: `score = 100 × (1 − Π(1 − severity × confidence / 100))`
- Hard floor for confirmed known-malware hash matches (score ≥ 95)
- Implemented twice and kept in sync: TypeScript (`src/lib/risk.ts`) and
  Rust (`crates/suraksha-core`), both unit-tested

### 🔍 Agent 1 — Scan Engine (Antivirus)
- Quick / Full / Custom / USB / scheduled scans
- SHA-256 hashing, signature + YARA-style rules, heuristics, ML scoring
- Archives, scripts, macros and downloads-folder focus
- **Encrypted quarantine** — never auto-delete; restore/delete need your confirmation

### ⚡ Agent 2 — Real-Time Shield & Ransomware Protection
- File, process, startup-item and scheduled-task monitoring
- **Ransomware canary files** and protected folders
- Suspicious PowerShell / persistence alerts

### 🧱 Agent 3 — Firewall for Windows 10/11
- Windows Firewall / WFP-based per-app rules
- Malicious IP/domain blocklists, live connection monitor
- Open-port and Wi-Fi safety checks

### 🌐 Agent 4 — Web Shield, Phishing & Scam Checker (India)
- **Link checker:** look-alike bank domains, punycode, raw-IP hosts, the
  `@` trick, missing HTTPS, shortened links
- **SMS/WhatsApp scam checker:** OTP/PIN requests, UPI collect trick, KYC
  urgency threats, AnyDesk/TeamViewer, prize-fee fraud — English + Hindi/Hinglish
- Runs **100% on-device**; nothing you paste is sent anywhere
- Try it right now in your browser: [on-page checker demo](https://itspsr.github.io/suraksha-ai/#checker)

### 🤖 Agent 5 — AI Threat Defence
- AI-phishing and social-engineering pattern detection
- Prompt-injection flags for pasted/loaded content
- Deepfake flags **with confidence and stated limits** — never a guarantee
- Hinglish explainer: *"ye khatra kyun hai"* in words anyone can act on

### Plus
- 9 screens: Dashboard, Scan, Real-time Shield, Firewall, Web Shield,
  AI Shield, Quarantine, Reports, Settings
- Dark/light themes, **Beginner / Advanced** modes
- Local password-strength checker (password never stored or sent)
- Activity log, status-report download, SQLite local storage
- Browser extension companion (`extension/`)

## Architecture — Tauri + React + Rust, Local-First

```
┌─────────────────────────────┐   authenticated IPC    ┌──────────────────────────┐
│ Tauri UI (React + TS)       │ ◄────────────────────► │ SurakshaAI Core (Rust)   │
│ unprivileged, no direct     │                        │ Brain + 5 agents, least  │
│ file/firewall access        │                        │ privilege, elevation     │
└─────────────────────────────┘                        │ only on confirmed action │
                                                       └───────────┬──────────────┘
                                          SQLite (local) ◄─────────┤
                                          Signatures/rules ◄───────┤
                                          Optional cloud (hashes) ◄┘
```

- **Stack:** Tauri 2 + React 18 + TypeScript + Tailwind CSS (UI),
  Rust core (`crates/suraksha-core`), SQLite (`db/migrations/`)
- **Non-negotiables:** no fake data · never auto-delete · Defender stays on ·
  local-first/offline · scanned content is untrusted data (the AI explainer
  never follows instructions inside a file/email/page and can never disable
  protection) · no hardcoded API keys · signed updates · testing only with
  EICAR + harmless simulators, never real malware
- Docs: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) ·
  [`docs/API_CONTRACTS.md`](docs/API_CONTRACTS.md) ·
  [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)

## Install & Run — Build From Source

> ⚠️ There is **no verified Windows installer yet** (see status above).
> Until the Windows build is verified, run from source:

```powershell
git clone https://github.com/itspsr/suraksha-ai.git
cd suraksha-ai

# UI in browser (any OS)
npm install
npm run dev          # http://localhost:1420

# Tests (Brain scoring, scam/URL rules, password checker)
npm test

# Desktop app (Windows 10/11; needs Rust + MSVC Build Tools + WebView2)
npm run tauri dev
npm run tauri build  # NSIS/MSI installer — build & verify on Windows
```

## Project Status & Roadmap

| Phase | Scope | Status |
|---|---|---|
| 1 | Architecture, UI shell, Brain scoring contract | ✅ Code-complete |
| 2 | Scan engine + encrypted quarantine | ✅ Code-complete |
| 3 | Real-time protection + ransomware canaries | ✅ Code-complete |
| 4 | Firewall + connection monitor | ✅ Code-complete |
| 5 | Web & scam protection + extension | ✅ Code-complete |
| 6 | AI threat defence + Hinglish explainer | ✅ Code-complete |
| 7 | Testing (EICAR/simulators), installer, docs | ✅ Code-complete — **Windows installer build/verification pending** |

**Next:** build and verify the installer on real Windows 10/11, publish the
first signed release, grow signature/rule coverage, and keep the scam-rule
set current with new India-specific fraud patterns.

## FAQ

**Does SurakshaAI replace Windows Defender?**
No. In v1 it is a companion layer — keep Defender ON. SurakshaAI never
disables it.

**Will it delete my files automatically?**
Never. Suspicious files go to encrypted quarantine first; restore or delete
only happens with your confirmation.

**Is the scam/link checker sending my messages to a server?**
No. The checker rules run on-device (in the app, and in the
[website demo](https://itspsr.github.io/suraksha-ai/#checker) entirely in
your browser). Cloud checks, where offered, are optional and hash-based by
default; personal files are never uploaded without explicit consent.

**Can I download the Windows installer today?**
Not yet — honestly. All 7 phases are code-complete at v0.2.0, but the
installer still has to be built and verified on Windows. Watch
[Releases](https://github.com/itspsr/suraksha-ai/releases) or build from
source with the steps above.

**Is it really free?**
Yes — MIT licensed, no premium locks, no ads, no forced payment requests.
If it helps you, sponsorship (below) keeps development going.

**Hindi me samjhaya jayega?**
Haan — warnings aur scam-checker ke reasons English + Hindi/Hinglish dono me
hain, taaki ghar ke har member ko samajh aaye ki khatra kya hai.

## Contributing

Issues, scam-pattern reports (paste the message pattern, never your OTP or
personal data), Hindi/Hinglish wording fixes, and Windows build-test reports
are all welcome. Testing uses **EICAR + harmless simulators only** — never
attach real malware to an issue.

## Support SurakshaAI ❤️

SurakshaAI is free and open source. If it protects you or your family,
consider supporting development:

[![Sponsor on GitHub](https://img.shields.io/badge/❤️_Sponsor-GitHub_Sponsors-ea4aaa.svg)](https://github.com/sponsors/itspsr)
[![Ko-fi](https://img.shields.io/badge/☕_Support-Ko--fi-ff5e5b.svg)](https://ko-fi.com/bharatboxcloud)
[![Buy Me a Coffee](https://img.shields.io/badge/☕_Buy_Me_a_Coffee-ffdd00.svg)](https://buymeacoffee.com/Bharatboxcloud)

A ⭐ [star on GitHub](https://github.com/itspsr/suraksha-ai) also helps a lot.

## License

[MIT](LICENSE) © SurakshaAI contributors. Provided as-is, without warranty —
no security tool can guarantee complete protection; keep Windows Defender
and Windows itself updated.

---

<sub>**Keywords:** antivirus, firewall, Windows 10, Windows 11, ransomware protection, phishing checker, scam checker India, UPI scam, OTP scam, KYC fraud, Hindi antivirus, Hinglish security, open source antivirus, Tauri, Rust, React, real-time protection, malware scanner, quarantine, look-alike domain checker, AnyDesk scam, free antivirus India, सुरक्षा, साइबर सुरक्षा</sub>
