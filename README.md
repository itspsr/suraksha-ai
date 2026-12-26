# SurakshaAI — सुरक्षा AI 🛡️

Modern AI-powered antivirus + firewall companion for Windows 10/11.
**Local-first, honest by design:** no fake scans, no dummy scores, no
placeholder buttons. Runs **alongside Windows Defender** (keep Defender ON).
Never auto-deletes — quarantine first.

> **Status: Phase 1 of 7** — architecture, Brain risk-scoring contract and
> UI shell are done and tested. Scan/firewall/real-time/web/AI core modules
> land in Phases 2–6. Until then the app clearly says protection modules
> are not active yet. See `docs/PHASE1_REPORT.md`.

## Run it

```powershell
# UI in browser (any OS)
npm install
npm run dev          # http://localhost:1420

# Tests (Brain scoring, scam/URL rules, password checker)
npm test

# Desktop app (Windows 10/11; needs Rust + MSVC Build Tools + WebView2)
npm run tauri dev
npm run tauri build  # NSIS/MSI installer
```

## What's real in Phase 1

- 9 screens: Dashboard, Scan, Real-time Shield, Firewall, Web Shield,
  AI Shield, Quarantine, Reports, Settings — dark/light, Beginner/Advanced.
- **Brain scoring** (`src/lib/risk.ts` + `crates/suraksha-core`): agent
  signals → one 0–100 score, Safe/Suspicious/Dangerous, allow/warn/
  block/quarantine, plain-language reasons. Unit-tested both sides.
- **Web Shield (on-device rules):** link checker (look-alike bank domains,
  punycode, IP hosts, '@' trick, no-HTTPS) and SMS/WhatsApp scam checker
  (OTP requests, UPI collect trick, KYC urgency, AnyDesk, prize-fee) in
  English + Hindi/Hinglish. Nothing leaves the device.
- Scan queue, preferences, activity log, status report download,
  local password-strength checker. All persisted locally.

## Roadmap

1. ✅ Architecture + UI shell + Brain contract
2. Scan engine + encrypted quarantine (ClamAV/YARA/heuristics/ML-ONNX)
3. Real-time protection + ransomware canaries
4. Firewall (WFP/Defender Firewall APIs) + connection monitor
5. Web & scam protection (Safe Browsing/VirusTotal, extension, breach check)
6. AI threat defence (phishing/prompt-injection/deepfake flags, Hinglish explainer)
7. Testing (EICAR + simulators only), installer, documentation

Docs: `docs/ARCHITECTURE.md`, `docs/API_CONTRACTS.md`, `docs/THREAT_MODEL.md`.
