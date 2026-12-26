<div align="center">

# 🛡️ SurakshaAI — सुरक्षा AI

### Free Open-Source AI Antivirus + Firewall — Windows, macOS & Linux, with Android/iOS Companion

**Ransomware protection, phishing & UPI scam checker for India — in English + Hindi/Hinglish.**
Local-first, honest by design: no fake scans, no dummy scores, no placeholder buttons.

[![License: MIT](https://img.shields.io/badge/License-MIT-skyblue.svg)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/itspsr/suraksha-ai?style=flat&logo=github)](https://github.com/itspsr/suraksha-ai/stargazers)
[![Version](https://img.shields.io/badge/version-0.4.0-blue.svg)](https://github.com/itspsr/suraksha-ai/releases)
[![Built with Tauri](https://img.shields.io/badge/built%20with-Tauri%20%2B%20React%20%2B%20Rust-orange.svg)](https://tauri.app)

[![Windows](https://img.shields.io/badge/Windows-10%2F11-0078D6.svg?logo=windows)](docs/INSTALL.md#windows-1011)
[![macOS](https://img.shields.io/badge/macOS-Full_app-000000.svg?logo=apple)](docs/INSTALL.md#macos)
[![Linux](https://img.shields.io/badge/Linux-Ubuntu%20%2F%20Kali-FCC624.svg?logo=linux&logoColor=black)](docs/INSTALL.md#ubuntu)
[![Android](https://img.shields.io/badge/Android-Companion_PWA-3DDC84.svg?logo=android&logoColor=white)](docs/INSTALL.md#android-companion-pwa)
[![iOS](https://img.shields.io/badge/iOS-Companion_PWA-000000.svg?logo=apple)](docs/INSTALL.md#ios-companion-pwa)

[![Sponsor on GitHub](https://img.shields.io/badge/❤️_Sponsor-GitHub_Sponsors-ea4aaa.svg)](https://github.com/sponsors/itspsr)
[![Ko-fi](https://img.shields.io/badge/☕_Support-Ko--fi-ff5e5b.svg)](https://ko-fi.com/bharatboxcloud)
[![Buy Me a Coffee](https://img.shields.io/badge/☕_Buy_Me_a_Coffee-ffdd00.svg)](https://buymeacoffee.com/Bharatboxcloud)

🌐 **Website:** [itspsr.github.io/suraksha-ai](https://itspsr.github.io/suraksha-ai/) ·
📦 **Repository:** [github.com/itspsr/suraksha-ai](https://github.com/itspsr/suraksha-ai) ·
📖 **Install guide:** [docs/INSTALL.md](docs/INSTALL.md) ·
🧭 **Platforms:** [docs/PLATFORMS.md](docs/PLATFORMS.md)

![SurakshaAI demo](website/demo.gif)

</div>

> **Honest status (v0.4.0):** SurakshaAI is now **cross-platform in code**:
> a full desktop app for **Windows, macOS and Linux (including Ubuntu and
> Kali Linux)**, plus an honest **companion PWA for Android and iOS**.
> Development happens on a Linux machine, so the **Windows and macOS
> installers have not yet been built or verified on those systems** — there
> is no fake download button anywhere. SurakshaAI runs **alongside your
> built-in protection** (keep **Windows Defender ON** on Windows and
> **XProtect/Gatekeeper ON** on macOS — it is a companion, not a
> replacement), **never auto-deletes** files (quarantine first, your
> confirmation decides), and makes **no fake claims**: unknown is shown as
> unknown. On phones it is a **companion only** — iOS/Android sandboxing
> means no app can scan other apps or run a system firewall, and we do not
> pretend otherwise.

---

## Platform Support

| Platform | Form | What you get | Honest limits |
|---|---|---|---|
| **Windows 10/11** | Full desktop app (Tauri) | Scan, real-time shield, firewall, web/scam checker, AI defence, quarantine | Installer not yet built/verified on Windows; keep Defender ON |
| **macOS** | Full desktop app (Tauri) | Scan, real-time shield, firewall guidance, web/scam checker, AI defence, quarantine | Installer not yet built/notarized; Gatekeeper may warn on unsigned builds; keep XProtect ON |
| **Ubuntu / Debian** | Full desktop app (Tauri) | Scan (incl. ClamAV where available), real-time shield, UFW firewall guidance, web/scam checker, AI defence, quarantine | Some actions need `sudo`; package availability varies by release |
| **Kali Linux** | Full desktop app (Tauri) | Same as Ubuntu — `.deb` / AppImage path | Run as a **normal user**, not root, for day-to-day protection |
| **Other Linux** | Full desktop app (AppImage / rpm where built) | Same core features as Ubuntu | Distro packaging is best-effort; see [INSTALL](docs/INSTALL.md#other-linux) |
| **Android** | **Companion PWA** | Link checker, SMS/WhatsApp scam checker, password checker, Hinglish explainer, reports | **Not** a system antivirus: cannot scan other apps or intercept traffic (Android sandboxing) |
| **iOS / iPhone** | **Companion PWA** | Link checker, SMS/WhatsApp scam checker, password checker, Hinglish explainer, reports | **Not** a system antivirus: iOS sandboxing blocks other-app scanning and system firewalls for every app |

Full capability matrix, feature by feature: [docs/PLATFORMS.md](docs/PLATFORMS.md).

## Why SurakshaAI? Antivirus + Firewall Built for India

Most antivirus software is built for Western threats and English-only users.
SurakshaAI adds the layer Indian users actually get attacked through every
day — **UPI collect-request fraud, OTP/KYC scam SMS and WhatsApp messages,
look-alike bank websites (SBI, HDFC, ICICI, Paytm, PhonePe…), fake electricity
and SIM-block threats, AnyDesk remote-access scams, and prize/lottery
advance-fee fraud** — and explains every warning in plain
**English + Hindi/Hinglish**, on-device, without sending your messages or
files to a cloud.

### Why better — in short

- **India-first scam defence**, not a translated Western rule set: UPI, OTP,
  KYC, AnyDesk and look-alike bank domains are first-class checks.
- **Explainable, not black-box:** every risk point traces to a named signal
  with severity, confidence and a Hinglish reason you can act on.
- **Honest by design:** no fake scans, dummy scores, scare popups or fake
  download buttons; unknown is shown as unknown.
- **Local-first and open source (MIT):** checkers run on-device; you can read
  exactly what the code does.
- **Works with your OS protection**, never against it: Defender and XProtect
  stay ON; files are quarantined, never auto-deleted.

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
- Quick / Full / Custom / USB / scheduled scans (desktop)
- SHA-256 hashing, signature + YARA-style rules, heuristics, ML scoring
- Archives, scripts, macros and downloads-folder focus
- **Encrypted quarantine** — never auto-delete; restore/delete need your confirmation

### ⚡ Agent 2 — Real-Time Shield & Ransomware Protection
- File, process, startup-item and scheduled-task monitoring (desktop)
- **Ransomware canary files** and protected folders
- Suspicious PowerShell / persistence alerts

### 🧱 Agent 3 — Firewall
- Windows: Windows Firewall / WFP-based per-app rules
- Linux: UFW-based rules and status guidance; macOS: built-in firewall guidance
- Malicious IP/domain blocklists, live connection monitor (desktop)
- Open-port and Wi-Fi safety checks

### 🌐 Agent 4 — Web Shield, Phishing & Scam Checker (India)
- **Link checker:** look-alike bank domains, punycode, raw-IP hosts, the
  `@` trick, missing HTTPS, shortened links
- **SMS/WhatsApp scam checker:** OTP/PIN requests, UPI collect trick, KYC
  urgency threats, AnyDesk/TeamViewer, prize-fee fraud — English + Hindi/Hinglish
- Runs **100% on-device**; nothing you paste is sent anywhere
- Available on **every platform**, including the Android/iOS companion PWA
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

### Top 10 New Features in v0.3.0

Each feature lists its **honest implementation level** — what it actually
does today, and what it does not claim to do.

| # | Feature | What it does | Honest implementation level |
|---|---|---|---|
| 1 | **Family Shield** | Local family list, per-member safety score, a flag for whether a family **code word** has been set, and a share link to invite members | **Local only today.** No cloud sync yet — multi-device family dashboard (up to 5 devices) is a **Pro roadmap** item. Basic family list/score is free |
| 2 | **WhatsApp/SMS share-target check** | Share or paste a suspicious message/link into SurakshaAI and get the on-device scam verdict | **Share/paste-in check.** It does not read your WhatsApp/SMS inbox in the background — no app should claim that silently |
| 3 | **Fake payment screenshot detector** | Checks screenshot file metadata plus a guided visual checklist (fonts, spacing, UTR/reference format, amount alignment) | **Metadata + checklist, no OCR.** It flags inconsistencies; it cannot prove a screenshot is genuine — always verify in your bank/UPI app |
| 4 | **Call scam shield** | Guided checks for scam-call patterns: unknown "bank/police/courier" callers, OTP/PIN requests, pressure and secrecy tactics, with a Hinglish script for what to say/hang up | **Guidance + pattern checklist.** It does not listen to, record or intercept your calls |
| 5 | **Password vault** | Local vault encrypted with **AES-GCM**, key derived with **PBKDF2**; breach check via **Have I Been Pwned k-anonymity** (only a hash prefix leaves the device) | **Local-first vault.** No cloud sync claimed; if you lose the master password, the vault cannot be recovered for you |
| 6 | **USB auto-scan / autorun guard** | Prompts to scan removable drives on insert and flags autorun-style launchers before they run | **Desktop feature; prompt-first.** Nothing is auto-deleted; quarantine still needs your confirmation |
| 7 | **Wi-Fi guard** | Checks the connected network for open/weak encryption, look-alike SSIDs and risky settings, with plain-language fixes | **Check + guidance.** It does not reconfigure your router for you |
| 8 | **App permission audit** | Reviews installed-app permissions (desktop; companion guidance on phones) and flags over-privileged apps, e.g. accessibility/SMS access for a torch app | **Audit + explanation.** Revoking permissions stays your action in OS settings; phone sandboxing limits what can be inspected |
| 9 | **Digital arrest / courier scam live guide** | Step-by-step live guide during a "digital arrest", courier/parcel or police-impersonation call: stay calm, do not pay, verify independently, whom to call | **Live guide/checklist.** It cannot contact police or your bank for you |
| 10 | **One-tap emergency mode** | One tap surfaces the essentials under stress: freeze guidance, bank/UPI helpline steps, family code-word reminder, scam-report steps (e.g. 1930 / cybercrime.gov.in guidance) | **Guidance hub.** It does not itself freeze accounts or file reports — it walks you through doing so fast |

Core safety features above are **never locked behind Pro**. See
[docs/PLATFORMS.md](docs/PLATFORMS.md) for which of these run where, and at
what level, per platform.


### Top 50 New Features in v0.4.0

All 50 requested features are in, each labelled honestly:
**Included 32 · Guide-Companion 11 · Config-Roadmap 7** — full map in
[FEATURES.md](FEATURES.md). Highlights: scam-number + fake-app + courier
checkers, investment-scam calculator, UPI ID verifier, QR unmasker, daily
scam alerts, ransomware rollback snapshots, APK analyzer, PDF/Office deep
scan, email attachment scanner, DNS shield, tracker blocker, offline
Hinglish/English assistant (rules, not an LLM), 20-scene scam simulator,
family sync export/import, dukaan mode, school/society pack, and
multi-language i18n (Hindi/English full; Bengali/Tamil/Telugu/Marathi key
strings). Store submissions, code signing and Pro checkout are
Config-Roadmap: scaffolds and docs are ready, but they need store accounts,
signing certificates and payment approval — no fake buttons.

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
- **Non-negotiables:** no fake data · never auto-delete · Defender/XProtect
  stay on · local-first/offline · scanned content is untrusted data (the AI
  explainer never follows instructions inside a file/email/page and can never
  disable protection) · no hardcoded API keys · signed updates · testing only
  with EICAR + harmless simulators, never real malware
- Docs: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) ·
  [`docs/API_CONTRACTS.md`](docs/API_CONTRACTS.md) ·
  [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) ·
  [`docs/INSTALL.md`](docs/INSTALL.md) ·
  [`docs/PLATFORMS.md`](docs/PLATFORMS.md) ·
  [`docs/V0.3_REPORT.md`](docs/V0.3_REPORT.md)

## Install — Quick Start per OS

> ⚠️ There are **no verified Windows/macOS installers yet** (see status
> above). Build from source, or use the companion PWA on phones. Full
> step-by-step guide with prerequisites and troubleshooting:
> **[docs/INSTALL.md](docs/INSTALL.md)**.

**Windows 10/11** (needs Rust + MSVC Build Tools + WebView2 + Node):

```powershell
git clone https://github.com/itspsr/suraksha-ai.git
cd suraksha-ai
npm install
npm run tauri dev     # run the desktop app
npm run tauri build   # NSIS/MSI installer — build & verify on Windows
```

**macOS** (needs Xcode Command Line Tools, Rust, Node; Homebrew optional):

```bash
git clone https://github.com/itspsr/suraksha-ai.git
cd suraksha-ai
npm install
npm run tauri dev     # run the desktop app
npm run tauri build   # .app/.dmg — unsigned until notarization is set up
```

**Ubuntu / Kali / other Linux** (needs Rust, Node, Tauri system libraries;
ClamAV + UFW recommended):

```bash
git clone https://github.com/itspsr/suraksha-ai.git
cd suraksha-ai
npm install
npm run tauri dev     # run the desktop app (as a normal user, not root)
npm run tauri build   # .deb / AppImage where supported
```

**Android / iOS (companion PWA):** open
[itspsr.github.io/suraksha-ai](https://itspsr.github.io/suraksha-ai/) in
Chrome (Android) or Safari (iOS) and use **Install app / Add to Home
Screen**. Steps and limits: [docs/INSTALL.md](docs/INSTALL.md#android-companion-pwa).

**Just the UI / tests (any OS):**

```bash
npm install
npm run dev           # UI in browser — http://localhost:1420
npm test              # Brain scoring, scam/URL rules, password checker
```

## SurakshaAI Pro — Launching Soon

The core app is and stays **free and open source (MIT)** — no premium locks
on protection, no ads, no forced payment requests. A **Pro** tier is planned
for people who want convenience extras and to fund development:

| | Free (available now) | Pro (launching soon) |
|---|---|---|
| Price | ₹0, forever | **₹149/month or ₹999/year** |
| Desktop app (Windows/macOS/Linux) | ✅ Full | ✅ Full |
| Android/iOS companion PWA | ✅ | ✅ |
| Scan, real-time shield, firewall, quarantine | ✅ | ✅ |
| Web/scam checker (EN + Hindi/Hinglish) | ✅ | ✅ |
| AI threat defence + Hinglish explainer | ✅ | ✅ |
| Top 10 safety features (scam guides, vault, Wi-Fi guard, emergency mode…) | ✅ Core safety, never locked | ✅ Same — never locked |
| Family Shield — local list, safety score, code-word flag, share link | ✅ Basic family, free | ✅ |
| **Family dashboard — up to 5 devices, synced** | — | ⭐ **Pro highlight (roadmap)** |
| Priority scam-pattern/rule updates | Standard | Priority |
| Multi-device / family convenience features | — | Planned |
| Priority support | Community (GitHub) | Planned |

> **Pro is not purchasable yet — there is no checkout link.** Pricing above
> is the planned launch pricing. Until Pro launches, the way to support
> development is sponsorship (see [Support](#support-surakshaai) below).
> Protection features will not be paywalled.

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
| v0.4.0 | Top 50 features (32 Included, 11 Guide-Companion, 7 Config-Roadmap), premium English website | ✅ Code/docs — **store/signing/Pro checkout pending owner accounts** |
| v0.3.0 | Cross-platform: macOS + Linux (Ubuntu/Kali) desktop, Android/iOS companion PWA, Pro plan | ✅ Code/docs — **Windows/macOS installer verification pending** |

**Next:** build and verify installers on real Windows 10/11 and macOS
(including signing/notarization), publish the first signed release, grow
signature/rule coverage, and keep the scam-rule set current with new
India-specific fraud patterns. Native mobile companions are a future
roadmap item — not claimed today (see [docs/PLATFORMS.md](docs/PLATFORMS.md#roadmap-native-mobile-companion-future-not-claimed)).

## FAQ

**Does SurakshaAI replace Windows Defender?**
No. It is a companion layer — keep Defender ON. SurakshaAI never disables it.

**Does it replace XProtect/Gatekeeper on a Mac?**
No. Keep XProtect and Gatekeeper ON. SurakshaAI adds the India-specific scam
layer and explainable checks alongside Apple's built-in protection; it does
not turn any of it off. Unsigned development builds may trigger a Gatekeeper
warning — that is expected until signing/notarization is set up, and you
should only run builds you built yourself or trust.

**Can it scan my iPhone / other apps on my phone?**
No — and no third-party app honestly can. iOS sandboxing isolates every app:
nothing can scan other apps' files, intercept all traffic, or run a system
firewall. Any "iPhone antivirus" claiming full scans is misleading. On iOS
(and Android) SurakshaAI is a **companion**: paste a suspicious link or
SMS/WhatsApp message and get an on-device verdict in English + Hinglish,
check passwords locally, and read plain-language explanations. That is where
phone fraud actually happens — the message, not the file system.

**Why is Android also only a companion?**
Android sandboxing likewise prevents one app from scanning other apps'
private data or acting as a system-wide firewall without special
privileges. The companion PWA covers link/scam checking, which is the
highest-value protection against UPI/OTP fraud on phones.

**Will it delete my files automatically?**
Never. Suspicious files go to encrypted quarantine first; restore or delete
only happens with your confirmation.

**Is the scam/link checker sending my messages to a server?**
No. The checker rules run on-device (in the app, and in the
[website demo](https://itspsr.github.io/suraksha-ai/#checker) entirely in
your browser). Cloud checks, where offered, are optional and hash-based by
default; personal files are never uploaded without explicit consent.

**Can I download a Windows/macOS installer today?**
Not yet — honestly. v0.4.0 is cross-platform in code, but the Windows and
macOS installers still have to be built and verified on those systems
(development is on Linux). Watch
[Releases](https://github.com/itspsr/suraksha-ai/releases) or build from
source with [docs/INSTALL.md](docs/INSTALL.md).

**Is it really free? What about Pro?**
Yes — MIT licensed, no premium locks on protection, no ads. A Pro tier
(₹149/month or ₹999/year) is **launching soon** for convenience extras; it
is not purchasable yet and there is no checkout link. Sponsorship (below)
supports development today.

**Hindi me samjhaya jayega?**
Haan — warnings aur scam-checker ke reasons English + Hindi/Hinglish dono me
hain, taaki ghar ke har member ko samajh aaye ki khatra kya hai.

## Contributing

Issues, scam-pattern reports (paste the message pattern, never your OTP or
personal data), Hindi/Hinglish wording fixes, and Windows/macOS/Linux
build-test reports are all welcome. Testing uses **EICAR + harmless
simulators only** — never attach real malware to an issue.

## Support SurakshaAI

SurakshaAI is free and open source. If it protects you or your family,
consider supporting development — this is also the current route to back the
upcoming Pro tier:

[![Sponsor on GitHub](https://img.shields.io/badge/❤️_Sponsor-GitHub_Sponsors-ea4aaa.svg)](https://github.com/sponsors/itspsr)
[![Ko-fi](https://img.shields.io/badge/☕_Support-Ko--fi-ff5e5b.svg)](https://ko-fi.com/bharatboxcloud)
[![Buy Me a Coffee](https://img.shields.io/badge/☕_Buy_Me_a_Coffee-ffdd00.svg)](https://buymeacoffee.com/Bharatboxcloud)

A ⭐ [star on GitHub](https://github.com/itspsr/suraksha-ai) also helps a lot.

## License

[MIT](LICENSE) © SurakshaAI contributors. Provided as-is, without warranty —
no security tool can guarantee complete protection; keep your OS built-in
protection (Defender / XProtect) and your operating system updated.

---

<sub>**Keywords:** cross-platform antivirus, open source antivirus, free antivirus India, antivirus for Windows 10, antivirus for Windows 11, macOS antivirus, Linux antivirus, Ubuntu antivirus, Kali Linux antivirus, Android scam checker, iOS scam checker, iPhone phishing checker, companion PWA, firewall, ransomware protection, phishing checker, scam checker India, UPI scam, OTP scam, KYC fraud, Hindi antivirus, Hinglish security, Tauri, Rust, React, real-time protection, malware scanner, quarantine, look-alike domain checker, AnyDesk scam, सुरक्षा, साइबर सुरक्षा</sub>
