# SurakshaAI Platforms — Capability Matrix

SurakshaAI v0.3.0 is **cross-platform with honest levels**: a full desktop
app on Windows, macOS and Linux, and a **companion PWA** on Android and iOS.
This page states, feature by feature, what runs where — and why some things
are **not possible** on phones no matter what an app claims.

Install steps: [INSTALL.md](INSTALL.md) · Back to [README](../README.md)

## Levels used in this matrix

| Level | Meaning |
|---|---|
| **Full** | Implemented for that platform's desktop app, within the honest limits noted |
| **Partial** | Implemented with reduced scope (e.g. guidance instead of enforcement, or depends on an OS companion tool) |
| **Companion** | Available in the Android/iOS PWA as a checker/guide — paste/share-in, on-device |
| **Not possible** | Blocked by OS sandboxing/privileges for any third-party app; claiming it would be fake |

> Desktop "Full" means code-complete for that platform. The Windows and
> macOS installers have **not yet been built/verified** on those systems
> (development is on Linux), and macOS signing/notarization is not set up
> yet. Keep **Defender ON** (Windows) and **XProtect/Gatekeeper ON**
> (macOS). SurakshaAI **never auto-deletes**; quarantine needs your
> confirmation on every platform that has it.

## Core protection matrix

| Feature | Windows 10/11 | macOS | Ubuntu | Kali Linux | Other Linux | Android | iOS |
|---|---|---|---|---|---|---|---|
| **Scan engine** (quick/full/custom/USB/scheduled) | Full | Full | Full (ClamAV companion where available) | Full (same `.deb`/AppImage path) | Full/Partial by distro packaging | Not possible — sandboxing: cannot scan other apps' data | Not possible — iOS sandboxing isolates every app |
| **Real-time shield** (file/process/startup monitoring, ransomware canaries) | Full | Partial — monitoring within macOS permissions/TCC; no kernel extension claimed | Partial — user-space monitoring; privileged actions prompt | Partial — as Ubuntu; run as normal user, not root | Partial | Not possible — no background file/process access to other apps | Not possible — no background scanning of other apps |
| **Firewall** | Full — Windows Firewall/WFP per-app rules, connection monitor | Partial — built-in macOS firewall status/guidance; no silent rule enforcement claimed | Full/Partial — UFW rules with `sudo` + your confirmation | Full/Partial — UFW as Ubuntu | Partial — depends on UFW/firewalld availability | Not possible — no system firewall API for a PWA | Not possible — no system firewall API for third-party apps |
| **Web / scam checker** (link, SMS/WhatsApp, UPI/OTP/KYC, EN+Hinglish) | Full | Full | Full | Full | Full | Companion — paste/share-in, on-device | Companion — paste-in, on-device |
| **AI threat defence** (AI-phishing patterns, prompt-injection flags, Hinglish explainer) | Full | Full | Full | Full | Full | Companion — checker/explainer subset | Companion — checker/explainer subset |
| **Quarantine** (encrypted, never auto-delete) | Full | Full | Full | Full | Full | Not possible — nothing to quarantine; no file-system access to other apps | Not possible — sandboxed; no access to other apps' files |

## Top 10 v0.3.0 features, per platform

| # | Feature | Windows | macOS | Ubuntu / Kali / Linux | Android | iOS | Honest level & why |
|---|---|---|---|---|---|---|---|
| 1 | **Family Shield** (local list, safety score, code-word-set flag, share link) | Full (local) | Full (local) | Full (local) | Companion (local) | Companion (local) | **Local only today.** Multi-device sync / 5-device family dashboard is **Pro roadmap**, not current. Basic family is free |
| 2 | **WhatsApp/SMS share-target check** | Partial — paste-in check | Partial — paste-in check | Partial — paste-in check | Companion — share/paste-in | Companion — paste-in | **Share/paste-in only.** No background reading of WhatsApp/SMS inboxes on any platform |
| 3 | **Fake payment screenshot detector** | Full (checklist) | Full (checklist) | Full (checklist) | Companion | Companion | **Metadata + visual checklist, no OCR.** Flags inconsistencies; cannot prove a screenshot genuine — verify in your bank/UPI app |
| 4 | **Call scam shield** | Companion-style guide in app | Guide | Guide | Companion guide | Companion guide | **Guidance + pattern checklist.** Does not listen to, record or intercept calls anywhere |
| 5 | **Password vault** (AES-GCM, PBKDF2; HIBP k-anonymity breach check) | Full (local) | Full (local) | Full (local) | Companion (local) | Companion (local) | **Local-first, no cloud sync claimed.** Only a hash prefix is sent for the breach check (k-anonymity); lost master password = unrecoverable vault |
| 6 | **USB auto-scan / autorun guard** | Full — prompt on insert, autorun flags | Partial — prompt/scan removable media within macOS permissions | Full/Partial — prompt on mount where the desktop environment reports it | Not possible — no USB file-system scanning of this kind in a PWA | Not possible — sandboxed | **Prompt-first, never auto-delete.** Quarantine still needs confirmation |
| 7 | **Wi-Fi guard** (open/weak encryption, look-alike SSID, risky settings) | Full (check + guidance) | Partial — limited network detail exposed by macOS | Full/Partial — detail depends on NetworkManager/tools | Companion — guidance; limited network detail in browser | Companion — guidance only; iOS exposes almost no Wi-Fi detail to web apps | **Check + guidance.** Does not reconfigure your router |
| 8 | **App permission audit** | Full — installed-app/startup review | Partial — TCC/permission review within macOS limits | Partial — package/permission review varies by distro | Companion guidance — sandboxing limits inspection of other apps | Companion guidance — iOS does not expose other apps' permissions | **Audit + explanation.** Revoking stays your action in OS settings |
| 9 | **Digital arrest / courier scam live guide** | Full (guide) | Full (guide) | Full (guide) | Companion guide | Companion guide | **Step-by-step live guide.** Cannot contact police/bank or freeze accounts for you |
| 10 | **One-tap emergency mode** (freeze guidance, helplines, code-word reminder, report steps) | Full (guide hub) | Full (guide hub) | Full (guide hub) | Companion | Companion | **Guidance hub.** Walks you through freezing/reporting fast; does not itself freeze or file |

Core safety features are **never locked behind Pro** on any platform.
Pro (₹149/month or ₹999/year, **launching soon**, no checkout yet) is for
convenience extras such as the synced 5-device Family dashboard — see the
[README](../README.md#surakshaai-pro--launching-soon).

## Why the limits are what they are

- **Sandboxing (Android/iOS):** each app is isolated. A companion PWA cannot
  read other apps' files or messages, scan the device, intercept calls, or
  act as a system firewall. This is a security feature of the OS, not a
  missing SurakshaAI feature — any app claiming full phone antivirus scans
  on iOS is misleading you.
- **Privileges (desktop):** firewall changes, some real-time monitoring and
  quarantine of system locations need elevation (`sudo`/admin) and your
  explicit confirmation. SurakshaAI runs unprivileged by default and asks,
  rather than silently escalating.
- **Notarization/signing (macOS, Windows):** unsigned local builds trigger
  Gatekeeper/SmartScreen warnings. That is the OS doing its job. Signed,
  notarized releases require build/verification on those systems, which is
  pending — keep XProtect/Gatekeeper and Defender ON meanwhile.
- **Companion tools (Linux):** ClamAV and UFW strengthen scan/firewall
  coverage where installed. Where they are absent, SurakshaAI reports
  reduced coverage honestly instead of faking a result.
- **Root on Kali:** running everything as root removes the user/root
  boundary protection relies on. Run SurakshaAI (and your browser) as a
  normal user; elevate only for prompted actions.

## Roadmap: Native Mobile Companion (Future, Not Claimed)

Planned, **not available today** and not promised with a date:

- A **native mobile companion** (e.g. via Tauri mobile) for Android/iOS with
  proper share-sheet integration, so "share to SurakshaAI" is one tap from
  WhatsApp/SMS.
- An **iOS content-blocker / call-directory style extension** where Apple
  permits it, and the Android equivalents (e.g. notification/share-target
  integration) within Play policy — still respecting sandboxing: checkers
  and guides, not fake full-device scans.
- **Family Shield sync** across up to 5 devices as the Pro highlight, with
  the basic local Family Shield remaining free.

Until these ship and are verified on real devices, the Android/iOS offer is
exactly the companion PWA described above — nothing more is claimed.
