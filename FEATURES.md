# SurakshaAI v0.4.0 — Top 50 Features Status Map

Honest status for every feature. **Included** = real logic/UI in this release
(unit-tested). **Guide-Companion** = interactive guide/checklist/companion flow
because the OS or platform prevents full automation. **Config-Roadmap** =
scaffold, packaging or release path ready; needs store accounts, signing
certificates or hosting that only the owner can provide. Nothing here is a
fake claim: where a limit exists, it is stated.

Counts: **Included 32 · Guide-Companion 11 · Config-Roadmap 7 = 50**

## Scam & India Protection (1–10)
| # | Feature | Status | Where |
|---|---|---|---|
| 1 | Scam number checker (local + user-reported list, no fake national DB) | Included | `src/lib/features-scam-ai.ts`, website tool |
| 2 | Fake app detector (brand/package look-alike) | Included | features-scam-ai, website tool |
| 3 | Loan-app blackmail shield (guide + evidence + complaint) | Guide-Companion | SCAM_GUIDES_V4, Emergency |
| 4 | Job/investment scam calculator (annualised %) | Included | features-scam-ai, website tool |
| 5 | Courier/customs scam checker | Included | features-scam-ai, website tool |
| 6 | SIM-swap guide + checklist | Guide-Companion | SCAM_GUIDES_V4 |
| 7 | Aadhaar misuse guide (official links only) | Guide-Companion | SCAM_GUIDES_V4 |
| 8 | UPI ID verifier (handle lookup + name-match checklist) | Included | features-scam-ai, website tool |
| 9 | QR unmasker (who gets paid, before you pay) | Included | features-scam-ai, website tool |
| 10 | Daily scam alert (30 rotating, offline) | Included | features-scam-ai, website |

## Scan & Malware (11–20)
| # | Feature | Status | Where |
|---|---|---|---|
| 11 | Download guard (new-file decision logic) | Included (desktop) | `crates/suraksha-realtime` |
| 12 | Ransomware rollback snapshots (versioned, hash-verified restore) | Included (desktop) | `crates/suraksha-scan` |
| 13 | APK analyzer (permissions, combos, cert/dex) | Included (desktop) | suraksha-scan |
| 14 | PDF/Office deep scan (JS, OpenAction, external links) | Included (desktop) | suraksha-scan |
| 15 | Extension store release pack (listing, privacy, packaging) | Config-Roadmap | `docs/STORE_LISTING.md` — not submitted (store accounts/fees) |
| 16 | Email attachment scanner (.eml parser + hashes) | Included (desktop) | suraksha-scan |
| 17 | Crypto-miner detector (process/pool heuristics) | Included (desktop) | suraksha-scan |
| 18 | Keylogger/spyware check (indicator scoring + advice) | Guide-Companion | suraksha-scan scoring + checklist |
| 19 | Boot-time scan option (config + autostart builders) | Included (desktop) | suraksha-scan |
| 20 | Scheduled smart scan (idle-aware scheduler) | Included (desktop) | suraksha-realtime |

## Network & Firewall (21–30)
| # | Feature | Status | Where |
|---|---|---|---|
| 21 | DNS shield (blocklist matcher, hosts export, DoH config) | Included (desktop) | `crates/suraksha-firewall` |
| 22 | Per-app data usage aggregation | Included (desktop) | suraksha-firewall |
| 23 | Tracker blocker (50 domains, MV3 rules + hosts export) | Included | suraksha-firewall |
| 24 | VPN leak check (analysis + consent-based IP check) | Guide-Companion | suraksha-firewall |
| 25 | Router security check (gateway parse, port risk, guide; no probing) | Guide-Companion | suraksha-firewall |
| 26 | Public Wi-Fi auto-guard trigger logic | Included (desktop) | suraksha-firewall |
| 27 | Bluetooth device audit (per-OS parsers + guide) | Guide-Companion | suraksha-firewall |
| 28 | Hotspot client monitor (per-OS parsers + guide) | Guide-Companion | suraksha-firewall |
| 29 | Geo-IP connection map (coarse offline table, labelled) | Included (desktop) | suraksha-firewall |
| 30 | Bandwidth/upload anomaly alert | Included (desktop) | suraksha-firewall |

## AI & Smart (31–40)
| # | Feature | Status | Where |
|---|---|---|---|
| 31 | Voice-clone code-word verification flow | Guide-Companion | features-scam-ai quiz |
| 32 | Hinglish/English chat assistant (offline rules, not an LLM) | Included | features-scam-ai, website tool |
| 33 | Deepfake video check (metadata + checklist, limits stated) | Guide-Companion | features-scam-ai |
| 34 | Screenshot OCR checker (paste text, or optional lazy OCR) | Included | features-scam-ai |
| 35 | Hindi voice result + senior mode | Included | features-scam-ai |
| 36 | Scam practice simulator (20 scenarios) | Included | app Top-50 Tools, website |
| 37 | Hindi PDF/printable report | Included | features-scam-ai |
| 38 | Daily alert digest | Included | features-scam-ai |
| 39 | Behaviour learning (local baseline, privacy-labelled) | Guide-Companion | features-scam-ai |
| 40 | Offline signed rules pack (versioned, update check) | Included | features-scam-ai + Rust Ed25519 path |

## Family, Pro & Platform (41–50)
| # | Feature | Status | Where |
|---|---|---|---|
| 41 | Family sync (export/import + share link; server sync = roadmap) | Included | `src/lib/features-pro.ts` |
| 42 | Native Android companion (Tauri scaffold + PWA today) | Config-Roadmap | `docs/ANDROID_IOS.md` — no Play submission |
| 43 | Native iOS companion (scaffold + content-blocker generator) | Config-Roadmap | docs/ANDROID_IOS.md — no App Store submission |
| 44 | Windows signed installer path (config + CI docs) | Config-Roadmap | `docs/RELEASE_SIGNING.md` — unsigned until certificate |
| 45 | macOS notarized DMG path | Config-Roadmap | RELEASE_SIGNING.md — Apple Developer needed |
| 46 | Linux apt repository pack (debian metadata + repo script) | Config-Roadmap | `packaging/` — no public repo hosted yet |
| 47 | Pro license system (offline verification, checkout not live) | Config-Roadmap | features-pro — "Pro launching soon", no fake purchase |
| 48 | Dukaan mode (fake-payment log, daily summary, CSV) | Included | features-pro |
| 49 | School/society pack (poster generator, workshop, checklist) | Included | features-pro, `docs/SCHOOL_SOCIETY_PACK.md` |
| 50 | Multi-language i18n (hi/en full; bn/ta/te/mr key strings) | Included | features-pro, `website/i18n.js` |

## Honest limits (unchanged)
Windows/macOS signed installers are not built/verified yet (development on
Linux; CI covers Windows/macOS/Linux tests). Mobile is a companion — iOS and
Android sandboxing prevents scanning other apps or acting as a system
firewall. Bundled malware hash list is EICAR-only until signed packs/ClamAV;
no trained ML model yet. Keep Defender/XProtect/Play Protect ON.
