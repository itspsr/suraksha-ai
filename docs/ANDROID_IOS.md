# SurakshaAI on Android & iOS — Scaffold + Store Reality (Features 42–43)

> **Honest status (v0.4.0):** Android/iOS today = the **companion PWA**
> (checker, guides, Family Shield — paste/share-in, on-device). This doc +
> `src-tauri/tauri.android.conf.json` / `src-tauri/tauri.ios.conf.json` are
> the **scaffold** for native Tauri mobile builds. No native app has been
> built, submitted, or approved yet, and phone sandboxing means a native
> app still **cannot** scan other apps, read WhatsApp/SMS inboxes, or act
> as a system antivirus — see [PLATFORMS.md](PLATFORMS.md). Anyone claiming
> otherwise is selling snake oil.

## What the scaffold configs contain

Both files merge over `src-tauri/tauri.conf.json` (same product name,
identifier `cloud.suraksha.ai`, CSP). Version is set to `0.4.0` — keep it
in sync with the main config at release time.

| File | Key settings | Notes |
|---|---|---|
| `tauri.android.conf.json` | `bundle.android.minSdkVersion: 24` | Android 7.0+. Covers the vast majority of Indian devices while keeping modern WebView/crypto APIs. |
| `tauri.ios.conf.json` | `bundle.iOS.minimumSystemVersion: "15.0"` | iOS 15+. No `developmentTeam` — that is a personal Apple Team ID and must be added locally/CI-secret, never committed blindly. |

## Tauri mobile init (one-time, on a machine with the SDKs)

Prerequisites: Rust + Tauri CLI v2 (`npm run tauri -- --version`), plus:

- **Android:** Android Studio (SDK + NDK), JDK 17, env `ANDROID_HOME`,
  `NDK_HOME`, `JAVA_HOME`. Rust targets:
  `rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android`
- **iOS:** a **Mac** with Xcode (no way around this — Apple requires it),
  CocoaPods, Rust targets `aarch64-apple-ios aarch64-apple-ios-sim`.

```bash
# from repo root, once per platform (generates src-tauri/gen/android|apple)
npm run tauri android init
npm run tauri ios init        # Mac only

# dev on device/emulator
npm run tauri android dev
npm run tauri ios dev

# release builds
npm run tauri android build -- --aab   # Play Store bundle (signing below)
npm run tauri android build -- --apk   # direct-download APK
npm run tauri ios build                # archive for App Store Connect
```

`gen/` output is generated code — commit it only after reviewing what init
produced (permissions in `AndroidManifest.xml`, iOS entitlements). Before
any store submission, audit that the app requests **no** SMS/contacts/
accessibility permissions: SurakshaAI's whole pitch is that it does not
need them.

### Android signing (upload key)

```bash
keytool -genkey -v -keystore suraksha-upload.jks -keyalg RSA -keysize 2048 \
  -validity 10000 -alias upload
```

Store the keystore + passwords in CI secrets (`ANDROID_KEYSTORE_BASE64`,
`ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD` —
names are ours to choose; wire them in `gen/android` gradle signing config
or via `tauri android build` env). **Losing the upload key** means a Play
Console key-reset process; leaking it means anyone can ship "updates".
Back it up offline. With Play App Signing, Google holds the final signing
key and this is only the upload key.

## Store requirements & fees (honest numbers, check before paying)

Prices change; verify on the official pages before budgeting.

| | Google Play | Apple App Store |
|---|---|---|
| Developer account | **US$25 one-time** | **US$99/year** (Apple Developer Program) |
| Identity verification | Government ID + address; new personal accounts also face a **closed-testing requirement** (a set number of testers for a set period) before production access — plan weeks, not days | D-U-N-S number for organisations; individual accounts use personal legal name (shown publicly as seller) |
| Build format | AAB (`.aab`), target API level must meet Play's current yearly requirement | IPA via Xcode/App Store Connect, built on a Mac |
| Privacy paperwork | Data Safety form (we can honestly declare: no data collected/shared), privacy policy URL required | Privacy nutrition labels + privacy policy URL; "Data Not Collected" is claimable only if truly no analytics/ads SDKs |
| Review risks for us | "Antivirus/security" claims are scrutinised; listing must not promise device-wide scanning we cannot do. No accessibility-service abuse, no SMS permission (we don't want them) | Guideline 4.x/5.x: must not claim malware scanning of the device; content-blocker + checker positioning is the honest frame. VPN/entitlement features need justification — we don't use them |
| Fees on paid/Pro | Play Billing required for in-app digital goods (service fee applies) — Dodo/web checkout for Pro **cannot** be linked around this inside the app | In-app purchase required for digital goods (commission applies); external purchase links are restricted/region-dependent |

**Pro implication:** if native apps ship, Pro inside them likely must use
Play Billing / Apple IAP, separate from any web (Dodo) checkout. The
offline license-key system (`src/lib/features-pro.ts`) still works for
desktop/web; store builds may need store-native entitlement checks.
Decide before writing store copy — do not promise cross-platform Pro
until this is settled.

## iOS Content Blocker (feature 43)

`generateSafariContentBlockerRules()` in `src/lib/features-pro.ts` turns a
tracker/phishing domain list into Apple's Safari Content Blocker JSON
format (anchored `url-filter` regexes, `block` / `block-cookies`,
optional third-party-only). To actually ship it:

1. In the generated Xcode project, add a **Content Blocker app extension**
   target; embed the generated `blockerList.json` in the extension bundle.
2. Extension principal class returns the rules file via
   `SFContentBlockerManager` conventions (see Apple's "Creating a content
   blocker" doc). Safari caps a list at **150,000 rules**.
3. User enables it manually: Settings → Safari → Extensions. The app
   cannot enable it silently, and it only affects Safari — not WhatsApp,
   Chrome-on-iOS in-app browsers, etc. Say so in the listing.
4. Keep the domain list curated + dated. Blocking a legitimate bank domain
   by mistake would be a trust-ending bug; ship list updates with the app,
   not silently from a server, until there's a signed-update story.

## What native mobile would honestly add over the PWA

- Share-sheet target ("Share to SurakshaAI" from WhatsApp/SMS) — Android
  intent / iOS share extension. Still user-initiated, still no inbox reading.
- Home-screen presence + store discoverability + auto-updates.
- iOS Safari content blocking (above); Android: a `VpnService`-based DNS
  filter is *possible* but is a big trust/permission step — **not** in this
  scaffold, and not to be added quietly.
- Biometric unlock for the vault (platform keystore).

## Checklist before first submission

- [ ] `tauri android init` / `ios init` run, `gen/` reviewed (permissions!)
- [ ] App icons all sizes (`npm run tauri icon` from a 1024×1024 source)
- [ ] Privacy policy hosted at a stable URL (adapt `extension/STORE_PRIVACY.md`)
- [ ] Listing copy with honest limits (adapt `docs/STORE_LISTING.md`)
- [ ] Data Safety / privacy labels = no collection (only if still true)
- [ ] Signing keys backed up offline; CI secrets set
- [ ] Closed testing track run with real family/society testers
- [ ] Version synced across `tauri.conf.json` + platform configs
