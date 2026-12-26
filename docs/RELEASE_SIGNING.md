# Release Signing — Windows, macOS, Linux (Features 44–46)

> **Honest status (v0.4.0):** SurakshaAI installers are **unsigned** today.
> Windows will show SmartScreen "unknown publisher" warnings and macOS
> Gatekeeper will block first launch (right-click → Open). That is the
> truth until a certificate exists — do not claim otherwise in release
> notes. This doc is the plan + the exact CI wiring so signing can be
> switched on the day a cert is bought. Prices below are approximate;
> verify current pricing/eligibility before paying anyone.

## 44 — Windows code signing

### Options (cheapest honest first)

| Option | Approx. cost | SmartScreen behaviour | Notes |
|---|---|---|---|
| **SignPath Foundation** (free for OSS) | ₹0 | Signed; reputation still builds over downloads | For qualifying open-source projects; signing happens through their service/CI integration, cert is theirs. Apply early — approval takes time. Best first step for this repo. |
| **Azure Trusted Signing** (Microsoft) | ~US$9.99/month | Signed; good reputation path | Eligibility/identity validation required (orgs, and individuals in supported regions — check India eligibility at signup). Keys stay in Azure HSM; CI-friendly. |
| **OV certificate** (Sectigo/DigiCert etc. via resellers) | ~US$200–400/year | Signed, but SmartScreen warning persists until enough installs build reputation | Since 2023, OV keys must live on a hardware token or cloud HSM — no plain `.pfx` on a laptop/CI disk anymore. |
| **EV certificate** | ~US$300–600/year | Historically instant SmartScreen reputation | Stricter vetting (registered business usually needed); hardware token/cloud HSM mandatory. Overkill until revenue exists. |

Recommendation: apply to SignPath Foundation first; Azure Trusted Signing
if eligible; buy OV only when Pro revenue covers it. **Never** buy a cert
from a random Telegram/WhatsApp seller — stolen/resold certs get revoked
and take your reputation with them.

### signtool (local / self-hosted runner with token or HSM)

```powershell
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 `
  /a "SurakshaAI_0.4.0_x64-setup.exe"
signtool verify /pa /v "SurakshaAI_0.4.0_x64-setup.exe"
```

Timestamping (`/tr`) is mandatory — without it, signatures die when the
cert expires. Sign the `.exe` inside the NSIS/MSI **and** the installer
itself (Tauri does this when signing is configured in
`tauri.windows.conf.json` → `bundle.windows.certificateThumbprint` /
`signCommand`; with a custom `signCommand` you can call SignPath/Azure
tooling instead of a local cert).

### CI secret names (choose these, set in GitHub → Settings → Secrets)

| Secret | Used for |
|---|---|
| `WINDOWS_CERT_THUMBPRINT` | Cert already installed on a self-hosted Windows runner |
| `WINDOWS_SIGN_COMMAND` | Full custom sign command (SignPath/Azure wrapper), if used |
| `AZURE_TENANT_ID` / `AZURE_CLIENT_ID` / `AZURE_CLIENT_SECRET` | Azure Trusted Signing auth |
| `AZURE_TRUSTED_SIGNING_ACCOUNT` / `AZURE_CERT_PROFILE` | Azure Trusted Signing target |

## 45 — macOS signing + notarization

Requirements, no shortcuts:

- **Apple Developer Program: US$99/year.** No free path to notarized
  distribution outside the App Store.
- **Developer ID Application** certificate (created in the Apple Developer
  portal / Xcode), exported as `.p12` for CI.
- **Hardened Runtime** enabled (already set in `tauri.macos.conf.json`)
  and entitlements reviewed.
- **Notarization** via `notarytool`, then **staple** the ticket to the
  `.app`/`.dmg` so Gatekeeper passes offline too.

```bash
# One-time: store credentials in the keychain (local Mac)
xcrun notarytool store-credentials "suraksha-notary" \
  --apple-id "you@example.com" --team-id "TEAMID1234" \
  --password "app-specific-password"   # from appleid.apple.com, NOT your Apple ID password

# Sign (Tauri does this when APPLE_* env vars are set), then:
xcrun notarytool submit SurakshaAI.dmg --keychain-profile "suraksha-notary" --wait
xcrun stapler staple SurakshaAI.dmg
spctl --assess --type open --context context:primary-signature -v SurakshaAI.dmg
```

Tauri reads these env vars natively during `tauri build` on macOS —
in CI they come from secrets with exactly these names:

| Secret / env | Meaning |
|---|---|
| `APPLE_CERTIFICATE` | Base64 of the Developer ID `.p12` |
| `APPLE_CERTIFICATE_PASSWORD` | `.p12` export password |
| `APPLE_SIGNING_IDENTITY` | e.g. `Developer ID Application: Name (TEAMID1234)` |
| `APPLE_ID` | Apple ID email for notarization |
| `APPLE_PASSWORD` | App-specific password (not the account password) |
| `APPLE_TEAM_ID` | 10-char Team ID |
| `KEYCHAIN_PASSWORD` | Throwaway CI keychain password |

Until the US$99/year is paid, macOS builds stay unsigned/unnotarized and
release notes must say: *"macOS: right-click → Open first time; we are
not notarized yet."*

## Release workflow (reference YAML — not yet in `.github/workflows/`)

Deliberately kept here as documentation until signing accounts exist, so
CI never goes red (or silently unsigned) by surprise. When ready, save as
`.github/workflows/release.yml`, add the secrets above, and remove the
`if: false` guards step by step.

```yaml
name: Release (signed)
on:
  workflow_dispatch:
  push:
    tags: ["v*"]

permissions:
  contents: write   # create the GitHub Release

jobs:
  build:
    strategy:
      fail-fast: false
      matrix:
        include:
          - os: windows-latest
            args: --bundles nsis,msi
          - os: macos-latest
            args: --bundles dmg,app
          - os: ubuntu-22.04
            args: --bundles deb,appimage,rpm
    runs-on: ${{ matrix.os }}
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with: { node-version: 20, cache: npm }
      - uses: dtolnay/rust-toolchain@stable

      - name: Linux deps
        if: matrix.os == 'ubuntu-22.04'
        run: |
          sudo apt-get update
          sudo apt-get install -y libwebkit2gtk-4.1-dev libappindicator3-dev \
            librsvg2-dev patchelf

      - run: npm ci

      # Windows: only runs once signing secrets exist.
      - name: Windows signing setup
        if: matrix.os == 'windows-latest' && vars.WINDOWS_SIGNING_ENABLED == 'true'
        shell: pwsh
        run: |
          # Option A (cert on runner): set bundle.windows.certificateThumbprint
          # Option B (SignPath/Azure): configure bundle.windows.signCommand
          echo "WINDOWS_SIGNING=on" >> $env:GITHUB_ENV
        env:
          WINDOWS_CERT_THUMBPRINT: ${{ secrets.WINDOWS_CERT_THUMBPRINT }}

      - name: Build + bundle (Tauri signs/notarizes when env is present)
        run: npm run tauri build -- ${{ matrix.args }}
        env:
          # macOS signing + notarization (empty until Apple account exists)
          APPLE_CERTIFICATE: ${{ secrets.APPLE_CERTIFICATE }}
          APPLE_CERTIFICATE_PASSWORD: ${{ secrets.APPLE_CERTIFICATE_PASSWORD }}
          APPLE_SIGNING_IDENTITY: ${{ secrets.APPLE_SIGNING_IDENTITY }}
          APPLE_ID: ${{ secrets.APPLE_ID }}
          APPLE_PASSWORD: ${{ secrets.APPLE_PASSWORD }}
          APPLE_TEAM_ID: ${{ secrets.APPLE_TEAM_ID }}
          KEYCHAIN_PASSWORD: ${{ secrets.KEYCHAIN_PASSWORD }}

      - name: Verify signatures (fail loudly, never ship silently unsigned)
        if: vars.SIGNING_REQUIRED == 'true'
        shell: bash
        run: |
          if [ "${{ matrix.os }}" = "windows-latest" ]; then
            echo "Run signtool verify on the produced installers here"
          elif [ "${{ matrix.os }}" = "macos-latest" ]; then
            echo "Run codesign --verify + spctl --assess on the .app/.dmg here"
          fi

      - uses: actions/upload-artifact@v4
        with:
          name: suraksha-${{ matrix.os }}
          path: |
            src-tauri/target/release/bundle/**/*
          if-no-files-found: error
```

Also publish **SHA-256 checksums** with every release (signed or not) so
users can verify downloads: `sha256sum * > SHA256SUMS.txt`, and ideally
sign that file with the project GPG key.

## 46 — Linux packages + APT repo

- `.deb` / AppImage / `.rpm` come from Tauri bundling
  (`tauri.linux.conf.json`). `packaging/debian/control` is the reference
  Debian metadata (dependencies: WebKitGTK 4.1, GTK 3; ClamAV/UFW are
  `Recommends`, matching the honest "companion where available" stance).
- `packaging/build-apt-repo.sh <file.deb> [repo-dir]` builds a flat APT
  repo (Packages index + Release) and prints the signing/hosting steps.
- Full install + repo-signing guidance: [packaging/README.md](../packaging/README.md).

Linux "signing" = GPG-signing the APT repo (`InRelease`) and checksums;
there is no paid certificate authority step. The GPG private key needs
the same care as any signing key: offline backup, CI secret only if
automating, and a published fingerprint users can verify.
