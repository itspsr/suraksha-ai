# Installing SurakshaAI v0.3.0

SurakshaAI is a **full desktop app on Windows, macOS and Linux** (including
Ubuntu and Kali Linux) and a **companion PWA on Android and iOS**. This guide
is step-by-step for each platform.

> **Honest status:** development happens on a Linux machine. The Windows and
> macOS installers have **not yet been built or verified** on those systems,
> and there are no signed release downloads to offer yet — so on desktop you
> currently **build from source**. Nothing here asks you to disable your
> built-in protection: **keep Windows Defender ON** (Windows) and
> **XProtect/Gatekeeper ON** (macOS). SurakshaAI never auto-deletes files.

Repository: <https://github.com/itspsr/suraksha-ai> ·
Website: <https://itspsr.github.io/suraksha-ai/> ·
What runs where: [PLATFORMS.md](PLATFORMS.md)

## Contents

- [Windows 10/11](#windows-1011)
- [macOS](#macos)
- [Ubuntu](#ubuntu)
- [Kali Linux](#kali-linux)
- [Other Linux](#other-linux)
- [Android (Companion PWA)](#android-companion-pwa)
- [iOS (Companion PWA)](#ios-companion-pwa)
- [Troubleshooting](#troubleshooting)

Common to all desktop platforms: you need **Git**, **Node.js (LTS)** and
**Rust (stable, via rustup)**. Clone once:

```bash
git clone https://github.com/itspsr/suraksha-ai.git
cd suraksha-ai
npm install
```

Then `npm run tauri dev` runs the app, and `npm run tauri build` builds the
platform installer/package. `npm run dev` runs only the UI in a browser
(<http://localhost:1420>), and `npm test` runs the test suite.

---

## Windows 10/11

### Prerequisites

1. **Windows 10 or 11**, kept updated. **Windows Defender stays ON** —
   SurakshaAI is a companion layer and never disables it.
2. **Microsoft C++ Build Tools (MSVC):** install "Desktop development with
   C++" from the Visual Studio Installer, or the standalone Build Tools.
3. **WebView2 Runtime:** preinstalled on Windows 11 and most updated
   Windows 10 systems; otherwise install the Evergreen runtime from
   Microsoft.
4. **Node.js LTS** from <https://nodejs.org> (includes npm).
5. **Rust** via <https://rustup.rs> (accept the default MSVC toolchain).
6. **Git** from <https://git-scm.com>.

### Build and run

```powershell
git clone https://github.com/itspsr/suraksha-ai.git
cd suraksha-ai
npm install
npm test             # optional: run the test suite
npm run tauri dev    # run the desktop app in development mode
npm run tauri build  # build the NSIS/MSI installer
```

The installer is produced under `src-tauri\target\release\bundle\`
(`nsis\` and/or `msi\`, depending on configuration).

### Honest notes

- The installer has **not yet been built/verified by the maintainer on
  Windows**; your build report (Windows version, success/failure, logs) is
  genuinely useful — please open a GitHub issue.
- Unsigned builds may trigger a SmartScreen warning. Only run builds you
  built yourself or obtained from the official repository releases, and
  never disable Defender to install anything.

---

## macOS

### Prerequisites

1. **Xcode Command Line Tools:**

   ```bash
   xcode-select --install
   ```

2. **Node.js LTS** and **Rust** — either from their official installers, or
   with [Homebrew](https://brew.sh):

   ```bash
   brew install node rustup-init git
   rustup-init -y        # if you installed rustup via Homebrew
   ```

   (Or install Rust directly: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`.)

3. Keep **XProtect and Gatekeeper ON**. SurakshaAI runs alongside Apple's
   built-in protection and never turns it off.

### Build and run

If the repository contains a macOS install/setup script under `scripts/`,
you may run it first — it only installs the prerequisites above; read it
before running, as with any script:

```bash
git clone https://github.com/itspsr/suraksha-ai.git
cd suraksha-ai
bash scripts/install-macos.sh   # dependencies + build helper
npm install
npm test             # optional
npm run tauri dev    # run the desktop app
npm run tauri build  # build .app / .dmg under src-tauri/target/release/bundle/
```

### Gatekeeper / notarization — honest note

- The macOS build has **not yet been built, signed or notarized** by the
  maintainer. A locally built `.app` is unsigned, so Gatekeeper may warn or
  block it on first launch. For an app **you built yourself from this
  source**, you can right-click → **Open** to confirm once.
- Do **not** disable Gatekeeper/XProtect system-wide for SurakshaAI or
  anything else. Signed, notarized releases are a roadmap item, not a
  current claim.

---

## Ubuntu

### Prerequisites

```bash
sudo apt update
sudo apt install -y git curl build-essential pkg-config \
  libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev \
  librsvg2-dev libssl-dev
# Recommended companions (SurakshaAI uses them where available):
sudo apt install -y clamav clamav-daemon ufw
sudo freshclam        # update ClamAV signatures (first run can take a while)
```

Package names can vary slightly by Ubuntu release; if
`libwebkit2gtk-4.1-dev` is unavailable on your release, check
`apt search webkit2gtk` for the equivalent `-dev` package.

Install **Node.js LTS** (NodeSource or your preferred method) and **Rust**:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
```

### Build and run

If the repository contains an Ubuntu/Linux setup script under `scripts/`,
you may run it to install the dependencies above — read it first:

```bash
git clone https://github.com/itspsr/suraksha-ai.git
cd suraksha-ai
bash scripts/install-linux.sh   # Ubuntu/Kali/Debian dependencies + build helper
npm install
npm test             # optional
npm run tauri dev    # run the desktop app
npm run tauri build  # build .deb / AppImage where supported
```

Bundles land in `src-tauri/target/release/bundle/` (`deb/`, `appimage/`).
Install a built `.deb` with `sudo apt install ./<file>.deb`, or make an
AppImage executable (`chmod +x <file>.AppImage`) and run it.

### Honest notes

- Firewall actions use **UFW**; enabling/changing rules needs `sudo` and
  your confirmation. SurakshaAI shows what it will change before changing it.
- ClamAV is a companion engine where available; its absence degrades scan
  coverage and the app says so rather than faking a result.

---

## Kali Linux

Kali is Debian-based, so the **same `.deb` / AppImage path as Ubuntu**
applies:

```bash
sudo apt update
sudo apt install -y git curl build-essential pkg-config \
  libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev \
  librsvg2-dev libssl-dev clamav ufw
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"

git clone https://github.com/itspsr/suraksha-ai.git
cd suraksha-ai
npm install
npm run tauri dev    # or: npm run tauri build  → .deb / AppImage
```

> ⚠️ **Root-user caution:** Kali historically defaults to a root session.
> Create/use a **normal (non-root) user** for day-to-day use and run
> SurakshaAI as that user — running a browser, mail client or antivirus UI
> as root defeats the protections it is trying to give you. Use `sudo` only
> for the specific install/firewall actions that ask for it.

Kali's rolling repositories can occasionally have newer libraries than the
build expects; if a `-dev` package name differs, `apt search` for the
equivalent (see [Troubleshooting](#troubleshooting)).

---

## Other Linux

- **Debian / Linux Mint / Pop!_OS:** follow the [Ubuntu](#ubuntu) steps;
  `.deb` and AppImage are the supported package forms.
- **Fedora / RHEL-family:** install the equivalent development libraries
  with `dnf` (WebKitGTK, GTK 3, appindicator, librsvg, OpenSSL `-devel`
  packages), plus ClamAV and `firewalld`/`ufw` as available, then build
  from source as above. An `.rpm` bundle may be produced by
  `npm run tauri build` where configured — treat it as best-effort until
  verified on that distribution.
- **Arch / Manjaro:** install `webkit2gtk-4.1`, `gtk3`, `libayatana-appindicator`,
  `librsvg`, `openssl`, `base-devel`, `clamav`, `ufw` via `pacman`, then
  build from source.
- **AppImage (any distro):** if a release AppImage is available, or you
  built one, `chmod +x SurakshaAI*.AppImage && ./SurakshaAI*.AppImage`.
  AppImages need FUSE; on minimal systems use `--appimage-extract-and-run`.

Distro packaging beyond Ubuntu/Kali is **best-effort and not yet verified**
per-distribution; reports are welcome.

---

## Android (Companion PWA)

On Android, SurakshaAI is a **companion Progressive Web App (PWA)** — not a
system antivirus (see limits below).

1. Open **Chrome** on your Android phone.
2. Go to <https://itspsr.github.io/suraksha-ai/>.
3. Tap the **⋮ menu → Install app** (or **Add to Home screen**; wording
   varies by Chrome version), then confirm **Install**.
4. Launch **SurakshaAI** from your home screen/app drawer like a normal app.

**What the companion does:** link checker, SMS/WhatsApp scam checker
(paste/share-in), fake payment screenshot checklist, call-scam and
digital-arrest guides, password checker/vault guidance, Family Shield
(local), one-tap emergency mode — in English + Hindi/Hinglish, on-device.

**Honest limits:** Android sandboxing means the companion **cannot** scan
other apps, read your SMS/WhatsApp inbox in the background, intercept calls
or run a system firewall. Keep Google Play Protect ON and install apps only
from trusted sources.

---

## iOS (Companion PWA)

On iPhone/iPad, SurakshaAI is a **companion PWA** added from Safari — not a
system antivirus (see limits below).

1. Open **Safari** on your iPhone/iPad. (Add to Home Screen works from
   Safari; other iOS browsers cannot install PWAs the same way.)
2. Go to <https://itspsr.github.io/suraksha-ai/>.
3. Tap the **Share** button (square with an up arrow).
4. Scroll and tap **Add to Home Screen**, confirm the name, tap **Add**.
5. Launch **SurakshaAI** from your home screen.

**What the companion does:** the same checker/guide set as Android — link
and message scam checks (paste-in), payment-screenshot checklist, call-scam
and digital-arrest guides, password tools, Family Shield (local), emergency
mode — on-device, English + Hindi/Hinglish.

**Honest limits:** iOS sandboxing isolates every app. **No** third-party app
can scan other apps, inspect the file system, intercept calls/messages or
run a system firewall on iOS — beware any "iPhone antivirus" claiming
otherwise. Keep iOS updated; that, plus checking suspicious messages before
acting, is real iPhone protection.

---

## Troubleshooting

**`npm run tauri dev` fails with missing system libraries (Linux).**
Install the `-dev` packages for your distro (see
[Ubuntu](#ubuntu)/[Other Linux](#other-linux)). On newer/older releases the
WebKitGTK package name may differ (`libwebkit2gtk-4.0-dev` vs `4.1`); use
`apt search webkit2gtk` and install the matching development package.

**Rust errors like `linker cc not found` / MSVC not found (Windows).**
Install the MSVC "Desktop development with C++" workload, reopen the
terminal, and ensure `rustup default stable-msvc` is selected. On
macOS/Linux, install the compiler toolchain (`xcode-select --install` /
`build-essential`).

**Blank window / WebView errors (Windows).** Install or repair the
**WebView2 Evergreen Runtime** from Microsoft and retry. Do not disable
Defender to work around install problems.

**macOS says the app "cannot be opened" / is from an unidentified
developer.** Expected for unsigned local builds (not yet notarized). If you
built it yourself from this source, right-click → **Open** once. Never
disable Gatekeeper/XProtect globally.

**SmartScreen warning on Windows.** Expected for unsigned builds. Only run
installers you built yourself or downloaded from the official repository
releases; verify the source before choosing "Run anyway".

**ClamAV `freshclam` fails / signatures stale (Linux).** Ensure the
`clamav-freshclam` service is not locking the database, check your network,
and re-run `sudo freshclam`. SurakshaAI reports stale signatures honestly
rather than pretending coverage is current.

**UFW/firewall action asks for `sudo` (Linux).** Normal: changing firewall
rules is a privileged action. SurakshaAI asks first and shows the change;
declining leaves your firewall untouched.

**Kali: app behaves oddly or everything runs as root.** Log in as a normal
user and run SurakshaAI there; reserve `sudo` for prompted actions. See
[Kali Linux](#kali-linux).

**PWA "Install app" / "Add to Home Screen" option missing.**
Android: use Chrome and load the site fully first; the option is in the ⋮
menu. iOS: you must use **Safari** and the Share sheet. The website checker
also works without installing anything.

**Port 1420 already in use (`npm run dev`).** Stop the other process or run
the UI on another port per Vite's prompt; the desktop app (`tauri dev`)
manages its own dev server.

Still stuck? Open an issue at
<https://github.com/itspsr/suraksha-ai/issues> with your OS/version, the
command you ran, and the full error — never attach real malware or personal
data (OTP, passwords, bank details).
