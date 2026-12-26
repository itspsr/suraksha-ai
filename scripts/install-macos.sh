#!/usr/bin/env bash
# SurakshaAI v0.3.0 — macOS install/build helper.
#
# What this does, in order:
#   1. Checks Xcode Command Line Tools (required to compile) — prints the
#      install command if missing; it does not install them silently.
#   2. Checks Homebrew and, if present, installs build helpers with brew
#      (each command echoed first). No sudo is used by this script.
#   3. Checks for Rust (cargo) and Node.js/npm with guidance if absent.
#   4. Builds/tests, then the Tauri bundle (dmg/app per
#      src-tauri/tauri.macos.conf.json) unless --no-bundle is given.
#
# Honest limits:
#   - A build you share with others needs Apple Developer signing +
#     notarization, or Gatekeeper will warn/block it on their Macs. This
#     script does not sign or notarize (that needs your Apple ID/team).
#   - Keep Gatekeeper, XProtect and the Application Firewall ON; SurakshaAI
#     is a companion layer and never edits /etc/pf.conf silently.
#   - src-tauri/icons/icon.icns does not exist yet; Tauri may require it for
#     a polished .app icon. Generate one from icon.png before release.
#   - iOS is companion-only; there is no iOS build here.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/install-macos.sh [--help] [--no-bundle] [--skip-brew]

  --help        Show this help and exit.
  --no-bundle   Install deps and run tests/build checks, skip Tauri bundle.
  --skip-brew   Skip Homebrew dependency installation.

Run from the repository root. This script never uses sudo.
EOF
}

NO_BUNDLE=0
SKIP_BREW=0
for arg in "$@"; do
  case "$arg" in
    --help|-h) usage; exit 0 ;;
    --no-bundle) NO_BUNDLE=1 ;;
    --skip-brew) SKIP_BREW=1 ;;
    *) echo "Unknown option: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

cd "$(dirname "$0")/.."

if [ "$(uname -s)" != "Darwin" ]; then
  echo "This script is for macOS. On Linux use scripts/install-linux.sh;" >&2
  echo "on Windows use scripts/install-windows.ps1." >&2
  exit 1
fi

# --- 1. Xcode Command Line Tools -------------------------------------------
if ! xcode-select -p >/dev/null 2>&1; then
  echo "Xcode Command Line Tools not found (needed to compile Rust/Tauri)." >&2
  echo "Install them with:" >&2
  echo "  xcode-select --install" >&2
  echo "Then re-run this script." >&2
  exit 1
fi
echo "Xcode CLT: $(xcode-select -p)"

# --- 2. Homebrew helpers ----------------------------------------------------
if [ "$SKIP_BREW" -eq 0 ]; then
  if command -v brew >/dev/null 2>&1; then
    # pkg-config/openssl are build helpers; node is checked separately below
    # so an existing nvm/Node install is not clobbered.
    echo "About to run (why: build helpers for native dependencies):"
    echo "  brew install pkg-config openssl@3"
    brew install pkg-config openssl@3
  else
    echo "Homebrew not found — skipping brew step. If a build step fails for"
    echo "missing pkg-config/openssl, install Homebrew (https://brew.sh) and"
    echo "re-run, or install equivalents manually."
  fi
else
  echo "Skipping brew step (--skip-brew)."
fi

# --- 3. Rust + Node checks (guidance only, no silent installs) -------------
export PATH="$HOME/.cargo/bin:$PATH"
if ! command -v cargo >/dev/null 2>&1; then
  echo "Rust/cargo not found. Install via rustup: https://rustup.rs" >&2
  echo "  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
  echo "Then re-run this script." >&2
  exit 1
fi
echo "Rust: $(cargo --version)"
if ! command -v npm >/dev/null 2>&1; then
  echo "Node.js/npm not found. Install Node 20+ (https://nodejs.org," >&2
  echo "'brew install node', or nvm), then re-run this script." >&2
  exit 1
fi
echo "Node: $(node --version), npm: $(npm --version)"

# --- 4. Build + test, then bundle ------------------------------------------
echo "Installing frontend dependencies (npm ci)..."
npm ci
echo "Running frontend tests..."
npm test
echo "Running Rust workspace tests (core crates; no privileged commands)..."
cargo test --workspace

if [ "$NO_BUNDLE" -eq 1 ]; then
  echo "Skipping Tauri bundle (--no-bundle). Build it with: npm run tauri build"
else
  echo "Building Tauri bundle (dmg/app; see tauri.macos.conf.json)..."
  npm run tauri build
  echo "Bundles are under src-tauri/target/release/bundle/"
  echo "Reminder: sign + notarize with your Apple Developer ID before"
  echo "sharing, or Gatekeeper will warn/block the app on other Macs."
fi
echo "Done. Keep Gatekeeper, XProtect and the Application Firewall ON."
