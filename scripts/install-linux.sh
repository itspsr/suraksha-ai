#!/usr/bin/env bash
# SurakshaAI v0.3.0 — Linux install/build helper (Ubuntu / Kali / Debian).
#
# What this does, in order:
#   1. Detects your distro from /etc/os-release.
#   2. Installs build + runtime dependencies with apt (each sudo step is
#      echoed first, with why). Includes ClamAV (signature scanning) and
#      ufw (firewall backend) — SurakshaAI uses both when present and
#      reports honestly when they are missing.
#   3. Checks for Rust (cargo) and Node.js/npm and prints guidance if absent
#      (it does not install them silently).
#   4. Builds the frontend + Rust workspace tests, then the Tauri bundle
#      (deb/AppImage/rpm per src-tauri/tauri.linux.conf.json) unless
#      --no-bundle is given.
#
# Kali note: Kali often runs as root. Prefer a normal user account for
# daily use; this script warns (does not refuse) when run as root.
# Mobile note: Android/iOS is companion-only; there is no mobile build here.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/install-linux.sh [--help] [--no-bundle] [--skip-apt]

  --help        Show this help and exit.
  --no-bundle   Install deps and run tests/build checks, skip Tauri bundle.
  --skip-apt    Skip apt dependency installation (deps already present).

Run from the repository root. sudo is used only for apt, and every sudo
command is printed before it runs.
EOF
}

NO_BUNDLE=0
SKIP_APT=0
for arg in "$@"; do
  case "$arg" in
    --help|-h) usage; exit 0 ;;
    --no-bundle) NO_BUNDLE=1 ;;
    --skip-apt) SKIP_APT=1 ;;
    *) echo "Unknown option: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

cd "$(dirname "$0")/.."

if [ "$(id -u)" -eq 0 ]; then
  echo "WARNING: running as root (common on Kali). Every program you launch"
  echo "then has full system access. Prefer a normal user + sudo for daily"
  echo "use; SurakshaAI does not need root to scan your own files."
fi

# --- 1. Distro detection ---------------------------------------------------
DISTRO="unknown"
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
  DISTRO="${ID:-unknown}"
fi
echo "Detected distro: $DISTRO"
case "$DISTRO" in
  ubuntu|kali|debian|linuxmint|pop) ;;
  *)
    echo "Note: tested path is Ubuntu/Kali/Debian (apt). On '$DISTRO' the apt"
    echo "step will likely fail — install equivalents of the packages below"
    echo "with your package manager, then re-run with --skip-apt."
    ;;
esac

# --- 2. System dependencies (apt) ------------------------------------------
# Tauri 2 Linux deps + ClamAV + ufw. Package names per Tauri prerequisites
# for Debian/Ubuntu; Kali uses the same names.
APT_PACKAGES=(
  build-essential curl wget file pkg-config
  libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev
  librsvg2-dev libssl-dev libxdo-dev
  clamav clamav-daemon ufw
)
if [ "$SKIP_APT" -eq 0 ]; then
  if ! command -v apt-get >/dev/null 2>&1; then
    echo "apt-get not found. Install these with your package manager, then" >&2
    echo "re-run with --skip-apt: ${APT_PACKAGES[*]}" >&2
    exit 1
  fi
  echo "About to run (why: refresh package lists before installing deps):"
  echo "  sudo apt-get update"
  sudo apt-get update
  echo "About to run (why: Tauri build libraries + ClamAV signatures + ufw firewall):"
  echo "  sudo apt-get install -y ${APT_PACKAGES[*]}"
  sudo apt-get install -y "${APT_PACKAGES[@]}"
  echo "Note: run 'sudo freshclam' once to download ClamAV signatures"
  echo "(network + writes to ClamAV's database dir, so it is your explicit step)."
  echo "Note: ufw is installed but NOT enabled by this script. Enable it"
  echo "yourself when ready: sudo ufw enable  (check 'sudo ufw status' first)."
else
  echo "Skipping apt step (--skip-apt)."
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
  echo "Node.js/npm not found. Install Node 20+ (https://nodejs.org or your" >&2
  echo "distro packages / nvm), then re-run this script." >&2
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
  echo "Building Tauri bundle (deb/AppImage/rpm; see tauri.linux.conf.json)..."
  npm run tauri build
  echo "Bundles are under src-tauri/target/release/bundle/"
fi
echo "Done. Keep ClamAV updated (freshclam) and ufw enabled; SurakshaAI is a"
echo "companion layer, not a replacement for them."
