#!/usr/bin/env bash
# SurakshaAI — build a simple flat APT repository from a built .deb.
#
# What this does (and does not do):
#   - Creates <repo-dir>/ with the .deb copied in, a Packages index
#     (dpkg-scanpackages) and a Release file (apt-ftparchive if present).
#   - Prints the sources.list line users would add.
#   - It does NOT sign anything, does NOT use sudo, does NOT delete
#     anything, and does NOT publish/upload. Signing + hosting are
#     deliberate manual steps (see packaging/README.md) — an unsigned
#     repo forces users to add [trusted=yes], which disables APT's
#     authenticity checks, so do not ship that to the public.
#
# Usage:
#   packaging/build-apt-repo.sh path/to/suraksha-ai_0.4.0_amd64.deb [repo-dir]
# Default repo-dir: ./apt-repo
#
# For a real multi-release repo, prefer reprepro (guidance in README.md);
# this script is the zero-dependency flat-repo starter.
set -euo pipefail

DEB_PATH="${1:-}"
REPO_DIR="${2:-./apt-repo}"

if [ -z "$DEB_PATH" ]; then
  echo "Usage: $0 path/to/suraksha-ai_<version>_amd64.deb [repo-dir]" >&2
  exit 1
fi
if [ ! -f "$DEB_PATH" ]; then
  echo "ERROR: .deb not found: $DEB_PATH" >&2
  echo "Build it first, e.g.: npm run tauri build -- --bundles deb" >&2
  echo "(Tauri emits it under src-tauri/target/release/bundle/deb/)" >&2
  exit 1
fi
case "$DEB_PATH" in
  *.deb) ;;
  *) echo "ERROR: not a .deb file: $DEB_PATH" >&2; exit 1 ;;
esac

if ! command -v dpkg-scanpackages >/dev/null 2>&1; then
  echo "ERROR: dpkg-scanpackages not found. Install it with:" >&2
  echo "  sudo apt install dpkg-dev" >&2
  exit 1
fi

echo "==> Preparing flat APT repo in: $REPO_DIR"
mkdir -p "$REPO_DIR"

DEB_NAME="$(basename "$DEB_PATH")"
if [ -e "$REPO_DIR/$DEB_NAME" ]; then
  echo "NOTE: $DEB_NAME already exists in repo dir — leaving it untouched."
  echo "      (Bump the version instead of overwriting a published .deb.)"
else
  cp "$DEB_PATH" "$REPO_DIR/$DEB_NAME"
  echo "    copied $DEB_NAME"
fi

echo "==> Generating Packages index (dpkg-scanpackages)"
# Run inside the repo dir so Filename: entries are relative paths.
(
  cd "$REPO_DIR"
  dpkg-scanpackages --multiversion . /dev/null > Packages
  gzip -kf Packages
)
echo "    wrote $REPO_DIR/Packages and Packages.gz"

if command -v apt-ftparchive >/dev/null 2>&1; then
  echo "==> Generating Release file (apt-ftparchive)"
  (
    cd "$REPO_DIR"
    apt-ftparchive \
      -o APT::FTPArchive::Release::Origin="SurakshaAI" \
      -o APT::FTPArchive::Release::Label="SurakshaAI" \
      -o APT::FTPArchive::Release::Suite="stable" \
      -o APT::FTPArchive::Release::Codename="stable" \
      -o APT::FTPArchive::Release::Architectures="amd64" \
      -o APT::FTPArchive::Release::Components="main" \
      release . > Release
  )
  echo "    wrote $REPO_DIR/Release (UNSIGNED — see signing steps in packaging/README.md)"
else
  echo "NOTE: apt-ftparchive not found (package: apt-utils) — skipped Release file."
  echo "      Modern APT expects a Release file; install apt-utils and re-run."
fi

cat <<EOF

==> Done. Next steps (manual, deliberate):
  1. SIGN the repo (strongly recommended before any public hosting):
       gpg --clearsign -o "$REPO_DIR/InRelease" "$REPO_DIR/Release"
     and publish your public key so users can use signed-by= (README.md).
  2. HOST the folder over HTTPS (e.g. GitHub Pages / any static host).
  3. Users then add ONE line (replace the URL):
       deb [signed-by=/etc/apt/keyrings/suraksha-ai.gpg] https://YOUR-HOST/apt-repo/ ./
     Local test only (no signature check — never tell the public to do this):
       deb [trusted=yes] file://$(cd "$REPO_DIR" && pwd) ./
  4. Then: sudo apt update && sudo apt install suraksha-ai
EOF
