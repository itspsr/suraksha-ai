#!/usr/bin/env bash
# SurakshaAI Link Guard — package extension/ into a store-ready zip.
#
# The zip has manifest.json at its ROOT (Chrome Web Store / Edge Add-ons /
# Firefox AMO all require that), and excludes junk: VCS files, node_modules,
# editor/OS droppings, previous zips, and this repo's docs-only files are
# kept out except README.md/STORE_PRIVACY.md which are harmless to include
# but excluded anyway to keep the review surface minimal.
#
# Usage: scripts/package-extension.sh [output-dir]   (default: dist-extension)
# No network, no sudo, nothing deleted.
set -euo pipefail

cd "$(dirname "$0")/.."
OUT_DIR="${1:-dist-extension}"
EXT_DIR="extension"

if [ ! -f "$EXT_DIR/manifest.json" ]; then
  echo "ERROR: $EXT_DIR/manifest.json not found (run from the repo)." >&2
  exit 1
fi

# Read name/version from the manifest without needing jq.
read -r EXT_NAME EXT_VERSION <<EOF
$(python3 -c "import json; m=json.load(open('$EXT_DIR/manifest.json')); print(m.get('name','suraksha-extension').replace(' ','-').lower(), m.get('version','0.0.0'))")
EOF
ZIP_NAME="${EXT_NAME}-${EXT_VERSION}.zip"

mkdir -p "$OUT_DIR"
OUT_PATH="$OUT_DIR/$ZIP_NAME"

echo "==> Packaging $EXT_DIR/ -> $OUT_PATH"
python3 - "$EXT_DIR" "$OUT_PATH" <<'PY'
import os, sys, zipfile

ext_dir, out_path = sys.argv[1], sys.argv[2]
EXCLUDE_DIRS = {".git", "node_modules", "__pycache__", ".idea", ".vscode"}
EXCLUDE_FILES = {".DS_Store", "Thumbs.db", "README.md", "STORE_PRIVACY.md"}
EXCLUDE_SUFFIXES = (".zip", ".crx", ".xpi", ".map", "~", ".swp")

added = []
with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zf:
    for root, dirs, files in os.walk(ext_dir):
        dirs[:] = sorted(d for d in dirs if d not in EXCLUDE_DIRS)
        for name in sorted(files):
            if name in EXCLUDE_FILES or name.endswith(EXCLUDE_SUFFIXES):
                continue
            full = os.path.join(root, name)
            arc = os.path.relpath(full, ext_dir)  # manifest.json at zip root
            zf.write(full, arc)
            added.append(arc)

if "manifest.json" not in added:
    print("ERROR: manifest.json missing from zip root!", file=sys.stderr)
    sys.exit(1)
print("    included:")
for a in added:
    print(f"      {a}")
PY

echo "==> Done: $OUT_PATH"
echo "    Upload this file to Chrome Web Store / Edge Add-ons / Firefox AMO."
echo "    Listing text + permission justifications: docs/STORE_LISTING.md"
echo "    Privacy text: extension/STORE_PRIVACY.md (host it at a public URL for the stores)"
