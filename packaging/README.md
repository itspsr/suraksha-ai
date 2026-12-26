# SurakshaAI Linux Packaging & APT Repo (Feature 46)

## Files

| File | What |
|---|---|
| `debian/control` | Reference Debian package metadata (deps, description, honest limits) |
| `build-apt-repo.sh` | Builds a flat APT repository from a built `.deb` — safe, no sudo, no signing, no uploading |

The `.deb` itself is produced by Tauri bundling
(`src-tauri/tauri.linux.conf.json` → targets `deb, appimage, rpm`):

```bash
npm run tauri build -- --bundles deb
# -> src-tauri/target/release/bundle/deb/suraksha-ai_<version>_amd64.deb
```

## Install for users (today, direct .deb)

```bash
sudo apt install ./suraksha-ai_0.4.0_amd64.deb   # pulls WebKitGTK/GTK deps
```

Ubuntu/Kali: same `.deb`. Other distros: AppImage (no install) or `.rpm`.
ClamAV is a *Recommends*, not a hard dependency — install it for the scan
companion: `sudo apt install clamav && sudo freshclam`.

## Publishing an APT repo (so `apt install suraksha-ai` + auto-updates work)

### 1. Build the repo folder

```bash
packaging/build-apt-repo.sh \
  src-tauri/target/release/bundle/deb/suraksha-ai_0.4.0_amd64.deb \
  ./apt-repo
```

This copies the `.deb` in, generates `Packages`/`Packages.gz`
(`dpkg-scanpackages`, package `dpkg-dev`) and a `Release` file
(`apt-ftparchive`, package `apt-utils`). It never overwrites an existing
`.deb` of the same name — bump the version instead; published artifacts
are immutable.

### 2. Sign it (do not skip for public hosting)

An unsigned repo forces users to add `[trusted=yes]`, which turns off
APT's authenticity checks — exactly the kind of unsafe instruction
SurakshaAI exists to warn people about. Sign properly:

```bash
# One-time: create a dedicated repo signing key (offline backup!)
gpg --quick-generate-key "SurakshaAI APT Repo <repo@suraksha.example>" rsa4096 sign 2y
gpg --export "SurakshaAI APT Repo" > suraksha-ai-archive-keyring.gpg

# Every release: sign the Release file
gpg --default-key "SurakshaAI APT Repo" --clearsign \
  -o apt-repo/InRelease apt-repo/Release
gpg --default-key "SurakshaAI APT Repo" -abs \
  -o apt-repo/Release.gpg apt-repo/Release
```

Publish the key fingerprint on the website/README so users can verify it
out-of-band. Keep the private key offline or in CI secrets only — whoever
holds it can ship "updates" to every user.

### 3. Host over HTTPS

Any static host works (GitHub Pages, object storage + CDN, a small VPS).
The repo is just files: `*.deb`, `Packages*`, `Release*`, `InRelease`,
plus the public keyring file. **Status: not hosted yet** — no public APT
repo exists for v0.4.0; this is the ready-to-run setup.

### 4. User instructions (once hosted + signed)

```bash
# one-time key + source setup
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://YOUR-HOST/suraksha-ai-archive-keyring.gpg \
  | sudo tee /etc/apt/keyrings/suraksha-ai.gpg >/dev/null
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/suraksha-ai.gpg] https://YOUR-HOST/apt-repo/ ./" \
  | sudo tee /etc/apt/sources.list.d/suraksha-ai.list

sudo apt update
sudo apt install suraksha-ai
```

### Growing up: reprepro

The flat repo is fine for one package/one suite. When there are multiple
suites (stable/testing), multiple architectures, or source packages,
switch to **reprepro**:

```bash
sudo apt install reprepro
mkdir -p apt-repo/conf
cat > apt-repo/conf/distributions <<'EOF'
Origin: SurakshaAI
Label: SurakshaAI
Codename: stable
Architectures: amd64
Components: main
SignWith: <KEYID>
EOF
reprepro -b apt-repo includedeb stable suraksha-ai_0.4.0_amd64.deb
```

reprepro maintains the pool layout, indices and signing in one step; the
user-facing `sources.list` line becomes
`deb [signed-by=...] https://YOUR-HOST/apt-repo stable main`.

## Honest notes

- No public APT repo, no signed repo, and no auto-update channel exist
  yet — until step 3 is done, Linux users update by downloading the new
  `.deb`/AppImage from GitHub Releases.
- Verify downloads against the release `SHA256SUMS.txt`
  (see [docs/RELEASE_SIGNING.md](../docs/RELEASE_SIGNING.md)).
