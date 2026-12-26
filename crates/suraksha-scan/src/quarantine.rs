//! Encrypted quarantine (AES-256-GCM).
//!
//! - Quarantine is ALWAYS an explicit call (user/Brain decision). Scanning
//!   never quarantines or deletes anything by itself.
//! - Per-install 256-bit key in `<dir>/quarantine.key`, created with 0600
//!   permissions on Unix. TODO(Windows): restrict via ACL to the current
//!   user (e.g. icacls / windows-sys SetNamedSecurityInfo) — currently the
//!   file relies on the profile directory's default ACL on Windows.
//! - Each item: `<id>.bin` = nonce(12) || AES-256-GCM ciphertext,
//!   `<id>.json` = metadata. Original is removed only after the encrypted
//!   copy is fully written.
//! - Restore decrypts to the original path and refuses to overwrite an
//!   existing file unless `force` is set. Permanent delete is explicit;
//!   the UI confirmation prompt is the coordinator's responsibility.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub original_path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub quarantined_at_unix: u64,
    pub reason: String,
}

#[derive(Debug)]
pub enum QuarantineError {
    Io(std::io::Error),
    Crypto(String),
    NotFound(String),
    DestinationExists(PathBuf),
    BadMetadata(String),
}

impl std::fmt::Display for QuarantineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QuarantineError::Io(e) => write!(f, "io error: {e}"),
            QuarantineError::Crypto(m) => write!(f, "crypto error: {m}"),
            QuarantineError::NotFound(id) => write!(f, "quarantine item not found: {id}"),
            QuarantineError::DestinationExists(p) => {
                write!(f, "refusing to overwrite existing file: {}", p.display())
            }
            QuarantineError::BadMetadata(m) => write!(f, "bad quarantine metadata: {m}"),
        }
    }
}
impl std::error::Error for QuarantineError {}
impl From<std::io::Error> for QuarantineError {
    fn from(e: std::io::Error) -> Self {
        QuarantineError::Io(e)
    }
}

pub type QResult<T> = Result<T, QuarantineError>;

#[derive(Debug, Clone)]
pub struct Quarantine {
    dir: PathBuf,
}

impl Quarantine {
    pub fn new(dir: impl Into<PathBuf>) -> QResult<Self> {
        let dir = dir.into();
        std::fs::create_dir_all(&dir)?;
        let q = Quarantine { dir };
        q.load_or_create_key()?;
        Ok(q)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn key_path(&self) -> PathBuf {
        self.dir.join("quarantine.key")
    }

    fn load_or_create_key(&self) -> QResult<[u8; 32]> {
        let path = self.key_path();
        if path.is_file() {
            let bytes = std::fs::read(&path)?;
            let key: [u8; 32] = bytes.try_into().map_err(|_| {
                QuarantineError::Crypto("quarantine key file is corrupt (expected 32 bytes)".into())
            })?;
            return Ok(key);
        }
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        write_restricted(&path, &key)?;
        Ok(key)
    }

    fn cipher(&self) -> QResult<Aes256Gcm> {
        let key = self.load_or_create_key()?;
        Ok(Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key)))
    }

    /// Encrypt `path` into quarantine and remove the original.
    /// Explicit action only — never called by the scanner.
    pub fn quarantine_file(&self, path: &Path, reason: &str) -> QResult<QuarantineItem> {
        let data = std::fs::read(path)?;
        let sha256 = crate::hash::sha256_hex(&data);
        let mut nonce_bytes = [0u8; 12];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let ciphertext = self
            .cipher()?
            .encrypt(Nonce::from_slice(&nonce_bytes), data.as_ref())
            .map_err(|e| QuarantineError::Crypto(e.to_string()))?;

        let id = new_id();
        let mut blob = nonce_bytes.to_vec();
        blob.extend_from_slice(&ciphertext);
        let item = QuarantineItem {
            id: id.clone(),
            original_path: path.to_string_lossy().to_string(),
            sha256,
            size_bytes: data.len() as u64,
            quarantined_at_unix: now_unix(),
            reason: reason.to_string(),
        };
        // Write encrypted blob + metadata first; only then remove original.
        std::fs::write(self.dir.join(format!("{id}.bin")), &blob)?;
        std::fs::write(
            self.dir.join(format!("{id}.json")),
            serde_json::to_string_pretty(&item)
                .map_err(|e| QuarantineError::BadMetadata(e.to_string()))?,
        )?;
        std::fs::remove_file(path)?;
        Ok(item)
    }

    pub fn list(&self) -> QResult<Vec<QuarantineItem>> {
        let mut items = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if name.ends_with(".json") {
                if let Ok(text) = std::fs::read_to_string(entry.path()) {
                    if let Ok(item) = serde_json::from_str::<QuarantineItem>(&text) {
                        items.push(item);
                    }
                }
            }
        }
        items.sort_by_key(|i| i.quarantined_at_unix);
        Ok(items)
    }

    fn load_item(&self, id: &str) -> QResult<QuarantineItem> {
        // id is generated by us (hex + '-'); reject path traversal attempts.
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(QuarantineError::NotFound(id.to_string()));
        }
        let meta = self.dir.join(format!("{id}.json"));
        if !meta.is_file() {
            return Err(QuarantineError::NotFound(id.to_string()));
        }
        let text = std::fs::read_to_string(meta)?;
        serde_json::from_str(&text).map_err(|e| QuarantineError::BadMetadata(e.to_string()))
    }

    /// Decrypt back to the original path. Refuses to overwrite unless forced.
    pub fn restore(&self, id: &str, force: bool) -> QResult<PathBuf> {
        let item = self.load_item(id)?;
        let dest = PathBuf::from(&item.original_path);
        if dest.exists() && !force {
            return Err(QuarantineError::DestinationExists(dest));
        }
        let blob = std::fs::read(self.dir.join(format!("{id}.bin")))?;
        if blob.len() < 12 {
            return Err(QuarantineError::Crypto("quarantine blob too short".into()));
        }
        let (nonce, ciphertext) = blob.split_at(12);
        let plaintext = self
            .cipher()?
            .decrypt(Nonce::from_slice(nonce), ciphertext)
            .map_err(|_| {
                QuarantineError::Crypto(
                    "decryption failed (wrong key or tampered quarantine file)".into(),
                )
            })?;
        if crate::hash::sha256_hex(&plaintext) != item.sha256 {
            return Err(QuarantineError::Crypto(
                "restored file hash does not match quarantine metadata".into(),
            ));
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&dest, &plaintext)?;
        self.delete_permanent(id)?;
        Ok(dest)
    }

    /// Permanently delete a quarantined item. Irreversible; the caller/UI
    /// must confirm with the user first.
    pub fn delete_permanent(&self, id: &str) -> QResult<()> {
        let _ = self.load_item(id)?; // validates id + existence
        let _ = std::fs::remove_file(self.dir.join(format!("{id}.bin")));
        std::fs::remove_file(self.dir.join(format!("{id}.json")))?;
        Ok(())
    }
}

fn new_id() -> String {
    let mut rand_bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut rand_bytes);
    format!("{}-{}", now_unix(), crate::hash::hex_encode(&rand_bytes))
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_restricted(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        // TODO(Windows): set ACL so only the current user can read the key.
        std::fs::write(path, bytes)
    }
}
