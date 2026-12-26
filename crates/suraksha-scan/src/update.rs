//! Signed definition/rule updates.
//!
//! Manifest (JSON):
//! ```json
//! { "version": "2026.12.27.1", "created_at_unix": 0,
//!   "files": [{"path": "blocklist.txt", "sha256": "<hex>", "size_bytes": 123}],
//!   "signature": "<ed25519 signature hex over canonical manifest bytes>" }
//! ```
//! Canonical bytes = JSON of the manifest with `signature` removed, keys in
//! struct order (serde_json, no pretty printing). Verification is real
//! Ed25519 (ed25519-dalek) when a public key + signature are supplied.
//! Without them the result is `Unverified` — never silently "ok".

use crate::hash::{hex_decode, sha256_file_hex};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestFile {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version: String,
    pub created_at_unix: u64,
    pub files: Vec<ManifestFile>,
    /// Hex Ed25519 signature over `canonical_bytes()`. None = unsigned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl UpdateManifest {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut unsigned = self.clone();
        unsigned.signature = None;
        serde_json::to_vec(&unsigned).unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ManifestVerdict {
    /// Ed25519 signature valid AND (if a base dir was given) all file
    /// hashes/sizes match.
    Verified,
    /// File hashes match but there is no valid signature check to trust:
    /// unsigned manifest, or no public key supplied. Do NOT auto-apply.
    IntegrityOkButUnverified { reason: String },
    /// Signature invalid, or a file is missing / hash / size mismatch.
    Failed { reason: String },
}

/// Verify a manifest. `public_key_hex`: pinned SurakshaAI release key.
/// `base_dir`: if Some, every listed file must exist under it with matching
/// SHA-256 and size (paths must stay inside base_dir).
pub fn verify_manifest(
    manifest: &UpdateManifest,
    public_key_hex: Option<&str>,
    base_dir: Option<&Path>,
) -> ManifestVerdict {
    if let Some(base) = base_dir {
        for file in &manifest.files {
            let rel = Path::new(&file.path);
            if rel.is_absolute()
                || rel
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return ManifestVerdict::Failed {
                    reason: format!("unsafe path in manifest: {}", file.path),
                };
            }
            let full: PathBuf = base.join(rel);
            match std::fs::metadata(&full) {
                Ok(m) if m.len() == file.size_bytes => {}
                Ok(m) => {
                    return ManifestVerdict::Failed {
                        reason: format!(
                            "{} size mismatch: manifest {} bytes, actual {}",
                            file.path,
                            file.size_bytes,
                            m.len()
                        ),
                    }
                }
                Err(e) => {
                    return ManifestVerdict::Failed {
                        reason: format!("{} missing/unreadable: {e}", file.path),
                    }
                }
            }
            match sha256_file_hex(&full) {
                Ok(h) if h.eq_ignore_ascii_case(&file.sha256) => {}
                Ok(h) => {
                    return ManifestVerdict::Failed {
                        reason: format!(
                            "{} sha256 mismatch: manifest {}, actual {}",
                            file.path, file.sha256, h
                        ),
                    }
                }
                Err(e) => {
                    return ManifestVerdict::Failed {
                        reason: format!("{} could not be hashed: {e}", file.path),
                    }
                }
            }
        }
    }

    let (Some(sig_hex), Some(pk_hex)) = (&manifest.signature, public_key_hex) else {
        return ManifestVerdict::IntegrityOkButUnverified {
            reason: if manifest.signature.is_none() {
                "manifest is unsigned".into()
            } else {
                "no pinned public key supplied".into()
            },
        };
    };
    let Some(pk_bytes) = hex_decode(pk_hex).and_then(|b| <[u8; 32]>::try_from(b).ok()) else {
        return ManifestVerdict::Failed { reason: "public key is not 32-byte hex".into() };
    };
    let Some(sig_bytes) = hex_decode(sig_hex).and_then(|b| <[u8; 64]>::try_from(b).ok()) else {
        return ManifestVerdict::Failed { reason: "signature is not 64-byte hex".into() };
    };
    let Ok(key) = VerifyingKey::from_bytes(&pk_bytes) else {
        return ManifestVerdict::Failed { reason: "invalid Ed25519 public key".into() };
    };
    let sig = Signature::from_bytes(&sig_bytes);
    match key.verify(&manifest.canonical_bytes(), &sig) {
        Ok(()) => ManifestVerdict::Verified,
        Err(_) => ManifestVerdict::Failed {
            reason: "Ed25519 signature verification failed".into(),
        },
    }
}

/// freshclam hook detection (ClamAV definition updates). Running freshclam
/// needs network + write access to ClamAV's db dir, so it is an explicit
/// coordinator/user action; here we only report availability.
pub fn freshclam_available() -> Option<PathBuf> {
    crate::clamav::freshclam_path()
}
