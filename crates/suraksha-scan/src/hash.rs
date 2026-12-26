//! SHA-256 hashing, bundled + user-extensible hash blocklist, EICAR test file.
//!
//! The bundled list is deliberately tiny (test/known-bad samples only).
//! Real coverage is expected from signed update packs (see `update.rs`)
//! and/or ClamAV; we do not pretend a handful of hashes is an AV database.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::Read;
use std::path::Path;

/// Standard EICAR anti-malware test string (harmless, industry standard).
/// Split in source so this source file itself is not flagged by other AVs.
pub fn eicar_test_string() -> Vec<u8> {
    let a = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR";
    let b = b"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    [a.as_slice(), b.as_slice()].concat()
}

/// SHA-256 of the canonical 68-byte EICAR test file.
pub const EICAR_SHA256: &str =
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&Sha256::digest(data))
}

pub fn sha256_file_hex(path: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in bytes.chunks(2) {
        out.push((val(pair[0])? << 4) | val(pair[1])?);
    }
    Some(out)
}

/// True if content contains the EICAR test string (content check, so a
/// renamed/padded copy is still caught even when its hash differs).
pub fn contains_eicar(data: &[u8]) -> bool {
    let needle = eicar_test_string();
    data.len() >= needle.len()
        && data.windows(needle.len()).any(|w| w == needle.as_slice())
}

/// sha256(lowercase hex) -> detection name.
#[derive(Debug, Clone, Default)]
pub struct Blocklist {
    entries: HashMap<String, String>,
}

impl Blocklist {
    /// Small bundled list. Only the EICAR test file is bundled today;
    /// production hashes must arrive via signed updates / ClamAV.
    pub fn bundled() -> Self {
        let mut b = Blocklist::default();
        b.insert(EICAR_SHA256, "EICAR-Test-File");
        b
    }

    pub fn insert(&mut self, sha256: &str, name: &str) {
        self.entries
            .insert(sha256.trim().to_ascii_lowercase(), name.to_string());
    }

    pub fn lookup(&self, sha256: &str) -> Option<&str> {
        self.entries
            .get(&sha256.trim().to_ascii_lowercase())
            .map(|s| s.as_str())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Load a user/update blocklist file and merge it in.
    /// Format, one per line: `<sha256hex>  <name>` (`#` comments, blanks ok).
    /// Returns number of entries added; malformed lines are skipped and counted
    /// in the returned tuple's second element.
    pub fn load_file(&mut self, path: &Path) -> std::io::Result<(usize, usize)> {
        let text = std::fs::read_to_string(path)?;
        Ok(self.load_str(&text))
    }

    pub fn load_str(&mut self, text: &str) -> (usize, usize) {
        let (mut added, mut skipped) = (0usize, 0usize);
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.splitn(2, |c: char| c.is_whitespace());
            let hash = parts.next().unwrap_or("");
            let name = parts.next().map(|s| s.trim()).unwrap_or("user-blocklist");
            if hash.len() == 64 && hex_decode(hash).is_some() {
                self.insert(hash, if name.is_empty() { "user-blocklist" } else { name });
                added += 1;
            } else {
                skipped += 1;
            }
        }
        (added, skipped)
    }
}
