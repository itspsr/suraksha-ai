//! Minimal, bounds-checked PE (MZ/PE) header parser + static ML features.
//! Read-only static analysis: nothing is executed, ever.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeSection {
    pub name: String,
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_ptr: u32,
    pub characteristics: u32,
    pub entropy: f64,
}

impl PeSection {
    pub fn is_executable(&self) -> bool {
        self.characteristics & 0x2000_0000 != 0 // IMAGE_SCN_MEM_EXECUTE
    }
    pub fn is_writable(&self) -> bool {
        self.characteristics & 0x8000_0000 != 0 // IMAGE_SCN_MEM_WRITE
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeInfo {
    pub is_64bit: bool,
    pub is_dll: bool,
    pub machine: u16,
    pub characteristics: u16,
    pub timestamp: u32,
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub subsystem: u16,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub sections: Vec<PeSection>,
    /// Number of import descriptors (DLLs), capped; None if unparseable.
    pub import_dll_count: Option<usize>,
    /// Bytes after the last section's raw data (overlay), 0 if none.
    pub overlay_size: usize,
}

fn u16le(d: &[u8], off: usize) -> Option<u16> {
    d.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}
fn u32le(d: &[u8], off: usize) -> Option<u32> {
    d.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn u64le(d: &[u8], off: usize) -> Option<u64> {
    d.get(off..off + 8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
}

/// Shannon entropy in bits/byte, 0.0..=8.0.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

pub fn is_pe(data: &[u8]) -> bool {
    parse_pe(data).is_some()
}

/// Parse a PE image. Returns None for non-PE or truncated/malformed input;
/// never panics on hostile bytes.
pub fn parse_pe(data: &[u8]) -> Option<PeInfo> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return None;
    }
    let pe_off = u32le(data, 0x3c)? as usize;
    if pe_off.checked_add(24)? > data.len() || data.get(pe_off..pe_off + 4)? != b"PE\0\0" {
        return None;
    }
    let coff = pe_off + 4;
    let machine = u16le(data, coff)?;
    let num_sections = u16le(data, coff + 2)? as usize;
    if num_sections > 96 {
        return None; // sanity cap; real PEs have far fewer
    }
    let timestamp = u32le(data, coff + 4)?;
    let opt_size = u16le(data, coff + 16)? as usize;
    let characteristics = u16le(data, coff + 18)?;
    let opt = coff + 20;
    if opt.checked_add(opt_size)? > data.len() || opt_size < 96 {
        return None;
    }
    let magic = u16le(data, opt)?;
    let is_64bit = match magic {
        0x20b => true,
        0x10b => false,
        _ => return None,
    };
    let entry_point_rva = u32le(data, opt + 16)?;
    let image_base = if is_64bit {
        u64le(data, opt + 24)?
    } else {
        u32le(data, opt + 28)? as u64
    };
    let size_of_image = u32le(data, opt + 56)?;
    let size_of_headers = u32le(data, opt + 60)?;
    let subsystem = u16le(data, opt + 68)?;
    // Data directories start at opt+96 (PE32) / opt+112 (PE32+).
    let dd_base = opt + if is_64bit { 112 } else { 96 };
    let import_rva = u32le(data, dd_base + 8).unwrap_or(0); // directory #1

    let sec_table = opt + opt_size;
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let s = sec_table + i * 40;
        let raw_name = data.get(s..s + 8)?;
        let name = String::from_utf8_lossy(raw_name)
            .trim_end_matches('\0')
            .to_string();
        let virtual_size = u32le(data, s + 8)?;
        let virtual_address = u32le(data, s + 12)?;
        let raw_size = u32le(data, s + 16)?;
        let raw_ptr = u32le(data, s + 20)?;
        let sec_chars = u32le(data, s + 36)?;
        let raw = data
            .get(raw_ptr as usize..(raw_ptr as usize).saturating_add(raw_size as usize))
            .unwrap_or(&[]);
        sections.push(PeSection {
            name,
            virtual_size,
            virtual_address,
            raw_size,
            raw_ptr,
            characteristics: sec_chars,
            entropy: shannon_entropy(raw),
        });
    }

    let last_raw_end = sections
        .iter()
        .map(|s| s.raw_ptr as usize + s.raw_size as usize)
        .max()
        .unwrap_or(0);
    let overlay_size = data.len().saturating_sub(last_raw_end.max(size_of_headers as usize));

    let import_dll_count = if import_rva == 0 {
        Some(0)
    } else {
        rva_to_offset(&sections, import_rva).map(|mut off| {
            let mut count = 0usize;
            // 20-byte import descriptors, all-zero terminator; cap at 512.
            while count < 512 {
                match data.get(off..off + 20) {
                    Some(d) if d.iter().any(|&b| b != 0) => {
                        count += 1;
                        off += 20;
                    }
                    _ => break,
                }
            }
            count
        })
    };

    Some(PeInfo {
        is_64bit,
        is_dll: characteristics & 0x2000 != 0,
        machine,
        characteristics,
        timestamp,
        entry_point_rva,
        image_base,
        subsystem,
        size_of_image,
        size_of_headers,
        sections,
        import_dll_count,
        overlay_size,
    })
}

fn rva_to_offset(sections: &[PeSection], rva: u32) -> Option<usize> {
    for s in sections {
        let span = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
            return Some((s.raw_ptr + (rva - s.virtual_address)) as usize);
        }
    }
    None
}

/// Feature names in the exact order of `PeFeatures::to_vec`.
/// ml/train_pe_classifier.py must use this same order.
pub const FEATURE_NAMES: &[&str] = &[
    "file_size_log2",
    "overall_entropy",
    "num_sections",
    "max_section_entropy",
    "mean_section_entropy",
    "executable_sections",
    "writable_executable_sections",
    "has_overlay",
    "overlay_ratio",
    "is_dll",
    "is_64bit",
    "import_dll_count",
    "entry_in_last_section",
    "max_virtual_raw_ratio",
    "suspicious_section_name",
    "timestamp_zero_or_future",
    "size_of_image_log2",
    "header_ratio",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeFeatures {
    pub file_size_log2: f64,
    pub overall_entropy: f64,
    pub num_sections: f64,
    pub max_section_entropy: f64,
    pub mean_section_entropy: f64,
    pub executable_sections: f64,
    pub writable_executable_sections: f64,
    pub has_overlay: f64,
    pub overlay_ratio: f64,
    pub is_dll: f64,
    pub is_64bit: f64,
    pub import_dll_count: f64,
    pub entry_in_last_section: f64,
    pub max_virtual_raw_ratio: f64,
    pub suspicious_section_name: f64,
    pub timestamp_zero_or_future: f64,
    pub size_of_image_log2: f64,
    pub header_ratio: f64,
}

impl PeFeatures {
    pub fn to_vec(&self) -> Vec<f64> {
        vec![
            self.file_size_log2,
            self.overall_entropy,
            self.num_sections,
            self.max_section_entropy,
            self.mean_section_entropy,
            self.executable_sections,
            self.writable_executable_sections,
            self.has_overlay,
            self.overlay_ratio,
            self.is_dll,
            self.is_64bit,
            self.import_dll_count,
            self.entry_in_last_section,
            self.max_virtual_raw_ratio,
            self.suspicious_section_name,
            self.timestamp_zero_or_future,
            self.size_of_image_log2,
            self.header_ratio,
        ]
    }
}

/// Extract static features. None if not a parseable PE.
/// NOTE: no trained production model exists yet (see ml/MODEL_CARD.md);
/// these features currently feed heuristics/experiments only.
pub fn extract_pe_features(data: &[u8]) -> Option<PeFeatures> {
    let pe = parse_pe(data)?;
    let n = pe.sections.len().max(1) as f64;
    let max_ent = pe.sections.iter().map(|s| s.entropy).fold(0.0, f64::max);
    let mean_ent = pe.sections.iter().map(|s| s.entropy).sum::<f64>() / n;
    let entry_in_last = pe.sections.last().map_or(0.0, |s| {
        if pe.entry_point_rva >= s.virtual_address
            && pe.entry_point_rva < s.virtual_address + s.virtual_size.max(s.raw_size)
        {
            1.0
        } else {
            0.0
        }
    });
    let suspicious = pe.sections.iter().any(|s| {
        let name = s.name.to_ascii_lowercase();
        ["upx", "aspack", "themida", "vmp", ".packed", "petite"]
            .iter()
            .any(|p| name.contains(p))
    });
    // 2100-01-01; zero/future timestamps are a weak packer/forgery hint.
    let ts_suspicious = pe.timestamp == 0 || pe.timestamp > 4_102_444_800;
    Some(PeFeatures {
        file_size_log2: (data.len().max(1) as f64).log2(),
        overall_entropy: shannon_entropy(data),
        num_sections: pe.sections.len() as f64,
        max_section_entropy: max_ent,
        mean_section_entropy: mean_ent,
        executable_sections: pe.sections.iter().filter(|s| s.is_executable()).count() as f64,
        writable_executable_sections: pe
            .sections
            .iter()
            .filter(|s| s.is_executable() && s.is_writable())
            .count() as f64,
        has_overlay: if pe.overlay_size > 0 { 1.0 } else { 0.0 },
        overlay_ratio: pe.overlay_size as f64 / data.len().max(1) as f64,
        is_dll: if pe.is_dll { 1.0 } else { 0.0 },
        is_64bit: if pe.is_64bit { 1.0 } else { 0.0 },
        import_dll_count: pe.import_dll_count.unwrap_or(0) as f64,
        entry_in_last_section: entry_in_last,
        max_virtual_raw_ratio: pe
            .sections
            .iter()
            .map(|s| s.virtual_size as f64 / s.raw_size.max(1) as f64)
            .fold(0.0, f64::max),
        suspicious_section_name: if suspicious { 1.0 } else { 0.0 },
        timestamp_zero_or_future: if ts_suspicious { 1.0 } else { 0.0 },
        size_of_image_log2: (pe.size_of_image.max(1) as f64).log2(),
        header_ratio: pe.size_of_headers as f64 / data.len().max(1) as f64,
    })
}
