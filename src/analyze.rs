use std::collections::HashMap;
use std::path::Path;

use crate::error::HideAndSeekError;
use crate::payload;
use crate::stego;

// ── Finding types ───────────────────────────────────────────────────────────

/// Severity / confidence level for a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Info,
    Suspicious,
    High,
}

impl Severity {
    fn prefix(self) -> &'static str {
        match self {
            Self::Info => "[i]",
            Self::Suspicious => "[?]",
            Self::High => "[!]",
        }
    }
}

/// A single finding produced by one of the analysis checks.
#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: Severity,
    pub description: String,
    /// If we can extract the data behind this finding, store it here.
    pub extractable: Option<Vec<u8>>,
    /// Human-readable hint about what the extracted data looks like.
    pub extract_hint: Option<String>,
}

// ── Main entry point ────────────────────────────────────────────────────────

/// Run every applicable analysis check against the file and return findings.
pub fn analyze(path: &Path) -> Result<Vec<Finding>, HideAndSeekError> {
    let data = std::fs::read(path)?;
    if data.is_empty() {
        return Err(HideAndSeekError::UnsupportedFormat(
            "file is empty".into(),
        ));
    }

    let mut findings: Vec<Finding> = Vec::new();

    // Detect format for format-specific checks (but don't fail on unknown)
    let format = stego::detect_format(path).ok();

    // ── Format-independent checks ───────────────────────────────────────
    check_known_magic_in_tail(&data, &mut findings);

    // ── Image checks ────────────────────────────────────────────────────
    if let Some(fmt) = format {
        match fmt {
            stego::CarrierFormat::Png => {
                check_png_chunks(&data, &mut findings);
                check_hideandseek(path, &mut findings);
                check_lsb_chi_square_image(path, &mut findings);
            }
            stego::CarrierFormat::Bmp => {
                check_hideandseek(path, &mut findings);
                check_lsb_chi_square_image(path, &mut findings);
            }
            stego::CarrierFormat::Jpg => {
                check_jpeg_appended(&data, &mut findings);
                check_hideandseek(path, &mut findings);
                check_jpeg_comment(&data, &mut findings);
            }
            stego::CarrierFormat::Wav => {
                check_hideandseek(path, &mut findings);
                check_deepsound(&data, &mut findings);
                check_lsb_chi_square_wav(path, &mut findings);
                check_wav_trailing_data(&data, &mut findings);
            }
            stego::CarrierFormat::Mp3 => {
                check_mp3_appended(&data, &mut findings);
                check_hideandseek(path, &mut findings);
            }
        }
    }

    Ok(findings)
}

// ── HideAndSeek own format ──────────────────────────────────────────────────

fn check_hideandseek(path: &Path, findings: &mut Vec<Finding>) {
    if let Ok(blob) = stego::extract(path) {
        let payloads = payload::list_payloads(&blob);
        if !payloads.is_empty() {
            let n = payloads.len();
            let desc = if n == 1 {
                let h = &payloads[0].0;
                let enc = if h.encrypted { ", encrypted" } else { "" };
                let comp = if h.compressed { ", compressed" } else { "" };
                format!(
                    "HideAndSeek (HSEK) payload detected — {} bytes{}{}",
                    h.payload_size, enc, comp
                )
            } else {
                format!("HideAndSeek (HSEK) — {} payloads detected", n)
            };
            findings.push(Finding {
                severity: Severity::High,
                description: desc,
                extractable: Some(blob),
                extract_hint: Some(
                    "Use `hideandseek extract -i <file>` to recover".into(),
                ),
            });
        }
    }
}

// ── DeepSound detection (WAV) ───────────────────────────────────────────────

/// DeepSound 2.0 embeds a header starting with magic bytes "DSCF" inside the
/// WAV audio sample data.  The DSCF header is always encoded using the
/// "normal" quality scheme regardless of the payload's actual mode.
///
/// Encoding schemes (from deepsound2john.py / DeepSound source):
///   Low    (mode=2): every other byte carries data directly  → buf[::2]
///   Normal (mode=4): 4 bytes → 1 byte via lower nibbles      → (buf[i]&0xF)<<4 | (buf[i+2]&0xF)
///   High   (mode=8): 8 bytes → 1 byte via lower 2 bits       → (buf[i]&3)<<6 | ...
///
/// Header structure (26 decoded bytes):
///   [0..4]  "DSCF" magic
///   [4]     mode byte (0x02=low, 0x04=normal, 0x08=high)
///   [5]     encryption flag (0x00=none, 0x01=AES-256-ECB)
///   [6..26] SHA-1 hash of the AES key (for password verification)
fn check_deepsound(data: &[u8], findings: &mut Vec<Finding>) {
    let samples = match parse_wav_samples_raw(data) {
        Some(s) => s,
        None => return,
    };

    // The DSCF header is always encoded using normal-mode, but we also try
    // low and high modes for robustness.
    for &mode in &[4u8, 2, 8] {
        if let Some(header) = try_deepsound_decode(&samples, mode) {
            let actual_mode = if header.len() > 4 { header[4] } else { mode };
            let encrypted = if header.len() > 5 { header[5] != 0 } else { false };
            let mode_name = match actual_mode {
                2 => "low",
                4 => "normal",
                8 => "high",
                _ => "unknown",
            };
            let enc_str = if encrypted {
                " (password-protected, AES-256-ECB with SHA-1 key hash)"
            } else {
                " (no password)"
            };
            findings.push(Finding {
                severity: Severity::High,
                description: format!(
                    "DeepSound 2.0 payload detected — quality: {}, encrypted: {}{}",
                    mode_name, encrypted, enc_str
                ),
                extractable: None,
                extract_hint: Some(
                    "Use DeepSound application to extract, or deepsound2john + John the Ripper for password recovery"
                        .into(),
                ),
            });
            return;
        }
    }
}

/// Decode the DeepSound DSCF header using the correct nibble/bit scheme
/// from the actual DeepSound source code.
fn try_deepsound_decode(samples: &[u8], mode: u8) -> Option<Vec<u8>> {
    let header_len = 26; // 4 magic + 1 mode + 1 enc flag + 20 SHA-1

    // Calculate how many raw sample bytes we need
    let raw_needed = header_len * (mode as usize);
    if samples.len() < raw_needed {
        return None;
    }

    let raw = &samples[..raw_needed];
    let decoded = match mode {
        2 => {
            // Low: every other byte is data → raw[::2]
            let mut out = Vec::with_capacity(header_len);
            for i in (0..raw.len()).step_by(2) {
                out.push(raw[i]);
                if out.len() >= header_len {
                    break;
                }
            }
            out
        }
        4 => {
            // Normal: 4 raw bytes → 1 decoded byte via lower nibbles
            // decoded[j] = (raw[i] & 0x0F) << 4 | (raw[i+2] & 0x0F)
            let mut out = Vec::with_capacity(header_len);
            for i in (0..raw.len()).step_by(4) {
                if i + 2 >= raw.len() {
                    break;
                }
                let hi = (raw[i] & 0x0F) << 4;
                let lo = raw[i + 2] & 0x0F;
                out.push(hi | lo);
                if out.len() >= header_len {
                    break;
                }
            }
            out
        }
        8 => {
            // High: 8 raw bytes → 1 decoded byte via lower 2 bits
            // decoded[j] = (raw[i]&3)<<6 | (raw[i+2]&3)<<4 | (raw[i+4]&3)<<2 | (raw[i+6]&3)
            let mut out = Vec::with_capacity(header_len);
            for i in (0..raw.len()).step_by(8) {
                if i + 6 >= raw.len() {
                    break;
                }
                let b = ((raw[i] & 3) << 6)
                    | ((raw[i + 2] & 3) << 4)
                    | ((raw[i + 4] & 3) << 2)
                    | (raw[i + 6] & 3);
                out.push(b);
                if out.len() >= header_len {
                    break;
                }
            }
            out
        }
        _ => return None,
    };

    if decoded.len() >= 4 && &decoded[0..4] == b"DSCF" {
        Some(decoded)
    } else {
        None
    }
}

/// Extract raw PCM sample bytes from a WAV file (skipping the RIFF/fmt headers).
fn parse_wav_samples_raw(data: &[u8]) -> Option<Vec<u8>> {
    // Minimal WAV parse: find the "data" chunk
    if data.len() < 44 || &data[0..4] != b"RIFF" || &data[8..12] != b"WAVE" {
        return None;
    }

    let mut pos = 12;
    while pos + 8 <= data.len() {
        let chunk_id = &data[pos..pos + 4];
        let chunk_size = u32::from_le_bytes([
            data[pos + 4],
            data[pos + 5],
            data[pos + 6],
            data[pos + 7],
        ]) as usize;

        if chunk_id == b"data" {
            let start = pos + 8;
            let end = (start + chunk_size).min(data.len());
            return Some(data[start..end].to_vec());
        }

        pos += 8 + chunk_size;
        // Chunks are word-aligned
        if chunk_size % 2 != 0 {
            pos += 1;
        }
    }

    None
}

// ── PNG chunk analysis ──────────────────────────────────────────────────────

fn check_png_chunks(data: &[u8], findings: &mut Vec<Finding>) {
    // PNG signature
    if data.len() < 8 || &data[0..8] != b"\x89PNG\r\n\x1a\n" {
        return;
    }

    let mut pos = 8;
    let mut suspicious_chunks: Vec<(String, usize)> = Vec::new();
    let mut iend_pos: Option<usize> = None;

    while pos + 12 <= data.len() {
        let length = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
            as usize;
        let chunk_type = &data[pos + 4..pos + 8];
        let chunk_name = String::from_utf8_lossy(chunk_type).to_string();

        // Standard critical chunks: IHDR, PLTE, IDAT, IEND
        // Standard ancillary: tEXt, zTXt, iTXt, tRNS, gAMA, cHRM, sRGB, iCCP, sBIT, etc.
        let known_chunks = [
            "IHDR", "PLTE", "IDAT", "IEND", "tEXt", "zTXt", "iTXt", "tRNS", "gAMA", "cHRM",
            "sRGB", "iCCP", "sBIT", "bKGD", "hIST", "pHYs", "sPLT", "tIME", "eXIf", "acTL",
            "fcTL", "fdAT",
        ];

        if chunk_name == "IEND" {
            iend_pos = Some(pos + 12 + length);
        }

        if !known_chunks.contains(&chunk_name.as_str()) {
            suspicious_chunks.push((chunk_name.clone(), length));
        }

        // Check for unusually large tEXt/zTXt/iTXt chunks (potential data hiding)
        if (chunk_name == "tEXt" || chunk_name == "zTXt" || chunk_name == "iTXt")
            && length > 4096
        {
            findings.push(Finding {
                severity: Severity::Suspicious,
                description: format!(
                    "Unusually large {} chunk: {} bytes (possible data hiding in metadata)",
                    chunk_name, length
                ),
                extractable: if pos + 8 + length <= data.len() {
                    Some(data[pos + 8..pos + 8 + length].to_vec())
                } else {
                    None
                },
                extract_hint: Some("PNG metadata text chunk with suspicious size".into()),
            });
        }

        pos += 12 + length; // 4 (length) + 4 (type) + data + 4 (CRC)
    }

    for (name, size) in &suspicious_chunks {
        findings.push(Finding {
            severity: Severity::Suspicious,
            description: format!(
                "Non-standard PNG chunk '{}' ({} bytes) — may be used by steganography tools",
                name, size
            ),
            extractable: None,
            extract_hint: None,
        });
    }

    // Check for data after IEND
    if let Some(end) = iend_pos {
        if end < data.len() {
            let trailing = data.len() - end;
            let preview = identify_data_type(&data[end..]);
            findings.push(Finding {
                severity: Severity::High,
                description: format!(
                    "Data appended after PNG IEND chunk: {} bytes{}",
                    trailing, preview
                ),
                extractable: Some(data[end..].to_vec()),
                extract_hint: Some("Raw bytes appended after the PNG image end".into()),
            });
        }
    }
}

// ── JPEG analysis ───────────────────────────────────────────────────────────

fn check_jpeg_appended(data: &[u8], findings: &mut Vec<Finding>) {
    if let Some(eoi) = stego::jpg::jpeg_data_end(data) {
        if eoi < data.len() {
            let trailing = data.len() - eoi;
            let preview = identify_data_type(&data[eoi..]);
            findings.push(Finding {
                severity: Severity::High,
                description: format!(
                    "Data appended after JPEG EOI marker: {} bytes{}",
                    trailing, preview
                ),
                extractable: Some(data[eoi..].to_vec()),
                extract_hint: Some("Raw bytes appended after JPEG end-of-image".into()),
            });
        }
    }
}

fn check_jpeg_comment(data: &[u8], findings: &mut Vec<Finding>) {
    // Scan for COM markers (0xFF 0xFE)
    let mut pos = 2; // skip SOI
    while pos + 4 < data.len() {
        if data[pos] == 0xFF && data[pos + 1] == 0xFE {
            let seg_len =
                u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
            if seg_len > 256 {
                findings.push(Finding {
                    severity: Severity::Suspicious,
                    description: format!(
                        "Large JPEG comment (COM) segment: {} bytes — may hide data",
                        seg_len
                    ),
                    extractable: if pos + 2 + seg_len <= data.len() {
                        Some(data[pos + 4..pos + 2 + seg_len].to_vec())
                    } else {
                        None
                    },
                    extract_hint: Some("JPEG COM segment content".into()),
                });
            }
            pos += 2 + seg_len;
        } else if data[pos] == 0xFF && data[pos + 1] == 0xDA {
            break; // SOS — stop scanning markers
        } else if data[pos] == 0xFF && data[pos + 1] != 0x00 {
            if pos + 4 <= data.len() {
                let seg_len =
                    u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
                pos += 2 + seg_len;
            } else {
                break;
            }
        } else {
            pos += 1;
        }
    }
}

// ── MP3 analysis ────────────────────────────────────────────────────────────

fn check_mp3_appended(data: &[u8], findings: &mut Vec<Finding>) {
    let audio_end = stego::mp3::audio_data_end(data);
    if audio_end > 0 && audio_end < data.len() {
        let trailing = data.len() - audio_end;
        let preview = identify_data_type(&data[audio_end..]);
        findings.push(Finding {
            severity: Severity::High,
            description: format!(
                "Data appended after last MP3 frame: {} bytes{}",
                trailing, preview
            ),
            extractable: Some(data[audio_end..].to_vec()),
            extract_hint: Some("Raw bytes appended after MP3 audio data".into()),
        });
    }
}

// ── WAV trailing data ───────────────────────────────────────────────────────

fn check_wav_trailing_data(data: &[u8], findings: &mut Vec<Finding>) {
    if data.len() < 8 || &data[0..4] != b"RIFF" {
        return;
    }
    let riff_size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let expected_end = 8 + riff_size;
    if expected_end < data.len() {
        let trailing = data.len() - expected_end;
        let preview = identify_data_type(&data[expected_end..]);
        findings.push(Finding {
            severity: Severity::High,
            description: format!(
                "Data appended after WAV RIFF container: {} bytes{}",
                trailing, preview
            ),
            extractable: Some(data[expected_end..].to_vec()),
            extract_hint: Some("Raw bytes appended after WAV file boundary".into()),
        });
    }
}

// ── Chi-square LSB analysis (images) ────────────────────────────────────────

fn check_lsb_chi_square_image(path: &Path, findings: &mut Vec<Finding>) {
    let img = match image::ImageReader::open(path).and_then(|r| Ok(r.decode())) {
        Ok(Ok(img)) => img,
        _ => return,
    };

    let rgba = img.to_rgba8();
    let samples: &[u8] = rgba.as_raw();
    let (chi2, p_value) = chi_square_lsb(samples);

    report_chi_square("image pixel channel", chi2, p_value, findings);
}

fn check_lsb_chi_square_wav(path: &Path, findings: &mut Vec<Finding>) {
    let reader = match hound::WavReader::open(path) {
        Ok(r) => r,
        Err(_) => return,
    };

    if reader.spec().sample_format != hound::SampleFormat::Int {
        return;
    }

    let samples: Vec<u8> = reader
        .into_samples::<i32>()
        .filter_map(|s| s.ok())
        .map(|s| (s & 0xFF) as u8)
        .collect();

    if samples.len() < 256 {
        return;
    }

    let (chi2, p_value) = chi_square_lsb(&samples);
    report_chi_square("audio sample", chi2, p_value, findings);
}

/// Perform a chi-square test on the LSBs of byte samples.
/// Compares the distribution of pairs-of-values (2k, 2k+1) which LSB
/// embedding tends to equalize.
fn chi_square_lsb(samples: &[u8]) -> (f64, f64) {
    // Count occurrences of each byte value
    let mut counts = [0u64; 256];
    for &b in samples {
        counts[b as usize] += 1;
    }

    // Chi-square test: compare adjacent value pairs (2k) and (2k+1).
    // In a natural image, these should differ. LSB embedding equalizes them.
    let mut chi2 = 0.0f64;
    let mut degrees = 0u32;

    for k in 0..128 {
        let v0 = counts[2 * k] as f64;
        let v1 = counts[2 * k + 1] as f64;
        let expected = (v0 + v1) / 2.0;
        if expected > 0.0 {
            chi2 += (v0 - expected).powi(2) / expected;
            chi2 += (v1 - expected).powi(2) / expected;
            degrees += 1;
        }
    }

    // Approximate p-value using the normal approximation to chi-square
    let p_value = if degrees > 0 {
        let df = degrees as f64;
        let z = (chi2 - df) / (2.0 * df).sqrt();
        // One-sided: probability of getting a value <= observed
        // (lower chi2 = more uniform = more suspicious)
        0.5 * (1.0 + erf(z / std::f64::consts::SQRT_2))
    } else {
        0.5
    };

    (chi2, p_value)
}

fn report_chi_square(kind: &str, _chi2: f64, p_value: f64, findings: &mut Vec<Finding>) {
    // Low p-value means the LSBs are MORE uniform than expected — suspicious
    // High p-value (near 1.0) means LSBs look natural
    // We look for low p-value (uniform LSBs = likely embedded data)
    if p_value < 0.01 {
        findings.push(Finding {
            severity: Severity::High,
            description: format!(
                "Chi-square LSB analysis on {} data: ANOMALOUS (p={:.4}) — LSBs are unusually uniform, strongly suggesting LSB steganography",
                kind, p_value
            ),
            extractable: None,
            extract_hint: Some("LSB data detected but encoding scheme is unknown — raw extraction not possible without knowing the tool".into()),
        });
    } else if p_value < 0.05 {
        findings.push(Finding {
            severity: Severity::Suspicious,
            description: format!(
                "Chi-square LSB analysis on {} data: possibly anomalous (p={:.4}) — LSBs show some uniformity",
                kind, p_value
            ),
            extractable: None,
            extract_hint: None,
        });
    } else {
        findings.push(Finding {
            severity: Severity::Info,
            description: format!(
                "Chi-square LSB analysis on {} data: normal (p={:.4}) — no strong LSB embedding signal",
                kind, p_value
            ),
            extractable: None,
            extract_hint: None,
        });
    }
}

/// Error function approximation (Abramowitz & Stegun 7.1.26)
fn erf(x: f64) -> f64 {
    let sign = if x >= 0.0 { 1.0 } else { -1.0 };
    let x = x.abs();
    let t = 1.0 / (1.0 + 0.3275911 * x);
    let y = 1.0
        - (((((1.061405429 * t - 1.453152027) * t) + 1.421413741) * t - 0.284496736) * t
            + 0.254829592)
            * t
            * (-x * x).exp();
    sign * y
}

// ── Known magic bytes in trailing data ──────────────────────────────────────

fn check_known_magic_in_tail(data: &[u8], findings: &mut Vec<Finding>) {
    // Look for well-known file signatures embedded anywhere in the latter
    // portion of the file (last 75%).  This catches appended archives, images, etc.
    let search_start = data.len() / 4;
    let tail = &data[search_start..];

    let signatures: &[(&[u8], &str)] = &[
        (b"PK\x03\x04", "ZIP archive"),
        (b"Rar!\x1a\x07", "RAR archive"),
        (b"\x1f\x8b", "gzip compressed data"),
        (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
        (b"%PDF", "PDF document"),
        (b"\x89PNG\r\n\x1a\n", "PNG image"),
        (b"HSEK", "HideAndSeek payload header"),
    ];

    let mut reported: HashMap<&str, bool> = HashMap::new();

    for &(magic, name) in signatures {
        if magic.len() > tail.len() {
            continue;
        }
        for i in 0..tail.len() - magic.len() + 1 {
            if &tail[i..i + magic.len()] == magic {
                if reported.contains_key(name) {
                    continue;
                }
                reported.insert(name, true);
                let abs_offset = search_start + i;
                // Don't flag HSEK at position 0 (that's just normal hideandseek data after extraction)
                // and don't flag signatures that appear right at the file start
                if abs_offset < 16 {
                    continue;
                }
                findings.push(Finding {
                    severity: Severity::Suspicious,
                    description: format!(
                        "Embedded {} signature found at offset 0x{:X} ({} bytes from start)",
                        name, abs_offset, abs_offset
                    ),
                    extractable: Some(data[abs_offset..].to_vec()),
                    extract_hint: Some(format!("Data from offset 0x{:X} to end of file", abs_offset)),
                });
                break; // Only report first occurrence per type
            }
        }
    }
}

// ── Utility ─────────────────────────────────────────────────────────────────

/// Try to identify what kind of data a byte slice looks like.
fn identify_data_type(data: &[u8]) -> String {
    if data.len() >= 4 && &data[0..4] == b"PK\x03\x04" {
        return " (appears to be a ZIP archive)".into();
    }
    if data.len() >= 6 && &data[0..6] == b"Rar!\x1a\x07" {
        return " (appears to be a RAR archive)".into();
    }
    if data.len() >= 2 && &data[0..2] == b"\x1f\x8b" {
        return " (appears to be gzip data)".into();
    }
    if data.len() >= 4 && &data[0..4] == b"HSEK" {
        return " (HideAndSeek payload)".into();
    }
    if data.len() >= 4 && &data[0..4] == b"DSCF" {
        return " (DeepSound header)".into();
    }
    if data.len() >= 8 && &data[0..8] == b"\x89PNG\r\n\x1a\n" {
        return " (PNG image)".into();
    }
    if data.len() >= 4 && &data[0..4] == b"%PDF" {
        return " (PDF document)".into();
    }
    if data.len() >= 2 && data[0] == 0xFF && data[1] == 0xD8 {
        return " (JPEG image)".into();
    }

    // Calculate entropy for a hint
    let entropy = byte_entropy(data);
    if entropy > 7.5 {
        " (high entropy — likely encrypted or compressed)".into()
    } else if entropy > 6.0 {
        " (moderate entropy)".into()
    } else {
        String::new()
    }
}

/// Calculate Shannon entropy of a byte slice (bits per byte, 0.0–8.0).
fn byte_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

// ── Report printing ─────────────────────────────────────────────────────────

pub fn print_report(path: &Path, findings: &[Finding]) {
    println!("=== Steganographic Analysis Report ===");
    println!("File: {}", path.display());

    // Try to show format info
    if let Ok(format) = stego::detect_format(path) {
        println!("Format: {}", format.name());
    }

    let file_size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    println!("Size: {} bytes ({:.1} KB)", file_size, file_size as f64 / 1024.0);
    println!();

    if findings.is_empty() {
        println!("No steganographic indicators found.");
        return;
    }

    // Sort: High findings first, then Suspicious, then Info
    let mut sorted: Vec<(usize, &Finding)> = findings.iter().enumerate().collect();
    sorted.sort_by_key(|(_, f)| match f.severity {
        Severity::High => 0,
        Severity::Suspicious => 1,
        Severity::Info => 2,
    });

    let mut extractable_idx = 0usize;
    let mut extract_map: Vec<usize> = Vec::new(); // maps extract index -> finding index

    for (orig_idx, finding) in &sorted {
        let prefix = finding.severity.prefix();
        print!("{} {}", prefix, finding.description);
        if finding.extractable.is_some() {
            extractable_idx += 1;
            extract_map.push(*orig_idx);
            print!("  [extract: {}]", extractable_idx);
        }
        println!();
        if let Some(ref hint) = finding.extract_hint {
            println!("    -> {}", hint);
        }
    }

    // Summary
    let high = findings.iter().filter(|f| f.severity == Severity::High).count();
    let suspicious = findings
        .iter()
        .filter(|f| f.severity == Severity::Suspicious)
        .count();
    let extractable_count = findings.iter().filter(|f| f.extractable.is_some()).count();

    println!();
    println!(
        "Summary: {} high, {} suspicious, {} extractable finding(s)",
        high, suspicious, extractable_count
    );

    if extractable_count > 0 {
        println!(
            "To extract: hideandseek analyze -i {} --extract <N> -o <output>",
            path.display()
        );
    }
}

/// Extract a specific finding by its 1-based extractable index.
/// Returns the finding index in the original Vec corresponding to the Nth extractable.
pub fn get_extractable_finding(findings: &[Finding], extract_idx: usize) -> Option<usize> {
    // Sort same way as print_report
    let mut sorted: Vec<(usize, &Finding)> = findings.iter().enumerate().collect();
    sorted.sort_by_key(|(_, f)| match f.severity {
        Severity::High => 0,
        Severity::Suspicious => 1,
        Severity::Info => 2,
    });

    let mut count = 0usize;
    for (orig_idx, finding) in &sorted {
        if finding.extractable.is_some() {
            count += 1;
            if count == extract_idx {
                return Some(*orig_idx);
            }
        }
    }
    None
}
