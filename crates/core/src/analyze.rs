//! Looks for signs of hidden data left by any tool, not just HideandSeek.

use std::ops::Range;

use crate::payload;
use crate::stego::{jpg, lsb, mp3, wav, Carrier, CarrierFormat};

/// Confidence level for a finding, most serious first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    High,
    Suspicious,
    Info,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub severity: Severity,
    pub description: String,
    pub hint: Option<String>,
    /// Where in the file the suspect bytes are, when they can be pulled out.
    pub extractable: Option<Range<usize>>,
}

impl Finding {
    fn new(severity: Severity, description: impl Into<String>) -> Self {
        Self {
            severity,
            description: description.into(),
            hint: None,
            extractable: None,
        }
    }

    fn hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    fn range(mut self, range: Range<usize>) -> Self {
        self.extractable = Some(range);
        self
    }
}

/// Run every check that applies to the file. Most serious findings come first.
pub fn analyze(carrier: &Carrier) -> Vec<Finding> {
    let data = carrier.bytes();
    let mut findings = Vec::new();

    check_hideandseek(carrier, &mut findings);
    match carrier.format() {
        CarrierFormat::Png => {
            check_png_chunks(data, &mut findings);
            check_lsb(carrier, &mut findings);
        }
        CarrierFormat::Bmp => check_lsb(carrier, &mut findings),
        CarrierFormat::Jpg => {
            if let Some(end) = jpg::data_end(data) {
                check_appended(data, end..data.len(), "the JPEG image ends", &mut findings);
            }
            check_jpeg_comment(data, &mut findings);
        }
        CarrierFormat::Wav => {
            check_deepsound(data, &mut findings);
            check_lsb(carrier, &mut findings);
            check_wav_trailing_data(data, &mut findings);
        }
        CarrierFormat::Mp3 => {
            if let Some(end) = mp3::audio_end(data) {
                let tags = mp3::tags_start(data, end);
                check_appended(data, end..tags, "the MP3 audio ends", &mut findings);
            }
        }
    }
    check_embedded_signatures(data, &mut findings);

    findings.sort_by_key(|f| f.severity); // stable, so check order is kept
    findings
}

/// The bytes behind the Nth (1-based) extractable finding.
pub fn nth_extractable(findings: &[Finding], n: usize) -> Option<(&Finding, Range<usize>)> {
    findings
        .iter()
        .filter_map(|f| f.extractable.clone().map(|r| (f, r)))
        .nth(n.checked_sub(1)?)
}

/// Shannon entropy (0-8 bits per byte) of up to `buckets` equal slices of the
/// file. Encrypted or compressed regions sit close to 8.
pub fn entropy_profile(data: &[u8], buckets: usize) -> Vec<f64> {
    if data.is_empty() || buckets == 0 {
        return Vec::new();
    }
    // Entropy of tiny slices is always low, so keep them at a useful size.
    let size = data.len().div_ceil(buckets).max(256);
    data.chunks(size).map(byte_entropy).collect()
}

// ── HideandSeek's own format ────────────────────────────────────────────────

fn check_hideandseek(carrier: &Carrier, findings: &mut Vec<Finding>) {
    let Ok(blob) = carrier.extract() else {
        return;
    };
    let entries = payload::list(&blob);
    let encrypted = entries.iter().filter(|e| e.is_encrypted()).count();
    let plural = if entries.len() == 1 { "" } else { "s" };
    findings.push(
        Finding::new(
            Severity::High,
            format!(
                "HideandSeek data found: {} payload{plural} ({encrypted} encrypted), {} bytes",
                entries.len(),
                blob.len()
            ),
        )
        .hint("Use HideandSeek's extract feature to recover it"),
    );
}

// ── DeepSound (WAV) ─────────────────────────────────────────────────────────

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
    let Some(range) = wav::find_chunk(data, b"data") else {
        return;
    };
    let samples = &data[range];

    // The DSCF header is always encoded using normal-mode, but we also try
    // low and high modes for robustness.
    for &mode in &[4u8, 2, 8] {
        if let Some(header) = try_deepsound_decode(samples, mode) {
            let quality = match header[4] {
                2 => "low",
                4 => "normal",
                8 => "high",
                _ => "unknown",
            };
            let password = if header[5] != 0 {
                "password-protected"
            } else {
                "no password"
            };
            findings.push(
                Finding::new(
                    Severity::High,
                    format!("DeepSound 2.0 payload detected ({quality} quality, {password})"),
                )
                .hint("Use DeepSound to extract it, or deepsound2john with John the Ripper to recover a password"),
            );
            return;
        }
    }
}

/// Decode the DeepSound DSCF header using the nibble/bit scheme from the
/// DeepSound source code. Data is only in the even bytes.
fn try_deepsound_decode(samples: &[u8], mode: u8) -> Option<Vec<u8>> {
    const HEADER_LEN: usize = 26; // 4 magic + 1 mode + 1 encryption flag + 20 SHA-1

    let group = mode as usize;
    let bits = 16 / u32::from(mode); // data bits per even byte: 8, 4 or 2
    let mask = ((1u16 << bits) - 1) as u8;
    let decoded: Vec<u8> = samples
        .get(..HEADER_LEN * group)?
        .chunks_exact(group)
        .map(|raw| {
            raw.iter()
                .step_by(2)
                .fold(0u16, |byte, &b| (byte << bits) | u16::from(b & mask)) as u8
        })
        .collect();
    decoded.starts_with(b"DSCF").then_some(decoded)
}

// ── Container structure ─────────────────────────────────────────────────────

fn check_appended(data: &[u8], range: Range<usize>, whence: &str, findings: &mut Vec<Finding>) {
    if range.is_empty() {
        return;
    }
    let kind = identify_data_type(&data[range.clone()]);
    findings.push(
        Finding::new(
            Severity::High,
            format!("{} extra bytes after {whence}{kind}", range.len()),
        )
        .range(range),
    );
}

fn check_png_chunks(data: &[u8], findings: &mut Vec<Finding>) {
    const KNOWN: [&[u8; 4]; 27] = [
        b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tEXt", b"zTXt", b"iTXt", b"tRNS", b"gAMA", b"cHRM",
        b"sRGB", b"iCCP", b"sBIT", b"bKGD", b"hIST", b"pHYs", b"sPLT", b"tIME", b"eXIf", b"acTL",
        b"fcTL", b"fdAT", b"cICP", b"mDCV", b"cLLI", b"oFFs", b"vpAg",
    ];
    let mut pos = 8; // signature
    while let Some(head) = data.get(pos..pos + 8) {
        let length = u32::from_be_bytes([head[0], head[1], head[2], head[3]]) as usize;
        let kind = &head[4..8];
        let body = pos + 8..(pos + 8 + length).min(data.len());
        let end = pos + 12 + length;

        if !KNOWN.iter().any(|k| k.as_slice() == kind) {
            findings.push(
                Finding::new(
                    Severity::Suspicious,
                    format!(
                        "Non-standard PNG chunk '{}' ({length} bytes)",
                        kind.escape_ascii()
                    ),
                )
                .hint("Some editors add private chunks; steganography tools can too")
                .range(body),
            );
        } else if [b"tEXt", b"zTXt", b"iTXt"]
            .iter()
            .any(|k| k.as_slice() == kind)
            && length > 4096
        {
            findings.push(
                Finding::new(
                    Severity::Suspicious,
                    format!("Unusually large PNG text chunk ({length} bytes)"),
                )
                .hint("Text metadata this large may be hiding data")
                .range(body),
            );
        }
        if kind == b"IEND" {
            if end < data.len() {
                check_appended(data, end..data.len(), "the PNG image ends", findings);
            }
            return;
        }
        pos = end;
    }
}

fn check_jpeg_comment(data: &[u8], findings: &mut Vec<Finding>) {
    let mut pos = 2; // start-of-image marker
    while let Some(head) = data.get(pos..pos + 4) {
        if head[0] != 0xFF || head[1] == 0xDA {
            return; // image data begins
        }
        if head[1] == 0xFF {
            pos += 1; // fill byte
            continue;
        }
        let length = u16::from_be_bytes([head[2], head[3]]) as usize;
        let end = pos + 2 + length;
        if head[1] == 0xFE && length > 256 && end <= data.len() {
            findings.push(
                Finding::new(
                    Severity::Suspicious,
                    format!("Large JPEG comment ({} bytes)", length - 2),
                )
                .hint("Comments this large may be hiding data")
                .range(pos + 4..end),
            );
        }
        pos = end;
    }
}

fn check_wav_trailing_data(data: &[u8], findings: &mut Vec<Finding>) {
    let Some(size) = data.get(4..8) else {
        return;
    };
    let size = u32::from_le_bytes([size[0], size[1], size[2], size[3]]) as usize;
    let end = 8 + size + size % 2;
    // Streamed recordings leave the size as zero, which says nothing.
    if size > 0 && end < data.len() {
        check_appended(data, end..data.len(), "the WAV container ends", findings);
    }
}

// ── Statistical LSB analysis ────────────────────────────────────────────────

/// Fewest samples worth testing; below this the statistics mean little.
const MIN_SAMPLES: usize = 4096;

fn check_lsb(carrier: &Carrier, findings: &mut Vec<Finding>) {
    let samples: Vec<u16> = if carrier.format() == CarrierFormat::Wav {
        match wav::samples(carrier.bytes()) {
            Ok(s) => s,
            Err(_) => return,
        }
    } else {
        match lsb::samples(carrier.bytes()) {
            Ok(s) => s.into_iter().map(u16::from).collect(),
            Err(_) => return,
        }
    };

    findings.push(match lsb_suspect_percent(&samples) {
        Some(percent) => Finding::new(
            Severity::High,
            format!("Low-bit statistics look artificial across the first {percent}% of the file"),
        )
        .hint("This pattern is typical of LSB steganography. It cannot show which tool was used"),
        None => Finding::new(
            Severity::Info,
            "Low-bit statistics show no sign of LSB steganography",
        )
        .hint("Small or scattered payloads can go unnoticed by this test"),
    });
}

/// Westfeld and Pfitzmann's chi-square attack. Replacing low bits with random
/// data evens out how often the values 2k and 2k+1 occur. Tools usually fill from
/// the start, so growing prefixes are tested; returns the largest that looks
/// embedded, as a percentage.
fn lsb_suspect_percent(samples: &[u16]) -> Option<usize> {
    let mut histogram = vec![0u32; 1 << 16];
    let mut done = 0;
    let mut suspect = None;
    for percent in [1, 2, 5, 10, 25, 50, 75, 100] {
        let end = samples.len() / 100 * percent;
        for &s in &samples[done..end] {
            histogram[s as usize] += 1;
        }
        done = end;
        if end < MIN_SAMPLES {
            continue;
        }
        // Pairs (2k-1, 2k) are not evened out by embedding. If they match too, the
        // histogram is just smooth (as in most audio) and the test proves nothing.
        let evened = pairs_match_probability(&histogram);
        let control = pairs_match_probability(&histogram[1..]);
        if evened > 0.01 && control < 0.001 {
            suspect = Some(percent);
        }
    }
    suspect
}

/// Probability of seeing differences at least this large between the two halves
/// of each pair if both halves were equally likely.
fn pairs_match_probability(histogram: &[u32]) -> f64 {
    let mut chi2 = 0.0;
    let mut pairs = 0.0;
    for pair in histogram.chunks_exact(2) {
        let (a, b) = (f64::from(pair[0]), f64::from(pair[1]));
        if a + b >= 10.0 {
            chi2 += (a - b).powi(2) / (a + b);
            pairs += 1.0;
        }
    }
    if pairs < 8.0 {
        return 0.0; // too few distinct values to judge
    }
    // Wilson-Hilferty normal approximation to the chi-square distribution.
    let v = 2.0 / (9.0 * pairs);
    let z = ((chi2 / pairs).cbrt() - (1.0 - v)) / v.sqrt();
    0.5 * (1.0 - erf(z / std::f64::consts::SQRT_2))
}

/// Error function approximation (Abramowitz & Stegun 7.1.26)
fn erf(x: f64) -> f64 {
    let sign = if x >= 0.0 { 1.0 } else { -1.0 };
    let x = x.abs();
    let t = 1.0 / (1.0 + 0.327_591_1 * x);
    let y = 1.0
        - (((((1.061_405_429 * t - 1.453_152_027) * t) + 1.421_413_741) * t - 0.284_496_736) * t
            + 0.254_829_592)
            * t
            * (-x * x).exp();
    sign * y
}

// ── Embedded file signatures ────────────────────────────────────────────────

struct Signature {
    magic: &'static [u8],
    name: &'static str,
    /// Extra check on the bytes from the signature on. Short signatures turn up by
    /// chance in any large compressed file.
    plausible: fn(&[u8]) -> bool,
}

const SIGNATURES: [Signature; 6] = [
    Signature {
        magic: b"PK\x03\x04",
        name: "ZIP archive",
        plausible: |d| d.len() >= 30 && d[4] <= 63 && d[5] == 0 && d[9] == 0,
    },
    Signature {
        magic: b"Rar!\x1a\x07",
        name: "RAR archive",
        plausible: |_| true,
    },
    Signature {
        magic: b"\x1f\x8b\x08",
        name: "gzip data",
        plausible: |d| {
            d.len() >= 18
                && d[3] & 0xE0 == 0
                && matches!(d[8], 0 | 2 | 4)
                && (d[9] <= 13 || d[9] == 255)
        },
    },
    Signature {
        magic: b"7z\xbc\xaf\x27\x1c",
        name: "7-Zip archive",
        plausible: |_| true,
    },
    Signature {
        magic: b"%PDF-",
        name: "PDF document",
        plausible: |_| true,
    },
    Signature {
        magic: b"\x89PNG\r\n\x1a\n",
        name: "PNG image",
        plausible: |_| true,
    },
];

fn matches(sig: &Signature, data: &[u8]) -> bool {
    data.starts_with(sig.magic) && (sig.plausible)(data)
}

/// Other files hidden anywhere inside this one.
fn check_embedded_signatures(data: &[u8], findings: &mut Vec<Finding>) {
    for sig in &SIGNATURES {
        // Skip the start of the file, which is its own signature.
        let hit = (16..data.len()).find(|&i| data[i] == sig.magic[0] && matches(sig, &data[i..]));
        if let Some(offset) = hit {
            findings.push(
                Finding::new(
                    Severity::Suspicious,
                    format!("{} signature at offset 0x{offset:X}", sig.name),
                )
                .hint("Extracting saves everything from that point to the end of the file")
                .range(offset..data.len()),
            );
        }
    }
}

/// Describe what a run of bytes looks like, as a suffix for a message.
fn identify_data_type(data: &[u8]) -> String {
    if let Some(sig) = SIGNATURES.iter().find(|s| matches(s, data)) {
        return format!(" (looks like a {})", sig.name);
    }
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return " (looks like a JPEG image)".into();
    }
    if data.get(4..8) == Some(b"HSEK") {
        return " (HideandSeek data)".into();
    }
    if data.len() >= 256 && byte_entropy(data) > 7.5 {
        return " (looks encrypted or compressed)".into();
    }
    String::new()
}

/// Shannon entropy in bits per byte (0-8).
fn byte_entropy(data: &[u8]) -> f64 {
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, Rng, SeedableRng};

    /// Samples with the jagged histogram typical of processed photos.
    fn natural(n: usize) -> Vec<u16> {
        let mut rng = StdRng::seed_from_u64(1);
        (0..n)
            .map(|_| {
                let v = rng.gen_range(20..100u16) + rng.gen_range(20..100u16);
                v + u16::from(v % 3 == 0)
            })
            .collect()
    }

    #[test]
    fn chi_square_separates_clean_from_embedded() {
        let clean = natural(400_000);
        assert_eq!(lsb_suspect_percent(&clean), None);

        let mut rng = StdRng::seed_from_u64(2);
        let mut full = clean.clone();
        full.iter_mut()
            .for_each(|s| *s = (*s & !1) | rng.gen_range(0..2));
        assert_eq!(lsb_suspect_percent(&full), Some(100));

        let mut partial = clean;
        partial[..40_000]
            .iter_mut()
            .for_each(|s| *s = (*s & !1) | rng.gen_range(0..2));
        assert_eq!(lsb_suspect_percent(&partial), Some(10));
    }

    #[test]
    fn smooth_noise_is_not_flagged() {
        let mut rng = StdRng::seed_from_u64(3);
        let noise: Vec<u16> = (0..400_000).map(|_| rng.gen()).collect();
        assert_eq!(lsb_suspect_percent(&noise), None);
    }

    #[test]
    fn random_bytes_have_no_embedded_signatures() {
        let mut data = vec![0u8; 4_000_000];
        StdRng::seed_from_u64(4).fill(&mut data[..]);
        let mut findings = Vec::new();
        check_embedded_signatures(&data, &mut findings);
        assert!(findings.is_empty(), "{findings:?}");
    }

    #[test]
    fn deepsound_header_decodes_in_every_mode() {
        let header: Vec<u8> = [b"DSCF".as_slice(), &[4, 1], &[9; 20]].concat();
        for mode in [2u8, 4, 8] {
            let bits = 16 / u32::from(mode);
            let raw: Vec<u8> = header
                .iter()
                .flat_map(|&b| {
                    (0..8 / bits).rev().flat_map(move |i| {
                        let part = (u16::from(b) >> (i * bits)) & ((1 << bits) - 1);
                        [part as u8, 0xAB]
                    })
                })
                .collect();
            assert_eq!(try_deepsound_decode(&raw, mode).unwrap(), header);
        }
    }

    #[test]
    fn entropy_profile_spots_random_data() {
        let mut data = vec![0u8; 64_000];
        StdRng::seed_from_u64(5).fill(&mut data[32_000..]);
        let profile = entropy_profile(&data, 10);
        assert_eq!(profile.len(), 10);
        assert!(profile[0] < 0.1 && profile[9] > 7.9);
    }
}
