//! Finding where MP3 audio ends and which trailing bytes are ordinary tags.

/// MP3 frame sync word: 11 set bits (0xFF followed by 0xE0 mask on second byte)
fn is_sync_word(b0: u8, b1: u8) -> bool {
    b0 == 0xFF && (b1 & 0xE0) == 0xE0
}

/// MPEG version from header bits
fn mpeg_version(b1: u8) -> Option<u8> {
    match (b1 >> 3) & 0x03 {
        0 => Some(25), // MPEG 2.5
        2 => Some(2),  // MPEG 2
        3 => Some(1),  // MPEG 1
        _ => None,     // reserved
    }
}

/// Layer index from header bits
fn layer_index(b1: u8) -> Option<u8> {
    match (b1 >> 1) & 0x03 {
        1 => Some(3), // Layer III
        2 => Some(2), // Layer II
        3 => Some(1), // Layer I
        _ => None,    // reserved
    }
}

/// Bitrate table for MPEG1 Layer III (in kbps)
const BITRATES_V1_L3: [u32; 16] = [
    0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0,
];

/// Bitrate table for MPEG2/2.5 Layer III (in kbps)
const BITRATES_V2_L3: [u32; 16] = [
    0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0,
];

/// Sample rates for MPEG1
const SAMPLE_RATES_V1: [u32; 4] = [44100, 48000, 32000, 0];
/// Sample rates for MPEG2
const SAMPLE_RATES_V2: [u32; 4] = [22050, 24000, 16000, 0];
/// Sample rates for MPEG2.5
const SAMPLE_RATES_V25: [u32; 4] = [11025, 12000, 8000, 0];

/// Calculate an MP3 frame size given the 4-byte frame header.
fn frame_size(header: &[u8]) -> Option<usize> {
    if header.len() < 4 {
        return None;
    }

    let version = mpeg_version(header[1])?;
    let layer = layer_index(header[1])?;

    // We primarily support Layer III
    if layer != 3 {
        return None;
    }

    let bitrate_idx = ((header[2] >> 4) & 0x0F) as usize;
    let srate_idx = ((header[2] >> 2) & 0x03) as usize;
    let padding = ((header[2] >> 1) & 0x01) as usize;

    let bitrate = match version {
        1 => BITRATES_V1_L3[bitrate_idx],
        _ => BITRATES_V2_L3[bitrate_idx],
    };

    let sample_rate = match version {
        1 => SAMPLE_RATES_V1[srate_idx],
        2 => SAMPLE_RATES_V2[srate_idx],
        25 => SAMPLE_RATES_V25[srate_idx],
        _ => return None,
    };

    if bitrate == 0 || sample_rate == 0 {
        return None;
    }

    let samples_per_frame: u32 = match version {
        1 => 1152,
        _ => 576,
    };

    let size = (samples_per_frame * bitrate * 1000 / 8 / sample_rate) as usize + padding;
    Some(size)
}

/// Skip past ID3v2 tag at the start of file, if present.
fn skip_id3v2(data: &[u8]) -> usize {
    if data.len() < 10 || &data[..3] != b"ID3" {
        return 0;
    }
    // Syncsafe integer: 7 bits per byte. Flag 0x10 means a 10-byte footer follows.
    let size = data[6..10]
        .iter()
        .fold(0usize, |n, &b| (n << 7) | (b as usize & 0x7F));
    let footer = if data[5] & 0x10 != 0 { 10 } else { 0 };
    10 + size + footer
}

/// Size of the complete frame at `pos`, if there is one.
fn frame_at(data: &[u8], pos: usize) -> Option<usize> {
    let rest = data.get(pos..)?;
    if rest.len() < 4 || !is_sync_word(rest[0], rest[1]) {
        return None;
    }
    frame_size(rest).filter(|&size| size >= 4 && size <= rest.len())
}

/// Offset just past the last frame of the first unbroken run of MP3 frames, or
/// `None` if the file has no frames.
pub fn audio_end(data: &[u8]) -> Option<usize> {
    let mut pos = skip_id3v2(data);
    while frame_at(data, pos).is_none() {
        pos += 1;
        if pos >= data.len() {
            return None;
        }
    }
    while let Some(size) = frame_at(data, pos) {
        pos += size;
    }
    Some(pos)
}

/// Whether more audio follows `from`, as in a file with a damaged stretch.
/// Needs several frames in a row, since random bytes can resemble one.
pub fn more_audio_after(data: &[u8], from: usize) -> bool {
    (from..data.len()).any(|start| {
        let mut pos = start;
        (0..4).all(|_| match frame_at(data, pos) {
            Some(size) => {
                pos += size;
                true
            }
            None => false,
        })
    })
}

/// Start of the ordinary ID3v1 / APEv2 tags at the end of the file, looking no
/// earlier than `from`. Returns the file length if there are none.
pub fn tags_start(data: &[u8], from: usize) -> usize {
    let mut end = data.len();
    loop {
        let rest = &data[from.min(end)..end];
        let tag = if rest.len() >= 128 && rest[rest.len() - 128..].starts_with(b"TAG") {
            128
        } else if let Some(size) = ape_tag_size(rest) {
            size
        } else {
            return end;
        };
        end -= tag;
    }
}

fn ape_tag_size(rest: &[u8]) -> Option<usize> {
    let footer = &rest[rest.len().checked_sub(32)?..];
    if !footer.starts_with(b"APETAGEX") {
        return None;
    }
    let u32_at =
        |i: usize| u32::from_le_bytes([footer[i], footer[i + 1], footer[i + 2], footer[i + 3]]);
    let header = if u32_at(20) & 0x8000_0000 != 0 { 32 } else { 0 };
    let size = u32_at(12) as usize + header;
    (32..=rest.len()).contains(&size).then_some(size)
}
