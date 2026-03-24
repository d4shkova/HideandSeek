use std::path::Path;

use byteorder::{BigEndian, ByteOrder};

use crate::error::HideAndSeekError;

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
    if data.len() >= 10 && &data[0..3] == b"ID3" {
        // ID3v2 header: 10 bytes, size is 4 bytes syncsafe integer at offset 6
        let size = ((data[6] as usize & 0x7F) << 21)
            | ((data[7] as usize & 0x7F) << 14)
            | ((data[8] as usize & 0x7F) << 7)
            | (data[9] as usize & 0x7F);
        10 + size
    } else {
        0
    }
}

/// Find the end of valid MP3 frame data, returning the byte offset.
fn find_audio_end(data: &[u8]) -> usize {
    let mut pos = skip_id3v2(data);
    let mut last_valid_end = pos;

    while pos + 4 <= data.len() {
        if is_sync_word(data[pos], data[pos + 1]) {
            if let Some(size) = frame_size(&data[pos..]) {
                if size >= 4 && pos + size <= data.len() {
                    last_valid_end = pos + size;
                    pos += size;
                    continue;
                }
            }
        }
        // If we already found frames and hit non-frame data, stop
        if last_valid_end > skip_id3v2(data) {
            break;
        }
        pos += 1;
    }

    last_valid_end
}

pub fn embed(input: &Path, output: &Path, data: &[u8]) -> Result<(), HideAndSeekError> {
    let file_data = std::fs::read(input)?;

    let audio_end = find_audio_end(&file_data);
    if audio_end == 0 {
        return Err(HideAndSeekError::UnsupportedFormat(
            "could not find valid MP3 frames".into(),
        ));
    }

    // Build output: MP3 data + length prefix + hidden data
    let mut output_data = Vec::with_capacity(audio_end + 4 + data.len());
    output_data.extend_from_slice(&file_data[..audio_end]);

    let mut len_buf = [0u8; 4];
    BigEndian::write_u32(&mut len_buf, data.len() as u32);
    output_data.extend_from_slice(&len_buf);
    output_data.extend_from_slice(data);

    std::fs::write(output, output_data)?;
    Ok(())
}

/// Return the byte offset of the end of valid MP3 audio frame data.
/// Used by the sanitize command.
pub fn audio_data_end(data: &[u8]) -> usize {
    find_audio_end(data)
}

pub fn extract(input: &Path) -> Result<Vec<u8>, HideAndSeekError> {
    let file_data = std::fs::read(input)?;

    let audio_end = find_audio_end(&file_data);
    if audio_end == 0 {
        return Err(HideAndSeekError::UnsupportedFormat(
            "could not find valid MP3 frames".into(),
        ));
    }

    if file_data.len() <= audio_end + 4 {
        return Err(HideAndSeekError::NoDataFound);
    }

    let len_bytes = &file_data[audio_end..audio_end + 4];
    let data_len = BigEndian::read_u32(len_bytes) as usize;

    let data_start = audio_end + 4;
    let data_end = data_start + data_len;

    if data_end > file_data.len() || data_len == 0 {
        return Err(HideAndSeekError::NoDataFound);
    }

    Ok(file_data[data_start..data_end].to_vec())
}
