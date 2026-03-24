use std::path::Path;

use byteorder::{BigEndian, ByteOrder};

use crate::error::HideAndSeekError;

const JPEG_MAGIC: [u8; 2] = [0xFF, 0xD8];

/// Find the position right after the true JPEG EOI marker by parsing the JPEG
/// structure forward.  This avoids false positives when appended payload data
/// happens to contain 0xFF 0xD9 bytes.
fn find_eoi(data: &[u8]) -> Option<usize> {
    if data.len() < 2 || data[0..2] != JPEG_MAGIC {
        return None;
    }

    let mut pos: usize = 2; // skip SOI

    while pos + 1 < data.len() {
        // Expect a marker: 0xFF followed by a non-zero, non-0xFF byte
        if data[pos] != 0xFF {
            // Not at a marker — shouldn't happen in well-formed JPEG outside
            // entropy data, but bail gracefully.
            return None;
        }

        // Skip any fill bytes (consecutive 0xFF)
        while pos + 1 < data.len() && data[pos + 1] == 0xFF {
            pos += 1;
        }
        if pos + 1 >= data.len() {
            return None;
        }

        let marker = data[pos + 1];
        pos += 2; // advance past 0xFF and marker byte

        // EOI — we're done
        if marker == 0xD9 {
            return Some(pos);
        }

        // SOI inside the stream (e.g. embedded thumbnail) — just continue
        if marker == 0xD8 {
            continue;
        }

        // Standalone markers (RST0-RST7, TEM, SOI already handled)
        if marker == 0x00 || (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            continue;
        }

        // SOS (Start of Scan) — after its header, we must scan entropy data
        // byte-by-byte looking for the next marker.
        if marker == 0xDA {
            // Read the SOS segment length and skip its header
            if pos + 2 > data.len() {
                return None;
            }
            let seg_len = BigEndian::read_u16(&data[pos..pos + 2]) as usize;
            if seg_len < 2 || pos + seg_len > data.len() {
                return None;
            }
            pos += seg_len; // skip SOS header

            // Scan entropy-coded data
            while pos < data.len() {
                if data[pos] == 0xFF {
                    if pos + 1 >= data.len() {
                        return None;
                    }
                    let next = data[pos + 1];
                    if next == 0x00 {
                        // Byte-stuffed 0xFF in entropy data — skip
                        pos += 2;
                    } else if (0xD0..=0xD7).contains(&next) {
                        // Restart marker — skip and continue scanning
                        pos += 2;
                    } else if next == 0xFF {
                        // Fill byte
                        pos += 1;
                    } else {
                        // Real marker — break out to handle it in the outer loop
                        // Don't advance pos; the outer loop expects to read 0xFF
                        break;
                    }
                } else {
                    pos += 1;
                }
            }
            continue;
        }

        // All other markers have a 2-byte length field
        if pos + 2 > data.len() {
            return None;
        }
        let seg_len = BigEndian::read_u16(&data[pos..pos + 2]) as usize;
        if seg_len < 2 || pos + seg_len > data.len() {
            return None;
        }
        pos += seg_len;
    }

    None
}

pub fn embed(input: &Path, output: &Path, data: &[u8]) -> Result<(), HideAndSeekError> {
    let file_data = std::fs::read(input)?;

    // Verify it's a JPEG
    if file_data.len() < 2 || file_data[0..2] != JPEG_MAGIC {
        return Err(HideAndSeekError::UnsupportedFormat(
            "not a valid JPEG file".into(),
        ));
    }

    let eoi_pos = find_eoi(&file_data)
        .ok_or_else(|| HideAndSeekError::UnsupportedFormat("no JPEG EOI marker found".into()))?;

    // Build output: original JPEG data up to and including EOI + length prefix + data
    let mut output_data = Vec::with_capacity(eoi_pos + 4 + data.len());
    output_data.extend_from_slice(&file_data[..eoi_pos]);

    let mut len_buf = [0u8; 4];
    BigEndian::write_u32(&mut len_buf, data.len() as u32);
    output_data.extend_from_slice(&len_buf);
    output_data.extend_from_slice(data);

    std::fs::write(output, output_data)?;
    Ok(())
}

pub fn extract(input: &Path) -> Result<Vec<u8>, HideAndSeekError> {
    let file_data = std::fs::read(input)?;

    if file_data.len() < 2 || file_data[0..2] != JPEG_MAGIC {
        return Err(HideAndSeekError::UnsupportedFormat(
            "not a valid JPEG file".into(),
        ));
    }

    let eoi_pos = find_eoi(&file_data)
        .ok_or_else(|| HideAndSeekError::UnsupportedFormat("no JPEG EOI marker found".into()))?;

    // Check if there's data after EOI
    if file_data.len() <= eoi_pos + 4 {
        return Err(HideAndSeekError::NoDataFound);
    }

    let len_bytes = &file_data[eoi_pos..eoi_pos + 4];
    let data_len = BigEndian::read_u32(len_bytes) as usize;

    let data_start = eoi_pos + 4;
    let data_end = data_start + data_len;

    if data_end > file_data.len() || data_len == 0 {
        return Err(HideAndSeekError::NoDataFound);
    }

    Ok(file_data[data_start..data_end].to_vec())
}

/// Return the byte offset right after the true JPEG EOI marker (the boundary
/// between original image data and any appended payload).  Used by the
/// sanitize command.
pub fn jpeg_data_end(data: &[u8]) -> Option<usize> {
    find_eoi(data)
}
