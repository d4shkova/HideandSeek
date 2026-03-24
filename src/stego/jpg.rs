use std::path::Path;

use byteorder::{BigEndian, ByteOrder};

use crate::error::HideAndSeekError;

const JPEG_EOI: [u8; 2] = [0xFF, 0xD9];
const JPEG_MAGIC: [u8; 2] = [0xFF, 0xD8];

/// Find the position right after the last JPEG EOI marker.
fn find_eoi(data: &[u8]) -> Option<usize> {
    // Search backwards for the last EOI marker to handle embedded thumbnails
    let mut pos = data.len().saturating_sub(1);
    while pos > 0 {
        if data[pos - 1] == JPEG_EOI[0] && data[pos] == JPEG_EOI[1] {
            return Some(pos + 1);
        }
        pos -= 1;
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
