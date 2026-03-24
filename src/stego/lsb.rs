use std::path::Path;

use byteorder::{BigEndian, ByteOrder};
use image::{DynamicImage, GenericImageView, ImageReader};

use crate::error::HideAndSeekError;

/// Calculate embedding capacity for an image file (in bytes).
/// Uses 1 bit per color channel (RGB = 3 bits per pixel).
/// First 4 bytes (32 bits) are reserved for the length prefix.
pub fn image_capacity(path: &Path) -> Result<usize, HideAndSeekError> {
    let img = ImageReader::open(path)?.decode()?;
    let (width, height) = img.dimensions();
    let channels = if img.color().has_alpha() { 4u32 } else { 3u32 };
    let total_bits = width * height * channels;
    let total_bytes = (total_bits / 8) as usize;
    // Reserve 4 bytes for length prefix
    Ok(total_bytes.saturating_sub(4))
}

/// Embed data into an image using LSB steganography.
/// The blob is prefixed with a 4-byte big-endian length.
pub fn embed_image(
    img: &DynamicImage,
    data: &[u8],
) -> Result<DynamicImage, HideAndSeekError> {
    let (width, height) = img.dimensions();
    let mut rgba_img = img.to_rgba8();
    let channels = 4u32; // RGBA
    let total_bits = (width * height * channels) as usize;

    // Length prefix (4 bytes) + data
    let needed_bits = (4 + data.len()) * 8;
    if needed_bits > total_bits {
        return Err(HideAndSeekError::CapacityExceeded {
            required: data.len(),
            available: (total_bits / 8).saturating_sub(4),
        });
    }

    // Prepare the full bitstream: [length: 4 bytes BE] [data]
    let mut payload = Vec::with_capacity(4 + data.len());
    let mut len_buf = [0u8; 4];
    BigEndian::write_u32(&mut len_buf, data.len() as u32);
    payload.extend_from_slice(&len_buf);
    payload.extend_from_slice(data);

    // Embed bits into LSBs of pixel channels
    let pixels = rgba_img.as_flat_samples_mut();
    let samples = pixels.samples;
    let mut bit_idx = 0usize;
    let total_payload_bits = payload.len() * 8;

    for sample in samples.iter_mut() {
        if bit_idx >= total_payload_bits {
            break;
        }
        let byte_pos = bit_idx / 8;
        let bit_pos = 7 - (bit_idx % 8); // MSB first
        let bit = (payload[byte_pos] >> bit_pos) & 1;
        *sample = (*sample & 0xFE) | bit;
        bit_idx += 1;
    }

    Ok(DynamicImage::ImageRgba8(rgba_img))
}

/// Extract hidden data from an image using LSB steganography.
pub fn extract_image(path: &Path) -> Result<Vec<u8>, HideAndSeekError> {
    let img = ImageReader::open(path)?.decode()?;
    let rgba_img = img.to_rgba8();
    let samples = rgba_img.as_flat_samples();
    let sample_data = samples.samples;

    // First, read 32 bits to get the length
    if sample_data.len() < 32 {
        return Err(HideAndSeekError::NoDataFound);
    }

    let mut len_bytes = [0u8; 4];
    for i in 0..32 {
        let bit = sample_data[i] & 1;
        let byte_pos = i / 8;
        let bit_pos = 7 - (i % 8);
        len_bytes[byte_pos] |= bit << bit_pos;
    }

    let data_len = BigEndian::read_u32(&len_bytes) as usize;

    // Sanity check
    let max_capacity = sample_data.len() / 8;
    if data_len == 0 || data_len > max_capacity {
        return Err(HideAndSeekError::NoDataFound);
    }

    // Read the actual data
    let mut data = vec![0u8; data_len];
    let offset = 32; // skip past the length prefix bits
    for i in 0..data_len * 8 {
        let sample_idx = offset + i;
        if sample_idx >= sample_data.len() {
            return Err(HideAndSeekError::NoDataFound);
        }
        let bit = sample_data[sample_idx] & 1;
        let byte_pos = i / 8;
        let bit_pos = 7 - (i % 8);
        data[byte_pos] |= bit << bit_pos;
    }

    Ok(data)
}

/// Sanitize an image by zeroing all LSBs, removing any hidden data.
/// Returns Ok(true) if hidden data was detected and removed, Ok(false) otherwise.
pub fn sanitize_image(input: &Path, output: &Path) -> Result<bool, HideAndSeekError> {
    let img = ImageReader::open(input)?.decode()?;
    let mut rgba_img = img.to_rgba8();

    // Check if there might be hidden data by trying to extract
    let had_data = extract_image(input).is_ok();

    // Zero all LSBs
    let pixels = rgba_img.as_flat_samples_mut();
    for sample in pixels.samples.iter_mut() {
        *sample &= 0xFE;
    }

    DynamicImage::ImageRgba8(rgba_img).save(output)?;
    Ok(had_data)
}
