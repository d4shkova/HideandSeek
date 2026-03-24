use std::path::Path;

use byteorder::{BigEndian, ByteOrder};
use hound::{SampleFormat, WavReader, WavSpec, WavWriter};

use crate::error::HideAndSeekError;

/// Calculate the capacity of a WAV file for LSB embedding (in bytes).
pub fn capacity(path: &Path) -> Result<usize, HideAndSeekError> {
    let reader = WavReader::open(path)?;
    let spec = reader.spec();

    if spec.sample_format != SampleFormat::Int {
        return Err(HideAndSeekError::UnsupportedFormat(
            "only PCM (integer) WAV files are supported".into(),
        ));
    }

    let num_samples = reader.len() as usize;
    // 1 bit per sample, minus 32 bits for length prefix
    Ok((num_samples / 8).saturating_sub(4))
}

pub fn embed(input: &Path, output: &Path, data: &[u8]) -> Result<(), HideAndSeekError> {
    let mut reader = WavReader::open(input)?;
    let spec = reader.spec();

    if spec.sample_format != SampleFormat::Int {
        return Err(HideAndSeekError::UnsupportedFormat(
            "only PCM (integer) WAV files are supported".into(),
        ));
    }

    // Read all samples
    let mut samples: Vec<i32> = reader.samples::<i32>().map(|s| s.unwrap()).collect();

    // Check capacity
    let needed_bits = (4 + data.len()) * 8;
    if needed_bits > samples.len() {
        return Err(HideAndSeekError::CapacityExceeded {
            required: data.len(),
            available: (samples.len() / 8).saturating_sub(4),
        });
    }

    // Prepare payload with length prefix
    let mut payload = Vec::with_capacity(4 + data.len());
    let mut len_buf = [0u8; 4];
    BigEndian::write_u32(&mut len_buf, data.len() as u32);
    payload.extend_from_slice(&len_buf);
    payload.extend_from_slice(data);

    // Embed bits into sample LSBs
    let total_bits = payload.len() * 8;
    for bit_idx in 0..total_bits {
        let byte_pos = bit_idx / 8;
        let bit_pos = 7 - (bit_idx % 8);
        let bit = ((payload[byte_pos] >> bit_pos) & 1) as i32;
        samples[bit_idx] = (samples[bit_idx] & !1) | bit;
    }

    // Write output WAV
    let out_spec = WavSpec {
        channels: spec.channels,
        sample_rate: spec.sample_rate,
        bits_per_sample: spec.bits_per_sample,
        sample_format: SampleFormat::Int,
    };

    let mut writer = WavWriter::create(output, out_spec)?;
    for sample in &samples {
        writer.write_sample(*sample)?;
    }
    writer.finalize()?;

    Ok(())
}

pub fn extract(input: &Path) -> Result<Vec<u8>, HideAndSeekError> {
    let mut reader = WavReader::open(input)?;
    let spec = reader.spec();

    if spec.sample_format != SampleFormat::Int {
        return Err(HideAndSeekError::UnsupportedFormat(
            "only PCM (integer) WAV files are supported".into(),
        ));
    }

    let samples: Vec<i32> = reader.samples::<i32>().map(|s| s.unwrap()).collect();

    // Read 32 bits for length prefix
    if samples.len() < 32 {
        return Err(HideAndSeekError::NoDataFound);
    }

    let mut len_bytes = [0u8; 4];
    for i in 0..32 {
        let bit = (samples[i] & 1) as u8;
        let byte_pos = i / 8;
        let bit_pos = 7 - (i % 8);
        len_bytes[byte_pos] |= bit << bit_pos;
    }

    let data_len = BigEndian::read_u32(&len_bytes) as usize;

    // Sanity check
    let max_capacity = samples.len() / 8;
    if data_len == 0 || data_len > max_capacity {
        return Err(HideAndSeekError::NoDataFound);
    }

    // Read actual data
    let mut data = vec![0u8; data_len];
    let offset = 32;
    for i in 0..data_len * 8 {
        let sample_idx = offset + i;
        if sample_idx >= samples.len() {
            return Err(HideAndSeekError::NoDataFound);
        }
        let bit = (samples[sample_idx] & 1) as u8;
        let byte_pos = i / 8;
        let bit_pos = 7 - (i % 8);
        data[byte_pos] |= bit << bit_pos;
    }

    Ok(data)
}

/// Sanitize a WAV file by zeroing all sample LSBs, removing any hidden data.
/// Returns Ok(true) if hidden data was detected and removed, Ok(false) otherwise.
pub fn sanitize(input: &Path, output: &Path) -> Result<bool, HideAndSeekError> {
    let had_data = extract(input).is_ok();

    let mut reader = WavReader::open(input)?;
    let spec = reader.spec();

    if spec.sample_format != SampleFormat::Int {
        return Err(HideAndSeekError::UnsupportedFormat(
            "only PCM (integer) WAV files are supported".into(),
        ));
    }

    let samples: Vec<i32> = reader.samples::<i32>().map(|s| s.unwrap()).collect();

    let out_spec = WavSpec {
        channels: spec.channels,
        sample_rate: spec.sample_rate,
        bits_per_sample: spec.bits_per_sample,
        sample_format: SampleFormat::Int,
    };

    let mut writer = WavWriter::create(output, out_spec)?;
    for sample in &samples {
        writer.write_sample(sample & !1)?;
    }
    writer.finalize()?;

    Ok(had_data)
}
