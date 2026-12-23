use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use std::io::{Read, Write};

use crate::error::HideAndSeekError;

/// Largest size a payload may decompress to. Guards against "zip bombs": a few
/// megabytes of crafted zlib data can otherwise expand to fill all memory.
pub const MAX_DECOMPRESSED: u64 = 2 * 1024 * 1024 * 1024;

pub fn compress(data: &[u8]) -> Result<Vec<u8>, HideAndSeekError> {
    if data.len() as u64 > MAX_DECOMPRESSED {
        return Err(HideAndSeekError::TooLarge(
            "compressed payloads are limited to 2 GiB".into(),
        ));
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(data)?;
    Ok(encoder.finish()?)
}

pub fn decompress(data: &[u8]) -> Result<Vec<u8>, HideAndSeekError> {
    decompress_limited(data, MAX_DECOMPRESSED)
}

fn decompress_limited(data: &[u8], limit: u64) -> Result<Vec<u8>, HideAndSeekError> {
    let mut result = Vec::new();
    ZlibDecoder::new(data)
        .take(limit + 1)
        .read_to_end(&mut result)?;
    if result.len() as u64 > limit {
        return Err(HideAndSeekError::TooLarge(format!(
            "payload expands past the {limit} byte safety limit"
        )));
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let original = b"Hello, HideandSeek! This is a test of compression.";
        let compressed = compress(original).unwrap();
        assert_eq!(decompress(&compressed).unwrap(), original);
    }

    #[test]
    fn refuses_to_expand_past_limit() {
        let bomb = compress(&vec![0u8; 100_000]).unwrap();
        assert!(decompress_limited(&bomb, 99_999).is_err());
        assert_eq!(decompress_limited(&bomb, 100_000).unwrap().len(), 100_000);
    }
}
