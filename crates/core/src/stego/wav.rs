//! WAV: data in the least significant bit of each PCM sample. Samples are edited
//! in place, so the header, tags and everything else survive byte for byte.

use std::ops::Range;

use super::{bits, validated};
use crate::error::HideAndSeekError;

const PCM: u16 = 1;
const EXTENSIBLE: u16 = 0xFFFE;

struct Layout {
    fmt: Range<usize>,
    /// Sample data, clamped to what is really in the file.
    data: Range<usize>,
    sample_bytes: usize,
}

fn unsupported(why: &str) -> HideAndSeekError {
    HideAndSeekError::UnsupportedFormat(why.into())
}

/// Find a RIFF chunk's body by id.
pub fn find_chunk(bytes: &[u8], id: &[u8; 4]) -> Option<Range<usize>> {
    if bytes.len() < 12 || &bytes[..4] != b"RIFF" || &bytes[8..12] != b"WAVE" {
        return None;
    }
    let mut pos = 12usize;
    while let Some(head) = bytes.get(pos..pos.checked_add(8)?) {
        let size = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
        let start = pos + 8;
        let end = start.checked_add(size)?;
        if &head[..4] == id {
            return Some(start..end.min(bytes.len()));
        }
        pos = end.checked_add(size % 2)?; // chunks are padded to even lengths
    }
    None
}

fn parse(bytes: &[u8]) -> Result<Layout, HideAndSeekError> {
    let fmt = find_chunk(bytes, b"fmt ").ok_or_else(|| unsupported("not a valid WAV file"))?;
    let data = find_chunk(bytes, b"data").ok_or_else(|| unsupported("WAV file has no audio"))?;
    let f = &bytes[fmt.clone()];
    if f.len() < 16 {
        return Err(unsupported("damaged WAV header"));
    }
    let u16_at = |i: usize| u16::from_le_bytes([f[i], f[i + 1]]);
    let mut encoding = u16_at(0);
    if encoding == EXTENSIBLE && f.len() >= 26 {
        encoding = u16_at(24);
    }
    if encoding != PCM {
        return Err(unsupported("only PCM (integer) WAV files are supported"));
    }
    let (channels, block_align) = (u16_at(2) as usize, u16_at(12) as usize);
    if channels == 0 || block_align % channels != 0 || !(1..=4).contains(&(block_align / channels))
    {
        return Err(unsupported("damaged WAV header"));
    }
    Ok(Layout {
        fmt,
        data,
        sample_bytes: block_align / channels,
    })
}

impl Layout {
    fn count(&self) -> usize {
        self.data.len() / self.sample_bytes
    }

    /// Samples are little-endian, so the first byte holds the lowest bit.
    fn low_bytes<'a>(&self, bytes: &'a [u8]) -> impl Iterator<Item = u8> + 'a {
        bytes[self.data.clone()]
            .chunks_exact(self.sample_bytes)
            .map(|s| s[0])
    }

    fn low_bytes_mut<'a>(&self, bytes: &'a mut [u8]) -> impl Iterator<Item = &'a mut u8> {
        bytes[self.data.clone()]
            .chunks_exact_mut(self.sample_bytes)
            .map(|s| &mut s[0])
    }
}

pub fn capacity(bytes: &[u8]) -> Result<usize, HideAndSeekError> {
    Ok(bits::capacity(parse(bytes)?.count()))
}

pub fn embed(bytes: &[u8], blob: &[u8]) -> Result<Vec<u8>, HideAndSeekError> {
    let layout = parse(bytes)?;
    super::check_capacity(blob.len(), bits::capacity(layout.count()))?;
    let mut out = bytes.to_vec();
    bits::write(layout.low_bytes_mut(&mut out), blob);
    Ok(out)
}

pub fn extract(bytes: &[u8]) -> Result<Vec<u8>, HideAndSeekError> {
    let layout = parse(bytes)?;
    bits::read(layout.low_bytes(bytes), layout.count())
        .and_then(validated)
        .ok_or(HideAndSeekError::NoDataFound)
}

/// Clear every sample's low bit and keep only the format and audio chunks.
pub fn sanitize(bytes: &[u8]) -> Result<Vec<u8>, HideAndSeekError> {
    let layout = parse(bytes)?;
    let mut cleaned = bytes.to_vec();
    layout.low_bytes_mut(&mut cleaned).for_each(|b| *b &= 0xFE);

    let mut body = b"WAVE".to_vec();
    for (id, range) in [(b"fmt ", &layout.fmt), (b"data", &layout.data)] {
        body.extend_from_slice(id);
        body.extend_from_slice(&(range.len() as u32).to_le_bytes());
        body.extend_from_slice(&cleaned[range.clone()]);
        if range.len() % 2 == 1 {
            body.push(0);
        }
    }
    let mut out = b"RIFF".to_vec();
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Largest value a sample can take, counting from zero.
pub fn peak(bytes: &[u8]) -> Result<f64, HideAndSeekError> {
    let bits = parse(bytes)?.sample_bytes as i32 * 8;
    Ok(2f64.powi(bits) - 1.0)
}

/// Low 16 bits of each sample in embedding order, for statistical analysis.
pub fn samples(bytes: &[u8]) -> Result<Vec<u16>, HideAndSeekError> {
    let layout = parse(bytes)?;
    Ok(bytes[layout.data.clone()]
        .chunks_exact(layout.sample_bytes)
        .map(|s| u16::from_le_bytes([s[0], s.get(1).copied().unwrap_or(0)]))
        .collect())
}
