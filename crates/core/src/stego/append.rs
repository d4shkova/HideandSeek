//! JPEG and MP3: data stored after the media ends, as a 32-bit big-endian byte
//! count followed by the payloads. Anything else already there is preserved.

use super::validated;
use crate::error::HideAndSeekError;

/// Our data directly after `media_end`, and the offset where it stops.
fn find(bytes: &[u8], media_end: usize) -> Option<(Vec<u8>, usize)> {
    let (len, rest) = bytes.get(media_end..)?.split_first_chunk::<4>()?;
    let len = u32::from_be_bytes(*len) as usize;
    let blob = validated(rest.get(..len)?.to_vec())?;
    Some((blob, media_end + 4 + len))
}

pub fn extract(bytes: &[u8], media_end: usize) -> Result<Vec<u8>, HideAndSeekError> {
    find(bytes, media_end)
        .map(|(blob, _)| blob)
        .ok_or(HideAndSeekError::NoDataFound)
}

/// Offset just past our data, or `media_end` if there is none.
pub fn container_end(bytes: &[u8], media_end: usize) -> usize {
    find(bytes, media_end).map_or(media_end, |(_, end)| end)
}

pub fn embed(bytes: &[u8], media_end: usize, blob: &[u8]) -> Result<Vec<u8>, HideAndSeekError> {
    let len = u32::try_from(blob.len())
        .map_err(|_| HideAndSeekError::TooLarge("the limit is 4 GiB".into()))?;
    let rest = &bytes[container_end(bytes, media_end)..];
    let mut out = Vec::with_capacity(media_end + 4 + blob.len() + rest.len());
    out.extend_from_slice(&bytes[..media_end]);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(blob);
    out.extend_from_slice(rest);
    Ok(out)
}
