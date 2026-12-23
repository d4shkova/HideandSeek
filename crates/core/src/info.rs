use crate::error::HideAndSeekError;
use crate::payload::{self, Entry};
use crate::stego::{Carrier, CarrierFormat};

/// Summary of a hidden payload, readable without its password.
pub struct PayloadInfo {
    pub is_file: bool,
    /// Cleaned for display. `None` for text, or when hidden by encryption.
    pub filename: Option<String>,
    pub stored_size: u64,
    pub compressed: bool,
    pub encryption: Option<&'static str>,
}

pub struct Inspection {
    pub format: CarrierFormat,
    pub file_size: usize,
    /// Total bytes the carrier can hold; `None` when it has no practical limit.
    pub capacity: Option<usize>,
    /// Bytes already taken by hidden payloads.
    pub used: usize,
    pub payloads: Vec<PayloadInfo>,
}

pub fn inspect(carrier: &Carrier) -> Result<Inspection, HideAndSeekError> {
    let capacity = carrier.capacity()?;
    let blob = match carrier.extract() {
        Ok(blob) => blob,
        Err(HideAndSeekError::NoDataFound) => Vec::new(),
        Err(e) => return Err(e),
    };
    Ok(Inspection {
        format: carrier.format(),
        file_size: carrier.bytes().len(),
        capacity,
        used: blob.len(),
        payloads: payload::list(&blob).iter().map(describe).collect(),
    })
}

pub fn describe(entry: &Entry) -> PayloadInfo {
    let h = &entry.header;
    PayloadInfo {
        is_file: h.is_file,
        filename: (!h.filename.is_empty()).then(|| crate::fsutil::safe_filename(&h.filename)),
        stored_size: h.payload_size,
        compressed: h.compressed,
        encryption: h.encryption.as_ref().map(|e| e.algorithm.name()),
    }
}
