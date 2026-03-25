use crate::compress;
use crate::crypto::{self, EncryptionAlgorithm};
use crate::error::HideAndSeekError;
use crate::header::Header;

/// Prepare a payload for embedding: optionally compress, optionally encrypt,
/// then prepend the metadata header. Returns the final blob to embed.
pub fn prepare_payload(
    data: &[u8],
    is_file: bool,
    filename: &str,
    encryption: Option<EncryptionAlgorithm>,
    password: Option<&str>,
    do_compress: bool,
) -> Result<Vec<u8>, HideAndSeekError> {
    let mut processed = data.to_vec();

    // Step 1: Compress if requested
    if do_compress {
        processed = compress::compress(&processed)?;
    }

    // Step 2: Encrypt if requested
    let mut nonce = Vec::new();
    let mut salt = Vec::new();
    let mut encryption_algo: u8 = 0;
    // When encrypting, the filename is included inside the encrypted blob
    // so it is not exposed in the plaintext header.
    let header_filename;

    if let Some(algo) = encryption {
        let pw = password.ok_or(HideAndSeekError::PasswordRequired)?;

        // Prepend the filename (length-prefixed) to the data before encrypting
        let fname_bytes = filename.as_bytes();
        let mut with_name =
            Vec::with_capacity(2 + fname_bytes.len() + processed.len());
        with_name.extend_from_slice(&(fname_bytes.len() as u16).to_be_bytes());
        with_name.extend_from_slice(fname_bytes);
        with_name.extend_from_slice(&processed);
        processed = with_name;

        salt = crypto::kdf::generate_salt();
        let key = crypto::kdf::derive_key(pw.as_bytes(), &salt)?;
        nonce = crypto::cipher::generate_nonce(algo);
        processed = crypto::cipher::encrypt(algo, &key, &nonce, &processed)?;
        encryption_algo = algo.to_u8();
        header_filename = String::new(); // filename is hidden inside encrypted data
    } else {
        header_filename = filename.to_string();
    }

    // Step 3: Build header
    let header = Header {
        compressed: do_compress,
        encrypted: encryption.is_some(),
        is_file,
        encryption_algo,
        filename: header_filename,
        payload_size: processed.len() as u64,
        nonce,
        salt,
    };

    // Step 4: Serialize header + payload
    let header_bytes = header.to_bytes();
    let mut blob = Vec::with_capacity(header_bytes.len() + processed.len());
    blob.extend_from_slice(&header_bytes);
    blob.extend_from_slice(&processed);

    Ok(blob)
}

/// Recover a single payload from an extracted blob: parse header, optionally
/// decrypt, optionally decompress. Returns (header, original_data).
#[cfg_attr(not(test), allow(dead_code))]
pub fn recover_payload(
    blob: &[u8],
    password: Option<&str>,
) -> Result<(Header, Vec<u8>), HideAndSeekError> {
    let (header, data, _) = recover_payload_at(blob, 0, password)?;
    Ok((header, data))
}

/// Recover a single payload starting at `offset` within the blob.
/// Returns (header, decrypted_data, bytes_consumed) so callers can iterate.
fn recover_payload_at(
    blob: &[u8],
    offset: usize,
    password: Option<&str>,
) -> Result<(Header, Vec<u8>, usize), HideAndSeekError> {
    let slice = &blob[offset..];

    // Step 1: Parse header
    let (mut header, header_size) = Header::from_bytes(slice)?;

    // Step 2: Extract payload bytes
    let payload_end = header_size + header.payload_size as usize;
    if slice.len() < payload_end {
        return Err(HideAndSeekError::InvalidHeader(
            "blob shorter than declared payload size".into(),
        ));
    }
    let mut data = slice[header_size..payload_end].to_vec();

    // Step 3: Decrypt if needed
    if header.encrypted {
        let algo = EncryptionAlgorithm::from_u8(header.encryption_algo).ok_or_else(|| {
            HideAndSeekError::CryptoError(format!(
                "unknown encryption algorithm: {}",
                header.encryption_algo
            ))
        })?;
        let pw = password.ok_or(HideAndSeekError::PasswordRequired)?;
        let key = crypto::kdf::derive_key(pw.as_bytes(), &header.salt)?;
        data = crypto::cipher::decrypt(algo, &key, &header.nonce, &data)?;

        // The filename is stored inside the encrypted blob (length-prefixed).
        // Extract it and restore it onto the header.
        if data.len() >= 2 {
            let fname_len =
                u16::from_be_bytes([data[0], data[1]]) as usize;
            if data.len() >= 2 + fname_len {
                let fname = String::from_utf8(data[2..2 + fname_len].to_vec())
                    .unwrap_or_default();
                header.filename = fname;
                data = data[2 + fname_len..].to_vec();
            }
        }
    }

    // Step 4: Decompress if needed
    if header.compressed {
        data = compress::decompress(&data)?;
    }

    Ok((header, data, payload_end))
}

/// Parse all payload headers from a blob without decrypting.
/// Returns a list of (header, offset, raw_entry_size) for each entry.
pub fn list_payloads(blob: &[u8]) -> Vec<(Header, usize, usize)> {
    let mut results = Vec::new();
    let mut offset = 0;

    while offset < blob.len() {
        match Header::from_bytes(&blob[offset..]) {
            Ok((header, header_size)) => {
                let entry_size = header_size + header.payload_size as usize;
                if offset + entry_size > blob.len() {
                    break;
                }
                results.push((header, offset, entry_size));
                offset += entry_size;
            }
            Err(_) => break,
        }
    }

    results
}

/// Recover all payloads from a blob. Each encrypted payload needs a password.
/// Returns a list of (header, decrypted_data).
pub fn recover_all_payloads(
    blob: &[u8],
    password: Option<&str>,
) -> Result<Vec<(Header, Vec<u8>)>, HideAndSeekError> {
    let mut results = Vec::new();
    let mut offset = 0;

    while offset < blob.len() {
        // Peek at the header to see if this entry needs a password
        match Header::from_bytes(&blob[offset..]) {
            Ok(_) => {}
            Err(_) => break,
        }

        let (header, data, consumed) = recover_payload_at(blob, offset, password)?;
        results.push((header, data));
        offset += consumed;
    }

    if results.is_empty() {
        return Err(HideAndSeekError::NoDataFound);
    }

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_plain_text() {
        let data = b"Hello, world!";
        let blob = prepare_payload(data, false, "", None, None, false).unwrap();
        let (header, recovered) = recover_payload(&blob, None).unwrap();
        assert!(!header.is_file);
        assert!(!header.compressed);
        assert!(!header.encrypted);
        assert_eq!(recovered, data);
    }

    #[test]
    fn round_trip_compressed() {
        let data = b"Hello, world! This is a longer string for better compression ratio.";
        let blob = prepare_payload(data, false, "", None, None, true).unwrap();
        let (header, recovered) = recover_payload(&blob, None).unwrap();
        assert!(header.compressed);
        assert_eq!(recovered, data);
    }

    #[test]
    fn round_trip_encrypted_aes() {
        let data = b"secret data";
        let blob = prepare_payload(
            data,
            true,
            "test.txt",
            Some(EncryptionAlgorithm::Aes256Gcm),
            Some("password123"),
            false,
        )
        .unwrap();
        let (header, recovered) = recover_payload(&blob, Some("password123")).unwrap();
        assert!(header.encrypted);
        assert!(header.is_file);
        assert_eq!(header.filename, "test.txt");
        assert_eq!(recovered, data);
    }

    #[test]
    fn round_trip_compressed_and_encrypted() {
        let data = b"compress then encrypt this data for maximum security";
        let blob = prepare_payload(
            data,
            false,
            "",
            Some(EncryptionAlgorithm::XChaCha20Poly1305),
            Some("strongpass"),
            true,
        )
        .unwrap();
        let (header, recovered) = recover_payload(&blob, Some("strongpass")).unwrap();
        assert!(header.compressed);
        assert!(header.encrypted);
        assert_eq!(recovered, data);
    }

    #[test]
    fn wrong_password_fails() {
        let data = b"secret";
        let blob = prepare_payload(
            data,
            false,
            "",
            Some(EncryptionAlgorithm::ChaCha20Poly1305),
            Some("correct"),
            false,
        )
        .unwrap();
        let result = recover_payload(&blob, Some("wrong"));
        assert!(result.is_err());
    }

    #[test]
    fn multi_payload_round_trip() {
        // Create two payloads and concatenate them
        let entry1 = prepare_payload(b"first message", false, "", None, None, false).unwrap();
        let entry2 =
            prepare_payload(b"file data", true, "photo.png", None, None, false).unwrap();

        let mut blob = entry1;
        blob.extend_from_slice(&entry2);

        // List should find both
        let listed = list_payloads(&blob);
        assert_eq!(listed.len(), 2);
        assert!(!listed[0].0.is_file);
        assert!(listed[1].0.is_file);
        assert_eq!(listed[1].0.filename, "photo.png");

        // Recover all
        let recovered = recover_all_payloads(&blob, None).unwrap();
        assert_eq!(recovered.len(), 2);
        assert_eq!(recovered[0].1, b"first message");
        assert_eq!(recovered[1].1, b"file data");
    }
}
