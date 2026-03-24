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

    if let Some(algo) = encryption {
        let pw = password.ok_or(HideAndSeekError::PasswordRequired)?;
        salt = crypto::kdf::generate_salt();
        let key = crypto::kdf::derive_key(pw.as_bytes(), &salt)?;
        nonce = crypto::cipher::generate_nonce(algo);
        processed = crypto::cipher::encrypt(algo, &key, &nonce, &processed)?;
        encryption_algo = algo.to_u8();
    }

    // Step 3: Build header
    let header = Header {
        compressed: do_compress,
        encrypted: encryption.is_some(),
        is_file,
        encryption_algo,
        filename: filename.to_string(),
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

/// Recover a payload from an extracted blob: parse header, optionally decrypt,
/// optionally decompress. Returns (header, original_data).
pub fn recover_payload(
    blob: &[u8],
    password: Option<&str>,
) -> Result<(Header, Vec<u8>), HideAndSeekError> {
    // Step 1: Parse header
    let (header, header_size) = Header::from_bytes(blob)?;

    // Step 2: Extract payload bytes
    let payload_end = header_size + header.payload_size as usize;
    if blob.len() < payload_end {
        return Err(HideAndSeekError::InvalidHeader(
            "blob shorter than declared payload size".into(),
        ));
    }
    let mut data = blob[header_size..payload_end].to_vec();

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
    }

    // Step 4: Decompress if needed
    if header.compressed {
        data = compress::decompress(&data)?;
    }

    Ok((header, data))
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
}
