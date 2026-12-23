use crate::crypto::EncryptionAlgorithm;
use crate::error::HideAndSeekError;

const MAGIC: &[u8; 4] = b"HSEK";

/// Unencrypted payloads, and encrypted ones made before 0.2.
pub const VERSION_1: u8 = 1;
/// Encrypted payloads: stronger key derivation, and the header is authenticated.
pub const VERSION_2: u8 = 2;

const FLAG_COMPRESSED: u8 = 0b0000_0001;
const FLAG_ENCRYPTED: u8 = 0b0000_0010;
const FLAG_FILE_PAYLOAD: u8 = 0b0000_0100;

#[derive(Debug, Clone)]
pub struct Encryption {
    pub algorithm: EncryptionAlgorithm,
    pub nonce: Vec<u8>,
    pub salt: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Header {
    pub version: u8,
    pub compressed: bool,
    pub is_file: bool,
    /// Empty for encrypted payloads, whose filename is inside the ciphertext.
    pub filename: String,
    pub payload_size: u64,
    pub encryption: Option<Encryption>,
}

/// Bounds-checked reader over untrusted bytes.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize, what: &str) -> Result<&'a [u8], HideAndSeekError> {
        let bytes = self
            .pos
            .checked_add(n)
            .and_then(|end| self.data.get(self.pos..end))
            .ok_or_else(|| HideAndSeekError::InvalidHeader(format!("truncated {what}")))?;
        self.pos += n;
        Ok(bytes)
    }

    fn u8(&mut self, what: &str) -> Result<u8, HideAndSeekError> {
        Ok(self.take(1, what)?[0])
    }
}

impl Header {
    pub fn to_bytes(&self) -> Result<Vec<u8>, HideAndSeekError> {
        let name_len = u16::try_from(self.filename.len())
            .map_err(|_| HideAndSeekError::InvalidHeader("filename too long".into()))?;

        let mut flags = 0;
        if self.compressed {
            flags |= FLAG_COMPRESSED;
        }
        if self.encryption.is_some() {
            flags |= FLAG_ENCRYPTED;
        }
        if self.is_file {
            flags |= FLAG_FILE_PAYLOAD;
        }

        let mut buf = Vec::new();
        buf.extend_from_slice(MAGIC);
        buf.push(self.version);
        buf.push(flags);
        buf.push(self.encryption.as_ref().map_or(0, |e| e.algorithm.to_u8()));
        buf.extend_from_slice(&name_len.to_be_bytes());
        buf.extend_from_slice(self.filename.as_bytes());
        buf.extend_from_slice(&self.payload_size.to_be_bytes());
        if let Some(enc) = &self.encryption {
            buf.push(enc.nonce.len() as u8);
            buf.extend_from_slice(&enc.nonce);
            buf.push(enc.salt.len() as u8);
            buf.extend_from_slice(&enc.salt);
        }
        Ok(buf)
    }

    /// Parse a header, returning it and its length in bytes.
    pub fn from_bytes(data: &[u8]) -> Result<(Header, usize), HideAndSeekError> {
        let bad = |why: &str| HideAndSeekError::InvalidHeader(why.into());
        let mut r = Reader { data, pos: 0 };

        if r.take(4, "magic")? != MAGIC {
            return Err(bad("magic bytes mismatch"));
        }
        let version = r.u8("version")?;
        if !(VERSION_1..=VERSION_2).contains(&version) {
            return Err(HideAndSeekError::InvalidHeader(format!(
                "unsupported version {version}"
            )));
        }
        let flags = r.u8("flags")?;
        let algorithm = r.u8("encryption algorithm")?;
        let name_len = r.take(2, "filename length")?;
        let name_len = u16::from_be_bytes([name_len[0], name_len[1]]) as usize;
        let filename = std::str::from_utf8(r.take(name_len, "filename")?)
            .map_err(|_| bad("invalid UTF-8 filename"))?
            .to_string();
        let size = r.take(8, "payload size")?;
        let payload_size = u64::from_be_bytes(size.try_into().expect("eight bytes"));

        let encryption = if flags & FLAG_ENCRYPTED != 0 {
            let algorithm = EncryptionAlgorithm::from_u8(algorithm)
                .ok_or_else(|| bad("unknown encryption algorithm"))?;
            let n = r.u8("nonce length")? as usize;
            let nonce = r.take(n, "nonce")?.to_vec();
            let n = r.u8("salt length")? as usize;
            let salt = r.take(n, "salt")?.to_vec();
            if nonce.len() != algorithm.nonce_size() {
                return Err(bad("wrong nonce length"));
            }
            Some(Encryption {
                algorithm,
                nonce,
                salt,
            })
        } else {
            None
        };

        Ok((
            Header {
                version,
                compressed: flags & FLAG_COMPRESSED != 0,
                is_file: flags & FLAG_FILE_PAYLOAD != 0,
                filename,
                payload_size,
                encryption,
            },
            r.pos,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Header {
        Header {
            version: VERSION_2,
            compressed: true,
            is_file: true,
            filename: "secret.pdf".into(),
            payload_size: 1024,
            encryption: Some(Encryption {
                algorithm: EncryptionAlgorithm::Aes256Gcm,
                nonce: vec![7; 12],
                salt: vec![0xAA; 16],
            }),
        }
    }

    #[test]
    fn round_trip() {
        let bytes = sample().to_bytes().unwrap();
        let (h, size) = Header::from_bytes(&bytes).unwrap();
        assert_eq!(size, bytes.len());
        assert!(h.compressed && h.is_file);
        assert_eq!(h.filename, "secret.pdf");
        assert_eq!(h.payload_size, 1024);
        assert_eq!(h.encryption.unwrap().salt, vec![0xAA; 16]);
    }

    #[test]
    fn every_truncation_is_an_error() {
        let bytes = sample().to_bytes().unwrap();
        for n in 0..bytes.len() {
            assert!(Header::from_bytes(&bytes[..n]).is_err());
        }
    }

    #[test]
    fn rejects_bad_nonce_length_and_long_filename() {
        let mut h = sample();
        h.encryption.as_mut().unwrap().nonce = vec![1, 2, 3];
        assert!(Header::from_bytes(&h.to_bytes().unwrap()).is_err());
        h.filename = "x".repeat(70_000);
        assert!(h.to_bytes().is_err());
    }
}
