use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use std::io::{Cursor, Read, Write};

use crate::error::HideAndSeekError;

const MAGIC: &[u8; 4] = b"HSEK";
const VERSION: u8 = 1;

// Flag bits
const FLAG_COMPRESSED: u8 = 0b0000_0001;
const FLAG_ENCRYPTED: u8 = 0b0000_0010;
const FLAG_FILE_PAYLOAD: u8 = 0b0000_0100;

#[derive(Debug, Clone)]
pub struct Header {
    pub compressed: bool,
    pub encrypted: bool,
    pub is_file: bool,
    pub encryption_algo: u8, // 0=none, 1=AES-256-GCM, 2=ChaCha20, 3=XChaCha20
    pub filename: String,
    pub payload_size: u64,
    pub nonce: Vec<u8>,
    pub salt: Vec<u8>,
}

impl Header {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.write_all(MAGIC).unwrap();
        buf.write_u8(VERSION).unwrap();

        let mut flags: u8 = 0;
        if self.compressed {
            flags |= FLAG_COMPRESSED;
        }
        if self.encrypted {
            flags |= FLAG_ENCRYPTED;
        }
        if self.is_file {
            flags |= FLAG_FILE_PAYLOAD;
        }
        buf.write_u8(flags).unwrap();
        buf.write_u8(self.encryption_algo).unwrap();

        let fname_bytes = self.filename.as_bytes();
        buf.write_u16::<BigEndian>(fname_bytes.len() as u16)
            .unwrap();
        buf.write_all(fname_bytes).unwrap();

        buf.write_u64::<BigEndian>(self.payload_size).unwrap();

        if self.encrypted {
            buf.write_u8(self.nonce.len() as u8).unwrap();
            buf.write_all(&self.nonce).unwrap();
            buf.write_u8(self.salt.len() as u8).unwrap();
            buf.write_all(&self.salt).unwrap();
        }

        buf
    }

    pub fn from_bytes(data: &[u8]) -> Result<(Header, usize), HideAndSeekError> {
        let mut cursor = Cursor::new(data);

        let mut magic = [0u8; 4];
        cursor
            .read_exact(&mut magic)
            .map_err(|_| HideAndSeekError::InvalidHeader("too short for magic".into()))?;
        if &magic != MAGIC {
            return Err(HideAndSeekError::InvalidHeader(
                "magic bytes mismatch".into(),
            ));
        }

        let version = cursor
            .read_u8()
            .map_err(|_| HideAndSeekError::InvalidHeader("missing version".into()))?;
        if version != VERSION {
            return Err(HideAndSeekError::InvalidHeader(format!(
                "unsupported version {}",
                version
            )));
        }

        let flags = cursor
            .read_u8()
            .map_err(|_| HideAndSeekError::InvalidHeader("missing flags".into()))?;
        let compressed = flags & FLAG_COMPRESSED != 0;
        let encrypted = flags & FLAG_ENCRYPTED != 0;
        let is_file = flags & FLAG_FILE_PAYLOAD != 0;

        let encryption_algo = cursor
            .read_u8()
            .map_err(|_| HideAndSeekError::InvalidHeader("missing encryption algo".into()))?;

        let fname_len = cursor
            .read_u16::<BigEndian>()
            .map_err(|_| HideAndSeekError::InvalidHeader("missing filename length".into()))?
            as usize;
        let mut fname_buf = vec![0u8; fname_len];
        cursor
            .read_exact(&mut fname_buf)
            .map_err(|_| HideAndSeekError::InvalidHeader("truncated filename".into()))?;
        let filename = String::from_utf8(fname_buf)
            .map_err(|_| HideAndSeekError::InvalidHeader("invalid UTF-8 filename".into()))?;

        let payload_size = cursor
            .read_u64::<BigEndian>()
            .map_err(|_| HideAndSeekError::InvalidHeader("missing payload size".into()))?;

        let mut nonce = Vec::new();
        let mut salt = Vec::new();

        if encrypted {
            let nonce_len = cursor
                .read_u8()
                .map_err(|_| HideAndSeekError::InvalidHeader("missing nonce length".into()))?
                as usize;
            nonce.resize(nonce_len, 0);
            cursor
                .read_exact(&mut nonce)
                .map_err(|_| HideAndSeekError::InvalidHeader("truncated nonce".into()))?;

            let salt_len = cursor
                .read_u8()
                .map_err(|_| HideAndSeekError::InvalidHeader("missing salt length".into()))?
                as usize;
            salt.resize(salt_len, 0);
            cursor
                .read_exact(&mut salt)
                .map_err(|_| HideAndSeekError::InvalidHeader("truncated salt".into()))?;
        }

        let bytes_read = cursor.position() as usize;

        Ok((
            Header {
                compressed,
                encrypted,
                is_file,
                encryption_algo,
                filename,
                payload_size,
                nonce,
                salt,
            },
            bytes_read,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_unencrypted() {
        let header = Header {
            compressed: true,
            encrypted: false,
            is_file: false,
            encryption_algo: 0,
            filename: String::new(),
            payload_size: 42,
            nonce: vec![],
            salt: vec![],
        };
        let bytes = header.to_bytes();
        let (parsed, size) = Header::from_bytes(&bytes).unwrap();
        assert_eq!(size, bytes.len());
        assert!(parsed.compressed);
        assert!(!parsed.encrypted);
        assert!(!parsed.is_file);
        assert_eq!(parsed.payload_size, 42);
    }

    #[test]
    fn round_trip_encrypted_with_file() {
        let header = Header {
            compressed: false,
            encrypted: true,
            is_file: true,
            encryption_algo: 1,
            filename: "secret.pdf".into(),
            payload_size: 1024,
            nonce: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
            salt: vec![0xAA; 16],
        };
        let bytes = header.to_bytes();
        let (parsed, size) = Header::from_bytes(&bytes).unwrap();
        assert_eq!(size, bytes.len());
        assert!(parsed.encrypted);
        assert!(parsed.is_file);
        assert_eq!(parsed.encryption_algo, 1);
        assert_eq!(parsed.filename, "secret.pdf");
        assert_eq!(parsed.payload_size, 1024);
        assert_eq!(parsed.nonce.len(), 12);
        assert_eq!(parsed.salt.len(), 16);
    }
}
