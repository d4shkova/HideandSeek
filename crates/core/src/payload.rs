use zeroize::Zeroizing;

use crate::compress;
use crate::crypto::{cipher, kdf, EncryptionAlgorithm};
use crate::error::HideAndSeekError;
use crate::header::{Encryption, Header, VERSION_1, VERSION_2};

/// Every supported cipher appends a 16-byte authentication tag.
const TAG_SIZE: usize = 16;

/// What to hide.
pub struct Secret<'a> {
    pub data: &'a [u8],
    /// `Some(name)` for a file, `None` for a text message.
    pub filename: Option<&'a str>,
}

/// How to protect it.
#[derive(Default)]
pub struct Protection<'a> {
    pub encryption: Option<(EncryptionAlgorithm, &'a str)>,
    pub compress: bool,
}

/// A hidden item located in a blob but not yet decrypted.
#[derive(Debug, Clone)]
pub struct Entry<'a> {
    pub header: Header,
    header_bytes: &'a [u8],
    body: &'a [u8],
}

/// A recovered payload. The data is wiped from memory on drop.
pub struct Recovered {
    pub is_file: bool,
    /// As stored in the file. Untrusted: pass through `fsutil::safe_filename`
    /// before using it as a path.
    pub filename: String,
    pub data: Zeroizing<Vec<u8>>,
}

/// Build a payload entry: compress, encrypt, then prepend the header.
pub fn seal(secret: &Secret, protection: &Protection) -> Result<Vec<u8>, HideAndSeekError> {
    let mut data = Zeroizing::new(if protection.compress {
        compress::compress(secret.data)?
    } else {
        secret.data.to_vec()
    });
    let filename = secret.filename.unwrap_or("");

    let mut header = Header {
        version: VERSION_1,
        compressed: protection.compress,
        is_file: secret.filename.is_some(),
        filename: filename.to_string(),
        payload_size: data.len() as u64,
        encryption: None,
    };

    if let Some((algorithm, password)) = protection.encryption {
        if password.is_empty() {
            return Err(HideAndSeekError::PasswordRequired);
        }
        let name_len = u16::try_from(filename.len())
            .map_err(|_| HideAndSeekError::InvalidHeader("filename too long".into()))?;

        // The filename goes inside the ciphertext so the header does not leak it.
        let mut plain = Zeroizing::new(Vec::with_capacity(2 + filename.len() + data.len()));
        plain.extend_from_slice(&name_len.to_be_bytes());
        plain.extend_from_slice(filename.as_bytes());
        plain.extend_from_slice(&data);

        let nonce = cipher::generate_nonce(algorithm);
        let salt = kdf::generate_salt();
        let key = kdf::derive_key(password.as_bytes(), &salt, VERSION_2)?;

        header.version = VERSION_2;
        header.filename = String::new();
        header.payload_size = (plain.len() + TAG_SIZE) as u64;
        header.encryption = Some(Encryption {
            algorithm,
            nonce: nonce.clone(),
            salt,
        });
        data = Zeroizing::new(cipher::encrypt(
            algorithm,
            &key,
            &nonce,
            &plain,
            &header.to_bytes()?,
        )?);
    }

    let mut blob = header.to_bytes()?;
    blob.extend_from_slice(&data);
    Ok(blob)
}

/// Locate every payload in a blob without decrypting anything.
pub fn list(blob: &[u8]) -> Vec<Entry<'_>> {
    let mut entries = Vec::new();
    let mut rest = blob;
    while let Ok((header, header_size)) = Header::from_bytes(rest) {
        // The size is untrusted, so the arithmetic must not wrap.
        let Some(end) = usize::try_from(header.payload_size)
            .ok()
            .and_then(|n| n.checked_add(header_size))
            .filter(|&end| end <= rest.len())
        else {
            break;
        };
        entries.push(Entry {
            header,
            header_bytes: &rest[..header_size],
            body: &rest[header_size..end],
        });
        rest = &rest[end..];
    }
    entries
}

/// Length of the leading part of `blob` that is well-formed payload entries.
pub fn valid_len(blob: &[u8]) -> usize {
    list(blob)
        .iter()
        .map(|e| e.header_bytes.len() + e.body.len())
        .sum()
}

impl Entry<'_> {
    pub fn is_encrypted(&self) -> bool {
        self.header.encryption.is_some()
    }

    pub fn open(&self, password: Option<&str>) -> Result<Recovered, HideAndSeekError> {
        let mut filename = self.header.filename.clone();
        let mut data;

        if let Some(enc) = &self.header.encryption {
            let password = password
                .filter(|p| !p.is_empty())
                .ok_or(HideAndSeekError::PasswordRequired)?;
            let version = self.header.version;
            let key = kdf::derive_key(password.as_bytes(), &enc.salt, version)?;
            let aad = if version >= VERSION_2 {
                self.header_bytes
            } else {
                &[]
            };
            let plain = Zeroizing::new(cipher::decrypt(
                enc.algorithm,
                &key,
                &enc.nonce,
                self.body,
                aad,
            )?);

            let damaged = || HideAndSeekError::InvalidHeader("damaged encrypted filename".into());
            let (len, rest) = plain.split_first_chunk::<2>().ok_or_else(damaged)?;
            let len = u16::from_be_bytes(*len) as usize;
            let (name, body) = rest.split_at_checked(len).ok_or_else(damaged)?;
            filename = String::from_utf8_lossy(name).into_owned();
            data = Zeroizing::new(body.to_vec());
        } else {
            data = Zeroizing::new(self.body.to_vec());
        }

        if self.header.compressed {
            data = Zeroizing::new(compress::decompress(&data)?);
        }
        Ok(Recovered {
            is_file: self.header.is_file,
            filename,
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XCHACHA: EncryptionAlgorithm = EncryptionAlgorithm::XChaCha20Poly1305;

    fn text(data: &[u8]) -> Secret<'_> {
        Secret {
            data,
            filename: None,
        }
    }

    #[test]
    fn round_trips_every_combination() {
        let algos = [
            None,
            Some(EncryptionAlgorithm::Aes256Gcm),
            Some(EncryptionAlgorithm::ChaCha20Poly1305),
            Some(XCHACHA),
        ];
        for algo in algos {
            for compress in [false, true] {
                let secret = Secret {
                    data: b"file contents file contents",
                    filename: Some("doc.pdf"),
                };
                let protection = Protection {
                    encryption: algo.map(|a| (a, "pw")),
                    compress,
                };
                let blob = seal(&secret, &protection).unwrap();
                let entries = list(&blob);
                assert_eq!(valid_len(&blob), blob.len());
                let out = entries[0].open(Some("pw")).unwrap();
                assert!(out.is_file);
                assert_eq!(out.filename, "doc.pdf");
                assert_eq!(*out.data, secret.data);
                if algo.is_some() {
                    assert!(!blob.windows(7).any(|w| w == b"doc.pdf"));
                }
            }
        }
    }

    #[test]
    fn wrong_or_missing_password_fails() {
        let protection = Protection {
            encryption: Some((XCHACHA, "right")),
            compress: false,
        };
        let blob = seal(&text(b"secret"), &protection).unwrap();
        let entry = &list(&blob)[0];
        assert!(matches!(
            entry.open(Some("wrong")),
            Err(HideAndSeekError::DecryptFailed)
        ));
        assert!(matches!(
            entry.open(None),
            Err(HideAndSeekError::PasswordRequired)
        ));
        let empty = Protection {
            encryption: Some((XCHACHA, "")),
            compress: false,
        };
        assert!(seal(&text(b"x"), &empty).is_err());
    }

    #[test]
    fn tampered_header_flags_are_detected() {
        let protection = Protection {
            encryption: Some((XCHACHA, "pw")),
            compress: false,
        };
        let mut blob = seal(&text(b"secret"), &protection).unwrap();
        blob[5] ^= 0b100; // flip text -> file
        assert!(list(&blob)[0].open(Some("pw")).is_err());
    }

    #[test]
    fn huge_declared_size_neither_panics_nor_loops() {
        // header_size + size wraps to exactly 0 for some values, which used to loop forever.
        for back in 0..64 {
            let header = Header {
                version: VERSION_1,
                compressed: false,
                is_file: false,
                filename: String::new(),
                payload_size: u64::MAX - back,
                encryption: None,
            };
            assert!(list(&header.to_bytes().unwrap()).is_empty());
        }
    }

    #[test]
    fn multiple_payloads_with_trailing_junk() {
        let mut blob = seal(&text(b"one"), &Protection::default()).unwrap();
        blob.extend(seal(&text(b"two"), &Protection::default()).unwrap());
        let good = blob.len();
        blob.extend_from_slice(b"junk");
        assert_eq!(list(&blob).len(), 2);
        assert_eq!(valid_len(&blob), good);
        assert_eq!(*list(&blob)[1].open(None).unwrap().data, b"two");
    }
}
