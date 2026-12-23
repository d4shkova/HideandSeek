use aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
use aes_gcm::Aes256Gcm;
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};
use rand::RngCore;

use super::EncryptionAlgorithm;
use crate::error::HideAndSeekError;

pub fn generate_nonce(algo: EncryptionAlgorithm) -> Vec<u8> {
    let mut nonce = vec![0u8; algo.nonce_size()];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Encrypt `plaintext`. `aad` is not encrypted but is authenticated, so
/// decryption fails if it was altered.
pub fn encrypt(
    algo: EncryptionAlgorithm,
    key: &[u8; 32],
    nonce: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, HideAndSeekError> {
    let msg = Payload {
        msg: plaintext,
        aad,
    };
    run(algo, key, nonce, msg, true)
        .ok_or_else(|| HideAndSeekError::CryptoError("encryption failed".into()))
}

pub fn decrypt(
    algo: EncryptionAlgorithm,
    key: &[u8; 32],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, HideAndSeekError> {
    let msg = Payload {
        msg: ciphertext,
        aad,
    };
    run(algo, key, nonce, msg, false).ok_or(HideAndSeekError::DecryptFailed)
}

fn run(
    algo: EncryptionAlgorithm,
    key: &[u8; 32],
    nonce: &[u8],
    msg: Payload,
    encrypting: bool,
) -> Option<Vec<u8>> {
    match algo {
        EncryptionAlgorithm::Aes256Gcm => apply::<Aes256Gcm>(key, nonce, msg, encrypting),
        EncryptionAlgorithm::ChaCha20Poly1305 => {
            apply::<ChaCha20Poly1305>(key, nonce, msg, encrypting)
        }
        EncryptionAlgorithm::XChaCha20Poly1305 => {
            apply::<XChaCha20Poly1305>(key, nonce, msg, encrypting)
        }
    }
}

fn apply<C: Aead + KeyInit>(
    key: &[u8; 32],
    nonce: &[u8],
    msg: Payload,
    encrypting: bool,
) -> Option<Vec<u8>> {
    let cipher = C::new_from_slice(key).ok()?;
    // The nonce can come from an untrusted file; `from_slice` panics on a bad length.
    if nonce.len() != Nonce::<C>::default().len() {
        return None;
    }
    let nonce = Nonce::<C>::from_slice(nonce);
    if encrypting {
        cipher.encrypt(nonce, msg).ok()
    } else {
        cipher.decrypt(nonce, msg).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [EncryptionAlgorithm; 3] = [
        EncryptionAlgorithm::Aes256Gcm,
        EncryptionAlgorithm::ChaCha20Poly1305,
        EncryptionAlgorithm::XChaCha20Poly1305,
    ];

    #[test]
    fn round_trip_and_tampering() {
        for algo in ALL {
            let key = [0x42u8; 32];
            let nonce = generate_nonce(algo);
            let ct = encrypt(algo, &key, &nonce, b"secret", b"header").unwrap();
            assert_eq!(
                decrypt(algo, &key, &nonce, &ct, b"header").unwrap(),
                b"secret"
            );
            assert!(decrypt(algo, &[0x43; 32], &nonce, &ct, b"header").is_err());
            assert!(decrypt(algo, &key, &nonce, &ct, b"HEADER").is_err());
        }
    }

    #[test]
    fn wrong_nonce_length_is_an_error_not_a_panic() {
        for algo in ALL {
            assert!(decrypt(algo, &[0; 32], &[1, 2, 3], &[0; 32], b"").is_err());
        }
    }
}
