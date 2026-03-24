use aes_gcm::{Aes256Gcm, KeyInit, Nonce as AesNonce};
use aes_gcm::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce, XChaCha20Poly1305, XNonce};
use rand::RngCore;

use super::EncryptionAlgorithm;
use crate::error::HideAndSeekError;

pub fn generate_nonce(algo: EncryptionAlgorithm) -> Vec<u8> {
    let size = algo.nonce_size();
    let mut nonce = vec![0u8; size];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    nonce
}

pub fn encrypt(
    algo: EncryptionAlgorithm,
    key: &[u8; 32],
    nonce: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, HideAndSeekError> {
    match algo {
        EncryptionAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|e| HideAndSeekError::CryptoError(e.to_string()))?;
            let nonce = AesNonce::from_slice(nonce);
            cipher
                .encrypt(nonce, plaintext)
                .map_err(|e| HideAndSeekError::CryptoError(e.to_string()))
        }
        EncryptionAlgorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| HideAndSeekError::CryptoError(e.to_string()))?;
            let nonce = ChaChaNonce::from_slice(nonce);
            cipher
                .encrypt(nonce, plaintext)
                .map_err(|e| HideAndSeekError::CryptoError(e.to_string()))
        }
        EncryptionAlgorithm::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| HideAndSeekError::CryptoError(e.to_string()))?;
            let nonce = XNonce::from_slice(nonce);
            cipher
                .encrypt(nonce, plaintext)
                .map_err(|e| HideAndSeekError::CryptoError(e.to_string()))
        }
    }
}

pub fn decrypt(
    algo: EncryptionAlgorithm,
    key: &[u8; 32],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, HideAndSeekError> {
    match algo {
        EncryptionAlgorithm::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|e| HideAndSeekError::CryptoError(e.to_string()))?;
            let nonce = AesNonce::from_slice(nonce);
            cipher
                .decrypt(nonce, ciphertext)
                .map_err(|e| HideAndSeekError::CryptoError(e.to_string()))
        }
        EncryptionAlgorithm::ChaCha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| HideAndSeekError::CryptoError(e.to_string()))?;
            let nonce = ChaChaNonce::from_slice(nonce);
            cipher
                .decrypt(nonce, ciphertext)
                .map_err(|e| HideAndSeekError::CryptoError(e.to_string()))
        }
        EncryptionAlgorithm::XChaCha20Poly1305 => {
            let cipher = XChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| HideAndSeekError::CryptoError(e.to_string()))?;
            let nonce = XNonce::from_slice(nonce);
            cipher
                .decrypt(nonce, ciphertext)
                .map_err(|e| HideAndSeekError::CryptoError(e.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256_round_trip() {
        let key = [0x42u8; 32];
        let nonce = generate_nonce(EncryptionAlgorithm::Aes256Gcm);
        let plaintext = b"secret message";
        let ciphertext =
            encrypt(EncryptionAlgorithm::Aes256Gcm, &key, &nonce, plaintext).unwrap();
        let decrypted =
            decrypt(EncryptionAlgorithm::Aes256Gcm, &key, &nonce, &ciphertext).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn chacha20_round_trip() {
        let key = [0x55u8; 32];
        let nonce = generate_nonce(EncryptionAlgorithm::ChaCha20Poly1305);
        let plaintext = b"another secret";
        let ciphertext =
            encrypt(EncryptionAlgorithm::ChaCha20Poly1305, &key, &nonce, plaintext).unwrap();
        let decrypted =
            decrypt(EncryptionAlgorithm::ChaCha20Poly1305, &key, &nonce, &ciphertext).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn xchacha20_round_trip() {
        let key = [0x77u8; 32];
        let nonce = generate_nonce(EncryptionAlgorithm::XChaCha20Poly1305);
        let plaintext = b"extended nonce secret";
        let ciphertext = encrypt(
            EncryptionAlgorithm::XChaCha20Poly1305,
            &key,
            &nonce,
            plaintext,
        )
        .unwrap();
        let decrypted = decrypt(
            EncryptionAlgorithm::XChaCha20Poly1305,
            &key,
            &nonce,
            &ciphertext,
        )
        .unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn wrong_key_fails() {
        let key = [0x42u8; 32];
        let wrong_key = [0x43u8; 32];
        let nonce = generate_nonce(EncryptionAlgorithm::Aes256Gcm);
        let ciphertext =
            encrypt(EncryptionAlgorithm::Aes256Gcm, &key, &nonce, b"secret").unwrap();
        let result = decrypt(EncryptionAlgorithm::Aes256Gcm, &wrong_key, &nonce, &ciphertext);
        assert!(result.is_err());
    }
}
