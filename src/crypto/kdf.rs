use argon2::Argon2;
use argon2::password_hash::SaltString;
use rand::rngs::OsRng;

use crate::error::HideAndSeekError;

/// Derive a 32-byte key from a password and salt using Argon2id.
pub fn derive_key(password: &[u8], salt: &[u8]) -> Result<[u8; 32], HideAndSeekError> {
    let argon2 = Argon2::default(); // Argon2id v19
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(password, salt, &mut key)
        .map_err(|e| HideAndSeekError::CryptoError(format!("key derivation failed: {}", e)))?;
    Ok(key)
}

/// Generate a random 16-byte salt.
pub fn generate_salt() -> Vec<u8> {
    let salt = SaltString::generate(&mut OsRng);
    // SaltString is base64, we just need raw bytes for our purposes
    let bytes = salt.as_str().as_bytes();
    // Take first 16 bytes as our salt
    bytes[..16].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_key_deterministic() {
        let password = b"testpassword";
        let salt = b"0123456789abcdef";
        let key1 = derive_key(password, salt).unwrap();
        let key2 = derive_key(password, salt).unwrap();
        assert_eq!(key1, key2);
    }

    #[test]
    fn different_passwords_different_keys() {
        let salt = b"0123456789abcdef";
        let key1 = derive_key(b"password1", salt).unwrap();
        let key2 = derive_key(b"password2", salt).unwrap();
        assert_ne!(key1, key2);
    }
}
