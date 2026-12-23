use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use zeroize::Zeroizing;

use crate::error::HideAndSeekError;

/// Derive a 32-byte key from a password with Argon2id.
///
/// The cost is fixed per payload format version rather than stored in the file,
/// so a crafted file cannot demand an absurd amount of memory.
pub fn derive_key(
    password: &[u8],
    salt: &[u8],
    format_version: u8,
) -> Result<Zeroizing<[u8; 32]>, HideAndSeekError> {
    let params = if format_version <= 1 {
        Params::default() // 19 MiB, 2 passes: what version 1 payloads were made with
    } else {
        Params::new(64 * 1024, 3, 1, None).map_err(kdf_error)?
    };
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, key.as_mut())
        .map_err(kdf_error)?;
    Ok(key)
}

fn kdf_error(e: argon2::Error) -> HideAndSeekError {
    HideAndSeekError::CryptoError(format!("key derivation failed: {e}"))
}

/// Generate a random 16-byte salt.
pub fn generate_salt() -> Vec<u8> {
    let mut salt = vec![0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    salt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_depends_on_password_salt_and_version() {
        let salt = b"0123456789abcdef";
        let key = derive_key(b"password", salt, 1).unwrap();
        assert_eq!(*key, *derive_key(b"password", salt, 1).unwrap());
        assert_ne!(*key, *derive_key(b"password2", salt, 1).unwrap());
        assert_ne!(
            *key,
            *derive_key(b"password", b"fedcba9876543210", 1).unwrap()
        );
        assert_ne!(*key, *derive_key(b"password", salt, 2).unwrap());
    }
}
