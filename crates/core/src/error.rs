use thiserror::Error;

#[derive(Error, Debug)]
pub enum HideAndSeekError {
    #[error("Unsupported file format: {0}")]
    UnsupportedFormat(String),

    #[error("Payload too large: need {required} bytes but carrier can hold {available} bytes")]
    CapacityExceeded { required: usize, available: usize },

    #[error("Payload too large: {0}")]
    TooLarge(String),

    #[error("Invalid or missing header: {0}")]
    InvalidHeader(String),

    #[error("Encryption error: {0}")]
    CryptoError(String),

    #[error("Could not decrypt: wrong password, or the hidden data is damaged")]
    DecryptFailed,

    #[error("No hidden data found in this file")]
    NoDataFound,

    #[error("There is no payload #{index}; this file contains {total}")]
    NoSuchPayload { index: usize, total: usize },

    #[error("A password is required")]
    PasswordRequired,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Image processing error: {0}")]
    Image(#[from] image::ImageError),
}
