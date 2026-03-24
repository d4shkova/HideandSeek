use thiserror::Error;

#[derive(Error, Debug)]
pub enum HideAndSeekError {
    #[error("Unsupported file format: {0}")]
    UnsupportedFormat(String),

    #[error("Payload too large: need {required} bytes but carrier can hold {available} bytes")]
    CapacityExceeded { required: usize, available: usize },

    #[error("Invalid or missing header: {0}")]
    InvalidHeader(String),

    #[error("Encryption/decryption error: {0}")]
    CryptoError(String),

    #[error("No hidden data found in this file")]
    NoDataFound,

    #[error("Password is required for encryption/decryption")]
    PasswordRequired,

    #[error("Either --message or --file must be specified")]
    NoPayload,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Image processing error: {0}")]
    Image(#[from] image::ImageError),

    #[error("WAV processing error: {0}")]
    Wav(#[from] hound::Error),
}
