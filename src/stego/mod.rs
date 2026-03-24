pub mod bmp;
pub mod jpg;
pub mod lsb;
pub mod mp3;
pub mod png;
pub mod wav;

use std::path::Path;

use crate::error::HideAndSeekError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierFormat {
    Png,
    Bmp,
    Jpg,
    Wav,
    Mp3,
}

impl CarrierFormat {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Png => "PNG",
            Self::Bmp => "BMP",
            Self::Jpg => "JPEG",
            Self::Wav => "WAV",
            Self::Mp3 => "MP3",
        }
    }

    pub fn method(&self) -> &'static str {
        match self {
            Self::Png | Self::Bmp => "LSB (Least Significant Bit) in pixel channels",
            Self::Wav => "LSB (Least Significant Bit) in audio samples",
            Self::Jpg | Self::Mp3 => "Append after end-of-data marker",
        }
    }
}

/// Detect carrier format from file extension.
pub fn detect_format(path: &Path) -> Result<CarrierFormat, HideAndSeekError> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        "png" => Ok(CarrierFormat::Png),
        "bmp" => Ok(CarrierFormat::Bmp),
        "jpg" | "jpeg" => Ok(CarrierFormat::Jpg),
        "wav" => Ok(CarrierFormat::Wav),
        "mp3" => Ok(CarrierFormat::Mp3),
        _ => Err(HideAndSeekError::UnsupportedFormat(format!(
            "unsupported extension '.{}'  (supported: png, bmp, jpg, wav, mp3)",
            ext
        ))),
    }
}

/// Get the capacity (in bytes) of a carrier file.
pub fn capacity(path: &Path) -> Result<usize, HideAndSeekError> {
    let format = detect_format(path)?;
    match format {
        CarrierFormat::Png | CarrierFormat::Bmp => lsb::image_capacity(path),
        CarrierFormat::Wav => wav::capacity(path),
        CarrierFormat::Jpg | CarrierFormat::Mp3 => {
            // Append-based: effectively unlimited (file size is the limit)
            let metadata = std::fs::metadata(path)?;
            // Report a large capacity; practically limited by filesystem
            Ok(metadata.len() as usize * 10)
        }
    }
}

/// Embed data into a carrier file, producing output at the given path.
pub fn embed(
    input: &Path,
    output: &Path,
    data: &[u8],
) -> Result<(), HideAndSeekError> {
    let format = detect_format(input)?;
    match format {
        CarrierFormat::Png => png::embed(input, output, data),
        CarrierFormat::Bmp => bmp::embed(input, output, data),
        CarrierFormat::Jpg => jpg::embed(input, output, data),
        CarrierFormat::Wav => wav::embed(input, output, data),
        CarrierFormat::Mp3 => mp3::embed(input, output, data),
    }
}

/// Extract hidden data from a carrier file.
pub fn extract(input: &Path) -> Result<Vec<u8>, HideAndSeekError> {
    let format = detect_format(input)?;
    match format {
        CarrierFormat::Png | CarrierFormat::Bmp => lsb::extract_image(input),
        CarrierFormat::Jpg => jpg::extract(input),
        CarrierFormat::Wav => wav::extract(input),
        CarrierFormat::Mp3 => mp3::extract(input),
    }
}

/// Sanitize a carrier file by removing any hidden data.
/// For append-based formats (JPG/MP3) this truncates after the real data end.
/// For LSB-based formats (PNG/BMP/WAV) this zeroes the LSBs of every sample.
pub fn sanitize(input: &Path, output: &Path) -> Result<bool, HideAndSeekError> {
    let format = detect_format(input)?;
    match format {
        CarrierFormat::Jpg => {
            let file_data = std::fs::read(input)?;
            let eoi_pos = jpg::jpeg_data_end(&file_data).ok_or_else(|| {
                HideAndSeekError::UnsupportedFormat("no JPEG EOI marker found".into())
            })?;
            if eoi_pos < file_data.len() {
                std::fs::write(output, &file_data[..eoi_pos])?;
                Ok(true)
            } else {
                // No appended data — copy as-is
                if input != output {
                    std::fs::copy(input, output)?;
                }
                Ok(false)
            }
        }
        CarrierFormat::Mp3 => {
            let file_data = std::fs::read(input)?;
            let audio_end = mp3::audio_data_end(&file_data);
            if audio_end == 0 {
                return Err(HideAndSeekError::UnsupportedFormat(
                    "could not find valid MP3 frames".into(),
                ));
            }
            if audio_end < file_data.len() {
                std::fs::write(output, &file_data[..audio_end])?;
                Ok(true)
            } else {
                if input != output {
                    std::fs::copy(input, output)?;
                }
                Ok(false)
            }
        }
        CarrierFormat::Png | CarrierFormat::Bmp => {
            lsb::sanitize_image(input, output)
        }
        CarrierFormat::Wav => {
            wav::sanitize(input, output)
        }
    }
}
