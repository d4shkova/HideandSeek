mod append;
mod bits;
pub mod jpg;
pub mod lsb;
pub mod mp3;
pub mod wav;

use std::io::Read;
use std::path::Path;

use crate::error::HideAndSeekError;
use crate::payload::{self, Protection, Secret};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierFormat {
    Png,
    Bmp,
    Jpg,
    Wav,
    Mp3,
}

impl CarrierFormat {
    pub fn name(self) -> &'static str {
        match self {
            Self::Png => "PNG",
            Self::Bmp => "BMP",
            Self::Jpg => "JPEG",
            Self::Wav => "WAV",
            Self::Mp3 => "MP3",
        }
    }

    pub fn method(self) -> &'static str {
        match self {
            Self::Png | Self::Bmp => "LSB (Least Significant Bit) in pixel channels",
            Self::Wav => "LSB (Least Significant Bit) in audio samples",
            Self::Jpg | Self::Mp3 => "Append after end-of-data marker",
        }
    }

    /// File extensions, the usual one first.
    pub fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::Png => &["png"],
            Self::Bmp => &["bmp"],
            Self::Jpg => &["jpg", "jpeg"],
            Self::Wav => &["wav"],
            Self::Mp3 => &["mp3"],
        }
    }

    pub fn is_image(self) -> bool {
        matches!(self, Self::Png | Self::Bmp | Self::Jpg)
    }

    pub fn from_extension(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_lowercase();
        [Self::Png, Self::Bmp, Self::Jpg, Self::Wav, Self::Mp3]
            .into_iter()
            .find(|f| f.extensions().contains(&ext.as_str()))
    }

    /// Identify by content, since extensions can be wrong.
    fn from_content(bytes: &[u8]) -> Option<Self> {
        if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            Some(Self::Png)
        } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
            Some(Self::Jpg)
        } else if bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WAVE") {
            Some(Self::Wav)
        } else if bytes.starts_with(b"ID3") {
            Some(Self::Mp3)
        } else {
            None
        }
    }
}

/// What `sanitize` found and did.
pub struct Sanitized {
    pub bytes: Vec<u8>,
    /// HideandSeek payloads that were removed.
    pub payloads: usize,
    /// Bytes cut from after the end of the media (JPEG and MP3).
    pub trailing_bytes: usize,
}

/// Files are processed in memory, so refuse ones that could exhaust it.
const MAX_CARRIER: u64 = 4 * 1024 * 1024 * 1024;

/// A media file loaded into memory.
pub struct Carrier {
    format: CarrierFormat,
    bytes: Vec<u8>,
}

impl Carrier {
    pub fn open(path: &Path) -> Result<Self, HideAndSeekError> {
        let mut bytes = Vec::new();
        std::fs::File::open(path)?
            .take(MAX_CARRIER + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_CARRIER {
            return Err(HideAndSeekError::TooLarge(
                "carrier files are limited to 4 GiB".into(),
            ));
        }
        let format = CarrierFormat::from_content(&bytes)
            .or_else(|| CarrierFormat::from_extension(path))
            .ok_or_else(|| {
                HideAndSeekError::UnsupportedFormat("expected PNG, BMP, JPEG, WAV or MP3".into())
            })?;
        Ok(Self { format, bytes })
    }

    /// Wrap bytes already known to be in `format`, such as the output of `hide`.
    pub fn from_bytes(format: CarrierFormat, bytes: Vec<u8>) -> Self {
        Self { format, bytes }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    pub fn format(&self) -> CarrierFormat {
        self.format
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Total payload bytes this file can hold, or `None` if effectively unlimited.
    pub fn capacity(&self) -> Result<Option<usize>, HideAndSeekError> {
        match self.format {
            CarrierFormat::Png | CarrierFormat::Bmp => lsb::capacity(&self.bytes).map(Some),
            CarrierFormat::Wav => wav::capacity(&self.bytes).map(Some),
            CarrierFormat::Jpg | CarrierFormat::Mp3 => self.media_end().map(|_| None),
        }
    }

    /// Where the media ends in the append-based formats.
    fn media_end(&self) -> Result<usize, HideAndSeekError> {
        let (end, problem) = if self.format == CarrierFormat::Jpg {
            (jpg::data_end(&self.bytes), "not a complete JPEG image")
        } else {
            (mp3::audio_end(&self.bytes), "no MP3 audio found")
        };
        end.ok_or_else(|| HideAndSeekError::UnsupportedFormat(problem.into()))
    }

    /// The hidden payload blob: always at least one well-formed payload.
    pub fn extract(&self) -> Result<Vec<u8>, HideAndSeekError> {
        match self.format {
            CarrierFormat::Png | CarrierFormat::Bmp => lsb::extract(&self.bytes),
            CarrierFormat::Wav => wav::extract(&self.bytes),
            CarrierFormat::Jpg | CarrierFormat::Mp3 => {
                append::extract(&self.bytes, self.media_end()?)
            }
        }
    }

    /// Format to write for an output path. Hidden data only survives in formats
    /// that keep it, so saving a PNG carrier as `.jpg` is refused.
    pub fn output_format(&self, output: &Path) -> Result<CarrierFormat, HideAndSeekError> {
        let Some(ext) = output.extension() else {
            return Ok(self.format);
        };
        let lossless = |f| matches!(f, CarrierFormat::Png | CarrierFormat::Bmp);
        match CarrierFormat::from_extension(output) {
            Some(f) if f == self.format || (lossless(f) && lossless(self.format)) => Ok(f),
            _ => Err(HideAndSeekError::UnsupportedFormat(format!(
                "a {} file cannot be saved as '.{}'; use '.{}'",
                self.format.name(),
                ext.to_string_lossy(),
                self.format.extensions()[0]
            ))),
        }
    }

    /// Hide secrets, keeping any payloads already present. Returns the new file.
    pub fn hide(
        &self,
        secrets: &[Secret],
        protection: &Protection,
        output: CarrierFormat,
    ) -> Result<Vec<u8>, HideAndSeekError> {
        let mut blob = match self.extract() {
            Ok(existing) => existing,
            Err(HideAndSeekError::NoDataFound) => Vec::new(),
            Err(e) => return Err(e),
        };
        for secret in secrets {
            blob.extend(payload::seal(secret, protection)?);
        }
        match self.format {
            CarrierFormat::Png | CarrierFormat::Bmp => lsb::embed(&self.bytes, &blob, output),
            CarrierFormat::Wav => wav::embed(&self.bytes, &blob),
            CarrierFormat::Jpg | CarrierFormat::Mp3 => {
                append::embed(&self.bytes, self.media_end()?, &blob)
            }
        }
    }

    /// Produce a copy with hidden data destroyed.
    pub fn sanitize(&self, output: CarrierFormat) -> Result<Sanitized, HideAndSeekError> {
        let payloads = match self.extract() {
            Ok(blob) => payload::list(&blob).len(),
            Err(HideAndSeekError::NoDataFound) => 0,
            Err(e) => return Err(e),
        };
        let mut trailing_bytes = 0;
        let bytes = match self.format {
            CarrierFormat::Png | CarrierFormat::Bmp => lsb::sanitize(&self.bytes, output)?,
            CarrierFormat::Wav => wav::sanitize(&self.bytes)?,
            CarrierFormat::Jpg => {
                let end = self.media_end()?;
                trailing_bytes = self.bytes.len() - end;
                self.bytes[..end].to_vec()
            }
            CarrierFormat::Mp3 => {
                let end = self.media_end()?;
                let ours = append::container_end(&self.bytes, end);
                let tags = mp3::tags_start(&self.bytes, ours);
                if mp3::more_audio_after(&self.bytes[..tags], ours) {
                    return Err(HideAndSeekError::UnsupportedFormat(
                        "the MP3 has a damaged section with more audio after it; \
                         sanitizing would cut the track short"
                            .into(),
                    ));
                }
                trailing_bytes = tags - end;
                [&self.bytes[..end], &self.bytes[tags..]].concat()
            }
        };
        Ok(Sanitized {
            bytes,
            payloads,
            trailing_bytes,
        })
    }
}

/// Keep a candidate blob only if it starts with a real payload, trimmed to the
/// well-formed part. Ordinary files often look like they hold *something*.
fn validated(mut blob: Vec<u8>) -> Option<Vec<u8>> {
    let len = payload::valid_len(&blob);
    blob.truncate(len);
    (len > 0).then_some(blob)
}

fn check_capacity(required: usize, available: usize) -> Result<(), HideAndSeekError> {
    if required > available {
        return Err(HideAndSeekError::CapacityExceeded {
            required,
            available,
        });
    }
    Ok(())
}
