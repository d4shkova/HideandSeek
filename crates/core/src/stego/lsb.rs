//! PNG and BMP: data in the least significant bits of the colour channels.

use std::io::Cursor;

use image::codecs::png::{CompressionType, FilterType, PngEncoder};
use image::{
    DynamicImage, ExtendedColorType, ImageDecoder, ImageEncoder, ImageFormat, ImageReader,
};

use super::{bits, validated, CarrierFormat};
use crate::error::HideAndSeekError;

/// Refuse images that would need more memory than this once decoded.
const MAX_DECODED: u64 = 1024 * 1024 * 1024;

/// An image as 8-bit RGB, or RGBA when it has transparency.
struct Pixels {
    data: Vec<u8>,
    width: u32,
    height: u32,
    has_alpha: bool,
    icc: Option<Vec<u8>>,
}

pub fn decode(bytes: &[u8]) -> Result<(DynamicImage, Option<Vec<u8>>), HideAndSeekError> {
    let mut decoder = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()?
        .into_decoder()?;
    if decoder.total_bytes() > MAX_DECODED {
        return Err(HideAndSeekError::TooLarge(
            "image dimensions are too large to process".into(),
        ));
    }
    let icc = decoder.icc_profile().unwrap_or(None);
    Ok((DynamicImage::from_decoder(decoder)?, icc))
}

impl Pixels {
    fn load(bytes: &[u8]) -> Result<Self, HideAndSeekError> {
        let (img, icc) = decode(bytes)?;
        let has_alpha = img.color().has_alpha();
        let (width, height) = (img.width(), img.height());
        let data = if has_alpha {
            img.into_rgba8().into_raw()
        } else {
            img.into_rgb8().into_raw()
        };
        Ok(Self {
            data,
            width,
            height,
            has_alpha,
            icc,
        })
    }

    fn channels(&self) -> usize {
        if self.has_alpha {
            4
        } else {
            3
        }
    }

    fn colour_samples(&self) -> usize {
        self.data.len() / self.channels() * 3
    }

    fn colours(&self) -> impl Iterator<Item = u8> + '_ {
        self.data
            .chunks_exact(self.channels())
            .flat_map(|px| px[..3].iter().copied())
    }

    fn colours_mut(&mut self) -> impl Iterator<Item = &mut u8> {
        let channels = self.channels();
        self.data
            .chunks_exact_mut(channels)
            .flat_map(|px| px[..3].iter_mut())
    }

    fn encode(&self, format: CarrierFormat) -> Result<Vec<u8>, HideAndSeekError> {
        let color = if self.has_alpha {
            ExtendedColorType::Rgba8
        } else {
            ExtendedColorType::Rgb8
        };
        let mut out = Vec::new();
        if format == CarrierFormat::Bmp {
            image::write_buffer_with_format(
                &mut Cursor::new(&mut out),
                &self.data,
                self.width,
                self.height,
                color,
                ImageFormat::Bmp,
            )?;
        } else {
            let mut encoder = PngEncoder::new_with_quality(
                &mut out,
                CompressionType::Default,
                FilterType::Adaptive,
            );
            if let Some(icc) = &self.icc {
                // Keeps wide-gamut photos looking the same.
                let _ = encoder.set_icc_profile(icc.clone());
            }
            encoder.write_image(&self.data, self.width, self.height, color)?;
        }
        Ok(out)
    }
}

pub fn capacity(bytes: &[u8]) -> Result<usize, HideAndSeekError> {
    Ok(bits::capacity(Pixels::load(bytes)?.colour_samples()))
}

pub fn embed(
    bytes: &[u8],
    blob: &[u8],
    output: CarrierFormat,
) -> Result<Vec<u8>, HideAndSeekError> {
    let mut px = Pixels::load(bytes)?;
    super::check_capacity(blob.len(), bits::capacity(px.colour_samples()))?;
    bits::write(px.colours_mut(), blob);
    px.encode(output)
}

pub fn extract(bytes: &[u8]) -> Result<Vec<u8>, HideAndSeekError> {
    let px = Pixels::load(bytes)?;
    if let Some(blob) = bits::read(px.colours(), px.colour_samples()).and_then(validated) {
        return Ok(blob);
    }
    // Before 0.2 the alpha channel carried data too, and output was always RGBA.
    if px.has_alpha {
        if let Some(blob) = bits::read(px.data.iter().copied(), px.data.len()).and_then(validated) {
            return Ok(blob);
        }
    }
    Err(HideAndSeekError::NoDataFound)
}

/// Overwrite every least significant bit and drop all metadata.
pub fn sanitize(bytes: &[u8], output: CarrierFormat) -> Result<Vec<u8>, HideAndSeekError> {
    let mut px = Pixels::load(bytes)?;
    px.icc = None;
    px.colours_mut().for_each(|s| *s &= 0xFE);
    if px.has_alpha {
        for a in px.data.iter_mut().skip(3).step_by(4) {
            // Keep opaque pixels opaque instead of nudging them to 254.
            *a = if *a >= 254 { 255 } else { *a & 0xFE };
        }
    }
    px.encode(output)
}

/// Colour samples in embedding order, for statistical analysis.
pub fn samples(bytes: &[u8]) -> Result<Vec<u8>, HideAndSeekError> {
    let px = Pixels::load(bytes)?;
    Ok(px.colours().collect())
}
