//! Measures what embedding did to a carrier.

use image::RgbImage;

use crate::error::HideAndSeekError;
use crate::stego::{lsb, wav, Carrier, CarrierFormat};

/// Differences between a carrier's samples before and after embedding.
#[derive(Debug, Clone, PartialEq)]
pub struct Difference {
    /// Peak signal-to-noise ratio in decibels; `None` if nothing changed.
    pub psnr: Option<f64>,
    /// Largest change to any one sample.
    pub largest: u32,
    /// Largest value a sample can take.
    pub peak: f64,
    /// How far into the samples the last change is, from 0 to 1.
    pub extent: f64,
}

/// Compare pixels or audio samples. Returns `None` for the append-based formats,
/// whose image or audio data is never touched.
pub fn compare(before: &Carrier, after: &Carrier) -> Result<Option<Difference>, HideAndSeekError> {
    let (a, b) = (before.bytes(), after.bytes());
    match before.format() {
        CarrierFormat::Png | CarrierFormat::Bmp => {
            let (a, b) = (lsb::samples(a)?, lsb::samples(b)?);
            let pairs = a.iter().zip(&b).map(|(&x, &y)| x.abs_diff(y).into());
            Ok(Some(measure(pairs, a.len(), 255.0)))
        }
        CarrierFormat::Wav => {
            let peak = wav::peak(a)?;
            let (a, b) = (wav::samples(a)?, wav::samples(b)?);
            let pairs = a.iter().zip(&b).map(|(&x, &y)| x.abs_diff(y).into());
            Ok(Some(measure(pairs, a.len(), peak)))
        }
        CarrierFormat::Jpg | CarrierFormat::Mp3 => Ok(None),
    }
}

fn measure(differences: impl Iterator<Item = u32>, total: usize, peak: f64) -> Difference {
    let (mut squares, mut largest, mut end) = (0f64, 0, 0);
    for (i, d) in differences.enumerate() {
        if d > 0 {
            squares += f64::from(d) * f64::from(d);
            largest = largest.max(d);
            end = i + 1;
        }
    }
    Difference {
        psnr: (squares > 0.0).then(|| 10.0 * (peak * peak * total as f64 / squares).log10()),
        largest,
        peak,
        extent: end as f64 / total.max(1) as f64,
    }
}

/// Draw where two images differ, at most `width` by `height`. Every changed
/// channel is shown at full brightness, however small the change, and shrinking
/// keeps the brightest pixel so sparse changes stay visible.
pub fn difference_map(
    before: &Carrier,
    after: &Carrier,
    width: u32,
    height: u32,
) -> Result<RgbImage, HideAndSeekError> {
    let (image, _) = lsb::decode(before.bytes())?;
    let (w, h) = (image.width(), image.height());
    drop(image);
    let (a, b) = (lsb::samples(before.bytes())?, lsb::samples(after.bytes())?);
    let (out_w, out_h) = (w.min(width).max(1), h.min(height).max(1));
    let mut map = RgbImage::new(out_w, out_h);
    let pixels = a.chunks_exact(3).zip(b.chunks_exact(3));
    for (i, (x, y)) in pixels.enumerate().filter(|(_, (x, y))| x != y) {
        let (px, py) = (i as u64 % u64::from(w), i as u64 / u64::from(w));
        let to = |v: u64, out: u32, size: u32| (v * u64::from(out) / u64::from(size)) as u32;
        let spot = map.get_pixel_mut(to(px, out_w, w), to(py, out_h, h));
        for c in 0..3 {
            if x[c] != y[c] {
                spot.0[c] = 255;
            }
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn measures_known_differences() {
        let d = measure([0, 1, 0, 1, 0, 0, 0, 0].into_iter(), 8, 255.0);
        // Mean square error 0.25 gives 48.13 + 6.02 dB.
        assert!((d.psnr.unwrap() - 54.15).abs() < 0.01);
        assert_eq!((d.largest, d.extent), (1, 0.5));
        assert_eq!(measure([0, 0].into_iter(), 2, 255.0).psnr, None);
    }
}
