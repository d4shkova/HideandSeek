use std::path::Path;

use image::ImageReader;

use super::lsb;
use crate::error::HideAndSeekError;

pub fn embed(input: &Path, output: &Path, data: &[u8]) -> Result<(), HideAndSeekError> {
    let img = ImageReader::open(input)?.decode()?;
    let result = lsb::embed_image(&img, data)?;
    result.save(output)?;
    Ok(())
}
