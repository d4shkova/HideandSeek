//! State held by the backend. File paths and recovered data stay here: the web
//! page never sees a full path and cannot name a file to read or write.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use base64::Engine;
use hideandseek_core::analyze::{entropy_profile, Finding};
use hideandseek_core::compare::{compare, difference_map};
use hideandseek_core::fsutil::printable;
use hideandseek_core::payload::{self, Protection, Recovered, Secret};
use hideandseek_core::stego::lsb;
use hideandseek_core::{info, Carrier, CarrierFormat, HideAndSeekError};
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Default)]
pub struct Session {
    pub startup_file: Option<PathBuf>,
    pub dropped: Vec<PathBuf>,
    pub carrier: Option<Arc<OpenCarrier>>,
    /// Files waiting to be hidden, in the order shown.
    pub secrets: Vec<PathBuf>,
    /// Encoded but not necessarily saved yet.
    pub encoded: Option<Encoded>,
    /// Payloads opened so far, by 1-based position. Wiped from memory on drop.
    pub recovered: BTreeMap<usize, Recovered>,
    pub findings: Vec<Finding>,
    pub last_output: Option<PathBuf>,
}

pub struct Encoded {
    pub source: Arc<OpenCarrier>,
    pub bytes: Vec<u8>,
}

pub struct OpenCarrier {
    pub path: PathBuf,
    pub carrier: Carrier,
    /// Came out of the vault, so its name must not end up in the history.
    pub from_vault: bool,
}

pub fn lock<T>(state: &Mutex<T>) -> MutexGuard<'_, T> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

impl Session {
    pub fn current(&self) -> Result<Arc<OpenCarrier>, String> {
        self.carrier.clone().ok_or("Open a file first".into())
    }

    pub fn is_current(&self, open: &Arc<OpenCarrier>) -> bool {
        self.carrier.as_ref().is_some_and(|c| Arc::ptr_eq(c, open))
    }

    /// Switch files, forgetting everything tied to the previous one.
    pub fn set_carrier(&mut self, carrier: OpenCarrier) {
        self.recovered.clear();
        self.findings.clear();
        self.encoded = None;
        self.carrier = Some(Arc::new(carrier));
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CarrierView {
    name: String,
    format: &'static str,
    method: &'static str,
    file_size: usize,
    /// Width and height in pixels, for images.
    dimensions: Option<(u32, u32)>,
    capacity: Option<usize>,
    used: usize,
    payloads: Vec<PayloadView>,
    /// Small PNG as a data URL, for images.
    preview: Option<String>,
    entropy: Vec<f64>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PayloadView {
    index: usize,
    is_file: bool,
    filename: Option<String>,
    stored_size: u64,
    compressed: bool,
    encryption: Option<&'static str>,
}

impl OpenCarrier {
    pub fn load(path: PathBuf) -> Result<(Self, CarrierView), HideAndSeekError> {
        let carrier = Carrier::open(&path)?;
        Self::new(path, carrier, false)
    }

    pub fn new(
        path: PathBuf,
        carrier: Carrier,
        from_vault: bool,
    ) -> Result<(Self, CarrierView), HideAndSeekError> {
        let view = view(&path, &carrier)?;
        let open = Self {
            path,
            carrier,
            from_vault,
        };
        Ok((open, view))
    }
}

fn view(path: &Path, carrier: &Carrier) -> Result<CarrierView, HideAndSeekError> {
    let info = info::inspect(carrier)?;
    let payloads = info.payloads.into_iter().enumerate();
    let (preview, dimensions) = preview(carrier).unzip();
    Ok(CarrierView {
        name: display_name(path),
        format: info.format.name(),
        method: info.format.method(),
        file_size: info.file_size,
        capacity: info.capacity,
        used: info.used,
        payloads: payloads
            .map(|(i, p)| PayloadView {
                index: i + 1,
                is_file: p.is_file,
                filename: p.filename,
                stored_size: p.stored_size,
                compressed: p.compressed,
                encryption: p.encryption,
            })
            .collect(),
        preview,
        dimensions,
        entropy: entropy_profile(carrier.bytes(), 72),
    })
}

/// A small PNG of an image as a data URL, and the full image's dimensions.
pub fn preview(carrier: &Carrier) -> Option<(String, (u32, u32))> {
    if !carrier.format().is_image() {
        return None;
    }
    let (img, _) = lsb::decode(carrier.bytes()).ok()?;
    let dimensions = (img.width(), img.height());
    let small = if img.width() > 900 || img.height() > 600 {
        img.thumbnail(900, 600)
    } else {
        img
    };
    Some((data_url(small.to_rgba8().into())?, dimensions))
}

pub fn data_url(img: image::DynamicImage) -> Option<String> {
    let mut png = Cursor::new(Vec::new());
    img.write_to(&mut png, image::ImageFormat::Png).ok()?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(png.into_inner());
    Some(format!("data:image/png;base64,{encoded}"))
}

pub fn display_name(path: &Path) -> String {
    printable(&path.file_name().unwrap_or_default().to_string_lossy())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RevealedView {
    index: usize,
    is_file: bool,
    filename: Option<String>,
    size: usize,
    /// Message text. File contents are never sent to the page.
    text: Option<String>,
}

/// Longest message shown in the window; anything longer can still be saved.
const MAX_SHOWN: usize = 200_000;

impl RevealedView {
    fn new(index: usize, item: &Recovered) -> Self {
        Self {
            index,
            is_file: item.is_file,
            filename: item
                .is_file
                .then(|| hideandseek_core::fsutil::safe_filename(&item.filename)),
            size: item.data.len(),
            text: (!item.is_file).then(|| {
                let text = String::from_utf8_lossy(&item.data[..item.data.len().min(MAX_SHOWN)]);
                printable(&text)
            }),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Reveal {
    pub items: Vec<RevealedView>,
    /// Positions still waiting for the right password.
    pub locked: Vec<usize>,
    pub damaged: Vec<usize>,
    pub unlocked_now: usize,
}

/// Open every payload that can be opened with `password`, keeping ones already open.
pub fn reveal(
    carrier: &Carrier,
    password: Option<&str>,
    recovered: &mut BTreeMap<usize, Recovered>,
) -> Result<Reveal, HideAndSeekError> {
    let blob = carrier.extract()?;
    let (mut locked, mut damaged, mut unlocked_now) = (Vec::new(), Vec::new(), 0);
    for (i, entry) in payload::list(&blob).iter().enumerate() {
        let index = i + 1;
        if recovered.contains_key(&index) {
            continue;
        }
        match entry.open(password) {
            Ok(item) => {
                recovered.insert(index, item);
                unlocked_now += usize::from(entry.is_encrypted());
            }
            Err(HideAndSeekError::PasswordRequired | HideAndSeekError::DecryptFailed) => {
                locked.push(index)
            }
            Err(_) => damaged.push(index),
        }
    }
    Ok(Reveal {
        items: recovered
            .iter()
            .map(|(&i, r)| RevealedView::new(i, r))
            .collect(),
        locked,
        damaged,
        unlocked_now,
    })
}

/// A short label for each thing hidden in a file, naming only what was opened.
pub fn contents(
    carrier: &Carrier,
    opened: &BTreeMap<usize, Recovered>,
) -> Result<Vec<String>, HideAndSeekError> {
    let payloads = info::inspect(carrier)?.payloads.into_iter().enumerate();
    Ok(payloads
        .map(|(i, p)| match opened.get(&(i + 1)) {
            Some(item) if item.is_file => hideandseek_core::fsutil::safe_filename(&item.filename),
            Some(_) => "Message".into(),
            None if p.is_file => "Locked file".into(),
            None => "Locked message".into(),
        })
        .collect())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EncodeView {
    /// Suggested file name.
    name: String,
    sha256: String,
    added: usize,
    used: usize,
    capacity: Option<usize>,
    change: Option<Change>,
    preview: Option<String>,
    map: Option<String>,
}

#[derive(Serialize)]
struct Change {
    psnr: Option<f64>,
    largest: u32,
    peak: f64,
    extent: f64,
}

/// Hide `secrets`, then prove they can be read back and measure what changed.
pub fn encode(
    source: &OpenCarrier,
    secrets: &[Secret],
    protection: &Protection,
) -> Result<(Vec<u8>, EncodeView), HideAndSeekError> {
    let before = &source.carrier;
    let format = before.format();
    let after = Carrier::from_bytes(format, before.hide(secrets, protection, format)?);

    let blob = after.extract()?;
    let entries = payload::list(&blob);
    let password = protection.encryption.map(|(_, password)| password);
    let new = &entries[entries.len().saturating_sub(secrets.len())..];
    let mut intact = new.len() == secrets.len();
    for (entry, secret) in new.iter().zip(secrets) {
        intact &= *entry.open(password)?.data == secret.data;
    }
    if !intact {
        return Err(HideAndSeekError::InvalidHeader(
            "the read-back test failed, so nothing was kept".into(),
        ));
    }

    let map = if matches!(format, CarrierFormat::Png | CarrierFormat::Bmp) {
        data_url(difference_map(before, &after, 1000, 260)?.into())
    } else {
        None
    };
    let view = EncodeView {
        name: suggested_name(source, "copy"),
        sha256: Sha256::digest(after.bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        added: after.bytes().len().saturating_sub(before.bytes().len()),
        used: blob.len(),
        capacity: after.capacity()?,
        change: compare(before, &after)?.map(|d| Change {
            psnr: d.psnr,
            largest: d.largest,
            peak: d.peak,
            extent: d.extent,
        }),
        preview: preview(&after).map(|(url, _)| url),
        map,
    };
    Ok((after.into_bytes(), view))
}

/// Name for a changed copy, such as `photo-copy.png`.
pub fn suggested_name(open: &OpenCarrier, suffix: &str) -> String {
    let stem = open.path.file_stem().unwrap_or_default().to_string_lossy();
    let extension = open.carrier.format().extensions()[0];
    printable(&format!("{stem}-{suffix}.{extension}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(ext: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../core/tests/fixtures/v1.{ext}"))
    }

    #[test]
    fn view_describes_the_file_without_its_path() {
        let (_, view) = OpenCarrier::load(fixture("png")).unwrap();
        assert_eq!(view.name, "v1.png");
        assert_eq!(view.payloads.len(), 2);
        assert!(view.preview.unwrap().starts_with("data:image/png"));
        let (_, view) = OpenCarrier::load(fixture("mp3")).unwrap();
        assert!(view.preview.is_none() && view.capacity.is_none());
    }

    #[test]
    fn reveal_accumulates_across_passwords() {
        let (open, _) = OpenCarrier::load(fixture("wav")).unwrap();
        let mut recovered = BTreeMap::new();

        let first = reveal(&open.carrier, None, &mut recovered).unwrap();
        assert_eq!(first.items.len(), 1);
        assert_eq!(first.items[0].text.as_deref(), Some("legacy text"));
        assert_eq!(first.locked, [2]);

        let wrong = reveal(&open.carrier, Some("nope"), &mut recovered).unwrap();
        assert_eq!((wrong.locked.len(), wrong.unlocked_now), (1, 0));

        let right = reveal(&open.carrier, Some("pw"), &mut recovered).unwrap();
        assert_eq!((right.locked.len(), right.unlocked_now), (0, 1));
        assert_eq!(right.items[1].filename.as_deref(), Some("secret.txt"));
        assert!(right.items[1].text.is_none());
    }

    #[test]
    fn encode_reports_on_every_format() {
        for ext in ["png", "bmp", "jpg", "wav", "mp3"] {
            let (open, _) = OpenCarrier::load(fixture(ext)).unwrap();
            let secrets = [Secret {
                data: b"hello",
                filename: None,
            }];
            let protection = Protection {
                encryption: Some((
                    hideandseek_core::EncryptionAlgorithm::XChaCha20Poly1305,
                    "p",
                )),
                compress: true,
            };
            let (bytes, view) = encode(&open, &secrets, &protection).unwrap();
            assert_eq!(view.name, format!("v1-copy.{ext}"));
            assert_eq!(view.sha256.len(), 64);
            let image = matches!(ext, "png" | "bmp");
            assert_eq!(view.map.is_some(), image, "{ext}");
            assert_eq!(view.change.is_none(), matches!(ext, "jpg" | "mp3"));
            let after = Carrier::from_bytes(open.carrier.format(), bytes);
            assert_eq!(payload::list(&after.extract().unwrap()).len(), 3);
        }
    }
}
