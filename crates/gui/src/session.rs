//! State held by the backend. File paths and recovered data stay here: the web
//! page never sees a full path and cannot name a file to read or write.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use base64::Engine;
use hideandseek_core::analyze::{entropy_profile, Finding};
use hideandseek_core::fsutil::printable;
use hideandseek_core::payload::{self, Recovered};
use hideandseek_core::stego::lsb;
use hideandseek_core::{info, Carrier, HideAndSeekError};
use serde::Serialize;

#[derive(Default)]
pub struct Session {
    pub startup_file: Option<PathBuf>,
    pub dropped: Option<PathBuf>,
    pub carrier: Option<Arc<OpenCarrier>>,
    pub secret: Option<PathBuf>,
    /// Payloads opened so far, by 1-based position. Wiped from memory on drop.
    pub recovered: BTreeMap<usize, Recovered>,
    pub findings: Vec<Finding>,
    pub last_output: Option<PathBuf>,
}

pub struct OpenCarrier {
    pub path: PathBuf,
    pub carrier: Carrier,
}

pub fn lock(session: &Mutex<Session>) -> MutexGuard<'_, Session> {
    session.lock().unwrap_or_else(|e| e.into_inner())
}

impl Session {
    pub fn current(&self) -> Result<Arc<OpenCarrier>, String> {
        self.carrier.clone().ok_or("Open a file first".into())
    }

    /// Switch files, forgetting everything tied to the previous one.
    pub fn set_carrier(&mut self, carrier: OpenCarrier) {
        self.recovered.clear();
        self.findings.clear();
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
        let view = view(&path, &carrier)?;
        Ok((Self { path, carrier }, view))
    }
}

fn view(path: &Path, carrier: &Carrier) -> Result<CarrierView, HideAndSeekError> {
    let info = info::inspect(carrier)?;
    let payloads = info.payloads.into_iter().enumerate();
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
        preview: preview(carrier),
        entropy: entropy_profile(carrier.bytes(), 72),
    })
}

fn preview(carrier: &Carrier) -> Option<String> {
    if !carrier.format().is_image() {
        return None;
    }
    let (img, _) = lsb::decode(carrier.bytes()).ok()?;
    let small = if img.width() > 900 || img.height() > 600 {
        img.thumbnail(900, 600)
    } else {
        img
    };
    let mut png = Cursor::new(Vec::new());
    image::DynamicImage::from(small.to_rgba8())
        .write_to(&mut png, image::ImageFormat::Png)
        .ok()?;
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
}
