//! Everything the window can ask for. Files are only ever chosen through native
//! dialogs or drag and drop, both handled on this side.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use hideandseek_core::analyze::{self as analysis, Severity};
use hideandseek_core::fsutil::{safe_filename, unused_path, write_atomic};
use hideandseek_core::payload::{Protection, Secret};
use hideandseek_core::{EncryptionAlgorithm, HideAndSeekError, Zeroizing};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_dialog::{DialogExt, FileDialogBuilder};

use crate::session::{
    self, display_name, lock, suggested_name, CarrierView, EncodeView, Encoded, OpenCarrier,
    Reveal, Session,
};

type Shared<'a> = State<'a, Mutex<Session>>;
type Reply<T> = Result<T, String>;

const MEDIA: &[&str] = &["png", "bmp", "jpg", "jpeg", "wav", "mp3"];

fn text(e: impl Into<HideAndSeekError>) -> String {
    e.into().to_string()
}

fn dialog(app: &AppHandle, window: &WebviewWindow) -> FileDialogBuilder<tauri::Wry> {
    app.dialog().file().set_parent(window)
}

fn load(state: &Mutex<Session>, path: PathBuf) -> Reply<CarrierView> {
    let (open, view) = OpenCarrier::load(path).map_err(text)?;
    lock(state).set_carrier(open);
    Ok(view)
}

/// Ask where to save. Returns `None` if the user cancels.
fn ask_save(
    app: &AppHandle,
    window: &WebviewWindow,
    title: &str,
    near: Option<&Path>,
    name: &str,
    filter: Option<(&str, &[&str])>,
) -> Reply<Option<PathBuf>> {
    let mut dialog = dialog(app, window).set_title(title).set_file_name(name);
    if let Some(dir) = near.and_then(Path::parent).filter(|d| d.is_dir()) {
        dialog = dialog.set_directory(dir);
    }
    if let Some((label, extensions)) = filter {
        dialog = dialog.add_filter(label, extensions);
    }
    let Some(path) = dialog.blocking_save_file() else {
        return Ok(None);
    };
    let mut path = path.into_path().map_err(|e| e.to_string())?;
    if let (None, Some((_, extensions))) = (path.extension(), filter) {
        // The dialog only confirmed overwriting the name as typed.
        path = unused_path(&path.with_extension(extensions[0]));
    }
    Ok(Some(path))
}

/// Save dialog for a changed copy of the open file.
fn ask_save_copy(
    app: &AppHandle,
    window: &WebviewWindow,
    title: &str,
    open: &OpenCarrier,
    suffix: &str,
) -> Reply<Option<PathBuf>> {
    let format = open.carrier.format();
    let extensions = format.extensions();
    ask_save(
        app,
        window,
        title,
        Some(&open.path),
        &suggested_name(open, suffix),
        Some((format.name(), extensions)),
    )
}

/// Called once when the page is ready.
#[tauri::command(async)]
pub fn startup(state: Shared) -> Reply<Option<CarrierView>> {
    let file = lock(&state).startup_file.take();
    file.map(|path| load(&state, path)).transpose()
}

#[tauri::command(async)]
pub fn choose_carrier(
    app: AppHandle,
    window: WebviewWindow,
    state: Shared,
) -> Reply<Option<CarrierView>> {
    let picked = dialog(&app, &window)
        .set_title("Open an image or audio file")
        .add_filter("Images and audio", MEDIA)
        .blocking_pick_file();
    let Some(path) = picked else {
        return Ok(None);
    };
    load(&state, path.into_path().map_err(|e| e.to_string())?).map(Some)
}

#[derive(Serialize)]
pub struct SecretView {
    name: String,
    size: u64,
}

fn secret_views(session: &Session) -> Vec<SecretView> {
    session
        .secrets
        .iter()
        .map(|path| SecretView {
            name: display_name(path),
            size: std::fs::metadata(path).map_or(0, |m| m.len()),
        })
        .collect()
}

/// Queue files to be hidden, ignoring ones already queued.
fn queue(state: &Mutex<Session>, paths: Vec<PathBuf>) -> Reply<Vec<SecretView>> {
    if paths.iter().any(|p| !p.is_file()) {
        return Err("Only files can be hidden. Zip a folder first".into());
    }
    let mut session = lock(state);
    for path in paths {
        if !session.secrets.contains(&path) {
            session.secrets.push(path);
        }
    }
    Ok(secret_views(&session))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Dropped {
    Carrier(CarrierView),
    Secrets(Vec<SecretView>),
}

/// Use the files just dropped on the window; the page knows what they landed on.
#[tauri::command(async)]
pub fn accept_drop(as_secret: bool, state: Shared) -> Reply<Option<Dropped>> {
    let paths = std::mem::take(&mut lock(&state).dropped);
    if as_secret {
        return queue(&state, paths).map(|s| Some(Dropped::Secrets(s)));
    }
    let Some(path) = paths.into_iter().next() else {
        return Ok(None);
    };
    load(&state, path).map(|c| Some(Dropped::Carrier(c)))
}

#[tauri::command(async)]
pub fn add_secrets(
    app: AppHandle,
    window: WebviewWindow,
    state: Shared,
) -> Reply<Option<Vec<SecretView>>> {
    let picked = dialog(&app, &window)
        .set_title("Choose files to hide")
        .blocking_pick_files();
    let Some(paths) = picked else {
        return Ok(None);
    };
    let paths: Result<Vec<_>, _> = paths.into_iter().map(|p| p.into_path()).collect();
    queue(&state, paths.map_err(|e| e.to_string())?).map(Some)
}

#[tauri::command(async)]
pub fn remove_secret(position: usize, state: Shared) -> Vec<SecretView> {
    let mut session = lock(&state);
    if position < session.secrets.len() {
        session.secrets.remove(position);
    }
    secret_views(&session)
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Algorithm {
    XChaCha20,
    Aes256,
    ChaCha20,
}

impl From<Algorithm> for EncryptionAlgorithm {
    fn from(a: Algorithm) -> Self {
        match a {
            Algorithm::XChaCha20 => Self::XChaCha20Poly1305,
            Algorithm::Aes256 => Self::Aes256Gcm,
            Algorithm::ChaCha20 => Self::ChaCha20Poly1305,
        }
    }
}

#[derive(Deserialize)]
pub struct EncodeRequest {
    /// May be empty when only files are being hidden.
    message: String,
    /// `None` leaves the data unencrypted.
    algorithm: Option<Algorithm>,
    password: String,
    compress: bool,
}

/// Hide the message and queued files, keeping the result in memory until saved.
#[tauri::command(async)]
pub fn encode(state: Shared, request: EncodeRequest) -> Reply<EncodeView> {
    let message = Zeroizing::new(request.message);
    let password = Zeroizing::new(request.password);
    if request.algorithm.is_some() && password.is_empty() {
        return Err(text(HideAndSeekError::PasswordRequired));
    }
    let (open, paths) = {
        let mut session = lock(&state);
        session.encoded = None;
        (session.current()?, session.secrets.clone())
    };
    if message.is_empty() && paths.is_empty() {
        return Err("Type a message or attach a file first".into());
    }

    let mut files = Vec::new();
    for path in &paths {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let data = std::fs::read(path).map_err(|e| format!("{}: {e}", display_name(path)))?;
        files.push((name.into_owned(), Zeroizing::new(data)));
    }
    let mut secrets = Vec::new();
    if !message.is_empty() {
        secrets.push(Secret {
            data: message.as_bytes(),
            filename: None,
        });
    }
    secrets.extend(files.iter().map(|(name, data)| Secret {
        data,
        filename: Some(name),
    }));
    let protection = Protection {
        encryption: request.algorithm.map(|a| (a.into(), password.as_str())),
        compress: request.compress,
    };
    let (bytes, view) = session::encode(&open, &secrets, &protection).map_err(text)?;

    let mut session = lock(&state);
    // Drop the result if another file was opened in the meantime.
    if !session.is_current(&open) {
        return Err("Another file was opened before this finished".into());
    }
    session.encoded = Some(Encoded {
        source: open,
        bytes,
    });
    Ok(view)
}

/// Save what `encode` made. Returns the file's name, or `None` if cancelled.
#[tauri::command(async)]
pub fn save_encoded(app: AppHandle, window: WebviewWindow, state: Shared) -> Reply<Option<String>> {
    let source = match &lock(&state).encoded {
        Some(encoded) => encoded.source.clone(),
        None => return Err("Encode something first".into()),
    };
    let Some(path) = ask_save_copy(&app, &window, "Save the new file", &source, "copy")? else {
        return Ok(None);
    };
    // Taken out while writing so the lock is not held during disk access.
    let encoded = lock(&state)
        .encoded
        .take()
        .ok_or("Encode something first")?;
    let result = finish(&state, &encoded.source, path, &encoded.bytes);
    let mut session = lock(&state);
    if session.is_current(&encoded.source) {
        session.encoded = Some(encoded);
    }
    result.map(Some)
}

/// Write a changed carrier and remember it for `open_result`.
fn finish(state: &Mutex<Session>, open: &OpenCarrier, path: PathBuf, data: &[u8]) -> Reply<String> {
    let format = open.carrier.format();
    if open.carrier.output_format(&path).map_err(text)? != format {
        return Err(format!(
            "Save this file with the extension .{}",
            format.extensions()[0]
        ));
    }
    write_atomic(&path, data).map_err(text)?;
    let name = display_name(&path);
    lock(state).last_output = Some(path);
    Ok(name)
}

/// Switch to the file most recently saved by `save_encoded` or `sanitize`.
#[tauri::command(async)]
pub fn open_result(state: Shared) -> Reply<CarrierView> {
    let path = lock(&state).last_output.clone();
    load(&state, path.ok_or("Nothing has been saved yet")?)
}

#[tauri::command(async)]
pub fn reveal(state: Shared, password: String) -> Reply<Reveal> {
    let password = Zeroizing::new(password);
    // Key derivation takes a moment; work on a separate map to keep the lock short.
    let (open, mut recovered) = {
        let mut session = lock(&state);
        (session.current()?, std::mem::take(&mut session.recovered))
    };
    let password = Some(password.as_str()).filter(|p| !p.is_empty());
    let result = session::reveal(&open.carrier, password, &mut recovered);

    let mut session = lock(&state);
    // Drop the results if another file was opened in the meantime.
    if session.is_current(&open) {
        session.recovered = recovered;
    }
    result.map_err(text)
}

#[tauri::command(async)]
pub fn save_recovered(
    app: AppHandle,
    window: WebviewWindow,
    state: Shared,
    index: usize,
) -> Reply<Option<String>> {
    let (name, near, data) = {
        let session = lock(&state);
        let item = session.recovered.get(&index).ok_or("Reveal it first")?;
        let name = if item.is_file {
            safe_filename(&item.filename)
        } else {
            format!("message-{index}.txt")
        };
        (name, session.current()?.path.clone(), item.data.clone())
    };
    save_bytes(&app, &window, &near, &name, &data)
}

fn save_bytes(
    app: &AppHandle,
    window: &WebviewWindow,
    near: &Path,
    name: &str,
    data: &[u8],
) -> Reply<Option<String>> {
    let Some(path) = ask_save(app, window, "Save as", Some(near), name, None)? else {
        return Ok(None);
    };
    write_atomic(&path, data).map_err(text)?;
    Ok(Some(display_name(&path)))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingView {
    severity: &'static str,
    description: String,
    hint: Option<String>,
    /// Number to pass to `save_finding`, when there is something to save.
    extract: Option<usize>,
}

#[tauri::command(async)]
pub fn analyze(state: Shared) -> Reply<Vec<FindingView>> {
    let open = lock(&state).current()?;
    let findings = analysis::analyze(&open.carrier);
    let mut extractable = 0;
    let view = findings
        .iter()
        .map(|f| FindingView {
            severity: match f.severity {
                Severity::High => "high",
                Severity::Suspicious => "suspicious",
                Severity::Info => "info",
            },
            description: f.description.clone(),
            hint: f.hint.clone(),
            extract: f.extractable.as_ref().map(|_| {
                extractable += 1;
                extractable
            }),
        })
        .collect();

    let mut session = lock(&state);
    if session.is_current(&open) {
        session.findings = findings;
    }
    Ok(view)
}

#[tauri::command(async)]
pub fn save_finding(
    app: AppHandle,
    window: WebviewWindow,
    state: Shared,
    number: usize,
) -> Reply<Option<String>> {
    let (open, range) = {
        let session = lock(&state);
        let (_, range) =
            analysis::nth_extractable(&session.findings, number).ok_or("Run the analysis again")?;
        (session.current()?, range)
    };
    let data = open
        .carrier
        .bytes()
        .get(range)
        .ok_or("Run the analysis again")?;
    let name = format!("finding-{number}.bin");
    save_bytes(&app, &window, &open.path, &name, data)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SanitizeView {
    name: String,
    payloads: usize,
    trailing_bytes: usize,
}

#[tauri::command(async)]
pub fn sanitize(
    app: AppHandle,
    window: WebviewWindow,
    state: Shared,
) -> Reply<Option<SanitizeView>> {
    let open = lock(&state).current()?;
    let result = open.carrier.sanitize(open.carrier.format()).map_err(text)?;
    let Some(path) = ask_save_copy(&app, &window, "Save the clean file", &open, "clean")? else {
        return Ok(None);
    };
    Ok(Some(SanitizeView {
        name: finish(&state, &open, path, &result.bytes)?,
        payloads: result.payloads,
        trailing_bytes: result.trailing_bytes,
    }))
}

/// Forget the open file, queued files, encoded result and everything recovered.
#[tauri::command(async)]
pub fn clear_session(state: Shared) {
    let mut session = lock(&state);
    session.recovered = BTreeMap::new();
    *session = Session::default();
}
