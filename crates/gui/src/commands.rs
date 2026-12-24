//! Everything the window can ask for. Files are only ever chosen through native
//! dialogs or drag and drop, both handled on this side.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use hideandseek_core::analyze::{self as analysis, Severity};
use hideandseek_core::fsutil::{safe_filename, unused_path, write_atomic};
use hideandseek_core::payload::{Protection, Secret};
use hideandseek_core::{Carrier, CarrierFormat, EncryptionAlgorithm, HideAndSeekError, Zeroizing};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, State, WebviewWindow};
use tauri_plugin_dialog::{DialogExt, FileDialogBuilder};

use crate::session::{
    self, display_name, lock, suggested_name, CarrierView, EncodeView, Encoded, OpenCarrier,
    Reveal, Session,
};
use crate::store::{now, Action, Event, Settings, Store};
use crate::vault::{self, Lock};

type Shared<'a> = State<'a, Mutex<Session>>;
type Stored<'a> = State<'a, Mutex<Store>>;
type Reply<T> = Result<T, String>;

/// Commands that work before signing in.
pub const WHILE_LOCKED: &[&str] = &[
    "account_status",
    "account_create",
    "sign_in",
    "sign_out",
    "delete_account",
    "load_settings",
];

const MEDIA: &[&str] = &["png", "bmp", "jpg", "jpeg", "wav", "mp3"];

fn text(e: impl Into<HideAndSeekError>) -> String {
    e.into().to_string()
}

fn dialog(app: &AppHandle, window: &WebviewWindow) -> FileDialogBuilder<tauri::Wry> {
    app.dialog().file().set_parent(window)
}

/// Add to the history, unless the file came from the vault.
fn record(store: &Mutex<Store>, open: &OpenCarrier, action: Action, file: String, detail: String) {
    if !open.from_vault {
        lock(store).record(action, file, detail);
    }
}

fn plural(n: usize, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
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

#[derive(Clone, Copy, Serialize, Deserialize)]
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
    /// Use the account password instead of `password`.
    account: bool,
    compress: bool,
}

/// Hide the message and queued files, keeping the result in memory until saved.
#[tauri::command(async)]
pub fn encode(state: Shared, store: Stored, request: EncodeRequest) -> Reply<EncodeView> {
    let message = Zeroizing::new(request.message);
    let mut password = Zeroizing::new(request.password);
    if request.account {
        password = lock(&store).account()?.password.clone();
    }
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
pub fn save_encoded(
    app: AppHandle,
    window: WebviewWindow,
    state: Shared,
    store: Stored,
) -> Reply<Option<String>> {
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
    if let Ok(name) = &result {
        let detail = format!("Hidden in {}", display_name(&encoded.source.path));
        record(&store, &encoded.source, Action::Hid, name.clone(), detail);
    }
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
pub fn reveal(state: Shared, store: Stored, password: String) -> Reply<Reveal> {
    let password = Zeroizing::new(password);
    // Key derivation takes a moment; work on a separate map to keep the lock short.
    let (open, mut recovered) = {
        let mut session = lock(&state);
        (session.current()?, std::mem::take(&mut session.recovered))
    };
    let password = Some(password.as_str()).filter(|p| !p.is_empty());
    let before = recovered.len();
    let result = session::reveal(&open.carrier, password, &mut recovered);
    let opened = recovered.len() - before;
    if opened > 0 {
        let name = display_name(&open.path);
        record(&store, &open, Action::Opened, name, plural(opened, "item"));
    }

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
    store: Stored,
    index: usize,
) -> Reply<Option<String>> {
    let (name, open, data) = {
        let session = lock(&state);
        let item = session.recovered.get(&index).ok_or("Reveal it first")?;
        let name = if item.is_file {
            safe_filename(&item.filename)
        } else {
            format!("message-{index}.txt")
        };
        (name, session.current()?, item.data.clone())
    };
    let saved = save_bytes(&app, &window, &open.path, &name, &data)?;
    if let Some(name) = &saved {
        let detail = format!("Saved as {name}");
        let file = display_name(&open.path);
        record(&store, &open, Action::Extracted, file, detail);
    }
    Ok(saved)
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
pub fn analyze(state: Shared, store: Stored) -> Reply<Vec<FindingView>> {
    let open = lock(&state).current()?;
    let findings = analysis::analyze(&open.carrier);
    let signs = findings
        .iter()
        .filter(|f| !matches!(f.severity, Severity::Info))
        .count();
    let detail = match signs {
        0 => "No signs of hidden data".into(),
        n => format!("{} of hidden data", plural(n, "sign")),
    };
    let name = display_name(&open.path);
    record(&store, &open, Action::Analyzed, name, detail);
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
    store: Stored,
) -> Reply<Option<SanitizeView>> {
    let open = lock(&state).current()?;
    let result = open.carrier.sanitize(open.carrier.format()).map_err(text)?;
    let Some(path) = ask_save_copy(&app, &window, "Save the clean file", &open, "clean")? else {
        return Ok(None);
    };
    let name = finish(&state, &open, path, &result.bytes)?;
    let detail = format!("Clean copy of {}", display_name(&open.path));
    record(&store, &open, Action::Cleaned, name.clone(), detail);
    Ok(Some(SanitizeView {
        name,
        payloads: result.payloads,
        trailing_bytes: result.trailing_bytes,
    }))
}

/// Forget the open file, queued files, encoded result and everything recovered,
/// and drop the history unless it is being kept.
#[tauri::command(async)]
pub fn clear_session(state: Shared, store: Stored) {
    *lock(&state) = Session::default();
    let mut store = lock(&store);
    if !store.settings.keep_history {
        store.events.clear();
    }
}

#[tauri::command(async)]
pub fn load_settings(store: Stored) -> Settings {
    lock(&store).settings.clone()
}

#[tauri::command(async)]
pub fn save_settings(store: Stored, settings: Settings) -> Reply<Settings> {
    let mut store = lock(&store);
    store.set_settings(settings).map_err(text)?;
    Ok(store.settings.clone())
}

#[tauri::command(async)]
pub fn list_history(store: Stored) -> Vec<Event> {
    lock(&store).events.clone()
}

#[tauri::command(async)]
pub fn clear_history(store: Stored) -> Reply<bool> {
    lock(&store).clear_history().map_err(text)?;
    Ok(true)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountView {
    username: Option<String>,
    has_vault: bool,
    signed_in: bool,
}

fn account_view(store: &Store) -> AccountView {
    AccountView {
        username: store.username(),
        has_vault: vault::exists(&store.vault_dir()),
        signed_in: store.account.is_some(),
    }
}

#[tauri::command(async)]
pub fn account_status(store: Stored) -> AccountView {
    account_view(&lock(&store))
}

#[tauri::command(async)]
pub fn account_create(
    state: Shared,
    store: Stored,
    username: String,
    password: String,
) -> Reply<AccountView> {
    let mut store = lock(&store);
    store.create_account(&username, Zeroizing::new(password))?;
    // A new account must not see work left behind by whoever was here before.
    let mut session = lock(&state);
    *session = Session {
        startup_file: session.startup_file.take(),
        ..Session::default()
    };
    Ok(account_view(&store))
}

#[tauri::command(async)]
pub fn sign_in(store: Stored, username: String, password: String) -> Reply<AccountView> {
    let mut store = lock(&store);
    store.sign_in(&username, Zeroizing::new(password))?;
    Ok(account_view(&store))
}

/// Lock the app. Unfinished work stays in memory for the next sign in.
#[tauri::command(async)]
pub fn sign_out(store: Stored) -> AccountView {
    let mut store = lock(&store);
    store.account = None;
    account_view(&store)
}

#[tauri::command(async)]
pub fn change_password(store: Stored, current: String, new: String) -> Reply<bool> {
    let current = Zeroizing::new(current);
    lock(&store).change_password(&current, Zeroizing::new(new))?;
    Ok(true)
}

/// Delete the account and its vault. Works while locked, because a forgotten
/// password leaves nothing else to do with them.
#[tauri::command(async)]
pub fn delete_account(state: Shared, store: Stored) -> Reply<AccountView> {
    *lock(&state) = Session::default();
    let mut store = lock(&store);
    store.delete_account().map_err(text)?;
    Ok(account_view(&store))
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultItem {
    id: String,
    name: String,
    format: String,
    size: usize,
    added: u64,
    note: String,
    lock: Option<Lock>,
    contents: Option<Vec<String>>,
    /// There is a stored password worth showing: not the current account one.
    has_password: bool,
}

fn vault_view(store: &Store) -> Reply<Vec<VaultItem>> {
    let account = store.account()?;
    let items = account.vault.items()?.into_iter();
    Ok(items
        .map(|i| VaultItem {
            has_password: !i.password.is_empty() && i.password != account.password,
            id: i.id,
            name: i.name,
            format: i.format.to_uppercase(),
            size: i.size,
            added: i.added,
            note: i.note,
            lock: i.lock,
            contents: i.contents,
        })
        .collect())
}

#[tauri::command(async)]
pub fn vault_status(store: Stored) -> Reply<Vec<VaultItem>> {
    vault_view(&lock(&store))
}

/// What was learned about a file on its way into the vault.
struct Inspection {
    lock: Lock,
    /// The account password opens at least some of it.
    useful: bool,
    contents: Vec<String>,
}

/// Find out what is in a file and what opens it.
fn inspect(carrier: &Carrier, account_password: &str) -> Reply<Inspection> {
    let mut opened = BTreeMap::new();
    let result = match session::reveal(carrier, Some(account_password), &mut opened) {
        Ok(result) => result,
        Err(HideAndSeekError::NoDataFound) => {
            return Ok(Inspection {
                lock: Lock::Open,
                useful: false,
                contents: Vec::new(),
            })
        }
        Err(e) => return Err(text(e)),
    };
    let useful = result.unlocked_now > 0;
    let lock = match (result.locked.is_empty(), useful) {
        (false, _) => Lock::Own,
        (true, true) => Lock::Account,
        (true, false) => Lock::Open,
    };
    Ok(Inspection {
        lock,
        useful,
        contents: session::contents(carrier, &opened).map_err(text)?,
    })
}

/// Store the open file, or the encoded result that has not been saved yet.
#[tauri::command(async)]
pub fn vault_add(
    state: Shared,
    store: Stored,
    encoded: bool,
    note: String,
) -> Reply<Vec<VaultItem>> {
    let password = lock(&store).account()?.password.clone();
    let (name, format, data) = {
        let session = lock(&state);
        if encoded {
            let encoded = session.encoded.as_ref().ok_or("Encode something first")?;
            let name = suggested_name(&encoded.source, "copy");
            (name, encoded.source.carrier.format(), encoded.bytes.clone())
        } else {
            let open = session.current()?;
            let carrier = &open.carrier;
            (
                display_name(&open.path),
                carrier.format(),
                carrier.bytes().to_vec(),
            )
        }
    };
    let carrier = Carrier::from_bytes(format, data);
    let found = inspect(&carrier, &password)?;
    let item = vault::Item {
        id: String::new(),
        name,
        format: format.extensions()[0].into(),
        size: 0,
        added: now(),
        note: note.trim().into(),
        password: if found.useful {
            password
        } else {
            Zeroizing::default()
        },
        lock: Some(found.lock),
        contents: Some(found.contents),
    };
    let store = lock(&store);
    store.account()?.vault.add(item, carrier.bytes())?;
    vault_view(&store)
}

/// Open a stored file, unlocking what is inside if signing in is enough for it.
#[tauri::command(async)]
pub fn vault_open(state: Shared, store: Stored, id: String) -> Reply<CarrierView> {
    let (item, mut data) = lock(&store).account()?.vault.get(&id)?;
    let format = CarrierFormat::from_extension(&Path::new("file").with_extension(&item.format))
        .ok_or("The vault is damaged")?;
    let carrier = Carrier::from_bytes(format, std::mem::take(&mut *data));
    let (open, view) = OpenCarrier::new(item.name.into(), carrier, true).map_err(text)?;
    let mut recovered = BTreeMap::new();
    if !item.password.is_empty() {
        session::reveal(&open.carrier, Some(&item.password), &mut recovered).map_err(text)?;
    }
    if item.contents.is_none() {
        // Stored by an older version; note it for the list. Opening matters more.
        if let (Ok(account), Ok(contents)) = (
            lock(&store).account(),
            session::contents(&open.carrier, &recovered),
        ) {
            let _ = account.vault.set_contents(&id, &contents);
        }
    }
    let mut session = lock(&state);
    session.set_carrier(open);
    session.recovered = recovered;
    Ok(view)
}

/// The password stored with a file, for opening copies saved elsewhere.
#[tauri::command(async)]
pub fn vault_password(store: Stored, id: String) -> Reply<String> {
    let items = lock(&store).account()?.vault.items()?;
    let item = items.iter().find(|i| i.id == id);
    Ok(item
        .ok_or("That file is no longer in the vault")?
        .password
        .to_string())
}

/// Save a decrypted copy of a stored file.
#[tauri::command(async)]
pub fn vault_export(
    app: AppHandle,
    window: WebviewWindow,
    store: Stored,
    id: String,
) -> Reply<Option<String>> {
    let (item, data) = lock(&store).account()?.vault.get(&id)?;
    let name = safe_filename(&item.name);
    save_bytes(&app, &window, Path::new(""), &name, &data)
}

#[tauri::command(async)]
pub fn vault_remove(store: Stored, id: String) -> Reply<Vec<VaultItem>> {
    let store = lock(&store);
    store.account()?.vault.remove(&id)?;
    vault_view(&store)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_what_is_in_a_file_and_what_opens_it() {
        let check = |carrier: &Carrier, password: &str| {
            let found = inspect(carrier, password).unwrap();
            (found.lock, found.useful, found.contents.join(", "))
        };
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../core/tests/fixtures/v1.png");
        // Holds one open item and one locked with "pw".
        let original = Carrier::open(&fixture).unwrap();
        let all = "Message, secret.txt".to_string();
        assert_eq!(check(&original, "pw"), (Lock::Account, true, all));
        let some = "Message, Locked file".to_string();
        assert_eq!(check(&original, "no"), (Lock::Own, false, some));

        let format = original.format();
        let clean = Carrier::from_bytes(format, original.sanitize(format).unwrap().bytes);
        assert_eq!(check(&clean, "pw"), (Lock::Open, false, String::new()));

        let secret = [Secret {
            data: b"x",
            filename: None,
        }];
        let protection = Protection {
            encryption: Some((EncryptionAlgorithm::XChaCha20Poly1305, "account")),
            compress: false,
        };
        let mixed = original.hide(&secret, &protection, format).unwrap();
        let mixed = Carrier::from_bytes(format, mixed);
        let some = "Message, Locked file, Message".to_string();
        assert_eq!(check(&mixed, "account"), (Lock::Own, true, some));
    }
}
