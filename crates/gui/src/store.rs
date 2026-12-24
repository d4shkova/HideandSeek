//! The local account, settings and history. Settings are written once changed; history stays in
//! memory unless the user asks to keep it.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use hideandseek_core::fsutil::{printable, write_atomic};
use hideandseek_core::Zeroizing;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::commands::Algorithm;
use crate::vault::{self, Vault, WRONG};

const MAX_EVENTS: usize = 500;

type Reply = Result<(), String>;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    /// Encryption selected for new data.
    algorithm: Algorithm,
    compress: bool,
    /// Lock the app after this long without activity; 0 means never.
    lock_minutes: u32,
    /// Keep history on disk between runs.
    pub keep_history: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            algorithm: Algorithm::XChaCha20,
            compress: true,
            lock_minutes: 10,
            keep_history: false,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Hid,
    Opened,
    Extracted,
    Analyzed,
    Cleaned,
}

/// Something that was done. Never holds passwords, messages or full paths.
#[derive(Clone, Serialize, Deserialize)]
pub struct Event {
    /// Seconds since 1970.
    time: u64,
    action: Action,
    file: String,
    detail: String,
}

pub struct Account {
    pub vault: Vault,
    /// Needed to hide data with it. Wiped from memory on sign out.
    pub password: Zeroizing<String>,
}

/// Public part of the account. The password is only ever checked by whether it
/// opens the vault; nothing derived from it is stored elsewhere.
#[derive(Default, Serialize, Deserialize)]
struct Profile {
    username: String,
}

pub struct Store {
    dir: PathBuf,
    pub settings: Settings,
    pub events: Vec<Event>,
    /// Present only while signed in.
    pub account: Option<Account>,
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Create a folder that other users of the machine cannot look into.
pub fn private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)?;
    // It may have existed already with looser permissions.
    #[cfg(unix)]
    fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    Ok(())
}

pub fn remove_if_present(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Missing or unreadable files count as empty.
fn read<T: DeserializeOwned + Default>(path: &Path) -> T {
    fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

impl Store {
    pub fn load(dir: PathBuf) -> Self {
        let settings: Settings = read(&dir.join("settings.json"));
        let events = if settings.keep_history {
            read(&dir.join("history.json"))
        } else {
            Vec::new()
        };
        Self {
            dir,
            settings,
            events,
            account: None,
        }
    }

    pub fn vault_dir(&self) -> PathBuf {
        self.dir.join("vault")
    }

    pub fn account(&self) -> Result<&Account, String> {
        self.account.as_ref().ok_or("Sign in first".into())
    }

    /// The account's name, or `None` if no account was made yet.
    pub fn username(&self) -> Option<String> {
        let profile: Profile = read(&self.dir.join("account.json"));
        Some(profile.username).filter(|name| !name.is_empty())
    }

    /// Make the account and its vault. A vault from before accounts existed is
    /// taken over, provided `password` is its master password.
    pub fn create_account(&mut self, username: &str, password: Zeroizing<String>) -> Reply {
        let username = printable(username.trim());
        if username.is_empty() || username.chars().count() > 64 {
            return Err("Choose a username of up to 64 characters".into());
        }
        let dir = self.vault_dir();
        let exists = vault::exists(&dir);
        if exists && self.username().is_some() {
            return Err("There is already an account".into());
        }
        let vault = if exists {
            Vault::unlock(&dir, &password).map_err(|e| match e.as_str() {
                WRONG => "That is not the vault's master password".into(),
                _ => e,
            })?
        } else {
            Vault::create(&dir, &password)?
        };
        self.write("account.json", &Profile { username })
            .map_err(|e| e.to_string())?;
        self.account = Some(Account { vault, password });
        Ok(())
    }

    pub fn sign_in(&mut self, username: &str, password: Zeroizing<String>) -> Reply {
        let vault = Vault::unlock(&self.vault_dir(), &password)?;
        let expected = self.username().unwrap_or_default();
        if expected.to_lowercase() != username.trim().to_lowercase() {
            return Err(WRONG.into());
        }
        self.account = Some(Account { vault, password });
        Ok(())
    }

    pub fn change_password(&mut self, current: &str, new: Zeroizing<String>) -> Reply {
        let dir = self.vault_dir();
        vault::change_password(&dir, current, &new).map_err(|e| match e.as_str() {
            WRONG => "The current password is wrong".into(),
            _ => e,
        })?;
        if let Some(account) = &mut self.account {
            account.password = new;
        }
        Ok(())
    }

    /// Delete the account, everything in its vault, and the history.
    pub fn delete_account(&mut self) -> io::Result<()> {
        self.account = None;
        vault::destroy(&self.vault_dir())?;
        remove_if_present(&self.dir.join("account.json"))?;
        self.clear_history()
    }

    fn write(&self, name: &str, value: &impl Serialize) -> io::Result<()> {
        private_dir(&self.dir)?;
        write_atomic(&self.dir.join(name), &serde_json::to_vec_pretty(value)?)
    }

    pub fn set_settings(&mut self, settings: Settings) -> io::Result<()> {
        self.write("settings.json", &settings)?;
        self.settings = settings;
        self.sync_history()
    }

    /// Make the history on disk match the one in memory, or be absent.
    fn sync_history(&self) -> io::Result<()> {
        if self.settings.keep_history && !self.events.is_empty() {
            return self.write("history.json", &self.events);
        }
        remove_if_present(&self.dir.join("history.json"))
    }

    pub fn record(&mut self, action: Action, file: String, detail: String) {
        // Returning to a page repeats the scan; that is not a new event.
        if let Some(last) = self.events.last_mut() {
            if action == Action::Analyzed && last.action == action && last.file == file {
                self.events.pop();
            }
        }
        self.events.push(Event {
            time: now(),
            action,
            file,
            detail,
        });
        let extra = self.events.len().saturating_sub(MAX_EVENTS);
        self.events.drain(..extra);
        // The work itself succeeded, so a full disk here is not worth an error.
        let _ = self.sync_history();
    }

    pub fn clear_history(&mut self) -> io::Result<()> {
        self.events.clear();
        self.sync_history()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(store: &mut Store, file: &str) {
        store.record(Action::Hid, file.into(), String::new());
    }

    fn secret(password: &str) -> Zeroizing<String> {
        Zeroizing::new(password.into())
    }

    #[test]
    fn account_life_cycle() {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = Store::load(tmp.path().into());
        assert!(store
            .create_account("  ", secret("first password"))
            .is_err());
        assert!(store.create_account("Sam", secret("short")).is_err());
        assert!(store.username().is_none());
        store
            .create_account(" Sam ", secret("first password"))
            .unwrap();
        assert!(store
            .create_account("Eve", secret("first password"))
            .is_err());

        let mut store = Store::load(tmp.path().into());
        assert!(store.account.is_none());
        assert_eq!(store.username().as_deref(), Some("Sam"));
        assert!(store.sign_in("Eve", secret("first password")).is_err());
        assert!(store.sign_in("Sam", secret("wrong password")).is_err());
        assert!(store.account.is_none());
        store.sign_in("sam", secret("first password")).unwrap();

        assert!(store
            .change_password("nope", secret("second password"))
            .is_err());
        store
            .change_password("first password", secret("second password"))
            .unwrap();
        assert_eq!(
            store.account().unwrap().password.as_str(),
            "second password"
        );
        assert!(store.sign_in("Sam", secret("first password")).is_err());

        store.delete_account().unwrap();
        assert!(store.username().is_none() && store.account.is_none());
        assert!(!vault::exists(&store.vault_dir()));
    }

    #[test]
    fn a_vault_from_before_accounts_is_taken_over() {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = Store::load(tmp.path().into());
        Vault::create(&store.vault_dir(), "old master").unwrap();
        assert!(store
            .create_account("Sam", secret("a new password"))
            .is_err());
        assert!(store.username().is_none());
        store.create_account("Sam", secret("old master")).unwrap();
        store.sign_in("Sam", secret("old master")).unwrap();
    }

    #[test]
    fn history_reaches_disk_only_when_asked() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("data");
        let mut store = Store::load(dir.clone());
        record(&mut store, "a.png");
        assert!(!dir.exists());

        let keep = |keep_history| Settings {
            keep_history,
            ..Settings::default()
        };
        store.set_settings(keep(true)).unwrap();
        record(&mut store, "b.png");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        assert_eq!(Store::load(dir.clone()).events.len(), 2);

        store.set_settings(keep(false)).unwrap();
        assert!(!dir.join("history.json").exists());
        assert_eq!(store.events.len(), 2);

        store.set_settings(keep(true)).unwrap();
        store.clear_history().unwrap();
        assert!(!dir.join("history.json").exists());
    }

    #[test]
    fn history_is_capped_and_repeat_scans_are_merged() {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = Store::load(tmp.path().into());
        for _ in 0..3 {
            store.record(Action::Analyzed, "a.png".into(), String::new());
        }
        assert_eq!(store.events.len(), 1);
        for _ in 0..MAX_EVENTS + 5 {
            record(&mut store, "a.png");
        }
        assert_eq!(store.events.len(), MAX_EVENTS);
    }

    #[test]
    fn damaged_or_older_settings_fall_back_to_defaults() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("settings.json");
        fs::write(&path, b"not json").unwrap();
        assert_eq!(Store::load(tmp.path().into()).settings.lock_minutes, 10);
        fs::write(&path, br#"{"lockMinutes": 5}"#).unwrap();
        let settings = Store::load(tmp.path().into()).settings;
        assert!(settings.lock_minutes == 5 && settings.compress);
    }
}
