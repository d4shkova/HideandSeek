//! Settings and history. Settings are written once changed; history stays in
//! memory unless the user asks to keep it.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use hideandseek_core::fsutil::write_atomic;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::commands::Algorithm;
use crate::vault::Vault;

const MAX_EVENTS: usize = 500;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    /// Encryption selected for new data.
    algorithm: Algorithm,
    compress: bool,
    /// Lock the vault after this long without activity; 0 means never.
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

pub struct Store {
    dir: PathBuf,
    pub settings: Settings,
    pub events: Vec<Event>,
    pub vault: Option<Vault>,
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
            vault: None,
        }
    }

    pub fn vault_dir(&self) -> PathBuf {
        self.dir.join("vault")
    }

    pub fn vault(&self) -> Result<&Vault, String> {
        self.vault.as_ref().ok_or("Unlock the vault first".into())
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
        match fs::remove_file(self.dir.join("history.json")) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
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
