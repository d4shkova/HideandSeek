//! The Stego Vault: files kept encrypted on disk behind the account password.
//!
//! A random data key encrypts everything. The account password only wraps that
//! key, so changing it does not mean encrypting every file again.
//!
//! `index` is magic, salt, nonce + wrapped data key, nonce + encrypted list.
//! Each file is `<id>.item`: nonce + encrypted bytes, bound to its id.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use hideandseek_core::crypto::{cipher, kdf};
use hideandseek_core::fsutil::write_atomic;
use hideandseek_core::{EncryptionAlgorithm, HideAndSeekError, Zeroizing};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::store::{private_dir, remove_if_present};

const MAGIC: &[u8; 8] = b"HSVAULT1";
const SALT: usize = 16;
const NONCE: usize = 24;
const TAG: usize = 16;
/// Where the encrypted list starts.
const LIST: usize = MAGIC.len() + SALT + NONCE + 32 + TAG;
const ALGORITHM: EncryptionAlgorithm = EncryptionAlgorithm::XChaCha20Poly1305;
const KDF_VERSION: u8 = 2;
pub const WRONG: &str = "Wrong username or password";
pub const MIN_PASSWORD: usize = 8;

type Key = Zeroizing<[u8; 32]>;
type Reply<T> = Result<T, String>;

/// What it takes to open the data hidden inside a stored file.
#[derive(Clone, Copy, PartialEq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lock {
    /// Nothing inside is encrypted.
    Open,
    /// Hidden with the account password, so signing in is enough.
    Account,
    /// Has a password of its own, which is not stored and must be typed.
    Own,
}

/// One stored file. The list of these is itself encrypted.
#[derive(Clone, Serialize, Deserialize)]
pub struct Item {
    pub id: String,
    pub name: String,
    /// File extension of the carrier format, such as `png`.
    pub format: String,
    pub size: usize,
    /// Seconds since 1970.
    pub added: u64,
    pub note: String,
    /// The account password as it was when this file was stored, so the file
    /// still opens after it changes. Empty for files that need their own.
    pub password: Zeroizing<String>,
    /// `None` for files stored before this was recorded.
    #[serde(default)]
    pub lock: Option<Lock>,
    /// What is hidden inside, one label each, such as `Message` or a file name.
    /// `None` for files stored before this was recorded.
    #[serde(default)]
    pub contents: Option<Vec<String>>,
}

/// An unlocked vault. The list is read from disk each time, so two windows of
/// the app cannot overwrite each other's additions with an old copy.
pub struct Vault {
    dir: PathBuf,
    key: Key,
}

fn text(e: impl Into<HideAndSeekError>) -> String {
    e.into().to_string()
}

fn index_path(dir: &Path) -> PathBuf {
    dir.join("index")
}

pub fn exists(dir: &Path) -> bool {
    index_path(dir).exists()
}

fn random_key() -> Key {
    let mut key = Zeroizing::new([0; 32]);
    rand::rngs::OsRng.fill_bytes(key.as_mut());
    key
}

fn seal(key: &Key, data: &[u8], aad: &[u8]) -> Reply<Vec<u8>> {
    let mut out = cipher::generate_nonce(ALGORITHM);
    let sealed = cipher::encrypt(ALGORITHM, key, &out, data, aad).map_err(text)?;
    out.extend(sealed);
    Ok(out)
}

fn unseal(key: &Key, data: &[u8], aad: &[u8]) -> Reply<Zeroizing<Vec<u8>>> {
    let damaged = || "The vault is damaged".to_string();
    let (nonce, sealed) = data.split_at_checked(NONCE).ok_or_else(damaged)?;
    cipher::decrypt(ALGORITHM, key, nonce, sealed, aad)
        .map(Zeroizing::new)
        .map_err(|_| damaged())
}

fn check_strength(password: &str) -> Reply<()> {
    if password.chars().count() < MIN_PASSWORD {
        return Err(format!("Use at least {MIN_PASSWORD} characters"));
    }
    Ok(())
}

/// Everything before the list: the data key, wrapped by the account password.
fn wrap(key: &Key, password: &str) -> Reply<Vec<u8>> {
    let salt = kdf::generate_salt();
    let master = kdf::derive_key(password.as_bytes(), &salt, KDF_VERSION).map_err(text)?;
    let mut head = MAGIC.to_vec();
    head.extend(&salt);
    head.extend(seal(&master, key.as_ref(), MAGIC)?);
    Ok(head)
}

fn read_index(dir: &Path) -> Reply<Vec<u8>> {
    let index = fs::read(index_path(dir)).map_err(text)?;
    if index.len() < LIST || !index.starts_with(MAGIC) {
        return Err("The vault is damaged, or was made by a newer version".into());
    }
    Ok(index)
}

fn unwrap(index: &[u8], password: &str) -> Reply<Key> {
    let salt = &index[MAGIC.len()..][..SALT];
    let master = kdf::derive_key(password.as_bytes(), salt, KDF_VERSION).map_err(text)?;
    let plain = unseal(&master, &index[MAGIC.len() + SALT..LIST], MAGIC).map_err(|_| WRONG)?;
    let mut key = Zeroizing::new([0; 32]);
    key.copy_from_slice(&plain);
    Ok(key)
}

impl Vault {
    pub fn create(dir: &Path, password: &str) -> Reply<Self> {
        check_strength(password)?;
        if exists(dir) {
            return Err("There is already a vault".into());
        }
        private_dir(dir).map_err(text)?;
        let vault = Self {
            dir: dir.into(),
            key: random_key(),
        };
        vault.write(wrap(&vault.key, password)?, &[])?;
        Ok(vault)
    }

    pub fn unlock(dir: &Path, password: &str) -> Reply<Self> {
        let index = read_index(dir)?;
        let vault = Self {
            dir: dir.into(),
            key: unwrap(&index, password)?,
        };
        vault.list(&index)?;
        Ok(vault)
    }

    fn list(&self, index: &[u8]) -> Reply<Vec<Item>> {
        let plain = unseal(&self.key, &index[LIST..], b"index")?;
        serde_json::from_slice(&plain).map_err(|_| "The vault is damaged".into())
    }

    fn write(&self, mut head: Vec<u8>, items: &[Item]) -> Reply<()> {
        let plain = Zeroizing::new(serde_json::to_vec(items).map_err(|e| e.to_string())?);
        head.extend(seal(&self.key, &plain, b"index")?);
        write_atomic(&index_path(&self.dir), &head).map_err(text)
    }

    /// Read the list, change it and write it back.
    fn update(&self, change: impl FnOnce(&mut Vec<Item>)) -> Reply<()> {
        let mut index = read_index(&self.dir)?;
        let mut items = self.list(&index)?;
        change(&mut items);
        index.truncate(LIST);
        self.write(index, &items)
    }

    fn item_path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.item"))
    }

    pub fn items(&self) -> Reply<Vec<Item>> {
        self.list(&read_index(&self.dir)?)
    }

    /// Store a file. The id and size in `item` are filled in here.
    pub fn add(&self, mut item: Item, data: &[u8]) -> Reply<()> {
        self.items()?; // fail before writing if the vault is gone or replaced
        item.id = kdf::generate_salt()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        item.size = data.len();
        let path = self.item_path(&item.id);
        let sealed = seal(&self.key, data, item.id.as_bytes())?;
        write_atomic(&path, &sealed).map_err(text)?;
        let result = self.update(|items| items.push(item));
        if result.is_err() {
            let _ = fs::remove_file(path);
        }
        result
    }

    pub fn get(&self, id: &str) -> Reply<(Item, Zeroizing<Vec<u8>>)> {
        // Looked up in the list, so `id` can never name some other file.
        let mut items = self.items()?.into_iter();
        let item = items
            .find(|i| i.id == id)
            .ok_or("That file is no longer in the vault")?;
        let sealed = fs::read(self.item_path(&item.id)).map_err(text)?;
        let data = unseal(&self.key, &sealed, item.id.as_bytes())?;
        Ok((item, data))
    }

    pub fn set_contents(&self, id: &str, contents: &[String]) -> Reply<()> {
        self.update(|items| {
            for item in items.iter_mut().filter(|i| i.id == id) {
                item.contents = Some(contents.to_vec());
            }
        })
    }

    pub fn remove(&self, id: &str) -> Reply<()> {
        if !self.items()?.iter().any(|i| i.id == id) {
            return Err("That file is no longer in the vault".into());
        }
        self.update(|items| items.retain(|i| i.id != id))?;
        remove_if_present(&self.item_path(id)).map_err(text)
    }
}

pub fn change_password(dir: &Path, current: &str, new: &str) -> Reply<()> {
    check_strength(new)?;
    let vault = Vault::unlock(dir, current)?;
    let head = wrap(&vault.key, new)?;
    vault.write(head, &vault.items()?)
}

/// Delete the vault. Only files the vault made are touched. The index goes
/// first: without the wrapped key in it, nothing else can be decrypted.
pub fn destroy(dir: &Path) -> io::Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    remove_if_present(&index_path(dir))?;
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_some_and(|e| e == "item") {
            remove_if_present(&path)?;
        }
    }
    let _ = fs::remove_dir(dir); // stays if something else is in it
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(name: &str) -> Item {
        Item {
            id: String::new(),
            name: name.into(),
            format: "png".into(),
            size: 0,
            added: 1,
            note: "a note".into(),
            password: Zeroizing::new("hunter2".into()),
            lock: Some(Lock::Account),
            contents: None,
        }
    }

    #[test]
    fn stores_and_returns_files_across_password_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("vault");
        assert!(!exists(&dir));
        assert!(Vault::create(&dir, "short").is_err());
        let vault = Vault::create(&dir, "first password").unwrap();
        assert!(Vault::create(&dir, "first password").is_err());
        vault.add(item("a.png"), b"picture one").unwrap();

        // A second window adding a file must not lose the first one's.
        let other = Vault::unlock(&dir, "first password").unwrap();
        other.add(item("b.png"), b"picture two").unwrap();
        assert_eq!(vault.items().unwrap().len(), 2);

        assert!(change_password(&dir, "wrong password", "second password").is_err());
        change_password(&dir, "first password", "second password").unwrap();
        assert!(Vault::unlock(&dir, "first password").is_err());
        let vault = Vault::unlock(&dir, "second password").unwrap();
        let id = vault.items().unwrap()[0].id.clone();
        let (found, data) = vault.get(&id).unwrap();
        assert_eq!(
            (found.name.as_str(), &data[..]),
            ("a.png", &b"picture one"[..])
        );
        assert_eq!(found.password.as_str(), "hunter2");
        vault.set_contents(&id, &["Message".into()]).unwrap();
        let items = vault.items().unwrap();
        assert_eq!(items[0].contents.as_deref().unwrap(), ["Message"]);
        assert!(items[1].contents.is_none());

        vault.remove(&id).unwrap();
        assert!(vault.get(&id).is_err() && vault.remove(&id).is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    }

    #[test]
    fn nothing_readable_is_on_disk_and_tampering_is_noticed() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = Vault::create(tmp.path(), "a password").unwrap();
        vault.add(item("name.png"), b"picture one").unwrap();
        vault.add(item("name.png"), b"picture two").unwrap();
        for entry in fs::read_dir(tmp.path()).unwrap() {
            let bytes = fs::read(entry.unwrap().path()).unwrap();
            for secret in [&b"name.png"[..], b"a note", b"hunter2", b"picture"] {
                assert!(!bytes.windows(secret.len()).any(|w| w == secret));
            }
        }
        // Swapping two stored files is caught because each is bound to its id.
        let items = vault.items().unwrap();
        fs::copy(vault.item_path(&items[1].id), vault.item_path(&items[0].id)).unwrap();
        assert!(vault.get(&items[0].id).is_err());

        for damaged in [&b"HSVAULT1"[..], b"", b"garbage"] {
            fs::write(index_path(tmp.path()), damaged).unwrap();
            assert!(Vault::unlock(tmp.path(), "a password").is_err());
        }
    }

    #[test]
    fn reads_items_stored_before_locks_were_recorded() {
        let old =
            r#"{"id":"1","name":"a","format":"png","size":1,"added":1,"note":"","password":"p"}"#;
        assert_eq!(serde_json::from_str::<Item>(old).unwrap().lock, None);
    }

    #[test]
    fn destroy_leaves_files_it_did_not_make() {
        let tmp = tempfile::tempdir().unwrap();
        let vault = Vault::create(tmp.path(), "a password").unwrap();
        vault.add(item("a.png"), b"x").unwrap();
        fs::write(tmp.path().join("mine.txt"), b"keep").unwrap();
        destroy(tmp.path()).unwrap();
        assert!(!exists(tmp.path()));
        assert!(vault.add(item("b.png"), b"x").is_err());
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
        destroy(&tmp.path().join("missing")).unwrap();
    }
}
