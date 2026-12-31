//! Where this computer's approval identity is kept.
//!
//! The identity is two long-lived private keys (`passlane-approval` SPEC
//! §2). Their home is the operating system's keychain where there is one
//! — the Keychain on macOS, Credential Manager on Windows, the Secret
//! Service on Linux — and `approval_identity.json` then holds public
//! material only: the two public keys, which also name the keychain item.
//! Where there is no keychain (a Linux login without a Secret Service),
//! or when `PASSLANE_APPROVAL_IDENTITY_STORE=file` asks for it, the keys
//! stay in that file, owner-only, as before.
//!
//! The environment names where the keys are to live, and [`load`] moves
//! them there when they are somewhere else: an identity file that still
//! holds private keys is moved into the keychain once (written, read
//! back, compared, and only then replaced by the public form), and with
//! `…_STORE=file` a keychain identity is moved back into the file — the
//! route for carrying an identity to another computer. A run that finds
//! the keys where they belong writes nothing.
//!
//! A keychain read can wait on a permission dialog. Without a terminal
//! nobody answers one, so the read is bounded there and the command ends
//! with an error instead of waiting.

use std::path::Path;
use std::time::Duration;

use passlane_approval::encoding::{hex_decode, hex_encode};
use passlane_approval::keys::IdentityKeys;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// The identity file, in both of its forms.
pub(crate) const IDENTITY_FILENAME: &str = "approval_identity.json";
const LOCK_FILENAME: &str = "approval_identity.json.lock";

/// The keychain service the identity is stored under; the account is the
/// identity's encryption key id.
const KEYCHAIN_SERVICE: &str = "passlane_approval_identity";
/// Overrides [`KEYCHAIN_SERVICE`], so that tests and scratch runs never
/// share items with the real ones.
const KEYCHAIN_SERVICE_ENV: &str = "PASSLANE_APPROVAL_KEYCHAIN_SERVICE";
/// `file` keeps the private keys in the identity file; `keychain` (the
/// default wherever there is one) keeps them in the keychain.
pub(crate) const STORE_ENV: &str = "PASSLANE_APPROVAL_IDENTITY_STORE";

/// How long a keychain read may take when there is no terminal.
const KEYCHAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Where the private keys are to live.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Home {
    Keychain,
    File,
}

/// The home the environment asks for. `has_keychain` is asked only when
/// its answer decides: whether this system has a keychain that keeps an
/// item between runs ([`crate::keychain::is_available`]).
///
/// An identity file that says its keys are in the keychain is read from
/// the keychain whatever the home: a login that cannot reach the
/// keychain (SSH into a desktop machine, say) then gets an error, never a
/// second identity.
fn home_from(store: Option<&str>, has_keychain: impl Fn() -> bool) -> Result<Home, String> {
    match store.map(str::trim).filter(|s| !s.is_empty()) {
        None if has_keychain() => Ok(Home::Keychain),
        None => Ok(Home::File),
        Some(s) if s.eq_ignore_ascii_case("file") => Ok(Home::File),
        Some(s) if s.eq_ignore_ascii_case("keychain") => {
            if has_keychain() {
                Ok(Home::Keychain)
            } else {
                Err(format!(
                    "{STORE_ENV}=keychain: there is no keychain on this system; the approval \
                     identity is kept in {IDENTITY_FILENAME}"
                ))
            }
        }
        Some(other) => Err(format!(
            "{STORE_ENV}='{other}' is not a store: use 'keychain' or 'file'"
        )),
    }
}

/// A place that keeps one secret string per account.
pub(crate) trait SecretStore {
    /// The stored secret; `None` when the account has none.
    fn get(&self, account: &str) -> Result<Option<Zeroizing<String>>, String>;
    fn set(&self, account: &str, secret: &str) -> Result<(), String>;
    /// Removes the secret; an account without one is not an error.
    fn delete(&self, account: &str) -> Result<(), String>;
}

/// The operating system's keychain.
pub(crate) struct OsKeychain {
    service: String,
    /// The longest a read may take; `None` waits as long as it takes.
    bound: Option<Duration>,
}

impl OsKeychain {
    fn for_this_run() -> Self {
        Self {
            service: std::env::var(KEYCHAIN_SERVICE_ENV)
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| KEYCHAIN_SERVICE.to_string()),
            bound: (!crate::actions::at_a_terminal()).then_some(KEYCHAIN_TIMEOUT),
        }
    }

    fn entry(&self, account: &str) -> Result<keyring::Entry, String> {
        keyring::Entry::new(&self.service, account).map_err(|e| e.to_string())
    }
}

impl SecretStore for OsKeychain {
    fn get(&self, account: &str) -> Result<Option<Zeroizing<String>>, String> {
        let entry = self.entry(account)?;
        let read = move || match crate::keychain::store_call(|| entry.get_password()) {
            Ok(secret) => Ok(Some(Zeroizing::new(secret))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        };
        match self.bound {
            None => read(),
            Some(bound) => crate::keychain::answer_within(bound, read).unwrap_or_else(|| {
                Err(format!(
                    "the keychain did not answer within {} seconds — most likely it is \
                     showing a permission dialog, and this command has no terminal. Run a \
                     passlane command that uses approvals (such as 'passlane approvals \
                     list') at a terminal once and allow the access",
                    bound.as_secs()
                ))
            }),
        }
    }

    fn set(&self, account: &str, secret: &str) -> Result<(), String> {
        let entry = self.entry(account)?;
        crate::keychain::store_call(|| entry.set_password(secret)).map_err(|e| e.to_string())
    }

    fn delete(&self, account: &str) -> Result<(), String> {
        let entry = self.entry(account)?;
        match crate::keychain::store_call(|| entry.delete_credential()) {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// The identity file's public form: the keys are in the keychain.
#[derive(Serialize, Deserialize)]
struct PublicFile {
    /// Always `"keychain"`.
    store: String,
    /// SEC1 uncompressed public keys, hex.
    enc_pub: String,
    sig_pub: String,
}

/// The private keys as they are stored: in the file's private form, and
/// as the keychain item's value.
#[derive(Serialize, Deserialize)]
struct SecretKeys {
    enc_secret: String,
    sig_secret: String,
}

impl Drop for SecretKeys {
    fn drop(&mut self) {
        self.enc_secret.zeroize();
        self.sig_secret.zeroize();
    }
}

impl SecretKeys {
    fn of(keys: &IdentityKeys) -> Self {
        let (enc, sig) = keys.secret_bytes();
        Self {
            enc_secret: hex_encode(&enc),
            sig_secret: hex_encode(&sig),
        }
    }

    fn json(&self) -> Result<Zeroizing<String>, String> {
        serde_json::to_string(self)
            .map(Zeroizing::new)
            .map_err(|e| e.to_string())
    }

    fn keys(&self) -> Result<IdentityKeys, String> {
        let enc = Zeroizing::new(hex_decode(&self.enc_secret).map_err(|e| e.to_string())?);
        let sig = Zeroizing::new(hex_decode(&self.sig_secret).map_err(|e| e.to_string())?);
        IdentityKeys::from_bytes(&enc, &sig).map_err(|e| e.to_string())
    }
}

/// What the identity file holds.
enum OnDisk {
    Nothing,
    /// The private keys (the file home, and every identity made before
    /// the keychain home existed).
    Private(IdentityKeys),
    /// Public keys only: the private ones are in the keychain.
    Public(PublicFile),
}

fn read_file(path: &Path) -> Result<OnDisk, String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(OnDisk::Nothing),
        Err(e) => return Err(format!("could not read {}: {e}", path.display())),
    };
    if let Ok(secret) = serde_json::from_slice::<SecretKeys>(&bytes) {
        return secret.keys().map(OnDisk::Private);
    }
    match serde_json::from_slice::<PublicFile>(&bytes) {
        Ok(public) if public.store == "keychain" => Ok(OnDisk::Public(public)),
        Ok(public) => Err(format!(
            "{IDENTITY_FILENAME} names the store '{}', which this passlane does not know",
            public.store
        )),
        Err(e) => Err(format!("{IDENTITY_FILENAME} is not an identity file: {e}")),
    }
}

/// The identity's public encryption key as the file names it, without
/// the private keys being needed: `None` when there is no identity yet.
/// Nothing is created or moved, and the keychain is not read.
pub(crate) fn public_encryption_key(dir: &Path) -> Result<Option<Vec<u8>>, String> {
    match read_file(&dir.join(IDENTITY_FILENAME))? {
        OnDisk::Nothing => Ok(None),
        OnDisk::Private(keys) => Ok(Some(keys.encryption_public().to_vec())),
        OnDisk::Public(public) => passlane_approval::encoding::hex_decode(&public.enc_pub)
            .map(Some)
            .map_err(|e| format!("{IDENTITY_FILENAME} does not hold a public key: {e}")),
    }
}

fn public_file(keys: &IdentityKeys) -> PublicFile {
    PublicFile {
        store: "keychain".into(),
        enc_pub: hex_encode(&keys.encryption_public()),
        sig_pub: hex_encode(&public_signing_key(keys)),
    }
}

fn public_signing_key(keys: &IdentityKeys) -> Vec<u8> {
    keys.verifying_key().to_sec1_bytes().to_vec()
}

/// Whether `keys` are the keys `public` names.
fn matches(keys: &IdentityKeys, public: &PublicFile) -> bool {
    public.enc_pub == hex_encode(&keys.encryption_public())
        && public.sig_pub == hex_encode(&public_signing_key(keys))
}

/// The keychain account of an identity: its encryption key id.
fn account_of(public: &PublicFile) -> Result<String, String> {
    let enc = hex_decode(&public.enc_pub).map_err(|e| e.to_string())?;
    Ok(passlane_approval::keys::kid(b"enc", &enc))
}

/// Replace the identity file with `bytes`: a complete owner-only file
/// renamed into place, so no reader sees part of one.
fn replace_file(dir: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let tmp = dir.join(format!("{IDENTITY_FILENAME}.new"));
    let _ = std::fs::remove_file(&tmp);
    let written = (|| {
        let mut file = crate::store::create_private_file(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, dir.join(IDENTITY_FILENAME))
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.map_err(|e: std::io::Error| format!("could not write {IDENTITY_FILENAME}: {e}"))
}

/// Put `keys` into the keychain and prove they are there: the item is
/// read back and has to rebuild the same identity.
fn keep_in_keychain(
    keychain: &dyn SecretStore,
    keys: &IdentityKeys,
    public: &PublicFile,
) -> Result<(), String> {
    let account = account_of(public)?;
    keychain.set(&account, &SecretKeys::of(keys).json()?)?;
    let kept = from_keychain(keychain, public)
        .map_err(|e| format!("the keys were stored but could not be read back: {e}"))?;
    if matches(&kept, public) {
        Ok(())
    } else {
        Err("the keys read back from the keychain are not the ones that were stored".into())
    }
}

fn from_keychain(keychain: &dyn SecretStore, public: &PublicFile) -> Result<IdentityKeys, String> {
    let account = account_of(public)?;
    let Some(item) = keychain.get(&account)? else {
        return Err(format!(
            "the keychain has no item for this identity (account {account}). \
             {IDENTITY_FILENAME} says the private keys are in this computer's keychain: if \
             the file came from another computer, move the identity with \
             {STORE_ENV}=file there first (docs/features/agent-approvals.md); if the \
             keychain item was deleted, the identity is lost — remove {IDENTITY_FILENAME} \
             and pair again"
        ));
    };
    let secret: SecretKeys = serde_json::from_str(&item)
        .map_err(|e| format!("the keychain item of this identity is not usable: {e}"))?;
    let keys = secret.keys()?;
    if !matches(&keys, public) {
        return Err(format!(
            "the keys in the keychain (account {account}) are not the ones \
             {IDENTITY_FILENAME} names"
        ));
    }
    Ok(keys)
}

/// What [`load`] did besides loading, for the one notice a move gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Moved {
    No,
    IntoKeychain,
    IntoFile,
}

/// This computer's approval identity, made on first use, with its private
/// keys in `home` afterwards — moved there when they were elsewhere.
pub(crate) fn load(
    dir: &Path,
    home: Home,
    keychain: &dyn SecretStore,
) -> Result<(IdentityKeys, Moved), String> {
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    // One process at a time decides what the file holds: creation and
    // both moves happen under this lock, as creation always did.
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .read(true)
        .open(dir.join(LOCK_FILENAME))
        .map_err(|e| e.to_string())?;
    fs4::FileExt::lock(&lock).map_err(|e| e.to_string())?;

    let path = dir.join(IDENTITY_FILENAME);
    match (read_file(&path)?, home) {
        (OnDisk::Nothing, Home::File) => {
            let keys = IdentityKeys::generate(&mut OsRng).map_err(|e| e.to_string())?;
            replace_file(dir, SecretKeys::of(&keys).json()?.as_bytes())?;
            Ok((keys, Moved::No))
        }
        (OnDisk::Nothing, Home::Keychain) => {
            let keys = IdentityKeys::generate(&mut OsRng).map_err(|e| e.to_string())?;
            let public = public_file(&keys);
            keep_in_keychain(keychain, &keys, &public).map_err(|e| no_keychain(&e))?;
            replace_file(
                dir,
                &serde_json::to_vec(&public).map_err(|e| e.to_string())?,
            )?;
            Ok((keys, Moved::No))
        }
        (OnDisk::Private(keys), Home::File) => Ok((keys, Moved::No)),
        (OnDisk::Private(keys), Home::Keychain) => {
            let public = public_file(&keys);
            // The file gives up its keys only after the keychain has
            // been shown to hold them.
            keep_in_keychain(keychain, &keys, &public).map_err(|e| no_keychain(&e))?;
            replace_file(
                dir,
                &serde_json::to_vec(&public).map_err(|e| e.to_string())?,
            )?;
            Ok((keys, Moved::IntoKeychain))
        }
        (OnDisk::Public(public), Home::Keychain) => {
            Ok((from_keychain(keychain, &public)?, Moved::No))
        }
        (OnDisk::Public(public), Home::File) => {
            let keys = from_keychain(keychain, &public)?;
            replace_file(dir, SecretKeys::of(&keys).json()?.as_bytes())?;
            // The file holds the keys now; an item that could not be
            // removed is reported, and is no reason to fail the command.
            if let Err(e) = keychain.delete(&account_of(&public)?) {
                eprintln!(
                    "Warning: the approval identity is in {IDENTITY_FILENAME} now, but its \
                     keychain item could not be removed: {e}"
                );
            }
            Ok((keys, Moved::IntoFile))
        }
    }
}

fn no_keychain(why: &str) -> String {
    format!(
        "the approval identity's private keys could not be put into the keychain: {}. \
         Nothing was changed. To keep them in {IDENTITY_FILENAME} instead (owner-only, as a \
         plain file), set {STORE_ENV}=file",
        why.trim_end_matches('.')
    )
}

/// [`load`] for this run: the home the environment names, the real
/// keychain, and one notice on stderr when the keys were moved.
pub(crate) fn load_for_this_run(dir: &Path) -> Result<IdentityKeys, String> {
    // Unit tests never reach the real keychain: they keep their
    // identities in their scratch directories.
    let home = if cfg!(test) {
        Home::File
    } else {
        home_from(
            std::env::var(STORE_ENV).ok().as_deref(),
            crate::keychain::is_available,
        )?
    };
    let (keys, moved) = load(dir, home, &OsKeychain::for_this_run())?;
    match moved {
        Moved::No => {}
        Moved::IntoKeychain => eprintln!(
            "The approval identity's private keys were moved into the keychain. \
             {IDENTITY_FILENAME} now holds the public keys only."
        ),
        Moved::IntoFile => eprintln!(
            "The approval identity's private keys were moved out of the keychain into \
             {IDENTITY_FILENAME} ({STORE_ENV}=file)."
        ),
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    /// A keychain in memory, which can be told to fail or to forget.
    #[derive(Default)]
    struct FakeKeychain {
        items: RefCell<HashMap<String, String>>,
        refuse_writes: bool,
        /// Stores something else than it was given.
        corrupt_writes: bool,
        reads: RefCell<u32>,
        writes: RefCell<u32>,
    }

    impl SecretStore for FakeKeychain {
        fn get(&self, account: &str) -> Result<Option<Zeroizing<String>>, String> {
            *self.reads.borrow_mut() += 1;
            Ok(self
                .items
                .borrow()
                .get(account)
                .map(|s| Zeroizing::new(s.clone())))
        }
        fn set(&self, account: &str, secret: &str) -> Result<(), String> {
            if self.refuse_writes {
                return Err("A default keychain could not be found.".into());
            }
            *self.writes.borrow_mut() += 1;
            let stored = if self.corrupt_writes {
                SecretKeys::of(&IdentityKeys::generate(&mut OsRng).unwrap())
                    .json()
                    .unwrap()
                    .to_string()
            } else {
                secret.to_string()
            };
            self.items.borrow_mut().insert(account.to_string(), stored);
            Ok(())
        }
        fn delete(&self, account: &str) -> Result<(), String> {
            self.items.borrow_mut().remove(account);
            Ok(())
        }
    }

    fn file(dir: &Path) -> String {
        std::fs::read_to_string(dir.join(IDENTITY_FILENAME)).unwrap()
    }

    fn same(a: &IdentityKeys, b: &IdentityKeys) -> bool {
        a.secret_bytes() == b.secret_bytes()
    }

    /// An identity file as every passlane before the keychain home wrote
    /// it, through the protocol crate's own store.
    fn legacy_identity(dir: &Path) -> IdentityKeys {
        passlane_approval::store::load_or_generate_identity(dir, &mut OsRng).unwrap()
    }

    #[test]
    fn a_new_identity_goes_to_the_keychain_and_the_file_holds_public_keys_only() {
        let dir = tempfile::tempdir().unwrap();
        let keychain = FakeKeychain::default();
        let (keys, moved) = load(dir.path(), Home::Keychain, &keychain).unwrap();
        assert_eq!(moved, Moved::No);

        let on_disk = file(dir.path());
        assert!(!on_disk.contains("secret"), "{on_disk}");
        let (enc, sig) = keys.secret_bytes();
        assert!(!on_disk.contains(&hex_encode(&enc)));
        assert!(!on_disk.contains(&hex_encode(&sig)));
        assert!(on_disk.contains(&hex_encode(&keys.encryption_public())));
        assert_eq!(keychain.items.borrow().len(), 1);
        assert!(keychain.items.borrow().contains_key(&keys.encryption_kid()));

        // The next run reads the same identity and writes nothing.
        let (again, moved) = load(dir.path(), Home::Keychain, &keychain).unwrap();
        assert!(same(&keys, &again));
        assert_eq!(moved, Moved::No);
        assert_eq!(*keychain.writes.borrow(), 1);
        assert_eq!(file(dir.path()), on_disk);
    }

    #[test]
    fn an_identity_file_with_private_keys_is_moved_once() {
        let dir = tempfile::tempdir().unwrap();
        let before = legacy_identity(dir.path());
        assert!(file(dir.path()).contains("enc_secret"));
        let keychain = FakeKeychain::default();

        let (keys, moved) = load(dir.path(), Home::Keychain, &keychain).unwrap();
        assert_eq!(moved, Moved::IntoKeychain);
        assert!(same(&before, &keys), "the identity is the same one");
        let on_disk = file(dir.path());
        assert!(!on_disk.contains("secret"), "{on_disk}");
        let (enc, sig) = before.secret_bytes();
        assert!(!on_disk.contains(&hex_encode(&enc)));
        assert!(!on_disk.contains(&hex_encode(&sig)));
        assert!(!dir.path().join(format!("{IDENTITY_FILENAME}.new")).exists());

        // A second run changes nothing: no move, no keychain write, the
        // same bytes in the file.
        let writes = *keychain.writes.borrow();
        let (again, moved) = load(dir.path(), Home::Keychain, &keychain).unwrap();
        assert_eq!(moved, Moved::No);
        assert!(same(&before, &again));
        assert_eq!(*keychain.writes.borrow(), writes);
        assert_eq!(file(dir.path()), on_disk);
    }

    #[cfg(unix)]
    #[test]
    fn the_public_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        legacy_identity(dir.path());
        load(dir.path(), Home::Keychain, &FakeKeychain::default()).unwrap();
        let mode = std::fs::metadata(dir.path().join(IDENTITY_FILENAME))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_keychain_that_refuses_leaves_the_file_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        legacy_identity(dir.path());
        let before = file(dir.path());
        let keychain = FakeKeychain {
            refuse_writes: true,
            ..Default::default()
        };
        let err = load(dir.path(), Home::Keychain, &keychain).unwrap_err();
        assert!(err.contains("could not be put into the keychain"), "{err}");
        assert!(
            err.contains("PASSLANE_APPROVAL_IDENTITY_STORE=file"),
            "{err}"
        );
        assert_eq!(file(dir.path()), before);

        // And no identity is created when there is none to keep.
        let empty = tempfile::tempdir().unwrap();
        assert!(load(empty.path(), Home::Keychain, &keychain).is_err());
        assert!(!empty.path().join(IDENTITY_FILENAME).exists());
    }

    #[test]
    fn the_file_keeps_its_keys_when_the_keychain_does_not_read_back_the_same() {
        let dir = tempfile::tempdir().unwrap();
        legacy_identity(dir.path());
        let before = file(dir.path());
        let keychain = FakeKeychain {
            corrupt_writes: true,
            ..Default::default()
        };
        let err = load(dir.path(), Home::Keychain, &keychain).unwrap_err();
        assert!(err.contains("could not be read back"), "{err}");
        assert_eq!(file(dir.path()), before);
    }

    #[test]
    fn the_file_home_keeps_an_identity_file_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let before = legacy_identity(dir.path());
        let on_disk = file(dir.path());
        let keychain = FakeKeychain::default();
        let (keys, moved) = load(dir.path(), Home::File, &keychain).unwrap();
        assert_eq!(moved, Moved::No);
        assert!(same(&before, &keys));
        assert_eq!(file(dir.path()), on_disk);
        assert_eq!(*keychain.reads.borrow(), 0, "the keychain is not touched");
        assert!(keychain.items.borrow().is_empty());

        // A first identity in the file home is one the protocol crate's
        // own store reads.
        let fresh = tempfile::tempdir().unwrap();
        let (made, _) = load(fresh.path(), Home::File, &keychain).unwrap();
        assert!(same(&made, &legacy_identity(fresh.path())));
    }

    #[test]
    fn the_file_home_takes_a_keychain_identity_back() {
        let dir = tempfile::tempdir().unwrap();
        let keychain = FakeKeychain::default();
        let (keys, _) = load(dir.path(), Home::Keychain, &keychain).unwrap();

        let (back, moved) = load(dir.path(), Home::File, &keychain).unwrap();
        assert_eq!(moved, Moved::IntoFile);
        assert!(same(&keys, &back));
        assert!(file(dir.path()).contains("enc_secret"));
        assert!(keychain.items.borrow().is_empty(), "the item is removed");

        // And into the keychain again, the same identity throughout.
        let (again, moved) = load(dir.path(), Home::Keychain, &keychain).unwrap();
        assert_eq!(moved, Moved::IntoKeychain);
        assert!(same(&keys, &again));
    }

    #[test]
    fn a_missing_or_foreign_keychain_item_is_an_error_not_a_new_identity() {
        let dir = tempfile::tempdir().unwrap();
        let keychain = FakeKeychain::default();
        let (keys, _) = load(dir.path(), Home::Keychain, &keychain).unwrap();
        let on_disk = file(dir.path());

        // Another identity's keys under this identity's account.
        let other = IdentityKeys::generate(&mut OsRng).unwrap();
        keychain.items.borrow_mut().insert(
            keys.encryption_kid(),
            SecretKeys::of(&other).json().unwrap().to_string(),
        );
        let err = load(dir.path(), Home::Keychain, &keychain).unwrap_err();
        assert!(err.contains("are not the ones"), "{err}");

        keychain.items.borrow_mut().clear();
        let err = load(dir.path(), Home::Keychain, &keychain).unwrap_err();
        assert!(err.contains("has no item for this identity"), "{err}");
        assert_eq!(file(dir.path()), on_disk, "nothing is replaced");
    }

    #[test]
    fn a_file_that_is_neither_form_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(IDENTITY_FILENAME), b"{}").unwrap();
        let err = load(dir.path(), Home::Keychain, &FakeKeychain::default()).unwrap_err();
        assert!(err.contains("is not an identity file"), "{err}");
        std::fs::write(
            dir.path().join(IDENTITY_FILENAME),
            br#"{"store":"elsewhere","enc_pub":"","sig_pub":""}"#,
        )
        .unwrap();
        let err = load(dir.path(), Home::Keychain, &FakeKeychain::default()).unwrap_err();
        assert!(err.contains("does not know"), "{err}");
    }

    /// The same moves against the real keychain of this system, under a
    /// service name of its own and in a scratch directory; the item is
    /// removed at the end. Not part of the default run, because it writes
    /// to the keychain of whoever runs it:
    /// `cargo test --bin passlane the_real_ -- --ignored`.
    #[test]
    #[ignore = "writes to (and cleans up in) the keychain of whoever runs it"]
    fn the_real_keychain_takes_an_identity_and_gives_it_back() {
        let service = format!("passlane_test_identity_{}", std::process::id());
        // Bounded, as a command without a terminal is.
        let keychain = OsKeychain {
            service,
            bound: Some(KEYCHAIN_TIMEOUT),
        };
        let dir = tempfile::tempdir().unwrap();
        let before = legacy_identity(dir.path());
        let account = before.encryption_kid();

        let (keys, moved) = load(dir.path(), Home::Keychain, &keychain).unwrap();
        assert_eq!(moved, Moved::IntoKeychain);
        assert!(same(&before, &keys));
        let on_disk = file(dir.path());
        assert!(!on_disk.contains("secret"), "{on_disk}");
        assert!(keychain.get(&account).unwrap().is_some());

        // The second run changes nothing.
        let (again, moved) = load(dir.path(), Home::Keychain, &keychain).unwrap();
        assert_eq!(moved, Moved::No);
        assert!(same(&before, &again));
        assert_eq!(file(dir.path()), on_disk);

        // And back into the file, which removes the item.
        let (back, moved) = load(dir.path(), Home::File, &keychain).unwrap();
        assert_eq!(moved, Moved::IntoFile);
        assert!(same(&before, &back));
        assert!(
            keychain.get(&account).unwrap().is_none(),
            "the item is gone"
        );
        keychain.delete(&account).unwrap();
    }

    #[test]
    fn the_environment_names_the_home() {
        let with = || true;
        let without = || false;
        assert_eq!(home_from(None, with), Ok(Home::Keychain));
        assert_eq!(home_from(Some(""), with), Ok(Home::Keychain));
        assert_eq!(home_from(Some("keychain"), with), Ok(Home::Keychain));
        // No keychain on this system: the file, as before there was a
        // keychain home at all.
        assert_eq!(home_from(None, without), Ok(Home::File));
        assert_eq!(home_from(Some(""), without), Ok(Home::File));
        assert!(
            home_from(Some("keychain"), without)
                .unwrap_err()
                .contains("no keychain on this system")
        );
        // The file is named outright: the keychain is not even asked.
        let unasked = || -> bool { panic!("the keychain is not consulted") };
        assert_eq!(home_from(Some("file"), unasked), Ok(Home::File));
        assert_eq!(home_from(Some(" FILE "), unasked), Ok(Home::File));
        assert!(
            home_from(Some("disk"), with)
                .unwrap_err()
                .contains("'keychain' or 'file'")
        );
    }
}
