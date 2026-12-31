use crate::challenge::{ChallengeFactor, validate_for_enrollment};
use crate::vault::entities::{
    Address, Credential, Error, Expiry, Note, PaymentCard, SecretField, Totp, TotpCode, codes_at,
    sanitize, stored_website_of, website_of,
};
use crate::vault::kdf_params::{
    Argon2idSettings, KdfLimits, KdfParams, NEW_VAULT_KDF, OpenError, check_kdf_limits,
};
use crate::vault::otp_url::{OtpMetadata, parse_otp_url, parse_otp_url_metadata};
use crate::vault::summary::{EntryKind, EntrySummary};
use crate::vault::vault_trait::{NoteVault, PasswordVault, PaymentVault, TotpVault, Vault};
use chrono::{DateTime, NaiveDateTime, Utc};
use keepass_ng::db::{
    Database, Entry, Group, Node, NodeIterator, NodePtr, SerializableNodePtr, group_get_children,
    node_is_entry, node_is_group,
};
use keepass_ng::db::{DatabaseSaveError, group_remove_node_by_uuid};
// Only used by the usb-gated "Wrong CRC" explanation in explain_open_error.
use keepass_ng::{
    ChallengeResponseKey, DatabaseConfig, DatabaseKey, DatabaseOpenError, DatabaseVersion,
};
use keepass_ng::{ChallengeResponseKeyError, DatabaseKeyError};

use log::debug;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub struct KeepassVault {
    password: String,
    db: Database,
    filepath: String,
    /// The keyfile's content as it was read when the vault was opened or
    /// created. Every save uses these bytes and never reads the keyfile's
    /// path again: a keyfile that is replaced, changed or taken away while
    /// the vault is open cannot change the vault's composite key
    /// (passlane#190).
    keyfile: Option<Zeroizing<Vec<u8>>>,
    challenge_factor: Option<ChallengeFactor>,
    /// What the vault's file held when this vault in memory was last the
    /// same as it: the bytes the open parsed, or the bytes of this
    /// vault's own last save. A save replaces the file only while it
    /// still holds exactly that (see [`Self::write_atomically`]).
    on_disk: FileDigest,
    /// The largest key derivation settings this vault's file may ask for:
    /// the ones it was opened with, used again by [`Self::reload`].
    kdf_limits: KdfLimits,
    /// Whether this vault was opened with [`Self::open_for_reading`]: it
    /// then holds no master password, no keyfile content and no
    /// challenge-response factor, and can neither save nor reload.
    read_only: bool,
}

/// Why the key derivation of a KDB or KDBX 3 file is not changed.
pub const NOT_KDBX4: &str = "The key derivation can only be changed in a vault of the KDBX 4 \
                             format. Save this vault as KDBX 4 with a KeePass app first.";

/// What a vault opened for reading answers to a save or a reload.
const OPENED_FOR_READING: &str = "This vault was opened for reading, without keeping its key, so \
                                  it cannot be saved or read again. Open the vault again to \
                                  change it.";

/// The SHA-256 digest of a vault file's bytes.
type FileDigest = [u8; 32];

fn file_digest(bytes: &[u8]) -> FileDigest {
    Sha256::digest(bytes).into()
}

/// The error of a save that found the vault's file changed since this
/// vault was opened. See [`is_changed_elsewhere`].
const CHANGED_ELSEWHERE: &str = "The vault's file was changed after it was opened, by another \
                                 program or a file sync. Nothing was saved, because saving would \
                                 have replaced those changes. Try again: the vault is then opened \
                                 as it is now.";

/// Whether `error` is a save that was refused because the vault's file no
/// longer holds what this vault was opened from: another passlane
/// process, another KeePass client or a file sync wrote it in between.
/// Nothing was written. The vault in memory is the older copy, so a
/// caller that wants the save to happen opens the file again
/// ([`KeepassVault::reload`]) and makes its change to that (passlane#190).
pub fn is_changed_elsewhere(error: &Error) -> bool {
    error.message == CHANGED_ELSEWHERE
}

/// Writes through to a file and digests what it wrote: the digest of a
/// save, without reading the file back.
struct DigestingWriter<'a> {
    file: &'a mut File,
    digest: Sha256,
}

impl Write for DigestingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = self.file.write(buf)?;
        self.digest.update(&buf[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// The lock file of the vault at `path`: `.<file name>.lock` in the
/// vault's folder. It is empty, and it stays where it is: a lock file
/// that is removed can be locked by two processes at once.
fn lock_file_path(path: &Path) -> PathBuf {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.kdbx");
    path.with_file_name(format!(".{file_name}.lock"))
}

/// Hold the vault's lock file for the last step of a save: the comparison
/// of the vault's file with what was read, and the rename. Between two
/// processes that use this crate, the two then happen as one step. The
/// lock is released when the returned file is dropped.
///
/// Another save holds it for milliseconds, so this waits; a lock that is
/// not released within `wait` is an error. So is a lock file that cannot
/// be opened or locked (one that is read-only, a failing disk): the save
/// does not go on without the protection it was to have. Only a
/// filesystem that says it has no file locks (some network and synced
/// folders) gives `None`: the save then goes on with the comparison
/// alone, which is what protects against every other writer anyway.
fn lock_for_save(path: &Path, wait: std::time::Duration) -> Result<Option<File>, Error> {
    let lock_path = lock_file_path(path);
    let unusable = |e: std::io::Error| {
        Error::new(&format!(
            "The vault's lock file '{}' could not be used ({e}). Nothing was saved.",
            lock_path.display()
        ))
    };
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(&lock_path).map_err(unusable)?;
    let started = std::time::Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Some(file)),
            Err(TryLockError::WouldBlock) if started.elapsed() < wait => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(TryLockError::WouldBlock) => {
                return Err(Error::new(&format!(
                    "Another process is saving the vault and holds its lock file '{}'. Nothing \
                     was saved. Try again in a moment.",
                    lock_path.display()
                )));
            }
            Err(TryLockError::Error(e)) if has_no_file_locks(&e) => {
                debug!("'{}' cannot be locked: {e}", lock_path.display());
                return Ok(None);
            }
            Err(TryLockError::Error(e)) => return Err(unusable(e)),
        }
    }
}

/// Whether a lock attempt failed because the filesystem has no file
/// locks at all (ENOTSUP/EOPNOTSUPP, ERROR_NOT_SUPPORTED), as opposed to
/// a lock that exists and could not be taken.
fn has_no_file_locks(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::Unsupported
}

/// How long a save waits for another save's lock.
const SAVE_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

impl Drop for KeepassVault {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl From<DatabaseOpenError> for Error {
    fn from(e: DatabaseOpenError) -> Self {
        Error {
            message: explain_open_error(&e),
        }
    }
}

/// Whether `error` is the vault refusing the key it was opened with — a
/// wrong master password, keyfile or challenge-response secret, which the
/// file format cannot tell apart — and not a failure to get as far as
/// trying it: a missing or unreadable file, a device that did not answer,
/// a damaged database. For callers that have something to say about the
/// credentials they supplied (passlane#109).
pub fn is_key_refusal(error: &Error) -> bool {
    error.message == keepass_ng::DatabaseKeyError::IncorrectKey.to_string()
}

/// Map keepass-ng's open errors to user-facing messages. "Wrong CRC" from
/// the challenge-response exchange is what a *missed* YubiKey touch looks
/// like: the key times out and answers with an error status, which fails
/// the response CRC check. Name the likely causes instead of the raw
/// protocol error. The string match is on the inner error's Display
/// because the challenge_response crate is not a direct dependency.
fn explain_open_error(e: &DatabaseOpenError) -> String {
    if let DatabaseOpenError::Key(key_error) = e
        && let Some(message) = external_responder_message(key_error)
    {
        return message.to_string();
    }
    // A hardware key that was gone when its challenge came.
    if let DatabaseOpenError::Key(key_error) = e
        && let Some(message) = crate::hwkey::missing_key_message(key_error)
    {
        return message;
    }
    // The Api variant (and thus the "Wrong CRC" string match) only exists
    // with the `usb` feature; without hardware keys there is no touch to
    // miss, so the raw error message is already the right answer.
    #[cfg(feature = "usb")]
    if let DatabaseOpenError::Key(DatabaseKeyError::ChallengeResponse(
        ChallengeResponseKeyError::Api(inner),
    )) = e
    {
        if inner.to_string() == "Wrong CRC" {
            return "The hardware key did not return a valid response. Either no touch was \
                    detected within the key's timeout (touch the key when it blinks), or its \
                    slot is not programmed for HMAC-SHA1 challenge-response."
                .to_string();
        }
    }
    e.to_string()
}

/// The message of an external responder that did not answer (a
/// [`ChallengeFactor::External`], the phone-held key): the responder wrote
/// it for the person at the terminal, so it is reported as it is, without
/// keepass-ng's `External challenge-response failed:` in front of it.
fn external_responder_message(e: &DatabaseKeyError) -> Option<&str> {
    // `if let`, not a match: keepass-ng's error enum gains variants with
    // its USB feature, which another crate in the build may enable.
    if let DatabaseKeyError::ChallengeResponse(ChallengeResponseKeyError::External(message)) = e {
        Some(message)
    } else {
        None
    }
}

impl From<DatabaseSaveError> for Error {
    fn from(e: DatabaseSaveError) -> Self {
        if let DatabaseSaveError::Key(key_error) = &e
            && let Some(message) = external_responder_message(key_error)
        {
            return Error::new(message);
        }
        // A hardware key that was gone when the save's challenge came.
        if let DatabaseSaveError::Key(key_error) = &e
            && let Some(message) = crate::hwkey::missing_key_message(key_error)
        {
            return Error::new(&message);
        }
        Error {
            message: e.to_string(),
        }
    }
}

impl From<keepass_ng::Error> for Error {
    fn from(e: keepass_ng::Error) -> Self {
        Error {
            message: e.to_string(),
        }
    }
}

/// Normalize an `otpauth://` URL so its `secret=` value passes strict RFC 4648
/// base32 decoding: uppercase letters, strip whitespace, and pad with `=` to the
/// next multiple of 8 characters. Other parts of the URL are left untouched.
///
/// The secret is scrubbed where it is worked on: the cleaning happens in one
/// pre-allocated buffer that is zeroized before this returns, so the only
/// seed-bearing allocation left behind is the returned URL itself — which every
/// caller that does not keep it must zeroize too (the seed rides inside it).
fn normalize_otp_url(url: &str) -> String {
    let secret_start = if let Some(pos) = url.find("?secret=") {
        pos + "?secret=".len()
    } else if let Some(pos) = url.find("&secret=") {
        pos + "&secret=".len()
    } else {
        return url.to_string();
    };
    let after = &url[secret_start..];
    let end_offset = after.find('&').unwrap_or(after.len());
    let raw_secret = &after[..end_offset];

    // One working buffer: cleaned, unpadded and re-padded in place, sized
    // up front so it never reallocates (a growing buffer would strand
    // seed copies in freed memory no zeroization can reach).
    let mut cleaned = String::with_capacity(raw_secret.len() + 8);
    cleaned.extend(
        raw_secret
            .chars()
            .filter(|c| !c.is_whitespace())
            .map(|c| c.to_ascii_uppercase()),
    );
    while cleaned.ends_with('=') {
        cleaned.pop();
    }
    let pad_len = (8 - (cleaned.len() % 8)) % 8;
    cleaned.extend(std::iter::repeat('=').take(pad_len));

    let secret_end = secret_start + end_offset;
    let mut normalized =
        String::with_capacity(secret_start + cleaned.len() + (url.len() - secret_end));
    normalized.push_str(&url[..secret_start]);
    normalized.push_str(&cleaned);
    normalized.push_str(&url[secret_end..]);
    cleaned.zeroize();
    normalized
}

fn node_has_totp(node: &NodePtr) -> bool {
    let node = node.borrow();
    let e = node.downcast_ref::<Entry>().unwrap();
    let has_totp = entry_otp_metadata(e).is_some();
    debug!(
        "Checking node for TOTP: {:?} has_otp={}",
        e.get_title(),
        e.get_raw_otp_value().is_some()
    );
    has_totp
}

/// The label and the issuer of the entry's `otpauth://` URL, which is
/// also the answer to whether the entry is a one-time-password entry: it
/// is one when its URL parses.
///
/// Every list asks this of every entry, so the URL is read without its
/// seed (see [`parse_otp_url_metadata`]). The one copy made here, the
/// normalized URL, is wiped when it is dropped.
fn entry_otp_metadata(e: &Entry) -> Option<OtpMetadata> {
    let raw = e.get_raw_otp_value()?;
    let normalized = Zeroizing::new(normalize_otp_url(raw));
    parse_otp_url_metadata(&normalized).ok()
}

/// Custom attribute keys that carry the payment card fields. Older passlane
/// versions stored these as "Key: value" lines in the notes field; reads
/// still accept that format, but all writes go to custom attributes. Values
/// are stored unprotected: keepass-ng 0.11 has no API for protected custom
/// fields.
const PAYMENT_FIELD_NAME_ON_CARD: &str = "Name on card";
const PAYMENT_FIELD_NUMBER: &str = "Number";
const PAYMENT_FIELD_CVV: &str = "CVV";
const PAYMENT_FIELD_EXPIRY: &str = "Expiry";
const PAYMENT_FIELD_COLOR: &str = "Color";
const PAYMENT_FIELD_ADDRESS_STREET: &str = "Billing Address Street";
const PAYMENT_FIELD_ADDRESS_ZIP: &str = "Billing Address Zip";
const PAYMENT_FIELD_ADDRESS_CITY: &str = "Billing Address City";
const PAYMENT_FIELD_ADDRESS_STATE: &str = "Billing Address State";
const PAYMENT_FIELD_ADDRESS_COUNTRY: &str = "Billing Address Country";

fn node_looks_like_payment(node: &NodePtr) -> bool {
    let node = node.borrow();
    let e = match node.downcast_ref::<Entry>() {
        Some(e) => e,
        None => return false,
    };
    // An entry with username/password/URL set is a credential that happens
    // to carry card-like data, whether in "Number"/"Expiry" custom
    // attributes or in "Number: "/"Expiry: " note lines. passlane card
    // entries never set those fields, in either format.
    let has_credential_fields = e.get_username().is_some_and(|u| !u.is_empty())
        || e.get_password().is_some_and(|p| !p.is_empty())
        || e.get_url().is_some_and(|u| !u.is_empty());
    if has_credential_fields {
        return false;
    }
    // Legacy format written by older passlane versions. The expiry line
    // must parse: node_to_payment drops entries whose expiry does not, so
    // claiming them here would make them invisible to every loader. With
    // the parse required, a malformed entry falls through to the note
    // loaders instead.
    if let Some(notes) = e.get_notes() {
        let has_number = notes
            .lines()
            .find_map(|l| l.strip_prefix("Number: "))
            .is_some_and(|value| !value.trim().is_empty());
        let expiry = notes
            .lines()
            .find_map(|l| l.strip_prefix("Expiry: "))
            .and_then(|value| Expiry::from_str(value.trim()).ok());
        if has_number && expiry.is_some() {
            return true;
        }
    }
    // Current format.
    node_has_payment_custom_fields(e)
}

/// True when the entry carries its payment card data in custom attributes:
/// a non-empty "Number" plus an "Expiry" that parses as a month/year pair
/// (see `Expiry::from_str`).
fn node_has_payment_custom_fields(e: &Entry) -> bool {
    let has_number = e
        .get(PAYMENT_FIELD_NUMBER)
        .is_some_and(|number| !number.trim().is_empty());
    let has_expiry = e
        .get(PAYMENT_FIELD_EXPIRY)
        .is_some_and(|expiry| Expiry::from_str(expiry.trim()).is_ok());
    has_number && has_expiry
}

fn node_looks_like_note(node: &NodePtr) -> bool {
    if node_has_totp(node) {
        return false;
    }
    node_looks_like_note_without_totp(node)
}

/// [`node_looks_like_note`] for an entry that is known to be no
/// one-time-password entry.
fn node_looks_like_note_without_totp(node: &NodePtr) -> bool {
    if node_looks_like_payment(node) {
        return false;
    }
    let node = node.borrow();
    let e = match node.downcast_ref::<Entry>() {
        Some(e) => e,
        None => return false,
    };
    let has_notes = e.get_notes().map(|n| !n.is_empty()).unwrap_or(false);
    if !has_notes {
        return false;
    }
    let has_username = e.get_username().map(|u| !u.is_empty()).unwrap_or(false);
    let has_password = e.get_password().map(|p| !p.is_empty()).unwrap_or(false);
    let has_url = e.get_url().map(|u| !u.is_empty()).unwrap_or(false);
    !has_username && !has_password && !has_url
}

fn node_looks_like_credential(node: &NodePtr) -> bool {
    if node_looks_like_payment(node) {
        return false;
    }
    // Asked once: the answer is needed for the note rule and for the URL
    // rule below, and each asking reads the entry's `otpauth://` URL.
    let has_totp = node_has_totp(node);
    if !has_totp && node_looks_like_note_without_totp(node) {
        return false;
    }
    let node_ref = node.borrow();
    let e = match node_ref.downcast_ref::<Entry>() {
        Some(e) => e,
        None => return false,
    };
    let has_username = e.get_username().map(|u| !u.is_empty()).unwrap_or(false);
    let has_password = e.get_password().map(|p| !p.is_empty()).unwrap_or(false);
    let has_url = e.get_url().map(|u| !u.is_empty()).unwrap_or(false);
    // A TOTP entry's URL field is the website its codes are for
    // (`Totp::website`), so the URL alone does not make it a credential.
    // With a username or a password it is both, as other KeePass clients
    // store a login and its code in one entry.
    has_username || has_password || (has_url && !has_totp)
}

/// True for absolute URIs like `https://…`, `mailto:…`, `tel:…` or `urn:…`
/// (an RFC 3986 `scheme:` prefix), false for bare names like `github.com`
/// that legacy passlane duplicated into the URL field.
fn is_absolute_uri(value: &str) -> bool {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    for c in chars {
        match c {
            ':' => return true,
            c if c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.') => {}
            _ => return false,
        }
    }
    false
}

/// The KeePass entry fields of a credential entry, as read from the vault.
struct NodeCredentialValues {
    username: String,
    title: String,
    url: Option<String>,
    password: String,
    note: Option<String>,
    tags: Vec<String>,
    expires: bool,
    expiry_time: Option<DateTime<Utc>>,
    custom_attributes: Vec<(String, String)>,
    uuid: Uuid,
    last_modified: Option<NaiveDateTime>,
}

/// What a new vault is written with: KDBX 4.1 as keepass-ng writes it, and
/// [`NEW_VAULT_KDF`] as the key derivation.
fn new_vault_config() -> DatabaseConfig {
    DatabaseConfig {
        kdf_config: NEW_VAULT_KDF.into(),
        ..DatabaseConfig::default()
    }
}

/// What to tell the user before an operation challenges the enrolled factor.
/// Every open and save issues a fresh challenge, but only a physical key
/// makes that wait for a touch; a virtual key answers instantly and
/// silently, so it gets no notice.
fn touch_notice(challenge_factor: Option<&ChallengeFactor>) -> Option<&'static str> {
    challenge_factor
        .is_some_and(ChallengeFactor::requires_touch)
        .then_some("Touch your hardware key")
}

/// Whether a write may take the place of the file at the vault's path.
#[derive(Clone, Copy, PartialEq)]
enum Replace {
    /// A save: the vault file is replaced by its next version.
    Existing,
    /// The first write of a new vault: nothing may be at the path.
    Never,
}

/// The error for creating a vault where something already is. A symbolic
/// link counts whatever it points to — the rename that puts the new file
/// in place would replace the link itself.
fn refuse_to_replace(path: &Path) -> Result<(), Error> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error {
            message: format!(
                "Cannot tell whether a file already exists at '{}' ({}), so no vault was created \
                 there.",
                path.display(),
                e
            ),
        }),
        Ok(_) => Err(already_exists(path)),
    }
}

fn already_exists(path: &Path) -> Error {
    Error {
        message: format!(
            "A file already exists at '{}'. Creating a vault never replaces a file: choose \
             another location, or add the existing vault instead.",
            path.display()
        ),
    }
}

/// Put the finished temporary file of a new vault at `path` without ever
/// replacing what may have appeared there: unlike `rename`, each step here
/// fails atomically when the name is taken.
///
/// A hard link gives the complete file its name in one step. Where the
/// filesystem has no hard links, the name is claimed with `create_new`
/// (O_EXCL) and the bytes are copied into the file that call created.
/// The temporary file is left for the caller to remove on an error.
fn place_without_replacing(tmp_path: &Path, path: &Path) -> Result<(), Error> {
    match std::fs::hard_link(tmp_path, path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(already_exists(path));
        }
        Err(_) => copy_to_new_file(tmp_path, path)?,
    }
    let _ = std::fs::remove_file(tmp_path);
    Ok(())
}

/// The fallback of [`place_without_replacing`]: create `path` exclusively
/// and copy the temporary file into it. A copy that fails removes the file
/// this call created — never one that was there before, since creating it
/// would have failed.
fn copy_to_new_file(tmp_path: &Path, path: &Path) -> Result<(), Error> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut destination = match options.open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(already_exists(path));
        }
        Err(e) => return Err(e.into()),
    };
    let copied = File::open(tmp_path)
        .and_then(|mut source| std::io::copy(&mut source, &mut destination))
        .and_then(|_| destination.sync_all());
    if let Err(e) = copied {
        drop(destination);
        let _ = std::fs::remove_file(path);
        return Err(e.into());
    }
    Ok(())
}

/// Errors a File Provider can emit while it is busy, updating or wedged.
/// macOS: EDEADLK=11 (the "Resource deadlock avoided" seen when a synced
/// folder's provider is unresponsive), EBUSY=16, EAGAIN=35; on Linux
/// EAGAIN=11 and EDEADLK=35. Covering all three on both platforms is
/// harmless — no regular-disk read produces them.
fn is_transient_read_error(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(11) | Some(16) | Some(35))
}

/// What the read errors call the two files of a vault.
const VAULT_FILE: &str = "vault file";
const KEYFILE: &str = "keyfile";

/// Read a vault's file into memory. File Provider-backed folders
/// (Dropbox, OneDrive, iCloud Drive, Google Drive) can transiently
/// refuse reads with EDEADLK/EAGAIN/EBUSY while the provider is busy,
/// updating or restarting, so transient errors are retried briefly
/// before giving up — they usually clear within seconds. The error of a
/// read that failed names the file.
///
/// Every read of a vault's file goes through this, one of its header
/// alone included.
pub fn read_vault_file(filepath: &str) -> Result<Vec<u8>, Error> {
    read_synced_file(VAULT_FILE, filepath)
}

fn read_synced_file(what: &str, filepath: &str) -> Result<Vec<u8>, Error> {
    read_synced_file_with(what, filepath, |p| std::fs::read(p), std::thread::sleep)
}

/// [`read_synced_file`] with the filesystem reader and the sleep injected,
/// so the retry behavior is deterministically testable. `what` is what
/// the messages call the file.
fn read_synced_file_with(
    what: &str,
    filepath: &str,
    mut read: impl FnMut(&str) -> std::io::Result<Vec<u8>>,
    mut sleep: impl FnMut(std::time::Duration),
) -> Result<Vec<u8>, Error> {
    const MAX_ATTEMPTS: u32 = 5;
    const RETRY_DELAY_MS: u64 = 500;
    for attempt in 1..=MAX_ATTEMPTS {
        match read(filepath) {
            Ok(bytes) => return Ok(bytes),
            Err(e) if is_transient_read_error(&e) && attempt < MAX_ATTEMPTS => {
                eprintln!(
                    "The {what} '{filepath}' is not readable yet ({e}), retrying ({attempt}/{})...",
                    MAX_ATTEMPTS - 1
                );
                sleep(std::time::Duration::from_millis(RETRY_DELAY_MS));
            }
            Err(e) => {
                return Err(Error::new(&format!(
                    "Failed to read {what} '{filepath}': {e}.{}",
                    sync_folder_hint(filepath)
                )));
            }
        }
    }
    unreachable!("read_synced_file_with must return on its last attempt")
}

/// Extra guidance appended to the read errors of a vault's file and
/// keyfile when the file lives in a known synced folder, where the usual
/// culprit is the sync client's file provider rather than the disk.
fn sync_folder_hint(filepath: &str) -> &'static str {
    // Normalize separators and case so native Windows paths
    // (C:\Users\x\OneDrive\...) match too. Registry paths are absolute in
    // practice, so matching on "/<folder>/" is enough.
    let normalized = filepath.replace('\\', "/").to_lowercase();
    const SYNCED_MARKERS: [&str; 8] = [
        "/dropbox/",
        "/dropbox (", // Windows business: Dropbox (Contoso)
        "/onedrive/",
        "/onedrive - ", // Windows work/school: OneDrive - Contoso
        "/google drive/",
        "/googledrive/", // ~/Library/CloudStorage/GoogleDrive-<account>
        "/mobile documents/",
        "/cloudstorage/", // macOS File Provider mounts: Dropbox-, OneDrive-, ...
    ];
    if SYNCED_MARKERS.iter().any(|m| normalized.contains(m)) {
        " The file is in a synced folder; the sync client may be busy, updating or \
         unresponsive. Retry in a moment or restart the sync client. Opening the \
         file once in another app (Finder preview or KeePassXC) forces the sync \
         client to finish fetching the file and has been known to restore reads."
    } else {
        ""
    }
}

impl KeepassVault {
    /// Open a vault whose challenge-response factor is given as keepass-ng's
    /// own `ChallengeResponseKey` — or that has none.
    ///
    /// This is [`Self::open_with_challenge_factor`] with the key converted
    /// by [`ChallengeFactor::try_from`]; new callers should build a
    /// [`ChallengeFactor`] instead.
    pub fn open(
        password: &str,
        filepath: &str,
        keyfile_path: Option<String>,
        challenge_response: Option<&ChallengeResponseKey>,
    ) -> Result<KeepassVault, Error> {
        let challenge_factor = challenge_response
            .map(ChallengeFactor::try_from)
            .transpose()?;
        Self::open_with_challenge_factor(
            password,
            filepath,
            keyfile_path,
            challenge_factor.as_ref(),
        )
    }

    /// Open the vault at `filepath` with its master password, an optional
    /// keyfile and an optional challenge-response factor. The factor answers
    /// the vault's challenges itself, and does so again on every save. A
    /// YubiKey factor that names no key is pinned to the one it opened with.
    ///
    /// The vault's key derivation settings are held to
    /// [`KdfLimits::default`]; [`Self::open_with_limits`] takes others.
    pub fn open_with_challenge_factor(
        password: &str,
        filepath: &str,
        keyfile_path: Option<String>,
        challenge_factor: Option<&ChallengeFactor>,
    ) -> Result<KeepassVault, Error> {
        Self::open_with_limits(
            password,
            filepath,
            keyfile_path,
            challenge_factor,
            KdfLimits::default(),
        )
        .map_err(Error::from)
    }

    /// [`Self::open_with_challenge_factor`] with the caller's limits for
    /// the vault's key derivation settings, for a process that has less
    /// memory than the default allows (an app extension). The settings are
    /// read from the file's header before anything is derived: a vault
    /// that asks for more than `limits` is not opened, no factor is
    /// challenged, and the error carries the setting, what the vault asks
    /// for and the limit ([`OpenError::KdfLimit`]).
    pub fn open_with_limits(
        password: &str,
        filepath: &str,
        keyfile_path: Option<String>,
        challenge_factor: Option<&ChallengeFactor>,
        limits: KdfLimits,
    ) -> Result<KeepassVault, OpenError> {
        Self::open_keeping_the_key(
            password,
            filepath,
            keyfile_path,
            challenge_factor,
            limits,
            true,
        )
    }

    /// Open the vault for reading only: [`Self::open_with_limits`] for a
    /// caller that will never save, such as a phone that lists entries
    /// and reads one field at a time.
    ///
    /// A vault that may be saved keeps what its key is made of for as
    /// long as it is open, because every save builds the key again. This
    /// one keeps none of it: the master password and the factor are used
    /// for the open and not copied, and the keyfile's content is wiped
    /// when the open ends. Every read works as on any vault. A save, a
    /// change of the master password or of the factor, and
    /// [`Self::reload`] fail with a message that says the vault was
    /// opened for reading, and leave the vault in memory as it was;
    /// `get_master_password` gives an empty text.
    ///
    /// A YubiKey factor is used as it is given and not pinned to the
    /// connected key: there is no later save to pin it for.
    pub fn open_for_reading(
        password: &str,
        filepath: &str,
        keyfile_path: Option<String>,
        challenge_factor: Option<&ChallengeFactor>,
        limits: KdfLimits,
    ) -> Result<KeepassVault, OpenError> {
        Self::open_keeping_the_key(
            password,
            filepath,
            keyfile_path,
            challenge_factor,
            limits,
            false,
        )
    }

    fn open_keeping_the_key(
        password: &str,
        filepath: &str,
        keyfile_path: Option<String>,
        challenge_factor: Option<&ChallengeFactor>,
        limits: KdfLimits,
        keep_the_key: bool,
    ) -> Result<KeepassVault, OpenError> {
        debug!("Opening database '{}'", filepath);
        Self::check_vault_file(filepath)?;
        let vault_bytes = read_vault_file(filepath)?;
        // Before the factor is looked at: pinning a YubiKey factor looks
        // for the connected key, and a vault that will not be opened asks
        // for none.
        check_kdf_limits(&vault_bytes, &limits)?;
        // Pinned before the database is parsed, so the vault keeps the
        // very key that answered the open's challenge — not whichever key
        // is connected by the time parsing finishes.
        let pinned = if keep_the_key {
            Self::pinned(challenge_factor)?
        } else {
            None
        };
        let challenge_factor = if keep_the_key {
            pinned.as_ref()
        } else {
            challenge_factor
        };
        // After the vault file, as before: a vault that is not there is
        // reported before a keyfile that is not there.
        let keyfile = Self::read_keyfile(keyfile_path.as_deref())?;
        let db = Self::parse_database(
            &vault_bytes,
            password,
            keyfile.as_ref().map(|k| k.as_slice()),
            challenge_factor,
        )?;
        Ok(Self {
            password: if keep_the_key {
                String::from(password)
            } else {
                String::new()
            },
            db,
            filepath: filepath.to_string(),
            // Dropped here, and wiped by that, when it is not kept.
            keyfile: keyfile.filter(|_| keep_the_key),
            challenge_factor: pinned,
            on_disk: file_digest(&vault_bytes),
            kdf_limits: limits,
            read_only: !keep_the_key,
        })
    }

    /// Open the vault's file again and take what it holds now, with the
    /// key this vault was opened with: the master password, the keyfile's
    /// content as it was read then, and the challenge-response factor,
    /// which is challenged as on any open. For a caller whose save was
    /// refused because the file changed ([`is_changed_elsewhere`]): after
    /// this the vault in memory is the file's current content, and the
    /// change can be made to that.
    ///
    /// Whatever was changed in memory and not saved is dropped. When the
    /// file cannot be opened — another writer changed its key, it is
    /// gone — the vault in memory stays as it was.
    pub fn reload(&mut self) -> Result<(), Error> {
        self.refuse_if_opened_for_reading()?;
        debug!("Opening database '{}' again", self.filepath);
        Self::check_vault_file(&self.filepath)?;
        let vault_bytes = read_vault_file(&self.filepath)?;
        check_kdf_limits(&vault_bytes, &self.kdf_limits)?;
        self.db = Self::parse_database(
            &vault_bytes,
            &self.password,
            self.keyfile.as_ref().map(|k| k.as_slice()),
            self.challenge_factor.as_ref(),
        )?;
        self.on_disk = file_digest(&vault_bytes);
        Ok(())
    }

    /// Create a vault protected by keepass-ng's own `ChallengeResponseKey`
    /// — or by no challenge-response factor.
    ///
    /// This is [`Self::new_with_challenge_factor`] with the key converted
    /// by [`ChallengeFactor::try_from`]; new callers should build a
    /// [`ChallengeFactor`] instead.
    pub fn new(
        filepath: &str,
        password: &str,
        keyfile: Option<&str>,
        challenge_response: Option<&ChallengeResponseKey>,
    ) -> Result<KeepassVault, Error> {
        let challenge_factor = challenge_response
            .map(ChallengeFactor::try_from)
            .transpose()?;
        Self::new_with_challenge_factor(filepath, password, keyfile, challenge_factor.as_ref())
    }

    /// Create the vault at `filepath` with its master password, an optional
    /// keyfile and an optional challenge-response factor. The first save
    /// already challenges the factor, so a factor that cannot answer — a
    /// YubiKey that is not connected — fails here and leaves no vault file.
    /// So does one that may not be enrolled: a virtual factor whose secret
    /// is not a 20-byte key in hex. It may open a vault, but not protect a
    /// new one. A YubiKey factor that names no key is pinned to the one
    /// connected now.
    ///
    /// Creating never replaces: when anything is already at `filepath` — a
    /// file, a folder, a symbolic link — this fails and leaves it as it
    /// was. It is checked before the key is built, and the new file is then
    /// put in place by an operation that fails when the name is taken, so
    /// a file that appears in between is not replaced either.
    pub fn new_with_challenge_factor(
        filepath: &str,
        password: &str,
        keyfile: Option<&str>,
        challenge_factor: Option<&ChallengeFactor>,
    ) -> Result<KeepassVault, Error> {
        refuse_to_replace(Path::new(filepath))?;
        if let Some(factor) = challenge_factor {
            validate_for_enrollment(factor)?;
        }
        let challenge_factor = Self::pinned(challenge_factor)?;
        let mut db = Database::new(new_vault_config());
        db.meta.database_name = Some("Passlane database".to_string());
        // As on every open: a delete removes the entry. With the recycle
        // bin on, an entry deleted in the process that created the vault
        // would still be listed, from the bin.
        db.set_recycle_bin_enabled(false);

        if let Some(keyfile_path) = keyfile {
            println!("Using keyfile '{}'", keyfile_path);
        }
        let mut vault = KeepassVault {
            db,
            password: password.to_string(),
            filepath: filepath.to_string(),
            keyfile: Self::read_keyfile(keyfile)?,
            challenge_factor: challenge_factor.clone(),
            // Set by the write below; nothing was read.
            on_disk: FileDigest::default(),
            kdf_limits: KdfLimits::default(),
            read_only: false,
        };
        let key = vault.key_with_password(password)?;
        // The challenge happens during the save below; print only once the
        // keyfile opened fine, mirroring the open path.
        if let Some(notice) = touch_notice(challenge_factor.as_ref()) {
            eprintln!("{notice} to encrypt the vault...");
        }
        vault.write_atomically(key, Replace::Never)?;

        Ok(vault)
    }

    fn get_root(&self) -> SerializableNodePtr {
        self.db.root.clone()
    }

    /// One entry's one secret field, fetched by UUID: the field-at-a-time
    /// read behind the read-only FFI surface (passlane#44). Only the
    /// asked-for field of the one named entry is materialized — no
    /// whole-category entity lists — every working buffer the fetch
    /// creates is scrubbed, and the returned buffer zeroizes on drop.
    pub fn get_secret_field(
        &self,
        uuid: &Uuid,
        field: SecretField,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        // A group can carry a UUID too; every read below is entry-only
        // (the classification predicates assume an Entry), so groups are
        // rejected here as unfound rather than crashing the downcast.
        let node = self
            .db
            .search_node_by_uuid(*uuid)
            .filter(|node| node_is_entry(node))
            .ok_or_else(|| Self::no_entry_for_field(uuid, field))?;
        match field {
            SecretField::Password => {
                if !node_looks_like_credential(&node) {
                    return Err(Self::no_entry_for_field(uuid, field));
                }
                let node = node.borrow();
                let entry = node
                    .downcast_ref::<Entry>()
                    .expect("a credential is an entry");
                Ok(Zeroizing::new(
                    entry.get_password().unwrap_or_default().as_bytes().to_vec(),
                ))
            }
            SecretField::TotpSeed => {
                if !node_has_totp(&node) {
                    return Err(Self::no_entry_for_field(uuid, field));
                }
                let node = node.borrow();
                let entry = node
                    .downcast_ref::<Entry>()
                    .expect("a TOTP node is an entry");
                let raw = entry
                    .get_raw_otp_value()
                    .ok_or_else(|| Self::no_entry_for_field(uuid, field))?;
                // The normalized URL carries the seed inside it and the
                // parsed TOTP zeroizes itself on drop: scrub the URL the
                // moment the parse is done with it.
                let mut normalized = normalize_otp_url(raw);
                let parsed = parse_otp_url(&normalized);
                normalized.zeroize();
                let totp = parsed
                    .map_err(|e| Error::new(&format!("Failed to parse totp url: {:?}", e)))?;
                // Canonical base32, exactly what the stored entity's
                // `secret()` reads from the URL.
                Ok(Zeroizing::new(totp.get_secret().into_bytes()))
            }
            SecretField::NoteBody => {
                if !node_looks_like_note(&node) {
                    return Err(Self::no_entry_for_field(uuid, field));
                }
                let node = node.borrow();
                let entry = node.downcast_ref::<Entry>().expect("a note is an entry");
                Ok(Zeroizing::new(
                    entry.get_notes().unwrap_or_default().as_bytes().to_vec(),
                ))
            }
            SecretField::CardNumber | SecretField::CardCvv => {
                if !node_looks_like_payment(&node) {
                    return Err(Self::no_entry_for_field(uuid, field));
                }
                let node = node.borrow();
                let entry = node
                    .downcast_ref::<Entry>()
                    .expect("a payment card is an entry");
                Ok(Self::payment_secret_field(entry, field))
            }
        }
    }

    /// The current and next TOTP code of one entry, fetched by UUID — the
    /// by-entry read behind the FFI surface's `totp_now()` (passlane#44);
    /// no whole-category entity list is materialized, and the seed-bearing
    /// parse buffers are scrubbed (the parsed TOTP zeroizes itself on
    /// drop), so repeated refreshes leave nothing behind.
    pub fn get_totp_code(&self, uuid: &Uuid) -> Result<TotpCode, Error> {
        // Groups are rejected like any other non-entry id: the read below
        // is entry-only.
        let node = self
            .db
            .search_node_by_uuid(*uuid)
            .filter(|node| node_is_entry(node))
            .ok_or_else(|| Self::no_entry_for_field(uuid, SecretField::TotpSeed))?;
        if !node_has_totp(&node) {
            return Err(Self::no_entry_for_field(uuid, SecretField::TotpSeed));
        }
        let mut raw = {
            let node = node.borrow();
            let entry = node
                .downcast_ref::<Entry>()
                .expect("a TOTP node is an entry");
            entry
                .get_raw_otp_value()
                .ok_or_else(|| Self::no_entry_for_field(uuid, SecretField::TotpSeed))?
                .to_string()
        };
        let mut normalized = normalize_otp_url(&raw);
        let parsed = parse_otp_url(&normalized);
        normalized.zeroize();
        raw.zeroize();
        let totp = parsed.map_err(|e| Error::new(&format!("Failed to parse totp url: {:?}", e)))?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| Error::new(&e.to_string()))?;
        codes_at(&totp, now.as_secs())
    }

    /// One card field straight off the stored entry, in either storage
    /// format, read into zeroizing storage without building the card:
    /// fetching one field must not materialize (and strand) the other.
    /// The values mirror `get_node_payment_values` exactly — the number
    /// trimmed to its non-empty form in both formats, the CVV as stored —
    /// so a fetch and an entity load never disagree, and every owned
    /// copy the extraction makes is scrubbed except the one inside the
    /// returned buffer.
    fn payment_secret_field(entry: &Entry, field: SecretField) -> Zeroizing<Vec<u8>> {
        let cvv = matches!(field, SecretField::CardCvv);
        // Which format the card is in, by the loaders' own rule: a
        // non-empty "Number" attribute plus a parseable "Expiry" one.
        let is_custom_format = Self::non_empty_str(entry.get(PAYMENT_FIELD_NUMBER)).is_some()
            && Expiry::from_str(entry.get(PAYMENT_FIELD_EXPIRY).unwrap_or("").trim()).is_ok();
        let value: String = if is_custom_format {
            if cvv {
                entry.get(PAYMENT_FIELD_CVV).unwrap_or("").to_string()
            } else {
                Self::non_empty_str(entry.get(PAYMENT_FIELD_NUMBER))
                    .map(str::to_string)
                    .unwrap_or_default()
            }
        } else {
            // Legacy "Key: value" notes lines, with the loaders' defaults.
            let note = entry.get_notes().unwrap_or("");
            if cvv {
                Self::extract_value_from_note(note, PAYMENT_FIELD_CVV)
            } else {
                // The extracted line is an owned copy of the number;
                // trimming must not strand it; the trimmed value that
                // crosses out is the only copy left unscrubbed — inside
                // the Zeroizing buffer.
                let mut extracted = Self::extract_value_from_note_opt(note, PAYMENT_FIELD_NUMBER);
                let trimmed = extracted
                    .as_deref()
                    .and_then(|value| Self::non_empty_str(Some(value)))
                    .map(str::to_string)
                    .unwrap_or_default();
                extracted.zeroize();
                trimmed
            }
        };
        Zeroizing::new(value.into_bytes())
    }

    /// The shared "no such entry for this field" error, named by the
    /// field's entry kind.
    fn no_entry_for_field(uuid: &Uuid, field: SecretField) -> Error {
        Error::new(&format!(
            "No {} with id '{uuid}' was found in this vault.",
            field.item_name()
        ))
    }

    fn get_root_uuid(&self) -> Uuid {
        self.get_root().borrow().get_uuid()
    }

    /// A vault opened with [`Self::open_for_reading`] has no key to save
    /// or to open its file again with.
    fn refuse_if_opened_for_reading(&self) -> Result<(), Error> {
        if self.read_only {
            Err(Error::new(OPENED_FOR_READING))
        } else {
            Ok(())
        }
    }

    fn save_database(&mut self) -> Result<(), Error> {
        self.refuse_if_opened_for_reading()?;
        // Before the factor is asked for anything: a touch or an approval
        // for a save that cannot happen is not asked for.
        self.refuse_if_changed()?;
        // Every save issues a fresh challenge to the enrolled factor, so
        // tell the user why passlane is waiting when that is a touch on a
        // hardware key. Stderr keeps stdout parseable for commands with
        // JSON output.
        if let Some(notice) = touch_notice(self.challenge_factor.as_ref()) {
            eprintln!("{notice} to authorize saving...");
        }
        let key = self.key_with_password(&self.password)?;
        debug!("Saving database to file '{}'", &self.filepath);
        self.save_atomically(key)
    }

    pub fn change_master_password(&mut self, mut new_password: String) -> Result<(), Error> {
        let result = self
            .refuse_if_opened_for_reading()
            .and_then(|()| self.refuse_if_changed())
            .and_then(|()| self.key_with_password(&new_password))
            .and_then(|key| {
                debug!(
                    "Re-encrypting database '{}' with new master password",
                    &self.filepath
                );
                self.save_atomically(key)
            });
        if let Err(e) = result {
            new_password.zeroize();
            return Err(e);
        }
        let mut old_password = std::mem::replace(&mut self.password, new_password);
        old_password.zeroize();
        Ok(())
    }

    /// Enroll or remove the challenge-response factor and re-save the vault.
    /// The save itself challenges the *new* factor, so a successful return
    /// proves the enrollment works before any config is persisted.
    /// Removing the factor (`None`) needs the current factor only to open
    /// the vault, which the caller has already done. If the save fails, the
    /// previous factor is restored so the in-memory state keeps matching the
    /// file on disk.
    ///
    /// The new factor has to be fit to enroll: a virtual factor whose
    /// secret is not a 20-byte key in hex is refused before anything
    /// changes, although such a factor may well have opened the vault.
    /// A YubiKey factor that names no key is pinned to the one connected
    /// now, and kept pinned for the saves that follow.
    pub fn update_challenge_factor(
        &mut self,
        challenge_factor: Option<ChallengeFactor>,
    ) -> Result<(), Error> {
        self.refuse_if_opened_for_reading()?;
        if let Some(factor) = &challenge_factor {
            validate_for_enrollment(factor)?;
        }
        let challenge_factor = Self::pinned(challenge_factor.as_ref())?;
        let previous = std::mem::replace(&mut self.challenge_factor, challenge_factor);
        if let Err(e) = self.save_database() {
            self.challenge_factor = previous;
            return Err(e);
        }
        Ok(())
    }

    /// The vault's key derivation settings.
    pub fn kdf_params(&self) -> KdfParams {
        KdfParams::from(&self.db.config.kdf_config)
    }

    /// Whether [`Self::update_kdf`] with the default would raise this
    /// vault's key derivation settings. Never for a file in an older
    /// format than KDBX 4, whose settings cannot be changed here.
    pub fn kdf_can_be_upgraded(&self) -> bool {
        self.is_kdbx4() && self.kdf_params().is_below_default()
    }

    fn is_kdbx4(&self) -> bool {
        matches!(self.db.config.version, DatabaseVersion::KDB4(_))
    }

    /// Set the vault's key derivation and save. The vault then opens with
    /// the same master password, keyfile and challenge-response factor,
    /// and the factor is challenged as in every save. Settings that
    /// [`Argon2idSettings::check`] refuses, or that are above the limits
    /// this vault was opened with, change nothing. A failed save puts the
    /// earlier settings back, as they still are in the file.
    pub fn update_kdf(&mut self, settings: Argon2idSettings) -> Result<(), Error> {
        self.refuse_if_opened_for_reading()?;
        settings.check()?;
        self.kdf_limits
            .check(&settings.into())
            .map_err(|exceeded| Error::from(OpenError::KdfLimit(exceeded)))?;
        if !self.is_kdbx4() {
            return Err(Error::new(NOT_KDBX4));
        }
        let previous = std::mem::replace(&mut self.db.config.kdf_config, settings.into());
        if let Err(e) = self.save_database() {
            self.db.config.kdf_config = previous;
            return Err(e);
        }
        Ok(())
    }

    /// The factor to keep for the saves that follow an open, a creation or
    /// an enrollment: the given one, except that a YubiKey factor naming no
    /// key is pinned to the key connected right now (see
    /// [`ChallengeFactor::pinned_to_connected`]).
    fn pinned(
        challenge_factor: Option<&ChallengeFactor>,
    ) -> Result<Option<ChallengeFactor>, Error> {
        let factor = challenge_factor.cloned();
        #[cfg(feature = "usb")]
        let factor = factor
            .map(|factor| factor.pinned_to_connected(|slot| ChallengeFactor::yubikey(slot, None)))
            .transpose()?;
        Ok(factor)
    }

    /// [`Self::update_challenge_factor`] with the new factor given as
    /// keepass-ng's own `ChallengeResponseKey`.
    pub fn update_challenge_response(
        &mut self,
        challenge_response: Option<ChallengeResponseKey>,
    ) -> Result<(), Error> {
        // Converted first: an invalid key leaves the enrolled factor as it
        // was, like any other failed update.
        let challenge_factor = challenge_response
            .as_ref()
            .map(ChallengeFactor::try_from)
            .transpose()?;
        self.update_challenge_factor(challenge_factor)
    }

    /// Serialize the database to a temporary file in the same directory, fsync
    /// it, and rename it over the vault file. The rename is atomic on POSIX, so
    /// a crash mid-save leaves either the old vault or the new one — never a
    /// truncated or partially written file.
    ///
    /// The file is replaced only while it still holds what this vault was
    /// opened from (or last saved): see [`Self::refuse_if_changed`]. The
    /// comparison is made immediately before the rename, with the vault's
    /// lock file held ([`lock_for_save`]), so two processes that use this
    /// crate cannot both pass it and then both rename. A writer that
    /// does not take the lock — another KeePass client, a file sync — can
    /// still write between the comparison and the rename; that window is
    /// the time of one read of the file.
    fn save_atomically(&mut self, key: DatabaseKey) -> Result<(), Error> {
        self.write_atomically(key, Replace::Existing)
    }

    /// Fail with [`CHANGED_ELSEWHERE`] when the vault's file no longer
    /// holds the bytes this vault was opened from. A file that cannot be
    /// read is not a file that is unchanged: that fails too, with the
    /// read's own error, and the save can be tried again.
    fn refuse_if_changed(&self) -> Result<(), Error> {
        let bytes = read_vault_file(&self.filepath).map_err(|e| {
            Error::new(&format!(
                "{} The vault's file has to be compared with what it held when it was opened \
                 before it is replaced, so nothing was saved.",
                e.message
            ))
        })?;
        if file_digest(&bytes) == self.on_disk {
            Ok(())
        } else {
            Err(Error::new(CHANGED_ELSEWHERE))
        }
    }

    /// [`Self::save_atomically`] for a save, and with [`Replace::Never`]
    /// the first write of a new vault, which must find nothing at the path.
    ///
    /// The vault's path is used as it is spelled, and a path that is a
    /// symbolic link to the vault file is not resolved: the rename puts
    /// the saved vault in the link's place, and from then on that path
    /// is the vault (the CLI's vault identity is built on this, see
    /// `vault_registry`). The lock file is in the vault's folder, so
    /// every spelling of that folder reaches the same lock file.
    fn write_atomically(&mut self, key: DatabaseKey, replace: Replace) -> Result<(), Error> {
        // Every write of the file comes through here.
        self.refuse_if_opened_for_reading()?;
        let path = Path::new(&self.filepath);
        let dir = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("vault.kdbx");
        let (mut tmp, tmp_path) = Self::create_temp_file(&dir, file_name)?;

        let result = (|| -> Result<FileDigest, Error> {
            if let Ok(meta) = std::fs::metadata(path) {
                std::fs::set_permissions(&tmp_path, meta.permissions())?;
            }
            // The factor is challenged in here: this is where a touch or
            // an approval is waited for, and where another writer has the
            // time to change the file.
            let mut writer = DigestingWriter {
                file: &mut tmp,
                digest: Sha256::new(),
            };
            self.db.save(&mut writer, key)?;
            let written: FileDigest = writer.digest.finalize().into();
            tmp.sync_all()?;
            drop(tmp);
            match replace {
                Replace::Existing => {
                    let _lock = lock_for_save(path, SAVE_LOCK_WAIT)?;
                    self.refuse_if_changed()?;
                    std::fs::rename(&tmp_path, path)?;
                }
                // A rename would replace a file that appeared since the
                // constructor looked; this cannot.
                Replace::Never => place_without_replacing(&tmp_path, path)?,
            }
            Ok(written)
        })();
        match result {
            Ok(written) => self.on_disk = written,
            Err(e) => {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(e);
            }
        }

        // Best effort: persist the rename itself across a power loss.
        if let Ok(dir_handle) = File::open(&dir) {
            let _ = dir_handle.sync_all();
        }
        Ok(())
    }

    /// Create a temp file for the atomic save with `create_new` (O_EXCL), so an
    /// existing file or symlink at the path is never followed or clobbered. The
    /// pid + counter suffix keeps concurrent saves from colliding; owner-only
    /// permissions apply until the original vault's permissions are copied over.
    fn create_temp_file(dir: &Path, file_name: &str) -> Result<(File, PathBuf), Error> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        for _ in 0..100 {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let tmp_path = dir.join(format!(".{}.{}.{}.tmp", file_name, std::process::id(), n));
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&tmp_path) {
                Ok(f) => return Ok((f, tmp_path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }
        Err(Error {
            message: format!("could not create temporary file for '{}'", file_name),
        })
    }

    /// The content of the keyfile at `keyfile`, read once: when a vault
    /// is opened or created. It is often kept in the same synced folder
    /// as the vault and is read the same way (passlane#237).
    fn read_keyfile(keyfile: Option<&str>) -> Result<Option<Zeroizing<Vec<u8>>>, Error> {
        match keyfile {
            Some(path) => {
                debug!("Using keyfile '{}' and password", path);
                Ok(Some(Zeroizing::new(read_synced_file(KEYFILE, path)?)))
            }
            None => Ok(None),
        }
    }

    /// This vault's composite key with `password` as its master password:
    /// the keyfile content kept from the open and the enrolled factor.
    fn key_with_password(&self, password: &str) -> Result<DatabaseKey, Error> {
        Self::build_key(
            password,
            self.keyfile.as_ref().map(|k| k.as_slice()),
            self.challenge_factor.as_ref(),
        )
    }

    fn build_key(
        password: &str,
        keyfile: Option<&[u8]>,
        challenge_factor: Option<&ChallengeFactor>,
    ) -> Result<DatabaseKey, Error> {
        let mut key = DatabaseKey::new().with_password(password);
        if let Some(mut content) = keyfile {
            key = key.with_keyfile(&mut content)?;
        }
        if let Some(factor) = challenge_factor {
            key = key.with_challenge_response_key(factor.challenge_response_key()?);
        }
        Ok(key)
    }

    /// The vault's file has to be there, and be a file. Any other failure
    /// to look at it is left to the read that follows, which tries again
    /// and names the file.
    fn check_vault_file(filepath: &str) -> Result<(), Error> {
        match std::fs::metadata(filepath) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::new(&format!(
                    "Vault file '{}' does not exist. If the vault is on a synced or mounted drive, make sure it is available. To create a new vault, run 'passlane init'.",
                    filepath
                )));
            }
            Ok(meta) if !meta.is_file() => {
                return Err(Error::new(&format!(
                    "Vault path '{}' is not a regular file.",
                    filepath
                )));
            }
            Ok(_) | Err(_) => Ok(()),
        }
    }

    fn parse_database(
        vault_bytes: &[u8],
        password: &str,
        keyfile: Option<&[u8]>,
        challenge_factor: Option<&ChallengeFactor>,
    ) -> Result<Database, Error> {
        let key = Self::build_key(password, keyfile, challenge_factor)?;
        // Printed only once the vault file and keyfile opened fine *and* the
        // vault bytes are in memory. The challenge itself happens inside
        // Database::parse, shortly after this point; reading the file first
        // means a vault on an unavailable synced drive fails before the user
        // is told to touch the key (the touch prompt otherwise misattributes
        // the failure to the hardware key).
        if let Some(notice) = touch_notice(challenge_factor) {
            eprintln!("{notice} to open the vault...");
        }
        let mut db = Database::parse(vault_bytes, key)?;
        db.set_recycle_bin_enabled(false);
        // keepass-ng 0.11 only writes KDBX 4.1, while vaults created with
        // earlier passlane versions (keepass-ng 0.9) are KDBX 4.0. Upgrade
        // the version in memory so the next save succeeds; KDBX 4.1 is a
        // superset of 4.0 that all current KeePass clients can read.
        if db.config.version == DatabaseVersion::KDB4(0) {
            db.config.version = DatabaseVersion::KDB4(1);
        }
        Ok(db)
    }

    fn create_group(&self, parent_uuid: Uuid, group_name: &str) -> Option<Uuid> {
        self.db
            .create_new_group(parent_uuid, 0)
            .map(|node| {
                node.borrow_mut().downcast_mut::<Group>().map(|group| {
                    group.set_title(Some(group_name));
                    group.get_uuid()
                })
            })
            .unwrap()
    }

    fn load_credentials(&self, grep: Option<&str>) -> Vec<Credential> {
        let grep_lower = grep.map(|g| g.to_lowercase());
        NodeIterator::new(&self.get_root())
            .filter(node_is_entry)
            .filter(node_looks_like_credential)
            .filter(|node| {
                let Some(grep_lower) = &grep_lower else {
                    return true;
                };
                let node = node.borrow();
                let e = node.downcast_ref::<Entry>().unwrap();
                Self::credential_matches(e, grep_lower)
            })
            .map(Self::node_to_credential)
            .collect()
    }

    /// Whether a credential entry matches a search, given in lower case:
    /// it is looked for in the title, the URL, the user name, the tags
    /// and in `title:username`.
    fn credential_matches(e: &Entry, grep_lower: &str) -> bool {
        let title = e.get_title().unwrap_or("").to_lowercase();
        let url = e.get_url().unwrap_or("").to_lowercase();
        let username = e.get_username().unwrap_or("").to_lowercase();
        let tags = e.get_tags().join(" ").to_lowercase();
        let combined = format!("{}:{}", title, username);
        title.contains(grep_lower)
            || url.contains(grep_lower)
            || username.contains(grep_lower)
            || tags.contains(grep_lower)
            || combined.contains(grep_lower)
    }

    /// The entries of one kind that match `query`, as a list shows them:
    /// ids, names and kinds, in the order of the vault. The fields come
    /// from the stored entries; no entity is built, and no copy is made
    /// of a secret field: not of a password, a card's number or
    /// verification code, a note's body or a one-time-password seed.
    /// What kind an entry is depends on those fields (whether it has a
    /// password, whether its note lines are a card's), and the rules
    /// look at them where they are stored.
    ///
    /// The entries, their order and their texts are those of the entity
    /// lists: [`PasswordVault::grep`] and [`TotpVault::find_totp`] with
    /// the same query, and [`PaymentVault::find_payments`] and
    /// [`NoteVault::find_notes`] narrowed to the entries whose name or
    /// title contains the query. The match ignores case; `None` and an
    /// empty query match every entry of the kind.
    pub fn summaries(&self, kind: EntryKind, query: Option<&str>) -> Vec<EntrySummary> {
        let needle = query.map(str::to_lowercase);
        NodeIterator::new(&self.get_root())
            .filter(node_is_entry)
            .filter_map(|node| match kind {
                EntryKind::Credential => Self::credential_summary(&node, needle.as_deref()),
                EntryKind::Payment => Self::payment_summary(&node, needle.as_deref()),
                EntryKind::Note => Self::note_summary(&node, needle.as_deref()),
                EntryKind::Totp => Self::totp_summary(&node, needle.as_deref()),
            })
            .collect()
    }

    /// `text` contains the search, given in lower case. No search matches
    /// every text.
    fn contains_needle(text: &str, needle: Option<&str>) -> bool {
        needle.is_none_or(|needle| text.to_lowercase().contains(needle))
    }

    /// The summary of a credential entry: the texts of
    /// [`Self::get_node_values`] as a `Credential` carries them.
    fn credential_summary(node: &NodePtr, needle: Option<&str>) -> Option<EntrySummary> {
        if !node_looks_like_credential(node) {
            return None;
        }
        let node = node.borrow();
        let e = node.downcast_ref::<Entry>()?;
        if needle.is_some_and(|needle| !Self::credential_matches(e, needle)) {
            return None;
        }
        let title = e.get_title().unwrap_or("(no title)");
        Some(EntrySummary {
            id: e.get_uuid(),
            kind: EntryKind::Credential,
            title: sanitize(title),
            username: e.get_username().map(sanitize).filter(|u| !u.is_empty()),
            url: Self::credential_url(e, title)
                .map(sanitize)
                .filter(|u| !u.is_empty()),
            website: None,
        })
    }

    /// A credential's URL. Older passlane versions stored the service
    /// value in both Title and URL; a URL identical to the Title is that
    /// legacy duplicate, not a real URL, so it is dropped on read — unless
    /// it is an absolute URI, which no legacy service name ever was.
    fn credential_url<'a>(e: &'a Entry, title: &str) -> Option<&'a str> {
        e.get_url()
            .filter(|u| !u.is_empty() && (*u != title || is_absolute_uri(u)))
    }

    fn payment_summary(node: &NodePtr, needle: Option<&str>) -> Option<EntrySummary> {
        if !node_looks_like_payment(node) {
            return None;
        }
        let node = node.borrow();
        let e = node.downcast_ref::<Entry>()?;
        let name = sanitize(e.get_title().unwrap_or("(no name)"));
        Self::contains_needle(&name, needle).then(|| EntrySummary {
            id: e.get_uuid(),
            kind: EntryKind::Payment,
            title: name,
            username: None,
            url: None,
            website: None,
        })
    }

    fn note_summary(node: &NodePtr, needle: Option<&str>) -> Option<EntrySummary> {
        if !node_looks_like_note(node) {
            return None;
        }
        let node = node.borrow();
        let e = node.downcast_ref::<Entry>()?;
        let title = sanitize(e.get_title().unwrap_or("(no title)"));
        Self::contains_needle(&title, needle).then(|| EntrySummary {
            id: e.get_uuid(),
            kind: EntryKind::Note,
            title,
            username: None,
            url: None,
            website: None,
        })
    }

    /// The summary of a one-time-password entry. Its label and issuer are
    /// in its `otpauth://` URL, which is read without the seed.
    fn totp_summary(node: &NodePtr, needle: Option<&str>) -> Option<EntrySummary> {
        let node = node.borrow();
        let e = node.downcast_ref::<Entry>()?;
        let otp = entry_otp_metadata(e)?;
        let label = sanitize(&otp.label);
        let issuer = otp.issuer.unwrap_or_default();
        let website = website_of(stored_website_of(e.get_url()).as_deref(), &issuer, &label);
        let matches = Self::contains_needle(&label, needle)
            || Self::contains_needle(&issuer, needle)
            || website
                .as_deref()
                .is_some_and(|website| Self::contains_needle(website, needle));
        matches.then(|| EntrySummary {
            id: e.get_uuid(),
            kind: EntryKind::Totp,
            title: label,
            username: None,
            url: None,
            website,
        })
    }

    fn load_totps(&self, grep: Option<&str>) -> Vec<Totp> {
        NodeIterator::new(&self.get_root())
            // .map(|node| {debug!("Node: {:?}", node); node})
            .filter(node_is_entry)
            .filter(node_has_totp)
            .map(Self::node_to_totp)
            .filter(|totp| {
                if let Some(grep) = &grep {
                    let grep = grep.to_lowercase();
                    if !totp.label().to_lowercase().contains(&grep)
                        && !totp.issuer().to_lowercase().contains(&grep)
                        && !totp
                            .website()
                            .is_some_and(|website| website.to_lowercase().contains(&grep))
                    {
                        return false;
                    }
                }
                true
            })
            .collect()
    }

    fn load_payments(&self) -> Vec<PaymentCard> {
        NodeIterator::new(&self.get_root())
            .filter(node_is_entry)
            .filter(node_looks_like_payment)
            .filter_map(Self::node_to_payment)
            .collect()
    }

    fn load_notes(&self) -> Vec<Note> {
        NodeIterator::new(&self.get_root())
            .filter(node_is_entry)
            .filter(node_looks_like_note)
            .map(Self::node_to_note)
            .collect()
    }

    fn node_to_credential(node: NodePtr) -> Credential {
        let values = Self::get_node_values(node);
        Credential::new(
            Some(&values.uuid),
            &values.password,
            &values.title,
            &values.username,
            values.note.as_deref(),
            values
                .last_modified
                .map(|dt| DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc)),
        )
        .with_url(values.url.as_deref())
        .with_tags(&values.tags)
        .with_expiry(values.expires, values.expiry_time)
        .with_custom_attributes(&values.custom_attributes)
    }

    fn node_to_totp(node: NodePtr) -> Totp {
        let agent_policy = Self::node_agent_policy(&node);
        let totp = Self::get_node_totp_values(node);
        match totp {
            Err(e) => {
                panic!("Failed to convert node to TOTP: {}", e.message);
            }
            Ok(totp) => {
                let (
                    url,
                    label,
                    issuer,
                    secret,
                    algorithm,
                    period,
                    digits,
                    id,
                    last_modified,
                    website,
                ) = totp;
                Totp::new(
                    Some(&id),
                    &url,
                    &label,
                    &issuer,
                    &secret,
                    &algorithm,
                    period,
                    digits,
                    last_modified.map(|dt| DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc)),
                )
                .with_website(website.as_deref())
                .with_agent_policy(agent_policy)
            }
        }
    }

    fn get_node_values(node: NodePtr) -> NodeCredentialValues {
        let node = node.borrow();
        let e = node.downcast_ref::<Entry>().unwrap();
        let username = e.get_username().unwrap_or("(no username)").to_string();
        let title = e.get_title().unwrap_or("(no title)").to_string();
        // Older passlane versions stored the service value in both Title and
        // URL; a URL identical to the Title is that legacy duplicate, not a
        // real URL, so drop it on read — unless it is an absolute URI, which
        // no legacy service name ever was.
        let url = Self::credential_url(e, &title).map(str::to_string);
        let password = e.get_password().unwrap_or("(no password)").to_string();
        let note = e
            .get_notes()
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty());
        let tags = e.get_tags().clone();
        let times = e.get_times();
        let expires = times.get_expires();
        let expiry_time = times
            .get_expiry_time()
            .map(|dt| DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc));
        let custom_attributes = e.additional_attributes();
        let uuid = e.get_uuid();
        let last_modified = times.get_last_modification();
        NodeCredentialValues {
            username,
            title,
            url,
            password,
            note,
            tags,
            expires,
            expiry_time,
            custom_attributes,
            uuid,
            last_modified,
        }
    }

    fn node_to_payment(node: NodePtr) -> Option<PaymentCard> {
        let (name, name_on_card, number, cvv, expiry, color, billing_address, id) =
            Self::get_node_payment_values(node.clone())?;
        Some(
            PaymentCard::new(
                Some(&id),
                &name,
                &name_on_card,
                &number,
                &cvv,
                expiry,
                color.as_deref(),
                billing_address.as_ref(),
                None,
            )
            .with_agent_policy(Self::node_agent_policy(&node)),
        )
    }

    fn node_to_note(node: NodePtr) -> Note {
        let (title, content, id, last_modified) = Self::get_node_note_values(node.clone());
        Note::new(
            Some(&id),
            &title,
            &content,
            last_modified.map(|dt| DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc)),
        )
        .with_agent_policy(Self::node_agent_policy(&node))
    }

    /// The entry's agent access policy, read from the `agent` custom
    /// attribute. Credentials carry their custom attributes in the entity
    /// itself; the other entry types only surface this one.
    fn node_agent_policy(node: &NodePtr) -> crate::vault::entities::AgentPolicy {
        let node = node.borrow();
        node.downcast_ref::<Entry>()
            .map(|e| {
                crate::vault::entities::AgentPolicy::parse(
                    e.get(crate::vault::entities::AGENT_ATTRIBUTE),
                )
            })
            .unwrap_or_default()
    }

    fn get_node_payment_values(
        node: NodePtr,
    ) -> Option<(
        String,
        String,
        String,
        String,
        Expiry,
        Option<String>,
        Option<Address>,
        Uuid,
    )> {
        let node = node.borrow();
        let e = node.downcast_ref::<Entry>().unwrap();
        let name = e.get_title().unwrap_or("(no name)");
        // The custom-fields format written since payments moved off the
        // notes field takes precedence...
        if let Some((name_on_card, number, cvv, expiry, color, billing_address)) =
            Self::payment_values_from_custom_fields(e)
        {
            return Some((
                name.to_string(),
                name_on_card,
                number,
                cvv,
                expiry,
                color,
                billing_address,
                e.get_uuid(),
            ));
        }
        // ...followed by the legacy "Key: value" notes lines written by
        // older passlane versions. Fields are matched by their "Name: "
        // prefix rather than by line position, so notes edited in another
        // KeePass client (reordered lines) still load. A missing or
        // unparseable expiry means the entry is not treated as a payment
        // card.
        let note = e.get_notes()?;
        let name_on_card = Self::extract_value_from_note(note, "Name on card");
        let number = Self::extract_value_from_note_opt(note, "Number")
            .and_then(|value| Self::non_empty_str(Some(&value)).map(String::from))?;
        let cvv = Self::extract_value_from_note(note, "CVV");
        let expiry = Self::extract_value_from_note_opt(note, "Expiry")
            .and_then(|value| Expiry::from_str(value.trim()).ok())?;
        // The legacy format always wrote a "Color: " line, empty when no
        // color was set; an empty value is no color, matching the
        // custom-fields read path.
        let color_note = Self::extract_value_from_note_opt(note, "Color");
        let color = Self::non_empty_str(color_note.as_deref()).map(String::from);
        // Cards saved without a billing address store an empty line in their
        // notes; treat an empty or malformed address as "no address" instead
        // of failing to load the card.
        let billing_address =
            Address::from_str(&Self::extract_value_from_note(note, "Billing Address")).ok();

        Some((
            name.to_string(),
            name_on_card,
            number,
            cvv,
            expiry,
            color,
            billing_address,
            e.get_uuid(),
        ))
    }

    /// Read a card from custom attributes. Returns None unless the entry has
    /// a non-empty "Number" and a parseable "Expiry" attribute.
    fn payment_values_from_custom_fields(
        e: &Entry,
    ) -> Option<(
        String,
        String,
        String,
        Expiry,
        Option<String>,
        Option<Address>,
    )> {
        let number = Self::non_empty_str(e.get(PAYMENT_FIELD_NUMBER))?;
        let expiry = Expiry::from_str(e.get(PAYMENT_FIELD_EXPIRY)?.trim()).ok()?;
        let name_on_card = e.get(PAYMENT_FIELD_NAME_ON_CARD).unwrap_or("").to_string();
        let cvv = e.get(PAYMENT_FIELD_CVV).unwrap_or("").to_string();
        let color = Self::non_empty_str(e.get(PAYMENT_FIELD_COLOR)).map(String::from);
        let street = Self::non_empty_str(e.get(PAYMENT_FIELD_ADDRESS_STREET));
        let zip = Self::non_empty_str(e.get(PAYMENT_FIELD_ADDRESS_ZIP));
        let city = Self::non_empty_str(e.get(PAYMENT_FIELD_ADDRESS_CITY));
        let state = Self::non_empty_str(e.get(PAYMENT_FIELD_ADDRESS_STATE));
        let country = Self::non_empty_str(e.get(PAYMENT_FIELD_ADDRESS_COUNTRY));
        // An address is present when any of its parts is, the state
        // included; entries without one store none of the address
        // attributes.
        let has_address = [street, zip, city, state, country]
            .iter()
            .any(|p| p.is_some());
        let billing_address = if has_address {
            Some(Address::new(
                None,
                street.unwrap_or(""),
                city.unwrap_or(""),
                country.unwrap_or(""),
                state,
                zip.unwrap_or(""),
            ))
        } else {
            None
        };
        Some((
            name_on_card,
            number.to_string(),
            cvv,
            expiry,
            color,
            billing_address,
        ))
    }

    fn get_node_note_values(node: NodePtr) -> (String, String, Uuid, Option<NaiveDateTime>) {
        let node = node.borrow();
        let e = node.downcast_ref::<Entry>().unwrap();
        let content = e.get_notes().unwrap_or("");
        let title = e.get_title().unwrap_or("(no title)");
        let last_modified = e.get_times().get_last_modification();

        (
            title.to_string(),
            content.to_string(),
            e.get_uuid(),
            last_modified,
        )
    }

    fn extract_value_from_note_opt(note: &str, name: &str) -> Option<String> {
        let prefix = format!("{name}: ");
        note.lines()
            .find_map(|line| line.strip_prefix(&prefix))
            .map(String::from)
    }

    fn non_empty_str(value: Option<&str>) -> Option<&str> {
        match value.map(str::trim) {
            Some(value) if !value.is_empty() => Some(value),
            _ => None,
        }
    }

    fn extract_value_from_note(note: &str, name: &str) -> String {
        let no_value = String::from(&format!("(no {name} on card)"));
        Self::extract_value_from_note_opt(note, name).unwrap_or(no_value)
    }

    fn get_node_totp_values(
        node: NodePtr,
    ) -> Result<
        (
            String,
            String,
            String,
            String,
            String,
            u64,
            u32,
            Uuid,
            Option<NaiveDateTime>,
            Option<String>,
        ),
        Error,
    > {
        let node = node.borrow();
        let e = node
            .downcast_ref::<Entry>()
            .ok_or(Error::new("Failed to downcast keepass node"))?;
        let raw_url = e
            .get_raw_otp_value()
            .ok_or(Error::new("Failed to get URL from keepass node"))?;
        let normalized_url = normalize_otp_url(raw_url);
        let otp = parse_otp_url(&normalized_url)
            .map_err(|e| Error::new(&format!("Failed to parse OTP URL: {:?}", e)))?;
        let last_modified = e.get_times().get_last_modification();
        Ok((
            normalized_url,
            otp.label.to_string(),
            otp.issuer.clone().unwrap_or_default(),
            otp.get_secret(),
            otp.algorithm.to_string(),
            otp.period,
            otp.digits,
            e.get_uuid(),
            last_modified,
            e.get_url().map(str::to_string),
        ))
    }

    fn get_groups(&self) -> Vec<NodePtr> {
        let root = self.get_root();
        group_get_children(&root)
            .unwrap()
            .iter()
            .filter(|node| node_is_group(node))
            .cloned()
            .collect()
    }

    fn find_group(&self, group_name: &str) -> Option<Uuid> {
        let groups = self.get_groups();
        let group: Vec<&NodePtr> = groups
            .iter()
            .filter(|node| node_is_group(node))
            .filter(|node| {
                if let Some(entry) = node.borrow().downcast_ref::<Group>() {
                    entry.get_title().unwrap() == group_name
                } else {
                    false
                }
            })
            .collect();
        if !group.is_empty() {
            Some(group[0].borrow().get_uuid())
        } else {
            None
        }
    }

    /// Write all credential fields onto a KeePass entry. Custom attributes
    /// that exist on the entry but are absent from the credential are
    /// removed, so edits can delete attributes.
    fn apply_credential_fields(
        entry: &mut Entry,
        credentials: &Credential,
    ) -> keepass_ng::Result<()> {
        entry.set_title(Some(credentials.title()));
        entry.set_url(credentials.url());
        entry.set_username(Some(credentials.username()));
        entry.set_password(Some(credentials.password()));
        entry.set_notes(credentials.note());
        *entry.get_tags_mut() = credentials.tags().to_vec();
        let times = entry.get_times_mut();
        times.set_expires(credentials.expires());
        times.set_expiry_time(credentials.expiry_time().map(|dt| dt.naive_utc()));
        for (key, value) in credentials.custom_attributes() {
            entry.set_additional_attribute(key, Some(value))?;
        }
        let kept_keys = credentials
            .custom_attributes()
            .iter()
            .map(|(key, _)| key.to_string())
            .collect::<std::collections::HashSet<String>>();
        for key in entry
            .additional_attributes()
            .into_iter()
            .map(|(key, _)| key)
        {
            if !kept_keys.contains(&key) {
                entry.set_additional_attribute(&key, None)?;
            }
        }
        Ok(())
    }

    /// Write all payment card fields onto a KeePass entry as custom
    /// attributes. Absent optional fields (color, billing address) have
    /// their attributes removed, so edits can clear them. Unlike
    /// credentials, unknown custom attributes are left untouched: a card
    /// cannot round-trip them, and they may have been added by the user in
    /// another KeePass client.
    fn apply_payment_fields(entry: &mut Entry, payment: &PaymentCard) -> keepass_ng::Result<()> {
        entry.set_title(Some(payment.name()));
        // Older passlane versions stored the card as "Key: value" lines in
        // the notes field; clear them so they don't linger next to the
        // custom attributes.
        entry.set_notes(None);
        entry.set_additional_attribute(PAYMENT_FIELD_NAME_ON_CARD, Some(payment.name_on_card()))?;
        entry.set_additional_attribute(PAYMENT_FIELD_NUMBER, Some(payment.number()))?;
        entry.set_additional_attribute(PAYMENT_FIELD_CVV, Some(payment.cvv()))?;
        entry.set_additional_attribute(PAYMENT_FIELD_EXPIRY, Some(&payment.expiry_str()))?;
        entry.set_additional_attribute(
            PAYMENT_FIELD_COLOR,
            Self::non_empty_str(payment.color().map(|color| color.as_str())),
        )?;
        let address = payment.billing_address();
        entry.set_additional_attribute(
            PAYMENT_FIELD_ADDRESS_STREET,
            Self::non_empty_str(address.map(|a| a.street())),
        )?;
        entry.set_additional_attribute(
            PAYMENT_FIELD_ADDRESS_ZIP,
            Self::non_empty_str(address.map(|a| a.zip())),
        )?;
        entry.set_additional_attribute(
            PAYMENT_FIELD_ADDRESS_CITY,
            Self::non_empty_str(address.map(|a| a.city())),
        )?;
        entry.set_additional_attribute(
            PAYMENT_FIELD_ADDRESS_STATE,
            Self::non_empty_str(address.and_then(|a| a.state()).map(|state| state.as_str())),
        )?;
        entry.set_additional_attribute(
            PAYMENT_FIELD_ADDRESS_COUNTRY,
            Self::non_empty_str(address.map(|a| a.country())),
        )?;
        Ok(())
    }

    /// Create an entry under `parent_uuid` and write its fields with
    /// `apply`. Its id goes into `created` as soon as the entry exists,
    /// before the fields are written: [`Self::save_new_entries`] takes
    /// out of memory whatever is listed there when the save does not
    /// happen, a half-written entry included.
    fn create_entry(
        &mut self,
        parent_uuid: &Uuid,
        created: &mut Vec<Uuid>,
        apply: impl FnOnce(&mut Entry) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let node = self.db.create_new_entry(*parent_uuid, 0)?;
        let mut node_ref = node.borrow_mut();
        created.push(node_ref.get_uuid());
        match node_ref.downcast_mut::<Entry>() {
            Some(entry) => apply(entry),
            None => Err(Error::new("The new entry could not be created.")),
        }
    }

    /// Add entries with `create` and write the vault. The entries go into
    /// the group named `group_name`, which is created when the vault has
    /// none of that name, or under the root without a name; `create` is
    /// given the group. When an entry
    /// cannot be created or the save fails — a hardware key that is not
    /// there for its touch, an approval that is refused, a file that
    /// cannot be written — the new entries are taken out of memory
    /// again: the vault in memory is then what its file holds, and the
    /// same call can be made again without adding anything twice
    /// (passlane#187). So is a group that was created for them. They are
    /// taken out directly, not deleted: nothing goes to the recycle bin
    /// and no deletion is recorded for an entry that no file ever held.
    fn save_new_entries(
        &mut self,
        group_name: Option<&str>,
        create: impl FnOnce(&mut Self, &Uuid, &mut Vec<Uuid>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut created = Vec::new();
        let group = match group_name {
            None => self.get_root_uuid(),
            Some(name) => match self.find_group(name) {
                Some(group) => group,
                None => {
                    let group = self.find_or_create_group(name);
                    // After its entries: a group is taken out empty.
                    created.push(group);
                    group
                }
            },
        };
        let result = create(self, &group, &mut created).and_then(|()| self.save_database());
        if result.is_err() {
            // The entries first, the group they were in last.
            for uuid in created.into_iter().rev() {
                if let Err(e) = group_remove_node_by_uuid(&self.db.root, uuid) {
                    debug!("An entry that was not saved could not be taken out: {e}");
                }
            }
        }
        result
    }

    /// Write a TOTP entry's fields: the label as the title, the `otpauth://`
    /// URL as the OTP value, and the website as the entry's URL field
    /// (cleared when the entry has none, so an edit can remove it).
    fn apply_totp_fields(entry: &mut Entry, totp: &Totp) {
        entry.set_title(Some(totp.label()));
        entry.set_raw_otp_value(Some(totp.url()));
        entry.set_url(totp.stored_website());
    }

    /// Delete the nodes `ids` and write the vault. When a node cannot be
    /// removed or the save fails — the file changed, a hardware key that
    /// is not there for its touch, an approval that is refused — the
    /// vault in memory is put back as it was before the call: the vault
    /// in memory is then what its file holds, and the same call can be
    /// made again (passlane#195).
    ///
    /// A deletion changes more than the entry: it moves to the recycle
    /// bin, which is created when the vault has none, the deletion and
    /// the bin's change are recorded, and the entry's place in its group
    /// is lost. So the whole database is copied before the first removal
    /// and put back, not the removals undone one by one.
    fn delete_and_save(&mut self, ids: &[Uuid]) -> Result<(), Error> {
        let before = self.db.clone();
        let result = ids
            .iter()
            .try_for_each(|id| {
                debug!("Deleting with uuid '{}'", id);
                self.db.remove_node_by_uuid(*id).map(|_| ())
            })
            .map_err(Error::from)
            .and_then(|()| self.save_database());
        if result.is_err() {
            self.db = before;
        }
        result
    }

    fn find_or_create_group(&mut self, group_name: &str) -> Uuid {
        self.find_group(group_name)
            .unwrap_or_else(|| self.create_group(self.get_root_uuid(), group_name).unwrap())
    }

    /// Change the entry `uuid` with `update_fn`, record the change in the
    /// entry's history and write the vault. When `update_fn` or the save
    /// fails, the entry in memory is put back as it was: the vault in
    /// memory is then what its file holds, and the same call can be made
    /// again without a second history item (passlane#190).
    fn update_entry<F>(&mut self, uuid: Uuid, update_fn: F) -> Result<(), Error>
    where
        F: FnOnce(&mut Entry) -> Result<(), Error>,
    {
        let Some(node) = self.db.search_node_by_uuid(uuid) else {
            return Err(Error {
                message: format!("Entry with uuid '{}' not found", uuid),
            });
        };
        let before = {
            let mut node = node.borrow_mut();
            let Some(entry) = node.downcast_mut::<Entry>() else {
                return Err(Error {
                    message: "Node is not an Entry".to_string(),
                });
            };
            let before = entry.clone();
            // set_additional_attribute fails for KeePass-reserved field
            // names: a partially-updated entry must not stay.
            if let Err(e) = update_fn(entry) {
                *entry = before;
                return Err(e);
            }
            entry.update_history();
            before
        };
        if let Err(e) = self.save_database() {
            if let Some(entry) = node.borrow_mut().downcast_mut::<Entry>() {
                *entry = before;
            }
            return Err(e);
        }
        Ok(())
    }
}

impl PasswordVault for KeepassVault {
    fn get_master_password(&self) -> String {
        self.password.clone()
    }

    fn grep(&self, grep: Option<&str>) -> Vec<Credential> {
        self.load_credentials(grep)
    }

    fn save_credentials(&mut self, credentials: &Vec<Credential>) -> Result<i8, Error> {
        self.save_new_entries(Some("Passwords"), |vault, group, created| {
            for c in credentials {
                vault.create_entry(group, created, |entry| {
                    Ok(Self::apply_credential_fields(entry, c)?)
                })?;
            }
            Ok(())
        })?;
        Ok(credentials.len() as i8)
    }

    fn save_one_credential(&mut self, credentials: Credential) -> Result<(), Error> {
        self.save_credentials(&vec![credentials])?;
        Ok(())
    }

    fn update_credential(&mut self, credential: Credential) -> Result<(), Error> {
        let uuid = *credential.uuid();
        self.update_entry(uuid, |entry| {
            Ok(Self::apply_credential_fields(entry, &credential)?)
        })
    }

    fn delete_credentials(&mut self, uuid: &Uuid) -> Result<(), Error> {
        self.delete_and_save(&[*uuid])
    }
}

impl PaymentVault for KeepassVault {
    fn find_payments(&self) -> Vec<PaymentCard> {
        self.load_payments()
    }

    fn save_payment(&mut self, payment: PaymentCard) -> Result<(), Error> {
        self.save_payments(std::slice::from_ref(&payment))
    }

    fn save_payments(&mut self, payments: &[PaymentCard]) -> Result<(), Error> {
        self.save_new_entries(Some("Payments"), |vault, group, created| {
            for payment in payments {
                vault.create_entry(group, created, |entry| {
                    Ok(Self::apply_payment_fields(entry, payment)?)
                })?;
            }
            Ok(())
        })
    }

    fn delete_payment(&mut self, id: &Uuid) -> Result<(), Error> {
        self.delete_and_save(&[*id])
    }

    fn update_payment(&mut self, payment: PaymentCard) -> Result<(), Error> {
        let uuid = *payment.id();
        self.update_entry(uuid, |entry| {
            Ok(Self::apply_payment_fields(entry, &payment)?)
        })
    }
}

impl NoteVault for KeepassVault {
    fn find_notes(&self) -> Vec<Note> {
        self.load_notes()
    }

    fn save_note(&mut self, note: &Note) -> Result<(), Error> {
        self.save_notes(std::slice::from_ref(note))
    }

    fn save_notes(&mut self, notes: &[Note]) -> Result<(), Error> {
        self.save_new_entries(Some("Notes"), |vault, group, created| {
            for note in notes {
                vault.create_entry(group, created, |entry| {
                    entry.set_title(Some(note.title()));
                    entry.set_notes(Some(note.content()));
                    Ok(())
                })?;
            }
            Ok(())
        })
    }

    fn delete_note(&mut self, id: &Uuid) -> Result<(), Error> {
        self.delete_and_save(&[*id])
    }

    fn update_note(&mut self, note: Note) -> Result<(), Error> {
        let uuid = note.id();
        self.update_entry(uuid, |entry| {
            entry.set_title(Some(note.title()));
            entry.set_notes(Some(note.content()));
            Ok(())
        })
    }
}

impl TotpVault for KeepassVault {
    fn find_totp(&self, grep: Option<&str>) -> Vec<Totp> {
        self.load_totps(grep)
    }

    fn save_totp(&mut self, totp: &Totp) -> Result<(), Error> {
        self.save_totps(std::slice::from_ref(totp))
    }

    fn save_totps(&mut self, totps: &[Totp]) -> Result<(), Error> {
        self.save_new_entries(None, |vault, group, created| {
            for totp in totps {
                vault.create_entry(group, created, |entry| {
                    Self::apply_totp_fields(entry, totp);
                    Ok(())
                })?;
            }
            Ok(())
        })
    }

    fn delete_totp(&mut self, uuid: &Uuid) -> Result<(), Error> {
        self.delete_and_save(&[*uuid])
    }

    fn update_totp(&mut self, totp: Totp) -> Result<(), Error> {
        let uuid = totp.id();
        self.update_entry(*uuid, |entry| {
            Self::apply_totp_fields(entry, &totp);
            Ok(())
        })
    }
}

impl Vault for KeepassVault {
    fn delete_entries(&mut self, ids: &[Uuid]) -> Result<usize, Error> {
        let mut unique: Vec<Uuid> = Vec::with_capacity(ids.len());
        for id in ids {
            if !unique.contains(id) {
                unique.push(*id);
            }
        }
        // Check every id before the first removal: a list that cannot be
        // deleted whole is not deleted in part.
        for id in &unique {
            let is_entry = self
                .db
                .search_node_by_uuid(*id)
                .is_some_and(|node| node_is_entry(&node));
            if !is_entry {
                return Err(Error {
                    message: format!("Entry with uuid '{}' not found; nothing was deleted", id),
                });
            }
        }
        if unique.is_empty() {
            return Ok(0);
        }
        self.delete_and_save(&unique)?;
        Ok(unique.len())
    }

    fn reload(&mut self) -> Result<(), Error> {
        KeepassVault::reload(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::entities::AgentPolicy;
    use crate::vault::kdf_params::read_kdf_params;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    /// An external responder (the phone-held key) words its own refusal
    /// for the person at the terminal: it is the whole message, on an
    /// open and on a save, without keepass-ng's prefix.
    #[test]
    fn an_external_responders_message_is_reported_without_a_prefix() {
        let refused = || {
            DatabaseKeyError::ChallengeResponse(ChallengeResponseKeyError::External(
                "The approval was cancelled: nothing was pasted.".into(),
            ))
        };
        assert!(
            refused()
                .to_string()
                .starts_with("External challenge-response failed:"),
            "keepass-ng's own wording still carries the prefix"
        );
        let opening: Error = DatabaseOpenError::Key(refused()).into();
        assert_eq!(
            opening.message,
            "The approval was cancelled: nothing was pasted."
        );
        let saving: Error = DatabaseSaveError::Key(refused()).into();
        assert_eq!(
            saving.message,
            "The approval was cancelled: nothing was pasted."
        );
        // Every other key error keeps keepass-ng's message.
        let wrong: Error = DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey).into();
        assert_eq!(wrong.message, DatabaseKeyError::IncorrectKey.to_string());
        let wrong: Error = DatabaseSaveError::Key(DatabaseKeyError::IncorrectKey).into();
        assert_eq!(wrong.message, DatabaseKeyError::IncorrectKey.to_string());
    }

    /// A hardware key unplugged between the lookup and the challenge:
    /// keepass-ng's "Challenge-response key with serial number … not
    /// found." is reported in passlane's words (passlane#181).
    #[test]
    fn a_key_gone_at_its_challenge_is_reported_as_not_connected() {
        let gone =
            || DatabaseKeyError::ChallengeResponse(ChallengeResponseKeyError::KeyNotFound(42));
        let expected = "Hardware key (serial 42) is not connected. Connect the key and try again.";
        let opening: Error = DatabaseOpenError::Key(gone()).into();
        assert_eq!(opening.message, expected);
        let saving: Error = DatabaseSaveError::Key(gone()).into();
        assert_eq!(saving.message, expected);
    }

    #[test]
    fn a_new_vault_is_kdbx4_with_the_new_vault_kdf() {
        // keepass-ng refuses to write anything but KDBX 4.1.
        assert_eq!(new_vault_config().version, DatabaseVersion::KDB4(1));

        let path = scratch_vault_path();
        let vault = KeepassVault::new(&path, "pw", None, None).unwrap();
        assert_eq!(vault.kdf_params(), NEW_VAULT_KDF.into());
        assert!(!vault.kdf_can_be_upgraded());
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(read_kdf_params(&bytes).unwrap(), Some(NEW_VAULT_KDF.into()));
    }

    /// A scratch vault with one entry of each kind, for the
    /// field-at-a-time reads (passlane#44). Nothing here writes to the
    /// file afterwards.
    fn vault_with_one_of_each_kind() -> KeepassVault {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path = path.to_str().unwrap().to_string();
        // The temp dir must outlive the vault; leaking into the test
        // process is the same trade the CLI-side action tests make.
        std::mem::forget(dir);
        let mut vault = KeepassVault::new(&path, "field-fetch-test-password", None, None).unwrap();
        vault
            .save_credentials(&vec![Credential::new(
                None,
                "hunter2",
                "GitHub",
                "user@example.com",
                None,
                None,
            )])
            .unwrap();
        vault
            .save_totp(&Totp::new(
                None,
                "otpauth://totp/GitHub:user?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6",
                "user",
                "GitHub",
                "JBSWY3DPEHPK3PXP",
                "SHA1",
                30,
                6,
                None,
            ))
            .unwrap();
        vault
            .save_note(&Note::new(None, "Wifi password", "wpa-passphrase", None))
            .unwrap();
        vault
            .save_payment(PaymentCard::new(
                None,
                "Personal",
                "John Doe",
                "4111111111111111",
                "123",
                Expiry {
                    month: 12,
                    year: 2030,
                },
                None,
                None,
                None,
            ))
            .unwrap();
        vault
    }

    /// passlane#151: a delete of several entries takes their ids. A card,
    /// a note and a one-time-code entry that carry the same text as the
    /// credentials stay, and so does every credential not in the list.
    #[test]
    fn delete_entries_deletes_the_listed_ids_and_nothing_else() {
        let mut vault = vault_with_one_of_each_kind();
        vault
            .save_credentials(&vec![
                Credential::new(None, "pw", "github", "second@example.com", None, None),
                Credential::new(None, "pw", "GITHUB backup", "third@example.com", None, None),
            ])
            .unwrap();
        vault
            .save_note(&Note::new(None, "GitHub recovery codes", "codes", None))
            .unwrap();
        let listed: Vec<Uuid> = vault
            .grep(Some("github"))
            .iter()
            .map(|credential| *credential.uuid())
            .collect();
        assert_eq!(listed.len(), 3, "the search ignores case");
        let kept = listed[2];

        assert_eq!(vault.delete_entries(&listed[..2]).unwrap(), 2);

        let left: Vec<Uuid> = vault
            .grep(Some("github"))
            .iter()
            .map(|credential| *credential.uuid())
            .collect();
        assert_eq!(left, vec![kept]);
        assert_eq!(vault.find_totp(None).len(), 1, "the GitHub code stays");
        assert_eq!(vault.find_notes().len(), 2);
        assert_eq!(vault.find_payments().len(), 1);

        // What was saved is what is in memory.
        let reopened =
            KeepassVault::open("field-fetch-test-password", &vault.filepath, None, None).unwrap();
        assert_eq!(reopened.grep(None).len(), 1);
        assert_eq!(reopened.find_totp(None).len(), 1);
        assert_eq!(reopened.find_notes().len(), 2);
        assert_eq!(reopened.find_payments().len(), 1);
    }

    #[test]
    fn delete_entries_takes_ids_of_any_kind_and_counts_a_repeated_id_once() {
        let mut vault = vault_with_one_of_each_kind();
        let note = vault.find_notes()[0].id();
        let card = *vault.find_payments()[0].id();
        assert_eq!(vault.delete_entries(&[note, card, note]).unwrap(), 2);
        assert!(vault.find_notes().is_empty());
        assert!(vault.find_payments().is_empty());
        assert_eq!(vault.grep(None).len(), 1);
        assert_eq!(vault.find_totp(None).len(), 1);
        assert_eq!(vault.delete_entries(&[]).unwrap(), 0);
    }

    #[test]
    fn delete_entries_deletes_nothing_when_an_id_names_no_entry() {
        let mut vault = vault_with_one_of_each_kind();
        let credential = saved_id(&vault, "GitHub");
        let error = vault
            .delete_entries(&[credential, Uuid::new_v4()])
            .unwrap_err();
        assert!(
            error.message.contains("nothing was deleted"),
            "{}",
            error.message
        );
        assert_eq!(vault.grep(None).len(), 1);
    }

    fn saved_id(vault: &KeepassVault, grep: &str) -> Uuid {
        *vault
            .grep(Some(grep))
            .first()
            .expect("the credential")
            .uuid()
    }

    #[test]
    fn get_secret_field_fetches_each_field_of_its_own_entry() {
        let vault = vault_with_one_of_each_kind();

        let credential = saved_id(&vault, "github");
        assert_eq!(
            *vault
                .get_secret_field(&credential, SecretField::Password)
                .unwrap(),
            b"hunter2".to_vec()
        );

        let totps = vault.find_totp(Some("github"));
        let totp = totps.first().expect("the totp").id();
        assert_eq!(
            *vault
                .get_secret_field(&totp, SecretField::TotpSeed)
                .unwrap(),
            b"JBSWY3DPEHPK3PXP".to_vec()
        );

        let notes = vault.find_notes();
        let note = notes.first().expect("the note").id();
        assert_eq!(
            *vault
                .get_secret_field(&note, SecretField::NoteBody)
                .unwrap(),
            b"wpa-passphrase".to_vec()
        );

        let cards = vault.find_payments();
        let card = *cards.first().expect("the card").id();
        assert_eq!(
            *vault
                .get_secret_field(&card, SecretField::CardNumber)
                .unwrap(),
            b"4111111111111111".to_vec()
        );
        assert_eq!(
            *vault.get_secret_field(&card, SecretField::CardCvv).unwrap(),
            b"123".to_vec()
        );
    }

    #[test]
    fn get_secret_field_rejects_other_kinds_and_unknown_ids() {
        let vault = vault_with_one_of_each_kind();
        let credential = saved_id(&vault, "github");

        // A field fetched from the wrong kind of entry finds nothing...
        let err = vault
            .get_secret_field(&credential, SecretField::NoteBody)
            .unwrap_err();
        assert!(err.message.contains("No note with id"), "{}", err.message);
        // ...as does an id no entry carries.
        let missing = vault
            .get_secret_field(&Uuid::nil(), SecretField::Password)
            .unwrap_err();
        assert!(
            missing.message.contains("No credential with id"),
            "{}",
            missing.message
        );
    }

    #[test]
    fn get_secret_field_and_get_totp_code_reject_group_ids() {
        // Groups carry UUIDs too, and `search_node_by_uuid` happily
        // returns them; the by-id reads are entry-only and must report a
        // group as unfound instead of crashing the entry downcast.
        let vault = vault_with_one_of_each_kind();
        let root_group = vault.get_root_uuid();

        let err = vault
            .get_secret_field(&root_group, SecretField::Password)
            .unwrap_err();
        assert!(
            err.message.contains("No credential with id"),
            "{}",
            err.message
        );
        let err = vault
            .get_secret_field(&root_group, SecretField::TotpSeed)
            .unwrap_err();
        assert!(
            err.message.contains("No TOTP entry with id"),
            "{}",
            err.message
        );
        let err = match vault.get_totp_code(&root_group) {
            Err(e) => e,
            Ok(_) => panic!("a group has no TOTP code"),
        };
        assert!(
            err.message.contains("No TOTP entry with id"),
            "{}",
            err.message
        );
    }

    #[test]
    fn payment_secret_field_trims_the_number_like_the_loader() {
        // The entity loader trims a legacy "Number: " line to its non-empty
        // form; the direct field read must agree, or a fetch and a load
        // would return different numbers for the same card.
        let node = payment_entry_node(
            "Padded Card",
            "Name on card: U\nNumber:   4111111111111111  \nCVV: 123\nExpiry: 12/30\nColor: \nBilling Address: ",
        );
        let (number, cvv) = {
            let node_ref = node.borrow();
            let entry = node_ref.downcast_ref::<Entry>().unwrap();
            (
                KeepassVault::payment_secret_field(entry, SecretField::CardNumber),
                KeepassVault::payment_secret_field(entry, SecretField::CardCvv),
            )
        };
        assert_eq!(
            *number,
            KeepassVault::node_to_payment(node.clone())
                .unwrap()
                .number()
                .as_bytes()
                .to_vec()
        );
        assert_eq!(*cvv, b"123".to_vec());
    }

    fn scratch_vault_path() -> String {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx").to_str().unwrap().to_string();
        // The temp dir must outlive the vault (see
        // `vault_with_one_of_each_kind`).
        std::mem::forget(dir);
        path
    }

    fn totp_entry(label: &str, issuer: &str) -> Totp {
        Totp::new(
            None,
            &format!("otpauth://totp/{label}?secret=JBSWY3DPEHPK3PXP&issuer={issuer}&digits=6"),
            label,
            issuer,
            "JBSWY3DPEHPK3PXP",
            "SHA1",
            30,
            6,
            None,
        )
    }

    #[test]
    fn a_totp_entrys_website_is_stored_in_the_url_field_and_read_back() {
        let path = scratch_vault_path();
        let mut vault = KeepassVault::new(&path, "website-test-password", None, None).unwrap();
        vault
            .save_totp(
                &totp_entry("GitHub:alice", "GitHub").with_website(Some("https://github.com")),
            )
            .unwrap();
        vault.save_totp(&totp_entry("Plain:bob", "Plain")).unwrap();
        drop(vault);

        let mut vault = KeepassVault::open("website-test-password", &path, None, None).unwrap();
        let github = vault.find_totp(Some("alice")).remove(0);
        assert_eq!(github.stored_website(), Some("https://github.com"));
        assert_eq!(github.website().as_deref(), Some("https://github.com"));
        {
            // It is the entry's own URL field, where other KeePass clients
            // show and edit it.
            let node = vault.db.search_node_by_uuid(*github.id()).unwrap();
            let node = node.borrow();
            let entry = node.downcast_ref::<Entry>().unwrap();
            assert_eq!(entry.get_url(), Some("https://github.com"));
        }
        let plain = vault.find_totp(Some("bob")).remove(0);
        assert_eq!(plain.stored_website(), None);
        assert_eq!(plain.website(), None);

        // The URL does not turn the entry into a credential.
        assert!(vault.grep(None).is_empty());
        // The code is still computed from the otpauth URL.
        assert_eq!(vault.get_totp_code(github.id()).unwrap().value.len(), 6);

        // An update changes the website, and one without it clears the field.
        let id = *github.id();
        vault
            .update_totp(github.with_website(Some("https://github.com/login")))
            .unwrap();
        let changed = vault.find_totp(Some("alice")).remove(0);
        assert_eq!(changed.stored_website(), Some("https://github.com/login"));
        vault.update_totp(changed.with_website(None)).unwrap();
        drop(vault);
        let vault = KeepassVault::open("website-test-password", &path, None, None).unwrap();
        let cleared = vault.find_totp(Some("alice")).remove(0);
        assert_eq!(*cleared.id(), id);
        assert_eq!(cleared.stored_website(), None);
        assert_eq!(vault.find_totp(None).len(), 2);
    }

    #[test]
    fn find_totp_matches_the_website() {
        let path = scratch_vault_path();
        let mut vault = KeepassVault::new(&path, "website-test-password", None, None).unwrap();
        vault
            .save_totps(&[
                totp_entry("Work:alice", "Work").with_website(Some("https://Intra.Example.com")),
                // No stored website: the issuer is a host name.
                totp_entry("bob", "gitlab.com"),
                totp_entry("Other:carol", "Other"),
            ])
            .unwrap();
        assert_eq!(vault.find_totp(None).len(), 3);
        let by_stored = vault.find_totp(Some("intra.example"));
        assert_eq!(by_stored.len(), 1);
        assert_eq!(by_stored[0].label(), "Work:alice");
        let by_issuer_host = vault.find_totp(Some("GITLAB.com"));
        assert_eq!(by_issuer_host.len(), 1);
        assert_eq!(by_issuer_host[0].website().as_deref(), Some("gitlab.com"));
        assert!(vault.find_totp(Some("example.org")).is_empty());
    }

    #[test]
    fn save_payments_and_save_notes_save_every_entry() {
        let path = scratch_vault_path();
        let mut vault = KeepassVault::new(&path, "website-test-password", None, None).unwrap();
        let card = |name: &str, number: &str| {
            PaymentCard::new(
                None,
                name,
                "Alice Example",
                number,
                "123",
                Expiry {
                    month: 4,
                    year: 2031,
                },
                Some("blue"),
                Some(&Address::new(
                    None,
                    "1 Main St, Apt 2",
                    "Springfield",
                    "US",
                    Some("IL"),
                    "62701",
                )),
                None,
            )
        };
        vault
            .save_payments(&[
                card("Visa", "4111111111111111"),
                card("Debit", "5500005555555559"),
            ])
            .unwrap();
        vault
            .save_notes(&[
                Note::new(None, "Wifi", "ssid: home\nkey: 1234", None),
                Note::new(None, "Door", "4711", None),
            ])
            .unwrap();
        // Nothing to save is not an error.
        vault.save_payments(&[]).unwrap();
        vault.save_notes(&[]).unwrap();
        drop(vault);
        let vault = KeepassVault::open("website-test-password", &path, None, None).unwrap();
        let cards = vault.find_payments();
        assert_eq!(cards.len(), 2);
        let visa = cards.iter().find(|c| c.name() == "Visa").unwrap();
        assert_eq!(visa.number(), "4111111111111111");
        let address = visa.billing_address().unwrap();
        assert_eq!(address.street(), "1 Main St, Apt 2");
        assert_eq!(address.state().map(String::as_str), Some("IL"));
        let notes = vault.find_notes();
        assert_eq!(notes.len(), 2);
        let wifi = notes.iter().find(|n| n.title() == "Wifi").unwrap();
        assert_eq!(wifi.content(), "ssid: home\nkey: 1234");
    }

    #[test]
    fn save_totps_saves_every_entry_with_one_save() {
        let path = scratch_vault_path();
        let mut vault = KeepassVault::new(&path, "website-test-password", None, None).unwrap();
        vault
            .save_totps(&[
                totp_entry("A:a", "A").with_website(Some("a.example")),
                totp_entry("B:b", "B"),
            ])
            .unwrap();
        drop(vault);
        let vault = KeepassVault::open("website-test-password", &path, None, None).unwrap();
        let totps = vault.find_totp(None);
        assert_eq!(totps.len(), 2);
        assert_eq!(
            vault.find_totp(Some("A:a"))[0].stored_website(),
            Some("a.example")
        );
    }

    #[test]
    fn an_entry_with_a_login_and_a_code_is_still_both() {
        // Other KeePass clients keep a login and its code in one entry:
        // username, password, URL and otp. It stays a credential, and its
        // URL is the website of its code.
        let path = scratch_vault_path();
        let mut vault = KeepassVault::new(&path, "website-test-password", None, None).unwrap();
        vault
            .save_credentials(&vec![
                Credential::new(None, "hunter2", "Shop", "alice", None, None)
                    .with_url(Some("https://shop.example")),
            ])
            .unwrap();
        let id = *vault.grep(None)[0].uuid();
        vault
            .update_entry(id, |entry| {
                entry.set_raw_otp_value(Some(
                    "otpauth://totp/Shop:alice?secret=JBSWY3DPEHPK3PXP&issuer=Shop",
                ));
                Ok(())
            })
            .unwrap();
        assert_eq!(vault.grep(None).len(), 1);
        let totps = vault.find_totp(None);
        assert_eq!(totps.len(), 1);
        assert_eq!(totps[0].website().as_deref(), Some("https://shop.example"));
    }

    /// A vault with one entry whose `otp` field another client wrote:
    /// `raw_url` is stored exactly as given, with keepass-ng's own setter.
    fn vault_with_a_foreign_otp_entry(raw_url: &str) -> (KeepassVault, String, Uuid) {
        let path = scratch_vault_path();
        let mut vault = KeepassVault::new(&path, "otp-defaults-password", None, None).unwrap();
        vault
            .save_totp(&totp_entry("Example:alice", "Example"))
            .unwrap();
        let id = *vault.find_totp(None)[0].id();
        vault
            .update_entry(id, |entry| {
                entry.set_raw_otp_value(Some(raw_url));
                Ok(())
            })
            .unwrap();
        (vault, path, id)
    }

    fn stored_otp_value(vault: &KeepassVault, id: &Uuid) -> String {
        let node = vault.db.search_node_by_uuid(*id).expect("the entry");
        let node = node.borrow();
        node.downcast_ref::<Entry>()
            .unwrap()
            .get_raw_otp_value()
            .expect("the otp field")
            .to_string()
    }

    /// passlane#177: other clients leave `digits`, `period` and
    /// `algorithm` out of the URL. Every read of such an entry — the
    /// listed entity, the entity's own code, the by-id code — uses the
    /// key-URI defaults (6 digits, 30 seconds, SHA1), not keepass-ng's 8.
    #[test]
    fn an_otp_url_without_the_optional_parameters_reads_with_the_key_uri_defaults() {
        const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        for parameters in [
            "",
            "&issuer=Example",
            "&issuer=Example&period=30&algorithm=SHA1",
            "&issuer=Example&digits=6&algorithm=SHA1",
            "&issuer=Example&digits=6&period=30",
        ] {
            let raw = format!("otpauth://totp/Example:alice?secret={SECRET}{parameters}");
            let (vault, _path, id) = vault_with_a_foreign_otp_entry(&raw);

            let totps = vault.find_totp(None);
            assert_eq!(totps.len(), 1, "{raw}");
            let totp = &totps[0];
            assert_eq!(totp.digits(), 6, "{raw}");
            assert_eq!(totp.period(), 30, "{raw}");
            assert_eq!(totp.algorithm(), "SHA1", "{raw}");
            assert_eq!(totp.secret(), SECRET, "{raw}");

            // The entity's code and the by-id code (the iOS app's read)
            // are the same six digits. Two reads can straddle a window
            // boundary, so the later one may be the earlier one's next.
            let from_entity = totp.get_code().unwrap();
            let by_id = vault.get_totp_code(&id).unwrap();
            for code in [&from_entity.value, &from_entity.next_value, &by_id.value] {
                assert_eq!(code.len(), 6, "{raw}: {code}");
                assert!(code.chars().all(|c| c.is_ascii_digit()), "{raw}: {code}");
            }
            assert!(
                by_id.value == from_entity.value || by_id.value == from_entity.next_value,
                "{raw}"
            );
            assert!((1..=30).contains(&by_id.valid_for_seconds), "{raw}");
        }
    }

    #[test]
    fn an_otp_url_that_names_its_digits_keeps_them() {
        let (vault, _path, id) = vault_with_a_foreign_otp_entry(
            "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA256",
        );
        let totp = vault.find_totp(None).remove(0);
        assert_eq!(totp.digits(), 8);
        assert_eq!(totp.period(), 60);
        assert_eq!(totp.algorithm(), "SHA256");
        assert_eq!(totp.get_code().unwrap().value.len(), 8);
        assert_eq!(vault.get_totp_code(&id).unwrap().value.len(), 8);
    }

    /// Reading with the defaults changes nothing in the file: the URL the
    /// other client wrote is still there after the reads, after a save of
    /// something else, and after a reopen.
    #[test]
    fn reading_an_otp_url_with_defaults_does_not_rewrite_the_entry() {
        let raw = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP";
        let (mut vault, path, id) = vault_with_a_foreign_otp_entry(raw);
        assert_eq!(vault.find_totp(None)[0].digits(), 6);
        vault.get_totp_code(&id).unwrap();
        vault.get_secret_field(&id, SecretField::TotpSeed).unwrap();
        assert_eq!(stored_otp_value(&vault, &id), raw);

        vault.save_totp(&totp_entry("Other:bob", "Other")).unwrap();
        assert_eq!(stored_otp_value(&vault, &id), raw);
        drop(vault);

        let reopened = KeepassVault::open("otp-defaults-password", &path, None, None).unwrap();
        assert_eq!(stored_otp_value(&reopened, &id), raw);
        assert_eq!(reopened.get_totp_code(&id).unwrap().value.len(), 6);
    }

    #[test]
    fn get_totp_code_reads_one_entry_by_id() {
        let vault = vault_with_one_of_each_kind();
        let totps = vault.find_totp(Some("github"));
        let totp = totps.first().expect("the totp").id();
        let code = vault.get_totp_code(&totp).unwrap();
        assert_eq!(code.value.len(), 6);
        assert_eq!(code.next_value.len(), 6);
        assert!((1..=30).contains(&code.valid_for_seconds));

        // An id that is no TOTP entry is an error, not an empty code.
        let credential = saved_id(&vault, "github");
        let err = match vault.get_totp_code(&credential) {
            Err(e) => e,
            Ok(_) => panic!("a credential has no TOTP code"),
        };
        assert!(
            err.message.contains("No TOTP entry with id"),
            "{}",
            err.message
        );
    }

    #[test]
    fn get_secret_field_reads_legacy_notes_format_cards() {
        // The legacy fixture (passlane 3.2) stores its card in "Key: value"
        // notes lines: the field fetch must read the same values the
        // entity loader does, in either storage format.
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/resources/legacy-passlane3.2-kdbx4.0.kdbx");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        std::fs::copy(&fixture, &path).unwrap();
        let path = path.to_str().unwrap().to_string();
        let vault = KeepassVault::open("fixture-password", &path, None, None).unwrap();

        let cards = vault.find_payments();
        let card = cards.first().expect("the legacy card");
        let id = *card.id();
        assert_eq!(
            *vault
                .get_secret_field(&id, SecretField::CardNumber)
                .unwrap(),
            card.number().as_bytes().to_vec()
        );
        assert_eq!(
            *vault.get_secret_field(&id, SecretField::CardCvv).unwrap(),
            card.cvv().as_bytes().to_vec()
        );
    }

    #[test]
    fn normalize_lowercase_secret() {
        let input = "otpauth://totp/braintree:api@iki.fi?secret=ue5u4t4fzitipzo2&issuer=braintree&period=30&digits=6";
        let expected = "otpauth://totp/braintree:api@iki.fi?secret=UE5U4T4FZITIPZO2&issuer=braintree&period=30&digits=6";
        assert_eq!(normalize_otp_url(input), expected);
    }

    #[test]
    fn normalize_already_canonical() {
        let input = "otpauth://totp/x:y?secret=JBSWY3DPEHPK3PXP&issuer=x&period=30&digits=6";
        assert_eq!(normalize_otp_url(input), input);
    }

    #[test]
    fn normalize_strips_whitespace_in_secret() {
        let input = "otpauth://totp/x?secret=jbsw y3dp ehpk 3pxp&issuer=x";
        let expected = "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&issuer=x";
        assert_eq!(normalize_otp_url(input), expected);
    }

    #[test]
    fn normalize_adds_padding() {
        // 10 chars unpadded -> needs 6 '=' to reach 16
        let input = "otpauth://totp/x?secret=JBSWY3DPEH&issuer=x";
        let expected = "otpauth://totp/x?secret=JBSWY3DPEH======&issuer=x";
        assert_eq!(normalize_otp_url(input), expected);
    }

    #[test]
    fn normalize_secret_at_end_of_url() {
        let input = "otpauth://totp/x?issuer=x&secret=ue5u4t4fzitipzo2";
        let expected = "otpauth://totp/x?issuer=x&secret=UE5U4T4FZITIPZO2";
        assert_eq!(normalize_otp_url(input), expected);
    }

    #[test]
    fn normalize_no_secret_param_is_noop() {
        let input = "otpauth://totp/x?issuer=x";
        assert_eq!(normalize_otp_url(input), input);
    }

    #[test]
    fn normalized_braintree_url_parses_as_totp() {
        let url = "otpauth://totp/braintree:api@iki.fi?secret=ue5u4t4fzitipzo2&issuer=braintree&period=30&alorithm=SHA1&digits=6";
        let parsed: Result<keepass_ng::db::TOTP, _> = normalize_otp_url(url).parse();
        assert!(
            parsed.is_ok(),
            "expected parse to succeed, got {:?}",
            parsed.err()
        );
    }

    #[test]
    fn open_missing_vault_file_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("does-not-exist.kdbx");
        let path_str = path.to_str().unwrap();

        let result = KeepassVault::open("any-password", path_str, None, None);
        let err = result
            .err()
            .expect("opening a missing vault file must fail");
        assert!(
            err.message.contains("does not exist"),
            "unexpected error message: {}",
            err.message
        );
    }

    #[test]
    fn save_replaces_vault_atomically_and_truncates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let mut vault = KeepassVault::new(path_str, "master-pw", None, None).unwrap();

        // Simulate stale trailing bytes left by a previously larger version.
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        f.write_all(&[0xAB; 4096]).unwrap();
        drop(f);
        // As if the vault had been opened from that file.
        vault.on_disk = file_digest(&std::fs::read(&path).unwrap());

        vault.save_database().unwrap();

        let bytes = std::fs::read(&path).unwrap();
        assert!(
            !bytes.ends_with(&[0xAB; 4096]),
            "stale bytes survived the save"
        );
        KeepassVault::open("master-pw", path_str, None, None).unwrap();

        let leftover_tmp = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().ends_with(".tmp"));
        assert!(!leftover_tmp, "temp file left behind after save");
    }

    #[test]
    fn change_master_password_reencrypts_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let mut vault = KeepassVault::new(path_str, "old-pw", None, None).unwrap();
        vault.change_master_password("new-pw".to_string()).unwrap();

        assert!(KeepassVault::open("new-pw", path_str, None, None).is_ok());
        assert!(KeepassVault::open("old-pw", path_str, None, None).is_err());
    }

    #[test]
    fn credential_fields_roundtrip_through_kdbx() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let expiry = DateTime::parse_from_rfc3339("2027-01-31T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let credential = Credential::new(None, "secret", "GitHub", "user", Some("note"), None)
            .with_url(Some("https://github.com/login"))
            .with_tags(&["work".to_string(), "dev".to_string()])
            .with_expiry(true, Some(expiry))
            .with_custom_attributes(&[("Recovery code".to_string(), "12345".to_string())]);

        let mut vault = KeepassVault::new(path_str, "master-pw", None, None).unwrap();
        vault.save_one_credential(credential).unwrap();
        drop(vault);

        let vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        let found = &vault.grep(None)[0];
        assert_eq!(found.title(), "GitHub");
        assert_eq!(found.url(), Some("https://github.com/login"));
        assert_eq!(found.username(), "user");
        assert_eq!(found.password(), "secret");
        assert_eq!(found.note(), Some("note"));
        assert_eq!(found.tags(), ["work".to_string(), "dev".to_string()]);
        assert!(found.expires());
        assert_eq!(found.expiry_time(), Some(expiry));
        assert_eq!(
            found.custom_attributes(),
            &[("Recovery code".to_string(), "12345".to_string())]
        );

        // Editing must be able to drop custom attributes and disable expiry.
        let updated = found
            .clone()
            .with_expiry(false, None)
            .with_custom_attributes(&[]);
        let mut vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        vault.update_credential(updated).unwrap();
        drop(vault);

        let vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        let found = &vault.grep(None)[0];
        assert!(!found.expires());
        assert_eq!(found.expiry_time(), None);
        assert!(found.custom_attributes().is_empty());
    }

    #[test]
    fn agent_policy_attribute_roundtrips_through_kdbx() {
        // The `agent` attribute is a standard KeePass custom attribute, so
        // it must survive save/open for every entry type — including
        // entries the attribute was added to in another KeePass client.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let mut vault = KeepassVault::new(path_str, "master-pw", None, None).unwrap();
        // Credential: the attribute travels with the custom attributes.
        vault
            .save_one_credential(
                Credential::new(None, "secret", "GitHub", "user", None, None)
                    .with_custom_attributes(&[("agent".to_string(), "allow".to_string())]),
            )
            .unwrap();
        // Card, note and TOTP: the attribute is set directly on the entry,
        // the way another KeePass client would.
        let card = PaymentCard::new(
            None,
            "Visa",
            "Jane",
            "4111111111111111",
            "123",
            Expiry {
                month: 12,
                year: 30,
            },
            None,
            None,
            None,
        );
        vault.save_payment(card).unwrap();
        {
            let id = *vault.find_payments()[0].id();
            let node = vault.db.search_node_by_uuid(id).unwrap();
            node.borrow_mut()
                .downcast_mut::<Entry>()
                .unwrap()
                .set_additional_attribute("agent", Some("ask"))
                .unwrap();
        }
        vault
            .save_note(&Note::new(None, "wifi", "wpa-key", None))
            .unwrap();
        {
            let note_id = vault.find_notes()[0].id();
            let node = vault.db.search_node_by_uuid(note_id).unwrap();
            node.borrow_mut()
                .downcast_mut::<Entry>()
                .unwrap()
                .set_additional_attribute("agent", Some("never"))
                .unwrap();
        }
        vault
            .save_totp(&Totp::new(
                None,
                "otpauth://totp/GitHub:user?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
                "GitHub:user",
                "GitHub",
                "JBSWY3DPEHPK3PXP",
                "SHA1",
                30,
                6,
                None,
            ))
            .unwrap();
        {
            let totp_id = *vault.find_totp(None)[0].id();
            let node = vault.db.search_node_by_uuid(totp_id).unwrap();
            node.borrow_mut()
                .downcast_mut::<Entry>()
                .unwrap()
                .set_additional_attribute("agent", Some("allow"))
                .unwrap();
        }
        vault.save_database().unwrap();
        drop(vault);

        let vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        assert_eq!(vault.grep(None)[0].agent_policy(), AgentPolicy::Allow);
        assert_eq!(vault.find_payments()[0].agent_policy(), AgentPolicy::Ask);
        assert_eq!(vault.find_notes()[0].agent_policy(), AgentPolicy::Never);
        assert_eq!(vault.find_totp(None)[0].agent_policy(), AgentPolicy::Allow);
    }

    #[test]
    fn payment_edit_preserves_the_agent_attribute() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let mut vault = KeepassVault::new(path_str, "master-pw", None, None).unwrap();
        vault
            .save_payment(PaymentCard::new(
                None,
                "Visa",
                "Jane",
                "4111111111111111",
                "123",
                Expiry {
                    month: 12,
                    year: 30,
                },
                None,
                None,
                None,
            ))
            .unwrap();
        {
            let id = *vault.find_payments()[0].id();
            let node = vault.db.search_node_by_uuid(id).unwrap();
            node.borrow_mut()
                .downcast_mut::<Entry>()
                .unwrap()
                .set_additional_attribute("agent", Some("ask"))
                .unwrap();
        }
        vault.save_database().unwrap();

        // A passlane edit rewrites the card's own fields but must leave the
        // user's agent attribute (like any unknown attribute) untouched.
        let stored = vault.find_payments()[0].clone();
        vault
            .update_payment(PaymentCard::new(
                Some(stored.id()),
                stored.name(),
                stored.name_on_card(),
                stored.number(),
                stored.cvv(),
                Expiry {
                    month: 12,
                    year: 30,
                },
                None,
                None,
                None,
            ))
            .unwrap();
        drop(vault);

        let vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        assert_eq!(vault.find_payments()[0].agent_policy(), AgentPolicy::Ask);
    }

    #[test]
    fn credential_agent_policy_defaults_to_never_without_attribute() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let mut vault = KeepassVault::new(path_str, "master-pw", None, None).unwrap();
        // An unrecognized value must read as `never`, never widen access.
        vault
            .save_one_credential(
                Credential::new(None, "secret", "GitHub", "user", None, None)
                    .with_custom_attributes(&[("agent".to_string(), "sometimes".to_string())]),
            )
            .unwrap();
        drop(vault);

        let vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        assert_eq!(vault.grep(None)[0].agent_policy(), AgentPolicy::Never);
    }

    #[test]
    fn legacy_entry_with_url_equal_to_title_reads_url_as_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        // Write an entry the way old passlane did: service in both Title and URL.
        let mut vault = KeepassVault::new(path_str, "master-pw", None, None).unwrap();
        {
            let group_uuid = vault.find_or_create_group("Passwords");
            let node = vault.db.create_new_entry(group_uuid, 0).unwrap();
            let mut n = node.borrow_mut();
            let entry = n.downcast_mut::<Entry>().unwrap();
            entry.set_title(Some("legacy-service"));
            entry.set_url(Some("legacy-service"));
            entry.set_username(Some("user"));
            entry.set_password(Some("pass"));
        }
        vault.save_database().unwrap();
        drop(vault);

        let vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        let found = &vault.grep(None)[0];
        assert_eq!(found.title(), "legacy-service");
        assert_eq!(found.url(), None);
    }

    #[test]
    fn entry_with_absolute_url_equal_to_title_keeps_url() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let mut vault = KeepassVault::new(path_str, "master-pw", None, None).unwrap();
        {
            let group_uuid = vault.find_or_create_group("Passwords");
            let node = vault.db.create_new_entry(group_uuid, 0).unwrap();
            let mut n = node.borrow_mut();
            let entry = n.downcast_mut::<Entry>().unwrap();
            entry.set_title(Some("https://example.com"));
            entry.set_url(Some("https://example.com"));
            entry.set_username(Some("user"));
            entry.set_password(Some("pass"));
        }
        vault.save_database().unwrap();
        drop(vault);

        let vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        let found = &vault.grep(None)[0];
        assert_eq!(found.title(), "https://example.com");
        assert_eq!(found.url(), Some("https://example.com"));
    }

    #[test]
    fn entry_with_scheme_only_url_equal_to_title_keeps_url() {
        // mailto:/tel:/urn: URIs carry no "//", but are still absolute URIs
        // and must not be mistaken for the legacy Title == URL duplicate.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let mut vault = KeepassVault::new(path_str, "master-pw", None, None).unwrap();
        {
            let group_uuid = vault.find_or_create_group("Passwords");
            let node = vault.db.create_new_entry(group_uuid, 0).unwrap();
            let mut n = node.borrow_mut();
            let entry = n.downcast_mut::<Entry>().unwrap();
            entry.set_title(Some("mailto:support@example.com"));
            entry.set_url(Some("mailto:support@example.com"));
            entry.set_username(Some("user"));
            entry.set_password(Some("pass"));
        }
        vault.save_database().unwrap();
        drop(vault);

        let vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        let found = &vault.grep(None)[0];
        assert_eq!(found.title(), "mailto:support@example.com");
        assert_eq!(found.url(), Some("mailto:support@example.com"));
    }

    #[test]
    fn is_absolute_uri_recognizes_schemes() {
        assert!(is_absolute_uri("https://example.com"));
        assert!(is_absolute_uri("mailto:user@example.com"));
        assert!(is_absolute_uri("tel:+3581234567"));
        assert!(is_absolute_uri("urn:isbn:0451450523"));
        assert!(is_absolute_uri("otpauth://totp/x"));
        // Bare service names and paths are not absolute URIs
        assert!(!is_absolute_uri("github.com"));
        assert!(!is_absolute_uri("example.com/login"));
        assert!(!is_absolute_uri("/var/tmp"));
        assert!(!is_absolute_uri("1password://x"));
        assert!(!is_absolute_uri("no scheme here"));
    }

    #[test]
    fn update_with_reserved_attribute_name_fails_without_saving() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let credential = Credential::new(None, "secret", "GitHub", "user", None, None);
        let mut vault = KeepassVault::new(path_str, "master-pw", None, None).unwrap();
        vault.save_one_credential(credential).unwrap();
        drop(vault);

        // A reserved KeePass field name must be rejected before the database
        // is saved, so the stored entry stays untouched.
        let mut vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        let stored = vault.grep(None)[0].clone();
        let rejected = stored
            .clone()
            .with_custom_attributes(&[("Title".to_string(), "hijack".to_string())]);
        let err = vault.update_credential(rejected).unwrap_err();
        assert!(
            err.message.contains("Title"),
            "unexpected error: {}",
            err.message
        );
        drop(vault);

        let vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        let stored = &vault.grep(None)[0];
        assert_eq!(stored.title(), "GitHub");
        assert!(stored.custom_attributes().is_empty());
    }

    /// A challenge-response factor that answers like a key that can be
    /// unplugged: while `connected` is false its challenge fails, the way
    /// a hardware key that is not there for its touch does.
    fn unpluggable_factor(connected: &Arc<AtomicBool>) -> ChallengeFactor {
        let connected = Arc::clone(connected);
        ChallengeFactor::External {
            responder: Arc::new(move |challenge: &[u8]| {
                if connected.load(Ordering::SeqCst) {
                    Ok(Sha256::digest(challenge)[..20].to_vec())
                } else {
                    Err(ChallengeResponseKeyError::External(
                        "The key is not connected.".to_string(),
                    ))
                }
            }),
        }
    }

    /// A vault whose saves fail while the returned switch is off, and the
    /// factor that opens it.
    fn vault_whose_save_can_fail(
        dir: &tempfile::TempDir,
    ) -> (KeepassVault, Arc<AtomicBool>, ChallengeFactor) {
        let path = dir.path().join("vault.kdbx");
        let connected = Arc::new(AtomicBool::new(true));
        let factor = unpluggable_factor(&connected);
        let vault = KeepassVault::new_with_challenge_factor(
            path.to_str().unwrap(),
            "master-pw",
            None,
            Some(&factor),
        )
        .unwrap();
        (vault, connected, factor)
    }

    fn a_card() -> PaymentCard {
        PaymentCard::new(
            None,
            "Visa",
            "Test User",
            "4111111111111111",
            "123",
            Expiry {
                month: 12,
                year: 2030,
            },
            None,
            None,
            None,
        )
    }

    /// What the vault holds: credentials, cards, notes and TOTP entries.
    fn counts(vault: &KeepassVault) -> (usize, usize, usize, usize) {
        (
            vault.grep(None).len(),
            vault.find_payments().len(),
            vault.find_notes().len(),
            vault.find_totp(None).len(),
        )
    }

    #[test]
    fn an_entry_whose_save_failed_is_not_kept_and_the_save_can_be_made_again() {
        let dir = tempfile::tempdir().unwrap();
        let (mut vault, connected, factor) = vault_whose_save_can_fail(&dir);
        let credential = Credential::new(None, "secret", "GitHub", "user", None, None);
        let note = Note::new(None, "A note", "its content", None);
        let totp = totp_entry("GitHub:user", "GitHub");

        connected.store(false, Ordering::SeqCst);
        vault
            .save_one_credential(credential.clone())
            .expect_err("the save must fail without the key");
        vault.save_payment(a_card()).unwrap_err();
        vault.save_note(&note).unwrap_err();
        vault.save_totp(&totp).unwrap_err();
        // Nothing that was not saved stays in memory — not the groups
        // that were created for the entries either — and nothing was
        // recorded as deleted.
        assert_eq!(counts(&vault), (0, 0, 0, 0));
        for group in ["Passwords", "Payments", "Notes"] {
            assert!(vault.find_group(group).is_none(), "{group} was kept");
        }
        assert!(vault.db.deleted_objects.is_empty());

        // The same calls again, now that the save can go through: each
        // entry is there once.
        connected.store(true, Ordering::SeqCst);
        vault.save_one_credential(credential).unwrap();
        vault.save_payment(a_card()).unwrap();
        vault.save_note(&note).unwrap();
        vault.save_totp(&totp).unwrap();
        assert_eq!(counts(&vault), (1, 1, 1, 1));

        // A group that was there before a failed save stays.
        connected.store(false, Ordering::SeqCst);
        vault.save_payment(a_card()).unwrap_err();
        assert!(vault.find_group("Payments").is_some());
        assert_eq!(counts(&vault), (1, 1, 1, 1));
        connected.store(true, Ordering::SeqCst);
        drop(vault);

        let vault = KeepassVault::open_with_challenge_factor(
            "master-pw",
            dir.path().join("vault.kdbx").to_str().unwrap(),
            None,
            Some(&factor),
        )
        .unwrap();
        assert_eq!(counts(&vault), (1, 1, 1, 1));
    }

    #[test]
    fn a_failed_save_of_several_entries_keeps_none_of_them() {
        let dir = tempfile::tempdir().unwrap();
        let (mut vault, connected, _factor) = vault_whose_save_can_fail(&dir);
        let credentials = vec![
            Credential::new(None, "pw1", "GitHub", "alice", None, None),
            Credential::new(None, "pw2", "GitHub", "bob", None, None),
        ];
        let totps = [totp_entry("a:b", "a"), totp_entry("c:d", "c")];
        let cards = [a_card(), a_card()];
        let notes = [
            Note::new(None, "Wifi", "home", None),
            Note::new(None, "Door", "4711", None),
        ];

        connected.store(false, Ordering::SeqCst);
        vault.save_credentials(&credentials).unwrap_err();
        vault.save_totps(&totps).unwrap_err();
        vault.save_payments(&cards).unwrap_err();
        vault.save_notes(&notes).unwrap_err();
        assert_eq!(counts(&vault), (0, 0, 0, 0));

        connected.store(true, Ordering::SeqCst);
        vault.save_credentials(&credentials).unwrap();
        vault.save_totps(&totps).unwrap();
        vault.save_payments(&cards).unwrap();
        vault.save_notes(&notes).unwrap();
        assert_eq!(counts(&vault), (2, 2, 2, 2));
    }

    #[test]
    fn an_entry_that_cannot_be_created_leaves_nothing_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let (mut vault, _, _) = vault_whose_save_can_fail(&dir);
        // A reserved KeePass field name is refused while the entry's
        // fields are written: the half-written entry must not be saved by
        // the next save.
        let rejected = Credential::new(None, "secret", "GitHub", "user", None, None)
            .with_custom_attributes(&[("Title".to_string(), "hijack".to_string())]);
        let err = vault.save_one_credential(rejected).unwrap_err();
        assert!(err.message.contains("Title"), "unexpected: {}", err.message);
        assert_eq!(counts(&vault), (0, 0, 0, 0));

        vault
            .save_one_credential(Credential::new(
                None, "secret", "GitLab", "user", None, None,
            ))
            .unwrap();
        let stored = vault.grep(None);
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].title(), "GitLab");
    }

    /// The files in `dir`, not counting a vault's lock file.
    fn files_beside_the_lock(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| !e.file_name().to_string_lossy().ends_with(".lock"))
            .count()
    }

    fn a_credential(title: &str) -> Credential {
        Credential::new(None, "secret", title, "user", None, None)
    }

    fn titles(vault: &KeepassVault) -> Vec<String> {
        let mut titles: Vec<String> = vault
            .grep(None)
            .iter()
            .map(|c| c.title().to_string())
            .collect();
        titles.sort();
        titles
    }

    /// A vault at `<dir>/vault.kdbx` with the credential `first` in it,
    /// and its path.
    fn shared_vault(dir: &tempfile::TempDir) -> String {
        let path = dir.path().join("vault.kdbx").to_str().unwrap().to_string();
        let mut vault = KeepassVault::new(&path, "master-pw", None, None).unwrap();
        vault.save_one_credential(a_credential("first")).unwrap();
        path
    }

    fn open_shared(path: &str) -> KeepassVault {
        KeepassVault::open("master-pw", path, None, None).unwrap()
    }

    /// passlane#190: two handles on one file. The later save does not
    /// replace what the earlier one wrote.
    #[test]
    fn a_save_does_not_replace_what_another_handle_saved_meanwhile() {
        let dir = tempfile::tempdir().unwrap();
        let path = shared_vault(&dir);
        let mut ours = open_shared(&path);
        let mut theirs = open_shared(&path);

        theirs.save_one_credential(a_credential("theirs")).unwrap();
        let after_theirs = std::fs::read(&path).unwrap();

        let error = ours.save_one_credential(a_credential("ours")).unwrap_err();
        assert!(is_changed_elsewhere(&error), "{}", error.message);
        // Nothing was written, no temporary file is left, and the entry
        // that was not saved is not in memory either.
        assert_eq!(std::fs::read(&path).unwrap(), after_theirs);
        assert_eq!(files_beside_the_lock(dir.path()), 1);
        assert_eq!(titles(&ours), ["first"]);

        // The same call again is refused again: the vault in memory is
        // still the older copy.
        let error = ours.save_one_credential(a_credential("ours")).unwrap_err();
        assert!(is_changed_elsewhere(&error));

        // Opened again, the entry is added to what the file holds now.
        ours.reload().unwrap();
        assert_eq!(titles(&ours), ["first", "theirs"]);
        ours.save_one_credential(a_credential("ours")).unwrap();
        assert_eq!(titles(&open_shared(&path)), ["first", "ours", "theirs"]);

        // And the other handle is now the one that is behind.
        let error = theirs
            .save_one_credential(a_credential("late"))
            .unwrap_err();
        assert!(is_changed_elsewhere(&error));
    }

    /// A handle's own saves follow each other without a reload.
    #[test]
    fn a_handles_own_saves_are_not_changes_by_another_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = shared_vault(&dir);
        let mut vault = open_shared(&path);
        vault.save_one_credential(a_credential("second")).unwrap();
        vault
            .save_note(&Note::new(None, "A note", "content", None))
            .unwrap();
        vault.change_master_password("new-pw".to_string()).unwrap();
        vault
            .update_challenge_factor(Some(virtual_factor()))
            .unwrap();
        vault.save_one_credential(a_credential("third")).unwrap();
        assert_eq!(titles(&vault), ["first", "second", "third"]);
    }

    /// Every kind of save is refused, not only an added entry: an edit, a
    /// delete, a new master password and a new factor.
    #[test]
    fn every_saving_operation_is_refused_when_the_file_changed() {
        let dir = tempfile::tempdir().unwrap();
        let path = shared_vault(&dir);
        // One handle for each: a refused delete is not put back in
        // memory, and the caller of a refused save opens the file again
        // anyway.
        let mut ours: Vec<KeepassVault> = (0..6).map(|_| open_shared(&path)).collect();
        let id = saved_id(&ours[0], "first");
        open_shared(&path)
            .save_one_credential(a_credential("theirs"))
            .unwrap();
        let after_theirs = std::fs::read(&path).unwrap();

        let edited = Credential::new(Some(&id), "changed", "first", "user", None, None);
        let refused = [
            ours[0].update_credential(edited).unwrap_err(),
            ours[1].delete_credentials(&id).unwrap_err(),
            ours[2].delete_entries(&[id]).unwrap_err(),
            ours[3]
                .save_notes(&[Note::new(None, "A note", "content", None)])
                .unwrap_err(),
            ours[4]
                .change_master_password("new-pw".to_string())
                .unwrap_err(),
            ours[5]
                .update_challenge_factor(Some(virtual_factor()))
                .unwrap_err(),
        ];
        for error in &refused {
            assert!(is_changed_elsewhere(error), "{}", error.message);
        }
        assert_eq!(std::fs::read(&path).unwrap(), after_theirs);
        // The key is what it was: the master password still opens the
        // file, without a factor.
        assert_eq!(titles(&open_shared(&path)), ["first", "theirs"]);
    }

    /// The file is compared again immediately before it is replaced: a
    /// write that happens while the save waits for its factor's answer
    /// (a touch, an approval) is found too.
    #[test]
    fn a_file_changed_while_the_factor_is_asked_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx").to_str().unwrap().to_string();
        // Writes the file when it is asked for the second time: the
        // first challenge is the creation, the second the save below.
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let factor = {
            let asked = Arc::clone(&asked);
            let path = path.clone();
            ChallengeFactor::External {
                responder: Arc::new(move |challenge: &[u8]| {
                    if asked.fetch_add(1, Ordering::SeqCst) == 1 {
                        let mut bytes = std::fs::read(&path).unwrap();
                        bytes.push(0);
                        std::fs::write(&path, bytes).unwrap();
                    }
                    Ok(Sha256::digest(challenge)[..20].to_vec())
                }),
            }
        };
        let mut vault =
            KeepassVault::new_with_challenge_factor(&path, "master-pw", None, Some(&factor))
                .unwrap();
        let created = std::fs::read(&path).unwrap();

        let error = vault.save_one_credential(a_credential("ours")).unwrap_err();
        assert!(is_changed_elsewhere(&error), "{}", error.message);
        assert_eq!(asked.load(Ordering::SeqCst), 2, "the save did ask");
        let mut written_meanwhile = created;
        written_meanwhile.push(0);
        assert_eq!(std::fs::read(&path).unwrap(), written_meanwhile);
        assert_eq!(files_beside_the_lock(dir.path()), 1);
        assert!(titles(&vault).is_empty());
    }

    /// A file that cannot be read is not a file that is unchanged. That
    /// save fails as any save that could not be made, and can be tried
    /// again when the file is back.
    #[test]
    fn a_save_does_not_put_back_a_file_that_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let path = shared_vault(&dir);
        let mut vault = open_shared(&path);
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        let error = vault.save_one_credential(a_credential("ours")).unwrap_err();
        assert!(!is_changed_elsewhere(&error));
        assert!(
            error.message.contains("nothing was saved"),
            "{}",
            error.message
        );
        assert!(!Path::new(&path).exists());
        assert_eq!(files_beside_the_lock(dir.path()), 0);

        std::fs::write(&path, bytes).unwrap();
        vault.save_one_credential(a_credential("ours")).unwrap();
        assert_eq!(titles(&open_shared(&path)), ["first", "ours"]);
    }

    /// A reload that cannot open the file leaves the vault in memory as
    /// it was, and its saves refused.
    #[test]
    fn a_reload_that_fails_keeps_the_vault_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let path = shared_vault(&dir);
        let mut vault = open_shared(&path);
        // Another writer changed the master password.
        open_shared(&path)
            .change_master_password("their-pw".to_string())
            .unwrap();

        let error = vault.reload().unwrap_err();
        assert!(is_key_refusal(&error), "{}", error.message);
        assert_eq!(titles(&vault), ["first"]);
        let error = vault.save_one_credential(a_credential("ours")).unwrap_err();
        assert!(is_changed_elsewhere(&error));
        assert!(KeepassVault::open("their-pw", &path, None, None).is_ok());
    }

    /// A reload drops what was changed in memory and not saved, and asks
    /// the factor as any open does.
    #[test]
    fn a_reload_opens_the_file_with_the_key_the_vault_was_opened_with() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx").to_str().unwrap().to_string();
        let keyfile_path = dir.path().join("vault.key");
        std::fs::write(&keyfile_path, b"the keyfile").unwrap();
        let keyfile = keyfile_path.to_str().unwrap().to_string();
        let factor = virtual_factor();
        KeepassVault::new_with_challenge_factor(&path, "master-pw", Some(&keyfile), Some(&factor))
            .unwrap();
        let open = || {
            KeepassVault::open_with_challenge_factor(
                "master-pw",
                &path,
                Some(keyfile.clone()),
                Some(&factor),
            )
            .unwrap()
        };
        let mut ours = open();
        open().save_one_credential(a_credential("theirs")).unwrap();
        // Not even the keyfile is read again.
        std::fs::remove_file(&keyfile_path).unwrap();

        ours.reload().unwrap();
        assert_eq!(titles(&ours), ["theirs"]);
        ours.save_one_credential(a_credential("ours")).unwrap();
        std::fs::write(&keyfile_path, b"the keyfile").unwrap();
        assert_eq!(titles(&open()), ["ours", "theirs"]);
    }

    /// passlane#190: a save uses the keyfile the vault was opened with.
    /// A keyfile that is changed, replaced or removed while the vault is
    /// open does not re-key the vault.
    #[test]
    fn a_keyfile_changed_between_the_open_and_the_save_does_not_change_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx").to_str().unwrap().to_string();
        let keyfile_path = dir.path().join("vault.key");
        let original = dir.path().join("original.key");
        std::fs::write(&keyfile_path, b"the keyfile at the open").unwrap();
        std::fs::write(&original, b"the keyfile at the open").unwrap();
        let keyfile = keyfile_path.to_str().unwrap().to_string();
        let original = original.to_str().unwrap().to_string();
        KeepassVault::new(&path, "master-pw", Some(&keyfile), None).unwrap();
        let mut vault =
            KeepassVault::open("master-pw", &path, Some(keyfile.clone()), None).unwrap();

        // Changed: the save is made with the content that opened it.
        std::fs::write(&keyfile_path, b"another keyfile").unwrap();
        vault.save_one_credential(a_credential("first")).unwrap();
        let error = KeepassVault::open("master-pw", &path, Some(keyfile.clone()), None)
            .err()
            .expect("the changed keyfile must not open the vault");
        assert!(is_key_refusal(&error), "{}", error.message);
        let reopened =
            KeepassVault::open("master-pw", &path, Some(original.clone()), None).unwrap();
        assert_eq!(titles(&reopened), ["first"]);

        // Removed: the save needs no keyfile at the path.
        std::fs::remove_file(&keyfile_path).unwrap();
        vault.save_one_credential(a_credential("second")).unwrap();
        // A new master password keeps the keyfile too.
        vault.change_master_password("new-pw".to_string()).unwrap();
        vault
            .update_challenge_factor(Some(virtual_factor()))
            .unwrap();
        let reopened = KeepassVault::open_with_challenge_factor(
            "new-pw",
            &path,
            Some(original),
            Some(&virtual_factor()),
        )
        .unwrap();
        assert_eq!(titles(&reopened), ["first", "second"]);
        assert!(KeepassVault::open("new-pw", &path, None, None).is_err());
    }

    fn history_len(vault: &KeepassVault, id: &Uuid) -> usize {
        let node = vault.db.search_node_by_uuid(*id).unwrap();
        let node = node.borrow();
        let entry = node.downcast_ref::<Entry>().unwrap();
        entry
            .get_history()
            .as_ref()
            .map_or(0, |history| history.get_entries().len())
    }

    /// An edit whose save fails is put back in memory: the vault is what
    /// its file holds, and the edit can be made again without a second
    /// history item.
    #[test]
    fn an_edit_whose_save_failed_is_put_back_and_can_be_made_again() {
        let dir = tempfile::tempdir().unwrap();
        let (mut vault, connected, factor) = vault_whose_save_can_fail(&dir);
        vault.save_one_credential(a_credential("GitHub")).unwrap();
        vault.save_payment(a_card()).unwrap();
        vault
            .save_note(&Note::new(None, "A note", "before", None))
            .unwrap();
        vault
            .save_totp(&totp_entry("GitHub:user", "GitHub"))
            .unwrap();
        let id = saved_id(&vault, "GitHub");
        let card = vault.find_payments().remove(0);
        let note_id = vault.find_notes()[0].id();
        let totp_id = *vault.find_totp(None)[0].id();
        let history_before = history_len(&vault, &id);
        let edited = Credential::new(Some(&id), "changed", "GitHub", "user", None, None);
        let edited_card = PaymentCard::new(
            Some(card.id()),
            "Renamed",
            card.name_on_card(),
            card.number(),
            card.cvv(),
            card.expiry().clone(),
            None,
            None,
            None,
        );
        let edited_note = Note::new(Some(&note_id), "A note", "after", None);
        let edited_totp = Totp::new(
            Some(&totp_id),
            "otpauth://totp/GitLab:user?secret=JBSWY3DPEHPK3PXP&issuer=GitLab",
            "GitLab:user",
            "GitLab",
            "JBSWY3DPEHPK3PXP",
            "SHA1",
            30,
            6,
            None,
        );

        connected.store(false, Ordering::SeqCst);
        vault.update_credential(edited.clone()).unwrap_err();
        vault.update_payment(edited_card.clone()).unwrap_err();
        vault.update_note(edited_note.clone()).unwrap_err();
        vault.update_totp(edited_totp.clone()).unwrap_err();
        assert_eq!(vault.grep(None)[0].password(), "secret");
        assert_eq!(vault.find_payments()[0].name(), "Visa");
        assert_eq!(vault.find_notes()[0].content(), "before");
        assert_eq!(vault.find_totp(None)[0].label(), "GitHub:user");
        assert_eq!(history_len(&vault, &id), history_before);

        connected.store(true, Ordering::SeqCst);
        vault.update_credential(edited).unwrap();
        vault.update_payment(edited_card).unwrap();
        vault.update_note(edited_note).unwrap();
        vault.update_totp(edited_totp).unwrap();
        assert_eq!(history_len(&vault, &id), history_before + 1);
        drop(vault);

        let vault = KeepassVault::open_with_challenge_factor(
            "master-pw",
            dir.path().join("vault.kdbx").to_str().unwrap(),
            None,
            Some(&factor),
        )
        .unwrap();
        assert_eq!(vault.grep(None)[0].password(), "changed");
        assert_eq!(vault.find_payments()[0].name(), "Renamed");
        assert_eq!(vault.find_notes()[0].content(), "after");
        assert_eq!(vault.find_totp(None)[0].label(), "GitLab:user");
        assert_eq!(history_len(&vault, &id), history_before + 1);
    }

    /// A delete whose save fails is put back in memory (passlane#195):
    /// the entries are where they were, no recycle bin was created for
    /// them and no deletion is recorded, so the vault is what its file
    /// holds and the delete can be made again.
    #[test]
    fn a_delete_whose_save_failed_is_put_back_and_can_be_made_again() {
        let dir = tempfile::tempdir().unwrap();
        let (mut vault, connected, factor) = vault_whose_save_can_fail(&dir);
        vault
            .save_credentials(&vec![
                a_credential("GitHub"),
                a_credential("GitLab"),
                a_credential("Bank"),
            ])
            .unwrap();
        vault.save_payment(a_card()).unwrap();
        vault
            .save_note(&Note::new(None, "A note", "content", None))
            .unwrap();
        vault
            .save_totp(&totp_entry("GitHub:user", "GitHub"))
            .unwrap();
        let github = saved_id(&vault, "GitHub");
        let gitlab = saved_id(&vault, "GitLab");
        let card = *vault.find_payments()[0].id();
        let note = vault.find_notes()[0].id();
        let totp = *vault.find_totp(None)[0].id();
        let before = vault.db.clone();
        let titles_before = titles(&vault);

        connected.store(false, Ordering::SeqCst);
        vault.delete_credentials(&github).unwrap_err();
        vault.delete_payment(&card).unwrap_err();
        vault.delete_note(&note).unwrap_err();
        vault.delete_totp(&totp).unwrap_err();
        vault
            .delete_entries(&[github, card, note, totp, gitlab])
            .unwrap_err();
        // Everything is back: the entries in their groups and in their
        // order, no recycle bin, no recorded deletion.
        assert_eq!(counts(&vault), (3, 1, 1, 1));
        assert_eq!(titles(&vault), titles_before);
        assert!(vault.db.get_recycle_bin().is_none());
        assert!(vault.db.deleted_objects.is_empty());
        assert!(vault.db == before, "the vault in memory changed");

        // The same deletes again, now that the save can go through.
        connected.store(true, Ordering::SeqCst);
        vault.delete_credentials(&github).unwrap();
        assert_eq!(vault.delete_entries(&[card, note, totp]).unwrap(), 3);
        assert_eq!(counts(&vault), (2, 0, 0, 0));

        // A recycle bin that the file already has stays after a failed
        // delete, with what it holds.
        let with_bin = vault.db.clone();
        connected.store(false, Ordering::SeqCst);
        vault.delete_credentials(&gitlab).unwrap_err();
        assert!(vault.db == with_bin, "the vault in memory changed");
        assert_eq!(counts(&vault), (2, 0, 0, 0));
        connected.store(true, Ordering::SeqCst);
        drop(vault);

        let vault = KeepassVault::open_with_challenge_factor(
            "master-pw",
            dir.path().join("vault.kdbx").to_str().unwrap(),
            None,
            Some(&factor),
        )
        .unwrap();
        assert_eq!(counts(&vault), (2, 0, 0, 0));
    }

    /// A delete that is refused because the file changed leaves the
    /// vault in memory as it was read, too.
    #[test]
    fn a_delete_refused_for_a_changed_file_is_put_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = shared_vault(&dir);
        let mut first = open_shared(&path);
        let mut second = open_shared(&path);
        let listed: Vec<Uuid> = first.grep(None).iter().map(|c| *c.uuid()).collect();
        assert!(!listed.is_empty());
        let before = first.db.clone();
        second
            .save_one_credential(a_credential("elsewhere"))
            .unwrap();

        let error = first.delete_entries(&listed).unwrap_err();
        assert!(is_changed_elsewhere(&error), "{}", error.message);
        let error = first.delete_credentials(&listed[0]).unwrap_err();
        assert!(is_changed_elsewhere(&error), "{}", error.message);
        assert!(first.db == before, "the vault in memory changed");

        // Opened again, the delete is made to what the file holds now.
        first.reload().unwrap();
        assert_eq!(first.delete_entries(&listed).unwrap(), listed.len());
        assert_eq!(titles(&first), ["elsewhere"]);
    }

    /// The lock file is held for the last step of a save; a second save
    /// waits for it, and gives up with an error when it is not released.
    #[test]
    fn a_save_waits_for_the_lock_of_another_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = shared_vault(&dir);
        let vault_path = Path::new(&path);
        let short = std::time::Duration::from_millis(100);
        assert!(lock_file_path(vault_path).ends_with(".vault.kdbx.lock"));

        let held = lock_for_save(vault_path, short)
            .unwrap()
            .expect("the scratch folder has file locks");
        let error = lock_for_save(vault_path, short)
            .err()
            .expect("the lock is held");
        assert!(
            error.message.contains("Nothing was saved"),
            "{}",
            error.message
        );
        drop(held);
        assert!(lock_for_save(vault_path, short).unwrap().is_some());

        // Only a filesystem without file locks is saved to without one.
        assert!(has_no_file_locks(&std::io::ErrorKind::Unsupported.into()));
        assert!(!has_no_file_locks(
            &std::io::ErrorKind::PermissionDenied.into()
        ));
        // A lock file that cannot be opened fails the save: here a
        // folder is where the lock file would be.
        let blocked = dir.path().join("blocked.kdbx");
        std::fs::create_dir(lock_file_path(&blocked)).unwrap();
        let error = lock_for_save(&blocked, short)
            .err()
            .expect("a folder is no lock file");
        assert!(
            error.message.contains("could not be used"),
            "{}",
            error.message
        );

        // The lock file stays, empty, and saves go on using it.
        let mut vault = open_shared(&path);
        vault.save_one_credential(a_credential("second")).unwrap();
        vault.save_one_credential(a_credential("third")).unwrap();
        let lock = std::fs::metadata(lock_file_path(vault_path)).unwrap();
        assert_eq!(lock.len(), 0);
    }

    /// Two spellings of the vault's folder reach one lock file: the lock
    /// is a file in that folder, not a name.
    #[cfg(unix)]
    #[test]
    fn a_vault_reached_through_a_linked_folder_shares_its_lock() {
        let dir = tempfile::tempdir().unwrap();
        let real = shared_vault(&dir);
        let links = tempfile::tempdir().unwrap();
        let linked_folder = links.path().join("vaults");
        std::os::unix::fs::symlink(dir.path(), &linked_folder).unwrap();
        let linked = linked_folder.join("vault.kdbx");
        let short = std::time::Duration::from_millis(100);

        let held = lock_for_save(Path::new(&real), short).unwrap();
        assert!(held.is_some());
        assert!(
            lock_for_save(&linked, short).is_err(),
            "one lock, two names"
        );
        drop(held);

        // And a save through either name is seen through the other.
        let mut by_link = open_shared(linked.to_str().unwrap());
        let mut by_real_path = open_shared(&real);
        by_link.save_one_credential(a_credential("linked")).unwrap();
        let error = by_real_path
            .save_one_credential(a_credential("late"))
            .unwrap_err();
        assert!(is_changed_elsewhere(&error), "{}", error.message);
    }

    #[test]
    fn grep_matches_tags() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let credential = Credential::new(None, "secret", "GitHub", "user", None, None)
            .with_tags(&["infra".to_string()]);
        let mut vault = KeepassVault::new(path_str, "master-pw", None, None).unwrap();
        vault.save_one_credential(credential).unwrap();
        drop(vault);

        let vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        assert_eq!(vault.grep(Some("infra")).len(), 1);
        assert_eq!(vault.grep(Some("no-such-tag")).len(), 0);
    }

    #[test]
    fn transient_read_errors_are_classified() {
        // EDEADLK (macOS) / EAGAIN (Linux), EBUSY, EAGAIN (macOS) /
        // EDEADLK (Linux): the errors a File Provider emits when busy.
        for errno in [11, 16, 35] {
            let e = std::io::Error::from_raw_os_error(errno);
            assert!(
                is_transient_read_error(&e),
                "errno {} must be transient",
                errno
            );
        }
        for errno in [2, 13, 21, 5] {
            let e = std::io::Error::from_raw_os_error(errno);
            assert!(
                !is_transient_read_error(&e),
                "errno {} must not be transient",
                errno
            );
        }
        assert!(!is_transient_read_error(&std::io::Error::from(
            std::io::ErrorKind::UnexpectedEof
        )));
    }

    #[test]
    fn sync_folder_hint_matches_known_providers() {
        assert!(sync_folder_hint("/Users/x/vaults/store.kdbx").is_empty());
        assert!(!sync_folder_hint("/Users/x/Dropbox/Documents/store.kdbx").is_empty());
        assert!(!sync_folder_hint("/Users/x/OneDrive/store.kdbx").is_empty());
        assert!(!sync_folder_hint("/Users/x/Library/Mobile Documents/store.kdbx").is_empty());
        // macOS File Provider mounts under ~/Library/CloudStorage.
        assert!(
            !sync_folder_hint("/Users/x/Library/CloudStorage/OneDrive-Personal/store.kdbx")
                .is_empty()
        );
        assert!(
            !sync_folder_hint(
                "/Users/x/Library/CloudStorage/GoogleDrive-user@example.com/My Drive/store.kdbx"
            )
            .is_empty()
        );
        assert!(
            !sync_folder_hint("/Users/x/Library/CloudStorage/Dropbox-personal/store.kdbx")
                .is_empty()
        );
        // Native Windows paths, separators and case.
        assert!(!sync_folder_hint(r"C:\Users\x\OneDrive\store.kdbx").is_empty());
        assert!(!sync_folder_hint(r"C:\Users\X\Dropbox\Documents\store.kdbx").is_empty());
        // Work/school and business folders carry an organization suffix.
        assert!(!sync_folder_hint(r"C:\Users\Alice\OneDrive - Contoso\store.kdbx").is_empty());
        assert!(!sync_folder_hint(r"C:\Users\Alice\Dropbox (Contoso)\store.kdbx").is_empty());
        // A path merely containing the word is not enough...
        assert!(sync_folder_hint("/Users/x/my-dropbox-backups/store.kdbx").is_empty());
        assert!(sync_folder_hint(r"C:\Users\x\dropbox-backups\store.kdbx").is_empty());
    }

    #[test]
    fn read_vault_file_recovers_after_transient_errors() {
        let reads = std::cell::RefCell::new(0);
        let mut sleeps = Vec::new();
        let result = read_synced_file_with(
            VAULT_FILE,
            "/Users/x/Dropbox/store.kdbx",
            |path| {
                let n = {
                    let mut r = reads.borrow_mut();
                    *r += 1;
                    *r
                };
                if n < 3 {
                    Err(std::io::Error::from_raw_os_error(11))
                } else {
                    assert_eq!(path, "/Users/x/Dropbox/store.kdbx");
                    Ok(vec![1, 2, 3])
                }
            },
            |d| sleeps.push(d),
        );
        assert_eq!(result.unwrap(), vec![1, 2, 3]);
        assert_eq!(*reads.borrow(), 3, "success on the third read");
        assert_eq!(sleeps.len(), 2, "one sleep per retry");
        assert!(sleeps.iter().all(|d| d.as_millis() == 500));
    }

    #[test]
    fn read_vault_file_gives_up_after_five_attempts() {
        let reads = std::cell::RefCell::new(0);
        let mut sleeps = Vec::new();
        let err = read_synced_file_with(
            VAULT_FILE,
            "/Users/x/Dropbox/store.kdbx",
            |_| {
                *reads.borrow_mut() += 1;
                Err(std::io::Error::from_raw_os_error(11))
            },
            |d| sleeps.push(d),
        )
        .unwrap_err();
        assert_eq!(*reads.borrow(), 5, "the attempt limit is five reads");
        assert_eq!(sleeps.len(), 4, "no sleep after the final attempt");
        assert!(
            err.message
                .contains("Failed to read vault file '/Users/x/Dropbox/store.kdbx'"),
            "unexpected message: {}",
            err.message
        );
        // The OS message for the injected errno differs per platform
        // (EDEADLK on macOS, EAGAIN on Linux); derive it, don't hard-code.
        assert!(
            err.message
                .contains(&std::io::Error::from_raw_os_error(11).to_string()),
            "unexpected message: {}",
            err.message
        );
        assert!(
            err.message.contains("synced folder"),
            "unexpected message: {}",
            err.message
        );
    }

    #[test]
    fn read_vault_file_fails_immediately_on_permanent_error() {
        let reads = std::cell::RefCell::new(0);
        let mut sleeps = Vec::new();
        let err = read_synced_file_with(
            VAULT_FILE,
            "/vaults/store.kdbx",
            |_| {
                *reads.borrow_mut() += 1;
                Err(std::io::Error::from_raw_os_error(13)) // EACCES
            },
            |d| sleeps.push(d),
        )
        .unwrap_err();
        assert_eq!(*reads.borrow(), 1, "no retries for a permanent error");
        assert!(sleeps.is_empty());
        assert!(
            err.message
                .contains("Failed to read vault file '/vaults/store.kdbx'"),
            "unexpected message: {}",
            err.message
        );
    }

    /// passlane#237: the keyfile in a synced folder ended the open with a
    /// bare "Resource deadlock avoided (os error 11)".
    #[test]
    fn a_keyfile_is_read_like_the_vault_file() {
        let path = "/Users/x/Library/Mobile Documents/com~apple~CloudDocs/key.keyx";
        let busy = || std::io::Error::from_raw_os_error(11);
        let mut reads = 0;
        let bytes = read_synced_file_with(
            KEYFILE,
            path,
            |_| {
                reads += 1;
                if reads == 1 { Err(busy()) } else { Ok(vec![7]) }
            },
            |_| {},
        );
        assert_eq!(bytes.unwrap(), [7]);

        let err = read_synced_file_with(KEYFILE, path, |_| Err(busy()), |_| {}).unwrap_err();
        assert!(
            err.message.starts_with(&format!(
                "Failed to read keyfile '{path}': {}. The file is in a synced folder",
                busy()
            )),
            "{}",
            err.message
        );
    }

    #[test]
    fn a_keyfile_that_cannot_be_read_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("vault.kdbx");
        let vault = vault.to_str().unwrap();
        let key = dir.path().join("key.bin");
        let key = key.to_str().unwrap();
        std::fs::write(key, b"key material").unwrap();
        KeepassVault::new(vault, "pw", Some(key), None).unwrap();
        assert!(KeepassVault::open("pw", vault, Some(key.to_string()), None).is_ok());
        std::fs::remove_file(key).unwrap();
        let err = KeepassVault::open("pw", vault, Some(key.to_string()), None)
            .err()
            .unwrap();
        assert!(
            err.message
                .starts_with(&format!("Failed to read keyfile '{key}': ")),
            "{}",
            err.message
        );
    }

    #[test]
    fn open_unreadable_vault_reports_file_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");

        // A valid vault, so environments that can still read the file
        // (Windows skips the permission change; privileged Unix ignores
        // it) take the successful-open path and skip the assertions
        // below instead of failing on an unparseable fixture.
        KeepassVault::new(path.to_str().unwrap(), "fixture-pw", None, None).unwrap();

        // Make the vault unreadable (EACCES) for anyone but root.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let result = KeepassVault::open("fixture-pw", path.to_str().unwrap(), None, None);
        if let Err(err) = result {
            assert!(
                err.message.contains("Failed to read vault file"),
                "unexpected error message: {}",
                err.message
            );
            assert!(
                err.message.contains(path.to_str().unwrap()),
                "error message must name the vault file: {}",
                err.message
            );
        }
    }

    /// A stand-in for a hardware key: the 20-byte HMAC-SHA1 secret a
    /// challenge-response slot would hold, hex-encoded. LocalChallenge is also
    /// what the lost-key recovery path uses.
    fn local_challenge() -> ChallengeResponseKey {
        ChallengeResponseKey::LocalChallenge("0102030405060708090a0b0c0d0e0f1011121314".to_string())
    }

    #[test]
    fn hwkey_enrolled_vault_requires_challenge_response() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let cr = local_challenge();
        KeepassVault::new(path_str, "master-pw", None, Some(&cr)).unwrap();

        // Opening with the enrolled factor works; without it the key is wrong.
        assert!(KeepassVault::open("master-pw", path_str, None, Some(&cr)).is_ok());
        assert!(KeepassVault::open("master-pw", path_str, None, None).is_err());
    }

    #[test]
    fn update_challenge_response_enrolls_and_removes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let mut vault = KeepassVault::new(path_str, "master-pw", None, None).unwrap();
        let cr = local_challenge();
        vault.update_challenge_response(Some(cr.clone())).unwrap();
        drop(vault);
        // The enrollment is persisted: reopening needs the factor.
        assert!(KeepassVault::open("master-pw", path_str, None, Some(&cr)).is_ok());

        let mut vault = KeepassVault::open("master-pw", path_str, None, Some(&cr)).unwrap();
        vault.update_challenge_response(None).unwrap();
        drop(vault);
        assert!(KeepassVault::open("master-pw", path_str, None, None).is_ok());
        assert!(KeepassVault::open("master-pw", path_str, None, Some(&cr)).is_err());
    }

    #[test]
    fn change_master_password_preserves_challenge_response() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let cr = local_challenge();
        let mut vault = KeepassVault::new(path_str, "old-pw", None, Some(&cr)).unwrap();
        vault.change_master_password("new-pw".to_string()).unwrap();
        drop(vault);

        assert!(KeepassVault::open("new-pw", path_str, None, Some(&cr)).is_ok());
        assert!(KeepassVault::open("new-pw", path_str, None, None).is_err());
    }

    /// A virtual key: the 20-byte HMAC-SHA1 secret a vault would be
    /// enrolled with on a phone, or that backs up a hardware key's slot.
    fn virtual_factor() -> ChallengeFactor {
        ChallengeFactor::from_secret_hex("0102030405060708090a0b0c0d0e0f1011121314").unwrap()
    }

    fn another_virtual_factor() -> ChallengeFactor {
        ChallengeFactor::from_secret_hex("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap()
    }

    #[test]
    fn virtual_factor_create_lock_open_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();
        let factor = virtual_factor();

        // Create: the very first save is already challenged with the key.
        let mut vault =
            KeepassVault::new_with_challenge_factor(path_str, "master-pw", None, Some(&factor))
                .unwrap();
        vault
            .save_one_credential(Credential::new(
                None, "secret", "GitHub", "user", None, None,
            ))
            .unwrap();
        // Lock: drop the open vault, leaving nothing but the file.
        drop(vault);

        // Unlock with the virtual key it was enrolled with.
        let vault =
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, Some(&factor))
                .unwrap();
        assert_eq!(vault.grep(None).len(), 1);
        assert_eq!(vault.grep(None)[0].password(), "secret");

        // The factor is really part of the key: the password alone does not
        // open the vault, and neither does a different virtual key.
        assert!(
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, None).is_err()
        );
        let other = another_virtual_factor();
        assert!(
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, Some(&other))
                .is_err()
        );
    }

    #[test]
    fn virtual_factor_resaves_without_a_touch_notice() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();
        let factor = virtual_factor();
        KeepassVault::new_with_challenge_factor(path_str, "master-pw", None, Some(&factor))
            .unwrap();

        // Every save re-challenges the factor. A virtual key answers on the
        // spot, so the user is never told to touch anything — unlike with a
        // hardware key, which blocks on the touch.
        assert!(touch_notice(Some(&factor)).is_none());
        assert!(touch_notice(None).is_none());

        let mut vault =
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, Some(&factor))
                .unwrap();
        vault
            .save_one_credential(Credential::new(
                None, "secret", "GitHub", "user", None, None,
            ))
            .unwrap();
        drop(vault);
        let vault =
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, Some(&factor))
                .unwrap();
        assert_eq!(vault.grep(None).len(), 1);
    }

    #[test]
    fn virtual_factor_and_keepass_local_challenge_are_interchangeable() {
        // The virtual factor is not a new vault-format type: it is the same
        // HMAC-SHA1 challenge-response as keepass-ng's LocalChallenge, so a
        // vault enrolled through either API opens through the other.
        let dir = tempfile::tempdir().unwrap();
        let legacy = local_challenge();

        let legacy_path = dir.path().join("legacy.kdbx");
        let legacy_path = legacy_path.to_str().unwrap();
        KeepassVault::new(legacy_path, "master-pw", None, Some(&legacy)).unwrap();
        KeepassVault::open_with_challenge_factor(
            "master-pw",
            legacy_path,
            None,
            Some(&virtual_factor()),
        )
        .unwrap();

        let virtual_path = dir.path().join("virtual.kdbx");
        let virtual_path = virtual_path.to_str().unwrap();
        KeepassVault::new_with_challenge_factor(
            virtual_path,
            "master-pw",
            None,
            Some(&virtual_factor()),
        )
        .unwrap();
        KeepassVault::open("master-pw", virtual_path, None, Some(&legacy)).unwrap();
    }

    #[test]
    fn update_challenge_factor_enrolls_and_removes_a_virtual_factor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let mut vault =
            KeepassVault::new_with_challenge_factor(path_str, "master-pw", None, None).unwrap();
        vault
            .update_challenge_factor(Some(virtual_factor()))
            .unwrap();
        drop(vault);
        // The enrollment is persisted: reopening needs the factor.
        assert!(
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, None).is_err()
        );

        let mut vault = KeepassVault::open_with_challenge_factor(
            "master-pw",
            path_str,
            None,
            Some(&virtual_factor()),
        )
        .unwrap();
        vault.update_challenge_factor(None).unwrap();
        drop(vault);
        assert!(
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, None).is_ok()
        );
        assert!(
            KeepassVault::open_with_challenge_factor(
                "master-pw",
                path_str,
                None,
                Some(&virtual_factor())
            )
            .is_err()
        );
    }

    #[test]
    fn change_master_password_preserves_a_virtual_factor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let factor = virtual_factor();
        let mut vault =
            KeepassVault::new_with_challenge_factor(path_str, "old-pw", None, Some(&factor))
                .unwrap();
        vault
            .save_one_credential(Credential::new(
                None, "secret", "GitHub", "user", None, None,
            ))
            .unwrap();
        vault.change_master_password("new-pw".to_string()).unwrap();
        drop(vault);

        let vault =
            KeepassVault::open_with_challenge_factor("new-pw", path_str, None, Some(&factor))
                .unwrap();
        assert_eq!(vault.grep(None).len(), 1);
        assert!(KeepassVault::open_with_challenge_factor("new-pw", path_str, None, None).is_err());
        assert!(
            KeepassVault::open_with_challenge_factor("old-pw", path_str, None, Some(&factor))
                .is_err()
        );
    }

    #[test]
    fn a_malformed_virtual_factor_fails_to_open_and_leaves_the_vault_intact() {
        // A factor built by hand can bypass the constructors. Opening does
        // not second-guess its secret — that is keepass-ng's job, and the
        // file format's rule — so the attempt simply fails to open: no
        // panic, and nothing weakened.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();
        let factor = virtual_factor();
        KeepassVault::new_with_challenge_factor(path_str, "master-pw", None, Some(&factor))
            .unwrap();

        let malformed = ChallengeFactor::Virtual {
            secret_hex: "not hex".to_string(),
        };
        let err =
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, Some(&malformed))
                .err()
                .expect("a malformed secret must not open the vault");
        assert!(
            err.message
                .contains("Error decoding local challenge secret"),
            "unexpected message: {}",
            err.message
        );
        // To keepass-ng an empty secret is a valid, merely different key.
        let empty = ChallengeFactor::Virtual {
            secret_hex: String::new(),
        };
        let err =
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, Some(&empty))
                .err()
                .expect("an empty secret must not open this vault");
        assert!(
            err.message.contains("Incorrect key"),
            "unexpected message: {}",
            err.message
        );
        // That one is the vault refusing the key; the secret that could
        // not be decoded, and a file that is not there, are not.
        assert!(is_key_refusal(&err));
        let undecodable = ChallengeFactor::Virtual {
            secret_hex: "zz".to_string(),
        };
        let err = KeepassVault::open_with_challenge_factor(
            "master-pw",
            path_str,
            None,
            Some(&undecodable),
        )
        .err()
        .expect("a malformed secret must not open the vault");
        assert!(!is_key_refusal(&err), "{}", err.message);
        let err = KeepassVault::open_with_challenge_factor(
            "master-pw",
            &format!("{path_str}.missing"),
            None,
            Some(&factor),
        )
        .err()
        .expect("a missing file does not open");
        assert!(!is_key_refusal(&err), "{}", err.message);
        // The failed attempts left the vault intact.
        KeepassVault::open_with_challenge_factor("master-pw", path_str, None, Some(&factor))
            .unwrap();
    }

    /// Write a vault with keepass-ng alone, protected by a local challenge
    /// secret that is not 20 bytes. Nothing in passlane writes one — the
    /// enrollment refuses it — but nothing stops another tool from doing so.
    fn keepass_ng_vault_with_short_secret(path: &str, password: &str, secret_hex: &str) {
        let db = Database::new(DatabaseConfig::default());
        let key = DatabaseKey::new()
            .with_password(password)
            .with_challenge_response_key(ChallengeResponseKey::LocalChallenge(
                secret_hex.to_string(),
            ));
        let mut file = std::fs::File::create(path).unwrap();
        db.save(&mut file, key).unwrap();
    }

    #[test]
    fn a_vault_written_by_keepass_ng_with_a_shorter_secret_still_opens_and_resaves() {
        // Opening must never be stricter than the file format. keepass-ng
        // accepts a challenge secret of any length, so one of its own vaults
        // with a 16-byte secret keeps opening here, through either API, and
        // keeps its factor across a re-save.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();
        // 16 bytes: a fifth short of a YubiKey slot's key.
        let secret_hex = "000102030405060708090a0b0c0d0e0f";
        keepass_ng_vault_with_short_secret(path_str, "master-pw", secret_hex);

        let legacy = ChallengeResponseKey::LocalChallenge(secret_hex.to_string());
        let mut vault = KeepassVault::open("master-pw", path_str, None, Some(&legacy)).unwrap();
        vault
            .save_one_credential(Credential::new(
                None, "secret", "GitHub", "user", None, None,
            ))
            .unwrap();
        drop(vault);

        let existing = ChallengeFactor::from_existing_secret_hex(secret_hex).unwrap();
        let vault =
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, Some(&existing))
                .unwrap();
        assert_eq!(vault.grep(None).len(), 1);
        // It is still this secret that protects the vault.
        assert!(
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, None).is_err()
        );
        assert!(
            KeepassVault::open_with_challenge_factor(
                "master-pw",
                path_str,
                None,
                Some(&virtual_factor())
            )
            .is_err()
        );

        // The short secret is not fit to be enrolled, though: not afresh...
        let fresh = dir.path().join("fresh.kdbx");
        assert!(
            KeepassVault::new(fresh.to_str().unwrap(), "master-pw", None, Some(&legacy)).is_err()
        );
        assert!(!fresh.exists());
        // ...and not on the very vault it protects. The refusal leaves the
        // vault as it was, in memory as on disk.
        let mut vault =
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, Some(&existing))
                .unwrap();
        let err = vault
            .update_challenge_factor(Some(existing.clone()))
            .expect_err("a short secret must not be enrolled");
        assert!(
            err.message.contains("40 hex characters"),
            "unexpected message: {}",
            err.message
        );
        vault
            .save_one_credential(Credential::new(
                None, "another", "GitLab", "user", None, None,
            ))
            .unwrap();
        drop(vault);
        let vault =
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, Some(&existing))
                .unwrap();
        assert_eq!(vault.grep(None).len(), 2);
    }

    #[test]
    fn an_empty_virtual_factor_cannot_be_enrolled() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();
        let empty = ChallengeFactor::Virtual {
            secret_hex: String::new(),
        };

        // Creating a vault with it fails and leaves no vault file.
        let err =
            KeepassVault::new_with_challenge_factor(path_str, "master-pw", None, Some(&empty))
                .err()
                .expect("an empty secret must not protect a vault");
        assert!(
            err.message.contains("but has 0 characters"),
            "unexpected message: {}",
            err.message
        );
        assert!(!path.exists(), "no vault file must be left behind");

        // Enrolling it on an existing vault fails and keeps the enrolled
        // factor, in memory as on disk.
        let factor = virtual_factor();
        let mut vault =
            KeepassVault::new_with_challenge_factor(path_str, "master-pw", None, Some(&factor))
                .unwrap();
        vault
            .update_challenge_factor(Some(ChallengeFactor::Virtual {
                secret_hex: String::new(),
            }))
            .expect_err("an empty secret must not be enrolled");
        vault
            .save_one_credential(Credential::new(
                None, "secret", "GitHub", "user", None, None,
            ))
            .unwrap();
        drop(vault);
        assert!(
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, None).is_err()
        );
        KeepassVault::open_with_challenge_factor("master-pw", path_str, None, Some(&factor))
            .unwrap();
    }

    #[test]
    fn a_legacy_local_challenge_with_a_short_secret_cannot_protect_a_vault() {
        // keepass-ng alone would accept this; through the vault it meets
        // the virtual-factor rule and is refused with a clear message.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();
        let short = ChallengeResponseKey::LocalChallenge("ab".to_string());

        let err = KeepassVault::new(path_str, "master-pw", None, Some(&short))
            .err()
            .expect("a two-character secret must not protect a vault");
        assert!(
            err.message.contains("40 hex characters"),
            "unexpected message: {}",
            err.message
        );
        assert!(!path.exists(), "no vault file must be left behind");
    }

    #[test]
    fn a_failed_factor_update_keeps_the_enrolled_factor() {
        // A replacement that is fit to enroll, but whose save fails: the
        // new key is not there for its first challenge. The vault must
        // keep the factor it was enrolled with, in memory as on disk.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();
        let factor = virtual_factor();

        let mut vault =
            KeepassVault::new_with_challenge_factor(path_str, "master-pw", None, Some(&factor))
                .unwrap();

        let unplugged = unpluggable_factor(&Arc::new(AtomicBool::new(false)));
        let err = vault
            .update_challenge_factor(Some(unplugged))
            .expect_err("the save must fail without the new key");
        // The save failed; the enrollment check did not reject the factor.
        assert!(
            !err.message.contains("40 hex characters"),
            "unexpected message: {}",
            err.message
        );

        // In memory the original key is still the enrolled factor: the next
        // save is challenged with it and goes through.
        vault
            .save_one_credential(Credential::new(
                None, "secret", "GitHub", "user", None, None,
            ))
            .unwrap();
        drop(vault);

        // So it is on disk: the replacement never took.
        assert!(
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, None).is_err()
        );
        assert!(
            KeepassVault::open_with_challenge_factor(
                "master-pw",
                path_str,
                None,
                Some(&another_virtual_factor())
            )
            .is_err()
        );
        let vault =
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, Some(&factor))
                .unwrap();
        assert_eq!(vault.grep(None).len(), 1);
    }

    #[test]
    fn a_kept_factor_is_the_one_given() {
        // No factor, or one that already names what answers for it, is
        // kept exactly as given.
        assert!(KeepassVault::pinned(None).unwrap().is_none());
        let factor = virtual_factor();
        let kept = KeepassVault::pinned(Some(&factor)).unwrap().unwrap();
        assert_eq!(
            kept.challenge_response_key().unwrap(),
            factor.challenge_response_key().unwrap()
        );
    }

    #[cfg(feature = "usb")]
    #[test]
    fn a_kept_yubikey_factor_is_kept_named_or_refused_before_any_key_is_looked_for() {
        let named = ChallengeFactor::Yubikey {
            slot: 1,
            serial: Some(42),
        };
        let kept = KeepassVault::pinned(Some(&named)).unwrap().unwrap();
        assert!(matches!(
            kept,
            ChallengeFactor::Yubikey {
                slot: 1,
                serial: Some(42)
            }
        ));
        // An invalid slot is refused before the lookup, so this needs no key.
        let nameless = ChallengeFactor::Yubikey {
            slot: 7,
            serial: None,
        };
        let err = KeepassVault::pinned(Some(&nameless)).expect_err("must be refused");
        assert!(
            err.message.contains("must be 1 or 2"),
            "unexpected message: {}",
            err.message
        );
    }

    #[cfg(feature = "usb")]
    #[test]
    fn only_a_yubikey_factor_gets_the_touch_notice() {
        let yubikey = ChallengeFactor::Yubikey {
            slot: 2,
            serial: Some(12345678),
        };
        assert!(yubikey.requires_touch());
        assert_eq!(
            touch_notice(Some(&yubikey)),
            Some("Touch your hardware key")
        );
    }

    #[test]
    fn opens_and_resaves_vault_written_by_keepass_ng_0_9() {
        // Vault written by passlane 3.2.0 (keepass-ng 0.9, KDBX 4.0) with one
        // credential, one payment card, and one TOTP entry. keepass-ng 0.11
        // only writes KDBX 4.1, so opening must upgrade the version in memory
        // or the first save after the upgrade would fail.
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/resources/legacy-passlane3.2-kdbx4.0.kdbx");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        std::fs::copy(&fixture, &path).unwrap();
        let path_str = path.to_str().unwrap().to_string();

        let vault = KeepassVault::open("fixture-password", &path_str, None, None).unwrap();
        assert_eq!(vault.grep(None).len(), 1);
        assert_eq!(vault.find_payments().len(), 1);
        assert_eq!(vault.find_totp(None).len(), 1);
        assert_eq!(vault.db.config.version, DatabaseVersion::KDB4(1));
        drop(vault);

        // The upgraded vault must save and reload with all entries intact.
        let mut vault = KeepassVault::open("fixture-password", &path_str, None, None).unwrap();
        vault.save_database().unwrap();
        let vault = KeepassVault::open("fixture-password", &path_str, None, None).unwrap();
        assert_eq!(vault.grep(None).len(), 1);
        assert_eq!(vault.find_payments().len(), 1);
        assert_eq!(vault.find_totp(None).len(), 1);

        let totp = &vault.find_totp(None)[0];
        assert_eq!(totp.label(), "Fixture:demo");
        assert_eq!(totp.issuer(), "Fixture");
        let credential = &vault.grep(None)[0];
        assert_eq!(credential.username(), "fixture-user");
        assert_eq!(credential.password(), "fixture-password-1");
    }

    fn payment_entry_node(title: &str, notes: &str) -> NodePtr {
        let db = Database::new(DatabaseConfig::default());
        let root_uuid = db.root.borrow().get_uuid();
        let node = db.create_new_entry(root_uuid, 0).unwrap();
        {
            let mut n = node.borrow_mut();
            let entry = n.downcast_mut::<Entry>().unwrap();
            entry.set_title(Some(title));
            entry.set_notes(Some(notes));
        }
        node
    }

    #[test]
    fn payment_note_with_reordered_lines_loads() {
        // Field detection is order-independent ("any Number: and Expiry:
        // line"), so parsing must not assume the line layout written by
        // apply_payment_fields either.
        let node = payment_entry_node(
            "Reordered Card",
            "Expiry: 12/30\nName on card: Reordered User\nNumber: 4111111111111111\nCVV: 123\nColor: \nBilling Address: ",
        );
        let payment = KeepassVault::node_to_payment(node).unwrap();
        assert_eq!(payment.number(), "4111111111111111");
        assert_eq!(payment.expiry_str(), "12/30");
        assert_eq!(payment.name_on_card(), "Reordered User");
    }

    #[test]
    fn payment_note_with_empty_color_is_treated_as_absent() {
        let node = payment_entry_node(
            "No Color Card",
            "Name on card: User\nNumber: 4111111111111111\nCVV: 123\nExpiry: 12/30\nColor: \nBilling Address: ",
        );
        let payment = KeepassVault::node_to_payment(node).unwrap();
        assert!(payment.color().is_none());
    }

    #[test]
    fn payment_note_with_unparseable_expiry_is_skipped() {
        // A "Number:"/"Expiry:" note whose expiry does not parse is not a
        // payment card; it must be skipped, not panic.
        let node = payment_entry_node(
            "Broken Card",
            "Name on card: X\nNumber: 4111\nCVV: 1\nExpiry: never\nColor: \nBilling Address: ",
        );
        assert!(KeepassVault::node_to_payment(node).is_none());
    }

    #[test]
    fn payment_note_with_unparseable_expiry_is_visible_as_note() {
        // Detection must not claim the malformed entry either: load_payments
        // drops it in filter_map, and the note/credential loaders exclude
        // payment-looking nodes, so claiming it would make the entry
        // invisible to every loader.
        let node = payment_entry_node(
            "Broken Card",
            "Name on card: X\nNumber: 4111\nCVV: 1\nExpiry: never\nColor: \nBilling Address: ",
        );
        assert!(!node_looks_like_payment(&node));
        assert!(node_looks_like_note(&node));
    }

    #[test]
    fn payment_note_with_blank_number_is_visible_as_note() {
        let node = payment_entry_node(
            "Broken Card",
            "Name on card: X\nNumber:   \nCVV: 1\nExpiry: 12/30\nColor: \nBilling Address: ",
        );
        assert!(!node_looks_like_payment(&node));
        assert!(node_looks_like_note(&node));
        assert!(KeepassVault::node_to_payment(node).is_none());
    }

    #[test]
    fn payment_note_detection_trims_expiry() {
        let node = payment_entry_node(
            "Visa",
            "Name on card: X\nNumber: 4111\nCVV: 1\nExpiry:  12/30  \nColor: \nBilling Address: ",
        );
        assert!(node_looks_like_payment(&node));
        let payment = KeepassVault::node_to_payment(node).unwrap();
        assert_eq!(payment.expiry_str(), "12/30");
    }

    fn custom_field_entry_node(title: &str, attrs: &[(&str, &str)]) -> NodePtr {
        let db = Database::new(DatabaseConfig::default());
        let root_uuid = db.root.borrow().get_uuid();
        let node = db.create_new_entry(root_uuid, 0).unwrap();
        {
            let mut n = node.borrow_mut();
            let entry = n.downcast_mut::<Entry>().unwrap();
            entry.set_title(Some(title));
            for (key, value) in attrs {
                entry.set_additional_attribute(key, Some(value)).unwrap();
            }
        }
        node
    }

    #[test]
    fn payment_custom_fields_are_detected_and_parsed() {
        let node = custom_field_entry_node(
            "Visa",
            &[
                ("Name on card", "Jane Doe"),
                ("Number", "4111111111111111"),
                ("CVV", "123"),
                ("Expiry", "12/30"),
                ("Color", "silver"),
                ("Billing Address Street", "Main St 1"),
                ("Billing Address Zip", "00100"),
                ("Billing Address City", "Helsinki"),
                ("Billing Address State", "Uusimaa"),
                ("Billing Address Country", "Finland"),
            ],
        );
        assert!(node_looks_like_payment(&node));
        let payment = KeepassVault::node_to_payment(node).unwrap();
        assert_eq!(payment.name(), "Visa");
        assert_eq!(payment.name_on_card(), "Jane Doe");
        assert_eq!(payment.number(), "4111111111111111");
        assert_eq!(payment.cvv(), "123");
        assert_eq!(payment.expiry_str(), "12/30");
        assert_eq!(payment.color(), Some(&"silver".to_string()));
        let address = payment.billing_address().unwrap();
        assert_eq!(address.street(), "Main St 1");
        assert_eq!(address.zip(), "00100");
        assert_eq!(address.city(), "Helsinki");
        // Unlike the legacy comma-joined notes format, the structured
        // address attributes keep the state.
        assert_eq!(address.state(), Some(&"Uusimaa".to_string()));
        assert_eq!(address.country(), "Finland");
    }

    #[test]
    fn payment_address_state_only_is_not_dropped() {
        // An address edited in another KeePass client can consist of just
        // the state attribute; the read must keep it instead of dropping
        // the address (and the next write deleting the attribute).
        let node = custom_field_entry_node(
            "Visa",
            &[
                ("Number", "4111111111111111"),
                ("Expiry", "12/30"),
                ("Billing Address State", "CA"),
            ],
        );
        let payment = KeepassVault::node_to_payment(node).unwrap();
        let address = payment
            .billing_address()
            .expect("state-only address must survive the read");
        assert_eq!(address.state(), Some(&"CA".to_string()));
    }

    #[test]
    fn payment_empty_address_attributes_do_not_create_address() {
        let node = custom_field_entry_node(
            "Visa",
            &[
                ("Number", "4111111111111111"),
                ("Expiry", "12/30"),
                ("Billing Address Street", ""),
                ("Billing Address State", ""),
            ],
        );
        let payment = KeepassVault::node_to_payment(node).unwrap();
        assert!(payment.billing_address().is_none());
    }

    #[test]
    fn payment_custom_fields_trim_whitespace() {
        let node = custom_field_entry_node(
            "Visa",
            &[
                ("Number", " 4111111111111111 "),
                ("Expiry", " 12/30 "),
                ("Color", "   "),
            ],
        );
        assert!(node_looks_like_payment(&node));
        let payment = KeepassVault::node_to_payment(node).unwrap();
        assert_eq!(payment.number(), "4111111111111111");
        assert_eq!(payment.expiry_str(), "12/30");
        assert!(payment.color().is_none());
    }

    #[test]
    fn credential_with_card_like_fields_is_not_a_payment() {
        // A credential carrying card-like data — "Number"/"Expiry" custom
        // attributes or legacy "Key: value" note lines — must stay a
        // credential, in both the custom-fields and the legacy-notes
        // detection path.
        let db = Database::new(DatabaseConfig::default());
        let root_uuid = db.root.borrow().get_uuid();
        let node = db.create_new_entry(root_uuid, 0).unwrap();
        {
            let mut n = node.borrow_mut();
            let entry = n.downcast_mut::<Entry>().unwrap();
            entry.set_title(Some("Server"));
            entry.set_username(Some("admin"));
            entry.set_password(Some("hunter2"));
            entry
                .set_additional_attribute("Number", Some("42"))
                .unwrap();
            entry
                .set_additional_attribute("Expiry", Some("12/30"))
                .unwrap();
            entry.set_notes(Some("Number: 4111111111111111\nExpiry: 12/30"));
        }
        assert!(!node_looks_like_payment(&node));
        assert!(node_looks_like_credential(&node));
    }

    #[test]
    fn payment_custom_fields_roundtrip_through_kdbx() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let address = Address::new(
            None,
            "Main St 1",
            "Helsinki",
            "Finland",
            Some("Uusimaa"),
            "00100",
        );
        let card = PaymentCard::new(
            None,
            "Visa",
            "Jane Doe",
            "4111111111111111",
            "123",
            Expiry {
                month: 12,
                year: 30,
            },
            Some("silver"),
            Some(&address),
            None,
        );
        let mut vault = KeepassVault::new(path_str, "master-pw", None, None).unwrap();
        vault.save_payment(card).unwrap();
        drop(vault);

        let vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        assert_eq!(vault.find_payments().len(), 1);
        let found = &vault.find_payments()[0];
        assert_eq!(found.name(), "Visa");
        assert_eq!(found.name_on_card(), "Jane Doe");
        assert_eq!(found.number(), "4111111111111111");
        assert_eq!(found.cvv(), "123");
        assert_eq!(found.expiry_str(), "12/30");
        assert_eq!(found.color(), Some(&"silver".to_string()));
        let address = found.billing_address().unwrap();
        assert_eq!(address.street(), "Main St 1");
        assert_eq!(address.state(), Some(&"Uusimaa".to_string()));
        assert_eq!(address.country(), "Finland");
        // The card must not leak into the other item types.
        assert_eq!(vault.grep(None).len(), 0);
        assert_eq!(vault.find_notes().len(), 0);
    }

    #[test]
    fn payment_update_rewrites_legacy_notes_entry_to_custom_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        // Write a card the way old passlane did: "Key: value" lines in notes.
        let mut vault = KeepassVault::new(path_str, "master-pw", None, None).unwrap();
        {
            let group_uuid = vault.find_or_create_group("Payments");
            let node = vault.db.create_new_entry(group_uuid, 0).unwrap();
            let mut n = node.borrow_mut();
            let entry = n.downcast_mut::<Entry>().unwrap();
            entry.set_title(Some("Legacy Card"));
            entry.set_notes(Some(
                "Name on card: Jane\nNumber: 4111111111111111\nCVV: 123\nExpiry: 11/29\nColor: \nBilling Address: Main St 1, 00100, Helsinki, Finland",
            ));
        }
        vault.save_database().unwrap();
        drop(vault);

        // The legacy entry reads transparently...
        let mut vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        let legacy = vault.find_payments()[0].clone();
        assert_eq!(legacy.number(), "4111111111111111");
        assert_eq!(legacy.name_on_card(), "Jane");

        // ...and an edit rewrites it into custom fields.
        let updated = PaymentCard::new(
            Some(legacy.id()),
            legacy.name(),
            legacy.name_on_card(),
            "5555444433332222",
            "999",
            Expiry { month: 1, year: 31 },
            None,
            None,
            None,
        );
        vault.update_payment(updated).unwrap();
        drop(vault);

        let vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        assert_eq!(vault.find_payments().len(), 1);
        let card = &vault.find_payments()[0];
        assert_eq!(card.number(), "5555444433332222");
        assert_eq!(card.cvv(), "999");
        assert_eq!(card.expiry_str(), "1/31");
        assert_eq!(card.color(), None);
        assert!(card.billing_address().is_none());
        // The cleared notes left no note or credential behind.
        assert_eq!(vault.grep(None).len(), 0);
        assert_eq!(vault.find_notes().len(), 0);

        // The notes are gone and the card data lives in custom attributes.
        let node = vault.db.search_node_by_uuid(*card.id()).unwrap();
        let n = node.borrow();
        let entry = n.downcast_ref::<Entry>().unwrap();
        assert!(entry.get_notes().map_or(true, |notes| notes.is_empty()));
        assert_eq!(entry.get("Number"), Some("5555444433332222"));
        assert_eq!(entry.get("Expiry"), Some("1/31"));
    }

    #[test]
    fn payment_update_preserves_unknown_custom_attributes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let address = Address::new(None, "Main St 1", "Helsinki", "Finland", None, "00100");
        let card = PaymentCard::new(
            None,
            "Visa",
            "Jane",
            "4111111111111111",
            "123",
            Expiry {
                month: 12,
                year: 30,
            },
            Some("silver"),
            Some(&address),
            None,
        );
        let mut vault = KeepassVault::new(path_str, "master-pw", None, None).unwrap();
        vault.save_payment(card).unwrap();

        // A user adds an attribute in another KeePass client.
        let id = *vault.find_payments()[0].id();
        let node = vault.db.search_node_by_uuid(id).unwrap();
        {
            let mut n = node.borrow_mut();
            n.downcast_mut::<Entry>()
                .unwrap()
                .set_additional_attribute("PIN", Some("4321"))
                .unwrap();
        }
        vault.save_database().unwrap();
        drop(vault);

        // Editing the card clears its color and address but must keep the
        // user's own attribute.
        let mut vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        let stored = vault.find_payments()[0].clone();
        let updated = PaymentCard::new(
            Some(stored.id()),
            stored.name(),
            stored.name_on_card(),
            stored.number(),
            stored.cvv(),
            Expiry {
                month: 12,
                year: 30,
            },
            None,
            None,
            None,
        );
        vault.update_payment(updated).unwrap();
        drop(vault);

        let vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        assert_eq!(vault.find_payments().len(), 1);
        let card = &vault.find_payments()[0];
        assert_eq!(card.color(), None);
        assert!(card.billing_address().is_none());
        let node = vault.db.search_node_by_uuid(id).unwrap();
        let n = node.borrow();
        let entry = n.downcast_ref::<Entry>().unwrap();
        assert_eq!(entry.get("PIN"), Some("4321"));
        assert_eq!(entry.get("Number"), Some("4111111111111111"));
        assert_eq!(entry.get("Color"), None);
        assert_eq!(entry.get("Billing Address Street"), None);
        assert_eq!(entry.get("Billing Address State"), None);
    }

    #[test]
    fn payment_save_state_only_address_does_not_write_blank_address_attributes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let address = Address::new(None, "", "", "", Some("CA"), "");
        let card = PaymentCard::new(
            None,
            "Visa",
            "Jane",
            "4111111111111111",
            "123",
            Expiry {
                month: 12,
                year: 30,
            },
            None,
            Some(&address),
            None,
        );
        let mut vault = KeepassVault::new(path_str, "master-pw", None, None).unwrap();
        vault.save_payment(card).unwrap();
        let id = *vault.find_payments()[0].id();

        let node = vault.db.search_node_by_uuid(id).unwrap();
        let n = node.borrow();
        let entry = n.downcast_ref::<Entry>().unwrap();
        assert_eq!(entry.get("Billing Address State"), Some("CA"));
        assert_eq!(entry.get("Billing Address Street"), None);
        assert_eq!(entry.get("Billing Address Zip"), None);
        assert_eq!(entry.get("Billing Address City"), None);
        assert_eq!(entry.get("Billing Address Country"), None);
    }

    #[test]
    fn payment_save_empty_color_does_not_write_color_attribute() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();

        let card = PaymentCard::new(
            None,
            "Visa",
            "Jane",
            "4111111111111111",
            "123",
            Expiry {
                month: 12,
                year: 30,
            },
            Some(""),
            None,
            None,
        );
        let master_password = Uuid::new_v4().to_string();
        let mut vault = KeepassVault::new(path_str, &master_password, None, None).unwrap();
        vault.save_payment(card).unwrap();
        let id = *vault.find_payments()[0].id();

        let node = vault.db.search_node_by_uuid(id).unwrap();
        let n = node.borrow();
        let entry = n.downcast_ref::<Entry>().unwrap();
        assert_eq!(entry.get("Color"), None);
    }

    /// Issue #124: creating a vault where a file already is replaced it.
    #[test]
    fn creating_a_vault_never_replaces_an_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("work.kdbx");
        let path = path.to_str().unwrap();

        // Someone's vault, with an entry in it.
        let mut existing = KeepassVault::new(path, "first-password", None, None).unwrap();
        existing
            .save_one_credential(Credential::new(None, "pw", "service", "user", None, None))
            .unwrap();
        let before = std::fs::read(path).unwrap();

        let error = KeepassVault::new(path, "second-password", None, None)
            .err()
            .expect("creating over an existing vault must fail");
        assert!(
            error.message.contains("A file already exists at"),
            "{}",
            error.message
        );
        assert!(
            error.message.contains("never replaces"),
            "{}",
            error.message
        );

        // Byte for byte what it was, still opening with its own password,
        // and no temporary file left beside it.
        assert_eq!(std::fs::read(path).unwrap(), before);
        assert!(KeepassVault::open("first-password", path, None, None).is_ok());
        assert_eq!(files_beside_the_lock(dir.path()), 1);
    }

    #[test]
    fn creating_a_vault_never_replaces_a_file_that_is_no_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notes.kdbx");
        std::fs::write(&path, b"not a vault, still someone's file").unwrap();

        let result =
            KeepassVault::new_with_challenge_factor(path.to_str().unwrap(), "password", None, None);
        assert!(result.is_err());
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"not a vault, still someone's file"
        );
    }

    #[cfg(unix)]
    #[test]
    fn creating_a_vault_never_replaces_a_symbolic_link() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.kdbx");
        let link = dir.path().join("link.kdbx");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        // The link points nowhere, so nothing "exists" there by following
        // it — the link itself is what would be replaced.
        assert!(KeepassVault::new(link.to_str().unwrap(), "password", None, None).is_err());
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(!target.exists());
    }

    /// A file that appears after the constructor looked — while the key is
    /// built — is not replaced: putting the new file in place fails.
    #[test]
    fn a_file_that_appears_during_creation_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("late.kdbx");
        let mut vault = KeepassVault {
            db: Database::new(DatabaseConfig::default()),
            password: "password".to_string(),
            filepath: path.to_str().unwrap().to_string(),
            keyfile: None,
            challenge_factor: None,
            on_disk: FileDigest::default(),
            kdf_limits: KdfLimits::default(),
            read_only: false,
        };
        let key = KeepassVault::build_key("password", None, None).unwrap();
        std::fs::write(&path, b"arrived meanwhile").unwrap();

        assert!(vault.write_atomically(key, Replace::Never).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"arrived meanwhile");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn placing_a_new_vault_file_moves_it_and_never_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join(".new.tmp");
        let path = dir.path().join("new.kdbx");
        std::fs::write(&tmp, b"the new vault").unwrap();

        place_without_replacing(&tmp, &path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"the new vault");
        assert!(!tmp.exists());

        // Taken now: a second file does not get the name.
        std::fs::write(&tmp, b"another").unwrap();
        let error = place_without_replacing(&tmp, &path).err().unwrap();
        assert!(error.message.contains("A file already exists at"));
        assert_eq!(std::fs::read(&path).unwrap(), b"the new vault");
    }

    /// The path taken on a filesystem without hard links.
    #[test]
    fn copying_to_a_new_file_never_replaces() {
        let dir = tempfile::tempdir().unwrap();
        let tmp = dir.path().join(".new.tmp");
        let path = dir.path().join("new.kdbx");
        std::fs::write(&tmp, b"the new vault").unwrap();

        copy_to_new_file(&tmp, &path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"the new vault");

        std::fs::write(&tmp, b"another").unwrap();
        let error = copy_to_new_file(&tmp, &path).err().unwrap();
        assert!(error.message.contains("A file already exists at"));
        assert_eq!(std::fs::read(&path).unwrap(), b"the new vault");
    }

    #[test]
    fn a_failed_copy_to_a_new_file_leaves_nothing_behind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new.kdbx");
        // No temporary file to copy from.
        assert!(copy_to_new_file(&dir.path().join(".missing.tmp"), &path).is_err());
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_new_vault_file_is_private_to_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new.kdbx");
        KeepassVault::new(path.to_str().unwrap(), "password", None, None).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
    // --- Key derivation limits ---

    use crate::vault::kdf_params::fixtures as header;
    use crate::vault::kdf_params::{KdfLimitExceeded, KdfParameter};

    const MIB: u64 = 1024 * 1024;

    /// `bytes` as a vault file in a scratch folder.
    fn scratch_vault_file(bytes: &[u8]) -> String {
        let path = scratch_vault_path();
        std::fs::write(&path, bytes).unwrap();
        path
    }

    /// The limit an open of `bytes` with `limits` ends at. The time is
    /// checked too: nothing is derived for a vault that is over a limit.
    fn limit_refusal(bytes: &[u8], limits: KdfLimits) -> KdfLimitExceeded {
        let path = scratch_vault_file(bytes);
        let started = std::time::Instant::now();
        let result = KeepassVault::open_with_limits("pw", &path, None, None, limits);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        match result {
            Err(OpenError::KdfLimit(exceeded)) => exceeded,
            Err(OpenError::Other(e)) => panic!("opened as far as: {}", e.message),
            Ok(_) => panic!("the vault opened"),
        }
    }

    /// The test files are whole as far as the derivation: with settings
    /// inside the limits keepass-ng derives a key and finds it wrong.
    #[test]
    fn a_header_within_the_limits_is_derived_and_its_key_checked() {
        let path = scratch_vault_file(&header::kdbx4_file(header::argon2_dictionary(MIB, 1, 1)));
        let err = KeepassVault::open("pw", &path, None, None).err().unwrap();
        assert!(is_key_refusal(&err), "{}", err.message);

        let path = scratch_vault_file(&header::kdbx4_file(header::aes_dictionary(10)));
        let err = KeepassVault::open("pw", &path, None, None).err().unwrap();
        assert!(is_key_refusal(&err), "{}", err.message);

        // KDBX 3 has no check of the key before the payload: the derived
        // key decrypts the stand-in payload, and that is what fails.
        let path = scratch_vault_file(&header::kdbx3_file(&10u64.to_le_bytes()));
        let err = KeepassVault::open("pw", &path, None, None).err().unwrap();
        assert_eq!(err.message, "Padding error");
    }

    #[test]
    fn a_vault_that_asks_for_more_memory_than_the_caller_has_is_refused_with_both_numbers() {
        let bytes = header::kdbx4_file(header::argon2_dictionary(256 * MIB, 2, 2));
        let limits = KdfLimits::default().with_argon2_memory(64 * MIB);
        assert_eq!(
            limit_refusal(&bytes, limits),
            KdfLimitExceeded {
                parameter: KdfParameter::Argon2Memory,
                asked: 256 * MIB,
                limit: 64 * MIB,
            }
        );
        // The same file is within the default limits, and is read up to
        // its key.
        let path = scratch_vault_file(&bytes);
        let err = KeepassVault::open("pw", &path, None, None).err().unwrap();
        assert!(is_key_refusal(&err), "{}", err.message);
    }

    #[test]
    fn settings_above_the_default_limits_end_the_open_with_a_message_that_names_them() {
        let message = |bytes: Vec<u8>| {
            let path = scratch_vault_file(&bytes);
            let started = std::time::Instant::now();
            let err = KeepassVault::open("pw", &path, None, None).err().unwrap();
            assert!(started.elapsed() < std::time::Duration::from_secs(5));
            err.message
        };
        assert_eq!(
            message(header::kdbx4_file(header::argon2_dictionary(
                2048 * MIB,
                2,
                2
            ))),
            "This vault's key derivation asks for 2048 MiB of memory, and at most 1024 MiB can \
             be used here. Lower it in the vault's key derivation settings with a KeePass app, \
             then open the vault again."
        );
        assert!(
            message(header::kdbx4_file(header::argon2_dictionary(MIB, 2, 1024)))
                .contains("asks for 1024 Argon2 lanes (parallelism), and at most 64")
        );
        assert!(
            message(header::kdbx4_file(header::argon2_dictionary(
                MIB,
                u64::from(u32::MAX),
                1
            )))
            .contains("asks for 4294967295 Argon2 passes, and at most 1000")
        );
        assert!(
            message(header::kdbx4_file(header::aes_dictionary(u64::MAX)))
                .contains("asks for 18446744073709551615 AES-KDF rounds")
        );
        assert!(
            message(header::kdbx3_file(&u64::MAX.to_le_bytes()))
                .contains("asks for 18446744073709551615 AES-KDF rounds")
        );
    }

    #[test]
    fn a_header_number_that_is_too_short_ends_the_open_with_a_message_that_names_it() {
        let message = |bytes: Vec<u8>| {
            let path = scratch_vault_file(&bytes);
            KeepassVault::open("pw", &path, None, None)
                .err()
                .unwrap()
                .message
        };
        let with_kdf = |entries: &[Vec<u8>]| header::kdbx4_file(header::dictionary(entries));
        assert_eq!(
            message(with_kdf(&[
                header::entry(header::BYTES, "$UUID", &header::ARGON2D),
                header::entry(header::U64, "M", &[0, 0, 16]),
            ])),
            "The vault file's header is damaged: its key derivation parameter 'M' is 3 bytes \
             long, and the number it holds takes 8."
        );
        assert!(
            message(with_kdf(&[
                header::entry(header::BYTES, "$UUID", &header::ARGON2D),
                header::entry(header::U32, "P", &[2]),
            ]))
            .contains("key derivation parameter 'P' is 1 bytes long")
        );
        let mut fields = header::kdbx4_fields(header::argon2_dictionary(MIB, 1, 1));
        fields[1] = (header::COMPRESSION, vec![1]);
        assert!(message(header::kdbx4(&fields)).contains("compression field is 1 bytes long"));
        assert!(
            message(header::kdbx3_file(&[0x70, 0x17]))
                .contains("transform rounds field is 2 bytes long")
        );
    }

    /// Where the reader stops without settings, keepass-ng stops too. A
    /// header with a settings field that names an unknown derivation,
    /// followed by a second one with settings over the limits, is refused
    /// by keepass-ng at the first field: the second is never derived (its
    /// passes would not end within this test).
    #[test]
    fn a_header_that_keepass_ng_refuses_at_a_field_is_not_derived_from_a_later_one() {
        let unknown = header::dictionary(&[header::entry(header::BYTES, "$UUID", &[9u8; 16])]);
        let mut fields = header::kdbx4_fields(unknown);
        fields.push((
            header::KDF_PARAMS,
            header::argon2_dictionary(MIB, u64::from(u32::MAX), 1),
        ));
        let path = scratch_vault_file(&header::kdbx4(&fields));
        let started = std::time::Instant::now();
        let err = KeepassVault::open("pw", &path, None, None).err().unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert!(!is_key_refusal(&err), "{}", err.message);
        assert!(!err.message.contains("asks for"), "{}", err.message);
    }

    /// The limits are checked before the vault's factors are used: a
    /// hardware key is not touched and a phone is not asked for a vault
    /// that will not be opened.
    #[test]
    fn no_factor_is_challenged_for_a_vault_over_the_limits() {
        let challenged = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&challenged);
        let key = ChallengeResponseKey::External(Arc::new(move |_| {
            seen.store(true, Ordering::SeqCst);
            Ok(vec![0u8; 20])
        }));
        let over = header::kdbx4_file(header::argon2_dictionary(MIB, 2, 1024));
        let path = scratch_vault_file(&over);
        let err = KeepassVault::open("pw", &path, None, Some(&key))
            .err()
            .unwrap();
        assert!(err.message.contains("1024 Argon2 lanes"), "{}", err.message);
        assert!(!challenged.load(Ordering::SeqCst));

        // Within the limits the same factor is asked.
        let within = header::kdbx4_file(header::argon2_dictionary(MIB, 1, 1));
        let path = scratch_vault_file(&within);
        let err = KeepassVault::open("pw", &path, None, Some(&key))
            .err()
            .unwrap();
        assert!(is_key_refusal(&err), "{}", err.message);
        assert!(challenged.load(Ordering::SeqCst));
    }

    /// A YubiKey factor that names no key is pinned to the connected one
    /// when a vault is opened, which looks for the key. For a vault over
    /// the limits the factor is not looked at: the answer is the limit.
    /// The slot here is one the pinning refuses without a lookup, so the
    /// test needs no key and touches none.
    #[cfg(feature = "usb")]
    #[test]
    fn no_hardware_key_is_looked_for_when_the_vault_is_over_the_limits() {
        let nameless = ChallengeFactor::Yubikey {
            slot: 7,
            serial: None,
        };
        let over = header::kdbx4_file(header::argon2_dictionary(MIB, 2, 1024));
        let path = scratch_vault_file(&over);
        let result = KeepassVault::open_with_limits(
            "pw",
            &path,
            None,
            Some(&nameless),
            KdfLimits::default(),
        );
        assert!(matches!(
            result,
            Err(OpenError::KdfLimit(KdfLimitExceeded {
                parameter: KdfParameter::Argon2Lanes,
                ..
            }))
        ));
    }

    /// A real vault written with `kdf`, holding one credential.
    fn vault_file_with_kdf(path: &str, kdf: keepass_ng::KdfConfig) {
        let config = DatabaseConfig {
            kdf_config: kdf,
            ..DatabaseConfig::default()
        };
        let db = Database::new(config);
        let mut file = File::create(path).unwrap();
        db.save(&mut file, DatabaseKey::new().with_password("pw"))
            .unwrap();
    }

    fn argon2id(memory: u64) -> keepass_ng::KdfConfig {
        keepass_ng::KdfConfig::Argon2id {
            memory,
            iterations: 1,
            parallelism: 1,
            version: keepass_ng::Argon2Version::Version13,
        }
    }

    fn aes(rounds: u64) -> keepass_ng::KdfConfig {
        keepass_ng::KdfConfig::Aes { rounds }
    }

    fn settings_in_file(path: &str) -> KdfParams {
        read_kdf_params(&std::fs::read(path).unwrap())
            .unwrap()
            .unwrap()
    }

    #[test]
    fn an_upgraded_vault_opens_and_has_the_new_settings() {
        for kdf in [argon2id(MIB), aes(10)] {
            let path = scratch_vault_path();
            vault_file_with_kdf(&path, kdf);
            let mut vault = KeepassVault::open("pw", &path, None, None).unwrap();
            vault
                .save_one_credential(Credential::new(None, "secret", "kept", "user", None, None))
                .unwrap();
            // An ordinary save leaves the settings alone.
            assert_ne!(settings_in_file(&path), NEW_VAULT_KDF.into());
            assert!(vault.kdf_can_be_upgraded());

            vault.update_kdf(NEW_VAULT_KDF).unwrap();
            assert_eq!(settings_in_file(&path), NEW_VAULT_KDF.into());

            let reopened = KeepassVault::open("pw", &path, None, None).unwrap();
            assert_eq!(reopened.kdf_params(), NEW_VAULT_KDF.into());
            assert!(!reopened.kdf_can_be_upgraded());
            assert_eq!(reopened.grep(Some("kept")).len(), 1);
        }
    }

    #[test]
    fn an_upgrade_keeps_the_keyfile_and_the_factor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx").to_str().unwrap().to_string();
        let keyfile = dir.path().join("key").to_str().unwrap().to_string();
        std::fs::write(&keyfile, "keyfile content").unwrap();
        let factor =
            ChallengeFactor::from_secret_hex("0102030405060708090a0b0c0d0e0f1011121314").unwrap();
        let mut vault =
            KeepassVault::new_with_challenge_factor(&path, "pw", Some(&keyfile), Some(&factor))
                .unwrap();

        // Not the default, which the vault was created with.
        let settings = Argon2idSettings {
            lanes: 1,
            memory_bytes: 2 * NEW_VAULT_KDF.memory_bytes,
            ..NEW_VAULT_KDF
        };
        vault.update_kdf(settings).unwrap();
        assert_eq!(settings_in_file(&path), settings.into());

        let open = |keyfile: Option<String>, factor| {
            KeepassVault::open_with_challenge_factor("pw", &path, keyfile, factor)
        };
        assert!(open(Some(keyfile.clone()), Some(&factor)).is_ok());
        assert!(open(None, Some(&factor)).is_err());
        assert!(open(Some(keyfile), None).is_err());
    }

    #[test]
    fn a_refused_or_failed_upgrade_changes_nothing() {
        let path = scratch_vault_path();
        vault_file_with_kdf(&path, argon2id(MIB));
        let mut vault = KeepassVault::open("pw", &path, None, None).unwrap();
        let before = vault.kdf_params();
        let bytes = std::fs::read(&path).unwrap();

        for outside in [
            Argon2idSettings::new(2048, 6, 2),
            Argon2idSettings::new(32, 1001, 2),
            Argon2idSettings::new(32, 6, 65),
            Argon2idSettings::new(32, 1, 2),
        ] {
            assert!(vault.update_kdf(outside).is_err(), "{outside:?}");
            assert_eq!(vault.kdf_params(), before);
        }
        assert_eq!(std::fs::read(&path).unwrap(), bytes);

        // Another writer changed the file: the save is refused.
        vault_file_with_kdf(&path, argon2id(2 * MIB));
        let error = vault.update_kdf(NEW_VAULT_KDF).unwrap_err();
        assert!(is_changed_elsewhere(&error), "{}", error.message);
        assert_eq!(vault.kdf_params(), before);

        let mut reading =
            KeepassVault::open_for_reading("pw", &path, None, None, KdfLimits::default())
                .ok()
                .unwrap();
        assert_eq!(
            reading.update_kdf(NEW_VAULT_KDF).unwrap_err().message,
            OPENED_FOR_READING
        );
    }

    /// Settings above the ceiling of this open would lock its caller out.
    #[test]
    fn an_upgrade_stays_within_the_limits_the_vault_was_opened_with() {
        let path = scratch_vault_path();
        vault_file_with_kdf(&path, argon2id(MIB));
        let limits = KdfLimits::default().with_argon2_memory(4 * MIB);
        let mut vault = KeepassVault::open_with_limits("pw", &path, None, None, limits)
            .ok()
            .unwrap();
        assert!(vault.update_kdf(NEW_VAULT_KDF).is_err());
        assert_eq!(vault.kdf_params(), settings_in_file(&path));
    }

    #[test]
    fn the_kdf_of_an_older_file_format_is_not_changed() {
        let path = scratch_vault_path();
        vault_file_with_kdf(&path, argon2id(MIB));
        let mut vault = KeepassVault::open("pw", &path, None, None).unwrap();
        vault.db.config.version = DatabaseVersion::KDB3(1);
        assert!(!vault.kdf_can_be_upgraded());
        assert_eq!(
            vault.update_kdf(NEW_VAULT_KDF).unwrap_err().message,
            NOT_KDBX4
        );
    }

    #[test]
    fn a_real_vault_opens_at_its_own_memory_and_not_below_it() {
        let path = scratch_vault_path();
        vault_file_with_kdf(&path, argon2id(4 * MIB));

        let at = KdfLimits::default().with_argon2_memory(4 * MIB);
        assert!(KeepassVault::open_with_limits("pw", &path, None, None, at).is_ok());
        assert!(KeepassVault::open("pw", &path, None, None).is_ok());

        let below = KdfLimits::default().with_argon2_memory(4 * MIB - 1);
        let Err(OpenError::KdfLimit(exceeded)) =
            KeepassVault::open_with_limits("pw", &path, None, None, below)
        else {
            panic!("a vault above the limit opened");
        };
        assert_eq!(exceeded.parameter, KdfParameter::Argon2Memory);
        assert_eq!((exceeded.asked, exceeded.limit), (4 * MIB, 4 * MIB - 1));
    }

    /// Reading the file again holds it to the limits of the open, and a
    /// refused reload leaves the vault in memory as it was.
    #[test]
    fn reload_holds_the_file_to_the_limits_the_vault_was_opened_with() {
        let path = scratch_vault_path();
        vault_file_with_kdf(&path, argon2id(2 * MIB));
        let limits = KdfLimits::default().with_argon2_memory(4 * MIB);
        let mut vault = KeepassVault::open_with_limits("pw", &path, None, None, limits)
            .ok()
            .unwrap();
        vault
            .save_one_credential(Credential::new(None, "secret", "kept", "user", None, None))
            .unwrap();
        vault.reload().unwrap();
        assert_eq!(vault.grep(None).len(), 1);

        // Another writer raises the file's memory above this caller's.
        std::fs::remove_file(&path).unwrap();
        vault_file_with_kdf(&path, argon2id(8 * MIB));
        let err = vault.reload().unwrap_err();
        assert!(
            err.message
                .contains("asks for 8 MiB of memory, and at most 4 MiB"),
            "{}",
            err.message
        );
        assert_eq!(vault.grep(None).len(), 1);
    }

    // --- One-time-password parameters that give no code ---

    /// An entry whose URL has a period or a digit count that no code can
    /// be computed for is still listed, each read of its code is an error
    /// that names the value, and the vault goes on answering.
    #[test]
    fn an_otp_entry_with_a_period_or_digits_that_give_no_code_is_an_error_that_names_the_value() {
        for (parameter, expected) in [
            ("period=0", "has a period of 0 seconds"),
            (
                "digits=64",
                "asks for codes of 64 digits, and a code has 1 to 10",
            ),
            ("digits=0", "asks for codes of 0 digits"),
            ("digits=11", "asks for codes of 11 digits"),
            ("digits=4294967295", "asks for codes of 4294967295 digits"),
        ] {
            let raw = format!("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&{parameter}");
            let (mut vault, _path, id) = vault_with_a_foreign_otp_entry(&raw);
            vault.save_totp(&totp_entry("Other:bob", "Other")).unwrap();

            let by_id = vault.get_totp_code(&id).err().expect(parameter);
            assert!(by_id.message.contains(expected), "{}", by_id.message);

            // Listed, so that it can be seen and corrected.
            let listed = vault.find_totp(None);
            assert_eq!(listed.len(), 2, "{parameter}");
            let entry = listed.iter().find(|t| t.id() == &id).unwrap();
            let from_entity = entry.get_code().err().expect(parameter);
            assert_eq!(from_entity.message, by_id.message);

            // Every other read still works, again and again.
            let other = listed.iter().find(|t| t.id() != &id).unwrap();
            assert_eq!(other.get_code().unwrap().value.len(), 6);
            assert_eq!(vault.get_totp_code(other.id()).unwrap().value.len(), 6);
            assert!(vault.get_totp_code(&id).is_err());
            assert!(vault.get_secret_field(&id, SecretField::TotpSeed).is_ok());
        }
    }

    /// The limits of what a code can be are themselves fine.
    #[test]
    fn otp_codes_of_one_to_ten_digits_and_a_very_long_period_are_computed() {
        for (parameter, length) in [("digits=1", 1), ("digits=10", 10)] {
            let raw = format!("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&{parameter}");
            let (vault, _path, id) = vault_with_a_foreign_otp_entry(&raw);
            let code = vault.get_totp_code(&id).unwrap();
            assert_eq!(code.value.len(), length);
            assert_eq!(code.next_value.len(), length);
        }
        let raw =
            "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&period=18446744073709551615";
        let (vault, _path, id) = vault_with_a_foreign_otp_entry(raw);
        let code = vault.get_totp_code(&id).unwrap();
        assert_eq!(code.value.len(), 6);
        assert!(code.valid_for_seconds > 0);
    }

    // --- Summaries: a list read from the stored entries ---

    /// One entry written field by field, as another KeePass client or an
    /// older passlane wrote it.
    fn add_stored_entry(vault: &mut KeepassVault, write: impl FnOnce(&mut Entry)) {
        let group = vault.find_or_create_group("Passwords");
        let node = vault.db.create_new_entry(group, 0).unwrap();
        let mut node = node.borrow_mut();
        write(node.downcast_mut::<Entry>().unwrap());
    }

    const SEED: &str = "JBSWY3DPEHPK3PXP";

    /// A vault with entries of every kind and of the shapes the kinds are
    /// told apart by, saved and opened again.
    fn vault_of_many_shapes() -> (KeepassVault, String) {
        let path = scratch_vault_path();
        let mut vault = KeepassVault::new(&path, "pw", None, None).unwrap();
        // What passlane itself writes.
        vault
            .save_credentials(&vec![
                Credential::new(None, "hunter2", "GitHub", "user@example.com", None, None)
                    .with_url(Some("https://github.com/login"))
                    .with_tags(&["work".to_string(), "code".to_string()]),
                Credential::new(None, "pw2", "example.com", "alice", Some("a note"), None),
            ])
            .unwrap();
        vault
            .save_totp(&totp_entry("GitHub:user", "GitHub"))
            .unwrap();
        vault
            .save_totp(&totp_entry("alice", "gitlab.com").with_website(Some("https://gitlab.com")))
            .unwrap();
        vault
            .save_note(&Note::new(None, "Wifi password", "wpa-passphrase", None))
            .unwrap();
        vault
            .save_note(&Note::new(None, "Door code", "4711", None))
            .unwrap();
        for name in ["Personal", "Work card"] {
            vault
                .save_payment(PaymentCard::new(
                    None,
                    name,
                    "John Doe",
                    "4111111111111111",
                    "123",
                    Expiry {
                        month: 12,
                        year: 2030,
                    },
                    None,
                    None,
                    None,
                ))
                .unwrap();
        }
        // What other clients and older versions write.
        let otp = |label: &str, rest: &str| format!("otpauth://totp/{label}?secret={SEED}{rest}");
        // A login that carries its one-time-password URL: of both kinds.
        add_stored_entry(&mut vault, |e| {
            e.set_title(Some("Login with code"));
            e.set_username(Some("bob"));
            e.set_password(Some("pw3"));
            e.set_url(Some("https://both.example"));
            e.set_raw_otp_value(Some(&otp("Both:bob", "&issuer=Both")));
        });
        // A code entry with a website and no login: no credential.
        add_stored_entry(&mut vault, |e| {
            e.set_title(Some("Code with website"));
            e.set_url(Some("  login.example.org  "));
            e.set_raw_otp_value(Some(&otp("example.org:carol", "")));
        });
        // A seed in lower case with spaces, and no issuer.
        add_stored_entry(&mut vault, |e| {
            e.set_raw_otp_value(Some(
                "otpauth://totp/host.example.net:dave?secret=jbsw y3dp ehpk 3pxp",
            ));
        });
        // One-time-password values that do not parse: no code entries.
        add_stored_entry(&mut vault, |e| {
            e.set_title(Some("Broken code, a note"));
            e.set_notes(Some("kept as a note"));
            e.set_raw_otp_value(Some("otpauth://totp/x?secret=not!base32"));
        });
        add_stored_entry(&mut vault, |e| {
            e.set_title(Some("Broken code, a login"));
            e.set_username(Some("erin"));
            e.set_raw_otp_value(Some(&otp("x", "&period=soon")));
        });
        add_stored_entry(&mut vault, |e| {
            e.set_title(Some("Broken code, a URL"));
            e.set_url(Some("https://broken.example"));
            e.set_raw_otp_value(Some("no url"));
        });
        // The legacy duplicate of the title in the URL, and a real one.
        add_stored_entry(&mut vault, |e| {
            e.set_title(Some("legacy-service"));
            e.set_url(Some("legacy-service"));
            e.set_username(Some("user"));
            e.set_password(Some("pass"));
        });
        add_stored_entry(&mut vault, |e| {
            e.set_title(Some("https://same.example"));
            e.set_url(Some("https://same.example"));
            e.set_password(Some("pass"));
        });
        // No title and no user name; a user name that is the placeholder;
        // characters no entity carries.
        add_stored_entry(&mut vault, |e| {
            e.set_password(Some("only a password"));
        });
        add_stored_entry(&mut vault, |e| {
            e.set_title(Some("Placeholder"));
            e.set_username(Some("(no username)"));
        });
        add_stored_entry(&mut vault, |e| {
            e.set_title(Some("Kéy \u{1F511} \u{0007}title"));
            e.set_username(Some("üser\u{0000}"));
            e.set_url(Some("\u{1F511}"));
            e.set_password(Some("pw"));
        });
        // A legacy card in note lines, one whose expiry is no expiry (a
        // note), and a note without a title.
        add_stored_entry(&mut vault, |e| {
            e.set_title(Some("Legacy card"));
            e.set_notes(Some(
                "Name on card: Jane\nNumber: 5500000000000004\nCVV: 321\nExpiry: 01/29\nColor: \n",
            ));
        });
        add_stored_entry(&mut vault, |e| {
            e.set_title(Some("Card without expiry"));
            e.set_notes(Some("Number: 5500000000000004\nExpiry: soon"));
        });
        add_stored_entry(&mut vault, |e| {
            e.set_notes(Some("a body without a title"));
        });
        // Nothing but a title: of no kind.
        add_stored_entry(&mut vault, |e| {
            e.set_title(Some("Empty"));
        });
        vault.save_database().unwrap();
        drop(vault);
        let vault = KeepassVault::open("pw", &path, None, None).unwrap();
        (vault, path)
    }

    /// The list the entities give: what `summaries` has to equal.
    fn summaries_from_entities(
        vault: &KeepassVault,
        kind: EntryKind,
        query: Option<&str>,
    ) -> Vec<EntrySummary> {
        let contains = |text: &str| {
            query.is_none_or(|query| text.to_lowercase().contains(&query.to_lowercase()))
        };
        let summary = |id: Uuid, title: &str| EntrySummary {
            id,
            kind,
            title: title.to_string(),
            username: None,
            url: None,
            website: None,
        };
        match kind {
            EntryKind::Credential => vault
                .grep(query)
                .iter()
                .map(|c| EntrySummary {
                    username: Some(c.username().to_string()),
                    url: c.url().map(str::to_string),
                    ..summary(*c.uuid(), c.title())
                })
                .collect(),
            EntryKind::Payment => vault
                .find_payments()
                .iter()
                .filter(|p| contains(p.name()))
                .map(|p| summary(*p.id(), p.name()))
                .collect(),
            EntryKind::Note => vault
                .find_notes()
                .iter()
                .filter(|n| contains(n.title()))
                .map(|n| summary(n.id(), n.title()))
                .collect(),
            EntryKind::Totp => vault
                .find_totp(query)
                .iter()
                .map(|t| EntrySummary {
                    website: t.website(),
                    ..summary(*t.id(), t.label())
                })
                .collect(),
        }
    }

    /// The user name as a list shows it: an entity says `(no username)`
    /// for an entry that has none, a summary says `None`.
    fn without_username_placeholder(mut summaries: Vec<EntrySummary>) -> Vec<EntrySummary> {
        for summary in &mut summaries {
            summary
                .username
                .take_if(|u| u.is_empty() || u == "(no username)");
        }
        summaries
    }

    const KINDS: [EntryKind; 4] = [
        EntryKind::Credential,
        EntryKind::Payment,
        EntryKind::Note,
        EntryKind::Totp,
    ];

    #[test]
    fn summaries_are_the_entries_of_the_entity_lists_in_their_order_with_their_texts() {
        let (vault, _path) = vault_of_many_shapes();
        let queries = [
            None,
            Some(""),
            Some("git"),
            Some("GITHUB"),
            Some("example"),
            Some("user"),
            Some("work"),
            Some("github:user"),
            Some("card"),
            Some("code"),
            Some("legacy"),
            Some("kéy"),
            Some("KÉY"),
            Some("(no"),
            Some("https://"),
            Some("matches nothing"),
        ];
        for kind in KINDS {
            for query in queries {
                assert_eq!(
                    without_username_placeholder(vault.summaries(kind, query)),
                    without_username_placeholder(summaries_from_entities(&vault, kind, query)),
                    "{kind:?} {query:?}"
                );
            }
        }
        // The fixture has what it is meant to have.
        let count = |kind| vault.summaries(kind, None).len();
        assert_eq!(count(EntryKind::Credential), 10);
        assert_eq!(count(EntryKind::Payment), 3);
        assert_eq!(count(EntryKind::Note), 5);
        assert_eq!(count(EntryKind::Totp), 5);
    }

    #[test]
    fn a_summary_carries_the_listed_fields_of_its_kind() {
        let (vault, _path) = vault_of_many_shapes();
        let one = |kind, query: &str| {
            let mut found = vault.summaries(kind, Some(query));
            assert_eq!(found.len(), 1, "{kind:?} {query}");
            found.remove(0)
        };
        let github = one(EntryKind::Credential, "github");
        assert_eq!(github.title, "GitHub");
        assert_eq!(github.username.as_deref(), Some("user@example.com"));
        assert_eq!(github.url.as_deref(), Some("https://github.com/login"));
        assert_eq!(github.website, None);
        assert_eq!(github.kind, EntryKind::Credential);

        // No user name is `None`, not a placeholder; the legacy duplicate
        // of the title is no URL.
        // (An entry without a title is not found by its placeholder.)
        let bare = vault
            .summaries(EntryKind::Credential, None)
            .into_iter()
            .find(|summary| summary.title == "(no title)")
            .expect("the entry without a title");
        assert_eq!((bare.username, bare.url), (None, None));
        assert_eq!(one(EntryKind::Credential, "legacy-service").url, None);
        assert_eq!(
            one(EntryKind::Credential, "same.example").url.as_deref(),
            Some("https://same.example")
        );

        let code = one(EntryKind::Totp, "carol");
        assert_eq!(code.title, "example.org:carol");
        assert_eq!(code.website.as_deref(), Some("login.example.org"));
        assert_eq!((code.username, code.url), (None, None));
        // Found by its website and by its issuer as well.
        assert_eq!(one(EntryKind::Totp, "login.example").id, code.id);
        assert_eq!(one(EntryKind::Totp, "gitlab").title, "alice");
        assert_eq!(
            one(EntryKind::Totp, "dave").website.as_deref(),
            Some("host.example.net")
        );

        assert_eq!(one(EntryKind::Payment, "legacy").title, "Legacy card");
        assert_eq!(one(EntryKind::Note, "wifi").title, "Wifi password");
    }

    /// The summaries' ids are the ids the field reads take.
    #[test]
    fn the_id_of_a_summary_reads_the_secret_field_of_its_entry() {
        let (vault, _path) = vault_of_many_shapes();
        for (kind, field) in [
            (EntryKind::Credential, SecretField::Password),
            (EntryKind::Payment, SecretField::CardNumber),
            (EntryKind::Payment, SecretField::CardCvv),
            (EntryKind::Note, SecretField::NoteBody),
            (EntryKind::Totp, SecretField::TotpSeed),
        ] {
            for summary in vault.summaries(kind, None) {
                assert!(
                    vault.get_secret_field(&summary.id, field).is_ok(),
                    "{kind:?} {}",
                    summary.title
                );
            }
        }
        for summary in vault.summaries(EntryKind::Totp, None) {
            assert_eq!(vault.get_totp_code(&summary.id).unwrap().value.len(), 6);
        }
    }

    /// An entry whose one-time-password value does not parse is no
    /// one-time-password entry, whatever makes the value unreadable, and
    /// is of the kind its other fields make it.
    #[test]
    fn an_entry_whose_otp_value_does_not_parse_is_of_the_kind_its_other_fields_give() {
        let (vault, _path) = vault_of_many_shapes();
        let titles = |kind| -> Vec<String> {
            vault
                .summaries(kind, Some("broken code"))
                .into_iter()
                .map(|summary| summary.title)
                .collect()
        };
        assert!(titles(EntryKind::Totp).is_empty());
        assert_eq!(titles(EntryKind::Note), ["Broken code, a note"]);
        assert_eq!(
            titles(EntryKind::Credential),
            ["Broken code, a URL", "Broken code, a login"]
        );
        // With a code that parses, a URL alone makes no credential, and a
        // user name makes the entry both.
        let titles_of = |kind, query: &str| -> Vec<String> {
            vault
                .summaries(kind, Some(query))
                .into_iter()
                .map(|summary| summary.title)
                .collect()
        };
        assert!(titles_of(EntryKind::Credential, "code with website").is_empty());
        assert_eq!(
            titles_of(EntryKind::Credential, "login with code"),
            ["Login with code"]
        );
        assert_eq!(titles_of(EntryKind::Totp, "both"), ["Both:bob"]);
    }

    // --- A vault opened for reading ---

    /// A vault with a keyfile and a virtual challenge-response factor,
    /// holding one credential: its path, its keyfile's and the factor.
    fn vault_with_every_factor() -> (String, String, ChallengeFactor) {
        let path = scratch_vault_path();
        let keyfile = format!("{path}.key");
        std::fs::write(&keyfile, b"keyfile content of the read-only tests").unwrap();
        let factor =
            ChallengeFactor::from_secret_hex("0102030405060708090a0b0c0d0e0f1011121314").unwrap();
        let mut vault =
            KeepassVault::new_with_challenge_factor(&path, "pw", Some(&keyfile), Some(&factor))
                .unwrap();
        vault
            .save_one_credential(Credential::new(None, "secret", "kept", "user", None, None))
            .unwrap();
        (path, keyfile, factor)
    }

    fn open_for_reading(path: &str, keyfile: &str, factor: &ChallengeFactor) -> KeepassVault {
        KeepassVault::open_for_reading(
            "pw",
            path,
            Some(keyfile.to_string()),
            Some(factor),
            KdfLimits::default(),
        )
        .ok()
        .expect("the vault opens")
    }

    #[test]
    fn a_vault_opened_for_reading_keeps_nothing_of_its_key_and_reads_as_any_vault() {
        let (path, keyfile, factor) = vault_with_every_factor();
        let vault = open_for_reading(&path, &keyfile, &factor);
        assert!(vault.password.is_empty());
        assert!(vault.keyfile.is_none());
        assert!(vault.challenge_factor.is_none());
        assert!(vault.get_master_password().is_empty());

        let found = vault.summaries(EntryKind::Credential, None);
        assert_eq!(found.len(), 1);
        assert_eq!(
            *vault
                .get_secret_field(&found[0].id, SecretField::Password)
                .unwrap(),
            b"secret".to_vec()
        );
        assert_eq!(vault.grep(Some("kept")).len(), 1);

        // The same open that keeps the key, for comparison.
        let kept = KeepassVault::open_with_challenge_factor(
            "pw",
            &path,
            Some(keyfile.clone()),
            Some(&factor),
        )
        .unwrap();
        assert_eq!(kept.password, "pw");
        assert!(kept.keyfile.is_some());
        assert!(kept.challenge_factor.is_some());
    }

    #[test]
    fn opening_for_reading_needs_the_whole_key_and_holds_the_file_to_the_limits() {
        let (path, keyfile, factor) = vault_with_every_factor();
        let open = |password: &str, keyfile: Option<&str>, factor: Option<&ChallengeFactor>| {
            KeepassVault::open_for_reading(
                password,
                &path,
                keyfile.map(str::to_string),
                factor,
                KdfLimits::default(),
            )
            .map(|_| ())
            .map_err(Error::from)
        };
        assert!(open("pw", Some(&keyfile), Some(&factor)).is_ok());
        assert!(is_key_refusal(
            &open("wrong", Some(&keyfile), Some(&factor)).unwrap_err()
        ));
        assert!(is_key_refusal(
            &open("pw", None, Some(&factor)).unwrap_err()
        ));
        assert!(is_key_refusal(
            &open("pw", Some(&keyfile), None).unwrap_err()
        ));
        let other = ChallengeFactor::from_secret_hex(&"ab".repeat(20)).unwrap();
        assert!(is_key_refusal(
            &open("pw", Some(&keyfile), Some(&other)).unwrap_err()
        ));

        let path = scratch_vault_path();
        vault_file_with_kdf(&path, argon2id(4 * MIB));
        let below = KdfLimits::default().with_argon2_memory(4 * MIB - 1);
        assert!(matches!(
            KeepassVault::open_for_reading("pw", &path, None, None, below),
            Err(OpenError::KdfLimit(_))
        ));
        let at = KdfLimits::default().with_argon2_memory(4 * MIB);
        assert!(KeepassVault::open_for_reading("pw", &path, None, None, at).is_ok());
    }

    #[test]
    fn a_vault_opened_for_reading_refuses_every_write_and_stays_as_it_was() {
        let (path, keyfile, factor) = vault_with_every_factor();
        let mut vault = open_for_reading(&path, &keyfile, &factor);
        let id = vault.summaries(EntryKind::Credential, None)[0].id;
        let file_before = std::fs::read(&path).unwrap();
        let folder = || -> Vec<_> {
            let mut names: Vec<_> = std::fs::read_dir(Path::new(&path).parent().unwrap())
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        let folder_before = folder();
        let refused = |result: Result<(), Error>, what: &str| {
            assert_eq!(result.unwrap_err().message, OPENED_FOR_READING, "{what}");
        };

        refused(
            vault.save_one_credential(Credential::new(None, "p", "new", "u", None, None)),
            "save",
        );
        refused(
            vault
                .save_credentials(&vec![Credential::new(None, "p", "new", "u", None, None)])
                .map(|_| ()),
            "save several",
        );
        refused(
            vault.update_credential(Credential::new(Some(&id), "p", "changed", "u", None, None)),
            "update",
        );
        refused(vault.delete_credentials(&id), "delete");
        refused(vault.delete_entries(&[id]).map(|_| ()), "delete entries");
        refused(vault.save_note(&Note::new(None, "t", "b", None)), "note");
        refused(vault.save_totp(&totp_entry("a", "b")), "totp");
        refused(
            vault.change_master_password("other".to_string()),
            "password",
        );
        refused(vault.update_challenge_factor(None), "factor");
        refused(vault.update_challenge_response(None), "factor, legacy");
        refused(KeepassVault::reload(&mut vault), "reload");

        // Nothing changed, in memory or in the file.
        let listed = vault.grep(None);
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].title(), "kept");
        assert_eq!(listed[0].password(), "secret");
        assert!(vault.find_notes().is_empty());
        assert!(vault.find_totp(None).is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), file_before);
        // No temporary file was written next to it either.
        assert_eq!(folder(), folder_before);
    }
}
