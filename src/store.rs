use chrono::{DateTime, Utc};
use csv::{ReaderBuilder, Writer};
use passlane_core::vault::entities::{
    Address, Credential, Error, Expiry, Note, PaymentCard, Totp, parse_tags,
};
use percent_encoding::{AsciiSet, percent_decode_str, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::path::Path;
use std::path::PathBuf;
use uuid::Uuid;

/// `Error` lives in passlane-core, so the orphan rule forbids a `From`
/// impl here; the CSV writers convert explicitly instead.
fn csv_error(e: csv::Error) -> Error {
    Error {
        message: e.to_string(),
    }
}

#[derive(Debug, Serialize, Clone)]
pub struct CSVCredential {
    pub uuid: String,
    pub password: String,
    pub title: String,
    pub url: String,
    pub username: String,
    pub note: String,
    /// Semicolon-separated tags
    pub tags: String,
    pub expires: bool,
    /// RFC 3339 timestamp, empty when the credential does not expire
    pub expiry_time: String,
    /// Custom attributes encoded as "key=value" pairs joined with ";"
    pub custom_attributes: String,
    pub last_modified: String,
}

#[derive(Debug, Serialize, Clone)]
pub struct CSVPaymentCard {
    pub name: String,
    pub name_on_card: String,
    pub number: String,
    pub cvv: String,
    pub expiry: String,
    pub color: String,
    /// The address on one line, as `Street, Zip, City, Country`: kept for
    /// readers of earlier exports. It has no state, and a comma in the
    /// street cannot be told from a separator.
    pub billing_address: String,
    /// The address field by field, which is what an import reads.
    pub billing_street: String,
    pub billing_zip: String,
    pub billing_city: String,
    pub billing_state: String,
    pub billing_country: String,
}

/// A row of a payment-card import: the columns `export -p` writes. Only
/// `name`, `number` and `expiry` are required.
#[derive(Debug, Deserialize)]
struct CsvCardImportRow {
    name: String,
    number: String,
    expiry: String,
    #[serde(default)]
    name_on_card: Option<String>,
    #[serde(default)]
    cvv: Option<String>,
    #[serde(default)]
    color: Option<String>,
    #[serde(default)]
    billing_address: Option<String>,
    #[serde(default)]
    billing_street: Option<String>,
    #[serde(default)]
    billing_zip: Option<String>,
    #[serde(default)]
    billing_city: Option<String>,
    #[serde(default)]
    billing_state: Option<String>,
    #[serde(default)]
    billing_country: Option<String>,
}

impl CsvCardImportRow {
    /// Whether every cell of the row is empty: such a row is skipped. A
    /// row with a value in any column is a card, and is checked as one.
    fn is_empty(&self) -> bool {
        let optional = [
            &self.name_on_card,
            &self.cvv,
            &self.color,
            &self.billing_address,
            &self.billing_street,
            &self.billing_zip,
            &self.billing_city,
            &self.billing_state,
            &self.billing_country,
        ];
        [&self.name, &self.number, &self.expiry]
            .iter()
            .all(|cell| cell.trim().is_empty())
            && optional
                .iter()
                .all(|cell| cell.as_deref().unwrap_or("").trim().is_empty())
    }
}

/// A row of a secure-note import: the columns `export -n` writes.
#[derive(Debug, Deserialize)]
struct CsvNoteImportRow {
    title: String,
    #[serde(alias = "content")]
    note: String,
}

#[derive(Debug, Serialize, Clone)]
pub struct CSVSecureNote {
    pub title: String,
    pub note: String,
}

#[derive(Debug, Serialize, Clone)]
pub struct CSVTotp {
    pub label: String,
    pub issuer: String,
    pub secret: String,
    pub algorithm: String,
    pub period: u64,
    pub digits: u32,
    /// The entry's URL field, empty when it has none
    pub website: String,
}

/// A row of a TOTP import. Only `label` and `secret` are required, so a
/// file with those two columns imports; the rest take the defaults of
/// `add -o` (SHA1, 30 seconds, 6 digits) and no website.
#[derive(Debug, Deserialize)]
struct CsvTotpImportRow {
    label: String,
    secret: String,
    #[serde(default)]
    issuer: Option<String>,
    #[serde(default)]
    algorithm: Option<String>,
    #[serde(default)]
    period: Option<u64>,
    #[serde(default)]
    digits: Option<u32>,
    #[serde(default, alias = "url")]
    website: Option<String>,
}

fn home_dir() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("~"))
}

/// The passlane config directory (~/.passlane), created on first use. Vault
/// locations live in the registry (see vault_registry.rs); this module keeps
/// the low-level file helpers and the CSV import/export.
pub(crate) fn dir_path() -> PathBuf {
    let dir_path = home_dir().join(".passlane");
    if !dir_path.exists() {
        if let Err(e) = create_private_dir(&dir_path) {
            // A concurrent passlane may have created the directory between
            // the exists() check and the create; that race is benign.
            if e.kind() != std::io::ErrorKind::AlreadyExists {
                panic!("Unable to create .passlane dir: {}", e);
            }
        }
    }
    tighten_dir_permissions(&dir_path);
    dir_path
}

/// Create the config directory owner-only. It holds sensitive metadata (the
/// vault registry, the active-vault pointer, per-vault completion caches):
/// other local users must not even see the filenames.
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    tighten_dir_permissions(path);
    Ok(())
}

/// Pre-existing directories get their permissions tightened too, since they
/// are about to receive fresh sensitive content — mirroring what
/// create_private_file does for files. Non-Unix platforms keep the platform
/// default ACLs. Best-effort: a failure warns instead of aborting.
#[cfg(unix)]
pub(crate) fn tighten_dir_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)) {
        eprintln!(
            "Warning: could not restrict permissions on '{}': {}",
            path.display(),
            e
        );
    }
}

#[cfg(not(unix))]
pub(crate) fn tighten_dir_permissions(_path: &Path) {}

#[derive(Debug, Deserialize)]
struct CsvImportRow {
    /// "service" is accepted for exports written by older passlane versions;
    /// Firefox exports only have a "url" column, handled below.
    #[serde(default, alias = "service")]
    title: Option<String>,
    #[serde(default)]
    url: Option<String>,
    username: String,
    password: String,
    #[serde(default, alias = "guid")]
    uuid: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    tags: Option<String>,
    #[serde(default)]
    expires: bool,
    #[serde(default)]
    expiry_time: Option<DateTime<Utc>>,
    #[serde(default)]
    custom_attributes: Option<String>,
    #[serde(default)]
    last_modified: Option<DateTime<Utc>>,
}

/// Characters that would break the "key=value;key=value" CSV encoding of
/// custom attributes; percent-encoded in keys and values on export and
/// decoded on import so attributes containing them roundtrip.
const CSV_ATTRIBUTE_ESCAPE: &AsciiSet = &AsciiSet::EMPTY.add(b';').add(b'=').add(b'%');

fn parse_custom_attributes(encoded: &str) -> Vec<(String, String)> {
    encoded
        .split(';')
        .filter_map(|pair| pair.split_once('='))
        .map(|(key, value)| {
            // Only the key is trimmed: trimming values would irreversibly
            // drop leading/trailing whitespace the user stored.
            (
                percent_decode_str(key.trim())
                    .decode_utf8_lossy()
                    .to_string(),
                percent_decode_str(value).decode_utf8_lossy().to_string(),
            )
        })
        .filter(|(key, _)| !key.is_empty())
        .collect()
}

fn encode_custom_attributes(attributes: &[(String, String)]) -> String {
    attributes
        .iter()
        .map(|(key, value)| {
            format!(
                "{}={}",
                utf8_percent_encode(key, CSV_ATTRIBUTE_ESCAPE),
                utf8_percent_encode(value, CSV_ATTRIBUTE_ESCAPE)
            )
        })
        .collect::<Vec<String>>()
        .join(";")
}

/// Open a file to import. The error names the file: the system's own
/// message ("No such file or directory") does not, and in the REPL the
/// path that was typed is not the path that was opened (`~`, quotes).
fn open_import_file(file_path: &str) -> anyhow::Result<std::fs::File> {
    OpenOptions::new()
        .read(true)
        .open(PathBuf::from(file_path))
        .map_err(|e| anyhow::anyhow!("Could not read '{file_path}': {e}"))
}

/// Create the file of an export, owner-only (see [`create_private_file`]).
/// The error names the file, as for an import.
fn create_export_file(file_path: &str) -> Result<std::fs::File, Error> {
    create_private_file(file_path)
        .map_err(|e| Error::new(&format!("Could not write '{file_path}': {e}")))
}

/// Check that an export can write its file, before the vault is opened
/// and before the owner is asked about the restricted entries: an export
/// that fails at its last step has by then written "approved" lines to
/// the approval log for secrets that went nowhere.
///
/// A file that exists is opened for writing and made owner-only, which
/// are the export's own two steps on it and can each be refused (a file
/// that a group may write is not one this user may chmod). Its content
/// is left as it is: it is truncated only when the export writes it.
/// What exists and is not a regular file (a folder, a FIFO, a device) is
/// refused without being opened.
///
/// A file that does not exist is not created, so an export that ends
/// early leaves nothing behind and nothing of that name is ever removed:
/// the check creates an owner-only file of a name of its own in the same
/// folder, as the export will create its file, and removes it. The error
/// is the one the export itself would give.
///
/// This is a check for the owner's sake, not a reservation: the export
/// opens the file by its name when it writes. What that open refuses (a
/// symbolic link at the path, see [`create_private_file`]) it refuses
/// whatever this check saw.
pub(crate) fn check_export_target(file_path: &str) -> Result<(), Error> {
    let path = Path::new(file_path);
    let refused = |e: std::io::Error| Error::new(&format!("Could not write '{file_path}': {e}"));
    // The path itself, not what a link at it points to: a link whose
    // target is missing is still something at the path.
    if let Ok(metadata) = path.symlink_metadata() {
        // Only a regular file is opened. Opening a FIFO that nobody reads
        // waits for a reader, and this runs before the vault is opened:
        // the command would hang with nothing said. A symbolic link goes
        // on to the open, which refuses it in the export's own words.
        let file_type = metadata.file_type();
        if !file_type.is_file() && !file_type.is_symlink() {
            let what = if file_type.is_dir() {
                "it is a folder, not a file"
            } else {
                "it is not a regular file"
            };
            return Err(Error::new(&format!(
                "Could not write '{file_path}': {what}"
            )));
        }
        return check_existing_export_target(path).map_err(refused);
    }
    check_export_folder(path).map_err(refused)
}

/// Create and remove an owner-only file next to `path`, under a name no
/// other file has: this process's id and the time are part of it, and it
/// is created only if it does not exist. The name has a fixed, short
/// length and nothing of the export's own name in it: a name built from
/// the export's would pass the file system's limit (255 bytes) for an
/// export whose own name is within it.
fn check_export_folder(path: &Path) -> std::io::Result<()> {
    if path.file_name().is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not the name of a file",
        ));
    }
    let folder = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    let probe = folder.join(export_probe_name(std::process::id(), nanos));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    drop(options.open(&probe)?);
    std::fs::remove_file(&probe)
}

/// The name of the file [`check_export_folder`] creates: 40 characters
/// whatever the process id and the time are.
fn export_probe_name(process_id: u32, nanos: u128) -> String {
    // The low 64 bits of the time: they are what differs between two
    // checks, and they keep the name's length fixed.
    format!(".passlane-check-{process_id:08x}{:016x}", nanos as u64)
}

/// What [`create_private_file`] does to a file that exists, without the
/// truncation: a symbolic link is refused here as it is there.
fn check_existing_export_target(path: &Path) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path).map_err(link_refusal)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    drop(file);
    Ok(())
}

pub fn read_from_csv(file_path: &str) -> anyhow::Result<Vec<Credential>> {
    let in_file = open_import_file(file_path)?;
    let mut reader = ReaderBuilder::new().has_headers(true).from_reader(in_file);
    // The csv crate deserializes an empty field into None for Option<String>,
    // so a blank title cell is indistinguishable from a missing column at the
    // value level — check the header row instead.
    let has_title_column = reader
        .headers()?
        .iter()
        .any(|header| matches!(header.trim().to_lowercase().as_str(), "title" | "service"));
    let mut credentials = Vec::new();
    for result in reader.deserialize::<CsvImportRow>() {
        let row = result?;
        // Firefox-style exports have no title column at all; their url is
        // the best available title. A blank title cell also falls back to
        // the url so the credential always gets a displayable title.
        let title = row
            .title
            .clone()
            .filter(|title| !title.is_empty())
            .or_else(|| row.url.clone().filter(|url| !url.is_empty()))
            .unwrap_or_default();
        if title.is_empty() && row.username.is_empty() && row.password.is_empty() {
            continue;
        }
        // When the URL became the title (no title column in the file), don't
        // also store it as the URL: that duplicate remains ambiguous with
        // legacy passlane entries. A title column that is merely empty still
        // counts as present, so its url value is kept as provided.
        let url = if has_title_column {
            row.url.clone()
        } else {
            None
        };
        let parsed_uuid = row
            .uuid
            .as_deref()
            .filter(|s| !s.is_empty())
            .and_then(|s| Uuid::parse_str(s).ok());
        credentials.push(
            Credential::new(
                parsed_uuid.as_ref(),
                &row.password,
                &title,
                &row.username,
                row.note.as_deref(),
                row.last_modified,
            )
            .with_url(url.as_deref())
            .with_tags(&parse_tags(row.tags.as_deref().unwrap_or("")))
            .with_expiry(row.expires, row.expiry_time)
            .with_custom_attributes(&parse_custom_attributes(
                row.custom_attributes.as_deref().unwrap_or(""),
            )),
        );
    }
    Ok(credentials)
}

const TOTP_ALGORITHMS: [&str; 3] = ["SHA1", "SHA256", "SHA512"];

/// Read TOTP entries from a CSV file with the columns `label` and
/// `secret`, and optionally `issuer`, `algorithm`, `period`, `digits` and
/// `website` (`url` is accepted for it). Every row must give working
/// codes. A row that gives none ends the import with an error that names
/// its row number, and nothing is returned: a file is imported whole or
/// not at all.
pub fn read_totp_from_csv(file_path: &str) -> anyhow::Result<Vec<Totp>> {
    let in_file = open_import_file(file_path)?;
    let mut reader = ReaderBuilder::new().has_headers(true).from_reader(in_file);
    let mut totps = Vec::new();
    for (index, result) in reader.deserialize::<CsvTotpImportRow>().enumerate() {
        // Row 1 is the header.
        let row_number = index + 2;
        let row = result.map_err(|e| anyhow::anyhow!("row {row_number}: {e}"))?;
        let label = row.label.trim();
        // Base32 as authenticator apps show it: spaces between groups and
        // either case.
        let secret: String = row
            .secret
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_uppercase();
        if label.is_empty() && secret.is_empty() {
            continue;
        }
        let fail = |reason: &str| anyhow::anyhow!("row {row_number} (label '{label}'): {reason}");
        if label.is_empty() {
            return Err(fail("the label is empty"));
        }
        if secret.is_empty() {
            return Err(fail("the secret is empty"));
        }
        let algorithm = row
            .algorithm
            .as_deref()
            .map(str::trim)
            .filter(|algorithm| !algorithm.is_empty())
            .unwrap_or("SHA1")
            .to_uppercase();
        if !TOTP_ALGORITHMS.contains(&algorithm.as_str()) {
            return Err(fail(&format!(
                "the algorithm '{algorithm}' is not one of SHA1, SHA256 and SHA512"
            )));
        }
        // The rule of the prompts of `add -o` and `edit -o`.
        let period =
            Totp::checked_period(row.period.unwrap_or(30)).map_err(|e| fail(&e.to_string()))?;
        let digits =
            Totp::checked_digits(row.digits.unwrap_or(6)).map_err(|e| fail(&e.to_string()))?;
        let issuer = row.issuer.as_deref().unwrap_or("").trim();
        let totp = Totp::new(
            None,
            &crate::ui::input::format_totp_url(label, &secret, issuer, period, &algorithm, digits),
            label,
            issuer,
            &secret,
            &algorithm,
            period,
            digits,
            None,
        )
        .with_website(row.website.as_deref());
        // The vault lists an entry only when its otpauth URL gives codes;
        // one that does not would be saved and never seen again.
        if let Err(e) = totp.get_code() {
            return Err(fail(&format!("no code can be generated ({})", e.message)));
        }
        totps.push(totp);
    }
    Ok(totps)
}

/// The billing address of an imported card. The columns that carry it
/// field by field win; a file that has only the one-line `billing_address`
/// of an earlier export is read as `Street, Zip, City, Country`, where the
/// last three commas separate and any others belong to the street.
fn imported_address(row: &CsvCardImportRow) -> Result<Option<Address>, String> {
    let field = |value: &Option<String>| value.as_deref().unwrap_or("").to_string();
    let (street, zip, city, state, country) = (
        field(&row.billing_street),
        field(&row.billing_zip),
        field(&row.billing_city),
        field(&row.billing_state),
        field(&row.billing_country),
    );
    if [&street, &zip, &city, &state, &country]
        .iter()
        .any(|part| !part.is_empty())
    {
        let state = (!state.is_empty()).then_some(state.as_str());
        return Ok(Some(Address::new(
            None, &street, &city, &country, state, &zip,
        )));
    }
    let line = field(&row.billing_address);
    if line.trim().is_empty() {
        return Ok(None);
    }
    // From the right: country, city, zip, and the street is what is left.
    let parts: Vec<&str> = line.rsplitn(4, ',').map(str::trim).collect();
    match parts[..] {
        [country, city, zip, street] => {
            Ok(Some(Address::new(None, street, city, country, None, zip)))
        }
        _ => Err(format!(
            "the billing address '{line}' is not 'Street, Zip, City, Country'"
        )),
    }
}

/// Read payment cards from a CSV file with the columns `export -p` writes:
/// `name`, `number` and `expiry` (`MM/YYYY`), and optionally
/// `name_on_card`, `cvv`, `color` and the billing address (`billing_street`,
/// `billing_zip`, `billing_city`, `billing_state`, `billing_country`, or
/// the one-line `billing_address` of an earlier export). Every row must be
/// a card the vault lists: one without a number or without an expiry it
/// can read would be saved and never shown as a card. The month is 1 to
/// 12 and the year has four digits (`Expiry::entered`, the rule of the
/// `add -p` prompts). Such a row ends the
/// import with an error that names its row number, and nothing is
/// returned: a file is imported whole or not at all.
pub fn read_payment_cards_from_csv(file_path: &str) -> anyhow::Result<Vec<PaymentCard>> {
    let in_file = open_import_file(file_path)?;
    let mut reader = ReaderBuilder::new().has_headers(true).from_reader(in_file);
    let mut cards = Vec::new();
    for (index, result) in reader.deserialize::<CsvCardImportRow>().enumerate() {
        // Row 1 is the header.
        let row_number = index + 2;
        let row = result.map_err(|e| anyhow::anyhow!("row {row_number}: {e}"))?;
        if row.is_empty() {
            continue;
        }
        let fail =
            |reason: &str| anyhow::anyhow!("row {row_number} (card '{}'): {reason}", row.name);
        // The vault reads any two numbers as an expiry; a month that is
        // no month or a year of two digits is a mistake in the file, and
        // is refused here by the rule of the `add -p` prompts.
        let expiry = Expiry::entered(&row.expiry).map_err(|_| {
            fail(&format!(
                "the expiry '{}' is not MM/YYYY",
                row.expiry.trim()
            ))
        })?;
        let address = imported_address(&row).map_err(|reason| fail(&reason))?;
        let card = PaymentCard::new(
            None,
            &row.name,
            row.name_on_card.as_deref().unwrap_or(""),
            &row.number,
            row.cvv.as_deref().unwrap_or(""),
            expiry,
            row.color.as_deref().filter(|color| !color.is_empty()),
            address.as_ref(),
            None,
        );
        // Checked on the card, which holds the number as it is stored.
        if card.number().trim().is_empty() {
            return Err(fail("the number is empty"));
        }
        cards.push(card);
    }
    Ok(cards)
}

/// Read secure notes from a CSV file with the columns `export -n` writes:
/// `title` and `note` (`content` is accepted for it). Every row must be a
/// note the vault lists, and it lists an entry as a note only when it has
/// content: a row without any ends the import with an error that names
/// its row number, and nothing is returned.
pub fn read_notes_from_csv(file_path: &str) -> anyhow::Result<Vec<Note>> {
    let in_file = open_import_file(file_path)?;
    let mut reader = ReaderBuilder::new().has_headers(true).from_reader(in_file);
    let mut notes = Vec::new();
    for (index, result) in reader.deserialize::<CsvNoteImportRow>().enumerate() {
        // Row 1 is the header.
        let row_number = index + 2;
        let row = result.map_err(|e| anyhow::anyhow!("row {row_number}: {e}"))?;
        if row.title.trim().is_empty() && row.note.is_empty() {
            continue;
        }
        let note = Note::new(None, &row.title, &row.note, None);
        // Checked on the note, which holds the content as it is stored.
        if note.content().is_empty() {
            return Err(anyhow::anyhow!(
                "row {row_number} (note '{}'): the note is empty",
                row.title
            ));
        }
        notes.push(note);
    }
    Ok(notes)
}

/// Create (or truncate) a file that will hold sensitive data. On Unix the file
/// is restricted to owner-only access (0o600), and existing files get their
/// permissions tightened too, since they are about to receive fresh sensitive
/// content. On other platforms the platform default ACLs apply.
///
/// On Unix a symbolic link at the path is refused, in the open itself
/// (`O_NOFOLLOW`): the file that is written is the one that was named,
/// never one a link points to, whenever the link was put there. An
/// existing regular file is overwritten. Links in the folders of the path
/// are followed, and on Windows the open is the platform's own and
/// follows a link.
pub(crate) fn create_private_file(path: impl AsRef<Path>) -> std::io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(&path).map_err(link_refusal)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// The error of an open that `O_NOFOLLOW` refused, in words: the system's
/// own ("Too many levels of symbolic links") does not say what is wrong.
#[cfg(unix)]
fn link_refusal(error: std::io::Error) -> std::io::Error {
    if error.raw_os_error() == Some(libc::ELOOP) {
        std::io::Error::new(
            error.kind(),
            "it is a symbolic link, and a file is not written through a link",
        )
    } else {
        error
    }
}

#[cfg(not(unix))]
fn link_refusal(error: std::io::Error) -> std::io::Error {
    error
}

pub(crate) fn write_credentials_to_csv(
    file_path: &str,
    creds: &Vec<Credential>,
) -> Result<i64, Error> {
    let mut wtr = Writer::from_writer(create_export_file(file_path)?);
    for cred in creds {
        wtr.serialize(CSVCredential {
            uuid: cred.uuid().to_string(),
            password: cred.password().to_string(),
            title: cred.title().to_string(),
            url: cred.url().unwrap_or("").to_string(),
            username: cred.username().to_string(),
            note: cred.note().unwrap_or("").to_string(),
            tags: cred.tags().join(";"),
            expires: cred.expires(),
            expiry_time: cred
                .expiry_time()
                .map(|dt| dt.to_rfc3339())
                .unwrap_or_default(),
            custom_attributes: encode_custom_attributes(cred.custom_attributes()),
            last_modified: cred.last_modified().to_rfc3339(),
        })
        .map_err(csv_error)?;
    }
    wtr.flush()?;
    Ok(creds.len() as i64)
}

/// One field of a card's billing address, empty when it has no address.
fn address_part(card: &PaymentCard, part: impl Fn(&Address) -> &str) -> String {
    card.billing_address().map_or("", part).to_string()
}

pub(crate) fn write_payment_cards_to_csv(
    file_path: &str,
    cards: &Vec<PaymentCard>,
) -> Result<i64, Error> {
    let mut wtr = Writer::from_writer(create_export_file(file_path)?);
    for card in cards {
        wtr.serialize(CSVPaymentCard {
            name: String::from(card.name()),
            name_on_card: String::from(card.name_on_card()),
            number: String::from(card.number()),
            cvv: String::from(card.cvv()),
            expiry: format!("{}", card.expiry()),
            color: match card.color() {
                Some(color) => String::from(color),
                None => String::from(""),
            },
            billing_address: match card.billing_address() {
                Some(address) => format!("{}", address),
                None => String::from(""),
            },
            billing_street: address_part(card, |a| a.street()),
            billing_zip: address_part(card, |a| a.zip()),
            billing_city: address_part(card, |a| a.city()),
            billing_state: address_part(card, |a| a.state().map_or("", String::as_str)),
            billing_country: address_part(card, |a| a.country()),
        })
        .map_err(csv_error)?;
    }
    wtr.flush()?;
    Ok(cards.len() as i64)
}

pub(crate) fn write_totps_to_csv(file_path: &str, totps: &[Totp]) -> Result<i64, Error> {
    let mut wtr = Writer::from_writer(create_export_file(file_path)?);
    for totp in totps {
        wtr.serialize(CSVTotp {
            label: totp.label().to_string(),
            issuer: totp.issuer().to_string(),
            secret: totp.secret().to_string(),
            algorithm: totp.algorithm().to_string(),
            period: totp.period(),
            digits: totp.digits(),
            // The stored field only: a website read from the issuer or the
            // label is in those columns already.
            website: totp.stored_website().unwrap_or("").to_string(),
        })
        .map_err(csv_error)?;
    }
    wtr.flush()?;
    Ok(totps.len() as i64)
}

pub(crate) fn write_secure_notes_to_csv(file_path: &str, notes: &Vec<Note>) -> Result<i64, Error> {
    let mut wtr = Writer::from_writer(create_export_file(file_path)?);
    for note in notes {
        wtr.serialize(CSVSecureNote {
            title: note.title().to_string(),
            note: note.content().to_string(),
        })
        .map_err(csv_error)?;
    }
    wtr.flush()?;
    Ok(notes.len() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use passlane_core::vault::entities::Credential;
    use tempfile::NamedTempFile;

    #[cfg(unix)]
    #[test]
    fn test_csv_export_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let cred = Credential::new(None, "pass123", "google.com", "user@gmail.com", None, None);
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        // Pre-existing file with loose permissions must be tightened on export
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_credentials_to_csv(&path, &vec![cred]).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn test_create_private_file_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret.csv");
        create_private_file(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn test_config_dir_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("passlane-home");
        // A pre-existing directory with loose permissions gets tightened...
        std::fs::create_dir(&config).unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o755)).unwrap();
        tighten_dir_permissions(&config);
        let mode = std::fs::metadata(&config).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        // ...and a fresh one is created owner-only from the start.
        let fresh = dir.path().join("passlane-home2");
        create_private_dir(&fresh).unwrap();
        let mode = std::fs::metadata(&fresh).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[test]
    fn test_csv_export_includes_note() {
        let cred = Credential::new(
            None,
            "pass123",
            "google.com",
            "user@gmail.com",
            Some("work account"),
            None,
        );
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        write_credentials_to_csv(&path, &vec![cred]).unwrap();
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(
            content.contains("work account"),
            "CSV should contain the note value"
        );
        assert!(content.contains("note"), "CSV header should contain 'note'");
    }

    #[test]
    fn test_csv_roundtrip_without_note() {
        let cred = Credential::new(None, "pass123", "google.com", "user@gmail.com", None, None);
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        write_credentials_to_csv(&path, &vec![cred]).unwrap();
        let imported = read_from_csv(&path).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].note(), None);
        assert_eq!(imported[0].title(), "google.com");
        assert_eq!(imported[0].url(), None);
    }

    #[test]
    fn test_csv_roundtrip_with_new_fields() {
        let expiry = DateTime::parse_from_rfc3339("2027-01-31T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let cred = Credential::new(None, "pass123", "github.com", "user", Some("note"), None)
            .with_url(Some("https://github.com/login"))
            .with_tags(&["work".to_string(), "dev".to_string()])
            .with_expiry(true, Some(expiry))
            .with_custom_attributes(&[("Recovery code".to_string(), "12345".to_string())]);
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        write_credentials_to_csv(&path, &vec![cred]).unwrap();
        let imported = read_from_csv(&path).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].title(), "github.com");
        assert_eq!(imported[0].url(), Some("https://github.com/login"));
        assert_eq!(imported[0].tags(), ["work".to_string(), "dev".to_string()]);
        assert!(imported[0].expires());
        assert_eq!(imported[0].expiry_time(), Some(expiry));
        assert_eq!(
            imported[0].custom_attributes(),
            &[("Recovery code".to_string(), "12345".to_string())]
        );
    }

    #[test]
    fn test_csv_roundtrip_escapes_custom_attribute_delimiters() {
        let cred = Credential::new(None, "secret", "github.com", "user", None, None)
            .with_custom_attributes(&[(
                "Rate limit=high;strict".to_string(),
                "a=b;c %100".to_string(),
            )]);
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        write_credentials_to_csv(&path, &vec![cred]).unwrap();
        let imported = read_from_csv(&path).unwrap();
        assert_eq!(
            imported[0].custom_attributes(),
            &[(
                "Rate limit=high;strict".to_string(),
                "a=b;c %100".to_string()
            )]
        );
    }

    #[test]
    fn test_csv_import_empty_title_column_keeps_url() {
        // A title column that exists but is blank must not be treated like a
        // Firefox export (which has no title column): the provided url value
        // is kept instead of being folded away, and the blank title still
        // falls back to the url for display.
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        std::fs::write(
            &path,
            "title,url,username,password\n\
             \"\",\"https://example.com\",\"alice\",\"hunter2\"\n",
        )
        .unwrap();
        let imported = read_from_csv(&path).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].title(), "https://example.com");
        assert_eq!(imported[0].url(), Some("https://example.com"));
    }

    #[test]
    fn test_csv_roundtrip_preserves_custom_attribute_whitespace() {
        let cred = Credential::new(None, "secret", "example.com", "user", None, None)
            .with_custom_attributes(&[("key".to_string(), "  padded value  ".to_string())]);
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        write_credentials_to_csv(&path, &vec![cred]).unwrap();
        let imported = read_from_csv(&path).unwrap();
        assert_eq!(
            imported[0].custom_attributes(),
            &[("key".to_string(), "  padded value  ".to_string())]
        );
    }

    #[test]
    fn test_csv_import_legacy_service_column() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        std::fs::write(
            &path,
            "uuid,password,service,username,note,last_modified\n\
             \"00000000-0000-0000-0000-000000000001\",\"pass123\",\"google.com\",\"user\",\"\",\"2024-01-01T00:00:00Z\"\n",
        )
        .unwrap();
        let imported = read_from_csv(&path).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].title(), "google.com");
        assert_eq!(imported[0].url(), None);
        assert!(!imported[0].expires());
        assert!(imported[0].tags().is_empty());
        assert!(imported[0].custom_attributes().is_empty());
    }

    #[test]
    fn test_csv_roundtrip_with_note() {
        let cred = Credential::new(
            None,
            "pass123",
            "google.com",
            "user@gmail.com",
            Some("shared login"),
            None,
        );
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        write_credentials_to_csv(&path, &vec![cred]).unwrap();
        let imported = read_from_csv(&path).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].note(), Some("shared login"));
    }

    #[test]
    fn test_csv_import_firefox_format() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        std::fs::write(
            &path,
            "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\
             \"https://example.com\",\"alice\",\"hunter2\",\"\",\"https://example.com\",\"d3f3c5b2-1234-4abc-9def-0123456789ab\",\"1700000000000\",\"1700000000000\",\"1700000000000\"\n",
        )
        .unwrap();
        let imported = read_from_csv(&path).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].title(), "https://example.com");
        // The URL became the title and is not stored twice: URL == Title is
        // treated as the legacy duplicate on vault reads, so storing both
        // would lose the URL field.
        assert_eq!(imported[0].url(), None);
        assert_eq!(imported[0].username(), "alice");
        assert_eq!(imported[0].password(), "hunter2");
    }

    #[test]
    fn test_csv_import_firefox_non_uuid_guid() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        std::fs::write(
            &path,
            "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\n\
             \"https://example.com\",\"bob\",\"s3cret\",\"\",\"https://example.com\",\"{not-a-real-uuid}\",\"1700000000000\",\"1700000000000\",\"1700000000000\"\n",
        )
        .unwrap();
        let imported = read_from_csv(&path).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].title(), "https://example.com");
        assert_eq!(imported[0].username(), "bob");
        // A fresh uuid should have been generated since the guid was unparseable.
        assert_eq!(imported[0].uuid().get_version_num(), 4);
    }

    fn csv_file(content: &str) -> NamedTempFile {
        let tmp = NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), content).unwrap();
        tmp
    }

    fn totp_fixture(label: &str) -> Totp {
        Totp::new(
            None,
            &crate::ui::input::format_totp_url(
                label,
                "JBSWY3DPEHPK3PXP",
                "GitHub",
                60,
                "SHA256",
                8,
            ),
            label,
            "GitHub",
            "JBSWY3DPEHPK3PXP",
            "SHA256",
            60,
            8,
            None,
        )
    }

    #[test]
    fn test_totp_csv_roundtrip_carries_every_field_and_the_website() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let with_site =
            totp_fixture("GitHub:alice@example.com").with_website(Some("https://github.com/login"));
        let without_site = totp_fixture("Other, Inc:bob");
        let count = write_totps_to_csv(&path, &[with_site.clone(), without_site]).unwrap();
        assert_eq!(count, 2);

        let imported = read_totp_from_csv(&path).unwrap();
        assert_eq!(imported.len(), 2);
        let first = &imported[0];
        assert_eq!(first.label(), "GitHub:alice@example.com");
        assert_eq!(first.issuer(), "GitHub");
        assert_eq!(first.secret(), "JBSWY3DPEHPK3PXP");
        assert_eq!(first.algorithm(), "SHA256");
        assert_eq!(first.period(), 60);
        assert_eq!(first.digits(), 8);
        assert_eq!(first.stored_website(), Some("https://github.com/login"));
        // The same otpauth URL, so the same codes.
        assert_eq!(first.url(), with_site.url());
        assert_eq!(imported[1].label(), "Other, Inc:bob");
        assert_eq!(imported[1].stored_website(), None);
    }

    #[test]
    fn test_totp_csv_export_does_not_store_a_derived_website() {
        // The issuer is a host name, so the summary shows a website, but
        // the entry's URL field is empty and stays empty in the file.
        let totp = Totp::new(
            None,
            "otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&issuer=github.com",
            "alice",
            "github.com",
            "JBSWY3DPEHPK3PXP",
            "SHA1",
            30,
            6,
            None,
        );
        assert_eq!(totp.website().as_deref(), Some("github.com"));
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        write_totps_to_csv(&path, &[totp]).unwrap();
        let imported = read_totp_from_csv(&path).unwrap();
        assert_eq!(imported[0].stored_website(), None);
        assert_eq!(imported[0].website().as_deref(), Some("github.com"));
    }

    #[test]
    fn test_totp_csv_import_without_the_optional_columns() {
        // A file without a website column (and without the other optional
        // ones) imports, with the defaults of `add -o`.
        let tmp = csv_file("label,secret\nGitHub:alice,jbsw y3dp ehpk 3pxp\n,\n");
        let imported = read_totp_from_csv(tmp.path().to_str().unwrap()).unwrap();
        assert_eq!(imported.len(), 1, "the empty row is skipped");
        let totp = &imported[0];
        assert_eq!(totp.label(), "GitHub:alice");
        assert_eq!(totp.issuer(), "");
        assert_eq!(totp.secret(), "JBSWY3DPEHPK3PXP");
        assert_eq!(totp.algorithm(), "SHA1");
        assert_eq!(totp.period(), 30);
        assert_eq!(totp.digits(), 6);
        assert_eq!(totp.stored_website(), None);
        assert_eq!(totp.get_code().unwrap().value.len(), 6);
    }

    #[test]
    fn test_totp_csv_import_accepts_a_url_column_and_empty_optional_cells() {
        let tmp = csv_file(
            "issuer,label,secret,algorithm,period,digits,url\n\
             Shop,Shop:alice,JBSWY3DPEHPK3PXP,,,,shop.example\n\
             Bank,Bank:bob,JBSWY3DPEHPK3PXP,sha512,45,8,\n",
        );
        let imported = read_totp_from_csv(tmp.path().to_str().unwrap()).unwrap();
        assert_eq!(imported.len(), 2);
        assert_eq!(imported[0].stored_website(), Some("shop.example"));
        assert_eq!(imported[0].algorithm(), "SHA1");
        assert_eq!(imported[0].period(), 30);
        assert_eq!(imported[1].stored_website(), None);
        assert_eq!(imported[1].algorithm(), "SHA512");
        assert_eq!(imported[1].period(), 45);
        assert_eq!(imported[1].digits(), 8);
    }

    #[test]
    fn test_totp_csv_import_refuses_a_row_that_gives_no_codes() {
        for (rows, expected) in [
            (
                "ok:a,JBSWY3DPEHPK3PXP,SHA1,30,\nbad:b,,SHA1,30,\n",
                "row 3 (label 'bad:b'): the secret is empty",
            ),
            (
                ",JBSWY3DPEHPK3PXP,SHA1,30,\n",
                "row 2 (label ''): the label is empty",
            ),
            (
                "bad:b,JBSWY3DPEHPK3PXP,MD5,30,\n",
                "the algorithm 'MD5' is not one of",
            ),
            (
                "bad:b,JBSWY3DPEHPK3PXP,SHA1,0,\n",
                "row 2 (label 'bad:b'): A period of 0 seconds gives no code: the period is 1 \
                 second or more. The usual period is 30.",
            ),
            (
                "bad:b,JBSWY3DPEHPK3PXP,SHA1,30,0\n",
                "row 2 (label 'bad:b'): A code cannot have 0 digits: it has 1 to 10. The usual \
                 number is 6.",
            ),
            (
                "bad:b,JBSWY3DPEHPK3PXP,SHA1,30,11\n",
                "row 2 (label 'bad:b'): A code cannot have 11 digits: it has 1 to 10.",
            ),
            (
                "bad:b,not-base32!,SHA1,30,\n",
                "row 2 (label 'bad:b'): no code can be generated",
            ),
            ("bad:b,JBSWY3DPEHPK3PXP,SHA1,soon,\n", "row 2: "),
        ] {
            let tmp = csv_file(&format!("label,secret,algorithm,period,digits\n{rows}"));
            let error = match read_totp_from_csv(tmp.path().to_str().unwrap()) {
                Ok(totps) => panic!("{rows:?} imported {} entries", totps.len()),
                Err(e) => e.to_string(),
            };
            assert!(error.contains(expected), "{rows:?}: {error}");
        }
        // A credentials file is not a TOTP file.
        let tmp = csv_file("username,password,title\nalice,pw,github.com\n");
        assert!(read_totp_from_csv(tmp.path().to_str().unwrap()).is_err());
    }

    fn card_fixture(name: &str, address: Option<&Address>) -> PaymentCard {
        PaymentCard::new(
            None,
            name,
            "Alice Example",
            "4111 1111 1111 1111",
            "123",
            Expiry {
                month: 4,
                year: 2031,
            },
            Some("blue"),
            address,
            None,
        )
    }

    #[test]
    fn test_card_csv_roundtrip_carries_every_field() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        // A comma in the street and a state: what the one-line address
        // cannot carry.
        let address = Address::new(
            None,
            "1 Main St, Apt 2",
            "Springfield",
            "US",
            Some("IL"),
            "62701",
        );
        let plain = PaymentCard::new(
            None,
            "Debit, joint",
            "",
            "5500005555555559",
            "",
            Expiry {
                month: 12,
                year: 2027,
            },
            None,
            None,
            None,
        );
        let count =
            write_payment_cards_to_csv(&path, &vec![card_fixture("Visa", Some(&address)), plain])
                .unwrap();
        assert_eq!(count, 2);
        let header = std::fs::read_to_string(&path).unwrap();
        assert!(
            header.starts_with(
                "name,name_on_card,number,cvv,expiry,color,billing_address,billing_street,\
                 billing_zip,billing_city,billing_state,billing_country\n"
            ),
            "{header}"
        );

        let imported = read_payment_cards_from_csv(&path).unwrap();
        assert_eq!(imported.len(), 2);
        let visa = &imported[0];
        assert_eq!(visa.name(), "Visa");
        assert_eq!(visa.name_on_card(), "Alice Example");
        assert_eq!(visa.number(), "4111 1111 1111 1111");
        assert_eq!(visa.cvv(), "123");
        assert_eq!(visa.expiry_str(), "4/2031");
        assert_eq!(visa.color_str(), "blue");
        let read = visa.billing_address().expect("an address");
        assert_eq!(read.street(), "1 Main St, Apt 2");
        assert_eq!(read.zip(), "62701");
        assert_eq!(read.city(), "Springfield");
        assert_eq!(read.state().map(String::as_str), Some("IL"));
        assert_eq!(read.country(), "US");
        let debit = &imported[1];
        assert_eq!(debit.name(), "Debit, joint");
        assert_eq!(debit.name_on_card(), "");
        assert_eq!(debit.cvv(), "");
        assert_eq!(debit.expiry_str(), "12/2027");
        assert!(debit.color().is_none());
        assert!(debit.billing_address().is_none());
    }

    #[test]
    fn test_card_csv_import_reads_the_one_line_address_of_an_earlier_export() {
        // The file as `export -p` wrote it before the address columns.
        let tmp = csv_file(
            "name,name_on_card,number,cvv,expiry,color,billing_address\n\
             Visa,Alice,4111111111111111,123,04/2031,,\"Katu 3, 00100, Helsinki, Finland\"\n\
             Comma,Alice,4000000000000002,123,4/2031,,\"1 Main St, Apt 2, 62701, Springfield, US\"\n\
             None,Alice,378282246310005,123,4/2031,red,\n\
             ,,,,,,\n",
        );
        let imported = read_payment_cards_from_csv(tmp.path().to_str().unwrap()).unwrap();
        assert_eq!(imported.len(), 3, "the empty row is skipped");
        let address = imported[0].billing_address().unwrap();
        assert_eq!(
            (
                address.street(),
                address.zip(),
                address.city(),
                address.country()
            ),
            ("Katu 3", "00100", "Helsinki", "Finland")
        );
        assert!(address.state().is_none());
        assert_eq!(imported[0].expiry_str(), "4/2031");
        // The last three commas separate; the others are the street's.
        let address = imported[1].billing_address().unwrap();
        assert_eq!(address.street(), "1 Main St, Apt 2");
        assert_eq!(address.zip(), "62701");
        assert!(imported[2].billing_address().is_none());
        assert_eq!(imported[2].color_str(), "red");
    }

    #[test]
    fn test_card_csv_import_needs_only_name_number_and_expiry() {
        let tmp = csv_file("expiry,number,name\n1/2030,378282246310005,Amex\n");
        let imported = read_payment_cards_from_csv(tmp.path().to_str().unwrap()).unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].name(), "Amex");
        assert_eq!(imported[0].number(), "378282246310005");
        assert_eq!(imported[0].name_on_card(), "");
        assert!(imported[0].billing_address().is_none());
    }

    #[test]
    fn test_card_csv_import_refuses_a_row_the_vault_would_not_list() {
        for (rows, expected) in [
            (
                "Good,4111111111111111,4/2031,\nBad,,4/2031,\n",
                "row 3 (card 'Bad'): the number is empty",
            ),
            (
                "Bad,4111111111111111,13/2031,\n",
                "row 2 (card 'Bad'): the expiry '13/2031' is not MM/YYYY",
            ),
            (
                "Bad,4111111111111111,0/2031,\n",
                "row 2 (card 'Bad'): the expiry '0/2031' is not MM/YYYY",
            ),
            // A year is four digits, as at the prompts of `add -p`.
            (
                "Bad,4111111111111111,4/31,\n",
                "row 2 (card 'Bad'): the expiry '4/31' is not MM/YYYY",
            ),
            (
                "Bad,4111111111111111,4/20311,\n",
                "row 2 (card 'Bad'): the expiry '4/20311' is not MM/YYYY",
            ),
            // Only an optional cell has a value: not an empty row.
            (
                ",,,\"Katu 3, 00100, Helsinki, Finland\"\n",
                "row 2 (card ''): the expiry '' is not MM/YYYY",
            ),
            (
                "Bad,4111111111111111,2031-04,\n",
                "row 2 (card 'Bad'): the expiry '2031-04' is not MM/YYYY",
            ),
            (
                "Bad,4111111111111111,,\n",
                "row 2 (card 'Bad'): the expiry '' is not MM/YYYY",
            ),
            (
                "Bad,4111111111111111,4/2031,\"Katu 3, Helsinki\"\n",
                "row 2 (card 'Bad'): the billing address 'Katu 3, Helsinki' is not \
                 'Street, Zip, City, Country'",
            ),
        ] {
            let tmp = csv_file(&format!("name,number,expiry,billing_address\n{rows}"));
            let error = match read_payment_cards_from_csv(tmp.path().to_str().unwrap()) {
                Ok(cards) => panic!("{rows:?} imported {} cards", cards.len()),
                Err(e) => e.to_string(),
            };
            assert!(error.contains(expected), "{rows:?}: {error}");
        }
        // A credentials file and a notes file are not card files.
        for other in [
            "username,password,title\nalice,pw,github.com\n",
            "title,note\nWifi,1234\n",
        ] {
            let tmp = csv_file(other);
            let error = read_payment_cards_from_csv(tmp.path().to_str().unwrap())
                .err()
                .expect("not a card file")
                .to_string();
            assert!(error.starts_with("row 2: "), "{error}");
        }
    }

    #[test]
    fn test_note_csv_roundtrip_carries_title_and_content() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        let notes = vec![
            Note::new(
                None,
                "Wifi, home",
                "ssid: home\nkey: \"1234\", guests: no\n",
                None,
            ),
            Note::new(None, "Door", "  4711", None),
        ];
        assert_eq!(write_secure_notes_to_csv(&path, &notes).unwrap(), 2);
        let imported = read_notes_from_csv(&path).unwrap();
        assert_eq!(imported.len(), 2);
        for (imported, original) in imported.iter().zip(&notes) {
            assert_eq!(imported.title(), original.title());
            assert_eq!(imported.content(), original.content());
        }
    }

    #[test]
    fn test_note_csv_import_accepts_a_content_column_and_refuses_an_empty_note() {
        let tmp = csv_file("content,title\n4711,Door\n,\n");
        let imported = read_notes_from_csv(tmp.path().to_str().unwrap()).unwrap();
        assert_eq!(imported.len(), 1, "the empty row is skipped");
        assert_eq!(imported[0].title(), "Door");
        assert_eq!(imported[0].content(), "4711");

        let tmp = csv_file("title,note\nDoor,4711\nEmpty,\n");
        let error = read_notes_from_csv(tmp.path().to_str().unwrap())
            .err()
            .expect("a note without content")
            .to_string();
        assert_eq!(error, "row 3 (note 'Empty'): the note is empty");
        // A credentials file is not a notes file.
        let tmp = csv_file("username,password,title\nalice,pw,github.com\n");
        let error = read_notes_from_csv(tmp.path().to_str().unwrap())
            .err()
            .expect("not a notes file")
            .to_string();
        assert!(error.starts_with("row 2: "), "{error}");
    }

    #[test]
    fn test_the_export_check_probe_name_has_a_fixed_short_length() {
        let lengths: Vec<usize> = [
            (1, 0),
            (u32::MAX, u128::MAX),
            (4242, 1_767_000_000_123_456_789),
        ]
        .iter()
        .map(|(pid, nanos)| export_probe_name(*pid, *nanos).len())
        .collect();
        assert_eq!(lengths, [40, 40, 40]);
        assert_ne!(export_probe_name(1, 1), export_probe_name(1, 2));
        assert_ne!(export_probe_name(1, 1), export_probe_name(2, 1));
    }

    #[cfg(unix)]
    #[test]
    fn test_export_target_check_accepts_a_file_name_at_the_length_limit() {
        // 255 bytes is the limit of a file name on the file systems
        // passlane runs on; a probe named after the export would pass it.
        let dir = tempfile::tempdir().unwrap();
        let name = format!("{}.csv", "n".repeat(251));
        assert_eq!(name.len(), 255);
        let path = dir.path().join(&name);
        // Where the scratch folder's file system has a shorter limit,
        // there is no such export to check.
        if std::fs::write(&path, "").is_err() {
            return;
        }
        std::fs::remove_file(&path).unwrap();
        check_export_target(path.to_str().unwrap()).unwrap();
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        write_totps_to_csv(path.to_str().unwrap(), &[]).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn test_export_target_check_refuses_a_fifo_without_opening_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pipe.csv");
        let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let path = path.to_str().unwrap().to_string();

        // Opening a FIFO for writing waits for a reader, and there is
        // none: a check that opened it would never come back.
        let (sender, receiver) = std::sync::mpsc::channel();
        let checked = path.clone();
        std::thread::spawn(move || {
            let _ = sender.send(check_export_target(&checked));
        });
        let error = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the check opened the FIFO and waits for a reader")
            .unwrap_err();
        assert_eq!(
            error.message,
            format!("Could not write '{path}': it is not a regular file")
        );
    }

    #[test]
    fn test_an_import_file_that_cannot_be_opened_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("no-such-file.csv");
        let missing = missing.to_str().unwrap();
        let expected = format!("Could not read '{missing}': ");
        let error = read_totp_from_csv(missing)
            .err()
            .expect("no file")
            .to_string();
        assert!(error.starts_with(&expected), "{error}");
        let error = read_from_csv(missing).err().expect("no file").to_string();
        assert!(error.starts_with(&expected), "{error}");
        let error = read_payment_cards_from_csv(missing)
            .err()
            .expect("no file")
            .to_string();
        assert!(error.starts_with(&expected), "{error}");
        let error = read_notes_from_csv(missing)
            .err()
            .expect("no file")
            .to_string();
        assert!(error.starts_with(&expected), "{error}");
    }

    #[test]
    fn test_an_export_file_that_cannot_be_written_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("no-such-folder").join("out.csv");
        let path = path.to_str().unwrap();
        let expected = format!("Could not write '{path}': ");
        let error = write_totps_to_csv(path, &[]).unwrap_err();
        assert!(error.message.starts_with(&expected), "{}", error.message);
        let error = write_credentials_to_csv(path, &vec![]).unwrap_err();
        assert!(error.message.starts_with(&expected), "{}", error.message);
    }

    #[test]
    fn test_export_target_check_refuses_a_missing_folder_and_a_folder() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("no-such-folder").join("out.csv");
        let path = path.to_str().unwrap();
        let error = check_export_target(path).unwrap_err();
        let expected = format!("Could not write '{path}': ");
        assert!(error.message.starts_with(&expected), "{}", error.message);
        // The same message as the export's own, at its last step.
        assert_eq!(
            error.message,
            write_totps_to_csv(path, &[]).unwrap_err().message
        );
        // A folder is not a file to write.
        let folder = dir.path().to_str().unwrap();
        let error = check_export_target(folder).unwrap_err();
        assert_eq!(
            error.message,
            format!("Could not write '{folder}': it is a folder, not a file")
        );
    }

    #[test]
    fn test_export_target_check_leaves_no_file_and_keeps_an_existing_one() {
        let dir = tempfile::tempdir().unwrap();
        let new = dir.path().join("new.csv");
        check_export_target(new.to_str().unwrap()).unwrap();
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            0,
            "the check left a file behind"
        );
        // A bare file name is a file of the current folder.
        assert!(check_export_folder(Path::new("passlane-178-never-created.csv")).is_ok());
        assert!(!Path::new("passlane-178-never-created.csv").exists());

        // An earlier export is not truncated by the check.
        let old = dir.path().join("old.csv");
        std::fs::write(&old, "kept").unwrap();
        check_export_target(old.to_str().unwrap()).unwrap();
        assert_eq!(std::fs::read_to_string(&old).unwrap(), "kept");
    }

    #[cfg(unix)]
    #[test]
    fn test_export_target_check_makes_an_existing_file_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        // The export's own chmod, done early: where it is refused, the
        // export is refused before anything is asked.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared.csv");
        std::fs::write(&path, "kept").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        check_export_target(path.to_str().unwrap()).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "kept");
    }

    #[cfg(unix)]
    #[test]
    fn test_export_target_check_refuses_a_read_only_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("read-only.csv");
        std::fs::write(&path, "kept").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        // Root writes read-only files: nothing to check then.
        if OpenOptions::new().write(true).open(&path).is_ok() {
            return;
        }
        let error = check_export_target(path.to_str().unwrap()).unwrap_err();
        assert!(error.message.starts_with("Could not write '"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "kept");
    }

    #[cfg(unix)]
    #[test]
    fn test_a_symbolic_link_at_the_export_path_is_refused_and_its_target_not_written() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.txt");
        std::fs::write(&target, "kept").unwrap();
        let link = dir.path().join("out.csv");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let path = link.to_str().unwrap();
        let expected = format!(
            "Could not write '{path}': it is a symbolic link, and a file is not written \
             through a link"
        );

        // The writers, and the check before them.
        let error = write_credentials_to_csv(
            path,
            &vec![Credential::new(None, "secret-pw", "t", "u", None, None)],
        )
        .unwrap_err();
        assert_eq!(error.message, expected);
        assert_eq!(write_totps_to_csv(path, &[]).unwrap_err().message, expected);
        assert_eq!(check_export_target(path).unwrap_err().message, expected);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "kept");
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());

        // A link to a file that does not exist creates nothing there.
        let missing = dir.path().join("missing.txt");
        let dangling = dir.path().join("dangling.csv");
        std::os::unix::fs::symlink(&missing, &dangling).unwrap();
        let path = dangling.to_str().unwrap();
        assert!(check_export_target(path).is_err());
        assert!(write_totps_to_csv(path, &[]).is_err());
        assert!(!missing.exists());

        // A regular file is overwritten, as before.
        let regular = dir.path().join("regular.csv");
        std::fs::write(&regular, "old").unwrap();
        write_totps_to_csv(regular.to_str().unwrap(), &[]).unwrap();
        assert!(!std::fs::read_to_string(&regular).unwrap().contains("old"));
    }
}
