use chrono::{DateTime, Utc};
use keepass_ng::db::TOTP;
use log::debug;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fmt::{Display, Formatter};
use std::num::ParseIntError;
use std::str::FromStr;
use std::time::SystemTimeError;
use uuid::Uuid;

use crate::generator::SPECIAL;
use crate::vault::otp_url::parse_otp_url;

#[derive(Debug)]
pub struct Error {
    pub message: String,
}

/// The name of the KeePass custom attribute that carries the per-entry
/// agent access policy. A standard custom attribute, so it survives
/// round-trips through other KeePass clients (see
/// docs/features/agent-approvals.md).
pub const AGENT_ATTRIBUTE: &str = "agent";

/// Per-entry agent access policy: `agent = never | ask | allow` as a
/// KeePass custom attribute. Governs reveals on the agent-facing paths
/// (stdout output such as `show --out`, `list --json`, TOTP `--once`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AgentPolicy {
    /// Never reveal through agent-facing paths (the default, also for
    /// missing or unrecognized attribute values).
    #[default]
    Never,
    /// Reveal only after an owner approval; until the approval link
    /// transport ships, the owner approves interactively.
    Ask,
    /// Reveal through agent-facing paths without approval.
    Allow,
}

impl AgentPolicy {
    /// Parse the `agent` attribute value. Anything missing or
    /// unrecognized is [`AgentPolicy::Never`]: a typo must never widen
    /// access. Values are matched case-insensitively and trimmed.
    pub fn parse(value: Option<&str>) -> Self {
        match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            Some("ask") => Self::Ask,
            Some("allow") => Self::Allow,
            _ => Self::Never,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Ask => "ask",
            Self::Allow => "allow",
        }
    }
}

impl Error {
    pub fn new(message: &str) -> Self {
        Error {
            message: message.to_string(),
        }
    }
}

impl From<SystemTimeError> for Error {
    fn from(err: SystemTimeError) -> Self {
        Error {
            message: err.to_string(),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Error {
            message: err.to_string(),
        }
    }
}

impl From<anyhow::Error> for Error {
    fn from(err: anyhow::Error) -> Self {
        Error {
            message: err.to_string(),
        }
    }
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", &self.message)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Credential {
    uuid: Uuid,
    password: String,
    #[serde(alias = "service")]
    title: String,
    #[serde(default)]
    url: Option<String>,
    username: String,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    expires: bool,
    #[serde(default)]
    expiry_time: Option<DateTime<Utc>>,
    #[serde(default)]
    custom_attributes: Vec<(String, String)>,
    #[serde(default = "default_last_modified")]
    last_modified: DateTime<Utc>,
}

fn default_last_modified() -> DateTime<Utc> {
    Utc::now()
}

impl Credential {
    pub fn new(
        uuid: Option<&Uuid>,
        password: &str,
        title: &str,
        username: &str,
        note: Option<&str>,
        last_modified: Option<DateTime<Utc>>,
    ) -> Self {
        Credential {
            uuid: uuid.map(|id| id.clone()).unwrap_or_else(|| Uuid::new_v4()),
            password: password.to_string(),
            title: sanitize(title),
            username: sanitize(username),
            url: None,
            note: note.map(|n| sanitize(n)).filter(|n| !n.is_empty()),
            tags: Vec::new(),
            expires: false,
            expiry_time: None,
            custom_attributes: Vec::new(),
            last_modified: last_modified.unwrap_or(Utc::now()),
        }
    }

    pub fn with_url(mut self, url: Option<&str>) -> Self {
        self.url = url.map(sanitize).filter(|u| !u.is_empty());
        self
    }

    pub fn with_tags(mut self, tags: &[String]) -> Self {
        self.tags = tags
            .iter()
            .map(|tag| tag.trim().to_string())
            .filter(|tag| !tag.is_empty())
            .collect();
        self
    }

    pub fn with_expiry(mut self, expires: bool, expiry_time: Option<DateTime<Utc>>) -> Self {
        self.expires = expires;
        self.expiry_time = if expires { expiry_time } else { None };
        self
    }

    pub fn with_custom_attributes(mut self, attributes: &[(String, String)]) -> Self {
        self.custom_attributes = attributes
            .iter()
            .filter(|(key, _)| !key.trim().is_empty())
            .map(|(key, value)| (key.trim().to_string(), value.clone()))
            .collect();
        self
    }

    pub fn uuid(&self) -> &Uuid {
        &self.uuid
    }

    pub fn password(&self) -> &str {
        &self.password
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    pub fn url(&self) -> Option<&str> {
        self.url.as_deref()
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn note(&self) -> Option<&str> {
        self.note.as_deref()
    }

    pub fn tags(&self) -> &[String] {
        &self.tags
    }

    pub fn expires(&self) -> bool {
        self.expires
    }

    pub fn expiry_time(&self) -> Option<DateTime<Utc>> {
        self.expiry_time
    }

    pub fn custom_attributes(&self) -> &[(String, String)] {
        &self.custom_attributes
    }

    /// The entry's agent access policy, read from the `agent` custom
    /// attribute (missing/unrecognized values mean `never`).
    pub fn agent_policy(&self) -> AgentPolicy {
        AgentPolicy::parse(
            self.custom_attributes
                .iter()
                .find(|(key, _)| key == AGENT_ATTRIBUTE)
                .map(|(_, value)| value.as_str()),
        )
    }

    pub fn last_modified(&self) -> &DateTime<Utc> {
        &self.last_modified
    }
}

/// Field names KeePass reserves for its built-in entry fields; custom
/// attributes may not use them (keepass-ng rejects them on write).
pub const RESERVED_CUSTOM_ATTRIBUTE_KEYS: &[&str] = &[
    "Password",
    "BinaryData",
    "otp",
    "Title",
    "URL",
    "UserName",
    "Notes",
    "Additional",
    "BinaryDesc",
];

/// Split free-form tag input. KeePass treats ';', ',' and tab as tag
/// separators, so tags must never contain them.
pub fn parse_tags(input: &str) -> Vec<String> {
    input
        .split([';', ',', '\t'])
        .map(|tag| tag.trim().to_string())
        .filter(|tag| !tag.is_empty())
        .collect()
}

#[derive(Clone, Serialize)]
pub struct PaymentCard {
    id: Uuid,
    name: String,
    name_on_card: String,
    number: String,
    cvv: String,
    expiry: Expiry,
    color: Option<String>,
    billing_address: Option<Address>,
    last_modified: DateTime<Utc>,
    #[serde(skip)]
    agent_policy: AgentPolicy,
}

impl PaymentCard {
    pub fn new(
        id: Option<&Uuid>,
        name: &str,
        name_on_card: &str,
        number: &str,
        cvv: &str,
        expiry: Expiry,
        color: Option<&str>,
        billing_address: Option<&Address>,
        last_modified: Option<DateTime<Utc>>,
    ) -> Self {
        PaymentCard {
            id: id.map(|id| id.clone()).unwrap_or_else(|| Uuid::new_v4()),
            name: sanitize(name),
            name_on_card: sanitize(name_on_card),
            number: sanitize(number),
            cvv: sanitize(cvv),
            expiry,
            color: color.map(sanitize),
            billing_address: billing_address.cloned(),
            last_modified: last_modified.unwrap_or_else(|| Utc::now()),
            agent_policy: AgentPolicy::Never,
        }
    }

    /// Set the agent access policy (read from the KeePass entry's `agent`
    /// attribute by the vault layer).
    pub fn with_agent_policy(mut self, policy: AgentPolicy) -> Self {
        self.agent_policy = policy;
        self
    }

    pub fn agent_policy(&self) -> AgentPolicy {
        self.agent_policy
    }

    pub fn id(&self) -> &Uuid {
        &self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn name_on_card(&self) -> &str {
        &self.name_on_card
    }

    pub fn number(&self) -> &str {
        &self.number
    }

    pub fn cvv(&self) -> &str {
        &self.cvv
    }

    pub fn expiry(&self) -> &Expiry {
        &self.expiry
    }

    pub fn color(&self) -> Option<&String> {
        self.color.as_ref()
    }

    pub fn billing_address(&self) -> Option<&Address> {
        self.billing_address.as_ref()
    }

    pub fn last_modified(&self) -> &DateTime<Utc> {
        &self.last_modified
    }

    pub fn last4(&self) -> String {
        let num = &self.number;
        if num.len() >= 4 {
            format!("•••• {}", &num[num.len() - 4..])
        } else {
            format!("•••• {}", num)
        }
    }
}

#[derive(Clone, Serialize)]
pub struct Totp {
    id: Uuid,
    #[serde(skip_serializing)]
    url: String,
    label: String,
    issuer: String,
    secret: String,
    algorithm: String,
    period: u64,
    digits: u32,
    /// The entry's own URL field: the website the codes are for, as the
    /// user stored it. See [`Totp::website`] for the value a summary shows.
    #[serde(skip_serializing_if = "Option::is_none")]
    website: Option<String>,
    last_modified: DateTime<Utc>,
    #[serde(skip)]
    agent_policy: AgentPolicy,
}

impl Totp {
    pub fn new(
        id: Option<&Uuid>,
        url: &str,
        label: &str,
        issuer: &str,
        secret: &str,
        algorithm: &str,
        period: u64,
        digits: u32,
        last_modified: Option<DateTime<Utc>>,
    ) -> Self {
        Totp {
            id: id.map(|id| id.clone()).unwrap_or_else(|| Uuid::new_v4()),
            url: url.to_string(),
            label: sanitize(label),
            issuer: issuer.to_string(),
            secret: secret.to_string(),
            algorithm: algorithm.to_string(),
            period,
            digits,
            website: None,
            last_modified: last_modified.unwrap_or_else(|| Utc::now()),
            agent_policy: AgentPolicy::Never,
        }
    }

    /// Set the website the codes are for: the entry's URL field. An empty
    /// or all-whitespace value is no website.
    pub fn with_website(mut self, website: Option<&str>) -> Self {
        self.website = stored_website_of(website);
        self
    }

    /// Set the agent access policy (read from the KeePass entry's `agent`
    /// attribute by the vault layer).
    pub fn with_agent_policy(mut self, policy: AgentPolicy) -> Self {
        self.agent_policy = policy;
        self
    }

    pub fn agent_policy(&self) -> AgentPolicy {
        self.agent_policy
    }

    pub fn id(&self) -> &Uuid {
        &self.id
    }

    /// The `otpauth://` URL the codes are computed from. It carries the
    /// seed; the website is [`Totp::website`].
    pub fn url(&self) -> &str {
        &self.url
    }

    /// The website as it is stored in the entry's URL field, `None` when
    /// that field is empty. This is what an edit or an export starts from;
    /// a summary shows [`Totp::website`].
    pub fn stored_website(&self) -> Option<&str> {
        self.website.as_deref()
    }

    /// The website this entry's codes are for, as a summary carries it:
    /// the entry's URL field when it is set, else the issuer when the
    /// issuer is a host name (`github.com`), else the part of the label
    /// before its first `:` when that is one (`github.com:alice`). A host
    /// name found this way is returned in lower case. An issuer such as
    /// `GitHub` is a name and no host, and the domain of an account's email
    /// address (`alice@gmail.com`) is not the site the code is for: neither
    /// gives a website.
    pub fn website(&self) -> Option<String> {
        website_of(self.website.as_deref(), &self.issuer, &self.label)
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn secret(&self) -> &str {
        &self.secret
    }

    pub fn algorithm(&self) -> &str {
        &self.algorithm
    }

    pub fn period(&self) -> u64 {
        self.period
    }

    pub fn digits(&self) -> u32 {
        self.digits
    }

    pub fn last_modified(&self) -> &DateTime<Utc> {
        &self.last_modified
    }
}

/// [`Totp::website`] from the parts it is made of: the stored website,
/// the issuer and the label, as a `Totp` holds them.
pub(crate) fn website_of(stored: Option<&str>, issuer: &str, label: &str) -> Option<String> {
    if let Some(website) = stored {
        return Some(website.to_string());
    }
    host_name(issuer).or_else(|| {
        label
            .split_once(':')
            .and_then(|(issuer, _account)| host_name(issuer))
    })
}

/// The website as a `Totp` stores it ([`Totp::with_website`]): an empty or
/// all-whitespace value is none.
pub(crate) fn stored_website_of(website: Option<&str>) -> Option<String> {
    website
        .map(sanitize)
        .map(|website| website.trim().to_string())
        .filter(|website| !website.is_empty())
}

/// `value` in lower case when it is a host name and nothing else: two or
/// more dot-separated labels of ASCII letters, digits and inner hyphens,
/// the last one (the top-level domain) at least two letters with no digit,
/// so neither an IP address, a version number nor a name such as `GitHub`
/// or `Acme Inc.` passes.
fn host_name(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() || value.len() > 253 {
        return None;
    }
    let labels: Vec<&str> = value.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    let is_label = |label: &&str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    if !labels.iter().all(is_label) {
        return None;
    }
    let top_level = labels[labels.len() - 1];
    if top_level.len() < 2 || !top_level.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    Some(value.to_ascii_lowercase())
}

impl Display for Totp {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "label: {}, issuer: {}, algo: {}, digits: {}",
            self.label, self.issuer, self.algorithm, self.digits
        )
    }
}

pub struct TotpCode {
    pub value: String,
    /// The code of the window that follows the current one: what a UI
    /// pre-renders so the countdown ring can roll straight into it
    /// (passlane#44).
    pub next_value: String,
    pub valid_for_seconds: u64,
}

/// One secret field of an entry, named for a field-at-a-time read: the
/// fetch API behind the read-only FFI surface (passlane#44), where a
/// secret crosses the boundary alone — never inside a list of entities.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretField {
    /// A credential's password.
    Password,
    /// A TOTP entry's seed, as its base32 text from the `otpauth://` URL.
    TotpSeed,
    /// A secure note's body.
    NoteBody,
    /// A payment card's number.
    CardNumber,
    /// A payment card's verification code.
    CardCvv,
}

impl SecretField {
    /// The entry kind this field belongs to, as named in error messages.
    pub fn item_name(&self) -> &'static str {
        match self {
            SecretField::Password => "credential",
            SecretField::TotpSeed => "TOTP entry",
            SecretField::NoteBody => "note",
            SecretField::CardNumber | SecretField::CardCvv => "payment card",
        }
    }
}

impl Totp {
    pub fn get_code(&self) -> Result<TotpCode, Error> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
        self.get_code_at(now.as_secs())
    }

    /// [`Self::get_code`] for a fixed unix timestamp, so the window
    /// arithmetic is deterministically testable. Both codes are computed
    /// from one timestamp: taking `now` twice could straddle a window
    /// boundary and report the window that just began as the next one.
    fn get_code_at(&self, now_secs: u64) -> Result<TotpCode, Error> {
        let totp = parse_otp_url(&self.url)
            .map_err(|e| Error::new(&format!("Failed to parse totp url: {:?}", e)))?;
        debug!("Getting code for totp: {}", totp.label);
        codes_at(&totp, now_secs)
    }
}

/// The current and next window's codes for an already-parsed TOTP.
/// Shared by the entity's [`Totp::get_code`] and the vault's by-id code
/// read (`KeepassVault::get_totp_code`, passlane#44), so both compute the
/// pair the same way. `valid_for` is the distance to the next window
/// boundary, so evaluating there yields the next window's code.
///
/// An `otpauth://` URL can carry a period and a digit count that give no
/// code: the time is divided by the period, and a code is the last digits
/// of a 31-bit number, so it has at most ten. Those are errors that name
/// the value. They are checked here, where a code is computed, and not
/// where the URL is parsed: the parse also decides whether an entry is a
/// one-time-password entry at all, and such an entry stays one, so that
/// it is listed and can be corrected.
pub(crate) fn codes_at(totp: &TOTP, now_secs: u64) -> Result<TotpCode, Error> {
    if !period_gives_codes(totp.period) {
        return Err(Error::new(
            "This entry's otpauth URL has a period of 0 seconds, and no code can be computed \
             for that. The usual period is 30 seconds.",
        ));
    }
    if !digits_give_codes(totp.digits) {
        return Err(Error::new(&format!(
            "This entry's otpauth URL asks for codes of {} digits, and a code has \
             {MIN_CODE_DIGITS} to {MAX_CODE_DIGITS}. The usual number is 6.",
            totp.digits
        )));
    }
    let current = totp.value_at(now_secs);
    // A period this long has no next window within the range of the clock.
    let next_at = now_secs.saturating_add(current.valid_for.as_secs());
    let next = totp.value_at(next_at);
    Ok(TotpCode {
        value: current.code,
        next_value: next.code,
        valid_for_seconds: current.valid_for.as_secs(),
    })
}

/// The digit counts a code can have. The algorithm takes the last digits
/// of a 31-bit number (RFC 4226, section 5.3), which has ten.
const MIN_CODE_DIGITS: u32 = 1;
const MAX_CODE_DIGITS: u32 = 10;

/// The one rule for a period: the time is divided by it, so it is not 0.
fn period_gives_codes(period: u64) -> bool {
    period > 0
}

/// The one rule for a digit count.
fn digits_give_codes(digits: u32) -> bool {
    (MIN_CODE_DIGITS..=MAX_CODE_DIGITS).contains(&digits)
}

/// Why a period or a digit count that somebody enters for a
/// one-time-password entry is refused. The messages name the value and
/// what is allowed; they are the lines the prompts of `add -o` and
/// `edit -o` show under a refused answer, and the reason the CSV import
/// gives for a refused row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TotpEntryError {
    /// The period is no whole number of seconds; the answer as entered.
    PeriodFormat(String),
    /// A period of 0 seconds.
    PeriodZero,
    /// The digit count is no whole number; the answer as entered.
    DigitsFormat(String),
    /// A digit count outside the range a code can have.
    DigitsRange(u32),
    /// The algorithm is none of [`Totp::ALGORITHMS`]; the answer as entered.
    Algorithm(String),
}

impl fmt::Display for TotpEntryError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            TotpEntryError::PeriodFormat(answer) => write!(
                f,
                "'{answer}' is not a period: it is a whole number of seconds, 1 or more. \
                 The usual period is 30."
            ),
            TotpEntryError::PeriodZero => f.write_str(
                "A period of 0 seconds gives no code: the period is 1 second or more. \
                 The usual period is 30.",
            ),
            TotpEntryError::DigitsFormat(answer) => write!(
                f,
                "'{answer}' is not a number of digits: a code has {MIN_CODE_DIGITS} to \
                 {MAX_CODE_DIGITS} digits. The usual number is 6."
            ),
            TotpEntryError::Algorithm(answer) => write!(
                f,
                "'{answer}' is not one of the algorithms SHA1, SHA256 and SHA512. \
                 The usual one is SHA1."
            ),
            TotpEntryError::DigitsRange(digits) => write!(
                f,
                "A code cannot have {digits} digits: it has {MIN_CODE_DIGITS} to \
                 {MAX_CODE_DIGITS}. The usual number is 6."
            ),
        }
    }
}

impl std::error::Error for TotpEntryError {}

impl Totp {
    /// The format of a period, as the help line of a prompt.
    pub const PERIOD_FORMAT: &'static str = "Seconds, 1 or more. The usual period is 30";
    /// The format of a digit count, as the help line of a prompt.
    pub const DIGITS_FORMAT: &'static str = "A number from 1 to 10. The usual number is 6";

    /// The format of an algorithm, as the help line of a prompt.
    pub const ALGORITHM_FORMAT: &'static str = "SHA1, SHA256 or SHA512. The usual one is SHA1";
    /// The algorithms a code can be computed with, as an `otpauth://` URL
    /// names them.
    pub const ALGORITHMS: [&'static str; 3] = ["SHA1", "SHA256", "SHA512"];

    /// The algorithm of a new or edited entry: one of
    /// [`Self::ALGORITHMS`], in either case, returned as the URL names it
    /// (`sha256` is `SHA256`). Spaces around the answer are ignored. This
    /// is the one rule for an algorithm that is being entered, by the
    /// prompts of `add -o` and `edit -o` and by the rows of a CSV import.
    pub fn entered_algorithm(answer: &str) -> Result<String, TotpEntryError> {
        let answer = answer.trim();
        let algorithm = answer.to_ascii_uppercase();
        if Self::ALGORITHMS.contains(&algorithm.as_str()) {
            Ok(algorithm)
        } else {
            Err(TotpEntryError::Algorithm(answer.to_string()))
        }
    }

    /// The period of a new or edited entry: 1 second or more. This is the
    /// one rule for a period that is being entered, by the prompts of
    /// `add -o` and `edit -o` (through [`Self::entered_period`]) and by
    /// the rows of a CSV import. It is the rule of the code computation:
    /// a period it takes gives codes.
    pub fn checked_period(period: u64) -> Result<u64, TotpEntryError> {
        if period_gives_codes(period) {
            Ok(period)
        } else {
            Err(TotpEntryError::PeriodZero)
        }
    }

    /// The digit count of a new or edited entry: 1 to 10. The one rule
    /// for a digit count that is being entered, as
    /// [`Self::checked_period`] is for a period.
    pub fn checked_digits(digits: u32) -> Result<u32, TotpEntryError> {
        if digits_give_codes(digits) {
            Ok(digits)
        } else {
            Err(TotpEntryError::DigitsRange(digits))
        }
    }

    /// A period as it is typed at a prompt: ASCII digits that give a
    /// number [`Self::checked_period`] takes. Spaces around the answer
    /// are ignored.
    pub fn entered_period(answer: &str) -> Result<u64, TotpEntryError> {
        let answer = answer.trim();
        let format = || TotpEntryError::PeriodFormat(answer.to_string());
        if answer.is_empty() || !answer.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format());
        }
        Self::checked_period(answer.parse::<u64>().map_err(|_| format())?)
    }

    /// A digit count as it is typed at a prompt: ASCII digits that give
    /// a number [`Self::checked_digits`] takes. Spaces around the answer
    /// are ignored.
    pub fn entered_digits(answer: &str) -> Result<u32, TotpEntryError> {
        let answer = answer.trim();
        let format = || TotpEntryError::DigitsFormat(answer.to_string());
        if answer.is_empty() || !answer.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format());
        }
        Self::checked_digits(answer.parse::<u32>().map_err(|_| format())?)
    }
}

impl PaymentCard {
    pub fn color_str(&self) -> String {
        if let Some(color) = &self.color {
            color.clone()
        } else {
            "".to_string()
        }
    }
    pub fn expiry_str(&self) -> String {
        self.expiry.to_string()
    }
}

#[derive(Clone, Serialize)]
pub struct Expiry {
    pub month: u32,
    pub year: u32,
}

impl Display for Expiry {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.month, self.year)
    }
}

/// Why an expiry that somebody enters is refused. The messages are the
/// lines the prompts show under a refused answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiryEntryError {
    /// Not two parts with one `/` between them.
    Format,
    /// The month is not a number from 1 to 12.
    Month,
    /// The year is not four digits.
    Year,
}

impl fmt::Display for ExpiryEntryError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ExpiryEntryError::Format => "The expiry is MM/YYYY, such as 04/2030.",
            ExpiryEntryError::Month => "The month is a number from 1 to 12.",
            ExpiryEntryError::Year => "The year has four digits, such as 2030.",
        })
    }
}

impl std::error::Error for ExpiryEntryError {}

impl Expiry {
    /// The format of a month, as the help line of a prompt.
    pub const MONTH_FORMAT: &'static str = "A number from 1 to 12";
    /// The format of a year, as the help line of a prompt.
    pub const YEAR_FORMAT: &'static str = "Four digits, such as 2030";

    /// The month of an expiry that is being entered: one or two digits
    /// that give a number from 1 to 12 (`4` and `04` are both April).
    /// Spaces around the answer are ignored.
    pub fn entered_month(answer: &str) -> Result<u32, ExpiryEntryError> {
        let digits = answer.trim();
        if !(1..=2).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ExpiryEntryError::Month);
        }
        digits
            .parse::<u32>()
            .ok()
            .filter(|month| (1..=12).contains(month))
            .ok_or(ExpiryEntryError::Month)
    }

    /// The year of an expiry that is being entered: exactly four digits,
    /// the first of them not 0. Spaces around the answer are ignored.
    pub fn entered_year(answer: &str) -> Result<u32, ExpiryEntryError> {
        let digits = answer.trim();
        if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ExpiryEntryError::Year);
        }
        digits
            .parse::<u32>()
            .ok()
            .filter(|year| *year >= 1000)
            .ok_or(ExpiryEntryError::Year)
    }

    /// An expiry that is being entered as `MM/YYYY`: by the prompts of
    /// `add -p` and `edit -p` (a part at a time, with [`Self::entered_month`]
    /// and [`Self::entered_year`]) and by the rows of a CSV import. This is
    /// the one rule for a new expiry.
    ///
    /// Reading a vault does not use it: [`Expiry::from_str`] takes any two
    /// numbers, so a card that was saved with another month or year still
    /// opens, lists and exports.
    pub fn entered(text: &str) -> Result<Expiry, ExpiryEntryError> {
        let (month, year) = text
            .trim()
            .split_once('/')
            .ok_or(ExpiryEntryError::Format)?;
        if year.contains('/') {
            return Err(ExpiryEntryError::Format);
        }
        Ok(Expiry {
            month: Self::entered_month(month)?,
            year: Self::entered_year(year)?,
        })
    }
}

#[derive(Debug)]
pub enum ExpiryParseError {
    InvalidFormat,
    ParseError(ParseIntError),
}

impl fmt::Display for ExpiryParseError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            ExpiryParseError::InvalidFormat => write!(f, "Invalid format. Expected MM/YYYY"),
            ExpiryParseError::ParseError(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for ExpiryParseError {}

impl From<ParseIntError> for ExpiryParseError {
    fn from(err: ParseIntError) -> ExpiryParseError {
        ExpiryParseError::ParseError(err)
    }
}

/// The tolerant reading, for what a vault already holds: any two numbers
/// with a `/` between them. What somebody enters goes through
/// [`Expiry::entered`].
impl FromStr for Expiry {
    type Err = ExpiryParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = s.split('/').collect();
        if parts.len() != 2 {
            return Err(ExpiryParseError::InvalidFormat);
        }
        let month = parts[0]
            .parse::<u32>()
            .map_err(ExpiryParseError::ParseError)?;
        let year = parts[1]
            .parse::<u32>()
            .map_err(ExpiryParseError::ParseError)?;
        Ok(Expiry { month, year })
    }
}

#[derive(Clone, Serialize)]
pub struct Address {
    id: Uuid,
    street: String,
    city: String,
    country: String,
    state: Option<String>,
    zip: String,
}

impl Address {
    pub fn new(
        id: Option<&Uuid>,
        street: &str,
        city: &str,
        country: &str,
        state: Option<&str>,
        zip: &str,
    ) -> Self {
        Address {
            id: id.map(|id| id.clone()).unwrap_or_else(|| Uuid::new_v4()),
            street: sanitize(street),
            city: sanitize(city),
            country: sanitize(country),
            state: state.map(sanitize),
            zip: sanitize(zip),
        }
    }

    pub fn id(&self) -> &Uuid {
        &self.id
    }

    pub fn street(&self) -> &str {
        &self.street
    }

    pub fn city(&self) -> &str {
        &self.city
    }

    pub fn country(&self) -> &str {
        &self.country
    }

    pub fn state(&self) -> Option<&String> {
        self.state.as_ref()
    }

    pub fn zip(&self) -> &str {
        &self.zip
    }
}

#[derive(Clone, Serialize)]
pub struct Note {
    id: Uuid,
    title: String,
    content: String,
    last_modified: DateTime<Utc>,
    #[serde(skip)]
    agent_policy: AgentPolicy,
}

/// The text of a field as every entity carries it.
pub(crate) fn sanitize(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_alphanumeric() || c.is_whitespace() || SPECIAL.contains(*c))
        .collect::<String>()
}

impl Note {
    pub fn new(
        id: Option<&Uuid>,
        title: &str,
        content: &str,
        last_modified: Option<DateTime<Utc>>,
    ) -> Self {
        Note {
            id: id.map(|id| id.clone()).unwrap_or_else(|| Uuid::new_v4()),
            title: sanitize(title),
            content: sanitize(content),
            last_modified: last_modified.unwrap_or_else(Utc::now),
            agent_policy: AgentPolicy::Never,
        }
    }

    /// Set the agent access policy (read from the KeePass entry's `agent`
    /// attribute by the vault layer).
    pub fn with_agent_policy(mut self, policy: AgentPolicy) -> Self {
        self.agent_policy = policy;
        self
    }

    pub fn agent_policy(&self) -> AgentPolicy {
        self.agent_policy
    }
    pub fn id(&self) -> Uuid {
        self.id
    }
    pub fn title(&self) -> &str {
        &self.title
    }
    pub fn content(&self) -> &str {
        &self.content
    }
    pub fn last_modified(&self) -> DateTime<Utc> {
        self.last_modified
    }
}

impl Display for Address {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}, {}, {}, {}",
            self.street, self.zip, self.city, self.country
        )
    }
}

#[derive(Debug)]
pub enum AddressParseError {
    InvalidFormat,
    ParseError(ParseIntError),
}

impl fmt::Display for AddressParseError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            AddressParseError::InvalidFormat => {
                write!(f, "Invalid format. Expected Street, Zip, City, Country")
            }
            AddressParseError::ParseError(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for AddressParseError {}

impl From<ParseIntError> for AddressParseError {
    fn from(err: ParseIntError) -> AddressParseError {
        AddressParseError::ParseError(err)
    }
}

impl FromStr for Address {
    type Err = AddressParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts: Vec<&str> = s.split(',').collect();
        if parts.len() != 4 {
            return Err(AddressParseError::InvalidFormat);
        }
        let street = parts[0].trim().to_string();
        let zip = parts[1].trim().to_string();
        let city = parts[2].trim().to_string();
        let country = parts[3].trim().to_string();
        Ok(Address {
            id: Uuid::new_v4(),
            street,
            city,
            country,
            state: None,
            zip,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rule for an expiry that is entered (passlane#189): a month
    /// from 1 to 12 and a year of four digits.
    #[test]
    fn an_entered_expiry_has_a_month_from_1_to_12_and_a_four_digit_year() {
        for (text, month, year) in [
            ("4/2031", 4, 2031),
            ("04/2031", 4, 2031),
            ("1/1000", 1, 1000),
            ("12/9999", 12, 9999),
            (" 12/2027 ", 12, 2027),
        ] {
            let expiry = Expiry::entered(text).unwrap_or_else(|e| panic!("{text:?}: {e}"));
            assert_eq!((expiry.month, expiry.year), (month, year), "{text:?}");
        }
        for (text, reason) in [
            ("0/2031", ExpiryEntryError::Month),
            ("00/2031", ExpiryEntryError::Month),
            ("13/2031", ExpiryEntryError::Month),
            ("004/2031", ExpiryEntryError::Month),
            ("+4/2031", ExpiryEntryError::Month),
            ("-1/2031", ExpiryEntryError::Month),
            ("/2031", ExpiryEntryError::Month),
            ("apr/2031", ExpiryEntryError::Month),
            ("4/31", ExpiryEntryError::Year),
            ("4/203", ExpiryEntryError::Year),
            ("4/20311", ExpiryEntryError::Year),
            ("4/0031", ExpiryEntryError::Year),
            ("4/+203", ExpiryEntryError::Year),
            ("4/", ExpiryEntryError::Year),
            ("4/2o31", ExpiryEntryError::Year),
            ("", ExpiryEntryError::Format),
            ("soon", ExpiryEntryError::Format),
            ("2031-04", ExpiryEntryError::Format),
            ("4/2031/1", ExpiryEntryError::Format),
        ] {
            assert_eq!(Expiry::entered(text).err(), Some(reason), "{text:?}");
        }
    }

    /// The prompts ask for the parts one at a time, with the same rule.
    #[test]
    fn the_parts_of_an_entered_expiry_are_checked_alone() {
        assert_eq!(Expiry::entered_month("4"), Ok(4));
        assert_eq!(Expiry::entered_month(" 09 "), Ok(9));
        assert_eq!(Expiry::entered_month("12"), Ok(12));
        for month in ["0", "13", "", " ", "1.5", "１２", "4/2031"] {
            assert_eq!(
                Expiry::entered_month(month),
                Err(ExpiryEntryError::Month),
                "{month:?}"
            );
        }
        assert_eq!(Expiry::entered_year(" 2030 "), Ok(2030));
        for year in ["30", "0999", "20301", "", "２０３０", "20 30"] {
            assert_eq!(
                Expiry::entered_year(year),
                Err(ExpiryEntryError::Year),
                "{year:?}"
            );
        }
        assert_eq!(
            ExpiryEntryError::Month.to_string(),
            "The month is a number from 1 to 12."
        );
        assert_eq!(
            ExpiryEntryError::Year.to_string(),
            "The year has four digits, such as 2030."
        );
        assert_eq!(
            ExpiryEntryError::Format.to_string(),
            "The expiry is MM/YYYY, such as 04/2030."
        );
    }

    /// Reading stays tolerant: what a vault already holds is not refused.
    #[test]
    fn an_expiry_read_from_a_vault_is_any_two_numbers() {
        for (text, month, year) in [("13/2031", 13, 2031), ("0/30", 0, 30), ("12/30", 12, 30)] {
            let expiry = Expiry::from_str(text).unwrap_or_else(|e| panic!("{text:?}: {e}"));
            assert_eq!((expiry.month, expiry.year), (month, year), "{text:?}");
            assert!(Expiry::entered(text).is_err(), "{text:?}");
        }
    }

    fn make_card(number: &str) -> PaymentCard {
        PaymentCard::new(
            None,
            "Test Card",
            "John Doe",
            number,
            "123",
            Expiry {
                month: 12,
                year: 2025,
            },
            None,
            None,
            None,
        )
    }

    #[test]
    fn test_last4_normal_16_digit() {
        let card = make_card("4111111111111234");
        assert_eq!(card.last4(), "•••• 1234");
    }

    #[test]
    fn test_last4_short_number() {
        let card = make_card("12");
        assert_eq!(card.last4(), "•••• 12");
    }

    #[test]
    fn test_last4_exactly_4_digits() {
        let card = make_card("5678");
        assert_eq!(card.last4(), "•••• 5678");
    }

    #[test]
    fn test_credential_with_note() {
        let cred = Credential::new(
            None,
            "pass",
            "google.com",
            "user",
            Some("work account"),
            None,
        );
        assert_eq!(cred.note(), Some("work account"));
    }

    #[test]
    fn test_credential_without_note() {
        let cred = Credential::new(None, "pass", "google.com", "user", None, None);
        assert_eq!(cred.note(), None);
    }

    #[test]
    fn test_credential_with_empty_note_becomes_none() {
        let cred = Credential::new(None, "pass", "google.com", "user", Some(""), None);
        assert_eq!(cred.note(), None);
    }

    #[test]
    fn parse_tags_splits_on_keepass_delimiters() {
        assert_eq!(
            parse_tags("work; dev, ops\tmisc"),
            [
                "work".to_string(),
                "dev".to_string(),
                "ops".to_string(),
                "misc".to_string()
            ]
        );
    }

    #[test]
    fn parse_tags_drops_empty_entries() {
        assert!(parse_tags("").is_empty());
        assert!(parse_tags(";;, ;").is_empty());
        assert_eq!(parse_tags("  work  "), ["work".to_string()]);
    }

    #[test]
    fn test_agent_policy_parsing() {
        assert_eq!(AgentPolicy::parse(Some("never")), AgentPolicy::Never);
        assert_eq!(AgentPolicy::parse(Some("ask")), AgentPolicy::Ask);
        assert_eq!(AgentPolicy::parse(Some("allow")), AgentPolicy::Allow);
        // Case-insensitive and trimmed, like a hand-edited attribute.
        assert_eq!(AgentPolicy::parse(Some(" ASK ")), AgentPolicy::Ask);
        assert_eq!(AgentPolicy::parse(Some("Allow")), AgentPolicy::Allow);
    }

    #[test]
    fn test_agent_policy_unknown_values_default_to_never() {
        // A typo or an unknown value must never widen access.
        assert_eq!(AgentPolicy::parse(None), AgentPolicy::Never);
        assert_eq!(AgentPolicy::parse(Some("")), AgentPolicy::Never);
        assert_eq!(AgentPolicy::parse(Some("always")), AgentPolicy::Never);
        assert_eq!(AgentPolicy::parse(Some("yolo")), AgentPolicy::Never);
    }

    #[test]
    fn test_agent_policy_as_str_roundtrip() {
        for policy in [AgentPolicy::Never, AgentPolicy::Ask, AgentPolicy::Allow] {
            assert_eq!(
                AgentPolicy::parse(Some(policy.as_str())),
                policy,
                "as_str/parse must roundtrip"
            );
        }
    }

    #[test]
    fn test_credential_agent_policy_from_custom_attributes() {
        let cred = Credential::new(None, "pass", "stripe.com", "user", None, None)
            .with_custom_attributes(&[
                ("agent".to_string(), "ask".to_string()),
                ("other".to_string(), "value".to_string()),
            ]);
        assert_eq!(cred.agent_policy(), AgentPolicy::Ask);

        let plain = Credential::new(None, "pass", "stripe.com", "user", None, None);
        assert_eq!(plain.agent_policy(), AgentPolicy::Never);

        let unknown = Credential::new(None, "pass", "stripe.com", "user", None, None)
            .with_custom_attributes(&[("agent".to_string(), "sometimes".to_string())]);
        assert_eq!(unknown.agent_policy(), AgentPolicy::Never);
    }

    #[test]
    fn test_non_credential_entities_default_to_never_and_accept_policy() {
        let card = make_card("4111111111111234").with_agent_policy(AgentPolicy::Allow);
        assert_eq!(card.agent_policy(), AgentPolicy::Allow);
        assert_eq!(
            make_card("4111111111111234").agent_policy(),
            AgentPolicy::Never
        );

        let note = Note::new(None, "t", "c", None).with_agent_policy(AgentPolicy::Ask);
        assert_eq!(note.agent_policy(), AgentPolicy::Ask);
        assert_eq!(
            Note::new(None, "t", "c", None).agent_policy(),
            AgentPolicy::Never
        );

        let totp = totp_fixture().with_agent_policy(AgentPolicy::Allow);
        assert_eq!(totp.agent_policy(), AgentPolicy::Allow);
        assert_eq!(totp_fixture().agent_policy(), AgentPolicy::Never);
    }

    fn totp_fixture() -> Totp {
        Totp::new(
            None,
            // Every parameter the entity has a field for is in the URL,
            // as in the URLs passlane writes.
            "otpauth://totp/GitHub:user?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=6",
            "user",
            "GitHub",
            "JBSWY3DPEHPK3PXP",
            "SHA1",
            30,
            6,
            None,
        )
    }

    fn totp_named(label: &str, issuer: &str) -> Totp {
        Totp::new(
            None,
            "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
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
    fn website_is_the_stored_url_field_when_set() {
        let totp = totp_named("github.com:alice", "gitlab.com")
            .with_website(Some("https://example.com/login"));
        assert_eq!(totp.stored_website(), Some("https://example.com/login"));
        assert_eq!(
            totp.website().as_deref(),
            Some("https://example.com/login"),
            "the stored field wins over the issuer and the label"
        );
    }

    #[test]
    fn an_empty_website_is_no_website() {
        for empty in [None, Some(""), Some("   ")] {
            let totp = totp_named("alice", "GitHub").with_website(empty);
            assert_eq!(totp.stored_website(), None);
            assert_eq!(totp.website(), None);
        }
        let totp = totp_named("alice", "GitHub").with_website(Some("  github.com "));
        assert_eq!(totp.stored_website(), Some("github.com"));
    }

    #[test]
    fn website_falls_back_to_an_issuer_that_is_a_host_name() {
        let totp = totp_named("alice", "GitHub.com");
        assert_eq!(totp.stored_website(), None);
        assert_eq!(totp.website().as_deref(), Some("github.com"));
        // The issuer comes before the label.
        let totp = totp_named("gitlab.com:alice", "github.com");
        assert_eq!(totp.website().as_deref(), Some("github.com"));
    }

    #[test]
    fn website_falls_back_to_the_host_before_the_labels_colon() {
        let totp = totp_named("login.example.co.uk:alice@gmail.com", "Example");
        assert_eq!(totp.website().as_deref(), Some("login.example.co.uk"));
        let totp = totp_named("example.com:alice", "");
        assert_eq!(totp.website().as_deref(), Some("example.com"));
    }

    #[test]
    fn a_name_or_an_account_is_no_website() {
        // A plain issuer name, and the usual `Issuer:account` label.
        assert_eq!(totp_named("GitHub:alice", "GitHub").website(), None);
        // The domain of the account's email address is not the site.
        assert_eq!(totp_named("alice@gmail.com", "Google").website(), None);
        assert_eq!(totp_named("Google:alice@gmail.com", "").website(), None);
        // A label without a colon is an account, even if it looks like a host.
        assert_eq!(totp_named("example.com", "").website(), None);
    }

    #[test]
    fn host_name_accepts_host_names_only() {
        for host in [
            "github.com",
            "a-b.example.org",
            "xn--bcher-kva.example",
            "A.IO",
        ] {
            assert_eq!(
                host_name(host),
                Some(host.to_ascii_lowercase()),
                "{host} is a host name"
            );
        }
        for other in [
            "",
            "GitHub",
            "Acme Inc.",
            "acme inc.com",
            "192.168.1.1",
            "v1.2",
            "example.c",
            ".com",
            "example..com",
            "-a.com",
            "a-.com",
            "https://github.com",
            "github.com/login",
            "alice@example.com",
            "example.com:443",
            "example.com.",
        ] {
            assert_eq!(host_name(other), None, "{other:?} is no host name");
        }
    }

    #[test]
    fn the_website_is_serialized_only_when_stored() {
        let without = serde_json::to_value(totp_named("alice", "github.com")).unwrap();
        assert!(without.get("website").is_none());
        let with = serde_json::to_value(
            totp_named("alice", "GitHub").with_website(Some("https://github.com")),
        )
        .unwrap();
        assert_eq!(with["website"], "https://github.com");
    }

    #[test]
    fn get_code_returns_the_current_and_the_next_window() {
        let totp = totp_fixture();
        // 0 and 29 are inside the same 30-second window.
        let at_0 = totp.get_code_at(0).unwrap();
        let at_29 = totp.get_code_at(29).unwrap();
        assert_eq!(at_0.value, at_29.value);
        assert_eq!(at_0.next_value, at_29.next_value);
        assert_eq!(at_0.valid_for_seconds, 30);
        assert_eq!(at_29.valid_for_seconds, 1);
        // The next code is the current code of the window that follows.
        let at_30 = totp.get_code_at(30).unwrap();
        assert_eq!(at_29.next_value, at_30.value);
        let at_59 = totp.get_code_at(59).unwrap();
        let at_60 = totp.get_code_at(60).unwrap();
        assert_eq!(at_59.next_value, at_60.value);
        assert_eq!(at_30.next_value, at_60.value);
        // Codes are digit strings of the configured length.
        for code in [&at_0.value, &at_0.next_value] {
            assert_eq!(code.len(), 6);
            assert!(code.chars().all(|c| c.is_ascii_digit()), "{code}");
        }
    }

    #[test]
    fn get_code_agrees_with_the_fixed_time_computation() {
        let totp = totp_fixture();
        let live = totp.get_code().unwrap();
        // The live call may land in any window of the period, but the
        // current code is always six digits and the remaining time is
        // within the period.
        assert_eq!(live.value.len(), 6);
        assert!(live.value.chars().all(|c| c.is_ascii_digit()));
        assert!((1..=30).contains(&live.valid_for_seconds));
    }

    #[test]
    fn test_credential_json_serialization_with_note() {
        let cred = Credential::new(
            None,
            "pass",
            "google.com",
            "user",
            Some("admin access"),
            None,
        );
        let json = serde_json::to_string(&cred).unwrap();
        assert!(json.contains("\"note\":\"admin access\""));
    }

    #[test]
    fn test_credential_json_serialization_without_note() {
        let cred = Credential::new(None, "pass", "google.com", "user", None, None);
        let json = serde_json::to_string(&cred).unwrap();
        assert!(json.contains("\"note\":null"));
    }

    #[test]
    fn test_credential_deserialization_without_note_field() {
        let json = r#"{"uuid":"00000000-0000-0000-0000-000000000000","password":"pass","service":"google.com","username":"user","last_modified":"2024-01-01T00:00:00Z"}"#;
        let cred: Credential = serde_json::from_str(json).unwrap();
        assert_eq!(cred.note(), None);
        assert_eq!(cred.title(), "google.com");
        assert_eq!(cred.url(), None);
        assert!(cred.tags().is_empty());
        assert!(!cred.expires());
        assert!(cred.custom_attributes().is_empty());
    }

    #[test]
    fn test_credential_with_url_tags_expiry_and_custom_attributes() {
        let expiry = DateTime::parse_from_rfc3339("2027-01-31T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let cred = Credential::new(None, "pass", "github.com", "user", None, None)
            .with_url(Some("https://github.com/login"))
            .with_tags(&["  work  ".to_string(), "".to_string()])
            .with_expiry(true, Some(expiry))
            .with_custom_attributes(&[("Recovery code".to_string(), "a=b;c".to_string())]);
        assert_eq!(cred.url(), Some("https://github.com/login"));
        assert_eq!(cred.tags(), ["work".to_string()]);
        assert!(cred.expires());
        assert_eq!(cred.expiry_time(), Some(expiry));
        // Custom attribute values are stored verbatim, keys are trimmed
        assert_eq!(
            cred.custom_attributes(),
            &[("Recovery code".to_string(), "a=b;c".to_string())]
        );
    }

    #[test]
    fn test_credential_expiry_disabled_ignores_time() {
        let expiry = DateTime::parse_from_rfc3339("2027-01-31T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let cred = Credential::new(None, "pass", "github.com", "user", None, None)
            .with_expiry(false, Some(expiry));
        assert!(!cred.expires());
        assert_eq!(cred.expiry_time(), None);
    }

    #[test]
    fn test_credential_json_roundtrip_with_new_fields() {
        let expiry = DateTime::parse_from_rfc3339("2027-01-31T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let cred = Credential::new(None, "pass", "github.com", "user", Some("note"), None)
            .with_url(Some("https://github.com"))
            .with_tags(&["work".to_string()])
            .with_expiry(true, Some(expiry))
            .with_custom_attributes(&[("key".to_string(), "value".to_string())]);
        let json = serde_json::to_string(&cred).unwrap();
        let parsed: Credential = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.title(), cred.title());
        assert_eq!(parsed.url(), cred.url());
        assert_eq!(parsed.tags(), cred.tags());
        assert_eq!(parsed.expires(), cred.expires());
        assert_eq!(parsed.expiry_time(), cred.expiry_time());
        assert_eq!(parsed.custom_attributes(), cred.custom_attributes());
    }

    #[test]
    fn an_entered_period_is_one_second_or_more() {
        for (answer, period) in [("1", 1), ("30", 30), (" 60 ", 60), ("030", 30)] {
            assert_eq!(Totp::entered_period(answer), Ok(period), "{answer:?}");
        }
        assert_eq!(Totp::entered_period("18446744073709551615"), Ok(u64::MAX));
        assert_eq!(Totp::entered_period("0"), Err(TotpEntryError::PeriodZero));
        assert_eq!(Totp::entered_period("00"), Err(TotpEntryError::PeriodZero));
        // No number, a sign, a fraction, more than the type holds.
        for answer in [
            "",
            " ",
            "soon",
            "+30",
            "-30",
            "30.5",
            "30s",
            "18446744073709551616",
        ] {
            assert_eq!(
                Totp::entered_period(answer),
                Err(TotpEntryError::PeriodFormat(answer.trim().to_string())),
                "{answer:?}"
            );
        }
        assert_eq!(Totp::checked_period(30), Ok(30));
        assert_eq!(Totp::checked_period(0), Err(TotpEntryError::PeriodZero));
    }

    #[test]
    fn an_entered_digit_count_is_from_1_to_10() {
        for digits in 1..=10u32 {
            assert_eq!(Totp::entered_digits(&digits.to_string()), Ok(digits));
            assert_eq!(Totp::checked_digits(digits), Ok(digits));
        }
        assert_eq!(Totp::entered_digits(" 08 "), Ok(8));
        for digits in [0u32, 11, 12, u32::MAX] {
            assert_eq!(
                Totp::entered_digits(&digits.to_string()),
                Err(TotpEntryError::DigitsRange(digits))
            );
            assert_eq!(
                Totp::checked_digits(digits),
                Err(TotpEntryError::DigitsRange(digits))
            );
        }
        for answer in ["", "six", "+6", "-6", "6.0", "4294967296"] {
            assert_eq!(
                Totp::entered_digits(answer),
                Err(TotpEntryError::DigitsFormat(answer.to_string())),
                "{answer:?}"
            );
        }
    }

    /// The messages name the value and what is allowed.
    #[test]
    fn a_refused_period_or_digit_count_names_the_value_and_the_range() {
        assert_eq!(
            Totp::entered_period("0").unwrap_err().to_string(),
            "A period of 0 seconds gives no code: the period is 1 second or more. \
             The usual period is 30."
        );
        assert_eq!(
            Totp::entered_period("soon").unwrap_err().to_string(),
            "'soon' is not a period: it is a whole number of seconds, 1 or more. \
             The usual period is 30."
        );
        assert_eq!(
            Totp::entered_digits("12").unwrap_err().to_string(),
            "A code cannot have 12 digits: it has 1 to 10. The usual number is 6."
        );
        assert_eq!(
            Totp::entered_digits("six").unwrap_err().to_string(),
            "'six' is not a number of digits: a code has 1 to 10 digits. The usual number is 6."
        );
    }

    #[test]
    fn an_entered_algorithm_is_one_of_the_three_in_either_case() {
        for (answer, algorithm) in [
            ("SHA1", "SHA1"),
            ("sha256", "SHA256"),
            (" Sha512 ", "SHA512"),
        ] {
            assert_eq!(
                Totp::entered_algorithm(answer).as_deref(),
                Ok(algorithm),
                "{answer:?}"
            );
        }
        for answer in ["", "MD5", "SHA", "SHA-256", "SHA384", "SHA1 SHA256", "ſha1"] {
            assert_eq!(
                Totp::entered_algorithm(answer),
                Err(TotpEntryError::Algorithm(answer.to_string())),
                "{answer:?}"
            );
        }
        assert_eq!(
            Totp::entered_algorithm(" md5 ").unwrap_err().to_string(),
            "'md5' is not one of the algorithms SHA1, SHA256 and SHA512. The usual one is SHA1."
        );
    }

    /// Every algorithm the entry rule takes parses in an otpauth URL and
    /// gives codes.
    #[test]
    fn every_algorithm_the_entry_rule_takes_gives_codes() {
        for algorithm in Totp::ALGORITHMS {
            let totp = Totp::new(
                None,
                &format!("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm={algorithm}"),
                "x",
                "",
                "JBSWY3DPEHPK3PXP",
                algorithm,
                30,
                6,
                None,
            );
            assert_eq!(totp.get_code_at(59).unwrap().value.len(), 6, "{algorithm}");
        }
    }

    /// The entry rule is the rule of the code computation: what it takes
    /// gives codes, and what it refuses gives the computation's error.
    #[test]
    fn what_the_entry_rule_takes_gives_codes_and_what_it_refuses_gives_none() {
        let entry = |period: u64, digits: u32| {
            Totp::new(
                None,
                &format!(
                    "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period={period}&digits={digits}"
                ),
                "x",
                "",
                "JBSWY3DPEHPK3PXP",
                "SHA1",
                period,
                digits,
                None,
            )
        };
        for period in [0u64, 1, 30, u64::MAX] {
            for digits in [0u32, 1, 6, 10, 11] {
                let taken =
                    Totp::checked_period(period).is_ok() && Totp::checked_digits(digits).is_ok();
                let code = entry(period, digits).get_code_at(59);
                assert_eq!(code.is_ok(), taken, "period {period}, digits {digits}");
                if let Ok(code) = code {
                    assert_eq!(code.value.len(), digits as usize);
                }
            }
        }
    }
}
