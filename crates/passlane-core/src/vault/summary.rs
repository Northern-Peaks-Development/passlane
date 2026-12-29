//! What a list shows of an entry: its id, its names and its kind, and
//! none of its secret fields.
//!
//! The entities of [`super::entities`] are whole entries: a `Credential`
//! holds its password, a `PaymentCard` its number, a `Totp` its seed. A
//! caller that lists entries and reads one secret field later, on request
//! (`KeepassVault::get_secret_field`), has no use for those copies.
//! `KeepassVault::summaries` reads the listed fields straight from the
//! stored entries and builds an [`EntrySummary`] for each match, without
//! a copy of any secret field.

use uuid::Uuid;

/// The kinds of entry a vault holds. An entry of another KeePass client
/// can be of two kinds at once: a login that carries its one-time-password
/// URL is listed as a credential and as a one-time-password entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryKind {
    Credential,
    Payment,
    Note,
    Totp,
}

/// One entry of a list. The texts are the ones the entity of the same
/// entry carries (`Credential::title`, `PaymentCard::name`, `Note::title`,
/// `Totp::label`, `Totp::website`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntrySummary {
    pub id: Uuid,
    pub kind: EntryKind,
    /// The entry's title; a one-time-password entry's label.
    pub title: String,
    /// A credential's user name: `None` when the entry has none or an
    /// empty one, and for the other kinds.
    pub username: Option<String>,
    /// A credential's URL; `None` for the other kinds.
    pub url: Option<String>,
    /// The website a one-time-password entry's codes are for
    /// (`Totp::website`); `None` for the other kinds.
    pub website: Option<String>,
}
