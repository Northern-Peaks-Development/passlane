//! The session model: what the agent holds, for how long, and how it is
//! wiped.
//!
//! A session is one granted approval. Its scope comes from the approval
//! protocol (`passlane_approval::Scope`): `Once` dies on first use, or
//! unused at its deadline ([`ONCE_SESSION_SECS`] at the latest);
//! `Timed { seconds }` is reusable until it expires. The key material a
//! session may hold (a vault's master password, the challenge-response
//! material a session can carry, or a phone-held key's answer for one
//! vault file version) is held in a [`LockedSecret`]: locked in memory
//! where the OS allows it, an ordinary `zeroize`-protected buffer where it
//! does not, and wiped the moment the session is dropped — by use, expiry,
//! revocation, lock or shutdown.

use passlane_approval::message::Scope;
use zeroize::Zeroizing;

use crate::locked::LockedSecret;
use crate::protocol::{ChallengeResponseMaterial, GrantInfo, SecretString};

/// The longest a `once` session waits for its one use: the window in which
/// an approval response can be redeemed after its request was made (twice
/// the approval protocol's longest request lifetime). A session granted
/// once is for the command that asked, which runs within that window; one
/// that is not used by then ends like a timed session at its expiry.
pub const ONCE_SESSION_SECS: u64 = 1800;

/// The unlock factors a session holds in memory: a vault's master
/// password and, for a hardware-key vault, the challenge-response
/// material when the factor is one that can be held. Wiped on drop.
#[derive(Clone, Debug)]
pub struct KeyMaterial {
    master_password: LockedSecret,
    /// The secret-backed factor's HMAC-SHA1 secret, hex (the only kind of
    /// [`ChallengeResponseMaterial`] there is).
    challenge_secret_hex: Option<LockedSecret>,
}

impl KeyMaterial {
    /// Wrap a master password.
    pub fn new(master_password: impl Into<String>) -> Self {
        Self {
            master_password: LockedSecret::new(&Zeroizing::new(master_password.into())),
            challenge_secret_hex: None,
        }
    }

    /// Also hold the vault's challenge-response factor.
    pub fn with_challenge_response(mut self, material: ChallengeResponseMaterial) -> Self {
        let ChallengeResponseMaterial::Secret { secret_hex } = material;
        self.challenge_secret_hex = Some(LockedSecret::new(secret_hex.expose()));
        self
    }

    /// The held master password.
    pub fn master_password(&self) -> &str {
        self.master_password.expose()
    }

    /// A zeroizing copy of the held challenge-response material, if any.
    pub fn challenge_response(&self) -> Option<ChallengeResponseMaterial> {
        self.challenge_secret_hex
            .as_ref()
            .map(|secret| ChallengeResponseMaterial::Secret {
                secret_hex: SecretString::new(secret.expose()),
            })
    }

    /// Whether the challenge-response factor is held too.
    fn holds_challenge_response(&self) -> bool {
        self.challenge_secret_hex.is_some()
    }
}

/// A challenge response a session holds in memory, with the challenge it
/// answers. Wiped on drop.
#[derive(Clone, Debug)]
pub struct ChallengeMaterial {
    /// The vault's KDF seed the answer is for, lower-case hex. Not secret
    /// (it sits in the vault file's header in cleartext); it is what
    /// makes the answer useless once the vault is re-saved.
    challenge: Zeroizing<String>,
    /// The 20-byte HMAC-SHA1 answer, lower-case hex: a vault unlock factor.
    response: LockedSecret,
}

impl ChallengeMaterial {
    /// Wrap an answer and its challenge. Both must already be validated
    /// as lower-case hex of the right length.
    pub fn new(challenge: impl Into<String>, response: impl AsRef<str>) -> Self {
        Self {
            challenge: Zeroizing::new(challenge.into()),
            response: LockedSecret::new(response.as_ref()),
        }
    }

    /// The challenge the answer is for.
    pub fn challenge(&self) -> &str {
        &self.challenge
    }

    /// The held answer.
    pub fn response(&self) -> &str {
        self.response.expose()
    }
}

/// What a session grants.
pub enum Grant {
    /// Vault unlock factors (the ssh-agent "key").
    Unlock(KeyMaterial),
    /// Agent-facing reveal of one entry field (an owner's recorded
    /// "approve for this session" choice; carries no secret). Matched by
    /// the entry's stable UUID — titles are display strings and can be
    /// reused by other entries.
    Reveal {
        /// Entry UUID the approval covers.
        id: String,
        /// Entry title (display/audit only, never matched).
        entry: String,
        /// Field the approval covers (e.g. `password`, `code`).
        field: String,
    },
    /// A challenge-response answer for one vault file version (a
    /// phone-held key). Matched by the exact challenge.
    ChallengeResponse(ChallengeMaterial),
}

impl Grant {
    /// Whether this is an unlock grant.
    pub fn is_unlock(&self) -> bool {
        matches!(self, Grant::Unlock(_))
    }

    /// The answer this grant holds for exactly `challenge`, if it is a
    /// challenge-response grant for that challenge.
    pub fn challenge_response_for(&self, challenge: &str) -> Option<&str> {
        match self {
            Grant::ChallengeResponse(material) if material.challenge() == challenge => {
                Some(material.response())
            }
            _ => None,
        }
    }

    /// Whether this grant holds a challenge response for another
    /// challenge than `challenge`.
    pub fn answers_another_challenge(&self, challenge: &str) -> bool {
        matches!(self, Grant::ChallengeResponse(material) if material.challenge() != challenge)
    }

    /// Whether this grant holds a challenge response (for any challenge).
    pub fn is_challenge_response(&self) -> bool {
        matches!(self, Grant::ChallengeResponse(_))
    }

    /// Whether this unlock grant also holds the vault's challenge-response
    /// factor — the whole factor set a hardware-key vault needs.
    pub fn holds_challenge_response(&self) -> bool {
        match self {
            Grant::Unlock(material) => material.holds_challenge_response(),
            Grant::ChallengeResponse(_) | Grant::Reveal { .. } => false,
        }
    }

    /// Whether this grant covers the given reveal, by UUID and field.
    pub fn covers_reveal(&self, id: &str, field: &str) -> bool {
        matches!(
            self,
            Grant::Reveal { id: e, field: f, .. } if e == id && f == field
        )
    }

    /// The secret-free view for listings.
    pub fn info(&self) -> GrantInfo {
        match self {
            Grant::Unlock(material) => GrantInfo::Unlock {
                challenge_response: material.holds_challenge_response(),
            },
            Grant::Reveal { id, entry, field } => GrantInfo::Reveal {
                id: id.clone(),
                entry: entry.clone(),
                field: field.clone(),
            },
            Grant::ChallengeResponse(_) => GrantInfo::ChallengeResponse,
        }
    }
}

/// One live session.
pub struct Session {
    /// Session id (uuid v4).
    pub id: String,
    /// Vault the session belongs to (by name).
    pub vault: String,
    /// What the session grants.
    pub grant: Grant,
    /// Once / timed.
    pub scope: Scope,
    /// Creation time, unix seconds.
    pub created_at: u64,
    /// Expiry, unix seconds. A `once` session dies on first use, and
    /// unused at this deadline.
    pub expires_at: Option<u64>,
}

impl Session {
    /// Create a session with a fresh id; `expires_at` follows the scope:
    /// a timed session lasts its seconds, a once session waits
    /// [`ONCE_SESSION_SECS`] for its use.
    pub fn new(vault: impl Into<String>, grant: Grant, scope: Scope, now: u64) -> Self {
        let expires_at = match scope {
            Scope::Once => Some(now.saturating_add(ONCE_SESSION_SECS)),
            Scope::Timed { seconds } => Some(now.saturating_add(seconds as u64)),
        };
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            vault: vault.into(),
            grant,
            scope,
            created_at: now,
            expires_at,
        }
    }

    /// The same session, ending at `deadline` (unix seconds) when that is
    /// earlier than its own expiry.
    pub fn ending_by(mut self, deadline: u64) -> Self {
        self.expires_at = Some(self.expires_at.map_or(deadline, |exp| exp.min(deadline)));
        self
    }

    /// Whether the session is past its expiry at `now`.
    pub fn expired(&self, now: u64) -> bool {
        self.expires_at.is_some_and(|exp| now >= exp)
    }

    /// The secret-free view for listings.
    pub fn info(&self) -> crate::protocol::SessionInfo {
        crate::protocol::SessionInfo {
            id: self.id.clone(),
            vault: self.vault.clone(),
            grant: self.grant.info(),
            scope: self.scope,
            created_at: self.created_at,
            expires_at: self.expires_at,
        }
    }
}

// Key material inside a grant is held in `LockedSecret`s (locked where
// the OS allows, zeroizing either way), so it is wiped automatically
// whenever a session is dropped — by first use, expiry, revocation, lock
// or shutdown.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timed_sessions_expire_at_creation_plus_seconds() {
        let s = Session::new(
            "work",
            Grant::Unlock(KeyMaterial::new("pw")),
            Scope::Timed { seconds: 60 },
            1_000,
        );
        assert_eq!(s.expires_at, Some(1_060));
        assert!(!s.expired(1_059));
        assert!(s.expired(1_060), "expiry is inclusive");
        assert!(!s.expired(500));
    }

    fn once_reveal(now: u64) -> Session {
        Session::new(
            "work",
            Grant::Reveal {
                id: "11111111-1111-1111-1111-111111111111".into(),
                entry: "github.com".into(),
                field: "password".into(),
            },
            Scope::Once,
            now,
        )
    }

    #[test]
    fn once_sessions_wait_for_their_use_until_a_deadline() {
        let s = once_reveal(1_000);
        assert_eq!(s.expires_at, Some(1_000 + ONCE_SESSION_SECS));
        assert!(!s.expired(1_000 + ONCE_SESSION_SECS - 1));
        assert!(s.expired(1_000 + ONCE_SESSION_SECS), "expiry is inclusive");
        assert_eq!(s.info().expires_at, Some(1_000 + ONCE_SESSION_SECS));
    }

    #[test]
    fn the_once_window_is_the_approval_protocols_redemption_window() {
        let policy = passlane_approval::policy::Policy::default();
        assert_eq!(
            ONCE_SESSION_SECS,
            policy.redemption_deadline(0, policy.max_ttl_secs)
        );
    }

    #[test]
    fn a_session_can_be_given_an_earlier_end_and_never_a_later_one() {
        let s = once_reveal(1_000).ending_by(1_060);
        assert_eq!(s.expires_at, Some(1_060));
        assert!(s.expired(1_060));
        let s = once_reveal(1_000).ending_by(u64::MAX);
        assert_eq!(s.expires_at, Some(1_000 + ONCE_SESSION_SECS));
        let timed = Session::new(
            "work",
            Grant::Unlock(KeyMaterial::new("pw")),
            Scope::Timed { seconds: 60 },
            1_000,
        );
        assert_eq!(timed.ending_by(1_030).expires_at, Some(1_030));
    }

    #[test]
    fn grant_matching() {
        let id = "11111111-1111-1111-1111-111111111111";
        let g = Grant::Reveal {
            id: id.into(),
            entry: "github.com".into(),
            field: "password".into(),
        };
        assert!(g.covers_reveal(id, "password"));
        assert!(!g.covers_reveal(id, "code"), "field must match");
        assert!(
            !g.covers_reveal("22222222-2222-2222-2222-222222222222", "password"),
            "id must match"
        );
        // A different entry with the SAME TITLE must not inherit the approval.
        assert!(
            !Grant::Reveal {
                id: "22222222-2222-2222-2222-222222222222".into(),
                entry: "github.com".into(),
                field: "password".into(),
            }
            .covers_reveal(id, "password"),
            "title collision must not grant access"
        );
        assert!(!g.is_unlock());
        assert!(!g.holds_challenge_response());

        let u = Grant::Unlock(KeyMaterial::new("pw"));
        assert!(u.is_unlock());
        assert!(!u.covers_reveal("github.com", "password"));
        assert!(!u.holds_challenge_response());
        assert!(
            Grant::Unlock(KeyMaterial::new("pw").with_challenge_response(secret_material("aabb")))
                .holds_challenge_response()
        );
    }

    #[test]
    fn challenge_response_matches_only_its_own_challenge() {
        let g = Grant::ChallengeResponse(ChallengeMaterial::new("ab".repeat(32), "ef".repeat(20)));
        assert!(g.is_challenge_response());
        assert!(!g.is_unlock());
        assert!(g.challenge_response_for(&"ab".repeat(32)).is_some());
        // The seed changes on every save: an answer for the previous file
        // version is not an answer for the current one.
        assert!(g.challenge_response_for(&"ac".repeat(32)).is_none());
        assert!(g.challenge_response_for("").is_none());
        assert!(g.answers_another_challenge(&"ac".repeat(32)));
        assert!(!g.answers_another_challenge(&"ab".repeat(32)));
        assert!(
            !Grant::Unlock(KeyMaterial::new("pw")).answers_another_challenge(&"ab".repeat(32)),
            "an unlock grant answers no challenge of its own"
        );
        // Other grant kinds hold no answer.
        assert!(
            Grant::Unlock(KeyMaterial::new("pw"))
                .challenge_response_for(&"ab".repeat(32))
                .is_none()
        );
    }

    #[test]
    fn challenge_material_clones_and_lists_without_leaking() {
        let session = Session::new(
            "work",
            Grant::ChallengeResponse(ChallengeMaterial::new("ab".repeat(32), "canary-answer")),
            Scope::Timed { seconds: 60 },
            1_000,
        );
        assert_eq!(session.info().grant, GrantInfo::ChallengeResponse);
        let json = serde_json::to_string(&session.info()).unwrap();
        assert!(!json.contains("canary"), "{json}");
        let Grant::ChallengeResponse(material) = session.grant else {
            panic!()
        };
        let clone = material.clone();
        assert_eq!(clone.response(), "canary-answer");
        assert_eq!(clone.challenge(), &"ab".repeat(32));
    }

    #[test]
    fn info_never_carries_key_material() {
        let s = Session::new(
            "work",
            Grant::Unlock(
                KeyMaterial::new("canary-pw")
                    .with_challenge_response(secret_material("canary-secret")),
            ),
            Scope::Timed { seconds: 60 },
            1_000,
        );
        let info = s.info();
        assert_eq!(
            info.grant,
            GrantInfo::Unlock {
                challenge_response: true
            }
        );
        let json = serde_json::to_string(&info).unwrap();
        assert!(
            !json.contains("canary"),
            "listing must be secret-free: {json}"
        );

        // A password-only session says so, so a listing tells a hardware-key
        // vault's owner that the key is still needed for every command.
        let s = Session::new(
            "work",
            Grant::Unlock(KeyMaterial::new("canary-pw")),
            Scope::Timed { seconds: 60 },
            1_000,
        );
        assert_eq!(
            s.info().grant,
            GrantInfo::Unlock {
                challenge_response: false
            }
        );
    }

    fn secret_material(secret: &str) -> crate::protocol::ChallengeResponseMaterial {
        crate::protocol::ChallengeResponseMaterial::Secret {
            secret_hex: crate::protocol::SecretString::new(secret),
        }
    }

    #[test]
    fn cloning_key_material_copies_the_challenge_response_as_a_zeroizing_secret() {
        let material = KeyMaterial::new("pw").with_challenge_response(secret_material("aabb"));
        let clone = material.clone();
        assert_eq!(clone.master_password(), "pw");
        assert_eq!(clone.challenge_response(), material.challenge_response());
        assert!(!format!("{clone:?}").contains("aabb"));
    }
}
