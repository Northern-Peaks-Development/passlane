//! The session model: what the agent holds, for how long, and how it is
//! wiped.
//!
//! A session is one granted approval. Its scope comes from the approval
//! protocol (`passlane_approval::Scope`): `Once` dies on first use,
//! `Timed { seconds }` is reusable until it expires. The key material a
//! session may hold (a vault's master password, the challenge-response
//! material a session can carry, or a phone-held key's answer for one
//! vault file version) is wiped on drop — by use, expiry, revocation, lock
//! or shutdown. The phone-held key's answer is also locked in memory.

use std::{fmt, io};

use memsafe::Secret;
use passlane_approval::message::Scope;
use zeroize::Zeroizing;

use crate::protocol::{
    ChallengeResponseMaterial, GrantInfo, RESPONSE_HEX_LEN, SecretString, is_hex_of_len,
};

/// The unlock factors a session holds in memory: a vault's master
/// password and, for a hardware-key vault, the challenge-response
/// material when the factor is one that can be held. Wiped on drop.
#[derive(Debug)]
pub struct KeyMaterial {
    master_password: Zeroizing<String>,
    challenge_response: Option<ChallengeResponseMaterial>,
}

impl KeyMaterial {
    /// Wrap a master password.
    pub fn new(master_password: impl Into<String>) -> Self {
        Self {
            master_password: Zeroizing::new(master_password.into()),
            challenge_response: None,
        }
    }

    /// Also hold the vault's challenge-response factor.
    pub fn with_challenge_response(mut self, material: ChallengeResponseMaterial) -> Self {
        self.challenge_response = Some(material);
        self
    }

    /// The held master password.
    pub fn master_password(&self) -> &str {
        &self.master_password
    }

    /// The held challenge-response material, if any.
    pub fn challenge_response(&self) -> Option<&ChallengeResponseMaterial> {
        self.challenge_response.as_ref()
    }
}

// Manual Clone so the copy is zeroizing as well.
impl Clone for KeyMaterial {
    fn clone(&self) -> Self {
        Self {
            master_password: Zeroizing::new(self.master_password.to_string()),
            challenge_response: self.challenge_response.clone(),
        }
    }
}

/// A challenge response a session holds in memory, with the challenge it
/// answers. Wiped on drop.
pub struct ChallengeMaterial {
    /// The vault's KDF seed the answer is for, lower-case hex. Not secret
    /// (it sits in the vault file's header in cleartext); it is what
    /// makes the answer useless once the vault is re-saved.
    challenge: Zeroizing<String>,
    /// The 20-byte HMAC-SHA1 answer, lower-case hex: a vault unlock factor.
    response: Secret<RESPONSE_HEX_LEN>,
}

impl fmt::Debug for ChallengeMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChallengeMaterial").finish_non_exhaustive()
    }
}

impl ChallengeMaterial {
    /// Store a validated challenge and lock its answer in memory.
    pub fn new(challenge: impl Into<String>, response: &str) -> io::Result<Self> {
        if !is_hex_of_len(response, RESPONSE_HEX_LEN) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid challenge response",
            ));
        }
        let response = Secret::new_with(|buffer| buffer.copy_from_slice(response.as_bytes()))
            .map_err(io::Error::other)?;
        Ok(Self {
            challenge: Zeroizing::new(challenge.into()),
            response,
        })
    }

    /// The challenge the answer is for.
    pub fn challenge(&self) -> &str {
        &self.challenge
    }

    /// Copy the answer for the IPC response, then reseal the retained copy.
    pub fn response(&mut self) -> io::Result<SecretString> {
        let answer = self.response.read().map_err(io::Error::other)?;
        let answer = std::str::from_utf8(&*answer)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        Ok(SecretString::new(answer))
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

    /// Whether this grant holds an answer for exactly `challenge`.
    pub fn matches_challenge(&self, challenge: &str) -> bool {
        matches!(self, Grant::ChallengeResponse(material) if material.challenge() == challenge)
    }

    /// Whether this grant holds a challenge response (for any challenge).
    pub fn is_challenge_response(&self) -> bool {
        matches!(self, Grant::ChallengeResponse(_))
    }

    /// Whether this unlock grant also holds the vault's challenge-response
    /// factor — the whole factor set a hardware-key vault needs.
    pub fn holds_challenge_response(&self) -> bool {
        match self {
            Grant::Unlock(material) => material.challenge_response.is_some(),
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
                challenge_response: material.challenge_response.is_some(),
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
    /// Expiry, unix seconds; `None` for `once` (dies on first use).
    pub expires_at: Option<u64>,
}

impl Session {
    /// Create a session with a fresh id; `expires_at` follows the scope.
    pub fn new(vault: impl Into<String>, grant: Grant, scope: Scope, now: u64) -> Self {
        let expires_at = match scope {
            Scope::Once => None,
            Scope::Timed { seconds } => Some(now + seconds as u64),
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

// Key material inside `Grant::Unlock` is held in `Zeroizing` buffers,
// so it is wiped automatically whenever a session is dropped — by
// first use, expiry, revocation, lock or shutdown.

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

    #[test]
    fn once_sessions_have_no_time_expiry() {
        let s = Session::new(
            "work",
            Grant::Reveal {
                id: "11111111-1111-1111-1111-111111111111".into(),
                entry: "github.com".into(),
                field: "password".into(),
            },
            Scope::Once,
            1_000,
        );
        assert_eq!(s.expires_at, None);
        assert!(!s.expired(10_000_000), "once dies on use, not on time");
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
        let g = Grant::ChallengeResponse(
            ChallengeMaterial::new("ab".repeat(32), &"ef".repeat(20)).unwrap(),
        );
        assert!(g.is_challenge_response());
        assert!(!g.is_unlock());
        assert!(g.matches_challenge(&"ab".repeat(32)));
        // The seed changes on every save: an answer for the previous file
        // version is not an answer for the current one.
        assert!(!g.matches_challenge(&"ac".repeat(32)));
        assert!(!g.matches_challenge(""));
        // Other grant kinds hold no answer.
        assert!(!Grant::Unlock(KeyMaterial::new("pw")).matches_challenge(&"ab".repeat(32)));
    }

    #[test]
    fn challenge_material_can_be_read_but_is_omitted_from_listings_and_debug() {
        let answer = "ef".repeat(20);
        let session = Session::new(
            "work",
            Grant::ChallengeResponse(ChallengeMaterial::new("ab".repeat(32), &answer).unwrap()),
            Scope::Timed { seconds: 60 },
            1_000,
        );
        assert_eq!(session.info().grant, GrantInfo::ChallengeResponse);
        let json = serde_json::to_string(&session.info()).unwrap();
        assert!(!json.contains(&answer), "{json}");
        let Grant::ChallengeResponse(mut material) = session.grant else {
            panic!()
        };
        assert!(!format!("{material:?}").contains(&answer));
        assert_eq!(material.response().unwrap().expose(), answer);
        assert_eq!(material.response().unwrap().expose(), answer);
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
