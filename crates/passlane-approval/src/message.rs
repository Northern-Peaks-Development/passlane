//! Message header and body types.
//!
//! The envelope splits each message into a small cleartext **header** (routing
//! and freshness metadata) and an encrypted **body** (everything sensitive:
//! vault names, entry titles, challenge bytes, secrets).
//!
//! See `SPEC.md` for the field-by-field rationale.

use std::fmt;

use zeroize::Zeroize;

use crate::error::{Error, Result};

/// The protocol wire version this crate speaks.
///
/// Version 2 added the request's `response_key` (SPEC §2): every approval
/// response is sealed to it. Envelopes of any other version are refused
/// when they are parsed — nothing is answered, and nothing is opened, in
/// an older form.
///
/// The `remove_key` operation ([`Operation::RemoveKey`]) was added inside
/// version 2: the envelope and every other message are unchanged. An
/// approver built before it does not know the operation's name and
/// refuses the request when it parses the body (SPEC §7), so nothing is
/// answered.
pub const VERSION: u8 = 2;

/// Which kind of message an envelope carries (mirrors the wire byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MessageType {
    /// PSK-sealed pairing initiation (CLI → approver).
    PairingRequest = 1,
    /// HPKE-sealed pairing answer (approver → CLI).
    PairingResponse = 2,
    /// A request for human approval (CLI → approver).
    ApprovalRequest = 3,
    /// The answer to an approval request (approver → CLI).
    ApprovalResponse = 4,
    /// Revoke a live session.
    SessionRevoke = 5,
}

impl MessageType {
    /// Parse the wire byte.
    pub fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            1 => Self::PairingRequest,
            2 => Self::PairingResponse,
            3 => Self::ApprovalRequest,
            4 => Self::ApprovalResponse,
            5 => Self::SessionRevoke,
            other => return Err(Error::Malformed(format!("unknown message type {other}"))),
        })
    }
}

/// Cleartext routing header, carried as compact JSON inside the envelope.
///
/// Field names are deliberately short: the header is the bulk of the
/// non-ciphertext bytes, and envelopes travel in QR codes and links.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Header {
    /// Protocol version; must equal [`VERSION`] and the envelope version byte.
    pub v: u8,
    /// Message type (numeric form of [`MessageType`]).
    pub t: u8,
    /// 16-byte random nonce, hex. Unique per sender; the replay key.
    pub n: String,
    /// Sender timestamp, unix seconds.
    pub ts: u64,
    /// Expiry, unix seconds. Reject the message at `now >= exp`.
    pub exp: u64,
    /// Sender key id (encryption identity).
    pub skid: String,
    /// Recipient key id (encryption identity).
    pub rkid: String,
    /// 16-byte request id, hex. Ties a response to its request.
    pub rid: String,
}

impl Header {
    /// The message type, or an error for unknown values.
    pub fn message_type(&self) -> Result<MessageType> {
        MessageType::from_u8(self.t)
    }
}

/// Descriptive identity of the sending device, shown on approval screens.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeviceInfo {
    /// One of `cli`, `phone`, `page`.
    pub kind: String,
    /// Free-form name, e.g. `macbook-pro` or `my-iphone`.
    pub name: String,
    /// Software version of the sender.
    pub version: String,
}

/// What the CLI is asking the approver to permit.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Operation {
    /// Reveal one secret field of one entry.
    Reveal {
        /// Entry title (or match string) identifying the entry.
        entry: String,
        /// The field being revealed, e.g. `password`.
        field: String,
    },
    /// Supply the challenge-response needed to open the vault.
    Unlock,
    /// Permit a save (future: v1 write path).
    Save,
    /// Create a phone-held challenge-response key for the vault and answer
    /// the request's challenge with it: enrollment (passlane#53, SPEC §7).
    ///
    /// The responder must not answer before the recovery sheet for the new
    /// key has been scanned back, so the answer doubles as the scan-back
    /// confirmation the CLI waits for before it re-keys the vault.
    EnrollKey,
    /// Take the phone-held key off the vault: the answer to the request's
    /// challenge opens the vault for the save that writes it without the
    /// key (SPEC §7).
    ///
    /// A removal is asked for by name, so that the approver shows it as
    /// one. Its scope is always [`Scope::Once`], and its answer is used by
    /// the command that asked and is never held for another.
    RemoveKey,
}

impl Operation {
    /// The wire names of the operations this build knows (SPEC §3).
    pub const KINDS: [&'static str; 5] = ["reveal", "unlock", "save", "enroll_key", "remove_key"];
}

/// Why a body that did not parse is refused, when the reason is that it
/// is an approval request for an operation this build does not know:
/// [`Error::UnknownOperation`] with the operation's name. `None` for
/// every other body, which keeps the parser's own error.
///
/// An operation added inside a protocol version reaches a build from
/// before it this way (SPEC §7): the build refuses the request and can
/// say that it is the one to update. The name is taken from the request
/// only when it has the shape of one (lower-case letters and
/// underscores, at most 32); anything else is reported as `?`.
pub(crate) fn unknown_operation(plaintext: &[u8]) -> Option<Error> {
    #[derive(serde::Deserialize)]
    struct Kind<'a> {
        kind: std::borrow::Cow<'a, str>,
    }
    #[derive(serde::Deserialize)]
    struct Peek<'a> {
        #[serde(rename = "type")]
        message_type: std::borrow::Cow<'a, str>,
        #[serde(borrow)]
        operation: Kind<'a>,
    }
    let peek: Peek<'_> = serde_json::from_slice(plaintext).ok()?;
    if peek.message_type != "approval_request"
        || Operation::KINDS.contains(&peek.operation.kind.as_ref())
    {
        return None;
    }
    let kind = &peek.operation.kind;
    let named = !kind.is_empty()
        && kind.len() <= 32
        && kind.chars().all(|c| c.is_ascii_lowercase() || c == '_');
    Some(Error::UnknownOperation(if named {
        kind.to_string()
    } else {
        "?".to_string()
    }))
}

/// How long an approval may be reused by the session agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Scope {
    /// Single use.
    Once,
    /// Reusable for `seconds` (validated against the policy cap).
    Timed {
        /// Seconds the approval may be reused.
        seconds: u32,
    },
}

impl Scope {
    /// Reuse window in seconds (`0` for [`Scope::Once`]).
    pub fn seconds(&self) -> u64 {
        match self {
            Self::Once => 0,
            Self::Timed { seconds } => *seconds as u64,
        }
    }
}

/// The approver's answer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Decision {
    /// Approved.
    Allow,
    /// Refused.
    Deny {
        /// Optional human-readable reason, shown to the requester.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

/// The HMAC-SHA1 response that unlocks the vault is 20 bytes (40 hex).
pub const CHALLENGE_RESPONSE_LEN: usize = 20;
/// The challenge itself is the vault's KDF seed — 32 bytes (64 hex) for
/// KDBX4/Argon2 vaults, which is what keepass-ng passes to
/// `perform_challenge`. It is not the same length as the response.
pub const CHALLENGE_LEN: usize = 32;

/// The approver-side answer to a challenge: HMAC-SHA1 over the challenge
/// with the held secret — exactly the construction keepass-ng's
/// `LocalChallenge` (a YubiKey HMAC-SHA1 slot), CryptoKit's
/// `HMAC<Insecure.SHA1>` and the approval page's WebCrypto implement
/// (SPEC §7). This is the computation the phone-held key exists to do:
/// the CLI never runs it (it never learns the secret), so it lives on
/// the approver side of this crate for the UniFFI surface to expose.
///
/// `secret` is the phone-held key's 20 bytes and `challenge` the request
/// body's 32-byte challenge; anything else is a caller bug, reported as
/// [`Error::Malformed`] rather than answered with a wrong-length digest.
pub fn answer_challenge(secret: &[u8], challenge: &[u8]) -> Result<[u8; CHALLENGE_RESPONSE_LEN]> {
    if secret.len() != CHALLENGE_RESPONSE_LEN {
        return Err(Error::Malformed(format!(
            "the held secret must be {CHALLENGE_RESPONSE_LEN} bytes (a KeePass HMAC-SHA1 slot \
             secret), got {}",
            secret.len()
        )));
    }
    if challenge.len() != CHALLENGE_LEN {
        return Err(Error::Malformed(format!(
            "the challenge must be {CHALLENGE_LEN} bytes (a KDBX4 KDF seed), got {}",
            challenge.len()
        )));
    }
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(secret).expect("any key length");
    mac.update(challenge);
    Ok(mac.finalize().into_bytes().into())
}

/// Generate a fresh phone-held key secret: 20 random bytes — the HMAC-SHA1
/// slot secret whose hex form the recovery sheet carries (SPEC §7). The
/// responder to `enroll_key` creates it, shows the sheet, and answers the
/// enrollment challenge with it; the CLI never generates one.
pub fn generate_phone_key_secret(
    rng: &mut (impl rand::CryptoRng + rand::RngCore),
) -> [u8; CHALLENGE_RESPONSE_LEN] {
    let mut secret = [0u8; CHALLENGE_RESPONSE_LEN];
    rng.fill_bytes(&mut secret);
    secret
}

fn check_hex_len(name: &str, value: Option<&str>, len: usize) -> Result<()> {
    if let Some(v) = value
        && (v.len() != len * 2
            || !v
                .chars()
                .all(|c| c.is_ascii_digit() || matches!(c, 'a'..='f')))
    {
        return Err(Error::Malformed(format!(
            "{name} must be {len}-byte lower-case hex, got {} chars",
            v.len()
        )));
    }
    Ok(())
}

/// A secret carried in a message body. Redacted in `Debug` output so the
/// HMAC-SHA1 responses that unlock vaults cannot leak into logs.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SecretHex(pub String);

impl SecretHex {
    /// Parse from hex, validating it decodes.
    pub fn from_hex(s: &str) -> Result<Self> {
        crate::encoding::hex_decode(s)?;
        Ok(Self(s.to_string()))
    }

    /// Wrap raw bytes as hex.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(crate::encoding::hex_encode(bytes))
    }

    /// Decode back to raw bytes. The returned buffer wipes itself on drop:
    /// for an unlock response this is the vault-opening factor, and no
    /// unguarded copy of it may linger in freed heap memory.
    pub fn as_bytes(&self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        Ok(zeroize::Zeroizing::new(crate::encoding::hex_decode(
            &self.0,
        )?))
    }

    /// The hex form.
    pub fn as_hex(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretHex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretHex([{} bytes redacted])", self.0.len() / 2)
    }
}

impl Zeroize for SecretHex {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

/// Message body. This is what the AEAD layer encrypts.
#[derive(Clone, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Body {
    /// PSK-sealed pairing initiation (CLI → approver).
    PairingRequest {
        /// The sender's descriptive identity.
        device: DeviceInfo,
        /// Sender's HPKE public key (hex SEC1) to pin.
        enc_pub: String,
        /// Sender's ECDSA verifying key (hex SEC1) to pin.
        sig_pub: String,
    },
    /// HPKE-sealed pairing answer (approver → CLI).
    PairingResponse {
        /// The sender's descriptive identity.
        device: DeviceInfo,
        /// Sender's HPKE public key (hex SEC1) to pin.
        enc_pub: String,
        /// Sender's ECDSA verifying key (hex SEC1) to pin.
        sig_pub: String,
        /// HMAC-SHA256 binding proof over `enc_pub`/`sig_pub` under the
        /// pairing secret (see SPEC §5): proves the responder holds the
        /// secret, so a forged response cannot pin attacker keys.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pairing_proof: Option<String>,
    },
    /// A request for human approval.
    ApprovalRequest {
        /// Registry id of the target vault.
        vault_id: String,
        /// Display name of the target vault.
        vault_name: String,
        /// What is being asked.
        operation: Operation,
        /// Who is asking: free text. The CLI sends the name the computer
        /// declares, `<user> on <host>` unless another was set.
        requester: String,
        /// How long an approval may be reused.
        scope: Scope,
        /// The vault's 32-byte KDF seed as lower-case hex (64 characters)
        /// when the operation needs a challenge-response to proceed
        /// (`Unlock`, `Save`, `EnrollKey`, `RemoveKey`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        challenge: Option<SecretHex>,
        /// The request's one-time response key: a P-256 public key, hex
        /// SEC1 (65 bytes uncompressed). The response is sealed to this
        /// key and to nothing else (SPEC §2); see
        /// [`ResponseKey`](crate::keys::ResponseKey).
        response_key: String,
    },
    /// The answer to an approval request.
    ApprovalResponse {
        /// The decision.
        decision: Decision,
        /// The scope actually granted (may be narrower than requested).
        scope: Scope,
        /// The 20-byte HMAC-SHA1 response (hex) for an `Unlock`, `Save`,
        /// `EnrollKey` or `RemoveKey` approval.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        response: Option<SecretHex>,
    },
    /// Revoke a live session. Defined for either side to send; nothing
    /// sends or handles it yet (SPEC §8).
    SessionRevoke {
        /// The session to revoke.
        session_id: String,
        /// Why, for the approval log.
        reason: String,
    },
}

impl Body {
    /// The message type this body serializes as.
    pub fn message_type(&self) -> MessageType {
        match self {
            Self::PairingRequest { .. } => MessageType::PairingRequest,
            Self::PairingResponse { .. } => MessageType::PairingResponse,
            Self::ApprovalRequest { .. } => MessageType::ApprovalRequest,
            Self::ApprovalResponse { .. } => MessageType::ApprovalResponse,
            Self::SessionRevoke { .. } => MessageType::SessionRevoke,
        }
    }

    /// Validate field shapes that serde cannot express (hex lengths).
    /// Validate field shapes that serde cannot express (hex lengths).
    ///
    /// Works on borrowed strings only: the plaintext of a response carries
    /// the unlocking factor, and no extra copies of it may be made.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::ApprovalRequest {
                operation,
                scope,
                challenge,
                response_key,
                ..
            } => {
                // A removal is one use of one answer (SPEC §7): a request
                // for it that offers reuse, or that names no challenge,
                // is not a removal request.
                if *operation == Operation::RemoveKey {
                    if *scope != Scope::Once {
                        return Err(Error::Malformed(
                            "a remove_key request is single-use: its scope must be once"
                                .to_string(),
                        ));
                    }
                    if challenge.is_none() {
                        return Err(Error::Malformed(
                            "a remove_key request must carry a challenge".to_string(),
                        ));
                    }
                }
                check_hex_len(
                    "challenge",
                    challenge.as_ref().map(|c| c.as_hex()),
                    CHALLENGE_LEN,
                )?;
                // Lower-case hex of an uncompressed point on the curve:
                // a responder must never seal to anything else.
                check_hex_len("response_key", Some(response_key), 65)?;
                crate::keys::PublicKey::from_hex(response_key)
                    .map(|_| ())
                    .map_err(|_| {
                        Error::Malformed("response_key is not a point on P-256".to_string())
                    })
            }
            Self::ApprovalResponse { response, .. } => check_hex_len(
                "response",
                response.as_ref().map(|c| c.as_hex()),
                CHALLENGE_RESPONSE_LEN,
            ),
            _ => Ok(()),
        }
    }
}

impl fmt::Debug for Body {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Manual Debug: never print secret-bearing fields verbatim.
        match self {
            Self::PairingRequest {
                device,
                enc_pub,
                sig_pub,
            } => f
                .debug_struct("Body::PairingRequest")
                .field("device", device)
                .field("enc_pub", enc_pub)
                .field("sig_pub", sig_pub)
                .finish(),
            Self::PairingResponse {
                device,
                enc_pub,
                sig_pub,
                ..
            } => f
                .debug_struct("Body::PairingResponse")
                .field("device", device)
                .field("enc_pub", enc_pub)
                .field("sig_pub", sig_pub)
                .finish(),
            Self::ApprovalRequest {
                vault_id,
                vault_name,
                operation,
                requester,
                scope,
                challenge,
                response_key,
            } => f
                .debug_struct("Body::ApprovalRequest")
                .field("vault_id", vault_id)
                .field("vault_name", vault_name)
                .field("operation", operation)
                .field("requester", requester)
                .field("scope", scope)
                .field(
                    "challenge",
                    &challenge.as_ref().map(|c| c.as_hex().to_string()),
                )
                .field("response_key", response_key)
                .finish(),
            Self::ApprovalResponse {
                decision,
                scope,
                response,
            } => f
                .debug_struct("Body::ApprovalResponse")
                .field("decision", decision)
                .field("scope", scope)
                .field("response", &response.as_ref().map(|_| "[redacted]"))
                .finish(),
            Self::SessionRevoke { session_id, reason } => f
                .debug_struct("Body::SessionRevoke")
                .field("session_id", session_id)
                .field("reason", reason)
                .finish(),
        }
    }
}

// Bodies (including challenge responses that unlock vaults) are wiped when
// they fall out of scope.
impl Zeroize for Body {
    fn zeroize(&mut self) {
        match self {
            Self::PairingRequest {
                device,
                enc_pub,
                sig_pub,
            } => {
                device.kind.zeroize();
                device.name.zeroize();
                device.version.zeroize();
                enc_pub.zeroize();
                sig_pub.zeroize();
            }
            Self::PairingResponse {
                device,
                enc_pub,
                sig_pub,
                pairing_proof,
            } => {
                device.kind.zeroize();
                device.name.zeroize();
                device.version.zeroize();
                enc_pub.zeroize();
                sig_pub.zeroize();
                if let Some(p) = pairing_proof.as_mut() {
                    p.zeroize();
                }
            }
            Self::ApprovalRequest {
                vault_id,
                vault_name,
                operation,
                requester,
                scope: _,
                challenge,
                response_key,
            } => {
                response_key.zeroize();
                vault_id.zeroize();
                vault_name.zeroize();
                if let Operation::Reveal { entry, field } = operation {
                    entry.zeroize();
                    field.zeroize();
                }
                requester.zeroize();
                if let Some(c) = challenge.as_mut() {
                    c.zeroize();
                }
            }
            Self::ApprovalResponse {
                decision,
                scope: _,
                response,
            } => {
                if let Decision::Deny { reason } = decision {
                    reason.zeroize();
                }
                if let Some(r) = response.as_mut() {
                    r.zeroize();
                }
            }
            Self::SessionRevoke { session_id, reason } => {
                session_id.zeroize();
                reason.zeroize();
            }
        }
    }
}

impl Drop for Body {
    fn drop(&mut self) {
        self.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request() -> Body {
        Body::ApprovalRequest {
            vault_id: "3f9c".into(),
            vault_name: "Main".into(),
            operation: Operation::Reveal {
                entry: "GitHub".into(),
                field: "password".into(),
            },
            requester: "anssi@macbook".into(),
            scope: Scope::Once,
            challenge: Some(SecretHex::from_bytes(&[0xab; 32])),
            response_key: crate::keys::ResponseKey::from_bytes(&[0x42; 32])
                .unwrap()
                .public_hex(),
        }
    }

    #[test]
    fn message_type_roundtrip() {
        for t in [
            MessageType::PairingRequest,
            MessageType::PairingResponse,
            MessageType::ApprovalRequest,
            MessageType::ApprovalResponse,
            MessageType::SessionRevoke,
        ] {
            assert_eq!(MessageType::from_u8(t as u8).unwrap(), t);
        }
        assert!(MessageType::from_u8(0).is_err());
        assert!(MessageType::from_u8(6).is_err());
    }

    #[test]
    fn body_type_matches_tag() {
        assert_eq!(
            sample_request().message_type(),
            MessageType::ApprovalRequest
        );
        assert_eq!(
            Body::SessionRevoke {
                session_id: "s".into(),
                reason: "r".into()
            }
            .message_type(),
            MessageType::SessionRevoke
        );
    }

    #[test]
    fn operations_keep_their_wire_tags() {
        // The tags are the cross-implementation contract (SPEC §3): the
        // page and the Swift port switch on them by name.
        let tag = |operation: &Operation| {
            serde_json::to_value(operation).unwrap()["kind"]
                .as_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(
            tag(&Operation::Reveal {
                entry: "e".into(),
                field: "f".into()
            }),
            "reveal"
        );
        assert_eq!(tag(&Operation::Unlock), "unlock");
        assert_eq!(tag(&Operation::Save), "save");
        assert_eq!(tag(&Operation::EnrollKey), "enroll_key");
        assert_eq!(tag(&Operation::RemoveKey), "remove_key");
        // ...and an unknown tag is refused rather than defaulted.
        let unknown: std::result::Result<Operation, _> =
            serde_json::from_value(serde_json::json!({
                "kind": "enrol_key"
            }));
        assert!(unknown.is_err());
    }

    fn removal_request(scope: Scope, challenge: Option<SecretHex>) -> Body {
        Body::ApprovalRequest {
            vault_id: "default".into(),
            vault_name: "default".into(),
            operation: Operation::RemoveKey,
            requester: "anssi@macbook".into(),
            scope,
            challenge,
            response_key: crate::keys::ResponseKey::from_bytes(&[0x42; 32])
                .unwrap()
                .public_hex(),
        }
    }

    #[test]
    fn a_request_for_an_unknown_operation_is_told_apart_from_a_broken_one() {
        // Every operation this build serializes is one it lists.
        for operation in [
            Operation::Reveal {
                entry: "e".into(),
                field: "f".into(),
            },
            Operation::Unlock,
            Operation::Save,
            Operation::EnrollKey,
            Operation::RemoveKey,
        ] {
            let kind = serde_json::to_value(&operation).unwrap()["kind"]
                .as_str()
                .unwrap()
                .to_string();
            assert!(Operation::KINDS.contains(&kind.as_str()), "{kind}");
        }

        // A request as a later build would send it: this build cannot
        // parse it, and says that the operation is what it does not know.
        let mut request = serde_json::to_value(sample_request()).unwrap();
        request["operation"] = serde_json::json!({ "kind": "rotate_key" });
        let bytes = serde_json::to_vec(&request).unwrap();
        assert!(serde_json::from_slice::<Body>(&bytes).is_err());
        assert!(matches!(
            unknown_operation(&bytes),
            Some(Error::UnknownOperation(kind)) if kind == "rotate_key"
        ));

        // A name that is not shaped like one is not repeated.
        request["operation"] = serde_json::json!({ "kind": "Update NOW at evil.example" });
        let bytes = serde_json::to_vec(&request).unwrap();
        assert!(matches!(
            unknown_operation(&bytes),
            Some(Error::UnknownOperation(kind)) if kind == "?"
        ));

        // Anything else keeps the parser's error: a known operation in a
        // body broken elsewhere, another message type, no JSON at all.
        let whole = serde_json::to_vec(&sample_request()).unwrap();
        assert!(unknown_operation(&whole).is_none());
        let response = serde_json::json!({
            "type": "approval_response", "operation": { "kind": "rotate_key" }
        });
        assert!(unknown_operation(&serde_json::to_vec(&response).unwrap()).is_none());
        assert!(unknown_operation(b"not json").is_none());
    }

    #[test]
    fn a_removal_request_is_single_use_and_carries_a_challenge() {
        let challenge = || Some(SecretHex::from_bytes(&[0xab; 32]));
        let good = removal_request(Scope::Once, challenge());
        assert!(good.validate().is_ok());
        // It survives the wire as itself.
        let json = serde_json::to_string(&good).unwrap();
        assert!(
            json.contains(r#""operation":{"kind":"remove_key"}"#),
            "{json}"
        );
        assert_eq!(serde_json::from_str::<Body>(&json).unwrap(), good);

        let timed = removal_request(Scope::Timed { seconds: 300 }, challenge());
        assert!(matches!(timed.validate(), Err(Error::Malformed(m)) if m.contains("once")));
        let bare = removal_request(Scope::Once, None);
        assert!(matches!(bare.validate(), Err(Error::Malformed(m)) if m.contains("challenge")));
    }

    #[test]
    fn json_roundtrip_all_bodies() {
        let bodies = vec![
            sample_request(),
            Body::ApprovalResponse {
                decision: Decision::Allow,
                scope: Scope::Timed { seconds: 300 },
                response: Some(SecretHex::from_bytes(&[7; 20])),
            },
            Body::ApprovalResponse {
                decision: Decision::Deny {
                    reason: Some("not now".into()),
                },
                scope: Scope::Once,
                response: None,
            },
            Body::PairingRequest {
                device: DeviceInfo {
                    kind: "cli".into(),
                    name: "mbp".into(),
                    version: "4.0".into(),
                },
                enc_pub: "04".to_string() + &"ab".repeat(64),
                sig_pub: "04".to_string() + &"cd".repeat(64),
            },
            Body::PairingResponse {
                device: DeviceInfo {
                    kind: "phone".into(),
                    name: "iphone".into(),
                    version: "1.0".into(),
                },
                enc_pub: "04".to_string() + &"ab".repeat(64),
                sig_pub: "04".to_string() + &"cd".repeat(64),
                pairing_proof: None,
            },
            Body::SessionRevoke {
                session_id: "id".into(),
                reason: "done".into(),
            },
        ];
        for body in bodies {
            let json = serde_json::to_vec(&body).unwrap();
            let back: Body = serde_json::from_slice(&json).unwrap();
            assert_eq!(back, body);
        }
    }

    #[test]
    fn validate_rejects_bad_challenge_hex() {
        let mut body = sample_request();
        if let Body::ApprovalRequest { challenge, .. } = &mut body {
            *challenge = Some(SecretHex::from_hex("abcd").unwrap());
        }
        assert!(body.validate().is_err());
        assert!(sample_request().validate().is_ok());
    }

    #[test]
    fn a_request_must_carry_a_response_key_that_is_a_curve_point() {
        // Absent: the body does not even parse (the field is required).
        let mut json = serde_json::to_value(sample_request()).unwrap();
        json.as_object_mut().unwrap().remove("response_key");
        assert!(serde_json::from_value::<Body>(json).is_err());

        let with_key = |key: String| {
            let mut body = sample_request();
            if let Body::ApprovalRequest { response_key, .. } = &mut body {
                *response_key = key;
            }
            body
        };
        let good = crate::keys::ResponseKey::from_bytes(&[0x42; 32])
            .unwrap()
            .public_hex();
        assert!(with_key(good.clone()).validate().is_ok());
        // Empty, short, upper-case, compressed, and off-curve are refused.
        assert!(with_key(String::new()).validate().is_err());
        assert!(with_key(good[..128].to_string()).validate().is_err());
        assert!(with_key(good.to_uppercase()).validate().is_err());
        assert!(with_key(format!("02{}", &good[2..66])).validate().is_err());
        assert!(
            with_key(format!("04{}", "11".repeat(64)))
                .validate()
                .is_err()
        );
    }

    #[test]
    fn validate_rejects_wrong_length_hex() {
        let mut body = sample_request();
        if let Body::ApprovalRequest { challenge, .. } = &mut body {
            *challenge = Some(SecretHex::from_hex(&"ab".repeat(19)).unwrap());
        }
        assert!(body.validate().is_err());
    }

    #[test]
    fn debug_redacts_response_secret() {
        let body = Body::ApprovalResponse {
            decision: Decision::Allow,
            scope: Scope::Once,
            response: Some(SecretHex::from_bytes(&[0x42; 20])),
        };
        let debug = format!("{body:?}");
        assert!(!debug.contains("4242"), "Debug leaked the secret: {debug}");
        assert!(debug.contains("[redacted]"));
    }

    #[test]
    fn zeroize_clears_secret() {
        let mut live = sample_request();
        let before = match &mut live {
            Body::ApprovalRequest { challenge, .. } => challenge.take().unwrap().0,
            _ => unreachable!(),
        };
        let mut secret = SecretHex(before.clone());
        secret.zeroize();
        assert_ne!(secret.0, before);
        assert!(secret.0.chars().all(|c| c == '\0'));
    }

    #[test]
    fn answer_challenge_matches_the_keepass_construction() {
        // The exact construction keepass-ng's `LocalChallenge` and
        // CryptoKit's `HMAC<Insecure.SHA1>` implement: HMAC-SHA1(secret,
        // challenge). Recomputed here directly — the same independent
        // check unlock_flow.rs makes — so swapped arguments or a wrong
        // hash inside answer_challenge cannot pass unnoticed.
        use hmac::{Hmac, Mac};
        let secret = [0xa1u8; 20];
        let challenge = [0x5fu8; CHALLENGE_LEN];
        let expected: [u8; 20] = {
            let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&secret).unwrap();
            mac.update(&challenge);
            mac.finalize().into_bytes().into()
        };
        assert_eq!(answer_challenge(&secret, &challenge).unwrap(), expected);
        assert_eq!(answer_challenge(&secret, &challenge).unwrap(), expected);
        assert_ne!(
            answer_challenge(&secret, &[0x5eu8; CHALLENGE_LEN]).unwrap(),
            expected,
            "bound to the challenge"
        );
        assert_ne!(
            answer_challenge(&[0xa2u8; 20], &challenge).unwrap(),
            expected,
            "bound to the secret"
        );
        // RFC 2202 test case 1 pins the HMAC-SHA1 construction itself to
        // a published vector (20-byte key of 0x0b over "Hi There").
        let mut mac = <Hmac<sha1::Sha1> as Mac>::new_from_slice(&[0x0b; 20]).unwrap();
        mac.update(b"Hi There");
        let rfc: [u8; 20] = mac.finalize().into_bytes().into();
        assert_eq!(
            crate::encoding::hex_encode(&rfc),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
    }

    #[test]
    fn answer_challenge_rejects_wrong_lengths() {
        assert!(answer_challenge(&[0x0b; 19], b"Hi There").is_err());
        assert!(answer_challenge(&[0x0b; 21], b"Hi There").is_err());
        assert!(answer_challenge(&[0x0b; 20], &[0u8; 31]).is_err());
        assert!(answer_challenge(&[0x0b; 20], &[0u8; 33]).is_err());
    }

    #[test]
    fn generated_phone_key_secrets_have_the_slot_shape() {
        use rand::rngs::OsRng;
        let a = generate_phone_key_secret(&mut OsRng);
        let b = generate_phone_key_secret(&mut OsRng);
        assert_eq!(a.len(), CHALLENGE_RESPONSE_LEN);
        assert_ne!(a, b, "fresh secrets must not repeat");
        // And the generated secret answers challenges like a slot does.
        assert!(answer_challenge(&a, &[0u8; CHALLENGE_LEN]).is_ok());
    }
}
