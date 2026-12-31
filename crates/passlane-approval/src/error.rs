//! Error type for the approval protocol.

/// Errors produced by the approval protocol: malformed input, verification
/// failures, freshness violations, and key/encoding problems.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The wire bytes are not a well-formed envelope.
    #[error("malformed envelope: {0}")]
    Malformed(String),

    /// The envelope carries an unsupported protocol version.
    #[error(
        "unsupported envelope version {0} (this build speaks version {speaks})",
        speaks = crate::message::VERSION
    )]
    Version(u8),

    /// An approval response is sealed to the response key of the request
    /// it answers (SPEC §2). It is never sealed to, or opened with, an
    /// identity key, and nothing else is sealed to a response key.
    #[error(
        "an approval response is sealed to the response key of its request, never to an \
         identity key"
    )]
    ResponseKeyRequired,

    /// AEAD decryption failed (wrong key, tampering, or wrong recipient).
    #[error("decryption failed")]
    Decrypt,

    /// The signature is missing, malformed, or did not verify.
    #[error("signature verification failed")]
    Signature,

    /// The message nonce was already seen for this sender.
    #[error("message replayed")]
    Replay,

    /// The message expiry is in the past.
    #[error("message expired at {0}")]
    Expired(u64),

    /// The sender timestamp lies outside the allowed clock-skew window.
    #[error("message timestamp {0} outside allowed clock skew")]
    ClockSkew(u64),

    /// The message TTL (expiry - timestamp) exceeds the policy maximum.
    #[error("message TTL exceeds the policy maximum")]
    Ttl,

    /// The approval decision's timestamp falls outside the validity
    /// window of the request it answers (SPEC §4 decision-time
    /// freshness): the approver decided too early or too late.
    #[error(
        "the approval decision at {ts} falls outside the request window \
            {window_start}..={window_end}"
    )]
    DecisionOutsideWindow {
        /// The response header's authenticated timestamp.
        ts: u64,
        /// The request's creation time (minus tolerated clock skew).
        window_start: u64,
        /// The request's expiry (plus tolerated clock skew).
        window_end: u64,
    },

    /// A response was opened after the total-lifetime bound for its
    /// request (SPEC §4): late redemption is bounded so the replay
    /// window stays small.
    #[error("the response was redeemed at {now}, past the redemption deadline {deadline}")]
    RedemptionTooLate {
        /// When the receiver opened the envelope.
        now: u64,
        /// The latest acceptable redemption time.
        deadline: u64,
    },

    /// The session scope requested exceeds the policy maximum.
    #[error("session scope of {0}s exceeds the policy maximum")]
    SessionTooLong(u64),

    /// The sender key id is not pinned.
    #[error("unknown sender: key id {0} belongs to no paired phone or enrolled approval page")]
    UnknownSender(String),

    /// The envelope is addressed to a different recipient key.
    #[error("envelope is addressed to key id {0}")]
    WrongRecipient(String),

    /// The message type does not match the decoded body.
    #[error("message type {0:?} does not match the body")]
    MessageTypeMismatch(crate::message::MessageType),

    /// Key material is invalid (wrong length, not on curve, ...).
    #[error("invalid key material: {0}")]
    Key(String),

    /// Hex or base64url decoding failed.
    #[error("encoding error: {0}")]
    Encoding(String),

    /// An I/O error (nonce store, key store).
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// The file of a [`FileNonceStore`](crate::replay::FileNonceStore)
    /// is there and is not a nonce store: it does not parse. Nothing is
    /// wrong with the message that was being opened, and no message can
    /// be checked until the file is replaced. Moving it aside starts a new
    /// store, which has forgotten the messages it had seen: one that is
    /// still inside its validity window would be accepted once more.
    #[error("the replay store file '{path}' cannot be read as a replay store ({reason})")]
    ReplayStore {
        /// The store's file.
        path: String,
        /// What the parser said.
        reason: String,
    },

    /// An approval request asks for an operation this build does not
    /// know: it comes from a newer build of the requester. Nothing of
    /// it is answered; the side that read it is the one to update.
    #[error(
        "the request asks for an operation this version does not know ('{0}'): it comes from a \
         newer version of the requester, and nothing was answered"
    )]
    UnknownOperation(String),

    /// JSON (de)serialization failed.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    /// The HPKE layer rejected the operation.
    #[error("hpke error: {0}")]
    Hpke(String),

    /// A WebAuthn assertion failed verification.
    #[error("webauthn assertion rejected: {0}")]
    Webauthn(String),

    /// A pairing envelope was rejected.
    #[error("pairing rejected: {0}")]
    Pairing(String),
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;
