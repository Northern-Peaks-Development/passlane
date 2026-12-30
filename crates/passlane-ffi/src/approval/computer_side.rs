//! The exports only the computer's side of the protocol uses
//! (passlane#212): sealing a pairing request, opening a pairing response,
//! computing a key id from a bare public key, the ceremony policy and the
//! enrollment checks of the approval page.
//!
//! The app is the phone's side and calls none of them, so the library it
//! ships is built without them: they exist only with the `computer-side`
//! cargo feature, which is off by default. This crate's own tests build
//! with it (the dev-dependency on the crate itself in `Cargo.toml`), and
//! so does the framework the app's unit tests link
//! (`make ios-framework-tests`), where they play the computer in a
//! round trip.
//!
//! Everything here is re-exported from [`crate::approval`], so the Rust
//! paths and the generated Swift names are those of the other exports.

use std::sync::Arc;

use passlane_approval::keys::PublicKey;
use passlane_approval::message::Body;
use passlane_approval::pairing::{open_pairing_response, seal_pairing_request};
use passlane_approval::policy::Policy;
use passlane_approval::webauthn;
use rand::rngs::OsRng;

use super::{
    ApprovalDeviceInfo, ApprovalError, ApprovalIdentity, ApprovalNonceStore,
    ApprovalPairingHandshake, ApprovalPolicy, pairing_secret, parse_envelope,
};

/// The ceremony policy: the default numbers with the longer single-shot
/// TTL for `enroll_key` and `save` requests, whose relay round trip
/// includes printing a recovery sheet and finding a terminal.
#[uniffi::export]
pub fn approval_ceremony_policy() -> ApprovalPolicy {
    Policy::default().for_ceremony().into()
}

/// Compute a key id the way the protocol routes and pins: the first 8
/// bytes of `SHA-256(purpose ‖ public_key)` as hex (16 characters).
/// `purpose` is `"enc"` for encryption keys and `"sig"` for signing
/// keys; `public_key` is the 65-byte SEC1 key.
#[uniffi::export]
pub fn approval_kid(purpose: String, public_key: Vec<u8>) -> Result<String, ApprovalError> {
    PublicKey::from_bytes(&public_key)?;
    Ok(passlane_approval::keys::kid(
        purpose.as_bytes(),
        &public_key,
    ))
}

/// Seal a pairing request under the pairing secret, signed by `identity`
/// (the CLI role of the ceremony; the app side opens it with
/// [`approval_open_pairing_request`][super::approval_open_pairing_request]). Returns the base64url envelope.
#[uniffi::export]
pub fn approval_seal_pairing_request(
    identity: Arc<ApprovalIdentity>,
    secret: Vec<u8>,
    device: ApprovalDeviceInfo,
    now: u64,
    policy: ApprovalPolicy,
) -> Result<String, ApprovalError> {
    let secret = pairing_secret(secret)?;
    let envelope = seal_pairing_request(
        &mut OsRng,
        &secret,
        &identity.keys,
        device.into(),
        now,
        &policy.to_protocol(),
    )?;
    Ok(envelope.to_base64url())
}

/// Open a pairing response (the CLI role; exposed for symmetry and the
/// round-trip tests — the app never receives one). Verification is by
/// the pairing channel: HPKE to our key, the signature of the key the
/// body declares, and the HMAC binding proof under the QR-borne secret.
#[uniffi::export]
pub fn approval_open_pairing_response(
    identity: Arc<ApprovalIdentity>,
    secret: Vec<u8>,
    envelope: String,
    now: u64,
    policy: ApprovalPolicy,
    nonces: Arc<ApprovalNonceStore>,
) -> Result<ApprovalPairingHandshake, ApprovalError> {
    let secret = pairing_secret(secret)?;
    let envelope = parse_envelope(&envelope)?;
    nonces.with_inner(|store| {
        let (body, pin) = open_pairing_response(
            &identity.keys,
            &secret,
            &envelope,
            now,
            &policy.to_protocol(),
            store,
        )?;
        // Unreachable in practice: open_pairing_response validates the
        // body's message type — but this boundary never coerces.
        let device = match &*body {
            Body::PairingResponse { device, .. } => ApprovalDeviceInfo::from(device),
            _ => {
                return Err(ApprovalError::Malformed {
                    message: "the envelope does not carry a pairing response".to_string(),
                });
            }
        };
        store.save()?;
        Ok(ApprovalPairingHandshake {
            device,
            sender: pin.into(),
        })
    })
}

/// The Phase 0 enrollment challenge: base64url of the SHA-256 of the
/// label `passlane-enrollment-challenge/v2`, `enrollment_nonce`,
/// `ecdh_public_key`, `cli_enc_pub` and `cli_sig_pub`, each preceded by
/// its length (SPEC §6) — the value the binding passkey assertion signs,
/// and the relay-swap defense (every key is covered). All parameters are
/// raw bytes; `ecdh_public_key` is the enrolling approver's HPKE key.
#[uniffi::export]
pub fn approval_enrollment_challenge(
    enrollment_nonce: Vec<u8>,
    ecdh_public_key: Vec<u8>,
    cli_enc_pub: Vec<u8>,
    cli_sig_pub: Vec<u8>,
) -> String {
    webauthn::enrollment_challenge(
        &enrollment_nonce,
        &ecdh_public_key,
        &cli_enc_pub,
        &cli_sig_pub,
    )
}

/// The Phase 0 enrollment confirmation code: twelve digits in two
/// six-digit groups, derived from the enrollment nonce of this run and
/// **both** parties' public keys. The terminal derives it from its own
/// nonce and identity plus the pasted enrollment blob's keys; the
/// approver derives it from the link's nonce and CLI keys plus its own.
/// The human compares the two displays before anything is pinned — a
/// substituted responder produces a different code.
#[uniffi::export]
pub fn approval_enrollment_confirmation_code(
    enrollment_nonce: Vec<u8>,
    cli_enc_pub: Vec<u8>,
    cli_sig_pub: Vec<u8>,
    responder_enc_pub: Vec<u8>,
    responder_sig_pub: Vec<u8>,
) -> String {
    webauthn::enrollment_confirmation_code(
        &enrollment_nonce,
        &cli_enc_pub,
        &cli_sig_pub,
        &responder_enc_pub,
        &responder_sig_pub,
    )
}

/// Verify a WebAuthn assertion (the Phase 0 page's approvers): the
/// client data's type, challenge and origin, the RP-id hash and
/// user-present flag in the authenticator data, and the credential-key
/// signature. `passkey_public` is the pinned 65-byte SEC1 key;
/// `authenticator_data` / `client_data_json` / `signature_der` are the
/// assertion's raw outputs; `expected_challenge` is the base64url
/// challenge the relying party issued (for envelopes: the transcript
/// challenge the protocol crate derives).
#[uniffi::export]
pub fn approval_verify_webauthn_assertion(
    passkey_public: Vec<u8>,
    rp_id: String,
    origin: String,
    authenticator_data: Vec<u8>,
    client_data_json: Vec<u8>,
    signature_der: Vec<u8>,
    expected_challenge: String,
) -> Result<(), ApprovalError> {
    let passkey = PublicKey::from_bytes(&passkey_public)?.verifying_key()?;
    let assertion = webauthn::WebauthnAssertion::from_raw(
        &authenticator_data,
        &client_data_json,
        &signature_der,
    );
    webauthn::verify_assertion(&passkey, &rp_id, &origin, &assertion, &expected_challenge)?;
    Ok(())
}
