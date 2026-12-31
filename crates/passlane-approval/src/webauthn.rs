//! WebAuthn assertion verification — the Phase 0 bootstrap.
//!
//! Before the iOS app exists, the approver is a passkey on the static
//! approval page. The page produces a WebAuthn `get` assertion whose
//! **challenge** is the envelope's [`Envelope::webauthn_challenge()`], so the
//! hardware-backed signature commits to the exact message bytes.
//!
//! The CLI verifies:
//!
//! 1. `clientDataJSON.type == "webauthn.get"`
//! 2. `clientDataJSON.challenge` equals the expected challenge
//! 3. `clientDataJSON.origin` equals the pinned page origin
//! 4. `clientDataJSON.crossOrigin` is absent or `false`: the assertion was
//!    asked for by the page itself, in a window of its own, and not by a
//!    frame of the page that another site embeds
//! 5. `authenticator_data.rp_id_hash == SHA-256(rp_id)`
//! 6. the user-present (UP) flag is set
//! 7. the ECDSA-P256/SHA-256 signature over
//!    `authenticator_data || SHA-256(client_data_json)` verifies under the
//!    pinned passkey public key
//!
//! The check is for presence, not for verification: the user-verified
//! (UV) flag is not required, so a security key without a PIN can approve
//! (SPEC §6).
//!
//! Enrollment (converting the passkey's COSE key into the pinned
//! [`crate::keys::PublicKey`]) is a CLI-side concern tracked in passlane#51;
//! this module verifies assertions once the key is pinned.

use p256::ecdsa::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::encoding::{base64url_decode, base64url_encode};
use crate::error::{Error, Result};

/// A serialized WebAuthn assertion, as produced by
/// `navigator.credentials.get()` on the approval page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebauthnAssertion {
    /// `authenticatorData`, base64url.
    pub authenticator_data: String,
    /// `clientDataJSON`, base64url.
    pub client_data_json: String,
    /// The `signature` (DER ECDSA), base64url.
    pub signature: String,
}

impl WebauthnAssertion {
    /// Build from the raw WebAuthn outputs (helper for the FFI/Swift side).
    pub fn from_raw(
        authenticator_data: &[u8],
        client_data_json: &[u8],
        signature_der: &[u8],
    ) -> Self {
        Self {
            authenticator_data: base64url_encode(authenticator_data),
            client_data_json: base64url_encode(client_data_json),
            signature: base64url_encode(signature_der),
        }
    }
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    /// `true` when the assertion was made in a frame whose top-level page
    /// is another origin. Browsers leave it out or send `false` otherwise.
    #[serde(default, rename = "crossOrigin")]
    cross_origin: bool,
}

/// Verify an assertion per the module docs. `expected_challenge` is the
/// base64url challenge the relying party (here: the CLI) issued.
pub fn verify_assertion(
    passkey: &VerifyingKey,
    rp_id: &str,
    origin: &str,
    assertion: &WebauthnAssertion,
    expected_challenge: &str,
) -> Result<()> {
    let cd_bytes = base64url_decode(&assertion.client_data_json)
        .map_err(|e| Error::Webauthn(format!("client data: {e}")))?;
    let client_data: ClientData = serde_json::from_slice(&cd_bytes)
        .map_err(|e| Error::Webauthn(format!("client data is not valid JSON: {e}")))?;

    if client_data.kind != "webauthn.get" {
        return Err(Error::Webauthn(format!(
            "unexpected client data type '{}'",
            client_data.kind
        )));
    }
    if !constant_time_eq(
        client_data.challenge.as_bytes(),
        expected_challenge.as_bytes(),
    ) {
        return Err(Error::Webauthn("challenge mismatch".into()));
    }
    if client_data.origin != origin {
        return Err(Error::Webauthn(format!(
            "origin '{}' does not match the enrolled '{}'",
            client_data.origin, origin
        )));
    }
    if client_data.cross_origin {
        return Err(Error::Webauthn(
            "the assertion was made in a frame of another site, not on the approval page itself"
                .into(),
        ));
    }

    let auth_data = base64url_decode(&assertion.authenticator_data)
        .map_err(|e| Error::Webauthn(format!("authenticator data: {e}")))?;
    if auth_data.len() < 37 {
        return Err(Error::Webauthn("authenticator data too short".into()));
    }
    let rp_id_hash = crate::crypto::sha256(rp_id.as_bytes());
    if auth_data[..32] != rp_id_hash {
        return Err(Error::Webauthn("relying party id hash mismatch".into()));
    }
    let flags = auth_data[32];
    if flags & 0x01 == 0 {
        return Err(Error::Webauthn("user presence flag not set".into()));
    }

    // WebAuthn signs authenticator_data || SHA-256(client_data_json).
    // `verify_prehash` takes raw digest bytes, decoupling us from the exact
    // `digest` crate version the ecdsa stack links against.
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(&auth_data);
    digest.update(Sha256::digest(&cd_bytes));
    let prehash = digest.finalize();
    let sig_bytes = base64url_decode(&assertion.signature)
        .map_err(|e| Error::Webauthn(format!("signature: {e}")))?;
    let sig = Signature::from_der(&sig_bytes)
        .map_err(|_| Error::Webauthn("signature is not valid DER".into()))?;
    passkey
        .verify_prehash(&prehash, &sig)
        .map_err(|_| Error::Webauthn("signature does not verify".into()))
}

/// Label of the enrollment challenge's input.
const ENROLLMENT_CHALLENGE_LABEL: &[u8] = b"passlane-enrollment-challenge/v2";
/// Label of the enrollment confirmation code's input.
const ENROLLMENT_CODE_LABEL: &[u8] = b"passlane-enrollment-code/v2";

/// The Phase 0 **enrollment** challenge (SPEC §6): the binding assertion
/// is a `credentials.get()` whose challenge is
/// `base64url(SHA-256(framed("passlane-enrollment-challenge/v2",
/// enrollment_nonce, ECDH_public_key, cli_enc_pub, cli_sig_pub)))`, where
/// `framed` puts its length, as four big-endian bytes, before the label
/// and before each field.
///
/// The credential-key signature over this value is what vouches that the
/// passkey (and the human behind it) binds to this exact ECDH encryption
/// key. The CLI's two public keys are covered too: a relay that swaps the
/// link's key material (`c=`/`s=`) would otherwise leave the page trusting
/// the relay's "CLI" identity, whose signatures could then dress up a
/// forged request with a real pending request's id. The CLI recomputes
/// the challenge from **its own** identity keys, never from the link.
///
/// The label keeps the two things a passkey of the page signs apart: an
/// enrollment challenge is never the challenge of an envelope
/// ([`crate::envelope::Envelope::webauthn_challenge`]), whose input
/// begins with the envelope's magic bytes.
pub fn enrollment_challenge(
    enrollment_nonce: &[u8],
    ecdh_public_key: &[u8],
    cli_enc_pub: &[u8],
    cli_sig_pub: &[u8],
) -> String {
    let input = crate::crypto::framed(
        ENROLLMENT_CHALLENGE_LABEL,
        &[enrollment_nonce, ecdh_public_key, cli_enc_pub, cli_sig_pub],
    );
    base64url_encode(&crate::crypto::sha256(&input))
}

/// The Phase 0 **enrollment** confirmation code (SPEC §5's human check,
/// adapted where no pairing secret exists): twelve digits in two
/// six-digit groups, derived from the **enrollment nonce** of this run
/// and **both parties' public keys** — the CLI's encryption and verifying
/// keys and the enrolled page's two keys — as
/// `SHA-256(framed("passlane-enrollment-code/v2", enrollment_nonce,
/// cli_enc, cli_sig, page_enc, page_sig))`.
///
/// The terminal derives it from its own nonce and identity plus the keys
/// in the pasted enrollment blob; the page derives it from the link's
/// nonce and CLI keys plus its own keys. The human compares the two
/// displays before the CLI persists anything: a blob from another page
/// than the one in the person's hand gives the terminal a *different*
/// code than that page shows, so the pin is refused. The nonce makes the
/// code one of this enrollment: the same keys in another run show other
/// digits. There is no secret in the derivation — the out-of-band channel
/// is the human comparing the two devices' displays, exactly as in SPEC
/// §5's mutual code.
pub fn enrollment_confirmation_code(
    enrollment_nonce: &[u8],
    cli_enc: &[u8],
    cli_sig: &[u8],
    page_enc: &[u8],
    page_sig: &[u8],
) -> String {
    let input = crate::crypto::framed(
        ENROLLMENT_CODE_LABEL,
        &[enrollment_nonce, cli_enc, cli_sig, page_enc, page_sig],
    );
    crate::crypto::format_code(&crate::crypto::sha256(&input))
}

/// Constant-time byte-string comparison (lengths are public here).
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{Signature, SigningKey};
    use rand::rngs::OsRng;

    const RP_ID: &str = "approve.passlane.test";
    const ORIGIN: &str = "https://approve.passlane.test";

    /// p256's `SigningKey::random` wants its own rand_core version; build
    /// keys from scalars we generate ourselves instead.
    fn random_signing_key() -> SigningKey {
        let sk = crate::crypto::random_secret_key(&mut OsRng).unwrap();
        SigningKey::from(&sk)
    }

    fn make_assertion(
        signing: &SigningKey,
        challenge: &str,
        origin: &str,
        rp_id: &str,
    ) -> WebauthnAssertion {
        let client_data_json =
            format!(r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{origin}"}}"#);
        sign_assertion(signing, rp_id, 0x01, &client_data_json) // UP flag
    }

    /// An assertion over the given client data, as the authenticator
    /// signs it: whatever the browser put there is covered by the
    /// signature.
    fn sign_assertion(
        signing: &SigningKey,
        rp_id: &str,
        flags: u8,
        client_data_json: &str,
    ) -> WebauthnAssertion {
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        use sha2::{Digest, Sha256};
        let rp_hash = Sha256::digest(rp_id.as_bytes());
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(flags);
        auth_data.extend_from_slice(&0u32.to_be_bytes()); // sign count

        let mut digest = Sha256::new();
        digest.update(&auth_data);
        digest.update(Sha256::digest(client_data_json.as_bytes()));
        let sig: Signature = signing
            .sign_prehash(&digest.finalize())
            .expect("signing succeeds");
        WebauthnAssertion::from_raw(
            &auth_data,
            client_data_json.as_bytes(),
            sig.to_der().as_bytes(),
        )
    }

    #[test]
    fn valid_assertion_verifies() {
        let passkey = random_signing_key();
        let challenge = "c-freejOBBZtFkVCmM4soo0nOsrjvaPsdGM9fDpyKcNs";
        let assertion = make_assertion(&passkey, challenge, ORIGIN, RP_ID);
        verify_assertion(
            passkey.verifying_key(),
            RP_ID,
            ORIGIN,
            &assertion,
            challenge,
        )
        .unwrap();
    }

    #[test]
    fn wrong_challenge_rejected() {
        let passkey = random_signing_key();
        let assertion = make_assertion(
            &passkey,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            ORIGIN,
            RP_ID,
        );
        assert!(
            verify_assertion(
                passkey.verifying_key(),
                RP_ID,
                ORIGIN,
                &assertion,
                "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            )
            .is_err()
        );
    }

    #[test]
    fn wrong_origin_rejected() {
        let passkey = random_signing_key();
        let challenge = "challenge-value";
        let assertion = make_assertion(&passkey, challenge, "https://evil.example", RP_ID);
        assert!(
            verify_assertion(
                passkey.verifying_key(),
                RP_ID,
                ORIGIN,
                &assertion,
                challenge
            )
            .is_err()
        );
    }

    #[test]
    fn wrong_rp_id_rejected() {
        let passkey = random_signing_key();
        let challenge = "challenge-value";
        let assertion = make_assertion(&passkey, challenge, ORIGIN, "evil.example");
        assert!(
            verify_assertion(
                passkey.verifying_key(),
                RP_ID,
                ORIGIN,
                &assertion,
                challenge
            )
            .is_err()
        );
    }

    #[test]
    fn signature_by_other_key_rejected() {
        let passkey = random_signing_key();
        let impostor = random_signing_key();
        let challenge = "challenge-value";
        let assertion = make_assertion(&impostor, challenge, ORIGIN, RP_ID);
        assert!(
            verify_assertion(
                passkey.verifying_key(),
                RP_ID,
                ORIGIN,
                &assertion,
                challenge
            )
            .is_err()
        );
    }

    #[test]
    fn wrong_type_rejected() {
        let passkey = random_signing_key();
        let challenge = "challenge-value";
        let mut assertion = make_assertion(&passkey, challenge, ORIGIN, RP_ID);
        assertion.client_data_json = base64url_encode(
            format!(
                r#"{{"type":"webauthn.create","challenge":"{challenge}","origin":"{ORIGIN}"}}"#
            )
            .as_bytes(),
        );
        assert!(
            verify_assertion(
                passkey.verifying_key(),
                RP_ID,
                ORIGIN,
                &assertion,
                challenge
            )
            .is_err()
        );
    }

    /// The client data of a browser, with the `crossOrigin` member (and
    /// what else is given) after the three members every assertion has.
    fn client_data(challenge: &str, rest: &str) -> String {
        format!(r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{ORIGIN}"{rest}}}"#)
    }

    #[test]
    fn assertion_made_in_a_frame_of_another_site_is_refused() {
        let passkey = random_signing_key();
        let challenge = "challenge-value";
        // What a browser writes when the page that asked is a frame: the
        // origin is the page's own, and the top-level page is named.
        let framed = client_data(
            challenge,
            r#","crossOrigin":true,"topOrigin":"https://elsewhere.example""#,
        );
        let assertion = sign_assertion(&passkey, RP_ID, 0x05, &framed);
        let err = verify_assertion(
            passkey.verifying_key(),
            RP_ID,
            ORIGIN,
            &assertion,
            challenge,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("frame of another site"),
            "the refusal says why: {err}"
        );
        // Without a top origin too: the flag alone decides.
        let framed = client_data(challenge, r#","crossOrigin":true"#);
        let assertion = sign_assertion(&passkey, RP_ID, 0x05, &framed);
        assert!(
            verify_assertion(
                passkey.verifying_key(),
                RP_ID,
                ORIGIN,
                &assertion,
                challenge
            )
            .is_err()
        );
    }

    #[test]
    fn assertion_made_on_the_page_itself_verifies_with_or_without_the_member() {
        let passkey = random_signing_key();
        let challenge = "challenge-value";
        // Browsers differ: some write `"crossOrigin":false`, some leave
        // the member out, and all may add members of their own.
        for rest in [
            "",
            r#","crossOrigin":false"#,
            r#","crossOrigin":false,"other_keys_can_be_added_here":"do not compare""#,
        ] {
            let assertion = sign_assertion(&passkey, RP_ID, 0x05, &client_data(challenge, rest));
            verify_assertion(
                passkey.verifying_key(),
                RP_ID,
                ORIGIN,
                &assertion,
                challenge,
            )
            .unwrap_or_else(|e| panic!("client data with '{rest}': {e}"));
        }
    }

    #[test]
    fn cross_origin_member_that_is_no_boolean_is_refused() {
        let passkey = random_signing_key();
        let challenge = "challenge-value";
        for rest in [
            r#","crossOrigin":"true""#,
            r#","crossOrigin":1"#,
            r#","crossOrigin":null"#,
        ] {
            let assertion = sign_assertion(&passkey, RP_ID, 0x05, &client_data(challenge, rest));
            assert!(
                verify_assertion(
                    passkey.verifying_key(),
                    RP_ID,
                    ORIGIN,
                    &assertion,
                    challenge
                )
                .is_err(),
                "client data with '{rest}'"
            );
        }
    }

    #[test]
    fn presence_is_enough_and_verification_is_not_required() {
        let passkey = random_signing_key();
        let challenge = "challenge-value";
        let data = client_data(challenge, "");
        // UP alone (a security key without a PIN), and UP with UV (a
        // platform passkey): both approve.
        for flags in [0x01u8, 0x05] {
            let assertion = sign_assertion(&passkey, RP_ID, flags, &data);
            verify_assertion(
                passkey.verifying_key(),
                RP_ID,
                ORIGIN,
                &assertion,
                challenge,
            )
            .unwrap_or_else(|e| panic!("flags {flags:#04x}: {e}"));
        }
        // UV without UP is no presence, and neither is no flag at all.
        for flags in [0x04u8, 0x00] {
            let assertion = sign_assertion(&passkey, RP_ID, flags, &data);
            assert!(
                verify_assertion(
                    passkey.verifying_key(),
                    RP_ID,
                    ORIGIN,
                    &assertion,
                    challenge
                )
                .is_err(),
                "flags {flags:#04x}"
            );
        }
    }

    /// `framed`, written out: four big-endian length bytes before the
    /// label and before each field.
    fn framed_by_hand(label: &[u8], fields: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for part in std::iter::once(&label).chain(fields) {
            out.extend_from_slice(&(part.len() as u32).to_be_bytes());
            out.extend_from_slice(part);
        }
        out
    }

    #[test]
    fn enrollment_challenge_matches_spec_construction() {
        // SPEC §6: base64url(SHA-256(framed(label, nonce, ECDH pub, CLI
        // keys))). Deterministic construction, so both sides (CLI and
        // page) derive the identical value from the same inputs.
        let nonce = [0x0au8; 16];
        let ecdh_pub = [0x04u8; 65];
        let cli_enc = [0x11u8; 65];
        let cli_sig = [0x22u8; 65];
        let challenge = enrollment_challenge(&nonce, &ecdh_pub, &cli_enc, &cli_sig);

        use sha2::{Digest, Sha256};
        let input = framed_by_hand(
            b"passlane-enrollment-challenge/v2",
            &[&nonce, &ecdh_pub, &cli_enc, &cli_sig],
        );
        assert_eq!(
            challenge,
            crate::encoding::base64url_encode(&Sha256::digest(&input))
        );
        // The value the page's tests expect for the same inputs
        // (page/js/tests.js).
        assert_eq!(challenge, "agkh7v9DfjBXPN-q3uBZPpC-IATCN-DDRv4S7VGks_w");
        // Bound to every input: swapping either side's keys must change it
        // (the relay-swap defense).
        assert_ne!(
            challenge,
            enrollment_challenge(&[0x0b; 16], &ecdh_pub, &cli_enc, &cli_sig)
        );
        assert_ne!(
            challenge,
            enrollment_challenge(&nonce, &[0x05; 65], &cli_enc, &cli_sig)
        );
        assert_ne!(
            challenge,
            enrollment_challenge(&nonce, &ecdh_pub, &[0x33; 65], &cli_sig)
        );
        assert_ne!(
            challenge,
            enrollment_challenge(&nonce, &ecdh_pub, &[0x44; 65], &cli_sig)
        );
        assert_ne!(
            challenge,
            enrollment_challenge(&nonce, &ecdh_pub, &cli_enc, &[0x44; 65])
        );
        // The same bytes divided differently between two fields.
        assert_ne!(
            enrollment_challenge(b"ab", b"c", b"d", b"e"),
            enrollment_challenge(b"a", b"bc", b"d", b"e")
        );
        // It is a valid unpadded base64url string of a 32-byte digest.
        assert_eq!(
            crate::encoding::base64url_decode(&challenge).unwrap().len(),
            32
        );
        assert!(!challenge.contains('='));
    }

    /// The passkey of the page signs two kinds of challenge. The input of
    /// an envelope's begins with the envelope magic, the input of an
    /// enrollment's with a length and its label: one is never the other.
    #[test]
    fn enrollment_challenge_input_is_not_an_envelope_transcript() {
        let input = framed_by_hand(ENROLLMENT_CHALLENGE_LABEL, &[]);
        assert_eq!(&input[..4], &[0, 0, 0, 32]);
        assert!(!input.starts_with(b"PLAP"));
        // And the code has a label of its own.
        assert_ne!(ENROLLMENT_CHALLENGE_LABEL, ENROLLMENT_CODE_LABEL);
    }

    #[test]
    fn enrollment_confirmation_code_is_stable_and_binds_the_nonce_and_all_four_keys() {
        let n = [0x0au8; 16];
        let (a, b, c, d) = ([0x01u8; 65], [0x02u8; 65], [0x03u8; 65], [0x04u8; 65]);
        let code = enrollment_confirmation_code(&n, &a, &b, &c, &d);
        // Twelve digits in two six-digit groups.
        assert_eq!(code.len(), 13);
        assert_eq!(code.as_bytes()[6], b'-');
        assert!(code.bytes().all(|b| b.is_ascii_digit() || b == b'-'));
        // Deterministic, and the value the page's tests expect for the
        // same inputs (page/js/tests.js).
        assert_eq!(code, enrollment_confirmation_code(&n, &a, &b, &c, &d));
        assert_eq!(code, "930871-601747");
        // Bound to the run: another nonce, other digits.
        assert_ne!(
            code,
            enrollment_confirmation_code(&[0x0b; 16], &a, &b, &c, &d)
        );
        // Bound to every key: substituting either party's key material
        // changes the code (the human comparison catches substitution).
        let other = [0x09u8; 65];
        assert_ne!(code, enrollment_confirmation_code(&n, &other, &b, &c, &d));
        assert_ne!(code, enrollment_confirmation_code(&n, &a, &other, &c, &d));
        assert_ne!(code, enrollment_confirmation_code(&n, &a, &b, &other, &d));
        assert_ne!(code, enrollment_confirmation_code(&n, &a, &b, &c, &other));
        // Order matters — swapping the parties' keys is a different pin.
        assert_ne!(code, enrollment_confirmation_code(&n, &c, &d, &a, &b));
        // The same bytes divided differently between two fields.
        assert_ne!(
            enrollment_confirmation_code(b"n", b"ab", b"c", b"d", b"e"),
            enrollment_confirmation_code(b"n", b"a", b"bc", b"d", b"e")
        );
    }
}
