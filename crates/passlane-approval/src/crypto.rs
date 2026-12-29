//! Cryptographic building blocks: the HPKE suite, P-256 helpers, the
//! pairing pre-shared-key seal/open, and signature verification.

use hkdf::Hkdf;
use p256::{SecretKey, ecdsa::VerifyingKey};
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// Wire type alias: HPKE opaque key bytes (public = 65-byte SEC1 for P-256,
/// private = 32-byte scalar).
pub type HpkeBytes = Vec<u8>;

/// Domain-separation string prefixing every HPKE `info` input.
const INFO_PREFIX: &[u8] = b"passlane-approval/v1";

/// Salt for the pairing pre-shared key derivation (see `pairing.rs`).
const PAIRING_SALT: &[u8] = b"passlane-pairing/v1";

fn suite() -> hpke_rs::Hpke<hpke_rs::rustcrypto::HpkeRustCrypto> {
    use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
    hpke_rs::Hpke::new(
        hpke_rs::Mode::Base,
        KemAlgorithm::DhKemP256,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::Aes256Gcm,
    )
}

/// Random valid P-256 secret key (rejection-sampled uniform scalar).
pub(crate) fn random_secret_key(rng: &mut (impl CryptoRng + RngCore)) -> Result<SecretKey> {
    let mut scratch = Zeroizing::new([0u8; 32]);
    loop {
        rng.fill_bytes(&mut scratch[..]);
        if let Ok(key) = SecretKey::from_slice(&scratch[..]) {
            return Ok(key);
        }
    }
}

/// Validate that `bytes` is a usable 32-byte P-256 scalar.
pub(crate) fn validate_secret_scalar(bytes: &[u8]) -> Result<()> {
    if bytes.len() != 32 {
        return Err(Error::Key(format!(
            "P-256 private key must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    SecretKey::from_slice(bytes)
        .map(|_| ())
        .map_err(|_| Error::Key("scalar is not a valid P-256 key".into()))
}

pub(crate) fn secret_key_from_bytes(bytes: &[u8]) -> Result<SecretKey> {
    validate_secret_scalar(bytes)?;
    SecretKey::from_slice(bytes).map_err(|_| Error::Key("invalid secret key".into()))
}

/// Derive the 65-byte uncompressed SEC1 public key of a 32-byte scalar.
pub(crate) fn encryption_public(secret: &[u8]) -> [u8; 65] {
    let key = SecretKey::from_slice(secret).expect("validated earlier");
    let bytes = key.public_key().to_sec1_bytes();
    bytes
        .as_ref()
        .try_into()
        .expect("P-256 public keys are 65 bytes uncompressed")
}

/// HPKE single-shot seal to `recipient_public` (65-byte SEC1).
///
/// `info` binds the message type; `aad` is the cleartext envelope prefix,
/// which binds the header to the ciphertext.
pub(crate) fn hpke_seal(
    recipient_public: &[u8],
    msg_type: u8,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let info = info_for(msg_type);
    let mut hpke = suite();
    let pk = hpke_rs::HpkePublicKey::from(recipient_public.to_vec());
    let (enc, ct) = hpke
        .seal(&pk, &info, aad, plaintext, None, None, None)
        .map_err(|e| Error::Hpke(format!("seal: {e}")))?;
    Ok((enc, ct))
}

/// HPKE single-shot open with a 32-byte scalar private key.
pub(crate) fn hpke_open(
    enc: &[u8],
    recipient_secret: &[u8],
    msg_type: u8,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let info = info_for(msg_type);
    let hpke = suite();
    let sk = hpke_rs::HpkePrivateKey::from(recipient_secret.to_vec());
    hpke.open(enc, &sk, &info, aad, ciphertext, None, None, None)
        .map_err(|_| Error::Decrypt)
}

fn info_for(msg_type: u8) -> Vec<u8> {
    let mut info = INFO_PREFIX.to_vec();
    info.push(msg_type);
    info
}

/// AES-256-GCM seal under a key derived from the pairing secret.
///
/// Returns `nonce || ciphertext` (12-byte nonce prefix).
pub(crate) fn psk_seal(
    secret: &[u8; 32],
    msg_type: u8,
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut (impl CryptoRng + RngCore),
) -> Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    let key = Zeroizing::new(pairing_key(secret, msg_type));
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).expect("32-byte key");
    let mut nonce_bytes = [0u8; 12];
    rng.fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Decrypt)?;
    let mut out = nonce_bytes.to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

/// AES-256-GCM open for a `nonce || ciphertext` blob under the pairing key.
pub(crate) fn psk_open(
    secret: &[u8; 32],
    msg_type: u8,
    aad: &[u8],
    blob: &[u8],
) -> Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    if blob.len() < 12 + 16 {
        return Err(Error::Decrypt);
    }
    let (nonce, ct) = blob.split_at(12);
    let key = Zeroizing::new(pairing_key(secret, msg_type));
    let cipher = Aes256Gcm::new_from_slice(key.as_ref()).expect("32-byte key");
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| Error::Decrypt)
}

fn pairing_key(secret: &[u8; 32], msg_type: u8) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(PAIRING_SALT), secret);
    let mut key = [0u8; 32];
    let mut info = INFO_PREFIX.to_vec();
    info.push(msg_type);
    hk.expand(&info, &mut key)
        .expect("32 bytes fits HKDF-SHA256 output");
    key
}

/// Key that binds a pairing response to the QR-borne pairing secret.
fn pairing_binding_key(secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(PAIRING_SALT), secret);
    let mut key = [0u8; 32];
    hk.expand(b"response-binding", &mut key)
        .expect("32 bytes fits HKDF-SHA256 output");
    Zeroizing::new(key)
}

/// Key for the human-verified display code.
fn pairing_display_key(secret: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(PAIRING_SALT), secret);
    let mut key = [0u8; 32];
    hk.expand(b"display-code", &mut key)
        .expect("32 bytes fits HKDF-SHA256 output");
    Zeroizing::new(key)
}

/// The confirmation codes have twelve digits (two six-digit groups).
const CODE_MODULUS: u64 = 1_000_000_000_000;

/// Label of the first confirmation code's input.
const CONFIRMATION_CODE_LABEL: &[u8] = b"passlane-pairing/confirmation-code/v2";
/// Label of the mutual confirmation code's input.
const MUTUAL_CODE_LABEL: &[u8] = b"passlane-pairing/mutual-confirmation-code/v2";
/// Label of the binding proof's input.
const BINDING_PROOF_LABEL: &[u8] = b"passlane-pairing/response-binding/v2";

/// One unambiguous byte string from a label and a list of fields: each of
/// them, the label first, is preceded by its length as four big-endian
/// bytes. Two different lists never give the same bytes, wherever the
/// boundaries between their fields lie, and no input under one label is
/// an input under another.
pub(crate) fn framed(label: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let len = 4 + label.len() + fields.iter().map(|f| 4 + f.len()).sum::<usize>();
    let mut out = Vec::with_capacity(len);
    for part in std::iter::once(&label).chain(fields) {
        let part_len = u32::try_from(part.len()).expect("a field is far shorter than 4 GiB");
        out.extend_from_slice(&part_len.to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// A public key as the codes and the proof read it: the lower-case hex
/// text the message bodies carry.
fn key_text(hex: &str) -> Vec<u8> {
    hex.to_ascii_lowercase().into_bytes()
}

/// Twelve digits from the first eight bytes of a digest, as `123456-789012`.
pub(crate) fn format_code(digest: &[u8]) -> String {
    let n = u64::from_be_bytes(digest[..8].try_into().expect("8 bytes")) % CODE_MODULUS;
    format!("{:06}-{:06}", n / 1_000_000, n % 1_000_000)
}

/// A pairing confirmation code (SPEC §5): Argon2id, with the parameters
/// fixed in [`crate::policy`], over the display key of the pairing secret
/// and a salt that is the SHA-256 of the framed label and keys.
///
/// The derivation is slow and takes 64 MiB on purpose. A code has twelve
/// digits, so what keeps another secret or another key from being found
/// that shows the same digits is the cost of each attempt: one Argon2id
/// computation, a few tenths of a second of one core and 64 MiB. The keys are part of
/// the salt, so an attempt with other keys is a computation of its own.
fn pairing_code(secret: &[u8; 32], label: &[u8], keys: &[&[u8]]) -> String {
    use crate::policy::{PAIRING_CODE_LANES, PAIRING_CODE_MEMORY_KIB, PAIRING_CODE_PASSES};
    let salt = sha256(&framed(label, keys));
    let config = argon2::Config {
        variant: argon2::Variant::Argon2id,
        version: argon2::Version::Version13,
        mem_cost: PAIRING_CODE_MEMORY_KIB,
        time_cost: PAIRING_CODE_PASSES,
        lanes: PAIRING_CODE_LANES,
        hash_length: 32,
        ..argon2::Config::default()
    };
    let digest = Zeroizing::new(
        argon2::hash_raw(pairing_display_key(secret).as_ref(), &salt, &config)
            .expect("fixed, valid Argon2id parameters"),
    );
    format_code(&digest)
}

/// The first confirmation code, bound to the **CLI identity being
/// pinned** — not to the secret alone.
///
/// Both devices show it before the phone answers: the terminal over its
/// own keys, the phone over the keys of the request it opened. A phone
/// that was given other keys, or another secret, shows other digits.
///
/// This is the **first** of two checks: it authenticates the CLI side.
/// The response side needs [`pairing_mutual_confirmation_code`], because
/// the proof of a response shows only that its sender holds the pairing
/// secret — the human must compare a value that covers the responder
/// too before any pin is persisted.
pub(crate) fn pairing_confirmation_code(
    secret: &[u8; 32],
    cli_enc_pub_hex: &str,
    cli_sig_pub_hex: &str,
) -> String {
    pairing_code(
        secret,
        CONFIRMATION_CODE_LABEL,
        &[&key_text(cli_enc_pub_hex), &key_text(cli_sig_pub_hex)],
    )
}

/// The **mutual** confirmation code: shown on the terminal (computed from
/// the decrypted response) and on the responder (computed from the request)
/// after the pairing response arrives, before either side persists its pin.
///
/// Unlike [`pairing_confirmation_code`], this binds **both** identities:
/// the terminal shows the digits of the keys the response declared, the
/// responder the digits of its own keys, so a response from any other
/// device gives the terminal a code the phone does not show. Both codes
/// must match before a pin is saved.
pub(crate) fn pairing_mutual_confirmation_code(
    secret: &[u8; 32],
    cli_enc_pub_hex: &str,
    cli_sig_pub_hex: &str,
    responder_enc_pub_hex: &str,
    responder_sig_pub_hex: &str,
) -> String {
    pairing_code(
        secret,
        MUTUAL_CODE_LABEL,
        &[
            &key_text(cli_enc_pub_hex),
            &key_text(cli_sig_pub_hex),
            &key_text(responder_enc_pub_hex),
            &key_text(responder_sig_pub_hex),
        ],
    )
}

/// The MAC of the binding proof, ready to finalize or verify.
fn pairing_binding_mac(
    secret: &[u8; 32],
    request_rid: &str,
    cli_enc_pub_hex: &str,
    cli_sig_pub_hex: &str,
    responder_enc_pub_hex: &str,
    responder_sig_pub_hex: &str,
) -> hmac::Hmac<Sha256> {
    use hmac::Mac;
    let mut mac = <hmac::Hmac<Sha256> as Mac>::new_from_slice(pairing_binding_key(secret).as_ref())
        .expect("HMAC accepts any key length");
    mac.update(&framed(
        BINDING_PROOF_LABEL,
        &[
            request_rid.as_bytes(),
            &key_text(cli_enc_pub_hex),
            &key_text(cli_sig_pub_hex),
            &key_text(responder_enc_pub_hex),
            &key_text(responder_sig_pub_hex),
        ],
    ));
    mac
}

/// HMAC-SHA256 binding proof over the whole pairing context: the request
/// it answers (by `rid`) plus **both** identities being pinned, each with
/// its encryption key and its signing key. Anyone can know public keys;
/// only the holder of the pairing secret can produce this, and it does
/// not verify for another request or for a key set that differs in any
/// of the four keys.
pub(crate) fn pairing_binding_proof(
    secret: &[u8; 32],
    request_rid: &str,
    cli_enc_pub_hex: &str,
    cli_sig_pub_hex: &str,
    responder_enc_pub_hex: &str,
    responder_sig_pub_hex: &str,
) -> Vec<u8> {
    use hmac::Mac;
    pairing_binding_mac(
        secret,
        request_rid,
        cli_enc_pub_hex,
        cli_sig_pub_hex,
        responder_enc_pub_hex,
        responder_sig_pub_hex,
    )
    .finalize()
    .into_bytes()
    .to_vec()
}

/// Verify a binding proof in constant time.
pub(crate) fn verify_pairing_binding_proof(
    secret: &[u8; 32],
    request_rid: &str,
    cli_enc_pub_hex: &str,
    cli_sig_pub_hex: &str,
    responder_enc_pub_hex: &str,
    responder_sig_pub_hex: &str,
    proof: &[u8],
) -> Result<()> {
    use hmac::Mac;
    pairing_binding_mac(
        secret,
        request_rid,
        cli_enc_pub_hex,
        cli_sig_pub_hex,
        responder_enc_pub_hex,
        responder_sig_pub_hex,
    )
    .verify_slice(proof)
    .map_err(|_| Error::Pairing("pairing proof mismatch".into()))
}

/// Verify an ECDSA P-256 DER signature over SHA-256(message).
pub(crate) fn verify_signature(
    verifying_key: &VerifyingKey,
    message: &[u8],
    der_signature: &[u8],
) -> Result<()> {
    use p256::ecdsa::signature::Verifier;
    let sig = p256::ecdsa::Signature::from_der(der_signature).map_err(|_| Error::Signature)?;
    verifying_key
        .verify(message, &sig)
        .map_err(|_| Error::Signature)
}

/// SHA-256 convenience (used for key ids and the WebAuthn challenge).
pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn hpke_roundtrip() {
        let sk = random_secret_key(&mut OsRng).unwrap();
        let pk = encryption_public(&sk.to_bytes());
        let (enc, ct) = hpke_seal(&pk, 3, b"aad", b"hello passlane").unwrap();
        assert_eq!(enc.len(), 65);
        let pt = hpke_open(&enc, &sk.to_bytes(), 3, b"aad", &ct).unwrap();
        assert_eq!(pt, b"hello passlane");
    }

    #[test]
    fn hpke_tamper_fails() {
        let sk = random_secret_key(&mut OsRng).unwrap();
        let pk = encryption_public(&sk.to_bytes());
        let (enc, mut ct) = hpke_seal(&pk, 3, b"aad", b"hello").unwrap();
        let last = ct.len() - 1;
        ct[last] ^= 0x01;
        assert!(hpke_open(&enc, &sk.to_bytes(), 3, b"aad", &ct).is_err());
    }

    #[test]
    fn hpke_aad_mismatch_fails() {
        let sk = random_secret_key(&mut OsRng).unwrap();
        let pk = encryption_public(&sk.to_bytes());
        let (enc, ct) = hpke_seal(&pk, 3, b"aad-1", b"hello").unwrap();
        assert!(hpke_open(&enc, &sk.to_bytes(), 3, b"aad-2", &ct).is_err());
    }

    #[test]
    fn hpke_wrong_recipient_fails() {
        let sk1 = random_secret_key(&mut OsRng).unwrap();
        let sk2 = random_secret_key(&mut OsRng).unwrap();
        let pk1 = encryption_public(&sk1.to_bytes());
        let (enc, ct) = hpke_seal(&pk1, 3, b"aad", b"hello").unwrap();
        assert!(hpke_open(&enc, &sk2.to_bytes(), 3, b"aad", &ct).is_err());
    }

    #[test]
    fn psk_roundtrip_and_wrong_secret() {
        let secret = [7u8; 32];
        let blob = psk_seal(&secret, 1, b"aad", b"pair me", &mut OsRng).unwrap();
        assert_eq!(psk_open(&secret, 1, b"aad", &blob).unwrap(), b"pair me");
        let wrong = [8u8; 32];
        assert!(psk_open(&wrong, 1, b"aad", &blob).is_err());
        // AAD binding
        assert!(psk_open(&secret, 1, b"other", &blob).is_err());
    }

    #[test]
    fn scalar_validation() {
        assert!(validate_secret_scalar(&[0u8; 32]).is_err()); // zero scalar
        assert!(validate_secret_scalar(&[1u8; 31]).is_err()); // wrong length
        assert!(validate_secret_scalar(&[42u8; 32]).is_ok());
    }

    #[test]
    fn public_derivation_matches() {
        let sk = random_secret_key(&mut OsRng).unwrap();
        let derived = encryption_public(&sk.to_bytes());
        let direct = sk.public_key().to_sec1_bytes();
        assert_eq!(derived.as_slice(), &*direct);
    }

    #[test]
    fn framing_separates_fields_wherever_their_boundary_lies() {
        // The same bytes split at another place are another input.
        assert_ne!(framed(b"l", &[b"ab", b"c"]), framed(b"l", &[b"a", b"bc"]));
        assert_ne!(framed(b"l", &[b"abc"]), framed(b"l", &[b"abc", b""]));
        // The label is a field like the others.
        assert_ne!(framed(b"la", &[b"b"]), framed(b"l", &[b"ab"]));
        assert_eq!(
            framed(b"l", &[b"ab", b""]),
            [0, 0, 0, 1, b'l', 0, 0, 0, 2, b'a', b'b', 0, 0, 0, 0]
        );
    }

    #[test]
    fn a_code_changes_when_the_boundary_between_two_keys_moves() {
        let secret = [7u8; 32];
        let code = pairing_confirmation_code(&secret, "04aabb", "04ccdd");
        assert_eq!(code.len(), 13, "formatted 123456-789012");
        assert_eq!(code, pairing_confirmation_code(&secret, "04aabb", "04ccdd"));
        // The same characters, divided differently between the two keys.
        assert_ne!(code, pairing_confirmation_code(&secret, "04aabb04", "ccdd"));
        assert_ne!(code, pairing_confirmation_code(&secret, "04aa", "bb04ccdd"));
        // The case of the hex text is not part of a key.
        assert_eq!(code, pairing_confirmation_code(&secret, "04AABB", "04CCDD"));

        let mutual = pairing_mutual_confirmation_code(&secret, "04aa", "04bb", "04cc", "04dd");
        assert_ne!(
            mutual,
            pairing_mutual_confirmation_code(&secret, "04aa", "04bb04", "cc", "04dd")
        );
        assert_ne!(
            mutual,
            pairing_mutual_confirmation_code(&secret, "04aa", "04bb", "04cc04", "dd")
        );
        // The two codes of one pairing are different values even over the
        // same keys: each has a label of its own.
        assert_ne!(
            pairing_code(&secret, CONFIRMATION_CODE_LABEL, &[b"04aa", b"04bb"]),
            pairing_code(&secret, MUTUAL_CODE_LABEL, &[b"04aa", b"04bb"])
        );
    }

    #[test]
    fn the_proof_covers_the_request_and_each_of_the_four_keys() {
        let secret = [7u8; 32];
        let proof = pairing_binding_proof(&secret, "rid", "04aa", "04bb", "04cc", "04dd");
        verify_pairing_binding_proof(&secret, "rid", "04aa", "04bb", "04cc", "04dd", &proof)
            .unwrap();
        let verify = |rid, a, b, c, d| {
            verify_pairing_binding_proof(&secret, rid, a, b, c, d, &proof).is_err()
        };
        assert!(verify("other", "04aa", "04bb", "04cc", "04dd"));
        assert!(verify("rid", "04ab", "04bb", "04cc", "04dd"));
        assert!(verify("rid", "04aa", "04bc", "04cc", "04dd"));
        assert!(verify("rid", "04aa", "04bb", "04cd", "04dd"));
        assert!(verify("rid", "04aa", "04bb", "04cc", "04de"));
        // A boundary that moves between two fields.
        assert!(verify("rid04", "aa", "04bb", "04cc", "04dd"));
        assert!(verify("rid", "04aa04", "bb", "04cc", "04dd"));
        // Another secret.
        assert!(
            verify_pairing_binding_proof(&[8u8; 32], "rid", "04aa", "04bb", "04cc", "04dd", &proof)
                .is_err()
        );
    }

    /// The parameters are the protocol's: a change here changes every code.
    #[test]
    fn the_code_is_argon2id_with_the_parameters_of_the_policy() {
        use crate::policy::{PAIRING_CODE_LANES, PAIRING_CODE_MEMORY_KIB, PAIRING_CODE_PASSES};
        assert_eq!(
            (
                PAIRING_CODE_MEMORY_KIB,
                PAIRING_CODE_PASSES,
                PAIRING_CODE_LANES
            ),
            (65_536, 3, 1)
        );
        let secret: [u8; 32] = core::array::from_fn(|i| i as u8);
        // Fixed value: another implementation of SPEC §5 gives the same.
        assert_eq!(
            pairing_confirmation_code(&secret, "04aa", "04bb"),
            "149006-809191"
        );
    }
}
