//! Validate the committed cross-implementation vectors (`vectors/v2.json`).
//!
//! These are the vectors the Swift (UniFFI) and JavaScript (approval page)
//! sides will consume in passlane#51 — this test is the reference for what
//! "opening a vector" means.

use passlane_approval::prelude::*;
use passlane_approval::replay::InMemoryNonceStore;

#[derive(serde::Deserialize)]
struct Keys {
    enc_secret: String,
    sig_secret: String,
}

#[derive(serde::Deserialize)]
struct PolicyJson {
    ttl_secs: u64,
    max_ttl_secs: u64,
    max_clock_skew_secs: u64,
    max_session_secs: u64,
}

#[derive(serde::Deserialize)]
struct Case {
    name: String,
    #[serde(flatten)]
    fields: serde_json::Value,
}

fn keys(k: &Keys) -> IdentityKeys {
    let enc = passlane_approval::encoding::hex_decode(&k.enc_secret).unwrap();
    let sig = passlane_approval::encoding::hex_decode(&k.sig_secret).unwrap();
    IdentityKeys::from_bytes(&enc, &sig).unwrap()
}

fn to_policy(p: &PolicyJson) -> Policy {
    Policy {
        ttl_secs: p.ttl_secs,
        max_ttl_secs: p.max_ttl_secs,
        max_clock_skew_secs: p.max_clock_skew_secs,
        max_session_secs: p.max_session_secs,
        // Not carried by the committed vectors: the ceremony TTL plays
        // no part in them, and the default keeps them reproducible.
        ..Policy::default()
    }
}

fn pin(v: &serde_json::Value) -> PeerPin {
    serde_json::from_value(v.clone()).unwrap()
}

#[test]
fn committed_vectors_open() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("vectors")
        .join("v2.json");
    let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        doc["version"], VERSION,
        "vector file targets this protocol version"
    );

    let cases: Vec<Case> = serde_json::from_value(doc["cases"].clone()).unwrap();
    assert!(cases.len() >= 4, "expected the committed vector set");
    assert!(
        cases.iter().any(|c| c.name == "pairing_response"),
        "the set has a pairing response with its proof and codes"
    );

    for case in &cases {
        let f = &case.fields;
        let sender: Keys = serde_json::from_value(f["sender"].clone()).unwrap();
        let policy_json: PolicyJson = serde_json::from_value(f["policy"].clone()).unwrap();
        let policy = to_policy(&policy_json);
        let now = f["now"].as_u64().unwrap();
        let envelope = Envelope::from_base64url(f["envelope_base64url"].as_str().unwrap()).unwrap();

        match case.name.as_str() {
            "approval_response_with_secret" => {
                let key_hex = f["response_key"]["secret"].as_str().unwrap();
                let key = ResponseKey::from_bytes(
                    &passlane_approval::encoding::hex_decode(key_hex).unwrap(),
                )
                .unwrap();
                assert_eq!(
                    key.public_hex(),
                    f["response_key"]["public"].as_str().unwrap()
                );
                assert_eq!(key.kid(), f["response_key"]["kid"].as_str().unwrap());
                let sender_pin = pin(&f["sender_pin"]);
                let (ts, exp) = (
                    f["request"]["ts"].as_u64().unwrap(),
                    f["request"]["exp"].as_u64().unwrap(),
                );
                assert_eq!(envelope.header().rkid, key.kid(), "{}: rkid", case.name);
                assert_eq!(
                    envelope.header().rid,
                    f["request"]["rid"].as_str().unwrap(),
                    "{}: rid",
                    case.name
                );

                // The requester's identity key does not open a response.
                let requester: Keys = serde_json::from_value(f["requester"].clone()).unwrap();
                assert!(matches!(
                    open(
                        &keys(&requester),
                        std::slice::from_ref(&sender_pin),
                        &envelope,
                        now + 1,
                        &policy,
                        &mut InMemoryNonceStore::default()
                    ),
                    Err(Error::ResponseKeyRequired)
                ));

                let mut store = InMemoryNonceStore::default();
                let body = open_response(
                    &key,
                    std::slice::from_ref(&sender_pin),
                    &envelope,
                    ts,
                    exp,
                    now + 1,
                    &policy,
                    &mut store,
                )
                .unwrap_or_else(|e| panic!("{}: open failed: {e}", case.name));
                assert_eq!(
                    serde_json::to_value(&*body).unwrap(),
                    f["body"],
                    "{}: body mismatch",
                    case.name
                );
                assert_eq!(
                    envelope.header().skid,
                    keys(&sender).encryption_kid(),
                    "{}: skid",
                    case.name
                );
                assert!(matches!(
                    open_response(
                        &key,
                        &[sender_pin],
                        &envelope,
                        ts,
                        exp,
                        now + 1,
                        &policy,
                        &mut store
                    ),
                    Err(Error::Replay)
                ));
            }
            "approval_request_unlock" => {
                // The response key the request carries is the one the
                // vector publishes.
                assert_eq!(
                    f["body"]["response_key"], f["response_key"]["public"],
                    "{}: response key",
                    case.name
                );
                let recipient: Keys = serde_json::from_value(f["recipient"].clone()).unwrap();
                let sender_pin = pin(&f["sender_pin"]);
                let recipient = keys(&recipient);

                // The recipient opens and must see exactly the vector body.
                let mut store = InMemoryNonceStore::default();
                let body = open(
                    &recipient,
                    &[sender_pin],
                    &envelope,
                    now + 1,
                    &policy,
                    &mut store,
                )
                .unwrap_or_else(|e| panic!("{}: open failed: {e}", case.name));
                assert_eq!(
                    serde_json::to_value(&*body).unwrap(),
                    f["body"],
                    "{}: body mismatch",
                    case.name
                );

                // The sender identity matches the vector keys.
                let sender = keys(&sender);
                assert_eq!(
                    envelope.header().skid,
                    sender.encryption_kid(),
                    "{}: skid",
                    case.name
                );

                // Replay is rejected on the vector too.
                assert!(matches!(
                    open(
                        &recipient,
                        &[],
                        &envelope,
                        now + 1,
                        &policy,
                        &mut InMemoryNonceStore::default()
                    ),
                    Err(Error::UnknownSender(_))
                ));
            }
            "pairing_request_psk" => {
                let secret_hex = f["pairing_secret"].as_str().unwrap();
                let secret = PairingSecret::from_bytes(
                    &passlane_approval::encoding::hex_decode(secret_hex).unwrap(),
                )
                .unwrap();
                let expected_code = f["confirmation_code"].as_str().unwrap();
                let sender: Keys = serde_json::from_value(f["sender"].clone()).unwrap();
                let sender_keys = keys(&sender);
                let cli_enc =
                    passlane_approval::encoding::hex_encode(&sender_keys.encryption_public());
                let cli_sig = passlane_approval::encoding::hex_encode(
                    &sender_keys.verifying_key().to_sec1_bytes(),
                );
                assert_eq!(secret.confirmation_code(&cli_enc, &cli_sig), expected_code);
                assert_eq!(
                    secret.confirmation_code(&cli_enc, &cli_sig),
                    expected_code,
                    "code must be stable"
                );

                let mut store = InMemoryNonceStore::default();
                let (_body, derived_pin) =
                    open_pairing_request(&secret, &envelope, now + 1, &policy, &mut store)
                        .unwrap_or_else(|e| panic!("{}: open failed: {e}", case.name));
                let derived: PeerPin = serde_json::from_value(f["derived_pin"].clone()).unwrap();
                assert_eq!(derived_pin, derived, "{}: derived pin mismatch", case.name);
            }
            "pairing_response" => {
                let hex = passlane_approval::encoding::hex_encode;
                let secret_hex = f["pairing_secret"].as_str().unwrap();
                let secret = PairingSecret::from_bytes(
                    &passlane_approval::encoding::hex_decode(secret_hex).unwrap(),
                )
                .unwrap();
                let recipient: Keys = serde_json::from_value(f["recipient"].clone()).unwrap();
                let cli = keys(&recipient);
                let phone = keys(&sender);
                let request =
                    Envelope::from_base64url(f["request_envelope_base64url"].as_str().unwrap())
                        .unwrap();

                // The computer opens the answer to its request.
                let mut store = InMemoryNonceStore::default();
                let (body, derived_pin) = passlane_approval::pairing::open_pairing_reply(
                    &cli,
                    &secret,
                    &request,
                    &envelope,
                    now + 1,
                    &policy,
                    &mut store,
                )
                .unwrap_or_else(|e| panic!("{}: open failed: {e}", case.name));
                let derived: PeerPin = serde_json::from_value(f["derived_pin"].clone()).unwrap();
                assert_eq!(derived_pin, derived, "{}: derived pin mismatch", case.name);
                assert_eq!(derived_pin.enc_pub, hex(&phone.encryption_public()));
                let Body::PairingResponse { pairing_proof, .. } = &*body else {
                    panic!("{}: not a pairing response", case.name);
                };
                assert_eq!(
                    pairing_proof.as_deref(),
                    f["pairing_proof"].as_str(),
                    "{}: proof",
                    case.name
                );

                // The proof is a function of the secret, the request id
                // and the four keys: the phone's side, opening the same
                // request, seals a response with the same proof.
                let (_body, cli_pin) = open_pairing_request(
                    &secret,
                    &request,
                    now + 1,
                    &policy,
                    &mut InMemoryNonceStore::default(),
                )
                .unwrap();
                let again = seal_pairing_response(
                    &mut rand::rngs::OsRng,
                    &secret,
                    &phone,
                    &cli_pin,
                    &request,
                    DeviceInfo {
                        kind: "phone".into(),
                        name: "again".into(),
                        version: "vectors".into(),
                    },
                    now,
                    &policy,
                )
                .unwrap();
                let (again_body, _) = passlane_approval::pairing::open_pairing_reply(
                    &cli,
                    &secret,
                    &request,
                    &again,
                    now + 1,
                    &policy,
                    &mut store,
                )
                .unwrap();
                let Body::PairingResponse {
                    pairing_proof: again_proof,
                    ..
                } = &*again_body
                else {
                    panic!("{}: not a pairing response", case.name);
                };
                assert_eq!(
                    again_proof, pairing_proof,
                    "{}: proof recomputed",
                    case.name
                );

                // Both codes, as each device derives them.
                assert_eq!(
                    secret.confirmation_code(&cli_pin.enc_pub, &cli_pin.sig_pub),
                    f["confirmation_code"].as_str().unwrap(),
                    "{}: confirmation code",
                    case.name
                );
                assert_eq!(
                    secret.mutual_confirmation_code(
                        &cli_pin.enc_pub,
                        &cli_pin.sig_pub,
                        &derived_pin.enc_pub,
                        &derived_pin.sig_pub
                    ),
                    f["mutual_confirmation_code"].as_str().unwrap(),
                    "{}: mutual confirmation code",
                    case.name
                );
            }
            other => panic!("unknown vector case {other}"),
        }
    }
}
