//! The passlane app-side simulator — a dev tool for desk-verifying the
//! phone-side ceremonies (passlane#84): pairing, and answering the
//! approval requests of a phone-held key. It is the passlane-ios
//! pairing/approval service in miniature: same crate, same protocol,
//! same recovery-sheet gating, no UI.
//!
//! ```sh
//! # Terminal A (a pty — pairing prompts): run 'passlane approvals pair
//! # --no-qr' (the link is printed only with --link or --no-qr; by
//! # default the app scans the QR code), give the printed link to the
//! # simulator, then paste the blob the
//! # simulator prints back at the CLI's prompt.
//! cargo run --example sim-app -- pair '<pair.html#s=…&e=… link>' --state sim.json
//!
//! # Answer an approval link the CLI emitted (approve.html#…): run the
//! # command with --link or --no-qr to have it printed, or take it from
//! # 'passlane approvals link <request>' ('passlane approvals pending'
//! # lists the requests). EnrollKey
//! # demands the recovery sheet first: the secret is printed once, and
//! # --scan-back acknowledges that a copy exists outside the screen.
//! cargo run --example sim-app -- answer '<approve.html#… link>' --state sim.json [--scan-back]
//!
//! # The approval screen's timed choice (passlane#94): answer with a
//! # reusable window instead of once — the CLI holds the answer as a
//! # session for exactly this many seconds.
//! cargo run --example sim-app -- answer '<approve.html#… link>' --timed 900 --state sim.json
//!
//! # Refuse a request instead, or answer an agent's reveal request (an
//! # Allow or a Deny; it carries no challenge and gets no answer bytes).
//! cargo run --example sim-app -- answer '<approve.html#… link>' --deny --state sim.json
//!
//! # A computer that is new to a key: as the app does, the simulator asks
//! # once whether that computer may use the key before it shows an open
//! # or a save from it, and answers nothing until that is decided.
//! # --allow-computer is "Allow"; --deny is "Don't allow" (a denied answer).
//! cargo run --example sim-app -- answer '<approve.html#… link>' --allow-computer --state sim.json
//! ```
//!
//! Every answer is sealed to the one-time response key the request
//! carried (passlane-approval SPEC §2), as the app's is.
//!
//! State (`--state`, default `.sim-app-state.json` in the cwd): the
//! app's protocol identity (raw secrets, hex), the CLIs it paired with,
//! and the phone-held key secrets it has created, by vault id. It is a
//! scratch file for verification — delete it freely.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use hmac::{Hmac, Mac};
use passlane_approval::envelope::Envelope;
use passlane_approval::keys::{IdentityKeys, PeerPin, PublicKey};
use passlane_approval::message::{Body, Decision, DeviceInfo, Operation, Scope, SecretHex};
use passlane_approval::pairing::{PairingSecret, open_pairing_request, seal_pairing_response};
use passlane_approval::policy::Policy;
use passlane_approval::replay::InMemoryNonceStore;
use rand::RngCore;
use rand::rngs::OsRng;
use sha1::Sha1;
use zeroize::Zeroizing;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut command = None;
    let mut link = None;
    let mut state_path = PathBuf::from(".sim-app-state.json");
    let mut scan_back = false;
    // The approval screen's timed choice (passlane#94): the granted
    // reuse window, in seconds. `None` approves once, as ever.
    let mut timed_secs = None;
    let mut deny = false;
    let mut allow_computer = false;
    let mut rest = args.into_iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "pair" | "answer" => command = Some(arg),
            "--state" => state_path = PathBuf::from(rest.next().expect("--state needs a path")),
            "--scan-back" => scan_back = true,
            "--deny" => deny = true,
            "--allow-computer" => allow_computer = true,
            "--timed" => {
                timed_secs = Some(
                    rest.next()
                        .expect("--timed needs a number of seconds")
                        .parse::<u32>()
                        .expect("--timed needs a number of seconds"),
                )
            }
            other => link = Some(other.to_string()),
        }
    }
    let (Some(command), Some(link)) = (command, link) else {
        eprintln!(
            "usage: sim-app pair|answer <link> [--state <file>] [--scan-back] [--timed <secs>] \
             [--deny] [--allow-computer]\n\n\
             pair   <pair.html#s=…&e=… link>   pair with the CLI that printed it\n\
             answer <approve.html#… link>     answer an approval request\n\
             --state <file>  state file (default .sim-app-state.json)\n\
             --scan-back     the recovery sheet was printed and read back from a copy\n\
             --timed <secs>  approve for a reusable window (once, if omitted)\n\
             --deny          refuse the request\n\
             --allow-computer  allow a computer that is new to the key to use it"
        );
        std::process::exit(2);
    };
    let mut state = State::load(&state_path);
    let result = match command.as_str() {
        "pair" => pair(&link, &mut state, &state_path),
        "answer" => answer(
            &link,
            &mut state,
            &state_path,
            Choices {
                scan_back,
                timed_secs,
                deny,
                allow_computer,
            },
        ),
        _ => unreachable!(),
    };
    if let Err(e) = result {
        eprintln!("{e}");
        std::process::exit(1);
    }
}

/// The persisted app: its identity, the CLIs it paired with, the
/// phone-held key secrets it created (by vault id), and the enrollment
/// sheet it is currently showing (the secret it will hand the vault
/// once the sheet's secret has been copied — the scan-back gate).
#[derive(Default)]
struct State {
    enc_secret: Vec<u8>,
    sig_secret: Vec<u8>,
    /// The paired computers: each one's encryption and signing key.
    clis: Vec<(Vec<u8>, Vec<u8>)>,
    keys: HashMap<String, Vec<u8>>,
    /// The computers that may use each key, by vault id: each one's
    /// encryption key (hex). The enrollment puts the enrolling computer
    /// alone on the list; another computer is added by the one-time
    /// question (`--allow-computer`). A key with no list (from a state
    /// file of before the lists) has nobody on it, as in the app.
    allowed: HashMap<String, Vec<String>>,
    /// The recovery sheet on the app's screen: the vault id and the
    /// secret printed on it, retained until `--scan-back`.
    pending: Option<(String, Vec<u8>)>,
}

impl State {
    fn load(path: &Path) -> Self {
        let Ok(bytes) = std::fs::read(path) else {
            return Self::default();
        };
        let doc: serde_json::Value = serde_json::from_slice(&bytes).expect("state file is JSON");
        let hex_field = |name: &str| -> Vec<u8> {
            doc.get(name)
                .and_then(|v| v.as_str())
                .map(|h| passlane_approval::encoding::hex_decode(h).expect("hex in state"))
                .unwrap_or_default()
        };
        // A state file from before the list holds one computer.
        let mut clis = vec![(hex_field("cli_enc"), hex_field("cli_sig"))];
        clis.retain(|(enc, _)| !enc.is_empty());
        for cli in doc
            .get("clis")
            .and_then(|c| c.as_array())
            .into_iter()
            .flatten()
        {
            let key = |name: &str| {
                let hex = cli.get(name).and_then(|v| v.as_str()).expect("key is hex");
                passlane_approval::encoding::hex_decode(hex).expect("hex key")
            };
            clis.push((key("enc"), key("sig")));
        }
        let keys = doc
            .get("keys")
            .and_then(|k| k.as_object())
            .map(|map| {
                map.iter()
                    .map(|(vault, secret)| {
                        (
                            vault.clone(),
                            passlane_approval::encoding::hex_decode(
                                secret.as_str().expect("secret is hex"),
                            )
                            .expect("hex secret"),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let allowed = doc
            .get("allowed")
            .and_then(|a| a.as_object())
            .map(|map| {
                map.iter()
                    .map(|(vault, computers)| {
                        let computers = computers
                            .as_array()
                            .expect("allowed computers are a list")
                            .iter()
                            .map(|c| c.as_str().expect("a computer's key is hex").to_string())
                            .collect();
                        (vault.clone(), computers)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let pending = doc
            .get("pending")
            .and_then(|p| p.as_object())
            .and_then(|p| {
                let vault = p.get("vault")?.as_str()?.to_string();
                let secret = passlane_approval::encoding::hex_decode(p.get("secret")?.as_str()?)
                    .expect("hex secret");
                Some((vault, secret))
            });
        Self {
            enc_secret: hex_field("enc_secret"),
            sig_secret: hex_field("sig_secret"),
            clis,
            keys,
            allowed,
            pending,
        }
    }

    /// The state holds the app's identity and vault keys: a **freshly
    /// and exclusively created** owner-only temporary file, atomically
    /// renamed over the destination. Truncating the existing inode
    /// instead would write the secrets into a file that still carries
    /// its old (possibly permissive) permissions, and a reader that
    /// already opened it would keep reading through the later chmod; a
    /// pre-existing `<state>.tmp` (permissive file or symlink) is
    /// likewise never reused — `mode(0o600)` only protects files this
    /// invocation created — and is never cleaned up by this invocation,
    /// since a file it did not create may belong to someone else.
    fn save(&self, path: &Path) {
        let doc = serde_json::json!({
            "enc_secret": passlane_approval::encoding::hex_encode(&self.enc_secret),
            "sig_secret": passlane_approval::encoding::hex_encode(&self.sig_secret),
            "clis": self.clis.iter().map(|(enc, sig)| serde_json::json!({
                "enc": passlane_approval::encoding::hex_encode(enc),
                "sig": passlane_approval::encoding::hex_encode(sig),
            })).collect::<Vec<_>>(),
            "keys": self
                .keys
                .iter()
                .map(|(vault, secret)| {
                    (
                        vault.clone(),
                        serde_json::Value::String(passlane_approval::encoding::hex_encode(secret)),
                    )
                })
                .collect::<serde_json::Map<String, serde_json::Value>>(),
            "allowed": self.allowed,
            "pending": self.pending.as_ref().map(|(vault, secret)| serde_json::json!({
                "vault": vault,
                "secret": passlane_approval::encoding::hex_encode(secret),
            })),
        });
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("sim-app-state.json");
        let tmp = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(format!("{file_name}.tmp"));
        // create_new: exclusive — an existing <state>.tmp is refused,
        // not truncated, so its permissions (or symlink target) can
        // never become the container of this invocation's secrets.
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let opened = options.open(&tmp);
        // Only a temp file this invocation created may be cleaned up on
        // failure; a pre-existing one is left exactly as it was.
        let created = opened.is_ok();
        let write = opened
            .and_then(|mut file| {
                use std::io::Write;
                file.write_all(&serde_json::to_vec_pretty(&doc).unwrap())
                    .and_then(|()| file.sync_all())
            })
            .and_then(|()| std::fs::rename(&tmp, path));
        if write.is_err() && created {
            let _ = std::fs::remove_file(&tmp);
        }
        write.expect("state writes");
    }

    fn identity(&self) -> IdentityKeys {
        IdentityKeys::from_bytes(&self.enc_secret, &self.sig_secret).expect("usable identity")
    }

    /// The pins of every paired computer; opening a request picks the
    /// sender's.
    fn cli_pins(&self) -> Vec<PeerPin> {
        self.clis
            .iter()
            .map(|(enc, sig)| {
                PeerPin::new(
                    "cli",
                    PublicKey::from_bytes(enc).expect("CLI enc key"),
                    PublicKey::from_bytes(sig).expect("CLI sig key"),
                    0,
                )
            })
            .collect()
    }
}

fn now_secs() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0)
}

fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

/// The pairing ceremony's app side: scan the link, open the request,
/// show both confirmation codes, hand back the sealed response.
fn pair(link: &str, state: &mut State, state_path: &Path) -> Result<(), String> {
    let fragment = link.split_once('#').ok_or("the link has no fragment")?.1;
    let (s, e) = fragment
        .split_once("&e=")
        .ok_or("the pair link has no s=…&e=… fragment")?;
    let secret = PairingSecret::from_bytes(
        &passlane_approval::encoding::hex_decode(s.trim_start_matches("s="))
            .map_err(|e| format!("the pairing secret is not valid hex: {e}"))?,
    )
    .map_err(|e| e.to_string())?;
    let request = Envelope::from_base64url(e).map_err(|e| format!("bad request envelope: {e}"))?;

    // One identity for every pairing, as the app: only the first pairing
    // creates it. The vault keys stay too, so a phone that pairs again
    // is still the holder of what it held.
    let app = if state.enc_secret.is_empty() {
        IdentityKeys::generate(&mut OsRng).map_err(|e| format!("keygen: {e}"))?
    } else {
        state.identity()
    };
    let policy = Policy::default();
    let (_body, cli_pin) = open_pairing_request(
        &secret,
        &request,
        now_secs(),
        &policy,
        &mut InMemoryNonceStore::default(),
    )
    .map_err(|e| format!("the app rejected the pairing request: {e}"))?;

    // What the app shows: the CLI-side code (over the keys from the
    // request), then the mutual code (over both identities) — the human
    // compares the second against the terminal's.
    let app_enc = passlane_approval::encoding::hex_encode(&app.encryption_public());
    let app_sig = passlane_approval::encoding::hex_encode(&app.verifying_key().to_sec1_bytes());
    println!(
        "App shows — CLI code:    {}",
        secret.confirmation_code(&cli_pin.enc_pub, &cli_pin.sig_pub)
    );
    println!(
        "App shows — mutual code: {}",
        secret.mutual_confirmation_code(&cli_pin.enc_pub, &cli_pin.sig_pub, &app_enc, &app_sig)
    );

    // What the app lists the paired computer with: the name the
    // computer declared, and the first 8 characters of the key id of the
    // encryption key it pinned. 'passlane approvals list' prints the same
    // two for "This computer".
    let cli_kid = cli_pin
        .enc_kid()
        .map_err(|e| format!("the CLI enc key is unusable: {e}"))?;
    println!(
        "App lists — computer:    {} ({})",
        cli_pin.label,
        &cli_kid[..cli_kid.len().min(8)]
    );

    let response = seal_pairing_response(
        &mut OsRng,
        &secret,
        &app,
        &cli_pin,
        &request,
        DeviceInfo {
            kind: "phone".into(),
            name: "simulator".into(),
            version: "1".into(),
        },
        now_secs(),
        &policy,
    )
    .map_err(|e| format!("could not seal the response: {e}"))?;

    let (enc_secret, sig_secret) = app.secret_bytes();
    state.enc_secret = enc_secret.to_vec();
    state.sig_secret = sig_secret.to_vec();
    let cli_enc = cli_pin
        .enc_pub_bytes()
        .map_err(|e| format!("the CLI enc key is unusable: {e}"))?
        .to_vec();
    let cli_sig = passlane_approval::encoding::hex_decode(&cli_pin.sig_pub)
        .map_err(|e| format!("the CLI sig key is not hex: {e}"))?;
    // The same computer paired again is one computer.
    let cli = (cli_enc, cli_sig);
    if !state.clis.contains(&cli) {
        state.clis.push(cli);
    }
    state.save(state_path);
    println!(
        "Paste this back at the terminal's prompt:\n{}",
        response.to_base64url()
    );
    Ok(())
}

/// Answer an approval request like the app does: open it, honor the
/// recovery-sheet gate at EnrollKey, answer with the vault key's HMAC.
/// A key created at EnrollKey is kept for the vault's later save/unlock
/// requests. `timed_secs` is the approval screen's scope choice
/// (passlane#94): `None` approves once; a window grants the CLI a
/// reusable session for exactly that long.
/// What the person chose on the simulated phone's screens.
struct Choices {
    scan_back: bool,
    timed_secs: Option<u32>,
    deny: bool,
    allow_computer: bool,
}

fn answer(
    link: &str,
    state: &mut State,
    state_path: &Path,
    choices: Choices,
) -> Result<(), String> {
    let Choices {
        scan_back,
        timed_secs,
        deny,
        allow_computer,
    } = choices;
    if state.enc_secret.is_empty() {
        return Err("not paired yet: run 'sim-app pair <link>' first".into());
    }
    let fragment = link.split_once('#').ok_or("the link has no fragment")?.1;
    let request =
        Envelope::from_base64url(fragment).map_err(|e| format!("bad request envelope: {e}"))?;
    let app = state.identity();
    let cli_pins = state.cli_pins();
    let policy = Policy::default();
    let body = passlane_approval::envelope::open(
        &app,
        &cli_pins,
        &request,
        now_secs(),
        &policy,
        &mut InMemoryNonceStore::default(),
    )
    .map_err(|e| format!("the app rejected the request: {e}"))?;
    let Body::ApprovalRequest {
        vault_id,
        vault_name,
        operation,
        challenge,
        response_key,
        requester,
        ..
    } = &*body
    else {
        return Err("not an approval request".into());
    };
    println!("App shows — asked by:    {requester}");
    // The computer that asked: the pin whose key the request names as
    // its sender (the protocol checked the signature against it).
    let asking_computer = cli_pins
        .iter()
        .find(|pin| pin.enc_kid().ok().as_deref() == Some(request.header().skid.as_str()))
        .map(|pin| pin.enc_pub.clone())
        .ok_or("the request names no paired computer")?;
    // The answer is sealed to the one-time key the request carried, and
    // to nothing else.
    let response_key = passlane_approval::encoding::hex_decode(response_key)
        .and_then(|bytes| PublicKey::from_bytes(&bytes))
        .map_err(|e| format!("the request's response key is unusable: {e}"))?;
    let seal = |decision: Decision, scope: Scope, response: Option<SecretHex>| {
        passlane_approval::envelope::seal_response(
            &mut OsRng,
            &app,
            &response_key,
            Body::ApprovalResponse {
                decision,
                scope,
                response,
            },
            &request.header().rid,
            now_secs(),
            &policy,
        )
        .map(|envelope| envelope.to_base64url())
        .map_err(|e| format!("could not seal the response: {e}"))
    };
    if deny {
        println!(
            "Denied ({} for vault '{}') — paste this back, or 'passlane approve --response':\n{}",
            describe(operation),
            vault_name,
            seal(
                Decision::Deny {
                    reason: Some("denied on the simulator".into())
                },
                Scope::Once,
                None
            )?
        );
        return Ok(());
    }
    if let Operation::Reveal { entry, field } = operation {
        // An agent's reveal request: a decision, and no answer bytes.
        println!(
            "Approved (reveal the {field} of '{entry}' in vault '{vault_name}', once) — \
             'passlane approve --response':\n{}",
            seal(Decision::Allow, Scope::Once, None)?
        );
        return Ok(());
    }
    let challenge = challenge
        .as_ref()
        .and_then(|c| c.as_bytes().ok())
        .map(|b| b.to_vec())
        .ok_or("no challenge in the request")?;

    // The phone-held key the request is answered with, and the sheet
    // state it leaves behind.
    let created_sheet;
    let secret: Zeroizing<Vec<u8>> = match operation {
        Operation::EnrollKey => {
            // The gate (SPEC §7), modeled as the real app: the key is
            // created, its recovery sheet shown, and no answer is sent
            // until the sheet's secret has been copied. The sheet
            // survives between invocations as the pending state, so the
            // secret `--scan-back` acknowledges is the one the first
            // invocation showed.
            let (shown_now, secret) = match state.pending.take() {
                Some((pending_vault, secret)) if pending_vault == *vault_id => {
                    // The sheet from an earlier invocation is still on
                    // the app's screen: re-show it (the same secret) and
                    // hold it for the acknowledgement.
                    (true, secret)
                }
                Some((other_vault, secret)) => {
                    // A different vault's enrollment was left open; the
                    // app shows one sheet at a time. Put it back.
                    state.pending = Some((other_vault, secret));
                    return Err(
                        "EnrollKey: another vault's recovery sheet is still showing and not \
                         acknowledged; answer or abandon that enrollment first"
                            .into(),
                    );
                }
                None => {
                    let mut secret = Zeroizing::new(vec![0u8; 20]);
                    OsRng.fill_bytes(&mut secret);
                    (true, secret.to_vec())
                }
            };
            if shown_now {
                println!(
                    "Recovery sheet — secret (hex): {}",
                    passlane_approval::encoding::hex_encode(&secret)
                );
                println!("  (write this down: it is the only other copy of the key)");
            }
            // The sheet is now on the app's screen: retained (or
            // re-retained) until the copy is acknowledged.
            state.pending = Some((vault_id.clone(), secret.clone()));
            if !scan_back {
                state.save(state_path);
                return Err(
                    "EnrollKey: the sheet above is on the app's screen and the app refuses to \
                     answer until its secret has been copied. Re-run this command with \
                     --scan-back to acknowledge the copy — the enrolled key is the sheet's."
                        .into(),
                );
            }
            // Acknowledged: the sheet's secret becomes the vault's key.
            created_sheet = true;
            Zeroizing::new(secret)
        }
        _ => {
            created_sheet = false;
            // The one-time question for a computer that is new to the
            // key (the app's consent step): asked for an open or a save
            // of a key this phone has, before the request is shown.
            let allowed = state
                .allowed
                .get(vault_id)
                .is_some_and(|computers| computers.contains(&asking_computer));
            if state.keys.contains_key(vault_id) && !allowed {
                println!("App asks first — Let '{requester}' use the key of '{vault_name}'?");
                if !allow_computer {
                    return Err(format!(
                        "'{requester}' is new to the key of '{vault_name}': the app answers \
                         nothing until the question above is decided. Run this again with \
                         --allow-computer (Allow) or --deny (Don't allow)."
                    ));
                }
                println!("  Allowed: '{requester}' may use this key from now on.");
                state
                    .allowed
                    .entry(vault_id.clone())
                    .or_default()
                    .push(asking_computer.clone());
                state.save(state_path);
            }
            Zeroizing::new(
                state
                    .keys
                    .get(vault_id)
                    .cloned()
                    .ok_or_else(|| format!("this app holds no key for vault '{vault_id}'"))?,
            )
        }
    };

    let answer = hmac_sha1(&secret, &challenge);
    let scope = match timed_secs {
        None => Scope::Once,
        Some(seconds) => Scope::Timed { seconds },
    };
    let response = seal(Decision::Allow, scope, Some(SecretHex::from_bytes(&answer)))?;
    println!(
        "Answered ({} for vault '{}', {}) — paste this back, or 'passlane approve --response':\n{}",
        describe(operation),
        vault_name,
        match scope {
            Scope::Once => "once".into(),
            Scope::Timed { seconds } => format!("reusable for {seconds}s"),
        },
        response
    );
    if created_sheet {
        // The enrolled key is kept for the vault's later save/unlock
        // requests; the sheet it came from is consumed.
        state.pending = None;
        state.keys.insert(vault_id.clone(), secret.to_vec());
        // A new key's list is the enrolling computer alone: it inherits
        // nobody from a key the id held before.
        state
            .allowed
            .insert(vault_id.clone(), vec![asking_computer.clone()]);
        state.save(state_path);
    }
    Ok(())
}

fn describe(operation: &Operation) -> &'static str {
    match operation {
        Operation::Reveal { .. } => "reveal",
        Operation::Unlock => "unlock",
        Operation::Save => "save",
        Operation::EnrollKey => "create a phone-held key",
        Operation::RemoveKey => "remove the phone-held key",
    }
}
