//! Link-transport integration tests (passlane#51): the JS page side and
//! the Rust CLI side speak the same protocol.
//!
//! 1. The committed fixture `page/tests/fixtures/page-response-v2.json`
//!    was produced by the page's own JS (node WebCrypto standing in for
//!    the browser's, an ECDSA key for the passkey) via
//!    `page/tests/run.mjs --write-fixture`. Opening it here with
//!    passlane-approval — full WebAuthn assertion verification, HPKE
//!    open with the request's one-time response key, replay store —
//!    proves the page composes DHKEM and the envelope framing exactly as
//!    SPEC §3 specifies, and seals to the key SPEC §2 says it must.
//! 2. The rest drive the compiled `passlane` binary end-to-end over a
//!    scratch approvals directory: a pending request is emitted (the same
//!    way the ask flow emits it), a mocked page answers, and
//!    `passlane approve --response` verifies and releases it — exactly
//!    once.

use std::io::Write as _;
use std::path::Path;
use std::process::Command;

use passlane_approval::keys::{IdentityKeys, PeerPin, PublicKey, WebauthnPin};
use passlane_approval::message::{Body, Decision, Scope};
use passlane_approval::policy::Policy;
use passlane_approval::prelude::*;
use passlane_approval::replay::{FileNonceStore, InMemoryNonceStore};
use passlane_approval::store::{save_identity, save_peers};
use rand::rngs::OsRng;

/// The mocked approver's WebAuthn coordinates.
const RP_ID: &str = "page.test";
const ORIGIN: &str = "https://page.test";

fn fixture_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("page")
        .join("tests")
        .join("fixtures")
        .join("page-response-v2.json")
}

#[test]
fn page_fixture_opens_in_rust() {
    let doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fixture_path()).expect("fixture committed"))
            .expect("fixture is valid JSON");
    let pin: PeerPin = serde_json::from_value(doc["sender_pin"].clone()).unwrap();
    let envelope = Envelope::from_base64url(doc["envelope_base64url"].as_str().unwrap()).unwrap();
    let now = doc["now"].as_u64().unwrap();

    // The rid must be echoed (SPEC §4).
    assert_eq!(envelope.header().rid, doc["rid"].as_str().unwrap());
    assert_eq!(envelope.header().t, 4, "approval response");

    // Full verification: pinning, WebAuthn assertion (origin, RP hash, UP,
    // passkey signature over the transcript challenge), AEAD, freshness,
    // replay. This is everything `passlane approve --response` runs.
    let mut nonces = FileNonceStore::load(&std::env::temp_dir().join("unused-nonces.json"))
        .expect("scratch replay store");
    // The response opens with the one-time key its request carried...
    let response_key = passlane_approval::keys::ResponseKey::from_bytes(
        &passlane_approval::encoding::hex_decode(doc["response_key"]["secret"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        envelope.header().rkid,
        response_key.kid(),
        "the header names the response key"
    );
    let (request_ts, request_exp) = (
        doc["request"]["ts"].as_u64().unwrap(),
        doc["request"]["exp"].as_u64().unwrap(),
    );
    // ...and with nothing else: not the requester's identity key, as the
    // key it is or presented as the response key.
    let requester = &doc["requester"];
    let identity_scalar =
        passlane_approval::encoding::hex_decode(requester["enc_secret"].as_str().unwrap()).unwrap();
    let identity = IdentityKeys::from_bytes(
        &identity_scalar,
        &passlane_approval::encoding::hex_decode(requester["sig_secret"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    assert!(
        passlane_approval::envelope::open(
            &identity,
            std::slice::from_ref(&pin),
            &envelope,
            now,
            &Policy::default(),
            &mut InMemoryNonceStore::default(),
        )
        .is_err(),
        "a response is never opened with an identity key"
    );
    let identity_as_response_key =
        passlane_approval::keys::ResponseKey::from_bytes(&identity_scalar).unwrap();
    assert!(
        passlane_approval::envelope::open_response(
            &identity_as_response_key,
            std::slice::from_ref(&pin),
            &envelope,
            request_ts,
            request_exp,
            now,
            &Policy::default(),
            &mut InMemoryNonceStore::default(),
        )
        .is_err(),
        "the requester's identity scalar does not open the response"
    );

    let body = passlane_approval::envelope::open_response(
        &response_key,
        std::slice::from_ref(&pin),
        &envelope,
        request_ts,
        request_exp,
        now,
        &Policy::default(),
        &mut nonces,
    )
    .expect("the page's envelope verifies");
    assert_eq!(
        serde_json::to_value(&*body).unwrap(),
        doc["expected_body"],
        "body must match what the page sealed"
    );
}

// -- the binary loop -----------------------------------------------------------

/// A scratch approvals directory holding a CLI identity, a pinned mocked
/// page, and the pending request its link transport emitted.
struct Scratch {
    dir: std::path::PathBuf,
    /// Keeps the scratch directory alive and cleans it up on drop.
    #[allow(dead_code)]
    keeper: tempfile::TempDir,
    cli: IdentityKeys,
    page: IdentityKeys,
    passkey: p256::ecdsa::SigningKey,
    /// The response keys of the requests emitted here, by request id:
    /// the mocked page read each from the request it answers.
    response_keys:
        std::sync::Mutex<std::collections::HashMap<String, passlane_approval::keys::ResponseKey>>,
}

impl Scratch {
    fn new() -> Self {
        let keeper = tempfile::tempdir().unwrap();
        let dir = keeper.path().join("approvals");
        std::fs::create_dir_all(&dir).unwrap();
        // The scratch HOME the subprocesses get (they must not touch the
        // developer's real one); it has to exist before passlane creates
        // `~/.passlane` inside it.
        std::fs::create_dir_all(keeper.path().join("home")).unwrap();
        let cli = IdentityKeys::generate(&mut OsRng).unwrap();
        let page = IdentityKeys::generate(&mut OsRng).unwrap();
        let passkey = {
            use rand::RngCore;
            let mut scalar = zeroize::Zeroizing::new([0u8; 32]);
            loop {
                OsRng.fill_bytes(&mut scalar[..]);
                if let Ok(k) = p256::ecdsa::SigningKey::from_slice(scalar.as_slice()) {
                    break k;
                }
            }
        };
        save_identity(&dir, &cli).unwrap();
        save_peers(&dir, std::slice::from_ref(&Self::page_pin(&page, &passkey))).unwrap();
        Self {
            dir,
            keeper,
            cli,
            page,
            passkey,
            response_keys: Default::default(),
        }
    }

    fn page_pin(page: &IdentityKeys, passkey: &p256::ecdsa::SigningKey) -> PeerPin {
        PeerPin {
            label: "approval-page".into(),
            enc_pub: passlane_approval::encoding::hex_encode(&page.encryption_public()),
            sig_pub: passlane_approval::encoding::hex_encode(
                &passkey.verifying_key().to_sec1_bytes(),
            ),
            paired_at: 0,
            webauthn: Some(WebauthnPin {
                rp_id: RP_ID.into(),
                origin: ORIGIN.into(),
            }),
        }
    }

    /// Emit a request exactly the way the ask flow does (seal + pending
    /// record), returning its rid.
    fn emit_request(&self, entry: &str, field: &str) -> String {
        self.emit_request_as_of(entry, field, passlane_time(), None)
    }

    /// [`Self::emit_request`] with the record's timestamps chosen by the
    /// caller — a request whose relay round trip already happened: emitted
    /// at `created` (possibly in the past) with the given `exp` override
    /// (default: the default policy's TTL). The request envelope itself is
    /// sealed *now* (its bytes are not what freshness is judged on here;
    /// the pending record's window is), so the mocked page can answer it.
    fn emit_request_as_of(
        &self,
        entry: &str,
        field: &str,
        created: u64,
        exp: Option<u64>,
    ) -> String {
        // A reveal's response key waits in its pending record, as the ask
        // flow leaves it.
        let response_key = passlane_approval::keys::ResponseKey::generate(&mut OsRng).unwrap();
        let envelope = passlane_approval::envelope::seal(
            &mut OsRng,
            &self.cli,
            &Self::page_pin(&self.page, &self.passkey),
            Body::ApprovalRequest {
                vault_id: "default".into(),
                vault_name: "default".into(),
                operation: passlane_approval::message::Operation::Reveal {
                    entry: entry.into(),
                    field: field.into(),
                },
                requester: "link-transport-test".into(),
                scope: Scope::Once,
                challenge: None,
                response_key: response_key.public_hex(),
            },
            created,
            &Policy::default(),
        )
        .unwrap();
        let rid = envelope.header().rid.clone();
        let recorded = passlane_approval::encoding::hex_encode(&response_key.secret_bytes());
        self.response_keys
            .lock()
            .unwrap()
            .insert(rid.clone(), response_key);
        let mut records: Vec<serde_json::Value> =
            std::fs::read(self.dir.join("approval_pending.json"))
                .ok()
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                .unwrap_or_default();
        records.push(serde_json::json!({
            "rid": rid,
            "vault": "default",
            "entry_id": format!("uuid-{entry}"),
            "entry": entry,
            "field": field,
            "created": created,
            "exp": exp.unwrap_or(envelope.header().exp),
            "link": format!("https://{RP_ID}/approve.html#{rid}"),
            "response_key": recorded,
            "state": { "kind": "pending" },
        }));
        std::fs::write(
            self.dir.join("approval_pending.json"),
            serde_json::to_vec(&records).unwrap(),
        )
        .unwrap();
        rid
    }

    /// The mocked page's signed Allow response for `rid`.
    fn page_response(&self, rid: &str, decision: Decision) -> String {
        self.page_response_at(rid, decision, passlane_time())
    }

    /// [`Self::page_response`] with the decision time chosen by the
    /// caller: the response header's authenticated `ts` is what the CLI's
    /// late-redemption rules (SPEC §4, passlane#73) are judged against.
    fn page_response_at(&self, rid: &str, decision: Decision, decision_at: u64) -> String {
        // Sealed to the key the request carried; a response to a request
        // that was never made is sealed to a key nobody holds.
        let response_key = self
            .response_keys
            .lock()
            .unwrap()
            .get(rid)
            .map(|key| PublicKey(key.public()))
            .unwrap_or_else(|| {
                PublicKey(
                    passlane_approval::keys::ResponseKey::generate(&mut OsRng)
                        .unwrap()
                        .public(),
                )
            });
        let (pending, challenge) = passlane_approval::envelope::seal_webauthn(
            &mut OsRng,
            &self.page,
            &response_key,
            Body::ApprovalResponse {
                decision,
                scope: Scope::Once,
                response: None,
            },
            rid,
            decision_at,
            &Policy::default(),
        )
        .unwrap();

        // The passkey stand-in signs the transcript challenge.
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        use sha2::{Digest, Sha256};
        let rp_hash = Sha256::digest(RP_ID.as_bytes());
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(0x01); // UP
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        let client_data_json =
            format!(r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{ORIGIN}"}}"#);
        let mut digest = Sha256::new();
        digest.update(&auth_data);
        digest.update(Sha256::digest(client_data_json.as_bytes()));
        let sig: p256::ecdsa::Signature = self.passkey.sign_prehash(&digest.finalize()).unwrap();
        let assertion = WebauthnAssertion::from_raw(
            &auth_data,
            client_data_json.as_bytes(),
            sig.to_der().as_bytes(),
        );
        passlane_approval::envelope::attach_webauthn_assertion(pending, assertion)
            .unwrap()
            .to_base64url()
    }

    /// Run the compiled binary against this scratch state. The
    /// subprocess also gets a scratch `HOME`: approval-only commands must
    /// not touch the developer's real `~/.passlane` (legacy migration,
    /// completion-cache refresh) or their keychain.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_passlane"));
        command
            .args(args)
            .env("HOME", self.keeper.path().join("home"))
            // The identity stays in the scratch directory, never in a keychain.
            .env("PASSLANE_APPROVAL_IDENTITY_STORE", "file")
            .env("PASSLANE_APPROVALS_DIR", &self.dir)
            // No agent but one a test starts: the socket a command would
            // discover is looked for in the scratch directory, never in the
            // developer's own runtime directory, and none is started.
            .env("TMPDIR", self.keeper.path())
            .env_remove("XDG_RUNTIME_DIR")
            .env_remove("PASSLANE_AGENT_SOCK")
            .env("PASSLANE_AGENT_AUTOSTART", "0")
            .env(
                "PASSLANE_APPROVAL_LOG",
                self.dir.join("approvals.log").to_string_lossy().as_ref(),
            );
        command
    }

    /// Run the CLI with no terminal and nothing on standard input.
    fn run(&self, args: &[&str]) -> std::process::Output {
        self.command(args)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("the passlane binary runs")
    }

    /// Run the CLI with `input` on its standard input.
    fn run_with_stdin(&self, args: &[&str], input: &str) -> std::process::Output {
        let mut child = self
            .command(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("the passlane binary runs");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }
}

/// What a run of the binary on a pseudo-terminal left behind.
#[cfg(unix)]
struct PtyRun {
    /// Every byte the binary wrote to the terminal — what a terminal
    /// emulator would have rendered — less the two bracketed-paste mode
    /// switches, which a terminal acts on and never shows.
    screen: String,
    /// Whether bracketed paste was asked for during the prompt and
    /// switched off again afterwards (passlane#109): on once, off once,
    /// in that order.
    paste_mode_restored: bool,
    success: bool,
    /// Whether the terminal echoes and assembles lines again afterwards.
    terminal_restored: bool,
    /// The input the command left unread on the terminal: what the
    /// shell would read next.
    left_unread: String,
}

#[cfg(unix)]
impl Scratch {
    /// Run the binary with a terminal `cols` wide on stdin, stdout and
    /// stderr, and paste `paste` (ended with Enter) once `prompt` has
    /// been written — the way a person at the prompt does.
    fn run_in_pty(&self, args: &[&str], cols: u16, prompt: &str, paste: &str) -> PtyRun {
        use std::fs::File;
        use std::io::Read as _;
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::process::Stdio;
        use std::sync::{Arc, Mutex};
        use std::time::{Duration, Instant};

        let (mut master, slave) = {
            let (mut master, mut slave) = (0, 0);
            let size = libc::winsize {
                ws_row: 40,
                ws_col: cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            // SAFETY: openpty fills in the two descriptors, which are
            // owned from here on; the size is read, never written.
            let opened = unsafe {
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &size as *const _ as *mut _,
                )
            };
            assert_eq!(opened, 0, "a pseudo-terminal is available");
            unsafe { (File::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) }
        };
        let end = |fd: &OwnedFd| Stdio::from(fd.try_clone().expect("the terminal's descriptor"));
        let mut child = Command::new(env!("CARGO_BIN_EXE_passlane"))
            .args(args)
            .env("HOME", self.keeper.path().join("home"))
            // The identity stays in the scratch directory, never in a keychain.
            .env("PASSLANE_APPROVAL_IDENTITY_STORE", "file")
            .env("PASSLANE_APPROVALS_DIR", &self.dir)
            // No agent but one a test starts: the socket a command would
            // discover is looked for in the scratch directory, never in the
            // developer's own runtime directory, and none is started.
            .env("TMPDIR", self.keeper.path())
            .env_remove("XDG_RUNTIME_DIR")
            .env_remove("PASSLANE_AGENT_SOCK")
            .env("PASSLANE_AGENT_AUTOSTART", "0")
            .env(
                "PASSLANE_APPROVAL_LOG",
                self.dir.join("approvals.log").to_string_lossy().as_ref(),
            )
            .env_remove("PASSLANE_VAULT")
            .stdin(end(&slave))
            .stdout(end(&slave))
            .stderr(end(&slave))
            .spawn()
            .expect("the passlane binary starts");

        // The terminal's side: collect what is written until the last
        // writer is gone (the read then fails or ends).
        let screen = Arc::new(Mutex::new(Vec::new()));
        let reader = {
            let screen = screen.clone();
            let mut master = master.try_clone().expect("the terminal's descriptor");
            std::thread::spawn(move || {
                let mut buffer = [0u8; 4096];
                while let Ok(read) = master.read(&mut buffer) {
                    if read == 0 {
                        break;
                    }
                    screen.lock().unwrap().extend_from_slice(&buffer[..read]);
                }
            })
        };
        let shown = || String::from_utf8_lossy(&screen.lock().unwrap()).to_string();

        let deadline = Instant::now() + Duration::from_secs(60);
        while !shown().contains(prompt) {
            assert!(
                Instant::now() < deadline && child.try_wait().unwrap().is_none(),
                "the prompt never appeared: {}",
                shown()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        master.write_all(paste.as_bytes()).unwrap();
        master.write_all(b"\r").unwrap();
        let success = child.wait().expect("the command finishes").success();

        // The settings the command left on the terminal, read while this
        // side still holds it open.
        // SAFETY: termios is plain data that tcgetattr fills in.
        let mut settings: libc::termios = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::tcgetattr(slave.as_raw_fd(), &mut settings) },
            0
        );
        let wanted = libc::ECHO | libc::ICANON | libc::ISIG;
        let terminal_restored = settings.c_lflag & wanted == wanted;

        // What is still waiting to be read, taken without blocking: a
        // moment first, for the Enter written last to arrive behind it.
        std::thread::sleep(Duration::from_millis(100));
        let mut unread = [0u8; 4096];
        // SAFETY: the descriptor is this side's own, the buffer valid
        // for its length; a read that would block returns -1.
        let left = unsafe {
            let flags = libc::fcntl(slave.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(slave.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
            libc::read(slave.as_raw_fd(), unread.as_mut_ptr().cast(), unread.len())
        };
        let left_unread =
            String::from_utf8_lossy(&unread[..usize::try_from(left).unwrap_or(0)]).to_string();

        // Closing this side's copy of the terminal ends the reader.
        drop(slave);
        reader.join().unwrap();
        const PASTE_ON: &str = "\x1b[?2004h";
        const PASTE_OFF: &str = "\x1b[?2004l";
        let raw = shown();
        let paste_mode_restored = raw.matches(PASTE_ON).count() == 1
            && raw.matches(PASTE_OFF).count() == 1
            && raw.find(PASTE_ON) < raw.find(PASTE_OFF);
        PtyRun {
            screen: raw.replace(PASTE_ON, "").replace(PASTE_OFF, ""),
            paste_mode_restored,
            left_unread,
            success,
            terminal_restored,
        }
    }
}

fn passlane_time() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0)
}

/// Write the blob to a file and hand `--response @file` over — the same
/// shape a script (or the session agent) uses.
fn response_file(dir: &Path, blob: &str) -> String {
    let path = dir.join("response.b64");
    let mut f = std::fs::File::create(&path).unwrap();
    f.write_all(blob.as_bytes()).unwrap();
    format!("@{}", path.display())
}

#[test]
fn binary_approve_releases_and_replays_exactly_once() {
    let scratch = Scratch::new();
    let rid = scratch.emit_request("GitHub", "password");

    // The enrolled approval page is listed, and not as a phone.
    let list = scratch.run(&["approvals", "list"]);
    assert!(
        list.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&list.stdout),
        String::from_utf8_lossy(&list.stderr)
    );
    let stdout = String::from_utf8_lossy(&list.stdout);
    assert!(
        stdout.starts_with("Approval page:\n  approval-page (enrolled "),
        "{stdout}"
    );
    assert!(stdout.contains(RP_ID), "{stdout}");

    // The pending request is visible before the answer.
    let pending = scratch.run(&["approvals", "pending"]);
    assert!(pending.status.success());
    assert!(String::from_utf8_lossy(&pending.stdout).contains(&rid[..8]));

    // The page answers; the binary verifies and releases.
    let blob = scratch.page_response(&rid, Decision::Allow);
    let approve = scratch.run(&["approve", "--response", &response_file(&scratch.dir, &blob)]);
    assert!(
        approve.status.success(),
        "approve must succeed: {}",
        String::from_utf8_lossy(&approve.stderr)
    );
    let out = String::from_utf8_lossy(&approve.stdout);
    assert!(out.contains("Approved"), "{out}");
    assert!(out.contains("GitHub"), "{out}");

    // The grant is recorded as live (single-use, unconsumed).
    let pending = scratch.run(&["approvals", "pending"]);
    let out = String::from_utf8_lossy(&pending.stdout);
    assert!(out.contains("granted (single use, unconsumed)"), "{out}");

    // The decision landed in the approval log, correlated by rid.
    let log = std::fs::read_to_string(scratch.dir.join("approvals.log")).unwrap();
    let last = log.lines().last().unwrap();
    let event: serde_json::Value = serde_json::from_str(last).unwrap();
    assert_eq!(event["event"], "decision");
    assert_eq!(event["decision"], "approved");
    assert_eq!(event["id"].as_str().unwrap(), rid);

    // The same response pasted again: refused, exactly once.
    let replay = scratch.run(&["approve", "--response", &response_file(&scratch.dir, &blob)]);
    assert!(!replay.status.success(), "a replay must fail");
    assert!(
        String::from_utf8_lossy(&replay.stderr).contains("already approved"),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );
}

/// passlane#100: a response pasted at a prompt never reaches the screen.
/// The old line editor redrew its prompt per pasted character and left a
/// partial copy of the wrapped paste behind each time — and its cursor
/// movements overwrote earlier lines, the master-password prompt
/// included. Here the terminal is real (a pty) and so is the paste: a
/// full-length response, several rows long at either width.
#[cfg(unix)]
#[test]
fn a_response_pasted_at_the_approve_prompt_leaves_nothing_on_screen() {
    for cols in [80u16, 128] {
        let scratch = Scratch::new();
        let rid = scratch.emit_request("GitHub", "password");
        let blob = scratch.page_response(&rid, Decision::Allow);
        assert!(
            blob.len() > usize::from(cols) * 3,
            "the paste wraps over several rows ({} characters)",
            blob.len()
        );

        let run = scratch.run_in_pty(&["approve"], cols, "input is not shown", &blob);
        let screen = &run.screen;
        assert!(run.success, "{screen}");

        // The prompt, one confirmation line, the command's own output —
        // each on its own line.
        let received = format!("Received {} characters.", blob.len());
        let lines: Vec<&str> = screen.lines().map(str::trim_end).collect();
        assert!(
            lines[0].starts_with("> Paste the approval response"),
            "{screen}"
        );
        assert!(lines[0].ends_with("[input is not shown]:"), "{screen}");
        assert_eq!(lines[1], received, "{screen}");
        assert!(lines[2].starts_with("Approved"), "{screen}");
        assert!(screen.contains("GitHub"), "{screen}");

        // Nothing of the paste, anywhere: no window of it was echoed.
        for start in (0..blob.len() - 12).step_by(7) {
            assert!(
                !screen.contains(&blob[start..start + 12]),
                "a fragment of the paste is on screen: {screen}"
            );
        }
        // And nothing that moves the cursor: no redraw can land on a
        // line printed earlier (the prompt before this one).
        assert!(!screen.contains('\x1b'), "an escape sequence: {screen:?}");
        assert!(run.terminal_restored, "the terminal echoes again");
        assert!(run.paste_mode_restored, "bracketed paste is off again");
    }
}

/// passlane#109: a paste with a line break inside it is one answer. A
/// terminal in bracketed-paste mode — which the prompt asks for — marks
/// where the paste begins and ends, and a line break between the marks
/// is where the text was wrapped, not Enter. Here a response copied as
/// two lines is pasted that way: it verifies whole, and nothing of it is
/// left over for whatever reads the terminal next.
#[cfg(unix)]
#[test]
fn a_response_pasted_as_two_lines_is_read_whole() {
    for line_break in ["\n", "\r", "\r\n"] {
        let scratch = Scratch::new();
        let rid = scratch.emit_request("GitHub", "password");
        let blob = scratch.page_response(&rid, Decision::Allow);
        let (first, second) = blob.split_at(blob.len() / 2);
        let paste = format!("\x1b[200~{first}{line_break}{second}\x1b[201~");

        let run = scratch.run_in_pty(&["approve"], 80, "input is not shown", &paste);
        let screen = &run.screen;
        assert!(run.success, "{screen}");
        // The line break is not part of the answer.
        let received = format!("Received {} characters.", blob.len());
        assert!(screen.contains(&received), "{screen}");
        assert!(screen.contains("Approved"), "{screen}");
        for start in (0..blob.len() - 12).step_by(7) {
            assert!(
                !screen.contains(&blob[start..start + 12]),
                "a fragment of the paste is on screen: {screen}"
            );
        }
        assert!(!screen.contains('\x1b'), "an escape sequence: {screen:?}");
        assert!(run.terminal_restored, "the terminal echoes again");
        assert!(run.paste_mode_restored, "bracketed paste is off again");
    }
}

/// An empty line at the prompt cancels: nothing is verified, nothing is
/// recorded, and the terminal is handed back as it was.
#[cfg(unix)]
#[test]
fn an_empty_line_at_the_approve_prompt_cancels() {
    let scratch = Scratch::new();
    let rid = scratch.emit_request("GitHub", "password");
    let run = scratch.run_in_pty(&["approve"], 80, "input is not shown", "");
    assert!(!run.success, "{}", run.screen);
    assert!(run.screen.contains("cancelled"), "{}", run.screen);
    assert!(!run.screen.contains("Received"), "{}", run.screen);
    assert!(run.terminal_restored);
    assert!(run.paste_mode_restored);
    // The request is still there to be answered.
    let pending = scratch.run(&["approvals", "pending"]);
    let out = String::from_utf8_lossy(&pending.stdout);
    assert!(out.contains(&rid[..8]), "{out}");
    assert!(!out.contains("granted"), "{out}");
}

/// A paste cut by Ctrl+C leaves nothing behind: the rest of it — secret
/// material — is not on screen, and not waiting on the terminal for the
/// shell to read and echo once the command has ended.
#[cfg(unix)]
#[test]
fn a_paste_cancelled_midway_leaves_no_suffix_for_the_next_reader() {
    let scratch = Scratch::new();
    let rid = scratch.emit_request("GitHub", "password");
    let suffix = "SUFFIX-OF-THE-PASTE";
    for paste in [
        format!("start-of-the-paste\x03{suffix}"),
        format!("\x1b[200~start-of\rthe-paste\x03{suffix}\x1b[201~"),
    ] {
        let run = scratch.run_in_pty(&["approve"], 80, "input is not shown", &paste);
        assert!(!run.success, "{}", run.screen);
        assert!(run.screen.contains("cancelled"), "{}", run.screen);
        assert!(!run.screen.contains(suffix), "{}", run.screen);
        assert!(
            !run.left_unread.contains("SUFFIX"),
            "left for the next reader: {:?}",
            run.left_unread
        );
        assert!(run.terminal_restored);
        assert!(run.paste_mode_restored);
    }
    // The request is still there to be answered.
    let pending = scratch.run(&["approvals", "pending"]);
    assert!(String::from_utf8_lossy(&pending.stdout).contains(&rid[..8]));
}

/// Without a terminal the response is read from standard input: with
/// `--response -`, with a bare `--response`, and with no flag at all.
#[test]
fn approve_reads_the_response_from_standard_input_without_a_terminal() {
    for args in [
        &["approve", "--response", "-"][..],
        &["approve", "--response"][..],
        &["approve"][..],
    ] {
        let scratch = Scratch::new();
        let rid = scratch.emit_request("GitHub", "password");
        let blob = scratch.page_response(&rid, Decision::Allow);
        let out = scratch.run_with_stdin(args, &format!("{blob}\n"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{args:?}: {stderr}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("Approved"),
            "{args:?}"
        );
        assert!(!stderr.contains("deprecated"), "{args:?}: {stderr}");
    }
}

/// An empty standard input is not waited on: the command says how to
/// hand the response over.
#[test]
fn approve_with_nothing_on_standard_input_says_how_to_give_a_response() {
    let scratch = Scratch::new();
    for args in [&["approve"][..], &["approve", "--response", "-"][..]] {
        let out = scratch.run(args);
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("standard input was empty"), "{stderr}");
        assert!(stderr.contains("--response @file"), "{stderr}");
    }
}

/// A response file is removed once it has been read, and the response
/// given as an argument still works, with a notice.
#[test]
fn approve_removes_the_response_file_and_deprecates_the_argument() {
    let scratch = Scratch::new();
    let rid = scratch.emit_request("GitHub", "password");
    let blob = scratch.page_response(&rid, Decision::Allow);
    let named = response_file(&scratch.dir, &blob);
    let path = std::path::PathBuf::from(&named[1..]);
    assert!(path.exists());
    let out = scratch.run(&["approve", "--response", &named]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(!path.exists(), "the response file is removed once read");
    assert!(!stderr.contains("deprecated"), "{stderr}");

    let rid = scratch.emit_request("Stripe", "password");
    let blob = scratch.page_response(&rid, Decision::Allow);
    let out = scratch.run(&["approve", "--response", &blob]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stderr}");
    assert!(stderr.contains("deprecated"), "{stderr}");
    assert!(stderr.contains("--response -"), "{stderr}");
}

#[test]
fn binary_approve_records_denial() {
    let scratch = Scratch::new();
    let rid = scratch.emit_request("prod-db", "password");

    let blob = scratch.page_response(
        &rid,
        Decision::Deny {
            reason: Some("not from this device".into()),
        },
    );
    let approve = scratch.run(&["approve", "--response", &response_file(&scratch.dir, &blob)]);
    assert!(!approve.status.success(), "a denial must exit non-zero");
    let stderr = String::from_utf8_lossy(&approve.stderr);
    assert!(
        stderr.contains("Denied: revealing the password of "),
        "{stderr}"
    );
    assert!(stderr.contains("not from this device"), "{stderr}");

    // The entry was not released.
    let pending = scratch.run(&["approvals", "pending"]);
    assert!(String::from_utf8_lossy(&pending.stdout).contains("denied"));
}

#[test]
fn binary_approve_refuses_unknown_request() {
    let scratch = Scratch::new();
    // A perfectly valid response — for a rid nothing requested.
    let blob = scratch.page_response(&"f".repeat(32), Decision::Allow);
    let approve = scratch.run(&["approve", "--response", &blob]);
    assert!(!approve.status.success());
    assert!(String::from_utf8_lossy(&approve.stderr).contains("no pending approval request"));
}

#[test]
fn binary_approve_rejects_garbage() {
    let scratch = Scratch::new();
    for garbage in ["", "not-an-envelope", "!!!!", "UExBUA"] {
        let out = scratch.run(&["approve", "--response", garbage]);
        assert!(
            !out.status.success(),
            "garbage must be refused: {garbage:?}"
        );
    }
}

#[test]
fn binary_approvals_remove_and_relist() {
    let scratch = Scratch::new();
    let rid = scratch.emit_request("GitHub", "password");

    // Removing an unknown label fails with guidance.
    let missing = scratch.run(&["approvals", "remove", "no-such-label"]);
    assert!(!missing.status.success());
    let stderr = String::from_utf8_lossy(&missing.stderr);
    assert!(
        stderr.contains("No paired phone or approval page is named 'no-such-label'"),
        "{stderr}"
    );

    // Removing the pinned label works (positional arg id regression: this
    // used to panic on an argument-id mismatch) and leaves nothing paired.
    let removed = scratch.run(&["approvals", "remove", "approval-page"]);
    assert!(
        removed.status.success(),
        "{}",
        String::from_utf8_lossy(&removed.stderr)
    );
    let stdout = String::from_utf8_lossy(&removed.stdout);
    assert!(
        stdout.contains("Approval page 'approval-page' removed."),
        "{stdout}"
    );
    let list = scratch.run(&["approvals", "list"]);
    assert!(String::from_utf8_lossy(&list.stdout).contains("No phone is paired."));

    // The pending request is untouched by pin bookkeeping.
    assert!(
        String::from_utf8_lossy(&scratch.run(&["approvals", "pending"]).stdout).contains(&rid[..8])
    );
}

#[test]
fn binary_pending_survives_across_invocations() {
    // The replay store and pending store are files: separate processes see
    // the same state (the acceptance criterion "the CLI proceeds exactly
    // once" spans invocations).
    let scratch = Scratch::new();
    let rid = scratch.emit_request("GitHub", "password");
    let blob = scratch.page_response(&rid, Decision::Allow);

    // First invocation in "another shell": consumes the response.
    let first = scratch.run(&["approve", "--response", &response_file(&scratch.dir, &blob)]);
    assert!(first.status.success());
    // Second: the nonce store (file-backed) plus the pending state both
    // refuse, without needing in-process memory.
    let second = scratch.run(&["approve", "--response", &response_file(&scratch.dir, &blob)]);
    assert!(!second.status.success());
}

/// The passlane#61 finding-1 / passlane#73 scenario, through the compiled
/// binary: the owner approved at 09:30:52, the request expired 09:33:26,
/// the relay delivered the paste at ~09:34 — the approval is honored
/// (decided in time, redeemed inside the total-lifetime bound), exactly
/// once, and past the bound it is refused.
#[test]
fn binary_approve_honors_a_late_redeemed_in_time_approval() {
    let now = passlane_time();
    let ttl = Policy::default().ttl_secs;
    let skew = Policy::default().max_clock_skew_secs;
    let scratch = Scratch::new();

    // Emitted 400 s ago, expired 100 s ago (default TTL): the redemption
    // deadline is 2×TTL after creation — 200 s in the future.
    let rid = scratch.emit_request_as_of("GitHub", "password", now - 400, Some(now - 100));
    // The decision was made 200 s ago — inside the request's window —
    // on a phone clock 40 s behind the Mac (stamped before approval
    // latency would suggest, still within skew).
    let blob = scratch.page_response_at(&rid, Decision::Allow, now - 200);

    let approve = scratch.run(&["approve", "--response", &response_file(&scratch.dir, &blob)]);
    assert!(
        approve.status.success(),
        "a decision made in time, redeemed late, must be honored: {}",
        String::from_utf8_lossy(&approve.stderr)
    );
    let out = String::from_utf8_lossy(&approve.stdout);
    assert!(out.contains("Approved"), "{out}");
    assert!(out.contains("GitHub"), "{out}");

    // The grant it released is live despite the late arrival (the re-run
    // that consumes it must find it).
    let pending = scratch.run(&["approvals", "pending"]);
    let out = String::from_utf8_lossy(&pending.stdout);
    assert!(out.contains("granted (single use, unconsumed)"), "{out}");

    // Exactly once: the same blob pasted again is refused.
    let replay = scratch.run(&["approve", "--response", &response_file(&scratch.dir, &blob)]);
    assert!(!replay.status.success(), "a replay must fail");
    assert!(
        String::from_utf8_lossy(&replay.stderr).contains("already approved"),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );

    // A decision the skew window cannot explain — stamped past expiry by
    // more than the tolerated skew — is refused with the window named.
    let late_rid = scratch.emit_request_as_of("prod-db", "password", now - 400, Some(now - 100));
    let late_blob = scratch.page_response_at(&late_rid, Decision::Allow, now - 100 + skew + 1);
    let refused = scratch.run(&[
        "approve",
        "--response",
        &response_file(&scratch.dir, &late_blob),
    ]);
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("outside the request window"), "{stderr}");

    // Past the total-lifetime bound, nothing redeems: emitted 2×TTL+100 s
    // ago, expired 2×TTL-200 s ago — the deadline closed 100 s ago.
    let dead_rid = scratch.emit_request_as_of(
        "GitHub",
        "password",
        now - 2 * ttl - 100,
        Some(now - 2 * ttl + 200),
    );
    let dead_blob = scratch.page_response_at(&dead_rid, Decision::Allow, now - 2 * ttl + 100);
    let dead = scratch.run(&[
        "approve",
        "--response",
        &response_file(&scratch.dir, &dead_blob),
    ]);
    assert!(!dead.status.success(), "past the bound nothing redeems");
    let stderr = String::from_utf8_lossy(&dead.stderr);
    // Either the record was already pruned as dead, or the bound check
    // refused it — both are refusals naming expiry and the way forward.
    assert!(
        stderr.contains("no pending approval request")
            || stderr.contains("window for redeeming its answers closed"),
        "{stderr}"
    );
    assert!(
        stderr.contains("re-running the command") || stderr.contains("expired"),
        "{stderr}"
    );
}

/// `approvals link` relays a link to start a *fresh* decision, so it must
/// refuse once the decision window has closed on every plausible approver
/// clock (expiry + 2 × skew for a lagging phone) — even though the record
/// survives for late redemption (passlane#73).
#[test]
fn binary_approvals_link_refuses_past_the_decision_window() {
    let now = passlane_time();
    let skew = Policy::default().max_clock_skew_secs;
    let scratch = Scratch::new();

    // A fresh request: the link is handed out.
    let rid = scratch.emit_request("GitHub", "password");
    let out = scratch.run(&["approvals", "link", &rid[..8]]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("/approve.html#"),
        "the relayable link"
    );

    // Window closed on every clock (expired 250 s ago, past the
    // 2 × skew lagging-phone grace), but still redeemable (deadline
    // now + 50): the record lives, the link does not.
    let old_rid = scratch.emit_request_as_of("staging", "password", now - 550, Some(now - 250));
    let refused = scratch.run(&["approvals", "link", &old_rid[..8]]);
    assert!(
        !refused.status.success(),
        "a closed window refuses the link"
    );
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains("decision window closed")
            && stderr.contains("still redeemable")
            && stderr.contains("re-running the command"),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!("{}", now - 250 + 2 * skew)),
        "{stderr}"
    );

    // A request expired 100 s ago is still linkable: the decision is
    // stamped on the approver's clock, which may lag this machine's by a
    // full skew window, so a link remains useful until exp + 2 × skew.
    let lagging = scratch.emit_request_as_of("ci", "password", now - 400, Some(now - 100));
    let out = scratch.run(&["approvals", "link", &lagging[..8]]);
    assert!(
        out.status.success(),
        "a lagging approver clock keeps the link useful: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The pending records themselves are still there — the refusal is
    // about the link, not the records' existence.
    let pending = scratch.run(&["approvals", "pending"]);
    let stdout = String::from_utf8_lossy(&pending.stdout);
    assert!(stdout.contains("staging"), "the redeemable record survives");
    assert!(stdout.contains("ci"), "the redeemable record survives");
}

/// A reveal's response key waits in its pending record (its answer is a
/// decision and carries no secret). It leaves the file when the answer is
/// redeemed, and when the request can no longer be redeemed.
#[test]
fn a_reveals_response_key_leaves_the_pending_store_at_redemption_and_at_the_deadline() {
    let scratch = Scratch::new();
    let stored = || std::fs::read_to_string(scratch.dir.join("approval_pending.json")).unwrap();

    let rid = scratch.emit_request("GitHub", "password");
    assert!(stored().contains("response_key"), "{}", stored());
    let blob = scratch.page_response(&rid, Decision::Allow);
    let out = scratch.run(&["approve", "--response", &response_file(&scratch.dir, &blob)]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stored().contains(&rid), "the grant is recorded");
    assert!(!stored().contains("response_key"), "{}", stored());

    // Never answered, and past the redemption deadline (twice the
    // request's lifetime): the next command that touches the store
    // erases the key.
    let now = passlane_time();
    let ttl = Policy::default().ttl_secs;
    scratch.emit_request_as_of(
        "staging",
        "password",
        now - 2 * ttl - 10,
        Some(now - ttl - 10),
    );
    assert!(stored().contains("response_key"), "{}", stored());
    assert!(scratch.run(&["approvals", "pending"]).status.success());
    assert!(!stored().contains("response_key"), "{}", stored());
}

// Keep the InMemoryNonceStore import honest: it is the crate's own replay
// surface; the binary loop above uses the file-backed store the CLI ships.
#[test]
fn envelope_replay_is_rejected_by_the_file_store() {
    let scratch = Scratch::new();
    let rid = scratch.emit_request("GitHub", "password");
    let blob = scratch.page_response(&rid, Decision::Allow);
    let envelope = Envelope::from_base64url(&blob).unwrap();

    let path = scratch.dir.join(".approval_nonces");
    let peers = passlane_approval::store::load_peers(&scratch.dir).unwrap();
    // The response opens with the key its request carried.
    let keys = scratch.response_keys.lock().unwrap();
    let request_ts = passlane_time();
    let open_with_its_key = |nonces: &mut FileNonceStore| {
        passlane_approval::envelope::open_response(
            &keys[&rid],
            &peers,
            &envelope,
            request_ts,
            request_ts + Policy::default().ttl_secs,
            passlane_time(),
            &Policy::default(),
            nonces,
        )
    };
    {
        let mut nonces = FileNonceStore::load(&path).unwrap();
        open_with_its_key(&mut nonces).unwrap();
        nonces.save().unwrap();
    }
    let mut nonces = FileNonceStore::load(&path).unwrap();
    let mut scratch_store = InMemoryNonceStore::default();
    let _ = &mut scratch_store;
    assert!(matches!(open_with_its_key(&mut nonces), Err(Error::Replay)));
}
