//! Phone-held key, end to end (passlane#53): the real `passlane` binary,
//! the real `passlane-agent` on a scratch socket, and a mocked phone
//! standing in for the Passlane app that holds the vault's key.
//!
//! The mock is the app's logic, not a stub of the CLI's: it opens each
//! request envelope with its own key, checks the CLI's signature, and
//! answers with a signed `Allow` carrying the HMAC-SHA1 of the
//! challenge under the secret it holds — creating that secret (and
//! demanding the recovery sheet be scanned back) at enrollment. Every
//! secret stays inside the mock; the CLI only ever sees 20-byte answers.

// The session agent listens on a Unix socket: there is none of it on
// Windows, and neither are these tests.
#![cfg(unix)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac};
use passlane_agent::client::AgentClient;
use passlane_agent::protocol::{GrantSpec, SecretString};
use passlane_agent::server::{AgentConfig, AgentServer};
use passlane_approval::envelope::Envelope;
use passlane_approval::keys::{IdentityKeys, PeerPin, PublicKey, WebauthnPin};
use passlane_approval::message::{Body, Decision, Operation, Scope, SecretHex};
use passlane_approval::policy::Policy;
use passlane_approval::replay::InMemoryNonceStore;
use passlane_approval::store::{save_identity, save_peers};
use passlane_core::vault::keepass_vault::KeepassVault;
use rand::RngCore;
use rand::rngs::OsRng;
use sha1::Sha1;
use zeroize::Zeroizing;

/// The mocked approver's WebAuthn coordinates.
const RP_ID: &str = "page.test";
const ORIGIN: &str = "https://page.test";
const MASTER_PW: &str = "wt53-master-pw";

fn now_secs() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp()).unwrap_or(0)
}

fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

/// A phone that holds vault keys: one identity (matching the CLI's pin
/// of it) and the secrets it has created. With `is_app` off it is pinned
/// as the approval page instead (a passkey stand-in signs), for the
/// tests of what the CLI says about a page.
struct MockPhone {
    page: IdentityKeys,
    passkey: p256::ecdsa::SigningKey,
    /// The CLI's pinned public keys, to open and answer its requests.
    cli_enc: PublicKey,
    cli_sig: PublicKey,
    /// Secrets it holds, by vault id — created at enrollment, after the
    /// recovery sheet was scanned back.
    keys: Mutex<HashMap<String, Zeroizing<Vec<u8>>>>,
    /// The recovery sheet exists in the world: the mock has "printed" it
    /// and the person has scanned it back on the device.
    sheet_scanned_back: AtomicBool,
    /// A denial to answer the next request with, once.
    deny_next: Mutex<Option<String>>,
    asked: Mutex<Vec<Operation>>,
    /// The approver is the Passlane app on a phone, not the approval
    /// page: it is pinned without a passkey and signs its answers with
    /// its own identity, as the app does.
    is_app: bool,
}

impl MockPhone {
    fn new(cli: &IdentityKeys) -> Self {
        let page = IdentityKeys::generate(&mut OsRng).unwrap();
        let passkey = {
            let mut scalar = Zeroizing::new([0u8; 32]);
            loop {
                OsRng.fill_bytes(&mut scalar[..]);
                if let Ok(key) = p256::ecdsa::SigningKey::from_slice(scalar.as_slice()) {
                    break key;
                }
            }
        };
        Self {
            page,
            passkey,
            cli_enc: PublicKey(cli.encryption_public()),
            cli_sig: PublicKey::from_bytes(&cli.verifying_key().to_sec1_bytes()).unwrap(),
            keys: Mutex::new(HashMap::new()),
            sheet_scanned_back: AtomicBool::new(false),
            deny_next: Mutex::new(None),
            asked: Mutex::new(Vec::new()),
            is_app: false,
        }
    }

    /// The Passlane app on a phone, instead of the approval page.
    fn new_app(cli: &IdentityKeys) -> Self {
        Self {
            is_app: true,
            ..Self::new(cli)
        }
    }

    /// The pin the CLI holds of this page — or of this phone.
    fn pin(&self) -> PeerPin {
        if self.is_app {
            return PeerPin::new(
                "iPhone",
                PublicKey(self.page.encryption_public()),
                PublicKey::from_bytes(&self.page.verifying_key().to_sec1_bytes()).unwrap(),
                0,
            );
        }
        PeerPin {
            label: "approval-page".into(),
            enc_pub: passlane_approval::encoding::hex_encode(&self.page.encryption_public()),
            sig_pub: passlane_approval::encoding::hex_encode(
                &self.passkey.verifying_key().to_sec1_bytes(),
            ),
            paired_at: 0,
            webauthn: Some(WebauthnPin {
                rp_id: RP_ID.into(),
                origin: ORIGIN.into(),
            }),
        }
    }

    fn kid(&self) -> String {
        self.pin().enc_kid().unwrap()
    }

    /// The recovery sheet exists and was scanned back on the device.
    fn scan_back(&self) {
        self.sheet_scanned_back.store(true, Ordering::SeqCst);
    }

    /// The secret printed on a vault's recovery sheet — the only other
    /// copy of the key, which is what a lost phone is recovered with.
    fn sheet_secret(&self, vault: &str) -> Option<Vec<u8>> {
        self.keys
            .lock()
            .unwrap()
            .get(vault)
            .map(|secret| secret.to_vec())
    }

    /// Deny the next request with this reason.
    fn deny_next(&self, reason: &str) {
        *self.deny_next.lock().unwrap() = Some(reason.into());
    }

    fn asked(&self) -> Vec<Operation> {
        self.asked.lock().unwrap().clone()
    }

    /// Open the request in `link` as the page does, and produce the signed
    /// response blob to hand to `passlane approve --response`.
    fn approve_link(&self, link: &str) -> Result<String, String> {
        let fragment = link.split('#').nth(1).ok_or("the link has no fragment")?;
        let envelope = Envelope::from_base64url(fragment).map_err(|e| e.to_string())?;
        let cli_pin = PeerPin::new("cli", self.cli_enc, self.cli_sig, 0);
        let opened = passlane_approval::envelope::open(
            &self.page,
            std::slice::from_ref(&cli_pin),
            &envelope,
            now_secs(),
            &Policy::default(),
            &mut InMemoryNonceStore::default(),
        )
        .map_err(|e| format!("the page rejected the request: {e}"))?;
        let Body::ApprovalRequest {
            vault_id,
            operation,
            challenge,
            response_key,
            ..
        } = &*opened
        else {
            return Err("not an approval request".into());
        };
        // The answer is sealed to the one-time key the request carries.
        let response_key = passlane_approval::encoding::hex_decode(response_key)
            .and_then(|bytes| PublicKey::from_bytes(&bytes))
            .map_err(|e| format!("the request's response key is unusable: {e}"))?;
        self.asked.lock().unwrap().push(operation.clone());
        let challenge = challenge
            .as_ref()
            .and_then(|c| c.as_bytes().ok())
            .map(|b| b.to_vec())
            .ok_or("no challenge in the request")?;

        let decision = match self.deny_next.lock().unwrap().take() {
            Some(reason) => Decision::Deny {
                reason: Some(reason),
            },
            None => Decision::Allow,
        };
        let answer = match decision {
            Decision::Allow => {
                let secret = match operation {
                    Operation::EnrollKey => {
                        // The phone creates the key — but only once its
                        // recovery sheet has been scanned back.
                        if !self.sheet_scanned_back.load(Ordering::SeqCst) {
                            return Err(
                                "the recovery sheet was not scanned back; no answer is sent".into(),
                            );
                        }
                        let mut secret = Zeroizing::new(vec![0u8; 20]);
                        OsRng.fill_bytes(&mut secret);
                        self.keys
                            .lock()
                            .unwrap()
                            .insert(vault_id.clone(), secret.clone());
                        secret
                    }
                    _ => self
                        .keys
                        .lock()
                        .unwrap()
                        .get(vault_id)
                        .cloned()
                        .ok_or_else(|| {
                            format!("this device holds no key for vault '{vault_id}'")
                        })?,
                };
                Some(hmac_sha1(&secret, &challenge))
            }
            Decision::Deny { .. } => None,
        };

        if self.is_app {
            // The app signs with its own identity: no passkey assertion.
            return passlane_approval::envelope::seal_response(
                &mut OsRng,
                &self.page,
                &response_key,
                Body::ApprovalResponse {
                    decision,
                    scope: Scope::Once,
                    response: answer.map(|a| SecretHex::from_bytes(&a)),
                },
                &envelope.header().rid,
                now_secs(),
                &Policy::default(),
            )
            .map(|envelope| envelope.to_base64url())
            .map_err(|e| e.to_string());
        }

        let (pending, webauthn_challenge) = passlane_approval::envelope::seal_webauthn(
            &mut OsRng,
            &self.page,
            &response_key,
            Body::ApprovalResponse {
                decision,
                scope: Scope::Once,
                response: answer.map(|a| SecretHex::from_bytes(&a)),
            },
            &envelope.header().rid,
            now_secs(),
            &Policy::default(),
        )
        .map_err(|e| e.to_string())?;

        // The passkey (a local ECDSA key stands in for the authenticator)
        // signs the assertion over the transcript challenge.
        use p256::ecdsa::signature::hazmat::PrehashSigner;
        use sha2::{Digest, Sha256};
        let rp_hash = Sha256::digest(RP_ID.as_bytes());
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&rp_hash);
        auth_data.push(0x01); // UP flag
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        let client_data_json = format!(
            r#"{{"type":"webauthn.get","challenge":"{webauthn_challenge}","origin":"{ORIGIN}"}}"#
        );
        let mut digest = Sha256::new();
        digest.update(&auth_data);
        digest.update(Sha256::digest(client_data_json.as_bytes()));
        let sig: p256::ecdsa::Signature = self.passkey.sign_prehash(&digest.finalize()).unwrap();
        let assertion = passlane_approval::webauthn::WebauthnAssertion::from_raw(
            &auth_data,
            client_data_json.as_bytes(),
            sig.to_der().as_bytes(),
        );
        Ok(
            passlane_approval::envelope::attach_webauthn_assertion(pending, assertion)
                .unwrap()
                .to_base64url(),
        )
    }
}

/// A running agent on a scratch socket, stopped on drop.
struct Agent {
    socket: PathBuf,
    handle: passlane_agent::server::ServerHandle,
    done: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Agent {
    fn start(socket: &Path) -> Self {
        let config = AgentConfig::new(socket).with_sweep_interval(Duration::from_millis(50));
        let server = AgentServer::bind(config).expect("agent binds its socket");
        let handle = server.handle();
        let socket = socket.to_path_buf();
        let done = std::thread::Builder::new()
            .name("passlane-agent-under-test".into())
            .spawn(move || server.serve().expect("agent serves"))
            .unwrap();
        Self {
            socket,
            handle,
            done: Mutex::new(Some(done)),
        }
    }

    fn client(&self) -> AgentClient {
        AgentClient::connect(&self.socket).expect("the agent under test is running")
    }

    fn stop(&self) {
        self.handle.stop();
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.socket.exists() {
            assert!(
                Instant::now() < deadline,
                "the agent under test did not stop"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        if let Some(done) = self.done.lock().unwrap().take() {
            let _ = done.join();
        }
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.handle.stop();
        if let Some(done) = self.done.lock().unwrap().take() {
            let _ = done.join();
        }
    }
}

/// A scratch everything: home with one registered vault, approvals state
/// with a pinned mocked page, and a running session agent.
struct World {
    keeper: tempfile::TempDir,
    home: PathBuf,
    approvals: PathBuf,
    vault_name: String,
    vault_path: PathBuf,
    agent: Agent,
    #[allow(dead_code)]
    cli: IdentityKeys,
    phone: Arc<MockPhone>,
    vault_before_enrollment: Vec<u8>,
}

impl World {
    /// A world whose approver is the Passlane app on a phone.
    fn new() -> Self {
        Self::with_approver(true)
    }

    /// A world whose only approver is the approval page.
    fn with_page() -> Self {
        Self::with_approver(false)
    }

    fn with_approver(is_app: bool) -> Self {
        let keeper = tempfile::tempdir().unwrap();
        let home = keeper.path().join("home");
        let passlane_dir = home.join(".passlane");
        std::fs::create_dir_all(&passlane_dir).unwrap();

        // One vault, registered and active. The name is unique to this
        // run so no real keychain entry can ever match it.
        let vault_name = format!("wt53work{}", std::process::id());
        let vault_path = keeper.path().join("work.kdbx");
        KeepassVault::new(vault_path.to_str().unwrap(), MASTER_PW, None, None).unwrap();
        let vault_before_enrollment = std::fs::read(&vault_path).unwrap();
        std::fs::write(
            passlane_dir.join("vaults.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "version": 1,
                "vaults": [{ "name": vault_name, "path": vault_path }]
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(passlane_dir.join(".active_vault"), &vault_name).unwrap();

        // The CLI's approval identity and its pin of the mocked page.
        let approvals = keeper.path().join("approvals");
        std::fs::create_dir_all(&approvals).unwrap();
        let cli = IdentityKeys::generate(&mut OsRng).unwrap();
        save_identity(&approvals, &cli).unwrap();
        let phone = Arc::new(if is_app {
            MockPhone::new_app(&cli)
        } else {
            MockPhone::new(&cli)
        });
        save_peers(&approvals, std::slice::from_ref(&phone.pin())).unwrap();

        // The session agent, and an unlock session holding the master
        // password so no child ever prompts for it.
        let agent = Agent::start(&keeper.path().join("agent.sock"));
        agent
            .client()
            .create_session(
                &vault_name,
                GrantSpec::Unlock {
                    master_password: SecretString::new(MASTER_PW),
                    challenge_response: None,
                },
                Scope::Timed { seconds: 900 },
            )
            .unwrap();

        Self {
            keeper,
            home,
            approvals,
            vault_name,
            vault_path,
            agent,
            cli,
            phone,
            vault_before_enrollment,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_passlane"));
        command
            .args(args)
            .env("HOME", &self.home)
            // The identity stays in the scratch directory, never in a keychain.
            .env("PASSLANE_APPROVAL_IDENTITY_STORE", "file")
            .env("PASSLANE_APPROVALS_DIR", &self.approvals)
            .env(
                "PASSLANE_APPROVAL_LOG",
                self.approvals.join("approvals.log"),
            )
            .env("PASSLANE_AGENT_SOCK", self.agent.socket.to_str().unwrap())
            .env_remove("PASSLANE_VAULT")
            // The developer's own shell must not decide what is shown.
            .env_remove("PASSLANE_APPROVAL_LINK")
            .env_remove("PASSLANE_NO_QR");
        command
    }

    /// The link of the one request that is waiting for the approver, as
    /// `passlane approvals link` gives it: how a link that is not on
    /// screen is reached (passlane#116). Run without a terminal, so
    /// nothing is copied anywhere.
    fn pending_link(&self) -> String {
        let pending = self.run_ok(&["approvals", "pending"]);
        let waiting: Vec<&str> = pending
            .lines()
            .filter(|line| line.contains("awaiting the approver"))
            .filter_map(|line| line.split_whitespace().next())
            .collect();
        let [rid] = waiting.as_slice() else {
            panic!("one request awaits the approver: {pending}");
        };
        let link = self.run_ok(&["approvals", "link", rid]);
        first_link(&link).expect("approvals link prints the link")
    }

    /// A run that is expected to finish on its own.
    fn run(&self, args: &[&str]) -> Output {
        self.command(args)
            .stdin(Stdio::null())
            .output()
            .expect("the passlane binary runs")
    }

    fn run_ok(&self, args: &[&str]) -> String {
        let out = self.run(args);
        assert!(
            out.status.success(),
            "`{}` failed: {}\n{}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    }

    /// A run that is expected to fail with guidance (a request emitted).
    fn run_refused(&self, args: &[&str]) -> (String, String) {
        let out = self.run(args);
        assert!(
            !out.status.success(),
            "`{}` unexpectedly succeeded: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stdout)
        );
        (
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    }

    /// A run whose output arrives while it waits for an approval.
    fn spawn(&self, args: &[&str]) -> Child {
        self.command(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the passlane binary starts")
    }

    /// The lines of the approval log, oldest first.
    fn log_events(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.approvals.join("approvals.log"))
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// The id of the request the log recorded last.
    fn last_request_id(&self) -> String {
        self.log_events()
            .iter()
            .rev()
            .find(|e| e["event"] == "request")
            .and_then(|e| e["id"].as_str().map(str::to_string))
            .expect("a request is in the approval log")
    }

    /// What the log's decision lines say about request `id`: one value
    /// per line, so a line written twice shows.
    fn decisions_of(&self, id: &str) -> Vec<String> {
        self.log_events()
            .iter()
            .filter(|e| e["event"] == "decision" && e["id"] == id)
            .map(|e| e["decision"].as_str().unwrap_or_default().to_string())
            .collect()
    }

    fn registry(&self) -> serde_json::Value {
        serde_json::from_slice(
            &std::fs::read(self.home.join(".passlane").join("vaults.json")).unwrap(),
        )
        .unwrap()
    }

    fn phone_key(&self) -> Option<serde_json::Value> {
        match &self.registry()["vaults"][0]["phone_key"] {
            serde_json::Value::Null => None,
            value => Some(value.clone()),
        }
    }

    /// The holder-side identity the phone keys this vault's key under:
    /// the same one the CLI derives (holder kid + vault path).
    fn phone_uid(&self) -> String {
        crate_phone_uid(&self.phone.kid(), &self.vault_path.to_string_lossy())
    }

    /// The owner approves a request from elsewhere: the phone answers the
    /// link, and `passlane approve --response` hands the answer over.
    fn approve(&self, link: &str) -> Output {
        let blob = self.phone.approve_link(link).expect("the phone answers");
        let path = self.keeper.path().join("response.b64");
        std::fs::write(&path, blob).unwrap();
        self.run(&["approve", "--response", &format!("@{}", path.display())])
    }

    fn approve_ok(&self, link: &str) -> String {
        let out = self.approve(link);
        assert!(
            out.status.success(),
            "approve failed: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    }

    /// An enrollment with nothing asserted about its texts, for tests
    /// that are about what comes after it: the command waits without a
    /// terminal, the owner approves from elsewhere, and the vault is
    /// phone-gated.
    fn enroll_from_elsewhere(&self) {
        let mut child = self.spawn(&["hwkey", "add", "--phone"]);
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let (_, link) = read_output_until_link(&mut reader);
        self.phone.scan_back();
        self.approve_ok(&link);
        let rest = finish(child, reader);
        assert!(
            rest.status.success(),
            "enrollment did not finish: {}",
            String::from_utf8_lossy(&rest.stderr)
        );
        assert!(self.phone_key().is_some(), "the factor is recorded");
    }

    /// The full enrollment, the one-approval way (passlane#89): the
    /// command waits without a terminal (its single approval is minted
    /// inside the re-key write, so it cannot exit and be re-run), the
    /// owner approves from elsewhere once the sheet is scanned back, and
    /// the answer the agent holds completes the ceremony. Leaves the
    /// vault phone-gated.
    fn enroll(&self) {
        let mut child = self.spawn(&["hwkey", "add", "--phone"]);
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let (before, link) = read_output_until_link(&mut reader);
        assert!(link.contains("approve.html#"), "{link}");
        // Nothing is announced ahead of the request (design section 6):
        // stdout starts with the line that carries the link. Which phone
        // is used is said on stderr.
        assert!(
            before.starts_with("Approval needed: create the key for vault "),
            "nothing precedes the request on stdout: {}",
            before.chars().take(200).collect::<String>()
        );

        // Nothing has happened to the vault yet: no key exists, no factor
        // is recorded, the file is byte for byte as it was — the write
        // only happens once the answer returns.
        assert_eq!(
            std::fs::read(&self.vault_path).unwrap(),
            self.vault_before_enrollment
        );
        assert!(self.phone_key().is_none());
        assert!(
            self.phone.sheet_secret(&self.phone_uid()).is_none(),
            "no key exists before the sheet is scanned back"
        );

        self.phone.scan_back();
        let approved = self.approve_ok(&link);
        assert!(
            approved.contains("Approved: create the key for vault "),
            "{approved}"
        );
        // The deposit continues the *waiting* command — the enrollment
        // never exited, so the guidance must not tell the owner to
        // re-run it (that would start a fresh enrollment and refuse).
        assert!(
            approved.contains("The command that is creating the key continues now"),
            "{approved}"
        );
        assert!(
            !approved.contains("Re-run"),
            "no re-run guidance for an enrollment: {approved}"
        );

        // The waiting command takes the deposited answer, re-keys, proves
        // the enrollment, and records the factor.
        let rest = finish(child, reader);
        assert!(
            rest.status.success(),
            "enrollment did not finish: {}",
            String::from_utf8_lossy(&rest.stderr)
        );
        let out = String::from_utf8_lossy(&rest.stdout);
        // The one closing statement: the result, what to keep, and the
        // advice.
        assert!(
            out.contains(&format!(
                "Vault '{}' now needs your phone 'iPhone' to open and save.",
                self.vault_name
            )),
            "{out}"
        );
        assert!(out.contains("! Keep the recovery sheet offline."), "{out}");
        assert!(out.contains("Tip: a save always asks."), "{out}");
        assert!(!out.contains("do not ask again"), "{out}");
        let stderr = String::from_utf8_lossy(&rest.stderr);
        assert!(stderr.contains("Using your phone 'iPhone'."), "{stderr}");
        for announcement in ["will hold the key", "Asking '", "one approval"] {
            assert!(
                !out.contains(announcement) && !stderr.contains(announcement),
                "the enrollment announcements are gone: {out}\n{stderr}"
            );
        }

        let phone_key = self.phone_key().expect("the factor is recorded");
        assert_eq!(phone_key["holder_kid"], self.phone.kid());
        // The recorded identity is the derived one the phone keyed its
        // key under — pinning this test's copy of the derivation to the
        // CLI's.
        assert_eq!(phone_key["vault_uid"], self.phone_uid());
        assert_ne!(
            std::fs::read(&self.vault_path).unwrap(),
            self.vault_before_enrollment,
            "the vault was re-keyed"
        );
    }
}

/// The holder-side identity, derived exactly as the CLI's
/// `PhoneKeyConfig::assigned_vault_uid` derives it — the parent
/// directory canonical, the spoken file name kept. Duplicated because
/// the binary exports no library — and pinned against the registry's
/// recorded value by the enrollment test, so a drift fails loudly.
fn crate_phone_uid(holder_kid: &str, path: &str) -> String {
    use sha2::{Digest, Sha256};
    let spoken = std::path::Path::new(path);
    let id_path = match (spoken.parent(), spoken.file_name()) {
        (Some(parent), Some(name)) => std::fs::canonicalize(parent)
            .map(|p| p.join(name).to_string_lossy().to_string())
            .unwrap_or_else(|_| path.to_string()),
        _ => path.to_string(),
    };
    let mut hasher = Sha256::new();
    hasher.update(b"passlane phone-held-key vault uid v1");
    hasher.update(holder_kid.as_bytes());
    hasher.update(b"\0");
    hasher.update(id_path.as_bytes());
    passlane_approval::encoding::hex_encode(&hasher.finalize()[..16])
}

/// The first `https://…/approve.html#…` in some output.
fn first_link(text: &str) -> Option<String> {
    text.lines()
        .flat_map(str::split_whitespace)
        .find(|word| word.contains("/approve.html#"))
        .map(str::to_string)
}

/// Read lines (blocking) until a request link is printed; the CLI prints
/// the link as soon as it needs the approval. Everything read before the
/// link is returned with it.
fn read_output_until_link(reader: &mut impl BufRead) -> (String, String) {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut seen = String::new();
    loop {
        assert!(Instant::now() < deadline, "no request link was printed");
        let mut line = String::new();
        let read = reader.read_line(&mut line).expect("the command's stdout");
        assert!(read > 0, "the command exited before asking for approval");
        seen.push_str(&line);
        if let Some(link) = first_link(&line) {
            return (seen, link);
        }
    }
}

/// Read lines (blocking) until a request link is printed; the CLI prints
/// the link as soon as it needs the approval.
fn read_until_link(reader: &mut impl BufRead) -> String {
    read_output_until_link(reader).1
}

/// Wait for a spawned child to finish, collecting what remained of its
/// output after the lines already read.
fn finish(mut child: Child, mut reader: impl BufRead) -> Output {
    let mut stdout = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let read = reader.read(&mut buffer).expect("the command's stdout");
        if read == 0 {
            break;
        }
        stdout.extend_from_slice(&buffer[..read]);
    }
    let mut stderr = Vec::new();
    if let Some(mut pipe) = child.stderr.take() {
        pipe.read_to_end(&mut stderr).unwrap();
    }
    let status = child.wait().expect("the command finishes");
    Output {
        status,
        stdout,
        stderr,
    }
}

#[test]
fn enrollment_rekeys_the_vault_through_one_remote_approval() {
    let world = World::new();
    world.enroll();

    // The vault now needs the phone, and the sheet secret — which is all
    // that exists outside it — still opens it, exactly like a YubiKey
    // programmed from the sheet would.
    assert!(KeepassVault::open(MASTER_PW, world.vault_path.to_str().unwrap(), None, None).is_err());
    let sheet = world
        .phone
        .sheet_secret(&world.phone_uid())
        .expect("the sheet exists");
    let as_a_yubikey_slot = keepass_ng::ChallengeResponseKey::LocalChallenge(
        passlane_approval::encoding::hex_encode(&sheet),
    );
    assert!(
        KeepassVault::open(
            MASTER_PW,
            world.vault_path.to_str().unwrap(),
            None,
            Some(&as_a_yubikey_slot)
        )
        .is_ok(),
        "the sheet secret opens the phone-enrolled vault"
    );

    // What the CLI asked of the phone: the one create-key approval. The
    // two-step path — a separate save approval for the re-key — is gone
    // (passlane#89).
    assert_eq!(world.phone.asked(), [Operation::EnrollKey]);

    // The audit trail records the one approval, asked and decided.
    let log = std::fs::read_to_string(world.approvals.join("approvals.log")).unwrap();
    let events: Vec<serde_json::Value> = log
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        events
            .iter()
            .any(|e| e["field"] == "enroll_key" && e["event"] == "request")
    );
    assert!(events.iter().any(|e| e["field"] == "enroll_key"
        && e["event"] == "decision"
        && e["decision"] == "approved"));
    assert!(
        !events.iter().any(|e| e["field"] == "save"),
        "the re-key never asked for a save approval: {:?}",
        events
    );
}

#[test]
fn an_enrollment_without_the_scan_back_leaves_the_vault_unchanged() {
    let world = World::new();

    // The phone never answers an enrollment whose sheet was not scanned
    // back — and without an answer the waiting command has nothing to
    // take: stop it, leaving the request it emitted pending.
    let mut child = world.spawn(&["hwkey", "add", "--phone"]);
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let link = read_until_link(&mut reader);
    let refusal = world.phone.approve_link(&link).unwrap_err();
    assert!(
        refusal.contains("the recovery sheet was not scanned back"),
        "{refusal}"
    );
    child.kill().expect("the waiting enrollment stops");
    let _ = child.wait();

    // The vault is untouched, no key exists, no factor is recorded.
    assert_eq!(
        std::fs::read(&world.vault_path).unwrap(),
        world.vault_before_enrollment
    );
    assert!(world.phone_key().is_none());
    assert!(world.phone.sheet_secret(&world.phone_uid()).is_none());

    // The request is still pending, waiting for an answer that will not
    // come; it expires on its own.
    let pending = world.run_ok(&["approvals", "pending"]);
    assert!(
        pending.contains(&format!(
            "create the key for vault '{}' (a phone-held key)",
            world.vault_name
        )),
        "{pending}"
    );
    assert!(pending.contains("awaiting the approver"), "{pending}");
}

#[test]
fn a_denied_enrollment_leaves_the_vault_unchanged() {
    let world = World::new();
    let mut child = world.spawn(&["hwkey", "add", "--phone"]);
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let link = read_until_link(&mut reader);
    world.phone.scan_back();
    world.phone.deny_next("not this vault");
    let out = world.approve(&link);
    assert!(!out.status.success());
    let denied_out = String::from_utf8_lossy(&out.stderr);
    assert!(
        denied_out.contains("Denied: create the key for vault "),
        "{denied_out}"
    );

    // The waiting command sees the refusal and stops; the file is as it
    // was, and nothing was recorded.
    let done = finish(child, reader);
    assert!(
        !done.status.success(),
        "a denied enrollment must not succeed"
    );
    let stderr = String::from_utf8_lossy(&done.stderr);
    assert!(
        stderr.contains("The approval was denied: "),
        "the waiting command is told it was refused: {stderr}"
    );
    assert_eq!(
        std::fs::read(&world.vault_path).unwrap(),
        world.vault_before_enrollment
    );
    assert!(
        world.phone.sheet_secret(&world.phone_uid()).is_none(),
        "no key was created"
    );
    assert!(world.phone_key().is_none());
}

#[test]
fn opening_without_a_terminal_is_approved_remotely_and_used_once() {
    let world = World::new();
    world.enroll();

    // No terminal, no keychain: the command emits the request and exits
    // with what to do instead.
    let (stdout, stderr) = world.run_refused(&["list"]);
    let link = first_link(&stdout).expect("the unlock link is on stdout");
    assert!(link.contains("/approve.html#"));
    assert!(stderr.contains("re-run this command"), "{stderr}");
    assert!(stderr.contains("phone-held key"), "{stderr}");

    // The request is out and nobody has answered it: the log has its
    // request line and no decision (passlane#155). It is not "denied".
    let asked = world.last_request_id();
    assert_eq!(world.decisions_of(&asked), Vec::<String>::new());

    // The owner approves from anywhere; the answer is kept in memory by
    // the session agent — nowhere else.
    let approved = world.approve_ok(&link);
    assert!(approved.contains("Approved: open vault "), "{approved}");
    assert!(approved.contains("held in memory"), "{approved}");
    // The one decision line is the approval.
    assert_eq!(world.decisions_of(&asked), ["approved"]);

    // The re-run opens the vault and lists (an empty vault).
    world.run_ok(&["list"]);
    assert_eq!(
        world.decisions_of(&asked),
        ["approved"],
        "the re-run adds none"
    );

    // A single-use answer: presenting a fresh response for the same
    // request is refused — the request is already answered, and the
    // answer it produced was the one that opened the vault.
    let blob = world.phone.approve_link(&link).unwrap();
    let replay = world.run(&["approve", "--response", &blob]);
    assert!(!replay.status.success());
    assert!(
        String::from_utf8_lossy(&replay.stderr).contains("already approved"),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );

    // And the next command asks again, by name of what it wants.
    let (stdout, _) = world.run_refused(&["list"]);
    assert!(first_link(&stdout).is_some());
    // That request is left unanswered, and stays in the log as asked.
    let unanswered = world.last_request_id();
    assert_ne!(unanswered, asked);
    assert_eq!(world.decisions_of(&unanswered), Vec::<String>::new());
    assert_eq!(
        world.decisions_of(&asked),
        ["approved"],
        "a refused replay adds none"
    );
}

#[test]
fn saving_without_a_terminal_waits_for_its_approval() {
    let world = World::new();
    world.enroll();

    // Importing one entry saves the vault: first the open has to be
    // approved, and the command exits to be re-run.
    let csv = world.keeper.path().join("import.csv");
    std::fs::write(&csv, "username,password,title\nuser,secret,Example Site\n").unwrap();
    let (stdout, _) = world.run_refused(&["csv", csv.to_str().unwrap()]);
    let unlock = first_link(&stdout).expect("the unlock link is on stdout");
    world.approve_ok(&unlock);

    // Re-run: the open is answered from the agent, the save emits its own
    // request and — needing an answer to a seed that only exists inside
    // the save — waits for it instead of exiting.
    let mut child = world.spawn(&["csv", csv.to_str().unwrap()]);
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let save = read_until_link(&mut reader);
    let approved = world.approve_ok(&save);
    assert!(approved.contains("Approved: save vault "), "{approved}");
    assert!(
        approved.contains("The command that is saving continues now"),
        "{approved}"
    );

    let done = finish(child, reader);
    assert!(
        done.status.success(),
        "the save did not finish: {}",
        String::from_utf8_lossy(&done.stderr)
    );
    assert!(
        String::from_utf8_lossy(&done.stdout).contains("Imported 1 entries"),
        "{}",
        String::from_utf8_lossy(&done.stdout)
    );
    // One decision line for the save: `approve` wrote it, and the
    // command that waited does not write it again (passlane#155).
    assert_eq!(world.decisions_of(&world.last_request_id()), ["approved"]);

    // The seed rotated with the save: reading it needs a fresh approval,
    // and the imported entry is there.
    let (stdout, _) = world.run_refused(&["list"]);
    let reopen = first_link(&stdout).expect("a fresh approval for the new seed");
    world.approve_ok(&reopen);
    let listed = world.run_ok(&["list"]);
    assert!(listed.contains("Example Site"), "{listed}");
}

#[test]
fn a_denied_save_waits_it_out_and_changes_nothing() {
    let world = World::new();
    world.enroll();

    let csv = world.keeper.path().join("import.csv");
    std::fs::write(&csv, "username,password,title\nuser,secret,Example Site\n").unwrap();
    let (stdout, _) = world.run_refused(&["csv", csv.to_str().unwrap()]);
    let unlock = first_link(&stdout).unwrap();
    world.approve_ok(&unlock);

    let before = std::fs::read(&world.vault_path).unwrap();
    let mut child = world.spawn(&["csv", csv.to_str().unwrap()]);
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let save = read_until_link(&mut reader);
    world.phone.deny_next("not now");
    let denied = world.approve(&save);
    assert!(!denied.status.success());

    // The waiting command sees the refusal and stops; the file is as it was.
    let done = finish(child, reader);
    assert!(!done.status.success(), "a denied save must not succeed");
    // The waiting command is told it was refused (the reason itself was
    // shown by the `approve --response` that recorded it).
    assert!(
        String::from_utf8_lossy(&done.stderr).contains("The approval was denied: "),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
    let denied_out = String::from_utf8_lossy(&denied.stderr);
    assert!(denied_out.contains("Denied: save vault "), "{denied_out}");
    assert!(denied_out.contains("not now"), "{denied_out}");
    assert_eq!(std::fs::read(&world.vault_path).unwrap(), before);
    // The phone's refusal is the one decision line of the save.
    assert_eq!(world.decisions_of(&world.last_request_id()), ["denied"]);
}

/// Every file under `root`, read whole.
fn every_file_under(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() {
                dirs.push(path);
            } else if kind.is_file() {
                if let Ok(bytes) = std::fs::read(&path) {
                    found.push((path, bytes));
                }
            }
        }
    }
    found
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// HPKE open of an envelope's ciphertext with a raw scalar, straight from
/// the library: the suite, `info` and `aad` of SPEC §3 and none of
/// passlane-approval's own checks. What a reader with nothing but the
/// bytes and a key can do.
fn bare_hpke_open(scalar: &[u8], envelope: &Envelope) -> Result<Vec<u8>, hpke_rs::HpkeError> {
    use hpke_rs::hpke_types::{AeadAlgorithm, KdfAlgorithm, KemAlgorithm};
    let hpke = hpke_rs::Hpke::<hpke_rs::rustcrypto::HpkeRustCrypto>::new(
        hpke_rs::Mode::Base,
        KemAlgorithm::DhKemP256,
        KdfAlgorithm::HkdfSha256,
        AeadAlgorithm::Aes256Gcm,
    );
    let mut info = b"passlane-approval/v1".to_vec();
    info.push(envelope.header().t);
    hpke.open(
        &envelope.enc,
        &hpke_rs::HpkePrivateKey::from(scalar.to_vec()),
        &info,
        &envelope.aad(),
        &envelope.ct,
        None,
        None,
        None,
    )
}

/// Every 32-byte value written as 64 hex characters anywhere in the
/// given files: each private scalar the state directory holds is one.
fn hex_scalars_in(files: &[(PathBuf, Vec<u8>)]) -> Vec<Vec<u8>> {
    let mut scalars = Vec::new();
    for (_, bytes) in files {
        let text = String::from_utf8_lossy(bytes);
        let mut run = String::new();
        for c in text.chars().chain(std::iter::once(' ')) {
            if c.is_ascii_hexdigit() {
                run.push(c);
                continue;
            }
            if run.len() == 64 {
                if let Ok(scalar) = passlane_approval::encoding::hex_decode(&run.to_lowercase()) {
                    scalars.push(scalar);
                }
            }
            run.clear();
        }
    }
    scalars
}

/// The custody of a response key, end to end (SPEC §2): a response is
/// sealed to its request's one-time key; that key is only ever in the
/// session agent's memory — in no file of the home, the state directory
/// or the vault's directory, before or after — and it is erased when the
/// response is redeemed. Once it is, the response opens with nothing
/// that is stored.
#[test]
fn a_redeemed_response_opens_with_nothing_that_is_stored() {
    let world = World::new();
    world.enroll();

    let (stdout, _) = world.run_refused(&["list"]);
    let link = first_link(&stdout).unwrap();
    let rid = Envelope::from_base64url(link.split('#').nth(1).unwrap())
        .unwrap()
        .header()
        .rid
        .clone();
    // While the request is pending its key is in the agent's memory —
    // read here through the agent's socket, which is how `passlane
    // approve` reaches it — and in no file.
    let key_hex = world.agent.client().response_key(&rid).unwrap().to_string();
    let key = passlane_approval::encoding::hex_decode(&key_hex).unwrap();
    let on_disk = |when: &str| {
        for (path, bytes) in every_file_under(world.keeper.path()) {
            assert!(
                !contains(&bytes, key_hex.as_bytes()) && !contains(&bytes, &key),
                "{when}: the response key is in {}",
                path.display()
            );
        }
    };
    on_disk("while the request is pending");

    // The phone answers.
    let sent = world.phone.approve_link(&link).expect("the phone answers");
    let response = Envelope::from_base64url(&sent).unwrap();
    // It is the real thing: the request's key opens it, and what it
    // carries is the answer that opens the vault.
    let opened = bare_hpke_open(&key, &response).expect("the request's key opens its response");
    let body: serde_json::Value = serde_json::from_slice(&opened).unwrap();
    assert_eq!(body["decision"], "Allow");
    assert_eq!(
        body["response"].as_str().map(str::len),
        Some(40),
        "the response carries the vault's challenge response"
    );

    // Redeemed.
    let response_file = world.keeper.path().join("response.b64");
    std::fs::write(&response_file, &sent).unwrap();
    let approved = world.run_ok(&[
        "approve",
        "--response",
        &format!("@{}", response_file.display()),
    ]);
    assert!(approved.contains("Approved: open vault "), "{approved}");

    // The key is erased: the agent holds none for the request any more...
    let gone = world.agent.client().response_key(&rid).unwrap_err();
    assert!(
        matches!(
            gone,
            passlane_agent::AgentError::Server {
                code: passlane_agent::protocol::ErrorCode::NotFound,
                ..
            }
        ),
        "{gone:?}"
    );
    // ...and it never reached a file.
    on_disk("after redemption");

    // So nothing that is stored opens the response: not the identity
    // key, and no other 32-byte secret in any file of the home, the
    // state directory or the vault's directory.
    let files = every_file_under(world.keeper.path());
    let identity = world.cli.secret_bytes();
    assert!(bare_hpke_open(&identity.0, &response).is_err());
    assert!(bare_hpke_open(&identity.1, &response).is_err());
    let scalars = hex_scalars_in(&files);
    assert!(
        scalars.iter().any(|scalar| scalar[..] == identity.0[..]),
        "the scan does find the secrets the state directory holds"
    );
    for scalar in &scalars {
        assert!(
            bare_hpke_open(scalar, &response).is_err(),
            "a stored secret opens the response"
        );
    }

    // The response is spent as well: presented again, it is refused.
    let again = world.run(&[
        "approve",
        "--response",
        &format!("@{}", response_file.display()),
    ]);
    assert!(!again.status.success());

    // And the approval did what it was for.
    world.run_ok(&["list"]);
}

/// A request that is never redeemed: its key leaves the agent once the
/// request can no longer be redeemed, and with the agent itself. Here
/// the agent goes away while the request is pending — the response that
/// arrives afterwards opens with nothing, nothing is spent, and the
/// command simply asks again. (The deadline itself is covered where
/// time can be moved: the agent's and the pending store's unit tests,
/// and the agent test that waits one out.)
#[test]
fn when_the_agent_is_gone_the_pending_requests_response_cannot_be_opened() {
    let mut world = World::new();
    world.enroll();

    let (stdout, _) = world.run_refused(&["list"]);
    let link = first_link(&stdout).unwrap();
    let sent = world.phone.approve_link(&link).expect("the phone answers");
    let response = Envelope::from_base64url(&sent).unwrap();

    // The agent stops: the request's key was in its memory only.
    world.agent.stop();
    let files = every_file_under(world.keeper.path());
    for scalar in hex_scalars_in(&files) {
        assert!(bare_hpke_open(&scalar, &response).is_err());
    }
    let identity = world.cli.secret_bytes();
    assert!(bare_hpke_open(&identity.0, &response).is_err());

    let path = world.keeper.path().join("response.b64");
    // A response file is removed once read, so each presentation writes it.
    let present = |world: &World| {
        std::fs::write(&path, &sent).unwrap();
        world.run(&["approve", "--response", &format!("@{}", path.display())])
    };
    let refused = present(&world);
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("cannot be opened"), "{stderr}");
    assert!(
        stderr.contains("the session agent is not running"),
        "{stderr}"
    );
    assert!(
        stderr.contains("run the command that asked again"),
        "{stderr}"
    );

    // A new agent does not bring the key back.
    world.agent = Agent::start(&world.keeper.path().join("agent.sock"));
    world
        .agent
        .client()
        .create_session(
            &world.vault_name,
            GrantSpec::Unlock {
                master_password: SecretString::new(MASTER_PW),
                challenge_response: None,
            },
            Scope::Timed { seconds: 900 },
        )
        .unwrap();
    let refused = present(&world);
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("holds no key for that request"), "{stderr}");

    // Nothing was spent or recorded as answered, and asking again works.
    let (stdout, _) = world.run_refused(&["list"]);
    let fresh = first_link(&stdout).unwrap();
    assert_ne!(fresh, link);
    world.approve_ok(&fresh);
    world.run_ok(&["list"]);
}

#[test]
fn lock_ends_the_held_answer_and_password() {
    let world = World::new();
    world.enroll();

    let (stdout, _) = world.run_refused(&["list"]);
    world.approve_ok(&first_link(&stdout).unwrap());

    // Locking the vault drops the agent's sessions for it: the held
    // answer and the stored password both go.
    let locked = world.run_ok(&["lock"]);
    assert!(
        locked.contains("revoked") || locked.contains("locked"),
        "{locked}"
    );

    // The password session died with the lock; hold it again so the next
    // command can run without a prompt — and it asks for a fresh
    // approval, because the held answer died too.
    world
        .agent
        .client()
        .create_session(
            &world.vault_name,
            GrantSpec::Unlock {
                master_password: SecretString::new(MASTER_PW),
                challenge_response: None,
            },
            Scope::Timed { seconds: 900 },
        )
        .unwrap();
    let (stdout, _) = world.run_refused(&["list"]);
    assert!(
        first_link(&stdout).is_some(),
        "a fresh approval is requested"
    );
}

/// A command running at a terminal of its own (a pty), driven the way a
/// person drives it: wait for what it shows, answer, wait again.
struct AtTerminal {
    child: Child,
    master: std::fs::File,
    screen: Arc<Mutex<Vec<u8>>>,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl AtTerminal {
    fn start(mut command: Command) -> Self {
        use std::os::fd::{FromRawFd, OwnedFd};

        let (master, slave) = {
            let (mut master, mut slave) = (0, 0);
            let size = libc::winsize {
                ws_row: 40,
                ws_col: 100,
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
            unsafe {
                (
                    std::fs::File::from_raw_fd(master),
                    OwnedFd::from_raw_fd(slave),
                )
            }
        };
        let end = |fd: &OwnedFd| Stdio::from(fd.try_clone().expect("the terminal's descriptor"));
        let child = command
            .stdin(end(&slave))
            .stdout(end(&slave))
            .stderr(end(&slave))
            .spawn()
            .expect("the passlane binary starts");
        // Only the command holds the terminal's other side now, so the
        // reader ends when the command does.
        drop(command);
        drop(slave);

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
        Self {
            child,
            master,
            screen,
            reader: Some(reader),
        }
    }

    fn shown(&self) -> String {
        String::from_utf8_lossy(&self.screen.lock().unwrap()).to_string()
    }

    /// Wait until the command has written `text`.
    fn wait_for(&mut self, text: &str) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !self.shown().contains(text) {
            assert!(
                Instant::now() < deadline && self.child.try_wait().unwrap().is_none(),
                "'{text}' never appeared: {}",
                self.shown()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Type `text` and Enter.
    fn enter(&mut self, text: &str) {
        use std::io::Write as _;
        self.master.write_all(text.as_bytes()).unwrap();
        self.master.write_all(b"\r").unwrap();
    }

    /// Wait for the command to end: whether it succeeded, and everything
    /// it wrote.
    fn finish(mut self) -> (bool, String) {
        let success = self.child.wait().expect("the command finishes").success();
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        (success, self.shown())
    }
}

impl World {
    /// `passlane hwkey remove` at a terminal, with the link shown in
    /// place of the QR code so the test can hand it to the phone.
    fn remove_at_a_terminal(&self) -> AtTerminal {
        let mut command = self.command(&["hwkey", "remove"]);
        command.env("PASSLANE_NO_QR", "1").env("NO_COLOR", "1");
        AtTerminal::start(command)
    }

    /// Whether the vault still needs its phone-held key: the master
    /// password alone does not open it, and the registry records the key.
    fn still_needs_the_phone(&self) -> bool {
        KeepassVault::open(MASTER_PW, self.vault_path.to_str().unwrap(), None, None).is_err()
            && self.phone_key().is_some()
    }
}

const REMOVAL_QUESTION: &str = "Remove the phone-held key from vault";
const REMOVAL_HEADING: &str = "Approve on your phone: remove the key from vault";
const PASTE_PROMPT: &str = "Paste the approval response";

#[test]
fn removing_the_phone_key_is_approved_as_a_removal() {
    let world = World::new();
    world.enroll();

    let mut removal = world.remove_at_a_terminal();
    removal.wait_for(REMOVAL_QUESTION);
    removal.enter("y");
    removal.wait_for(REMOVAL_HEADING);
    removal.wait_for(PASTE_PROMPT);
    let link = first_link(&removal.shown()).expect("the removal's link is shown");

    // The phone is asked for a removal, by name — not for an open.
    let response = world.phone.approve_link(&link).expect("the phone answers");
    assert_eq!(
        world.phone.asked(),
        [Operation::EnrollKey, Operation::RemoveKey]
    );
    removal.enter(&response);
    let (success, screen) = removal.finish();
    assert!(success, "{screen}");
    assert!(screen.contains("Second factor removed"), "{screen}");
    assert!(
        screen.contains("The Passlane app still holds its copy of the key"),
        "{screen}"
    );

    // The vault opens on the master password alone, from this process.
    assert!(KeepassVault::open(MASTER_PW, world.vault_path.to_str().unwrap(), None, None).is_ok());
    assert!(world.phone_key().is_none());

    // And the phone's key is no longer asked for anything.
    assert!(
        !world.registry()["vaults"][0]
            .to_string()
            .contains("phone_key")
    );
    let status = world.run_ok(&["hwkey", "status"]);
    assert!(status.contains("No phone-held key enrolled"), "{status}");

    // The approval log has the removal as itself: asked, and approved.
    let removal_lines: Vec<String> = world
        .log_events()
        .iter()
        .filter(|e| e["field"] == "remove_key")
        .map(|e| {
            format!(
                "{} {}",
                e["event"].as_str().unwrap_or_default(),
                e["decision"].as_str().unwrap_or_default()
            )
        })
        .collect();
    assert_eq!(
        removal_lines,
        ["request ", "decision approved", "key_removed "]
    );
    let removed = world
        .log_events()
        .into_iter()
        .find(|e| e["event"] == "key_removed")
        .expect("the removal is logged");
    assert_eq!(removed["policy"], "phone-key");
    assert_eq!(removed["by"], "phone-key");
}

#[test]
fn a_removal_without_a_terminal_asks_nobody_even_with_an_answer_held() {
    let world = World::new();
    world.enroll();

    // Nothing held: no request goes out, and the command says where to
    // run it.
    let (stdout, stderr) = world.run_refused(&["hwkey", "remove"]);
    assert!(first_link(&stdout).is_none(), "no request: {stdout}");
    assert!(first_link(&stderr).is_none(), "no request: {stderr}");
    assert!(
        stderr.contains("is confirmed and approved at a terminal"),
        "{stderr}"
    );
    assert!(stderr.contains("No request was made"), "{stderr}");

    // An approval to open the vault is held by the session agent, for a
    // time: commands open the vault with it and ask the phone nothing.
    let (stdout, _) = world.run_refused(&["unlock", "--session", "900"]);
    world.approve_ok(&first_link(&stdout).expect("the unlock's link"));
    world.run_ok(&["unlock", "--session", "900"]);
    world.run_ok(&["list"]);
    world.run_ok(&["list"]);
    let asked = [Operation::EnrollKey, Operation::Unlock];
    assert_eq!(world.phone.asked(), asked);

    // That answer does not remove the key.
    let (stdout, stderr) = world.run_refused(&["hwkey", "remove"]);
    assert!(first_link(&stdout).is_none(), "no request: {stdout}");
    assert!(stderr.contains("No request was made"), "{stderr}");
    assert!(world.still_needs_the_phone());
    assert_eq!(
        world.phone.asked(),
        asked,
        "the phone was shown nothing new"
    );
    assert!(
        world
            .run_ok(&["approvals", "pending"])
            .lines()
            .all(|line| { !line.contains("awaiting the approver") })
    );
}

#[test]
fn a_removal_at_a_terminal_asks_the_phone_even_with_an_answer_held() {
    let world = World::new();
    world.enroll();
    let (stdout, _) = world.run_refused(&["unlock", "--session", "900"]);
    world.approve_ok(&first_link(&stdout).expect("the unlock's link"));
    world.run_ok(&["unlock", "--session", "900"]);
    world.run_ok(&["list"]);

    // Not confirmed: nothing is asked and nothing changes.
    let mut declined = world.remove_at_a_terminal();
    declined.wait_for(REMOVAL_QUESTION);
    declined.enter("");
    let (success, screen) = declined.finish();
    assert!(success, "{screen}");
    assert!(screen.contains("Aborted. Nothing was changed."), "{screen}");
    assert!(first_link(&screen).is_none(), "{screen}");
    assert!(world.still_needs_the_phone());
    assert_eq!(
        world.phone.asked(),
        [Operation::EnrollKey, Operation::Unlock]
    );

    // Confirmed: the held answer is not what opens the vault for it. The
    // phone is asked, and a denial there leaves the key on the vault.
    let mut denied = world.remove_at_a_terminal();
    denied.wait_for(REMOVAL_QUESTION);
    denied.enter("y");
    denied.wait_for(PASTE_PROMPT);
    let link = first_link(&denied.shown()).expect("the removal's link is shown");
    world.phone.deny_next("not me");
    let response = world.phone.approve_link(&link).expect("the phone answers");
    denied.enter(&response);
    let (success, screen) = denied.finish();
    assert!(!success, "{screen}");
    assert!(
        screen.contains("The approval was denied: not me"),
        "{screen}"
    );
    assert!(world.still_needs_the_phone());
    assert_eq!(
        world.phone.asked(),
        [
            Operation::EnrollKey,
            Operation::Unlock,
            Operation::RemoveKey
        ]
    );

    // The session still opens the vault for the commands it was given for.
    world.run_ok(&["list"]);
}

#[test]
fn status_and_vault_info_show_the_enrolled_holder() {
    let world = World::new();
    world.enroll();

    let status = world.run_ok(&["hwkey", "status"]);
    assert!(
        status.contains(&format!(
            "Phone-held key enrolled for vault '{}'",
            world.vault_name
        )),
        "{status}"
    );
    assert!(status.contains("held by 'iPhone'"), "{status}");

    let info = world.run_ok(&["vault", "info"]);
    assert!(info.contains("Phone key:"), "{info}");
    assert!(info.contains("held by 'iPhone'"), "{info}");

    let list = world.run_ok(&["vault", "list"]);
    assert!(list.contains("Phone key"), "{list}");

    // The pending store shows the phone-key requests by what they ask.
    let (stdout, _) = world.run_refused(&["list"]);
    let link = first_link(&stdout).unwrap();
    let pending = world.run_ok(&["approvals", "pending"]);
    assert!(pending.contains("open vault"), "{pending}");
    assert!(pending.contains("phone-held key"), "{pending}");

    // ...and the link can be shown again for relaying.
    let rid = Envelope::from_base64url(link.split('#').nth(1).unwrap())
        .unwrap()
        .header()
        .rid
        .clone();
    let again = world.run_ok(&["approvals", "link", &rid[..8]]);
    assert!(again.starts_with("https://"), "{again}");
    assert!(again.contains('#'), "{again}");

    // An unknown rid is an error, not a panic.
    let missing = world.run(&["approvals", "link", "ffffffff"]);
    assert!(!missing.status.success());
}

#[test]
fn a_second_enrollment_is_refused_and_paring_is_needed_without_a_pin() {
    let world = World::new();
    world.enroll();
    let out = world.run(&["hwkey", "add", "--phone"]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("A phone-held key is already enrolled"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        world.phone.asked().len(),
        1,
        "the phone is asked nothing new"
    );

    // A world with nothing pinned needs a terminal to pair, and says so:
    // the key is held by the app, so the app's pairing is the one named.
    let bare = World::new();
    std::fs::remove_file(bare.approvals.join("approval_peers.json")).unwrap();
    let out = bare.run(&["hwkey", "add", "--phone"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("'passlane approvals pair' at a terminal"),
        "{stderr}"
    );
    assert!(!stderr.contains("approvals enroll"), "{stderr}");
}

/// The approval page approves reveals and holds no vault key
/// (passlane#149): with only the page enrolled the command asks for the
/// phone pairing as with nothing paired, the page named with
/// `--approver` is refused, and nothing is sent to it.
#[test]
fn the_approval_page_is_not_given_a_vault_key() {
    let world = World::with_page();
    let before = std::fs::read(&world.vault_path).unwrap();

    let out = world.run(&["hwkey", "add", "--phone"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("no phone is paired yet")
            && stderr.contains("'passlane approvals pair' at a terminal"),
        "{stderr}"
    );

    let out = world.run(&["hwkey", "add", "--phone", "--approver", "approval-page"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "'approval-page' is the approval page, which approves reveals and holds no vault key."
        ),
        "{stderr}"
    );
    assert!(stderr.contains("'passlane approvals pair'"), "{stderr}");

    assert!(world.phone.asked().is_empty(), "the page is asked nothing");
    assert!(world.phone_key().is_none(), "no factor is recorded");
    assert_eq!(std::fs::read(&world.vault_path).unwrap(), before);
}

/// A vault whose registry entry names the approval page as the holder
/// of its key (a set-up from before the page stopped holding keys):
/// opening it asks the page nothing and says the way back.
#[test]
fn a_vault_whose_key_was_on_the_approval_page_is_told_the_way_back() {
    let world = World::with_page();
    let registry = world.home.join(".passlane").join("vaults.json");
    let mut doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&registry).unwrap()).unwrap();
    doc["vaults"][0]["phone_key"] = serde_json::json!({
        "holder_kid": world.phone.kid(),
        "vault_uid": "0123456789abcdef0123456789abcdef",
        "enrolled_at": 1_760_000_000,
    });
    std::fs::write(&registry, serde_json::to_vec_pretty(&doc).unwrap()).unwrap();

    for command in [&["list"][..], &["hwkey", "remove"][..]] {
        let out = world.run(command);
        assert!(!out.status.success(), "{command:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(
                "This vault's key was held by the approval page 'approval-page', and the \
                 approval page no longer holds keys."
            ),
            "{command:?}: {stderr}"
        );
        assert!(
            stderr.contains(&format!(
                "'passlane --vault {} hwkey remove --secret'",
                world.vault_name
            )) && stderr.contains(&format!(
                "'passlane --vault {} hwkey add --phone'",
                world.vault_name
            )),
            "{command:?}: {stderr}"
        );
        assert!(
            !stderr.contains("approve.html"),
            "no request is made: {stderr}"
        );
        assert!(out.stdout.is_empty(), "{command:?}");
    }
    assert!(world.phone.asked().is_empty(), "the page is asked nothing");

    let status = world.run(&["hwkey", "status"]);
    let status = String::from_utf8_lossy(&status.stdout);
    assert!(
        status
            .contains("was held by the approval page 'approval-page', which no longer holds keys"),
        "{status}"
    );
    assert!(
        status.contains(&format!(
            "'passlane --vault {} hwkey remove --secret'",
            world.vault_name
        )),
        "{status}"
    );
}

/// A command running at a terminal: a pseudo-terminal is its stdin,
/// stdout and stderr, and the test is the person at it.
#[cfg(unix)]
struct AtATerminal {
    master: std::fs::File,
    slave: Option<std::os::fd::OwnedFd>,
    child: Child,
    screen: Arc<Mutex<Vec<u8>>>,
    reader: Option<std::thread::JoinHandle<()>>,
    /// How much of the screen the person has already acted on.
    seen: usize,
}

#[cfg(unix)]
impl AtATerminal {
    /// Start `args` in `world`, at a terminal wide enough for the QR
    /// code. `styled` leaves colour and attributes on.
    fn start(world: &World, args: &[&str], styled: bool) -> Self {
        Self::start_at(world, args, styled, 140, &[], None)
    }

    /// The same, at a terminal `columns` wide, with `env` set, and — when
    /// `stderr_to` names a file — stderr redirected there, as
    /// `2> file` does.
    fn start_at(
        world: &World,
        args: &[&str],
        styled: bool,
        columns: u16,
        env: &[(&str, &str)],
        stderr_to: Option<&Path>,
    ) -> Self {
        use std::os::fd::{FromRawFd, OwnedFd};

        let (master, slave) = {
            let (mut master, mut slave) = (0, 0);
            let size = libc::winsize {
                ws_row: 80,
                ws_col: columns,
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
            unsafe {
                (
                    std::fs::File::from_raw_fd(master),
                    OwnedFd::from_raw_fd(slave),
                )
            }
        };
        let end = |fd: &OwnedFd| Stdio::from(fd.try_clone().expect("the terminal's descriptor"));
        let mut command = world.command(args);
        command.env("TERM", "xterm-256color");
        if styled {
            command.env_remove("NO_COLOR");
        } else {
            command.env("NO_COLOR", "1");
        }
        for (name, value) in env {
            command.env(name, value);
        }
        let stderr = match stderr_to {
            Some(path) => Stdio::from(std::fs::File::create(path).expect("the stderr file")),
            None => end(&slave),
        };
        let child = command
            .stdin(end(&slave))
            .stdout(end(&slave))
            .stderr(stderr)
            .spawn()
            .expect("the passlane binary starts");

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
        Self {
            master,
            slave: Some(slave),
            child,
            screen,
            reader: Some(reader),
            seen: 0,
        }
    }

    fn screen(&self) -> String {
        String::from_utf8_lossy(&self.screen.lock().unwrap()).to_string()
    }

    /// Wait until `text` appears after what was already acted on, and
    /// return what was written since then, `text` included.
    fn wait_for(&mut self, text: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let screen = self.screen();
            if let Some(at) = screen[self.seen..].find(text) {
                let end = self.seen + at + text.len();
                let new = screen[self.seen..end].to_string();
                self.seen = end;
                return new;
            }
            assert!(
                Instant::now() < deadline && self.child.try_wait().unwrap().is_none(),
                "'{text}' never appeared: {screen}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Type (or paste) `text` and press Enter.
    fn enter(&mut self, text: &str) {
        use std::io::Write as _;
        self.master.write_all(text.as_bytes()).unwrap();
        self.master.write_all(b"\r").unwrap();
    }

    /// Wait for the approval block's paste prompt, have the phone answer
    /// the link of that block, and paste its response.
    fn approve_on(&mut self, phone: &MockPhone) {
        let block = self.wait_for("[input is not shown]:");
        let link = first_link(&block).expect("the block carries the link");
        let response = phone.approve_link(&link).expect("the phone answers");
        self.enter(&response);
    }

    /// The same for a block that shows no link (the phone scans the QR
    /// code): the request the code carries is the one that is pending.
    /// Returns the block.
    fn approve_scanned(&mut self, world: &World) -> String {
        let block = self.wait_for("[input is not shown]:");
        let response = world
            .phone
            .approve_link(&world.pending_link())
            .expect("the phone answers");
        self.enter(&response);
        block
    }

    /// Whether the command succeeded, and everything it wrote.
    fn finish(mut self) -> (bool, String) {
        let success = self.child.wait().expect("the command finishes").success();
        std::thread::sleep(Duration::from_millis(100));
        // Closing this side's copy of the terminal ends the reader.
        drop(self.slave.take());
        self.reader.take().unwrap().join().unwrap();
        (success, self.screen())
    }
}

/// What a person reads off the screen, made comparable: the QR code and
/// the link cut, the times and this run's names replaced.
#[cfg(unix)]
fn transcript(world: &World, screen: &str) -> String {
    const QR: &str = "    (QR code)";
    let mut lines: Vec<String> = Vec::new();
    for line in screen
        .replace("\x1b[?2004h", "")
        .replace("\x1b[?2004l", "")
        .replace('\r', "")
        .lines()
    {
        let line = line.trim_end();
        // The code's quiet zone is rows of spaces: part of the code.
        let is_qr =
            !line.trim().is_empty() && line.chars().all(|c| matches!(c, ' ' | '█' | '▀' | '▄'));
        let after_qr = lines.last().is_some_and(|l| l == QR);
        if is_qr || (after_qr && line.trim().is_empty()) {
            if !after_qr {
                while lines.last().is_some_and(|l| l.is_empty()) {
                    lines.pop();
                }
                lines.push(String::new());
                lines.push(QR.into());
            }
            continue;
        }
        if after_qr {
            lines.push(String::new());
        }
        let mut line = line.replace(&world.vault_name, "work");
        if let Some(link) = first_link(&line) {
            line = line.replace(&link, "https://page.test/approve.html#…");
        }
        if let Some(rest) = line.strip_prefix("Expires ") {
            // "08:03 (5 min)."
            let (clock, minutes) = rest.split_once(' ').expect("a time and the minutes left");
            assert_eq!(clock.len(), 5, "HH:MM: {line}");
            assert_eq!(clock.as_bytes()[2], b':', "HH:MM: {line}");
            assert!(
                minutes.starts_with('(') && minutes.ends_with(" min)."),
                "whole minutes: {line}"
            );
            let minutes: u32 = minutes[1..minutes.len() - " min).".len()].parse().unwrap();
            line = format!("Expires HH:MM ({minutes} min).");
        }
        if let Some(rest) = line.strip_prefix("Received ") {
            assert!(rest.ends_with(" characters."), "{line}");
            line = "Received N characters.".into();
        }
        lines.push(line);
    }
    lines.join("\n")
}

/// The same, without the line a machine with no clipboard does not
/// print.
#[cfg(unix)]
fn without_the_clipboard_notice(transcript: &str) -> String {
    transcript
        .lines()
        .filter(|line| *line != "Link copied to the clipboard.")
        .collect::<Vec<_>>()
        .join("\n")
}

/// The approval block as a person sees it (passlane#115), for the three
/// approvals a phone-held key gives: create the key, open, and save —
/// and a cancelled one — the real binary at a terminal, the mocked phone
/// answering. The commands are run with `--link`, so each block has the
/// link under its heading as well as the QR code.
///
/// An interactive run with `--link` copies its approval link to the clipboard of the
/// machine it runs on, so the test runs where that machine is nobody's
/// desk: in CI (`CI` is set), which is where a regression in the real
/// terminal output has to be caught. Elsewhere it runs when asked to:
/// `PASSLANE_TEST_CLIPBOARD=1 cargo test --test phone_key -- --nocapture`
/// (it prints the transcripts it asserts on). The transcripts hold with
/// or without a clipboard.
#[cfg(unix)]
#[test]
fn the_approval_block_at_a_terminal_for_create_key_open_and_save() {
    if std::env::var_os("CI").is_none() && std::env::var_os("PASSLANE_TEST_CLIPBOARD").is_none() {
        eprintln!(
            "skipped: this test copies a synthetic approval link to the clipboard; set \
             PASSLANE_TEST_CLIPBOARD=1 to run it here (CI always runs it)"
        );
        return;
    }
    let world = World::new();

    // Create the key.
    let mut run = AtATerminal::start(&world, &["hwkey", "add", "--phone", "--link"], false);
    world.phone.scan_back();
    run.approve_on(&world.phone);
    let (success, screen) = run.finish();
    let create = transcript(&world, &screen);
    println!("--- hwkey add --phone\n{create}\n");
    assert!(success, "{create}");
    let block = "\n\
Approve on your phone: create the key for vault 'work'
https://page.test/approve.html#…

    (QR code)

Scan the code with the Passlane app, or open the link. The app creates the key and shows a
recovery sheet: save or print the sheet, then scan it back in the app. Paste the response here.
Expires HH:MM (15 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received N characters.
";
    assert!(
        without_the_clipboard_notice(&create).contains(block),
        "{create}"
    );
    for gone in ["(request ", "accepted until", "Approval needed"] {
        assert!(!create.contains(gone), "'{gone}' left the block: {create}");
    }
    // The enrollment texts (design section 6): one half line names the
    // holder before the block, nothing else is announced, and one
    // statement closes the command — the only place the tip is given.
    let named = "Using your phone 'iPhone'.\n\nApprove on your phone:";
    assert!(create.contains(named), "{create}");
    let announcements = [
        "will hold the key",
        "Asking '",
        "one approval",
        "Phone-held key enrolled",
    ];
    for gone in announcements {
        assert!(
            !create.contains(gone),
            "'{gone}' is still announced: {create}"
        );
    }
    let closing = "Received N characters.\n\n\
Vault 'work' now needs your phone 'iPhone' to open and save.\n\
! Keep the recovery sheet offline. Without your phone it is the only way into this vault\n";
    assert!(create.contains(closing), "{create}");
    assert!(
        create.contains(
            "Tip: a save always asks. To skip the open in later commands, choose a time limit when you\n"
        ),
        "{create}"
    );
    assert_eq!(create.matches("Tip:").count(), 1, "{create}");
    assert!(
        create.find("Tip:") > create.find("Received N characters."),
        "the tip closes the command, it is not in the block: {create}"
    );

    // A command that saves: the open, then the save as the command's
    // second approval. The offer to skip the approver is declined, so
    // the save block carries the advice.
    let csv = world.keeper.path().join("entries.csv");
    std::fs::write(
        &csv,
        "username,password,title\nalice,synthetic-pw,example.com\n",
    )
    .unwrap();
    let mut run = AtATerminal::start(&world, &["csv", csv.to_str().unwrap(), "--link"], false);
    run.approve_on(&world.phone);
    run.wait_for("for 60 minutes");
    run.wait_for("(y/N)");
    run.enter("n");
    run.approve_on(&world.phone);
    let (success, screen) = run.finish();
    let save = transcript(&world, &screen);
    println!("--- csv entries.csv\n{save}\n");
    assert!(success, "{save}");
    let open_block = "\n\
Approve on your phone: open vault 'work'
https://page.test/approve.html#…

    (QR code)

Scan the code with the Passlane app, or open the link, and approve. Then paste the response here.
Expires HH:MM (5 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received N characters.
";
    let save_block = "\n\
Approve on your phone: save vault 'work'
This command needs two approvals: one to open, one to save. A save always asks;
to skip the open in later commands, choose a time limit when you approve it.
https://page.test/approve.html#…

    (QR code)

Scan the code with the Passlane app, or open the link, and approve. Then paste the response here.
Expires HH:MM (15 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received N characters.
";
    let plain = without_the_clipboard_notice(&save);
    assert!(plain.contains(open_block), "{save}");
    assert!(plain.contains(save_block), "{save}");
    assert!(
        plain.find(open_block) < plain.find(save_block),
        "the open comes first: {save}"
    );
    assert!(
        save.contains("Skip the phone for vault 'work' for 60 minutes, or until the next save?"),
        "{save}"
    );
    for gone in ["(request ", "accepted until", "Tip:", "Approval needed"] {
        assert!(!save.contains(gone), "'{gone}' left the block: {save}");
    }
    assert!(save.contains("Imported 1 entries"), "{save}");

    // An open, styled: the heading is the one emphasised line, the
    // expiry is dimmed, and the paste prompt carries no escape code.
    let mut run = AtATerminal::start(&world, &["list", "--link"], true);
    run.approve_on(&world.phone);
    run.wait_for("(y/N)");
    run.enter("n");
    let (success, screen) = run.finish();
    assert!(success, "{screen}");
    let heading = format!(
        "\x1b[1mApprove on your phone: open vault '{}'\x1b[0m",
        world.vault_name
    );
    assert!(screen.contains(&heading), "{screen:?}");
    let expiry = screen
        .lines()
        .find(|line| line.contains("Expires "))
        .expect("the expiry line");
    assert!(expiry.starts_with("\x1b[2mExpires "), "{expiry:?}");
    let prompt = screen
        .lines()
        .find(|line| line.contains("Paste the approval response"))
        .expect("the paste prompt");
    assert_eq!(
        prompt
            .replace("\x1b[?2004h", "")
            .replace("\x1b[?2004l", "")
            .trim_end(),
        "> Paste the approval response (empty to cancel) [input is not shown]:",
        "{prompt:?}"
    );
    assert!(
        screen.contains("example.com"),
        "the vault was listed: {screen}"
    );

    // An empty paste cancels, in one sentence, with nothing from
    // keepass-ng in front of it.
    // The master password is typed here: with the session agent holding
    // it, the unlock chain would go on to its next source after the
    // cancelled approval and ask again.
    world.agent.client().revoke_all().unwrap();
    let mut run = AtATerminal::start(&world, &["list"], false);
    run.wait_for("aster password");
    run.enter(MASTER_PW);
    run.wait_for("[input is not shown]:");
    run.enter("");
    let (success, screen) = run.finish();
    let cancelled = transcript(&world, &screen);
    println!("--- list, cancelled\n{cancelled}\n");
    assert!(!success, "{cancelled}");
    assert!(
        cancelled.contains("The approval was cancelled: nothing was pasted."),
        "{cancelled}"
    );
    assert!(
        !cancelled.contains("External challenge-response failed"),
        "{cancelled}"
    );
}

/// The line [`transcript`] leaves in place of a QR code.
#[cfg(unix)]
const QR_CODE: &str = "    (QR code)";

/// The web-page path at a terminal (passlane#116), the real binary with
/// the Passlane app as the approver: by default the block is the QR code
/// alone, with no link on screen and nothing copied; `--no-qr` and its
/// environment variable print the link instead of the code; a window
/// narrower than the code says so in one line and prints the link.
///
/// None of these runs asks for the link, so none touches the clipboard:
/// the test runs everywhere.
#[cfg(unix)]
#[test]
fn the_approval_block_shows_the_link_only_when_asked_or_needed() {
    let world = World::new();

    // The default, creating the key: the code, and no link.
    let mut run = AtATerminal::start(&world, &["hwkey", "add", "--phone"], false);
    world.phone.scan_back();
    run.approve_scanned(&world);
    let (success, screen) = run.finish();
    let create = transcript(&world, &screen);
    println!("--- hwkey add --phone\n{create}\n");
    assert!(success, "{create}");
    let block = "\n\
Approve on your phone: create the key for vault 'work'

    (QR code)

Scan the code with the Passlane app. It creates the key and shows a recovery sheet:
save or print the sheet, then scan it back in the app. Paste the response here.
Expires HH:MM (15 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received N characters.
";
    assert!(create.contains(block), "{create}");
    assert!(
        !create.contains("approve.html"),
        "no link on screen: {create}"
    );
    assert!(
        !create.contains("clipboard"),
        "nothing was copied: {create}"
    );

    // The default, an open: three lines around the code.
    let mut run = AtATerminal::start(&world, &["list"], false);
    run.approve_scanned(&world);
    run.wait_for("(y/N)");
    run.enter("n");
    let (success, screen) = run.finish();
    let open = transcript(&world, &screen);
    println!("--- list\n{open}\n");
    assert!(success, "{open}");
    let block = "\n\
Approve on your phone: open vault 'work'

    (QR code)

Scan the code with the Passlane app and approve, then paste the response here.
Expires HH:MM (5 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received N characters.
";
    assert!(open.contains(block), "{open}");
    assert!(!open.contains("approve.html"), "no link on screen: {open}");
    assert!(!open.contains("clipboard"), "nothing was copied: {open}");

    // --no-qr, given after the subcommand as a global option may be: the
    // link instead of the code, and still nothing copied.
    let no_qr_block = "\n\
Approve on your phone: open vault 'work'
https://page.test/approve.html#…

Open the link on your phone and approve in the Passlane app, then paste the response here.
Expires HH:MM (5 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received N characters.
";
    let mut run = AtATerminal::start(&world, &["list", "--no-qr"], false);
    run.approve_on(&world.phone);
    run.wait_for("(y/N)");
    run.enter("n");
    let (success, screen) = run.finish();
    let no_qr = transcript(&world, &screen);
    println!("--- list --no-qr\n{no_qr}\n");
    assert!(success, "{no_qr}");
    assert!(no_qr.contains(no_qr_block), "{no_qr}");
    assert!(!no_qr.contains(QR_CODE), "no code: {no_qr}");
    assert!(!no_qr.contains("clipboard"), "nothing was copied: {no_qr}");

    // PASSLANE_NO_QR=1 is the same option for a whole shell.
    let mut run = AtATerminal::start_at(
        &world,
        &["list"],
        false,
        140,
        &[("PASSLANE_NO_QR", "1")],
        None,
    );
    run.approve_on(&world.phone);
    run.wait_for("(y/N)");
    run.enter("n");
    let (success, screen) = run.finish();
    let by_env = transcript(&world, &screen);
    assert!(success, "{by_env}");
    assert!(by_env.contains(no_qr_block), "{by_env}");
    assert!(!by_env.contains(QR_CODE), "no code: {by_env}");

    // ... and =0 turns it off for one command: the code is back, the
    // link is gone.
    let mut run = AtATerminal::start_at(
        &world,
        &["list"],
        false,
        140,
        &[("PASSLANE_NO_QR", "0")],
        None,
    );
    run.approve_scanned(&world);
    run.wait_for("(y/N)");
    run.enter("n");
    let (success, screen) = run.finish();
    let off = transcript(&world, &screen);
    assert!(success, "{off}");
    assert!(off.contains(block), "{off}");
    assert!(!off.contains("approve.html"), "{off}");

    // A window narrower than the code: one line says so, then the link.
    let mut run = AtATerminal::start_at(&world, &["list"], false, 80, &[], None);
    run.approve_on(&world.phone);
    run.wait_for("(y/N)");
    run.enter("n");
    let (success, screen) = run.finish();
    let narrow = transcript(&world, &screen);
    println!("--- list, 80 columns\n{narrow}\n");
    assert!(success, "{narrow}");
    let needed: usize = narrow
        .lines()
        .find_map(|line| {
            line.strip_prefix("The terminal is 80 columns wide and the QR code needs ")?
                .strip_suffix('.')?
                .parse()
                .ok()
        })
        .unwrap_or_else(|| panic!("the line that says why there is no code: {narrow}"));
    assert!(needed > 80, "{needed}");
    let narrow_block = format!(
        "\n\
Approve on your phone: open vault 'work'
The terminal is 80 columns wide and the QR code needs {needed}.
Widen the window and run the command again, or open this link:
https://page.test/approve.html#…

Open the link on your phone and approve in the Passlane app, then paste the response here.
Expires HH:MM (5 min).
"
    );
    assert!(narrow.contains(&narrow_block), "{narrow}");
    assert!(
        !narrow.contains(QR_CODE),
        "a wrapped code is not drawn: {narrow}"
    );
    assert!(
        !narrow.contains("clipboard"),
        "nothing was copied: {narrow}"
    );
}

/// stderr redirected while a person is at the terminal (`2> file`): the
/// block goes to the file with the link in it and no QR code — a code
/// nobody sees is not drawn.
#[cfg(unix)]
#[test]
fn a_redirected_stderr_gets_the_link_and_no_qr_code() {
    let world = World::new();
    world.enroll_from_elsewhere();

    let stderr_path = world.keeper.path().join("stderr.txt");
    let mut run = AtATerminal::start_at(&world, &["list"], false, 140, &[], Some(&stderr_path));
    // The prompts are on stderr too, so the file is what to watch.
    let written_with = |text: &str| {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let written = std::fs::read_to_string(&stderr_path).unwrap_or_default();
            if written.contains(text) {
                return written;
            }
            assert!(
                Instant::now() < deadline,
                "'{text}' is not in the file: {written}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let block = written_with("[input is not shown]:");
    let link = first_link(&block).expect("the link is in the redirected block");
    let response = world.phone.approve_link(&link).expect("the phone answers");
    run.enter(&response);
    written_with("(y/N)");
    run.enter("n");
    let (success, screen) = run.finish();
    let stderr = std::fs::read_to_string(&stderr_path).unwrap();
    assert!(success, "{screen}\n{stderr}");
    assert!(
        !stderr.contains('█') && !stderr.contains('▀') && !stderr.contains('▄'),
        "no QR code in the file: {stderr}"
    );
    assert!(
        stderr.contains("Approve on your phone: open vault"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("clipboard"),
        "nothing was copied: {stderr}"
    );
    assert!(
        !screen.contains("approve.html"),
        "the block is not on the terminal: {screen}"
    );
}

/// Without a terminal on stdin the output is what scripts and agents
/// read today (passlane#116 changes none of it): the link on stdout, on
/// the line that carries the request id, whatever the options say — and
/// no QR code on a stderr that is not a terminal.
#[test]
fn without_a_terminal_the_link_is_on_stdout_whatever_the_options_say() {
    let world = World::new();
    world.enroll_from_elsewhere();

    for (args, env) in [
        (vec!["list"], None),
        (vec!["--link", "list"], None),
        (vec!["--no-qr", "list"], None),
        (vec!["--link", "--no-qr", "list"], None),
        (vec!["list"], Some(("PASSLANE_APPROVAL_LINK", "1"))),
        (vec!["list"], Some(("PASSLANE_NO_QR", "1"))),
    ] {
        let mut command = world.command(&args);
        if let Some((name, value)) = env {
            command.env(name, value);
        }
        let out = command.stdin(Stdio::null()).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{args:?}: {stdout}\n{stderr}");
        let line = stdout
            .lines()
            .find(|line| line.contains("/approve.html#"))
            .unwrap_or_else(|| panic!("{args:?}: the link is on stdout: {stdout}"));
        assert!(
            line.starts_with(&format!(
                "Approval needed: open vault '{}' (request ",
                world.vault_name
            )),
            "{args:?}: the line says what for and carries the request id: {line}"
        );
        assert_eq!(
            line.split_whitespace().last(),
            first_link(line).as_deref(),
            "{args:?}: the link ends the line: {line}"
        );
        assert!(
            first_link(line).is_some(),
            "one whitespace-separated word: {line}"
        );
        assert!(
            !stderr.contains("/approve.html#"),
            "{args:?}: the link is not repeated on stderr: {stderr}"
        );
        assert!(
            !stderr.contains('█') && !stderr.contains('▀') && !stderr.contains('▄'),
            "{args:?}: no QR code on a stderr that is not a terminal: {stderr}"
        );
        // The guidance, once (passlane#120, design section 10.9): it is
        // the error the command ends with, and nothing else repeats or
        // wraps it. The world runs a session agent, so these two
        // sentences are all of it.
        let rid = line
            .split("(request ")
            .nth(1)
            .and_then(|rest| rest.split('…').next())
            .unwrap();
        let guidance = format!(
            "Vault '{}' needs its phone-held key to open (request {rid}…). The link is on \
             stdout: open it on your phone and approve, then give the response to 'passlane \
             approve' (paste it at its prompt, or pipe it in) and re-run this command.",
            world.vault_name
        );
        assert!(
            stderr.trim_end().ends_with(&guidance),
            "{args:?}: the guidance ends the output: {stderr}"
        );
        assert_eq!(
            stderr
                .matches("give the response to 'passlane approve'")
                .count(),
            1,
            "{args:?}: the guidance is printed once: {stderr}"
        );
        for gone in [
            "Scan the QR code",
            "paste the response below",
            "The request expires at",
            "accepted until",
            "Also tried",
            "Warning: the session agent's factors",
            "is locked and this command is running without a terminal",
            "<blob-from-the-holder>",
        ] {
            assert!(
                !stderr.contains(gone),
                "{args:?}: {gone:?} is gone: {stderr}"
            );
        }
    }
}

/// `--link` at a terminal (passlane#116): the code, the link under the
/// heading, and the link on the clipboard.
///
/// It copies a synthetic link to the clipboard of the machine it runs
/// on, so it runs in CI and, elsewhere, when asked to
/// (`PASSLANE_TEST_CLIPBOARD=1`), like the block test above.
#[cfg(unix)]
#[test]
fn with_link_the_block_adds_the_link() {
    if std::env::var_os("CI").is_none() && std::env::var_os("PASSLANE_TEST_CLIPBOARD").is_none() {
        eprintln!(
            "skipped: this test copies a synthetic approval link to the clipboard; set \
             PASSLANE_TEST_CLIPBOARD=1 to run it here (CI always runs it)"
        );
        return;
    }
    let world = World::new();
    world.enroll_from_elsewhere();

    let block = "\n\
Approve on your phone: open vault 'work'
https://page.test/approve.html#…

    (QR code)

Scan the code with the Passlane app, or open the link, and approve. Then paste the response here.
Expires HH:MM (5 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received N characters.
";
    for (args, env) in [
        (vec!["--link", "list"], None),
        (vec!["list"], Some(("PASSLANE_APPROVAL_LINK", "true"))),
    ] {
        let env: Vec<(&str, &str)> = env.into_iter().collect();
        let mut run = AtATerminal::start_at(&world, &args, false, 140, &env, None);
        run.approve_on(&world.phone);
        run.wait_for("(y/N)");
        run.enter("n");
        let (success, screen) = run.finish();
        let with_link = transcript(&world, &screen);
        println!("--- {args:?} {env:?}\n{with_link}\n");
        assert!(success, "{with_link}");
        assert!(
            without_the_clipboard_notice(&with_link).contains(block),
            "{with_link}"
        );
    }

    // --link --no-qr: the link, and no code.
    let mut run = AtATerminal::start(&world, &["--link", "--no-qr", "list"], false);
    run.approve_on(&world.phone);
    run.wait_for("(y/N)");
    run.enter("n");
    let (success, screen) = run.finish();
    let both = transcript(&world, &screen);
    println!("--- --link --no-qr list\n{both}\n");
    assert!(success, "{both}");
    assert!(both.contains("https://page.test/approve.html#…"), "{both}");
    assert!(!both.contains(QR_CODE), "{both}");
}
