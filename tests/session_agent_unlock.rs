//! End-to-end regression tests for passlane#65: the compiled `passlane`
//! binary must open a vault through a live session-agent session from a
//! context that has nothing to prompt on — no terminal, a `TMPDIR` that
//! hides the default socket path, the socket named explicitly — for vaults
//! with and without a hardware-key factor. And when nothing prompt-free can
//! open the vault, it must fail at once with a reason, never wait.
//!
//! The hardware-key vault uses a secret-backed challenge-response key
//! (`LocalChallenge`: what the lost-key recovery path and passlane-core's
//! own tests use as a stand-in for a hardware key), since no test can
//! touch a physical one.

// The daemon and its Unix domain sockets are Unix-only.
#![cfg(unix)]

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use passlane_agent::client::AgentClient;
use passlane_agent::protocol::{ChallengeResponseMaterial, GrantSpec, SecretString};
use passlane_agent::server::{AgentConfig, AgentServer, ServerHandle};
use passlane_approval::message::Scope;
use passlane_core::challenge::ChallengeFactor;
use passlane_core::vault::entities::{Credential, Totp};
use passlane_core::vault::keepass_vault::KeepassVault;
use passlane_core::vault::vault_trait::{PasswordVault, TotpVault};

const PASSWORD: &str = "cli65-master-password";
const ENTRY_PASSWORD: &str = "cli65-entry-password";
/// The HMAC-SHA1 secret of the vault's challenge-response slot, hex.
const SLOT_SECRET: &str = "0102030405060708090a0b0c0d0e0f1011121314";
/// What the `allow` entry prints with `show --out`.
const SHOWN: &str = "Found 1 credentials:\ncli65-entry-password\n\n";

/// Everything one test needs: a scratch `HOME` holding the registry and the
/// vault files, a second scratch directory the CLI gets as `TMPDIR` (so
/// default socket discovery cannot find the agent), and the agent itself,
/// served from this test process.
struct Fixture {
    home: tempfile::TempDir,
    foreign_tmp: tempfile::TempDir,
    /// Kept alive so the socket's directory outlives the server.
    agent_dir: tempfile::TempDir,
    socket: PathBuf,
    handle: ServerHandle,
    server: Option<std::thread::JoinHandle<()>>,
}

impl Fixture {
    /// Start the agent on an explicit socket in its own private directory.
    fn start() -> Self {
        let agent_dir = tempfile::tempdir().unwrap();
        let socket = agent_dir.path().join("agent.sock");
        let server = AgentServer::bind(
            AgentConfig::new(&socket).with_sweep_interval(Duration::from_millis(20)),
        )
        .expect("bind the agent socket");
        let handle = server.handle();
        let served = std::thread::spawn(move || server.serve().expect("serve"));
        Self {
            home: tempfile::tempdir().unwrap(),
            foreign_tmp: tempfile::tempdir().unwrap(),
            agent_dir,
            socket,
            handle,
            server: Some(served),
        }
    }

    fn client(&self) -> AgentClient {
        AgentClient::connect(&self.socket).expect("the agent is running")
    }

    /// Create a vault file with one `agent=allow` credential and register
    /// it in the scratch registry (the first one becomes the active vault;
    /// every test addresses its vaults by name anyway).
    fn add_vault(&self, name: &str, with_hardware_key: bool) {
        let file = self.home.path().join(format!("{name}.kdbx"));
        let file = file.to_str().unwrap();
        let factor = with_hardware_key.then(local_challenge);
        let mut vault =
            KeepassVault::new_with_challenge_factor(file, PASSWORD, None, factor.as_ref())
                .expect("create the vault");
        vault
            .save_one_credential(
                Credential::new(None, ENTRY_PASSWORD, "github.com", "alice", None, None)
                    .with_custom_attributes(&[("agent".to_string(), "allow".to_string())]),
            )
            .expect("seed the vault");

        let registry = self.home.path().join(".passlane");
        std::fs::create_dir_all(&registry).unwrap();
        let registry_file = registry.join("vaults.json");
        let mut vaults: Vec<serde_json::Value> = match std::fs::read_to_string(&registry_file) {
            Ok(text) => serde_json::from_str::<serde_json::Value>(&text).unwrap()["vaults"]
                .as_array()
                .expect("a registry has a vaults array")
                .clone(),
            Err(_) => Vec::new(),
        };
        let mut entry = serde_json::json!({"name": name, "path": file});
        if with_hardware_key {
            entry["hwkey"] = serde_json::json!({"slot": 1});
        }
        vaults.push(entry);
        std::fs::write(
            &registry_file,
            serde_json::json!({"version": 1, "vaults": vaults}).to_string(),
        )
        .unwrap();
        let active = registry.join(".active_vault");
        if !active.exists() {
            std::fs::write(active, name).unwrap();
        }
    }

    /// What `passlane unlock --session` hands the agent: the vault's master
    /// password, and the key factor when `unlock --session` can hand it
    /// over (a secret-backed key). Timed.
    fn create_unlock_session(&self, name: &str, with_key_factor: bool) {
        self.client()
            .create_session(
                name,
                GrantSpec::Unlock {
                    master_password: SecretString::new(PASSWORD),
                    challenge_response: with_key_factor.then(|| {
                        ChallengeResponseMaterial::Secret {
                            secret_hex: SecretString::new(SLOT_SECRET),
                        }
                    }),
                },
                Scope::Timed { seconds: 600 },
            )
            .expect("create the unlock session");
    }

    /// Run the real CLI exactly the way an agent platform does: stdin is
    /// not a terminal, output is piped, `TMPDIR` points somewhere the
    /// socket is not, and the socket is named explicitly. Returns the
    /// output and how long the command took.
    fn passlane(&self, args: &[&str]) -> (Output, Duration) {
        self.passlane_with_socket(args, &self.socket)
    }

    /// Run the CLI with the agent undiscoverable: no configured socket,
    /// a `TMPDIR` with no socket in it — the machine where no agent runs.
    fn passlane_without_agent(&self, args: &[&str]) -> (Output, Duration) {
        let started = Instant::now();
        let mut child = Command::new(env!("CARGO_BIN_EXE_passlane"))
            .args(args)
            .env("HOME", self.home.path())
            // The identity stays in the scratch directory, never in a keychain.
            .env("PASSLANE_APPROVAL_IDENTITY_STORE", "file")
            .env("TMPDIR", self.foreign_tmp.path())
            .env_remove("PASSLANE_AGENT_SOCK")
            .env_remove("PASSLANE_VAULT")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn passlane");
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = child.try_wait().expect("wait for passlane") {
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                child
                    .stdout
                    .take()
                    .unwrap()
                    .read_to_end(&mut stdout)
                    .unwrap();
                child
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_end(&mut stderr)
                    .unwrap();
                return (
                    Output {
                        status,
                        stdout,
                        stderr,
                    },
                    started.elapsed(),
                );
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("passlane {} did not finish within 60s", args.join(" "));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn passlane_with_socket(&self, args: &[&str], socket: &Path) -> (Output, Duration) {
        let started = Instant::now();
        let mut child = Command::new(env!("CARGO_BIN_EXE_passlane"))
            .args(args)
            .env("HOME", self.home.path())
            // The identity stays in the scratch directory, never in a keychain.
            .env("PASSLANE_APPROVAL_IDENTITY_STORE", "file")
            .env("TMPDIR", self.foreign_tmp.path())
            .env("PASSLANE_AGENT_SOCK", socket)
            .env_remove("PASSLANE_VAULT")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn passlane");
        // A hang is the failure this file guards against: bound the wait
        // instead of letting a wedged prompt block the test run forever.
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(status) = child.try_wait().expect("wait for passlane") {
                let mut stdout = Vec::new();
                let mut stderr = Vec::new();
                child
                    .stdout
                    .take()
                    .unwrap()
                    .read_to_end(&mut stdout)
                    .unwrap();
                child
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_end(&mut stderr)
                    .unwrap();
                let output = Output {
                    status,
                    stdout,
                    stderr,
                };
                // The tests never touch a hardware key: a panic says the
                // CLI reached for one (or for a prompt) it should not have.
                assert!(
                    !stderr_of(&output).contains("panicked"),
                    "passlane {} panicked instead of failing cleanly:\n{}",
                    args.join(" "),
                    stderr_of(&output)
                );
                return (output, started.elapsed());
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!(
                    "passlane {} did not finish within 60s — it is blocked on a prompt",
                    args.join(" ")
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.handle.stop();
        if let Some(server) = self.server.take() {
            let _ = server.join();
        }
    }
}

fn local_challenge() -> ChallengeFactor {
    ChallengeFactor::from_existing_secret_hex(SLOT_SECRET).expect("a valid slot secret")
}

fn stdout_of(output: &Output) -> &str {
    std::str::from_utf8(&output.stdout).unwrap()
}

fn stderr_of(output: &Output) -> &str {
    std::str::from_utf8(&output.stderr).unwrap()
}

fn show_entry(fixture: &Fixture, vault: &str) -> (Output, Duration) {
    fixture.passlane(&["--vault", vault, "show", "--out", "github.com"])
}

#[test]
fn password_only_vault_opens_through_a_live_session_without_a_terminal() {
    let fixture = Fixture::start();
    fixture.add_vault("plain", false);
    fixture.create_unlock_session("plain", false);

    let (output, _) = show_entry(&fixture, "plain");
    assert!(
        output.status.success(),
        "rc={:?} stdout={:?} stderr={:?}",
        output.status,
        stdout_of(&output),
        stderr_of(&output)
    );
    assert_eq!(stdout_of(&output), SHOWN);
    assert!(
        stderr_of(&output).contains("via the session agent"),
        "{:?}",
        stderr_of(&output)
    );
}

/// The reproduction of passlane#65: before the fix this blocked on the
/// hardware key's touch, with nobody to touch it.
#[test]
fn hardware_key_vault_opens_through_a_live_session_without_a_terminal() {
    let fixture = Fixture::start();
    fixture.add_vault("keyed", true);
    fixture.create_unlock_session("keyed", true);

    let (output, elapsed) = show_entry(&fixture, "keyed");
    assert!(
        output.status.success(),
        "rc={:?} stdout={:?} stderr={:?}",
        output.status,
        stdout_of(&output),
        stderr_of(&output)
    );
    assert_eq!(stdout_of(&output), SHOWN);
    assert!(
        !stderr_of(&output).contains("hardware key"),
        "no hardware-key prompt: {:?}",
        stderr_of(&output)
    );
    assert!(
        elapsed < Duration::from_secs(20),
        "opened promptly, took {elapsed:?}"
    );

    // The session keeps serving — a write too: a save issues a fresh
    // challenge, which the held secret answers just like the device would.
    let csv = fixture.home.path().join("more.csv");
    std::fs::write(
        &csv,
        "username,password,title,custom_attributes\ncarol,another-pw,stripe.test,agent=allow\n",
    )
    .unwrap();
    let csv = csv.to_str().unwrap();
    let (output, _) = fixture.passlane(&["--vault", "keyed", "csv", csv]);
    assert!(
        output.status.success(),
        "a save through the session: {:?}",
        stderr_of(&output)
    );
    let (output, _) = fixture.passlane(&["--vault", "keyed", "list", "--json", "stripe"]);
    assert!(output.status.success(), "{:?}", stderr_of(&output));
    let json: serde_json::Value = serde_json::from_str(stdout_of(&output))
        .expect("a session-backed unlock leaves stdout pure JSON");
    assert_eq!(json["entries"][0]["password"], "another-pw");

    // The listing tells the owner the key factor is held.
    let (output, _) = fixture.passlane(&["sessions", "list"]);
    assert!(output.status.success(), "{:?}", stderr_of(&output));
    assert!(
        stdout_of(&output).contains("unlock + hwkey"),
        "{:?}",
        stdout_of(&output)
    );
}

#[test]
fn a_session_holding_only_the_password_cannot_open_a_hardware_key_vault_unattended() {
    let fixture = Fixture::start();
    fixture.add_vault("keyed", true);
    // A physical key's factor cannot be handed to the agent: this is what
    // `unlock --session` leaves for such a vault.
    fixture.create_unlock_session("keyed", false);

    let (output, elapsed) = show_entry(&fixture, "keyed");
    assert!(!output.status.success(), "stdout={:?}", stdout_of(&output));
    assert_eq!(stdout_of(&output), "", "nothing is revealed");
    let stderr = stderr_of(&output);
    assert!(stderr.contains("hardware key"), "{stderr}");
    assert!(stderr.contains("without a terminal"), "{stderr}");
    assert!(stderr.contains("master password only"), "{stderr}");
    assert!(
        elapsed < Duration::from_secs(10),
        "failed fast rather than waiting for a touch: {elapsed:?}"
    );
}

#[test]
fn a_hardware_key_vault_with_no_session_fails_fast_unattended() {
    let fixture = Fixture::start();
    fixture.add_vault("keyed", true);

    let (output, elapsed) = show_entry(&fixture, "keyed");
    assert!(!output.status.success());
    let stderr = stderr_of(&output);
    assert!(stderr.contains("hardware key"), "{stderr}");
    assert!(
        !stderr.contains("master password only"),
        "no session exists to describe: {stderr}"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "nothing was waited on: {elapsed:?}"
    );
}

#[test]
fn a_locked_vault_fails_with_guidance_instead_of_prompting() {
    let fixture = Fixture::start();
    fixture.add_vault("plain", false);

    let (output, elapsed) = show_entry(&fixture, "plain");
    assert!(!output.status.success());
    assert_eq!(stdout_of(&output), "");
    let stderr = stderr_of(&output);
    assert!(stderr.contains("without a terminal"), "{stderr}");
    assert!(
        stderr.contains("'passlane --vault plain unlock --session'"),
        "{stderr}"
    );
    assert!(
        stderr.contains("'passlane --vault plain unlock'"),
        "{stderr}"
    );
    assert!(
        elapsed < Duration::from_secs(20),
        "no unbounded wait on the keychain: {elapsed:?}"
    );
}

#[test]
fn a_stale_completion_cache_is_refreshed_from_the_vault_a_command_opens() {
    let fixture = Fixture::start();
    fixture.add_vault("plain", false);
    fixture.create_unlock_session("plain", false);
    let cache = fixture
        .home
        .path()
        .join(".passlane")
        .join(".completion_cache.plain");
    std::fs::write(&cache, "stale.example:nobody\n").unwrap();
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&cache)
        .unwrap();
    file.set_modified(SystemTime::now() - Duration::from_secs(8 * 24 * 60 * 60))
        .unwrap();
    drop(file);

    // A command that does not open the vault does not read the keychain
    // for the cache when nobody could answer for it: the stale file stays.
    let (output, _) = fixture.passlane(&["sessions", "list"]);
    assert!(output.status.success(), "{:?}", stderr_of(&output));
    assert_eq!(
        std::fs::read_to_string(&cache).unwrap(),
        "stale.example:nobody\n"
    );

    // A command that does open the vault brings the cache up to date from
    // it — no keychain involved.
    let (output, _) = show_entry(&fixture, "plain");
    assert!(output.status.success(), "{:?}", stderr_of(&output));
    let cache = std::fs::read_to_string(&cache).unwrap();
    assert!(cache.contains("github.com:alice"), "{cache}");
    assert!(!cache.contains("stale.example"), "{cache}");
}

#[test]
fn a_revoked_session_no_longer_opens_the_vault() {
    let fixture = Fixture::start();
    fixture.add_vault("plain", false);
    fixture.create_unlock_session("plain", false);
    let (output, _) = show_entry(&fixture, "plain");
    assert!(output.status.success(), "{:?}", stderr_of(&output));

    fixture.client().revoke_vault("plain").unwrap();
    let (output, _) = show_entry(&fixture, "plain");
    assert!(!output.status.success());
    assert_eq!(stdout_of(&output), "", "a revoked session reveals nothing");
    assert!(
        stderr_of(&output).contains("without a terminal"),
        "{:?}",
        stderr_of(&output)
    );
}

#[test]
fn a_socket_nobody_listens_on_is_an_error_not_a_silent_fallback() {
    let fixture = Fixture::start();
    fixture.add_vault("plain", false);
    fixture.create_unlock_session("plain", false);

    // Named but missing.
    let missing = fixture.agent_dir.path().join("nowhere.sock");
    let (output, _) = fixture.passlane_with_socket(
        &["--vault", "plain", "show", "--out", "github.com"],
        &missing,
    );
    assert!(!output.status.success());
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains(&missing.display().to_string()),
        "the error names the socket: {stderr}"
    );
    assert!(stderr.contains("PASSLANE_AGENT_SOCK"), "{stderr}");
    assert!(stderr.contains("passlane-agent"), "{stderr}");
    assert_eq!(stdout_of(&output), "");

    // Left behind by a crashed agent: a socket file nothing accepts on.
    let stale = fixture.agent_dir.path().join("stale.sock");
    let listener = std::os::unix::net::UnixListener::bind(&stale).unwrap();
    let mut perms = std::fs::metadata(&stale).unwrap().permissions();
    use std::os::unix::fs::PermissionsExt;
    perms.set_mode(0o600);
    std::fs::set_permissions(&stale, perms).unwrap();
    drop(listener);
    let (output, _) =
        fixture.passlane_with_socket(&["--vault", "plain", "show", "--out", "github.com"], &stale);
    assert!(!output.status.success());
    assert!(
        stderr_of(&output).contains("PASSLANE_AGENT_SOCK"),
        "{:?}",
        stderr_of(&output)
    );
}

#[test]
fn an_untrusted_socket_is_refused_before_anything_is_sent() {
    let fixture = Fixture::start();
    fixture.add_vault("plain", false);
    fixture.create_unlock_session("plain", false);

    let not_a_socket = fixture.home.path().join("agent.pid");
    std::fs::write(&not_a_socket, "1234").unwrap();
    let (output, _) = fixture.passlane_with_socket(
        &["--vault", "plain", "show", "--out", "github.com"],
        &not_a_socket,
    );
    assert!(!output.status.success());
    let stderr = stderr_of(&output);
    assert!(stderr.contains("untrusted"), "{stderr}");
    assert!(stderr.contains("PASSLANE_AGENT_SOCK"), "{stderr}");
    assert_eq!(stdout_of(&output), "");
}

/// A trusted socket whose listener accepts connections and never answers
/// them: an agent that is wedged.
fn wedged_agent(dir: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let socket = dir.join("wedged.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::thread::spawn(move || {
        // Hold the connection open and say nothing, for longer than any
        // test is willing to wait.
        let Ok((stream, _)) = listener.accept() else {
            return;
        };
        std::thread::sleep(Duration::from_secs(120));
        drop(stream);
    });
    socket
}

#[test]
fn an_agent_that_never_answers_does_not_hang_the_command() {
    let fixture = Fixture::start();
    fixture.add_vault("plain", false);
    let wedged_dir = tempfile::tempdir().unwrap();
    let wedged = wedged_agent(wedged_dir.path());

    let (output, elapsed) = fixture.passlane_with_socket(
        &["--vault", "plain", "show", "--out", "github.com"],
        &wedged,
    );
    assert!(!output.status.success());
    let stderr = stderr_of(&output);
    assert!(stderr.contains("did not answer within"), "{stderr}");
    assert!(stderr.contains("Restart passlane-agent"), "{stderr}");
    assert!(
        elapsed < Duration::from_secs(20),
        "bounded by the request timeout, not by the wedged agent: {elapsed:?}"
    );
}

#[test]
fn hardware_key_commands_never_wait_unattended() {
    let fixture = Fixture::start();
    fixture.add_vault("plain", false);
    fixture.add_vault("keyed", true);
    // Enrolling needs the new key touched to save; recovery needs the
    // secret typed in; an ordinary removal needs a confirmation and the
    // enrolled key. None of that happens for a command without a
    // terminal, and each is refused before anything is resolved, asked or
    // touched.
    for args in [
        vec!["--vault", "plain", "hwkey", "add", "--slot", "1"],
        vec!["--vault", "keyed", "hwkey", "remove", "--secret"],
        vec!["--vault", "keyed", "hwkey", "remove"],
    ] {
        let (output, elapsed) = fixture.passlane(&args);
        let stderr = stderr_of(&output);
        assert!(!output.status.success(), "{args:?}");
        assert!(stderr.contains("terminal"), "{args:?}: {stderr}");
        assert!(
            elapsed < Duration::from_secs(10),
            "{args:?} failed fast: {elapsed:?}"
        );
    }
}

impl Fixture {
    /// What the agent holds for a vault name: a timed unlock session and
    /// the response key of a pending approval request.
    fn hold_a_session_and_a_response_key(&self, name: &str, rid: &str) {
        self.create_unlock_session(name, false);
        let deadline = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 600;
        self.client()
            .hold_response_key(rid, name, &"5a".repeat(32), deadline)
            .expect("hold the response key");
    }

    /// The vault names the agent holds sessions for.
    fn session_vaults(&self) -> Vec<String> {
        let mut vaults: Vec<String> = self
            .client()
            .list_sessions()
            .unwrap()
            .into_iter()
            .map(|session| session.vault)
            .collect();
        vaults.sort();
        vaults
    }

    fn holds_response_key(&self, rid: &str) -> bool {
        self.client().response_key(rid).is_ok()
    }
}

/// Renaming a vault ends what the agent holds under the old name, and
/// says so: afterwards `lock` names the vault by its new name, and
/// nothing is left that it would not reach.
#[test]
fn renaming_a_vault_ends_the_sessions_of_its_old_name() {
    let fixture = Fixture::start();
    fixture.add_vault("work", false);
    fixture.add_vault("home", false);
    let (work_rid, home_rid) = ("ab".repeat(16), "cd".repeat(16));
    fixture.hold_a_session_and_a_response_key("work", &work_rid);
    fixture.hold_a_session_and_a_response_key("home", &home_rid);

    let (output, _) = fixture.passlane(&["vault", "rename", "work", "office"]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("Vault 'work' renamed to 'office'"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Revoked 1 agent session(s) of vault 'work'."),
        "{stdout}"
    );
    assert_eq!(fixture.session_vaults(), ["home"]);
    assert!(!fixture.holds_response_key(&work_rid));
    assert!(
        fixture.holds_response_key(&home_rid),
        "another vault's pending request is not touched"
    );

    // The renamed vault is locked: nothing opens it without a prompt.
    let (shown, _) = show_entry(&fixture, "office");
    assert!(!shown.status.success());
    assert!(!stdout_of(&shown).contains(ENTRY_PASSWORD));
    let (locked, _) = fixture.passlane(&["--vault", "office", "lock"]);
    assert!(locked.status.success(), "{}", stderr_of(&locked));
    assert!(!stdout_of(&locked).contains("revoked"), "nothing was left");
}

/// A rename with nothing held, or with no agent running, says nothing
/// about sessions.
#[test]
fn renaming_a_vault_with_no_session_says_nothing_about_sessions() {
    let fixture = Fixture::start();
    fixture.add_vault("work", false);
    let (output, _) = fixture.passlane(&["vault", "rename", "work", "office"]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        stdout_of(&output).trim_end(),
        "Vault 'work' renamed to 'office'"
    );
    let (output, _) = fixture.passlane_without_agent(&["vault", "rename", "office", "work"]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        stdout_of(&output).trim_end(),
        "Vault 'office' renamed to 'work'"
    );
    assert!(!stderr_of(&output).contains("session agent"));
}

/// Removing a vault ends its sessions too, and with no vault left
/// registered `lock --all` still asks the agent to let go of everything.
#[test]
fn removing_a_vault_ends_its_sessions_and_lock_all_reaches_the_agent_with_no_vault() {
    let fixture = Fixture::start();
    fixture.add_vault("work", false);
    let rid = "ab".repeat(16);
    fixture.hold_a_session_and_a_response_key("work", &rid);
    // A session of a name that is not registered.
    fixture.create_unlock_session("gone", false);

    let mut command = Command::new(env!("CARGO_BIN_EXE_passlane"));
    command
        .args(["vault", "remove", "work"])
        .env("HOME", fixture.home.path())
        .env("PASSLANE_APPROVAL_IDENTITY_STORE", "file")
        .env("TMPDIR", fixture.foreign_tmp.path())
        .env("PASSLANE_AGENT_SOCK", &fixture.socket)
        .env("NO_COLOR", "1")
        .env_remove("PASSLANE_VAULT");
    let mut removal = AtTerminal::start(command);
    removal.wait_for("Remove vault 'work' from passlane?");
    removal.enter("y");
    let (succeeded, shown) = removal.finish();
    assert!(succeeded, "{shown}");
    assert!(shown.contains("Vault 'work' removed."), "{shown}");
    assert!(
        shown.contains("Revoked 1 agent session(s) of vault 'work'."),
        "{shown}"
    );
    assert_eq!(fixture.session_vaults(), ["gone"]);
    assert!(!fixture.holds_response_key(&rid));

    let (output, _) = fixture.passlane(&["lock", "--all"]);
    assert!(output.status.success(), "{}", stderr_of(&output));
    assert_eq!(
        stdout_of(&output).trim_end(),
        "No vaults configured\nRevoked 1 agent session(s) of unregistered vaults"
    );
    assert!(fixture.session_vaults().is_empty());

    // With nothing held, and with no agent at all, it is the one line.
    for (output, _) in [
        fixture.passlane(&["lock", "--all"]),
        fixture.passlane_without_agent(&["lock", "--all"]),
    ] {
        assert!(output.status.success(), "{}", stderr_of(&output));
        assert_eq!(stdout_of(&output).trim_end(), "No vaults configured");
    }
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
    /// it wrote. A command that is still running after a minute is
    /// waiting for something nobody here gives it (a key's touch, say).
    fn finish(mut self) -> (bool, String) {
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("wait for passlane") {
                break status;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!("the command did not finish within 60s: {}", self.shown());
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        (status.success(), self.shown())
    }
}

const REMOVAL_QUESTION: &str = "Remove the hardware key from vault 'keyed'?";

impl Fixture {
    /// `passlane --vault keyed hwkey remove` at a terminal, with the
    /// agent reachable as for any command of this file.
    fn remove_at_a_terminal(&self, args: &[&str]) -> AtTerminal {
        let mut command = Command::new(env!("CARGO_BIN_EXE_passlane"));
        command
            .args(["--vault", "keyed", "hwkey", "remove"])
            .args(args)
            .env("HOME", self.home.path())
            .env("PASSLANE_APPROVAL_IDENTITY_STORE", "file")
            .env("TMPDIR", self.foreign_tmp.path())
            .env("PASSLANE_AGENT_SOCK", &self.socket)
            .env("NO_COLOR", "1")
            .env_remove("PASSLANE_VAULT")
            .env_remove("PASSLANE_APPROVAL_LOG");
        AtTerminal::start(command)
    }

    /// Whether vault `keyed` still needs its key: the master password
    /// alone does not open it, and the registry records the key.
    fn still_needs_the_key(&self) -> bool {
        let vault = self.home.path().join("keyed.kdbx");
        let registry =
            std::fs::read_to_string(self.home.path().join(".passlane").join("vaults.json"))
                .unwrap();
        KeepassVault::open(PASSWORD, vault.to_str().unwrap(), None, None).is_err()
            && registry.contains("hwkey")
    }

    /// The `key_removed` lines of the scratch home's log.
    fn removals_logged(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(self.home.path().join(".passlane").join("approvals.log"))
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .filter(|event| event["event"] == "key_removed")
            .collect()
    }
}

#[test]
fn a_session_holding_the_key_factor_does_not_remove_the_key_unattended() {
    let fixture = Fixture::start();
    fixture.add_vault("keyed", true);
    fixture.create_unlock_session("keyed", true);

    // The session opens the vault for the commands it was given for.
    let (output, _) = show_entry(&fixture, "keyed");
    assert_eq!(stdout_of(&output), SHOWN);

    // It does not remove the key: without a terminal the removal is
    // refused before anything is opened, with or without the secret.
    for args in [
        vec!["--vault", "keyed", "hwkey", "remove"],
        vec!["--vault", "keyed", "hwkey", "remove", "--secret"],
    ] {
        let (output, elapsed) = fixture.passlane(&args);
        let stderr = stderr_of(&output);
        assert!(!output.status.success(), "{args:?}");
        assert!(stderr.contains("terminal"), "{args:?}: {stderr}");
        assert!(!stderr.contains("Touch"), "{args:?}: {stderr}");
        assert!(elapsed < Duration::from_secs(10), "{args:?}: {elapsed:?}");
    }
    let (output, _) = fixture.passlane(&["--vault", "keyed", "hwkey", "remove"]);
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("Removing the hardware key from vault 'keyed' is confirmed at a terminal"),
        "{stderr}"
    );
    assert!(stderr.contains("Nothing was changed"), "{stderr}");
    assert!(
        stderr.contains("'passlane --vault keyed hwkey remove' in an interactive terminal"),
        "{stderr}"
    );

    assert!(fixture.still_needs_the_key());
    assert!(fixture.removals_logged().is_empty());
    // The session is as it was.
    let (output, _) = show_entry(&fixture, "keyed");
    assert_eq!(stdout_of(&output), SHOWN);
}

#[test]
fn a_removal_at_a_terminal_is_confirmed_and_never_uses_the_factor_a_session_holds() {
    let fixture = Fixture::start();
    fixture.add_vault("keyed", true);
    fixture.create_unlock_session("keyed", true);

    // Not confirmed (No is the default): nothing changes.
    let mut declined = fixture.remove_at_a_terminal(&[]);
    declined.wait_for(REMOVAL_QUESTION);
    declined.enter("");
    let (success, screen) = declined.finish();
    assert!(success, "{screen}");
    assert!(screen.contains("Aborted. Nothing was changed."), "{screen}");
    assert!(fixture.still_needs_the_key());

    // Confirmed: the key itself is asked for. The session holds the
    // vault's key factor and would open the vault; it is not used, so
    // with no such key connected the removal fails and nothing changes.
    let mut confirmed = fixture.remove_at_a_terminal(&[]);
    confirmed.wait_for(REMOVAL_QUESTION);
    confirmed.enter("y");
    let (success, screen) = confirmed.finish();
    assert!(!success, "{screen}");
    assert!(!screen.contains("Second factor removed"), "{screen}");
    assert!(fixture.still_needs_the_key());
    assert!(fixture.removals_logged().is_empty());

    // The session still opens the vault for other commands.
    let (output, _) = show_entry(&fixture, "keyed");
    assert_eq!(stdout_of(&output), SHOWN);
}

#[test]
fn a_removal_by_the_backed_up_secret_is_confirmed_typed_and_logged() {
    let fixture = Fixture::start();
    fixture.add_vault("keyed", true);
    // The session holds the factor too; the secret is typed all the same.
    fixture.create_unlock_session("keyed", true);

    // Not confirmed: the secret is not asked for.
    let mut declined = fixture.remove_at_a_terminal(&["--secret"]);
    declined.wait_for(REMOVAL_QUESTION);
    declined.enter("n");
    let (success, screen) = declined.finish();
    assert!(success, "{screen}");
    assert!(screen.contains("Aborted. Nothing was changed."), "{screen}");
    assert!(!screen.contains("Enter the backed-up"), "{screen}");
    assert!(fixture.still_needs_the_key());

    // A wrong secret does not open the vault, whatever the session holds.
    let mut wrong = fixture.remove_at_a_terminal(&["--secret"]);
    wrong.wait_for(REMOVAL_QUESTION);
    wrong.enter("y");
    wrong.wait_for("Enter the backed-up");
    wrong.enter("ffffffffffffffffffffffffffffffffffffffff");
    // The session's password did not open the vault with that secret, so
    // the chain goes on to the prompt; the right password changes nothing.
    wrong.wait_for("Master password of vault 'keyed':");
    wrong.enter(PASSWORD);
    let (success, screen) = wrong.finish();
    assert!(!success, "{screen}");
    assert!(fixture.still_needs_the_key());
    assert!(fixture.removals_logged().is_empty());

    let mut removal = fixture.remove_at_a_terminal(&["--secret"]);
    removal.wait_for(REMOVAL_QUESTION);
    removal.enter("y");
    removal.wait_for("Enter the backed-up");
    removal.enter(SLOT_SECRET);
    let (success, screen) = removal.finish();
    assert!(success, "{screen}");
    assert!(
        screen.contains("Second factor removed from vault 'keyed'."),
        "{screen}"
    );
    // The vault opens with the master password alone, and the registry
    // no longer records a key: each is checked by itself.
    let vault = fixture.home.path().join("keyed.kdbx");
    KeepassVault::open(PASSWORD, vault.to_str().unwrap(), None, None)
        .expect("the vault opens with the master password alone");
    let registry =
        std::fs::read_to_string(fixture.home.path().join(".passlane").join("vaults.json")).unwrap();
    assert!(!registry.contains("hwkey"), "{registry}");
    let (output, _) = fixture.passlane(&["--vault", "keyed", "hwkey", "status"]);
    assert!(
        stdout_of(&output).contains("No hardware key enrolled for vault 'keyed'."),
        "{}",
        stdout_of(&output)
    );

    // The log has the removal as itself: what was enrolled, and what
    // opened the vault for it.
    let logged = fixture.removals_logged();
    assert_eq!(logged.len(), 1, "{logged:?}");
    assert_eq!(logged[0]["vault"], "keyed");
    assert_eq!(logged[0]["field"], "remove_key");
    assert_eq!(logged[0]["policy"], "hardware-key");
    assert_eq!(logged[0]["by"], "recovery_secret");
}

#[test]
fn with_no_agent_at_all_a_hardware_key_command_reports_the_key_not_the_agent() {
    // The agent is optional: `hwkey remove` must not fail on a
    // session-agent error when none is running — it needs the key, and
    // says so (at a terminal it uses it).
    let fixture = Fixture::start();
    fixture.add_vault("keyed", true);

    let (output, elapsed) =
        fixture.passlane_without_agent(&["--vault", "keyed", "hwkey", "remove"]);
    assert!(!output.status.success());
    let stderr = stderr_of(&output);
    assert!(stderr.contains("hardware key"), "{stderr}");
    assert!(
        !stderr.contains("session agent"),
        "an absent agent is not the problem: {stderr}"
    );
    assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
}

#[test]
fn a_password_only_session_does_not_let_the_key_be_removed_unattended() {
    let fixture = Fixture::start();
    fixture.add_vault("keyed", true);
    fixture.create_unlock_session("keyed", false);

    let (output, _) = fixture.passlane(&["--vault", "keyed", "hwkey", "remove"]);
    let stderr = stderr_of(&output);
    assert!(!output.status.success());
    assert!(stderr.contains("hardware key"), "{stderr}");
    assert!(stderr.contains("in an interactive terminal"), "{stderr}");
    // Nothing changed: the vault still requires the factor.
    let vault = fixture.home.path().join("keyed.kdbx");
    assert!(KeepassVault::open(PASSWORD, vault.to_str().unwrap(), None, None).is_err());
}

#[test]
fn an_agent_speaking_another_dialect_is_refused() {
    // An agent left running from an older binary would accept every
    // request and quietly drop the factors it does not know about.
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("old-agent.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::thread::spawn(move || {
        use passlane_agent::protocol::{Request, Response, decode, read_frame, write_frame};
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let Ok(frame) = read_frame(&mut stream) else {
            return;
        };
        assert!(matches!(decode::<Request>(&frame), Ok(Request::Ping)));
        let _ = write_frame(
            &mut stream,
            &Response::Pong {
                version: passlane_agent::protocol::PROTOCOL_VERSION - 1,
                max_session_secs: 900,
                sessions: 0,
            },
        );
    });

    let fixture = Fixture::start();
    fixture.add_vault("plain", false);
    let (output, _) = fixture.passlane_with_socket(
        &["--vault", "plain", "show", "--out", "github.com"],
        &socket,
    );
    assert!(!output.status.success());
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("Restart passlane-agent"),
        "says what to do about it: {stderr}"
    );
    assert_eq!(stdout_of(&output), "");
}

/// Manual verification against the real `passlane` and `passlane-agent`
/// binaries (the `passlane-cli-verify` skill). No CLI command enrolls a
/// secret-backed hardware key yet, so this stands in for `unlock
/// --session` where that command cannot run:
///
/// - `PASSLANE_VERIFY_VAULT_DIR` writes the hardware-key vault
///   `keyed.kdbx` (password [`PASSWORD`]) into that directory;
/// - `PASSLANE_VERIFY_SOCKET` and `PASSLANE_VERIFY_VAULT` open a timed
///   session holding the key factor for that vault on the agent listening
///   on that socket.
///
/// Ignored by default: `cargo test --test session_agent_unlock -- --ignored
/// verification_fixture`.
#[test]
#[ignore = "manual verification aid; needs PASSLANE_VERIFY_* to say where to write"]
fn verification_fixture() {
    let mut did = false;
    if let Some(dir) = std::env::var_os("PASSLANE_VERIFY_VAULT_DIR") {
        let path = Path::new(&dir).join("keyed.kdbx");
        let path = path.to_str().unwrap();
        let mut vault =
            KeepassVault::new_with_challenge_factor(path, PASSWORD, None, Some(&local_challenge()))
                .expect("vault");
        vault
            .save_one_credential(
                Credential::new(None, ENTRY_PASSWORD, "github.com", "alice", None, None)
                    .with_custom_attributes(&[("agent".to_string(), "allow".to_string())]),
            )
            .expect("seed");
        eprintln!("wrote {path}");
        did = true;
    }
    if let (Ok(socket), Ok(vault)) = (
        std::env::var("PASSLANE_VERIFY_SOCKET"),
        std::env::var("PASSLANE_VERIFY_VAULT"),
    ) {
        let mut client = AgentClient::connect(Path::new(&socket)).expect("the real agent");
        client.check_version().expect("it speaks this dialect");
        client
            .create_session(
                &vault,
                GrantSpec::Unlock {
                    master_password: SecretString::new(PASSWORD),
                    challenge_response: Some(ChallengeResponseMaterial::Secret {
                        secret_hex: SecretString::new(SLOT_SECRET),
                    }),
                },
                Scope::Timed { seconds: 900 },
            )
            .expect("create the session");
        eprintln!("opened a keyed session for '{vault}' on {socket}");
        did = true;
    }
    if !did {
        eprintln!("nothing to do: set PASSLANE_VERIFY_VAULT_DIR or PASSLANE_VERIFY_SOCKET");
    }
}

impl Fixture {
    /// Save a one-time-password entry with `algorithm` in vault `name`.
    fn add_totp(&self, name: &str, label: &str, algorithm: &str) {
        let file = self.home.path().join(format!("{name}.kdbx"));
        let mut vault = KeepassVault::open(PASSWORD, file.to_str().unwrap(), None, None)
            .expect("open the vault");
        vault
            .save_totp(&Totp::new(
                None,
                &format!(
                    "otpauth://totp/{label}?secret=JBSWY3DPEHPK3PXP&issuer=bank&period=30&algorithm={algorithm}&digits=6"
                ),
                label,
                "bank",
                "JBSWY3DPEHPK3PXP",
                algorithm,
                30,
                6,
                None,
            ))
            .expect("seed the entry");
    }

    /// The algorithm of the one-time-password entry `label` as vault
    /// `name`'s file holds it: the entry's field and its otpauth URL.
    fn totp_algorithm(&self, name: &str, label: &str) -> (String, String) {
        let file = self.home.path().join(format!("{name}.kdbx"));
        let vault = KeepassVault::open(PASSWORD, file.to_str().unwrap(), None, None)
            .expect("open the vault");
        let totp = vault
            .find_totp(None)
            .into_iter()
            .find(|totp| totp.label() == label)
            .expect("the entry is listed");
        (totp.algorithm().to_string(), totp.url().to_string())
    }

    /// `passlane --vault <name> edit -o <grep>` at a terminal, the vault
    /// opened through the session of this file's agent.
    fn edit_totp_at_a_terminal(&self, name: &str, grep: &str) -> AtTerminal {
        let mut command = Command::new(env!("CARGO_BIN_EXE_passlane"));
        command
            .args(["--vault", name, "edit", "-o", grep])
            .env("HOME", self.home.path())
            .env("PASSLANE_APPROVAL_IDENTITY_STORE", "file")
            .env(
                "PASSLANE_APPROVAL_LOG",
                self.home.path().join("approvals.log"),
            )
            .env("TMPDIR", self.foreign_tmp.path())
            .env("PASSLANE_AGENT_SOCK", &self.socket)
            .env("NO_COLOR", "1")
            .env_remove("PASSLANE_VAULT");
        AtTerminal::start(command)
    }
}

/// `edit -o` shows the entry's algorithm as the default of its prompt:
/// Enter keeps it, whichever of the three it is (passlane#209).
#[test]
fn edit_otp_keeps_the_entrys_algorithm_when_its_default_is_accepted() {
    let fixture = Fixture::start();
    fixture.add_vault("otp", false);
    fixture.add_totp("otp", "bank:alice", "SHA256");
    fixture.add_totp("otp", "shop:bob", "SHA512");
    fixture.create_unlock_session("otp", false);

    for (grep, label, algorithm) in [
        ("bank:alice", "bank:alice", "SHA256"),
        ("shop:bob", "shop:bob", "SHA512"),
    ] {
        let mut edit = fixture.edit_totp_at_a_terminal("otp", grep);
        for prompt in [
            "Enter label",
            "Enter issuer",
            "Secret",
            "Digits:",
            "Period:",
        ] {
            edit.wait_for(prompt);
            edit.enter("");
        }
        edit.wait_for(&format!("Algorithm: ({algorithm})"));
        edit.enter("");
        edit.wait_for("Enter website");
        edit.enter("");
        let (success, screen) = edit.finish();
        assert!(success, "{screen}");
        assert!(screen.contains("Saved"), "{screen}");
        assert!(!screen.contains("is not one of the algorithms"), "{screen}");

        let (stored, url) = fixture.totp_algorithm("otp", label);
        assert_eq!(stored, algorithm);
        assert!(url.contains(&format!("algorithm={algorithm}")), "{url}");
    }
}

/// An algorithm that is none of the three stays at the prompt of
/// `edit -o` with the sentence that names it, and the next answer is
/// saved as an otpauth URL names it (passlane#209).
#[test]
fn edit_otp_refuses_an_algorithm_that_gives_no_code() {
    let fixture = Fixture::start();
    fixture.add_vault("otp", false);
    fixture.add_totp("otp", "bank:alice", "SHA256");
    fixture.create_unlock_session("otp", false);

    let mut edit = fixture.edit_totp_at_a_terminal("otp", "bank:alice");
    for prompt in [
        "Enter label",
        "Enter issuer",
        "Secret",
        "Digits:",
        "Period:",
    ] {
        edit.wait_for(prompt);
        edit.enter("");
    }
    edit.wait_for("Algorithm: (SHA256)");
    edit.wait_for("SHA1, SHA256 or SHA512. The usual one is SHA1");
    edit.enter("md5");
    edit.wait_for(
        "'md5' is not one of the algorithms SHA1, SHA256 and SHA512. The usual one is SHA1.",
    );
    // The refused answer is still at the prompt: erase it.
    edit.enter("\x7f\x7f\x7fsha512");
    edit.wait_for("Enter website");
    edit.enter("");
    let (success, screen) = edit.finish();
    assert!(success, "{screen}");
    assert!(screen.contains("Saved"), "{screen}");

    let (stored, url) = fixture.totp_algorithm("otp", "bank:alice");
    assert_eq!(stored, "SHA512");
    assert!(url.contains("algorithm=SHA512"), "{url}");
}
