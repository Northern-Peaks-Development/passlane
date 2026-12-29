//! One-time codes of entries whose `otpauth://` URL another client wrote
//! without `digits`, `period` or `algorithm` (passlane#177), read with the
//! compiled `passlane` binary from a real vault file: `show -o --once`,
//! `list -o --code --json` and `export -o`.
//!
//! Everything lives in a scratch `HOME`; the vault is opened through a
//! session-agent session served from this process. Standard input is not a
//! terminal, so the entries carry `agent = allow`.

// The daemon and its Unix domain sockets are Unix-only.
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use keepass_ng::DatabaseKey;
use keepass_ng::db::{Database, Entry, Node};
use passlane_agent::client::AgentClient;
use passlane_agent::protocol::{GrantSpec, SecretString};
use passlane_agent::server::{AgentConfig, AgentServer, ServerHandle};
use passlane_approval::message::Scope;
use passlane_core::vault::entities::Totp;
use passlane_core::vault::keepass_vault::KeepassVault;
use passlane_core::vault::vault_trait::TotpVault;

const PASSWORD: &str = "otp177-master-password";
const VAULT: &str = "otp177";

/// The seed of the RFC 6238 test vectors (`12345678901234567890`).
const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/// The entries, by label, and the `otp` field another client stored.
fn foreign_entries() -> Vec<(&'static str, String)> {
    vec![
        (
            "NoDigits:alice",
            format!(
                "otpauth://totp/NoDigits:alice?secret={SECRET}&issuer=NoDigits&period=30&algorithm=SHA1"
            ),
        ),
        (
            "NoPeriod:alice",
            format!(
                "otpauth://totp/NoPeriod:alice?secret={SECRET}&issuer=NoPeriod&digits=6&algorithm=SHA1"
            ),
        ),
        (
            "NoAlgorithm:alice",
            format!(
                "otpauth://totp/NoAlgorithm:alice?secret={SECRET}&issuer=NoAlgorithm&digits=6&period=30"
            ),
        ),
        (
            "Bare:alice",
            format!("otpauth://totp/Bare:alice?secret={SECRET}"),
        ),
        (
            "Eight:alice",
            format!("otpauth://totp/Eight:alice?secret={SECRET}&issuer=Eight&digits=8"),
        ),
    ]
}

struct Fixture {
    home: tempfile::TempDir,
    foreign_tmp: tempfile::TempDir,
    /// Kept alive so the socket's directory outlives the server.
    _agent_dir: tempfile::TempDir,
    socket: PathBuf,
    handle: ServerHandle,
    server: Option<std::thread::JoinHandle<()>>,
}

impl Fixture {
    fn start() -> Self {
        let agent_dir = tempfile::tempdir().unwrap();
        let socket = agent_dir.path().join("agent.sock");
        let server = AgentServer::bind(
            AgentConfig::new(&socket).with_sweep_interval(Duration::from_millis(20)),
        )
        .expect("bind the agent socket");
        let handle = server.handle();
        let served = std::thread::spawn(move || server.serve().expect("serve"));
        let fixture = Self {
            home: tempfile::tempdir().unwrap(),
            foreign_tmp: tempfile::tempdir().unwrap(),
            _agent_dir: agent_dir,
            socket,
            handle,
            server: Some(served),
        };
        write_vault(&fixture.vault_path());
        register_vault(fixture.home.path(), &fixture.vault_path());
        AgentClient::connect(&fixture.socket)
            .expect("the agent is running")
            .create_session(
                VAULT,
                GrantSpec::Unlock {
                    master_password: SecretString::new(PASSWORD),
                    challenge_response: None,
                },
                Scope::Timed { seconds: 600 },
            )
            .expect("create the unlock session");
        fixture
    }

    fn vault_path(&self) -> String {
        self.file(&format!("{VAULT}.kdbx"))
    }

    fn file(&self, name: &str) -> String {
        self.home.path().join(name).to_str().unwrap().to_string()
    }

    /// Run `passlane` with `args`; standard input is closed.
    fn passlane(&self, args: &[&str]) -> Output {
        let output = Command::new(env!("CARGO_BIN_EXE_passlane"))
            .args(args)
            .env("HOME", self.home.path())
            .env("PASSLANE_APPROVAL_IDENTITY_STORE", "file")
            .env("PASSLANE_APPROVAL_LOG", self.file("approvals.log"))
            .env("TMPDIR", self.foreign_tmp.path())
            .env("PASSLANE_AGENT_SOCK", &self.socket)
            .env_remove("PASSLANE_VAULT")
            .env_remove("XDG_RUNTIME_DIR")
            .stdin(Stdio::null())
            .output()
            .expect("run passlane");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("panicked"), "passlane panicked:\n{stderr}");
        assert!(
            output.status.success(),
            "passlane {args:?} ended with {}:\n{stderr}",
            output.status
        );
        output
    }

    /// The `otp` field of every entry, as it is in the vault file now.
    fn stored_otp_values(&self) -> Vec<(String, String)> {
        let db = Database::open(
            &mut std::fs::File::open(self.vault_path()).unwrap(),
            DatabaseKey::new().with_password(PASSWORD),
        )
        .expect("open the vault file");
        let mut values: Vec<(String, String)> =
            KeepassVault::open(PASSWORD, &self.vault_path(), None, None)
                .expect("open the vault")
                .find_totp(None)
                .iter()
                .map(|totp| {
                    let node = db.search_node_by_uuid(*totp.id()).expect("the entry");
                    let node = node.borrow();
                    let entry = node.downcast_ref::<Entry>().unwrap();
                    (
                        entry.get_title().unwrap().to_string(),
                        entry.get_raw_otp_value().unwrap().to_string(),
                    )
                })
                .collect();
        values.sort();
        values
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

/// Create the vault with passlane's own writer, then store each entry's
/// `otp` field and `agent` attribute with keepass-ng, as another KeePass
/// client would: passlane never writes a URL without `digits`.
fn write_vault(file: &str) {
    let entries = foreign_entries();
    let mut vault = KeepassVault::new(file, PASSWORD, None, None).expect("create the vault");
    let placeholders: Vec<Totp> = entries
        .iter()
        .map(|(label, _)| {
            Totp::new(
                None,
                &format!(
                    "otpauth://totp/{label}?secret={SECRET}&period=30&digits=6&algorithm=SHA1"
                ),
                label,
                "",
                SECRET,
                "SHA1",
                30,
                6,
                None,
            )
        })
        .collect();
    vault.save_totps(&placeholders).expect("seed the vault");
    let saved = vault.find_totp(None);
    drop(vault);

    let key = || DatabaseKey::new().with_password(PASSWORD);
    let db = Database::open(&mut std::fs::File::open(file).unwrap(), key()).expect("reopen");
    for (label, url) in &entries {
        let id = *saved
            .iter()
            .find(|saved| saved.label() == *label)
            .expect("the entry was saved")
            .id();
        let node = db.search_node_by_uuid(id).expect("the entry's node");
        let mut node = node.borrow_mut();
        let entry = node.downcast_mut::<Entry>().unwrap();
        entry.set_raw_otp_value(Some(url));
        entry
            .set_additional_attribute("agent", Some("allow"))
            .unwrap();
    }
    db.save(&mut std::fs::File::create(file).unwrap(), key())
        .expect("save the entries");
}

fn register_vault(home: &Path, file: &str) {
    let registry = home.join(".passlane");
    std::fs::create_dir_all(&registry).unwrap();
    std::fs::write(
        registry.join("vaults.json"),
        serde_json::json!({"version": 1, "vaults": [{"name": VAULT, "path": file}]}).to_string(),
    )
    .unwrap();
    std::fs::write(registry.join(".active_vault"), VAULT).unwrap();
}

/// The codes a 6-digit, 30-second, SHA1 entry of [`SECRET`] gives now:
/// the current one and the next, since the command under test may run in
/// the window after this was computed.
fn six_digit_codes_now() -> [String; 2] {
    let code = Totp::new(
        None,
        &format!("otpauth://totp/x?secret={SECRET}&period=30&digits=6&algorithm=SHA1"),
        "x",
        "",
        SECRET,
        "SHA1",
        30,
        6,
        None,
    )
    .get_code()
    .unwrap();
    [code.value, code.next_value]
}

#[test]
fn show_once_gives_a_six_digit_code_for_a_url_without_the_optional_parameters() {
    let fixture = Fixture::start();
    for label in ["NoDigits", "NoPeriod", "NoAlgorithm", "Bare"] {
        let expected = six_digit_codes_now();
        let output = fixture.passlane(&["show", "-o", label, "--once"]);
        let code = String::from_utf8(output.stdout).unwrap();
        let code = code.trim();
        assert_eq!(code.len(), 6, "{label}: {code:?}");
        assert!(
            code.chars().all(|c| c.is_ascii_digit()),
            "{label}: {code:?}"
        );
        assert!(
            expected.iter().any(|expected| expected == code),
            "{label}: {code} is neither of {expected:?}"
        );
    }

    // A URL that names its digits keeps them.
    let output = fixture.passlane(&["show", "-o", "Eight", "--once"]);
    let code = String::from_utf8(output.stdout).unwrap();
    assert_eq!(code.trim().len(), 8, "{code:?}");
}

#[test]
fn list_and_export_read_the_defaults_and_leave_the_vault_as_it_was() {
    let fixture = Fixture::start();
    let before = fixture.stored_otp_values();
    assert_eq!(before.len(), 5);

    let expected = six_digit_codes_now();
    let output = fixture.passlane(&["list", "-o", "--code", "--json"]);
    let listed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("list --json prints JSON");
    let codes = listed["entries"].as_array().expect("the entries");
    assert_eq!(codes.len(), 5, "{listed}");
    for entry in codes {
        let label = entry["label"].as_str().expect("a label");
        let code = entry["code"].as_str().expect("a code");
        if label.starts_with("Eight") {
            assert_eq!(code.len(), 8, "{entry}");
            assert!(code.ends_with(expected[0].as_str()) || code.ends_with(expected[1].as_str()));
            continue;
        }
        assert!(
            expected.iter().any(|expected| expected == code),
            "{label}: {code} is neither of {expected:?}"
        );
        assert!((1..=30).contains(&entry["valid_for_seconds"].as_u64().unwrap()));
    }

    // The entry itself is listed with the parameters its codes have.
    let output = fixture.passlane(&["list", "-o", "--json"]);
    let listed: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("list --json prints JSON");
    let entries = listed["entries"].as_array().expect("the entries");
    assert_eq!(entries.len(), 5, "{listed}");
    for entry in entries {
        let eight = entry["label"]
            .as_str()
            .expect("a label")
            .starts_with("Eight");
        assert_eq!(entry["digits"], if eight { 8 } else { 6 }, "{entry}");
        assert_eq!(entry["period"], 30, "{entry}");
        assert_eq!(entry["algorithm"], "SHA1", "{entry}");
    }

    // The export names the digits each entry's codes really have.
    let csv = fixture.file("export.csv");
    fixture.passlane(&["export", "-o", &csv]);
    let exported = std::fs::read_to_string(&csv).unwrap();
    let header: Vec<&str> = exported.lines().next().unwrap().split(',').collect();
    let column = |name: &str| header.iter().position(|h| *h == name).expect("the column");
    let (label_at, digits_at) = (column("label"), column("digits"));
    let mut rows = 0;
    for line in exported.lines().skip(1) {
        let cells: Vec<&str> = line.split(',').collect();
        let digits = if cells[label_at].starts_with("Eight") {
            "8"
        } else {
            "6"
        };
        assert_eq!(cells[digits_at], digits, "{line}");
        rows += 1;
    }
    assert_eq!(rows, 5, "{exported}");

    // Reads do not rewrite what the other client stored.
    assert_eq!(fixture.stored_otp_values(), before);
}
