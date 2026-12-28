//! The REPL's `import otp <file>` and `export otp <file>` (passlane#175),
//! run with the compiled `passlane` binary against real vault files: lines
//! on the REPL's standard input, the vault opened through a session-agent
//! session, and the result read back from the vault file and the exported
//! CSV.
//!
//! Everything lives in a scratch `HOME`. Standard input is a pipe, so the
//! export runs as it does for an agent: entries whose `agent` attribute is
//! not `allow` are left out, with no question asked. The question an owner
//! gets at a terminal is covered by the `passlane-cli-verify` skill.

// The daemon and its Unix domain sockets are Unix-only.
#![cfg(unix)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use keepass_ng::DatabaseKey;
use keepass_ng::db::{Database, Entry};
use passlane_agent::client::AgentClient;
use passlane_agent::protocol::{GrantSpec, SecretString};
use passlane_agent::server::{AgentConfig, AgentServer, ServerHandle};
use passlane_approval::message::Scope;
use passlane_core::vault::entities::{AgentPolicy, Totp};
use passlane_core::vault::keepass_vault::KeepassVault;
use passlane_core::vault::vault_trait::TotpVault;

const PASSWORD: &str = "repl175-master-password";

const SECRET_ALLOW: &str = "JBSWY3DPEHPK3PXP";
const SECRET_ASK: &str = "GEZDGNBVGY3TQOJQ";
const SECRET_NEVER: &str = "MFRGGZDFMZTWQ2LK";

/// A scratch `HOME` with a vault registry, and a session agent served from
/// this process that holds the vaults' master passwords.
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
        Self {
            home: tempfile::tempdir().unwrap(),
            foreign_tmp: tempfile::tempdir().unwrap(),
            _agent_dir: agent_dir,
            socket,
            handle,
            server: Some(served),
        }
    }

    fn vault_path(&self, name: &str) -> String {
        self.home
            .path()
            .join(format!("{name}.kdbx"))
            .to_str()
            .unwrap()
            .to_string()
    }

    /// A file in the scratch home, as the path the REPL is given.
    fn file(&self, name: &str) -> String {
        self.home.path().join(name).to_str().unwrap().to_string()
    }

    fn write_file(&self, name: &str, content: &str) -> String {
        let path = self.file(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    /// Create a vault holding `entries`, register it (the first one
    /// becomes the active vault) and open an unlock session for it on the
    /// agent.
    fn add_vault(&self, name: &str, entries: &[(Totp, AgentPolicy)]) {
        let file = self.vault_path(name);
        write_vault(&file, entries);
        register_vault(self.home.path(), name, &file);
        self.open_session(name);
    }

    /// A vault no session holds the password of: without a terminal it
    /// cannot be opened, and a command that tries says so.
    fn add_locked_vault(&self, name: &str) {
        let file = self.vault_path(name);
        write_vault(&file, &[]);
        register_vault(self.home.path(), name, &file);
    }

    fn open_session(&self, name: &str) {
        AgentClient::connect(&self.socket)
            .expect("the agent is running")
            .create_session(
                name,
                GrantSpec::Unlock {
                    master_password: SecretString::new(PASSWORD),
                    challenge_response: None,
                },
                Scope::Timed { seconds: 600 },
            )
            .expect("create the unlock session");
    }

    /// The TOTP entries of a vault, read from its file.
    fn totps(&self, name: &str) -> Vec<Totp> {
        let mut totps = KeepassVault::open(PASSWORD, &self.vault_path(name), None, None)
            .expect("open the vault")
            .find_totp(None);
        totps.sort_by(|a, b| a.label().cmp(b.label()));
        totps
    }

    /// Start the REPL, type `lines` and then `quit`, and return what it
    /// printed. Standard input is a pipe: the REPL reads it line by line.
    fn repl(&self, lines: &[String]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_passlane"))
            .env("HOME", self.home.path())
            .env("PASSLANE_APPROVAL_IDENTITY_STORE", "file")
            .env("PASSLANE_APPROVAL_LOG", self.file("approvals.log"))
            .env("TMPDIR", self.foreign_tmp.path())
            .env("PASSLANE_AGENT_SOCK", &self.socket)
            .env_remove("PASSLANE_VAULT")
            .env_remove("XDG_RUNTIME_DIR")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn passlane");
        let mut input = lines.join("\n");
        input.push_str("\nquit\n");
        // Dropping the handle closes the pipe: a REPL that missed `quit`
        // ends at the end of the input instead of waiting.
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .expect("type into the REPL");

        // The output is a few lines, far less than a pipe holds, so the
        // REPL never blocks on writing while this waits.
        let deadline = Instant::now() + Duration::from_secs(120);
        let status = loop {
            if let Some(status) = child.try_wait().expect("wait for passlane") {
                break status;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the REPL did not finish within 120s: {input}");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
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
        assert!(
            !stderr_of(&output).contains("panicked"),
            "the REPL panicked:\n{}",
            stderr_of(&output)
        );
        assert!(
            output.status.success(),
            "the REPL ended with {}:\n{}",
            output.status,
            stderr_of(&output)
        );
        output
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

fn stdout_of(output: &Output) -> &str {
    std::str::from_utf8(&output.stdout).expect("utf-8 stdout")
}

fn stderr_of(output: &Output) -> &str {
    std::str::from_utf8(&output.stderr).expect("utf-8 stderr")
}

fn totp(label: &str, issuer: &str, secret: &str) -> Totp {
    Totp::new(
        None,
        // Every parameter is named, as in the URLs passlane writes.
        &format!(
            "otpauth://totp/{label}?secret={secret}&period=30&digits=6&issuer={issuer}&algorithm=SHA1"
        ),
        label,
        issuer,
        secret,
        "SHA1",
        30,
        6,
        None,
    )
}

/// Create a vault file holding `entries`, each with the `agent` attribute
/// its policy names. Passlane itself has no command that sets the attribute
/// of a TOTP entry (it is set in another KeePass client), so it is written
/// with keepass-ng, as that client would.
fn write_vault(file: &str, entries: &[(Totp, AgentPolicy)]) {
    let mut vault = KeepassVault::new(file, PASSWORD, None, None).expect("create the vault");
    if entries.is_empty() {
        return;
    }
    let totps: Vec<Totp> = entries.iter().map(|(totp, _)| totp.clone()).collect();
    vault.save_totps(&totps).expect("seed the vault");
    let saved = vault.find_totp(None);
    drop(vault);

    let key = || DatabaseKey::new().with_password(PASSWORD);
    let db = Database::open(&mut std::fs::File::open(file).unwrap(), key()).expect("reopen");
    for (totp, policy) in entries {
        let id = *saved
            .iter()
            .find(|saved| saved.label() == totp.label())
            .expect("the entry was saved")
            .id();
        let node = db.search_node_by_uuid(id).expect("the entry's node");
        node.borrow_mut()
            .downcast_mut::<Entry>()
            .unwrap()
            .set_additional_attribute("agent", Some(policy.as_str()))
            .unwrap();
    }
    db.save(&mut std::fs::File::create(file).unwrap(), key())
        .expect("save the attributes");
}

/// Add a vault to the registry of the scratch home; the first one becomes
/// the active vault.
fn register_vault(home: &Path, name: &str, file: &str) {
    let registry = home.join(".passlane");
    std::fs::create_dir_all(&registry).unwrap();
    let registry_file = registry.join("vaults.json");
    let mut vaults: Vec<serde_json::Value> = match std::fs::read_to_string(&registry_file) {
        Ok(text) => serde_json::from_str::<serde_json::Value>(&text).unwrap()["vaults"]
            .as_array()
            .expect("a registry has a vaults array")
            .clone(),
        Err(_) => Vec::new(),
    };
    vaults.push(serde_json::json!({"name": name, "path": file}));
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

/// One entry of each agent policy.
fn entries_of_each_policy() -> Vec<(Totp, AgentPolicy)> {
    vec![
        (
            totp("Allowed:alice", "Allowed", SECRET_ALLOW).with_website(Some("allowed.example")),
            AgentPolicy::Allow,
        ),
        (totp("Asked:bob", "Asked", SECRET_ASK), AgentPolicy::Ask),
        (
            totp("Refused:carol", "Refused", SECRET_NEVER),
            AgentPolicy::Never,
        ),
    ]
}

#[test]
fn import_otp_reads_a_file_with_every_column() {
    let fixture = Fixture::start();
    fixture.add_vault("main", &[]);
    // The secret as an authenticator app shows it: groups, lower case.
    let file = fixture.write_file(
        "codes.csv",
        "label,issuer,secret,algorithm,period,digits,website\n\
         GitHub:alice,GitHub,jbsw y3dp ehpk 3pxp,SHA256,60,8,github.com\n\
         Shop:bob,Shop,GEZDGNBVGY3TQOJQ,SHA1,30,6,\n",
    );

    let output = fixture.repl(&[format!("import otp {file}")]);

    assert!(
        stdout_of(&output).contains("Imported 2 entries"),
        "stdout: {}\nstderr: {}",
        stdout_of(&output),
        stderr_of(&output)
    );
    let totps = fixture.totps("main");
    assert_eq!(totps.len(), 2);
    let github = &totps[0];
    assert_eq!(github.label(), "GitHub:alice");
    assert_eq!(github.issuer(), "GitHub");
    assert_eq!(github.secret(), "JBSWY3DPEHPK3PXP");
    assert_eq!(github.algorithm(), "SHA256");
    assert_eq!(github.period(), 60);
    assert_eq!(github.digits(), 8);
    assert_eq!(github.stored_website(), Some("github.com"));
    assert_eq!(github.get_code().expect("a code").value.len(), 8);
    assert_eq!(totps[1].label(), "Shop:bob");
    assert_eq!(totps[1].stored_website(), None);
}

#[test]
fn import_otp_reads_a_file_with_label_and_secret_only() {
    let fixture = Fixture::start();
    fixture.add_vault("main", &[]);
    let file = fixture.write_file("minimal.csv", "label,secret\nMail,JBSWY3DPEHPK3PXP\n");

    // The type's other name and another case, as the parser accepts them.
    let output = fixture.repl(&[format!("IMPORT totp {file}")]);

    assert!(
        stdout_of(&output).contains("Imported 1 entries"),
        "stdout: {}\nstderr: {}",
        stdout_of(&output),
        stderr_of(&output)
    );
    let totps = fixture.totps("main");
    assert_eq!(totps.len(), 1);
    assert_eq!(totps[0].label(), "Mail");
    assert_eq!(totps[0].issuer(), "");
    assert_eq!(totps[0].algorithm(), "SHA1");
    assert_eq!(totps[0].period(), 30);
    assert_eq!(totps[0].digits(), 6);
    assert_eq!(totps[0].get_code().expect("a code").value.len(), 6);
}

#[test]
fn import_otp_of_a_bad_file_imports_nothing_and_the_repl_goes_on() {
    let fixture = Fixture::start();
    fixture.add_vault("main", &[]);
    // Row 2 is good, row 3 is not: the file is imported whole or not at all.
    let bad = fixture.write_file(
        "bad.csv",
        "label,secret,algorithm\nGood,JBSWY3DPEHPK3PXP,SHA1\nBroken,JBSWY3DPEHPK3PXP,MD5\n",
    );
    let not_csv = fixture.write_file("credentials.csv", "username,password,title\na,b,c\n");
    let missing = fixture.file("no-such-file.csv");
    let good = fixture.write_file("good.csv", "label,secret\nMail,JBSWY3DPEHPK3PXP\n");

    let output = fixture.repl(&[
        format!("import otp {bad}"),
        format!("import otp {not_csv}"),
        format!("import otp {missing}"),
        // The command after the failures runs.
        format!("import otp {good}"),
    ]);

    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("row 3 (label 'Broken'): the algorithm 'MD5' is not one of"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("row 2: "), "stderr: {stderr}");
    assert!(
        stderr.contains(&format!("Could not read '{missing}': ")),
        "stderr: {stderr}"
    );
    assert_eq!(stdout_of(&output).matches("Imported").count(), 1);
    assert!(stdout_of(&output).contains("Imported 1 entries"));
    let totps = fixture.totps("main");
    assert_eq!(totps.len(), 1, "only the good file's entry is in the vault");
    assert_eq!(totps[0].label(), "Mail");
}

#[test]
fn a_file_that_cannot_be_imported_is_refused_before_the_vault_is_opened() {
    let fixture = Fixture::start();
    fixture.add_locked_vault("main");
    let bad = fixture.write_file("bad.csv", "label,secret\nBroken,\n");
    let missing = fixture.file("no-such-file.csv");
    let good = fixture.write_file("good.csv", "label,secret\nMail,JBSWY3DPEHPK3PXP\n");

    let output = fixture.repl(&[
        format!("import otp {bad}"),
        format!("import otp {missing}"),
        format!("import {missing}"),
    ]);

    // Nobody was asked to open the vault for a file with nothing to save.
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("row 2 (label 'Broken'): the secret is empty"),
        "stderr: {stderr}"
    );
    assert_eq!(
        stderr
            .matches(&format!("Could not read '{missing}': "))
            .count(),
        2,
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("locked"), "stderr: {stderr}");

    // A file that can be imported does need the vault.
    let output = fixture.repl(&[format!("import otp {good}")]);
    assert!(
        stderr_of(&output).contains("locked"),
        "stderr: {}",
        stderr_of(&output)
    );
    assert!(!stdout_of(&output).contains("Imported"));
}

#[test]
fn a_file_is_named_as_in_a_shell() {
    let fixture = Fixture::start();
    fixture.add_vault("main", &[]);
    let csv = |label: &str| format!("label,secret\n{label},JBSWY3DPEHPK3PXP\n");
    // `~` is the scratch home here.
    fixture.write_file("tilde.csv", &csv("Tilde"));
    std::fs::create_dir(fixture.file("my codes")).unwrap();
    let quoted = fixture.write_file("my codes/quoted.csv", &csv("Quoted"));
    let escaped = fixture.write_file("my codes/escaped.csv", &csv("Escaped"));
    let bare = fixture.write_file("my codes/bare.csv", &csv("Bare"));
    fixture.add_vault(
        "policies",
        &[(
            totp("Allowed:alice", "Allowed", SECRET_ALLOW),
            AgentPolicy::Allow,
        )],
    );

    let output = fixture.repl(&[
        "import otp ~/tilde.csv".to_string(),
        format!("import otp \"{quoted}\""),
        format!("import otp {}", escaped.replace(' ', "\\ ")),
        format!("import otp {bare}"),
        "vault use policies".to_string(),
        "export otp '~/my codes/out.csv'".to_string(),
    ]);

    let stdout = stdout_of(&output);
    assert_eq!(
        stdout.matches("Imported 1 entries").count(),
        4,
        "stdout: {stdout}\nstderr: {}",
        stderr_of(&output)
    );
    let labels: Vec<String> = fixture
        .totps("main")
        .iter()
        .map(|totp| totp.label().to_string())
        .collect();
    assert_eq!(labels, ["Bare", "Escaped", "Quoted", "Tilde"]);
    assert!(stdout.contains("Exported 1 entries"), "stdout: {stdout}");
    let exported = std::fs::read_to_string(fixture.file("my codes/out.csv")).unwrap();
    assert!(exported.contains("Allowed:alice"), "exported: {exported}");
    // The warning names the file that was written, not what was typed.
    assert!(
        stderr_of(&output).contains(&format!("'{}' contains", fixture.file("my codes/out.csv"))),
        "stderr: {}",
        stderr_of(&output)
    );
}

#[test]
fn export_otp_without_a_terminal_writes_only_the_entries_an_agent_may_read() {
    let fixture = Fixture::start();
    fixture.add_vault("main", &entries_of_each_policy());
    let file = fixture.file("exported.csv");
    // An earlier export in the same file: its secrets must not survive.
    std::fs::write(&file, format!("label,secret\nOld,{SECRET_NEVER}\n")).unwrap();

    let output = fixture.repl(&[format!("export otp {file}")]);

    assert!(
        stdout_of(&output).contains("Exported 1 entries"),
        "stdout: {}\nstderr: {}",
        stdout_of(&output),
        stderr_of(&output)
    );
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("Skipped 2 entries restricted by their agent policy."),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("contains your secrets in plaintext"),
        "stderr: {stderr}"
    );
    let exported = std::fs::read_to_string(&file).unwrap();
    assert_eq!(
        exported,
        format!(
            "label,issuer,secret,algorithm,period,digits,website\n\
             Allowed:alice,Allowed,{SECRET_ALLOW},SHA1,30,6,allowed.example\n"
        )
    );
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "an export is readable by its owner only"
        );
    }
    // The `ask` entry's refused read is on record; `never` has no ask flow.
    let log = std::fs::read_to_string(fixture.file("approvals.log")).unwrap();
    assert!(log.contains("Asked:bob"), "log: {log}");
    assert!(!log.contains("Refused:carol"), "log: {log}");
    assert!(!log.contains("Allowed:alice"), "log: {log}");
}

#[test]
fn an_export_is_imported_into_another_vault_of_the_same_session() {
    let fixture = Fixture::start();
    fixture.add_vault(
        "source",
        &[
            (
                totp("Allowed:alice", "Allowed", SECRET_ALLOW)
                    .with_website(Some("allowed.example")),
                AgentPolicy::Allow,
            ),
            (
                totp("Second:dave", "Second", SECRET_ASK),
                AgentPolicy::Allow,
            ),
        ],
    );
    fixture.add_vault("target", &[]);
    let file = fixture.file("moved.csv");

    let output = fixture.repl(&[
        format!("export otp {file}"),
        "vault use target".to_string(),
        format!("import otp {file}"),
        // What was imported is not readable by an agent until its owner
        // says so: the import does not carry the policy.
        format!("export totp {}", fixture.file("again.csv")),
    ]);

    let stdout = stdout_of(&output);
    assert!(stdout.contains("Exported 2 entries"), "stdout: {stdout}");
    assert!(stdout.contains("Imported 2 entries"), "stdout: {stdout}");
    assert!(stdout.contains("Exported 0 entries"), "stdout: {stdout}");
    let moved = fixture.totps("target");
    let original = fixture.totps("source");
    assert_eq!(moved.len(), 2);
    for (moved, original) in moved.iter().zip(&original) {
        assert_eq!(moved.label(), original.label());
        assert_eq!(moved.issuer(), original.issuer());
        assert_eq!(moved.secret(), original.secret());
        assert_eq!(moved.stored_website(), original.stored_website());
        assert_eq!(moved.agent_policy(), AgentPolicy::Never);
    }
    assert_eq!(
        std::fs::read_to_string(fixture.file("again.csv")).unwrap(),
        "",
        "an export of nothing leaves an empty file"
    );
}

#[test]
fn import_and_export_without_a_file_say_how_they_are_used() {
    let fixture = Fixture::start();
    fixture.add_vault("main", &[]);

    let output = fixture.repl(&[
        "import".to_string(),
        "import otp".to_string(),
        "export otp".to_string(),
    ]);

    let stderr = stderr_of(&output);
    assert_eq!(
        stderr
            .matches("Usage: import [otp] [--duplicates] <file>")
            .count(),
        2,
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains("Usage: export [type] <file>"),
        "stderr: {stderr}"
    );
    assert!(fixture.totps("main").is_empty());
}

#[test]
fn a_file_imported_twice_adds_its_entries_once() {
    let fixture = Fixture::start();
    fixture.add_vault("main", &[]);
    let codes = fixture.write_file(
        "codes.csv",
        "label,issuer,secret\nGitHub:alice,GitHub,JBSWY3DPEHPK3PXP\nShop:bob,Shop,GEZDGNBVGY3TQOJQ\n",
    );
    let more = fixture.write_file(
        "more.csv",
        "label,issuer,secret\nGitHub:alice,GitHub,JBSWY3DPEHPK3PXP\nMail:carol,Mail,MFRGGZDFMZTWQ2LK\n",
    );

    let output = fixture.repl(&[
        format!("import otp {codes}"),
        format!("import otp {codes}"),
        format!("import otp {more}"),
    ]);

    let stdout = stdout_of(&output);
    let stderr = stderr_of(&output);
    assert!(stdout.contains("Imported 2 entries\n"), "stdout: {stdout}");
    assert!(
        stdout.contains("Imported 0 entries, skipped 2 already in the vault"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("Imported 1 entries, skipped 1 already in the vault"),
        "stdout: {stdout}"
    );
    assert!(
        stderr.contains(
            "2 rows are already in the vault (same label and issuer) and were skipped. \
             Import them anyway with --duplicates."
        ),
        "stderr: {stderr}"
    );
    assert!(
        stderr.contains(
            "1 row is already in the vault (same label and issuer) and was skipped. \
             Import it anyway with --duplicates."
        ),
        "stderr: {stderr}"
    );
    let labels: Vec<String> = fixture
        .totps("main")
        .iter()
        .map(|totp| totp.label().to_string())
        .collect();
    assert_eq!(labels, ["GitHub:alice", "Mail:carol", "Shop:bob"]);

    // With the option the rows are imported whatever the vault holds.
    let output = fixture.repl(&[format!("import otp --duplicates {codes}")]);
    assert!(
        stdout_of(&output).contains("Imported 2 entries\n"),
        "stdout: {}",
        stdout_of(&output)
    );
    assert_eq!(fixture.totps("main").len(), 5);
}

#[test]
fn an_export_that_cannot_write_its_file_is_refused_before_the_vault_is_opened() {
    let fixture = Fixture::start();
    // No session holds this vault's password: opening it would fail with
    // "locked", so an export that says something else never tried.
    fixture.add_locked_vault("main");
    let missing = fixture.file("no-such-folder/out.csv");

    let output = fixture.repl(&[
        format!("export otp {missing}"),
        format!("export {missing}"),
        format!("export notes {missing}"),
        format!("export cards {missing}"),
    ]);

    let stderr = stderr_of(&output);
    assert_eq!(
        stderr
            .matches(&format!("Could not write '{missing}': "))
            .count(),
        4,
        "stderr: {stderr}"
    );
    assert!(!stderr.contains("locked"), "stderr: {stderr}");
    assert!(!Path::new(&fixture.file("no-such-folder")).exists());
}

#[test]
fn an_export_into_a_missing_folder_logs_no_approval_request() {
    let fixture = Fixture::start();
    fixture.add_vault("main", &entries_of_each_policy());
    let missing = fixture.file("no-such-folder/out.csv");
    let good = fixture.file("out.csv");

    let output = fixture.repl(&[format!("export otp {missing}")]);
    assert!(
        stderr_of(&output).contains(&format!("Could not write '{missing}': ")),
        "stderr: {}",
        stderr_of(&output)
    );
    assert!(
        !Path::new(&fixture.file("approvals.log")).exists(),
        "the ask entry was logged for an export that wrote nothing"
    );

    // The export that can write its file does log it, and the check left
    // no file in its way.
    let output = fixture.repl(&[format!("export otp {good}")]);
    assert!(
        stdout_of(&output).contains("Exported 1 entries"),
        "stdout: {}",
        stdout_of(&output)
    );
    let log = std::fs::read_to_string(fixture.file("approvals.log")).unwrap();
    assert!(log.contains("Asked:bob"), "log: {log}");
}

/// Manual verification aid for the `passlane-cli-verify` skill: writes
/// `otp-policies.kdbx` (master password `repl175-master-password`) with
/// one TOTP entry of each agent policy into `PASSLANE_VERIFY_VAULT_DIR`,
/// for the run that drives the REPL at a terminal.
///
/// Ignored by default: `cargo test --test repl_otp -- --ignored
/// verification_fixture`.
#[test]
#[ignore = "manual verification aid; needs PASSLANE_VERIFY_VAULT_DIR to say where to write"]
fn verification_fixture() {
    match std::env::var_os("PASSLANE_VERIFY_VAULT_DIR") {
        Some(dir) => {
            let path = Path::new(&dir).join("otp-policies.kdbx");
            write_vault(path.to_str().unwrap(), &entries_of_each_policy());
            eprintln!("wrote {}", path.display());
        }
        None => eprintln!("nothing to do: set PASSLANE_VERIFY_VAULT_DIR"),
    }
}
