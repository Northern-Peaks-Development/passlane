//! How this computer presents itself to a paired phone: the name it
//! declares and the short form of its own key id.
//!
//! The name is `<user> on <host>`, so that two computers of one person
//! can be told apart in the app's list of paired computers. The host is
//! the computer's name where the system has one (macOS), else the host
//! name without its domain. `--name` of the commands that pair, or
//! [`NAME_ENV`], sets the whole name instead.
//!
//! The name travels in fields the protocol already has: the device name
//! of a pairing request and the requester of an approval request. A
//! phone keeps the name it stored when it was paired, so a computer that
//! is already paired is renamed in the app, not from here.

use std::sync::OnceLock;

use passlane_approval::keys::{IdentityKeys, kid};

/// Sets the name this computer declares, for every command of a shell.
pub const NAME_ENV: &str = "PASSLANE_COMPUTER_NAME";

/// The longest name that is declared. A name rides in the pairing QR
/// code and is shown on one line of the phone's list.
const MAX_NAME_CHARS: usize = 64;

/// How many characters of a key id are shown: the form the Passlane app
/// lists its paired computers with.
const SHORT_KEY_ID_CHARS: usize = 8;

/// Whether a character cannot be part of a name, which is one line: a
/// control character, or one of the two separators Unicode has for
/// lines and paragraphs (they are not control characters).
fn breaks_the_line(c: char) -> bool {
    c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')
}

/// A name a person chose for this computer (`--name`), trimmed — or why
/// it cannot be one.
pub fn valid_name(name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() {
        return Err("the name cannot be empty".into());
    }
    if name.chars().any(breaks_the_line) {
        return Err("the name cannot contain line breaks or other control characters".into());
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(format!(
            "the name cannot be longer than {MAX_NAME_CHARS} characters"
        ));
    }
    Ok(name.to_string())
}

/// A name nobody typed here (the environment's, the system's) as one
/// line of at most [`MAX_NAME_CHARS`] characters; `None` when nothing is
/// left of it.
fn tidy(text: &str) -> Option<String> {
    let printable: String = text.chars().filter(|c| !breaks_the_line(*c)).collect();
    let short: String = printable.trim().chars().take(MAX_NAME_CHARS).collect();
    let short = short.trim_end();
    (!short.is_empty()).then(|| short.to_string())
}

/// A host name without its domain: `mbp.example.com` is `mbp`, and so is
/// `mbp.local`. `localhost` names no computer.
fn short_host(host: &str) -> Option<String> {
    let first = host.trim().split('.').next().unwrap_or_default();
    (!first.is_empty() && !first.eq_ignore_ascii_case("localhost")).then(|| first.to_string())
}

/// What the system knows of this computer and its user.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SystemNames {
    /// The user the process runs as.
    user: Option<String>,
    /// The name the computer was given (macOS: Settings › General ›
    /// About › Name).
    computer: Option<String>,
    /// The host name, with or without a domain.
    host: Option<String>,
}

impl SystemNames {
    fn read() -> Self {
        let var = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        Self {
            user: var("USER").or_else(|| var("USERNAME")),
            computer: computer_name(),
            host: host_name(),
        }
    }

    /// `<user> on <host>`; the user alone on a system that names no
    /// host, the host alone when the user is not known.
    fn declared(&self) -> String {
        let user = self.user.as_deref().and_then(tidy);
        let host = self
            .computer
            .as_deref()
            .and_then(tidy)
            .or_else(|| self.host.as_deref().and_then(short_host));
        let name = match (user, host) {
            (Some(user), Some(host)) => format!("{user} on {host}"),
            (Some(only), None) | (None, Some(only)) => only,
            (None, None) => "unknown".to_string(),
        };
        tidy(&name).unwrap_or(name)
    }
}

/// The name the computer was given, where the system keeps one apart
/// from the host name.
#[cfg(target_os = "macos")]
fn computer_name() -> Option<String> {
    let output = std::process::Command::new("/usr/sbin/scutil")
        .args(["--get", "ComputerName"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .filter(|name| !name.is_empty())
}

#[cfg(not(target_os = "macos"))]
fn computer_name() -> Option<String> {
    None
}

#[cfg(unix)]
fn host_name() -> Option<String> {
    let mut buffer = [0u8; 256];
    // SAFETY: the buffer is valid for its length, and the name is read
    // only up to the first NUL inside it.
    let status = unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) };
    if status != 0 {
        return None;
    }
    let len = buffer.iter().position(|b| *b == 0).unwrap_or(buffer.len());
    let name = String::from_utf8_lossy(&buffer[..len]).trim().to_string();
    (!name.is_empty()).then_some(name)
}

#[cfg(not(unix))]
fn host_name() -> Option<String> {
    std::env::var("COMPUTERNAME")
        .ok()
        .filter(|name| !name.trim().is_empty())
}

/// The name to declare: the option, else the environment variable, else
/// what the system says. An empty option or variable counts as not set.
fn resolve(
    option: Option<&str>,
    env: Option<&str>,
    system: impl FnOnce() -> SystemNames,
) -> String {
    option
        .and_then(tidy)
        .or_else(|| env.and_then(tidy))
        .unwrap_or_else(|| system().declared())
}

static OPTION: OnceLock<Option<String>> = OnceLock::new();
static NAME: OnceLock<String> = OnceLock::new();

/// Record the running command's `--name`. Called once, by `main`, before
/// any action runs; a later call changes nothing.
pub fn install(option: Option<String>) {
    let _ = OPTION.set(option);
}

/// The name this computer declares to a phone: in a pairing, and as the
/// requester of an approval. Worked out once per process.
pub fn name() -> String {
    NAME.get_or_init(|| {
        let option = OPTION.get().cloned().flatten();
        let env = std::env::var(NAME_ENV).ok();
        resolve(option.as_deref(), env.as_deref(), SystemNames::read)
    })
    .clone()
}

/// The short form of a key id: its first eight characters, as the
/// Passlane app shows them for each paired computer.
pub fn short_key_id(key_id: &str) -> &str {
    key_id
        .char_indices()
        .nth(SHORT_KEY_ID_CHARS)
        .map_or(key_id, |(end, _)| &key_id[..end])
}

/// The short key id of this computer's own identity — what the app
/// lists this computer with.
pub fn key_id_of(identity: &IdentityKeys) -> String {
    short_key_id(&kid(b"enc", &identity.encryption_public())).to_string()
}

/// The line that names this computer as a phone sees it.
pub fn this_computer_line(name: &str, key_id: &str) -> String {
    format!("This computer: {name} (key id {key_id})")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn system(user: Option<&str>, computer: Option<&str>, host: Option<&str>) -> SystemNames {
        SystemNames {
            user: user.map(str::to_string),
            computer: computer.map(str::to_string),
            host: host.map(str::to_string),
        }
    }

    #[test]
    fn the_name_is_the_user_and_the_computer_s_name() {
        let names = system(
            Some("ada"),
            Some("Ada’s MacBook Pro"),
            Some("adas-mbp.local"),
        );
        assert_eq!(names.declared(), "ada on Ada’s MacBook Pro");
    }

    #[test]
    fn without_a_computer_name_the_host_name_loses_its_domain() {
        for (host, expected) in [
            ("build-7.corp.example.com", "ada on build-7"),
            ("adas-mbp.local", "ada on adas-mbp"),
            ("workstation", "ada on workstation"),
        ] {
            assert_eq!(system(Some("ada"), None, Some(host)).declared(), expected);
        }
    }

    #[test]
    fn without_a_host_name_the_name_is_the_user_alone() {
        assert_eq!(system(Some("ada"), None, None).declared(), "ada");
        // Neither an empty name nor `localhost` names a computer.
        for host in ["", "  ", "localhost", "localhost.localdomain", ".local"] {
            assert_eq!(
                system(Some("ada"), None, Some(host)).declared(),
                "ada",
                "{host:?}"
            );
        }
        assert_eq!(system(Some("ada"), Some(" "), None).declared(), "ada");
    }

    #[test]
    fn without_a_user_the_name_is_the_host_and_without_both_it_is_unknown() {
        assert_eq!(system(None, None, Some("mbp.local")).declared(), "mbp");
        assert_eq!(system(Some(""), None, Some("mbp")).declared(), "mbp");
        assert_eq!(system(None, None, None).declared(), "unknown");
    }

    #[test]
    fn a_system_name_is_declared_as_one_line_of_limited_length() {
        let names = system(Some("ada"), Some("Mac\nBook\u{7}"), None);
        assert_eq!(names.declared(), "ada on MacBook");
        let long = system(Some("ada"), Some(&"x".repeat(200)), None).declared();
        assert_eq!(long.chars().count(), MAX_NAME_CHARS);
        assert!(long.starts_with("ada on xxx"));
    }

    #[test]
    fn the_option_comes_before_the_variable_and_both_before_the_system() {
        let names = || system(Some("ada"), None, Some("mbp"));
        assert_eq!(
            resolve(Some("Study iMac"), Some("env"), names),
            "Study iMac"
        );
        assert_eq!(resolve(None, Some("Work laptop"), names), "Work laptop");
        assert_eq!(resolve(None, None, names), "ada on mbp");
    }

    #[test]
    fn an_empty_option_or_variable_counts_as_not_set() {
        let names = || system(Some("ada"), None, Some("mbp"));
        assert_eq!(
            resolve(Some("  "), Some("Work laptop"), names),
            "Work laptop"
        );
        assert_eq!(resolve(None, Some(""), names), "ada on mbp");
        assert_eq!(resolve(None, Some(" \n"), names), "ada on mbp");
    }

    #[test]
    fn a_given_name_replaces_the_whole_name_and_the_system_is_not_asked() {
        let name = resolve(Some("Study iMac"), None, || {
            panic!("the system is not read when a name was given")
        });
        assert_eq!(name, "Study iMac");
    }

    #[test]
    fn a_name_from_the_variable_is_made_one_line() {
        let names = SystemNames::default;
        assert_eq!(resolve(None, Some(" Work\tlaptop\n"), names), "Worklaptop");
        assert_eq!(
            resolve(None, Some("Work\u{2028}laptop\u{2029}"), names),
            "Worklaptop"
        );
        let long = resolve(None, Some(&"y".repeat(100)), names);
        assert_eq!(long.chars().count(), MAX_NAME_CHARS);
    }

    #[test]
    fn a_chosen_name_is_trimmed_and_must_fit_one_short_line() {
        assert_eq!(valid_name("  Study iMac ").unwrap(), "Study iMac");
        assert!(valid_name("   ").unwrap_err().contains("empty"));
        assert!(valid_name("a\nb").unwrap_err().contains("control"));
        // Unicode's own line and paragraph separators break a line too.
        for separator in ['\u{2028}', '\u{2029}'] {
            let name = format!("Study{separator}iMac");
            assert!(valid_name(&name).unwrap_err().contains("line breaks"));
        }
        assert!(valid_name(&"n".repeat(MAX_NAME_CHARS)).is_ok());
        assert!(
            valid_name(&"n".repeat(MAX_NAME_CHARS + 1))
                .unwrap_err()
                .contains("64 characters")
        );
        // Characters are counted, not bytes.
        assert!(valid_name(&"ä".repeat(MAX_NAME_CHARS)).is_ok());
    }

    #[test]
    fn this_process_has_a_name() {
        assert!(!name().is_empty());
        assert_eq!(name(), name());
    }

    #[test]
    fn the_short_key_id_is_the_first_eight_characters() {
        assert_eq!(short_key_id("0a1b2c3d4e5f6071"), "0a1b2c3d");
        assert_eq!(short_key_id("0a1b"), "0a1b");
        assert_eq!(short_key_id(""), "");
    }

    /// The app prints, for a paired computer, the first eight characters
    /// of the key id of the encryption key it pinned. This computer
    /// prints the same characters for its own identity.
    #[test]
    fn this_computer_s_key_id_is_the_one_a_phone_derives_from_its_pin() {
        use passlane_approval::encoding::hex_encode;
        use passlane_approval::keys::PeerPin;
        let identity = IdentityKeys::generate(&mut rand::rngs::OsRng).unwrap();
        let pinned_by_the_phone = PeerPin {
            label: "ada on mbp".into(),
            enc_pub: hex_encode(&identity.encryption_public()),
            sig_pub: hex_encode(&identity.verifying_key().to_sec1_bytes()),
            paired_at: 0,
            webauthn: None,
        };
        let full = pinned_by_the_phone.enc_kid().unwrap();
        assert_eq!(full.len(), 16);
        assert_eq!(key_id_of(&identity), full[..8]);
    }

    #[test]
    fn the_line_names_the_computer_and_its_key_id() {
        assert_eq!(
            this_computer_line("ada on mbp", "0a1b2c3d"),
            "This computer: ada on mbp (key id 0a1b2c3d)"
        );
    }
}
