//! A vault's key derivation settings (passlane#226): `passlane vault kdf`
//! shows them, `--upgrade` changes them, `vault info` has them on one
//! line, and an unlock at a terminal says when they are below the default.

use std::fs;
use std::io::{ErrorKind, IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use clap::ArgMatches;
use log::debug;

use crate::actions::vault::command_for;
use crate::actions::{ChallengeKey, at_a_terminal, unlock_keepass};
use crate::store;
use crate::vault_registry::{self, VaultConfig};
use passlane_core::vault::entities::Error;
use passlane_core::vault::kdf_params::{
    Argon2idSettings, KdfParams, NEW_VAULT_KDF, is_kdbx4, read_kdf_params,
};
use passlane_core::vault::keepass_vault::{KeepassVault, NOT_KDBX4};

const MIB: u64 = 1024 * 1024;

/// What `vault kdf --upgrade` was asked to set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KdfUpgrade {
    settings: Argon2idSettings,
    /// Whether any value was given: without one, settings that are not
    /// below the default are left as they are.
    given: bool,
}

impl KdfUpgrade {
    /// The settings of `--upgrade` with `--memory`, `--passes` and
    /// `--lanes`; a value that is not given is the default's. `None`
    /// without `--upgrade`.
    pub(crate) fn from_args(matches: &ArgMatches) -> Option<KdfUpgrade> {
        if !matches.get_flag("upgrade") {
            return None;
        }
        let memory = matches.get_one::<u64>("memory").copied();
        let passes = matches.get_one::<u64>("passes").copied();
        let lanes = matches.get_one::<u32>("lanes").copied();
        Some(KdfUpgrade {
            settings: Argon2idSettings {
                memory_bytes: memory
                    .map_or(NEW_VAULT_KDF.memory_bytes, |mib| mib.saturating_mul(MIB)),
                passes: passes.unwrap_or(NEW_VAULT_KDF.passes),
                lanes: lanes.unwrap_or(NEW_VAULT_KDF.lanes),
            },
            given: memory.is_some() || passes.is_some() || lanes.is_some(),
        })
    }
}

/// What a vault file's header says about its key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileKdf {
    params: KdfParams,
    /// Whether the file is in the format whose settings can be changed.
    kdbx4: bool,
}

impl FileKdf {
    fn can_be_upgraded(&self) -> bool {
        self.kdbx4 && self.params.is_below_default()
    }
}

/// How much of a vault file is read for its header, which is a few hundred
/// bytes: the attachments behind it are not worth reading.
const HEADER_READ: u64 = 64 * 1024;

/// The settings in the header of the vault file at `path`, which takes no
/// password and no second factor.
fn read_file_kdf(path: &str) -> Result<FileKdf, Error> {
    let unreadable =
        |e: std::io::Error| Error::new(&format!("The vault file {path} cannot be read: {e}."));
    let mut file = fs::File::open(path).map_err(unreadable)?;
    let mut bytes = Vec::new();
    (&mut file)
        .take(HEADER_READ)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    let mut params = read_kdf_params(&bytes)?;
    // A header may hold custom data of any size before the settings.
    if params.is_none() && bytes.len() as u64 == HEADER_READ {
        file.read_to_end(&mut bytes).map_err(unreadable)?;
        params = read_kdf_params(&bytes)?;
    }
    let params = params.ok_or_else(|| {
        Error::new(&format!(
            "The file {path} has no key derivation settings that passlane can read. Is it a \
             KeePass vault?"
        ))
    })?;
    Ok(FileKdf {
        params,
        kdbx4: is_kdbx4(&bytes),
    })
}

/// The settings of the vault file at `path` for a line of `vault info`,
/// which shows the rest of the vault also when its file is not there.
pub(crate) fn describe_file(path: &str) -> String {
    match read_file_kdf(path) {
        Ok(kdf) => kdf.params.to_string(),
        Err(e) => format!("unknown ({})", e.message.trim_end_matches('.')),
    }
}

/// `passlane vault kdf [NAME]`, with `upgrade` for `--upgrade`.
pub(crate) fn run(name: Option<&str>, upgrade: Option<KdfUpgrade>) -> Result<String, Error> {
    // The unlock chain opens the current vault, so a vault named here
    // becomes that.
    let config = match name {
        Some(name) => vault_registry::init_current(Some(name))?,
        None => vault_registry::current()?,
    };
    match upgrade {
        None => show(&config, is_active(&config)),
        Some(upgrade) => upgrade_vault(&config, upgrade, &|| {
            Ok(unlock_keepass(ChallengeKey::Enrolled)?.vault)
        }),
    }
}

fn is_active(config: &VaultConfig) -> bool {
    vault_registry::get_active().as_deref() == Some(config.name.as_str())
}

fn show(config: &VaultConfig, active: bool) -> Result<String, Error> {
    let kdf = read_file_kdf(&config.path)?;
    let default = KdfParams::from(NEW_VAULT_KDF);
    let verdict = if kdf.can_be_upgraded() {
        format!(
            "The settings are below the default. '{}' raises them.",
            command_for(&config.name, active, "vault kdf --upgrade")
        )
    } else if !kdf.kdbx4 {
        NOT_KDBX4.to_string()
    } else if kdf.params == default {
        "The vault has the default settings.".to_string()
    } else {
        "The settings are not below the default.".to_string()
    };
    Ok(format!(
        "Vault:   {}\nCurrent: {}\nDefault: {default}\n{verdict}",
        config.name, kdf.params
    ))
}

/// Change the settings of the vault `config` names. Everything that can be
/// refused or needs no change is found out from the file's header, before
/// `open` asks for a password, a touch or an approval.
fn upgrade_vault(
    config: &VaultConfig,
    upgrade: KdfUpgrade,
    open: &dyn Fn() -> Result<KeepassVault, Error>,
) -> Result<String, Error> {
    upgrade.settings.check()?;
    let before = read_file_kdf(&config.path)?;
    if !before.kdbx4 {
        return Err(Error::new(NOT_KDBX4));
    }
    let target = KdfParams::from(upgrade.settings);
    if before.params == target {
        return Ok(format!(
            "Vault '{}' already has these key derivation settings ({target}). Nothing was changed.",
            config.name
        ));
    }
    if !upgrade.given && !before.params.is_below_default() {
        return Ok(format!(
            "The key derivation settings of vault '{}' ({}) are not below the default ({target}). \
             Nothing was changed. To set other values, add --memory, --passes or --lanes.",
            config.name, before.params
        ));
    }
    let mut vault = open()?;
    vault.update_kdf(upgrade.settings)?;
    Ok(format!(
        "Key derivation of vault '{}' changed.\nBefore: {}\nNow:    {target}",
        config.name, before.params
    ))
}

// --- The hint at an unlock ---

/// How long a vault's hint is not repeated.
const HINT_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// `~/.passlane/.kdf_hint.<name>`: an empty file whose modification time
/// is when the hint was last shown for the vault.
fn hint_mark_in(config_dir: &Path, vault_name: &str) -> PathBuf {
    config_dir.join(format!(".kdf_hint.{vault_name}"))
}

/// Say on stderr that the vault just opened has key derivation settings
/// below the default, and what raises them. At most once a day for each
/// vault, and only where a person reads it: with a terminal on stdin and
/// on stderr.
pub(crate) fn hint_after_unlock(vault: &KeepassVault) {
    let interactive = at_a_terminal() && std::io::stderr().is_terminal();
    // Checked first, so that most opens touch no other file.
    if !interactive || !vault.kdf_can_be_upgraded() {
        return;
    }
    let Ok(config) = vault_registry::current() else {
        return;
    };
    if hint_is_due(&hint_mark_in(&store::dir_path(), &config.name)) {
        eprintln!("{}", hint(&config.name, is_active(&config)));
    }
}

fn hint(name: &str, active: bool) -> String {
    format!(
        "Tip: the key derivation settings of vault '{name}' are below the current default. '{}' \
         raises them.",
        command_for(name, active, "vault kdf --upgrade")
    )
}

/// Whether the hint may be shown now; if so, that is recorded in `mark`.
/// Of commands that run at the same time one gets `true`. A mark that
/// cannot be written means no hint: it would come back at every command.
fn hint_is_due(mark: &Path) -> bool {
    claim_hint(mark).unwrap_or_else(|e| {
        debug!("Cannot use {}: {}", mark.display(), e);
        false
    })
}

fn claim_hint(mark: &Path) -> std::io::Result<bool> {
    // One command creates the file; its modification time is now.
    match fs::File::create_new(mark) {
        Ok(_) => return Ok(true),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let file = fs::File::options().write(true).open(mark)?;
    match file.try_lock() {
        Ok(()) => {}
        // Another command is claiming it right now.
        Err(fs::TryLockError::WouldBlock) => return Ok(false),
        Err(fs::TryLockError::Error(e)) => return Err(e),
    }
    // Read with the lock held. A mark from the future (the clock was set
    // back) is not a reason to stay silent until then.
    let age = SystemTime::now().duration_since(file.metadata()?.modified()?);
    if age.is_ok_and(|age| age < HINT_INTERVAL) {
        return Ok(false);
    }
    file.set_modified(SystemTime::now())?;
    Ok(true)
}

/// A removed vault leaves no mark behind.
pub(crate) fn forget_hint(vault_name: &str) {
    let _ = fs::remove_file(hint_mark_in(&store::dir_path(), vault_name));
}

/// A renamed vault keeps its mark: it is still the same vault that day.
pub(crate) fn rename_hint(old_name: &str, new_name: &str) {
    let dir = store::dir_path();
    let _ = fs::rename(hint_mark_in(&dir, old_name), hint_mark_in(&dir, new_name));
}

#[cfg(test)]
mod tests {
    use super::*;
    use passlane_core::challenge::ChallengeFactor;
    use std::cell::Cell;

    fn parsed(args: &[&str]) -> Result<Option<KdfUpgrade>, clap::Error> {
        let args = [&["passlane", "vault", "kdf"], args].concat();
        let matches = crate::cli().try_get_matches_from(args)?;
        let (_, vault) = matches.subcommand().unwrap();
        let (_, kdf) = vault.subcommand().unwrap();
        Ok(KdfUpgrade::from_args(kdf))
    }

    /// `--upgrade` with no values.
    fn to_default() -> KdfUpgrade {
        parsed(&["--upgrade"]).unwrap().unwrap()
    }

    fn vault_at(dir: &Path, factor: Option<&ChallengeFactor>) -> VaultConfig {
        let path = dir.join("vault.kdbx").to_str().unwrap().to_string();
        KeepassVault::new_with_challenge_factor(&path, "pw", None, factor).unwrap();
        VaultConfig {
            name: "work".to_string(),
            path,
            keyfile: None,
            hwkey: None,
            phone_key: None,
        }
    }

    /// The vault file with other passes in its header, and so one that no
    /// key opens any more: for what is decided from the header alone.
    fn with_passes_in_header(config: &VaultConfig, passes: u64) {
        let mut bytes = fs::read(&config.path).unwrap();
        // The dictionary entry: type u64, the name "I", eight bytes.
        let entry = [0x05, 1, 0, 0, 0, b'I', 8, 0, 0, 0];
        let at = bytes
            .windows(entry.len())
            .position(|window| window == entry)
            .unwrap()
            + entry.len();
        bytes[at..at + 8].copy_from_slice(&passes.to_le_bytes());
        fs::write(&config.path, bytes).unwrap();
    }

    fn never_opened() -> Result<KeepassVault, Error> {
        panic!("the vault is not opened")
    }

    #[test]
    fn values_need_upgrade_and_missing_ones_are_the_default() {
        assert_eq!(parsed(&[]).unwrap(), None);
        assert_eq!(
            to_default(),
            KdfUpgrade {
                settings: NEW_VAULT_KDF,
                given: false
            }
        );
        assert_eq!(
            parsed(&["--upgrade", "--memory", "64"]).unwrap(),
            Some(KdfUpgrade {
                settings: Argon2idSettings {
                    memory_bytes: 64 * MIB,
                    ..NEW_VAULT_KDF
                },
                given: true
            })
        );
        assert_eq!(
            parsed(&[
                "--upgrade",
                "--memory",
                "64",
                "--passes",
                "3",
                "--lanes",
                "4"
            ])
            .unwrap()
            .unwrap()
            .settings,
            Argon2idSettings::new(64, 3, 4)
        );
        for alone in ["--memory", "--passes", "--lanes"] {
            assert!(parsed(&[alone, "8"]).is_err(), "{alone}");
        }
    }

    #[test]
    fn the_settings_are_shown_with_the_command_that_raises_them() {
        let dir = tempfile::tempdir().unwrap();
        let config = vault_at(dir.path(), None);
        let default = KdfParams::from(NEW_VAULT_KDF);
        assert_eq!(
            show(&config, true).unwrap(),
            format!(
                "Vault:   work\nCurrent: {default}\nDefault: {default}\nThe vault has the \
                 default settings."
            )
        );
        assert_eq!(describe_file(&config.path), default.to_string());

        with_passes_in_header(&config, 1);
        let shown = show(&config, true).unwrap();
        assert!(
            shown.ends_with("below the default. 'passlane vault kdf --upgrade' raises them."),
            "{shown}"
        );
        let shown = show(&config, false).unwrap();
        assert!(
            shown.contains("'passlane --vault work vault kdf --upgrade'"),
            "{shown}"
        );

        with_passes_in_header(&config, 500);
        let shown = show(&config, true).unwrap();
        assert!(shown.ends_with("are not below the default."), "{shown}");
    }

    #[test]
    fn a_file_without_settings_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.kdbx");
        let path = path.to_str().unwrap();
        assert!(describe_file(path).starts_with("unknown (The vault file "));
        fs::write(path, "not a vault").unwrap();
        assert!(describe_file(path).contains("Is it a KeePass vault?"));
    }

    /// A header longer than the first read, as another client's custom
    /// data can make it.
    #[test]
    fn settings_behind_a_long_header_field_are_found() {
        let dir = tempfile::tempdir().unwrap();
        let config = vault_at(dir.path(), None);
        let mut bytes = fs::read(&config.path).unwrap();
        // A comment field (id 1) right after the signature and version.
        let comment = vec![b'x'; HEADER_READ as usize];
        let mut field = vec![1];
        field.extend((comment.len() as u32).to_le_bytes());
        field.extend(comment);
        bytes.splice(12..12, field);
        fs::write(&config.path, bytes).unwrap();
        assert_eq!(
            read_file_kdf(&config.path).unwrap().params,
            KdfParams::from(NEW_VAULT_KDF)
        );
    }

    #[test]
    fn nothing_is_asked_for_when_nothing_is_changed() {
        let dir = tempfile::tempdir().unwrap();
        let config = vault_at(dir.path(), None);

        let message = upgrade_vault(&config, to_default(), &never_opened).unwrap();
        assert!(message.contains("already has these"), "{message}");

        // Above the default: only values that are given change it.
        with_passes_in_header(&config, 500);
        let message = upgrade_vault(&config, to_default(), &never_opened).unwrap();
        assert!(message.contains("500 passes"), "{message}");
        assert!(message.contains("Nothing was changed."), "{message}");

        let too_much = parsed(&["--upgrade", "--memory", "2048"]).unwrap().unwrap();
        let error = upgrade_vault(&config, too_much, &never_opened).unwrap_err();
        assert!(
            error.message.contains("from 16 KiB to 1024 MiB"),
            "{}",
            error.message
        );
    }

    #[test]
    fn an_upgraded_vault_opens_with_the_same_password_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let factor =
            ChallengeFactor::from_secret_hex("0102030405060708090a0b0c0d0e0f1011121314").unwrap();
        let config = vault_at(dir.path(), Some(&factor));
        let opened = Cell::new(0);
        let open = || {
            opened.set(opened.get() + 1);
            KeepassVault::open_with_challenge_factor("pw", &config.path, None, Some(&factor))
        };
        let given = parsed(&["--upgrade", "--memory", "64", "--lanes", "1"])
            .unwrap()
            .unwrap();
        let message = upgrade_vault(&config, given, &open).unwrap();
        assert_eq!(
            message,
            format!(
                "Key derivation of vault 'work' changed.\nBefore: {}\nNow:    {}",
                KdfParams::from(NEW_VAULT_KDF),
                KdfParams::from(Argon2idSettings {
                    memory_bytes: 64 * MIB,
                    lanes: 1,
                    ..NEW_VAULT_KDF
                })
            )
        );
        assert_eq!(opened.get(), 1);
        assert_eq!(
            open().unwrap().kdf_params(),
            KdfParams::from(given.settings)
        );
    }

    #[test]
    fn the_hint_is_due_once_a_day() {
        let dir = tempfile::tempdir().unwrap();
        let mark = hint_mark_in(dir.path(), "work");
        let age_mark = |modified| {
            fs::File::options()
                .write(true)
                .open(&mark)
                .unwrap()
                .set_modified(modified)
                .unwrap();
        };
        assert!(hint_is_due(&mark));
        assert!(!hint_is_due(&mark));
        // Another vault has its own day.
        assert!(hint_is_due(&hint_mark_in(dir.path(), "home")));

        age_mark(SystemTime::now() - HINT_INTERVAL + Duration::from_secs(60));
        assert!(!hint_is_due(&mark));
        age_mark(SystemTime::now() - HINT_INTERVAL);
        assert!(hint_is_due(&mark));
        assert!(!hint_is_due(&mark));

        // The clock was set back.
        age_mark(SystemTime::now() + HINT_INTERVAL);
        assert!(hint_is_due(&mark));
        assert!(!hint_is_due(&mark));

        // Where nothing can be recorded, nothing is said.
        assert!(!hint_is_due(&dir.path().join("missing").join("mark")));
    }

    #[test]
    fn one_of_several_commands_shows_the_hint() {
        let dir = tempfile::tempdir().unwrap();
        let mark = hint_mark_in(dir.path(), "work");
        let shown = || {
            let start = std::sync::Barrier::new(8);
            std::thread::scope(|scope| {
                let commands: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            hint_is_due(&mark)
                        })
                    })
                    .collect();
                commands
                    .into_iter()
                    .map(|command| command.join().unwrap())
                    .filter(|due| *due)
                    .count()
            })
        };
        assert_eq!(shown(), 1);
        fs::File::options()
            .write(true)
            .open(&mark)
            .unwrap()
            .set_modified(SystemTime::now() - HINT_INTERVAL)
            .unwrap();
        assert_eq!(shown(), 1);
    }

    #[test]
    fn the_hint_is_one_line_and_names_the_command() {
        assert_eq!(
            hint("work", false),
            "Tip: the key derivation settings of vault 'work' are below the current default. \
             'passlane --vault work vault kdf --upgrade' raises them."
        );
        assert!(hint("work", true).contains("'passlane vault kdf --upgrade'"));
    }
}
