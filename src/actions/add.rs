use crate::actions::{ItemType, UnlockingAction, at_a_terminal, copy_to_clipboard_timed, unlock};
use crate::completion_cache;
use crate::ui;
use crate::ui::style::{self, Stream};
use arboard::Clipboard;
use clap::ArgMatches;
use passlane_core::generator;
use passlane_core::vault::entities::{Credential, Error, Note, PaymentCard, Totp};
use passlane_core::vault::vault_trait::Vault;

pub struct AddAction {
    pub generate: bool,
    pub clipboard: bool,
    pub item_type: ItemType,
}

/// The entry an `add` asked for, kept until it is saved: a save that
/// fails does not lose what was typed.
enum NewEntry {
    Credential(Credential),
    Payment(PaymentCard),
    Note(Note),
    Totp(Totp),
}

impl NewEntry {
    /// Save the entry to the vault. A save that fails leaves the vault
    /// without the entry, in memory as in its file (the vault takes it
    /// out again), so this can be called again.
    fn save_to(&self, vault: &mut Box<dyn Vault>) -> Result<(), Error> {
        match self {
            NewEntry::Credential(credential) => vault.save_one_credential(credential.clone()),
            NewEntry::Payment(payment) => vault.save_payment(payment.clone()),
            NewEntry::Note(note) => vault.save_note(note),
            NewEntry::Totp(totp) => vault.save_totp(totp),
        }
    }
}

/// Everything an `add` asks of the world, in the order [`AddAction::add_with`]
/// uses it. The tests inject each one and check the order.
struct AddSources<'a> {
    /// The password in the clipboard, checked (`--clipboard`).
    clipboard: &'a dyn Fn() -> Result<String, Error>,
    /// What the vault's file holds right now: a digest of its bytes, or
    /// `None` when it cannot be read. See [`AddAction::add_with`].
    fingerprint: &'a dyn Fn() -> Option<Vec<u8>>,
    /// Opens the vault: the unlock chain.
    open: &'a dyn Fn() -> Result<Box<dyn Vault>, Error>,
    /// Says that the vault's file changed and is opened again.
    changed: &'a dyn Fn(),
    /// A generated password (`--generate`).
    generate: &'a dyn Fn() -> String,
    /// The password prompt.
    password: &'a dyn Fn() -> String,
    /// The prompts of a credential's other fields, given its password.
    credential: &'a dyn Fn(&str) -> Credential,
    payment: &'a dyn Fn() -> PaymentCard,
    note: &'a dyn Fn() -> Note,
    totp: &'a dyn Fn() -> Totp,
    /// Called with the error of a save that failed: `Ok` to try the save
    /// again, or the error the command ends with.
    retry: &'a dyn Fn(Error) -> Result<(), Error>,
}

/// The error a declined retry ends the command with. The save's own error
/// was shown above the question.
const NOT_SAVED: &str = "The entry was not saved.";

/// What happens after a save failed with `error`. At a terminal the error
/// is shown and `ask` offers another try: the typed entry is still in
/// memory, and a hardware key can be connected or the phone picked up
/// before answering. Without a terminal nobody can answer, and the
/// command ends with the save's error as it is.
fn retry_decision(
    interactive: bool,
    error: Error,
    show: impl FnOnce(&Error),
    ask: impl FnOnce() -> bool,
) -> Result<(), Error> {
    if !interactive {
        return Err(error);
    }
    show(&error);
    if ask() {
        Ok(())
    } else {
        Err(Error::new(NOT_SAVED))
    }
}

/// The notice before the vault is opened a second time.
const VAULT_CHANGED: &str = "The vault's file changed while the entry was typed. Opening it again \
                             to add the entry to what it holds now.";

/// The error of a save that could not compare the vault's file with what
/// it held when the vault was opened.
const VAULT_UNREADABLE: &str = "The vault's file could not be read to check that it is unchanged since \
                                it was opened. Nothing was saved.";

/// The digest of the current vault's file.
fn vault_file_fingerprint() -> Option<Vec<u8>> {
    use sha2::{Digest, Sha256};
    let config = crate::vault_registry::current().ok()?;
    let bytes = std::fs::read(&config.path).ok()?;
    Some(Sha256::digest(&bytes).to_vec())
}

/// [`retry_decision`] at the real terminal.
fn ask_to_save_again(error: Error) -> Result<(), Error> {
    retry_decision(
        at_a_terminal(),
        error,
        |error| eprintln!("{}", style::error(Stream::Stderr, &error.message)),
        // Esc or Ctrl+C at the question ends the command as at any
        // prompt (`Cancelled.`, and exit code 130 for Ctrl+C), with the
        // line that says the entry was not saved under it.
        || ui::cancel::noting(NOT_SAVED, ui::input::ask_save_again),
    )
}

fn password_from_clipboard() -> Result<String, Error> {
    let mut ctx =
        Clipboard::new().map_err(|e| Error::new(&format!("Unable to access clipboard: {}", e)))?;
    let value = ctx
        .get_text()
        .map_err(|e| Error::new(&format!("Unable to retrieve value from clipboard: {}", e)))?;
    if !generator::validate_password(&value) {
        return Err(Error::new("The text in clipboard is not a valid password"));
    }
    Ok(value)
}

impl AddAction {
    pub fn new(matches: &ArgMatches) -> AddAction {
        AddAction {
            generate: matches.get_one::<bool>("generate").map_or(false, |v| *v),
            clipboard: matches.get_one::<bool>("clipboard").map_or(false, |v| *v),
            item_type: ItemType::new_from_args(matches),
        }
    }

    /// Open the vault, then ask for the entry, then save it
    /// (passlane#187). The vault comes first so that a hardware key that
    /// is not connected, a wrong master password, a refused approval or a
    /// vault file that cannot be read ends the command before anything
    /// is typed. Only the clipboard is read before that: it asks nothing,
    /// and a clipboard that holds no valid password needs no vault.
    ///
    /// The vault is now open for as long as the fields take to type, and
    /// a save writes the whole file. So the file is compared with what it
    /// held when the vault was opened before every save: when another
    /// passlane command, another KeePass client or a file sync changed it
    /// meanwhile, the vault is opened again and the entry is added to
    /// that, instead of replacing the file with the older copy. A second
    /// open that fails is a failed save: it can be tried again, and the
    /// typed entry is kept.
    ///
    /// Returns the vault and the saved entry.
    fn add_with(&self, sources: &AddSources) -> Result<(Box<dyn Vault>, NewEntry), Error> {
        let is_credential = self.item_type == ItemType::Credential;
        // As before: --generate wins when both flags are given.
        let from_clipboard = if is_credential && self.clipboard && !self.generate {
            Some((sources.clipboard)()?)
        } else {
            None
        };
        // Taken before the open, here and below: a change during the open
        // itself is then found at the next comparison.
        let mut opened_from = (sources.fingerprint)();
        let mut vault = (sources.open)()?;
        let entry = match self.item_type {
            ItemType::Credential => {
                let password = match from_clipboard {
                    Some(password) => password,
                    None if self.generate => (sources.generate)(),
                    None => (sources.password)(),
                };
                NewEntry::Credential((sources.credential)(&password))
            }
            ItemType::Payment => NewEntry::Payment((sources.payment)()),
            ItemType::Note => NewEntry::Note((sources.note)()),
            ItemType::Totp => NewEntry::Totp((sources.totp)()),
        };
        loop {
            if !is_credential {
                println!("Saving...");
            }
            let saved = (|| {
                loop {
                    // A file that cannot be read is not a file that is
                    // unchanged: the save waits until it can be compared.
                    let Some(now) = (sources.fingerprint)() else {
                        return Err(Error::new(VAULT_UNREADABLE));
                    };
                    let now = Some(now);
                    if now == opened_from {
                        break;
                    }
                    (sources.changed)();
                    vault = (sources.open)()?;
                    // Only now: after an open that failed, the vault
                    // in memory is still the older copy.
                    opened_from = now;
                }
                entry.save_to(&mut vault)
            })();
            match saved {
                Ok(()) => return Ok((vault, entry)),
                Err(error) => (sources.retry)(error)?,
            }
        }
    }

    /// [`Self::add_with`] at the real terminal, with the vault opened by
    /// `open`, and what follows a save.
    fn add(
        &self,
        open: &dyn Fn() -> Result<Box<dyn Vault>, Error>,
    ) -> Result<Option<String>, Error> {
        let sources = AddSources {
            clipboard: &password_from_clipboard,
            fingerprint: &vault_file_fingerprint,
            open,
            changed: &|| eprintln!("{VAULT_CHANGED}"),
            generate: &generator::generate,
            password: &|| ui::input::ask_password("Enter password to save", None),
            credential: &ui::input::ask_credentials,
            payment: &ui::input::ask_payment_info,
            note: &ui::input::ask_note_info,
            totp: &ui::input::ask_totp_info,
            retry: &ask_to_save_again,
        };
        let (vault, entry) = self.add_with(&sources)?;
        Ok(Some(match entry {
            NewEntry::Credential(credential) => {
                completion_cache::update_cache(&vault);
                println!("Password saved.");
                copy_to_clipboard_timed("Password", credential.password(), 20);
                String::new()
            }
            NewEntry::Payment(_) => "Payment saved.".to_string(),
            NewEntry::Note(_) => "Note saved.".to_string(),
            NewEntry::Totp(_) => "TOTP saved.".to_string(),
        }))
    }
}

impl UnlockingAction for AddAction {
    fn execute(&self) -> Result<Option<String>, Error> {
        self.add(&|| {
            let vault = unlock()?;
            completion_cache::ensure_cache_from_vault(&vault);
            Ok(vault)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use passlane_core::vault::entities::Expiry;
    use passlane_core::vault::keepass_vault::KeepassVault;
    use std::cell::{Cell, RefCell};
    use std::path::{Path, PathBuf};

    const PASSWORD: &str = "add-test-password";
    const KEYFILE: &[u8] = b"passlane add test keyfile";

    /// A scratch vault with a keyfile. Taking the keyfile away after the
    /// vault is open makes the next save fail, the way a hardware key
    /// that was unplugged before its touch does; putting it back lets the
    /// save go through.
    struct Scratch {
        _dir: tempfile::TempDir,
        vault: PathBuf,
        keyfile: PathBuf,
    }

    impl Scratch {
        fn new() -> Scratch {
            let dir = tempfile::tempdir().unwrap();
            let vault = dir.path().join("add.kdbx");
            let keyfile = dir.path().join("add.key");
            std::fs::write(&keyfile, KEYFILE).unwrap();
            KeepassVault::new(path_str(&vault), PASSWORD, Some(path_str(&keyfile)), None).unwrap();
            Scratch {
                _dir: dir,
                vault,
                keyfile,
            }
        }

        fn open(&self) -> Box<dyn Vault> {
            Box::new(
                KeepassVault::open(
                    PASSWORD,
                    path_str(&self.vault),
                    Some(path_str(&self.keyfile).to_string()),
                    None,
                )
                .unwrap(),
            )
        }

        fn unplug(&self) {
            std::fs::remove_file(&self.keyfile).unwrap();
        }

        fn plug_in(&self) {
            std::fs::write(&self.keyfile, KEYFILE).unwrap();
        }
    }

    fn path_str(path: &Path) -> &str {
        path.to_str().unwrap()
    }

    fn action(item_type: ItemType) -> AddAction {
        AddAction {
            generate: false,
            clipboard: false,
            item_type,
        }
    }

    fn a_card() -> PaymentCard {
        PaymentCard::new(
            None,
            "Visa",
            "Test User",
            "4111111111111111",
            "123",
            Expiry {
                month: 12,
                year: 2030,
            },
            None,
            None,
            None,
        )
    }

    fn a_totp() -> Totp {
        Totp::new(
            None,
            "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&period=30&digits=6&issuer=GitHub&algorithm=SHA1",
            "GitHub:alice",
            "GitHub",
            "JBSWY3DPEHPK3PXP",
            "SHA1",
            30,
            6,
            None,
        )
    }

    /// Run `action` with every source recorded in the order it was used.
    /// `open` opens the vault; `retry` answers a failed save.
    fn run(
        action: &AddAction,
        open: &dyn Fn() -> Result<Box<dyn Vault>, Error>,
        clipboard: Result<&'static str, &'static str>,
        retry: &dyn Fn(Error) -> Result<(), Error>,
    ) -> (Result<NewEntry, Error>, Vec<&'static str>) {
        // A file that never changes.
        run_watching(action, &|| Some(Vec::new()), open, clipboard, retry)
    }

    /// [`run`] with the vault file's fingerprint given by `fingerprint`.
    fn run_watching(
        action: &AddAction,
        fingerprint: &dyn Fn() -> Option<Vec<u8>>,
        open: &dyn Fn() -> Result<Box<dyn Vault>, Error>,
        clipboard: Result<&'static str, &'static str>,
        retry: &dyn Fn(Error) -> Result<(), Error>,
    ) -> (Result<NewEntry, Error>, Vec<&'static str>) {
        let used = RefCell::new(Vec::new());
        let log = |what: &'static str| used.borrow_mut().push(what);
        let result = action.add_with(&AddSources {
            clipboard: &|| {
                log("clipboard");
                clipboard.map(str::to_string).map_err(Error::new)
            },
            fingerprint: &|| fingerprint(),
            open: &|| {
                log("open");
                open()
            },
            changed: &|| log("changed"),
            generate: &|| {
                log("generate");
                "generated-password".to_string()
            },
            password: &|| {
                log("password");
                "typed-password".to_string()
            },
            credential: &|password| {
                log("credential");
                Credential::new(None, password, "github.com", "alice", None, None)
            },
            payment: &|| {
                log("payment");
                a_card()
            },
            note: &|| {
                log("note");
                Note::new(None, "A note", "its content", None)
            },
            totp: &|| {
                log("totp");
                a_totp()
            },
            retry: &|error| {
                log("retry");
                retry(error)
            },
        });
        (result.map(|(_, entry)| entry), used.into_inner())
    }

    fn no_retry(error: Error) -> Result<(), Error> {
        panic!("no save should fail here: {}", error.message)
    }

    /// What the vault's file holds: credentials, cards, notes, TOTP.
    fn stored(scratch: &Scratch) -> (usize, usize, usize, usize) {
        let vault = scratch.open();
        (
            vault.grep(None).len(),
            vault.find_payments().len(),
            vault.find_notes().len(),
            vault.find_totp(None).len(),
        )
    }

    #[test]
    fn a_vault_that_does_not_open_ends_the_add_before_any_field_is_asked() {
        for item_type in [
            ItemType::Credential,
            ItemType::Payment,
            ItemType::Note,
            ItemType::Totp,
        ] {
            let (result, used) = run(
                &action(item_type),
                &|| {
                    Err(Error::new(
                        "The hardware key of vault 'work' is not connected.",
                    ))
                },
                Ok("unused"),
                &no_retry,
            );
            assert_eq!(
                result.err().unwrap().message,
                "The hardware key of vault 'work' is not connected."
            );
            assert_eq!(used, ["open"]);
        }
    }

    #[test]
    fn the_vault_is_opened_before_the_fields_of_every_entry_type() {
        let scratch = Scratch::new();
        let open = || Ok(scratch.open());
        let order = |item_type| run(&action(item_type), &open, Ok("unused"), &no_retry).1;

        assert_eq!(
            order(ItemType::Credential),
            ["open", "password", "credential"]
        );
        assert_eq!(order(ItemType::Payment), ["open", "payment"]);
        assert_eq!(order(ItemType::Note), ["open", "note"]);
        assert_eq!(order(ItemType::Totp), ["open", "totp"]);
        assert_eq!(stored(&scratch), (1, 1, 1, 1));
    }

    #[test]
    fn a_password_is_generated_after_the_vault_is_open() {
        let scratch = Scratch::new();
        let add = AddAction {
            generate: true,
            ..action(ItemType::Credential)
        };
        let (result, used) = run(&add, &|| Ok(scratch.open()), Ok("unused"), &no_retry);
        assert_eq!(used, ["open", "generate", "credential"]);
        let Ok(NewEntry::Credential(saved)) = result else {
            panic!("a credential was added");
        };
        assert_eq!(saved.password(), "generated-password");
        assert_eq!(
            scratch.open().grep(None)[0].password(),
            "generated-password"
        );
    }

    #[test]
    fn the_clipboard_is_read_before_the_vault_is_opened_and_asks_nothing() {
        let scratch = Scratch::new();
        let add = AddAction {
            clipboard: true,
            ..action(ItemType::Credential)
        };
        let (result, used) = run(
            &add,
            &|| Ok(scratch.open()),
            Ok("clipboard-password"),
            &no_retry,
        );
        assert!(result.is_ok());
        assert_eq!(used, ["clipboard", "open", "credential"]);
        assert_eq!(
            scratch.open().grep(None)[0].password(),
            "clipboard-password"
        );

        // A clipboard without a valid password ends the add with no vault
        // opened: no master password, touch or approval for nothing.
        let (result, used) = run(
            &add,
            &|| panic!("the vault is not opened"),
            Err("The text in clipboard is not a valid password"),
            &no_retry,
        );
        assert_eq!(
            result.err().unwrap().message,
            "The text in clipboard is not a valid password"
        );
        assert_eq!(used, ["clipboard"]);

        // The clipboard is for a credential's password only.
        let card = AddAction {
            clipboard: true,
            ..action(ItemType::Payment)
        };
        let (_, used) = run(&card, &|| Ok(scratch.open()), Ok("unused"), &no_retry);
        assert_eq!(used, ["open", "payment"]);
    }

    #[test]
    fn a_failed_save_is_tried_again_with_the_entry_that_was_typed() {
        for (item_type, fields, expected) in [
            (
                ItemType::Credential,
                vec!["password", "credential"],
                (1, 0, 0, 0),
            ),
            (ItemType::Payment, vec!["payment"], (0, 1, 0, 0)),
            (ItemType::Note, vec!["note"], (0, 0, 1, 0)),
            (ItemType::Totp, vec!["totp"], (0, 0, 0, 1)),
        ] {
            let scratch = Scratch::new();
            let failures = Cell::new(0);
            let (result, used) = run(
                &action(item_type),
                // The key is gone once the vault is open.
                &|| {
                    let vault = scratch.open();
                    scratch.unplug();
                    Ok(vault)
                },
                Ok("unused"),
                // The first retry fails too; the key is back for the second.
                &|_| {
                    failures.set(failures.get() + 1);
                    if failures.get() == 2 {
                        scratch.plug_in();
                    }
                    Ok(())
                },
            );
            assert!(result.is_ok());
            // The fields were asked once, and the entry is there once.
            let mut order = vec!["open"];
            order.extend(fields);
            order.extend(["retry", "retry"]);
            assert_eq!(used, order);
            assert_eq!(stored(&scratch), expected);
        }
    }

    #[test]
    fn a_failed_save_that_is_not_tried_again_ends_the_add_with_nothing_saved() {
        let scratch = Scratch::new();
        let (result, used) = run(
            &action(ItemType::Credential),
            &|| {
                let vault = scratch.open();
                scratch.unplug();
                Ok(vault)
            },
            Ok("unused"),
            &|_| Err(Error::new(NOT_SAVED)),
        );
        assert_eq!(result.err().unwrap().message, "The entry was not saved.");
        assert_eq!(used, ["open", "password", "credential", "retry"]);
        scratch.plug_in();
        assert_eq!(stored(&scratch), (0, 0, 0, 0));
    }

    /// Another command adds a credential to the scratch vault's file.
    fn add_elsewhere(scratch: &Scratch, title: &str) {
        scratch
            .open()
            .save_one_credential(Credential::new(None, "other-pw", title, "bob", None, None))
            .unwrap();
    }

    fn file_digest(scratch: &Scratch) -> Option<Vec<u8>> {
        std::fs::read(&scratch.vault).ok()
    }

    #[test]
    fn a_vault_file_that_changed_during_the_prompts_is_opened_again_not_overwritten() {
        let scratch = Scratch::new();
        let opens = Cell::new(0);
        let (result, used) = run_watching(
            &action(ItemType::Credential),
            &|| file_digest(&scratch),
            &|| {
                let vault = scratch.open();
                opens.set(opens.get() + 1);
                // Once the vault is open for the add, another command
                // saves an entry of its own.
                if opens.get() == 1 {
                    add_elsewhere(&scratch, "added-elsewhere");
                }
                Ok(vault)
            },
            Ok("unused"),
            &no_retry,
        );
        assert!(result.is_ok());
        // The fields were asked once; the second open came before the save.
        assert_eq!(used, ["open", "password", "credential", "changed", "open"]);
        let mut titles: Vec<String> = scratch
            .open()
            .grep(None)
            .iter()
            .map(|c| c.title().to_string())
            .collect();
        titles.sort();
        assert_eq!(titles, ["added-elsewhere", "github.com"]);
    }

    #[test]
    fn a_file_that_cannot_be_read_is_not_taken_for_unchanged() {
        let scratch = Scratch::new();
        // The file cannot be read when the vault is opened (the open's
        // own read got through) nor at the first save; meanwhile another
        // command saved an entry. Once it can be read, the vault is
        // opened again: the first copy in memory is never saved.
        let reads = Cell::new(0);
        let opens = Cell::new(0);
        let (result, used) = run_watching(
            &action(ItemType::Note),
            &|| {
                reads.set(reads.get() + 1);
                if reads.get() <= 2 {
                    None
                } else {
                    file_digest(&scratch)
                }
            },
            &|| {
                opens.set(opens.get() + 1);
                let vault = scratch.open();
                if opens.get() == 1 {
                    add_elsewhere(&scratch, "added-elsewhere");
                }
                Ok(vault)
            },
            Ok("unused"),
            &|error| {
                assert_eq!(error.message, VAULT_UNREADABLE);
                Ok(())
            },
        );
        assert!(result.is_ok());
        assert_eq!(used, ["open", "note", "retry", "changed", "open"]);
        assert_eq!(stored(&scratch), (1, 0, 1, 0));
    }

    #[test]
    fn a_second_open_that_fails_can_be_tried_again_with_the_typed_entry() {
        let scratch = Scratch::new();
        let opens = Cell::new(0);
        let (result, used) = run_watching(
            &action(ItemType::Totp),
            &|| file_digest(&scratch),
            &|| {
                opens.set(opens.get() + 1);
                match opens.get() {
                    1 => {
                        let vault = scratch.open();
                        add_elsewhere(&scratch, "added-elsewhere");
                        Ok(vault)
                    }
                    // The second open: say, a wrong master password.
                    2 => Err(Error::new("Incorrect key")),
                    _ => Ok(scratch.open()),
                }
            },
            Ok("unused"),
            &|error| {
                assert_eq!(error.message, "Incorrect key");
                Ok(())
            },
        );
        assert!(result.is_ok());
        // After the open that failed the vault in memory is still the
        // older copy: the next try opens the file again before it saves.
        assert_eq!(
            used,
            [
                "open", "totp", "changed", "open", "retry", "changed", "open"
            ]
        );
        assert_eq!(stored(&scratch), (1, 0, 0, 1));
    }

    #[test]
    fn another_try_is_offered_at_a_terminal_only() {
        let failure = || Error::new("the key did not answer");

        // Without a terminal: the save's own error, nothing shown or asked.
        let result = retry_decision(
            false,
            failure(),
            |_| panic!("nothing is shown"),
            || panic!("nothing is asked"),
        );
        assert_eq!(result.unwrap_err().message, "the key did not answer");

        // At a terminal the error is shown before the question.
        let shown = RefCell::new(Vec::new());
        let result = retry_decision(
            true,
            failure(),
            |error| shown.borrow_mut().push(error.message.clone()),
            || {
                shown.borrow_mut().push("asked".to_string());
                true
            },
        );
        assert!(result.is_ok());
        assert_eq!(*shown.borrow(), ["the key did not answer", "asked"]);

        // Declined: the error was shown already, so it is not repeated.
        let result = retry_decision(true, failure(), |_| {}, || false);
        assert_eq!(result.unwrap_err().message, "The entry was not saved.");
    }
}
