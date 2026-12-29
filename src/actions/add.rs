use crate::actions::saving::{self, SaveSources};
use crate::actions::{ItemType, UnlockingAction, copy_to_clipboard_timed, unlock};
use crate::completion_cache;
use crate::ui;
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

/// The notice before the vault is opened a second time.
const VAULT_CHANGED: &str = "The vault's file changed while the entry was typed. Opening it again \
                             to add the entry to what it holds now.";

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
    /// a save writes the whole file. The vault refuses a save when its
    /// file no longer holds what was read at the unlock (passlane#190):
    /// when another passlane command, another KeePass client or a file
    /// sync changed it meanwhile, the vault is opened again and the entry
    /// is added to that ([`saving::save_with`]). A second open that fails
    /// is a failed save: it can be tried again, and the typed entry is
    /// kept.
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
        saving::save_with(
            &mut vault,
            &SaveSources {
                changed: sources.changed,
                retry: sources.retry,
            },
            // An entry that is new can be added to whatever the file holds.
            &|_| Ok(()),
            &|vault| {
                if !is_credential {
                    println!("Saving...");
                }
                entry.save_to(vault)
            },
        )?;
        Ok((vault, entry))
    }

    /// [`Self::add_with`] at the real terminal, with the vault opened by
    /// `open`, and what follows a save.
    fn add(
        &self,
        open: &dyn Fn() -> Result<Box<dyn Vault>, Error>,
    ) -> Result<Option<String>, Error> {
        let sources = AddSources {
            clipboard: &password_from_clipboard,
            open,
            changed: &|| eprintln!("{VAULT_CHANGED}"),
            generate: &generator::generate,
            password: &|| ui::input::ask_password("Enter password to save", None),
            credential: &ui::input::ask_credentials,
            payment: &ui::input::ask_payment_info,
            note: &ui::input::ask_note_info,
            totp: &ui::input::ask_totp_info,
            retry: &|error| saving::ask_to_save_again(error, NOT_SAVED),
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
    use keepass_ng::ChallengeResponseKeyError;
    use passlane_core::challenge::ChallengeFactor;
    use passlane_core::vault::entities::Expiry;
    use passlane_core::vault::keepass_vault::KeepassVault;
    use passlane_core::vault::vault_trait::PasswordVault;
    use std::cell::{Cell, RefCell};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    const PASSWORD: &str = "add-test-password";

    /// A scratch vault with a challenge-response factor that can be
    /// unplugged: while it is, a save fails the way a hardware key that
    /// is not there for its touch makes it fail; plugged in again, the
    /// save goes through.
    struct Scratch {
        _dir: tempfile::TempDir,
        vault: PathBuf,
        connected: Arc<AtomicBool>,
        factor: ChallengeFactor,
    }

    impl Scratch {
        fn new() -> Scratch {
            let dir = tempfile::tempdir().unwrap();
            let vault = dir.path().join("add.kdbx");
            let connected = Arc::new(AtomicBool::new(true));
            let factor = {
                let connected = Arc::clone(&connected);
                ChallengeFactor::External {
                    responder: Arc::new(move |_: &[u8]| {
                        if connected.load(Ordering::SeqCst) {
                            Ok(vec![7; 20])
                        } else {
                            Err(ChallengeResponseKeyError::External(
                                "The key is not connected.".to_string(),
                            ))
                        }
                    }),
                }
            };
            KeepassVault::new_with_challenge_factor(
                path_str(&vault),
                PASSWORD,
                None,
                Some(&factor),
            )
            .unwrap();
            Scratch {
                _dir: dir,
                vault,
                connected,
                factor,
            }
        }

        fn open_with(&self, password: &str) -> KeepassVault {
            KeepassVault::open_with_challenge_factor(
                password,
                path_str(&self.vault),
                None,
                Some(&self.factor),
            )
            .unwrap()
        }

        fn open(&self) -> Box<dyn Vault> {
            Box::new(self.open_with(PASSWORD))
        }

        fn unplug(&self) {
            self.connected.store(false, Ordering::SeqCst);
        }

        fn plug_in(&self) {
            self.connected.store(true, Ordering::SeqCst);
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
        let used = RefCell::new(Vec::new());
        let log = |what: &'static str| used.borrow_mut().push(what);
        let result = action.add_with(&AddSources {
            clipboard: &|| {
                log("clipboard");
                clipboard.map(str::to_string).map_err(Error::new)
            },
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

    #[test]
    fn a_vault_file_that_changed_during_the_prompts_is_opened_again_not_overwritten() {
        let scratch = Scratch::new();
        let (result, used) = run(
            &action(ItemType::Credential),
            &|| {
                let vault = scratch.open();
                // Once the vault is open for the add, another command
                // saves an entry of its own.
                add_elsewhere(&scratch, "added-elsewhere");
                Ok(vault)
            },
            Ok("unused"),
            &no_retry,
        );
        assert!(result.is_ok());
        // The fields were asked once, and the vault was unlocked once:
        // it opens its file again itself.
        assert_eq!(used, ["open", "password", "credential", "changed"]);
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
        // The file is away when the entry is saved (a sync client that
        // is replacing it): nothing is written until it is back, and it
        // then holds what another command saved meanwhile.
        let away = scratch.vault.with_extension("away");
        let (result, used) = run(
            &action(ItemType::Note),
            &|| {
                let vault = scratch.open();
                add_elsewhere(&scratch, "added-elsewhere");
                std::fs::rename(&scratch.vault, &away).unwrap();
                Ok(vault)
            },
            Ok("unused"),
            &|error| {
                assert!(
                    error.message.contains("nothing was saved"),
                    "{}",
                    error.message
                );
                assert!(!scratch.vault.exists(), "the save put a file there");
                std::fs::rename(&away, &scratch.vault).unwrap();
                Ok(())
            },
        );
        assert!(result.is_ok());
        assert_eq!(used, ["open", "note", "retry", "changed"]);
        assert_eq!(stored(&scratch), (1, 0, 1, 0));
    }

    #[test]
    fn a_second_open_that_fails_can_be_tried_again_with_the_typed_entry() {
        let scratch = Scratch::new();
        let (result, used) = run(
            &action(ItemType::Totp),
            &|| {
                let vault = scratch.open();
                // Another command adds an entry and changes the master
                // password: the second open is refused.
                let mut elsewhere = scratch.open_with(PASSWORD);
                elsewhere
                    .save_one_credential(Credential::new(
                        None,
                        "other-pw",
                        "added-elsewhere",
                        "bob",
                        None,
                        None,
                    ))
                    .unwrap();
                elsewhere
                    .change_master_password("changed-elsewhere".to_string())
                    .unwrap();
                Ok(vault)
            },
            Ok("unused"),
            &|error| {
                assert_eq!(error.message, "Incorrect key");
                // The password is changed back before the next try.
                scratch
                    .open_with("changed-elsewhere")
                    .change_master_password(PASSWORD.to_string())
                    .unwrap();
                Ok(())
            },
        );
        assert!(result.is_ok());
        // After the open that failed the vault in memory is still the
        // older copy: the next try opens the file again before it saves.
        assert_eq!(used, ["open", "totp", "changed", "retry", "changed"]);
        assert_eq!(stored(&scratch), (1, 0, 0, 1));
    }
}
