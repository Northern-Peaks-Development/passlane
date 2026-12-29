use crate::actions::edit::{Editable, same};
use crate::actions::saving::{self, SaveSources};
use crate::actions::{ItemType, MatchHandlerTemplate, UnlockingAction, handle_matches};
use crate::completion_cache;
use crate::ui;
use crate::ui::output::{
    show_credentials_table, show_notes_table, show_payment_cards_table, show_totp_table,
};
use clap::ArgMatches;
use passlane_core::vault::entities::{Credential, Error, Note, PaymentCard, Totp};
use passlane_core::vault::vault_trait::Vault;
use std::io::IsTerminal;
use ui::input::RowAnswer;
use uuid::Uuid;

const ROW_QUESTION: &str = "To delete, please enter a row number from the table above";
const ROW_HELP: &str = "a deletes all listed entries, q exits without deleting";

/// What a declined retry ends the command with, and what every delete
/// that could not be made says.
const NOT_DELETED: &str = "Nothing was deleted.";

/// The notice before the vault is opened a second time.
const VAULT_CHANGED: &str = "The vault's file changed after the entries were listed. Opening it \
                             again to delete from what it holds now.";

/// Ask which of the `listed` rows to delete: one row, or all of them.
fn ask_row_to_delete(listed: usize) -> Result<RowAnswer, Error> {
    ui::input::ask_index_or_all(ROW_QUESTION, listed as i16 - 1, ROW_HELP)
        .map_err(|message| Error { message })
}

/// The question that confirms the answer `a`.
fn delete_all_question(listed: usize) -> String {
    format!("Delete all {listed} listed entries?")
}

/// Whether `now`, an entry as the vault holds it, is still the entry
/// `listed` that the user chose to delete: the same in everything an
/// edit writes ([`same`]) and in its agent policy, which is stored with
/// the entry and which `same` leaves out.
fn as_listed<T: Editable>(now: &T, listed: &T) -> bool {
    same(now, listed) && now.policy() == listed.policy()
}

/// Delete `entries`, by their ids, and save (passlane#195). A save that
/// fails leaves the entries in the vault, in memory as in the file, and
/// can be tried again ([`saving::save_with`]). When the vault's file was
/// changed by another writer since the unlock, the vault is opened again
/// and the entries are deleted from what it holds now — but only while
/// each of them is still what was listed: an entry that was changed or
/// deleted elsewhere ends the command, and nothing is deleted.
fn delete_and_save<T: Editable>(
    vault: &mut Box<dyn Vault>,
    entries: &[T],
    sources: &SaveSources,
) -> Result<usize, Error> {
    let ids: Vec<Uuid> = entries.iter().map(Editable::entry_id).collect();
    let deleted = std::cell::Cell::new(0);
    saving::save_with(
        vault,
        sources,
        &|vault| {
            for entry in entries {
                let what_happened = match entry.stored(vault) {
                    Some(now) if as_listed(&now, entry) => continue,
                    Some(_) => "changed in",
                    None => "deleted from",
                };
                return Err(Error::new(&format!(
                    "'{}' was {what_happened} the vault after it was listed. {NOT_DELETED}",
                    entry.shown_as()
                )));
            }
            Ok(())
        },
        &|vault| {
            deleted.set(vault.delete_entries(&ids)?);
            Ok(())
        },
    )?;
    Ok(deleted.get())
}

/// [`delete_and_save`] at the real terminal.
fn delete_at_terminal<T: Editable>(
    vault: &mut Box<dyn Vault>,
    entries: &[T],
) -> Result<usize, Error> {
    delete_and_save(
        vault,
        entries,
        &SaveSources {
            changed: &|| eprintln!("{VAULT_CHANGED}"),
            retry: &|error| {
                saving::ask_to_save_again_with(error, NOT_DELETED, ui::input::ask_save_delete_again)
            },
        },
    )
}

/// Delete the one entry that was found or chosen.
fn delete_one<T: Editable>(vault: &mut Box<dyn Vault>, entry: &T) -> Result<Option<String>, Error> {
    delete_at_terminal(vault, std::slice::from_ref(entry))?;
    Ok(Some("Deleted".to_string()))
}

/// The answer `a` of the row prompt (passlane#151): delete the entries
/// that were listed, by their ids, and nothing else. It is confirmed with
/// the number of entries, and refused where it cannot be confirmed.
fn delete_all_listed<T: Editable>(
    vault: &mut Box<dyn Vault>,
    entries: &[T],
    at_terminal: bool,
    confirm: impl FnOnce(&str) -> bool,
    delete: impl FnOnce(&mut Box<dyn Vault>, &[T]) -> Result<usize, Error>,
) -> Result<Option<String>, Error> {
    if !at_terminal {
        return Err(Error {
            message: "Deleting all listed entries has to be confirmed at a terminal. \
                      Nothing was deleted."
                .to_string(),
        });
    }
    if !confirm(&delete_all_question(entries.len())) {
        return Ok(Some("Nothing was deleted".to_string()));
    }
    let deleted = delete(vault, entries)?;
    Ok(Some(format!("Deleted {deleted} entries")))
}

/// [`delete_all_listed`] with the real terminal and the real prompt.
fn confirm_and_delete_all_listed<T: Editable>(
    vault: &mut Box<dyn Vault>,
    entries: &[T],
) -> Result<Option<String>, Error> {
    delete_all_listed(
        vault,
        entries,
        std::io::stdin().is_terminal(),
        ui::input::ask_delete_all_listed,
        delete_at_terminal,
    )
}

struct DeleteCredentialsTemplate<'a> {
    vault: &'a mut Box<dyn Vault>,
}

impl<'a> MatchHandlerTemplate for DeleteCredentialsTemplate<'a> {
    type ItemType = Credential;

    fn pre_handle_matches(&self, matches: &Vec<Self::ItemType>) {
        println!("Found {} credentials...", matches.len());
    }

    fn handle_one_match(&mut self, the_match: Self::ItemType) -> Result<Option<String>, Error> {
        delete_one(self.vault, &the_match)
    }

    fn handle_many_matches(
        &mut self,
        matches: Vec<Self::ItemType>,
    ) -> Result<Option<String>, Error> {
        show_credentials_table(
            &matches,
            false,
            false,
            crate::agent::in_agent_context(false),
        );
        match ask_row_to_delete(matches.len())? {
            RowAnswer::All => confirm_and_delete_all_listed(self.vault, &matches),
            RowAnswer::Row(index) => {
                println!(
                    "Deleting credential for title '{}'...",
                    matches[index].title()
                );
                delete_one(self.vault, &matches[index])
            }
        }
    }
}

struct DeletePaymentTemplate<'a> {
    vault: &'a mut Box<dyn Vault>,
}

impl<'a> MatchHandlerTemplate for DeletePaymentTemplate<'a> {
    type ItemType = PaymentCard;

    fn pre_handle_matches(&self, matches: &Vec<Self::ItemType>) {
        println!("Found {} payment cards...", matches.len());
        show_payment_cards_table(matches, false, false);
    }

    fn handle_one_match(&mut self, the_match: Self::ItemType) -> Result<Option<String>, Error> {
        let response = ui::input::ask("Do you want to delete this card? (y/n)");
        if response == "y" {
            println!("Deleting payment card '{}'...", the_match.name());
            return delete_one(self.vault, &the_match);
        }
        Ok(None)
    }

    fn handle_many_matches(
        &mut self,
        matches: Vec<Self::ItemType>,
    ) -> Result<Option<String>, Error> {
        match ask_row_to_delete(matches.len())? {
            RowAnswer::All => confirm_and_delete_all_listed(self.vault, &matches),
            RowAnswer::Row(index) => {
                println!("Deleting payment card '{}'...", matches[index].name());
                delete_one(self.vault, &matches[index])
            }
        }
    }
}

struct DeleteNoteTemplate<'a> {
    vault: &'a mut Box<dyn Vault>,
}

impl<'a> MatchHandlerTemplate for DeleteNoteTemplate<'a> {
    type ItemType = Note;

    fn pre_handle_matches(&self, matches: &Vec<Self::ItemType>) {
        println!("Found {} notes", matches.len());
        show_notes_table(matches, false, false);
    }

    fn handle_one_match(&mut self, the_match: Self::ItemType) -> Result<Option<String>, Error> {
        let response = ui::input::ask("Do you want to delete this note? (y/n)");
        if response == "y" {
            println!("Deleting note with title '{}'...", the_match.title());
            return delete_one(self.vault, &the_match);
        }
        Ok(None)
    }

    fn handle_many_matches(
        &mut self,
        matches: Vec<Self::ItemType>,
    ) -> Result<Option<String>, Error> {
        match ask_row_to_delete(matches.len())? {
            RowAnswer::All => confirm_and_delete_all_listed(self.vault, &matches),
            RowAnswer::Row(index) => {
                println!("Deleting note with title '{}'...", matches[index].title());
                delete_one(self.vault, &matches[index])
            }
        }
    }
}

struct DeleteTotpTemplate<'a> {
    vault: &'a mut Box<dyn Vault>,
}

impl<'a> MatchHandlerTemplate for DeleteTotpTemplate<'a> {
    type ItemType = Totp;

    fn pre_handle_matches(&self, matches: &Vec<Self::ItemType>) {
        println!("Found {} TOTP entries", matches.len());
        show_totp_table(matches, false);
    }

    fn handle_one_match(&mut self, the_match: Self::ItemType) -> Result<Option<String>, Error> {
        let response = ui::input::ask("Do you want to delete this TOTP entry? (y/n)");
        if response == "y" {
            println!("Deleting TOTP entry '{}'...", the_match.label());
            return delete_one(self.vault, &the_match);
        }
        Ok(None)
    }

    fn handle_many_matches(
        &mut self,
        matches: Vec<Self::ItemType>,
    ) -> Result<Option<String>, Error> {
        match ask_row_to_delete(matches.len())? {
            RowAnswer::All => confirm_and_delete_all_listed(self.vault, &matches),
            RowAnswer::Row(index) => {
                println!(
                    "Deleting TOTP entry labeled '{}'...",
                    matches[index].label()
                );
                delete_one(self.vault, &matches[index])
            }
        }
    }
}

pub struct DeleteAction {
    pub grep: Option<String>,
    pub item_type: ItemType,
}

impl DeleteAction {
    pub fn new(matches: &ArgMatches) -> DeleteAction {
        DeleteAction {
            grep: matches.get_one::<String>("REGEXP").cloned(),
            item_type: ItemType::new_from_args(matches),
        }
    }
}

impl UnlockingAction for DeleteAction {
    fn run_with_vault(&self, vault: &mut Box<dyn Vault>) -> Result<Option<String>, Error> {
        let result = match self.item_type {
            ItemType::Credential => {
                let grep = match &self.grep {
                    Some(grep) => grep.as_str(),
                    None => {
                        return Err(Error {
                            message: "No search term provided".to_string(),
                        });
                    }
                };
                handle_matches(
                    vault.grep(Some(grep)),
                    &mut Box::new(DeleteCredentialsTemplate { vault }),
                )
            }
            ItemType::Payment => handle_matches(
                vault.find_payments(),
                &mut Box::new(DeletePaymentTemplate { vault }),
            ),
            ItemType::Note => handle_matches(
                vault.find_notes(),
                &mut Box::new(DeleteNoteTemplate { vault }),
            ),
            ItemType::Totp => handle_matches(
                vault.find_totp(self.grep.as_deref()),
                &mut Box::new(DeleteTotpTemplate { vault }),
            ),
        };
        if result.is_ok() {
            completion_cache::update_cache(vault);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass_ng::ChallengeResponseKeyError;
    use passlane_core::challenge::ChallengeFactor;
    use passlane_core::vault::entities::Expiry;
    use passlane_core::vault::keepass_vault::KeepassVault;
    use passlane_core::vault::vault_trait::{NoteVault, PasswordVault, PaymentVault, TotpVault};
    use std::cell::RefCell;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    const PASSWORD: &str = "delete-test-password";

    /// A scratch vault where the text "shop" is in the titles of three
    /// credentials (in three spellings), a card, two notes and a
    /// one-time-code entry, next to one credential without it. Its factor
    /// can be unplugged: while it is, a save fails.
    struct Scratch {
        _dir: tempfile::TempDir,
        path: String,
        connected: Arc<AtomicBool>,
        factor: ChallengeFactor,
    }

    impl Scratch {
        fn new() -> Scratch {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("vault.kdbx").to_str().unwrap().to_string();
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
            let mut vault =
                KeepassVault::new_with_challenge_factor(&path, PASSWORD, None, Some(&factor))
                    .unwrap();
            vault
                .save_credentials(&vec![
                    Credential::new(None, "pw", "shop", "a@example.com", None, None),
                    Credential::new(None, "pw", "Shop", "b@example.com", None, None),
                    Credential::new(None, "pw", "SHOP outlet", "c@example.com", None, None),
                    Credential::new(None, "pw", "bank", "d@example.com", None, None),
                ])
                .unwrap();
            vault
                .save_payment(PaymentCard::new(
                    None,
                    "shop card",
                    "John Doe",
                    "4111111111111111",
                    "123",
                    Expiry {
                        month: 12,
                        year: 2030,
                    },
                    None,
                    None,
                    None,
                ))
                .unwrap();
            vault
                .save_note(&Note::new(None, "shop note", "content", None))
                .unwrap();
            vault
                .save_note(&Note::new(None, "another shop note", "content", None))
                .unwrap();
            vault
                .save_totp(&Totp::new(
                    None,
                    "otpauth://totp/shop:user?secret=JBSWY3DPEHPK3PXP&issuer=shop&digits=6",
                    "user",
                    "shop",
                    "JBSWY3DPEHPK3PXP",
                    "SHA1",
                    30,
                    6,
                    None,
                ))
                .unwrap();
            Scratch {
                _dir: dir,
                path,
                connected,
                factor,
            }
        }

        fn open(&self) -> Box<dyn Vault> {
            Box::new(
                KeepassVault::open_with_challenge_factor(
                    PASSWORD,
                    &self.path,
                    None,
                    Some(&self.factor),
                )
                .unwrap(),
            )
        }
    }

    /// What a vault holds: credentials, cards, notes and TOTP entries.
    fn counts(vault: &dyn Vault) -> (usize, usize, usize, usize) {
        (
            vault.grep(None).len(),
            vault.find_payments().len(),
            vault.find_notes().len(),
            vault.find_totp(None).len(),
        )
    }

    const ALL: (usize, usize, usize, usize) = (4, 1, 2, 1);

    fn no_retry(error: Error) -> Result<(), Error> {
        panic!("no save should fail here: {}", error.message)
    }

    /// Delete `entries` with every source recorded in the order it was
    /// used. `retry` answers a failed save.
    fn run<T: Editable>(
        vault: &mut Box<dyn Vault>,
        entries: &[T],
        retry: &dyn Fn(Error) -> Result<(), Error>,
    ) -> (Result<usize, Error>, Vec<&'static str>) {
        let used = RefCell::new(Vec::new());
        let result = delete_and_save(
            vault,
            entries,
            &SaveSources {
                changed: &|| used.borrow_mut().push("changed"),
                retry: &|error| {
                    used.borrow_mut().push("retry");
                    retry(error)
                },
            },
        );
        (result, used.into_inner())
    }

    /// The delete of the answer `a`, without a failing save.
    fn delete_listed<T: Editable>(
        vault: &mut Box<dyn Vault>,
        entries: &[T],
    ) -> Result<usize, Error> {
        run(vault, entries, &no_retry).0
    }

    /// The bug of passlane#151: "all" ran a second, case-sensitive search
    /// over every kind of entry. It now deletes the listed ids.
    #[test]
    fn all_deletes_the_listed_credentials_and_nothing_else() {
        let scratch = Scratch::new();
        let mut vault = scratch.open();
        let listed = vault.grep(Some("shop"));
        assert_eq!(listed.len(), 3, "the three spellings are listed");
        let asked = RefCell::new(Vec::new());

        let result = delete_all_listed(
            &mut vault,
            &listed,
            true,
            |question| {
                asked.borrow_mut().push(question.to_string());
                true
            },
            delete_listed,
        );

        assert_eq!(result.unwrap(), Some("Deleted 3 entries".to_string()));
        assert_eq!(*asked.borrow(), vec!["Delete all 3 listed entries?"]);
        let left = vault.grep(None);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].title(), "bank");
        assert_eq!(counts(vault.as_ref()), (1, 1, 2, 1));
        assert_eq!(counts(scratch.open().as_ref()), (1, 1, 2, 1));
    }

    #[test]
    fn all_deletes_the_listed_entries_of_the_other_kinds() {
        let scratch = Scratch::new();
        let mut vault = scratch.open();
        let notes = vault.find_notes();
        let result = delete_all_listed(&mut vault, &notes, true, |_| true, delete_listed);
        assert_eq!(result.unwrap(), Some("Deleted 2 entries".to_string()));
        assert_eq!(counts(vault.as_ref()), (4, 1, 0, 1));
    }

    #[test]
    fn all_deletes_nothing_when_the_confirmation_is_declined() {
        let scratch = Scratch::new();
        let mut vault = scratch.open();
        let listed = vault.grep(Some("shop"));
        let result = delete_all_listed(
            &mut vault,
            &listed,
            true,
            |_| false,
            |_, _: &[Credential]| panic!("nothing is deleted after a No"),
        );
        assert_eq!(result.unwrap(), Some("Nothing was deleted".to_string()));
        assert_eq!(counts(vault.as_ref()), ALL);
    }

    #[test]
    fn all_is_refused_without_a_terminal_and_does_not_ask() {
        let scratch = Scratch::new();
        let mut vault = scratch.open();
        let listed = vault.grep(Some("shop"));
        let error = delete_all_listed(
            &mut vault,
            &listed,
            false,
            |_| panic!("nothing can be confirmed without a terminal"),
            |_, _: &[Credential]| panic!("nothing is deleted without a terminal"),
        )
        .unwrap_err();
        assert_eq!(
            error.message,
            "Deleting all listed entries has to be confirmed at a terminal. Nothing was deleted."
        );
        assert_eq!(counts(vault.as_ref()), ALL);
    }

    #[test]
    fn the_help_line_names_the_answer() {
        assert!(ROW_HELP.contains("a deletes all listed"));
    }

    /// An entry whose agent policy alone was changed is not the entry
    /// that was listed, for every kind of entry.
    #[test]
    fn a_changed_agent_policy_is_a_changed_entry() {
        use passlane_core::vault::entities::AgentPolicy;
        let scratch = Scratch::new();
        let vault = scratch.open();

        let card = vault.find_payments().remove(0);
        assert!(as_listed(&card.clone(), &card));
        assert!(!as_listed(
            &card.clone().with_agent_policy(AgentPolicy::Ask),
            &card
        ));
        let note = vault.find_notes().remove(0);
        assert!(as_listed(&note.clone(), &note));
        assert!(!as_listed(
            &note.clone().with_agent_policy(AgentPolicy::Allow),
            &note
        ));
        let totp = vault.find_totp(None).remove(0);
        assert!(as_listed(&totp.clone(), &totp));
        assert!(!as_listed(
            &totp.clone().with_agent_policy(AgentPolicy::Ask),
            &totp
        ));
        // A credential's policy is one of its custom attributes.
        let credential = vault.grep(Some("bank")).remove(0);
        assert!(as_listed(&credential.clone(), &credential));
        let allowed = credential
            .clone()
            .with_custom_attributes(&[("agent".to_string(), "allow".to_string())]);
        assert_eq!(allowed.agent_policy(), AgentPolicy::Allow);
        assert!(!as_listed(&allowed, &credential));
    }

    /// passlane#195: a delete whose save fails leaves the entries in the
    /// vault in memory, and the retry deletes them once.
    #[test]
    fn a_failed_save_of_a_delete_is_tried_again() {
        let scratch = Scratch::new();
        let mut vault = scratch.open();
        let listed = vault.grep(Some("shop"));

        scratch.connected.store(false, Ordering::SeqCst);
        let (result, used) = run(&mut vault, &listed, &|error| {
            assert_eq!(error.message, "The key is not connected.");
            // The key is plugged in before the answer.
            scratch.connected.store(true, Ordering::SeqCst);
            Ok(())
        });
        assert_eq!(result.unwrap(), 3);
        assert_eq!(used, ["retry"]);
        assert_eq!(counts(vault.as_ref()), (1, 1, 2, 1));
        assert_eq!(counts(scratch.open().as_ref()), (1, 1, 2, 1));
    }

    /// A declined retry ends the command, and the vault in memory still
    /// holds every entry: the next command of a REPL sees what the file
    /// holds.
    #[test]
    fn a_delete_that_is_given_up_leaves_every_entry_in_memory() {
        let scratch = Scratch::new();
        let mut vault = scratch.open();
        scratch.connected.store(false, Ordering::SeqCst);

        let credentials = vault.grep(Some("shop"));
        let cards = vault.find_payments();
        let notes = vault.find_notes();
        let totps = vault.find_totp(None);
        let give_up = |_: Error| Err(Error::new(NOT_DELETED));
        for result in [
            run(&mut vault, &credentials, &give_up),
            run(&mut vault, &credentials[..1], &give_up),
            run(&mut vault, &cards, &give_up),
            run(&mut vault, &notes, &give_up),
            run(&mut vault, &totps, &give_up),
        ] {
            assert_eq!(result.0.unwrap_err().message, "Nothing was deleted.");
            assert_eq!(result.1, ["retry"]);
        }
        assert_eq!(counts(vault.as_ref()), ALL);

        // The same vault in memory can still delete and save.
        scratch.connected.store(true, Ordering::SeqCst);
        assert_eq!(run(&mut vault, &notes, &no_retry).0.unwrap(), 2);
        assert_eq!(counts(scratch.open().as_ref()), (4, 1, 0, 1));
    }

    /// The file changed after the entries were listed: the vault is
    /// opened again and the entries are deleted from what it holds now.
    #[test]
    fn a_delete_is_made_to_a_vault_that_changed_elsewhere() {
        let scratch = Scratch::new();
        let mut vault = scratch.open();
        let listed = vault.grep(Some("shop"));
        scratch
            .open()
            .save_one_credential(Credential::new(None, "pw", "elsewhere", "e", None, None))
            .unwrap();

        let (result, used) = run(&mut vault, &listed, &no_retry);
        assert_eq!(result.unwrap(), 3);
        assert_eq!(used, ["changed"]);
        let mut left: Vec<String> = scratch
            .open()
            .grep(None)
            .iter()
            .map(|c| c.title().to_string())
            .collect();
        left.sort();
        assert_eq!(left, ["bank", "elsewhere"]);
    }

    /// An entry that another writer changed or deleted meanwhile is not
    /// what was listed: nothing is deleted.
    #[test]
    fn an_entry_that_changed_or_went_elsewhere_ends_the_delete() {
        // Changed elsewhere.
        let scratch = Scratch::new();
        let mut vault = scratch.open();
        let listed = vault.grep(Some("shop"));
        let other = &listed[1];
        scratch
            .open()
            .update_credential(Credential::new(
                Some(other.uuid()),
                "another-password",
                other.title(),
                other.username(),
                None,
                None,
            ))
            .unwrap();
        let (result, used) = run(&mut vault, &listed, &no_retry);
        assert_eq!(
            result.unwrap_err().message,
            format!(
                "'{}' was changed in the vault after it was listed. Nothing was deleted.",
                other.title()
            )
        );
        assert_eq!(used, ["changed"]);
        assert_eq!(counts(scratch.open().as_ref()), ALL);
        // The vault in memory is what the file holds now.
        assert_eq!(counts(vault.as_ref()), ALL);

        // Deleted elsewhere.
        let scratch = Scratch::new();
        let mut vault = scratch.open();
        let notes = vault.find_notes();
        scratch.open().delete_note(&notes[0].id()).unwrap();
        let (result, used) = run(&mut vault, &notes, &no_retry);
        assert_eq!(
            result.unwrap_err().message,
            format!(
                "'{}' was deleted from the vault after it was listed. Nothing was deleted.",
                notes[0].title()
            )
        );
        assert_eq!(used, ["changed"]);
        assert_eq!(counts(scratch.open().as_ref()), (4, 1, 1, 1));
    }
}
