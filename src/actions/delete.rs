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

/// Ask which of the `listed` rows to delete: one row, or all of them.
fn ask_row_to_delete(listed: usize) -> Result<RowAnswer, Error> {
    ui::input::ask_index_or_all(ROW_QUESTION, listed as i16 - 1, ROW_HELP)
        .map_err(|message| Error { message })
}

/// The question that confirms the answer `a`.
fn delete_all_question(listed: usize) -> String {
    format!("Delete all {listed} listed entries?")
}

/// The answer `a` of the row prompt (passlane#151): delete the entries
/// that were listed, by their ids, and nothing else. It is confirmed with
/// the number of entries, and refused where it cannot be confirmed.
fn delete_all_listed(
    vault: &mut dyn Vault,
    ids: &[Uuid],
    at_terminal: bool,
    confirm: impl FnOnce(&str) -> bool,
) -> Result<Option<String>, Error> {
    if !at_terminal {
        return Err(Error {
            message: "Deleting all listed entries has to be confirmed at a terminal. \
                      Nothing was deleted."
                .to_string(),
        });
    }
    if !confirm(&delete_all_question(ids.len())) {
        return Ok(Some("Nothing was deleted".to_string()));
    }
    let deleted = vault.delete_entries(ids)?;
    Ok(Some(format!("Deleted {deleted} entries")))
}

/// [`delete_all_listed`] with the real terminal and the real prompt.
fn confirm_and_delete_all_listed(
    vault: &mut dyn Vault,
    ids: &[Uuid],
) -> Result<Option<String>, Error> {
    delete_all_listed(
        vault,
        ids,
        std::io::stdin().is_terminal(),
        ui::input::ask_delete_all_listed,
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
        self.vault.delete_credentials(the_match.uuid())?;
        Ok(Some("Deleted".to_string()))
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
            RowAnswer::All => {
                let ids: Vec<Uuid> = matches.iter().map(|c| *c.uuid()).collect();
                confirm_and_delete_all_listed(self.vault.as_mut(), &ids)
            }
            RowAnswer::Row(index) => {
                println!(
                    "Deleting credential for title '{}'...",
                    matches[index].title()
                );
                self.vault.delete_credentials(matches[index].uuid())?;
                Ok(Some("Deleted".to_string()))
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
            self.vault.delete_payment(the_match.id())?;
            return Ok(Some("Deleted".to_string()));
        }
        Ok(None)
    }

    fn handle_many_matches(
        &mut self,
        matches: Vec<Self::ItemType>,
    ) -> Result<Option<String>, Error> {
        match ask_row_to_delete(matches.len())? {
            RowAnswer::All => {
                let ids: Vec<Uuid> = matches.iter().map(|e| *e.id()).collect();
                confirm_and_delete_all_listed(self.vault.as_mut(), &ids)
            }
            RowAnswer::Row(index) => {
                println!("Deleting payment card '{}'...", matches[index].name());
                self.vault.delete_payment(&matches[index].id())?;
                Ok(Some("Deleted".to_string()))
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
            self.vault.delete_note(&the_match.id())?;
            return Ok(Some("Deleted".to_string()));
        }
        Ok(None)
    }

    fn handle_many_matches(
        &mut self,
        matches: Vec<Self::ItemType>,
    ) -> Result<Option<String>, Error> {
        match ask_row_to_delete(matches.len())? {
            RowAnswer::All => {
                let ids: Vec<Uuid> = matches.iter().map(|e| e.id()).collect();
                confirm_and_delete_all_listed(self.vault.as_mut(), &ids)
            }
            RowAnswer::Row(index) => {
                println!("Deleting note with title '{}'...", matches[index].title());
                self.vault.delete_note(&matches[index].id())?;
                Ok(Some("Deleted".to_string()))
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
            self.vault.delete_totp(&the_match.id())?;
            return Ok(Some("Deleted".to_string()));
        }
        Ok(None)
    }

    fn handle_many_matches(
        &mut self,
        matches: Vec<Self::ItemType>,
    ) -> Result<Option<String>, Error> {
        match ask_row_to_delete(matches.len())? {
            RowAnswer::All => {
                let ids: Vec<Uuid> = matches.iter().map(|e| *e.id()).collect();
                confirm_and_delete_all_listed(self.vault.as_mut(), &ids)
            }
            RowAnswer::Row(index) => {
                println!(
                    "Deleting TOTP entry labeled '{}'...",
                    matches[index].label()
                );
                self.vault.delete_totp(&matches[index].id())?;
                Ok(Some("Deleted".to_string()))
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
    use passlane_core::vault::entities::Expiry;
    use passlane_core::vault::keepass_vault::KeepassVault;
    use passlane_core::vault::vault_trait::{NoteVault, PasswordVault, PaymentVault, TotpVault};
    use std::cell::RefCell;

    /// A scratch vault where the text "shop" is in the titles of three
    /// credentials (in three spellings), a card, a note and a
    /// one-time-code entry, next to one credential without it.
    fn vault() -> Box<dyn Vault> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path = path.to_str().unwrap().to_string();
        // The temp dir must outlive the vault.
        std::mem::forget(dir);
        let mut vault = KeepassVault::new(&path, "delete-test-password", None, None).unwrap();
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
        Box::new(vault)
    }

    fn listed_credentials(vault: &dyn Vault) -> Vec<Uuid> {
        vault.grep(Some("shop")).iter().map(|c| *c.uuid()).collect()
    }

    /// The bug of passlane#151: "all" ran a second, case-sensitive search
    /// over every kind of entry. It now deletes the listed ids.
    #[test]
    fn all_deletes_the_listed_credentials_and_nothing_else() {
        let mut vault = vault();
        let listed = listed_credentials(vault.as_ref());
        assert_eq!(listed.len(), 3, "the three spellings are listed");
        let asked = RefCell::new(Vec::new());

        let result = delete_all_listed(vault.as_mut(), &listed, true, |question| {
            asked.borrow_mut().push(question.to_string());
            true
        });

        assert_eq!(result.unwrap(), Some("Deleted 3 entries".to_string()));
        assert_eq!(*asked.borrow(), vec!["Delete all 3 listed entries?"]);
        let left = vault.grep(None);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].title(), "bank");
        assert_eq!(vault.find_payments().len(), 1);
        assert_eq!(vault.find_notes().len(), 2);
        assert_eq!(vault.find_totp(None).len(), 1);
    }

    #[test]
    fn all_deletes_the_listed_entries_of_the_other_kinds() {
        let mut vault = vault();
        let notes: Vec<Uuid> = vault.find_notes().iter().map(|n| n.id()).collect();
        let result = delete_all_listed(vault.as_mut(), &notes, true, |_| true);
        assert_eq!(result.unwrap(), Some("Deleted 2 entries".to_string()));
        assert!(vault.find_notes().is_empty());
        assert_eq!(vault.grep(None).len(), 4);
        assert_eq!(vault.find_payments().len(), 1);
        assert_eq!(vault.find_totp(None).len(), 1);
    }

    #[test]
    fn all_deletes_nothing_when_the_confirmation_is_declined() {
        let mut vault = vault();
        let listed = listed_credentials(vault.as_ref());
        let result = delete_all_listed(vault.as_mut(), &listed, true, |_| false);
        assert_eq!(result.unwrap(), Some("Nothing was deleted".to_string()));
        assert_eq!(vault.grep(None).len(), 4);
    }

    #[test]
    fn all_is_refused_without_a_terminal_and_does_not_ask() {
        let mut vault = vault();
        let listed = listed_credentials(vault.as_ref());
        let error = delete_all_listed(vault.as_mut(), &listed, false, |_| {
            panic!("nothing can be confirmed without a terminal")
        })
        .unwrap_err();
        assert_eq!(
            error.message,
            "Deleting all listed entries has to be confirmed at a terminal. Nothing was deleted."
        );
        assert_eq!(vault.grep(None).len(), 4);
    }

    #[test]
    fn the_help_line_names_the_answer() {
        assert!(ROW_HELP.contains("a deletes all listed"));
    }
}
