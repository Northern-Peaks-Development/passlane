use clap::ArgMatches;

use crate::actions::saving::{self, SaveSources};
use crate::agent::{self, RevealContext};
use crate::completion_cache;
use crate::ui::output::{
    show_credentials_table, show_notes_table, show_payment_cards_table, show_totp_table,
};
use crate::{ItemType, MatchHandlerTemplate, UnlockingAction, handle_matches, ui};
use passlane_core::vault::entities::{
    AGENT_ATTRIBUTE, AgentPolicy, Credential, Error, Note, PaymentCard, Totp,
};
use passlane_core::vault::vault_trait::Vault;
use uuid::Uuid;

/// The edit prompts pre-fill the entry's current values — including secret
/// fields such as the TOTP secret, card number and note content — so an
/// edit reveals the entry just like `show` does, and the agent policy
/// applies the same way: `ask` entries prompt for approval, and without an
/// interactive terminal restricted entries are refused outright.
fn gate_edit(policy: AgentPolicy, entry_id: &str, entry: &str, field: &str) -> Result<(), Error> {
    agent::enforce_reveal(
        policy,
        RevealContext::for_reveal(false),
        entry_id,
        entry,
        field,
    )
}

/// An entry `edit` changes: how it is found again in a vault that was
/// opened a second time, and how its edit is saved. `delete` finds its
/// entries again the same way (passlane#195).
pub(crate) trait Editable: Clone + serde::Serialize {
    /// The entry's id.
    fn entry_id(&self) -> Uuid;
    /// The entry's agent policy, as it was read from the vault. An edit
    /// does not write it and [`same`] leaves it out; `delete` compares
    /// it.
    fn policy(&self) -> AgentPolicy;
    /// The entry with this entry's id, as `vault` holds it now.
    fn stored(&self, vault: &dyn Vault) -> Option<Self>;
    /// Save this entry over the one with its id.
    fn update(&self, vault: &mut Box<dyn Vault>) -> Result<(), Error>;
    /// What the entry is called in a message.
    fn shown_as(&self) -> &str;
    /// What the entry holds that its serialized form leaves out and an
    /// edit writes back, for [`same`].
    fn unserialized(&self) -> Option<&str> {
        None
    }
    /// This edit of the entry `shown`, to be saved over `now`, the
    /// version another writer saved meanwhile: with whatever the edit
    /// did not set itself and must not take back from the older copy.
    fn saved_over(&self, _shown: &Self, _now: &Self) -> Self {
        self.clone()
    }
}

impl Editable for Credential {
    fn policy(&self) -> AgentPolicy {
        self.agent_policy()
    }

    fn entry_id(&self) -> Uuid {
        *self.uuid()
    }

    fn stored(&self, vault: &dyn Vault) -> Option<Self> {
        let mut all = vault.grep(None);
        let index = all.iter().position(|c| c.uuid() == self.uuid())?;
        Some(all.swap_remove(index))
    }

    fn update(&self, vault: &mut Box<dyn Vault>) -> Result<(), Error> {
        vault.update_credential(self.clone())
    }

    fn shown_as(&self) -> &str {
        self.title()
    }

    /// A credential's agent policy is one of its custom attributes, and
    /// an edit writes those. An edit that left the policy as it was
    /// shown keeps the policy the file has now: saving over the other
    /// version must not put back an older, perhaps less strict, policy.
    /// An edit that set the policy itself keeps what it set.
    fn saved_over(&self, shown: &Self, now: &Self) -> Self {
        let agent = |credential: &Credential| {
            credential
                .custom_attributes()
                .iter()
                .find(|(key, _)| key == AGENT_ATTRIBUTE)
                .map(|(_, value)| value.clone())
        };
        if agent(self) != agent(shown) {
            return self.clone();
        }
        let mut attributes: Vec<(String, String)> = self
            .custom_attributes()
            .iter()
            .filter(|(key, _)| key != AGENT_ATTRIBUTE)
            .cloned()
            .collect();
        if let Some(policy) = agent(now) {
            attributes.push((AGENT_ATTRIBUTE.to_string(), policy));
        }
        self.clone().with_custom_attributes(&attributes)
    }
}

impl Editable for PaymentCard {
    fn policy(&self) -> AgentPolicy {
        self.agent_policy()
    }

    fn entry_id(&self) -> Uuid {
        *self.id()
    }

    fn stored(&self, vault: &dyn Vault) -> Option<Self> {
        let mut all = vault.find_payments();
        let index = all.iter().position(|c| c.id() == self.id())?;
        Some(all.swap_remove(index))
    }

    fn update(&self, vault: &mut Box<dyn Vault>) -> Result<(), Error> {
        vault.update_payment(self.clone())
    }

    fn shown_as(&self) -> &str {
        self.name()
    }
}

impl Editable for Note {
    fn policy(&self) -> AgentPolicy {
        self.agent_policy()
    }

    fn entry_id(&self) -> Uuid {
        self.id()
    }

    fn stored(&self, vault: &dyn Vault) -> Option<Self> {
        let mut all = vault.find_notes();
        let index = all.iter().position(|n| n.id() == self.id())?;
        Some(all.swap_remove(index))
    }

    fn update(&self, vault: &mut Box<dyn Vault>) -> Result<(), Error> {
        vault.update_note(self.clone())
    }

    fn shown_as(&self) -> &str {
        self.title()
    }
}

impl Editable for Totp {
    fn policy(&self) -> AgentPolicy {
        self.agent_policy()
    }

    fn entry_id(&self) -> Uuid {
        *self.id()
    }

    fn stored(&self, vault: &dyn Vault) -> Option<Self> {
        let mut all = vault.find_totp(None);
        let index = all.iter().position(|t| t.id() == self.id())?;
        Some(all.swap_remove(index))
    }

    fn update(&self, vault: &mut Box<dyn Vault>) -> Result<(), Error> {
        vault.update_totp(self.clone())
    }

    fn shown_as(&self) -> &str {
        self.label()
    }

    /// The `otpauth://` URL as the file holds it: it is what an edit
    /// writes, and it can differ where the parsed fields do not.
    fn unserialized(&self) -> Option<&str> {
        Some(self.url())
    }
}

/// The error a declined retry, or a declined replacement, ends the
/// command with.
const NOT_SAVED: &str = "The edit was not saved.";

/// The notice before the vault is opened a second time.
const VAULT_CHANGED: &str = "The vault's file changed while the entry was edited. Opening it again \
                             to make the edit to what it holds now.";

/// What the save of an edit asks of the world. The tests inject each one.
struct EditSources<'a> {
    save: SaveSources<'a>,
    /// Asked when the entry itself was changed elsewhere while it was
    /// edited, with the entry's name: whether the edit replaces that
    /// version.
    replace: &'a dyn Fn(&str) -> bool,
}

/// Whether two entries hold the same in everything an edit writes: every
/// serialized field, the secret ones included, and what
/// [`Editable::unserialized`] adds. Left out are the modification time
/// (an entry that has none in the file is read with the time of the
/// read) and the agent policy, which an edit does not write: it stays
/// as the file has it.
pub(crate) fn same<T: Editable>(a: &T, b: &T) -> bool {
    let fields = |entry: &T| {
        let mut value = serde_json::to_value(entry).ok()?;
        value.as_object_mut()?.remove("last_modified");
        Some(value)
    };
    match (fields(a), fields(b)) {
        (Some(fields_a), Some(fields_b)) => {
            fields_a == fields_b && a.unserialized() == b.unserialized()
        }
        _ => false,
    }
}

/// Save `updated`, the edit of the entry `shown` in the prompts
/// (passlane#190). A save that fails can be tried again, and the edit is
/// kept until then. When the vault's file was changed by another writer
/// since the unlock, the vault is opened again and the edit is made to
/// what it holds now ([`saving::save_with`]) — but the prompts showed the
/// older copy of the entry, so the edit is made without a question only
/// when the entry itself is still what was shown. An entry that was
/// changed elsewhere too is replaced only when `sources.replace` says so,
/// and one that was deleted elsewhere ends the command.
fn save_edit<T: Editable>(
    vault: &mut Box<dyn Vault>,
    shown: &T,
    updated: &T,
    sources: &EditSources,
) -> Result<(), Error> {
    // What is saved: the edit, or after a Yes the edit as it goes over
    // the other writer's version.
    let to_save = std::cell::RefCell::new(updated.clone());
    saving::save_with(
        vault,
        &sources.save,
        &|vault| match shown.stored(vault) {
            None => Err(Error::new(&format!(
                "'{}' was deleted from the vault while it was edited. {NOT_SAVED}",
                shown.shown_as()
            ))),
            Some(now) if same(&now, shown) => Ok(()),
            Some(now) if (sources.replace)(shown.shown_as()) => {
                to_save.replace(updated.saved_over(shown, &now));
                Ok(())
            }
            Some(_) => Err(Error::new(NOT_SAVED)),
        },
        &|vault| {
            println!("Saving...");
            to_save.borrow().update(vault)
        },
    )
}

/// [`save_edit`] at the real terminal.
fn save_edit_at_terminal<T: Editable>(
    vault: &mut Box<dyn Vault>,
    shown: &T,
    updated: &T,
) -> Result<Option<String>, Error> {
    save_edit(
        vault,
        shown,
        updated,
        &EditSources {
            save: SaveSources {
                changed: &|| eprintln!("{VAULT_CHANGED}"),
                retry: &|error| saving::ask_to_save_again(error, NOT_SAVED),
            },
            replace: &|name| {
                ui::cancel::noting(NOT_SAVED, || ui::input::ask_replace_changed_entry(name))
            },
        },
    )?;
    Ok(Some("Saved".to_string()))
}

struct EditCredentialsTemplate<'a> {
    vault: &'a mut Box<dyn Vault>,
}

impl<'a> EditCredentialsTemplate<'a> {
    fn edit_and_save_credential(
        &mut self,
        credential: &Credential,
    ) -> Result<Option<String>, Error> {
        gate_edit(
            credential.agent_policy(),
            &credential.uuid().to_string(),
            credential.title(),
            "password",
        )?;
        let updated = ui::input::ask_modified_credential(credential);
        save_edit_at_terminal(self.vault, credential, &updated)
    }
}

impl<'a> MatchHandlerTemplate for EditCredentialsTemplate<'a> {
    type ItemType = Credential;

    fn pre_handle_matches(&self, matches: &Vec<Self::ItemType>) {
        println!("Found {} credentials...", matches.len());
    }

    fn handle_one_match(&mut self, the_match: Self::ItemType) -> Result<Option<String>, Error> {
        self.edit_and_save_credential(&the_match)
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
        match ui::input::ask_index(
            "To edit, please enter a row number from the table above",
            matches.len() as i16 - 1,
            Some("Press q to exit without editing"),
        ) {
            Ok(index) => {
                println!(
                    "Editing credential for title '{}'...",
                    matches[index].title()
                );
                self.edit_and_save_credential(&matches[index])
            }
            Err(message) => Err(Error { message }),
        }
    }
}

struct EditNoteTemplate<'a> {
    vault: &'a mut Box<dyn Vault>,
}

impl<'a> EditNoteTemplate<'a> {
    fn edit_and_save_note(&mut self, note: &Note) -> Result<Option<String>, Error> {
        gate_edit(
            note.agent_policy(),
            &note.id().to_string(),
            note.title(),
            "content",
        )?;
        let updated = ui::input::ask_modified_note(note);
        save_edit_at_terminal(self.vault, note, &updated)
    }
}

impl<'a> MatchHandlerTemplate for EditNoteTemplate<'a> {
    type ItemType = Note;

    fn pre_handle_matches(&self, matches: &Vec<Self::ItemType>) {
        println!("Found {} payment cards", matches.len());
        show_notes_table(matches, false, false);
    }

    fn handle_one_match(&mut self, the_match: Self::ItemType) -> Result<Option<String>, Error> {
        self.edit_and_save_note(&the_match)
    }

    fn handle_many_matches(
        &mut self,
        matches: Vec<Self::ItemType>,
    ) -> Result<Option<String>, Error> {
        match ui::input::ask_index(
            "To edit, please enter a row number from the table above",
            matches.len() as i16 - 1,
            Some("Press q to exit without editing"),
        ) {
            Ok(index) => {
                println!("Editing card with title '{}'...", matches[index].title());
                self.edit_and_save_note(&matches[index])
            }
            Err(message) => Err(Error { message }),
        }
    }
}

struct EditPaymentTemplate<'a> {
    vault: &'a mut Box<dyn Vault>,
}

impl<'a> EditPaymentTemplate<'a> {
    fn edit_and_save(&mut self, card: &PaymentCard) -> Result<Option<String>, Error> {
        gate_edit(
            card.agent_policy(),
            &card.id().to_string(),
            card.name(),
            "number",
        )?;
        let updated = ui::input::ask_modified_payment_info(card);
        save_edit_at_terminal(self.vault, card, &updated)
    }
}

impl<'a> MatchHandlerTemplate for EditPaymentTemplate<'a> {
    type ItemType = PaymentCard;

    fn pre_handle_matches(&self, matches: &Vec<Self::ItemType>) {
        println!("Found {} payment cards", matches.len());
        show_payment_cards_table(matches, false, false);
    }

    fn handle_one_match(&mut self, the_match: Self::ItemType) -> Result<Option<String>, Error> {
        self.edit_and_save(&the_match)
    }

    fn handle_many_matches(
        &mut self,
        matches: Vec<Self::ItemType>,
    ) -> Result<Option<String>, Error> {
        match ui::input::ask_index(
            "To edit, please enter a row number from the table above",
            matches.len() as i16 - 1,
            Some("Press q to exit without editing"),
        ) {
            Ok(index) => {
                println!("Editing card with title '{}'...", matches[index].name());
                self.edit_and_save(&matches[index])
            }
            Err(message) => Err(Error { message }),
        }
    }
}

struct EditTotpTemplate<'a> {
    vault: &'a mut Box<dyn Vault>,
}

impl<'a> EditTotpTemplate<'a> {
    fn edit_and_save(&mut self, totp: &Totp) -> Result<Option<String>, Error> {
        // The edit prompt pre-fills the stored secret in cleartext.
        gate_edit(
            totp.agent_policy(),
            &totp.id().to_string(),
            totp.label(),
            "secret",
        )?;
        let updated = ui::input::ask_modified_totp(totp);
        save_edit_at_terminal(self.vault, totp, &updated)
    }
}

impl<'a> MatchHandlerTemplate for EditTotpTemplate<'a> {
    type ItemType = Totp;

    fn pre_handle_matches(&self, matches: &Vec<Self::ItemType>) {
        println!("Found {} TOTP entries", matches.len());
        show_totp_table(matches, false);
    }

    fn handle_one_match(&mut self, the_match: Self::ItemType) -> Result<Option<String>, Error> {
        self.edit_and_save(&the_match)
    }

    fn handle_many_matches(
        &mut self,
        matches: Vec<Self::ItemType>,
    ) -> Result<Option<String>, Error> {
        match ui::input::ask_index(
            "To edit, please enter a row number from the table above",
            matches.len() as i16 - 1,
            Some("Press q to exit without editing"),
        ) {
            Ok(index) => {
                println!("Editing TOTP with label '{}'...", matches[index].label());
                self.edit_and_save(&matches[index])
            }
            Err(message) => Err(Error { message }),
        }
    }
}

pub struct EditAction {
    pub grep: Option<String>,
    pub item_type: ItemType,
}

impl EditAction {
    pub fn new(matches: &ArgMatches) -> EditAction {
        EditAction {
            grep: matches.get_one::<String>("REGEXP").cloned(),
            item_type: ItemType::new_from_args(matches),
        }
    }
}

impl UnlockingAction for EditAction {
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
                    &mut Box::new(EditCredentialsTemplate { vault }),
                )
            }
            ItemType::Payment => handle_matches(
                vault.find_payments(),
                &mut Box::new(EditPaymentTemplate { vault }),
            ),
            ItemType::Note => handle_matches(
                vault.find_notes(),
                &mut Box::new(EditNoteTemplate { vault }),
            ),
            ItemType::Totp => handle_matches(
                vault.find_totp(self.grep.as_deref()),
                &mut Box::new(EditTotpTemplate { vault }),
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
    use passlane_core::vault::keepass_vault::KeepassVault;
    use passlane_core::vault::vault_trait::PasswordVault;
    use std::cell::RefCell;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    const PASSWORD: &str = "edit-test-password";

    /// A scratch vault with the credential `github.com` in it, and a
    /// factor that can be unplugged: while it is, a save fails.
    struct Scratch {
        _dir: tempfile::TempDir,
        path: String,
        connected: Arc<AtomicBool>,
        factor: ChallengeFactor,
    }

    impl Scratch {
        fn new() -> Scratch {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("edit.kdbx").to_str().unwrap().to_string();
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
                .save_one_credential(Credential::new(
                    None,
                    "first-password",
                    "github.com",
                    "alice",
                    None,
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

        /// The stored credential with `title`.
        fn stored(&self, title: &str) -> Option<Credential> {
            self.open()
                .grep(None)
                .into_iter()
                .find(|c| c.title() == title)
        }
    }

    /// `credential` with another password: what the edit prompts return.
    fn with_password(credential: &Credential, password: &str) -> Credential {
        Credential::new(
            Some(credential.uuid()),
            password,
            credential.title(),
            credential.username(),
            None,
            None,
        )
    }

    /// Save `updated` over `shown` with every source recorded in the
    /// order it was used. `retry` answers a failed save, `replace` the
    /// question about an entry that was changed elsewhere.
    fn run(
        vault: &mut Box<dyn Vault>,
        shown: &Credential,
        updated: &Credential,
        retry: &dyn Fn(Error) -> Result<(), Error>,
        replace: Option<bool>,
    ) -> (Result<(), Error>, Vec<&'static str>) {
        let used = RefCell::new(Vec::new());
        let result = save_edit(
            vault,
            shown,
            updated,
            &EditSources {
                save: SaveSources {
                    changed: &|| used.borrow_mut().push("changed"),
                    retry: &|error| {
                        used.borrow_mut().push("retry");
                        retry(error)
                    },
                },
                replace: &|name| {
                    assert_eq!(name, "github.com");
                    used.borrow_mut().push("replace");
                    replace.expect("the replacement is not asked here")
                },
            },
        );
        (result, used.into_inner())
    }

    fn no_retry(error: Error) -> Result<(), Error> {
        panic!("no save should fail here: {}", error.message)
    }

    #[test]
    fn a_failed_save_of_an_edit_is_tried_again_with_what_was_typed() {
        let scratch = Scratch::new();
        let mut vault = scratch.open();
        let shown = vault.grep(None).remove(0);
        let updated = with_password(&shown, "second-password");

        // The key is gone for the save, and back for the second try.
        scratch.connected.store(false, Ordering::SeqCst);
        let (result, used) = run(
            &mut vault,
            &shown,
            &updated,
            &|error| {
                assert_eq!(error.message, "The key is not connected.");
                scratch.connected.store(true, Ordering::SeqCst);
                Ok(())
            },
            None,
        );
        assert!(result.is_ok());
        assert_eq!(used, ["retry"]);
        assert_eq!(
            scratch.stored("github.com").unwrap().password(),
            "second-password"
        );
    }

    #[test]
    fn a_failed_save_that_is_not_tried_again_ends_the_edit_with_nothing_saved() {
        let scratch = Scratch::new();
        let mut vault = scratch.open();
        let shown = vault.grep(None).remove(0);
        scratch.connected.store(false, Ordering::SeqCst);
        let (result, used) = run(
            &mut vault,
            &shown,
            &with_password(&shown, "second-password"),
            &|_| Err(Error::new(NOT_SAVED)),
            None,
        );
        assert_eq!(result.unwrap_err().message, "The edit was not saved.");
        assert_eq!(used, ["retry"]);
        scratch.connected.store(true, Ordering::SeqCst);
        assert_eq!(
            scratch.stored("github.com").unwrap().password(),
            "first-password"
        );
    }

    #[test]
    fn an_edit_is_made_to_a_vault_that_another_writer_changed_meanwhile() {
        let scratch = Scratch::new();
        let mut vault = scratch.open();
        let shown = vault.grep(None).remove(0);
        // Another command adds an entry while this one is edited.
        scratch
            .open()
            .save_one_credential(Credential::new(
                None,
                "other",
                "gitlab.com",
                "bob",
                None,
                None,
            ))
            .unwrap();

        let (result, used) = run(
            &mut vault,
            &shown,
            &with_password(&shown, "second-password"),
            &no_retry,
            None,
        );
        assert!(result.is_ok());
        // The entry itself is as it was shown: nothing is asked.
        assert_eq!(used, ["changed"]);
        assert_eq!(
            scratch.stored("github.com").unwrap().password(),
            "second-password"
        );
        assert!(scratch.stored("gitlab.com").is_some());
    }

    #[test]
    fn an_entry_that_was_changed_elsewhere_is_replaced_only_on_a_yes() {
        for (answer, password) in [(false, "changed-elsewhere"), (true, "second-password")] {
            let scratch = Scratch::new();
            let mut vault = scratch.open();
            let shown = vault.grep(None).remove(0);
            // Another command changes the same entry meanwhile.
            scratch
                .open()
                .update_credential(with_password(&shown, "changed-elsewhere"))
                .unwrap();

            let (result, used) = run(
                &mut vault,
                &shown,
                &with_password(&shown, "second-password"),
                &no_retry,
                Some(answer),
            );
            assert_eq!(used, ["changed", "replace"]);
            match answer {
                true => assert!(result.is_ok()),
                false => assert_eq!(result.unwrap_err().message, "The edit was not saved."),
            }
            assert_eq!(scratch.stored("github.com").unwrap().password(), password);
        }
    }

    fn with_agent(credential: &Credential, password: &str, policy: Option<&str>) -> Credential {
        let attributes: Vec<(String, String)> = policy
            .map(|policy| (AGENT_ATTRIBUTE.to_string(), policy.to_string()))
            .into_iter()
            .collect();
        with_password(credential, password).with_custom_attributes(&attributes)
    }

    /// Saving an edit over a version whose agent policy another writer
    /// tightened does not put the older policy back.
    #[test]
    fn an_edit_saved_over_another_version_keeps_the_policy_the_file_has_now() {
        use passlane_core::vault::entities::AgentPolicy;
        // What the edit sets, and the policy that is stored after a Yes:
        // an edit that leaves the policy alone takes the file's, one
        // that sets it keeps its own.
        for (edit_sets, stored) in [
            (Some("allow"), AgentPolicy::Never),
            (Some("ask"), AgentPolicy::Ask),
        ] {
            let scratch = Scratch::new();
            let mut setup = scratch.open();
            let first = setup.grep(None).remove(0);
            setup
                .update_credential(with_agent(&first, "first-password", Some("allow")))
                .unwrap();
            drop(setup);

            let mut vault = scratch.open();
            let shown = vault.grep(None).remove(0);
            assert_eq!(shown.agent_policy(), AgentPolicy::Allow);
            // Elsewhere the policy is taken away: the entry is `never`.
            scratch
                .open()
                .update_credential(with_agent(&shown, "first-password", None))
                .unwrap();

            let (result, used) = run(
                &mut vault,
                &shown,
                &with_agent(&shown, "second-password", edit_sets),
                &no_retry,
                Some(true),
            );
            assert!(result.is_ok());
            assert_eq!(used, ["changed", "replace"]);
            let now = scratch.stored("github.com").unwrap();
            assert_eq!(now.password(), "second-password");
            assert_eq!(now.agent_policy(), stored);
        }
    }

    #[test]
    fn an_entry_that_was_deleted_elsewhere_ends_the_edit() {
        let scratch = Scratch::new();
        let mut vault = scratch.open();
        let shown = vault.grep(None).remove(0);
        scratch.open().delete_credentials(shown.uuid()).unwrap();

        let (result, used) = run(
            &mut vault,
            &shown,
            &with_password(&shown, "second-password"),
            &no_retry,
            None,
        );
        assert_eq!(
            result.unwrap_err().message,
            "'github.com' was deleted from the vault while it was edited. The edit was not saved."
        );
        assert_eq!(used, ["changed"]);
        assert!(scratch.stored("github.com").is_none());
    }

    #[test]
    fn every_entry_type_is_found_again_by_its_id() {
        let scratch = Scratch::new();
        let mut vault = scratch.open();
        vault
            .save_payment(PaymentCard::new(
                None,
                "Visa",
                "Test User",
                "4111111111111111",
                "123",
                passlane_core::vault::entities::Expiry {
                    month: 12,
                    year: 2030,
                },
                None,
                None,
                None,
            ))
            .unwrap();
        vault
            .save_note(&Note::new(None, "A note", "its content", None))
            .unwrap();
        vault
            .save_totp(&Totp::new(
                None,
                "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
                "GitHub:alice",
                "GitHub",
                "JBSWY3DPEHPK3PXP",
                "SHA1",
                30,
                6,
                None,
            ))
            .unwrap();
        let reopened = scratch.open();
        let vault: &dyn Vault = reopened.as_ref();

        let credential = vault.grep(None).remove(0);
        let card = vault.find_payments().remove(0);
        let note = vault.find_notes().remove(0);
        let totp = vault.find_totp(None).remove(0);
        // What was read is what is found again, field for field.
        assert!(same(&credential.stored(vault).unwrap(), &credential));
        assert!(same(&card.stored(vault).unwrap(), &card));
        assert!(same(&note.stored(vault).unwrap(), &note));
        assert!(same(&totp.stored(vault).unwrap(), &totp));
        assert_eq!(
            (
                credential.shown_as(),
                card.shown_as(),
                note.shown_as(),
                totp.shown_as()
            ),
            ("github.com", "Visa", "A note", "GitHub:alice")
        );
        // An entry with another id is not there, and one that differs
        // in a field is not the same.
        let unknown = Credential::new(None, "pw", "github.com", "alice", None, None);
        assert!(unknown.stored(vault).is_none());
        assert!(!same(&with_password(&credential, "other"), &credential));
        // A code's URL counts although it is not serialized: another
        // writer's change to it that the parsed fields do not show.
        let other_url = Totp::new(
            Some(totp.id()),
            &format!("{}&image=elsewhere", totp.url()),
            totp.label(),
            totp.issuer(),
            totp.secret(),
            totp.algorithm(),
            totp.period(),
            totp.digits(),
            None,
        );
        assert!(!same(&other_url, &totp));
    }
}
