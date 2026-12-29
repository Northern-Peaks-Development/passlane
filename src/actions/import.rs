use crate::actions::{ItemType, UnlockingAction, unlock};
use crate::completion_cache;
use crate::store;
use clap::ArgMatches;
use passlane_core::vault::entities::{Credential, Error, Totp};
use passlane_core::vault::vault_trait::Vault;

pub struct ImportCsvAction {
    pub file_path: String,
    /// What the file holds: credentials, or TOTP entries with `-o`.
    pub item_type: ItemType,
    /// Import also the rows whose entry is already in the vault
    /// (`--duplicates`). Without it they are skipped.
    pub duplicates: bool,
}

impl ImportCsvAction {
    pub fn new(matches: &ArgMatches) -> ImportCsvAction {
        ImportCsvAction {
            file_path: matches
                .get_one::<String>("FILE_PATH")
                .expect("required")
                .to_string(),
            // `csv` defines the -o flag only: asking clap for the flags of
            // the other entry types would panic.
            item_type: if matches.get_flag("otp") {
                ItemType::Totp
            } else {
                ItemType::Credential
            },
            duplicates: matches.get_flag("duplicates"),
        }
    }
}

/// Split the rows of an import into those to add and the number that are
/// already in the vault. A row is already there when the vault, as it was
/// before the import, holds an entry with the same key; `key` gives the
/// key of a row and `existing` the keys of the vault's entries. Rows are
/// compared with the vault only, never with each other: two rows of one
/// file that share a key are both added the first time.
fn split_new<T, K: PartialEq>(
    rows: Vec<T>,
    existing: &[K],
    key: impl Fn(&T) -> K,
) -> (Vec<T>, usize) {
    let total = rows.len();
    let new: Vec<T> = rows
        .into_iter()
        .filter(|row| !existing.contains(&key(row)))
        .collect();
    let skipped = total - new.len();
    (new, skipped)
}

/// A credential is the same entry as another with its title and username.
fn credential_key(credential: &Credential) -> (String, String) {
    (
        credential.title().to_string(),
        credential.username().to_string(),
    )
}

/// A TOTP entry is the same entry as another with its label and issuer.
fn totp_key(totp: &Totp) -> (String, String) {
    (totp.label().to_string(), totp.issuer().to_string())
}

/// The line an import ends with.
fn summary(added: usize, skipped: usize) -> String {
    if skipped == 0 {
        format!("Imported {added} entries")
    } else {
        format!("Imported {added} entries, skipped {skipped} already in the vault")
    }
}

/// What tells the owner why rows were skipped and how to import them.
fn skip_notice(skipped: usize, same: &str) -> String {
    let (rows, them) = if skipped == 1 {
        ("1 row is".to_string(), "was skipped. Import it")
    } else {
        (format!("{skipped} rows are"), "were skipped. Import them")
    };
    format!("{rows} already in the vault (same {same}) and {them} anyway with --duplicates.")
}

/// What an import file holds, read and checked.
enum Imported {
    Credentials(Vec<Credential>),
    Totps(Vec<Totp>),
}

impl ImportCsvAction {
    /// Read the file whole. Nothing here needs the vault, so a file that
    /// cannot be imported is refused before anyone is asked for a master
    /// password, a touch or an approval.
    fn read(&self) -> Result<Imported, Error> {
        Ok(match self.item_type {
            ItemType::Totp => Imported::Totps(store::read_totp_from_csv(&self.file_path)?),
            _ => Imported::Credentials(store::read_from_csv(&self.file_path)?),
        })
    }

    /// Save what was read and is not in the vault yet (everything with
    /// `--duplicates`), with one save, and none when nothing is added: a
    /// file imported a second time needs the touch or the approval that
    /// opens the vault, and not a second one for a save.
    fn save(
        &self,
        vault: &mut Box<dyn Vault>,
        imported: Imported,
    ) -> Result<Option<String>, Error> {
        let (added, skipped, same) = self.add_new(vault, imported)?;
        if added > 0 {
            completion_cache::update_cache(vault);
        }
        if skipped > 0 {
            eprintln!("{}", skip_notice(skipped, same));
        }
        Ok(Some(summary(added, skipped)))
    }

    /// Add the rows to the vault and return how many were added, how many
    /// were skipped, and what makes two entries of this type the same.
    fn add_new(
        &self,
        vault: &mut Box<dyn Vault>,
        imported: Imported,
    ) -> Result<(usize, usize, &'static str), Error> {
        Ok(match imported {
            Imported::Credentials(credentials) => {
                let (credentials, skipped) = if self.duplicates {
                    (credentials, 0)
                } else {
                    let existing: Vec<_> = vault.grep(None).iter().map(credential_key).collect();
                    split_new(credentials, &existing, credential_key)
                };
                if !credentials.is_empty() {
                    vault.save_credentials(&credentials)?;
                }
                (credentials.len(), skipped, "title and username")
            }
            Imported::Totps(totps) => {
                let (totps, skipped) = if self.duplicates {
                    (totps, 0)
                } else {
                    let existing: Vec<_> = vault.find_totp(None).iter().map(totp_key).collect();
                    split_new(totps, &existing, totp_key)
                };
                if !totps.is_empty() {
                    vault.save_totps(&totps)?;
                }
                (totps.len(), skipped, "label and issuer")
            }
        })
    }
}

impl UnlockingAction for ImportCsvAction {
    fn execute(&self) -> Result<Option<String>, Error> {
        let imported = self.read()?;
        let mut vault = unlock()?;
        completion_cache::ensure_cache_from_vault(&vault);
        self.save(&mut vault, imported)
    }

    fn run_with_vault(&self, vault: &mut Box<dyn Vault>) -> Result<Option<String>, Error> {
        let imported = self.read()?;
        self.save(vault, imported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use passlane_core::vault::keepass_vault::KeepassVault;

    fn scratch_vault(dir: &tempfile::TempDir) -> Box<dyn Vault> {
        let path = dir.path().join("import.kdbx");
        Box::new(
            KeepassVault::new(path.to_str().unwrap(), "import-test-password", None, None).unwrap(),
        )
    }

    fn action(item_type: ItemType, duplicates: bool) -> ImportCsvAction {
        ImportCsvAction {
            file_path: String::new(),
            item_type,
            duplicates,
        }
    }

    fn cred(title: &str, username: &str, password: &str) -> Credential {
        Credential::new(None, password, title, username, None, None)
    }

    fn totp(label: &str, issuer: &str) -> Totp {
        Totp::new(
            None,
            &format!(
                "otpauth://totp/{label}?secret=JBSWY3DPEHPK3PXP&period=30&digits=6&issuer={issuer}&algorithm=SHA1"
            ),
            label,
            issuer,
            "JBSWY3DPEHPK3PXP",
            "SHA1",
            30,
            6,
            None,
        )
    }

    fn logins() -> Vec<Credential> {
        vec![
            cred("github.com", "alice", "pw1"),
            cred("github.com", "bob", "pw2"),
            cred("shop.example", "alice", "pw3"),
        ]
    }

    #[test]
    fn the_same_credentials_file_imported_twice_adds_nothing_the_second_time() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = scratch_vault(&dir);
        let import = action(ItemType::Credential, false);

        let first = import
            .add_new(&mut vault, Imported::Credentials(logins()))
            .unwrap();
        assert_eq!(first, (3, 0, "title and username"));
        let second = import
            .add_new(&mut vault, Imported::Credentials(logins()))
            .unwrap();
        assert_eq!(second, (0, 3, "title and username"));
        assert_eq!(vault.grep(None).len(), 3);
    }

    #[test]
    fn a_credential_is_the_same_entry_by_title_and_username_only() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = scratch_vault(&dir);
        let import = action(ItemType::Credential, false);
        import
            .add_new(&mut vault, Imported::Credentials(logins()))
            .unwrap();

        let rows = vec![
            // Another password: still the entry that is there. It is
            // skipped, and the vault keeps its own password.
            cred("github.com", "alice", "changed"),
            // Another username, another title, another case: new entries.
            cred("github.com", "carol", "pw4"),
            cred("mail.example", "alice", "pw5"),
            cred("GitHub.com", "alice", "pw6"),
        ];
        let result = import
            .add_new(&mut vault, Imported::Credentials(rows))
            .unwrap();
        assert_eq!((result.0, result.1), (3, 1));
        let all = vault.grep(None);
        assert_eq!(all.len(), 6);
        let alice: Vec<_> = all
            .iter()
            .filter(|c| c.title() == "github.com" && c.username() == "alice")
            .collect();
        assert_eq!(alice.len(), 1);
        assert_eq!(alice[0].password(), "pw1");
    }

    #[test]
    fn rows_of_one_file_are_not_compared_with_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = scratch_vault(&dir);
        let import = action(ItemType::Credential, false);
        let rows = || {
            vec![
                cred("github.com", "alice", "old"),
                cred("github.com", "alice", "new"),
            ]
        };
        let first = import
            .add_new(&mut vault, Imported::Credentials(rows()))
            .unwrap();
        assert_eq!((first.0, first.1), (2, 0));
        // The second time both are in the vault.
        let second = import
            .add_new(&mut vault, Imported::Credentials(rows()))
            .unwrap();
        assert_eq!((second.0, second.1), (0, 2));
        assert_eq!(vault.grep(None).len(), 2);
    }

    #[test]
    fn duplicates_imports_the_rows_that_are_already_in_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = scratch_vault(&dir);
        action(ItemType::Credential, false)
            .add_new(&mut vault, Imported::Credentials(logins()))
            .unwrap();
        let again = action(ItemType::Credential, true)
            .add_new(&mut vault, Imported::Credentials(logins()))
            .unwrap();
        assert_eq!((again.0, again.1), (3, 0));
        assert_eq!(vault.grep(None).len(), 6);

        action(ItemType::Totp, false)
            .add_new(
                &mut vault,
                Imported::Totps(vec![totp("Mail:alice", "Mail")]),
            )
            .unwrap();
        let again = action(ItemType::Totp, true)
            .add_new(
                &mut vault,
                Imported::Totps(vec![totp("Mail:alice", "Mail")]),
            )
            .unwrap();
        assert_eq!((again.0, again.1), (1, 0));
        assert_eq!(vault.find_totp(None).len(), 2);
    }

    #[test]
    fn a_totp_entry_is_the_same_entry_by_label_and_issuer() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = scratch_vault(&dir);
        let import = action(ItemType::Totp, false);
        let codes = || vec![totp("GitHub:alice", "GitHub"), totp("Shop:bob", "Shop")];

        let first = import
            .add_new(&mut vault, Imported::Totps(codes()))
            .unwrap();
        assert_eq!(first, (2, 0, "label and issuer"));
        let second = import
            .add_new(&mut vault, Imported::Totps(codes()))
            .unwrap();
        assert_eq!(second, (0, 2, "label and issuer"));

        let rows = vec![
            totp("GitHub:alice", "GitHub"),
            // The same label at another issuer, and another label.
            totp("GitHub:alice", "GitHub Enterprise"),
            totp("GitHub:carol", "GitHub"),
        ];
        let third = import.add_new(&mut vault, Imported::Totps(rows)).unwrap();
        assert_eq!((third.0, third.1), (2, 1));
        assert_eq!(vault.find_totp(None).len(), 4);
    }

    #[test]
    fn an_import_that_adds_nothing_does_not_save_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = scratch_vault(&dir);
        let import = action(ItemType::Credential, false);
        import
            .add_new(&mut vault, Imported::Credentials(logins()))
            .unwrap();
        let file = dir.path().join("import.kdbx");
        let before = std::fs::read(&file).unwrap();
        import
            .add_new(&mut vault, Imported::Credentials(logins()))
            .unwrap();
        // Every save of a kdbx file re-encrypts it: the same bytes mean
        // there was none.
        assert_eq!(std::fs::read(&file).unwrap(), before);
    }

    #[test]
    fn the_summary_says_how_many_were_added_and_skipped() {
        assert_eq!(summary(3, 0), "Imported 3 entries");
        assert_eq!(
            summary(1, 2),
            "Imported 1 entries, skipped 2 already in the vault"
        );
        assert_eq!(
            summary(0, 3),
            "Imported 0 entries, skipped 3 already in the vault"
        );
        assert_eq!(
            skip_notice(2, "title and username"),
            "2 rows are already in the vault (same title and username) and were skipped. \
             Import them anyway with --duplicates."
        );
        assert_eq!(
            skip_notice(1, "label and issuer"),
            "1 row is already in the vault (same label and issuer) and was skipped. \
             Import it anyway with --duplicates."
        );
    }
}
