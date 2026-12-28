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
        }
    }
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

    /// Save what was read, with one save for a file of TOTP entries.
    fn save(
        &self,
        vault: &mut Box<dyn Vault>,
        imported: Imported,
    ) -> Result<Option<String>, Error> {
        let count = match imported {
            Imported::Credentials(credentials) => {
                vault.save_credentials(&credentials)?;
                credentials.len()
            }
            Imported::Totps(totps) => {
                if !totps.is_empty() {
                    vault.save_totps(&totps)?;
                }
                totps.len()
            }
        };
        completion_cache::update_cache(vault);
        Ok(Some(format!("Imported {} entries", count)))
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
