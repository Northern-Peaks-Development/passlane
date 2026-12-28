use crate::actions::{ItemType, UnlockingAction};
use crate::completion_cache;
use crate::store;
use clap::ArgMatches;
use passlane_core::vault::entities::Error;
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

fn push_from_csv(vault: &mut Box<dyn Vault>, file_path: &str) -> Result<i64, Error> {
    let creds = store::read_from_csv(file_path)?;
    vault.save_credentials(&creds)?;
    let num_imported = creds.len();
    Ok(num_imported.try_into().unwrap())
}

/// Import TOTP entries. The file is read and checked whole before the
/// vault is touched, and the entries are saved with one save.
fn push_totp_from_csv(vault: &mut Box<dyn Vault>, file_path: &str) -> Result<i64, Error> {
    let totps = store::read_totp_from_csv(file_path)?;
    if !totps.is_empty() {
        vault.save_totps(&totps)?;
    }
    Ok(totps.len() as i64)
}

impl UnlockingAction for ImportCsvAction {
    fn run_with_vault(&self, vault: &mut Box<dyn Vault>) -> Result<Option<String>, Error> {
        let imported = match self.item_type {
            ItemType::Totp => push_totp_from_csv(vault, &self.file_path),
            _ => push_from_csv(vault, &self.file_path),
        };
        let result = imported
            .map(|count| format!("Imported {} entries", count))
            .map(Some);
        if result.is_ok() {
            completion_cache::update_cache(vault);
        }
        result
    }
}
