use crate::actions::Action;
use crate::actions::vault::setup_vault;
use crate::vault_registry;
use passlane_core::vault::entities::Error;

pub struct InitAction {
    /// Name for the phone, when one is paired for the first vault.
    pub phone_label: Option<String>,
}

impl Action for InitAction {
    fn run(&self) -> Result<String, Error> {
        let vaults = vault_registry::load()?;
        if !vaults.is_empty() {
            let names = vaults
                .iter()
                .map(|v| v.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            return Ok(format!(
                "Passlane is already initialized with vault(s): {}. Use 'passlane vault add' to register another vault.",
                names
            ));
        }
        // The first vault's setup is 'vault add' itself; 'init' ends with
        // its own last line under the closing summary.
        Ok(format!(
            "{}\n\n{}",
            setup_vault(None, self.phone_label.clone(), None)?,
            SET_UP_LINE
        ))
    }
}

/// The line 'init' ends with, after the closing summary of the vault.
const SET_UP_LINE: &str = "Passlane is set up. 'passlane add' stores your first entry.";
