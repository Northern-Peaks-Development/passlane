//! The save of a command that asked for something first (`add`, `edit`,
//! `delete`): what was typed or chosen is kept until it is saved or given
//! up (passlane#187, passlane#190, passlane#195).

use crate::actions::at_a_terminal;
use crate::ui;
use crate::ui::style::{self, Stream};
use passlane_core::vault::entities::Error;
use passlane_core::vault::keepass_vault::is_changed_elsewhere;
use passlane_core::vault::vault_trait::Vault;

/// What a save asks of the world besides the vault. The tests inject
/// both and check the order.
pub(crate) struct SaveSources<'a> {
    /// Says that the vault's file changed and is opened again.
    pub changed: &'a dyn Fn(),
    /// Called with the error of a save that failed: `Ok` to try the save
    /// again, or the error the command ends with.
    pub retry: &'a dyn Fn(Error) -> Result<(), Error>,
}

/// Make a change to `vault` and write it with `save`, until it is saved
/// or given up.
///
/// The vault refuses a save when its file no longer holds what was read
/// at the unlock: another passlane command, another KeePass client or a
/// file sync changed it meanwhile, and the save would replace that. Then
/// the vault is opened again (with the key it was unlocked with: a
/// hardware key is touched, a phone approves, as on any open) and `save`
/// is run on what the file holds now. `reopened` sees that vault first;
/// its error ends the command, for a change that cannot be made any more.
///
/// A save that fails for another reason, or a second open that fails,
/// goes to `sources.retry`. A failed save leaves the vault in memory as
/// its file is, so `save` can be run again.
pub(crate) fn save_with(
    vault: &mut Box<dyn Vault>,
    sources: &SaveSources,
    reopened: &dyn Fn(&dyn Vault) -> Result<(), Error>,
    save: &dyn Fn(&mut Box<dyn Vault>) -> Result<(), Error>,
) -> Result<(), Error> {
    loop {
        let failure = match save(vault) {
            Ok(()) => return Ok(()),
            Err(error) if is_changed_elsewhere(&error) => {
                (sources.changed)();
                match vault.reload() {
                    Ok(()) => {
                        reopened(vault.as_ref())?;
                        continue;
                    }
                    // The vault in memory is still the older copy: the
                    // next try is refused and opens the file again.
                    Err(error) => error,
                }
            }
            Err(error) => error,
        };
        (sources.retry)(failure)?;
    }
}

/// What happens after a save failed with `error`. At a terminal the error
/// is shown and `ask` offers another try: what was typed is still in
/// memory, and a hardware key can be connected or the phone picked up
/// before answering. Without a terminal nobody can answer, and the
/// command ends with the save's error as it is. A declined try ends it
/// with `not_saved`: the save's own error was shown above the question.
pub(crate) fn retry_decision(
    interactive: bool,
    error: Error,
    not_saved: &str,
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
        Err(Error::new(not_saved))
    }
}

/// [`retry_decision`] at the real terminal, for a save of something that
/// was typed.
pub(crate) fn ask_to_save_again(error: Error, not_saved: &str) -> Result<(), Error> {
    ask_to_save_again_with(error, not_saved, ui::input::ask_save_again)
}

/// [`retry_decision`] at the real terminal, with the question `ask`.
pub(crate) fn ask_to_save_again_with(
    error: Error,
    not_saved: &str,
    ask: fn() -> bool,
) -> Result<(), Error> {
    retry_decision(
        at_a_terminal(),
        error,
        not_saved,
        |error| eprintln!("{}", style::error(Stream::Stderr, &error.message)),
        // Esc or Ctrl+C at the question ends the command as at any
        // prompt (`Cancelled.`, and exit code 130 for Ctrl+C), with the
        // line that says nothing was saved under it.
        || ui::cancel::noting(not_saved, ask),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn another_try_is_offered_at_a_terminal_only() {
        let failure = || Error::new("the key did not answer");
        let not_saved = "The entry was not saved.";

        // Without a terminal: the save's own error, nothing shown or asked.
        let result = retry_decision(
            false,
            failure(),
            not_saved,
            |_| panic!("nothing is shown"),
            || panic!("nothing is asked"),
        );
        assert_eq!(result.unwrap_err().message, "the key did not answer");

        // At a terminal the error is shown before the question.
        let shown = RefCell::new(Vec::new());
        let result = retry_decision(
            true,
            failure(),
            not_saved,
            |error| shown.borrow_mut().push(error.message.clone()),
            || {
                shown.borrow_mut().push("asked".to_string());
                true
            },
        );
        assert!(result.is_ok());
        assert_eq!(*shown.borrow(), ["the key did not answer", "asked"]);

        // Declined: the error was shown already, so it is not repeated.
        let result = retry_decision(true, failure(), not_saved, |_| {}, || false);
        assert_eq!(result.unwrap_err().message, "The entry was not saved.");
    }
}
