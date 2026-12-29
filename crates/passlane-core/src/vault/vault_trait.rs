use crate::vault::entities::{Credential, Error, Note, PaymentCard, Totp};
use uuid::Uuid;

pub trait PasswordVault {
    fn get_master_password(&self) -> String;

    fn grep(&self, grep: Option<&str>) -> Vec<Credential>;

    fn save_credentials(&mut self, credentials: &Vec<Credential>) -> Result<i8, Error>;

    fn save_one_credential(&mut self, credential: Credential) -> Result<(), Error>;

    fn update_credential(&mut self, credential: Credential) -> Result<(), Error>;

    fn delete_credentials(&mut self, uuid: &Uuid) -> Result<(), Error>;
}

pub trait PaymentVault {
    fn find_payments(&self) -> Vec<PaymentCard>;

    fn save_payment(&mut self, payment: PaymentCard) -> Result<(), Error>;

    /// Save several cards (an import). The default saves them one by one;
    /// a vault whose save is expensive, or needs an approval, saves once.
    fn save_payments(&mut self, payments: &[PaymentCard]) -> Result<(), Error> {
        for payment in payments {
            self.save_payment(payment.clone())?;
        }
        Ok(())
    }

    fn delete_payment(&mut self, uuid: &Uuid) -> Result<(), Error>;

    fn update_payment(&mut self, payment: PaymentCard) -> Result<(), Error>;
}

pub trait NoteVault {
    fn find_notes(&self) -> Vec<Note>;

    fn save_note(&mut self, note: &Note) -> Result<(), Error>;

    /// Save several notes (an import). The default saves them one by one;
    /// a vault whose save is expensive, or needs an approval, saves once.
    fn save_notes(&mut self, notes: &[Note]) -> Result<(), Error> {
        for note in notes {
            self.save_note(note)?;
        }
        Ok(())
    }

    fn delete_note(&mut self, uuid: &Uuid) -> Result<(), Error>;

    fn update_note(&mut self, note: Note) -> Result<(), Error>;
}

pub trait TotpVault {
    fn find_totp(&self, grep: Option<&str>) -> Vec<Totp>;

    fn save_totp(&mut self, totp: &Totp) -> Result<(), Error>;

    /// Save several entries (an import). The default saves them one by
    /// one; a vault whose save is expensive, or needs an approval, saves
    /// once.
    fn save_totps(&mut self, totps: &[Totp]) -> Result<(), Error> {
        for totp in totps {
            self.save_totp(totp)?;
        }
        Ok(())
    }

    fn delete_totp(&mut self, uuid: &Uuid) -> Result<(), Error>;

    fn update_totp(&mut self, totp: Totp) -> Result<(), Error>;
}

pub trait Vault: PasswordVault + PaymentVault + NoteVault + TotpVault {
    /// Delete exactly the entries with these ids, of any kind, with one
    /// save, and return how many were deleted. An id listed twice counts
    /// once. When an id names no entry nothing is deleted and nothing is
    /// saved.
    ///
    /// The ids come from a search the caller already made and showed:
    /// there is deliberately no delete that runs a search of its own
    /// (passlane#151).
    fn delete_entries(&mut self, ids: &[Uuid]) -> Result<usize, Error>;

    /// Open the vault's file again and take what it holds now, with the
    /// key the vault was opened with. For a save that was refused because
    /// another writer changed the file since it was read
    /// ([`crate::vault::keepass_vault::is_changed_elsewhere`]): after this
    /// the change can be made to what the file holds now. What was changed
    /// in memory and not saved is dropped; when the file cannot be opened,
    /// the vault in memory stays as it was.
    ///
    /// The default is for a vault that cannot do this: it fails, and the
    /// caller reports the refused save.
    fn reload(&mut self) -> Result<(), Error> {
        Err(Error::new(
            "This vault cannot be opened again while the command runs. Run the command again.",
        ))
    }
}
