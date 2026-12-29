//! Interactive hardware-key flows: enrollment prompts, the recovery-secret
//! prompt and the backup reminder. The pure parts — `HwKeyConfig`, its
//! parsing, the challenge-response factor and the device-error messages —
//! live in `passlane_core` (`hwkey` and `challenge`).

use keepass_ng::ChallengeResponseKey;
use passlane_core::challenge::ChallengeFactor;
use passlane_core::hwkey::{HwKeyConfig, KeyLookup, key_lookup_error};

use crate::ui::input::ask_with_options;
use passlane_core::vault::entities::Error;
use zeroize::Zeroizing;

/// The serial number of the connected hardware key that a vault is about
/// to be enrolled with (the one with `serial`, when it is given). Nothing
/// is asked: a key that is not connected is an error that names `vault`,
/// so it can be reported before the vault is opened.
pub fn connected_new_key(vault: &str, serial: Option<u32>) -> Result<u32, Error> {
    ChallengeResponseKey::get_yubikey(serial)
        .map(|device| device.serial_number)
        .map_err(|e| key_lookup_error(KeyLookup::New { vault, serial }, e))
}

/// The factor to enroll a vault with, for the connected key `serial` (see
/// [`connected_new_key`]), plus the config to persist once the vault has
/// been re-saved. Asks which slot to use unless `slot` was given on the
/// command line: the one question of a hardware key's enrollment.
pub fn new_key_in_slot(
    serial: u32,
    slot: Option<u8>,
) -> Result<(ChallengeFactor, HwKeyConfig), Error> {
    let config = HwKeyConfig {
        slot: match slot {
            Some(s) => s,
            None => ask_slot()?,
        },
        serial: Some(serial),
    };
    println!(
        "Enrolling hardware key with serial {} (slot {})",
        serial, config.slot
    );
    Ok((
        ChallengeFactor::Yubikey {
            slot: config.slot,
            serial: config.serial,
        },
        config,
    ))
}

/// Find the connected hardware key and ask which slot to enroll, in one
/// step: for a setup whose vault is already open or cannot be opened
/// before its factor is known (`vault add`, `init`). `hwkey add` opens the
/// vault between the two. `vault` is the vault the key is for: a key that
/// is not connected is reported with its name.
pub fn resolve_new_key(
    vault: &str,
    slot: Option<u8>,
    serial: Option<u32>,
) -> Result<(ChallengeFactor, HwKeyConfig), Error> {
    new_key_in_slot(connected_new_key(vault, serial)?, slot)
}

fn ask_slot() -> Result<u8, Error> {
    let answer = ask_with_options(
        "Which challenge-response slot does the key use?",
        vec!["1", "2"],
    );
    answer
        .parse::<u8>()
        .map_err(|_| Error::new("slot must be 1 or 2"))
}

/// Prompt for the backed-up HMAC-SHA1 secret (hex) of the enrolled factor,
/// for recovering a vault whose hardware key or phone has been lost. For a
/// hardware key it is what `ykman otp chalresp` was programmed with (or
/// exported from); for a phone-held key it is the secret printed on the
/// recovery sheet. It becomes the virtual challenge factor, which answers
/// challenges with the same key material the lost key or phone holds. See
/// [`recovery_factor`] for what is accepted.
///
/// The secret is read by the hidden paste reader (passlane#109), not a
/// one-line password prompt: a secret copied from a sheet that lays it
/// out on two lines arrives with a line break in the middle, and a
/// one-line prompt took the first half for the secret and let the rest
/// spill into the master-password prompt. Here the whole paste belongs to
/// this prompt — line breaks inside it are dropped — and nothing of it is
/// echoed.
pub fn recovery_key_from_prompt() -> Result<ChallengeFactor, Error> {
    eprintln!(
        "A hardware key: the 40 hex characters its slot was programmed with. A phone-held key: \
         the secret printed on its recovery sheet — bare hex, or the 'passlane-vkey:…' value a \
         scan of its QR gives. Pasted or typed; spaces and line breaks are ignored."
    );
    // The secret is scrubbed once this scope ends, whatever happens: the
    // reader hands it over zeroizing, and the constructors each own (and
    // zeroize) only their normalized copy.
    let Some(secret): Option<Zeroizing<String>> = crate::ui::paste::read_pasted_secret(
        "Enter the backed-up HMAC-SHA1 secret (hex) of the enrolled factor",
        &crate::phone_key::sheet::is_unfinished_sheet_secret,
    ) else {
        return Err(Error::new(
            "Recovery cancelled: no secret was entered. Nothing was changed.",
        ));
    };
    let (factor, note) = recovery_factor(&secret)?;
    if let Some(note) = note {
        println!("{note}");
    }
    Ok(factor)
}

/// How many characters a recovery secret of the usual kind has: the
/// 20-byte HMAC-SHA1 key in hex.
const USUAL_SECRET_LEN: usize = 40;

/// The failure to report when a vault did not open for a recovery with
/// `recovery_secret` (`None` when the vault was opened another way). Only
/// the vault refusing its key, with a secret of an unusual length, gets
/// the incomplete-secret guidance of [`unusual_secret_failure`]: a vault
/// file that is missing or unreadable, a cancelled prompt or any other
/// failure on the way there says nothing about the secret, and is
/// reported as it is.
pub fn recovery_open_failure(recovery_secret: Option<&ChallengeFactor>, cause: Error) -> Error {
    let unusual = recovery_secret
        .filter(|_| passlane_core::vault::keepass_vault::is_key_refusal(&cause))
        .and_then(unusual_secret_length);
    match unusual {
        Some(length) => unusual_secret_failure(length, &cause),
        None => cause,
    }
}

/// The length of `factor`'s secret when it is not the usual one — the
/// secret that [`recovery_factor`] uses with a note. `None` for a secret
/// of the usual length and for a factor that is no secret at all.
fn unusual_secret_length(factor: &ChallengeFactor) -> Option<usize> {
    match factor {
        ChallengeFactor::Virtual { secret_hex } if secret_hex.len() != USUAL_SECRET_LEN => {
            Some(secret_hex.len())
        }
        _ => None,
    }
}

/// What to say when a vault did not open on a recovery secret of an
/// unusual length (passlane#109): the secret — cut short, or pasted in
/// part — is a likely cause, which the bare "Incorrect key" does not
/// say. The master password is not ruled out: the vault reports one
/// failure for either, and a vault protected by another tool may really
/// have a secret of this length. `cause` is the failure as the vault
/// reported it. Describes the secret by its length only: it is key
/// material.
fn unusual_secret_failure(length: usize, cause: &Error) -> Error {
    Error::new(&format!(
        "The vault did not open. The secret entered has {length} characters where a recovery \
         secret has {USUAL_SECRET_LEN}, so it may be incomplete: enter all of it — pasted as it \
         is on the sheet, line breaks and spaces included, or typed in full — and try again. If \
         the secret is complete as entered, check the master password. Nothing was changed. \
         ({})",
        cause.message
    ))
}

/// The recovery factor for a secret as entered, plus a note to show when
/// the secret is unusual. A hardware key's secret is 40 hex characters, in
/// either case, and whitespace is ignored since pasted secrets carry line
/// breaks. A secret of another length is still used, with a note: usually
/// it is a typo, which the vault then rejects — but a vault protected by
/// another tool may have a secret of another length, and recovery must not
/// lock it out. A secret that is not hex at all is rejected here, before
/// the master password is asked for.
///
/// A secret entered by scanning the recovery sheet's QR may arrive as the
/// versioned payload (`passlane-vkey:v=1;k=<hex>`, passlane#48's reserved
/// format) rather than bare hex; the secret it carries recovers exactly
/// the same (passlane#88).
fn recovery_factor(secret: &str) -> Result<(ChallengeFactor, Option<String>), Error> {
    let secret = crate::phone_key::sheet::unwrap_sheet_payload(secret);
    match ChallengeFactor::from_secret_hex(secret) {
        Ok(factor) => Ok((factor, None)),
        Err(not_a_key) => match ChallengeFactor::from_existing_secret_hex(secret) {
            Ok(factor) => {
                let note = match &factor {
                    ChallengeFactor::Virtual { secret_hex } => Some(format!(
                        "Note: the secret has {} characters; {USUAL_SECRET_LEN} are expected \
                         (a hardware key's slot secret, a recovery sheet's secret). If part of \
                         it is missing, cancel and enter all of it. It is used anyway: a vault \
                         protected by another tool may have a secret of another length.",
                        secret_hex.len()
                    )),
                    // Cannot happen today; keeps working if it ever could.
                    _ => None,
                };
                Ok((factor, note))
            }
            // Not usable at all: report why, precisely.
            Err(_) => Err(not_a_key),
        },
    }
}

/// Warn that without the hardware key or a backup of the slot secret, an
/// enrolled vault cannot be opened.
pub fn print_backup_reminder() {
    println!(
        "Make sure you have a backup of the slot's HMAC-SHA1 secret (e.g. printed when \
         programming the slot with 'ykman otp chalresp'). Without the key or the secret \
         the vault cannot be opened; the secret can be used to recover with \
         'passlane hwkey remove --secret'."
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "0102030405060708090a0b0c0d0e0f1011121314";

    fn answers_with(factor: &ChallengeFactor) -> keepass_ng::ChallengeResponseKey {
        factor.challenge_response_key().unwrap()
    }

    #[test]
    fn a_slot_secret_recovers_without_a_note() {
        // Pasted, with a trailing newline.
        let (factor, note) = recovery_factor(&format!(" {SECRET}\n")).unwrap();
        assert!(note.is_none());
        assert_eq!(
            answers_with(&factor),
            keepass_ng::ChallengeResponseKey::LocalChallenge(SECRET.to_string())
        );
    }

    #[test]
    fn a_scanned_sheet_payload_recovers_like_the_bare_secret() {
        // The recovery sheet's QR, scanned and pasted (passlane#88): the
        // versioned payload carries the same secret, recovered the same.
        let wrapped = format!("passlane-vkey:v=1;k={SECRET}");
        let (factor, note) = recovery_factor(&wrapped).unwrap();
        assert!(
            note.is_none(),
            "a 40-hex secret inside the payload is not unusual: {note:?}"
        );
        assert_eq!(
            answers_with(&factor),
            keepass_ng::ChallengeResponseKey::LocalChallenge(SECRET.to_string())
        );
        // Whitespace around either shape is tolerated as ever.
        let (factor, _) = recovery_factor(&format!("  {wrapped}\n")).unwrap();
        assert_eq!(
            answers_with(&factor),
            keepass_ng::ChallengeResponseKey::LocalChallenge(SECRET.to_string())
        );
        // A payload whose secret is not 40 hex falls through to the
        // recovery rules: used with the note, like the bare form.
        let (_, note) =
            recovery_factor(&format!("passlane-vkey:v=1;k={}", "00".repeat(16))).unwrap();
        let note = note.expect("the unusual length is reported");
        assert!(note.contains("32 characters"), "{note}");
    }

    #[test]
    fn a_secret_of_another_length_is_used_with_a_note() {
        // A vault protected by another tool with a 16-byte secret must stay
        // recoverable; the user is told what is unusual about the secret.
        let short = "000102030405060708090a0b0c0d0e0f";
        let (factor, note) = recovery_factor(short).unwrap();
        let note = note.expect("the unusual length is reported");
        assert!(note.contains("32 characters"), "{note}");
        assert_eq!(
            answers_with(&factor),
            keepass_ng::ChallengeResponseKey::LocalChallenge(short.to_string())
        );
    }

    #[test]
    fn a_typo_in_the_length_gets_the_same_note() {
        // Nothing tells a typo apart from such a vault, so both are used
        // and the vault decides: a typo fails there.
        let (_, note) = recovery_factor(&SECRET[..39]).unwrap();
        let note = note.expect("the unusual length is reported");
        assert!(note.contains("39 characters"), "{note}");
    }

    #[test]
    fn a_secret_pasted_over_two_lines_recovers_like_one_line() {
        // What the paste reader hands over for a two-line sheet
        // (passlane#109): grouped or not, the breaks dropped or kept.
        for pasted in [
            format!("{}\n{}\n", &SECRET[..20], &SECRET[20..]),
            format!("{}\r\n{}", &SECRET[..20], &SECRET[20..]),
            "0102 0304 0506 0708 090a\n0b0c 0d0e 0f10 1112 1314\n".to_string(),
            "0102 0304 0506 0708 090a0b0c 0d0e 0f10 1112 1314".to_string(),
        ] {
            let (factor, note) = recovery_factor(&pasted).unwrap();
            assert!(note.is_none(), "{note:?}");
            assert_eq!(
                answers_with(&factor),
                keepass_ng::ChallengeResponseKey::LocalChallenge(SECRET.to_string())
            );
            assert_eq!(unusual_secret_length(&factor), None);
        }
    }

    #[test]
    fn half_a_secret_is_named_as_such_when_the_vault_refuses_it() {
        // The first line alone: used with the note that says how many
        // characters are expected, and when the vault then refuses it,
        // the failure names the secret — not a bare "Incorrect key".
        let (factor, note) = recovery_factor(&SECRET[..20]).unwrap();
        let note = note.expect("the unusual length is reported");
        assert!(note.contains("20 characters; 40 are expected"), "{note}");
        let length = unusual_secret_length(&factor).expect("an unusual length");
        let failure = unusual_secret_failure(length, &Error::new("Incorrect key"));
        assert!(
            failure
                .message
                .contains("has 20 characters where a recovery secret has 40"),
            "{}",
            failure.message
        );
        assert!(
            failure.message.contains("may be incomplete"),
            "{}",
            failure.message
        );
        // The master password is not ruled out: the vault cannot tell.
        assert!(
            failure.message.contains("check the master password"),
            "{}",
            failure.message
        );
        // The vault's own report is kept, and the secret never shown.
        assert!(
            failure.message.contains("(Incorrect key)"),
            "{}",
            failure.message
        );
        assert!(!failure.message.contains(&SECRET[..20]));
    }

    #[test]
    fn only_a_refused_key_is_put_down_to_the_secret() {
        let (half, _) = recovery_factor(&SECRET[..20]).unwrap();
        let (whole, _) = recovery_factor(SECRET).unwrap();
        // The vault refused the key, and the secret is of an unusual
        // length: the guidance.
        let failure = recovery_open_failure(Some(&half), Error::new("Incorrect key"));
        assert!(
            failure.message.contains("may be incomplete"),
            "{}",
            failure.message
        );
        // Anything else that kept the vault from opening says nothing
        // about the secret, and is reported as it is.
        for cause in [
            "No such file or directory (os error 2)",
            "Failed to open keyfile",
            "cancelled at the terminal",
        ] {
            let failure = recovery_open_failure(Some(&half), Error::new(cause));
            assert_eq!(failure.message, cause);
        }
        // So is a refusal of a secret of the usual length, and one of a
        // vault that was not opened with a recovery secret at all.
        let failure = recovery_open_failure(Some(&whole), Error::new("Incorrect key"));
        assert_eq!(failure.message, "Incorrect key");
        let failure = recovery_open_failure(None, Error::new("Incorrect key"));
        assert_eq!(failure.message, "Incorrect key");
    }

    #[test]
    fn a_secret_that_is_not_hex_is_rejected_at_once() {
        let err = recovery_factor(" \n").unwrap_err();
        assert!(
            err.message.contains("has 0 characters"),
            "unexpected message: {}",
            err.message
        );
        let err = recovery_factor(&SECRET.replacen("01", "0z", 1)).unwrap_err();
        assert!(
            err.message.contains("not a hex digit"),
            "unexpected message: {}",
            err.message
        );
    }
}
