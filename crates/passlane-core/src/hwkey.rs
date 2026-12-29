//! Hardware-key logic that does not touch the terminal: the enrolled-key
//! configuration ([`HwKeyConfig`]) persisted per vault, and the user-facing
//! messages for keys that are missing or ambiguous. The factor that answers
//! a vault's challenges is [`crate::challenge::ChallengeFactor`], which an
//! enrolled config resolves into. Interactive flows — slot prompts,
//! enrollment, recovery-secret entry — live in the CLI crate.

#[cfg(feature = "usb")]
use keepass_ng::ChallengeResponseKey;
use keepass_ng::{ChallengeResponseKeyError, DatabaseKeyError};
use serde::{Deserialize, Serialize};

#[cfg(feature = "usb")]
use crate::challenge::ChallengeFactor;
use crate::vault::entities::Error;

/// Enrolled hardware-key configuration for a vault: which HMAC-SHA1
/// challenge-response slot to use, plus the serial number of the enrolled key
/// (stored only to disambiguate when several keys are connected).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HwKeyConfig {
    pub slot: u8,
    pub serial: Option<u32>,
}

impl HwKeyConfig {
    /// Parse the legacy `~/.passlane/.hwkey` content, used when migrating an
    /// existing installation to the vault registry: a `slot=` line (required,
    /// 1 or 2) and an optional `serial=` line.
    pub fn parse(content: &str) -> Result<HwKeyConfig, Error> {
        let mut slot: Option<u8> = None;
        let mut serial: Option<u32> = None;
        for line in content.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let (key, value) = line.split_once('=').ok_or_else(|| {
                Error::new(&format!("invalid hardware key config line: '{}'", line))
            })?;
            match key.trim() {
                "slot" => {
                    let parsed = value.trim().parse::<u8>().map_err(|_| {
                        Error::new(&format!("invalid slot '{}': must be 1 or 2", value.trim()))
                    })?;
                    if parsed != 1 && parsed != 2 {
                        return Err(Error::new(&format!(
                            "invalid slot '{}': must be 1 or 2",
                            parsed
                        )));
                    }
                    slot = Some(parsed);
                }
                "serial" => {
                    serial = Some(value.trim().parse::<u32>().map_err(|_| {
                        Error::new(&format!("invalid serial number '{}'", value.trim()))
                    })?);
                }
                other => {
                    return Err(Error::new(&format!(
                        "unknown key '{}' in hardware key config",
                        other
                    )));
                }
            }
        }
        Ok(HwKeyConfig {
            slot: slot
                .ok_or_else(|| Error::new("hardware key config is missing the 'slot' line"))?,
            serial,
        })
    }
}

/// Build the challenge-response key from an enrolled config, resolving the
/// connected device. This is the keepass-ng key form of
/// `ChallengeFactor::yubikey(config.slot, config.serial)`, for callers
/// that want to hand keepass-ng's own key type to the vault.
#[cfg(feature = "usb")]
pub fn configured_challenge_response_key(
    config: &HwKeyConfig,
) -> Result<ChallengeResponseKey, Error> {
    ChallengeFactor::yubikey(config.slot, config.serial)?.challenge_response_key()
}

/// What a hardware key was looked for, for the message when it is not
/// there: an error names the vault and the key it needed, not only that
/// some device was not found (passlane#181).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyLookup<'a> {
    /// The key `vault` is enrolled with, as the registry records it: to
    /// open the vault, to save it, or to take the key off it.
    Enrolled {
        vault: &'a str,
        config: &'a HwKeyConfig,
    },
    /// A key the registry does not describe yet: the one to enroll on
    /// `vault` (`hwkey add`), or the one of a vault that is being set up
    /// (`init`, `vault add`). `serial` is the key that was asked for by
    /// its serial (`hwkey add --serial`), if one was.
    New { vault: &'a str, serial: Option<u32> },
}

/// Why a hardware key could not be used, as far as the messages tell the
/// causes apart.
enum DeviceFault {
    /// No key is connected at all.
    NoKeys,
    /// Keys are connected, but not the one with this serial.
    KeyNotFound(u32),
    /// Several keys are connected and none was named.
    Ambiguous,
    /// Anything else: the slot, the secret, the USB exchange.
    Other,
}

fn device_fault(e: &DatabaseKeyError) -> DeviceFault {
    // `if let`, not a match on `DatabaseKeyError`: only this variant is a
    // device's.
    let DatabaseKeyError::ChallengeResponse(e) = e else {
        return DeviceFault::Other;
    };
    match e {
        ChallengeResponseKeyError::NoKeys => DeviceFault::NoKeys,
        ChallengeResponseKeyError::KeyNotFound(serial) => DeviceFault::KeyNotFound(*serial),
        ChallengeResponseKeyError::AmbiguousKeys => DeviceFault::Ambiguous,
        // What "no key is connected" really arrives as: the USB backend
        // fails the device listing with `DeviceNotFound` before keepass-ng
        // gets to report `NoKeys` for an empty list. Printed as it is,
        // this was the bare "Device not found" of passlane#181.
        #[cfg(feature = "usb")]
        ChallengeResponseKeyError::Api(
            challenge_response::error::ChallengeResponseError::DeviceNotFound,
        ) => DeviceFault::NoKeys,
        // The wildcard also covers keepass-ng's `Api` variant in a build
        // where another crate enabled its USB feature and this crate's
        // `usb` is off.
        _ => DeviceFault::Other,
    }
}

/// Whether `e` is the USB backend finding no key to list. Listing the
/// connected keys (`hwkey status`) reports that as an empty list, not as a
/// failure.
pub fn is_no_key_connected(e: &DatabaseKeyError) -> bool {
    matches!(device_fault(e), DeviceFault::NoKeys)
}

/// Map keepass-ng's device errors to user-facing messages, for a failure
/// that has no vault to name. Shared by
/// [`crate::challenge::ChallengeFactor`] and the vault's own open and save;
/// a caller that knows what the key was for uses [`key_lookup_error`].
pub fn friendly_device_error(e: DatabaseKeyError) -> Error {
    if let Some(message) = missing_key_message(&e) {
        return Error::new(&message);
    }
    let message = match device_fault(&e) {
        // Wording must fit both enrollment ('hwkey add') and unlocking:
        // either way the fix is naming the key via --serial.
        DeviceFault::Ambiguous => "Multiple hardware keys detected. Specify which one to use \
                                   with '--serial <serial>' (see 'passlane hwkey status' for \
                                   connected serials)."
            .into(),
        _ => match e {
            DatabaseKeyError::ChallengeResponse(ChallengeResponseKeyError::InvalidSlot(slot)) => {
                format!("Invalid hardware key slot '{}': must be 1 or 2", slot)
            }
            DatabaseKeyError::ChallengeResponse(ChallengeResponseKeyError::Hex(_)) => {
                "The recovery secret is not valid hex (expected 40 hex characters).".to_string()
            }
            other => format!("{}", other),
        },
    };
    Error::new(&message)
}

/// The message for a hardware key that is not connected, where no vault
/// can be named. `None` for every other failure, which keeps its own
/// message. Also what the vault's own open and save report for a key that
/// was unplugged between being found and being challenged: they know the
/// key, not the vault's name.
pub(crate) fn missing_key_message(e: &DatabaseKeyError) -> Option<String> {
    let message = match device_fault(e) {
        DeviceFault::NoKeys => "No hardware key detected. Connect the key and try again.".into(),
        DeviceFault::KeyNotFound(serial) => format!(
            "Hardware key (serial {serial}) is not connected. Connect the key and try again."
        ),
        DeviceFault::Ambiguous | DeviceFault::Other => return None,
    };
    Some(message)
}

/// [`friendly_device_error`] for a key that a vault already uses and that
/// is looked up again for a challenge — every open and save resolves the
/// device anew. A key that was unplugged since it was first found is named
/// by the serial and slot the factor carries, whether another key is
/// connected now or none is; the vault's name is not known here.
pub fn pinned_key_error(slot: u8, serial: Option<u32>, e: DatabaseKeyError) -> Error {
    match (serial, device_fault(&e)) {
        (Some(serial), DeviceFault::NoKeys | DeviceFault::KeyNotFound(_)) => Error::new(&format!(
            "Hardware key (serial {serial}, slot {slot}) is not connected. Connect the key and \
             try again."
        )),
        _ => friendly_device_error(e),
    }
}

/// [`friendly_device_error`] for a key that was looked for on behalf of a
/// vault: a key that is not connected is named by the vault it belongs to
/// and by the serial and slot the registry records, with what to do about
/// it — connect it, or, for an enrolled key that is lost, take it off the
/// vault with its recovery secret. One text for every path that needs the
/// key: an open, a save, `passwd`, `hwkey remove`, `hwkey add`.
pub fn key_lookup_error(lookup: KeyLookup<'_>, e: DatabaseKeyError) -> Error {
    let fault = device_fault(&e);
    let message = match (lookup, fault) {
        (
            KeyLookup::Enrolled { vault, config },
            DeviceFault::NoKeys | DeviceFault::KeyNotFound(_),
        ) => format!(
            "The hardware key of vault '{vault}' ({}) is not connected. Connect it and try \
             again. If the key is lost, remove it from the vault with its recovery secret: \
             'passlane --vault {vault} hwkey remove --secret'.",
            recorded_key(config)
        ),
        // Only a vault whose registry entry names no serial can get here:
        // with a serial, the key is either found or missing.
        (KeyLookup::Enrolled { vault, config }, DeviceFault::Ambiguous) => format!(
            "Several hardware keys are connected, and vault '{vault}' ({}) does not record \
             which one is its key. Disconnect the others and try again.",
            recorded_key(config)
        ),
        (
            KeyLookup::New {
                vault,
                serial: None,
            },
            DeviceFault::NoKeys,
        ) => format!(
            "No hardware key is connected for vault '{vault}'. Connect the key and try again."
        ),
        // A key asked for by its serial: named by it whether other keys
        // are connected or none is.
        (
            KeyLookup::New {
                vault,
                serial: Some(serial),
            },
            DeviceFault::NoKeys,
        )
        | (KeyLookup::New { vault, .. }, DeviceFault::KeyNotFound(serial)) => format!(
            "The hardware key named for vault '{vault}' (serial {serial}) is not connected. \
             Connect it and try again, or see 'passlane hwkey status' for the serials of the \
             connected keys."
        ),
        // 'vault add' and 'init' take no serial, so the fix that always
        // works comes first.
        (KeyLookup::New { vault, .. }, DeviceFault::Ambiguous) => format!(
            "Several hardware keys are connected, so the one for vault '{vault}' cannot be \
             told. Disconnect the others and try again ('passlane hwkey add' also takes \
             '--serial <serial>'; 'passlane hwkey status' lists the connected serials)."
        ),
        (_, DeviceFault::Other) => return friendly_device_error(e),
    };
    Error::new(&message)
}

/// The key as the registry records it: its serial when one is recorded,
/// and its slot.
fn recorded_key(config: &HwKeyConfig) -> String {
    match config.serial {
        Some(serial) => format!("serial {serial}, slot {}", config.slot),
        None => format!("slot {}", config.slot),
    }
}

/// The connected key `vault` is enrolled with, as the factor that answers
/// its challenges: [`ChallengeFactor::yubikey`] for the registry's
/// `config`, with a failure that names the vault and the key
/// ([`key_lookup_error`]).
#[cfg(feature = "usb")]
pub fn enrolled_key_factor(vault: &str, config: &HwKeyConfig) -> Result<ChallengeFactor, Error> {
    ChallengeFactor::yubikey_for(config.slot, config.serial, |e| {
        key_lookup_error(KeyLookup::Enrolled { vault, config }, e)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_slot_only() {
        let config = HwKeyConfig::parse("slot=2").unwrap();
        assert_eq!(
            config,
            HwKeyConfig {
                slot: 2,
                serial: None
            }
        );
    }

    #[test]
    fn parse_slot_and_serial() {
        let config = HwKeyConfig::parse("slot=1\nserial=12345678\n").unwrap();
        assert_eq!(
            config,
            HwKeyConfig {
                slot: 1,
                serial: Some(12345678)
            }
        );
    }

    #[test]
    fn parse_rejects_invalid_slot() {
        assert!(HwKeyConfig::parse("slot=3").is_err());
        assert!(HwKeyConfig::parse("slot=x").is_err());
    }

    #[test]
    fn parse_rejects_missing_slot() {
        assert!(HwKeyConfig::parse("serial=1").is_err());
        assert!(HwKeyConfig::parse("").is_err());
    }

    #[test]
    fn parse_rejects_unknown_keys() {
        assert!(HwKeyConfig::parse("slot=1\nfoo=bar").is_err());
    }

    fn device_message(e: ChallengeResponseKeyError) -> String {
        friendly_device_error(DatabaseKeyError::ChallengeResponse(e)).message
    }

    #[test]
    fn missing_and_ambiguous_keys_get_actionable_messages() {
        assert_eq!(
            device_message(ChallengeResponseKeyError::NoKeys),
            "No hardware key detected. Connect the key and try again."
        );
        assert_eq!(
            device_message(ChallengeResponseKeyError::KeyNotFound(42)),
            "Hardware key (serial 42) is not connected. Connect the key and try again."
        );
        let ambiguous = device_message(ChallengeResponseKeyError::AmbiguousKeys);
        assert!(
            ambiguous.contains("'--serial <serial>'"),
            "the fix must be named: {}",
            ambiguous
        );
    }

    fn key_error(e: ChallengeResponseKeyError) -> DatabaseKeyError {
        DatabaseKeyError::ChallengeResponse(e)
    }

    /// What the USB backend reports with no key connected: the error that
    /// was printed as a bare "Device not found" (passlane#181).
    #[cfg(feature = "usb")]
    fn device_not_found() -> ChallengeResponseKeyError {
        ChallengeResponseKeyError::Api(
            challenge_response::error::ChallengeResponseError::DeviceNotFound,
        )
    }

    const WORK_KEY: HwKeyConfig = HwKeyConfig {
        slot: 2,
        serial: Some(12345678),
    };

    fn enrolled_message(config: &HwKeyConfig, e: ChallengeResponseKeyError) -> String {
        key_lookup_error(
            KeyLookup::Enrolled {
                vault: "work",
                config,
            },
            key_error(e),
        )
        .message
    }

    fn new_key_message(e: ChallengeResponseKeyError) -> String {
        named_new_key_message(None, e)
    }

    fn named_new_key_message(serial: Option<u32>, e: ChallengeResponseKeyError) -> String {
        key_lookup_error(
            KeyLookup::New {
                vault: "work",
                serial,
            },
            key_error(e),
        )
        .message
    }

    const NOT_CONNECTED: &str = "The hardware key of vault 'work' (serial 12345678, slot 2) is \
        not connected. Connect it and try again. If the key is lost, remove it from the vault \
        with its recovery secret: 'passlane --vault work hwkey remove --secret'.";

    #[test]
    fn an_enrolled_key_that_is_not_connected_is_named_with_its_vault_serial_and_slot() {
        assert_eq!(
            enrolled_message(&WORK_KEY, ChallengeResponseKeyError::NoKeys),
            NOT_CONNECTED
        );
        // Another key is connected, not the vault's: the same thing to do.
        assert_eq!(
            enrolled_message(&WORK_KEY, ChallengeResponseKeyError::KeyNotFound(12345678)),
            NOT_CONNECTED
        );
    }

    #[cfg(feature = "usb")]
    #[test]
    fn the_usb_backend_s_device_not_found_is_a_key_that_is_not_connected() {
        assert_eq!(
            enrolled_message(&WORK_KEY, device_not_found()),
            NOT_CONNECTED
        );
        assert_eq!(
            device_message(device_not_found()),
            "No hardware key detected. Connect the key and try again."
        );
        assert_eq!(
            new_key_message(device_not_found()),
            "No hardware key is connected for vault 'work'. Connect the key and try again."
        );
        assert!(is_no_key_connected(&key_error(device_not_found())));
        assert_eq!(
            missing_key_message(&key_error(device_not_found())).as_deref(),
            Some("No hardware key detected. Connect the key and try again.")
        );
    }

    /// No message of a missing key may be the backend's own text.
    #[cfg(feature = "usb")]
    #[test]
    fn no_path_prints_the_raw_device_not_found() {
        let raw = device_not_found().to_string();
        assert_eq!(raw, "Device not found");
        for message in [
            device_message(device_not_found()),
            enrolled_message(&WORK_KEY, device_not_found()),
            new_key_message(device_not_found()),
        ] {
            assert!(!message.contains(&raw), "raw device error in: {message}");
        }
    }

    #[test]
    fn a_vault_that_records_no_serial_names_the_slot_alone() {
        let config = HwKeyConfig {
            slot: 1,
            serial: None,
        };
        let message = enrolled_message(&config, ChallengeResponseKeyError::NoKeys);
        assert!(
            message.starts_with("The hardware key of vault 'work' (slot 1) is not connected."),
            "{message}"
        );
        assert_eq!(
            enrolled_message(&config, ChallengeResponseKeyError::AmbiguousKeys),
            "Several hardware keys are connected, and vault 'work' (slot 1) does not record \
             which one is its key. Disconnect the others and try again."
        );
    }

    #[test]
    fn a_key_the_registry_does_not_record_yet_is_named_by_its_vault() {
        assert_eq!(
            new_key_message(ChallengeResponseKeyError::NoKeys),
            "No hardware key is connected for vault 'work'. Connect the key and try again."
        );
        let named = new_key_message(ChallengeResponseKeyError::KeyNotFound(42));
        assert!(
            named.starts_with(
                "The hardware key named for vault 'work' (serial 42) is not connected."
            ),
            "{named}"
        );
        // The same key with nothing connected at all: still named.
        assert_eq!(
            named_new_key_message(Some(42), ChallengeResponseKeyError::NoKeys),
            named
        );
        // Nothing is enrolled yet, so there is no recovery route to name.
        assert!(!named.contains("--secret"), "{named}");
        let ambiguous = new_key_message(ChallengeResponseKeyError::AmbiguousKeys);
        assert!(ambiguous.contains("'--serial <serial>'"), "{ambiguous}");
        assert!(ambiguous.contains("vault 'work'"), "{ambiguous}");
        assert!(ambiguous.contains("Disconnect the others"), "{ambiguous}");
    }

    #[test]
    fn a_failure_that_is_no_missing_key_keeps_its_message_whatever_the_lookup() {
        let slot = "Invalid hardware key slot '7': must be 1 or 2";
        assert_eq!(
            enrolled_message(
                &WORK_KEY,
                ChallengeResponseKeyError::InvalidSlot("7".to_string())
            ),
            slot
        );
        assert_eq!(
            new_key_message(ChallengeResponseKeyError::InvalidSlot("7".to_string())),
            slot
        );
        assert_eq!(
            enrolled_message(&WORK_KEY, ChallengeResponseKeyError::NotPerformed),
            ChallengeResponseKeyError::NotPerformed.to_string()
        );
    }

    #[test]
    fn a_key_gone_since_it_was_found_is_named_by_its_serial_and_slot() {
        let gone = "Hardware key (serial 42, slot 2) is not connected. Connect the key and try \
                    again.";
        assert_eq!(
            pinned_key_error(2, Some(42), key_error(ChallengeResponseKeyError::NoKeys)).message,
            gone
        );
        assert_eq!(
            pinned_key_error(
                2,
                Some(42),
                key_error(ChallengeResponseKeyError::KeyNotFound(42))
            )
            .message,
            gone
        );
        // The USB backend's own "nothing connected" (passlane#181).
        #[cfg(feature = "usb")]
        assert_eq!(
            pinned_key_error(2, Some(42), key_error(device_not_found())).message,
            gone
        );
        // No serial to name, and failures that are no missing key: as
        // without a factor.
        assert_eq!(
            pinned_key_error(2, None, key_error(ChallengeResponseKeyError::NoKeys)).message,
            "No hardware key detected. Connect the key and try again."
        );
        assert_eq!(
            pinned_key_error(
                2,
                Some(42),
                key_error(ChallengeResponseKeyError::NotPerformed)
            )
            .message,
            ChallengeResponseKeyError::NotPerformed.to_string()
        );
    }

    #[test]
    fn only_a_missing_key_is_a_missing_key() {
        assert!(is_no_key_connected(&key_error(
            ChallengeResponseKeyError::NoKeys
        )));
        assert!(!is_no_key_connected(&key_error(
            ChallengeResponseKeyError::KeyNotFound(1)
        )));
        assert!(!is_no_key_connected(&DatabaseKeyError::IncorrectKey));
        assert_eq!(
            missing_key_message(&key_error(ChallengeResponseKeyError::KeyNotFound(42))).as_deref(),
            Some("Hardware key (serial 42) is not connected. Connect the key and try again.")
        );
        assert_eq!(missing_key_message(&DatabaseKeyError::IncorrectKey), None);
        assert_eq!(
            missing_key_message(&key_error(ChallengeResponseKeyError::NotPerformed)),
            None
        );
    }

    #[test]
    fn an_invalid_slot_names_the_slot_and_the_valid_ones() {
        assert_eq!(
            device_message(ChallengeResponseKeyError::InvalidSlot("7".to_string())),
            "Invalid hardware key slot '7': must be 1 or 2"
        );
    }

    #[test]
    fn other_key_errors_keep_their_own_message() {
        let message = device_message(ChallengeResponseKeyError::NotPerformed);
        assert_eq!(message, ChallengeResponseKeyError::NotPerformed.to_string());
    }

    #[cfg(feature = "usb")]
    #[test]
    fn an_enrolled_config_with_an_invalid_slot_is_rejected_up_front() {
        // Before any USB device is looked for, so this needs no key.
        let err = configured_challenge_response_key(&HwKeyConfig {
            slot: 7,
            serial: Some(1),
        })
        .expect_err("the slot must be rejected");
        assert_eq!(err.message, "Invalid hardware key slot '7': must be 1 or 2");
    }
}
