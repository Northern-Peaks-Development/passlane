use std::io::IsTerminal;
use std::sync::Arc;

use clap::ArgMatches;
use keepass_ng::ChallengeResponseKey;
use passlane_core::challenge::ChallengeFactor;
use passlane_core::hwkey::HwKeyConfig;
use passlane_core::vault::keepass_vault::KeepassVault;

use crate::actions::{Action, ChallengeKey, at_a_terminal, unlock_keepass, unlock_keepass_opening};
use crate::hwkey;
use crate::phone_key::ResponseSource;
use crate::phone_key::transport::LinkTransport;
use crate::ui::style::{self, Role, Stream};
use crate::vault_registry::{self, PhoneKeyConfig, VaultConfig};
use passlane_core::vault::entities::Error;

pub struct HwKeyAction {
    pub command: HwKeyCommand,
}

/// The options of `hwkey add --phone` and `hwkey use --phone`: which
/// phone holds the key, and how it is paired when none is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PhoneOptions {
    /// Approval page base URL, for pairing when no phone is paired yet.
    pub page: Option<String>,
    /// Name of the paired phone that holds, or should hold, the key.
    pub approver: Option<String>,
    /// Name for the phone, when it is paired by this command.
    pub label: Option<String>,
    /// `hwkey use` only: the id the phone keeps the key under, when the
    /// vault file is at another path here (passlane#236).
    pub vault_id: Option<String>,
}

impl PhoneOptions {
    /// The options, when `--phone` was given.
    fn from_matches(matches: &ArgMatches) -> Option<Self> {
        matches.get_flag("phone").then(|| Self {
            page: matches.get_one::<String>("page").cloned(),
            approver: matches.get_one::<String>("approver").cloned(),
            label: matches.get_one::<String>("label").cloned(),
            // `hwkey add` has no such option: it creates the id.
            vault_id: matches
                .try_get_one::<String>("vault-id")
                .ok()
                .flatten()
                .cloned(),
        })
    }
}

pub enum HwKeyCommand {
    Add {
        slot: Option<u8>,
        serial: Option<u32>,
        phone: Option<PhoneOptions>,
    },
    Remove {
        secret: bool,
    },
    /// `hwkey use` (passlane#230): record a factor the vault's file
    /// already has, set up on another computer.
    Use {
        slot: Option<u8>,
        serial: Option<u32>,
        phone: Option<PhoneOptions>,
    },
    Status,
}

impl HwKeyAction {
    pub fn new(matches: &ArgMatches) -> HwKeyAction {
        match matches.subcommand() {
            Some(("add", sub)) => HwKeyAction {
                command: HwKeyCommand::Add {
                    slot: sub
                        .get_one::<String>("slot")
                        .and_then(|s| s.parse::<u8>().ok()),
                    serial: sub.get_one::<u32>("serial").copied(),
                    phone: PhoneOptions::from_matches(sub),
                },
            },
            Some(("use", sub)) => HwKeyAction {
                command: HwKeyCommand::Use {
                    slot: sub
                        .get_one::<String>("slot")
                        .and_then(|s| s.parse::<u8>().ok()),
                    serial: sub.get_one::<u32>("serial").copied(),
                    phone: PhoneOptions::from_matches(sub),
                },
            },
            Some(("remove", sub)) => HwKeyAction {
                command: HwKeyCommand::Remove {
                    secret: sub.get_one::<bool>("secret").is_some_and(|v| *v),
                },
            },
            _ => HwKeyAction {
                command: HwKeyCommand::Status,
            },
        }
    }
}

/// What a finished removal says. A phone keeps its copy of a key it no
/// longer needs until the owner removes it there, so that is said too.
fn removed_statement(vault: &str, enrolled: &Enrolled) -> String {
    let removed = format!(
        "Second factor removed from vault '{vault}'. It now opens with the master password (and \
         keyfile) only. The recovery sheet and the device's key no longer open this vault."
    );
    match enrolled {
        Enrolled::Hwkey(_) => removed,
        Enrolled::Phone(_) => format!(
            "{removed} The Passlane app still holds its copy of the key: remove it there too \
             (Phone Key)."
        ),
    }
}

/// What a removal that was not confirmed ends with.
const REMOVAL_ABORTED: &str = "Aborted. Nothing was changed.";

/// The question every removal that takes its answer at a prompt asks
/// first. No is the default.
fn removal_question(vault: &str, enrolled: &Enrolled) -> String {
    let what = match enrolled {
        Enrolled::Hwkey(_) => "hardware key",
        Enrolled::Phone(_) => "phone-held key",
    };
    format!("Remove the {what} from vault '{vault}'?")
}

/// What the question's help line says: what the vault opens with
/// afterwards.
const REMOVAL_HELP: &str = "The vault then opens with the master password (and keyfile) alone.";

/// What ends the removal of a hardware key that was started without a
/// terminal, whatever a live session holds for the vault.
fn hardware_key_removal_needs_a_terminal(vault: &str) -> String {
    format!(
        "Removing the hardware key from vault '{vault}' is confirmed at a terminal, and the key \
         is touched for it. Nothing was changed: run 'passlane --vault {vault} hwkey remove' in \
         an interactive terminal with the key connected."
    )
}

fn confirm_removal(vault: &str, enrolled: &Enrolled) -> bool {
    use crate::ui::cancel::OrCancel;
    inquire::Confirm::new(&removal_question(vault, enrolled))
        .with_default(false)
        .with_help_message(REMOVAL_HELP)
        .prompt()
        .or_cancel()
}

/// Everything `hwkey add` asks of the world, in the order
/// [`enroll_hwkey`] uses it. The tests inject each one and check the
/// order.
struct HwkeyAddSources<'a> {
    /// The serial number of the connected key. Asks nothing.
    connected: &'a dyn Fn() -> Result<u32, Error>,
    /// Opens the vault on the factors it has today: the unlock chain.
    open: &'a dyn Fn() -> Result<KeepassVault, Error>,
    /// The factor and its config for the key with that serial number:
    /// the slot question, unless the slot was given.
    key: &'a dyn Fn(u32) -> Result<(ChallengeFactor, HwKeyConfig), Error>,
    /// Writes the enrollment to the registry.
    record: &'a dyn Fn(&HwKeyConfig) -> Result<(), Error>,
}

/// Enroll a hardware key for `vault_name` (passlane#191). The vault is
/// opened before anything is asked about the key, so a wrong master
/// password ends the command at the password, not after the slot was
/// chosen. Only the lookup of the key comes first: it asks nothing, and
/// with no key connected there is nothing to open the vault for.
fn enroll_hwkey(vault_name: &str, sources: &HwkeyAddSources) -> Result<(), Error> {
    let serial = (sources.connected)()?;
    let mut vault = (sources.open)()?;
    let (factor, config) = (sources.key)(serial)?;
    // The re-save challenges the new key, proving the enrollment before
    // the config is persisted.
    vault.update_challenge_factor(Some(factor))?;
    if let Err(e) = (sources.record)(&config) {
        // The vault now requires the key but passlane would not know to
        // use it (no persisted config): roll the factor back or the vault
        // can no longer be opened via passlane.
        if let Err(rollback) = vault.update_challenge_factor(None) {
            eprintln!(
                "Warning: failed to roll back the hardware key enrollment for vault '{}': {}",
                vault_name, rollback
            );
        }
        return Err(e);
    }
    Ok(())
}

/// The second half of a removal, once the vault is open: forget the
/// enrollment, save the vault without the factor, and write the removal
/// to the log. `record` writes the registry; `by_secret` says that the
/// backed-up secret opened the vault, not the enrolled factor itself.
fn strip_factor(
    vault: &mut KeepassVault,
    vault_name: &str,
    enrolled: &Enrolled,
    by_secret: bool,
    record: &dyn Fn(Option<&Enrolled>) -> Result<(), Error>,
    log: &crate::agent::ApprovalLog,
) -> Result<(), Error> {
    // Delete the config before touching the vault: if deletion fails,
    // abort with the vault still protected by the factor, rather than
    // stripping the factor first and leaving passlane demanding a factor
    // the vault no longer requires.
    record(None)?;
    // A save without the factor needs no challenge.
    if let Err(e) = vault.update_challenge_factor(None) {
        // The vault on disk still requires the factor; put the config
        // back so passlane keeps using it.
        if let Err(restore_err) = record(Some(enrolled)) {
            return Err(Error::new(&format!(
                "Removing the second factor from the vault failed: {}. Restoring the \
                 enrollment also failed: {}. The vault still needs the factor — for a \
                 hardware key, re-add it to vault '{}' in {}; for a phone-held key, the \
                 device's key and the recovery sheet still open it.",
                e,
                restore_err,
                vault_name,
                vault_registry::registry_file_display(),
            )));
        }
        return Err(e);
    }
    // The removal is in the log as itself, whichever way it was done.
    log.log_key_removed(
        vault_name,
        enrolled.log_name(),
        if by_secret {
            "recovery_secret"
        } else {
            enrolled.log_name()
        },
    );
    Ok(())
}

/// Which challenge-response factor a vault is enrolled with.
#[derive(Debug, Clone)]
enum Enrolled {
    Hwkey(HwKeyConfig),
    Phone(PhoneKeyConfig),
}

impl Enrolled {
    /// What the approval log calls this kind of factor.
    fn log_name(&self) -> &'static str {
        match self {
            Enrolled::Hwkey(_) => "hardware-key",
            Enrolled::Phone(_) => "phone-key",
        }
    }

    /// What to tell someone who tries to add a second factor.
    fn already_enrolled(&self, vault: &str) -> Error {
        let what = match self {
            Enrolled::Hwkey(_) => "A hardware key",
            Enrolled::Phone(_) => "A phone-held key",
        };
        Error::new(&format!(
            "{what} is already enrolled for vault '{vault}'. Remove it first with 'passlane \
             hwkey remove'."
        ))
    }

    /// What to tell someone who records a factor (`hwkey use`) for a
    /// vault that has one recorded already.
    fn already_recorded(&self, vault: &str) -> Error {
        let what = match self {
            Enrolled::Hwkey(_) => "a hardware key",
            Enrolled::Phone(_) => "a phone-held key",
        };
        Error::new(&format!(
            "Vault '{vault}' already opens with {what} on this computer ('passlane hwkey status' \
             shows it). Nothing was changed."
        ))
    }
}

fn enrolled(config: &VaultConfig) -> Option<Enrolled> {
    if let Some(hwkey) = &config.hwkey {
        return Some(Enrolled::Hwkey(hwkey.clone()));
    }
    config.phone_key.clone().map(Enrolled::Phone)
}

impl Action for HwKeyAction {
    fn run(&self) -> Result<String, Error> {
        match &self.command {
            HwKeyCommand::Add {
                slot,
                serial,
                phone,
            } => match phone {
                Some(phone) => self.run_add_phone(phone),
                None => self.run_add_hwkey(*slot, *serial),
            },
            HwKeyCommand::Remove { secret } => self.run_remove(*secret),
            HwKeyCommand::Use {
                slot,
                serial,
                phone,
            } => match phone {
                Some(options) => self.run_use_phone(options),
                None => self.run_use_hwkey(*slot, *serial),
            },
            HwKeyCommand::Status => self.run_status(),
        }
    }
}

impl HwKeyAction {
    fn run_add_hwkey(&self, slot: Option<u8>, serial: Option<u32>) -> Result<String, Error> {
        let config = vault_registry::current()?;
        if let Some(enrolled) = enrolled(&config) {
            return Err(enrolled.already_enrolled(&config.name));
        }
        // Enrolling needs the new key touched to re-save the vault, and
        // perhaps the slot asked for. Neither happens for a command
        // without a terminal: refuse before anything is resolved or asked.
        if !at_a_terminal() {
            return Err(Error::new(&format!(
                "Enrolling a hardware key for vault '{}' needs the key touched to re-save the \
                 vault. Run 'passlane hwkey add' from a terminal with the key connected.",
                config.name
            )));
        }
        enroll_hwkey(
            &config.name,
            &HwkeyAddSources {
                connected: &|| hwkey::connected_new_key(&config.name, serial),
                // The vault takes no challenge-response factor yet; the
                // new one is challenged by the save.
                open: &|| Ok(unlock_keepass(ChallengeKey::Given(None))?.vault),
                key: &|serial| hwkey::new_key_in_slot(serial, slot),
                record: &|key| vault_registry::set_hwkey(&config.name, Some(key.clone())),
            },
        )?;

        hwkey::print_backup_reminder();
        Ok(format!("Hardware key enrolled for vault '{}'", config.name))
    }

    /// `hwkey add --phone` (passlane#53): pair if needed, have the holder
    /// create the vault's key and its recovery sheet, then re-key.
    fn run_add_phone(&self, add: &PhoneOptions) -> Result<String, Error> {
        let config = vault_registry::current()?;
        if let Some(enrolled) = enrolled(&config) {
            return Err(enrolled.already_enrolled(&config.name));
        }

        // 1. Who holds the key. An already-paired phone is used unless
        //    told otherwise. Everything that can be refused without a
        //    prompt is refused here, before the master password is asked
        //    for; the phone is named, paired or chosen after it (design
        //    section 6: nothing is said ahead of the password prompt).
        let choice = resolve_holder(add.approver.as_deref())?;

        // 2. Open the vault on the factors it has today — through the
        //    unlock chain, like any command.
        let unlocked = unlock_keepass(ChallengeKey::Given(None))?;
        let password = zeroize::Zeroizing::new(unlocked.factors.master_password.to_string());

        let holder = settle_holder(choice, add.page.as_deref(), add.label.as_deref())?;
        let held = Holder::of(&holder);
        let holder_kid = holder
            .enc_kid()
            .map_err(|e| Error::new(&format!("the pinned approver's key is unusable: {e}")))?;

        let dir = crate::approvals::state_dir();
        let source = Arc::new(LinkTransport::new(
            &dir,
            holder,
            crate::agent::requester(),
            Arc::new(crate::session_agent::AgentAnswerStore),
        ));

        // 3. Re-key in one approval: the save's own fresh seed is the
        //    create-key request, and its answer re-keys the vault (gated
        //    on the recovery sheet's scan-back). The approval block is
        //    the one place that says what happens on the phone.
        enroll_and_record(
            &config,
            &password,
            &mut { unlocked }.vault,
            holder_kid,
            source,
            &|entry| vault_registry::set_phone_key(&config.name, entry),
        )?;

        // The approval block ends on stderr; a blank line there sets the
        // result apart from it without putting one into stdout.
        eprintln!();
        let active = vault_registry::get_active().as_deref() == Some(config.name.as_str());
        Ok(enrolled_statement(
            &config.name,
            &held,
            active,
            style::enabled(Stream::Stdout),
        ))
    }

    /// `hwkey use --phone` (passlane#230): the vault's file already needs
    /// the key on a phone (enrolled from another computer), and this
    /// computer's registry does not say so. The phone is paired first
    /// when none is (passlane#232). One approval opens the vault with
    /// that key, and only then is it recorded; the file is not written.
    fn run_use_phone(&self, options: &PhoneOptions) -> Result<String, Error> {
        let config = vault_registry::current()?;
        if let Some(enrolled) = enrolled(&config) {
            return Err(enrolled.already_recorded(&config.name));
        }
        if !at_a_terminal() {
            return Err(use_needs_a_terminal(&config.name, "hwkey use --phone"));
        }
        let peers = crate::approvals::load_peers_pinned(&crate::approvals::state_dir())
            .map_err(|e| Error::new(&e))?;
        let holder = settle_existing_holder(
            holder_choice(options.approver.as_deref(), peers, true)?,
            options.label.as_deref(),
            &|| {
                crate::actions::approvals::pair_approver(
                    options.page.as_deref(),
                    options.label.as_deref(),
                )
            },
        )?;
        let held = Holder::of(&holder);
        let holder_kid = holder
            .enc_kid()
            .map_err(|e| Error::new(&format!("the pinned approver's key is unusable: {e}")))?;
        let source = crate::actions::vault::link_transport(holder);
        use_existing_phone_key(
            &config,
            &holder_kid,
            options.vault_id.as_deref(),
            source,
            &|phone_factor| {
                unlock_keepass_opening(|password, path, keyfile| {
                    KeepassVault::open_with_challenge_factor(
                        password,
                        path,
                        keyfile,
                        Some(&phone_factor()?),
                    )
                })
                .map(|_| ())
            },
            &|entry| vault_registry::set_phone_key(&config.name, Some(entry)),
        )?;
        eprintln!();
        Ok(style::paint(
            Role::Success,
            &factor_recorded_statement(&config.name, &held.phrase()),
            style::enabled(Stream::Stdout),
        ))
    }

    /// `hwkey use` (passlane#230): the hardware-key twin of
    /// [`Self::run_use_phone`]. The connected key opens the vault (a
    /// touch), and only then is it recorded; the file is not written.
    fn run_use_hwkey(&self, slot: Option<u8>, serial: Option<u32>) -> Result<String, Error> {
        let config = vault_registry::current()?;
        if let Some(enrolled) = enrolled(&config) {
            return Err(enrolled.already_recorded(&config.name));
        }
        if !at_a_terminal() {
            return Err(use_needs_a_terminal(&config.name, "hwkey use"));
        }
        let (factor, key) = hwkey::resolve_new_key(&config.name, slot, serial)?;
        use_existing_hwkey(
            &config,
            &factor,
            key,
            &|factor| unlock_keepass(ChallengeKey::Given(Some(factor))).map(|_| ()),
            &|key| vault_registry::set_hwkey(&config.name, Some(key)),
        )?;
        Ok(style::paint(
            Role::Success,
            &factor_recorded_statement(&config.name, "the hardware key"),
            style::enabled(Stream::Stdout),
        ))
    }

    fn run_remove(&self, secret: bool) -> Result<String, Error> {
        let config = vault_registry::current()?;
        let Some(enrolled) = enrolled(&config) else {
            return Err(Error::new(&format!(
                "No hardware key or phone-held key is enrolled for vault '{}'.",
                config.name
            )));
        };
        // How the vault opens for the removal: recovery types its secret
        // in; the enrolled factor otherwise — a hardware key touched on
        // its device, a phone-held key by its holder's approval of the
        // removal itself. Every way is refused without a terminal and
        // confirmed at one, and none uses what a live session holds for
        // the factor: that opens the vault for other commands.
        let mut recovery_key = None;
        let key = match (&enrolled, secret) {
            (Enrolled::Phone(_), true) | (Enrolled::Hwkey(_), true) => {
                if !at_a_terminal() {
                    return Err(Error::new(&format!(
                        "Recovery needs the backed-up secret typed in. Run 'passlane hwkey remove \
                         --secret' for vault '{}' from a terminal.",
                        config.name
                    )));
                }
                if !confirm_removal(&config.name, &enrolled) {
                    return Ok(REMOVAL_ABORTED.to_string());
                }
                ChallengeKey::Given(Some(
                    recovery_key.insert(hwkey::recovery_key_from_prompt()?),
                ))
            }
            // A hardware key is taken off with the key itself: confirmed
            // here first, at a terminal, then touched.
            (Enrolled::Hwkey(hwkey_config), false) => {
                if !at_a_terminal() {
                    return Err(Error::new(&hardware_key_removal_needs_a_terminal(
                        &config.name,
                    )));
                }
                if !confirm_removal(&config.name, &enrolled) {
                    return Ok(REMOVAL_ABORTED.to_string());
                }
                // A key that is not connected ends the removal here, with
                // the vault, the key and the other way off: the recovery
                // secret (passlane#181).
                ChallengeKey::Given(Some(recovery_key.insert(
                    passlane_core::hwkey::enrolled_key_factor(&config.name, hwkey_config)?,
                )))
            }
            // A phone-held key is taken off by a removal the holder
            // approves as one: confirmed here first, at a terminal, then
            // asked of the phone as "remove the key" and answered there
            // for this command alone.
            (Enrolled::Phone(_), false) => {
                // The holder first: a vault whose holder cannot be asked
                // at all is told the way back, wherever this runs.
                let holder = crate::phone_key::transport_source(&config)?;
                if !at_a_terminal() {
                    return Err(Error::new(
                        &crate::phone_key::transport::removal_needs_a_terminal(&config.name),
                    ));
                }
                if !confirm_removal(&config.name, &enrolled) {
                    return Ok(REMOVAL_ABORTED.to_string());
                }
                ChallengeKey::Given(Some(
                    recovery_key.insert(crate::phone_key::removal_key(&config, holder)?),
                ))
            }
        };
        let mut vault = match unlock_keepass(key) {
            Ok(unlocked) => unlocked.vault,
            // A recovery secret of an unusual length that the vault
            // refused: say that the secret may be the cause
            // (passlane#109), not just that a key was incorrect. Any
            // other failure is reported as it is.
            Err(e) => {
                return Err(hwkey::recovery_open_failure(
                    recovery_key.as_ref().filter(|_| secret),
                    e,
                ));
            }
        };
        strip_factor(
            &mut vault,
            &config.name,
            &enrolled,
            secret,
            &|factor| record_factor(&config.name, factor),
            &crate::agent::ApprovalLog::default_path(),
        )?;

        Ok(removed_statement(&config.name, &enrolled))
    }

    fn run_status(&self) -> Result<String, Error> {
        let VaultConfig {
            name,
            path,
            hwkey,
            phone_key,
            ..
        } = vault_registry::current()?;
        let mut lines = Vec::new();
        match hwkey {
            Some(config) => {
                let serial = config
                    .serial
                    .map(|s| format!(" (key serial {})", s))
                    .unwrap_or_default();
                lines.push(format!(
                    "Hardware key enrolled for vault '{}': challenge-response slot {}{}",
                    name, config.slot, serial
                ));
            }
            None => lines.push(format!("No hardware key enrolled for vault '{}'.", name)),
        }
        let peers = crate::approvals::load_peers_pinned(&crate::approvals::state_dir());
        lines.push(match &phone_key {
            Some(phone_key) => format!(
                "Phone-held key enrolled for vault '{}': {}",
                name,
                crate::actions::approvals::describe_holder(&name, phone_key, peers)
            ),
            None => format!("No phone-held key enrolled for vault '{}'.", name),
        });
        lines.push(format!("Vault '{}': {}", name, path));
        match ChallengeResponseKey::get_available_yubikeys() {
            Ok(keys) if keys.is_empty() => lines.push(String::from("No hardware keys detected.")),
            Ok(keys) => {
                lines.push(String::from("Connected hardware keys:"));
                for key in keys {
                    let name = key
                        .name
                        .as_deref()
                        .map(|n| format!(" ({})", n))
                        .unwrap_or_default();
                    lines.push(format!("  serial {}{}", key.serial_number, name));
                }
            }
            // With no key connected the USB listing fails instead of
            // coming back empty: the same answer, not an error.
            Err(e) if passlane_core::hwkey::is_no_key_connected(&e) => {
                lines.push(String::from("No hardware keys detected."))
            }
            Err(e) => lines.push(format!("Could not list hardware keys: {}", e)),
        }
        Ok(lines.join("\n"))
    }
}

/// Who holds a vault's key, in the words the messages use for it: the
/// Passlane app on a paired phone. The approval page approves reveals
/// and holds no vault key (passlane#149).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Holder {
    /// The name it was paired under.
    pub label: String,
}

impl Holder {
    pub(crate) fn of(pin: &passlane_approval::keys::PeerPin) -> Self {
        Self {
            label: pin.label.clone(),
        }
    }

    /// `your phone 'iPhone'`.
    pub(crate) fn phrase(&self) -> String {
        format!("your phone '{}'", self.label)
    }

    /// The half line under the factor answer that names the holder
    /// (design section 6): the only thing said between the answer and the
    /// approval block.
    pub(crate) fn using_line(&self) -> String {
        format!("Using your phone '{}'.", self.label)
    }
}

/// Whether a pin is the approval page (enrolled with `approvals enroll`)
/// and not the Passlane app on a phone.
pub(crate) fn is_approval_page(pin: &passlane_approval::keys::PeerPin) -> bool {
    pin.webauthn.is_some()
}

/// The paired phones among the pins: the only holders of a vault's key.
pub(crate) fn phones(
    peers: Vec<passlane_approval::keys::PeerPin>,
) -> Vec<passlane_approval::keys::PeerPin> {
    peers
        .into_iter()
        .filter(|peer| !is_approval_page(peer))
        .collect()
}

/// Why the approval page named with `--approver` is not given a key.
fn page_is_no_holder(label: &str) -> String {
    format!(
        "'{label}' is the approval page, which approves reveals and holds no vault key. A \
         vault's key is held by the Passlane app: pair it with 'passlane approvals pair', then \
         run this command again."
    )
}

/// What opening says about a vault whose registry entry names the
/// approval page as the holder of its key. `label` is the page's pin.
/// The two commands name the vault, so they act on it whichever vault
/// is the active one.
pub(crate) fn page_holds_no_key(vault: &str, label: &str) -> String {
    format!(
        "This vault's key was held by the approval page '{label}', and the approval page no \
         longer holds keys. Remove the factor with the recovery sheet ('passlane --vault {vault} \
         hwkey remove --secret'), then run 'passlane --vault {vault} hwkey add --phone' to keep \
         the key in the Passlane app."
    )
}

/// What to keep for the day the phone is lost, and the command that
/// uses it. `recover` is that command for the vault in question.
pub(crate) fn recovery_sheet_warning(recover: &str) -> String {
    format!(
        "Keep the recovery sheet offline. Without your phone it is the only way into this \
         vault\n  ('{recover}')."
    )
}

/// The advice an enrollment ends with, in the terms of the app's
/// approval screen, which has the choice of a time limit. It promises
/// what a time limit gives and no more: a save rotates the seed, so it
/// always asks.
pub(crate) fn time_limit_tip() -> &'static str {
    "Tip: a save always asks. To skip the open in later commands, choose a time limit when \
     you\n  approve it."
}

/// The one statement `hwkey add --phone` ends with (design section 6):
/// the result, what to keep, and the advice. `vault add` says the same
/// three things inside its closing summary. The commands it names carry
/// `--vault` unless the vault is the active one.
fn enrolled_statement(vault: &str, holder: &Holder, active: bool, styled: bool) -> String {
    let command = |command: &str| {
        if active {
            format!("passlane {command}")
        } else {
            format!("passlane --vault {vault} {command}")
        }
    };
    [
        style::paint(
            Role::Success,
            &format!(
                "Vault '{vault}' now needs {} to open and save.",
                holder.phrase()
            ),
            styled,
        ),
        style::paint(
            Role::Warning,
            &recovery_sheet_warning(&command("hwkey remove --secret")),
            styled,
        ),
        style::paint(Role::Dim, time_limit_tip(), styled),
    ]
    .join("\n")
}

/// Record (or clear) the vault's enrolled factor in the registry.
fn record_factor(vault: &str, factor: Option<&Enrolled>) -> Result<(), Error> {
    match factor {
        Some(Enrolled::Hwkey(hwkey)) => vault_registry::set_hwkey(vault, Some(hwkey.clone())),
        Some(Enrolled::Phone(phone)) => vault_registry::set_phone_key(vault, Some(phone.clone())),
        None => {
            vault_registry::set_hwkey(vault, None)?;
            vault_registry::set_phone_key(vault, None)
        }
    }
}

/// [`record_factor`] against an explicit registry directory (tests).
#[cfg(test)]
fn record_factor_to(
    dir: &std::path::Path,
    vault: &str,
    factor: Option<&Enrolled>,
) -> Result<(), Error> {
    match factor {
        Some(Enrolled::Hwkey(hwkey)) => {
            vault_registry::set_hwkey_to(dir, vault, Some(hwkey.clone()))
        }
        Some(Enrolled::Phone(phone)) => {
            vault_registry::set_phone_key_to(dir, vault, Some(phone.clone()))
        }
        None => {
            vault_registry::set_hwkey_to(dir, vault, None)?;
            vault_registry::set_phone_key_to(dir, vault, None)
        }
    }
}

/// How the phone finds a vault's key, for a message about an existing key
/// that could not be used: by an id made from the path of the vault's
/// file on the computer where the key was created. A file at another path
/// here needs that id given (passlane#236); `command` is the one that
/// takes it.
pub(crate) fn key_is_found_by_path(path: &str, command: &str) -> String {
    format!(
        "Your phone finds the key by an id made from the path of the vault file on the computer \
         where the key was created. If the path there is not the same as here ({path}), run \
         'passlane vault info' for the vault there and give the vault id it shows: '{command} \
         --vault-id <ID>'."
    )
}

/// What to check when the vault did not open under a given `--vault-id`.
fn given_id_hint(vault_id: &str) -> String {
    format!(
        "The vault id given was {vault_id}: check that 'passlane vault info' shows the same id \
         for the vault on the computer where the key was created, and that this phone holds the \
         key."
    )
}

/// [`key_is_found_by_path`], or [`given_id_hint`] when an id was given, as
/// the end of the message of a failed open. The app gives nothing to
/// paste for a key it does not hold, so a person at the wrong id ends
/// with a cancelled paste: the hint is said there too, as the answer to
/// what the phone may have shown.
pub(crate) fn key_hint_after(
    error: &Error,
    path: &str,
    vault_id: Option<&str>,
    command: &str,
) -> String {
    let hint = match vault_id {
        Some(vault_id) => given_id_hint(vault_id),
        None => key_is_found_by_path(path, command),
    };
    if error
        .message
        .starts_with(crate::phone_key::transport::CANCELLED)
    {
        format!(" If your phone said that it does not hold the key: {hint}")
    } else {
        format!(" {hint}")
    }
}

/// The paired phone that holds the key of a vault whose file already
/// needs it (passlane#85): the only one paired, else the person's
/// choice. Unlike [`choose_holder`] nothing is paired here: with no phone
/// paired, the error says how to pair it.
pub(crate) fn choose_registered_holder(
    peers: Vec<passlane_approval::keys::PeerPin>,
) -> Result<passlane_approval::keys::PeerPin, Error> {
    match phones(peers).as_slice() {
        [] => Err(Error::new(
            "No phone is paired on this computer, so the phone that holds the key of this vault \
             cannot be asked. Pair that phone with 'passlane approvals pair', then add the vault \
             again.",
        )),
        [one] => {
            eprintln!("{}", Holder::of(one).using_line());
            Ok(one.clone())
        }
        many => {
            let labels: Vec<&str> = many.iter().map(|peer| peer.label.as_str()).collect();
            let choice = inquire::Select::new(WHICH_PHONE, labels.clone())
                .with_help_message("The one this vault's key was created on.")
                .prompt()
                .map_err(|_| Error::new("registration aborted: no device was chosen"))?;
            many.iter()
                .find(|peer| peer.label == choice)
                .cloned()
                .ok_or_else(|| Error::new("internal: the chosen approver disappeared"))
        }
    }
}

/// How the holder of a new key is settled, once everything that can be
/// refused without a prompt has been.
#[derive(Debug)]
pub(crate) enum HolderChoice {
    /// The one named by `--approver`, or the only one paired.
    Known(passlane_approval::keys::PeerPin),
    /// Nothing is paired: the app pairing runs first (passlane#84).
    Pair,
    /// Several are paired: the person chooses.
    Among(Vec<passlane_approval::keys::PeerPin>),
}

/// The paired phone that will hold the vault's key: the one named by
/// `--approver`, else the only one paired, else the person's choice — and
/// when no phone is paired, the **app pairing** ceremony runs first
/// (passlane#84). An enrolled approval page is not a holder
/// (passlane#149): it is not offered, it is refused by name, and with
/// only the page enrolled the pairing runs as with nothing paired.
///
/// A terminal is needed only where a prompt cannot be avoided: pairing,
/// or choosing between several paired phones. With one paired (or
/// `--approver`), everything else — the holder's answers and, through
/// the session agent, even the password — can arrive without a terminal,
/// so enrollment works over SSH or from an agent platform too.
///
/// What it says is one half line, `Using your phone 'iPhone'.` (or the
/// pairing, or `Which phone?`): what happens on the phone is said once,
/// by the approval block.
pub(crate) fn choose_holder(
    approver: Option<&str>,
    page: Option<&str>,
    label: Option<&str>,
) -> Result<passlane_approval::keys::PeerPin, Error> {
    settle_holder(resolve_holder(approver)?, page, label)
}

/// The first half of [`choose_holder`]: no prompt and no output, only
/// the refusals — so a command can make them before it asks for
/// anything else.
pub(crate) fn resolve_holder(approver: Option<&str>) -> Result<HolderChoice, Error> {
    let peers = crate::approvals::load_peers_pinned(&crate::approvals::state_dir())
        .map_err(|e| Error::new(&e))?;
    holder_choice(approver, peers, std::io::stdin().is_terminal())
}

fn holder_choice(
    approver: Option<&str>,
    peers: Vec<passlane_approval::keys::PeerPin>,
    at_a_terminal: bool,
) -> Result<HolderChoice, Error> {
    // The approval page is refused by name before anything else is said.
    if let Some(label) = approver
        && peers
            .iter()
            .any(|peer| peer.label == label && is_approval_page(peer))
    {
        return Err(Error::new(&page_is_no_holder(label)));
    }
    let mut peers = phones(peers);
    if approver.is_none() && peers.len() != 1 && !at_a_terminal {
        return Err(Error::new(&match peers.as_slice() {
            [] => "no phone is paired yet, and pairing needs an interactive terminal: run \
                   'passlane approvals pair' at a terminal, then re-run this command"
                .to_string(),
            many => format!(
                "several phones are paired ({}), and choosing needs an interactive \
                 terminal: name one with --approver <label>",
                many.iter()
                    .map(|peer| peer.label.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }));
    }
    if let Some(label) = approver {
        return peers
            .iter()
            .find(|peer| peer.label == label)
            .cloned()
            .map(HolderChoice::Known)
            .ok_or_else(|| {
                let known: Vec<&str> = peers.iter().map(|peer| peer.label.as_str()).collect();
                Error::new(&format!(
                    "No paired phone is named '{label}'. {}",
                    if known.is_empty() {
                        "No phone is paired yet; run this without --approver to pair the \
                         Passlane app first."
                            .to_string()
                    } else {
                        format!("Paired phones: {}.", known.join(", "))
                    }
                ))
            });
    }
    Ok(match peers.len() {
        0 => HolderChoice::Pair,
        1 => HolderChoice::Known(peers.remove(0)),
        _ => HolderChoice::Among(peers),
    })
}

/// The question when several phones are paired.
const WHICH_PHONE: &str = "Which phone?";

/// What is said before the pairing a first enrollment starts with.
const PAIR_FIRST: &str = "No phone is paired yet, so pair first: the Passlane app you pair now \
                          will hold the key for this vault.";

/// What `hwkey use --phone` says before the pairing it starts with. The
/// key exists, so it matters which phone is paired.
const PAIR_THE_HOLDER_FIRST: &str = "No phone is paired yet, so pair first: pair the phone that \
                                     holds the key of this vault.";

/// What is said when `--label` was given but nothing is paired, because a
/// holder already is — unless one already has that name.
fn unused_label_note(
    label: Option<&str>,
    paired: &[passlane_approval::keys::PeerPin],
) -> Option<String> {
    let label = label?;
    if paired.iter().any(|peer| peer.label == label) {
        return None;
    }
    Some(format!(
        "--label '{label}' was not used: it names a phone this command pairs, and one is already \
         paired. 'passlane approvals rename <OLD> <NEW>' renames it."
    ))
}

/// The second half of [`choose_holder`]: name the holder, or pair, or
/// ask which. Everything it prints is for the person at the terminal, so
/// it goes to stderr.
pub(crate) fn settle_holder(
    choice: HolderChoice,
    page: Option<&str>,
    label: Option<&str>,
) -> Result<passlane_approval::keys::PeerPin, Error> {
    match choice {
        HolderChoice::Known(one) => {
            if let Some(note) = unused_label_note(label, std::slice::from_ref(&one)) {
                eprintln!("{note}");
            }
            eprintln!("{}", Holder::of(&one).using_line());
            Ok(one)
        }
        HolderChoice::Pair => {
            eprintln!("{PAIR_FIRST}");
            Ok(crate::actions::approvals::pair_approver(page, label)?)
        }
        HolderChoice::Among(many) => {
            if let Some(note) = unused_label_note(label, &many) {
                eprintln!("{note}");
            }
            let labels: Vec<&str> = many.iter().map(|peer| peer.label.as_str()).collect();
            let choice = inquire::Select::new(WHICH_PHONE, labels.clone())
                .with_help_message("The one that will hold the key for this vault.")
                .prompt()
                .map_err(|_| Error::new("enrollment aborted: no device was chosen"))?;
            many.iter()
                .find(|peer| peer.label == choice)
                .cloned()
                .ok_or_else(|| Error::new("internal: the chosen approver disappeared"))
        }
    }
}

/// The phone that holds the key a vault's file already has, for `hwkey
/// use --phone`: the known one, the person's choice, or the one `pair`
/// pairs now (passlane#232). Nothing is said when the phone is known: the
/// approval block follows the password prompt.
fn settle_existing_holder(
    choice: HolderChoice,
    label: Option<&str>,
    pair: &dyn Fn() -> Result<passlane_approval::keys::PeerPin, Error>,
) -> Result<passlane_approval::keys::PeerPin, Error> {
    match choice {
        HolderChoice::Known(one) => {
            if let Some(note) = unused_label_note(label, std::slice::from_ref(&one)) {
                eprintln!("{note}");
            }
            Ok(one)
        }
        HolderChoice::Among(many) => {
            if let Some(note) = unused_label_note(label, &many) {
                eprintln!("{note}");
            }
            choose_registered_holder(many)
        }
        HolderChoice::Pair => {
            eprintln!("{PAIR_THE_HOLDER_FIRST}");
            pair()
        }
    }
}

/// Whether a phone is paired on this computer (the approval page is no
/// phone): what the failed open's way forward depends on (passlane#230).
/// A pairing state that cannot be read counts as none.
pub(crate) fn a_phone_is_paired() -> bool {
    crate::approvals::load_peers_pinned(&crate::approvals::state_dir())
        .map(|peers| !phones(peers).is_empty())
        .unwrap_or(false)
}

/// Why `hwkey use` does not run without a terminal: proving the factor
/// is an approval to paste or a key to touch.
fn use_needs_a_terminal(vault: &str, command: &str) -> Error {
    Error::new(&format!(
        "Recording the second factor of vault '{vault}' opens the vault with it once, which \
         needs an approval or a touch. Run 'passlane --vault {vault} {command}' from a terminal."
    ))
}

/// The result of `hwkey use`.
fn factor_recorded_statement(vault: &str, factor: &str) -> String {
    format!(
        "Vault '{vault}' opens with {factor} on this computer from now on. The vault file was \
         not changed."
    )
}

/// The failure of `hwkey use`: the vault did not open with the factor,
/// so nothing was recorded.
fn not_recorded(error: Error, hint: &str) -> Error {
    Error::new(&format!(
        "{}. The vault did not open with that, so nothing was recorded, and the vault file was \
         not changed.{hint}",
        error.message.trim_end_matches('.')
    ))
}

/// Record the phone-held key a vault's file already has (`hwkey use
/// --phone`, passlane#230). The key's holder-side id is `vault_id`, the
/// one the other computer shows, or else derived from `holder_kid` and
/// the vault's path as at the enrollment there, so the phone finds the
/// key when the file is at the same path here. `open` opens the vault with the factor (one approval);
/// `record` writes the registry, and is called only after that open
/// succeeded. Nothing writes the vault file.
///
/// `open` may try several master passwords (the unlock chain: a stored
/// one, then the prompt); it calls the factor maker it is given once per
/// attempt. Each attempt gets a fresh responder, and they share the one
/// answer of the open, so the phone is asked once however many passwords
/// are tried.
pub(crate) fn use_existing_phone_key(
    config: &VaultConfig,
    holder_kid: &str,
    vault_id: Option<&str>,
    source: Arc<dyn ResponseSource>,
    open: &dyn Fn(&dyn Fn() -> Result<ChallengeFactor, Error>) -> Result<(), Error>,
    record: &dyn Fn(PhoneKeyConfig) -> Result<(), Error>,
) -> Result<PhoneKeyConfig, Error> {
    let phone_key = crate::actions::vault::existing_phone_key(holder_kid, &config.path, vault_id);
    let candidate = VaultConfig {
        phone_key: Some(phone_key.clone()),
        ..config.clone()
    };
    let source: Arc<dyn ResponseSource> = Arc::new(OneOpenAnswer::new(source));
    let factor = || crate::phone_key::open_key(&candidate, source.clone());
    open(&factor).map_err(|e| {
        let command = format!("passlane --vault {} hwkey use --phone", config.name);
        let hint = key_hint_after(&e, &config.path, vault_id, &command);
        not_recorded(e, &hint)
    })?;
    record(phone_key.clone())?;
    Ok(phone_key)
}

/// A responder that asks for the open once: the answer to an `Unlock`
/// request is kept and given again for the same request (the same vault
/// id and seed), as the chain tries the next master password. Only the
/// open is kept, and only in this process, for this one command.
struct OneOpenAnswer {
    inner: Arc<dyn ResponseSource>,
    held: std::sync::Mutex<Option<(crate::phone_key::PhoneRequest, crate::phone_key::Answer)>>,
}

impl OneOpenAnswer {
    fn new(inner: Arc<dyn ResponseSource>) -> Self {
        Self {
            inner,
            held: std::sync::Mutex::new(None),
        }
    }
}

impl ResponseSource for OneOpenAnswer {
    fn respond(
        &self,
        request: &crate::phone_key::PhoneRequest,
    ) -> Result<crate::phone_key::Answer, crate::phone_key::ResponseError> {
        let mut held = self
            .held
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((asked, answer)) = held.as_ref()
            && asked == request
        {
            return Ok(answer.clone());
        }
        let answer = self.inner.respond(request)?;
        if request.operation == passlane_approval::message::Operation::Unlock {
            *held = Some((request.clone(), answer.clone()));
        }
        Ok(answer)
    }
}

/// Record the hardware key a vault's file already needs (`hwkey use`,
/// passlane#230): `factor` is the connected key's, `key` what the
/// registry records of it. Recorded only after `open` succeeded with it;
/// nothing writes the vault file.
pub(crate) fn use_existing_hwkey(
    config: &VaultConfig,
    factor: &ChallengeFactor,
    key: HwKeyConfig,
    open: &dyn Fn(&ChallengeFactor) -> Result<(), Error>,
    record: &dyn Fn(HwKeyConfig) -> Result<(), Error>,
) -> Result<HwKeyConfig, Error> {
    debug_assert!(config.hwkey.is_none() && config.phone_key.is_none());
    open(factor).map_err(|e| not_recorded(e, ""))?;
    record(key.clone())?;
    Ok(key)
}

/// Enrol the vault with its holder's new key and record the factor.
///
/// `record` persists the registry entry. If it fails, the re-key is undone
/// (the vault goes back to opening on its old factors alone): a vault that
/// needs the phone while passlane does not know to ask would be locked
/// out of its own CLI.
pub(crate) fn enroll_and_record(
    config: &VaultConfig,
    password: &str,
    vault: &mut KeepassVault,
    holder_kid: String,
    source: Arc<dyn ResponseSource>,
    record: &dyn Fn(Option<PhoneKeyConfig>) -> Result<(), Error>,
) -> Result<PhoneKeyConfig, Error> {
    // The holder-side identity, derived (not random): an enrollment
    // asked again after a refusal or expiry asks under the same id the
    // first one did, so the holder's key is found where it was created;
    // and a later rename keeps it, since the path does not move.
    let vault_uid = PhoneKeyConfig::assigned_vault_uid(&holder_kid, &config.path);
    let enrollment = crate::phone_key::enroll::enroll(config, vault, password, &vault_uid, source)?;
    let phone_key = PhoneKeyConfig {
        holder_kid,
        vault_uid: Some(vault_uid),
        enrolled_at: enrollment.enrolled_at,
    };
    if let Err(e) = record(Some(phone_key.clone())) {
        return match crate::phone_key::enroll::rollback_enrollment(vault) {
            Ok(()) => Err(Error::new(&format!(
                "{} The phone-held key was not enrolled; the vault is as it was.",
                e.message
            ))),
            Err(rollback) => Err(Error::new(&format!(
                "{} Rolling the phone-held key back also failed: {}. The vault file now needs \
                 the phone-held key, but passlane does not know that yet — retry 'passlane \
                 hwkey add --phone', or recover with the recovery sheet ('passlane hwkey \
                 remove --secret').",
                e.message, rollback
            ))),
        };
    }
    Ok(phone_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phone_key::tests::MockPhone;
    use crate::phone_key::{Answer, open_key};
    use passlane_approval::message::Operation;
    use passlane_core::vault::vault_trait::PasswordVault;

    const SECRET: [u8; 20] = [0x3c; 20];
    const KID: &str = "0123456789abcdef";

    /// A registered-style config for a fresh vault with no second factor.
    fn plain_vault(dir: &std::path::Path) -> (VaultConfig, Vec<u8>) {
        let path = dir.join("vault.kdbx");
        let path = path.to_str().unwrap();
        KeepassVault::new(path, "master-pw", None, None).unwrap();
        let config = VaultConfig {
            name: "work".to_string(),
            path: path.to_string(),
            keyfile: None,
            hwkey: None,
            phone_key: None,
        };
        (config.clone(), std::fs::read(&config.path).unwrap())
    }

    /// A holder that will not answer: the phone is lost.
    struct LostPhone;

    impl ResponseSource for LostPhone {
        fn respond(
            &self,
            _: &crate::phone_key::PhoneRequest,
        ) -> Result<Answer, crate::phone_key::ResponseError> {
            Err(crate::phone_key::ResponseError::Unavailable(
                "the phone is lost".into(),
            ))
        }
    }

    #[test]
    fn enrolling_records_the_factor_and_the_vault_needs_the_phone() {
        let dir = tempfile::tempdir().unwrap();
        let (config, before) = plain_vault(dir.path());
        let phone = Arc::new(MockPhone::new(&SECRET));
        let recorded = std::cell::RefCell::new(Vec::new());

        let mut vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        let enrolled = enroll_and_record(
            &config,
            "master-pw",
            &mut vault,
            KID.to_string(),
            phone.clone(),
            &|entry| {
                recorded.borrow_mut().push(entry);
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(recorded.borrow().len(), 1);
        assert_eq!(recorded.borrow()[0], Some(enrolled.clone()));
        assert_eq!(enrolled.holder_kid, KID);
        assert!(enrolled.enrolled_at > 0);
        assert_ne!(std::fs::read(&config.path).unwrap(), before);
        assert!(KeepassVault::open("master-pw", &config.path, None, None).is_err());
        let key = open_key(&config, phone).unwrap();
        assert!(
            KeepassVault::open_with_challenge_factor("master-pw", &config.path, None, Some(&key))
                .is_ok()
        );
    }

    #[test]
    fn a_failed_registry_write_rolls_the_re_key_back() {
        let dir = tempfile::tempdir().unwrap();
        let (config, _) = plain_vault(dir.path());
        let phone = Arc::new(MockPhone::new(&SECRET));

        let mut vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        let err = enroll_and_record(
            &config,
            "master-pw",
            &mut vault,
            KID.to_string(),
            phone,
            &|_| Err(Error::new("registry is read-only")),
        )
        .unwrap_err();
        assert!(
            err.message.contains("registry is read-only"),
            "{}",
            err.message
        );
        assert!(
            err.message.contains("the vault is as it was"),
            "{}",
            err.message
        );
        // And it is: no second factor needed again.
        assert!(KeepassVault::open("master-pw", &config.path, None, None).is_ok());
    }

    #[test]
    fn a_refusal_never_reaches_the_registry() {
        let dir = tempfile::tempdir().unwrap();
        let (config, before) = plain_vault(dir.path());
        let phone = Arc::new(MockPhone::new(&SECRET));
        phone.refuse(crate::phone_key::ResponseError::Denied("no".into()));

        let mut vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        let err = enroll_and_record(
            &config,
            "master-pw",
            &mut vault,
            KID.to_string(),
            phone,
            &|_| panic!("nothing may be recorded for a refused enrollment"),
        )
        .unwrap_err();
        assert!(
            err.message.contains("The approval was denied: no"),
            "{}",
            err.message
        );
        assert_eq!(std::fs::read(&config.path).unwrap(), before);
    }

    #[test]
    fn removing_a_phone_key_by_phone_strips_the_factor() {
        let dir = tempfile::tempdir().unwrap();
        let (config, _) = plain_vault(dir.path());
        let phone = Arc::new(MockPhone::new(&SECRET));
        let mut vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        let enrolled = enroll_and_record(
            &config,
            "master-pw",
            &mut vault,
            KID.to_string(),
            phone.clone(),
            &|_| Ok(()),
        )
        .unwrap();

        // Opening to remove it needs one approval, of the removal; the
        // save that strips the factor needs none.
        let mark = phone.mark();
        let key = crate::phone_key::removal_key(&config, phone.clone()).unwrap();
        let recorded = std::cell::RefCell::new(Vec::new());
        remove_factor(
            &config,
            "master-pw",
            &key,
            Enrolled::Phone(enrolled),
            &|left| {
                recorded.borrow_mut().push(left.is_some());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(*recorded.borrow(), vec![false]);
        assert_eq!(
            phone
                .asked_since(mark)
                .iter()
                .map(|r| r.operation.clone())
                .collect::<Vec<_>>(),
            [Operation::RemoveKey],
            "one approval, of the removal — the strip itself asks nothing"
        );
        assert!(KeepassVault::open("master-pw", &config.path, None, None).is_ok());
    }

    /// [`strip_factor`] on a vault opened with `challenge_response`, with
    /// the registry writes injected and the log in a scratch directory.
    fn remove_factor(
        config: &VaultConfig,
        password: &str,
        challenge_response: &ChallengeFactor,
        enrolled: Enrolled,
        record: &dyn Fn(Option<&Enrolled>) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let logs = tempfile::tempdir().unwrap();
        remove_factor_logging(
            config,
            password,
            challenge_response,
            enrolled,
            false,
            record,
            &logs.path().join("approvals.log"),
        )
    }

    fn remove_factor_logging(
        config: &VaultConfig,
        password: &str,
        challenge_response: &ChallengeFactor,
        enrolled: Enrolled,
        by_secret: bool,
        record: &dyn Fn(Option<&Enrolled>) -> Result<(), Error>,
        log: &std::path::Path,
    ) -> Result<(), Error> {
        let mut vault = KeepassVault::open_with_challenge_factor(
            password,
            &config.path,
            None,
            Some(challenge_response),
        )?;
        strip_factor(
            &mut vault,
            &config.name,
            &enrolled,
            by_secret,
            record,
            &crate::agent::ApprovalLog::at(log),
        )
    }

    fn logged(log: &std::path::Path) -> Vec<serde_json::Value> {
        std::fs::read_to_string(log)
            .unwrap_or_default()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// A vault enrolled with a hardware key, and the factor that answers
    /// for the key: a secret-backed one, which computes what the key's
    /// slot computes. (Touching a device is not something a test does.)
    fn hardware_key_vault(dir: &std::path::Path) -> (VaultConfig, ChallengeFactor, Enrolled) {
        let (mut config, _) = plain_vault(dir);
        let key =
            ChallengeFactor::from_secret_hex("0102030405060708090a0b0c0d0e0f1011121314").unwrap();
        let hwkey = HwKeyConfig {
            slot: 1,
            serial: None,
        };
        KeepassVault::open("master-pw", &config.path, None, None)
            .unwrap()
            .update_challenge_factor(Some(key.clone()))
            .unwrap();
        config.hwkey = Some(hwkey.clone());
        (config, key, Enrolled::Hwkey(hwkey))
    }

    /// What an enrollment did, in order, and the sources that record it.
    /// A virtual factor stands in for the connected key: it answers the
    /// same HMAC-SHA1 challenge a YubiKey slot does, without a device.
    struct AddRun {
        config: VaultConfig,
        log: std::cell::RefCell<Vec<String>>,
        recorded: std::cell::RefCell<Option<HwKeyConfig>>,
    }

    const STAND_IN_SECRET: &str = "0102030405060708090a0b0c0d0e0f1011121314";

    impl AddRun {
        fn new(dir: &std::path::Path) -> AddRun {
            AddRun {
                config: plain_vault(dir).0,
                log: Default::default(),
                recorded: Default::default(),
            }
        }

        fn step(&self, name: &str) {
            self.log.borrow_mut().push(name.to_string());
        }

        /// Run the enrollment with `password` typed at the password
        /// prompt, a key connected or not, and a registry that takes the
        /// enrollment or not.
        fn enroll(&self, password: &str, connected: bool, registry_ok: bool) -> Result<(), Error> {
            enroll_hwkey(
                &self.config.name,
                &HwkeyAddSources {
                    connected: &|| {
                        self.step("look for the key");
                        if connected {
                            Ok(1234)
                        } else {
                            Err(Error::new("no hardware key is connected"))
                        }
                    },
                    open: &|| {
                        self.step("open the vault");
                        KeepassVault::open(password, &self.config.path, None, None)
                    },
                    key: &|serial| {
                        self.step("ask for the slot");
                        Ok((
                            ChallengeFactor::from_secret_hex(STAND_IN_SECRET).unwrap(),
                            HwKeyConfig {
                                slot: 2,
                                serial: Some(serial),
                            },
                        ))
                    },
                    record: &|key| {
                        self.step("record the key");
                        if !registry_ok {
                            return Err(Error::new("the registry is read-only"));
                        }
                        *self.recorded.borrow_mut() = Some(key.clone());
                        Ok(())
                    },
                },
            )
        }

        fn log(&self) -> Vec<String> {
            self.log.borrow().clone()
        }

        /// Whether the vault's file opens with the master password alone.
        fn opens_without_the_key(&self) -> bool {
            KeepassVault::open("master-pw", &self.config.path, None, None).is_ok()
        }
    }

    #[test]
    fn a_hardware_key_enrollment_opens_the_vault_before_it_asks_for_the_slot() {
        let dir = tempfile::tempdir().unwrap();
        let run = AddRun::new(dir.path());
        run.enroll("master-pw", true, true).unwrap();
        assert_eq!(
            run.log(),
            [
                "look for the key",
                "open the vault",
                "ask for the slot",
                "record the key"
            ]
        );
        // The key that was found is the one recorded, with the slot chosen.
        assert_eq!(
            *run.recorded.borrow(),
            Some(HwKeyConfig {
                slot: 2,
                serial: Some(1234),
            })
        );
        // And the vault needs it from now on.
        assert!(!run.opens_without_the_key());
        let key = ChallengeFactor::from_secret_hex(STAND_IN_SECRET).unwrap();
        KeepassVault::open_with_challenge_factor("master-pw", &run.config.path, None, Some(&key))
            .unwrap();
    }

    #[test]
    fn a_wrong_master_password_ends_the_enrollment_before_the_slot_question() {
        let dir = tempfile::tempdir().unwrap();
        let run = AddRun::new(dir.path());
        let before = std::fs::read(&run.config.path).unwrap();
        run.enroll("not-the-password", true, true).unwrap_err();
        assert_eq!(run.log(), ["look for the key", "open the vault"]);
        assert_eq!(*run.recorded.borrow(), None);
        assert_eq!(std::fs::read(&run.config.path).unwrap(), before);
    }

    #[test]
    fn a_key_that_is_not_connected_is_reported_before_the_vault_is_opened() {
        let dir = tempfile::tempdir().unwrap();
        let run = AddRun::new(dir.path());
        let err = run.enroll("master-pw", false, true).unwrap_err();
        assert_eq!(err.message, "no hardware key is connected");
        assert_eq!(run.log(), ["look for the key"]);
    }

    #[test]
    fn a_hardware_key_the_registry_refuses_is_taken_off_the_vault_again() {
        let dir = tempfile::tempdir().unwrap();
        let run = AddRun::new(dir.path());
        let err = run.enroll("master-pw", true, false).unwrap_err();
        assert_eq!(err.message, "the registry is read-only");
        assert_eq!(*run.recorded.borrow(), None);
        // Nothing tells passlane to use the key, so the vault must not
        // need it.
        assert!(run.opens_without_the_key());
    }

    /// The removal of a hardware key, from the open the key answers to
    /// the end: the registry forgets the key, the vault is saved without
    /// it, and the log says that the key itself removed it.
    #[test]
    fn removing_a_hardware_key_strips_the_factor_forgets_it_and_logs_it() {
        let dir = tempfile::tempdir().unwrap();
        let (config, key, enrolled) = hardware_key_vault(dir.path());
        assert!(KeepassVault::open("master-pw", &config.path, None, None).is_err());
        let log = dir.path().join("approvals.log");
        let recorded = std::cell::RefCell::new(Vec::new());

        remove_factor_logging(
            &config,
            "master-pw",
            &key,
            enrolled,
            false,
            &|factor| {
                recorded.borrow_mut().push(factor.is_some());
                Ok(())
            },
            &log,
        )
        .unwrap();

        // The registry was told once, to forget the key.
        assert_eq!(*recorded.borrow(), [false]);
        KeepassVault::open("master-pw", &config.path, None, None)
            .expect("the vault opens with the master password alone");
        let events = logged(&log);
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["event"], "key_removed");
        assert_eq!(events[0]["vault"], config.name.as_str());
        assert_eq!(events[0]["policy"], "hardware-key");
        assert_eq!(events[0]["by"], "hardware-key");
    }

    /// A removal that did not happen is not in the log, and the registry
    /// keeps the key.
    #[test]
    fn a_hardware_key_removal_the_registry_refuses_logs_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (config, key, enrolled) = hardware_key_vault(dir.path());
        let log = dir.path().join("approvals.log");

        let err = remove_factor_logging(
            &config,
            "master-pw",
            &key,
            enrolled,
            true,
            &|_| Err(Error::new("registry is read-only")),
            &log,
        )
        .unwrap_err();
        assert_eq!(err.message, "registry is read-only");
        assert!(KeepassVault::open("master-pw", &config.path, None, None).is_err());
        assert!(logged(&log).is_empty());
    }

    /// The acceptance criterion for a lost phone: the secret on the
    /// recovery sheet — read back as `LocalChallenge`, which is what a
    /// YubiKey programmed from the sheet computes too — still gets in.
    #[test]
    fn the_recovery_sheet_secret_removes_a_lost_phones_key() {
        let dir = tempfile::tempdir().unwrap();
        let (config, _) = plain_vault(dir.path());
        let phone = Arc::new(MockPhone::new(&SECRET));
        let mut vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        let enrolled = enroll_and_record(
            &config,
            "master-pw",
            &mut vault,
            KID.to_string(),
            phone,
            &|_| Ok(()),
        )
        .unwrap();

        // The phone is gone: opening it the normal way has no answer.
        let key = open_key(&config, Arc::new(LostPhone)).unwrap();
        assert!(
            KeepassVault::open_with_challenge_factor("master-pw", &config.path, None, Some(&key))
                .is_err(),
            "a lost phone cannot open the vault"
        );

        // Recover with the sheet.
        let from_sheet = ChallengeFactor::from_existing_secret_hex(
            &passlane_approval::encoding::hex_encode(&SECRET),
        )
        .unwrap();
        let vault = KeepassVault::open_with_challenge_factor(
            "master-pw",
            &config.path,
            None,
            Some(&from_sheet),
        )
        .expect("the sheet secret opens the vault");
        assert_eq!(vault.grep(None).len(), 0);

        remove_factor(
            &config,
            "master-pw",
            &from_sheet,
            Enrolled::Phone(enrolled),
            &|_| Ok(()),
        )
        .unwrap();
        let vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        assert!(vault.grep(None).is_empty());
    }

    /// The registry entry is removed first; if the re-save that strips
    /// the factor then fails, the entry is put back — otherwise passlane
    /// would stop asking for a factor the vault still needs.
    #[test]
    fn a_failed_strip_puts_the_enrollment_back() {
        let dir = tempfile::tempdir().unwrap();
        let (config, _) = plain_vault(dir.path());
        let phone = Arc::new(MockPhone::new(&SECRET));
        let mut vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        let enrolled = enroll_and_record(
            &config,
            "master-pw",
            &mut vault,
            KID.to_string(),
            phone.clone(),
            &|_| Ok(()),
        )
        .unwrap();
        let enrolled_bytes = std::fs::read(&config.path).unwrap();
        let mark = phone.mark();
        let key = open_key(&config, phone.clone()).unwrap();

        // `record` runs between the open and the re-save. Its first call
        // swaps the vault file for a directory, so the atomic save cannot
        // rename over it; its second call puts the file back.
        let parked = dir.path().join("parked.kdbx");
        let recorded = std::cell::RefCell::new(Vec::new());
        let err = remove_factor(
            &config,
            "master-pw",
            &key,
            Enrolled::Phone(enrolled.clone()),
            &|left| {
                match left {
                    None => {
                        std::fs::rename(&config.path, &parked).unwrap();
                        std::fs::create_dir(&config.path).unwrap();
                    }
                    Some(restored) => {
                        std::fs::remove_dir(&config.path).unwrap();
                        std::fs::rename(&parked, &config.path).unwrap();
                        let Enrolled::Phone(restored) = restored else {
                            panic!("a phone-held key is restored as one");
                        };
                        assert_eq!(restored, &enrolled, "the same enrollment is restored");
                    }
                }
                recorded.borrow_mut().push(left.is_some());
                Ok(())
            },
        )
        .unwrap_err();
        let _ = &err;
        assert_eq!(
            *recorded.borrow(),
            vec![false, true],
            "removed, then put back"
        );

        // The vault is byte for byte as it was, and still needs the phone.
        assert_eq!(std::fs::read(&config.path).unwrap(), enrolled_bytes);
        assert!(KeepassVault::open("master-pw", &config.path, None, None).is_err());
        let key = open_key(&config, phone.clone()).unwrap();
        assert!(
            KeepassVault::open_with_challenge_factor("master-pw", &config.path, None, Some(&key))
                .is_ok()
        );
        assert_eq!(
            phone.asked_since(mark).len(),
            2,
            "one approval per open; the failed save never asked"
        );
    }

    #[test]
    fn a_failed_registry_removal_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (config, before) = plain_vault(dir.path());
        let phone = Arc::new(MockPhone::new(&SECRET));
        let mut vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        let enrolled = enroll_and_record(
            &config,
            "master-pw",
            &mut vault,
            KID.to_string(),
            phone.clone(),
            &|_| Ok(()),
        )
        .unwrap();
        let enrolled_bytes = std::fs::read(&config.path).unwrap();
        assert_ne!(enrolled_bytes, before);

        let mark = phone.mark();
        let key = open_key(&config, phone.clone()).unwrap();
        let err = remove_factor(
            &config,
            "master-pw",
            &key,
            Enrolled::Phone(enrolled),
            &|_| Err(Error::new("registry is read-only")),
        )
        .unwrap_err();
        assert_eq!(err.message, "registry is read-only");
        // The vault was not touched: it still needs exactly one approval
        // to open, from the phone that enrolled it.
        assert_eq!(std::fs::read(&config.path).unwrap(), enrolled_bytes);
        assert_eq!(
            phone.asked_since(mark).len(),
            1,
            "only the open asked; no save happened"
        );
    }

    #[test]
    fn a_removal_is_confirmed_with_no_as_the_default_and_says_what_is_left() {
        let phone = Enrolled::Phone(PhoneKeyConfig {
            holder_kid: KID.to_string(),
            vault_uid: None,
            enrolled_at: 0,
        });
        assert_eq!(
            removal_question("work", &phone),
            "Remove the phone-held key from vault 'work'?"
        );
        assert!(REMOVAL_HELP.contains("master password"));
        let said = removed_statement("work", &phone);
        assert!(
            said.starts_with("Second factor removed from vault 'work'."),
            "{said}"
        );
        assert!(
            said.contains("The Passlane app still holds its copy"),
            "{said}"
        );

        let hwkey = Enrolled::Hwkey(HwKeyConfig {
            slot: 2,
            serial: None,
        });
        assert_eq!(
            removal_question("work", &hwkey),
            "Remove the hardware key from vault 'work'?"
        );
        assert!(!removed_statement("work", &hwkey).contains("Passlane app"));
    }

    #[test]
    fn a_hardware_key_removal_without_a_terminal_says_where_to_run_it() {
        let said = hardware_key_removal_needs_a_terminal("work");
        assert!(said.starts_with("Removing the hardware key from vault 'work'"));
        assert!(said.contains("Nothing was changed"), "{said}");
        assert!(
            said.contains("'passlane --vault work hwkey remove' in an interactive terminal"),
            "{said}"
        );
    }

    #[test]
    fn the_log_names_the_kind_of_factor() {
        let hwkey = Enrolled::Hwkey(HwKeyConfig {
            slot: 1,
            serial: None,
        });
        assert_eq!(hwkey.log_name(), "hardware-key");
        let phone = Enrolled::Phone(PhoneKeyConfig {
            holder_kid: KID.to_string(),
            vault_uid: None,
            enrolled_at: 0,
        });
        assert_eq!(phone.log_name(), "phone-key");
    }

    #[test]
    fn the_enrollment_ends_with_one_statement() {
        // Design section 6: the result, what to keep, and the advice —
        // nothing about the holder's date or the session agent.
        let phone = Holder {
            label: "iPhone".into(),
        };
        assert_eq!(
            enrolled_statement("work", &phone, true, false),
            "Vault 'work' now needs your phone 'iPhone' to open and save.\n\
             ! Keep the recovery sheet offline. Without your phone it is the only way into this vault\n\
             \x20 ('passlane hwkey remove --secret').\n\
             Tip: a save always asks. To skip the open in later commands, choose a time limit when you\n\
             \x20 approve it."
        );
    }

    #[test]
    fn the_closing_statement_names_the_vault_its_commands_reach() {
        // 'hwkey remove' works on the vault the command targets: for a
        // vault that is not the active one a plain command would reach
        // another vault.
        let phone = Holder {
            label: "iPhone".into(),
        };
        let text = enrolled_statement("work", &phone, false, false);
        assert!(
            text.contains("('passlane --vault work hwkey remove --secret')"),
            "{text}"
        );
    }

    #[test]
    fn the_closing_statement_promises_no_more_than_a_time_limit_gives() {
        // A save rotates the seed, so it always asks: the tip must not
        // say that commands "do not ask again" during a time limit.
        let tip = time_limit_tip();
        assert!(tip.starts_with("Tip: a save always asks."), "{tip}");
        assert!(tip.contains("To skip the open in later commands"), "{tip}");
        assert!(!tip.contains("do not ask again"), "{tip}");
    }

    #[test]
    fn the_closing_statement_is_the_same_text_with_and_without_colour() {
        let phone = Holder {
            label: "iPhone".into(),
        };
        let plain = enrolled_statement("work", &phone, true, false);
        let styled = enrolled_statement("work", &phone, true, true);
        assert!(!plain.contains('\x1b'));
        assert!(styled.contains('\x1b'));
        for line in plain.lines() {
            let text = line.trim_start_matches("! ");
            assert!(styled.contains(text), "{text} is in: {styled}");
        }
    }

    #[test]
    fn the_holder_is_named_in_half_a_line() {
        let one = pin("iPhone");
        assert_eq!(Holder::of(&one).using_line(), "Using your phone 'iPhone'.");
    }

    /// A pin as `approvals enroll` writes it for the approval page.
    fn page_pin(label: &str) -> passlane_approval::keys::PeerPin {
        let mut page = pin(label);
        page.webauthn = Some(passlane_approval::keys::WebauthnPin {
            rp_id: "page.test".into(),
            origin: "https://page.test".into(),
        });
        page
    }

    #[test]
    fn the_approval_page_is_not_offered_as_a_holder() {
        // One phone and the page: the phone is the holder, with no
        // question, at a terminal or not.
        for terminal in [true, false] {
            match holder_choice(
                None,
                vec![page_pin("approval-page"), pin("iPhone")],
                terminal,
            )
            .unwrap()
            {
                HolderChoice::Known(one) => assert_eq!(one.label, "iPhone"),
                other => panic!("the only phone is the holder: {other:?}"),
            }
        }
        // Several phones and the page: the question lists the phones.
        match holder_choice(
            None,
            vec![pin("a"), page_pin("approval-page"), pin("b")],
            true,
        )
        .unwrap()
        {
            HolderChoice::Among(many) => {
                let labels: Vec<&str> = many.iter().map(|peer| peer.label.as_str()).collect();
                assert_eq!(labels, ["a", "b"]);
            }
            other => panic!("the phones are the choice: {other:?}"),
        }
    }

    #[test]
    fn with_only_the_approval_page_enrolled_the_phone_pairing_starts() {
        // As when nothing is paired: at a terminal the pairing runs,
        // without one the command says what to run first.
        assert!(matches!(
            holder_choice(None, vec![page_pin("approval-page")], true).unwrap(),
            HolderChoice::Pair
        ));
        let none = holder_choice(None, vec![page_pin("approval-page")], false)
            .unwrap_err()
            .message;
        assert!(none.starts_with("no phone is paired yet"), "{none}");
        assert!(
            none.contains("'passlane approvals pair' at a terminal"),
            "{none}"
        );
        assert!(!none.contains("approvals enroll"), "{none}");
    }

    #[test]
    fn the_approval_page_named_with_approver_is_refused() {
        // With and without a phone beside it, at a terminal or not.
        for peers in [
            vec![page_pin("approval-page")],
            vec![pin("iPhone"), page_pin("approval-page")],
        ] {
            for terminal in [true, false] {
                let err = holder_choice(Some("approval-page"), peers.clone(), terminal)
                    .unwrap_err()
                    .message;
                assert_eq!(
                    err,
                    "'approval-page' is the approval page, which approves reveals and holds no \
                     vault key. A vault's key is held by the Passlane app: pair it with \
                     'passlane approvals pair', then run this command again."
                );
            }
        }
        // A name nothing has lists the phones only.
        let unknown = holder_choice(
            Some("c"),
            vec![pin("iPhone"), page_pin("approval-page")],
            true,
        )
        .unwrap_err()
        .message;
        assert_eq!(
            unknown,
            "No paired phone is named 'c'. Paired phones: iPhone."
        );
    }

    #[test]
    fn a_registered_vault_s_holder_is_a_phone() {
        // Adding an existing vault: the page is not the holder asked for.
        let one = choose_registered_holder(vec![page_pin("approval-page"), pin("iPhone")]).unwrap();
        assert_eq!(one.label, "iPhone");
        let err = choose_registered_holder(vec![page_pin("approval-page")])
            .unwrap_err()
            .message;
        assert!(
            err.starts_with("No phone is paired on this computer"),
            "{err}"
        );
    }

    #[test]
    fn a_vault_whose_holder_is_the_approval_page_is_told_the_way_back() {
        assert_eq!(
            page_holds_no_key("work", "approval-page"),
            "This vault's key was held by the approval page 'approval-page', and the approval \
             page no longer holds keys. Remove the factor with the recovery sheet ('passlane \
             --vault work hwkey remove --secret'), then run 'passlane --vault work hwkey add \
             --phone' to keep the key in the Passlane app."
        );
    }

    #[test]
    fn the_holder_is_settled_without_a_prompt_where_it_can_be() {
        // The only one paired, at a terminal or not.
        for terminal in [true, false] {
            match holder_choice(None, vec![pin("iPhone")], terminal).unwrap() {
                HolderChoice::Known(one) => assert_eq!(one.label, "iPhone"),
                other => panic!("the only phone is the holder: {other:?}"),
            }
        }
        // The one named, among several, without a terminal.
        match holder_choice(Some("b"), vec![pin("a"), pin("b")], false).unwrap() {
            HolderChoice::Known(one) => assert_eq!(one.label, "b"),
            other => panic!("the named phone is the holder: {other:?}"),
        }
        // At a terminal: pairing with none, the question with several.
        assert!(matches!(
            holder_choice(None, vec![], true).unwrap(),
            HolderChoice::Pair
        ));
        assert!(matches!(
            holder_choice(None, vec![pin("a"), pin("b")], true).unwrap(),
            HolderChoice::Among(many) if many.len() == 2
        ));
    }

    #[test]
    fn a_label_that_names_no_new_phone_is_not_ignored_silently() {
        let paired = [pin("iPhone")];
        assert_eq!(unused_label_note(None, &paired), None);
        assert_eq!(unused_label_note(Some("iPhone"), &paired), None);
        let note = unused_label_note(Some("Work"), &paired).unwrap();
        assert!(note.contains("'Work' was not used"), "{note}");
        assert!(note.contains("passlane approvals rename"), "{note}");
    }

    #[test]
    fn a_holder_that_needs_a_prompt_is_refused_without_a_terminal() {
        // Refused before anything is asked or opened; the wording is the
        // one scripts and the skill match.
        let none = holder_choice(None, vec![], false).unwrap_err().message;
        assert!(
            none.contains("'passlane approvals pair' at a terminal"),
            "{none}"
        );
        assert!(none.contains("re-run this command"), "{none}");
        let several = holder_choice(None, vec![pin("a"), pin("b")], false)
            .unwrap_err()
            .message;
        assert!(several.contains("--approver <label>"), "{several}");
        let unknown = holder_choice(Some("c"), vec![pin("a")], true)
            .unwrap_err()
            .message;
        assert!(
            unknown.contains("No paired phone is named 'c'"),
            "{unknown}"
        );
    }

    #[test]
    fn the_pairing_note_uses_the_words_of_the_design() {
        for text in [PAIR_FIRST, PAIR_THE_HOLDER_FIRST] {
            assert!(text.starts_with("No phone is paired yet"), "{text}");
            assert!(!text.contains("pinned"), "{text}");
            assert!(!text.contains("approver"), "{text}");
            assert!(!text.contains("approval page"), "{text}");
        }
    }

    #[test]
    fn the_second_factor_messages_name_what_is_enrolled() {
        let hw = Enrolled::Hwkey(HwKeyConfig {
            slot: 2,
            serial: None,
        });
        let ph = Enrolled::Phone(PhoneKeyConfig {
            holder_kid: KID.into(),
            vault_uid: None,
            enrolled_at: 1,
        });
        let message = hw.already_enrolled("work").message;
        assert!(message.starts_with("A hardware key is already enrolled for vault 'work'"));
        assert!(message.contains("'passlane hwkey remove'"));
        assert!(
            ph.already_enrolled("work")
                .message
                .starts_with("A phone-held key")
        );
    }

    #[test]
    fn record_factor_writes_the_right_field() {
        let dir = tempfile::tempdir().unwrap();
        crate::vault_registry::add_vault_to(
            dir.path(),
            VaultConfig {
                name: "work".into(),
                path: "/abs/work.kdbx".into(),
                keyfile: None,
                hwkey: None,
                phone_key: None,
            },
        )
        .unwrap();
        let phone = Enrolled::Phone(PhoneKeyConfig {
            holder_kid: KID.into(),
            vault_uid: None,
            enrolled_at: 7,
        });
        record_factor_to(dir.path(), "work", Some(&phone)).unwrap();
        let vaults = crate::vault_registry::load_from(dir.path()).unwrap();
        assert_eq!(
            crate::vault_registry::find(&vaults, "work")
                .unwrap()
                .phone_key,
            Some(PhoneKeyConfig {
                holder_kid: KID.into(),
                vault_uid: None,
                enrolled_at: 7
            })
        );
        assert_eq!(
            crate::vault_registry::find(&vaults, "work").unwrap().hwkey,
            None
        );
        record_factor_to(dir.path(), "work", None).unwrap();
        let vaults = crate::vault_registry::load_from(dir.path()).unwrap();
        assert!(
            crate::vault_registry::find(&vaults, "work")
                .unwrap()
                .phone_key
                .is_none()
        );
    }

    /// A pinned approver with real keys, for the holder-resolution tests.
    fn pin(label: &str) -> passlane_approval::keys::PeerPin {
        use passlane_approval::keys::{IdentityKeys, PeerPin, PublicKey};
        let mut rng = rand::rngs::OsRng;
        let keys = IdentityKeys::generate(&mut rng).expect("key generation works");
        let enc = PublicKey::from_bytes(&keys.encryption_public()).expect("a valid enc key");
        let sig = PublicKey::from_bytes(&keys.verifying_key().to_sec1_bytes()).expect("valid");
        PeerPin::new(label, enc, sig, 0)
    }

    #[test]
    fn a_registered_vault_uses_the_only_paired_phone() {
        let holder = choose_registered_holder(vec![pin("my-iphone")]).unwrap();
        assert_eq!(holder.label, "my-iphone");
        // Its kid is usable: the registry entry is built from it.
        assert!(holder.enc_kid().is_ok());
    }

    #[test]
    fn a_registered_vault_with_no_phone_paired_is_told_to_pair_it() {
        assert_eq!(
            choose_registered_holder(vec![]).unwrap_err().message,
            "No phone is paired on this computer, so the phone that holds the key of this vault \
             cannot be asked. Pair that phone with 'passlane approvals pair', then add the vault \
             again."
        );
    }

    /// passlane#232: `hwkey use --phone` pairs when no phone is paired,
    /// the approval page being none, and only then.
    #[test]
    fn using_an_existing_phone_key_pairs_only_when_no_phone_is_paired() {
        for peers in [vec![], vec![page_pin("approval-page")]] {
            let pairings = std::cell::Cell::new(0);
            let holder = settle_existing_holder(
                holder_choice(None, peers, true).unwrap(),
                Some("Work"),
                &|| {
                    pairings.set(pairings.get() + 1);
                    Ok(pin("Work"))
                },
            )
            .unwrap();
            assert_eq!(holder.label, "Work");
            assert_eq!(pairings.get(), 1);
        }
        let not_paired = || -> Result<passlane_approval::keys::PeerPin, Error> {
            panic!("a paired phone is used")
        };
        for (approver, peers) in [
            (None, vec![pin("iPhone")]),
            (Some("iPhone"), vec![pin("other"), pin("iPhone")]),
        ] {
            let choice = holder_choice(approver, peers, true).unwrap();
            let holder = settle_existing_holder(choice, None, &not_paired).unwrap();
            assert_eq!(holder.label, "iPhone");
        }
        // A pairing that fails ends the command with its own message.
        let failed = settle_existing_holder(HolderChoice::Pair, None, &|| {
            Err(Error::new("pairing aborted"))
        });
        assert_eq!(failed.unwrap_err().message, "pairing aborted");
    }

    #[test]
    fn using_a_phone_key_takes_the_options_of_a_pairing() {
        let parse = |args: &[&str]| {
            let all = ["passlane", "hwkey", "use"].iter().chain(args);
            crate::cli().try_get_matches_from(all).map(|matches| {
                match HwKeyAction::new(matches.subcommand().unwrap().1).command {
                    HwKeyCommand::Use { phone, .. } => phone,
                    _ => panic!("hwkey use"),
                }
            })
        };
        assert_eq!(parse(&[]).unwrap(), None);
        assert_eq!(parse(&["--phone"]).unwrap(), Some(PhoneOptions::default()));
        let given = parse(&[
            "--phone",
            "--label",
            "Work",
            "--name",
            "desk",
            "--page",
            "https://x.example",
            "--vault-id",
            " 0123456789ABCDEF0123456789abcdef",
        ]);
        assert_eq!(
            given.unwrap(),
            Some(PhoneOptions {
                page: Some("https://x.example".to_string()),
                approver: None,
                label: Some("Work".to_string()),
                vault_id: Some("0123456789abcdef0123456789abcdef".to_string()),
            })
        );
        for refused in [
            &["--vault-id", "0123456789abcdef0123456789abcdef"][..],
            &["--phone", "--vault-id", "work"],
            &["--label", "Work"],
            &["--name", "desk"],
            &["--page", "https://x.example"],
            &["--phone", "--approver", "a", "--label", "b"],
            &["--slot", "1", "--label", "b"],
        ] {
            assert!(parse(refused).is_err(), "{refused:?}");
        }
    }

    /// A phone that holds its key under one vault id only.
    struct HoldsKeyUnder {
        vault_id: String,
        phone: Arc<MockPhone>,
    }

    impl ResponseSource for HoldsKeyUnder {
        fn respond(
            &self,
            request: &crate::phone_key::PhoneRequest,
        ) -> Result<Answer, crate::phone_key::ResponseError> {
            if request.vault_id != self.vault_id {
                return Err(crate::phone_key::ResponseError::Denied(format!(
                    "this app holds no key for vault '{}'",
                    request.vault_id
                )));
            }
            self.phone.respond(request)
        }
    }

    /// A vault whose file a phone keyed under the id of its path — what an
    /// enrollment on another computer leaves — and the phone.
    fn enrolled_elsewhere(dir: &std::path::Path) -> (VaultConfig, Arc<HoldsKeyUnder>) {
        let (config, _) = plain_vault(dir);
        let uid = PhoneKeyConfig::assigned_vault_uid(KID, &config.path);
        let holder = Arc::new(HoldsKeyUnder {
            vault_id: uid.clone(),
            phone: Arc::new(MockPhone::new(&SECRET)),
        });
        let mut vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        vault
            .update_challenge_factor(Some(crate::phone_key::save_only_key(
                &uid,
                "work",
                holder.clone(),
            )))
            .unwrap();
        (config, holder)
    }

    fn open_with(config: &VaultConfig) -> impl Fn(&ChallengeFactor) -> Result<(), Error> + '_ {
        |factor| {
            KeepassVault::open_with_challenge_factor("master-pw", &config.path, None, Some(factor))
                .map(|_| ())
        }
    }

    /// What the unlock chain does for `hwkey use --phone`: each password
    /// in `passwords` is tried with a factor of its own, until one opens.
    fn open_trying<'a>(
        config: &'a VaultConfig,
        passwords: &'a [&'a str],
    ) -> impl Fn(&dyn Fn() -> Result<ChallengeFactor, Error>) -> Result<(), Error> + 'a {
        move |factor| {
            let mut last = Error::new("no password was tried");
            for password in passwords {
                match KeepassVault::open_with_challenge_factor(
                    password,
                    &config.path,
                    None,
                    Some(&factor()?),
                ) {
                    Ok(_) => return Ok(()),
                    Err(e) => last = e,
                }
            }
            Err(last)
        }
    }

    /// passlane#230: `hwkey use --phone` records the key the vault's file
    /// already has, after one approval opened it, and writes nothing to
    /// the file.
    #[test]
    fn using_an_existing_phone_key_records_it_after_one_open() {
        let dir = tempfile::tempdir().unwrap();
        let (config, holder) = enrolled_elsewhere(dir.path());
        let before = std::fs::read(&config.path).unwrap();
        let recorded = std::cell::RefCell::new(Vec::new());
        let mark = holder.phone.mark();

        let used = use_existing_phone_key(
            &config,
            KID,
            None,
            holder.clone(),
            &open_trying(&config, &["master-pw"]),
            &|entry| {
                recorded.borrow_mut().push(entry);
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(*recorded.borrow(), [used.clone()]);
        assert_eq!(used.holder_kid, KID);
        assert_eq!(
            used.vault_uid,
            Some(PhoneKeyConfig::assigned_vault_uid(KID, &config.path))
        );
        assert_eq!(
            holder
                .phone
                .asked_since(mark)
                .iter()
                .map(|r| r.operation.clone())
                .collect::<Vec<_>>(),
            [Operation::Unlock],
            "one approval: the open that proved the key"
        );
        assert_eq!(
            std::fs::read(&config.path).unwrap(),
            before,
            "the file is not written"
        );
        // What was recorded is what later opens use.
        let registered = VaultConfig {
            phone_key: Some(used),
            ..config.clone()
        };
        let key = open_key(&registered, holder).unwrap();
        assert!(open_with(&config)(&key).is_ok());
    }

    /// passlane#236: the file at another path on the second computer. The
    /// id the first computer shows finds the key, and is what is recorded,
    /// so later opens and saves ask under it.
    #[test]
    fn a_given_vault_id_finds_the_key_of_a_file_at_another_path() {
        let dir = tempfile::tempdir().unwrap();
        let (on_a, holder) = enrolled_elsewhere(dir.path());
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let on_b = VaultConfig {
            path: elsewhere.join("vault.kdbx").to_str().unwrap().to_string(),
            ..on_a.clone()
        };
        std::fs::copy(&on_a.path, &on_b.path).unwrap();
        let recorded = std::cell::RefCell::new(Vec::new());

        let used = use_existing_phone_key(
            &on_b,
            KID,
            Some(&holder.vault_id),
            holder.clone(),
            &open_trying(&on_b, &["master-pw"]),
            &|entry| {
                recorded.borrow_mut().push(entry);
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(*recorded.borrow(), [used.clone()]);
        assert_eq!(used.vault_uid.as_deref(), Some(holder.vault_id.as_str()));
        let registered = VaultConfig {
            phone_key: Some(used),
            ..on_b.clone()
        };
        let key = open_key(&registered, holder).unwrap();
        let mut vault =
            KeepassVault::open_with_challenge_factor("master-pw", &on_b.path, None, Some(&key))
                .unwrap();
        vault
            .save_one_credential(passlane_core::vault::entities::Credential::new(
                None, "pw", "from-b", "bob", None, None,
            ))
            .unwrap();
    }

    /// A stale stored password tried first does not use up the open: the
    /// typed one after it opens the vault with the same one approval.
    #[test]
    fn a_wrong_password_tried_first_costs_no_second_approval() {
        let dir = tempfile::tempdir().unwrap();
        let (config, holder) = enrolled_elsewhere(dir.path());
        let mark = holder.phone.mark();
        let recorded = std::cell::RefCell::new(0);

        use_existing_phone_key(
            &config,
            KID,
            None,
            holder.clone(),
            &open_trying(&config, &["stale-pw", "master-pw"]),
            &|_| {
                *recorded.borrow_mut() += 1;
                Ok(())
            },
        )
        .unwrap();

        assert_eq!(*recorded.borrow(), 1);
        assert_eq!(
            holder
                .phone
                .asked_since(mark)
                .iter()
                .map(|r| r.operation.clone())
                .collect::<Vec<_>>(),
            [Operation::Unlock],
            "one approval for both passwords"
        );
    }

    #[test]
    fn a_phone_key_that_does_not_open_the_vault_is_not_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let (config, holder) = enrolled_elsewhere(dir.path());
        let record = |_: PhoneKeyConfig| -> Result<(), Error> { panic!("nothing is recorded") };

        // The same file at another path: the phone holds no key there.
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let moved = VaultConfig {
            path: elsewhere.join("vault.kdbx").to_str().unwrap().to_string(),
            ..config.clone()
        };
        std::fs::copy(&config.path, &moved.path).unwrap();
        let err = use_existing_phone_key(
            &moved,
            KID,
            None,
            holder.clone(),
            &open_trying(&moved, &["master-pw"]),
            &record,
        )
        .unwrap_err();
        assert!(
            err.message.contains("this app holds no key for vault"),
            "{}",
            err.message
        );
        assert!(
            err.message.contains(
                "nothing was recorded, and the vault file was not changed. Your phone finds the \
                 key by an id made from the path"
            ),
            "{}",
            err.message
        );
        assert!(err.message.contains(&moved.path), "{}", err.message);
        assert!(
            err.message
                .ends_with("'passlane --vault work hwkey use --phone --vault-id <ID>'."),
            "{}",
            err.message
        );

        // An id the phone does not know is not recorded either, and the
        // message is about the id, not the path.
        let wrong = "ab".repeat(16);
        let err = use_existing_phone_key(
            &moved,
            KID,
            Some(&wrong),
            holder.clone(),
            &open_trying(&moved, &["master-pw"]),
            &record,
        )
        .unwrap_err();
        assert!(
            err.message
                .contains(&format!("The vault id given was {wrong}")),
            "{}",
            err.message
        );
        assert!(!err.message.contains(&moved.path), "{}", err.message);

        // A vault with no phone-held key at all refuses the key.
        let plain_dir = tempfile::tempdir().unwrap();
        let (plain, _) = plain_vault(plain_dir.path());
        let phone = Arc::new(MockPhone::new(&SECRET));
        let err = use_existing_phone_key(
            &plain,
            KID,
            None,
            phone,
            &open_trying(&plain, &["master-pw"]),
            &record,
        )
        .unwrap_err();
        assert!(
            err.message.contains("nothing was recorded"),
            "{}",
            err.message
        );
    }

    /// The app has nothing to paste for a key it does not hold, so the
    /// person cancels: the way forward is said there too (passlane#236).
    #[test]
    fn a_cancelled_approval_still_names_the_vault_id() {
        let cancelled = Error::new(crate::phone_key::transport::CANCELLED);
        let without = key_hint_after(&cancelled, "/b/work.kdbx", None, "passlane vault add work");
        assert!(
            without.starts_with(
                " If your phone said that it does not hold the key: Your phone finds the key by"
            ),
            "{without}"
        );
        assert!(
            without.ends_with("'passlane vault add work --vault-id <ID>'."),
            "{without}"
        );
        let given = key_hint_after(&cancelled, "/b/work.kdbx", Some("ab"), "unused");
        assert!(
            given.starts_with(
                " If your phone said that it does not hold the key: The vault id given was ab:"
            ),
            "{given}"
        );
        let refused = key_hint_after(&Error::new("Incorrect key"), "/b", None, "x");
        assert!(refused.starts_with(" Your phone finds"), "{refused}");
    }

    #[test]
    fn using_an_existing_hardware_key_records_it_only_when_it_opens_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let (config, _) = plain_vault(dir.path());
        let secret = "3c".repeat(20);
        let factor = ChallengeFactor::from_secret_hex(&secret).unwrap();
        let mut vault = KeepassVault::open("master-pw", &config.path, None, None).unwrap();
        vault.update_challenge_factor(Some(factor.clone())).unwrap();
        let before = std::fs::read(&config.path).unwrap();
        let key = HwKeyConfig {
            slot: 2,
            serial: Some(1234),
        };
        let recorded = std::cell::RefCell::new(Vec::new());
        let record = |key: HwKeyConfig| {
            recorded.borrow_mut().push(key);
            Ok(())
        };

        let used = use_existing_hwkey(&config, &factor, key.clone(), &open_with(&config), &record)
            .unwrap();
        assert_eq!(used, key);
        assert_eq!(*recorded.borrow(), [key.clone()]);
        assert_eq!(std::fs::read(&config.path).unwrap(), before);

        // Another key's answer does not open it, and is not recorded.
        let other = ChallengeFactor::from_secret_hex(&"37".repeat(20)).unwrap();
        let err =
            use_existing_hwkey(&config, &other, key, &open_with(&config), &record).unwrap_err();
        assert_eq!(recorded.borrow().len(), 1);
        assert!(
            err.message
                .starts_with("Incorrect key. The vault did not open with that"),
            "{}",
            err.message
        );
    }

    #[test]
    fn using_a_factor_for_a_vault_that_has_one_changes_nothing() {
        let phone = Enrolled::Phone(PhoneKeyConfig {
            holder_kid: KID.to_string(),
            vault_uid: None,
            enrolled_at: 1,
        });
        assert_eq!(
            phone.already_recorded("work").message,
            "Vault 'work' already opens with a phone-held key on this computer ('passlane hwkey \
             status' shows it). Nothing was changed."
        );
        let hwkey = Enrolled::Hwkey(HwKeyConfig {
            slot: 1,
            serial: None,
        });
        assert!(
            hwkey
                .already_recorded("work")
                .message
                .contains("already opens with a hardware key")
        );
        assert_eq!(
            factor_recorded_statement("work", "your phone 'iPhone'"),
            "Vault 'work' opens with your phone 'iPhone' on this computer from now on. The vault \
             file was not changed."
        );
    }
}
