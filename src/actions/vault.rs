use std::sync::Arc;

use clap::ArgMatches;
use comfy_table::Table;
use comfy_table::presets::ASCII_MARKDOWN;

use crate::actions::Action;
use crate::actions::kdf::{self, KdfUpgrade};
use crate::completion_cache;
use crate::keychain;
use crate::ui::input::{
    SecondFactor, ask_existing_path, ask_existing_vault_second_factor, ask_keyfile_path,
    ask_make_vault_active, ask_new_vault_master_password, ask_open_existing_vault,
    ask_remove_vault, ask_second_factor, ask_store_master_password, ask_vault_master_password,
    ask_vault_name, ask_vault_path, newline,
};
use crate::ui::style::{self, Role, Stream};
use crate::vault_registry::{self, PhoneKeyConfig, VaultConfig};
use passlane_core::challenge::ChallengeFactor;
use passlane_core::hwkey::HwKeyConfig;
use passlane_core::vault::entities::Error;
use passlane_core::vault::keepass_vault::KeepassVault;

pub struct VaultAction {
    pub command: VaultCommand,
}

pub enum VaultCommand {
    List,
    Add {
        name: Option<String>,
        /// Name for the phone, when one is paired for the vault.
        label: Option<String>,
        /// The id the phone keeps an existing vault's key under, when the
        /// file is at another path here (passlane#236).
        vault_id: Option<String>,
    },
    Use {
        name: String,
    },
    Remove {
        name: String,
    },
    Rename {
        old_name: String,
        new_name: String,
    },
    Info {
        name: Option<String>,
    },
    Kdf {
        name: Option<String>,
        /// The settings to write; without them the current ones are shown.
        upgrade: Option<KdfUpgrade>,
    },
}

/// The line `vault rename` and `vault remove` add about the sessions the
/// session agent held under `name`, the vault's name until now: how many
/// ended, or that they may still be live. Empty when there were none, or
/// no agent is running.
fn ended_sessions_note(name: &str, outcome: crate::session_agent::RevokeOutcome) -> String {
    use crate::session_agent::RevokeOutcome;
    match outcome {
        RevokeOutcome::Revoked(count) if count > 0 => {
            format!("\nRevoked {count} agent session(s) of vault '{name}'.")
        }
        RevokeOutcome::Revoked(_) | RevokeOutcome::AgentAbsent => String::new(),
        RevokeOutcome::Failed => format!(
            "\nWARNING: agent sessions of vault '{name}' may still be live (see the warning \
             above). End them with 'passlane sessions revoke all'."
        ),
    }
}

impl VaultAction {
    pub fn new(matches: &ArgMatches) -> VaultAction {
        match matches.subcommand() {
            Some(("add", sub)) => VaultAction {
                command: VaultCommand::Add {
                    name: sub.get_one::<String>("NAME").cloned(),
                    label: sub.get_one::<String>("label").cloned(),
                    vault_id: sub.get_one::<String>("vault-id").cloned(),
                },
            },
            Some(("use", sub)) | Some(("switch", sub)) => VaultAction {
                command: VaultCommand::Use {
                    name: sub.get_one::<String>("NAME").cloned().unwrap_or_default(),
                },
            },
            Some(("remove", sub)) => VaultAction {
                command: VaultCommand::Remove {
                    name: sub.get_one::<String>("NAME").cloned().unwrap_or_default(),
                },
            },
            Some(("rename", sub)) => VaultAction {
                command: VaultCommand::Rename {
                    old_name: sub
                        .get_one::<String>("OLD_NAME")
                        .cloned()
                        .unwrap_or_default(),
                    new_name: sub
                        .get_one::<String>("NEW_NAME")
                        .cloned()
                        .unwrap_or_default(),
                },
            },
            Some(("info", sub)) => VaultAction {
                command: VaultCommand::Info {
                    name: sub.get_one::<String>("NAME").cloned(),
                },
            },
            Some(("kdf", sub)) => VaultAction {
                command: VaultCommand::Kdf {
                    name: sub.get_one::<String>("NAME").cloned(),
                    upgrade: KdfUpgrade::from_args(sub),
                },
            },
            _ => VaultAction {
                command: VaultCommand::List,
            },
        }
    }
}

impl Action for VaultAction {
    fn run(&self) -> Result<String, Error> {
        match &self.command {
            VaultCommand::List => self.list(),
            VaultCommand::Add {
                name,
                label,
                vault_id,
            } => setup_vault(name.clone(), label.clone(), vault_id.as_deref()),
            VaultCommand::Use { name } => self.use_vault(name),
            VaultCommand::Remove { name } => self.remove(name),
            VaultCommand::Rename { old_name, new_name } => self.rename(old_name, new_name),
            VaultCommand::Info { name } => self.info(name.as_deref()),
            VaultCommand::Kdf { name, upgrade } => kdf::run(name.as_deref(), *upgrade),
        }
    }
}

impl VaultAction {
    fn list(&self) -> Result<String, Error> {
        let vaults = vault_registry::load()?;
        if vaults.is_empty() {
            return Ok("No vaults configured. Run 'passlane init' to create one.".to_string());
        }
        let active = vault_registry::get_active();
        let mut table = Table::new();
        table.load_preset(ASCII_MARKDOWN);
        table.set_header(vec![
            "Active",
            "Name",
            "Location",
            "Keyfile",
            "Hardware key",
            "Phone key",
            "State",
        ]);
        for vault in &vaults {
            table.add_row(vec![
                if active.as_deref() == Some(vault.name.as_str()) {
                    "*".to_string()
                } else {
                    String::new()
                },
                vault.name.clone(),
                vault.path.clone(),
                yes_no(vault.keyfile.is_some()),
                yes_no(vault.hwkey.is_some()),
                yes_no(vault.phone_key.is_some()),
                lock_state(&vault.name),
            ]);
        }
        Ok(table.to_string())
    }

    fn use_vault(&self, name: &str) -> Result<String, Error> {
        vault_registry::set_active(name)?;
        Ok(format!(
            "Vault '{}' is now the active vault. Unlock it with 'passlane unlock'.",
            name
        ))
    }

    fn remove(&self, name: &str) -> Result<String, Error> {
        let vaults = vault_registry::load()?;
        if vault_registry::find(&vaults, name).is_none() {
            return Err(vault_registry::unknown_vault_error(name, &vaults));
        }
        if !ask_remove_vault(name) {
            return Ok("Aborted".to_string());
        }
        let removed = vault_registry::remove_vault(name)?;
        // Lock it too: a stored master password for an unregistered vault
        // would linger in the keychain forever.
        if let Err(e) = keychain::delete_master_password_if_stored(name) {
            eprintln!(
                "Warning: could not remove the stored master password of vault '{}': {}",
                name, e
            );
        }
        completion_cache::clear_cache_for(name);
        kdf::forget_hint(name);
        // And what the session agent holds for it: once the vault is not
        // registered, no 'passlane lock' names it any more.
        let sessions = ended_sessions_note(name, crate::session_agent::revoke_vault_sessions(name));
        Ok(format!(
            "Vault '{}' removed. The vault file {} was NOT deleted.{}",
            removed.name, removed.path, sessions
        ))
    }

    fn rename(&self, old_name: &str, new_name: &str) -> Result<String, Error> {
        // Everything that can fail must fail before any mutation happens, so
        // the keychain entry is never left filed under a name no vault has.
        vault_registry::check_rename(old_name, new_name)?;

        // Rename the registry entry first. If moving the keychain entry
        // fails afterwards, the worst case is the password staying filed
        // under the old name — the user is re-prompted once at the next
        // unlock and it gets re-stored. The reverse order could orphan it.
        let password = keychain::get_master_password(old_name).ok();
        vault_registry::rename_vault(old_name, new_name)?;
        completion_cache::clear_cache_for(old_name);
        kdf::rename_hint(old_name, new_name);
        // The session agent files what it holds under the vault's name:
        // sessions of the old name end here, where 'passlane lock' can
        // still be told about them.
        let sessions = ended_sessions_note(
            old_name,
            crate::session_agent::revoke_vault_sessions(old_name),
        );

        let mut warning = String::new();
        if let Some(password) = &password {
            let result = keychain::save_master_password(new_name, password)
                .and_then(|()| keychain::delete_master_password_if_stored(old_name).map(|_| ()));
            if let Err(e) = result {
                eprintln!(
                    "Warning: could not move the stored master password of vault '{}' to its new name ({}). \
                     You will be asked for the password at the next unlock.",
                    new_name, e
                );
                warning = "\n(The stored master password could not be moved and will be re-requested at the next unlock.)".to_string();
            }
        }
        Ok(format!(
            "Vault '{}' renamed to '{}'{}{}",
            old_name, new_name, warning, sessions
        ))
    }

    fn info(&self, name: Option<&str>) -> Result<String, Error> {
        let config = match name {
            Some(name) => {
                let vaults = vault_registry::load()?;
                vault_registry::find(&vaults, name)
                    .cloned()
                    .ok_or_else(|| vault_registry::unknown_vault_error(name, &vaults))?
            }
            None => vault_registry::current()?,
        };
        let active = vault_registry::get_active();
        let mut lines = vec![
            format!("Name:         {}", config.name),
            format!("Location:     {}", config.path),
            format!(
                "Keyfile:      {}",
                config.keyfile.as_deref().unwrap_or("none")
            ),
            match &config.hwkey {
                Some(hwkey) => match hwkey.serial {
                    Some(serial) => {
                        format!("Hardware key: slot {} (key serial {})", hwkey.slot, serial)
                    }
                    None => format!("Hardware key: slot {}", hwkey.slot),
                },
                None => "Hardware key: none".to_string(),
            },
            match &config.phone_key {
                Some(phone_key) => format!(
                    "Phone key:    {}",
                    super::approvals::describe_holder(
                        &config.name,
                        phone_key,
                        crate::approvals::load_peers_pinned(&crate::approvals::state_dir())
                    )
                ),
                None => "Phone key:    none".to_string(),
            },
            format!("KDF:          {}", kdf::describe_file(&config.path)),
            format!("State:        {}", lock_state(&config.name)),
            format!(
                "Active vault: {}",
                if active.as_deref() == Some(config.name.as_str()) {
                    "yes"
                } else {
                    "no"
                }
            ),
        ];
        if let Some(line) = vault_id_line(&config) {
            // Under the phone key it belongs to.
            lines.insert(5, line);
        }
        Ok(lines.join("\n"))
    }
}

/// The id the phone keeps the vault's key under, for `vault info`: what
/// `--vault-id` takes on a computer where the file is at another path
/// (passlane#236). It is no secret; every request to the phone carries
/// it. None without a phone-held key, and for an entry from before the
/// id was recorded.
fn vault_id_line(config: &VaultConfig) -> Option<String> {
    let id = config.phone_key.as_ref()?.vault_uid.as_deref()?;
    Some(format!("Vault id:     {id}"))
}

fn vault_names(vaults: &[VaultConfig]) -> String {
    vaults
        .iter()
        .map(|v| v.name.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

fn yes_no(flag: bool) -> String {
    if flag { "yes" } else { "no" }.to_string()
}

fn lock_state(name: &str) -> String {
    match keychain::has_master_password(name) {
        Ok(true) => "unlocked".to_string(),
        Ok(false) => "locked".to_string(),
        // A keychain error is not "locked": report it instead of guessing.
        Err(e) => {
            eprintln!(
                "Warning: could not read the keychain state of vault '{}': {}",
                name, e
            );
            "unknown".to_string()
        }
    }
}

/// Interactively add a vault: create a new one or add an existing file.
/// Shared by 'passlane init' (first vault) and 'passlane vault add'.
/// Returns the closing summary, the command's result on stdout.
/// `phone_label` is the name for a phone paired on the way, `vault_id`
/// the `--vault-id` of an existing vault (see [`run_setup`]).
pub fn setup_vault(
    name_arg: Option<String>,
    phone_label: Option<String>,
    vault_id: Option<&str>,
) -> Result<String, Error> {
    let summary = run_setup(name_arg, vault_id, &TerminalSetup { phone_label })?;
    newline();
    Ok(closing_summary(&summary, style::enabled(Stream::Stdout)))
}

/// A phone a vault setup can ask: its name, the id its key is held
/// under, and the transport its answers arrive through.
pub(crate) struct SetupPhone {
    pub label: String,
    pub holder_kid: String,
    pub source: Arc<dyn crate::phone_key::ResponseSource>,
}

/// Everything a vault setup needs from outside itself: the prompts, the
/// second-factor devices, the registry and the keychain. The terminal
/// implementation is [`TerminalSetup`]; the tests script one, which is
/// how the step order and the re-asked factor question are checked.
pub(crate) trait SetupEnv {
    /// A section heading: `Vault`, `Protection`, `Finish`.
    fn section(&self, title: &str);
    /// A line for the person at the terminal that is not a prompt.
    fn note(&self, line: &str);

    fn ask_name(&self) -> String;
    /// `true` for an existing vault file, `false` to create one.
    fn ask_open_existing(&self) -> bool;
    fn ask_new_location(&self, default_path: &str, vault_name: &str) -> String;
    fn ask_existing_location(&self) -> String;
    /// The master password of a vault being created (asked twice).
    fn ask_new_master_password(&self) -> String;
    /// The master password of an existing vault.
    fn ask_master_password(&self) -> String;
    fn ask_keyfile(&self) -> Option<String>;
    fn ask_new_second_factor(&self) -> SecondFactor;
    fn ask_existing_second_factor(&self) -> SecondFactor;
    fn ask_make_active(&self, vault_name: &str) -> bool;
    /// `unlock_command` is the command that stores the password later.
    fn ask_store_password(&self, unlock_command: &str) -> bool;
    /// Whether this system has a keychain that keeps the password. Without
    /// one the question is not asked and the summary says so.
    fn keychain_available(&self) -> bool {
        true
    }

    /// The phone that will hold a new vault's key, paired now if none
    /// is. An error means the phone cannot be used.
    fn phone_for_new_vault(&self, vault_name: &str) -> Result<SetupPhone, Error>;
    /// The paired phone that holds the key of the existing vault.
    fn phone_of_existing_vault(&self) -> Result<SetupPhone, Error>;
    /// The connected hardware key and the slot to use.
    fn hardware_key(&self, vault: &str) -> Result<(ChallengeFactor, HwKeyConfig), Error>;

    /// The directory of the vault registry (`~/.passlane`).
    fn registry_dir(&self) -> std::path::PathBuf;
    fn store_master_password(&self, vault_name: &str, password: &str) -> Result<(), Error>;
}

/// The setup at a terminal: inquire prompts on stderr, the real devices,
/// `~/.passlane` and the OS keychain.
struct TerminalSetup {
    /// `--label`: the name for a phone paired by this command.
    phone_label: Option<String>,
}

impl SetupEnv for TerminalSetup {
    fn section(&self, title: &str) {
        eprintln!("\n{}", style::heading(Stream::Stderr, title));
    }

    fn note(&self, line: &str) {
        eprintln!("{line}");
    }

    fn ask_name(&self) -> String {
        ask_vault_name()
    }

    fn ask_open_existing(&self) -> bool {
        ask_open_existing_vault()
    }

    fn ask_new_location(&self, default_path: &str, vault_name: &str) -> String {
        ask_vault_path(default_path, vault_name)
    }

    fn ask_existing_location(&self) -> String {
        ask_existing_path()
    }

    fn ask_new_master_password(&self) -> String {
        ask_new_vault_master_password()
    }

    fn ask_master_password(&self) -> String {
        ask_vault_master_password()
    }

    fn ask_keyfile(&self) -> Option<String> {
        ask_keyfile_path(None).filter(|k| !k.is_empty())
    }

    fn ask_new_second_factor(&self) -> SecondFactor {
        ask_second_factor()
    }

    fn ask_existing_second_factor(&self) -> SecondFactor {
        ask_existing_vault_second_factor()
    }

    fn ask_make_active(&self, vault_name: &str) -> bool {
        ask_make_vault_active(vault_name)
    }

    fn ask_store_password(&self, unlock_command: &str) -> bool {
        ask_store_master_password(unlock_command)
    }

    fn keychain_available(&self) -> bool {
        keychain::is_available()
    }

    fn phone_for_new_vault(&self, _vault_name: &str) -> Result<SetupPhone, Error> {
        let holder = crate::actions::hwkey::choose_holder(None, None, self.phone_label.as_deref())?;
        // Naming the phone is all that is said here (design section 6):
        // what happens on it is said once, by the approval block.
        let holder_kid = holder_kid(&holder)?;
        Ok(SetupPhone {
            label: holder.label.clone(),
            holder_kid,
            source: link_transport(holder),
        })
    }

    fn phone_of_existing_vault(&self) -> Result<SetupPhone, Error> {
        let peers = crate::approvals::load_peers_pinned(&crate::approvals::state_dir())
            .map_err(|e| Error::new(&e))?;
        let holder = crate::actions::hwkey::choose_registered_holder(peers)?;
        let holder_kid = holder_kid(&holder)?;
        Ok(SetupPhone {
            label: holder.label.clone(),
            holder_kid,
            source: link_transport(holder),
        })
    }

    fn hardware_key(&self, vault: &str) -> Result<(ChallengeFactor, HwKeyConfig), Error> {
        crate::hwkey::resolve_new_key(vault, None, None)
    }

    fn registry_dir(&self) -> std::path::PathBuf {
        crate::store::dir_path()
    }

    fn store_master_password(&self, vault_name: &str, password: &str) -> Result<(), Error> {
        keychain::save_master_password(vault_name, password)
    }
}

fn holder_kid(holder: &passlane_approval::keys::PeerPin) -> Result<String, Error> {
    holder
        .enc_kid()
        .map_err(|e| Error::new(&format!("the pinned approver's key is unusable: {e}")))
}

/// What a vault opens with besides its master password and keyfile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Protection {
    None,
    /// The Passlane app on the paired phone `label` holds the key.
    Phone {
        label: String,
    },
    HardwareKey {
        slot: u8,
    },
}

/// What a finished setup did: the facts the closing summary states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SetupSummary {
    pub name: String,
    pub path: String,
    pub keyfile: bool,
    pub protection: Protection,
    pub active: bool,
    pub password_stored: bool,
    /// This system has no keychain: the question was not asked.
    pub no_keychain: bool,
    /// The phone was chosen for a new vault but could not be used, and the
    /// vault was created without it: the summary says how to add it later.
    pub phone_can_be_added_later: bool,
}

/// The setup flow, in the order of the design (section 5), the same for a
/// new and an existing vault:
///
/// - **Vault**: name, new or existing, location.
/// - **Protection**: master password, keyfile, second factor.
/// - **Finish**: active vault, keychain.
///
/// A new vault's file is written, opening with the master password (and
/// keyfile) only, before the second factor is asked about, so no phone or
/// hardware key is involved until the file exists. A chosen factor that
/// cannot be used — pairing cancelled, no phone paired, no hardware key
/// connected — puts the factor question again and keeps every answer
/// given so far; a new vault can then still be finished with `None`.
///
/// The same holds for a phone that was asked to create the key and did
/// not: an approval refused, expired or cancelled leaves the file as it
/// was written, which is checked by opening it, and the question is put
/// again. A failure that leaves the file in any other state — replaced
/// meanwhile, or re-keyed with a rollback that failed — ends the command
/// with an error that says so, and the vault's entry is taken out of the
/// registry again: the file is no longer the vault that was added (see
/// [`enroll_created_vault`]).
///
/// **A vault file is not left without its registry entry.** The new
/// vault is added to the registry, password-only, the moment its file
/// is written — the two writes follow each other with no question, no
/// device and no network between them, which leaves only a process
/// killed in that instant to separate them — and a factor added
/// afterwards is recorded on that entry. So
/// whatever ends the command at the factor step — Ctrl+C or Esc at the
/// question or a prompt behind it, an error, a closed terminal — the
/// vault is there, complete, opening with the master password and
/// keyfile. Nothing is ever deleted: that the path still holds what this
/// run wrote cannot be proven race-free. A cancel says under
/// "Cancelled." that the vault is added without a second factor, and
/// how to add one or take the vault out again. Before the file is
/// written a cancel leaves nothing behind.
///
/// `vault_id` is the id the phone keeps the key under (passlane#236).
/// Only an existing vault with a phone-held key has one, so giving it
/// answers both questions, new or existing and which second factor, and
/// a phone that cannot be asked ends the command.
pub(crate) fn run_setup(
    name_arg: Option<String>,
    vault_id: Option<&str>,
    env: &dyn SetupEnv,
) -> Result<SetupSummary, Error> {
    let dir = env.registry_dir();
    let existing = vault_registry::load_from(&dir)?;
    let name_taken = |name: &str| {
        format!(
            "A vault named '{}' already exists. Configured vaults: {}",
            name,
            vault_names(&existing)
        )
    };
    // A name given on the command line is checked before anything is
    // shown: a wrong one is an error, not a question.
    if let Some(name) = &name_arg {
        vault_registry::validate_name(name)?;
        if vault_registry::find(&existing, name).is_some() {
            return Err(Error::new(&name_taken(name)));
        }
    }

    env.section("Vault");
    let name = match name_arg {
        Some(name) => name,
        None => loop {
            let name = env.ask_name();
            if let Err(e) = vault_registry::validate_name(&name) {
                env.note(&e.message);
                continue;
            }
            if vault_registry::find(&existing, &name).is_some() {
                env.note(&name_taken(&name));
                continue;
            }
            break name;
        },
    };
    let open_existing = vault_id.is_some() || env.ask_open_existing();
    let path = if open_existing {
        env.ask_existing_location()
    } else {
        let default_path = dir
            .join(format!("{}.kdbx", name))
            .to_string_lossy()
            .to_string();
        env.ask_new_location(&default_path, &name)
    };

    env.section("Protection");
    let password;
    let keyfile;
    let mut protection = Protection::None;
    let mut hwkey_config = None;
    let mut phone_key = None;
    let mut phone_can_be_added_later = false;

    if open_existing {
        password = env.ask_master_password();
        keyfile = env.ask_keyfile();
        // The vault may already be protected by a second factor (added on
        // another machine): the factor is recorded and all unlock factors
        // are verified together — opening without the factor would fail
        // with a misleading wrong-password error.
        loop {
            let factor = match vault_id {
                Some(_) => SecondFactor::Phone,
                None => env.ask_existing_second_factor(),
            };
            match factor {
                SecondFactor::None => {
                    KeepassVault::open_with_challenge_factor(
                        &password,
                        &path,
                        keyfile.clone(),
                        None,
                    )?;
                }
                SecondFactor::HardwareKey => {
                    let (factor, config) = match env.hardware_key(&name) {
                        Ok(key) => key,
                        Err(e) => {
                            env.note(&e.message);
                            env.note(EXISTING_FACTOR_AGAIN);
                            continue;
                        }
                    };
                    KeepassVault::open_with_challenge_factor(
                        &password,
                        &path,
                        keyfile.clone(),
                        Some(&factor),
                    )?;
                    protection = Protection::HardwareKey { slot: config.slot };
                    hwkey_config = Some(config);
                }
                // The phone is asked for the approval the vault's own
                // challenge needs, and only a vault that opens with the
                // password and that approval is added with the factor —
                // so later unlocks ask the phone instead of failing with
                // a wrong-password error.
                SecondFactor::Phone => {
                    let phone = match env.phone_of_existing_vault() {
                        Ok(phone) => phone,
                        Err(e) if vault_id.is_some() => return Err(e),
                        Err(e) => {
                            env.note(&e.message);
                            env.note(EXISTING_FACTOR_AGAIN);
                            continue;
                        }
                    };
                    phone_key = Some(register_phone_protected_vault(
                        &name,
                        &path,
                        keyfile.as_deref(),
                        &password,
                        &phone.holder_kid,
                        vault_id,
                        phone.source,
                    )?);
                    protection = Protection::Phone { label: phone.label };
                }
            }
            break;
        }
        env.note("The vault opens.");
    } else {
        password = env.ask_new_master_password();
        keyfile = env.ask_keyfile();
        let plain = VaultConfig {
            name: name.clone(),
            path: path.clone(),
            keyfile: keyfile.clone(),
            hwkey: None,
            phone_key: None,
        };
        // The file is written before any factor is involved: the answers
        // so far are on disk, and whichever factor is chosen next is added
        // to a vault that exists.
        let mut vault = KeepassVault::new(&path, &password, keyfile.as_deref(), None)?;
        // What identifies the file this run wrote: its KDF seed, which
        // every save replaces. Before a factor is added the file at the
        // path must still carry it — the question below can stay open for
        // minutes, and a sync client may put another vault there.
        let written = crate::phone_key::kdf_seed::read_kdf_seed(&path)?;
        // And it is added to the registry at once, as the password-only
        // vault it is: from here on the file is never without its entry,
        // whatever ends the command — a cancel, an error, a closed
        // terminal. A factor added below is recorded on this entry.
        if let Err(e) = vault_registry::add_vault_to(&dir, plain.clone()) {
            return Err(Error::new(&format!(
                "{} The vault file at {} was written but could not be added as vault '{}'. Once \
                 the cause is fixed, add it with 'passlane vault add {}' (choose 'Existing'), or \
                 delete the file.",
                e.message, path, name, name
            )));
        }
        // A prompt cancelled at this step (Ctrl+C, Esc) ends the command
        // with the vault added as it stands; the note under "Cancelled."
        // says so (see below, where the cancel is caught).
        let factor_step = crate::ui::cancel::catch(|| -> Result<Protection, Error> {
            loop {
                let answer = env.ask_new_second_factor();
                // The question may have stood open for minutes, and a
                // factor that could not be used brings it back: on
                // every answer, `None` included, the file must still
                // be the one this run wrote, or the entry would end
                // up naming whatever a sync client put there.
                still_the_written_file(&dir, &name, &path, &written)?;
                match answer {
                    SecondFactor::None => return Ok(Protection::None),
                    SecondFactor::HardwareKey => {
                        let (factor, config) = match env.hardware_key(&name) {
                            Ok(key) => key,
                            Err(e) => {
                                env.note(&e.message);
                                env.note(NEW_FACTOR_AGAIN);
                                continue;
                            }
                        };
                        still_the_written_file(&dir, &name, &path, &written)?;
                        // The save challenges the new factor; one that
                        // fails leaves the vault as it was, on disk and
                        // in memory.
                        if let Err(e) = vault.update_challenge_factor(Some(factor)) {
                            env.note(&e.message);
                            env.note(NEW_FACTOR_AGAIN);
                            continue;
                        }
                        // The save gave the file a new seed: what a
                        // rollback must still find there.
                        let keyed = crate::phone_key::kdf_seed::read_kdf_seed(&path);
                        if let Err(e) =
                            vault_registry::set_hwkey_to(&dir, &name, Some(config.clone()))
                        {
                            // The vault demands the key but the registry
                            // does not say so: strip the factor again, or
                            // nothing would tell passlane to use the key
                            // on open and the vault would be unreachable.
                            // Only over this run's own save, though: a
                            // file that changed since is left alone.
                            match &keyed {
                                Ok(keyed) => still_the_written_file(&dir, &name, &path, keyed)?,
                                Err(unread) => {
                                    return Err(taken_out_again(
                                        &dir,
                                        &name,
                                        &path,
                                        Error::new(&unread.message),
                                    ));
                                }
                            }
                            if let Err(rollback) = vault.update_challenge_factor(None) {
                                return Err(factor_not_recorded(&name, &path, &e, &rollback));
                            }
                            return Err(e);
                        }
                        return Ok(Protection::HardwareKey { slot: config.slot });
                    }
                    // The phone creates the key in one approval (the
                    // recovery sheet and its scan-back gate the answer,
                    // and the answer re-keys the vault); this machine
                    // never sees the secret, and the factor is recorded
                    // only once the vault opens with the phone's answer.
                    SecondFactor::Phone => {
                        let phone = match env.phone_for_new_vault(&name) {
                            Ok(phone) => phone,
                            Err(e) => {
                                env.note(&e.message);
                                env.note(NEW_FACTOR_AGAIN);
                                phone_can_be_added_later = true;
                                continue;
                            }
                        };
                        still_the_written_file(&dir, &name, &path, &written)?;
                        let outcome = enroll_created_vault(
                            &plain,
                            &password,
                            &mut vault,
                            &written,
                            phone.holder_kid,
                            phone.source,
                            &|entry| vault_registry::set_phone_key_to(&dir, &name, entry),
                        );
                        match outcome {
                            Ok(Enrollment::Done(_)) => {
                                return Ok(Protection::Phone { label: phone.label });
                            }
                            // Refused, expired, cancelled: the file is
                            // as it was written, so the question can be
                            // put again.
                            Ok(Enrollment::Unchanged(e)) => {
                                env.note(&e.message);
                                env.note(NEW_FACTOR_AGAIN);
                                phone_can_be_added_later = true;
                                continue;
                            }
                            // The file no longer carries the seed this
                            // run wrote — replaced, or re-keyed and
                            // rolled back, which cannot be told apart
                            // for certain — so it is not kept as the
                            // vault that was added.
                            Err(e) => return Err(taken_out_again(&dir, &name, &path, e)),
                        }
                    }
                }
            }
        });
        protection = match factor_step {
            Ok(outcome) => outcome?,
            // Cancelled. The prompt may have stood open for minutes, so
            // the note is true only if the file is still the one this run
            // wrote; one that changed meanwhile is not kept as the vault
            // that was added, and the note says that instead.
            Err(stop) => {
                let note = match still_the_written_file(&dir, &name, &path, &written) {
                    Ok(()) => added_without_factor_note(&name, &path),
                    Err(changed) => changed.message,
                };
                crate::ui::cancel::stop(crate::ui::cancel::Stop::Noted(Box::new(stop), note))
            }
        };
    }
    // Only a vault that ended without a second factor has a phone to add.
    phone_can_be_added_later &= protection == Protection::None;

    if open_existing {
        vault_registry::add_vault_to(
            &dir,
            VaultConfig {
                name: name.clone(),
                path: path.clone(),
                keyfile: keyfile.clone(),
                hwkey: hwkey_config.clone(),
                phone_key: phone_key.clone(),
            },
        )?;
    }

    env.section("Finish");
    // The vault exists and is registered from here on: a cancel at the
    // closing questions says so ("Cancelled." alone would read as nothing
    // having been added).
    let no_keychain = !env.keychain_available();
    let (active, password_stored) =
        crate::ui::cancel::noting(&added_before_cancel_note(&name, &protection), || {
            let active = env.ask_make_active(&name);
            if active {
                vault_registry::set_active_to(&dir, &name)?;
            }
            // Without a keychain there is nothing to ask: the summary
            // says once that the password is not stored.
            let password_stored =
                !no_keychain && env.ask_store_password(&command_for(&name, active, "unlock"));
            if password_stored {
                env.store_master_password(&name, &password)?;
            }
            Ok::<(bool, bool), Error>((active, password_stored))
        })?;
    Ok(SetupSummary {
        name,
        path,
        keyfile: keyfile.is_some(),
        protection,
        active,
        password_stored,
        no_keychain,
        phone_can_be_added_later,
    })
}

/// Take a just-added vault out of the registry again, because the file
/// at its path is no longer the vault that was added. Returns `reason`,
/// extended when the removal itself fails.
///
/// Only the entry this run added is removed: one of that name that
/// points at `path`. An entry of the name with another path was put
/// there by another passlane process meanwhile and is not ours to take
/// out; neither is there anything to do when the name is gone.
fn taken_out_again(registry: &std::path::Path, name: &str, path: &str, reason: Error) -> Error {
    let ours = vault_registry::load_from(registry)
        .map(|vaults| vaults.iter().any(|v| v.name == name && v.path == path));
    let removal = match ours {
        Ok(false) => return reason,
        Ok(true) => vault_registry::remove_vault_from(registry, name).map(|_| ()),
        Err(unread) => Err(unread),
    };
    match removal {
        Ok(()) => reason,
        Err(removal) => Error::new(&format!(
            "{} Vault '{}' could not be taken out of the registry either ({}): remove it with \
             'passlane vault remove {}'.",
            reason.message, name, removal.message, name
        )),
    }
}

/// Check, before a factor is added to the new vault, that the file at
/// `path` is still the one this run wrote: it carries the KDF seed read
/// after the creation. A file that does not was put there by something
/// else (a sync client) while the question was open. Adding a factor
/// would save this run's copy over it, so the setup ends instead: the
/// file is left untouched and the vault's entry is taken out again.
fn still_the_written_file(
    registry: &std::path::Path,
    name: &str,
    path: &str,
    written: &[u8; 32],
) -> Result<(), Error> {
    let unchanged = crate::phone_key::kdf_seed::read_kdf_seed(path)
        .map(|seed| &seed == written)
        .unwrap_or(false);
    if unchanged {
        return Ok(());
    }
    Err(taken_out_again(
        registry,
        name,
        path,
        Error::new(&format!(
            "The file at {path} changed after this command wrote it (a sync client may have \
             replaced it), so no second factor was added and the file was left untouched. It is \
             not added as vault '{name}': if it is a vault of yours, add it with 'passlane vault \
             add {name}' (choose 'Existing')."
        )),
    ))
}

/// The error for the one state a setup cannot put right itself: the new
/// vault's file demands the hardware key, the registry could not record
/// that, and stripping the factor again failed too. It says what stands
/// where and the way out, since passlane would otherwise open the vault
/// without the key and report a wrong password.
fn factor_not_recorded(name: &str, path: &str, registry: &Error, rollback: &Error) -> Error {
    Error::new(&format!(
        "{} The vault file at {path} now needs the hardware key, but that could not be recorded \
         for vault '{name}', and removing the key from the file again failed too ({}). Until \
         this is fixed, opening '{name}' fails as if the password were wrong. To fix it: \
         'passlane vault remove {name}', then 'passlane vault add {name}', choose 'Existing' and \
         'Hardware key'.",
        registry.message, rollback.message
    ))
}

/// What a cancel at the second-factor step of a new vault adds to
/// "Cancelled.": the vault was already written, so it is added, without
/// a second factor.
fn added_without_factor_note(name: &str, path: &str) -> String {
    format!(
        "Vault '{name}' is already added, without a second factor: its file was written before \
         the question, so it is kept and opens with the master password. 'passlane --vault \
         {name} hwkey add --phone' adds your phone. 'passlane vault remove {name}' takes the \
         vault out of passlane again; the file at {path} is yours to delete."
    )
}

/// Said when the chosen factor of a new vault cannot be used, before the
/// question is put again: the reason is the line above it.
const NEW_FACTOR_AGAIN: &str = "That second factor cannot be used now. Choose again: 'None' \
                                creates the vault without one, and one can be added later.";

/// The same for an existing vault, whose factor is a fact, not a choice.
const EXISTING_FACTOR_AGAIN: &str = "That second factor cannot be used now. Choose again.";

/// `passlane <command>` for the vault `name`: the plain command when the
/// vault is the active one, and with `--vault` when it is not.
pub(crate) fn command_for(name: &str, active: bool, command: &str) -> String {
    if active {
        format!("passlane {command}")
    } else {
        format!("passlane --vault {name} {command}")
    }
}

/// `items` as a phrase: `a`, `a and b`, `a, b and c`.
fn joined_with_and(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} and {}", init.join(", "), last),
    }
}

/// The block a setup ends with — the command's result on stdout. Its
/// first line keeps the words `Vault '<name>' added.`; the rows state
/// where the vault is, what it opens with, and what the two closing
/// questions were answered with, each with the command that changes it.
/// A vault with a second factor ends with the one warning that matters:
/// what to keep for the day the factor is lost.
pub(crate) fn closing_summary(summary: &SetupSummary, styled: bool) -> String {
    let name = &summary.name;
    let mut opens_with = vec!["master password".to_string()];
    if summary.keyfile {
        opens_with.push("keyfile".to_string());
    }
    match &summary.protection {
        Protection::None => {}
        Protection::Phone { label } => opens_with.push(
            crate::actions::hwkey::Holder {
                label: label.clone(),
            }
            .phrase(),
        ),
        Protection::HardwareKey { slot } => {
            opens_with.push(format!("your hardware key (slot {slot})"))
        }
    }
    let rows = [
        ("Location", summary.path.clone()),
        ("Opens with", joined_with_and(&opens_with)),
        (
            "Active vault",
            if summary.active {
                "yes".to_string()
            } else {
                format!("no — use --vault {name}, or 'passlane vault use {name}'")
            },
        ),
        (
            "Keychain",
            if summary.password_stored {
                "master password stored".to_string()
            } else if summary.no_keychain {
                keychain::NO_KEYCHAIN.to_string()
            } else {
                format!(
                    "master password not stored — '{}' stores it",
                    command_for(name, summary.active, "unlock")
                )
            },
        ),
    ];

    let mut lines = vec![
        style::paint(Role::Success, &format!("Vault '{name}' added."), styled),
        String::new(),
    ];
    lines.extend(
        rows.iter()
            .map(|(label, value)| format!("  {label:<14} {value}")),
    );
    // The recovery command names the vault unless it is the active one:
    // 'hwkey remove' works on the vault the command targets, and a plain
    // command would reach another vault.
    let warning = recovery_warning(name, summary.active, &summary.protection);
    if let Some(warning) = warning {
        lines.push(String::new());
        lines.push(style::paint(Role::Warning, &warning, styled));
    }
    // The enrollment's advice (design section 6), in the same block as
    // the warning: the closing statement of 'hwkey add --phone', said
    // here once.
    if let Protection::Phone { .. } = &summary.protection {
        lines.push(style::paint(
            Role::Dim,
            crate::actions::hwkey::time_limit_tip(),
            styled,
        ));
    }
    if summary.phone_can_be_added_later {
        lines.push(String::new());
        lines.push(format!(
            "The vault has no second factor. To add your phone later: '{}'.",
            command_for(name, summary.active, "hwkey add --phone")
        ));
    }
    lines.join("\n")
}

/// The warning a vault with a second factor ends its setup with: what
/// to keep offline, and the command that uses it. `None` for a vault
/// without a second factor.
fn recovery_warning(name: &str, active: bool, protection: &Protection) -> Option<String> {
    let recover = command_for(name, active, "hwkey remove --secret");
    match protection {
        Protection::None => None,
        Protection::Phone { .. } => Some(crate::actions::hwkey::recovery_sheet_warning(&recover)),
        Protection::HardwareKey { .. } => Some(format!(
            "Keep a copy of the slot's secret offline. Without your hardware key it is the only \
             way into\n  this vault ('{recover}')."
        )),
    }
}

/// What a cancel at the closing questions of a setup adds to
/// "Cancelled.": the vault is complete, only the questions were skipped.
/// For a vault with a second factor it carries the recovery warning too:
/// the closing summary that would have shown it is not reached.
fn added_before_cancel_note(name: &str, protection: &Protection) -> String {
    let mut note = format!(
        "Vault '{name}' is already added; only the remaining setup questions were skipped. \
         'passlane vault use {name}' makes it the active vault, 'passlane --vault {name} unlock' \
         stores its master password in the keychain."
    );
    // The command names the vault: whether it became the active one
    // depends on where the cancel fell, and '--vault' is right either way.
    if let Some(warning) = recovery_warning(name, false, protection) {
        note.push(' ');
        note.push_str(&warning.replace("\n  ", " "));
    }
    note
}

/// The link transport for a vault's holder — the one piece both setup
/// paths that talk to a phone need. Cached answers are not served: a
/// setup's verification must be a fresh approval from the holder it is
/// about to record (a cached answer came from whichever holder answered
/// an earlier command), while answers the setup's own approvals produce
/// are still deposited, for the commands that follow.
pub(crate) fn link_transport(
    holder: passlane_approval::keys::PeerPin,
) -> Arc<dyn crate::phone_key::ResponseSource> {
    Arc::new(crate::phone_key::transport::LinkTransport::new(
        &crate::approvals::state_dir(),
        holder,
        crate::agent::requester(),
        Arc::new(crate::phone_key::transport::FreshAnswerStore::new(
            Arc::new(crate::session_agent::AgentAnswerStore),
        )),
    ))
}

/// How giving a new vault its phone-held key ended, when it did not end
/// in an error.
pub(crate) enum Enrollment {
    /// The vault now needs the phone, and the registry entry is written.
    Done(#[cfg_attr(not(test), allow(dead_code))] PhoneKeyConfig),
    /// The key was not created — the approval was refused, expired or
    /// cancelled — and the file is the very file this run wrote: it
    /// carries the same KDF seed, so nothing has written it since. No factor was recorded. The error is the reason.
    Unchanged(Error),
}

/// Give a vault this run has just created its phone-held key
/// (passlane#85): `vault` is the new file, written password-only, and
/// the holder creates its key in the one approval of the ceremony (gated
/// on the recovery sheet and its scan-back) — that approval's answer is
/// the challenge response of the re-key write itself, so nothing else
/// is asked (passlane#89) — this machine never sees the secret — and
/// the registry entry, `record`, is written with the factor only once
/// the vault opens with the holder's answer. The caller has already
/// paired (or resolved) the holder and its `holder_kid`; `source` is
/// the transport its answers arrive through.
///
/// The file is on disk before the phone is asked for anything: the
/// re-key writes over the vault this command holds open, and the one
/// approval that protects it is minted inside that write.
///
/// A registry write that fails rolls the re-key back, and a ceremony
/// that is refused or expires registers nothing. After any failure the
/// file is looked at to learn where it stands:
///
/// - It carries `written`, the KDF seed read when this run created the
///   file: nothing has written it. That is [`Enrollment::Unchanged`],
///   and `vault` is replaced by the freshly opened file, so the caller
///   can go on with it (ask for another factor, or keep it as it is). A
///   password that opens the file is not taken as proof of this:
///   another vault with the same password, put there by a sync client,
///   would open too, and a second attempt would re-key it.
/// - Anything else is the error: the file changed while the approval
///   was pending, or the re-key was rolled back after a failed registry
///   write, or could not be rolled back. A rolled-back file is ours, but
///   it cannot be told for certain from a replacement that landed in
///   between, so it is treated the same. The file is left in place,
///   never deleted, and the error says what stands where.
pub(crate) fn enroll_created_vault(
    config: &VaultConfig,
    password: &str,
    vault: &mut KeepassVault,
    written: &[u8; 32],
    holder_kid: String,
    source: Arc<dyn crate::phone_key::ResponseSource>,
    record: &dyn Fn(Option<PhoneKeyConfig>) -> Result<(), Error>,
) -> Result<Enrollment, Error> {
    let failure = match crate::actions::hwkey::enroll_and_record(
        config, password, vault, holder_kid, source, record,
    ) {
        Ok(enrolled) => return Ok(Enrollment::Done(enrolled)),
        Err(e) => e,
    };
    let same_file = crate::phone_key::kdf_seed::read_kdf_seed(&config.path)
        .map(|seed| &seed == written)
        .unwrap_or(false);
    match KeepassVault::open(password, &config.path, config.keyfile.clone(), None) {
        Ok(as_written) if same_file => {
            *vault = as_written;
            Ok(Enrollment::Unchanged(failure))
        }
        Ok(_) => Err(Error::new(&format!(
            "{} Nothing was registered, so the vault is not set up. The file at {} was left in \
             place: it is not the file this command wrote any more (it was written again while \
             the key was being created, by the key creation that was undone or by something \
             else), so it is not added as a vault, and it was not removed. \
             If it is a vault of yours, add it with 'passlane vault add' (choose 'Existing').",
            failure.message, config.path,
        ))),
        Err(_) => Err(Error::new(&format!(
            "{} Nothing was registered, so the vault is not set up. The file at {} was left in \
             place: it does not open with the master password alone any more (the message above \
             says whether the file changed or the enrollment re-keyed it), so it is not added \
             as a vault, and it was not removed.",
            failure.message, config.path,
        ))),
    }
}

/// The registry entry for a phone-held key that was enrolled on another
/// computer: the holder-side id that computer shows, when it was given
/// (passlane#236), else the same id that enrollment derived, from the
/// holder and the vault's path.
pub(crate) fn existing_phone_key(
    holder_kid: &str,
    path: &str,
    vault_id: Option<&str>,
) -> PhoneKeyConfig {
    PhoneKeyConfig {
        holder_kid: holder_kid.to_string(),
        // Canonical inside the derivation, so equivalent spellings of
        // the same location — `./vault.kdbx`, a symlinked directory —
        // derive the same id the enrollment did: the id hashes the
        // path's canonical bytes, and the holder keyed its secret under
        // the enrollment's form.
        vault_uid: Some(vault_id.map_or_else(
            || PhoneKeyConfig::assigned_vault_uid(holder_kid, path),
            str::to_string,
        )),
        // The re-key happened elsewhere, on the machine that enrolled
        // the holder; what this machine knows is when the factor was
        // registered here, and that is the date 'vault info' shows.
        enrolled_at: crate::approvals::now_secs(),
    }
}

/// Register a vault that is already phone-protected — enrolled, on
/// another machine (passlane#85): the phone twin of the hardware-key
/// question's verify step. The vault's holder-side identity is
/// `vault_id` when given, else derived from `holder_kid` and the vault's
/// path, so the holder — `source`'s other end, the phone the key was
/// created on — recognizes the vault and answers the approval its own challenge needs. Only a
/// vault that opens with the password and that approval returns the
/// factor to record; anything else is an error that registers nothing,
/// in place of the misleading wrong-password error a bare open would
/// give.
pub(crate) fn register_phone_protected_vault(
    name: &str,
    path: &str,
    keyfile: Option<&str>,
    password: &str,
    holder_kid: &str,
    vault_id: Option<&str>,
    source: Arc<dyn crate::phone_key::ResponseSource>,
) -> Result<PhoneKeyConfig, Error> {
    let phone_key = existing_phone_key(holder_kid, path, vault_id);
    let config = VaultConfig {
        name: name.to_string(),
        path: path.to_string(),
        keyfile: keyfile.map(str::to_string),
        hwkey: None,
        phone_key: Some(phone_key.clone()),
    };
    // The holder is asked for the vault's current challenge — the
    // approval that opens it.
    let factor = crate::phone_key::open_key(&config, source)?;
    match KeepassVault::open_with_challenge_factor(
        password,
        path,
        keyfile.map(str::to_string),
        Some(&factor),
    ) {
        Ok(_) => Ok(phone_key),
        Err(e) => Err(Error::new(&format!(
            "{}. The vault did not open with this master password and the key on your phone, so \
             it was not added, and the vault file was not changed.{}",
            e.message.trim_end_matches('.'),
            crate::actions::hwkey::key_hint_after(
                &e,
                path,
                vault_id,
                &format!("passlane vault add {name}")
            )
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_renamed_or_removed_vault_says_what_became_of_its_agent_sessions() {
        use crate::session_agent::RevokeOutcome;
        assert_eq!(ended_sessions_note("work", RevokeOutcome::AgentAbsent), "");
        assert_eq!(ended_sessions_note("work", RevokeOutcome::Revoked(0)), "");
        assert_eq!(
            ended_sessions_note("work", RevokeOutcome::Revoked(2)),
            "\nRevoked 2 agent session(s) of vault 'work'."
        );
        let failed = ended_sessions_note("work", RevokeOutcome::Failed);
        assert!(failed.starts_with("\nWARNING: agent sessions of vault 'work' may still be live"));
        assert!(failed.contains("passlane sessions revoke all"), "{failed}");
    }
    use crate::phone_key::tests::MockPhone;
    use crate::phone_key::{open_key, save_only_key};
    use passlane_approval::message::Operation;

    const SECRET: [u8; 20] = [0x9d; 20];
    const KID: &str = "0123456789abcdef";

    /// A phone that holds its key under one vault id — the sim-app's
    /// model: requests under any other id (a different derived id, from
    /// another path or holder) are refused, since it holds no key for
    /// that vault.
    struct KeyedByVault {
        vault_id: String,
        inner: Arc<MockPhone>,
    }

    impl crate::phone_key::ResponseSource for KeyedByVault {
        fn respond(
            &self,
            request: &crate::phone_key::PhoneRequest,
        ) -> Result<crate::phone_key::Answer, crate::phone_key::ResponseError> {
            if request.vault_id != self.vault_id {
                return Err(crate::phone_key::ResponseError::Denied(format!(
                    "this app holds no key for vault '{}'",
                    request.vault_id
                )));
            }
            self.inner.respond(request)
        }
    }

    /// A vault created at the config's path, password-only, and then
    /// given its phone-held key: what the setup flow does for a new
    /// vault whose second factor is the phone.
    fn create_vault_with_phone_key(
        config: &VaultConfig,
        password: &str,
        holder_kid: String,
        source: Arc<dyn crate::phone_key::ResponseSource>,
        record: &dyn Fn(Option<PhoneKeyConfig>) -> Result<(), Error>,
    ) -> Result<PhoneKeyConfig, Error> {
        let mut vault = KeepassVault::new(&config.path, password, config.keyfile.as_deref(), None)?;
        let written = crate::phone_key::kdf_seed::read_kdf_seed(&config.path)?;
        match enroll_created_vault(
            config, password, &mut vault, &written, holder_kid, source, record,
        )? {
            Enrollment::Done(enrolled) => Ok(enrolled),
            Enrollment::Unchanged(reason) => {
                Err(Error::new(&format!("unchanged: {}", reason.message)))
            }
        }
    }

    /// A config for the vault at `path`, with no second factor.
    fn plain_config(path: &std::path::Path) -> VaultConfig {
        VaultConfig {
            name: "work".to_string(),
            path: path.to_str().unwrap().to_string(),
            keyfile: None,
            hwkey: None,
            phone_key: None,
        }
    }

    #[test]
    fn creating_a_vault_enrols_the_phone_and_registers_it_together() {
        let dir = tempfile::tempdir().unwrap();
        let registry = dir.path().join("registry");
        std::fs::create_dir_all(&registry).unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();
        let config = plain_config(&path);
        let phone = Arc::new(MockPhone::new(&SECRET));

        let enrolled = create_vault_with_phone_key(
            &config,
            "master-pw",
            KID.to_string(),
            phone.clone(),
            &|entry| {
                vault_registry::add_vault_to(
                    &registry,
                    VaultConfig {
                        name: "work".to_string(),
                        path: path_str.to_string(),
                        keyfile: None,
                        hwkey: None,
                        phone_key: entry,
                    },
                )
            },
        )
        .unwrap();

        // The ceremony ran as one approval: create the key (gated on the
        // recovery sheet's scan-back), whose answer re-keyed the vault —
        // no separate save approval (passlane#89).
        assert_eq!(
            phone
                .asked()
                .iter()
                .map(|r| r.operation.clone())
                .collect::<Vec<_>>(),
            [Operation::EnrollKey]
        );
        // The registry entry and the factor landed together, under the
        // derived holder-side id.
        let vaults = vault_registry::load_from(&registry).unwrap();
        let recorded = vault_registry::find(&vaults, "work").unwrap().clone();
        assert_eq!(recorded.phone_key, Some(enrolled.clone()));
        assert_eq!(
            enrolled.vault_uid.as_deref(),
            Some(PhoneKeyConfig::assigned_vault_uid(KID, path_str).as_str())
        );
        assert!(recorded.hwkey.is_none());
        assert!(enrolled.enrolled_at > 0);

        // The vault opens only through the phone.
        assert!(KeepassVault::open("master-pw", path_str, None, None).is_err());
        let key = open_key(&recorded, phone).unwrap();
        assert!(
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, Some(&key))
                .is_ok()
        );
    }

    #[test]
    fn a_refused_ceremony_registers_nothing_and_leaves_the_file_as_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();
        let config = plain_config(&path);
        let phone = Arc::new(MockPhone::new(&SECRET));
        phone.refuse(crate::phone_key::ResponseError::Denied("not now".into()));

        let mut vault = KeepassVault::new(path_str, "master-pw", None, None).unwrap();
        let outcome = enroll_created_vault(
            &config,
            "master-pw",
            &mut vault,
            &crate::phone_key::kdf_seed::read_kdf_seed(path_str).unwrap(),
            KID.to_string(),
            phone,
            &|_| panic!("a refused ceremony records nothing"),
        )
        .unwrap();
        // Not an error that ends the setup: the file is as it was written,
        // so the caller can ask for another factor.
        let Enrollment::Unchanged(reason) = outcome else {
            panic!("a refused ceremony enrolls nothing");
        };
        assert!(
            reason.message.contains("The approval was denied: not now"),
            "{}",
            reason.message
        );
        // The file is left, never deleted, and still password-only.
        assert!(path.exists());
        assert!(
            KeepassVault::open("master-pw", path_str, None, None).is_ok(),
            "the refusal never re-keyed it: password-only, as created"
        );
        // The handle the caller keeps is usable: a factor can be added.
        let (factor, _) = stand_in_hardware_key();
        vault.update_challenge_factor(Some(factor)).unwrap();
    }

    #[test]
    fn a_registry_write_failure_rolls_the_re_key_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();
        let config = plain_config(&path);
        let phone = Arc::new(MockPhone::new(&SECRET));

        let err =
            create_vault_with_phone_key(&config, "master-pw", KID.to_string(), phone, &|_| {
                Err(Error::new("registry is read-only"))
            })
            .unwrap_err();
        assert!(
            err.message.contains("registry is read-only"),
            "{}",
            err.message
        );
        // The re-key was rolled back: password-only again, but written
        // since this run created it, so it is reported like any file that
        // is no longer the one written — and it stands.
        assert!(
            err.message
                .contains("not the file this command wrote any more"),
            "{}",
            err.message
        );
        assert!(path.exists(), "the rolled-back vault file is not deleted");
        assert!(KeepassVault::open("master-pw", path_str, None, None).is_ok());
    }

    /// A vault at `path`, re-keyed by a phone that keys its secret under
    /// `vault_id` — as another machine's enrollment left it.
    fn phone_enrolled_vault(path: &str, vault_id: &str, phone: &Arc<MockPhone>) {
        let mut vault = KeepassVault::new(path, "master-pw", None, None).unwrap();
        vault
            .update_challenge_factor(Some(save_only_key(vault_id, "work", phone.clone())))
            .unwrap();
    }

    #[test]
    fn a_phone_protected_vault_registers_through_its_holder_approval() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();
        let phone = Arc::new(MockPhone::new(&SECRET));
        // Enrolled elsewhere: the holder keys its secret under the id
        // derived from the holder and the vault's path — which this
        // machine derives identically for the same file location (the
        // file must exist for its canonical path; the mock phone keys
        // its secret under whatever id it was handed at enrollment).
        phone_enrolled_vault(path_str, "enrolled-elsewhere", &phone);
        let uid = PhoneKeyConfig::assigned_vault_uid(KID, path_str);
        assert!(KeepassVault::open("master-pw", path_str, None, None).is_err());

        let mark = phone.mark();
        let holder = Arc::new(KeyedByVault {
            vault_id: uid.clone(),
            inner: phone.clone(),
        });
        let registered =
            register_phone_protected_vault("work", path_str, None, "master-pw", KID, None, holder)
                .unwrap();

        assert_eq!(registered.holder_kid, KID);
        assert_eq!(registered.vault_uid.as_deref(), Some(uid.as_str()));
        assert!(registered.enrolled_at > 0);
        assert_eq!(
            phone
                .asked_since(mark)
                .iter()
                .map(|r| r.operation.clone())
                .collect::<Vec<_>>(),
            [Operation::Unlock],
            "one approval: the unlock that verified the vault"
        );

        // The recorded factor is the one the unlock chain then uses: the
        // vault opens through the approval flow, not a wrong-password
        // error.
        let config = VaultConfig {
            name: "work".to_string(),
            path: path_str.to_string(),
            keyfile: None,
            hwkey: None,
            phone_key: Some(registered),
        };
        let key = open_key(&config, phone).unwrap();
        assert!(
            KeepassVault::open_with_challenge_factor("master-pw", &config.path, None, Some(&key))
                .is_ok()
        );
    }

    #[test]
    fn a_vault_enrolled_under_another_path_is_not_registered() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();
        let phone = Arc::new(MockPhone::new(&SECRET));
        // Enrolled on another machine, under that machine's path-derived
        // id — the vault file here sits at a different location.
        let elsewhere = PhoneKeyConfig::assigned_vault_uid(KID, "/elsewhere/vault.kdbx");
        phone_enrolled_vault(path_str, &elsewhere, &phone);
        let holder = Arc::new(KeyedByVault {
            vault_id: elsewhere,
            inner: phone.clone(),
        });

        let err =
            register_phone_protected_vault("work", path_str, None, "master-pw", KID, None, holder)
                .unwrap_err();
        // An honest refusal — the holder does not know this vault under
        // the id derived here — instead of a wrong-password error.
        assert!(
            err.message.contains("this app holds no key for vault"),
            "{}",
            err.message
        );
        assert!(err.message.contains("did not open"), "{}", err.message);
        assert!(
            err.message
                .contains("it was not added, and the vault file was not changed"),
            "{}",
            err.message
        );
        assert!(
            err.message
                .contains("Your phone finds the key by an id made from the path"),
            "{}",
            err.message
        );
    }

    #[test]
    fn a_phone_with_the_wrong_key_cannot_register_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();
        let phone = Arc::new(MockPhone::new(&SECRET));
        let uid = PhoneKeyConfig::assigned_vault_uid(KID, path_str);
        phone_enrolled_vault(path_str, &uid, &phone);

        // The right id, but a phone whose key is not the vault's.
        let other = Arc::new(MockPhone::new(&[0x37; 20]));
        let err =
            register_phone_protected_vault("work", path_str, None, "master-pw", KID, None, other)
                .unwrap_err();
        assert_eq!(
            err.message,
            format!(
                "Incorrect key. The vault did not open with this master password and the key on \
                 your phone, so it was not added, and the vault file was not changed. Your phone \
                 finds the key by an id made from the path of the vault file on the computer \
                 where the key was created. If the path there is not the same as here \
                 ({path_str}), run 'passlane vault info' for the vault there and give the vault \
                 id it shows: 'passlane vault add work --vault-id <ID>'."
            )
        );
        // The vault still needs the right phone.
        assert!(KeepassVault::open("master-pw", path_str, None, None).is_err());
    }

    #[test]
    fn registering_through_an_equivalent_path_spelling_finds_the_key() {
        // The holder-side id hashes the canonical path, so `./`-segments
        // (and symlinks) spelling the same location derive the same id
        // the enrollment did — otherwise the phone would not recognize a
        // vault that never moved.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();
        let phone = Arc::new(MockPhone::new(&SECRET));
        phone_enrolled_vault(path_str, "enrolled-elsewhere", &phone);
        let uid = PhoneKeyConfig::assigned_vault_uid(KID, path_str);

        let dotted = format!("{}/./vault.kdbx", dir.path().to_str().unwrap());
        let holder = Arc::new(KeyedByVault {
            vault_id: uid.clone(),
            inner: phone.clone(),
        });
        let registered =
            register_phone_protected_vault("work", &dotted, None, "master-pw", KID, None, holder)
                .unwrap();
        assert_eq!(
            registered.vault_uid.as_deref(),
            Some(uid.as_str()),
            "the spelling did not change the derived id"
        );
    }

    #[test]
    fn a_vault_created_at_a_dotted_path_registers_under_the_same_id() {
        // Creation and registration derive the one id — canonically — so
        // a vault created through a `./`-spelled path and later
        // registered through its plain form are one vault to the holder,
        // not two.
        let dir = tempfile::tempdir().unwrap();
        let plain = dir.path().join("vault.kdbx");
        let plain_str = plain.to_str().unwrap();
        let dotted = format!("{}/./vault.kdbx", dir.path().to_str().unwrap());
        let phone = Arc::new(MockPhone::new(&SECRET));

        let created = create_vault_with_phone_key(
            &plain_config(std::path::Path::new(&dotted)),
            "master-pw",
            KID.to_string(),
            phone.clone(),
            &|_| Ok(()),
        )
        .unwrap();

        // The phone holds the created key under that id; registering the
        // same file through the plain spelling asks under it and opens.
        let holder = Arc::new(KeyedByVault {
            vault_id: created.vault_uid.clone().unwrap(),
            inner: phone,
        });
        let registered =
            register_phone_protected_vault("work", plain_str, None, "master-pw", KID, None, holder)
                .unwrap();
        assert_eq!(
            registered.vault_uid, created.vault_uid,
            "creation and registration derive the same id"
        );
    }

    /// An enrollment spoken through a file symlink: the atomic save
    /// replaces the symlink with the re-keyed vault, so the identity is
    /// the spoken path — not the symlink's target, which the save left
    /// holding the pre-enrollment file.
    #[test]
    #[cfg(unix)]
    fn enrolling_through_a_file_symlink_registers_through_the_same_path() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.kdbx");
        let real_str = real.to_str().unwrap();
        let alias = dir.path().join("alias.kdbx");
        let alias_str = alias.to_str().unwrap();
        let phone = Arc::new(MockPhone::new(&SECRET));

        // An existing vault, spoken to through an alias.
        KeepassVault::new(real_str, "master-pw", None, None).unwrap();
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let config = VaultConfig {
            name: "work".to_string(),
            path: alias_str.to_string(),
            keyfile: None,
            hwkey: None,
            phone_key: None,
        };

        // `hwkey add --phone`'s flow: open through the alias, enroll.
        let mut vault = KeepassVault::open("master-pw", alias_str, None, None).unwrap();
        let enrolled = crate::actions::hwkey::enroll_and_record(
            &config,
            "master-pw",
            &mut vault,
            KID.to_string(),
            phone.clone(),
            &|_| Ok(()),
        )
        .unwrap();

        // The save replaced the symlink: the spoken path is the vault
        // now, and it needs the phone.
        assert!(
            !alias.symlink_metadata().unwrap().file_type().is_symlink(),
            "the re-keyed save replaced the alias"
        );
        assert!(KeepassVault::open("master-pw", alias_str, None, None).is_err());

        // Registering through the same spoken path finds the key: the
        // enrollment's id and the registration's agree.
        let holder = Arc::new(KeyedByVault {
            vault_id: enrolled.vault_uid.clone().unwrap(),
            inner: phone,
        });
        let registered =
            register_phone_protected_vault("work", alias_str, None, "master-pw", KID, None, holder)
                .unwrap();
        assert_eq!(
            registered.vault_uid, enrolled.vault_uid,
            "the identity is the spoken path, not the symlink's target"
        );
    }

    /// A holder that answers the create-key approval while a sync client
    /// replaces the vault file — the mid-approval replacement the
    /// enrollment must never save over.
    struct ReplacingDuringApproval {
        replacement: std::path::PathBuf,
        target: String,
        inner: Arc<MockPhone>,
    }

    impl crate::phone_key::ResponseSource for ReplacingDuringApproval {
        fn respond(
            &self,
            request: &crate::phone_key::PhoneRequest,
        ) -> Result<crate::phone_key::Answer, crate::phone_key::ResponseError> {
            let answer = self.inner.respond(request)?;
            if request.operation == Operation::EnrollKey {
                std::fs::copy(&self.replacement, &self.target).unwrap();
            }
            Ok(answer)
        }
    }

    #[test]
    fn a_file_replaced_while_the_ceremony_waits_survives_the_setup() {
        // A sync client landing a real vault at the chosen path while the
        // create-key approval is pending: the re-key never saves over it,
        // its entries survive, and nothing is registered.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();
        let config = plain_config(&path);
        let phone = Arc::new(MockPhone::new(&SECRET));

        let replacement = dir.path().join("replacement.kdbx");
        let replacement_str = replacement.to_str().unwrap();
        let mut other = KeepassVault::new(replacement_str, "other-pw", None, None).unwrap();
        use passlane_core::vault::entities::Credential;
        use passlane_core::vault::vault_trait::PasswordVault;
        other
            .save_one_credential(Credential::new(None, "pw", "Kept", "user", None, None))
            .unwrap();
        drop(other);

        let replacing = Arc::new(ReplacingDuringApproval {
            replacement,
            target: path_str.to_string(),
            inner: phone,
        });
        let err =
            create_vault_with_phone_key(&config, "master-pw", KID.to_string(), replacing, &|_| {
                panic!("nothing may be registered for a replaced file")
            })
            .unwrap_err();
        assert!(
            err.message
                .contains("changed while its key creation approval was being waited for"),
            "{}",
            err.message
        );
        assert!(
            err.message.contains("Nothing was registered"),
            "{}",
            err.message
        );
        assert!(err.message.contains("was left in place"), "{}", err.message);
        // The replacement's entries survive at the chosen path.
        let after = KeepassVault::open("other-pw", path_str, None, None).unwrap();
        assert_eq!(
            after.grep(None).len(),
            1,
            "the replacement's entry is there"
        );
        assert!(after.grep(None)[0].title() == "Kept");
    }

    /// The answers a scripted setup gives, and a log of everything the
    /// flow asked for, in order.
    struct Scripted {
        registry: std::path::PathBuf,
        log: std::cell::RefCell<Vec<String>>,
        existing: bool,
        location: String,
        keyfile: Option<String>,
        /// The factor answers, one per time the question is put.
        factors: std::cell::RefCell<std::collections::VecDeque<SecondFactor>>,
        /// What each ask for a phone gives, one per ask.
        phones: std::cell::RefCell<std::collections::VecDeque<Result<SetupPhone, Error>>>,
        /// What each ask for the hardware key gives, one per ask.
        hardware_keys: std::cell::RefCell<
            std::collections::VecDeque<Result<(ChallengeFactor, HwKeyConfig), Error>>,
        >,
        active: bool,
        store: bool,
        /// Ctrl+C at the factor question once the scripted answers run out.
        cancel_at_factor_question: bool,
        /// Esc at the "active vault?" question.
        cancel_at_active_question: bool,
        stored: std::cell::RefCell<Vec<(String, String)>>,
        /// The system has no keychain.
        no_keychain: bool,
    }

    impl Scripted {
        fn new(dir: &std::path::Path, existing: bool, factors: &[SecondFactor]) -> Scripted {
            let registry = dir.join("registry");
            std::fs::create_dir_all(&registry).unwrap();
            Scripted {
                registry,
                log: Default::default(),
                existing,
                location: dir.join("vault.kdbx").to_str().unwrap().to_string(),
                keyfile: None,
                factors: std::cell::RefCell::new(factors.iter().copied().collect()),
                phones: Default::default(),
                hardware_keys: Default::default(),
                active: false,
                store: false,
                cancel_at_factor_question: false,
                cancel_at_active_question: false,
                stored: Default::default(),
                no_keychain: false,
            }
        }

        fn with_phone(self, phone: Result<SetupPhone, Error>) -> Scripted {
            self.phones.borrow_mut().push_back(phone);
            self
        }

        fn with_hardware_key(self, key: Result<(ChallengeFactor, HwKeyConfig), Error>) -> Scripted {
            self.hardware_keys.borrow_mut().push_back(key);
            self
        }

        fn logged(&self, entry: &str) {
            self.log.borrow_mut().push(entry.to_string());
        }

        fn log(&self) -> Vec<String> {
            self.log.borrow().clone()
        }

        fn next_factor(&self) -> SecondFactor {
            let next = self.factors.borrow_mut().pop_front();
            match next {
                Some(factor) => factor,
                None if self.cancel_at_factor_question => {
                    crate::ui::cancel::stop(crate::ui::cancel::Stop::Interrupted)
                }
                None => panic!("the factor question was put more often than scripted"),
            }
        }

        fn recorded(&self) -> Vec<VaultConfig> {
            vault_registry::load_from(&self.registry).unwrap()
        }
    }

    impl SetupEnv for Scripted {
        fn section(&self, title: &str) {
            self.logged(&format!("section {title}"));
        }
        fn note(&self, line: &str) {
            self.logged(&format!("note {line}"));
        }
        fn ask_name(&self) -> String {
            self.logged("name");
            "work".to_string()
        }
        fn ask_open_existing(&self) -> bool {
            self.logged("new or existing");
            self.existing
        }
        fn ask_new_location(&self, default_path: &str, vault_name: &str) -> String {
            self.logged(&format!(
                "new location for {vault_name}, default in registry dir: {}",
                std::path::Path::new(default_path) == self.registry.join("work.kdbx")
            ));
            self.location.clone()
        }
        fn ask_existing_location(&self) -> String {
            self.logged("existing location");
            self.location.clone()
        }
        fn ask_new_master_password(&self) -> String {
            self.logged("new master password");
            "master-pw".to_string()
        }
        fn ask_master_password(&self) -> String {
            self.logged("master password");
            "master-pw".to_string()
        }
        fn ask_keyfile(&self) -> Option<String> {
            self.logged("keyfile");
            self.keyfile.clone()
        }
        fn ask_new_second_factor(&self) -> SecondFactor {
            // The file is there by the time the factor is asked about.
            self.logged(&format!(
                "second factor (file written: {})",
                std::path::Path::new(&self.location).exists()
            ));
            self.next_factor()
        }
        fn ask_existing_second_factor(&self) -> SecondFactor {
            self.logged("second factor this vault opens with");
            self.next_factor()
        }
        fn ask_make_active(&self, vault_name: &str) -> bool {
            self.logged(&format!("make {vault_name} active"));
            if self.cancel_at_active_question {
                crate::ui::cancel::stop(crate::ui::cancel::Stop::Escaped);
            }
            self.active
        }
        fn ask_store_password(&self, unlock_command: &str) -> bool {
            self.logged(&format!("store password (later: {unlock_command})"));
            self.store
        }
        fn keychain_available(&self) -> bool {
            !self.no_keychain
        }
        fn phone_for_new_vault(&self, vault_name: &str) -> Result<SetupPhone, Error> {
            self.logged(&format!("phone for {vault_name}"));
            self.phones.borrow_mut().pop_front().expect("a phone")
        }
        fn phone_of_existing_vault(&self) -> Result<SetupPhone, Error> {
            self.logged("phone of the vault");
            self.phones.borrow_mut().pop_front().expect("a phone")
        }
        fn hardware_key(&self, _vault: &str) -> Result<(ChallengeFactor, HwKeyConfig), Error> {
            self.logged("hardware key");
            self.hardware_keys.borrow_mut().pop_front().expect("a key")
        }
        fn registry_dir(&self) -> std::path::PathBuf {
            self.registry.clone()
        }
        fn store_master_password(&self, vault_name: &str, password: &str) -> Result<(), Error> {
            self.stored
                .borrow_mut()
                .push((vault_name.to_string(), password.to_string()));
            Ok(())
        }
    }

    fn setup_phone(phone: &Arc<MockPhone>) -> SetupPhone {
        SetupPhone {
            label: "iPhone".to_string(),
            holder_kid: KID.to_string(),
            source: phone.clone(),
        }
    }

    /// A stand-in for a connected hardware key: a virtual factor answers
    /// the same HMAC-SHA1 challenge a YubiKey slot does, without a device.
    fn stand_in_hardware_key() -> (ChallengeFactor, HwKeyConfig) {
        (
            ChallengeFactor::from_secret_hex("0102030405060708090a0b0c0d0e0f1011121314").unwrap(),
            HwKeyConfig {
                slot: 2,
                serial: Some(1234),
            },
        )
    }

    const NEW_VAULT_STEPS: [&str; 9] = [
        "section Vault",
        "new or existing",
        "new location for work, default in registry dir: true",
        "section Protection",
        "new master password",
        "keyfile",
        "second factor (file written: true)",
        "section Finish",
        "make work active",
    ];

    /// Without a keychain (a Linux login with no Secret Service) the
    /// password question is not put — its answer could not be honoured —
    /// and nothing is reported as stored (passlane#156).
    #[test]
    fn without_a_keychain_the_password_question_is_not_asked() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = Scripted::new(dir.path(), false, &[SecondFactor::None]);
        env.store = true;
        env.no_keychain = true;

        let summary = run_setup(Some("work".to_string()), None, &env).unwrap();

        assert_eq!(env.log(), NEW_VAULT_STEPS.to_vec());
        assert!(summary.no_keychain && !summary.password_stored);
        assert!(env.stored.borrow().is_empty());
    }

    #[test]
    fn a_new_vault_is_asked_about_in_the_order_vault_protection_finish() {
        let dir = tempfile::tempdir().unwrap();
        let env = Scripted::new(dir.path(), false, &[SecondFactor::None]);

        let summary = run_setup(Some("work".to_string()), None, &env).unwrap();

        // The name was given, so it is not asked; the master password comes
        // before the second factor, and the file is on disk by then.
        let mut expected: Vec<&str> = NEW_VAULT_STEPS.to_vec();
        expected.push("store password (later: passlane --vault work unlock)");
        assert_eq!(env.log(), expected);
        assert_eq!(
            summary,
            SetupSummary {
                name: "work".to_string(),
                path: env.location.clone(),
                keyfile: false,
                protection: Protection::None,
                active: false,
                password_stored: false,
                no_keychain: false,
                phone_can_be_added_later: false,
            }
        );
        let recorded = env.recorded();
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0].hwkey.is_none() && recorded[0].phone_key.is_none());
        assert!(KeepassVault::open("master-pw", &env.location, None, None).is_ok());
        assert_eq!(vault_registry::get_active_from(&env.registry), None);
        assert!(env.stored.borrow().is_empty());
    }

    #[test]
    fn the_name_is_the_first_question_when_it_was_not_given() {
        let dir = tempfile::tempdir().unwrap();
        let env = Scripted::new(dir.path(), false, &[SecondFactor::None]);
        run_setup(None, None, &env).unwrap();
        assert_eq!(env.log()[..3], ["section Vault", "name", "new or existing"]);
    }

    #[test]
    fn a_name_that_is_taken_is_an_error_before_anything_is_shown() {
        let dir = tempfile::tempdir().unwrap();
        let env = Scripted::new(dir.path(), false, &[SecondFactor::None]);
        run_setup(Some("work".to_string()), None, &env).unwrap();
        let again = Scripted::new(dir.path(), false, &[SecondFactor::None]);

        let err = run_setup(Some("work".to_string()), None, &again).unwrap_err();
        assert!(
            err.message.contains("A vault named 'work' already exists"),
            "{}",
            err.message
        );
        assert!(again.log().is_empty(), "{:?}", again.log());
    }

    #[test]
    fn an_existing_vault_is_asked_about_in_the_same_order() {
        let dir = tempfile::tempdir().unwrap();
        let env = Scripted::new(dir.path(), true, &[SecondFactor::None]);
        KeepassVault::new(&env.location, "master-pw", None, None).unwrap();

        let summary = run_setup(Some("work".to_string()), None, &env).unwrap();

        assert_eq!(
            env.log(),
            [
                "section Vault",
                "new or existing",
                "existing location",
                "section Protection",
                "master password",
                "keyfile",
                "second factor this vault opens with",
                "note The vault opens.",
                "section Finish",
                "make work active",
                "store password (later: passlane --vault work unlock)",
            ]
        );
        assert_eq!(summary.protection, Protection::None);
        assert_eq!(env.recorded().len(), 1);
    }

    #[test]
    fn an_existing_vault_that_does_not_open_is_not_added() {
        let dir = tempfile::tempdir().unwrap();
        let env = Scripted::new(dir.path(), true, &[SecondFactor::None]);
        KeepassVault::new(&env.location, "another-pw", None, None).unwrap();

        assert!(run_setup(Some("work".to_string()), None, &env).is_err());
        assert!(env.recorded().is_empty());
        assert!(!env.log().contains(&"note The vault opens.".to_string()));
    }

    #[test]
    fn the_answers_to_the_closing_questions_are_carried_out() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = Scripted::new(dir.path(), false, &[SecondFactor::None]);
        env.active = true;
        env.store = true;

        let summary = run_setup(Some("work".to_string()), None, &env).unwrap();

        assert!(summary.active && summary.password_stored);
        // The vault is the active one now: the plain command reaches it.
        assert_eq!(
            env.log().last().map(String::as_str),
            Some("store password (later: passlane unlock)")
        );
        assert_eq!(
            vault_registry::get_active_from(&env.registry).as_deref(),
            Some("work")
        );
        assert_eq!(
            *env.stored.borrow(),
            [("work".to_string(), "master-pw".to_string())]
        );
    }

    #[test]
    fn a_new_vault_gets_its_phone_key_after_the_file_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let phone = Arc::new(MockPhone::new(&SECRET));
        let env = Scripted::new(dir.path(), false, &[SecondFactor::Phone])
            .with_phone(Ok(setup_phone(&phone)));

        let summary = run_setup(Some("work".to_string()), None, &env).unwrap();

        let log = env.log();
        let factor = log
            .iter()
            .position(|l| l == "second factor (file written: true)")
            .expect("the factor was asked about with the file on disk");
        assert_eq!(log[factor + 1], "phone for work");
        assert_eq!(
            summary.protection,
            Protection::Phone {
                label: "iPhone".to_string(),
            }
        );
        assert!(!summary.phone_can_be_added_later);
        // One approval, and the vault was recorded once, with the factor.
        assert_eq!(
            phone
                .asked()
                .iter()
                .map(|r| r.operation.clone())
                .collect::<Vec<_>>(),
            [Operation::EnrollKey]
        );
        let recorded = env.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            recorded[0]
                .phone_key
                .as_ref()
                .map(|k| k.holder_kid.as_str()),
            Some(KID)
        );
        assert!(KeepassVault::open("master-pw", &env.location, None, None).is_err());
    }

    #[test]
    fn a_phone_that_cannot_be_used_puts_the_factor_question_again() {
        // Pairing cancelled: the question comes back with the answers so
        // far kept, and the vault can still be finished without a factor.
        let dir = tempfile::tempdir().unwrap();
        let env = Scripted::new(
            dir.path(),
            false,
            &[SecondFactor::Phone, SecondFactor::None],
        )
        .with_phone(Err(Error::new("pairing was cancelled")));

        let summary = run_setup(Some("work".to_string()), None, &env).unwrap();

        let log = env.log();
        let asked_once = |entry: &str| log.iter().filter(|l| *l == entry).count() == 1;
        assert!(asked_once("new master password"), "{log:?}");
        assert!(asked_once("keyfile"), "{log:?}");
        assert!(asked_once(
            "new location for work, default in registry dir: true"
        ));
        assert_eq!(
            log[6..11],
            [
                "second factor (file written: true)",
                "phone for work",
                "note pairing was cancelled",
                &format!("note {NEW_FACTOR_AGAIN}"),
                "second factor (file written: true)",
            ],
            "{log:?}"
        );
        assert_eq!(summary.protection, Protection::None);
        assert!(summary.phone_can_be_added_later);
        let recorded = env.recorded();
        assert_eq!(recorded.len(), 1);
        assert!(recorded[0].phone_key.is_none());
        assert!(KeepassVault::open("master-pw", &env.location, None, None).is_ok());
    }

    #[test]
    fn the_phone_can_be_chosen_again_after_it_could_not_be_used() {
        let dir = tempfile::tempdir().unwrap();
        let phone = Arc::new(MockPhone::new(&SECRET));
        let env = Scripted::new(
            dir.path(),
            false,
            &[SecondFactor::Phone, SecondFactor::Phone],
        )
        .with_phone(Err(Error::new("pairing was cancelled")))
        .with_phone(Ok(setup_phone(&phone)));

        let summary = run_setup(Some("work".to_string()), None, &env).unwrap();

        assert!(matches!(summary.protection, Protection::Phone { .. }));
        assert!(
            !summary.phone_can_be_added_later,
            "the vault has its phone: nothing to add later"
        );
    }

    #[test]
    fn a_missing_hardware_key_puts_the_factor_question_again() {
        let dir = tempfile::tempdir().unwrap();
        let env = Scripted::new(
            dir.path(),
            false,
            &[SecondFactor::HardwareKey, SecondFactor::HardwareKey],
        )
        .with_hardware_key(Err(Error::new("No hardware key detected")))
        .with_hardware_key(Ok(stand_in_hardware_key()));

        let summary = run_setup(Some("work".to_string()), None, &env).unwrap();

        assert_eq!(
            env.log()[6..12],
            [
                "second factor (file written: true)",
                "hardware key",
                "note No hardware key detected",
                &format!("note {NEW_FACTOR_AGAIN}"),
                "second factor (file written: true)",
                "hardware key",
            ]
        );
        assert_eq!(summary.protection, Protection::HardwareKey { slot: 2 });
        assert!(!summary.phone_can_be_added_later);
        // The factor was added to the file that was already written, and
        // recorded with it.
        let recorded = env.recorded();
        assert_eq!(
            recorded[0].hwkey,
            Some(HwKeyConfig {
                slot: 2,
                serial: Some(1234)
            })
        );
        assert!(KeepassVault::open("master-pw", &env.location, None, None).is_err());
        let (factor, _) = stand_in_hardware_key();
        assert!(
            KeepassVault::open_with_challenge_factor(
                "master-pw",
                &env.location,
                None,
                Some(&factor)
            )
            .is_ok()
        );
    }

    #[test]
    fn an_existing_vault_re_asks_when_no_phone_is_paired() {
        let dir = tempfile::tempdir().unwrap();
        let phone = Arc::new(MockPhone::new(&SECRET));
        let env = Scripted::new(
            dir.path(),
            true,
            &[SecondFactor::Phone, SecondFactor::Phone],
        )
        .with_phone(Err(Error::new("No phone is paired on this computer")))
        .with_phone(Ok(setup_phone(&phone)));
        phone_enrolled_vault(&env.location, "enrolled-elsewhere", &phone);

        let summary = run_setup(Some("work".to_string()), None, &env).unwrap();

        assert_eq!(
            env.log()[6..12],
            [
                "second factor this vault opens with",
                "phone of the vault",
                "note No phone is paired on this computer",
                &format!("note {EXISTING_FACTOR_AGAIN}"),
                "second factor this vault opens with",
                "phone of the vault",
            ]
        );
        assert!(matches!(summary.protection, Protection::Phone { .. }));
        assert!(env.recorded()[0].phone_key.is_some());
        assert!(env.log().contains(&"note The vault opens.".to_string()));
    }

    #[test]
    fn an_existing_vault_with_a_hardware_key_is_verified_with_it() {
        let dir = tempfile::tempdir().unwrap();
        let env = Scripted::new(dir.path(), true, &[SecondFactor::HardwareKey])
            .with_hardware_key(Ok(stand_in_hardware_key()));
        let (factor, _) = stand_in_hardware_key();
        KeepassVault::new_with_challenge_factor(&env.location, "master-pw", None, Some(&factor))
            .unwrap();

        let summary = run_setup(Some("work".to_string()), None, &env).unwrap();

        assert_eq!(summary.protection, Protection::HardwareKey { slot: 2 });
        assert!(env.recorded()[0].hwkey.is_some());
    }

    /// The stop a cancelled setup ends with.
    fn cancelled(env: &Scripted) -> crate::ui::cancel::Stop {
        match crate::ui::cancel::catch(|| run_setup(Some("work".to_string()), None, env)) {
            Err(stop) => stop,
            Ok(_) => panic!("the setup was cancelled, it did not return"),
        }
    }

    #[test]
    fn a_cancel_at_the_factor_question_adds_the_vault_that_was_written() {
        // The file exists by the time the factor is asked about: a cancel
        // there must not leave it without a registry entry, and deletes
        // nothing. The vault is added as it stands, and the message says so.
        let dir = tempfile::tempdir().unwrap();
        let mut env = Scripted::new(dir.path(), false, &[]);
        env.cancel_at_factor_question = true;

        let stop = cancelled(&env);

        assert_eq!(stop.exit_code(), 130, "Ctrl+C keeps its exit code");
        let message = stop.message();
        assert!(message.starts_with("Cancelled.\n"), "{message}");
        assert!(
            message.contains("Vault 'work' is already added, without a second factor"),
            "{message}"
        );
        assert!(
            message.contains("'passlane --vault work hwkey add --phone'"),
            "{message}"
        );
        assert!(
            message.contains("'passlane vault remove work'"),
            "{message}"
        );
        assert!(message.contains(&env.location), "{message}");
        // Registered, password-only, not active, nothing in the keychain.
        let recorded = env.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].name, "work");
        assert!(recorded[0].hwkey.is_none() && recorded[0].phone_key.is_none());
        assert!(KeepassVault::open("master-pw", &env.location, None, None).is_ok());
        assert_eq!(vault_registry::get_active_from(&env.registry), None);
        assert!(env.stored.borrow().is_empty());
        // The closing questions were never reached.
        assert!(!env.log().contains(&"section Finish".to_string()));
    }

    #[test]
    fn a_cancel_after_a_factor_could_not_be_used_adds_the_vault_too() {
        let dir = tempfile::tempdir().unwrap();
        let mut env = Scripted::new(dir.path(), false, &[SecondFactor::Phone])
            .with_phone(Err(Error::new("pairing was cancelled")));
        env.cancel_at_factor_question = true;

        let stop = cancelled(&env);

        assert!(
            stop.message()
                .contains("is already added, without a second factor"),
            "{}",
            stop.message()
        );
        assert_eq!(env.recorded().len(), 1);
    }

    #[test]
    fn a_cancel_before_the_file_is_written_leaves_nothing() {
        // An existing vault writes nothing: a cancel at its factor question
        // registers nothing and carries no note.
        let dir = tempfile::tempdir().unwrap();
        let mut env = Scripted::new(dir.path(), true, &[]);
        env.cancel_at_factor_question = true;
        KeepassVault::new(&env.location, "master-pw", None, None).unwrap();

        let stop = cancelled(&env);

        assert_eq!(stop, crate::ui::cancel::Stop::Interrupted);
        assert!(env.recorded().is_empty());
    }

    #[test]
    fn the_vault_is_registered_as_soon_as_its_file_is_written() {
        // The entry is there when the factor is asked about, so no way of
        // ending the command at that step — a kill included — leaves the
        // file without it.
        struct Peeking<'a>(&'a Scripted, std::cell::Cell<Option<usize>>);
        let dir = tempfile::tempdir().unwrap();
        let mut env = Scripted::new(dir.path(), false, &[]);
        env.cancel_at_factor_question = true;
        let peek = Peeking(&env, Default::default());
        impl SetupEnv for Peeking<'_> {
            fn section(&self, title: &str) {
                self.0.section(title)
            }
            fn note(&self, line: &str) {
                self.0.note(line)
            }
            fn ask_name(&self) -> String {
                self.0.ask_name()
            }
            fn ask_open_existing(&self) -> bool {
                self.0.ask_open_existing()
            }
            fn ask_new_location(&self, default_path: &str, vault_name: &str) -> String {
                self.0.ask_new_location(default_path, vault_name)
            }
            fn ask_existing_location(&self) -> String {
                self.0.ask_existing_location()
            }
            fn ask_new_master_password(&self) -> String {
                self.0.ask_new_master_password()
            }
            fn ask_master_password(&self) -> String {
                self.0.ask_master_password()
            }
            fn ask_keyfile(&self) -> Option<String> {
                // Nothing is written or registered before the last answer.
                assert!(self.0.recorded().is_empty());
                assert!(!std::path::Path::new(&self.0.location).exists());
                self.0.ask_keyfile()
            }
            fn ask_new_second_factor(&self) -> SecondFactor {
                self.1.set(Some(self.0.recorded().len()));
                self.0.ask_new_second_factor()
            }
            fn ask_existing_second_factor(&self) -> SecondFactor {
                self.0.ask_existing_second_factor()
            }
            fn ask_make_active(&self, vault_name: &str) -> bool {
                self.0.ask_make_active(vault_name)
            }
            fn ask_store_password(&self, unlock_command: &str) -> bool {
                self.0.ask_store_password(unlock_command)
            }
            fn phone_for_new_vault(&self, vault_name: &str) -> Result<SetupPhone, Error> {
                self.0.phone_for_new_vault(vault_name)
            }
            fn phone_of_existing_vault(&self) -> Result<SetupPhone, Error> {
                self.0.phone_of_existing_vault()
            }
            fn hardware_key(&self, vault: &str) -> Result<(ChallengeFactor, HwKeyConfig), Error> {
                self.0.hardware_key(vault)
            }
            fn registry_dir(&self) -> std::path::PathBuf {
                self.0.registry_dir()
            }
            fn store_master_password(&self, name: &str, password: &str) -> Result<(), Error> {
                self.0.store_master_password(name, password)
            }
        }

        let _ = crate::ui::cancel::catch(|| run_setup(Some("work".to_string()), None, &peek));

        assert_eq!(
            peek.1.get(),
            Some(1),
            "registered when the factor question was put"
        );
    }

    #[test]
    fn a_file_replaced_during_the_key_creation_is_taken_out_of_the_registry() {
        // The one case where the entry written with the file must go: the
        // file at the path is no longer the vault that was added.
        let dir = tempfile::tempdir().unwrap();
        let replacement = dir.path().join("replacement.kdbx");
        KeepassVault::new(replacement.to_str().unwrap(), "other-pw", None, None).unwrap();
        let env = Scripted::new(dir.path(), false, &[SecondFactor::Phone]);
        let replacing = Arc::new(ReplacingDuringApproval {
            replacement,
            target: env.location.clone(),
            inner: Arc::new(MockPhone::new(&SECRET)),
        });
        let env = env.with_phone(Ok(SetupPhone {
            label: "iPhone".to_string(),
            holder_kid: KID.to_string(),
            source: replacing,
        }));

        let err = run_setup(Some("work".to_string()), None, &env).unwrap_err();

        assert!(
            err.message.contains("Nothing was registered"),
            "{}",
            err.message
        );
        assert!(err.message.contains("was not removed"), "{}", err.message);
        assert!(env.recorded().is_empty(), "the entry is gone");
        // The replacement stands, untouched.
        assert!(KeepassVault::open("other-pw", &env.location, None, None).is_ok());
    }

    #[test]
    fn a_same_password_replacement_during_the_key_creation_is_taken_out_too() {
        // The replacement opens with the very master password the setup
        // asked for; it is still not the vault that was added.
        let dir = tempfile::tempdir().unwrap();
        let replacement = dir.path().join("replacement.kdbx");
        KeepassVault::new(replacement.to_str().unwrap(), "master-pw", None, None).unwrap();
        let env = Scripted::new(dir.path(), false, &[SecondFactor::Phone]);
        let replacing = Arc::new(ReplacingDuringApproval {
            replacement,
            target: env.location.clone(),
            inner: Arc::new(MockPhone::new(&SECRET)),
        });
        let env = env.with_phone(Ok(SetupPhone {
            label: "iPhone".to_string(),
            holder_kid: KID.to_string(),
            source: replacing,
        }));

        let err = run_setup(Some("work".to_string()), None, &env).unwrap_err();

        assert!(
            err.message
                .contains("not the file this command wrote any more"),
            "{}",
            err.message
        );
        assert!(env.recorded().is_empty(), "the entry is gone");
        assert!(KeepassVault::open("master-pw", &env.location, None, None).is_ok());
    }

    /// A setup whose hardware-key lookup is the moment a sync client
    /// puts another vault at the new vault's path.
    struct ReplacingAtTheKey<'a> {
        env: &'a Scripted,
        replacement: std::path::PathBuf,
    }

    impl SetupEnv for ReplacingAtTheKey<'_> {
        fn section(&self, title: &str) {
            self.env.section(title)
        }
        fn note(&self, line: &str) {
            self.env.note(line)
        }
        fn ask_name(&self) -> String {
            self.env.ask_name()
        }
        fn ask_open_existing(&self) -> bool {
            self.env.ask_open_existing()
        }
        fn ask_new_location(&self, default_path: &str, vault_name: &str) -> String {
            self.env.ask_new_location(default_path, vault_name)
        }
        fn ask_existing_location(&self) -> String {
            self.env.ask_existing_location()
        }
        fn ask_new_master_password(&self) -> String {
            self.env.ask_new_master_password()
        }
        fn ask_master_password(&self) -> String {
            self.env.ask_master_password()
        }
        fn ask_keyfile(&self) -> Option<String> {
            self.env.ask_keyfile()
        }
        fn ask_new_second_factor(&self) -> SecondFactor {
            self.env.ask_new_second_factor()
        }
        fn ask_existing_second_factor(&self) -> SecondFactor {
            self.env.ask_existing_second_factor()
        }
        fn ask_make_active(&self, vault_name: &str) -> bool {
            self.env.ask_make_active(vault_name)
        }
        fn ask_store_password(&self, unlock_command: &str) -> bool {
            self.env.ask_store_password(unlock_command)
        }
        fn phone_for_new_vault(&self, vault_name: &str) -> Result<SetupPhone, Error> {
            self.env.phone_for_new_vault(vault_name)
        }
        fn phone_of_existing_vault(&self) -> Result<SetupPhone, Error> {
            self.env.phone_of_existing_vault()
        }
        fn hardware_key(&self, vault: &str) -> Result<(ChallengeFactor, HwKeyConfig), Error> {
            // The sync client lands its file while the key is looked up.
            std::fs::copy(&self.replacement, &self.env.location).unwrap();
            self.env.hardware_key(vault)
        }
        fn registry_dir(&self) -> std::path::PathBuf {
            self.env.registry_dir()
        }
        fn store_master_password(&self, name: &str, password: &str) -> Result<(), Error> {
            self.env.store_master_password(name, password)
        }
    }

    #[test]
    fn a_cancel_after_the_file_was_replaced_does_not_say_the_vault_was_kept() {
        // A sync client lands its file while a factor is looked up; the
        // question comes back and is cancelled. The entry must not stay on
        // the replacement, and the note must not claim this run's vault.
        let dir = tempfile::tempdir().unwrap();
        let replacement = dir.path().join("replacement.kdbx");
        KeepassVault::new(replacement.to_str().unwrap(), "master-pw", None, None).unwrap();
        let mut env = Scripted::new(dir.path(), false, &[SecondFactor::HardwareKey])
            .with_hardware_key(Err(Error::new("No hardware key is connected.")));
        env.cancel_at_factor_question = true;
        let replacing = ReplacingAtTheKey {
            env: &env,
            replacement,
        };

        let stop = match crate::ui::cancel::catch(|| {
            run_setup(Some("work".to_string()), None, &replacing)
        }) {
            Err(stop) => stop,
            Ok(_) => panic!("the setup was cancelled, it did not return"),
        };

        assert_eq!(stop.exit_code(), 130);
        let message = stop.message();
        assert!(message.starts_with("Cancelled.\n"), "{message}");
        assert!(
            message.contains("changed after this command wrote it"),
            "{message}"
        );
        assert!(!message.contains("is already added"), "{message}");
        assert!(env.recorded().is_empty(), "the entry is taken out again");
        assert!(KeepassVault::open("master-pw", &env.location, None, None).is_ok());
    }

    #[test]
    fn only_the_entry_this_run_added_is_taken_out() {
        // Another passlane process removed the name and gave it to another
        // vault meanwhile: that entry is not this run's to remove.
        let dir = tempfile::tempdir().unwrap();
        let other = vault_registry::platform_absolute("/elsewhere/other.kdbx");
        let own = vault_registry::platform_absolute("/vaults/work.kdbx");
        let entry = |path: &str| VaultConfig {
            name: "work".to_string(),
            path: path.to_string(),
            keyfile: None,
            hwkey: None,
            phone_key: None,
        };
        vault_registry::add_vault_to(dir.path(), entry(&other)).unwrap();

        let reason = taken_out_again(dir.path(), "work", &own, Error::new("why"));

        assert_eq!(reason.message, "why");
        let left = vault_registry::load_from(dir.path()).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].path, other);

        // The run's own entry does go.
        taken_out_again(dir.path(), "work", &other, Error::new("why"));
        assert!(vault_registry::load_from(dir.path()).unwrap().is_empty());
    }

    #[test]
    fn a_cancel_at_the_closing_questions_of_a_protected_vault_keeps_the_recovery_warning() {
        let plain = added_before_cancel_note("work", &Protection::None);
        assert!(!plain.contains("offline"), "{plain}");

        let phone = added_before_cancel_note(
            "work",
            &Protection::Phone {
                label: "iPhone".to_string(),
            },
        );
        assert!(phone.contains("Keep the recovery sheet offline"), "{phone}");
        assert!(
            phone.contains("'passlane --vault work hwkey remove --secret'"),
            "{phone}"
        );
        assert!(
            !phone.contains('\n'),
            "one line under 'Cancelled.': {phone}"
        );

        let key = added_before_cancel_note("work", &Protection::HardwareKey { slot: 2 });
        assert!(
            key.contains("Keep a copy of the slot's secret offline"),
            "{key}"
        );
    }

    #[test]
    fn a_file_replaced_before_none_is_answered_is_not_kept_as_the_new_vault() {
        // A factor that cannot be used brings the question back; a sync
        // client lands its file meanwhile; 'None' must not finish the
        // setup with that file registered under this run's name.
        let dir = tempfile::tempdir().unwrap();
        let replacement = dir.path().join("replacement.kdbx");
        KeepassVault::new(replacement.to_str().unwrap(), "master-pw", None, None).unwrap();
        let env = Scripted::new(
            dir.path(),
            false,
            &[SecondFactor::HardwareKey, SecondFactor::None],
        )
        .with_hardware_key(Err(Error::new("No hardware key is connected.")));
        let replacing = ReplacingAtTheKey {
            env: &env,
            replacement,
        };

        let err = run_setup(Some("work".to_string()), None, &replacing).unwrap_err();

        assert!(
            err.message.contains("changed after this command wrote it"),
            "{}",
            err.message
        );
        assert!(env.recorded().is_empty(), "the entry is taken out again");
        assert!(KeepassVault::open("master-pw", &env.location, None, None).is_ok());
    }

    #[test]
    fn a_same_password_replacement_is_not_taken_for_the_written_file() {
        // A sync client puts another vault at the path while the approval
        // is pending — one that happens to open with the same master
        // password. Opening it proves nothing: its seed is not the one the
        // enrollment started from, so it is never 'unchanged', and no
        // second attempt may re-key it.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();
        let replacement = dir.path().join("replacement.kdbx");
        let mut other =
            KeepassVault::new(replacement.to_str().unwrap(), "master-pw", None, None).unwrap();
        use passlane_core::vault::entities::Credential;
        use passlane_core::vault::vault_trait::PasswordVault;
        other
            .save_one_credential(Credential::new(None, "pw", "Kept", "user", None, None))
            .unwrap();
        drop(other);
        let replacing = Arc::new(ReplacingDuringApproval {
            replacement,
            target: path_str.to_string(),
            inner: Arc::new(MockPhone::new(&SECRET)),
        });

        let mut vault = KeepassVault::new(path_str, "master-pw", None, None).unwrap();
        let outcome = enroll_created_vault(
            &plain_config(&path),
            "master-pw",
            &mut vault,
            &crate::phone_key::kdf_seed::read_kdf_seed(path_str).unwrap(),
            KID.to_string(),
            replacing,
            &|_| panic!("nothing may be recorded for a replaced file"),
        );

        // Neither 'unchanged' nor a rollback of this run: an error, so the
        // caller takes the vault's entry out again.
        let message = match outcome {
            Err(e) => e.message,
            Ok(_) => panic!("a same-password replacement is not this run's file"),
        };
        assert!(
            message.contains("not the file this command wrote any more"),
            "{message}"
        );
        // The replacement was not saved over: its entry is still there.
        let after = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        assert_eq!(after.grep(None).len(), 1);
    }

    #[test]
    fn a_file_replaced_before_a_factor_is_added_is_never_saved_over() {
        // Replaced while the factor question was open, before any factor:
        // the hardware key is not added to this run's stale copy, the
        // replacement stands, and the entry is taken out again.
        let dir = tempfile::tempdir().unwrap();
        let replacement = dir.path().join("replacement.kdbx");
        KeepassVault::new(replacement.to_str().unwrap(), "master-pw", None, None).unwrap();
        let env = Scripted::new(dir.path(), false, &[SecondFactor::HardwareKey])
            .with_hardware_key(Ok(stand_in_hardware_key()));
        let replacing = ReplacingAtTheKey {
            env: &env,
            replacement,
        };
        let err = run_setup(Some("work".to_string()), None, &replacing).unwrap_err();

        assert!(
            err.message.contains("changed after this command wrote it"),
            "{}",
            err.message
        );
        assert!(err.message.contains("left untouched"), "{}", err.message);
        assert!(env.recorded().is_empty(), "the entry is taken out again");
        // The replacement opens with the password alone: no key was added.
        assert!(KeepassVault::open("master-pw", &env.location, None, None).is_ok());
    }

    #[test]
    fn an_unrecorded_hardware_key_that_cannot_be_removed_says_how_to_recover() {
        let error = factor_not_recorded(
            "work",
            "/vaults/work.kdbx",
            &Error::new("registry is read-only."),
            &Error::new("no key"),
        );
        let text = error.message;
        assert!(text.starts_with("registry is read-only."), "{text}");
        assert!(text.contains("now needs the hardware key"), "{text}");
        assert!(text.contains("'passlane vault remove work'"), "{text}");
        assert!(
            text.contains("'passlane vault add work', choose 'Existing' and 'Hardware key'"),
            "{text}"
        );
    }

    #[test]
    fn a_refused_key_creation_puts_the_factor_question_again() {
        // The phone was reached and refused: the file is as written, so
        // the question comes back, and the vault can be finished without.
        let dir = tempfile::tempdir().unwrap();
        let phone = Arc::new(MockPhone::new(&SECRET));
        phone.refuse(crate::phone_key::ResponseError::Denied("not now".into()));
        let env = Scripted::new(
            dir.path(),
            false,
            &[SecondFactor::Phone, SecondFactor::None],
        )
        .with_phone(Ok(setup_phone(&phone)));

        let summary = run_setup(Some("work".to_string()), None, &env).unwrap();

        let log = env.log();
        assert_eq!(log[6], "second factor (file written: true)");
        assert_eq!(log[7], "phone for work");
        assert!(
            log[8].contains("The approval was denied: not now"),
            "{log:?}"
        );
        assert_eq!(log[9], format!("note {NEW_FACTOR_AGAIN}"));
        assert_eq!(log[10], "second factor (file written: true)");
        assert_eq!(summary.protection, Protection::None);
        assert!(summary.phone_can_be_added_later);
        let recorded = env.recorded();
        assert_eq!(recorded.len(), 1, "added once, after the second answer");
        assert!(recorded[0].phone_key.is_none());
        assert!(KeepassVault::open("master-pw", &env.location, None, None).is_ok());
    }

    #[test]
    fn a_cancel_at_the_closing_questions_says_the_vault_is_added() {
        let note = added_before_cancel_note("work", &Protection::None);
        assert!(note.starts_with("Vault 'work' is already added"), "{note}");
        assert!(note.contains("'passlane vault use work'"), "{note}");
        assert!(note.contains("'passlane --vault work unlock'"), "{note}");

        // And the flow carries it: Esc at "active vault?" ends the command
        // with the note, the vault registered.
        let dir = tempfile::tempdir().unwrap();
        let mut env = Scripted::new(dir.path(), false, &[SecondFactor::None]);
        env.cancel_at_active_question = true;
        let stop = cancelled(&env);
        assert_eq!(stop.exit_code(), 1);
        assert_eq!(stop.message(), format!("Cancelled.\n{note}"));
        assert_eq!(env.recorded().len(), 1);
    }

    fn summary_of(protection: Protection) -> SetupSummary {
        SetupSummary {
            name: "work".to_string(),
            path: "/vaults/work.kdbx".to_string(),
            keyfile: false,
            protection,
            active: false,
            password_stored: false,
            no_keychain: false,
            phone_can_be_added_later: false,
        }
    }

    #[test]
    fn the_closing_summary_of_a_phone_keyed_vault() {
        let summary = summary_of(Protection::Phone {
            label: "iPhone".to_string(),
        });
        assert_eq!(
            closing_summary(&summary, false),
            "Vault 'work' added.\n\
             \n\
             \x20 Location       /vaults/work.kdbx\n\
             \x20 Opens with     master password and your phone 'iPhone'\n\
             \x20 Active vault   no — use --vault work, or 'passlane vault use work'\n\
             \x20 Keychain       master password not stored — 'passlane --vault work unlock' stores it\n\
             \n\
             ! Keep the recovery sheet offline. Without your phone it is the only way into this vault\n\
             \x20 ('passlane --vault work hwkey remove --secret').\n\
             Tip: a save always asks. To skip the open in later commands, choose a time limit when you\n\
             \x20 approve it."
        );
    }

    #[test]
    fn only_a_phone_keyed_vault_gets_the_time_limit_tip() {
        for protection in [Protection::None, Protection::HardwareKey { slot: 2 }] {
            let text = closing_summary(&summary_of(protection), false);
            assert!(!text.contains("Tip:"), "{text}");
        }
    }

    #[test]
    fn the_closing_summary_of_a_vault_without_a_second_factor_has_no_warning() {
        let mut summary = summary_of(Protection::None);
        summary.active = true;
        summary.password_stored = true;
        assert_eq!(
            closing_summary(&summary, false),
            "Vault 'work' added.\n\
             \n\
             \x20 Location       /vaults/work.kdbx\n\
             \x20 Opens with     master password\n\
             \x20 Active vault   yes\n\
             \x20 Keychain       master password stored"
        );
    }

    #[test]
    fn the_closing_summary_says_once_that_there_is_no_keychain() {
        let mut summary = summary_of(Protection::None);
        summary.no_keychain = true;
        let text = closing_summary(&summary, false);
        assert!(
            text.contains(
                "\x20 Keychain       no keychain on this system: the password is not stored"
            ),
            "{text}"
        );
        // 'unlock' cannot store it either, so it is not offered.
        assert!(!text.contains("stores it"), "{text}");
    }

    #[test]
    fn the_closing_summary_names_the_unlock_command_that_reaches_the_vault() {
        // 'passlane unlock' unlocks the active vault: a vault that is not
        // active needs --vault, an active one does not.
        let mut summary = summary_of(Protection::None);
        assert!(
            closing_summary(&summary, false).contains("'passlane --vault work unlock' stores it")
        );
        summary.active = true;
        assert!(closing_summary(&summary, false).contains("— 'passlane unlock' stores it"));
    }

    #[test]
    fn the_closing_summary_of_a_hardware_keyed_vault_names_the_slot_secret() {
        let mut summary = summary_of(Protection::HardwareKey { slot: 2 });
        summary.keyfile = true;
        let text = closing_summary(&summary, false);
        assert!(
            text.contains("Opens with     master password, keyfile and your hardware key (slot 2)"),
            "{text}"
        );
        assert!(
            text.contains("! Keep a copy of the slot's secret offline."),
            "{text}"
        );
        assert!(
            text.contains("('passlane --vault work hwkey remove --secret')"),
            "{text}"
        );
        assert!(!text.contains("recovery sheet"), "{text}");
    }

    #[test]
    fn the_recovery_command_of_the_active_vault_needs_no_vault_option() {
        for protection in [
            Protection::Phone {
                label: "iPhone".to_string(),
            },
            Protection::HardwareKey { slot: 1 },
        ] {
            let mut summary = summary_of(protection);
            summary.active = true;
            let text = closing_summary(&summary, false);
            assert!(
                text.contains("('passlane hwkey remove --secret')"),
                "{text}"
            );
            assert!(!text.contains("--vault"), "{text}");
        }
    }

    #[test]
    fn the_closing_summary_says_how_to_add_the_phone_later() {
        let mut summary = summary_of(Protection::None);
        summary.phone_can_be_added_later = true;
        let text = closing_summary(&summary, false);
        assert!(
            text.ends_with(
                "\n\nThe vault has no second factor. To add your phone later: \
                 'passlane --vault work hwkey add --phone'."
            ),
            "{text}"
        );
    }

    #[test]
    fn the_closing_summary_is_the_same_text_with_and_without_colour() {
        let summary = summary_of(Protection::Phone {
            label: "iPhone".to_string(),
        });
        let plain = closing_summary(&summary, false);
        let styled = closing_summary(&summary, true);
        assert!(!plain.contains('\x1b'));
        assert!(styled.contains('\x1b'));
        // The first line, the warning mark and the tip carry a style.
        assert!(styled.contains("Vault 'work' added."));
        assert!(styled.contains("  Location       /vaults/work.kdbx\n"));
    }

    /// passlane#230: one vault file, two computers. Computer A enrolls
    /// the phone; computer B, with the vault at the same path, pairs the
    /// same phone and registers the vault as an existing one with the
    /// phone. Both then open and save it in turn, and each sees what the
    /// other wrote. The phone holds one key, under the id both derive.
    #[test]
    fn a_phone_keyed_vault_opens_and_saves_on_a_second_computer_at_the_same_path() {
        use passlane_core::vault::entities::Credential;
        use passlane_core::vault::vault_trait::PasswordVault;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let path_str = path.to_str().unwrap();
        KeepassVault::new(path_str, "master-pw", None, None).unwrap();
        let uid = PhoneKeyConfig::assigned_vault_uid(KID, path_str);
        let phone = Arc::new(MockPhone::new(&SECRET));
        // The phone answers only under the id it created the key for.
        let holder = Arc::new(KeyedByVault {
            vault_id: uid.clone(),
            inner: phone.clone(),
        });

        // Computer A: the enrollment.
        let plain = VaultConfig {
            name: "work".to_string(),
            path: path_str.to_string(),
            keyfile: None,
            hwkey: None,
            phone_key: None,
        };
        let mut vault = KeepassVault::open("master-pw", path_str, None, None).unwrap();
        let on_a = crate::actions::hwkey::enroll_and_record(
            &plain,
            "master-pw",
            &mut vault,
            KID.to_string(),
            holder.clone(),
            &|_| Ok(()),
        )
        .unwrap();
        drop(vault);
        let computer_a = VaultConfig {
            phone_key: Some(on_a.clone()),
            ..plain.clone()
        };

        // Computer B: registered with no factor, the vault refuses its
        // key; registered again with the phone, it opens.
        assert!(KeepassVault::open("master-pw", path_str, None, None).is_err());
        let on_b = register_phone_protected_vault(
            "work",
            path_str,
            None,
            "master-pw",
            KID,
            None,
            holder.clone(),
        )
        .unwrap();
        assert_eq!(
            on_b.vault_uid, on_a.vault_uid,
            "both computers derive one id"
        );
        let computer_b = VaultConfig {
            phone_key: Some(on_b),
            ..plain.clone()
        };

        let open_on = |config: &VaultConfig| {
            let key = open_key(config, holder.clone()).unwrap();
            KeepassVault::open_with_challenge_factor("master-pw", path_str, None, Some(&key))
                .unwrap()
        };
        let titles = |vault: &KeepassVault| {
            let mut titles: Vec<String> = vault
                .grep(None)
                .into_iter()
                .map(|c| c.title().to_string())
                .collect();
            titles.sort();
            titles
        };

        // B saves, A opens and sees it; A saves, B opens and sees both.
        let mut on_b_vault = open_on(&computer_b);
        on_b_vault
            .save_one_credential(Credential::new(None, "pw-b", "from-b", "bob", None, None))
            .unwrap();
        drop(on_b_vault);
        let mut on_a_vault = open_on(&computer_a);
        assert_eq!(titles(&on_a_vault), ["from-b"]);
        on_a_vault
            .save_one_credential(Credential::new(None, "pw-a", "from-a", "alice", None, None))
            .unwrap();
        drop(on_a_vault);
        assert_eq!(titles(&open_on(&computer_b)), ["from-a", "from-b"]);
        // The file still needs the phone.
        assert!(KeepassVault::open("master-pw", path_str, None, None).is_err());

        // The same file at another path on B: the phone holds no key
        // under the id derived there, and nothing is registered.
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let copy = elsewhere.join("vault.kdbx");
        std::fs::copy(&path, &copy).unwrap();
        let err = register_phone_protected_vault(
            "work",
            copy.to_str().unwrap(),
            None,
            "master-pw",
            KID,
            None,
            holder.clone(),
        )
        .unwrap_err();
        assert!(
            err.message.contains("this app holds no key for vault"),
            "{}",
            err.message
        );
        assert!(
            err.message
                .contains("Your phone finds the key by an id made from the path"),
            "{}",
            err.message
        );

        // passlane#236: with the id computer A shows, the vault is
        // registered at that other path, and opens and saves there.
        let shown = vault_id_line(&computer_a).unwrap();
        assert_eq!(shown, format!("Vault id:     {uid}"));
        assert_eq!(vault_id_line(&plain), None);
        let moved = register_phone_protected_vault(
            "work",
            copy.to_str().unwrap(),
            None,
            "master-pw",
            KID,
            Some(&uid),
            holder.clone(),
        )
        .unwrap();
        assert_eq!(moved.vault_uid, on_a.vault_uid);
        let moved = VaultConfig {
            path: copy.to_str().unwrap().to_string(),
            phone_key: Some(moved),
            ..plain.clone()
        };
        let key = open_key(&moved, holder.clone()).unwrap();
        let mut vault =
            KeepassVault::open_with_challenge_factor("master-pw", &moved.path, None, Some(&key))
                .unwrap();
        vault
            .save_one_credential(Credential::new(None, "pw-c", "from-c", "carol", None, None))
            .unwrap();
        assert_eq!(titles(&vault), ["from-a", "from-b", "from-c"]);
    }

    /// passlane#236: `vault add --vault-id` is an existing vault with the
    /// key on the phone, so neither question is asked, and the given id is
    /// what is recorded.
    #[test]
    fn a_given_vault_id_answers_the_existing_and_factor_questions() {
        let dir = tempfile::tempdir().unwrap();
        let id = "0123456789abcdef0123456789abcdef";
        let phone = Arc::new(MockPhone::new(&SECRET));
        let env = Scripted::new(dir.path(), false, &[]).with_phone(Ok(SetupPhone {
            source: Arc::new(KeyedByVault {
                vault_id: id.to_string(),
                inner: phone.clone(),
            }),
            ..setup_phone(&phone)
        }));
        phone_enrolled_vault(&env.location, id, &phone);

        run_setup(Some("work".to_string()), Some(id), &env).unwrap();

        assert_eq!(
            env.log()[..7],
            [
                "section Vault",
                "existing location",
                "section Protection",
                "master password",
                "keyfile",
                "phone of the vault",
                "note The vault opens.",
            ]
        );
        let recorded = env.recorded();
        let phone_key = recorded[0].phone_key.as_ref().unwrap();
        assert_eq!(phone_key.vault_uid.as_deref(), Some(id));
    }

    #[test]
    fn a_given_vault_id_with_no_phone_to_ask_ends_the_command() {
        let dir = tempfile::tempdir().unwrap();
        let env = Scripted::new(dir.path(), false, &[])
            .with_phone(Err(Error::new("No phone is paired on this computer")));
        let id = "0123456789abcdef0123456789abcdef";
        let err = run_setup(Some("work".to_string()), Some(id), &env)
            .err()
            .unwrap();
        assert_eq!(err.message, "No phone is paired on this computer");
        assert!(env.recorded().is_empty());
    }
}
