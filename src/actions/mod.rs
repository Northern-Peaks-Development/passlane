pub mod add;
pub mod approvals;
pub mod approve;
pub mod change_password;
pub mod completions;
pub mod delete;
pub mod edit;
pub mod export;
pub mod generate;
pub mod help;
pub mod hwkey;
pub mod import;
pub mod init;
pub(crate) mod kdf;
pub mod list;
pub mod lock;
pub(crate) mod saving;
pub mod sessions;
pub mod show;
pub mod unlock;
pub mod vault;

use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::Duration;

use crate::keychain;
use crate::keychain::PasswordLookup;
use crate::ui::input::ask_master_password;
use crate::vault_registry::{self, VaultConfig};
use arboard::Clipboard;
use clap::ArgMatches;
use passlane_agent::client::UnlockFactors;
use passlane_agent::error::AgentError;
use passlane_agent::protocol::ChallengeResponseMaterial;
use passlane_core::challenge::ChallengeFactor;
use passlane_core::hwkey::HwKeyConfig;
use passlane_core::vault::entities::Error;
use passlane_core::vault::keepass_vault::KeepassVault;
use passlane_core::vault::vault_trait::Vault;
use zeroize::Zeroizing;

pub(crate) trait MatchHandlerTemplate
where
    Self::ItemType: Clone,
{
    type ItemType;

    fn pre_handle_matches(&self, matches: &Vec<Self::ItemType>);
    fn handle_one_match(&mut self, the_match: Self::ItemType) -> Result<Option<String>, Error>;
    fn handle_many_matches(
        &mut self,
        matches: Vec<Self::ItemType>,
    ) -> Result<Option<String>, Error>;
}

pub(crate) fn handle_matches<H>(
    matches: Vec<H::ItemType>,
    handler: &mut Box<H>,
) -> Result<Option<String>, Error>
where
    H: MatchHandlerTemplate,
    H::ItemType: Clone,
{
    if matches.is_empty() {
        Ok(Some("No matches found".to_string()))
    } else {
        handler.pre_handle_matches(&matches.clone());

        if matches.len() == 1 {
            handler.handle_one_match(matches[0].clone())
        } else {
            handler.handle_many_matches(matches)
        }
    }
}

pub trait Action {
    fn run(&self) -> Result<String, Error> {
        Ok("Success".to_string())
    }
}

/// Where the factors that opened a vault came from — used to attribute
/// open failures (a stale agent session) and to tell long-running actions
/// that they are session-backed and should watch for the agent dropping
/// that session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PasswordSource {
    /// The OS keychain (the vault was previously unlocked).
    Keychain,
    /// A live session-agent session (`once` sessions are consumed).
    SessionAgent,
    /// An interactive prompt.
    Prompt,
}

impl PasswordSource {
    fn as_u8(self) -> u8 {
        match self {
            PasswordSource::Keychain => 0,
            PasswordSource::SessionAgent => 1,
            PasswordSource::Prompt => 2,
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            1 => PasswordSource::SessionAgent,
            2 => PasswordSource::Prompt,
            _ => PasswordSource::Keychain,
        }
    }
}

impl std::fmt::Display for PasswordSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            PasswordSource::Keychain => "the keychain",
            PasswordSource::SessionAgent => "the session agent",
            PasswordSource::Prompt => "the password prompt",
        })
    }
}

/// How the current process last unlocked a vault (see [`unlock`]), so
/// long-running actions can tell whether they are session-backed and
/// should watch for the agent dropping that session.
pub(crate) fn last_unlock_source() -> PasswordSource {
    PasswordSource::from_u8(LAST_UNLOCK_SOURCE.load(std::sync::atomic::Ordering::Relaxed))
}

fn set_last_unlock_source(source: PasswordSource) {
    LAST_UNLOCK_SOURCE.store(source.as_u8(), std::sync::atomic::Ordering::Relaxed);
}

static LAST_UNLOCK_SOURCE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);

/// Everything that opens a vault except its file: the master password and,
/// for a hardware-key vault, the challenge-response factor.
pub(crate) struct VaultFactors {
    pub(crate) master_password: Zeroizing<String>,
    pub(crate) challenge_factor: Option<ChallengeFactor>,
}

/// Opens the vault with the given factors — the real open, or whatever a
/// test injects.
type OpenVault<'a, T> = &'a dyn Fn(&VaultFactors) -> Result<T, Error>;

/// An opened vault, with the factors that opened it and where they came
/// from. `unlock --session` hands the factors to the agent.
pub(crate) struct Unlocked<T> {
    pub(crate) vault: T,
    pub(crate) source: PasswordSource,
    pub(crate) factors: VaultFactors,
}

/// How long a command that has no terminal waits for the keychain before
/// giving up on it. A stored password comes back in milliseconds; anything
/// slower is a permission dialog waiting for a click.
const KEYCHAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// What the unlock chain consults outside the process. Injected so the
/// chain's order and its fail-fast rules are testable without a keychain,
/// an agent, a hardware key or a terminal.
pub(crate) struct UnlockSources<'a> {
    /// Whether someone can answer a prompt: a terminal on stdin.
    pub(crate) interactive: bool,
    /// The master password stored in the OS keychain.
    pub(crate) keychain: &'a dyn Fn(&str) -> PasswordLookup,
    /// The unlock factors a live session-agent session holds for the vault.
    pub(crate) session: &'a dyn Fn(&str) -> Result<Option<UnlockFactors>, AgentError>,
    /// The vault's enrolled hardware key, as the connected factor.
    pub(crate) hardware_key: &'a dyn Fn(&HwKeyConfig) -> Result<ChallengeFactor, Error>,
    /// The phone-held key's answer a live session-agent session holds for
    /// the vault's current challenge: an external factor answering that
    /// one challenge, when the vault is phone-gated and the agent holds
    /// one. Reading the challenge from the vault file is prompt-free, so
    /// this may be consulted anywhere.
    pub(crate) phone_answer:
        &'a dyn Fn(&VaultConfig) -> Result<Option<ChallengeFactor>, AgentError>,
    /// The phone-held key as the link transport: answers come from the
    /// holder, pasted here or deposited with the agent. Building it asks
    /// nothing; it answers (or refuses with guidance) when keepass-ng
    /// issues the challenge.
    pub(crate) phone_transport: &'a dyn Fn(&VaultConfig) -> Result<ChallengeFactor, Error>,
    /// Ask for the master password.
    pub(crate) prompt: &'a dyn Fn(&str) -> String,
    /// Tell the user which source is about to open the vault.
    pub(crate) announce: &'a dyn Fn(PasswordSource),
}

/// One source's answer: a master password and, for a session, the
/// hardware-key factor it may hold.
struct Candidate {
    master_password: Zeroizing<String>,
    held_challenge_factor: Option<ChallengeFactor>,
    /// A phone-held key's answer from the session, when the vault is
    /// phone-gated and a session holds one for its current challenge.
    held_phone_answer: Option<ChallengeFactor>,
    source: PasswordSource,
}

/// Which challenge-response factor opens the vault in an attempt.
#[derive(Clone, Copy)]
pub(crate) enum ChallengeKey<'a> {
    /// The one the vault is enrolled with: held by the session when it
    /// holds it, else the device's.
    Enrolled,
    /// This key, whatever the registry or a session says — for the
    /// hardware-key commands, which choose the key themselves: the
    /// recovery secret, or none while the first key is enrolled.
    Given(Option<&'a ChallengeFactor>),
}

impl Candidate {
    /// What opens the vault. With the enrolled key, the registry decides
    /// whether the vault has one: a session's held factor is used only when
    /// it does, and otherwise the factor comes from the device — which is
    /// why the chain only hands out such a candidate where someone can
    /// touch the key.
    fn into_factors(
        self,
        config: &VaultConfig,
        sources: &UnlockSources,
        key: ChallengeKey,
    ) -> Result<VaultFactors, Error> {
        let challenge_factor = match (key, &config.hwkey, self.held_challenge_factor) {
            (ChallengeKey::Given(key), _, _) => key.cloned(),
            // A phone-gated vault: the session's answer when it holds one,
            // else the link transport — which prompts at a terminal and
            // refuses with guidance (after emitting the request) without
            // one, exactly where keepass-ng issues the challenge.
            (ChallengeKey::Enrolled, _, _) if config.phone_key.is_some() => {
                Some(match self.held_phone_answer {
                    Some(held) => held,
                    None => (sources.phone_transport)(config)?,
                })
            }
            (ChallengeKey::Enrolled, None, _) => None,
            // Held by the session, or the connected key the chain found
            // before it consulted the source of this candidate.
            (ChallengeKey::Enrolled, Some(_), Some(held)) => Some(held),
            // The chain hands out no such candidate; were there one, the
            // key would still come from the device and not be left out.
            (ChallengeKey::Enrolled, Some(hwkey), None) => Some((sources.hardware_key)(hwkey)?),
        };
        Ok(VaultFactors {
            master_password: self.master_password,
            challenge_factor,
        })
    }
}

/// The unlock chain: candidate master passwords in the order the sources
/// are consulted (passlane#65).
///
/// 1. **The session agent.** The only source guaranteed prompt-free, so it
///    is asked first: with a live session the vault opens with no keychain
///    dialog and no hardware-key prompt, from any context. An agent that
///    is configured but cannot be used is an error, never a silent
///    fallback to a prompt.
/// 2. **The keychain** — bounded when nobody could answer its dialog.
/// 3. **The password prompt** — only with a terminal.
///
/// A hardware-key factor comes from the session when it holds one, and
/// from the device otherwise. Without a terminal the device is never
/// asked: such a command fails at once instead of waiting for a touch.
/// At a terminal the device is looked for as soon as it is known to be
/// needed — before the keychain is read and before the master password is
/// asked for — so a key that is not connected ends the command with
/// nothing typed (passlane#184). Looking for it waits for nothing: the
/// touch comes later, when the vault issues its challenge.
struct Candidates<'a> {
    config: &'a VaultConfig,
    sources: &'a UnlockSources<'a>,
    key: ChallengeKey<'a>,
    stage: Stage,
    /// The vault's connected hardware key, once a source needed it: looked
    /// for once, and used by every later candidate.
    connected_key: Option<ChallengeFactor>,
    /// Why the candidates already handed out did not do, for the error
    /// that ends the chain.
    failures: Vec<(PasswordSource, Error)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Session,
    Keychain,
    Prompt,
    Done,
}

impl<'a> Candidates<'a> {
    fn new(config: &'a VaultConfig, sources: &'a UnlockSources<'a>, key: ChallengeKey<'a>) -> Self {
        // A fresh attempt: whether a phone answer backed the previous one
        // describes that one, not this.
        crate::session_agent::reset_phone_answer_backing();
        Self {
            config,
            sources,
            key,
            stage: Stage::Session,
            connected_key: None,
            failures: Vec::new(),
        }
    }

    /// The next candidate, or `Ok(None)` once every source has been tried.
    /// `Err` when the chain must stop and say why: an agent that is
    /// configured but unusable, or a prompt nobody could answer.
    fn next(&mut self) -> Result<Option<Candidate>, Error> {
        loop {
            match self.stage {
                Stage::Session => {
                    self.stage = Stage::Keychain;
                    if let Some(candidate) = self.session_candidate()? {
                        return Ok(Some(candidate));
                    }
                }
                Stage::Keychain => {
                    self.stage = Stage::Prompt;
                    if let Some(candidate) = self.keychain_candidate()? {
                        return Ok(Some(candidate));
                    }
                }
                Stage::Prompt => {
                    self.stage = Stage::Done;
                    return self.prompt_candidate();
                }
                Stage::Done => return Ok(None),
            }
        }
    }

    fn session_candidate(&mut self) -> Result<Option<Candidate>, Error> {
        // A phone-gated vault's answer comes from the same agent, keyed by
        // the vault's current challenge. An agent that is running but
        // cannot serve it is the same error as one that cannot serve the
        // password.
        let factors = match (self.sources.session)(&self.config.name) {
            Ok(factors) => factors,
            // No agent is running: it is optional infrastructure.
            Err(AgentError::NotRunning(_)) => None,
            // One is configured but cannot be used — unreachable, untrusted
            // or speaking another protocol dialect. Falling back would hide
            // that, and without a terminal hang on the prompt after it.
            Err(e) => return Err(crate::session_agent::to_error(e)),
        };
        let Some(factors) = factors else {
            // No session for this vault: a hardware-key vault then has
            // nothing left that could supply the key without a terminal,
            // and at one the key has to be connected for any other source
            // to be worth consulting.
            self.device_key(false)?;
            return Ok(None);
        };
        // A held phone answer is fetched only now that a session password
        // exists to use it with, and only for the enrolled key: fetching
        // consumes a single-use approval, and one fetched with no password
        // candidate to pair with (or for a caller-chosen recovery key)
        // would be burned for nothing — the next source asks again.
        let held_phone_answer =
            if self.config.phone_key.is_some() && matches!(self.key, ChallengeKey::Enrolled) {
                match (self.sources.phone_answer)(self.config) {
                    Ok(answer) => answer,
                    Err(AgentError::NotRunning(_)) => None,
                    Err(e) => return Err(crate::session_agent::to_error(e)),
                }
            } else {
                None
            };
        let held_challenge_factor = match factors.challenge_response {
            Some(ChallengeResponseMaterial::Secret { secret_hex }) => Some(
                ChallengeFactor::from_existing_secret_hex(secret_hex.expose())?,
            ),
            // The session holds the password only — a physical key's factor
            // cannot be held — so the key has to come from the device.
            None => self.device_key(true)?,
        };
        Ok(Some(Candidate {
            master_password: factors.master_password,
            held_challenge_factor,
            held_phone_answer,
            source: PasswordSource::SessionAgent,
        }))
    }

    fn keychain_candidate(&mut self) -> Result<Option<Candidate>, Error> {
        // Before the keychain is read: its permission dialog is a prompt
        // too, and answering it is wasted on a key that is not connected.
        let device_key = self.device_key(false)?;
        match (self.sources.keychain)(&self.config.name) {
            PasswordLookup::Found(master_password) => Ok(Some(Candidate {
                master_password,
                held_challenge_factor: device_key,
                held_phone_answer: None,
                source: PasswordSource::Keychain,
            })),
            PasswordLookup::Absent => Ok(None),
            // Without a terminal nobody can answer the keychain's permission
            // dialog: stop here and say so.
            PasswordLookup::TimedOut if !self.sources.interactive => {
                Err(self.with_failures(keychain_did_not_answer(self.config)))
            }
            // A keychain that could not be read is not a locked vault:
            // remember why, and let the next source have a turn.
            lookup => {
                let error = match lookup {
                    PasswordLookup::TimedOut => Error::new("the keychain did not answer"),
                    PasswordLookup::Failed(error) => error,
                    PasswordLookup::Found(_) | PasswordLookup::Absent => {
                        unreachable!("handled above")
                    }
                };
                self.failures.push((PasswordSource::Keychain, error));
                Ok(None)
            }
        }
    }

    fn prompt_candidate(&mut self) -> Result<Option<Candidate>, Error> {
        let device_key = self.device_key(false)?;
        if !self.sources.interactive {
            return Err(self.with_failures(no_terminal(self.config)));
        }
        for (source, error) in &self.failures {
            if *source == PasswordSource::Keychain {
                eprintln!("{}", stored_password_warning(self.config, self.key, error));
            }
        }
        Ok(Some(Candidate {
            master_password: Zeroizing::new((self.sources.prompt)(&self.config.name)),
            held_challenge_factor: device_key,
            held_phone_answer: None,
            source: PasswordSource::Prompt,
        }))
    }

    /// The vault's hardware key from the device, for a source that does
    /// not hold the factor itself — called before that source is consulted,
    /// so that nothing is read, asked or waited for on behalf of a key that
    /// cannot answer. `None` when the open needs no device: the vault has
    /// no hardware key, or the caller chose the key.
    ///
    /// Without a terminal nobody can touch the key, so a command that
    /// would need the device fails here and the device is not asked.
    /// `password_only` says whether a live session holds the master
    /// password but not the key. At a terminal the key is looked for,
    /// once: one that is not connected ends the chain with the lookup's
    /// own message, which names the vault and its key.
    fn device_key(&mut self, password_only: bool) -> Result<Option<ChallengeFactor>, Error> {
        // A key given by the caller (a recovery secret) needs no device,
        // and is not what this is about.
        if !matches!(self.key, ChallengeKey::Enrolled) {
            return Ok(None);
        }
        let Some(hwkey) = &self.config.hwkey else {
            return Ok(None);
        };
        if !self.sources.interactive {
            return Err(
                self.with_failures(hardware_key_needs_a_terminal(self.config, password_only))
            );
        }
        // A phone-held key answers the challenge of such a vault, not a
        // device (see `Candidate::into_factors`).
        if self.config.phone_key.is_some() {
            return Ok(None);
        }
        if self.connected_key.is_none() {
            self.connected_key = Some((self.sources.hardware_key)(hwkey)?);
        }
        Ok(self.connected_key.clone())
    }

    /// Add what the sources already tried, so the error names the real
    /// cause and not only the last thing that was missing.
    fn with_failures(&self, error: Error) -> Error {
        if self.failures.is_empty() {
            return error;
        }
        let tried: Vec<String> = self
            .failures
            .iter()
            .map(|(source, error)| format!("{source}: {}", error.message))
            .collect();
        Error::new(&format!(
            "{} Also tried: {}.",
            error.message,
            tried.join("; ")
        ))
    }
}

/// The warning before the password prompt when the keychain's password did
/// not do: it could not be read, or the vault did not open with it. The
/// second case gets the note of [`missing_factor_note`].
fn stored_password_warning(config: &VaultConfig, key: ChallengeKey, error: &Error) -> String {
    let note = missing_factor_note(config, key, error)
        .map(|note| format!(" {note}"))
        .unwrap_or_default();
    format!(
        "Warning: the master password stored for vault '{}' could not be used ({}); asking for \
         it instead.{note}",
        config.name, error.message
    )
}

/// What to add when the vault refused its key (passlane#146). A KeePass
/// file reports one failure for a wrong master password and for a missing
/// keyfile or challenge-response factor, so the password may be right and
/// a factor the registry does not record may be missing: a keyfile, a
/// hardware key, a phone-held key that was set up on another computer.
/// `None` for any other failure, when the registry records both kinds of
/// factor, and for a key the command chose itself — the hardware-key
/// commands have their own guidance for that (see
/// `hwkey::recovery_open_failure`).
fn missing_factor_note(config: &VaultConfig, key: ChallengeKey, error: &Error) -> Option<String> {
    if !matches!(key, ChallengeKey::Enrolled)
        || !passlane_core::vault::keepass_vault::is_key_refusal(error)
    {
        return None;
    }
    let mut unrecorded = Vec::new();
    if config.keyfile.is_none() {
        unrecorded.push("a keyfile");
    }
    if config.hwkey.is_none() && config.phone_key.is_none() {
        unrecorded.push("a hardware key");
        unrecorded.push("a phone-held key that was set up on another computer");
    }
    let (last, rest) = unrecorded.split_last()?;
    let factors = if rest.is_empty() {
        (*last).to_string()
    } else {
        format!("{} or {last}", rest.join(", "))
    };
    Some(format!(
        "The password may still be right: a KeePass file does not say which part of its key was \
         refused, and vault '{}' may need a second factor that is not recorded for it on this \
         computer ({factors}).",
        config.name
    ))
}

/// The error that ends the chain when the last source's factors did not
/// open the vault: the failure itself, with the note of
/// [`missing_factor_note`] when the vault refused its key.
fn last_failure(config: &VaultConfig, key: ChallengeKey, error: Error) -> Error {
    match missing_factor_note(config, key, &error) {
        Some(note) => Error::new(&format!("{}. {note}", error.message)),
        None => error,
    }
}

/// Why a vault with a hardware key does not open without a terminal: the
/// registry's hardware key is a device-backed one, and opening with it
/// means waiting for someone to touch it.
pub(crate) fn hardware_key_needs_a_terminal(config: &VaultConfig, password_only: bool) -> Error {
    let session_note = if password_only {
        " The live session for this vault holds its master password only, not its key factor: a \
         physical key's factor cannot be handed to the session agent."
    } else {
        ""
    };
    Error::new(&format!(
        "Vault '{}' is protected by a hardware key and needs it touched to open, but this \
         command is running without a terminal, so there is no one to touch the key. Run it \
         from a terminal with the key connected.{session_note}",
        config.name
    ))
}

fn no_terminal(config: &VaultConfig) -> Error {
    Error::new(&format!(
        "Vault '{0}' is locked and this command is running without a terminal, so the master \
         password cannot be asked for. From a terminal, run 'passlane --vault {0} unlock \
         --session' — the session agent then holds the unlock factors and commands like this \
         one open the vault with no prompt — or 'passlane --vault {0} unlock' to store the \
         password in the keychain.",
        config.name
    ))
}

fn keychain_did_not_answer(config: &VaultConfig) -> Error {
    Error::new(&format!(
        "The keychain did not answer within {} seconds while unlocking vault '{1}': most \
         likely a permission dialog is waiting for a click that no one can give without a \
         terminal. Run 'passlane --vault {1} unlock --session' from a terminal to open a \
         session the agent serves without the keychain, or answer the dialog once from a \
         terminal run of this command.",
        KEYCHAIN_TIMEOUT.as_secs(),
        config.name
    ))
}

/// Open the vault through the unlock chain, with the open itself injected:
/// whatever `open` returns for the first factors that work. The tests open
/// a real vault file; the hardware-key commands get the concrete
/// `KeepassVault` they need to re-key.
fn unlock_with<T>(
    config: &VaultConfig,
    sources: &UnlockSources,
    key: ChallengeKey,
    open: OpenVault<T>,
) -> Result<Unlocked<T>, Error> {
    let mut candidates = Candidates::new(config, sources, key);
    while let Some(candidate) = candidates.next()? {
        let source = candidate.source;
        let factors = candidate.into_factors(config, sources, key)?;
        (sources.announce)(source);
        // Whether the approval step failed describes one open: this one.
        crate::phone_key::take_approval_unanswered();
        match open(&factors) {
            Ok(vault) => {
                return Ok(Unlocked {
                    vault,
                    source,
                    factors,
                });
            }
            // The phone-held key's approval step ended without an answer:
            // a response that was refused (it answers another request, it
            // did not verify), a denied or expired request, a cancelled
            // paste — or, without a terminal, a request that is out, with
            // the error saying where the link is and what to do with it.
            // This source's master password was not shown to be wrong,
            // and the next source's would only ask the phone again, so
            // the chain ends here and the approval step's own message is
            // the whole error, said once (passlane#120, passlane#146).
            Err(error) if crate::phone_key::take_approval_unanswered() => {
                return Err(error);
            }
            Err(error) => {
                if source == PasswordSource::SessionAgent {
                    eprintln!(
                        "Warning: the session agent's factors did not open vault '{}': {}. \
                         Trying the other unlock sources; if the vault was re-keyed, drop the \
                         stale session with 'passlane sessions revoke'.",
                        config.name, error.message
                    );
                }
                candidates.failures.push((source, error));
            }
        }
    }
    Err(candidates
        .failures
        .pop()
        .map(|(_, error)| last_failure(config, key, error))
        .unwrap_or_else(|| Error::new(&format!("Vault '{}' could not be opened.", config.name))))
}

/// Run `use_sources` with the CLI's real unlock sources. They borrow
/// each other, so they are built and used in one scope.
fn with_real_sources<T>(
    vault: &str,
    interactive: bool,
    use_sources: impl FnOnce(&UnlockSources<'_>) -> T,
) -> T {
    let keychain_bound = (!interactive).then_some(KEYCHAIN_TIMEOUT);
    let keychain = move |vault: &str| keychain::lookup_master_password(vault, keychain_bound);
    let session = |vault: &str| crate::session_agent::unlock_factors(vault);
    // A key that is not connected is reported with the vault it opens.
    let hardware_key =
        |hwkey: &HwKeyConfig| passlane_core::hwkey::enrolled_key_factor(vault, hwkey);
    let phone_answer = |config: &VaultConfig| crate::session_agent::held_phone_answer(config);
    let phone_transport = |config: &VaultConfig| crate::phone_key::transport_key(config);
    let prompt = |vault: &str| ask_master_password(Some(&master_password_question(vault)));
    // On stderr, whatever the source: stdout carries only the command's
    // own output, so `list --json` stays parseable (issue #126).
    let announce = |source: PasswordSource| eprintln!("{}", unlock_notice(source));
    let sources = UnlockSources {
        interactive,
        keychain: &keychain,
        session: &session,
        hardware_key: &hardware_key,
        phone_answer: &phone_answer,
        phone_transport: &phone_transport,
        prompt: &prompt,
        announce: &announce,
    };
    use_sources(&sources)
}

/// The question the unlock chain asks the master password with. It names
/// the vault, since any command can target another one with `--vault`.
fn master_password_question(vault: &str) -> String {
    format!("Master password of vault '{vault}':")
}

/// The progress line of an unlock attempt. It is a notice, not output:
/// the caller prints it on stderr.
fn unlock_notice(source: PasswordSource) -> &'static str {
    if source == PasswordSource::SessionAgent {
        "Unlocking vault via the session agent..."
    } else {
        "Unlocking vault..."
    }
}

/// Whether someone can answer a prompt: a terminal on stdin — the same
/// rule the agent policy uses to tell an owner from an agent context. The
/// keychain's dialog and a hardware key's touch are prompts too, and are
/// treated the same way.
pub(crate) fn at_a_terminal() -> bool {
    std::io::stdin().is_terminal()
}

/// Open the current vault through the unlock chain with the
/// challenge-response key `key`, letting `open` turn the factors that work
/// into whatever the caller needs.
fn open_through_chain<T>(
    key: ChallengeKey<'_>,
    open: impl Fn(&str, &str, Option<String>, Option<&ChallengeFactor>) -> Result<T, Error>,
) -> Result<Unlocked<T>, Error> {
    let config = vault_registry::current()?;
    with_real_sources(&config.name, at_a_terminal(), |sources| {
        let open = |factors: &VaultFactors| {
            open(
                &factors.master_password,
                &config.path,
                config.keyfile.clone(),
                factors.challenge_factor.as_ref(),
            )
        };
        unlock_with(&config, sources, key, &open)
    })
    .map_err(|error| {
        // The way forward, for a vault whose registry entry records no
        // second factor (passlane#230): it needs a look at the paired
        // phones, so it is added here, not in the injected chain.
        if !error.message.contains(MISSING_FACTOR_MARK) {
            return error;
        }
        let active = vault_registry::get_active().as_deref() == Some(config.name.as_str());
        match recording_hint(
            &config,
            key,
            crate::actions::hwkey::a_phone_is_paired(),
            active,
        ) {
            Some(hint) => Error::new(&format!("{} {hint}", error.message)),
            None => error,
        }
    })
}

/// What [`missing_factor_note`] says, as [`open_through_chain`] looks for it.
const MISSING_FACTOR_MARK: &str = "may need a second factor that is not recorded";

/// The way forward after [`missing_factor_note`], for a vault registered
/// here with no second factor (passlane#230): `hwkey use` records the
/// factor the file already has, proved by one open, and changes nothing in
/// the file. With a phone paired here the phone is named, since that is
/// the factor of a vault set up on another computer; with none paired
/// both are, as `hwkey use --phone` pairs the phone (passlane#232).
fn recording_hint(
    config: &VaultConfig,
    key: ChallengeKey,
    phone_paired: bool,
    active: bool,
) -> Option<String> {
    if !matches!(key, ChallengeKey::Enrolled)
        || config.hwkey.is_some()
        || config.phone_key.is_some()
    {
        return None;
    }
    let command = |command: &str| {
        if active {
            format!("passlane {command}")
        } else {
            format!("passlane --vault {} {command}", config.name)
        }
    };
    Some(if phone_paired {
        format!(
            "If the key on your phone protects it, '{}' records that with one approval; the \
             vault file is not changed.",
            command("hwkey use --phone")
        )
    } else {
        format!(
            "If a key on your phone protects it, run '{}', which pairs the phone first; if a \
             hardware key does, connect it and run '{}'. The vault file is not changed.",
            command("hwkey use --phone"),
            command("hwkey use")
        )
    })
}

/// Open the current vault and remember where its factors came from (see
/// [`last_unlock_source`]).
pub(crate) fn unlock() -> Result<Box<dyn Vault>, Error> {
    let unlocked = unlock_reporting_factors()?;
    set_last_unlock_source(unlocked.source);
    Ok(unlocked.vault)
}

/// [`unlock`], also returning the factors that opened the vault:
/// `unlock --session` hands them to the agent.
pub(crate) fn unlock_reporting_factors() -> Result<Unlocked<Box<dyn Vault>>, Error> {
    let unlocked = unlock_keepass(ChallengeKey::Enrolled)?;
    kdf::hint_after_unlock(&unlocked.vault);
    Ok(Unlocked {
        vault: Box::new(unlocked.vault),
        source: unlocked.source,
        factors: unlocked.factors,
    })
}

/// The vault's enrolled challenge-response factor, resolved directly: the
/// hardware key as a connected YubiKey, the phone-held key as the link
/// transport. For the commands that open the vault themselves (`passwd`,
/// the completion-cache build) rather than through the unlock chain.
pub(crate) fn enrolled_challenge_factor(
    config: &VaultConfig,
) -> Result<Option<ChallengeFactor>, Error> {
    if let Some(hwkey) = &config.hwkey {
        return passlane_core::hwkey::enrolled_key_factor(&config.name, hwkey).map(Some);
    }
    if config.phone_key.is_some() {
        return Ok(Some(crate::phone_key::transport_key(config)?));
    }
    Ok(None)
}

/// The current vault as the concrete [`KeepassVault`], opened through the
/// unlock chain with the challenge-response key the caller chose — for
/// the hardware-key commands, which re-key it. Every source gets its turn
/// until one opens the vault, as for any command.
pub(crate) fn unlock_keepass(key: ChallengeKey<'_>) -> Result<Unlocked<KeepassVault>, Error> {
    open_through_chain(key, KeepassVault::open_with_challenge_factor)
}

/// The current vault opened through the unlock chain by `open`, which
/// brings its own challenge-response factor for each master password the
/// chain tries (`hwkey use --phone`: a fresh phone responder per attempt,
/// so a stale stored password tried first does not use up the open).
pub(crate) fn unlock_keepass_opening(
    open: impl Fn(&str, &str, Option<String>) -> Result<KeepassVault, Error>,
) -> Result<Unlocked<KeepassVault>, Error> {
    open_through_chain(ChallengeKey::Given(None), |password, path, keyfile, _| {
        open(password, path, keyfile)
    })
}

pub fn copy_to_clipboard(value: &str) {
    if let Err(e) = Clipboard::new().and_then(|mut ctx| ctx.set_text(value)) {
        eprintln!("Failed to copy to clipboard: {}", e);
    }
}

/// The process's clipboard handle, created once and kept alive for the
/// process's life (passlane#93, review round 3): on X11, clipboard
/// content lives only as long as an owning process serves it — dropping
/// the handle right after a copy would make the success notice a lie on
/// exactly the setups that have no clipboard manager to inherit the
/// content. macOS, Windows and Wayland hold the content in the
/// OS/compositor, so the lifetime matters only on X11, where the
/// interactive ceremonies (pairing, enrollment, the approval prompt)
/// outlive the paste by design. Short-lived commands (`approvals
/// link`) still rely on the platform's persistence — a clipboard
/// manager, or the OS-held clipboard everywhere else; passlane will
/// not fork a daemon for that.
static CLIPBOARD: Mutex<Option<Clipboard>> = Mutex::new(None);

/// Run `f` with the process's clipboard handle, creating it once; the
/// handle is kept in [`CLIPBOARD`] afterwards, so the copy outlives
/// this call. Nothing happens when the platform has no clipboard.
fn with_clipboard(f: impl FnOnce(&mut Clipboard)) {
    let mut guard = CLIPBOARD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if guard.is_none() {
        *guard = Clipboard::new().ok();
    }
    if let Some(ctx) = guard.as_mut() {
        f(ctx);
    }
}

/// Copy an approval link to the clipboard at the moment it is printed
/// (passlane#93), with a one-line notice — request links and pairing
/// links alike: the exact bytes the command just printed, so the desk
/// ceremony needs no terminal selection (wrapped lines, adjacent QR
/// rows and two-line selections were the whole recurring failure
/// class). The printed link and QR stay the source of truth; the
/// clipboard is the exact paste path.
///
/// - **Interactive terminals only**: a real TTY, exactly where the
///   paste-prompt is. Headless and agent runs never touch the
///   clipboard — their link is relayed from stdout, not pasted.
/// - **No clearing timer**, unlike password copies: an approval link
///   is HPKE ciphertext sealed to the paired phone, nonce-guarded by
///   the replay store and expiring in minutes — not a secret worth
///   scrubbing the clipboard for. A pairing link is the exception: its
///   fragment carries the raw pairing secret, so the pairing ceremony
///   clears the clipboard when it ends (if the link is still there).
/// - **A platform without a working clipboard degrades silently**: the
///   printed link is still there; a failure warning would only be
///   noise next to it.
pub(crate) fn copy_approval_link(link: &str) {
    if copy_approval_link_quietly(link) {
        eprintln!("Approval link copied to the clipboard.");
    }
}

/// [`copy_approval_link`] without its notice, for a caller that says so
/// itself, where the link is printed (the approval block). Returns
/// whether the link is on the clipboard.
pub(crate) fn copy_approval_link_quietly(link: &str) -> bool {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        return false;
    }
    let mut copied = false;
    with_clipboard(|ctx| copied = ctx.set_text(link).is_ok());
    copied
}

/// Clear the clipboard, but only if it still holds exactly `expected`
/// (passlane#93 review: a pairing link's fragment carries the raw
/// pairing secret, so the copy that carried it must not outlive the
/// ceremony — while anything the person copied since is theirs and
/// stays). Silent on every failure: a clipboard that cannot be read or
/// cleared is the platform's business, and the printed link is still
/// the source of truth.
pub(crate) fn clear_clipboard_if_it_holds(expected: &str) {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        return;
    }
    with_clipboard(|ctx| {
        if ctx.get_text().is_ok_and(|current| current == expected) {
            let _ = ctx.clear();
        }
    });
}

/// The two flags the Ctrl+C handler of the timed copy works with.
struct CopyInterruptFlags {
    /// True whenever no timed copy is running. Ctrl+C then ends the process.
    idle: Arc<AtomicBool>,
    /// Set by a Ctrl+C that arrives during a timed copy. It ends the wait.
    interrupted: Arc<AtomicBool>,
}

static CLIPBOARD_COPY_FLAGS: LazyLock<CopyInterruptFlags> = LazyLock::new(|| CopyInterruptFlags {
    idle: Arc::new(AtomicBool::new(true)),
    interrupted: Arc::new(AtomicBool::new(false)),
});
static CLIPBOARD_COPY_HANDLER: OnceLock<Result<(), String>> = OnceLock::new();

/// Installs the process-wide Ctrl+C handler, once per process. Every later
/// call returns the result of that first attempt.
///
/// The handler is never removed, and while it is installed the operating
/// system no longer ends the process on Ctrl+C. So it decides for every
/// interrupt: during a timed copy it ends the wait, and at any other time it
/// ends the process, so a command that runs later in the same process (in
/// the REPL) can still be stopped. The line editor and the interactive
/// prompts are not affected: they read Ctrl+C as a key, with the terminal's
/// signal generation off, so no interrupt reaches the handler.
fn install_interrupt_handler() -> Result<(), String> {
    CLIPBOARD_COPY_HANDLER
        .get_or_init(|| register_interrupt_handler(&CLIPBOARD_COPY_FLAGS))
        .clone()
}

/// On Unix the handler is for SIGINT alone: SIGTERM and SIGHUP keep their
/// default action, also during a timed copy. (ctrlc cannot do that here: the
/// session agent enables its `termination` feature, and cargo builds one
/// ctrlc for the workspace, so a ctrlc handler would take those two as well.)
#[cfg(unix)]
fn register_interrupt_handler(flags: &CopyInterruptFlags) -> Result<(), String> {
    use signal_hook::consts::SIGINT;
    // The two actions run in this order. Outside a timed copy the first one
    // ends the process the way an unhandled SIGINT does, so the parent sees
    // a process killed by SIGINT. During a timed copy it does nothing and
    // the second one flags the wait.
    signal_hook::flag::register_conditional_default(SIGINT, Arc::clone(&flags.idle))
        .map_err(|error| error.to_string())?;
    signal_hook::flag::register(SIGINT, Arc::clone(&flags.interrupted))
        .map_err(|error| error.to_string())?;
    Ok(())
}

#[cfg(not(unix))]
fn register_interrupt_handler(flags: &CopyInterruptFlags) -> Result<(), String> {
    let idle = Arc::clone(&flags.idle);
    let interrupted = Arc::clone(&flags.interrupted);
    ctrlc::set_handler(move || {
        if !interrupt_timed_copy_unless_idle(&idle, &interrupted) {
            // The status a shell reports for an interrupted command.
            std::process::exit(130);
        }
    })
    .map_err(|error| error.to_string())
}

/// What the ctrlc handler does with one interrupt: during a timed copy it
/// flags the wait and returns true; otherwise it returns false and the
/// handler ends the process.
#[cfg(not(unix))]
fn interrupt_timed_copy_unless_idle(idle: &AtomicBool, interrupted: &AtomicBool) -> bool {
    if idle.load(Ordering::SeqCst) {
        false
    } else {
        interrupted.store(true, Ordering::SeqCst);
        true
    }
}

/// The span in which Ctrl+C belongs to a timed copy: from just before the
/// value is put on the clipboard until it has been cleared again. Dropping
/// the window hands Ctrl+C back, so every way out of the copy closes it.
struct TimedCopyWindow;

impl TimedCopyWindow {
    fn open() -> Self {
        let flags = &*CLIPBOARD_COPY_FLAGS;
        flags.interrupted.store(false, Ordering::SeqCst);
        flags.idle.store(false, Ordering::SeqCst);
        TimedCopyWindow
    }

    /// Waits for `timeout`, or until Ctrl+C. Returns whether it was Ctrl+C.
    fn wait(&self, timeout: Duration) -> bool {
        // Wait in 100ms increments so we notice the interrupt quickly.
        let step = Duration::from_millis(100);
        let mut elapsed = Duration::ZERO;
        let interrupted = &CLIPBOARD_COPY_FLAGS.interrupted;
        while elapsed < timeout && !interrupted.load(Ordering::SeqCst) {
            std::thread::sleep(step);
            elapsed += step;
        }
        interrupted.load(Ordering::SeqCst)
    }
}

impl Drop for TimedCopyWindow {
    fn drop(&mut self) {
        CLIPBOARD_COPY_FLAGS.idle.store(true, Ordering::SeqCst);
    }
}

/// Copies `value` to the clipboard, says so (`"<what> copied to clipboard!
/// Clipboard will be cleared in <timeout_secs> seconds."`), then waits
/// `timeout_secs` seconds (or until Ctrl+C) and clears the clipboard if its
/// content still matches. `what` names the value, for example `"Password"`.
///
/// The line is printed only once the value is on the clipboard: when the
/// clipboard or the Ctrl+C handler cannot be set up, the reason goes to
/// stderr and nothing claims a copy.
/// This function **blocks** for the timeout duration.
pub fn copy_to_clipboard_timed(what: &str, value: &str, timeout_secs: u64) {
    let mut ctx = match Clipboard::new() {
        Ok(ctx) => ctx,
        Err(e) => {
            eprintln!("Failed to access clipboard: {}", e);
            return;
        }
    };
    if let Err(error) = install_interrupt_handler() {
        eprintln!(
            "Failed to install Ctrl+C handler: {}. Nothing was copied to the clipboard.",
            error
        );
        return;
    }

    let window = TimedCopyWindow::open();
    if let Err(e) = ctx.set_text(value) {
        eprintln!("Failed to copy to clipboard: {}", e);
        return;
    }
    println!(
        "{} copied to clipboard! Clipboard will be cleared in {} seconds.",
        what, timeout_secs
    );

    window.wait(Duration::from_secs(timeout_secs));

    // Clear clipboard if it still holds the password we put there.
    let result: Result<(), ()> = (|| {
        let current = ctx.get_text().map_err(|_| ())?;
        if current == value {
            ctx.clear().map_err(|_| ())?;
        }
        Ok(())
    })();
    if result.is_err() {
        log::debug!("Failed to clear clipboard after timeout");
    }
    drop(window);
}

pub trait UnlockingAction {
    fn execute(&self) -> Result<Option<String>, Error> {
        let mut vault = unlock()?;
        // Ensure completion cache exists when vault is open
        crate::completion_cache::ensure_cache_from_vault(&vault);
        self.run_with_vault(&mut vault)
    }

    fn run_with_vault(&self, _: &mut Box<dyn Vault>) -> Result<Option<String>, Error> {
        Ok(Some("Success".to_string()))
    }
}

#[derive(Debug, PartialEq)]
pub enum ItemType {
    Credential,
    Payment,
    Note,
    Totp,
}

impl ItemType {
    pub fn new_from_args(matches: &ArgMatches) -> ItemType {
        if matches.get_one::<bool>("payments").map_or(false, |v| *v) {
            ItemType::Payment
        } else if matches.get_one("notes").map_or(false, |v| *v) {
            ItemType::Note
        } else if matches.get_one("otp").map_or(false, |v| *v) {
            ItemType::Totp
        } else {
            ItemType::Credential
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault_registry::set_current;
    use passlane_agent::protocol::SecretString;
    use passlane_core::vault::entities::Credential;
    use passlane_core::vault::vault_trait::PasswordVault;
    use std::cell::Cell;
    use std::path::PathBuf;
    use std::sync::{Mutex, MutexGuard, OnceLock};

    const PASSWORD: &str = "chain-master-password";
    /// The HMAC-SHA1 secret of the test vault's challenge-response slot.
    const SLOT_SECRET: &str = "0102030405060708090a0b0c0d0e0f1011121314";

    /// The current vault is process-global: tests that set it take turns.
    static CURRENT: Mutex<()> = Mutex::new(());

    /// A vault file with one credential, created once per test binary.
    /// With `keyed`, it is protected by a challenge-response factor — a
    /// secret-backed one, the stand-in for a hardware key no test can
    /// touch. Nothing here writes to the file afterwards.
    fn vault_file(keyed: bool) -> &'static str {
        static PLAIN: OnceLock<String> = OnceLock::new();
        static KEYED: OnceLock<String> = OnceLock::new();
        let slot = if keyed { &KEYED } else { &PLAIN };
        slot.get_or_init(|| {
            let dir: &'static tempfile::TempDir = Box::leak(Box::new(tempfile::tempdir().unwrap()));
            let path: PathBuf = dir.path().join("vault.kdbx");
            let path = path.to_str().unwrap().to_string();
            let factor = keyed.then(|| {
                ChallengeFactor::from_secret_hex(SLOT_SECRET).expect("a valid slot secret")
            });
            let mut vault =
                KeepassVault::new_with_challenge_factor(&path, PASSWORD, None, factor.as_ref())
                    .expect("create vault");
            vault
                .save_one_credential(Credential::new(
                    None,
                    "entry-pw",
                    "github.com",
                    "alice",
                    None,
                    None,
                ))
                .expect("seed vault");
            path
        })
    }

    /// Make the test vault current; hold the guard for the test's length.
    /// `phone` makes it phone-gated instead of hardware-key gated (the
    /// same vault file: the factor is the slot secret either way, and the
    /// phone key's answers are computed from it in the tests).
    fn use_vault(keyed: bool) -> MutexGuard<'static, ()> {
        use_vault_as(keyed, false)
    }

    fn use_vault_as(keyed: bool, phone: bool) -> MutexGuard<'static, ()> {
        assert!(
            !(keyed && phone),
            "a vault has one challenge-response factor: use keyed or phone, not both"
        );
        let guard = CURRENT
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        set_current(VaultConfig {
            name: "chain-test".to_string(),
            // A phone-gated vault is the keyed file with the registry
            // saying the factor is held elsewhere.
            path: vault_file(keyed || phone).to_string(),
            keyfile: None,
            hwkey: keyed.then_some(HwKeyConfig {
                slot: 1,
                serial: None,
            }),
            phone_key: phone.then_some(crate::vault_registry::PhoneKeyConfig {
                holder_kid: "0123456789abcdef".to_string(),
                vault_uid: None,
                enrolled_at: 1,
            }),
        });
        guard
    }

    /// The chain against the current vault's real file, opening it with
    /// the key the vault is enrolled with.
    fn unlock_test(sources: &UnlockSources) -> Result<Unlocked<Box<dyn Vault>>, Error> {
        unlock_test_with(ChallengeKey::Enrolled, sources)
    }

    fn unlock_test_with(
        key: ChallengeKey<'_>,
        sources: &UnlockSources,
    ) -> Result<Unlocked<Box<dyn Vault>>, Error> {
        let config = vault_registry::current().unwrap();
        let path = vault_file(config.hwkey.is_some() || config.phone_key.is_some());
        let open = |factors: &VaultFactors| {
            KeepassVault::open_with_challenge_factor(
                &factors.master_password,
                path,
                config.keyfile.clone(),
                factors.challenge_factor.as_ref(),
            )
            .map(|vault| Box::new(vault) as Box<dyn Vault>)
        };
        unlock_with(&config, sources, key, &open)
    }

    /// What the chain reports when nothing opens the vault.
    fn unlock_error(sources: &UnlockSources, why: &str) -> Error {
        match unlock_test(sources) {
            Ok(_) => panic!("{why}"),
            Err(error) => error,
        }
    }

    /// A live session's answer for the test vault: its real master
    /// password, holding the key factor or not.
    fn session_with(
        key_factor: bool,
    ) -> impl Fn(&str) -> Result<Option<UnlockFactors>, AgentError> {
        move |vault| {
            assert_eq!(
                vault, "chain-test",
                "the session is asked about the current vault"
            );
            Ok(Some(UnlockFactors {
                master_password: Zeroizing::new(PASSWORD.to_string()),
                challenge_response: key_factor.then(|| ChallengeResponseMaterial::Secret {
                    secret_hex: SecretString::new(SLOT_SECRET),
                }),
                expires_at: Some(1_800_000_000),
            }))
        }
    }

    fn wrong_session() -> impl Fn(&str) -> Result<Option<UnlockFactors>, AgentError> {
        |_| {
            Ok(Some(UnlockFactors {
                master_password: Zeroizing::new("re-keyed-since".to_string()),
                challenge_response: None,
                expires_at: None,
            }))
        }
    }

    fn no_session() -> impl Fn(&str) -> Result<Option<UnlockFactors>, AgentError> {
        |_| Ok(None)
    }

    fn no_agent() -> impl Fn(&str) -> Result<Option<UnlockFactors>, AgentError> {
        |_| Err(AgentError::NotRunning("no socket path configured".into()))
    }

    fn stored(password: &'static str) -> impl Fn(&str) -> PasswordLookup {
        move |_| PasswordLookup::Found(Zeroizing::new(password.to_string()))
    }

    fn no_prompt() -> impl Fn(&str) -> String {
        |_| panic!("no one can answer a prompt here")
    }

    fn nothing_announced() -> impl Fn(PasswordSource) {
        |_| {}
    }

    /// No session-held phone answer: what most tests want.
    fn no_phone_answer() -> impl Fn(&VaultConfig) -> Result<Option<ChallengeFactor>, AgentError> {
        |_| Ok(None)
    }

    /// A session's held phone answer: computed from the slot secret, the
    /// way the real source computes it from the agent's stored answer.
    fn held_phone_answer() -> impl Fn(&VaultConfig) -> Result<Option<ChallengeFactor>, AgentError> {
        move |config| {
            let seed = crate::phone_key::kdf_seed::read_kdf_seed(&config.path)
                .map_err(|e| AgentError::Protocol(e.message))?;
            let answer = crate::phone_key::tests::hmac_sha1(&slot_secret_bytes(), &seed);
            Ok(Some(crate::phone_key::fixed_key(
                config,
                crate::phone_key::FixedAnswer::new(seed, zeroize::Zeroizing::new(answer.to_vec())),
            )))
        }
    }

    /// The phone-held key as the link transport would give it: a
    /// fixed-answer key computed from the slot secret, so the tests can
    /// open with it wherever the chain reaches for the transport.
    fn phone_transport() -> impl Fn(&VaultConfig) -> Result<ChallengeFactor, Error> {
        move |config| {
            let seed = crate::phone_key::kdf_seed::read_kdf_seed(&config.path)?;
            let answer = crate::phone_key::tests::hmac_sha1(&slot_secret_bytes(), &seed);
            Ok(crate::phone_key::fixed_key(
                config,
                crate::phone_key::FixedAnswer::new(seed, zeroize::Zeroizing::new(answer.to_vec())),
            ))
        }
    }

    /// The slot secret as key bytes: the hex string keepass decodes.
    fn slot_secret_bytes() -> Vec<u8> {
        passlane_approval::encoding::hex_decode(SLOT_SECRET).expect("valid hex")
    }

    /// The vault's key as a connected device would give it — simulated,
    /// counting how often the chain reaches for it.
    fn device_key(calls: &Cell<usize>) -> impl Fn(&HwKeyConfig) -> Result<ChallengeFactor, Error> {
        move |hwkey| {
            assert_eq!(hwkey.slot, 1);
            calls.set(calls.get() + 1);
            Ok(ChallengeFactor::Virtual {
                secret_hex: SLOT_SECRET.to_string(),
            })
        }
    }

    /// A phone-held key whose approval step ends without an answer, the
    /// way the link transport ends it: with `refusal`. Counts how often
    /// it was asked.
    struct NoAnswer {
        asked: std::sync::Arc<std::sync::atomic::AtomicUsize>,
        refusal: crate::phone_key::ResponseError,
    }

    impl crate::phone_key::ResponseSource for NoAnswer {
        fn respond(
            &self,
            _: &crate::phone_key::PhoneRequest,
        ) -> Result<crate::phone_key::Answer, crate::phone_key::ResponseError> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(self.refusal.clone())
        }
    }

    fn approval_refused(
        asked: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
        refusal: crate::phone_key::ResponseError,
    ) -> impl Fn(&VaultConfig) -> Result<ChallengeFactor, Error> {
        let asked = asked.clone();
        move |config| {
            crate::phone_key::open_key(
                config,
                std::sync::Arc::new(NoAnswer {
                    asked: asked.clone(),
                    refusal: refusal.clone(),
                }),
            )
        }
    }

    /// The link transport's refusal without a terminal: the request is
    /// out, and the guidance for it is the error.
    fn approval_elsewhere(
        asked: &std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> impl Fn(&VaultConfig) -> Result<ChallengeFactor, Error> {
        approval_refused(
            asked,
            crate::phone_key::ResponseError::Unavailable(
                "Approve on your phone, then re-run this command.".into(),
            ),
        )
    }

    /// A phone that answers every challenge with 20 bytes that are not
    /// the vault's: the approval step succeeds and the vault refuses its
    /// key, as it does for a wrong master password.
    struct WrongAnswer;

    impl crate::phone_key::ResponseSource for WrongAnswer {
        fn respond(
            &self,
            _: &crate::phone_key::PhoneRequest,
        ) -> Result<crate::phone_key::Answer, crate::phone_key::ResponseError> {
            Ok(crate::phone_key::Answer {
                response: zeroize::Zeroizing::new(vec![7; crate::phone_key::ANSWER_LEN]),
                origin: crate::phone_key::AnswerOrigin::LinkTransport,
                grant: crate::phone_key::AnswerGrant::Once,
            })
        }
    }

    /// passlane#120: without a terminal, a phone-held key answers with
    /// "approve, then re-run". That ends the chain: the error is that
    /// guidance alone — not wrapped in "Also tried", not followed by the
    /// no-terminal error of the prompt — and the phone is asked once,
    /// although the keychain holds a password too.
    #[test]
    fn an_approval_left_pending_ends_the_chain_with_its_guidance_alone() {
        let _guard = use_vault_as(false, true);
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sources = UnlockSources {
            interactive: false,
            keychain: &stored(PASSWORD),
            session: &session_with(false),
            hardware_key: &|_| panic!("a phone-gated vault has no device"),
            phone_answer: &no_phone_answer(),
            phone_transport: &approval_elsewhere(&asked),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let error = unlock_error(&sources, "nobody approved");
        assert_eq!(
            error.message,
            "Approve on your phone, then re-run this command."
        );
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the keychain's password does not ask the phone a second time"
        );
        assert!(
            !crate::phone_key::take_approval_unanswered(),
            "the chain read the mark"
        );
    }

    /// Every way the approval step ends without an answer, in the words
    /// the link transport ends it with.
    fn refusals() -> Vec<(crate::phone_key::ResponseError, &'static str)> {
        use crate::phone_key::ResponseError::{Denied, Unavailable};
        vec![
            (
                Unavailable(
                    "That approval response answers request c5ecffce… (already approved and \
                     used); this prompt waits for request da0c18b4… (open vault 'chain-test'). \
                     It was not used, and nothing was spent. Run the command again."
                        .into(),
                ),
                "That approval response answers request c5ecffce… (already approved and used); \
                 this prompt waits for request da0c18b4… (open vault 'chain-test'). It was not \
                 used, and nothing was spent. Run the command again.",
            ),
            (
                Unavailable("The approval response was not accepted: malformed envelope".into()),
                "The approval response was not accepted: malformed envelope",
            ),
            (Denied("not now".into()), "The approval was denied: not now"),
            (
                Unavailable(
                    "The approval for open vault 'chain-test' expired at 08:03. Run the command \
                     again."
                        .into(),
                ),
                "The approval for open vault 'chain-test' expired at 08:03. Run the command again.",
            ),
            (
                Unavailable("The approval was cancelled: nothing was pasted.".into()),
                "The approval was cancelled: nothing was pasted.",
            ),
        ]
    }

    /// passlane#146: at a terminal, with the master password in the
    /// keychain, an approval step that ends without an answer ends the
    /// command with its own message. The stored password is not blamed
    /// and not asked for again (the prompt panics), and the phone is
    /// asked once.
    #[test]
    fn a_failed_approval_ends_the_chain_for_a_keychain_candidate() {
        let _guard = use_vault_as(false, true);
        for (refusal, message) in refusals() {
            let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let sources = UnlockSources {
                interactive: true,
                keychain: &stored(PASSWORD),
                session: &no_session(),
                hardware_key: &|_| panic!("a phone-gated vault has no device"),
                phone_answer: &no_phone_answer(),
                phone_transport: &approval_refused(&asked, refusal),
                prompt: &|_| panic!("the stored password was not shown to be wrong"),
                announce: &nothing_announced(),
            };
            let error = unlock_error(&sources, "the approval step gave no answer");
            assert_eq!(error.message, message);
            assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
        }
    }

    /// The same for a session agent's candidate: neither the keychain nor
    /// the prompt gets a turn, and the phone is asked once.
    #[test]
    fn a_failed_approval_ends_the_chain_for_an_agent_candidate() {
        let _guard = use_vault_as(false, true);
        for interactive in [true, false] {
            for (refusal, message) in refusals() {
                let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
                let sources = UnlockSources {
                    interactive,
                    keychain: &|_| panic!("the session's password was not shown to be wrong"),
                    session: &session_with(false),
                    hardware_key: &|_| panic!("a phone-gated vault has no device"),
                    phone_answer: &no_phone_answer(),
                    phone_transport: &approval_refused(&asked, refusal),
                    prompt: &no_prompt(),
                    announce: &nothing_announced(),
                };
                let error = unlock_error(&sources, "the approval step gave no answer");
                assert_eq!(error.message, message);
                assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
            }
        }
    }

    /// And for the typed password: the refusal is the whole error, with no
    /// note about a factor that may be missing.
    #[test]
    fn a_failed_approval_ends_the_chain_for_a_typed_password() {
        let _guard = use_vault_as(false, true);
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sources = UnlockSources {
            interactive: true,
            keychain: &|_| PasswordLookup::Absent,
            session: &no_session(),
            hardware_key: &|_| panic!("a phone-gated vault has no device"),
            phone_answer: &no_phone_answer(),
            phone_transport: &approval_refused(
                &asked,
                crate::phone_key::ResponseError::Denied("not now".into()),
            ),
            prompt: &|_| PASSWORD.to_string(),
            announce: &nothing_announced(),
        };
        let error = unlock_error(&sources, "the approval was denied");
        assert_eq!(error.message, "The approval was denied: not now");
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// The control: an approval that was answered, on a vault that then
    /// refuses its key, is no failure of the approval step. A wrong stored
    /// password still falls through to the prompt, and the phone is asked
    /// again for the typed one.
    #[test]
    fn a_wrong_stored_password_of_a_phone_gated_vault_still_falls_through_to_the_prompt() {
        let _guard = use_vault_as(false, true);
        let prompted = Cell::new(0);
        let sources = UnlockSources {
            interactive: true,
            keychain: &stored("changed-elsewhere"),
            session: &no_session(),
            hardware_key: &|_| panic!("a phone-gated vault has no device"),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            prompt: &|_| {
                prompted.set(prompted.get() + 1);
                PASSWORD.to_string()
            },
            announce: &nothing_announced(),
        };
        let unlocked = unlock_test(&sources).expect("the owner's password opens the vault");
        assert_eq!(unlocked.source, PasswordSource::Prompt);
        assert_eq!(prompted.get(), 1);
    }

    /// A phone whose answer is not the vault's: the vault refuses its key,
    /// which the chain cannot tell from a wrong password — every source
    /// has its turn, as before.
    #[test]
    fn an_answer_the_vault_refuses_does_not_end_the_chain() {
        let _guard = use_vault_as(false, true);
        let prompted = Cell::new(0);
        let sources = UnlockSources {
            interactive: true,
            keychain: &stored(PASSWORD),
            session: &no_session(),
            hardware_key: &|_| panic!("a phone-gated vault has no device"),
            phone_answer: &no_phone_answer(),
            phone_transport: &|config| {
                crate::phone_key::open_key(config, std::sync::Arc::new(WrongAnswer))
            },
            prompt: &|_| {
                prompted.set(prompted.get() + 1);
                PASSWORD.to_string()
            },
            announce: &nothing_announced(),
        };
        let error = unlock_error(&sources, "the phone's answer is not the vault's");
        assert_eq!(prompted.get(), 1);
        // Both factors of this vault are known to the registry except a
        // keyfile, so that is the one the error can point at.
        assert_eq!(
            error.message,
            "Incorrect key. The password may still be right: a KeePass file does not say which \
             part of its key was refused, and vault 'chain-test' may need a second factor that \
             is not recorded for it on this computer (a keyfile)."
        );
    }

    fn config_with(keyfile: bool, hwkey: bool, phone: bool) -> VaultConfig {
        VaultConfig {
            name: "work".to_string(),
            path: "/nowhere/work.kdbx".to_string(),
            keyfile: keyfile.then(|| "/nowhere/work.key".to_string()),
            hwkey: hwkey.then_some(HwKeyConfig {
                slot: 1,
                serial: None,
            }),
            phone_key: phone.then_some(crate::vault_registry::PhoneKeyConfig {
                holder_kid: "0123456789abcdef".to_string(),
                vault_uid: None,
                enrolled_at: 1,
            }),
        }
    }

    fn key_refusal() -> Error {
        Error::new(&keepass_ng::DatabaseKeyError::IncorrectKey.to_string())
    }

    /// passlane#146: a vault that refuses its key may be missing a factor
    /// the registry does not record, and the note names those — only
    /// those, and only for a key refusal with the enrolled key.
    #[test]
    fn a_key_refusal_names_the_factors_the_registry_does_not_record() {
        let note = |config: &VaultConfig| {
            missing_factor_note(config, ChallengeKey::Enrolled, &key_refusal())
        };
        assert_eq!(
            note(&config_with(false, false, false)).unwrap(),
            "The password may still be right: a KeePass file does not say which part of its key \
             was refused, and vault 'work' may need a second factor that is not recorded for it \
             on this computer (a keyfile, a hardware key or a phone-held key that was set up on \
             another computer)."
        );
        let with_keyfile = note(&config_with(true, false, false)).unwrap();
        assert!(
            with_keyfile.ends_with(
                "(a hardware key or a phone-held key that was set up on another computer)."
            ),
            "{with_keyfile}"
        );
        for (hwkey, phone) in [(true, false), (false, true)] {
            let keyed = note(&config_with(false, hwkey, phone)).unwrap();
            assert!(keyed.ends_with("on this computer (a keyfile)."), "{keyed}");
            assert_eq!(note(&config_with(true, hwkey, phone)), None);
        }

        let plain = config_with(false, false, false);
        // Not for a failure that is no key refusal, …
        assert_eq!(
            missing_factor_note(
                &plain,
                ChallengeKey::Enrolled,
                &Error::new("the keychain did not answer")
            ),
            None
        );
        // … and not for a key the command chose: `hwkey remove --secret`
        // tells a refused recovery secret by the bare key refusal.
        assert_eq!(
            missing_factor_note(&plain, ChallengeKey::Given(None), &key_refusal()),
            None
        );
        let unchanged = last_failure(&plain, ChallengeKey::Given(None), key_refusal());
        assert!(passlane_core::vault::keepass_vault::is_key_refusal(
            &unchanged
        ));
    }

    /// passlane#230: after the note, the way forward — `hwkey use` — for a
    /// vault registered with no second factor; the phone when one is
    /// paired here, the phone and the hardware key otherwise.
    #[test]
    fn a_vault_registered_without_a_factor_is_told_how_to_record_one() {
        let plain = config_with(false, false, false);
        assert_eq!(
            recording_hint(&plain, ChallengeKey::Enrolled, true, false).unwrap(),
            "If the key on your phone protects it, 'passlane --vault work hwkey use --phone' \
             records that with one approval; the vault file is not changed."
        );
        assert_eq!(
            recording_hint(&plain, ChallengeKey::Enrolled, false, true).unwrap(),
            "If a key on your phone protects it, run 'passlane hwkey use --phone', which pairs \
             the phone first; if a hardware key does, connect it and run 'passlane hwkey use'. \
             The vault file is not changed."
        );
        // A keyfile alone leaves a second factor possible.
        assert!(
            recording_hint(
                &config_with(true, false, false),
                ChallengeKey::Enrolled,
                true,
                true
            )
            .is_some()
        );
        // Not when a factor is recorded, nor for a key the command chose.
        for (hwkey, phone) in [(true, false), (false, true)] {
            let keyed = config_with(false, hwkey, phone);
            assert_eq!(
                recording_hint(&keyed, ChallengeKey::Enrolled, true, true),
                None
            );
        }
        assert_eq!(
            recording_hint(&plain, ChallengeKey::Given(None), true, true),
            None
        );
        // The mark it is added after is what the note says.
        let note = missing_factor_note(&plain, ChallengeKey::Enrolled, &key_refusal()).unwrap();
        assert!(note.contains(MISSING_FACTOR_MARK), "{note}");
    }

    #[test]
    fn the_stored_password_warning_says_why_and_what_may_be_missing() {
        let plain = config_with(false, false, false);
        assert_eq!(
            stored_password_warning(
                &plain,
                ChallengeKey::Enrolled,
                &Error::new("the keychain did not answer")
            ),
            "Warning: the master password stored for vault 'work' could not be used (the \
             keychain did not answer); asking for it instead."
        );
        assert_eq!(
            stored_password_warning(&plain, ChallengeKey::Enrolled, &key_refusal()),
            "Warning: the master password stored for vault 'work' could not be used (Incorrect \
             key); asking for it instead. The password may still be right: a KeePass file does \
             not say which part of its key was refused, and vault 'work' may need a second \
             factor that is not recorded for it on this computer (a keyfile, a hardware key or \
             a phone-held key that was set up on another computer)."
        );
    }

    /// The chain's last failure carries the note: a password that was
    /// typed and refused is the final error of a vault that may be
    /// missing a factor.
    #[test]
    fn a_refused_typed_password_ends_with_the_note_about_a_missing_factor() {
        let _guard = use_vault(false);
        let sources = UnlockSources {
            interactive: true,
            keychain: &stored("changed-elsewhere"),
            session: &no_session(),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("no hardware key is enrolled"),
            prompt: &|_| "mistyped".to_string(),
            announce: &nothing_announced(),
        };
        let error = unlock_error(&sources, "neither password is the vault's");
        assert!(
            error.message.starts_with(
                "Incorrect key. The password may still be right: a KeePass file does not say"
            ),
            "{}",
            error.message
        );
        assert!(
            error.message.ends_with(
                "(a keyfile, a hardware key or a phone-held key that was set up on another \
                 computer)."
            ),
            "{}",
            error.message
        );
    }

    #[test]
    fn a_live_session_opens_a_hardware_key_vault_with_nothing_else_involved() {
        let _guard = use_vault(true);
        let sources = UnlockSources {
            interactive: false,
            keychain: &|_| panic!("a live session must not be shadowed by the keychain"),
            session: &session_with(true),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("the session holds the key factor: no device is needed"),
            prompt: &no_prompt(),
            announce: &|source| assert_eq!(source, PasswordSource::SessionAgent),
        };
        let unlocked = unlock_test(&sources).expect("the session opens the vault");
        assert_eq!(unlocked.source, PasswordSource::SessionAgent);
        assert_eq!(
            unlocked.vault.grep(None).len(),
            1,
            "the vault really opened"
        );
    }

    #[test]
    fn a_live_session_opens_a_password_only_vault_the_same_way() {
        let _guard = use_vault(false);
        let sources = UnlockSources {
            interactive: false,
            keychain: &|_| panic!("a live session must not be shadowed by the keychain"),
            session: &session_with(false),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("no hardware key is enrolled"),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let unlocked = unlock_test(&sources).expect("the session opens the vault");
        assert_eq!(unlocked.source, PasswordSource::SessionAgent);
    }

    #[test]
    fn the_registry_decides_whether_a_vault_has_a_hardware_key() {
        // A session may carry a key factor the registry on this machine
        // knows nothing about; the vault file is what is opened, with the
        // factors the registry says it takes.
        let _guard = use_vault(false);
        let sources = UnlockSources {
            interactive: false,
            keychain: &|_| panic!("a live session must not be shadowed by the keychain"),
            session: &session_with(true),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("no hardware key is enrolled"),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let unlocked = unlock_test(&sources).expect("the password alone opens the vault");
        assert!(unlocked.factors.challenge_factor.is_none());
    }

    /// What the real lookup says of a key that is not connected.
    const KEY_NOT_CONNECTED: &str = "The hardware key of vault 'chain-test' (slot 1) is not \
                                     connected.";

    /// The vault's hardware key, not connected: the lookup fails the way
    /// the real one does, counting how often the chain reaches for it.
    fn missing_key(calls: &Cell<usize>) -> impl Fn(&HwKeyConfig) -> Result<ChallengeFactor, Error> {
        move |_| {
            calls.set(calls.get() + 1);
            Err(Error::new(KEY_NOT_CONNECTED))
        }
    }

    #[test]
    fn at_a_terminal_a_key_that_is_not_connected_ends_the_unlock_before_anything_is_asked() {
        let _guard = use_vault(true);
        // With no session for the vault, and with no agent at all.
        let sessions: [&dyn Fn(&str) -> Result<Option<UnlockFactors>, AgentError>; 2] =
            [&no_session(), &no_agent()];
        for session in sessions {
            let device_calls = Cell::new(0);
            let sources = UnlockSources {
                interactive: true,
                keychain: &|_| panic!("the keychain must not be read: the key is not connected"),
                session,
                phone_answer: &no_phone_answer(),
                phone_transport: &phone_transport(),
                hardware_key: &missing_key(&device_calls),
                prompt: &|_| panic!("the password must not be asked for: the key is missing"),
                announce: &|_| panic!("nothing opens the vault"),
            };
            let error = unlock_error(&sources, "the key is not connected");
            assert_eq!(error.message, KEY_NOT_CONNECTED);
            assert_eq!(device_calls.get(), 1, "the key was looked for once");
        }
    }

    #[test]
    fn the_key_is_looked_for_before_the_keychain_and_the_prompt() {
        let _guard = use_vault(true);
        let events = std::cell::RefCell::new(Vec::new());
        let sources = UnlockSources {
            interactive: true,
            keychain: &|_| {
                events.borrow_mut().push("keychain");
                PasswordLookup::Found(Zeroizing::new("changed-since".to_string()))
            },
            session: &no_session(),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| {
                events.borrow_mut().push("key");
                Ok(ChallengeFactor::Virtual {
                    secret_hex: SLOT_SECRET.to_string(),
                })
            },
            prompt: &|_| {
                events.borrow_mut().push("prompt");
                PASSWORD.to_string()
            },
            announce: &nothing_announced(),
        };
        let unlocked = unlock_test(&sources).expect("the typed password opens the vault");
        assert_eq!(unlocked.source, PasswordSource::Prompt);
        assert!(unlocked.factors.challenge_factor.is_some());
        // First, and once: the stale keychain password and the typed one
        // are both tried with the key that was found.
        assert_eq!(*events.borrow(), ["key", "keychain", "prompt"]);
    }

    #[test]
    fn a_session_that_holds_the_factor_opens_the_vault_with_no_key_connected() {
        let _guard = use_vault(true);
        let device_calls = Cell::new(0);
        let sources = UnlockSources {
            interactive: true,
            keychain: &|_| panic!("a live session must not be shadowed by the keychain"),
            session: &session_with(true),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &missing_key(&device_calls),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let unlocked = unlock_test(&sources).expect("the session's factors open the vault");
        assert_eq!(unlocked.source, PasswordSource::SessionAgent);
        assert_eq!(device_calls.get(), 0, "the session holds the factor");
    }

    #[test]
    fn a_session_holding_only_the_password_needs_the_key_connected() {
        let _guard = use_vault(true);
        let device_calls = Cell::new(0);
        let sources = UnlockSources {
            interactive: true,
            keychain: &|_| panic!("the keychain must not be read: the key is not connected"),
            session: &session_with(false),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &missing_key(&device_calls),
            prompt: &no_prompt(),
            announce: &|_| panic!("nothing opens the vault"),
        };
        let error = unlock_error(&sources, "the key is not connected");
        assert_eq!(error.message, KEY_NOT_CONNECTED);
        assert_eq!(device_calls.get(), 1);
    }

    #[test]
    fn a_stale_session_that_held_the_factor_leaves_the_key_to_be_found_before_the_keychain() {
        let _guard = use_vault(true);
        let device_calls = Cell::new(0);
        // A session from before the master password changed: it holds the
        // factor, so no key is needed for its attempt — only after it.
        let stale = |_: &str| {
            Ok(Some(UnlockFactors {
                master_password: Zeroizing::new("re-keyed-since".to_string()),
                challenge_response: Some(ChallengeResponseMaterial::Secret {
                    secret_hex: SecretString::new(SLOT_SECRET),
                }),
                expires_at: None,
            }))
        };
        let announced = Cell::new(0);
        let sources = UnlockSources {
            interactive: true,
            keychain: &|_| panic!("the keychain must not be read: the key is not connected"),
            session: &stale,
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &missing_key(&device_calls),
            prompt: &no_prompt(),
            announce: &|_| announced.set(announced.get() + 1),
        };
        let error = unlock_error(&sources, "the key is not connected");
        assert_eq!(error.message, KEY_NOT_CONNECTED);
        assert_eq!(announced.get(), 1, "the session's factors had their turn");
        assert_eq!(device_calls.get(), 1);
    }

    #[test]
    fn a_key_the_command_chooses_is_not_looked_for_on_the_device() {
        // `hwkey remove --secret` with the key lost: the recovery secret
        // opens the vault, and the device that is not there is not asked.
        let _guard = use_vault(true);
        let device_calls = Cell::new(0);
        let recovery = ChallengeFactor::from_existing_secret_hex(SLOT_SECRET).unwrap();
        let sources = UnlockSources {
            interactive: true,
            keychain: &stored(PASSWORD),
            session: &no_session(),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &missing_key(&device_calls),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let unlocked = unlock_test_with(ChallengeKey::Given(Some(&recovery)), &sources)
            .expect("the recovery secret opens the vault");
        assert_eq!(unlocked.source, PasswordSource::Keychain);
        assert_eq!(device_calls.get(), 0);
    }

    #[test]
    fn a_session_holding_only_the_password_leaves_the_key_to_a_terminal() {
        let _guard = use_vault(true);
        let device_calls = Cell::new(0);
        let sources = UnlockSources {
            interactive: true,
            keychain: &|_| panic!("a live session must not be shadowed by the keychain"),
            session: &session_with(false),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &device_key(&device_calls),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let unlocked = unlock_test(&sources).expect("the key at the terminal opens the vault");
        assert_eq!(unlocked.source, PasswordSource::SessionAgent);
        assert_eq!(device_calls.get(), 1, "the key came from the device, once");
    }

    #[test]
    fn without_a_terminal_a_session_without_the_key_factor_fails_before_anything_waits() {
        let _guard = use_vault(true);
        let sources = UnlockSources {
            interactive: false,
            keychain: &|_| panic!("nothing may wait on the keychain: the key cannot be had"),
            session: &session_with(false),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("nobody can touch the key: the device must not be asked"),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let error = unlock_error(&sources, "no key factor, no terminal: fail fast");
        assert!(error.message.contains("hardware key"), "{}", error.message);
        assert!(
            error.message.contains("master password only"),
            "{}",
            error.message
        );
        assert!(
            error.message.contains("without a terminal"),
            "{}",
            error.message
        );
    }

    #[test]
    fn without_a_terminal_a_hardware_key_vault_with_no_session_never_waits_on_the_keychain() {
        let _guard = use_vault(true);
        let sources = UnlockSources {
            interactive: false,
            keychain: &|_| panic!("the stored password cannot open the vault without the key"),
            session: &no_session(),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("nobody can touch the key"),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let error = unlock_error(&sources, "fail fast");
        assert!(error.message.contains("hardware key"), "{}", error.message);
        assert!(
            !error.message.contains("master password only"),
            "no session exists: {}",
            error.message
        );
    }

    #[test]
    fn without_a_terminal_a_locked_vault_fails_with_guidance_not_a_prompt() {
        let _guard = use_vault(false);
        let sources = UnlockSources {
            interactive: false,
            keychain: &|_| PasswordLookup::Absent,
            session: &no_session(),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("no hardware key is enrolled"),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let error = unlock_error(&sources, "nothing can open the vault");
        assert!(
            error.message.contains("without a terminal"),
            "{}",
            error.message
        );
        assert!(
            error
                .message
                .contains("'passlane --vault chain-test unlock --session'"),
            "{}",
            error.message
        );
        assert!(
            error
                .message
                .contains("'passlane --vault chain-test unlock'"),
            "{}",
            error.message
        );
    }

    #[test]
    fn without_a_terminal_a_keychain_that_does_not_answer_ends_the_unlock() {
        let _guard = use_vault(false);
        let sources = UnlockSources {
            interactive: false,
            keychain: &|_| PasswordLookup::TimedOut,
            session: &no_session(),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("no hardware key is enrolled"),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let error = unlock_error(&sources, "the keychain never answers");
        assert!(
            error.message.contains(&format!(
                "did not answer within {} seconds",
                KEYCHAIN_TIMEOUT.as_secs()
            )),
            "{}",
            error.message
        );
    }

    #[test]
    fn a_stale_session_falls_through_to_the_keychain() {
        let _guard = use_vault(false);
        let sources = UnlockSources {
            interactive: false,
            keychain: &stored(PASSWORD),
            session: &wrong_session(),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("no hardware key is enrolled"),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let unlocked = unlock_test(&sources).expect("the keychain still opens the vault");
        assert_eq!(unlocked.source, PasswordSource::Keychain);
    }

    #[test]
    fn a_stale_keychain_password_falls_through_to_the_prompt() {
        let _guard = use_vault(false);
        let sources = UnlockSources {
            interactive: true,
            keychain: &stored("changed-elsewhere"),
            session: &no_session(),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("no hardware key is enrolled"),
            prompt: &|_| PASSWORD.to_string(),
            announce: &nothing_announced(),
        };
        let unlocked = unlock_test(&sources).expect("the owner's password opens the vault");
        assert_eq!(unlocked.source, PasswordSource::Prompt);
    }

    #[test]
    fn an_agent_that_is_configured_but_unusable_is_an_error_not_a_fallback() {
        let _guard = use_vault(false);
        type Broken = fn() -> AgentError;
        let unusable: [(&str, Broken); 4] = [
            ("PASSLANE_AGENT_SOCK", || {
                AgentError::NotListening(PathBuf::from("/run/user/501/passlane-agent.sock"))
            }),
            ("PASSLANE_AGENT_SOCK", || {
                AgentError::Protocol("untrusted socket".into())
            }),
            ("Restart passlane-agent", || AgentError::VersionMismatch {
                agent: 1,
                client: 2,
            }),
            ("PASSLANE_AGENT_SOCK", || {
                AgentError::Io(std::io::Error::other("connection reset"))
            }),
        ];
        for (hint, broken) in unusable {
            let sources = UnlockSources {
                interactive: false,
                keychain: &|_| panic!("a configured agent is not silently skipped"),
                session: &|_| Err(broken()),
                phone_answer: &no_phone_answer(),
                phone_transport: &phone_transport(),
                hardware_key: &|_| panic!("no hardware key is enrolled"),
                prompt: &no_prompt(),
                announce: &nothing_announced(),
            };
            let reported = unlock_error(&sources, "the agent's problem is the error");
            assert!(
                reported.message.starts_with("session agent error:"),
                "{}",
                reported.message
            );
            assert!(reported.message.contains(hint), "{}", reported.message);
        }
    }

    #[test]
    fn with_no_agent_at_all_the_keychain_comes_next() {
        let _guard = use_vault(false);
        let sources = UnlockSources {
            interactive: false,
            keychain: &stored(PASSWORD),
            session: &no_agent(),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("no hardware key is enrolled"),
            prompt: &no_prompt(),
            announce: &|source| assert_eq!(source, PasswordSource::Keychain),
        };
        let unlocked = unlock_test(&sources).expect("the agent is optional");
        assert_eq!(unlocked.source, PasswordSource::Keychain);
    }

    #[test]
    fn a_keychain_that_cannot_be_read_is_named_in_the_failure() {
        let _guard = use_vault(false);
        let sources = UnlockSources {
            interactive: false,
            keychain: &|_| PasswordLookup::Failed(Error::new("keychain locked")),
            session: &no_session(),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("no hardware key is enrolled"),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let error = unlock_error(&sources, "nothing opened the vault");
        assert!(
            error.message.contains("without a terminal"),
            "{}",
            error.message
        );
        assert!(
            error
                .message
                .contains("Also tried: the keychain: keychain locked"),
            "{}",
            error.message
        );
    }

    #[test]
    fn the_enrolled_key_is_never_resolved_unattended() {
        // `hwkey remove` opens the vault through the chain like any command.
        let _guard = use_vault(true);
        let sources = UnlockSources {
            interactive: false,
            keychain: &|_| panic!("nothing may wait on the keychain"),
            session: &session_with(false),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("nobody can touch the key"),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let config = vault_registry::current().unwrap();
        match Candidates::new(&config, &sources, ChallengeKey::Enrolled).next() {
            Err(error) => assert!(error.message.contains("hardware key"), "{}", error.message),
            Ok(_) => panic!("the key factor is missing and cannot be asked for"),
        }
    }

    #[test]
    fn a_key_the_command_chooses_needs_neither_a_terminal_nor_a_held_factor() {
        // `hwkey remove --secret` opens with the recovery secret the owner
        // typed in: no device is involved, whatever the registry says.
        let _guard = use_vault(true);
        let recovery = ChallengeFactor::from_existing_secret_hex(SLOT_SECRET).unwrap();
        let sources = UnlockSources {
            interactive: false,
            keychain: &|_| panic!("a live session supplies the password"),
            session: &session_with(false),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("the given key is used: no device is needed"),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let unlocked = unlock_test_with(ChallengeKey::Given(Some(&recovery)), &sources)
            .expect("the given key opens the vault");
        assert_eq!(unlocked.source, PasswordSource::SessionAgent);
    }

    #[test]
    fn a_stale_session_does_not_shadow_the_keychain_for_a_chosen_key_either() {
        // `hwkey add` opens the not-yet-keyed vault with no challenge
        // response: a stale session gives way to the keychain.
        let _guard = use_vault(false);
        let sources = UnlockSources {
            interactive: false,
            keychain: &stored(PASSWORD),
            session: &wrong_session(),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("no hardware key is enrolled yet"),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let unlocked = unlock_test_with(ChallengeKey::Given(None), &sources)
            .expect("the keychain opens the vault");
        assert_eq!(unlocked.source, PasswordSource::Keychain);
    }

    // -- a phone-gated vault through the same chain (#53) -----------------------

    #[test]
    fn a_held_phone_answer_opens_the_vault_from_any_context() {
        let _guard = use_vault_as(false, true);
        let sources = UnlockSources {
            interactive: false,
            keychain: &|_| panic!("a held answer plus the session's password must suffice"),
            session: &session_with(false),
            phone_answer: &held_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("no hardware key is enrolled"),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let unlocked = unlock_test(&sources).expect("the held answer opens the vault");
        assert_eq!(unlocked.source, PasswordSource::SessionAgent);
        assert_eq!(
            unlocked.vault.grep(None).len(),
            1,
            "the vault really opened"
        );
    }

    #[test]
    fn without_a_held_answer_the_phone_is_asked_where_the_challenge_happens() {
        // Interactive: the transport (here: a fixed-answer stand-in) is
        // built by the chain and answers inside the open.
        let _guard = use_vault_as(false, true);
        let sources = UnlockSources {
            interactive: true,
            keychain: &stored(PASSWORD),
            session: &no_session(),
            phone_answer: &no_phone_answer(),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("no hardware key is enrolled"),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let unlocked = unlock_test(&sources).expect("the phone answers the challenge");
        assert_eq!(unlocked.source, PasswordSource::Keychain);
    }

    #[test]
    fn an_answer_without_a_session_password_stays_held_for_the_next_source() {
        // No session at all (so no password from it), but the agent holds
        // an answer: the chain must not even FETCH it — fetching consumes
        // a single-use approval, and with no session password to pair it
        // with, the fetch would burn it for nothing. The keychain's
        // password plus the transport (which takes the held answer
        // exactly once) opens the vault without a terminal.
        let _guard = use_vault_as(false, true);
        let sources = UnlockSources {
            interactive: false,
            keychain: &stored(PASSWORD),
            session: &no_session(),
            phone_answer: &|_| panic!("no answer may be fetched without a password to use it with"),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("no hardware key is enrolled"),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let unlocked = unlock_test(&sources).expect("the held answer serves the keychain too");
        assert_eq!(unlocked.source, PasswordSource::Keychain);
    }

    #[test]
    fn a_caller_given_key_never_fetches_a_held_answer() {
        // Recovery chose its own factor — the backed-up secret — so the
        // open uses exactly it: a held answer must not be fetched (and
        // so cannot fail it); the fetch is for the enrolled key alone.
        let _guard = use_vault_as(false, true);
        let recovery = ChallengeFactor::from_existing_secret_hex(SLOT_SECRET).unwrap();
        let sources = UnlockSources {
            interactive: false,
            keychain: &stored(PASSWORD),
            session: &no_session(),
            phone_answer: &|_| panic!("a given key fetches no held answer"),
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("no hardware key is enrolled"),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let unlocked = unlock_test_with(ChallengeKey::Given(Some(&recovery)), &sources)
            .expect("the keychain opens the vault with the given recovery key");
        assert_eq!(unlocked.source, PasswordSource::Keychain);
    }

    #[test]
    fn a_stale_held_answer_falls_through_to_the_next_source() {
        // The vault was re-keyed since the answer was approved: it no
        // longer opens anything, and the chain moves on exactly as for a
        // stale session password.
        let _guard = use_vault_as(false, true);
        let stale = |config: &VaultConfig| {
            let seed = crate::phone_key::kdf_seed::read_kdf_seed(&config.path)
                .map_err(|e| AgentError::Protocol(e.message))?;
            let wrong = crate::phone_key::tests::hmac_sha1(&[0x77u8; 20], &seed);
            Ok(Some(crate::phone_key::fixed_key(
                config,
                crate::phone_key::FixedAnswer::new(seed, zeroize::Zeroizing::new(wrong.to_vec())),
            )))
        };
        let sources = UnlockSources {
            interactive: true,
            keychain: &stored(PASSWORD),
            session: &no_session(),
            phone_answer: &stale,
            phone_transport: &phone_transport(),
            hardware_key: &|_| panic!("no hardware key is enrolled"),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let unlocked =
            unlock_test(&sources).expect("the stale answer falls through to the transport");
        assert_eq!(unlocked.source, PasswordSource::Keychain);
    }

    #[test]
    fn a_phone_gated_vault_never_waits_for_a_hardware_key_touch() {
        // The unattended fail-fast is about device-backed keys; a
        // phone-gated vault's factor comes over the link transport, which
        // refuses with guidance instead of blocking.
        let _guard = use_vault_as(false, true);
        let sources = UnlockSources {
            interactive: false,
            keychain: &stored(PASSWORD),
            session: &no_session(),
            phone_answer: &no_phone_answer(),
            phone_transport: &|_| {
                Err(Error::new(
                    "the phone-held key needs an approval; re-run this command",
                ))
            },
            hardware_key: &|_| panic!("no hardware key is enrolled"),
            prompt: &no_prompt(),
            announce: &nothing_announced(),
        };
        let error = unlock_error(&sources, "the transport's refusal is the chain's error");
        assert!(
            error.message.contains("re-run this command"),
            "{}",
            error.message
        );
        assert!(
            !error.message.contains("hardware key"),
            "a phone-gated vault is not a hardware-key vault: {error}"
        );
    }

    /// Every unlock source has its own progress line, and each is one
    /// line: `with_real_sources` prints it on stderr, so the stdout of
    /// `list --json` is the JSON alone (issue #126).
    #[test]
    fn every_unlock_source_has_a_one_line_notice() {
        assert_eq!(
            unlock_notice(PasswordSource::Keychain),
            "Unlocking vault..."
        );
        assert_eq!(unlock_notice(PasswordSource::Prompt), "Unlocking vault...");
        assert_eq!(
            unlock_notice(PasswordSource::SessionAgent),
            "Unlocking vault via the session agent..."
        );
    }

    /// The ctrlc handler of the platforms without signal-hook's handler.
    #[cfg(not(unix))]
    #[test]
    fn ctrl_c_only_interrupts_an_active_timed_clipboard_copy() {
        let idle = AtomicBool::new(true);
        let interrupted = AtomicBool::new(false);

        assert!(!interrupt_timed_copy_unless_idle(&idle, &interrupted));
        assert!(!interrupted.load(Ordering::SeqCst));

        idle.store(false, Ordering::SeqCst);
        assert!(interrupt_timed_copy_unless_idle(&idle, &interrupted));
        assert!(interrupted.load(Ordering::SeqCst));
    }

    /// Not a test of its own: the process that the signal tests below
    /// start. It installs the real Ctrl+C handler, waits inside a timed-copy
    /// window as `copy_to_clipboard_timed` does (without a clipboard, which
    /// a test machine may not have), and then idles outside it.
    #[cfg(unix)]
    #[test]
    #[ignore = "helper process of the Ctrl+C tests"]
    fn interrupt_handler_child_process() {
        if std::env::var_os(INTERRUPT_CHILD_ENV).is_none() {
            return;
        }
        install_interrupt_handler().expect("the Ctrl+C handler installs");
        let window = TimedCopyWindow::open();
        println!("waiting");
        let interrupted = window.wait(Duration::from_secs(30));
        drop(window);
        println!("interrupted={interrupted}");
        println!("idle");
        // Bounded, so a parent that never interrupts does not leave it behind.
        std::thread::sleep(Duration::from_secs(30));
        println!("survived");
    }

    #[cfg(unix)]
    const INTERRUPT_CHILD_ENV: &str = "PASSLANE_TEST_INTERRUPT_CHILD";

    /// A started `interrupt_handler_child_process` and the lines it prints.
    #[cfg(unix)]
    struct InterruptChild {
        child: std::process::Child,
        lines: std::io::Lines<std::io::BufReader<std::process::ChildStdout>>,
    }

    #[cfg(unix)]
    impl InterruptChild {
        fn start() -> Self {
            use std::io::{BufRead, BufReader};
            use std::process::{Command, Stdio};

            let mut child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "actions::tests::interrupt_handler_child_process",
                    "--ignored",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(INTERRUPT_CHILD_ENV, "1")
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let lines = BufReader::new(child.stdout.take().unwrap()).lines();
            InterruptChild { child, lines }
        }

        /// Reads the child's output up to the line that ends with `marker`.
        /// libtest writes its own lines around the child's, and may put its
        /// "test <name> ... " prefix in front of the first: match by suffix.
        fn wait_for(&mut self, marker: &str) {
            for line in self.lines.by_ref() {
                let line = line.unwrap();
                assert!(
                    !line.ends_with("survived"),
                    "the child ran to its end while waiting for '{marker}'"
                );
                if line.ends_with(marker) {
                    return;
                }
            }
            panic!("the child ended before printing '{marker}'");
        }

        fn send(&self, signal: libc::c_int) {
            let pid = self.child.id() as libc::pid_t;
            assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
        }

        /// The signal that ended the child, if one did.
        fn ended_by(mut self) -> Option<libc::c_int> {
            use std::os::unix::process::ExitStatusExt;
            self.child.wait().unwrap().signal()
        }
    }

    /// The installed handler, in a real process with real signals: SIGINT
    /// during a timed copy ends the wait and the process goes on (to clear
    /// the clipboard); SIGINT after it ends the process, as without a
    /// handler, instead of being swallowed.
    #[cfg(unix)]
    #[test]
    fn an_interrupt_ends_a_timed_copy_and_the_process_only_outside_one() {
        let mut child = InterruptChild::start();

        child.wait_for("waiting");
        let started = std::time::Instant::now();
        child.send(libc::SIGINT);
        child.wait_for("interrupted=true");
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the interrupt ended the wait early"
        );

        child.wait_for("idle");
        child.send(libc::SIGINT);
        assert_eq!(
            child.ended_by(),
            Some(libc::SIGINT),
            "outside a timed copy the interrupt ends the process"
        );
    }

    /// The handler is for Ctrl+C alone. SIGTERM keeps its default action
    /// during a timed copy: it ends the process, as SIGTERM, and is not
    /// taken for an interrupt of the wait.
    #[cfg(unix)]
    #[test]
    fn a_termination_signal_during_a_timed_copy_still_ends_the_process() {
        let mut child = InterruptChild::start();

        child.wait_for("waiting");
        child.send(libc::SIGTERM);
        assert_eq!(child.ended_by(), Some(libc::SIGTERM));
    }

    /// And outside a timed copy, with the handler installed, SIGTERM is not
    /// turned into another signal.
    #[cfg(unix)]
    #[test]
    fn a_termination_signal_after_a_timed_copy_ends_the_process_as_itself() {
        let mut child = InterruptChild::start();

        child.wait_for("waiting");
        child.send(libc::SIGINT);
        child.wait_for("idle");
        child.send(libc::SIGTERM);
        assert_eq!(child.ended_by(), Some(libc::SIGTERM));
    }
}
