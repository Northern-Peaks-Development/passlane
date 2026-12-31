//! The link transport for phone-held keys.
//!
//! A request is sealed to the holder (the pinned approver that keeps the
//! vault's secret) and shown as a terminal QR plus a link; the answer comes
//! back as a signed response. How it returns depends on the context:
//!
//! - **Interactive terminal** — the response is pasted into this process,
//!   verified, and used at once.
//! - **Opening a vault without a terminal** — the link is printed (stdout,
//!   for an agent to relay) and the command exits with guidance, said
//!   once (passlane#120). The owner approves; `passlane approve
//!   --response` hands the answer to the session agent; re-running the
//!   command finds it there.
//! - **Saving, or enrolling a phone-held key, without a terminal** — the
//!   seed each needs only exists inside its write (the enrollment's one
//!   approval is minted there, passlane#89), so the command cannot exit
//!   and resume. It prints the link, says once on stderr what to do and
//!   until when it waits, and waits for `passlane approve --response` to
//!   deposit the answer with the session agent.
//!
//! In every case the answer exists only in memory: here, or in the agent.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use passlane_approval::keys::PeerPin;
use passlane_approval::message::Operation;
use passlane_core::vault::entities::Error;
use zeroize::Zeroizing;

use super::sheet::looks_like_sheet_secret;
use super::{Answer, AnswerGrant, AnswerOrigin, PhoneRequest, ResponseError, ResponseSource};
use crate::approvals::display::{self, DisplayOptions, Qr};
use crate::approvals::pending::{PendingStore, RequestKind, RequestState};
use crate::approvals::{
    self, ApproveOutcome, Disposition, EmittedRequest, KeyCustody, RequestTarget,
};

/// How often a waiting command looks for its answer.
const POLL_INTERVAL: Duration = Duration::from_millis(500);

/// Answers already held in memory elsewhere in this login session — the
/// session agent in production, a map in tests.
pub(crate) trait AnswerStore: Send + Sync {
    /// The answer held for exactly this vault and challenge (lower-case
    /// hex), if any, with the holding session's expiry when it is a
    /// timed one that keeps holding the answer after this take. A
    /// single-use answer is consumed by this call and has no expiry.
    fn take(&self, vault: &str, challenge_hex: &str) -> Option<(Zeroizing<Vec<u8>>, Option<u64>)>;

    /// Whether anything is running that could hold an answer at all.
    fn is_running(&self) -> bool;

    /// The vault's file carries this challenge now (lower-case hex), as
    /// read when the vault is opened: timed answers held for an earlier
    /// version of the file can go. Stores that hold nothing across
    /// commands have nothing to do.
    fn vault_challenge(&self, _vault: &str, _challenge_hex: &str) {}

    /// Hold an answer for later commands (the deposit-offer,
    /// passlane#77; a timed-scoped approval, passlane#94): starts an
    /// agent when none is running and that is allowed, and holds for
    /// `secs`. Returns the held session's expiry (unix seconds); `Err`
    /// explains why nothing was held and never affects the command that
    /// already has its answer.
    fn deposit(
        &self,
        vault: &str,
        challenge_hex: &str,
        answer_hex: &str,
        secs: u32,
    ) -> Result<u64, String>;

    /// Keep the one-time response key of a request this command is about
    /// to emit, in memory that outlives the command, until the request's
    /// redemption deadline `expires_at` (unix seconds): what lets
    /// `passlane approve` open the answer when there is no terminal to
    /// paste it at. Starts an agent when none is running and that is
    /// allowed, sized for a session of `session_secs`. `Err` explains
    /// why the key is not held; the request is then not emitted.
    fn hold_response_key(
        &self,
        rid: &str,
        vault: &str,
        key: &passlane_approval::keys::ResponseKey,
        expires_at: u64,
        session_secs: u64,
    ) -> Result<(), String>;

    /// Give up the key [`hold_response_key`](Self::hold_response_key)
    /// took for `rid`: the request could not be recorded, so no response
    /// to it will come. Stores that keep no keys have nothing to do.
    fn release_response_key(&self, _rid: &str) {}
}

/// The session agent's held answers, minus the read. For verification
/// flows whose proof must come from the holder they are about to
/// record — registering an existing phone-protected vault (passlane#85):
/// a cached answer was produced by whichever holder answered an earlier
/// command, so serving one would open the vault without proving the
/// selected holder can answer, and the registration would record a
/// factor later unlocks cannot ask. Deposits still work: an answer this
/// flow's own approval produced may serve the next command.
pub(crate) struct FreshAnswerStore {
    inner: Arc<dyn AnswerStore>,
}

impl FreshAnswerStore {
    pub(crate) fn new(inner: Arc<dyn AnswerStore>) -> Self {
        Self { inner }
    }
}

impl AnswerStore for FreshAnswerStore {
    fn take(
        &self,
        _vault: &str,
        _challenge_hex: &str,
    ) -> Option<(Zeroizing<Vec<u8>>, Option<u64>)> {
        None
    }

    fn is_running(&self) -> bool {
        self.inner.is_running()
    }

    fn vault_challenge(&self, vault: &str, challenge_hex: &str) {
        self.inner.vault_challenge(vault, challenge_hex)
    }

    fn deposit(
        &self,
        vault: &str,
        challenge_hex: &str,
        answer_hex: &str,
        secs: u32,
    ) -> Result<u64, String> {
        self.inner.deposit(vault, challenge_hex, answer_hex, secs)
    }

    fn hold_response_key(
        &self,
        rid: &str,
        vault: &str,
        key: &passlane_approval::keys::ResponseKey,
        expires_at: u64,
        session_secs: u64,
    ) -> Result<(), String> {
        self.inner
            .hold_response_key(rid, vault, key, expires_at, session_secs)
    }

    fn release_response_key(&self, rid: &str) {
        self.inner.release_response_key(rid)
    }
}

/// What the human at the terminal is shown for one request.
pub(crate) struct Shown<'a> {
    /// What is being asked, and for which vault.
    pub request: &'a PhoneRequest,
    /// The `https://…/approve.html#…` link.
    pub link: &'a str,
    /// Request id (the response must answer it).
    pub rid: &'a str,
    /// Unix seconds after which the request can no longer be approved.
    pub exp: u64,
    /// The link belongs on stdout (an agent relays it) rather than stderr.
    pub link_on_stdout: bool,
    /// The link is printed in the block: when it was asked for
    /// (`--link`) or when the QR code is not drawn (passlane#116).
    pub link_shown: bool,
    /// The QR code of the link, or why it is not drawn.
    pub qr: Qr,
    /// The link was put on the clipboard, which the block says under it.
    pub link_copied: bool,
    /// This is the command's second approval (the save after the open)
    /// and nothing this run did covers it: the block says, under its
    /// heading, how one approval covers both.
    pub second_approval: bool,
}

/// The approval block of an interactive run, as text: what
/// [`RealTerminal::show`] prints around the QR code, in this order. One
/// layout for the approvals a phone-held key gives — open, save, create
/// the key and remove the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ApprovalBlock {
    /// "Approve on your phone: open vault 'work'" — the one emphasised
    /// line.
    pub heading: String,
    /// The second line of a save block: how one approval covers the open
    /// and the save.
    pub advice: Option<&'static str>,
    /// Why there is no QR code, when the person did not ask for that: the
    /// terminal is too narrow for it, or the link does not fit one. It
    /// ends by pointing at the link under it.
    pub qr_note: Option<String>,
    /// The link, on its own line under the heading.
    pub link: Option<String>,
    /// "Link copied to the clipboard.", under the link.
    pub clipboard_notice: Option<&'static str>,
    /// What to do, in one sentence, under the QR code.
    pub instruction: &'static str,
    /// "Expires 08:03 (5 min)." — dimmed.
    pub expiry: Option<String>,
}

impl ApprovalBlock {
    /// The block for `shown`, with times in the local time zone.
    pub(crate) fn new(shown: &Shown<'_>, now: u64) -> Self {
        Self::in_time_zone(shown, now, &chrono::Local)
    }

    fn in_time_zone<Tz: chrono::TimeZone>(shown: &Shown<'_>, now: u64, zone: &Tz) -> Self
    where
        Tz::Offset: std::fmt::Display,
    {
        let link = shown.link_shown.then(|| shown.link.to_string());
        let qr_note = match &shown.qr {
            Qr::TooNarrow { columns, needed } => Some(format!(
                "{}\nWiden the window and run the command again, or open this link:",
                display::too_narrow_line(*columns, *needed)
            )),
            Qr::Failed(e) => Some(format!("No QR code ({e}). Open this link:")),
            Qr::Drawn(_) | Qr::Off | Qr::Unseen => None,
        };
        let way = match (shown.qr.is_drawn(), shown.link_shown) {
            (true, false) => Way::Code,
            (true, true) => Way::CodeOrLink,
            (false, _) => Way::Link,
        };
        Self {
            heading: format!("Approve on your phone: {}", shown.request.action()),
            advice: shown.second_approval.then_some(SECOND_APPROVAL_ADVICE),
            clipboard_notice: (link.is_some() && shown.link_copied)
                .then_some("Link copied to the clipboard."),
            qr_note,
            link,
            instruction: instruction(&shown.request.operation, way),
            expiry: expiry_line(shown.exp, now, zone),
        }
    }
}

/// How a request reaches the approver: the QR code, the link, or either.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// The QR code alone (the default).
    Code,
    /// The QR code and the link (`--link`).
    CodeOrLink,
    /// The link alone: the QR code is off or cannot be shown.
    Link,
}

/// The one sentence that says what to do with the QR code or the link,
/// written for the Passlane app. Creating the key is the one approval
/// with more to it than approving, and this is the only place that says
/// so.
fn instruction(operation: &Operation, way: Way) -> &'static str {
    let creates_key = *operation == Operation::EnrollKey;
    match (creates_key, way) {
        (false, Way::Code) => {
            "Scan the code with the Passlane app and approve, then paste the response here."
        }
        (false, Way::CodeOrLink) => {
            "Scan the code with the Passlane app, or open the link, and approve. Then paste the \
             response here."
        }
        (false, Way::Link) => {
            "Open the link on your phone and approve in the Passlane app, then paste the response \
             here."
        }
        (true, Way::Code) => {
            "Scan the code with the Passlane app. It creates the key and shows a recovery sheet:\n\
             save or print the sheet, then scan it back in the app. Paste the response here."
        }
        (true, Way::CodeOrLink) => {
            "Scan the code with the Passlane app, or open the link. The app creates the key and \
             shows a\nrecovery sheet: save or print the sheet, then scan it back in the app. \
             Paste the response here."
        }
        (true, Way::Link) => {
            "Open the link on your phone. The Passlane app creates the key and shows a recovery \
             sheet:\nsave or print the sheet, then scan it back in the app. Paste the response \
             here."
        }
    }
}

/// "Expires 08:03 (5 min)." — the time to approve by, as a local `HH:MM`
/// and in whole minutes, rounded up. The grace period after it (an
/// approval given in time is still accepted a little later) is not shown.
fn expiry_line<Tz: chrono::TimeZone>(exp: u64, now: u64, zone: &Tz) -> Option<String>
where
    Tz::Offset: std::fmt::Display,
{
    let minutes = exp.saturating_sub(now).div_ceil(60);
    Some(format!(
        "Expires {} ({minutes} min).",
        clock_time(exp, zone)?
    ))
}

/// A unix time as `HH:MM` in `zone`.
fn clock_time<Tz: chrono::TimeZone>(unix: u64, zone: &Tz) -> Option<String>
where
    Tz::Offset: std::fmt::Display,
{
    let at = chrono::DateTime::from_timestamp(i64::try_from(unix).ok()?, 0)?;
    Some(at.with_timezone(zone).format("%H:%M").to_string())
}

/// The paste prompt of every approval block. The heading above it
/// already says what the approval is for.
const PASTE_PROMPT: &str = "Paste the approval response (empty to cancel)";

/// What ends a command whose paste prompt was left empty.
pub(crate) const CANCELLED: &str = "The approval was cancelled: nothing was pasted.";

/// What ends a command whose approval can no longer be given or pasted.
fn expired_message(request: &PhoneRequest, exp: u64) -> String {
    match clock_time(exp, &chrono::Local) {
        Some(at) => format!(
            "The approval for {} expired at {at}. Run the command again.",
            request.action()
        ),
        None => format!(
            "The approval for {} expired. Run the command again.",
            request.action()
        ),
    }
}

/// The terminal, as the transport uses it. Injected so the flow is
/// testable without one.
pub(crate) trait Terminal: Send + Sync {
    /// Show the request: a QR to scan, the link, and what to do.
    fn show(&self, shown: &Shown<'_>);
    /// The QR code of `link` as this terminal can show it, or why it
    /// cannot (passlane#116): `--no-qr`, a stderr nobody reads, a window
    /// narrower than the code.
    fn qr(&self, link: &str) -> Qr;
    /// The response pasted at the prompt. `None` cancels.
    fn read_response(&self, prompt: &str) -> Option<String>;
    /// Guidance for the person at the terminal that is not a prompt:
    /// shown between pastes, while the prompt stays live (a paste that
    /// is a recovery-sheet secret, passlane#88; one that is a request
    /// link, passlane#92).
    fn note(&self, message: &str);
    /// One yes/no question (the deposit-offer). A terminal that cannot
    /// ask answers no.
    fn confirm(&self, question: &str) -> bool;
    /// Put the exact link just shown where the person can paste it from
    /// — the clipboard (passlane#93). Called only where a person is
    /// being prompted; a terminal that cannot copy does nothing (the
    /// printed link remains the source of truth). Returns whether the
    /// link is on the clipboard, which the block then says.
    fn copy_link(&self, link: &str) -> bool;
}

/// The real terminal: the link on stdout or stderr, the QR and the
/// instructions on stderr (stdout stays parseable for agents), the
/// response through a prompt.
struct RealTerminal;

impl Terminal for RealTerminal {
    fn show(&self, shown: &Shown<'_>) {
        if shown.link_on_stdout {
            self.show_without_a_prompt(shown);
            return;
        }
        use crate::ui::style::{self, Stream};
        let block = ApprovalBlock::new(shown, crate::approvals::now_secs());
        eprintln!();
        eprintln!("{}", style::emphasis(Stream::Stderr, &block.heading));
        if let Some(advice) = block.advice {
            eprintln!("{advice}");
        }
        if let Some(note) = &block.qr_note {
            eprintln!("{note}");
        }
        if let Some(link) = &block.link {
            eprintln!("{link}");
        }
        if let Some(notice) = block.clipboard_notice {
            eprintln!("{notice}");
        }
        match &shown.qr {
            // The code ends with a line break: an empty line follows it.
            Qr::Drawn(qr) => eprintln!("{qr}"),
            // Without the code, the empty line alone sets the link apart
            // from what to do with it.
            _ => eprintln!(),
        }
        eprintln!("{}", block.instruction);
        if let Some(expiry) = &block.expiry {
            eprintln!("{}", style::dim(Stream::Stderr, expiry));
        }
    }

    fn qr(&self, link: &str) -> Qr {
        display::qr_on_stderr(link)
    }

    fn read_response(&self, prompt: &str) -> Option<String> {
        // Read without echo (passlane#100): a response wraps over
        // several terminal rows, and a redrawing line editor left a
        // partial copy of it behind per pasted character.
        //
        // A recovery-sheet secret pasted here by mistake may come from a
        // sheet that lays it out on two lines (passlane#109): its first
        // line alone would not be recognized as a sheet secret, and its
        // second would be read as the next paste. Reading on while the
        // paste is the beginning of a secret keeps it whole, so the
        // guidance for a sheet secret is what the person gets. A
        // response is never such a beginning.
        crate::ui::paste::read_pasted_line_while(prompt, &super::sheet::is_unfinished_sheet_secret)
    }

    fn note(&self, message: &str) {
        // stderr, like every other guidance for the person at the
        // terminal: stdout stays parseable for agents.
        eprintln!("{message}");
    }

    fn confirm(&self, question: &str) -> bool {
        // Default no: extending an approval's reach past the command that
        // asked for it is an affirmative act (passlane#77). A prompt that
        // fails — no terminal after all — declines rather than blocks.
        inquire::Confirm::new(question)
            .with_default(false)
            .prompt()
            .unwrap_or(false)
    }

    fn copy_link(&self, link: &str) -> bool {
        // The transport only asks in interactive runs; the helper's own
        // terminal check keeps the actions' call sites honest the same
        // way (passlane#93). The block says that it was copied, under
        // the link.
        crate::actions::copy_approval_link_quietly(link)
    }
}

impl RealTerminal {
    /// What a run without a terminal on stdin prints (passlane#120): the
    /// link on stdout for a script or an agent to relay, and nothing
    /// else — no instruction to paste at a prompt that does not exist.
    /// What to do is said once, by the transport: as the error the
    /// command ends with, or as its notice before it waits. The QR code
    /// is drawn only where it can be seen and scanned (passlane#116):
    /// not with `--no-qr`, not into a stderr that is not a terminal, not
    /// wider than the terminal. Why a code is missing is not said here:
    /// the link is on stdout either way.
    fn show_without_a_prompt(&self, shown: &Shown<'_>) {
        println!("{}", link_line(shown));
        if let Qr::Drawn(qr) = &shown.qr {
            eprintln!("{qr}");
        }
    }
}

/// The stdout line of a run without a terminal: what the approval is
/// for, the request id that `passlane approve` and `passlane approvals
/// pending` name it by, and the link as the line's last word — one
/// whitespace-separated word containing `/approve.html#`, which is what
/// scripts and agents take it by.
fn link_line(shown: &Shown<'_>) -> String {
    format!(
        "Approval needed: {} (request {}…): {}",
        shown.request.action(),
        short(shown.rid),
        shown.link
    )
}

fn short(rid: &str) -> &str {
    &rid[..rid.len().min(8)]
}

/// What to tell the person who pasted a recovery-sheet secret at a
/// response prompt (passlane#88): the paste is not malformed, it is the
/// wrong string for this prompt — the secret's destination is the phone,
/// never here. Shown as a note while the prompt stays live; the next
/// paste can be the response the prompt waits for. Never echoes the
/// pasted secret: it is key material.
const SHEET_SECRET_GUIDANCE: &str = "That looks like a recovery secret (the 40 characters on the recovery sheet), not an \
     approval response. It belongs on your phone: where the app asks for the sheet back, or \
     when you restore the key from the sheet. Paste the approval response the app copies \
     after you approve.";

/// What to tell the person who pasted a request link at a response
/// prompt (passlane#92): the natural mixup when both ends of the
/// ceremony paste long opaque values — this prompt's own command
/// printed that link a moment ago, and it goes the other way, into the
/// phone app. Shown as a note while the prompt stays live; the next
/// paste can be the response the prompt waits for.
const REQUEST_LINK_GUIDANCE: &str = "That looks like the approval link, not an approval response. The link goes to your \
     phone. Paste the approval response the app copies after you approve (one long run of \
     letters and digits, not a link).";

/// The second line of a save block (passlane#94): the save after the
/// open, the moment the double-ask is felt. The save itself is
/// irreducible (every save rotates the KDF seed), so the line names what
/// covers both with one approval, in the terms of the app's approval
/// screen: the choice of a time limit.
///
/// This is the one place a run gives the advice: there is no separate
/// tip line after an approval.
const SECOND_APPROVAL_ADVICE: &str = "This command needs two approvals: one to open, one to save. A save always asks;\n\
     to skip the open in later commands, choose a time limit when you approve it.";

/// The question after an open that was approved once: whether the
/// commands that follow may open the vault without asking again. It
/// promises no more than the hold gives: the phone's answer is held, not
/// the master password, and a save ends the hold (it rotates the seed the
/// answer is for).
fn hold_offer(vault_name: &str, minutes: u32) -> String {
    format!(
        "Skip the phone for vault '{vault_name}' for {minutes} minutes, or until the next save?"
    )
}

/// The reuse window an unlock request offers (passlane#94): the
/// approval protocol's session cap — the one-hour tier — so the
/// approval screen's timed choice, the request's `requested_timed`
/// ceiling, and everything that honors a granted window agree on one
/// number. Only unlock requests offer it: a save's or an enrollment's
/// answer belongs to the write that asked for it (the deposit-offer's
/// boundary, passlane#77). A test pins this to
/// `Policy::default().max_session_secs`.
fn requested_session_secs() -> u32 {
    passlane_approval::policy::Policy::default().max_session_secs as u32
}

/// `text` as a sentence that another can follow: a full stop is added
/// unless it already ends in `.`, `!` or `?`.
fn as_sentence(mut text: String) -> String {
    if !text.ends_with(['.', '!', '?']) {
        text.push('.');
    }
    text
}

/// The message that ends the command after one rejected paste
/// (passlane#72): the verifier's precise reason, and — when the blob is
/// an envelope at all — that it does answer this command's request even
/// though the response itself did not verify. (A blob answering a
/// *different* request never reaches verification: it is refused
/// beforehand, without spending anything, by the caller's rid
/// pre-check.) Nothing here re-prompts.
fn rejected_paste_message(
    reason: &str,
    blob: &str,
    request: &PhoneRequest,
    expected_rid: &str,
) -> String {
    // The verifier's reasons are not sentences; more sentences follow.
    let mut message = as_sentence(format!("The approval response was not accepted: {reason}"));
    match answered_request(blob) {
        Some(answered) => {
            message.push_str(&format!(
                " It does answer this command's request {}… ({}), but the response itself did \
                 not verify.",
                short(&answered),
                request.action()
            ));
        }
        None => message.push_str(&format!(
            " This prompt waits for request {}… ({}).",
            short(expected_rid),
            request.action()
        )),
    }
    message.push_str(" Run the command again.");
    message
}

/// The request id a pasted response blob says it answers: the `rid`
/// echoed in the response envelope's cleartext header, decodable even
/// when the blob is rejected (already used, expired, sealed by another
/// sender). `None` when the blob is not an approval-response envelope
/// or its header does not carry a well-formed id — an unverified
/// header is attacker-controlled, so anything that does not look like
/// a request id is refused a place in an error message.
fn answered_request(blob: &str) -> Option<String> {
    let cleaned: String = blob.chars().filter(|c| !c.is_whitespace()).collect();
    let envelope = passlane_approval::envelope::Envelope::from_base64url(&cleaned).ok()?;
    let header = envelope.header();
    let looks_like_rid = header.rid.len() == 32
        && header
            .rid
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, 'a'..='f'));
    (header.t == passlane_approval::message::MessageType::ApprovalResponse as u8 && looks_like_rid)
        .then(|| header.rid.clone())
}

/// Whether a pasted value is a request link (passlane#92): the
/// `https://…/approve.html#…` (or `pair.html#…`) link this prompt's own
/// command printed — in scheme form (`https://host/…`) or domain form
/// (`host/approve.html#…`, what a chat or terminal hand-off leaves when
/// the scheme is stripped). Whitespace is ignored: a terminal selection
/// wraps links across lines. Never true of an approval response: a
/// response envelope is base64url, whose alphabet has no `:`, `/` or
/// `.`, so neither `://` nor `.html#` can appear in one — and never of
/// a recovery-sheet secret (`passlane-vkey:v=1;k=…` carries a `:` but
/// no `://`). Recognition only: the link is not secret, but nothing
/// here needs to copy it.
pub(crate) fn looks_like_request_link(paste: &str) -> bool {
    let cleaned: String = paste.chars().filter(|c| !c.is_whitespace()).collect();
    cleaned.contains("://") || cleaned.contains(".html#")
}

/// The link transport.
pub(crate) struct LinkTransport {
    /// The approvals state directory (identity, pins, pending requests).
    dir: PathBuf,
    /// The pinned approver that holds the vault's secret.
    holder: PeerPin,
    /// Who is asking, shown on the approval screen.
    requester: String,
    /// Whether a person can be prompted.
    interactive: bool,
    /// `--link` and `--no-qr` (passlane#116).
    options: DisplayOptions,
    store: Arc<dyn AnswerStore>,
    terminal: Arc<dyn Terminal>,
    /// Whether an agent could be auto-started (passlane#77) — asked
    /// before offering to hold a pasted answer: an offer that could not
    /// be accepted even by saying yes is noise.
    could_autostart: bool,
    /// How long to wait for an answer deposited from elsewhere. `None`
    /// waits until the request expires.
    max_wait: Option<Duration>,
    poll_interval: Duration,
    /// The approval log, for the audit trail.
    log: crate::agent::ApprovalLog,
    /// How many approvals this run has asked for (passlane#94): one
    /// command keeps one transport for its whole life — the unlock and
    /// then the save challenge the same responder — so a second
    /// `respond` is a second approval within one run.
    approvals_asked: std::sync::atomic::AtomicUsize,
    /// Whether this run landed a session of its own (an accepted
    /// deposit-offer, a timed grant's hold) — the save block's advice
    /// stays quiet then. Deliberately run-local: a session from another
    /// path could not have covered the challenge this approval just
    /// answered (the take before it would have served it), and one that
    /// predates this run's save is stale for every challenge after it —
    /// neither should silence anything (passlane#94, review round 2).
    session_held: std::sync::atomic::AtomicBool,
    /// Whether the approver granted a timed window in this run: they
    /// know the choice exists, so the save block does not teach it
    /// again this run.
    timed_seen: std::sync::atomic::AtomicBool,
}

impl LinkTransport {
    /// The transport for a vault's holder. Whether a person can be prompted
    /// follows stdin.
    pub(crate) fn new(
        dir: &Path,
        holder: PeerPin,
        requester: impl Into<String>,
        store: Arc<dyn AnswerStore>,
    ) -> Self {
        Self {
            dir: dir.to_path_buf(),
            holder,
            requester: requester.into(),
            interactive: std::io::stdin().is_terminal(),
            options: display::options(),
            store,
            terminal: Arc::new(RealTerminal),
            could_autostart: crate::session_agent::autostart_ready(),
            max_wait: None,
            poll_interval: POLL_INTERVAL,
            log: crate::agent::ApprovalLog::default_path(),
            approvals_asked: std::sync::atomic::AtomicUsize::new(0),
            session_held: std::sync::atomic::AtomicBool::new(false),
            timed_seen: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl ResponseSource for LinkTransport {
    fn respond(&self, request: &PhoneRequest) -> Result<Answer, ResponseError> {
        let challenge_hex = request.challenge_hex();

        // A removal is approved as a removal, by a person, each time: it
        // is never answered from what is already held, and without a
        // terminal to confirm it at and to paste the response at, no
        // request is made.
        let removal = request.operation == Operation::RemoveKey;
        if removal && !self.interactive {
            return Err(ResponseError::Unavailable(removal_needs_a_terminal(
                &request.vault_name,
            )));
        }

        // An open's challenge is the file's own, read from its header:
        // whoever holds answers across commands learns that answers for
        // an earlier version of the file are of no use. A save's
        // challenge says nothing of the kind until the save is done.
        if request.operation == Operation::Unlock {
            self.store
                .vault_challenge(&request.vault_name, &challenge_hex);
        }

        // An answer granted earlier — `unlock --session`, or an approval
        // deposited from another terminal — is used without asking again.
        // A timed session's deadline travels with the answer: it is
        // already held until then, and nothing may extend past it.
        if !removal
            && let Some((response, held_until)) =
                self.store.take(&request.vault_name, &challenge_hex)
        {
            return Ok(Answer {
                response,
                origin: AnswerOrigin::SessionAgent,
                grant: held_until.map_or(AnswerGrant::Once, AnswerGrant::HeldUntil),
            });
        }

        // What the request offers for reuse (passlane#94): an unlock's
        // answer can serve every command until the next save, so its
        // request carries the timed scope the approval screen shows —
        // the approver may answer "once" as always, or grant the
        // window. A save's or an enrollment's answer belongs to the
        // write that asked for it (the deposit-offer's boundary,
        // passlane#77), so those requests stay single-use — and so does
        // a removal's, which belongs to the command that asked.
        let (scope, requested_timed) = match request.operation {
            Operation::Unlock => {
                let secs = requested_session_secs();
                (
                    passlane_approval::message::Scope::Timed { seconds: secs },
                    Some(secs),
                )
            }
            _ => (passlane_approval::message::Scope::Once, None),
        };
        let kind = RequestKind::from_operation(&request.operation);
        // The request's one-time response key (passlane-approval SPEC
        // §2): the answer is sealed to it and opens with nothing else.
        // It is never written to a file. At a terminal this command
        // keeps it and takes the answer at its own prompt; without one
        // the answer comes back through `passlane approve`, another
        // process, so the session agent keeps the key in memory — and
        // when no agent can, no request is made.
        let response_key = approvals::new_response_key().map_err(ResponseError::Unavailable)?;
        let body = approvals::challenge_request_body(
            &request.vault_id,
            &request.vault_name,
            request.operation.clone(),
            &request.challenge,
            &self.requester,
            scope,
            &response_key,
        )
        .map_err(ResponseError::Unavailable)?;
        let session_secs = u64::from(requested_timed.unwrap_or(0));
        let hold =
            |rid: &str, vault: &str, key: &passlane_approval::keys::ResponseKey, until: u64| {
                self.store
                    .hold_response_key(rid, vault, key, until, session_secs)
            };
        let release = |rid: &str| self.store.release_response_key(rid);
        let custody = if self.interactive {
            KeyCustody::Caller
        } else {
            KeyCustody::Held(&hold, &release)
        };
        let emitted = approvals::emit_to(
            &self.dir,
            &self.holder,
            RequestTarget::challenge(&request.vault_name, kind, &challenge_hex),
            body.clone(),
            requested_timed,
            response_key,
            custody,
        )
        .map_err(|e| match e {
            // An open that ends here is the command's own error: as
            // with every refusal, the unlock chain does not ask again
            // with its next source.
            approvals::EmitError::KeyNotHeld(why) => {
                ResponseError::Unavailable(nowhere_to_answer(request, &why))
            }
            approvals::EmitError::Failed(e) => ResponseError::Unavailable(format!(
                "could not ask the holder of vault '{}': {e}",
                request.vault_name
            )),
        })?;
        self.log
            .log_challenge_request(&emitted.rid, &request.vault_name, kind.label(), &body);

        // A second approval within one run (the save after the open,
        // passlane#94): the moment the double-ask is felt, and where the
        // block says how one approval covers both. Not when the approver
        // already granted a timed window this run — they know the choice
        // exists — and not when this run landed a session of its own (an
        // accepted offer); a run whose open rode a session never reaches
        // a second approval here at all (no request was emitted for it).
        let approvals_before = self
            .approvals_asked
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let second_approval = self.interactive
            && approvals_before >= 1
            && !self.timed_seen.load(std::sync::atomic::Ordering::SeqCst)
            && !self.session_held.load(std::sync::atomic::Ordering::SeqCst);

        // What the person is shown (passlane#116): the QR code for the
        // app by default; the link when it was asked for (`--link`) or
        // when the code cannot be shown.
        let qr = self.terminal.qr(&emitted.link);
        let qr_drawn = qr.is_drawn();
        let plan = display::link_plan(self.options, qr_drawn);
        // The exact link, on the clipboard the moment it is printed
        // (passlane#93): a person never needs a terminal selection to
        // pass it on. Only with a link that was asked
        // for, and in interactive runs only — a headless command's link
        // is relayed, not pasted, and its clipboard is not ours to
        // touch. Copied first, so the block can say so under the link.
        let link_copied = self.interactive && plan.copied && self.terminal.copy_link(&emitted.link);
        self.terminal.show(&Shown {
            request,
            link: &emitted.link,
            rid: &emitted.rid,
            exp: emitted.exp,
            link_on_stdout: !self.interactive,
            link_shown: plan.shown,
            qr,
            link_copied,
            second_approval,
        });

        let outcome = if self.interactive {
            match self.answered_at_the_terminal(request, &emitted) {
                // A removal's answer stays with this command: nothing
                // is held and nothing is offered.
                Ok(answer) if removal => Ok(answer),
                Ok(answer) => {
                    // The paste verified. A timed grant means the
                    // approver chose the hold themselves (passlane#94):
                    // the answer is deposited for exactly the window
                    // they granted, and no further question is asked. A
                    // once grant keeps the deposit-offer (passlane#77) —
                    // the CLI's own suggestion, one question, never two.
                    // Both stand down under `unlock --session`, which
                    // holds the answer itself with the requested
                    // duration and the approver's grant both applied.
                    match answer.grant {
                        AnswerGrant::Timed { until } => {
                            self.timed_seen
                                .store(true, std::sync::atomic::Ordering::SeqCst);
                            if !crate::session_agent::explicit_hold_pending() {
                                self.hold_answer(request, &answer, until);
                            }
                        }
                        AnswerGrant::HeldUntil(_) => {}
                        AnswerGrant::Once => {
                            if !crate::session_agent::explicit_hold_pending() {
                                self.offer_to_hold(request, &answer);
                            }
                        }
                    }
                    Ok(answer)
                }
                Err(e) => Err(e),
            }
        } else {
            match request.operation {
                // A save cannot exit and resume: the seed it needs only
                // exists inside the save — and the enrollment's re-key
                // write is the same kind of step (its one approval is
                // minted there, passlane#89).
                Operation::Save | Operation::EnrollKey => {
                    self.answered_from_elsewhere(request, &emitted, qr_drawn)
                }
                // An open exits and is run again once the approval is
                // in. The guidance is the command's error, and its only
                // copy: a refusal ends the unlock chain, which neither
                // wraps this in a warning about the factors it tried nor
                // asks the phone again with the next source's
                // (passlane#120).
                _ => Err(ResponseError::Unavailable(
                    self.relay_guidance(request, &emitted, qr_drawn),
                )),
            }
        };

        // No decision line is written here (passlane#155): that this
        // command got no answer is not a denial. The line is written
        // where the answer is verified, or where the wait runs out.
        outcome
    }
}

impl LinkTransport {
    /// The approval log's decision line of a request this command made
    /// (passlane#155). It is written by the one process that learns how
    /// the request ended: this one for a response pasted at its own
    /// prompt and for a wait that ran out of time, `passlane approve`
    /// for a response that arrives there. A request that is left
    /// pending, cancelled or answered with something that is no
    /// response gets no line: nobody decided anything.
    fn log_decision(
        &self,
        request: &PhoneRequest,
        emitted: &EmittedRequest,
        decision: crate::agent::Decision,
    ) {
        self.log.log_challenge_decision(
            &emitted.rid,
            &request.vault_name,
            RequestKind::from_operation(&request.operation).label(),
            decision,
        );
    }

    /// The deposit-offer (passlane#77): after an interactive approval is
    /// pasted and verified, offer to hold the answer in the session agent
    /// so it outlives this process — the "one approval per command"
    /// degradation of a missing agent becomes "one approval per sitting"
    /// without anyone running a daemon by hand.
    ///
    /// Boundaries:
    ///
    /// - **Interactive approvals only** — we are in the interactive arm
    ///   of `respond`, and the terminal's own confirm declines (never
    ///   blocks) when there is nobody to ask.
    /// - **Unlock approvals only**: the answer that opened the vault
    ///   serves the next command too (the seed stands until a save). A
    ///   save's answer belongs to the save that asked for it, and an
    ///   enrollment's approval completes the enrollment — the vault it
    ///   re-keyed asks for itself on the next command, and nothing
    ///   about the ceremony outlives the ceremony.
    /// - **Only when holding could work**: an agent is running, or one
    ///   would be auto-started on acceptance. Nothing is asked when
    ///   neither holds.
    /// - **Declining — or a refused deposit — changes nothing**: the
    ///   command proceeds with the answer it already has; the agent's
    ///   cap rules are obeyed, never bent.
    fn offer_to_hold(&self, request: &PhoneRequest, answer: &Answer) {
        if request.operation != Operation::Unlock {
            return;
        }
        if !self.store.is_running() && !self.could_autostart {
            return;
        }
        let question = hold_offer(
            &request.vault_name,
            crate::session_agent::DEPOSIT_SESSION_SECS / 60,
        );
        if !self.terminal.confirm(&question) {
            return;
        }
        // Zeroized: this is the phone's unlock factor in the clear — the
        // agent copies it into its own zeroizing buffers, and this copy
        // must not linger in freed heap memory after the deposit.
        let answer_hex = Zeroizing::new(passlane_approval::encoding::hex_encode(&answer.response));
        self.deposit_answer(
            request,
            &answer_hex,
            crate::session_agent::DEPOSIT_SESSION_SECS,
        );
    }

    /// A timed-scoped approval's hold (passlane#94): the approver chose
    /// the window on the approval screen, so the answer is deposited for
    /// exactly what remains of it — the verifier's deadline, not a
    /// fresh window from deposit time — and no question is asked, the
    /// choice was theirs. A grant whose window has already passed is
    /// not deposited at all. The boundaries the deposit-offer checks do
    /// not apply: an approver who granted a timed scope from a request
    /// whose CLI could not hold it still gets their answer used (this
    /// command proceeds either way) and a warning naming what is
    /// missing — the vault is already open, the hold was the
    /// approver's wish, not this command's requirement.
    fn hold_answer(&self, request: &PhoneRequest, answer: &Answer, until: u64) {
        let remaining = until.saturating_sub(crate::approvals::now_secs());
        if remaining == 0 {
            self.terminal
                .note("Warning: the approval was not held: its reuse window has passed.");
            return;
        }
        // Zeroized: same as the deposit-offer's copy — the phone's
        // unlock factor in the clear, on its way to the agent's own
        // zeroizing buffers.
        let answer_hex = Zeroizing::new(passlane_approval::encoding::hex_encode(&answer.response));
        let secs = remaining.min(u32::MAX as u64) as u32;
        self.deposit_answer(request, &answer_hex, secs);
    }

    /// Deposit the answer and report the outcome as a note: held until
    /// when, or a warning naming what is missing. Never a failure — the
    /// command already has its answer. A landed hold is this run's own
    /// session, which the save block's advice respects.
    fn deposit_answer(&self, request: &PhoneRequest, answer_hex: &Zeroizing<String>, secs: u32) {
        match self.store.deposit(
            &request.vault_name,
            &request.challenge_hex(),
            answer_hex,
            secs,
        ) {
            Ok(until) => {
                let when = chrono::DateTime::from_timestamp(i64::try_from(until).unwrap_or(0), 0)
                    .map(|t| t.to_rfc3339())
                    .unwrap_or_else(|| format!("+{secs}s"));
                self.terminal.note(&format!(
                    "Held until {when} (memory only): until then, commands on vault '{}' do not \
                     ask the phone again. 'passlane lock' or 'passlane sessions revoke' drops it \
                     early.",
                    request.vault_name
                ));
                self.session_held
                    .store(true, std::sync::atomic::Ordering::SeqCst);
            }
            Err(why) => {
                self.terminal
                    .note(&format!("Warning: the approval was not held: {why}"));
            }
        }
    }

    /// The response is pasted here and used at once. One paste, one
    /// verdict (passlane#72): a rejected paste ends the command with the
    /// reason and the re-run guidance instead of re-prompting — a second
    /// prompt for the same request invites pasting the same dead blob
    /// again, which is exactly what the retry loop used to produce.
    ///
    /// Two exceptions, both guided refusals that keep the prompt live
    /// because nothing was spent and the paste is not a dead blob, it
    /// is the wrong *kind* of string — the natural mixups when both
    /// ends of the ceremony paste long opaque values:
    ///
    /// - a recovery-sheet secret (passlane#88), refused with guidance
    ///   naming the phone as the secret's destination;
    /// - a request link (passlane#92) — this command's own link, on its
    ///   way to the phone app — refused with guidance naming the
    ///   response the prompt waits for.
    ///
    /// The returned [`Answer`] carries the scope the approver granted:
    /// a timed window is their chosen bound, and every later hold
    /// respects it (passlane#94).
    fn answered_at_the_terminal(
        &self,
        request: &PhoneRequest,
        emitted: &EmittedRequest,
    ) -> Result<Answer, ResponseError> {
        let blob = loop {
            // No prompt — the first, or any after a guided refusal —
            // once the request's answers can no longer be redeemed:
            // there is nothing a paste could still land in, and a
            // person who keeps pasting the sheet secret must be told
            // the request is dead instead of being re-prompted forever.
            // That is the total-lifetime bound, not the request's
            // expiry — an in-time decision stays redeemable past it
            // (SPEC §4, passlane#73).
            if crate::approvals::now_secs() >= emitted.redeem_until {
                self.log_decision(request, emitted, crate::agent::Decision::Expired);
                return Err(ResponseError::Unavailable(expired_message(
                    request,
                    emitted.exp,
                )));
            }
            // A paste is secret material until recognized otherwise — a
            // recovery-sheet secret is the vault's key — so it is
            // zeroized: a refused paste is scrubbed on retry, a
            // verified one at scope exit, and neither lingers in freed
            // memory (the recovery prompt's own protection).
            let pasted = self
                .terminal
                .read_response(PASTE_PROMPT)
                .map(Zeroizing::new);
            // The prompt may have stood open past the last moment a
            // response could be redeemed. Whatever was entered then, the
            // request ran out of time while this command waited: it ends
            // as the check above ends it, and the log says so.
            if crate::approvals::now_secs() >= emitted.redeem_until {
                self.log_decision(request, emitted, crate::agent::Decision::Expired);
                return Err(ResponseError::Unavailable(expired_message(
                    request,
                    emitted.exp,
                )));
            }
            let Some(blob) = pasted else {
                return Err(ResponseError::Unavailable(CANCELLED.into()));
            };
            if looks_like_sheet_secret(&blob) {
                self.terminal.note(SHEET_SECRET_GUIDANCE);
                continue;
            }
            if looks_like_request_link(&blob) {
                self.terminal.note(REQUEST_LINK_GUIDANCE);
                continue;
            }
            break blob;
        };
        // The response must answer the request this command emitted, not
        // any other pending one — and that is checked from the
        // envelope's cleartext header BEFORE verification, because a
        // verified response spends the request it answers (replay
        // nonce, consumed/denied state): a blob belonging to another
        // command must not burn that command's approval.
        if let Some(answered) = answered_request(&blob)
            && answered != emitted.rid
        {
            return Err(ResponseError::Unavailable(
                self.wrong_request_message(&answered, request, emitted),
            ));
        }
        // The verifier hands the answer over before recording anything;
        // here it is used immediately, so the request ends as consumed.
        // The scope rides along: it is the approver's choice of how far
        // the answer may reach (passlane#94).
        let handed = std::cell::RefCell::new(None);
        // It opens with the response key this command kept for the
        // request, and with nothing else.
        let verified = approvals::verify_response(
            &self.dir,
            &blob,
            Disposition::ConsumeNow,
            &approvals::CallersKey(emitted),
            &|handoff| {
                *handed.borrow_mut() =
                    Some((Zeroizing::new(handoff.response.to_vec()), handoff.scope));
                Ok(())
            },
        );
        match verified {
            Ok(verified) => match verified.outcome {
                ApproveOutcome::Allowed { until, .. } => {
                    // verify_response refuses a challenge request
                    // approved without an answer, so this is Some.
                    let Some((response, scope)) = handed.into_inner() else {
                        return Err(ResponseError::Unavailable(
                            "the approved response carried no answer".into(),
                        ));
                    };
                    self.log_decision(request, emitted, crate::agent::Decision::Approved);
                    Ok(Answer {
                        response,
                        origin: AnswerOrigin::LinkTransport,
                        // The approver's chosen reuse window travels with
                        // the answer, as the verifier's own deadline for
                        // the grant — nothing downstream may hold the
                        // answer past it (passlane#94).
                        grant: match scope {
                            passlane_approval::message::Scope::Once => AnswerGrant::Once,
                            passlane_approval::message::Scope::Timed { .. } => {
                                AnswerGrant::Timed { until }
                            }
                        },
                    })
                }
                ApproveOutcome::Denied { reason, .. } => {
                    self.log_decision(request, emitted, crate::agent::Decision::Denied);
                    Err(ResponseError::Denied(
                        reason.unwrap_or_else(|| "no reason given".into()),
                    ))
                }
            },
            Err(e) => Err(ResponseError::Unavailable(rejected_paste_message(
                &e,
                &blob,
                request,
                &emitted.rid,
            ))),
        }
    }

    /// Why a pasted blob answering request `answered` does not satisfy
    /// this command's prompt: what that request's state is (already
    /// used, denied, still waiting on its own command — read from the
    /// pending store, without touching anything), next to the request
    /// this prompt waits for. Nothing was spent in producing it.
    fn wrong_request_message(
        &self,
        answered: &str,
        request: &PhoneRequest,
        emitted: &EmittedRequest,
    ) -> String {
        let state = PendingStore::load(&self.dir)
            .ok()
            .and_then(|pending| pending.find(answered).cloned());
        let why = match state {
            Some(record) => match record.state {
                RequestState::Consumed => " (already approved and used)".to_string(),
                RequestState::Granted { .. } => " (already approved)".to_string(),
                RequestState::Denied => " (already denied)".to_string(),
                RequestState::Pending => {
                    // Pending past its expiry is not necessarily dead: an
                    // in-time decision may still be redeemed until the
                    // total-lifetime bound (SPEC §4, passlane#73), and the
                    // other command may be waiting on exactly that.
                    let policy = passlane_approval::policy::Policy::default();
                    let decision_deadline = (record.exp + 2 * policy.max_clock_skew_secs)
                        .min(policy.redemption_deadline(record.created, record.exp));
                    if crate::approvals::now_secs() >= decision_deadline {
                        " (expired)".to_string()
                    } else {
                        " (another command's live request)".to_string()
                    }
                }
            },
            None => " (no pending request with that id — it may have expired and been pruned)"
                .to_string(),
        };
        format!(
            "That approval response answers request {}{}{}; this prompt waits for request {}… \
             ({}). It was not used, and nothing was spent. Run the command again.",
            short(answered),
            "…",
            why,
            short(&emitted.rid),
            request.action()
        )
    }

    /// Someone elsewhere approves and runs `passlane approve --response`;
    /// the answer is deposited with the session agent. Say so once, and
    /// wait for it.
    fn answered_from_elsewhere(
        &self,
        request: &PhoneRequest,
        emitted: &EmittedRequest,
        qr_drawn: bool,
    ) -> Result<Answer, ResponseError> {
        // The one copy of the guidance for a command that waits: nothing
        // else on stderr says what the link on stdout is for.
        let until = clock_time(emitted.redeem_until, &chrono::Local)
            .map(|at| format!(" until {at}"))
            .unwrap_or_default();
        self.terminal.note(&format!(
            "{} This command waits for it{until}.",
            self.relay_guidance(request, emitted, qr_drawn)
        ));
        // Wait as long as an answer can still be redeemed: the approver
        // decides inside the request window, but the relay round trip —
        // and `passlane approve --response` — may land after it, until
        // the request's total-lifetime bound (SPEC §4, passlane#73).
        let left = emitted
            .redeem_until
            .saturating_sub(crate::approvals::now_secs())
            .max(1);
        let deadline = Instant::now() + self.max_wait.unwrap_or(Duration::from_secs(left));
        loop {
            if let Some((response, held_until)) = self
                .store
                .take(&request.vault_name, &request.challenge_hex())
            {
                return Ok(Answer {
                    response,
                    origin: AnswerOrigin::SessionAgent,
                    grant: held_until.map_or(AnswerGrant::Once, AnswerGrant::HeldUntil),
                });
            }
            // A refusal recorded by `passlane approve --response` ends the
            // wait; without this the command would sit until expiry.
            if let Ok(pending) = PendingStore::load(&self.dir)
                && let Some(record) = pending.find(&emitted.rid)
                && record.state == RequestState::Denied
            {
                return Err(ResponseError::Denied(
                    "the reason, if one was given, is in the output of 'passlane approve'".into(),
                ));
            }
            // The request's response key is in the agent's memory and
            // nowhere else: without the agent no response to this request
            // can be opened any more, so the wait is over.
            if !self.store.is_running() {
                return Err(ResponseError::Unavailable(format!(
                    "the session agent stopped while this command waited for request {}…, and \
                     the request's one-time response key went with it: a response to it can \
                     no longer be opened. Run the command again to ask again.",
                    short(&emitted.rid)
                )));
            }
            if Instant::now() >= deadline {
                // `passlane approve` may have taken a response between
                // this round's look and now. It verifies, hands the
                // answer over and records the request's state under the
                // pending store's lock, and writes the decision line
                // itself, so the state is read under that lock before
                // anything is said about expiry: a response that was
                // accepted wins, and its line stays the only one.
                let state = PendingStore::transaction(&self.dir, |pending| {
                    pending
                        .find(&emitted.rid)
                        .map(|record| record.state.clone())
                });
                match state {
                    Ok(Some(RequestState::Denied)) => {
                        return Err(ResponseError::Denied(
                            "the reason, if one was given, is in the output of 'passlane approve'"
                                .into(),
                        ));
                    }
                    Ok(Some(RequestState::Granted { .. } | RequestState::Consumed)) => {
                        if let Some((response, held_until)) = self
                            .store
                            .take(&request.vault_name, &request.challenge_hex())
                        {
                            return Ok(Answer {
                                response,
                                origin: AnswerOrigin::SessionAgent,
                                grant: held_until.map_or(AnswerGrant::Once, AnswerGrant::HeldUntil),
                            });
                        }
                    }
                    // Still pending: nobody answered, and no later
                    // response is accepted, because the wait ends where
                    // the window for redeeming one does. `passlane
                    // approve` wrote no line for this request, so the
                    // one that says how it ended is written here.
                    Ok(Some(RequestState::Pending)) => {
                        self.log_decision(request, emitted, crate::agent::Decision::Expired);
                    }
                    // The record is gone, or the store could not be
                    // read: how the request ended is not known. A record
                    // is dropped once it is past redeeming whatever its
                    // state was, an approved one included, so nothing is
                    // claimed here. A line too few is the lesser fault
                    // next to one that contradicts `approved`.
                    Ok(None) | Err(_) => {}
                }
                return Err(ResponseError::Unavailable(format!(
                    "no response arrived for request {}… in time; re-run the command to ask \
                     again",
                    short(&emitted.rid)
                )));
            }
            std::thread::sleep(self.poll_interval);
        }
    }

    /// What to do when the link is out and this command cannot take the
    /// answer itself: where the link is, where to approve, and how the
    /// answer gets back. One sentence pair, printed once per request.
    fn relay_guidance(
        &self,
        request: &PhoneRequest,
        emitted: &EmittedRequest,
        qr_drawn: bool,
    ) -> String {
        let link = if qr_drawn {
            "The link is on stdout and in the QR code above"
        } else {
            "The link is on stdout"
        };
        let approve = "open it on your phone and approve";
        // A request minted inside this command's own write cannot be
        // answered by a re-run — the next run mints a fresh challenge —
        // so only an open (or reveal) tells the owner to re-run; the
        // write-shaped ones wait, and their caller says until when.
        let resume = match request.operation {
            Operation::Save | Operation::EnrollKey | Operation::RemoveKey => "",
            _ => " and re-run this command",
        };
        format!(
            "{} {link}: {approve}, then give the response to 'passlane approve' (paste it at its \
             prompt, or pipe it in){resume}.",
            need(request, emitted)
        )
    }
}

/// What ends a removal that was started without a terminal: the phone is
/// not asked at all.
pub(crate) fn removal_needs_a_terminal(vault: &str) -> String {
    format!(
        "Removing the phone-held key from vault '{vault}' is confirmed and approved at a \
         terminal. No request was made: run 'passlane --vault {vault} hwkey remove' in an \
         interactive terminal."
    )
}

/// Why no request was made: there is no terminal to take the answer at,
/// and nothing that could keep the request's response key for `passlane
/// approve` to open the answer with. `why` is the holder's own reason.
fn nowhere_to_answer(request: &PhoneRequest, why: &str) -> String {
    let vault = &request.vault_name;
    let what = match request.operation {
        Operation::Unlock => format!("Vault '{vault}' needs its phone-held key to open."),
        Operation::Save => format!("Vault '{vault}' needs its phone-held key to save."),
        Operation::EnrollKey => format!("Creating the key for vault '{vault}' needs an approval."),
        Operation::RemoveKey => {
            format!("Removing the key from vault '{vault}' needs an approval.")
        }
        Operation::Reveal { .. } => format!("Vault '{vault}' needs an approval."),
    };
    format!(
        "{what} There is no terminal here to paste the approval response at, so the response \
         would come back through 'passlane approve' — and until then the session agent has to \
         keep the request's one-time response key, in memory. {why} No request was made: run \
         this command again once the agent runs, or run it in an interactive terminal."
    )
}

/// The first sentence of the no-terminal guidance: which vault needs
/// what, and the id of the request for it.
fn need(request: &PhoneRequest, emitted: &EmittedRequest) -> String {
    let vault = &request.vault_name;
    let rid = short(&emitted.rid);
    match request.operation {
        Operation::Unlock => {
            format!("Vault '{vault}' needs its phone-held key to open (request {rid}…).")
        }
        Operation::Save => {
            format!("Vault '{vault}' needs its phone-held key to save (request {rid}…).")
        }
        Operation::EnrollKey => {
            format!("Creating the key for vault '{vault}' needs an approval (request {rid}…).")
        }
        Operation::RemoveKey => {
            format!("Removing the key from vault '{vault}' needs an approval (request {rid}…).")
        }
        Operation::Reveal { .. } => {
            format!("Vault '{vault}' needs an approval (request {rid}…).")
        }
    }
}

/// The paired phone that holds a vault's key, by the encryption key id
/// the registry records. A registry entry that names the approval page
/// is refused with the way back: the page holds no vault key
/// (passlane#149), so it is never asked for one. `vault` is the vault's
/// name, for the commands of that message.
pub(crate) fn holder_pin(dir: &Path, vault: &str, holder_kid: &str) -> Result<PeerPin, Error> {
    let peers = approvals::load_peers_pinned(dir).map_err(|e| Error::new(&e))?;
    let holder = peers
        .iter()
        .find(|peer| peer.enc_kid().ok().as_deref() == Some(holder_kid));
    if let Some(page) = holder.filter(|peer| crate::actions::hwkey::is_approval_page(peer)) {
        return Err(Error::new(&crate::actions::hwkey::page_holds_no_key(
            vault,
            &page.label,
        )));
    }
    holder.cloned().ok_or_else(|| {
        let mut message = format!(
            "The device that holds the key for this vault (approver {holder_kid}) is no \
                 longer pinned, so it cannot be asked for the challenge response."
        );
        if peers.is_empty() {
            message.push_str(
                " If Phone Key in that phone's app still lists this vault's key, pair \
                     the phone again ('passlane approvals pair'): it is the holder again.",
            );
        } else {
            let pinned: Vec<String> = peers
                .iter()
                .map(|peer| match peer.enc_kid() {
                    Ok(kid) => format!("'{}' ({kid})", peer.label),
                    Err(_) => format!("'{}'", peer.label),
                })
                .collect();
            message.push_str(&format!(
                " Pinned approvers: {}. If Phone Key in the holder's app still lists \
                     this vault's key, pair that phone again ('passlane approvals pair'): it is \
                     the holder again.",
                pinned.join(", ")
            ));
        }
        message.push_str(
            " If the phone is lost, erased or replaced, recover with the recovery \
                 sheet: 'passlane hwkey remove --secret' opens the vault without the phone and \
                 removes its key. Then pair and enroll again ('passlane hwkey add --phone').",
        );
        Error::new(&message)
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::approvals::{mock_phone, mock_phone_answer, mock_phone_answer_at, pin_approver};
    use passlane_approval::keys::IdentityKeys;
    use passlane_approval::message::Decision;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// An in-memory stand-in for the session agent's held answers:
    /// the answer bytes, and whether a live session keeps holding them
    /// (its expiry) — a single-use answer has none and dies on the
    /// first take, exactly as the agent consumes once-scoped grants.
    type Held = (Vec<u8>, Option<u64>);

    /// An in-memory stand-in for the session agent's held answers.
    #[derive(Default)]
    pub(crate) struct MemoryStore {
        answers: Mutex<HashMap<(String, String), Held>>,
        takes: AtomicUsize,
        deposits: AtomicUsize,
        /// Every (vault, challenge) the store was told is a file's own.
        named: Mutex<Vec<(String, String)>>,
    }

    impl MemoryStore {
        /// Deposit a single-use answer: consumed by the command that
        /// takes it, as `passlane approve --response` deposits.
        pub(crate) fn deposit(&self, vault: &str, challenge_hex: &str, answer: [u8; 20]) {
            self.answers.lock().unwrap().insert(
                (vault.to_string(), challenge_hex.to_string()),
                (answer.to_vec(), None),
            );
        }

        /// Deposit an answer a live timed session keeps holding after it
        /// is taken — what a timed approval or `unlock --session`
        /// leaves behind.
        pub(crate) fn deposit_timed(&self, vault: &str, challenge_hex: &str, answer: [u8; 20]) {
            self.answers.lock().unwrap().insert(
                (vault.to_string(), challenge_hex.to_string()),
                (answer.to_vec(), Some(crate::approvals::now_secs() + 3600)),
            );
        }

        pub(crate) fn takes(&self) -> usize {
            self.takes.load(Ordering::SeqCst)
        }

        /// How many times the deposit-offer's acceptance reached the store.
        pub(crate) fn deposits(&self) -> usize {
            self.deposits.load(Ordering::SeqCst)
        }

        /// The challenges the store was told are a vault file's own.
        pub(crate) fn named_challenges(&self) -> Vec<(String, String)> {
            self.named.lock().unwrap().clone()
        }

        /// Whether an answer is held for exactly this vault and challenge.
        pub(crate) fn holds(&self, vault: &str, challenge_hex: &str) -> bool {
            self.answers
                .lock()
                .unwrap()
                .contains_key(&(vault.to_string(), challenge_hex.to_string()))
        }
    }

    impl AnswerStore for MemoryStore {
        fn take(
            &self,
            vault: &str,
            challenge_hex: &str,
        ) -> Option<(Zeroizing<Vec<u8>>, Option<u64>)> {
            self.takes.fetch_add(1, Ordering::SeqCst);
            let key = (vault.to_string(), challenge_hex.to_string());
            let mut answers = self.answers.lock().unwrap();
            // The agent's own semantics: a timed session serves every
            // fetch until it expires (nothing is consumed, and its
            // expiry travels with the answer); a single-use answer is
            // consumed by the one command that takes it.
            let expiry = answers.get(&key)?.1;
            match expiry {
                // A live timed session: served, kept for the next fetch.
                Some(later) if later > crate::approvals::now_secs() => {
                    let answer = answers[&key].0.clone();
                    Some((Zeroizing::new(answer), expiry))
                }
                // An expired timed session: gone, and removed so the
                // next ask mints a fresh request.
                Some(_) => {
                    answers.remove(&key);
                    None
                }
                // A single-use answer: consumed by this very fetch.
                None => answers
                    .remove(&key)
                    .map(|(answer, _)| (Zeroizing::new(answer), None)),
            }
        }

        fn is_running(&self) -> bool {
            true
        }

        fn vault_challenge(&self, vault: &str, challenge_hex: &str) {
            self.named
                .lock()
                .unwrap()
                .push((vault.to_string(), challenge_hex.to_string()));
            // The agent's own semantics: the vault's timed answers for
            // another challenge end, single-use ones are left.
            self.answers
                .lock()
                .unwrap()
                .retain(|(held_vault, held_challenge), (_, expiry)| {
                    held_vault != vault || held_challenge == challenge_hex || expiry.is_none()
                });
        }

        fn deposit(
            &self,
            vault: &str,
            challenge_hex: &str,
            answer_hex: &str,
            secs: u32,
        ) -> Result<u64, String> {
            self.deposits.fetch_add(1, Ordering::SeqCst);
            let answer = passlane_approval::encoding::hex_decode(answer_hex)
                .map_err(|e| format!("malformed answer: {e}"))?;
            self.answers.lock().unwrap().insert(
                (vault.to_string(), challenge_hex.to_string()),
                (answer, Some(crate::approvals::now_secs() + secs as u64)),
            );
            Ok(crate::approvals::now_secs() + secs as u64)
        }

        fn hold_response_key(
            &self,
            rid: &str,
            vault: &str,
            key: &passlane_approval::keys::ResponseKey,
            expires_at: u64,
            _session_secs: u64,
        ) -> Result<(), String> {
            crate::approvals::test_hold(rid, vault, key, expires_at)
        }
    }

    /// A session agent that is not running.
    pub(crate) struct NoAgent;

    impl AnswerStore for NoAgent {
        fn take(
            &self,
            _vault: &str,
            _challenge_hex: &str,
        ) -> Option<(Zeroizing<Vec<u8>>, Option<u64>)> {
            None
        }

        fn is_running(&self) -> bool {
            false
        }

        fn deposit(
            &self,
            _vault: &str,
            _challenge_hex: &str,
            _answer_hex: &str,
            _secs: u32,
        ) -> Result<u64, String> {
            Err("the session agent is not running".into())
        }

        fn hold_response_key(
            &self,
            rid: &str,
            vault: &str,
            key: &passlane_approval::keys::ResponseKey,
            expires_at: u64,
            _session_secs: u64,
        ) -> Result<(), String> {
            let _ = (rid, vault, key, expires_at);
            Err(crate::session_agent::not_running_error().message)
        }
    }

    /// What a scripted terminal was shown, without borrows.
    #[derive(Debug, Clone)]
    struct ShownRecord {
        /// The stdout line of a run without a terminal.
        link_line: String,
        link: String,
        rid: String,
        link_on_stdout: bool,
        /// Whether the QR code is drawn.
        qr_drawn: bool,
        /// The block an interactive run prints for this request.
        block: ApprovalBlock,
    }

    /// A scripted terminal. `on_show` runs when the request appears — it
    /// stands in for whoever approves while the command waits — and
    /// `on_read` produces each paste, given what was shown last.
    /// `confirm_answers` supplies the person's yes/no answers to the
    /// deposit-offer (empty = always decline), and `confirmations` counts
    /// how often the offer was made at all. `copied` records the links
    /// the clipboard was handed (passlane#93).
    struct ScriptedTerminal {
        shown: Mutex<Vec<ShownRecord>>,
        prompts: AtomicUsize,
        /// Guidance shown between pastes (passlane#88's and #92's notes,
        /// the held-session notices).
        notes: Mutex<Vec<String>>,
        confirmations: AtomicUsize,
        /// The questions asked (the offer to skip the approver).
        questions: Mutex<Vec<String>>,
        confirm_answers: Mutex<std::collections::VecDeque<bool>>,
        /// The links offered to the clipboard (passlane#93).
        copied: Mutex<Vec<String>>,
        /// What this terminal can do with a QR code: draws it, unless a
        /// test says otherwise (passlane#116).
        qr: Mutex<Qr>,
        on_show: Mutex<Option<OnShow>>,
        on_read: OnRead,
    }

    /// What a scripted terminal does when a request appears.
    type OnShow = Box<dyn FnOnce(&ShownRecord) + Send>;
    /// What it pastes for one, given what was shown last.
    type OnRead = Box<dyn Fn(&ShownRecord) -> Option<String> + Send + Sync>;

    impl ScriptedTerminal {
        fn new(on_show: Option<OnShow>, on_read: OnRead) -> Self {
            Self {
                shown: Mutex::new(Vec::new()),
                prompts: AtomicUsize::new(0),
                notes: Mutex::new(Vec::new()),
                confirmations: AtomicUsize::new(0),
                questions: Mutex::new(Vec::new()),
                confirm_answers: Mutex::new(std::collections::VecDeque::new()),
                copied: Mutex::new(Vec::new()),
                qr: Mutex::new(Qr::Drawn("(QR code)\n".into())),
                on_show: Mutex::new(on_show),
                on_read,
            }
        }

        fn with_confirm_answers(self, answers: Vec<bool>) -> Self {
            *self.confirm_answers.lock().unwrap() = answers.into();
            self
        }

        fn shown(&self) -> Vec<ShownRecord> {
            self.shown.lock().unwrap().clone()
        }

        /// How many times a paste was asked for — the one-paste rule
        /// (passlane#72) is asserted against this.
        fn prompts(&self) -> usize {
            self.prompts.load(Ordering::SeqCst)
        }

        /// The guidance shown between pastes (passlane#88's and #92's
        /// notes, the held-session notices).
        fn notes(&self) -> Vec<String> {
            self.notes.lock().unwrap().clone()
        }

        /// How many times the deposit-offer was made (passlane#77).
        fn confirmations(&self) -> usize {
            self.confirmations.load(Ordering::SeqCst)
        }

        /// The questions asked (the offer to skip the approver).
        fn questions(&self) -> Vec<String> {
            self.questions.lock().unwrap().clone()
        }

        /// The links offered to the clipboard (passlane#93).
        fn copied_links(&self) -> Vec<String> {
            self.copied.lock().unwrap().clone()
        }
    }

    impl Terminal for ScriptedTerminal {
        fn show(&self, shown: &Shown<'_>) {
            let record = ShownRecord {
                link_line: link_line(shown),
                link: shown.link.to_string(),
                rid: shown.rid.to_string(),
                link_on_stdout: shown.link_on_stdout,
                qr_drawn: shown.qr.is_drawn(),
                block: ApprovalBlock::new(shown, crate::approvals::now_secs()),
            };
            self.shown.lock().unwrap().push(record.clone());
            if let Some(on_show) = self.on_show.lock().unwrap().take() {
                on_show(&record);
            }
        }

        fn qr(&self, _link: &str) -> Qr {
            self.qr.lock().unwrap().clone()
        }

        fn read_response(&self, prompt: &str) -> Option<String> {
            assert_eq!(prompt, "Paste the approval response (empty to cancel)");
            self.prompts.fetch_add(1, Ordering::SeqCst);
            let shown = self.shown.lock().unwrap();
            (self.on_read)(
                shown
                    .last()
                    .expect("a paste is read only after a request is shown"),
            )
        }

        fn note(&self, message: &str) {
            self.notes.lock().unwrap().push(message.to_string());
        }

        fn confirm(&self, question: &str) -> bool {
            self.questions.lock().unwrap().push(question.to_string());
            self.confirmations.fetch_add(1, Ordering::SeqCst);
            self.confirm_answers
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(false)
        }

        fn copy_link(&self, link: &str) -> bool {
            self.copied.lock().unwrap().push(link.to_string());
            true
        }
    }

    /// The keys of the paired phone the rig's vault is held by.
    type PhoneKeys = IdentityKeys;

    /// The paired phone's signed answer to a shown request.
    fn phone_answer(keys: &PhoneKeys, shown: &ShownRecord, answer: Option<[u8; 20]>) -> String {
        phone_answer_scoped(keys, shown, answer, passlane_approval::message::Scope::Once)
    }

    /// The paired phone's signed answer with a granted reuse scope —
    /// the timed choice of the approval screen's picker (passlane#94).
    fn phone_answer_scoped(
        keys: &PhoneKeys,
        shown: &ShownRecord,
        answer: Option<[u8; 20]>,
        scope: passlane_approval::message::Scope,
    ) -> String {
        mock_phone_answer(keys, &shown.rid, Decision::Allow, answer, scope).to_base64url()
    }

    fn phone_denial(keys: &PhoneKeys, shown: &ShownRecord, reason: &str) -> String {
        mock_phone_answer(
            keys,
            &shown.rid,
            Decision::Deny {
                reason: Some(reason.into()),
            },
            None,
            passlane_approval::message::Scope::Once,
        )
        .to_base64url()
    }

    /// What a test's terminal needs to act as the phone or as
    /// `passlane approve --response`: the phone's keys, the approvals
    /// directory, and the session agent's store (when one is running).
    struct Env {
        keys: Arc<Mutex<PhoneKeys>>,
        dir: PathBuf,
        agent: Option<Arc<MemoryStore>>,
    }

    type TerminalFactory = Box<dyn FnOnce(Env) -> Arc<ScriptedTerminal>>;

    /// A scratch approvals state with a paired phone and a transport
    /// against it.
    struct Rig {
        /// Keeps the scratch directories alive; the field is never read.
        #[allow(dead_code)]
        state: tempfile::TempDir,
        dir: PathBuf,
        log_path: PathBuf,
        transport: LinkTransport,
        /// The scripted terminal, to inspect what the person was shown.
        terminal: Arc<ScriptedTerminal>,
        /// The session agent's store, when one is running.
        agent: Option<Arc<MemoryStore>>,
        /// The vault's current seed: `[0x5a; 32]` at first, rotated by
        /// every `ask(Operation::Save)` (see `ask`).
        seed: Mutex<[u8; 32]>,
    }

    /// Fresh seeds for the rigs' saves, so two rigs' post-save
    /// challenges never collide.
    static NEXT_RIG_SEED: AtomicUsize = AtomicUsize::new(0);

    impl Rig {
        /// `interactive`: a person can be prompted. `agent_running`: a
        /// session agent can hold answers. `terminal` builds what the
        /// person (or the approving owner) does. The rig never claims an
        /// agent could be auto-started — tests must not spawn daemons.
        fn new(interactive: bool, agent_running: bool, terminal: TerminalFactory) -> Self {
            let state = tempfile::tempdir().unwrap();
            let dir = state.path().join("approvals");
            std::fs::create_dir_all(&dir).unwrap();
            let (pin, phone) = mock_phone();
            pin_approver(&dir, pin.clone(), None).unwrap();
            let keys = Arc::new(Mutex::new(phone));
            let agent = agent_running.then(|| Arc::new(MemoryStore::default()));
            let store: Arc<dyn AnswerStore> = match &agent {
                Some(agent) => agent.clone(),
                None => Arc::new(NoAgent),
            };
            let terminal = terminal(Env {
                keys,
                dir: dir.clone(),
                agent: agent.clone(),
            });
            let shown_terminal = terminal.clone();
            let log_path = state.path().join("approvals.log");
            let transport = LinkTransport {
                dir: dir.clone(),
                holder: pin,
                requester: "tester".into(),
                interactive,
                options: DisplayOptions::default(),
                store,
                terminal,
                could_autostart: false,
                // Generous: no test should ever be able to wait this long,
                // so a wait that ends does so because of what it found.
                max_wait: Some(Duration::from_secs(30)),
                poll_interval: Duration::from_millis(5),
                log: crate::agent::ApprovalLog::at(&log_path),
                approvals_asked: AtomicUsize::new(0),
                session_held: std::sync::atomic::AtomicBool::new(false),
                timed_seen: std::sync::atomic::AtomicBool::new(false),
            };
            Self {
                state,
                dir,
                log_path,
                transport,
                terminal: shown_terminal,
                agent,
                seed: Mutex::new([0x5a; 32]),
            }
        }

        fn ask(&self, operation: Operation) -> Result<Answer, ResponseError> {
            // The vault's KDF seed as the rig models it: every save
            // generates a fresh one (keepass-ng does so inside the
            // write) and every later challenge — the unlocks that
            // follow — uses it. Repeated unlocks without a save in
            // between reuse the same seed, as the file's does.
            let challenge = match operation {
                Operation::Save => {
                    let mut seed = [0u8; 32];
                    seed[0] = (0x80 + (NEXT_RIG_SEED.fetch_add(1, Ordering::SeqCst) % 0x40)) as u8;
                    *self.seed.lock().unwrap() = seed;
                    seed
                }
                _ => *self.seed.lock().unwrap(),
            };
            self.transport.respond(&PhoneRequest {
                vault_id: "work".into(),
                vault_name: "work".into(),
                operation,
                challenge,
            })
        }

        fn terminal(&self) -> &ScriptedTerminal {
            &self.terminal
        }

        fn agent(&self) -> &MemoryStore {
            self.agent.as_ref().expect("this rig has a running agent")
        }

        fn pending(&self) -> Vec<crate::approvals::pending::PendingRequest> {
            PendingStore::load(&self.dir).unwrap().records().to_vec()
        }

        fn log_lines(&self) -> Vec<serde_json::Value> {
            // No log file means nothing was ever logged.
            let Ok(text) = std::fs::read_to_string(&self.log_path) else {
                return Vec::new();
            };
            text.lines()
                .filter(|l| !l.is_empty())
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        }
    }

    const ANSWER: [u8; 20] = [0x77; 20];

    /// The recovery-sheet secret of passlane#88's desk verification: what
    /// a photograph of the sheet's QR yields, pasted bare.
    const SHEET_SECRET: &str = "7241754c592f2bcee9ced8b12e5966d8a967db12";

    /// A terminal that pastes whatever `paste` decides, as the phone's
    /// owner would.
    fn pasting(
        paste: impl Fn(&PhoneKeys, &ShownRecord) -> Option<String> + Send + Sync + 'static,
    ) -> TerminalFactory {
        Box::new(move |env: Env| {
            Arc::new(ScriptedTerminal::new(
                None,
                Box::new(move |shown| paste(&env.keys.lock().unwrap(), shown)),
            ))
        })
    }

    /// A terminal whose person does as told while the command waits.
    fn reacting(
        react: impl FnOnce(&PhoneKeys, &Path, &MemoryStore, &ShownRecord) + Send + 'static,
    ) -> TerminalFactory {
        Box::new(move |env: Env| {
            let on_show = {
                let keys = env.keys.clone();
                let dir = env.dir.clone();
                let agent = env.agent.clone();
                move |shown: &ShownRecord| {
                    let agent = agent.expect("reacting needs a running agent");
                    react(&keys.lock().unwrap(), &dir, &agent, shown)
                }
            };
            Arc::new(ScriptedTerminal::new(
                Some(Box::new(on_show)),
                Box::new(|_| None),
            ))
        })
    }

    #[test]
    fn a_fresh_answer_store_never_serves_a_cached_answer() {
        // Registering an existing phone-protected vault must prove the
        // SELECTED holder can answer: a cached answer came from whichever
        // holder answered an earlier command, so it is never served —
        // while an answer this flow's own approval produced may still be
        // deposited for the next command.
        let inner = Arc::new(MemoryStore::default());
        inner.deposit("work", "cafe01", [1u8; 20]);
        let fresh = FreshAnswerStore::new(inner.clone());
        assert!(
            AnswerStore::take(&fresh, "work", "cafe01").is_none(),
            "the cached answer is not served"
        );
        assert!(fresh.is_running());
        AnswerStore::deposit(&fresh, "work", "beef02", &"11".repeat(20), 900).unwrap();
        assert!(
            inner.holds("work", "beef02"),
            "deposits still work, for the commands that follow"
        );
    }

    #[test]
    fn interactive_answer_is_pasted_verified_and_used_at_once() {
        let rig = Rig::new(
            true,
            false,
            pasting(|keys, shown| Some(phone_answer(keys, shown, Some(ANSWER)))),
        );
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);

        // The person was told what for, given the link and the QR target.
        let shown = rig.terminal().shown();
        assert_eq!(shown.len(), 1);
        assert_eq!(
            shown[0].block.heading,
            "Approve on your phone: open vault 'work'"
        );
        assert!(shown[0].link.contains("/approve.html#"));
        assert!(
            !shown[0].link_on_stdout,
            "interactive: the link stays on stderr"
        );

        // Used the moment it arrived: the request is spent, not left as a
        // grant, so the same response cannot be presented again.
        let pending = rig.pending();
        assert_eq!(pending[0].state, RequestState::Consumed);
        assert_eq!(pending[0].link.as_deref(), Some(shown[0].link.as_str()));
    }

    #[test]
    fn interactive_denial_is_reported_with_its_reason() {
        let rig = Rig::new(
            true,
            false,
            pasting(|keys, shown| Some(phone_denial(keys, shown, "not while I am away"))),
        );
        let err = rig.ask(Operation::Unlock).unwrap_err();
        assert_eq!(err, ResponseError::Denied("not while I am away".into()));
        assert_eq!(rig.pending()[0].state, RequestState::Denied);
    }

    #[test]
    fn a_reason_ends_its_sentence_once() {
        // passlane#153: a reason gets a full stop before the sentences
        // that follow it, and one that ends its own sentence gets none.
        for (reason, sentence) in [
            ("bad magic", "bad magic."),
            ("bad magic.", "bad magic."),
            ("is that a response?", "is that a response?"),
            ("not a response!", "not a response!"),
        ] {
            assert_eq!(as_sentence(reason.to_string()), sentence, "{reason:?}");
        }
    }

    #[test]
    fn interactive_a_bad_paste_ends_the_command_after_one_prompt() {
        // passlane#72: one paste, one verdict. A malformed blob is not a
        // reason to re-prompt — re-prompting invites pasting the same
        // dead thing again — so the command ends, saying what was
        // expected and what to do.
        let rig = Rig::new(true, false, pasting(|_, _| Some("not an envelope".into())));
        let err = rig.ask(Operation::Save).unwrap_err();
        let ResponseError::Unavailable(message) = &err else {
            panic!("{err:?}")
        };
        assert!(message.contains("not accepted"), "{message}");
        assert!(
            message.contains("is not a valid envelope"),
            "the verifier's reason is carried through: {message}"
        );
        assert!(message.contains("Run the command again."), "{message}");
        // One prompt, no second chance: a malformed paste is not a reason
        // to re-prompt — re-prompting invites pasting the same dead thing
        // again.
        assert_eq!(rig.terminal().prompts(), 1);
        // Nothing was released: a bad paste is not a decision, so the
        // request is still only pending until it expires.
        assert_eq!(rig.pending()[0].state, RequestState::Pending);
    }

    #[test]
    fn interactive_a_sheet_secret_paste_is_guided_and_the_prompt_stays_live() {
        // The desk-verification trap (passlane#88): the recovery sheet's
        // secret, photographed and pasted at the response prompt — bare,
        // then as the versioned payload a scan of a versioned QR yields.
        // Each paste is refused with guidance naming the phone as the
        // secret's destination, the prompt stays live, and the response
        // the prompt actually wants still works: nothing was spent on
        // the refusals.
        let paste = Arc::new(AtomicUsize::new(0));
        let rig = Rig::new(
            true,
            false,
            pasting({
                let paste = paste.clone();
                move |keys, shown| match paste.fetch_add(1, Ordering::SeqCst) {
                    0 => Some(SHEET_SECRET.into()),
                    1 => Some(format!("passlane-vkey:v=1;k={SHEET_SECRET}")),
                    _ => Some(phone_answer(keys, shown, Some(ANSWER))),
                }
            }),
        );
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);

        // The prompt stayed live through both refusals.
        assert_eq!(rig.terminal().prompts(), 3);
        // Each refusal was answered with the guidance, naming the phone
        // as the secret's destination — and never echoing the secret
        // itself. Nothing follows the completed approval.
        let notes = rig.terminal().notes();
        assert_eq!(notes.len(), 2, "{notes:?}");
        for note in &notes {
            assert!(note.contains("recovery secret"), "{note}");
            assert!(note.contains("not an approval response"), "{note}");
            // The guidance sends the secret to the phone.
            assert_eq!(*note, SHEET_SECRET_GUIDANCE);
            assert!(note.contains("It belongs on your phone"), "{note}");
            assert!(
                note.contains("Paste the approval response the app copies after you approve"),
                "{note}"
            );
            assert!(
                !note.contains(SHEET_SECRET),
                "the secret is never echoed: {note}"
            );
        }
        // The refusals spent nothing: one request, consumed by the one
        // real response — the sheet pastes left it untouched.
        let pending = rig.pending();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].state, RequestState::Consumed);
    }

    /// The other natural mixup (passlane#92): pasting the request link
    /// — this command's own link, on its way into the phone app — at
    /// the response prompt. Scheme form and the domain form a
    /// stripped-scheme hand-off leaves, each refused with guidance
    /// naming the app as the link's destination, the prompt stays
    /// live, and the response the prompt wants still works.
    #[test]
    fn interactive_a_request_link_paste_is_guided_and_the_prompt_stays_live() {
        let paste = Arc::new(AtomicUsize::new(0));
        let rig = Rig::new(
            true,
            false,
            pasting({
                let paste = paste.clone();
                move |keys, shown| match paste.fetch_add(1, Ordering::SeqCst) {
                    // The link exactly as this command printed it.
                    0 => Some(shown.link.clone()),
                    // The domain form: what a chat or terminal hand-off
                    // leaves when the scheme is stripped.
                    1 => Some(
                        shown
                            .link
                            .trim_start_matches("https://")
                            .split_whitespace()
                            .collect::<String>(),
                    ),
                    _ => Some(phone_answer(keys, shown, Some(ANSWER))),
                }
            }),
        );
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);

        // The prompt stayed live through both refusals.
        assert_eq!(rig.terminal().prompts(), 3);
        // Each was answered with the guidance naming where the link
        // goes and what this prompt wants instead.
        let notes = rig.terminal().notes();
        assert_eq!(notes.len(), 2, "{notes:?}");
        for note in &notes {
            assert!(
                note.contains("the approval link, not an approval response"),
                "{note}"
            );
            assert_eq!(*note, REQUEST_LINK_GUIDANCE);
            assert!(note.contains("The link goes to your phone"), "{note}");
            assert!(
                note.contains(
                    "the approval response the app copies after you approve (one long run of \
                     letters and digits, not a link)"
                ),
                "{note}"
            );
        }
        // The refusals spent nothing: one request, consumed by the one
        // real response.
        let pending = rig.pending();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].state, RequestState::Consumed);
    }

    #[test]
    fn interactive_request_link_guidance_still_cancels() {
        // As with the sheet guidance: the live prompt is cancellable —
        // an empty paste after the guidance ends the command.
        let paste = Arc::new(AtomicUsize::new(0));
        let rig = Rig::new(
            true,
            false,
            pasting({
                let paste = paste.clone();
                move |_, shown| match paste.fetch_add(1, Ordering::SeqCst) {
                    0 => Some(shown.link.clone()),
                    _ => None,
                }
            }),
        );
        let err = rig.ask(Operation::Unlock).unwrap_err();
        assert!(
            matches!(err, ResponseError::Unavailable(ref m) if m.contains("cancelled")),
            "{err:?}"
        );
        assert_eq!(rig.terminal().prompts(), 2);
        assert_eq!(rig.terminal().notes().len(), 1);
        assert_eq!(rig.pending()[0].state, RequestState::Pending);
    }

    #[test]
    fn interactive_sheet_secret_guidance_still_cancels() {
        // The live prompt is cancellable as ever: an empty paste after
        // the guidance ends the command, and nothing was spent.
        let paste = Arc::new(AtomicUsize::new(0));
        let rig = Rig::new(
            true,
            false,
            pasting({
                let paste = paste.clone();
                move |_, _| match paste.fetch_add(1, Ordering::SeqCst) {
                    0 => Some(format!("passlane-vkey:v=1;k={SHEET_SECRET}")),
                    _ => None,
                }
            }),
        );
        let err = rig.ask(Operation::Unlock).unwrap_err();
        assert!(
            matches!(err, ResponseError::Unavailable(ref m) if m.contains("cancelled")),
            "{err:?}"
        );
        assert_eq!(rig.terminal().prompts(), 2);
        assert_eq!(rig.terminal().notes().len(), 1);
        assert_eq!(rig.pending()[0].state, RequestState::Pending);
    }

    #[test]
    fn interactive_a_genuinely_malformed_envelope_keeps_the_generic_error() {
        // passlane#88's other half: a paste that decodes as an envelope's
        // transport but has the wrong magic is still a dead blob — the
        // generic verifier reason, one paste one verdict, no re-prompt.
        // (Forty-four hex characters: not the sheet's forty, so the sheet
        // guidance does not claim it, but valid base64url — the shape
        // that produced "bad magic" in the wild.)
        let blob = "ab".repeat(22);
        let rig = Rig::new(true, false, pasting(move |_, _| Some(blob.clone())));
        let err = rig.ask(Operation::Save).unwrap_err();
        let ResponseError::Unavailable(message) = &err else {
            panic!("{err:?}")
        };
        assert!(message.contains("not accepted"), "{message}");
        assert!(message.contains("bad magic"), "{message}");
        // The reason ends its sentence before the next one (passlane#153).
        assert!(
            message.contains("bad magic. This prompt waits for request "),
            "{message}"
        );
        assert!(message.contains("Run the command again."), "{message}");
        assert_eq!(
            rig.terminal().prompts(),
            1,
            "one paste, one verdict — no guidance loop"
        );
        assert!(
            rig.terminal().notes().is_empty(),
            "the sheet guidance is not shown: {message}"
        );
        assert_eq!(rig.pending()[0].state, RequestState::Pending);
    }

    // -- passlane#92: the request-link recognizer --

    #[test]
    fn request_links_are_recognized_in_both_forms() {
        // Scheme form, request and pairing links alike ...
        assert!(looks_like_request_link(
            "https://approve.northernpeaks.dev/approve.html#UExBUA"
        ));
        assert!(looks_like_request_link(
            "https://approve.northernpeaks.dev/pair.html#s=ab&e=UExBUA"
        ));
        assert!(looks_like_request_link(
            "http://insecure.example/approve.html#x"
        ));
        // ... the domain form a stripped-scheme hand-off leaves ...
        assert!(looks_like_request_link(
            "approve.northernpeaks.dev/approve.html#UExBUA"
        ));
        // ... and the whitespace a wrapped terminal selection carries.
        assert!(looks_like_request_link(
            "https://approve.northernpeaks.dev/approve.html#UEx\nBUA"
        ));
        assert!(looks_like_request_link("  https://example/x.html#a\n"));
    }

    /// The save block's advice is worded for the app's approval screen,
    /// which has the choice of a time limit (passlane#94).
    #[test]
    fn the_save_advice_names_the_time_limit() {
        assert_eq!(
            SECOND_APPROVAL_ADVICE,
            "This command needs two approvals: one to open, one to save. A save always \
             asks;\nto skip the open in later commands, choose a time limit when you approve it."
        );
    }

    /// A request as the block is built from it: the link
    /// shown and copied, the first approval of the run — each test
    /// changes what it is about.
    fn shown_for<'a>(request: &'a PhoneRequest, link: &'a str) -> Shown<'a> {
        Shown {
            request,
            link,
            rid: "0123456789abcdef0123456789abcdef",
            exp: 1_800_000_000 + 290,
            link_on_stdout: false,
            link_shown: true,
            qr: Qr::Drawn("(QR code)\n".into()),
            link_copied: true,
            second_approval: false,
        }
    }

    fn request_to(operation: Operation) -> PhoneRequest {
        PhoneRequest {
            vault_id: "work".into(),
            vault_name: "work".into(),
            operation,
            challenge: [0x5a; 32],
        }
    }

    const LINK: &str = "https://page.test/approve.html#UExBUAED";

    /// The open block: the heading says what the approval is for, the
    /// link sits under it with the clipboard notice, one sentence says
    /// what to do, and the expiry is a local HH:MM with whole minutes.
    /// No request id, no grace period, anywhere.
    #[test]
    fn the_open_block_is_a_heading_the_link_one_instruction_and_the_expiry() {
        let request = request_to(Operation::Unlock);
        let shown = shown_for(&request, LINK);
        let block = ApprovalBlock::in_time_zone(&shown, 1_800_000_000, &chrono::Utc);
        assert_eq!(
            block,
            ApprovalBlock {
                heading: "Approve on your phone: open vault 'work'".into(),
                advice: None,
                qr_note: None,
                link: Some(LINK.into()),
                clipboard_notice: Some("Link copied to the clipboard."),
                instruction: "Scan the code with the Passlane app, or open the link, and \
                              approve. Then paste the response here.",
                // 1_800_000_290 is 2027-01-15 08:04:50 UTC; 290 seconds
                // are 5 minutes, rounded up.
                expiry: Some("Expires 08:04 (5 min).".into()),
            }
        );
        let text = format!("{block:?}");
        assert!(!text.contains("01234567"), "no request id: {text}");
        assert!(!text.contains("08:09"), "no grace period: {text}");
    }

    /// The save block has the same instruction; its second line appears
    /// only when the save is the command's second approval.
    #[test]
    fn the_save_block_carries_the_advice_as_its_second_line() {
        let request = request_to(Operation::Save);
        let mut shown = shown_for(&request, LINK);
        let block = ApprovalBlock::in_time_zone(&shown, 1_800_000_000, &chrono::Utc);
        assert_eq!(block.heading, "Approve on your phone: save vault 'work'");
        assert_eq!(block.advice, None);
        assert_eq!(
            block.instruction,
            instruction(&Operation::Unlock, Way::CodeOrLink),
            "approving a save is approving an open"
        );

        shown.second_approval = true;
        let block = ApprovalBlock::in_time_zone(&shown, 1_800_000_000, &chrono::Utc);
        assert_eq!(block.advice, Some(SECOND_APPROVAL_ADVICE));
    }

    /// Creating the key is the one approval with more to it than
    /// approving: its instruction is the one statement of what happens
    /// on the phone.
    #[test]
    fn the_create_key_block_says_what_happens_on_the_phone() {
        let request = request_to(Operation::EnrollKey);
        let mut shown = shown_for(&request, LINK);
        shown.exp = 1_800_000_000 + 900;
        let block = ApprovalBlock::in_time_zone(&shown, 1_800_000_000, &chrono::Utc);
        assert_eq!(
            block.heading,
            "Approve on your phone: create the key for vault 'work'"
        );
        assert_eq!(
            block.instruction,
            "Scan the code with the Passlane app, or open the link. The app creates the key and \
             shows a\nrecovery sheet: save or print the sheet, then scan it back in the app. \
             Paste the response here."
        );
        assert_eq!(block.expiry.as_deref(), Some("Expires 08:15 (15 min)."));

        // Without the link (passlane#116 decides when), the design's
        // wording for the app alone.
        shown.link_shown = false;
        let block = ApprovalBlock::in_time_zone(&shown, 1_800_000_000, &chrono::Utc);
        assert_eq!(
            block.instruction,
            "Scan the code with the Passlane app. It creates the key and shows a recovery \
             sheet:\nsave or print the sheet, then scan it back in the app. Paste the response \
             here."
        );
        assert_eq!(block.link, None);
        assert_eq!(block.clipboard_notice, None, "no link, nothing to say");
    }

    /// Without the link the open block is the design's three lines.
    #[test]
    fn a_block_without_the_link_is_written_for_the_app_alone() {
        let request = request_to(Operation::Unlock);
        let mut shown = shown_for(&request, LINK);
        shown.link_shown = false;
        let block = ApprovalBlock::in_time_zone(&shown, 1_800_000_000, &chrono::Utc);
        assert_eq!(
            block.instruction,
            "Scan the code with the Passlane app and approve, then paste the response here."
        );
        assert_eq!(block.link, None);
        assert_eq!(block.clipboard_notice, None);
    }

    /// A link that could not be copied is still shown, without the
    /// notice.
    #[test]
    fn the_clipboard_notice_follows_the_copy() {
        let request = request_to(Operation::Unlock);
        let mut shown = shown_for(&request, LINK);
        shown.link_copied = false;
        let block = ApprovalBlock::in_time_zone(&shown, 1_800_000_000, &chrono::Utc);
        assert_eq!(block.link.as_deref(), Some(LINK));
        assert_eq!(block.clipboard_notice, None);
    }

    /// The expiry is whole minutes, rounded up, with no "(s)" plural;
    /// a request already past its time says 0.
    #[test]
    fn the_expiry_line_is_a_clock_time_and_whole_minutes() {
        let now = 1_800_000_000;
        let line = |left: u64| expiry_line(now + left, now, &chrono::Utc).unwrap();
        assert_eq!(line(60), "Expires 08:01 (1 min).");
        assert_eq!(line(61), "Expires 08:01 (2 min).");
        assert_eq!(line(900), "Expires 08:15 (15 min).");
        assert_eq!(
            expiry_line(now - 5, now, &chrono::Utc).unwrap(),
            "Expires 07:59 (0 min)."
        );
    }

    /// The guidance for a wrong paste names the phone, as the block
    /// above the prompt does.
    #[test]
    fn the_wrong_paste_guidance_names_the_phone() {
        let secret = SHEET_SECRET_GUIDANCE;
        assert!(
            secret.contains("It belongs on your phone: where the app asks"),
            "{secret}"
        );
        assert!(
            secret.contains("the approval response the app copies"),
            "{secret}"
        );
        let link = REQUEST_LINK_GUIDANCE;
        assert!(link.contains("The link goes to your phone."), "{link}");
        for text in [secret, link] {
            assert!(text.contains("not an approval response"), "{text}");
            assert!(!text.contains("approval page"), "{text}");
        }
    }

    /// The operations as the block and its messages name them.
    #[test]
    fn the_block_names_the_three_approvals() {
        assert_eq!(request_to(Operation::Unlock).action(), "open vault 'work'");
        assert_eq!(request_to(Operation::Save).action(), "save vault 'work'");
        assert_eq!(
            request_to(Operation::EnrollKey).action(),
            "create the key for vault 'work'"
        );
    }

    /// The offer after an open names the vault and the phone, not the
    /// session agent, and promises only what a hold gives: the phone is
    /// skipped, for the time or until a save.
    #[test]
    fn the_hold_offer_asks_about_skipping_the_phone() {
        assert_eq!(
            hold_offer("work", 60),
            "Skip the phone for vault 'work' for 60 minutes, or until the next save?"
        );
    }

    #[test]
    fn nothing_else_is_recognized_as_a_request_link() {
        // A response envelope is base64url — no ':', '/' or '.' in the
        // alphabet — so neither marker can appear in one.
        for not_a_link in [
            "UExBUA",
            &"ab".repeat(400),
            SHEET_SECRET,
            "not an envelope",
            // A sheet payload carries a ':' but never '://'.
            "passlane-vkey:v=1;k=7241754c592f2bcee9ced8b12e5966d8a967db12",
            // A bare host with no path is a truncated paste, not the
            // link's shape: the generic error is the honest answer.
            "approve.northernpeaks.dev",
        ] {
            assert!(!looks_like_request_link(not_a_link), "{not_a_link:?}");
        }
    }

    // -- passlane#116: when the QR code and the link are shown --

    /// What a person at the terminal is shown for an open, with the
    /// given options and terminal: the request is emitted, the
    /// paste is cancelled, and what the terminal was handed is returned
    /// with the links the clipboard got.
    fn shown_at_a_terminal(options: DisplayOptions, qr: Option<Qr>) -> (ShownRecord, Vec<String>) {
        let mut rig = Rig::new(true, false, pasting(|_, _| None));
        rig.transport.options = options;
        if let Some(qr) = qr {
            *rig.terminal.qr.lock().unwrap() = qr;
        }
        rig.ask(Operation::Unlock).unwrap_err();
        let shown = rig.terminal().shown();
        assert_eq!(shown.len(), 1);
        (shown[0].clone(), rig.terminal().copied_links())
    }

    const NARROW: Qr = Qr::TooNarrow {
        columns: 80,
        needed: 105,
    };

    /// The default: a terminal, the key on a phone. The QR code, no
    /// link anywhere in the block, the clipboard untouched.
    #[test]
    fn by_default_the_block_is_the_qr_code_without_the_link() {
        let (shown, copied) = shown_at_a_terminal(DisplayOptions::default(), None);
        assert!(shown.qr_drawn);
        assert_eq!(
            shown.block.heading,
            "Approve on your phone: open vault 'work'"
        );
        assert_eq!(shown.block.link, None);
        assert_eq!(shown.block.qr_note, None);
        assert_eq!(shown.block.clipboard_notice, None);
        assert_eq!(
            shown.block.instruction,
            "Scan the code with the Passlane app and approve, then paste the response here."
        );
        assert!(
            copied.is_empty(),
            "the clipboard is touched only with the link"
        );
        assert!(
            !format!("{:?}", shown.block).contains("approve.html"),
            "no link in the block: {:?}",
            shown.block
        );
    }

    /// `--link`: the QR code, the link under the heading, the link on
    /// the clipboard and the block saying so.
    #[test]
    fn with_link_the_block_adds_the_link_and_copies_it() {
        let options = DisplayOptions {
            link: true,
            no_qr: false,
        };
        let (shown, copied) = shown_at_a_terminal(options, None);
        assert!(shown.qr_drawn);
        assert_eq!(shown.block.link.as_deref(), Some(shown.link.as_str()));
        assert_eq!(
            shown.block.clipboard_notice,
            Some("Link copied to the clipboard.")
        );
        assert_eq!(
            shown.block.instruction,
            "Scan the code with the Passlane app, or open the link, and approve. Then paste the \
             response here."
        );
        assert_eq!(
            copied,
            vec![shown.link.clone()],
            "byte-identical to the print"
        );
    }

    /// `--no-qr`: no QR code, the link instead, and no copy — nobody
    /// asked for the link itself. No line explains the missing code:
    /// the person turned it off.
    #[test]
    fn with_no_qr_the_block_has_the_link_and_leaves_the_clipboard_alone() {
        let options = DisplayOptions {
            link: false,
            no_qr: true,
        };
        let (shown, copied) = shown_at_a_terminal(options, Some(Qr::Off));
        assert!(!shown.qr_drawn);
        assert_eq!(shown.block.link.as_deref(), Some(shown.link.as_str()));
        assert_eq!(shown.block.qr_note, None);
        assert_eq!(shown.block.clipboard_notice, None);
        assert_eq!(
            shown.block.instruction,
            "Open the link on your phone and approve in the Passlane app, then paste the \
             response here."
        );
        assert!(copied.is_empty());
    }

    /// `--link --no-qr`: the link, copied, and no QR code.
    #[test]
    fn with_link_and_no_qr_the_link_is_shown_and_copied() {
        let options = DisplayOptions {
            link: true,
            no_qr: true,
        };
        let (shown, copied) = shown_at_a_terminal(options, Some(Qr::Off));
        assert!(!shown.qr_drawn);
        assert_eq!(shown.block.link.as_deref(), Some(shown.link.as_str()));
        assert_eq!(
            shown.block.clipboard_notice,
            Some("Link copied to the clipboard.")
        );
        assert_eq!(copied, vec![shown.link.clone()]);
    }

    /// A terminal narrower than the QR code: no code, one line saying
    /// why, then the link — and no copy.
    #[test]
    fn a_narrow_terminal_gets_one_line_and_the_link() {
        let (shown, copied) = shown_at_a_terminal(DisplayOptions::default(), Some(NARROW));
        assert!(!shown.qr_drawn);
        assert_eq!(
            shown.block.qr_note.as_deref(),
            Some(
                "The terminal is 80 columns wide and the QR code needs 105.\n\
                 Widen the window and run the command again, or open this link:"
            )
        );
        assert_eq!(shown.block.link.as_deref(), Some(shown.link.as_str()));
        assert_eq!(shown.block.clipboard_notice, None);
        assert!(copied.is_empty());

        // With --link as well, the link the person asked for is copied.
        let options = DisplayOptions {
            link: true,
            no_qr: false,
        };
        let (shown, copied) = shown_at_a_terminal(options, Some(NARROW));
        assert!(shown.block.qr_note.is_some());
        assert_eq!(copied, vec![shown.link.clone()]);
    }

    /// stderr is not a terminal (redirected), stdin is: no QR code into
    /// a file, the link in the block, no copy, and no line about a code
    /// nobody was going to see.
    #[test]
    fn a_redirected_stderr_gets_the_link_and_no_qr_code() {
        let (shown, copied) = shown_at_a_terminal(DisplayOptions::default(), Some(Qr::Unseen));
        assert!(!shown.qr_drawn);
        assert!(
            !shown.link_on_stdout,
            "stdin is a terminal: the block is on stderr"
        );
        assert_eq!(shown.block.link.as_deref(), Some(shown.link.as_str()));
        assert_eq!(shown.block.qr_note, None);
        assert!(copied.is_empty());
    }

    /// stdin is not a terminal: the link is on stdout whatever the
    /// options say, the QR code is drawn only where the terminal can
    /// (stderr a terminal), and the clipboard is never touched —
    /// `--link` included.
    #[test]
    fn without_a_terminal_the_link_stays_on_stdout_and_nothing_is_copied() {
        for (options, qr) in [
            (DisplayOptions::default(), Qr::Unseen),
            (DisplayOptions::default(), Qr::Drawn("(QR code)\n".into())),
            (
                DisplayOptions {
                    link: true,
                    no_qr: false,
                },
                Qr::Unseen,
            ),
            (
                DisplayOptions {
                    link: true,
                    no_qr: true,
                },
                Qr::Off,
            ),
        ] {
            // (An agent is running: without one no request is made.)
            let mut rig = Rig::new(false, true, pasting(|_, _| None));
            rig.transport.options = options;
            rig.transport.holder.webauthn = None;
            *rig.terminal.qr.lock().unwrap() = qr.clone();
            rig.ask(Operation::Unlock).unwrap_err();
            let shown = rig.terminal().shown();
            assert!(shown[0].link_on_stdout, "{options:?}");
            assert_eq!(shown[0].qr_drawn, qr.is_drawn(), "{options:?}");
            assert!(rig.terminal().copied_links().is_empty(), "{options:?}");
        }
    }

    /// A link that fits no QR code is still a way in: the block says
    /// there is no code and shows the link.
    #[test]
    fn a_link_that_fits_no_qr_code_is_shown() {
        let (shown, copied) = shown_at_a_terminal(
            DisplayOptions::default(),
            Some(Qr::Failed(
                "could not encode the QR code: data too long".into(),
            )),
        );
        assert_eq!(
            shown.block.qr_note.as_deref(),
            Some("No QR code (could not encode the QR code: data too long). Open this link:")
        );
        assert_eq!(shown.block.link.as_deref(), Some(shown.link.as_str()));
        assert!(copied.is_empty());
    }

    /// Creating the key, by each way the request can reach the approver.
    #[test]
    fn the_create_key_instruction_follows_the_way_in() {
        let create = Operation::EnrollKey;
        assert!(instruction(&create, Way::Code).starts_with("Scan the code with"));
        assert_eq!(
            instruction(&create, Way::Link),
            "Open the link on your phone. The Passlane app creates the key and shows a recovery \
             sheet:\nsave or print the sheet, then scan it back in the app. Paste the response \
             here."
        );
        // Only a block with the code talks about scanning it, and no
        // block sends the person to the approval page.
        for operation in [Operation::Unlock, Operation::EnrollKey] {
            let text = instruction(&operation, Way::Link);
            assert!(!text.contains("the code"), "{text}");
            for way in [Way::Code, Way::CodeOrLink, Way::Link] {
                let text = instruction(&operation, way);
                assert!(!text.contains("page"), "{text}");
            }
        }
    }

    // -- passlane#93: the link on the clipboard at print time --

    #[test]
    fn an_interactive_run_puts_the_exact_link_on_the_clipboard() {
        // The clipboard copy fires where the paste-prompt does: with the
        // link the command just printed, byte-identical — the desk
        // ceremony's paste path, no terminal selection involved. The
        // link is copied where it was asked for with `--link`.
        let mut rig = Rig::new(
            true,
            false,
            pasting(|keys, shown| Some(phone_answer(keys, shown, Some(ANSWER)))),
        );
        rig.transport.options = DisplayOptions {
            link: true,
            no_qr: false,
        };
        rig.ask(Operation::Unlock).unwrap();
        let shown = rig.terminal().shown();
        let copied = rig.terminal().copied_links();
        assert_eq!(copied.len(), 1, "one copy, at print time");
        assert_eq!(copied[0], shown[0].link, "byte-identical to the print");
        // The print and QR are unchanged: the link and QR the person
        // sees are exactly what they were.
        assert!(shown[0].link.contains("/approve.html#"));
        assert!(!shown[0].link_on_stdout, "interactive: stderr link");
    }

    #[test]
    fn a_headless_run_never_touches_the_clipboard() {
        // No terminal, no person: the link is stdout, for an agent to
        // relay — the clipboard is not the CLI's to write.
        let rig = Rig::new(false, true, pasting(|_, _| None));
        rig.ask(Operation::Unlock).unwrap_err();
        assert!(
            rig.terminal().copied_links().is_empty(),
            "headless: no clipboard"
        );
        assert!(rig.terminal().shown()[0].link_on_stdout);
    }

    // -- passlane#94: the timed scope and the save block's advice --

    /// The request policy: unlock requests offer the timed scope (the
    /// protocol's cap — the one-hour tier), save and enrollment
    /// requests stay single-use.
    #[test]
    fn unlock_requests_offer_the_timed_scope_and_writes_do_not() {
        assert_eq!(
            requested_session_secs() as u64,
            passlane_approval::policy::Policy::default().max_session_secs,
            "the offered window is the protocol's session cap"
        );

        let rig = Rig::new(
            true,
            false,
            pasting(|keys, shown| Some(phone_answer(keys, shown, Some(ANSWER)))),
        );
        rig.ask(Operation::Unlock).unwrap();
        let unlock = &rig.pending()[0];
        assert_eq!(
            unlock.requested_timed,
            Some(requested_session_secs()),
            "an unlock request offers the timed window"
        );

        rig.ask(Operation::Save).unwrap();
        let save = &rig.pending()[1];
        assert_eq!(
            save.requested_timed, None,
            "a save's answer belongs to the write that asked for it"
        );
    }

    /// An approval granted with the timed scope is held as a session —
    /// no question asked, the approver already chose — and the next
    /// command rides it.
    #[test]
    fn a_timed_approval_is_held_as_a_session_without_being_asked() {
        let rig = Rig::new(
            true,
            true,
            pasting(|keys, shown| {
                Some(phone_answer_scoped(
                    keys,
                    shown,
                    Some(ANSWER),
                    passlane_approval::message::Scope::Timed { seconds: 900 },
                ))
            }),
        );
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);

        // The approver's choice, not the CLI's question: no offer made.
        assert_eq!(rig.terminal().confirmations(), 0);
        // The answer is held for the granted window ...
        assert!(rig.agent().holds("work", &"5a".repeat(32)));
        let notes = rig.terminal().notes();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("Held until"), "{notes:?}");
        assert!(notes[0].contains("do not ask the phone again"), "{notes:?}");
        // ... and nothing else is said.
        assert!(!notes.iter().any(|n| n.contains("Tip")), "{notes:?}");

        // The held answer serves the next command: no new request.
        let second = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(second.origin, AnswerOrigin::SessionAgent);
        assert_eq!(rig.terminal().shown().len(), 1);
    }

    /// A timed approval with nowhere to keep the answer is still used
    /// for this command; the warning names what is missing, and is the
    /// only thing said.
    #[test]
    fn a_timed_approval_that_cannot_be_held_still_serves_the_command() {
        let rig = Rig::new(
            true,
            false, // no agent, none startable: nothing could hold it
            pasting(|keys, shown| {
                Some(phone_answer_scoped(
                    keys,
                    shown,
                    Some(ANSWER),
                    passlane_approval::message::Scope::Timed { seconds: 900 },
                ))
            }),
        );
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        let notes = rig.terminal().notes();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].contains("Warning: the approval was not held"),
            "the warning names it: {notes:?}"
        );
        assert_eq!(notes.len(), 1, "the warning, nothing else: {notes:?}");
    }

    // -- passlane#96: the interactive hold auto-starts the agent --

    /// The transport's hold against an in-process agent (passlane#96):
    /// `deposit` runs the real deposit body
    /// (`session_agent::deposit_answer_session`), with the injected
    /// connect starting a scratch-socket server. The store itself is
    /// injected because the `AnswerStore` trait is this unit's boundary
    /// — the rig has always injected the store — while the production
    /// store's own chain (`AgentAnswerStore` through the real
    /// `connect_or_start`, only the spawn doubled) has its test in
    /// session_agent.
    #[cfg(unix)]
    struct SpawningStore {
        /// The socket the doubled agent serves.
        socket: PathBuf,
        /// The `needed_session_secs` every deposit asked the connect for.
        asked_secs: Mutex<Vec<u64>>,
    }

    #[cfg(unix)]
    impl SpawningStore {
        fn new(root: &Path) -> Self {
            Self {
                socket: root.join("agent.sock"),
                asked_secs: Mutex::new(Vec::new()),
            }
        }

        fn client(&self) -> Option<passlane_agent::client::AgentClient> {
            passlane_agent::client::AgentClient::connect(&self.socket).ok()
        }

        /// The windows the deposits asked the connect for.
        fn asked_secs(&self) -> Vec<u64> {
            self.asked_secs.lock().unwrap().clone()
        }
    }

    #[cfg(unix)]
    impl AnswerStore for SpawningStore {
        fn take(
            &self,
            vault: &str,
            challenge_hex: &str,
        ) -> Option<(Zeroizing<Vec<u8>>, Option<u64>)> {
            let mut client = self.client()?;
            match client.get_challenge_response(vault, challenge_hex) {
                Ok((response, expiry)) => {
                    let bytes = passlane_approval::encoding::hex_decode(&response).ok()?;
                    (bytes.len() == passlane_approval::message::CHALLENGE_RESPONSE_LEN)
                        .then_some((Zeroizing::new(bytes), expiry))
                }
                Err(_) => None,
            }
        }

        fn is_running(&self) -> bool {
            self.client().is_some()
        }

        fn deposit(
            &self,
            vault: &str,
            challenge_hex: &str,
            answer_hex: &str,
            secs: u32,
        ) -> Result<u64, String> {
            let socket = self.socket.clone();
            crate::session_agent::deposit_answer_session_with(
                vault,
                challenge_hex,
                answer_hex,
                secs,
                &|needed| {
                    self.asked_secs.lock().unwrap().push(needed);
                    serve_on(&socket)
                },
            )
            .map_err(|e| e.message)
        }

        fn hold_response_key(
            &self,
            rid: &str,
            vault: &str,
            key: &passlane_approval::keys::ResponseKey,
            expires_at: u64,
            _session_secs: u64,
        ) -> Result<(), String> {
            let socket = self.socket.clone();
            crate::session_agent::hold_response_key_with(rid, vault, key, expires_at, &|| {
                serve_on(&socket)
            })
        }
    }

    /// Bind an in-process agent on `socket` and return a client to it —
    /// the spawn double for a deposit's connect (passlane#96), like
    /// `serve_like_the_daemon` in the session-agent tests: a socket
    /// already being served is connected to, never re-bound.
    #[cfg(unix)]
    fn serve_on(socket: &Path) -> Result<passlane_agent::client::AgentClient, Error> {
        use passlane_agent::server::{AgentConfig, AgentServer};
        let config = AgentConfig::new(socket).with_sweep_interval(Duration::from_millis(20));
        match AgentServer::bind(config) {
            Ok(server) => {
                std::thread::spawn(move || server.serve().unwrap());
            }
            // A double that is already serving: connect to it, exactly
            // as a spawned daemon yields to one that won the bind.
            Err(passlane_agent::error::AgentError::AlreadyRunning(_)) => {}
            Err(e) => return Err(Error::new(&e.to_string())),
        }
        passlane_agent::client::AgentClient::connect(socket).map_err(|e| Error::new(&e.to_string()))
    }

    /// The acceptance case (passlane#96): an interactive approval granted
    /// with the timed scope, no agent running, one allowed to start —
    /// the hold lands, not the warning. The deposit runs the production
    /// body with the connect doubled, the spawned agent keeps the answer
    /// for the window the approver granted, and the next command rides
    /// it without asking the phone again.
    #[cfg(unix)]
    #[test]
    fn a_timed_approval_with_no_agent_starts_one_and_lands_the_hold() {
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("approvals");
        std::fs::create_dir_all(&dir).unwrap();
        let (pin, phone) = mock_phone();
        pin_approver(&dir, pin.clone(), None).unwrap();
        let keys = Arc::new(Mutex::new(phone));
        let keys_for_paste = keys.clone();
        let terminal = Arc::new(ScriptedTerminal::new(
            None,
            Box::new(move |shown| {
                Some(phone_answer_scoped(
                    &keys_for_paste.lock().unwrap(),
                    shown,
                    Some(ANSWER),
                    passlane_approval::message::Scope::Timed { seconds: 900 },
                ))
            }),
        ));
        let shown_notes = terminal.clone();
        let store = Arc::new(SpawningStore::new(state.path()));
        let transport = LinkTransport {
            dir: dir.clone(),
            holder: pin,
            requester: "tester".into(),
            interactive: true,
            options: DisplayOptions::default(),
            store: store.clone(),
            terminal,
            // The hold asks nothing of this gate: the approver already
            // chose, so it deposits regardless — as in production, where
            // `autostart_ready` only shapes the once-scoped offer.
            could_autostart: false,
            max_wait: Some(Duration::from_secs(30)),
            poll_interval: Duration::from_millis(5),
            log: crate::agent::ApprovalLog::at(state.path().join("approvals.log")),
            approvals_asked: AtomicUsize::new(0),
            session_held: std::sync::atomic::AtomicBool::new(false),
            timed_seen: std::sync::atomic::AtomicBool::new(false),
        };
        let request = PhoneRequest {
            vault_id: "work".into(),
            vault_name: "work".into(),
            operation: Operation::Unlock,
            challenge: [0x5a; 32],
        };
        let answer = transport.respond(&request).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);

        // The hold landed: its note, and no warning.
        let notes = shown_notes.notes();
        assert!(
            notes
                .iter()
                .any(|n| n.contains("Held until") && n.contains("(memory only)")),
            "the hold's note: {notes:?}"
        );
        assert!(
            !notes
                .iter()
                .any(|n| n.contains("Warning: the approval was not held")),
            "the approver's window is not dropped: {notes:?}"
        );
        // The granted window shaped the deposit: 900 s granted, the hold
        // asked for what remained of it.
        let asked = store.asked_secs();
        assert_eq!(asked.len(), 1, "one deposit: {asked:?}");
        assert!(
            asked[0] > 0 && asked[0] <= 900,
            "the remaining window, not a fresh one: {asked:?}"
        );
        // The next command rides the session the deposit landed: no new
        // request, no new prompt, the answer served by the agent.
        let second = transport.respond(&request).unwrap();
        assert_eq!(second.response.as_slice(), ANSWER);
        assert_eq!(second.origin, AnswerOrigin::SessionAgent);
        assert_eq!(shown_notes.shown().len(), 1, "no second request");
        assert_eq!(shown_notes.prompts(), 1, "no second paste prompt");
    }

    /// A deposit through the real body whose connect refuses exactly as
    /// the refusal cases do (passlane#96): the command still has its
    /// answer, and the hold is dropped with today's warning, unchanged.
    #[cfg(unix)]
    struct RefusedConnect(String);

    #[cfg(unix)]
    impl AnswerStore for RefusedConnect {
        fn take(
            &self,
            _vault: &str,
            _challenge_hex: &str,
        ) -> Option<(Zeroizing<Vec<u8>>, Option<u64>)> {
            None
        }

        fn is_running(&self) -> bool {
            false
        }

        fn deposit(
            &self,
            vault: &str,
            challenge_hex: &str,
            answer_hex: &str,
            secs: u32,
        ) -> Result<u64, String> {
            let why = self.0.clone();
            crate::session_agent::deposit_answer_session_with(
                vault,
                challenge_hex,
                answer_hex,
                secs,
                &move |_| Err(Error::new(&why)),
            )
            .map_err(|e| e.message)
        }

        fn hold_response_key(
            &self,
            rid: &str,
            vault: &str,
            key: &passlane_approval::keys::ResponseKey,
            expires_at: u64,
            _session_secs: u64,
        ) -> Result<(), String> {
            let _ = (rid, vault, key, expires_at);
            Err(self.0.clone())
        }
    }

    /// The refusals keep today's warning (passlane#96): a dead socket
    /// named by `PASSLANE_AGENT_SOCK` (never a silent fallback,
    /// passlane#65), and the not-running message a missing binary or an
    /// opted-out environment produces. Each is the message the real
    /// `connect_or_start` returns for its case, so the warning shown is
    /// byte-for-byte today's.
    #[cfg(unix)]
    #[test]
    fn hold_refusals_keep_todays_warning_through_the_deposit() {
        let dead_socket = crate::session_agent::to_error(
            passlane_agent::error::AgentError::NotListening(PathBuf::from("/tmp/dead-named.sock")),
        )
        .message;
        for refusal in [
            crate::session_agent::not_running_error().message,
            dead_socket,
        ] {
            let state = tempfile::tempdir().unwrap();
            let dir = state.path().join("approvals");
            std::fs::create_dir_all(&dir).unwrap();
            let (pin, phone) = mock_phone();
            pin_approver(&dir, pin.clone(), None).unwrap();
            let keys = Arc::new(Mutex::new(phone));
            let keys_for_paste = keys.clone();
            let terminal = Arc::new(ScriptedTerminal::new(
                None,
                Box::new(move |shown| {
                    Some(phone_answer_scoped(
                        &keys_for_paste.lock().unwrap(),
                        shown,
                        Some(ANSWER),
                        passlane_approval::message::Scope::Timed { seconds: 900 },
                    ))
                }),
            ));
            let shown_notes = terminal.clone();
            let transport = LinkTransport {
                dir: dir.clone(),
                holder: pin,
                requester: "tester".into(),
                interactive: true,
                options: DisplayOptions::default(),
                store: Arc::new(RefusedConnect(refusal.clone())),
                terminal,
                could_autostart: false,
                max_wait: Some(Duration::from_secs(30)),
                poll_interval: Duration::from_millis(5),
                log: crate::agent::ApprovalLog::at(state.path().join("approvals.log")),
                approvals_asked: AtomicUsize::new(0),
                session_held: std::sync::atomic::AtomicBool::new(false),
                timed_seen: std::sync::atomic::AtomicBool::new(false),
            };
            let answer = transport
                .respond(&PhoneRequest {
                    vault_id: "work".into(),
                    vault_name: "work".into(),
                    operation: Operation::Unlock,
                    challenge: [0x5a; 32],
                })
                .unwrap();
            assert_eq!(answer.response.as_slice(), ANSWER);
            assert_eq!(answer.origin, AnswerOrigin::LinkTransport);
            let notes = shown_notes.notes();
            assert!(
                notes
                    .iter()
                    .any(|n| n == &format!("Warning: the approval was not held: {refusal}")),
                "today's warning, unchanged: {notes:?}"
            );
        }
    }

    /// No tip line follows an approval, whatever was or was not held:
    /// the advice has one place, the second line of a save block.
    #[test]
    fn an_approval_completing_with_nothing_held_draws_no_tip() {
        let rig = Rig::new(
            true,
            false,
            pasting(|keys, shown| Some(phone_answer(keys, shown, Some(ANSWER)))),
        );
        rig.ask(Operation::Unlock).unwrap();
        rig.ask(Operation::Save).unwrap();
        let notes = rig.terminal().notes();
        assert!(notes.is_empty(), "nothing after an approval: {notes:?}");
    }

    /// A declined offer leaves nothing held, and still nothing is said
    /// after it. The offer asks about the vault, in the block's terms.
    #[test]
    fn a_declined_offer_draws_no_tip() {
        let rig = Rig::new(true, true, holding(false));
        rig.ask(Operation::Unlock).unwrap();
        assert_eq!(rig.terminal().confirmations(), 1, "the offer was made");
        assert_eq!(
            rig.terminal().questions(),
            ["Skip the phone for vault 'work' for 60 minutes, or until the next save?"]
        );
        let notes = rig.terminal().notes();
        assert!(notes.is_empty(), "{notes:?}");
    }

    /// An accepted offer holds a session: the held-until notice is the
    /// only thing said.
    #[test]
    fn an_accepted_offer_holds_a_session_and_says_only_so() {
        let rig = Rig::new(true, true, holding(true));
        rig.ask(Operation::Unlock).unwrap();
        let notes = rig.terminal().notes();
        assert_eq!(
            notes.len(),
            1,
            "the held-until notice, nothing else: {notes:?}"
        );
        assert!(notes[0].contains("Held until"), "{notes:?}");
    }

    /// An answer served by a live session never even reaches the
    /// approval flow — no request, no block. (An agent-held answer
    /// consuming into this command is the "session is live" case.)
    #[test]
    fn a_session_served_answer_draws_no_block() {
        let prompts = Arc::new(AtomicUsize::new(0));
        let rig = Rig::new(
            true,
            true,
            Box::new(move |env: Env| {
                env.agent
                    .as_ref()
                    .expect("agent")
                    .deposit("work", &"5a".repeat(32), ANSWER);
                Arc::new(ScriptedTerminal::new(
                    None,
                    Box::new(move |_| {
                        prompts.fetch_add(1, Ordering::SeqCst);
                        None
                    }),
                ))
            }),
        );
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.origin, AnswerOrigin::SessionAgent);
        assert!(rig.terminal().shown().is_empty(), "no request went out");
        assert!(rig.terminal().notes().is_empty(), "and nothing was said");
    }

    /// An open names the file's challenge to the store, which lets go of
    /// timed answers for an earlier version of the file. A save's
    /// challenge is not the file's until the save is done, so a save
    /// names nothing.
    #[test]
    fn an_open_names_the_files_challenge_and_a_save_does_not() {
        let rig = Rig::new(
            true,
            true,
            Box::new(|_| Arc::new(ScriptedTerminal::new(None, Box::new(|_| None)))),
        );
        let agent = rig.agent.clone().expect("agent");
        let (current, earlier, pending) = ("5a".repeat(32), "11".repeat(32), "22".repeat(32));
        agent.deposit_timed("work", &current, ANSWER);
        agent.deposit_timed("work", &earlier, ANSWER);
        agent.deposit("work", &pending, ANSWER);
        agent.deposit_timed("home", &earlier, ANSWER);

        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.origin, AnswerOrigin::SessionAgent);
        assert_eq!(
            agent.named_challenges(),
            [("work".to_string(), current.clone())]
        );
        assert!(!agent.holds("work", &earlier), "the earlier file's answer");
        assert!(agent.holds("work", &current));
        assert!(agent.holds("work", &pending), "a single-use answer stays");
        assert!(
            agent.holds("home", &earlier),
            "another vault's answer stays"
        );

        // The save's fresh challenge: asked for, never named.
        let _ = rig.ask(Operation::Save);
        assert_eq!(agent.named_challenges().len(), 1);
        assert!(agent.holds("work", &current));
    }

    /// The second line of a run's second block (the save after the
    /// open): the moment the double-ask is felt, the advice is given —
    /// inside the block, under its heading, not as a note after it.
    #[test]
    fn a_second_approval_in_one_run_says_how_one_approval_covers_both() {
        let rig = Rig::new(
            true,
            false,
            pasting(|keys, shown| Some(phone_answer(keys, shown, Some(ANSWER)))),
        );
        rig.ask(Operation::Unlock).unwrap();
        rig.ask(Operation::Save).unwrap();
        let shown = rig.terminal().shown();
        assert_eq!(
            shown[0].block.advice, None,
            "the open is the first approval"
        );
        assert_eq!(
            shown[1].block.heading,
            "Approve on your phone: save vault 'work'"
        );
        assert_eq!(shown[1].block.advice, Some(SECOND_APPROVAL_ADVICE));
        let notes = rig.terminal().notes();
        assert!(notes.is_empty(), "the advice is in the block: {notes:?}");
    }

    /// Without a terminal nobody reads a block: a later request of the
    /// same run carries no advice, and nothing is copied.
    #[test]
    fn a_run_without_a_terminal_gets_no_advice() {
        let rig = Rig::new(false, true, pasting(|_, _| None));
        // An open without a terminal exits with guidance, every time.
        assert!(rig.ask(Operation::Unlock).is_err());
        assert!(rig.ask(Operation::Unlock).is_err());
        let shown = rig.terminal().shown();
        assert_eq!(shown.len(), 2);
        assert!(shown.iter().all(|s| s.link_on_stdout), "{shown:?}");
        assert!(shown.iter().all(|s| s.block.advice.is_none()), "{shown:?}");
        assert!(rig.terminal().copied_links().is_empty());
    }

    /// When the unlock rode a session, the save is the run's FIRST ask
    /// — nothing was bridged away, no note. This is the desk ceremony
    /// the acceptance asks for: with a session live, one command is
    /// one approval.
    #[test]
    fn no_advice_when_the_unlock_rode_a_session() {
        let rig = Rig::new(
            true,
            true,
            Box::new(|env: Env| {
                // A session holds the unlock's answer before the run
                // begins — what a timed approval or `unlock --session`
                // leaves behind.
                env.agent
                    .as_ref()
                    .expect("agent")
                    .deposit("work", &"5a".repeat(32), ANSWER);
                pasting(|keys, shown| Some(phone_answer(keys, shown, Some(ANSWER))))(env)
            }),
        );
        // The unlock is served by the session: no request at all.
        rig.ask(Operation::Unlock).unwrap();
        // The save — a fresh challenge the session cannot hold — is
        // this transport's first ask, and no note appears.
        rig.ask(Operation::Save).unwrap();
        let shown = rig.terminal().shown();
        assert_eq!(shown.len(), 1, "one request, the save's");
        assert_eq!(
            shown[0].block.advice, None,
            "the save was the first ask of this run"
        );
        let notes = rig.terminal().notes();
        assert!(notes.is_empty(), "and nothing is said after it: {notes:?}");
    }

    /// When the unlock rode a live **timed** session, the save is the
    /// run's first ask — its block carries no advice, and nothing is
    /// said after it.
    #[test]
    fn a_served_timed_session_keeps_the_advice_quiet() {
        let rig = Rig::new(
            true,
            true,
            Box::new(|env: Env| {
                env.agent
                    .as_ref()
                    .expect("agent")
                    .deposit_timed("work", &"5a".repeat(32), ANSWER);
                pasting(|keys, shown| Some(phone_answer(keys, shown, Some(ANSWER))))(env)
            }),
        );
        // The unlock is served by the still-live session: no request,
        // and the session's deadline travels with the answer — nothing
        // downstream may hold it past that.
        let served = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(served.response.as_slice(), ANSWER);
        assert_eq!(served.origin, AnswerOrigin::SessionAgent);
        assert!(
            matches!(served.grant, AnswerGrant::HeldUntil(_)),
            "the serving session's deadline bounds the answer: {:?}",
            served.grant
        );
        // The save — a fresh challenge the session cannot hold — is
        // this transport's first ask, so the note stays quiet.
        rig.ask(Operation::Save).unwrap();
        let shown = rig.terminal().shown();
        assert_eq!(shown.len(), 1, "one request, the save's");
        assert_eq!(
            shown[0].block.advice, None,
            "the save was the first ask of this run"
        );
        let notes = rig.terminal().notes();
        assert!(notes.is_empty(), "and nothing is said after it: {notes:?}");
    }

    /// An approval that can no longer be given says for what and since
    /// when, in the block's terms, and what to do.
    #[test]
    fn an_expired_approval_names_what_it_was_for_and_when_it_expired() {
        let request = request_to(Operation::Unlock);
        let exp = 1_800_000_290;
        let at = clock_time(exp, &chrono::Local).unwrap();
        assert_eq!(at.len(), 5, "HH:MM: {at}");
        assert_eq!(
            expired_message(&request, exp),
            format!("The approval for open vault 'work' expired at {at}. Run the command again.")
        );
        assert_eq!(clock_time(exp, &chrono::Utc).unwrap(), "08:04");
    }

    /// A request whose answers can no longer be redeemed is not
    /// prompted for at all: the command ends with the expiry message.
    #[test]
    fn interactive_an_expired_request_is_not_prompted_for() {
        let rig = Rig::new(true, false, pasting(|_, _| None));
        let request = request_to(Operation::Save);
        let now = crate::approvals::now_secs();
        let emitted = EmittedRequest {
            rid: "0123456789abcdef0123456789abcdef".into(),
            link: LINK.into(),
            envelope: String::new(),
            exp: now - 301,
            redeem_until: now - 1,
            response_key: None,
        };
        let err = rig
            .transport
            .answered_at_the_terminal(&request, &emitted)
            .unwrap_err();
        assert_eq!(
            err,
            ResponseError::Unavailable(expired_message(&request, emitted.exp))
        );
        assert!(
            err.to_string()
                .starts_with("The approval for save vault 'work' expired at ")
        );
        assert_eq!(rig.terminal().prompts(), 0, "nothing was asked");
        // The log says the request ran out of time, not that it was
        // denied (passlane#155).
        let events = rig.log_lines();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["event"], "decision");
        assert_eq!(events[0]["id"], emitted.rid.as_str());
        assert_eq!(events[0]["field"], "save");
        assert_eq!(events[0]["decision"], "expired");
    }

    /// A prompt that stood open until the request could no longer be
    /// redeemed ends as expired, whatever is pasted then, and the log
    /// says so (passlane#155).
    #[test]
    fn interactive_a_paste_after_the_redemption_deadline_is_logged_as_expired() {
        let reads = Arc::new(AtomicUsize::new(0));
        let rig = Rig::new(true, false, {
            let reads = reads.clone();
            pasting(move |_, _| {
                // The first prompt is cancelled at once. The second is
                // answered after its request's deadline.
                if reads.fetch_add(1, Ordering::SeqCst) == 0 {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(2100));
                Some("anything".into())
            })
        });
        // The scripted terminal reads a paste only once a request has
        // been shown: this one is, and is cancelled.
        rig.ask(Operation::Unlock).unwrap_err();
        assert_eq!(rig.log_lines().len(), 1, "that request, and no decision");
        let request = request_to(Operation::Unlock);
        let now = crate::approvals::now_secs();
        let emitted = EmittedRequest {
            rid: "0123456789abcdef0123456789abcdef".into(),
            link: LINK.into(),
            envelope: String::new(),
            exp: now - 300,
            redeem_until: now + 1,
            response_key: None,
        };
        let err = rig
            .transport
            .answered_at_the_terminal(&request, &emitted)
            .unwrap_err();
        assert_eq!(
            err,
            ResponseError::Unavailable(expired_message(&request, emitted.exp))
        );
        assert_eq!(rig.terminal().prompts(), 2, "it was asked once more");
        let events = rig.log_lines();
        assert_eq!(events.len(), 2, "{events:?}");
        assert_eq!(events[1]["id"], emitted.rid.as_str());
        assert_eq!(events[1]["decision"], "expired");
    }

    #[test]
    fn interactive_a_cancelled_paste_says_so_in_one_sentence() {
        let rig = Rig::new(true, false, pasting(|_, _| None));
        let err = rig.ask(Operation::Unlock).unwrap_err();
        assert_eq!(
            err.to_string(),
            "The approval was cancelled: nothing was pasted."
        );
    }

    #[test]
    fn interactive_giving_up_ends_the_request_without_an_answer() {
        // An empty paste cancels at once.
        let rig = Rig::new(true, false, pasting(|_, _| None));
        let err = rig.ask(Operation::Unlock).unwrap_err();
        assert!(
            matches!(err, ResponseError::Unavailable(ref m) if m.contains("cancelled")),
            "{err:?}"
        );
        assert_eq!(rig.terminal().shown().len(), 1, "no second request");
    }

    #[test]
    fn interactive_a_wrong_blob_is_rejected_once_and_names_both_requests() {
        // The blob answers an earlier, still-pending request (a different
        // command's). It is refused BEFORE verification — so the other
        // command's approval is not spent — with both request ids in the
        // message so the mixup explains itself.
        let pasted: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let keys_slot: Arc<Mutex<Option<Arc<Mutex<PhoneKeys>>>>> = Arc::new(Mutex::new(None));
        let rig = Rig::new(true, false, {
            let pasted = pasted.clone();
            let keys_slot = keys_slot.clone();
            Box::new(move |env: Env| {
                *keys_slot.lock().unwrap() = Some(env.keys.clone());
                Arc::new(ScriptedTerminal::new(
                    None,
                    Box::new(move |_| pasted.lock().unwrap().clone()),
                ))
            })
        });
        // Command one abandons its request at the prompt (nothing pasted
        // yet), leaving it pending; its response blob is then built from
        // that request and pasted into command two's prompt.
        let _ = rig.ask(Operation::Unlock).unwrap_err();
        let shown = rig.terminal().shown();
        let keys = keys_slot.lock().unwrap().clone().unwrap();
        let blob = phone_answer(&keys.lock().unwrap(), &shown[0], Some(ANSWER));
        *pasted.lock().unwrap() = Some(blob.clone());
        let err = rig.ask(Operation::Save).unwrap_err();
        let ResponseError::Unavailable(message) = &err else {
            panic!("{err:?}")
        };
        let pending = rig.pending();
        let wrong = &pending[0].rid; // the abandoned request's
        let expected = &pending[1].rid; // the save's own
        assert!(
            message.contains(&wrong[..8]),
            "names the answered one: {message}"
        );
        assert!(
            message.contains(&expected[..8]),
            "names the expected one: {message}"
        );
        assert!(
            message.contains("another command's live request"),
            "says what state the answered request is in: {message}"
        );
        assert!(
            message.contains(&format!("save vault '{}'", pending[1].vault)),
            "says what the prompt waits for: {message}"
        );
        assert!(message.contains("Run the command again."), "{message}");
        assert_eq!(
            rig.terminal().prompts(),
            2,
            "one prompt per command, no retry"
        );
        // The refusal happened before verification, so it spent nothing:
        // the abandoned request is still pending. Its response opens
        // with the key the command that asked kept, and with nothing
        // else — that command is gone, so nobody else can redeem it.
        assert_eq!(pending[0].state, RequestState::Pending, "{message}");
        let redeemed = approvals::verify_response(
            &rig.dir,
            &blob,
            Disposition::Grant,
            &crate::approvals::TestKeys,
            &|_| Ok(()),
        );
        assert!(
            redeemed
                .as_ref()
                .is_err_and(|e| e.contains("no response key is held")),
            "{redeemed:?}"
        );
        assert_eq!(rig.pending()[0].state, RequestState::Pending);
    }

    #[test]
    fn interactive_a_byte_identical_re_paste_of_a_used_blob_is_self_diagnosing() {
        // The real-world trap (passlane#72 evidence): the response that
        // already served its command, pasted again at the next one. One
        // prompt, then a message that names the spent request against
        // the fresh one.
        let spent: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let rig = Rig::new(true, false, {
            let spent = spent.clone();
            pasting(move |keys, shown| {
                let mut slot = spent.lock().unwrap();
                if slot.is_none() {
                    // Command one's own response, remembered verbatim.
                    *slot = Some(phone_answer(keys, shown, Some(ANSWER)));
                }
                slot.clone()
            })
        });
        // Command one consumes its request with the paste it asked for.
        rig.ask(Operation::Unlock).unwrap();
        // Command two gets the very same bytes pasted at its own prompt.
        let err = rig.ask(Operation::Unlock).unwrap_err();
        let ResponseError::Unavailable(message) = &err else {
            panic!("{err:?}")
        };
        let pending = rig.pending();
        assert!(
            message.contains("already approved and used"),
            "names the spent request's state: {message}"
        );
        assert!(
            message.contains(&pending[0].rid[..8]),
            "names the spent request: {message}"
        );
        assert!(
            message.contains(&pending[1].rid[..8]),
            "names the request the prompt waits for: {message}"
        );
        assert!(message.contains("Run the command again."), "{message}");
        assert_eq!(
            rig.terminal().prompts(),
            2,
            "one prompt per command, no retry"
        );
    }

    #[test]
    fn interactive_an_expired_blob_is_rejected_once_and_explains_itself() {
        // A blob sealed in the past: its envelope has lapsed even though
        // it answers the request this prompt waits for. The message says
        // both — right request, dead blob — and how to recover.
        let rig = Rig::new(
            true,
            false,
            pasting(|keys: &PhoneKeys, shown| {
                Some(
                    mock_phone_answer_at(
                        keys,
                        &shown.rid,
                        Decision::Allow,
                        Some(ANSWER),
                        passlane_approval::message::Scope::Once,
                        crate::approvals::now_secs() - 400,
                    )
                    .to_base64url(),
                )
            }),
        );
        let err = rig.ask(Operation::Unlock).unwrap_err();
        let ResponseError::Unavailable(message) = &err else {
            panic!("{err:?}")
        };
        assert!(
            message.contains("failed verification"),
            "the verifier's reason is carried through: {message}"
        );
        assert!(
            message.contains("does answer this command's request"),
            "right request, dead blob: {message}"
        );
        assert!(message.contains("Run the command again."), "{message}");
        assert_eq!(rig.terminal().prompts(), 1);
    }

    #[test]
    fn non_interactive_open_prints_the_link_and_explains_the_relay() {
        let rig = Rig::new(false, true, pasting(|_, _| None));
        let err = rig.ask(Operation::Unlock).unwrap_err();
        let ResponseError::Unavailable(message) = &err else {
            panic!("{err:?}")
        };
        let pending = rig.pending();
        assert!(message.contains(&pending[0].rid[..8]), "{message}");
        assert!(
            message.contains("give the response to 'passlane approve'"),
            "{message}"
        );
        assert!(message.contains("re-run this command"), "{message}");
        // The whole guidance, once (design section 10.9), in the words
        // of the approval block; the rig's terminal draws the QR code.
        let rid = &pending[0].rid[..8];
        assert_eq!(
            message,
            &format!(
                "Vault 'work' needs its phone-held key to open (request {rid}…). The link is \
                 on stdout and in the QR code above: open it on your phone and approve, \
                 then give the response to 'passlane approve' (paste it at its prompt, or pipe it in) and re-run this command."
            )
        );
        // The request's response key is where 'passlane approve' finds
        // it — the agent's memory — and in no file.
        assert!(crate::approvals::TestKeys::holds(&pending[0].rid));
        assert!(pending[0].response_key.is_none());
        // Nothing else is said: no instruction to paste at a prompt that
        // is not there, no second copy as a note.
        assert!(
            rig.terminal().notes().is_empty(),
            "{:?}",
            rig.terminal().notes()
        );

        // The link is on stdout for an agent to relay, and nothing is
        // consumed: the request simply waits for the approval.
        let shown = rig.terminal().shown();
        assert!(shown[0].link_on_stdout);
        assert_eq!(shown[0].rid, pending[0].rid);
        // The stdout line: what for, the request id, and the link as
        // the last word, which is how scripts and agents take it.
        assert_eq!(
            shown[0].link_line,
            format!(
                "Approval needed: open vault 'work' (request {rid}…): {}",
                shown[0].link
            )
        );
        assert!(
            shown[0].link.contains("/approve.html#"),
            "{}",
            shown[0].link
        );
        assert_eq!(
            shown[0].link_line.split_whitespace().last(),
            Some(shown[0].link.as_str()),
            "the link is one whitespace-separated word"
        );
        assert_eq!(pending[0].kind, RequestKind::Unlock);
        assert_eq!(pending[0].state, RequestState::Pending);
        assert_eq!(
            pending[0].challenge.as_deref(),
            Some("5a".repeat(32).as_str())
        );
    }

    /// The case of design section 10.9: the key is on a phone, stderr is
    /// not a terminal (no QR code is drawn into it), and a session agent
    /// runs. The guidance is the two sentences of the design and nothing
    /// more; it does not point at a QR code that was not drawn.
    #[test]
    fn non_interactive_open_of_a_phone_held_vault_says_what_to_do_once() {
        for (qr, link_is) in [
            (Qr::Unseen, "The link is on stdout"),
            (Qr::Off, "The link is on stdout"),
            (
                Qr::TooNarrow {
                    columns: 80,
                    needed: 105,
                },
                "The link is on stdout",
            ),
            (
                Qr::Drawn("(QR code)\n".into()),
                "The link is on stdout and in the QR code above",
            ),
        ] {
            let mut rig = Rig::new(false, true, pasting(|_, _| None));
            rig.transport.holder.webauthn = None;
            *rig.terminal.qr.lock().unwrap() = qr.clone();
            let err = rig.ask(Operation::Unlock).unwrap_err();
            let rid = &rig.pending()[0].rid[..8];
            assert_eq!(
                err,
                ResponseError::Unavailable(format!(
                    "Vault 'work' needs its phone-held key to open (request {rid}…). {link_is}: \
                     open it on your phone and approve, then give the response to 'passlane approve' (paste it at its prompt, or pipe it in) and re-run this command."
                )),
                "{qr:?}"
            );
            assert!(rig.terminal().notes().is_empty(), "{qr:?}");
            assert_eq!(rig.terminal().shown()[0].qr_drawn, qr.is_drawn());
        }
    }

    #[test]
    fn non_interactive_save_waits_for_an_answer_deposited_from_elsewhere() {
        // While the command waits, the owner approves from another
        // terminal: `passlane approve --response` verifies the blob and
        // hands the answer to the session agent.
        let rig = Rig::new(
            false,
            true,
            reacting(|keys, dir, agent, shown| {
                let blob = phone_answer(keys, shown, Some(ANSWER));
                let verified = approvals::verify_response(
                    dir,
                    &blob,
                    Disposition::Grant,
                    &crate::approvals::TestKeys,
                    &|handoff| {
                        assert_eq!(handoff.kind, RequestKind::Save);
                        assert_eq!(handoff.response, ANSWER);
                        agent.deposit("work", handoff.challenge.unwrap(), ANSWER);
                        Ok(())
                    },
                )
                .unwrap();
                assert_eq!(verified.kind, RequestKind::Save);
            }),
        );
        let answer = rig.ask(Operation::Save).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::SessionAgent);
        // The decision line of an answer that arrives through `passlane
        // approve` is written there (the verifier of this test writes
        // none): the command that waited adds no second one
        // (passlane#155).
        let events = rig.log_lines();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["event"], "request");
        let shown = rig.terminal().shown();
        assert!(shown[0].link_on_stdout);
        assert!(
            shown[0]
                .link_line
                .starts_with("Approval needed: save vault 'work' (request "),
            "{}",
            shown[0].link_line
        );
        // A command that waits says once, on stderr, what the link is
        // for and until when it waits. It is not told to be re-run, and
        // that an approval is pending is no business of the unlock chain.
        let notes = rig.terminal().notes();
        assert_eq!(notes.len(), 1, "{notes:?}");
        let rid = &rig.pending()[0].rid[..8];
        assert!(
            notes[0].starts_with(&format!(
                "Vault 'work' needs its phone-held key to save (request {rid}…). The link is \
                 on stdout and in the QR code above: open it on your phone and approve, \
                 then give the response to 'passlane approve' (paste it at its prompt, or pipe it in). This command waits for it \
                 until "
            )),
            "{notes:?}"
        );
        assert!(!notes[0].contains("re-run"), "{notes:?}");
        // The approval left the request granted (the depositor's doing).
        assert!(matches!(
            rig.pending()[0].state,
            RequestState::Granted { once: true, .. }
        ));
    }

    #[test]
    fn non_interactive_enrollment_waits_for_its_one_approval_from_elsewhere() {
        // passlane#89: the enrollment's single approval is minted inside
        // the re-key write, so without a terminal the command cannot exit
        // and be re-run — it waits, exactly like a save, for the answer
        // the owner deposits with the session agent from anywhere.
        let rig = Rig::new(
            false,
            true,
            reacting(|keys, dir, agent, shown| {
                let blob = phone_answer(keys, shown, Some(ANSWER));
                approvals::verify_response(
                    dir,
                    &blob,
                    Disposition::Grant,
                    &crate::approvals::TestKeys,
                    &|handoff| {
                        assert_eq!(handoff.kind, RequestKind::EnrollKey);
                        agent.deposit("work", handoff.challenge.unwrap(), ANSWER);
                        Ok(())
                    },
                )
                .unwrap();
            }),
        );
        let answer = rig.ask(Operation::EnrollKey).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::SessionAgent);
        let shown = rig.terminal().shown();
        assert!(shown[0].link_on_stdout);
        assert!(
            shown[0]
                .link_line
                .starts_with("Approval needed: create the key for vault 'work' (request "),
            "{}",
            shown[0].link_line
        );
        let notes = rig.terminal().notes();
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].starts_with("Creating the key for vault 'work' needs an approval (request "),
            "{notes:?}"
        );
        assert!(
            notes[0].contains("This command waits for it until "),
            "{notes:?}"
        );
        assert_eq!(
            rig.pending()[0].kind,
            RequestKind::EnrollKey,
            "the wait was for the create-key approval"
        );
    }

    #[test]
    fn non_interactive_enrollment_without_an_agent_makes_no_request() {
        // No terminal and no agent: the response could only come back
        // through 'passlane approve', and nothing could keep the key it
        // opens with until then. No request is made, and the command
        // says what it needs.
        let rig = Rig::new(false, false, pasting(|_, _| None));
        let err = rig.ask(Operation::EnrollKey).unwrap_err();
        let ResponseError::Unavailable(message) = &err else {
            panic!("{err:?}")
        };
        assert!(
            message.starts_with(
                "Creating the key for vault 'work' needs an approval. There is no terminal"
            ),
            "{message}"
        );
        assert!(message.contains("No request was made"), "{message}");
        // Said once: the agent and the terminal are each named one time
        // as something to do.
        assert_eq!(message.matches("'passlane-agent'").count(), 1, "{message}");
        assert_eq!(
            message.matches("interactive terminal").count(),
            1,
            "{message}"
        );
        assert!(
            rig.terminal().notes().is_empty(),
            "the error is the only copy"
        );
        assert!(rig.terminal().shown().is_empty(), "nothing is shown");
        assert!(rig.pending().is_empty(), "nothing is pending");
    }

    #[test]
    fn non_interactive_save_stops_as_soon_as_the_request_is_denied() {
        let rig = Rig::new(
            false,
            true,
            reacting(|keys, dir, _agent, shown| {
                approvals::approve_response(dir, &phone_denial(keys, shown, "no")).unwrap();
            }),
        );
        let started = Instant::now();
        let err = rig.ask(Operation::Save).unwrap_err();
        assert!(matches!(err, ResponseError::Denied(_)), "{err:?}");
        // `passlane approve` writes the denial's line; the command that
        // waited does not write it again (passlane#155).
        let events = rig.log_lines();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["event"], "request");
        // The refusal was seen on the very first look, not after a wait:
        // one check before the request went out, one after.
        assert_eq!(
            rig.agent().takes(),
            2,
            "a denial ends the wait on the first look"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "a denial ends the wait instead of letting it time out"
        );
    }

    /// A response that `passlane approve` accepted wins over the end of
    /// the wait: the command that waited writes no `expired` line next
    /// to the line `approve` writes (passlane#155).
    #[test]
    fn non_interactive_save_does_not_call_an_accepted_response_expired() {
        // The response is verified and recorded while the command
        // waits, and its answer never reaches the store this command
        // looks in: the wait runs out on a request that was approved.
        let mut rig = Rig::new(
            false,
            true,
            reacting(|keys, dir, _agent, shown| {
                let blob = phone_answer(keys, shown, Some(ANSWER));
                approvals::verify_response(
                    dir,
                    &blob,
                    Disposition::Grant,
                    &crate::approvals::TestKeys,
                    &|_| Ok(()),
                )
                .unwrap();
            }),
        );
        rig.transport.max_wait = Some(Duration::from_millis(60));
        let err = rig.ask(Operation::Save).unwrap_err();
        assert!(
            matches!(err, ResponseError::Unavailable(ref m) if m.contains("in time")),
            "{err:?}"
        );
        let events = rig.log_lines();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["event"], "request");
    }

    /// A request whose record is gone at the end of the wait may have
    /// been approved before it was dropped: nothing is claimed about it
    /// (passlane#155).
    #[test]
    fn non_interactive_save_claims_nothing_about_a_request_that_is_gone() {
        let mut rig = Rig::new(
            false,
            true,
            reacting(|_keys, dir, _agent, _shown| {
                std::fs::remove_file(dir.join("approval_pending.json")).unwrap();
            }),
        );
        rig.transport.max_wait = Some(Duration::from_millis(60));
        let err = rig.ask(Operation::Save).unwrap_err();
        assert!(
            matches!(err, ResponseError::Unavailable(ref m) if m.contains("in time")),
            "{err:?}"
        );
        let events = rig.log_lines();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0]["event"], "request");
    }

    #[test]
    fn non_interactive_requests_without_an_agent_are_not_made() {
        for (operation, what) in [
            (
                Operation::Unlock,
                "Vault 'work' needs its phone-held key to open.",
            ),
            (
                Operation::Save,
                "Vault 'work' needs its phone-held key to save.",
            ),
        ] {
            let rig = Rig::new(false, false, pasting(|_, _| None));
            let err = rig.ask(operation).unwrap_err();
            let ResponseError::Unavailable(message) = &err else {
                panic!("{err:?}")
            };
            assert_eq!(
                message,
                &format!(
                    "{what} There is no terminal here to paste the approval response at, so \
                     the response would come back through 'passlane approve' — and until then \
                     the session agent has to keep the request's one-time response key, in \
                     memory. The passlane session agent is not running. Start it with \
                     'passlane-agent' (see docs/features/session-agent.md for autostart \
                     setup), then try again. No request was made: run this command again once \
                     the agent runs, or run it in an interactive terminal."
                )
            );
            assert!(
                rig.terminal().notes().is_empty(),
                "the error is the only copy"
            );
            assert!(rig.terminal().shown().is_empty(), "no link, no QR code");
            assert!(rig.pending().is_empty(), "nothing is pending");
            let log = std::fs::read_to_string(&rig.log_path).unwrap_or_default();
            assert!(
                !log.contains("\"request\""),
                "nothing was asked, nothing is logged as asked: {log}"
            );
        }
    }

    /// The interactive request's key stays with the command: nothing
    /// else holds it, and it is in no file.
    #[test]
    fn interactive_the_response_key_never_leaves_the_command() {
        let rig = Rig::new(
            true,
            true,
            pasting(|keys, shown| {
                // While the command waits at its prompt: nothing was
                // handed to the agent, nothing is in the pending store.
                assert!(!crate::approvals::TestKeys::holds(&shown.rid));
                Some(phone_answer(keys, shown, Some(ANSWER)))
            }),
        );
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        let pending = rig.pending();
        assert!(pending.iter().all(|record| record.response_key.is_none()));
        let stored = std::fs::read_to_string(rig.dir.join("approval_pending.json")).unwrap();
        assert!(!stored.contains("response_key"), "{stored}");
    }

    #[test]
    fn non_interactive_save_gives_up_when_nothing_arrives() {
        let store = Arc::new(MemoryStore::default());
        let takes = Arc::new(AtomicUsize::new(0));
        let counting = CountingStore {
            inner: store.clone(),
            takes: takes.clone(),
        };
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("approvals");
        std::fs::create_dir_all(&dir).unwrap();
        let (pin, _phone) = mock_phone();
        pin_approver(&dir, pin.clone(), None).unwrap();
        let transport = LinkTransport {
            dir,
            holder: pin,
            requester: "tester".into(),
            interactive: false,
            options: DisplayOptions::default(),
            store: Arc::new(counting),
            terminal: Arc::new(ScriptedTerminal::new(None, Box::new(|_| None))),
            could_autostart: false,
            max_wait: Some(Duration::from_millis(60)),
            poll_interval: Duration::from_millis(5),
            log: crate::agent::ApprovalLog::at(state.path().join("approvals.log")),
            approvals_asked: AtomicUsize::new(0),
            session_held: std::sync::atomic::AtomicBool::new(false),
            timed_seen: std::sync::atomic::AtomicBool::new(false),
        };
        let err = transport
            .respond(&PhoneRequest {
                vault_id: "work".into(),
                vault_name: "work".into(),
                operation: Operation::Save,
                challenge: [0x5a; 32],
            })
            .unwrap_err();
        assert!(
            matches!(err, ResponseError::Unavailable(ref m) if m.contains("in time")),
            "{err:?}"
        );
        // Nobody answered while the command waited: the request's one
        // decision line says it expired (passlane#155).
        let events: Vec<serde_json::Value> =
            std::fs::read_to_string(state.path().join("approvals.log"))
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
        assert_eq!(events.len(), 2, "{events:?}");
        assert_eq!(events[0]["event"], "request");
        assert_eq!(events[1]["event"], "decision");
        assert_eq!(events[1]["id"], events[0]["id"]);
        assert_eq!(events[1]["decision"], "expired");
        // It waited and kept looking — more than the one check an answer
        // already held would have needed.
        assert!(
            takes.load(Ordering::SeqCst) >= 3,
            "polled {} times",
            takes.load(Ordering::SeqCst)
        );
    }

    struct CountingStore {
        inner: Arc<MemoryStore>,
        takes: Arc<AtomicUsize>,
    }

    impl AnswerStore for CountingStore {
        fn take(
            &self,
            vault: &str,
            challenge_hex: &str,
        ) -> Option<(Zeroizing<Vec<u8>>, Option<u64>)> {
            self.takes.fetch_add(1, Ordering::SeqCst);
            self.inner.take(vault, challenge_hex)
        }

        fn is_running(&self) -> bool {
            true
        }

        fn deposit(
            &self,
            vault: &str,
            challenge_hex: &str,
            answer_hex: &str,
            secs: u32,
        ) -> Result<u64, String> {
            AnswerStore::deposit(&*self.inner, vault, challenge_hex, answer_hex, secs)
        }

        fn hold_response_key(
            &self,
            rid: &str,
            vault: &str,
            key: &passlane_approval::keys::ResponseKey,
            expires_at: u64,
            _session_secs: u64,
        ) -> Result<(), String> {
            crate::approvals::test_hold(rid, vault, key, expires_at)
        }
    }

    #[test]
    fn an_answer_held_by_the_agent_is_used_without_asking() {
        // From `unlock --session` earlier, or an approval deposited while
        // this command was not running: no QR, no prompt, no new request.
        let prompts = Arc::new(AtomicUsize::new(0));
        let observed = prompts.clone();
        let rig = Rig::new(
            true,
            true,
            Box::new(move |env: Env| {
                env.agent
                    .as_ref()
                    .expect("agent")
                    .deposit("work", &"5a".repeat(32), ANSWER);
                Arc::new(ScriptedTerminal::new(
                    None,
                    Box::new(move |_| {
                        prompts.fetch_add(1, Ordering::SeqCst);
                        None // a person who walks away from the prompt
                    }),
                ))
            }),
        );
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::SessionAgent);
        assert_eq!(observed.load(Ordering::SeqCst), 0, "no prompt");
        assert!(rig.terminal().shown().is_empty(), "no QR, no link");
        assert!(rig.pending().is_empty());
        assert!(
            rig.log_lines().is_empty(),
            "nothing was asked, nothing to audit"
        );

        // A single-use answer: it is gone, so the second command asks.
        let err = rig.ask(Operation::Unlock).unwrap_err();
        assert!(
            matches!(err, ResponseError::Unavailable(ref m) if m.contains("cancelled")),
            "{err:?}"
        );
        assert_eq!(observed.load(Ordering::SeqCst), 1);
        assert_eq!(rig.terminal().shown().len(), 1);
    }

    #[test]
    fn the_audit_log_records_the_request_and_how_it_ended() {
        let rig = Rig::new(
            true,
            false,
            pasting(|keys, shown| Some(phone_answer(keys, shown, Some(ANSWER)))),
        );
        rig.ask(Operation::EnrollKey).unwrap();
        let events = rig.log_lines();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["event"], "request");
        assert_eq!(events[0]["vault"], "work");
        assert_eq!(events[0]["field"], "enroll_key");
        assert_eq!(events[0]["policy"], "phone-key");
        assert_eq!(events[0]["request"]["operation"]["kind"], "enroll_key");
        assert_eq!(events[0]["request"]["challenge"], "5a".repeat(32));
        assert_eq!(events[1]["event"], "decision");
        assert_eq!(events[1]["id"], events[0]["id"]);
        assert_eq!(events[1]["decision"], "approved");

        // A refusal is audited as denied, correlated the same way.
        let rig = Rig::new(
            true,
            false,
            pasting(|keys, shown| Some(phone_denial(keys, shown, "no"))),
        );
        rig.ask(Operation::Unlock).unwrap_err();
        let events = rig.log_lines();
        assert_eq!(events.len(), 2, "{events:?}");
        assert_eq!(events[1]["id"], events[0]["id"]);
        assert_eq!(events[1]["decision"], "denied");
    }

    /// passlane#155: a request that nobody answered is in the log as
    /// asked, with no decision line. `denied` is the phone's word, and
    /// the decision of a request answered through `passlane approve` is
    /// written there, once.
    #[test]
    fn a_request_without_an_answer_gets_no_decision_line() {
        let only_the_request = |rig: &Rig, kind: &str| {
            let events = rig.log_lines();
            assert_eq!(events.len(), 1, "{kind}: {events:?}");
            assert_eq!(events[0]["event"], "request");
            assert_eq!(events[0]["field"], kind);
            assert!(events[0].get("decision").is_none(), "{events:?}");
        };

        // Without a terminal an open prints its link and ends, to be
        // run again after `passlane approve`: left pending.
        let rig = Rig::new(false, true, pasting(|_, _| None));
        rig.ask(Operation::Unlock).unwrap_err();
        assert_eq!(rig.pending()[0].state, RequestState::Pending);
        only_the_request(&rig, "unlock");

        // At a terminal, an empty paste cancels: nobody decided.
        let rig = Rig::new(true, false, pasting(|_, _| None));
        rig.ask(Operation::Unlock).unwrap_err();
        only_the_request(&rig, "unlock");

        // And a paste that is no response decides nothing either.
        let rig = Rig::new(true, false, pasting(|_, _| Some("not an envelope".into())));
        rig.ask(Operation::Unlock).unwrap_err();
        only_the_request(&rig, "unlock");
    }

    /// A terminal that pastes a valid unlock answer and then answers the
    /// deposit-offer (passlane#77) with `hold`.
    fn holding(hold: bool) -> TerminalFactory {
        Box::new(move |env: Env| {
            let terminal =
                pasting(move |keys, shown| Some(phone_answer(keys, shown, Some(ANSWER))))(env);
            *terminal.confirm_answers.lock().unwrap() = vec![hold].into();
            terminal
        })
    }

    /// The deposit-offer, accepted: the pasted answer is held and the
    /// next command opens without asking the phone again (passlane#77).
    #[test]
    fn an_accepted_offer_holds_the_answer_for_later_commands() {
        let rig = Rig::new(true, true, holding(true));
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);
        assert!(
            rig.agent().holds("work", &"5a".repeat(32)),
            "the pasted answer was deposited"
        );
        assert_eq!(rig.agent().deposits(), 1);

        // The held answer serves the next command: no new request, no
        // paste prompt — and the one after that too: a timed session
        // serves every unlock until it expires or the seed rotates
        // (only a save mints a fresh challenge).
        let second = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(second.response.as_slice(), ANSWER);
        assert_eq!(second.origin, AnswerOrigin::SessionAgent);
        let third = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(third.response.as_slice(), ANSWER);
        assert_eq!(third.origin, AnswerOrigin::SessionAgent);
        assert_eq!(rig.terminal().shown().len(), 1, "no second QR");
        assert_eq!(rig.terminal().prompts(), 1, "no second paste prompt");
    }

    /// The offer, declined: exactly today's behavior — the answer serves
    /// this command and dies with it, so the next command dances again.
    #[test]
    fn a_declined_offer_keeps_the_answer_process_local() {
        let rig = Rig::new(true, true, holding(false));
        let answer = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);
        assert_eq!(rig.terminal().confirmations(), 1, "the offer was made");
        assert!(!rig.agent().holds("work", &"5a".repeat(32)));
        assert_eq!(rig.agent().deposits(), 0);

        // The next command needs its own approval again: a fresh
        // request, a fresh paste, and an answer that likewise dies with
        // the command that asked for it.
        let second = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(second.origin, AnswerOrigin::LinkTransport);
        assert_eq!(rig.terminal().shown().len(), 2, "a fresh request");
        assert_eq!(rig.terminal().prompts(), 2, "a fresh paste prompt");
        assert_eq!(rig.agent().deposits(), 0, "still nothing held");
    }

    /// A removal is approved as a removal: the request says so, is
    /// single-use, and its answer is neither offered for holding nor
    /// held, whatever a session agent could do.
    #[test]
    fn a_removal_is_asked_as_one_and_its_answer_is_never_held() {
        let rig = Rig::new(true, true, holding(true));
        let answer = rig.ask(Operation::RemoveKey).unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);

        let shown = rig.terminal().shown();
        assert_eq!(shown.len(), 1);
        assert_eq!(
            shown[0].block.heading,
            "Approve on your phone: remove the key from vault 'work'"
        );
        let pending = rig.pending();
        assert_eq!(pending[0].kind, RequestKind::RemoveKey);
        assert_eq!(pending[0].requested_timed, None, "a removal is single-use");
        assert_eq!(pending[0].state, RequestState::Consumed);

        assert_eq!(rig.terminal().confirmations(), 0, "no offer to hold it");
        assert_eq!(rig.agent().deposits(), 0);
        assert!(!rig.agent().holds("work", &"5a".repeat(32)));

        // The approval log names the removal on both of its lines.
        let log = rig.log_lines();
        let fields: Vec<_> = log.iter().map(|l| l["field"].as_str().unwrap()).collect();
        assert_eq!(fields, ["remove_key", "remove_key"]);
        assert_eq!(log[1]["decision"], "approved");
    }

    /// An answer that is already held — a timed session, an approval
    /// given from elsewhere — opens the vault for other commands. A
    /// removal does not use it: the phone is asked, for the removal.
    #[test]
    fn a_removal_is_never_answered_from_a_held_answer() {
        let rig = Rig::new(
            true,
            true,
            pasting(|keys, shown| Some(phone_answer(keys, shown, Some(ANSWER)))),
        );
        rig.agent()
            .deposit_timed("work", &"5a".repeat(32), [0x11; 20]);
        let takes = rig.agent().takes();

        let answer = rig.ask(Operation::RemoveKey).unwrap();
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);
        assert_eq!(answer.response.as_slice(), ANSWER, "the phone's own answer");
        assert_eq!(rig.agent().takes(), takes, "the held answer was not read");
        assert_eq!(rig.terminal().shown().len(), 1, "the phone was asked");

        // The session is as it was, for the commands it serves.
        let open = rig.ask(Operation::Unlock).unwrap();
        assert_eq!(open.origin, AnswerOrigin::SessionAgent);
    }

    /// A removal granted with a reusable scope is not one the request
    /// offered: the response is refused, and nothing is held.
    #[test]
    fn a_removal_answered_with_a_reusable_scope_is_refused() {
        let rig = Rig::new(
            true,
            true,
            pasting(|keys, shown| {
                Some(phone_answer_scoped(
                    keys,
                    shown,
                    Some(ANSWER),
                    passlane_approval::message::Scope::Timed { seconds: 900 },
                ))
            }),
        );
        let err = rig.ask(Operation::RemoveKey).unwrap_err();
        let ResponseError::Unavailable(message) = &err else {
            panic!("{err:?}")
        };
        assert!(message.contains("reusable scope"), "{message}");
        assert_eq!(rig.agent().deposits(), 0);
    }

    /// Without a terminal a removal makes no request at all: nothing is
    /// shown, nothing is pending, and a held answer is not used.
    #[test]
    fn without_a_terminal_a_removal_asks_nobody() {
        let rig = Rig::new(false, true, pasting(|_, _| None));
        rig.agent()
            .deposit_timed("work", &"5a".repeat(32), [0x11; 20]);
        let err = rig.ask(Operation::RemoveKey).unwrap_err();
        assert_eq!(
            err,
            ResponseError::Unavailable(removal_needs_a_terminal("work"))
        );
        let ResponseError::Unavailable(message) = &err else {
            unreachable!()
        };
        assert!(message.contains("No request was made"), "{message}");
        assert!(
            message.contains("'passlane --vault work hwkey remove'"),
            "{message}"
        );
        assert!(rig.terminal().shown().is_empty());
        assert!(rig.pending().is_empty());
        assert!(rig.log_lines().is_empty());
        assert_eq!(rig.agent().takes(), 0);
    }

    /// A save's answer is never offered: it belongs to the save that
    /// asked for it, not to the commands that follow.
    #[test]
    fn save_answers_are_not_offered_for_deposit() {
        let rig = Rig::new(true, true, holding(true));
        rig.ask(Operation::Save).unwrap();
        assert_eq!(rig.terminal().confirmations(), 0, "no offer for a save");
        assert_eq!(rig.agent().deposits(), 0);
    }

    /// No agent running and none that could be started: the offer is
    /// never made — an unanswerable question is noise, and non-terminal
    /// contexts (the non-interactive arm) never see it at all.
    #[test]
    fn no_offer_when_nothing_could_hold_the_answer() {
        let rig = Rig::new(true, false, holding(true));
        rig.ask(Operation::Unlock).unwrap();
        assert_eq!(
            rig.terminal().confirmations(),
            0,
            "nothing could hold it: nothing is asked"
        );
    }

    /// An offer accepted but refused by the agent (its cap is below the
    /// offer's duration): a warning, never a failure — the command
    /// already has its answer.
    #[test]
    fn a_refused_deposit_is_a_warning_not_a_failure() {
        let refusing = RefusingDeposit {
            inner: Arc::new(MemoryStore::default()),
        };
        let state = tempfile::tempdir().unwrap();
        let dir = state.path().join("approvals");
        std::fs::create_dir_all(&dir).unwrap();
        let (pin, phone) = mock_phone();
        pin_approver(&dir, pin.clone(), None).unwrap();
        let keys = Arc::new(Mutex::new(phone));
        let keys_for_paste = keys.clone();
        let terminal = ScriptedTerminal::new(
            None,
            Box::new(move |shown| {
                Some(phone_answer(
                    &keys_for_paste.lock().unwrap(),
                    shown,
                    Some(ANSWER),
                ))
            }),
        )
        .with_confirm_answers(vec![true]);
        let transport = LinkTransport {
            dir: dir.clone(),
            holder: pin,
            requester: "tester".into(),
            interactive: true,
            options: DisplayOptions::default(),
            store: Arc::new(refusing),
            terminal: Arc::new(terminal),
            could_autostart: false,
            max_wait: Some(Duration::from_secs(30)),
            poll_interval: Duration::from_millis(5),
            log: crate::agent::ApprovalLog::at(state.path().join("approvals.log")),
            approvals_asked: AtomicUsize::new(0),
            session_held: std::sync::atomic::AtomicBool::new(false),
            timed_seen: std::sync::atomic::AtomicBool::new(false),
        };
        let answer = transport
            .respond(&PhoneRequest {
                vault_id: "work".into(),
                vault_name: "work".into(),
                operation: Operation::Unlock,
                challenge: [0x5a; 32],
            })
            .unwrap();
        assert_eq!(answer.response.as_slice(), ANSWER);
        assert_eq!(answer.origin, AnswerOrigin::LinkTransport);
    }

    /// A store that cannot hold what it is offered.
    struct RefusingDeposit {
        inner: Arc<MemoryStore>,
    }

    impl AnswerStore for RefusingDeposit {
        fn take(
            &self,
            vault: &str,
            challenge_hex: &str,
        ) -> Option<(Zeroizing<Vec<u8>>, Option<u64>)> {
            self.inner.take(vault, challenge_hex)
        }
        fn is_running(&self) -> bool {
            true
        }
        fn deposit(
            &self,
            _vault: &str,
            _challenge_hex: &str,
            _answer_hex: &str,
            _secs: u32,
        ) -> Result<u64, String> {
            Err("session of 900s exceeds this agent's cap of 300s".into())
        }

        fn hold_response_key(
            &self,
            rid: &str,
            vault: &str,
            key: &passlane_approval::keys::ResponseKey,
            expires_at: u64,
            _session_secs: u64,
        ) -> Result<(), String> {
            crate::approvals::test_hold(rid, vault, key, expires_at)
        }
    }

    #[test]
    fn a_holder_that_is_the_approval_page_is_not_asked() {
        // A registry entry from before the page stopped holding keys:
        // nothing is sent to the page, and the message is the way back.
        let state = tempfile::tempdir().unwrap();
        let (pin, _page, _passkey) = crate::approvals::mock_page();
        let kid = pin.enc_kid().unwrap();
        pin_approver(state.path(), pin, None).unwrap();
        let err = holder_pin(state.path(), "work", &kid).unwrap_err();
        assert_eq!(
            err.message,
            crate::actions::hwkey::page_holds_no_key("work", "approval-page")
        );
        assert!(
            err.message
                .contains("'passlane --vault work hwkey remove --secret'"),
            "{}",
            err.message
        );
        assert!(
            err.message
                .contains("'passlane --vault work hwkey add --phone'"),
            "{}",
            err.message
        );
    }

    #[test]
    fn holder_pin_is_found_by_key_id() {
        let state = tempfile::tempdir().unwrap();
        let (pin, _phone) = mock_phone();
        let kid = pin.enc_kid().unwrap();
        pin_approver(state.path(), pin.clone(), None).unwrap();
        assert_eq!(holder_pin(state.path(), "work", &kid).unwrap(), pin);

        let err = holder_pin(state.path(), "work", "0000000000000000").unwrap_err();
        assert!(err.message.contains("no longer pinned"), "{}", err.message);
        assert!(err.message.contains("'iPhone' ("), "{}", err.message);
        assert!(
            err.message.contains("'passlane hwkey remove --secret'"),
            "{}",
            err.message
        );

        let empty = tempfile::tempdir().unwrap();
        let err = holder_pin(empty.path(), "work", "0000000000000000").unwrap_err();
        assert!(
            err.message.contains("'passlane approvals pair'"),
            "{}",
            err.message
        );
        assert!(!err.message.contains("Pinned approvers"), "{}", err.message);
        // The app keeps one identity for every pairing, so the same phone
        // paired again is the holder again.
        assert!(
            err.message.contains(
                "still lists this vault's key, pair the phone again ('passlane approvals pair')"
            ),
            "{}",
            err.message
        );
    }
}
