//! The CLI side of pairing with the iOS app (passlane#84, SPEC §5).
//!
//! Pairing is how a phone becomes a pinned approver before any key is
//! shared: this terminal generates a 32-byte pairing secret, seals its
//! own public keys into a PSK-sealed pairing request, and puts both in
//! the fragment of a `pair.html` link — printed as text plus a terminal
//! QR, exactly like approval links. The app that scans the link opens
//! the request, both sides show two confirmation codes, and the app's
//! sealed pairing response is pasted back here; the phone's pin is
//! stored only after the human confirms the mutual code.
//!
//! Two human checks, per SPEC §5:
//!
//! - the **CLI-side code** with the link — it authenticates this
//!   terminal to the app (a swapped QR carrying substituted CLI keys
//!   changes it);
//! - the **mutual code** after the response — it authenticates the
//!   responder to this terminal. An attacker who read the QR holds the
//!   secret and can forge a cryptographically valid response for their
//!   own keys; only the code comparison detects the substitution.
//!
//! Nothing is pinned unless every check passes, and the pairing secret
//! is discarded when the ceremony ends. The QR scan is the out-of-band
//! channel — pairing must not travel over a relay (SPEC §5) — so the
//! ceremony is interactive by design.

use std::path::Path;

use passlane_approval::envelope::Envelope;
use passlane_approval::keys::PeerPin;
use passlane_approval::message::DeviceInfo;
use passlane_approval::pairing::{PairingSecret, open_pairing_reply, seal_pairing_request};
use passlane_approval::policy::Policy;
use passlane_approval::replay::{FileNonceStore, NonceStore};
use rand::rngs::OsRng;

use super::display::{self, Qr};
use super::{
    PinRefusal, TakenLabel, free_label, load_identity, nonce_store_path, now_secs, page_url,
    pin_paired_app, reported_label, valid_label,
};
use crate::ui::cancel::OrCancel;

/// `<page>/pair.html#s=<secret hex>&e=<envelope>` — the pairing link
/// (passlane#84). The app — not the page — consumes it: iOS routes the
/// domain's links there through `apple-app-site-association`. Both
/// parameters ride the fragment, which no client ever sends to the
/// host: the pairing secret must reach the domain even less than an
/// envelope does.
pub fn pair_link(page: &str, secret_hex: &str, envelope_b64url: &str) -> String {
    format!(
        "{}/pair.html#s={secret_hex}&e={envelope_b64url}",
        page.trim_end_matches('/')
    )
}

/// What the terminal shows while pairing.
pub struct ShownPairing<'a> {
    /// The full `https://…/pair.html#s=…&e=…` link.
    pub link: &'a str,
    /// The CLI-side confirmation code (SPEC §5's first human check):
    /// the app must show the same twelve digits from the decrypted
    /// request before anything continues.
    pub cli_code: &'a str,
}

/// The question for a phone's name, when the one it would be paired
/// under cannot be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameQuestion {
    /// Why a name is asked for, and how to answer with none.
    pub help: String,
    /// A name that is free, to accept or edit.
    pub suggestion: String,
}

/// What came back from a [`NameQuestion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameAnswer {
    /// The text as typed; empty cancels.
    Given(String),
    /// There is no terminal to ask at.
    NoTerminal,
}

/// The terminal during a pairing ceremony. Injected so the ceremony is
/// testable without one — the same seam the link transport uses.
pub trait PairingUi {
    /// Show the link, a QR to scan, and the CLI-side confirmation code.
    fn show(&self, shown: &ShownPairing<'_>);
    /// The pairing response the app pasted back. `None` cancels.
    fn read_response(&self, prompt: &str) -> Option<String>;
    /// One yes/no question — the mutual-code check. A terminal that
    /// cannot ask answers no.
    fn confirm(&self, question: &str) -> bool;
    /// The name to pair this phone under, when the first choice is taken.
    fn ask_name(&self, question: &NameQuestion) -> NameAnswer;
    /// A notice once the phone is paired.
    fn note(&self, text: &str);
}

/// The lines around a pairing's QR code and link.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PairingLines {
    /// Why there is no QR code, when the person did not ask for that.
    qr_note: Option<String>,
    /// What to do with the code, the link, or either.
    heading: &'static str,
}

impl PairingLines {
    fn new(qr: &Qr, link_shown: bool) -> Self {
        let qr_note = match qr {
            Qr::TooNarrow { columns, needed } => Some(format!(
                "{} Widen the window and run the command again, or use the link.",
                display::too_narrow_line(*columns, *needed)
            )),
            Qr::Failed(e) => Some(format!("No QR code ({e}).")),
            Qr::Drawn(_) | Qr::Off | Qr::Unseen => None,
        };
        let heading = match (qr.is_drawn(), link_shown) {
            (true, false) => "Pair with the passlane app — scan this code there:",
            (true, true) => "Pair with the passlane app — open this link there (scan or paste it):",
            (false, _) => "Pair with the passlane app — open this link there:",
        };
        Self { qr_note, heading }
    }
}

/// The real terminal: the heading and the link on stdout, the QR, the
/// codes and the instructions on stderr (stdout stays parseable), the
/// response through a prompt.
pub struct TerminalPairingUi;

impl PairingUi for TerminalPairingUi {
    fn show(&self, shown: &ShownPairing<'_>) {
        // The same rules as an approval's QR code and link
        // (passlane#116): the code for the app by default, the link when
        // it was asked for (`--link`) or the code cannot be shown.
        let options = display::options();
        let qr = display::qr_on_stderr(shown.link);
        let plan = display::link_plan(options, qr.is_drawn());
        let lines = PairingLines::new(&qr, plan.shown);
        if let Some(note) = &lines.qr_note {
            eprintln!("{note}");
        }
        println!("{}", lines.heading);
        if plan.shown {
            println!("{}", shown.link);
        }
        // The exact link on the clipboard too (passlane#93), where the
        // link was asked for: the ceremony is terminal-bound by design,
        // and the paste into the phone app is the next thing the person
        // does.
        if plan.copied {
            crate::actions::copy_approval_link(shown.link);
        }
        if let Qr::Drawn(qr) = &qr {
            eprintln!("{qr}");
        }
        eprintln!(
            "Confirmation code: {} — the app must show the same code on its pairing screen. \
             If it differs, cancel: a substituted link would pin the wrong device.",
            shown.cli_code
        );
    }

    fn read_response(&self, prompt: &str) -> Option<String> {
        // Read without echo, like every long paste (passlane#100).
        crate::ui::paste::read_pasted_line(prompt)
    }

    fn confirm(&self, question: &str) -> bool {
        // Default no: persisting a pin is an affirmative act, and a
        // prompt that fails — no terminal after all — declines rather
        // than blocks.
        inquire::Confirm::new(question)
            .with_default(false)
            .prompt()
            .unwrap_or(false)
    }

    fn ask_name(&self, question: &NameQuestion) -> NameAnswer {
        if !crate::actions::at_a_terminal() {
            return NameAnswer::NoTerminal;
        }
        // The suggestion is text in the line, not a default: clearing it
        // is how the question is answered with nothing.
        NameAnswer::Given(
            inquire::Text::new("Name for this phone:")
                .with_initial_value(&question.suggestion)
                .with_help_message(&question.help)
                .prompt()
                .or_cancel(),
        )
    }

    fn note(&self, text: &str) {
        eprintln!("{text}");
    }
}

/// Clears the copied pairing link from the clipboard when the ceremony
/// that printed it ends — the link's fragment carries the raw pairing
/// secret, so the copy (passlane#93) must not outlive it. Only if the
/// clipboard still holds exactly this link; anything copied since is
/// the person's and stays.
struct ClearCopiedLinkOnExit(String);

impl Drop for ClearCopiedLinkOnExit {
    fn drop(&mut self) {
        crate::actions::clear_clipboard_if_it_holds(&self.0);
    }
}

/// Pair with the iOS app (SPEC §5) and return the phone's pin: seal a
/// pairing request under a fresh pairing secret, show the `pair.html`
/// link and QR with the CLI-side confirmation code, read the app's
/// pasted pairing response, open it against this CLI's identity, and
/// pin the phone only once the human confirms the mutual code.
///
/// Interactive by design (the QR scan is the out-of-band channel, so
/// the response is pasted right here); callers gate on a terminal
/// before starting. The pin remembers the page base it was paired
/// under, so later approval links target the same deployment — a
/// custom `--page` today keeps targeting that deployment tomorrow.
///
/// `label` is the name to pin the phone under; without it, the name the
/// device reports. The label is this computer's own: the binding proof
/// and both codes cover the keys and the request, not the name. Where
/// another device has the name already, nothing is replaced: the person
/// is asked for another one (see [`super::pin_paired_app`]).
pub fn pair_app(
    dir: &Path,
    page_explicit: Option<&str>,
    label: Option<&str>,
    ui: &dyn PairingUi,
) -> Result<PeerPin, String> {
    let page = page_url(page_explicit);
    let identity = load_identity(dir)?;
    let secret = PairingSecret::generate(&mut OsRng);
    // A pairing is a single-shot human ceremony — scan, compare two
    // codes across devices, paste — so it carries the ceremony TTL
    // (passlane#73), like enrollments and saves.
    let policy = Policy::default().for_ceremony();
    // The name the phone lists this computer under, and the key id it
    // shows beside it: both are printed once the phone is paired.
    let computer_name = super::computer::name();
    let own_key_id = super::computer::key_id_of(&identity);
    let request = seal_pairing_request(
        &mut OsRng,
        &secret,
        &identity,
        DeviceInfo {
            kind: "cli".into(),
            name: computer_name.clone(),
            version: env!("CARGO_PKG_VERSION").into(),
        },
        now_secs(),
        &policy,
    )
    .map_err(|e| format!("could not seal the pairing request: {e}"))?;

    let cli_enc = passlane_approval::encoding::hex_encode(&identity.encryption_public());
    let cli_sig =
        passlane_approval::encoding::hex_encode(&identity.verifying_key().to_sec1_bytes());
    let link = pair_link(&page, &secret.to_hex(), &request.to_base64url());
    // The link's fragment carries the raw pairing secret (passlane#93
    // review): the clipboard copy that carried it must not outlive this
    // ceremony. Cleared at its end — success, cancellation or refusal —
    // and only if the clipboard still holds this exact link, so nothing
    // the person copied since is touched.
    // The link is copied only where it was asked for (`--link`,
    // passlane#116); without a copy there is nothing to clear, and the
    // clipboard is not even read.
    let _clear_copied_link = display::options()
        .link
        .then(|| ClearCopiedLinkOnExit(link.clone()));
    // SPEC §5's first human check: printed with the link, compared
    // against what the app shows from the decrypted request.
    let cli_code = secret.confirmation_code(&cli_enc, &cli_sig);
    ui.show(&ShownPairing {
        link: &link,
        cli_code: &cli_code,
    });

    let prompt = "Paste the pairing response the app produced (leave empty to cancel)";
    let Some(blob) = ui.read_response(prompt) else {
        return Err(
            "pairing aborted: no response was given, so nothing was pinned. To approve reveals \
             without the app there is the approval page ('passlane approvals enroll'); a \
             vault's key is held by the app."
                .into(),
        );
    };
    let cleaned: String = blob.chars().filter(|c| !c.is_whitespace()).collect();
    let envelope = Envelope::from_base64url(&cleaned)
        .map_err(|e| format!("the pairing response is not a valid envelope: {e}"))?;
    // The response must answer THIS pairing. The binding proof covers
    // the rid cryptographically, but the cleartext header is checkable
    // before anything is verified or spent: another ceremony's response
    // (or an approval response pasted by mistake) is refused without
    // burning its replay nonce.
    if envelope.header().t != passlane_approval::message::MessageType::PairingResponse as u8
        || envelope.header().rid != request.header().rid
    {
        let short = &request.header().rid[..request.header().rid.len().min(8)];
        return Err(format!(
            "the pasted response does not answer this pairing request ({short}) — it belongs \
             to a different ceremony, or is not a pairing response. Re-run the command to pair \
             again."
        ));
    }

    // Verification runs with the replay store's exclusive lock held —
    // and ONLY that long: the store is dropped (its lock released)
    // before the human question below, so an undecided prompt can never
    // block another pairing or a `passlane approve --response` in
    // another process.
    let pin = {
        let mut nonces = FileNonceStore::load(&nonce_store_path(dir))
            .map_err(|e| format!("replay store: {e}"))?;
        // The clock is read here, under the store's lock: a timestamp
        // captured before waiting for it could accept a response that
        // expired while this process waited (the same discipline
        // `passlane approve --response` applies).
        let now = now_secs();
        // Pruning under the store's own lock, before the rewrite, keeps
        // `.approval_nonces` bounded by the replay window.
        nonces.prune(now);
        // The request-aware opener applies SPEC §4's decision-time
        // semantics: the decision must sit inside this ceremony's
        // window and the paste inside its total-lifetime bound, checked
        // before the nonce is spent, like the rid — while the response's
        // own expiry does not bound redemption (the QR scan, code
        // comparison and paste may outlast it while the ceremony lives).
        let (_body, pin) = open_pairing_reply(
            &identity,
            &secret,
            &request,
            &envelope,
            now,
            &policy,
            &mut nonces,
        )
        .map_err(|e| format!("the pairing response failed verification: {e}"))?;
        nonces
            .save()
            .map_err(|e| format!("could not persist the replay store: {e}"))?;
        pin
    };

    // SPEC §5's second human check: the mutual code, computed here from
    // the decrypted response keys and on the app from the request. This
    // is the only thing that distinguishes a substituted response — an
    // attacker who read the QR can forge a valid proof for their own
    // keys — from the genuine phone, so nothing is pinned until the
    // human says the codes match.
    let mutual = secret.mutual_confirmation_code(&cli_enc, &cli_sig, &pin.enc_pub, &pin.sig_pub);
    let confirmed = ui.confirm(&format!(
        "Mutual confirmation code: {mutual} — does the app show the same code?"
    ));
    if !confirmed {
        return Err(
            "pairing aborted: the codes did not match, so nothing was pinned. If you suspect a \
             substituted link or response, compare full key fingerprints instead (see \
             crates/passlane-approval/SPEC.md §5); otherwise re-run the command to pair again."
                .into(),
        );
    }

    let pinned = pin_under_a_free_name(dir, &pin, label, &page, ui)?;
    ui.note(&paired_note(&computer_name, &own_key_id));
    Ok(pinned)
}

/// What a finished pairing says about this computer: the name it gave
/// the phone and its key id, to hold against the phone's list.
fn paired_note(computer_name: &str, own_key_id: &str) -> String {
    format!(
        "{}\nThe app lists this computer under that name, with the same key id.",
        super::computer::this_computer_line(computer_name, own_key_id)
    )
}

/// Store the pin of a phone whose codes were confirmed, asking for
/// another name as long as the one at hand belongs to another device.
/// The peers lock is not held while the question is open.
fn pin_under_a_free_name(
    dir: &Path,
    pin: &PeerPin,
    label: Option<&str>,
    page: &str,
    ui: &dyn PairingUi,
) -> Result<PeerPin, String> {
    let wanted = label.map_or_else(|| reported_label(&pin.label), str::to_string);
    let mut chosen = label.map(str::to_string);
    loop {
        let taken = match pin_paired_app(dir, pin.clone(), chosen.as_deref(), page) {
            Ok(pinned) => return Ok(pinned),
            Err(PinRefusal::Failed(e)) => return Err(e),
            Err(PinRefusal::Taken(taken)) => taken,
        };
        chosen = Some(ask_for_a_name(&wanted, &taken, ui)?);
    }
}

/// Ask until the answer can be a name. An empty one cancels the pairing.
fn ask_for_a_name(wanted: &str, taken: &TakenLabel, ui: &dyn PairingUi) -> Result<String, String> {
    let suggestion = free_label(wanted, &taken.used);
    let mut reason = taken.to_string();
    loop {
        let question = NameQuestion {
            help: format!("{reason}. Leave empty to cancel."),
            suggestion: suggestion.clone(),
        };
        let answer = match ui.ask_name(&question) {
            NameAnswer::Given(answer) => answer,
            NameAnswer::NoTerminal => {
                return Err(format!(
                    "{taken}, so this phone was not paired; nothing was replaced. Run the \
                     command again with --label <NAME> to choose another name."
                ));
            }
        };
        if answer.trim().is_empty() {
            return Err("pairing aborted: no name was given, so this phone was not paired.".into());
        }
        match valid_label(&answer) {
            Ok(name) => return Ok(name),
            Err(e) => reason = e,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use passlane_approval::encoding::hex_encode;
    use passlane_approval::keys::{IdentityKeys, PublicKey};
    use passlane_approval::message::{Body, Decision, Scope};
    use passlane_approval::pairing::{open_pairing_request, seal_pairing_response};
    use passlane_approval::replay::InMemoryNonceStore;
    use passlane_approval::store::load_peers;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// The app side of the ceremony (the passlane-ios pairing service in
    /// miniature): scans the link, opens the request under the pairing
    /// secret, computes both codes the app shows, and seals its response.
    struct MockApp {
        keys: IdentityKeys,
        label: &'static str,
        /// The computer as the app pinned it from the pairing request:
        /// the name it declared, and its keys.
        computer: RefCell<Option<PeerPin>>,
    }

    impl MockApp {
        fn new(label: &'static str) -> Self {
            Self {
                keys: IdentityKeys::generate(&mut OsRng).unwrap(),
                label,
                computer: RefCell::default(),
            }
        }

        /// What the app does with the pair link: the CLI-side code it
        /// echoes (first human check), the mutual code it shows, and the
        /// response blob it hands back for pasting.
        fn pair(&self, link: &str) -> (String, String, String) {
            let fragment = link.split_once('#').unwrap().1;
            let (s, e) = fragment.split_once("&e=").unwrap();
            let secret = PairingSecret::from_bytes(
                &passlane_approval::encoding::hex_decode(s.trim_start_matches("s=")).unwrap(),
            )
            .unwrap();
            let request = Envelope::from_base64url(e).unwrap();
            let (_body, cli_pin) = open_pairing_request(
                &secret,
                &request,
                now_secs(),
                &Policy::default(),
                &mut InMemoryNonceStore::default(),
            )
            .unwrap();
            *self.computer.borrow_mut() = Some(cli_pin.clone());
            let cli_code = secret.confirmation_code(&cli_pin.enc_pub, &cli_pin.sig_pub);
            let mutual = secret.mutual_confirmation_code(
                &cli_pin.enc_pub,
                &cli_pin.sig_pub,
                &hex_encode(&self.keys.encryption_public()),
                &hex_encode(&self.keys.verifying_key().to_sec1_bytes()),
            );
            let response = seal_pairing_response(
                &mut OsRng,
                &secret,
                &self.keys,
                &cli_pin,
                &request,
                DeviceInfo {
                    kind: "phone".into(),
                    name: self.label.into(),
                    version: "1".into(),
                },
                now_secs(),
                &Policy::default(),
            )
            .unwrap();
            (cli_code, mutual, response.to_base64url())
        }

        /// The pin the app keeps of the CLI, to open its later requests.
        fn cli_pin(cli: &IdentityKeys) -> PeerPin {
            PeerPin::new(
                "cli",
                PublicKey(cli.encryption_public()),
                PublicKey::from_bytes(&cli.verifying_key().to_sec1_bytes()).unwrap(),
                0,
            )
        }

        /// Open a later approval request sealed to this app and answer
        /// with a plain signed Allow (the app path carries no WebAuthn
        /// assertion). Returns None when the app cannot open it — a
        /// request not sealed to this app.
        fn answer(&self, cli: &IdentityKeys, request: &Envelope) -> Option<String> {
            let body = passlane_approval::envelope::open(
                &self.keys,
                std::slice::from_ref(&Self::cli_pin(cli)),
                request,
                now_secs(),
                &Policy::default(),
                &mut InMemoryNonceStore::default(),
            )
            .ok()?;
            let Body::ApprovalRequest { response_key, .. } = &*body else {
                panic!("what the app opened is an approval request");
            };
            // The app seals its answer to the key the request carries.
            let response_key = passlane_approval::keys::PublicKey::from_bytes(
                &passlane_approval::encoding::hex_decode(response_key).unwrap(),
            )
            .unwrap();
            Some(
                passlane_approval::envelope::seal_response(
                    &mut OsRng,
                    &self.keys,
                    &response_key,
                    Body::ApprovalResponse {
                        decision: Decision::Allow,
                        scope: Scope::Once,
                        response: None,
                    },
                    &request.header().rid,
                    now_secs(),
                    &Policy::default(),
                )
                .unwrap()
                .to_base64url(),
            )
        }
    }

    /// A scripted terminal. `on_show` runs when the link appears — it
    /// stands in for the person who scans it with the app — and its
    /// return value is the response pasted back. `confirm` supplies the
    /// mutual-code answer; `confirmations` records the questions asked.
    struct ScriptedUi {
        shown: RefCell<Option<(String, String)>>,
        paste: RefCell<Option<String>>,
        confirmations: RefCell<Vec<String>>,
        confirm: bool,
        on_show: Option<OnShow>,
        /// The answers to the name question, in order; without one left
        /// there is no terminal to ask at.
        names: RefCell<std::collections::VecDeque<&'static str>>,
        name_questions: RefCell<Vec<NameQuestion>>,
        notes: RefCell<Vec<String>>,
    }

    /// What the person does when the pair link appears: given the link,
    /// the response to paste back.
    type OnShow = Box<dyn Fn(&str) -> Option<String>>;

    impl ScriptedUi {
        fn new(confirm: bool, on_show: Option<OnShow>) -> Self {
            Self {
                shown: RefCell::new(None),
                paste: RefCell::new(None),
                confirmations: RefCell::new(Vec::new()),
                confirm,
                on_show,
                names: RefCell::default(),
                name_questions: RefCell::default(),
                notes: RefCell::default(),
            }
        }

        fn naming(self, names: &[&'static str]) -> Self {
            self.names.borrow_mut().extend(names);
            self
        }

        fn shown_cli_code(&self) -> String {
            self.shown.borrow().as_ref().unwrap().1.clone()
        }
    }

    impl PairingUi for ScriptedUi {
        fn show(&self, shown: &ShownPairing<'_>) {
            *self.shown.borrow_mut() = Some((shown.link.to_string(), shown.cli_code.to_string()));
            if let Some(on_show) = &self.on_show {
                *self.paste.borrow_mut() = on_show(shown.link);
            }
        }

        fn read_response(&self, _prompt: &str) -> Option<String> {
            self.paste.borrow().clone()
        }

        fn confirm(&self, question: &str) -> bool {
            self.confirmations.borrow_mut().push(question.to_string());
            self.confirm
        }

        fn ask_name(&self, question: &NameQuestion) -> NameAnswer {
            assert_eq!(
                self.confirmations.borrow().len(),
                1,
                "the name is asked for after the mutual code is confirmed"
            );
            self.name_questions.borrow_mut().push(question.clone());
            match self.names.borrow_mut().pop_front() {
                Some(name) => NameAnswer::Given(name.to_string()),
                None => NameAnswer::NoTerminal,
            }
        }

        fn note(&self, text: &str) {
            self.notes.borrow_mut().push(text.to_string());
        }
    }

    /// A scripted terminal whose person pairs with the app the link
    /// targets: the app's two codes are captured in `codes`, its
    /// response is pasted back.
    fn pairing_terminal(
        app: &Rc<MockApp>,
        confirm: bool,
        codes: &Rc<RefCell<Option<(String, String)>>>,
    ) -> ScriptedUi {
        let app = app.clone();
        let codes = codes.clone();
        ScriptedUi::new(
            confirm,
            Some(Box::new(move |link| {
                let (cli_code, mutual, response) = app.pair(link);
                *codes.borrow_mut() = Some((cli_code, mutual));
                Some(response)
            })),
        )
    }

    #[test]
    fn pair_link_carries_secret_and_envelope_in_the_fragment_only() {
        let secret_hex = "ab".repeat(32);
        let link = pair_link("https://page.example", &secret_hex, "UExBUA");
        assert_eq!(
            link,
            format!("https://page.example/pair.html#s={secret_hex}&e=UExBUA")
        );
        // Fragment-only transport: neither the secret nor the envelope
        // appears before the '#'.
        let (before, fragment) = link.split_once('#').unwrap();
        assert!(fragment.starts_with("s=ab"));
        assert!(fragment.ends_with("e=UExBUA"));
        assert!(!before.contains("abab"));
        assert!(!before.contains("UExBUA"));
    }

    #[test]
    fn a_real_pair_link_renders_as_a_qr() {
        // A pairing link carries a 64-hex-char secret plus a full
        // request envelope — the longest link the CLI emits — so the
        // renderer must still produce square, quiet-zoned output.
        let identity = IdentityKeys::generate(&mut OsRng).unwrap();
        let secret = PairingSecret::generate(&mut OsRng);
        let request = seal_pairing_request(
            &mut OsRng,
            &secret,
            &identity,
            DeviceInfo {
                kind: "cli".into(),
                name: "mbp".into(),
                version: "4".into(),
            },
            now_secs(),
            &Policy::default().for_ceremony(),
        )
        .unwrap();
        let link = pair_link(
            "https://approve.northernpeaks.dev",
            &secret.to_hex(),
            &request.to_base64url(),
        );
        assert!(link.starts_with("https://approve.northernpeaks.dev/pair.html#s="));
        let qr = crate::approvals::render_qr(&link).expect("a pair link encodes");
        let lines: Vec<&str> = qr.lines().collect();
        assert!(lines.len() > 8, "a QR with quiet zone has padding rows");
        assert!(lines.iter().all(|l| !l.is_empty()));
        let width = lines[0].chars().count();
        assert!(lines.iter().all(|l| l.chars().count() == width));
        assert!(qr.contains('█') || qr.contains('▀') || qr.contains('▄'));
    }

    /// The phone is told `<user> on <host>` (or the name that was set),
    /// and the finished pairing prints that name with the key id the
    /// phone derives from the keys it pinned — its first eight
    /// characters, the form the app lists a paired computer with.
    #[test]
    fn a_pairing_declares_this_computer_s_name_and_ends_with_its_key_id() {
        let dir = tempfile::tempdir().unwrap();
        let app = Rc::new(MockApp::new("iPhone"));
        let codes = Rc::new(RefCell::new(None));
        let ui = pairing_terminal(&app, true, &codes);

        pair_app(dir.path(), None, None, &ui).expect("the pairing completes");

        let computer = app
            .computer
            .borrow()
            .clone()
            .expect("the app saw the request");
        let name = crate::approvals::computer::name();
        assert_eq!(computer.label, name);
        let key_id_on_the_phone = computer.enc_kid().unwrap()[..8].to_string();
        assert_eq!(
            *ui.notes.borrow(),
            [format!(
                "This computer: {name} (key id {key_id_on_the_phone})\n\
                 The app lists this computer under that name, with the same key id."
            )]
        );
        // `approvals list` reads the same key id from the identity file.
        assert_eq!(
            crate::approvals::own_key_id(dir.path()).unwrap(),
            Some(key_id_on_the_phone)
        );
    }

    #[test]
    fn a_pairing_that_is_not_confirmed_says_nothing_about_this_computer() {
        let dir = tempfile::tempdir().unwrap();
        let app = Rc::new(MockApp::new("iPhone"));
        let codes = Rc::new(RefCell::new(None));
        let ui = pairing_terminal(&app, false, &codes);

        pair_app(dir.path(), None, None, &ui).unwrap_err();

        assert!(ui.notes.borrow().is_empty());
    }

    #[test]
    fn the_pairing_roundtrip_pins_the_app_and_later_approvals_seal_to_it() {
        let dir = tempfile::tempdir().unwrap();
        let app = Rc::new(MockApp::new("anssi-iphone"));
        let codes = Rc::new(RefCell::new(None));
        let ui = pairing_terminal(&app, true, &codes);

        let pin = pair_app(dir.path(), None, None, &ui).expect("the pairing completes");

        // The phone is pinned under its own label, with no WebAuthn data
        // (the app signs directly; only the Phase 0 page carries a
        // passkey).
        assert_eq!(pin.label, "anssi-iphone");
        assert_eq!(pin.enc_pub, hex_encode(&app.keys.encryption_public()));
        assert!(pin.webauthn.is_none());
        let peers = load_peers(dir.path()).unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].label, "anssi-iphone");

        // The CLI-side code the app echoed matches the terminal's (the
        // first human check), and the mutual code was asked (the second).
        let (app_cli_code, app_mutual) = codes.borrow().clone().unwrap();
        assert_eq!(app_cli_code, ui.shown_cli_code());
        assert_eq!(ui.confirmations.borrow().len(), 1);
        assert!(
            ui.confirmations.borrow()[0].contains("Mutual confirmation code"),
            "{}",
            ui.confirmations.borrow()[0]
        );
        // The mutual code the app shows is a twelve-digit, two-group
        // code (SPEC §5's format).
        assert_eq!(app_mutual.len(), 13, "formatted 123456-789012");
        assert!(app_mutual.chars().nth(6).is_some_and(|c| c == '-'));

        // A subsequent approval seals to the new pin: the pending record
        // names the phone as its holder, the link rides the page base the
        // pairing remembered (the canonical default here), and the app
        // can open the request it is sealed to and answer it — the answer
        // verifies.
        let cli = load_identity(dir.path()).unwrap();
        let emitted = super::super::emit_approval_request(
            dir.path(),
            "work",
            "GitHub",
            "uuid-github",
            "password",
            "tester",
        )
        .expect("emission succeeds against the paired app");
        let pending = super::super::pending::PendingStore::load(dir.path())
            .unwrap()
            .records()
            .to_vec();
        let record = pending.iter().find(|r| r.rid == emitted.rid).unwrap();
        assert_eq!(
            record.holder_kid.as_deref(),
            Some(pin.enc_kid().unwrap().as_str())
        );
        assert!(
            emitted
                .link
                .starts_with("https://approve.northernpeaks.dev/approve.html#"),
            "the approval link rides the page base the pairing remembered: {}",
            emitted.link
        );
        let request = Envelope::from_base64url(emitted.link.split_once('#').unwrap().1).unwrap();
        let blob = app
            .answer(&cli, &request)
            .expect("the app opens the request");
        let verified = super::super::verify_response(
            dir.path(),
            &blob,
            super::super::Disposition::Grant,
            &crate::approvals::TestKeys,
            &|_| Ok(()),
        )
        .expect("the app's answer verifies against the pin");
        assert!(matches!(
            verified.outcome,
            super::super::ApproveOutcome::Allowed { .. }
        ));
    }

    #[test]
    fn a_response_decided_outside_this_ceremonys_window_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        // The app answers this run's request, but its decision is
        // stamped far in the past (a stale blob, or a lying clock):
        // this ceremony's window governs, not the response's own
        // freshness — a response sealed after the pairing request died
        // must not pin anything.
        let ui = ScriptedUi::new(
            true,
            Some(Box::new(|link| {
                let fragment = link.split_once('#').unwrap().1;
                let (s, e) = fragment.split_once("&e=").unwrap();
                let secret = PairingSecret::from_bytes(
                    &passlane_approval::encoding::hex_decode(s.trim_start_matches("s=")).unwrap(),
                )
                .unwrap();
                let request = Envelope::from_base64url(e).unwrap();
                let app = IdentityKeys::generate(&mut OsRng).unwrap();
                let (_body, cli_pin) = open_pairing_request(
                    &secret,
                    &request,
                    now_secs(),
                    &Policy::default(),
                    &mut InMemoryNonceStore::default(),
                )
                .unwrap();
                // The decision predates the request beyond the skew window.
                let stale_decision = now_secs().saturating_sub(1100);
                let response = seal_pairing_response(
                    &mut OsRng,
                    &secret,
                    &app,
                    &cli_pin,
                    &request,
                    DeviceInfo {
                        kind: "phone".into(),
                        name: "anssi-iphone".into(),
                        version: "1".into(),
                    },
                    stale_decision,
                    &Policy::default(),
                )
                .unwrap();
                Some(response.to_base64url())
            })),
        );

        let err = pair_app(dir.path(), None, None, &ui).unwrap_err();
        assert!(err.contains("failed verification"), "{err}");
        // Refused before the nonce was spent or the human was asked.
        assert!(load_peers(dir.path()).unwrap().is_empty());
        assert!(
            ui.confirmations.borrow().is_empty(),
            "the mutual code is never offered for a dead response"
        );
    }

    #[test]
    fn a_declined_mutual_code_pins_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let app = Rc::new(MockApp::new("anssi-iphone"));
        let codes = Rc::new(RefCell::new(None));
        // The paste verified, the response was genuine — but the human
        // said the codes do not match, so nothing may be pinned.
        let ui = pairing_terminal(&app, false, &codes);

        let err = pair_app(dir.path(), None, None, &ui).unwrap_err();
        assert!(err.contains("the codes did not match"), "{err}");
        assert!(err.contains("nothing was pinned"), "{err}");
        assert!(load_peers(dir.path()).unwrap().is_empty());
    }

    /// Pair `app` with the state in `dir`, at a terminal that confirms
    /// the codes and answers the name question with `names`.
    fn pair_as(
        dir: &Path,
        app: &Rc<MockApp>,
        label: Option<&str>,
        names: &[&'static str],
    ) -> (Result<PeerPin, String>, ScriptedUi) {
        let codes = Rc::new(RefCell::new(None));
        let ui = pairing_terminal(app, true, &codes).naming(names);
        (pair_app(dir, None, label, &ui), ui)
    }

    /// The label and key of every pin, in order.
    fn pinned(dir: &Path) -> Vec<(String, String)> {
        load_peers(dir)
            .unwrap()
            .into_iter()
            .map(|p| (p.label, p.enc_pub))
            .collect()
    }

    fn pin_of(label: &str, app: &MockApp) -> (String, String) {
        (label.into(), hex_encode(&app.keys.encryption_public()))
    }

    /// Every iPhone reports the name 'iPhone' (passlane#142): the second
    /// one is asked for another name, and the first one's pin — whose key
    /// may be what the registry references as a vault's holder — stays.
    #[test]
    fn a_same_named_different_device_is_paired_under_another_name() {
        let dir = tempfile::tempdir().unwrap();
        let first = Rc::new(MockApp::new("iPhone"));
        let second = Rc::new(MockApp::new("iPhone"));
        let third = Rc::new(MockApp::new("iPhone"));
        let (paired, ui) = pair_as(dir.path(), &first, None, &[]);
        paired.expect("the first device pairs");
        assert!(ui.name_questions.borrow().is_empty(), "nothing to ask");

        let (paired, ui) = pair_as(dir.path(), &second, None, &["iPhone 2"]);
        assert_eq!(paired.expect("the second device pairs").label, "iPhone 2");
        assert_eq!(
            *ui.name_questions.borrow(),
            [NameQuestion {
                help: "'iPhone' is already the name of a paired phone. Leave empty to \
                       cancel."
                    .into(),
                suggestion: "iPhone 2".into(),
            }]
        );

        // Answers that are taken or no name are asked again, and the
        // suggestion is the next free name.
        let (paired, ui) = pair_as(dir.path(), &third, None, &["iPhone 2", "a\nb", " Work "]);
        assert_eq!(paired.expect("the third device pairs").label, "Work");
        let questions = ui.name_questions.borrow();
        assert_eq!(questions.len(), 3);
        assert!(questions.iter().all(|q| q.suggestion == "iPhone 3"));
        assert!(questions[1].help.starts_with("'iPhone 2' is already"));
        assert!(questions[2].help.contains("control characters"));
        assert_eq!(
            pinned(dir.path()),
            [
                pin_of("iPhone", &first),
                pin_of("iPhone 2", &second),
                pin_of("Work", &third)
            ]
        );
    }

    #[test]
    fn an_empty_name_or_no_terminal_pairs_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let first = Rc::new(MockApp::new("iPhone"));
        let second = Rc::new(MockApp::new("iPhone"));
        pair_as(dir.path(), &first, None, &[]).0.unwrap();

        let err = pair_as(dir.path(), &second, None, &["  "]).0.unwrap_err();
        assert!(err.contains("no name was given"), "{err}");

        // Without a terminal the refusal names the option.
        let err = pair_as(dir.path(), &second, None, &[]).0.unwrap_err();
        assert!(err.contains("--label <NAME>"), "{err}");
        assert!(err.contains("nothing was replaced"), "{err}");
        assert!(!err.contains("rename one of the devices"), "{err}");
        assert_eq!(pinned(dir.path()), [pin_of("iPhone", &first)]);
    }

    /// Nobody typed the name a device reports: what cannot be a label is
    /// left out of it before it is compared, stored or printed.
    #[test]
    fn a_reported_name_is_cleaned_before_it_is_used() {
        let dir = tempfile::tempdir().unwrap();
        for (reported, label) in [("\u{1b}[31miPhone\r\n ", "[31miPhone"), (" \n", "Phone")] {
            let app = Rc::new(MockApp::new(reported));
            assert_eq!(pair_as(dir.path(), &app, None, &[]).0.unwrap().label, label);
        }
        // The cleaned name is the one that can be taken.
        let app = Rc::new(MockApp::new(""));
        let (paired, ui) = pair_as(dir.path(), &app, None, &["Phone 2"]);
        assert_eq!(paired.unwrap().label, "Phone 2");
        assert_eq!(ui.name_questions.borrow()[0].suggestion, "Phone 2");
    }

    /// Enrolling the approval page does not take over a phone's name.
    #[test]
    fn the_approval_page_cannot_be_enrolled_under_a_phones_name() {
        use super::super::{enrollment_label, mock_page, pin_approver};
        let dir = tempfile::tempdir().unwrap();
        let phone = Rc::new(MockApp::new("iPhone"));
        pair_as(dir.path(), &phone, None, &[]).0.unwrap();

        let (mut page, _, _) = mock_page();
        page.label = "iPhone".into();
        let err = pin_approver(dir.path(), page.clone(), None).unwrap_err();
        assert!(err.contains("'iPhone' is already the name of a"), "{err}");
        assert_eq!(pinned(dir.path()), [pin_of("iPhone", &phone)]);
        let peers = load_peers(dir.path()).unwrap();
        assert!(enrollment_label(" iPhone ", &peers).is_err());

        // Enrolling a page again under its own name still replaces it.
        page.label = "page".into();
        pin_approver(dir.path(), page, None).unwrap();
        let (mut again, _, _) = mock_page();
        again.label = "page".into();
        let peers = load_peers(dir.path()).unwrap();
        assert_eq!(enrollment_label("page", &peers).unwrap(), "page");
        pin_approver(dir.path(), again.clone(), None).unwrap();
        assert_eq!(
            pinned(dir.path()),
            [pin_of("iPhone", &phone), ("page".into(), again.enc_pub)]
        );
    }

    #[test]
    fn a_chosen_label_is_used_and_still_has_to_be_free() {
        let dir = tempfile::tempdir().unwrap();
        let first = Rc::new(MockApp::new("iPhone"));
        let second = Rc::new(MockApp::new("iPhone"));
        pair_as(dir.path(), &first, None, &[]).0.unwrap();

        let (paired, ui) = pair_as(dir.path(), &second, Some("Work"), &[]);
        assert_eq!(paired.unwrap().label, "Work");
        assert!(ui.name_questions.borrow().is_empty());

        let third = Rc::new(MockApp::new("iPhone"));
        let (paired, ui) = pair_as(dir.path(), &third, Some("Work"), &["Work 2"]);
        assert_eq!(paired.unwrap().label, "Work 2");
        assert_eq!(ui.name_questions.borrow()[0].suggestion, "Work 2");
        assert_eq!(pinned(dir.path()).len(), 3);
    }

    /// A phone that got its own name keeps it when the same key is paired
    /// again, although the device still reports 'iPhone'; `--label` moves
    /// it. Either way it has one pin.
    #[test]
    fn re_pairing_a_named_device_keeps_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let first = Rc::new(MockApp::new("iPhone"));
        let second = Rc::new(MockApp::new("iPhone"));
        pair_as(dir.path(), &first, None, &[]).0.unwrap();
        pair_as(dir.path(), &second, Some("Work"), &[]).0.unwrap();

        pair_as(dir.path(), &second, None, &[]).0.unwrap();
        assert_eq!(
            pinned(dir.path()),
            [pin_of("iPhone", &first), pin_of("Work", &second)]
        );
        pair_as(dir.path(), &second, Some("Home"), &[]).0.unwrap();
        assert_eq!(
            pinned(dir.path()),
            [pin_of("iPhone", &first), pin_of("Home", &second)]
        );
    }

    /// A rename changes the label alone: the key id vaults reference, the
    /// page base of the phone's links and the other pins stay.
    #[test]
    fn renaming_a_phone_keeps_its_keys() {
        use super::super::rename_approver;
        let dir = tempfile::tempdir().unwrap();
        let first = Rc::new(MockApp::new("iPhone"));
        let second = Rc::new(MockApp::new("iPhone"));
        let before = pair_as(dir.path(), &first, None, &[]).0.unwrap();
        pair_as(dir.path(), &second, Some("Work"), &[]).0.unwrap();
        let bases = super::super::load_page_bases(dir.path());

        let renamed = rename_approver(dir.path(), "iPhone", " Home ").unwrap();
        assert_eq!(renamed.label, "Home");
        assert_eq!(renamed.enc_kid().unwrap(), before.enc_kid().unwrap());
        let expected = [pin_of("Home", &first), pin_of("Work", &second)];
        assert_eq!(pinned(dir.path()), expected);
        assert_eq!(super::super::load_page_bases(dir.path()), bases);

        for (old, new, why) in [
            ("Home", "Work", "'Work' is already the name of a paired"),
            ("iPhone", "Other", "is named 'iPhone'"),
            ("Home", " ", "cannot be empty"),
        ] {
            let err = rename_approver(dir.path(), old, new).unwrap_err();
            assert!(err.contains(why), "{err}");
        }
        rename_approver(dir.path(), "Home", "Home").expect("its own name is not taken");
        assert_eq!(pinned(dir.path()), expected);
    }

    /// Re-pairing the SAME device (same keys, new ceremony) is the
    /// idempotent replace: one pin, the newer pairing time.
    #[test]
    fn re_pairing_the_same_device_replaces_its_own_pin() {
        let dir = tempfile::tempdir().unwrap();
        let app = Rc::new(MockApp::new("anssi-iphone"));
        let codes = Rc::new(RefCell::new(None));
        pair_app(
            dir.path(),
            None,
            None,
            &pairing_terminal(&app, true, &codes),
        )
        .expect("the device pairs");
        let first_paired_at = load_peers(dir.path()).unwrap()[0].paired_at;

        let codes = Rc::new(RefCell::new(None));
        pair_app(
            dir.path(),
            None,
            None,
            &pairing_terminal(&app, true, &codes),
        )
        .expect("re-pairing the same device is an idempotent replace");
        let peers = load_peers(dir.path()).unwrap();
        assert_eq!(peers.len(), 1, "no second pin for the same device");
        assert_eq!(peers[0].enc_pub, hex_encode(&app.keys.encryption_public()));
        assert!(peers[0].paired_at >= first_paired_at);
    }

    #[test]
    fn an_empty_paste_cancels_and_says_what_the_page_is_for() {
        let dir = tempfile::tempdir().unwrap();
        let ui = ScriptedUi::new(true, None);
        let err = pair_app(dir.path(), None, None, &ui).unwrap_err();
        assert!(err.contains("pairing aborted"), "{err}");
        assert!(err.contains("'passlane approvals enroll'"), "{err}");
        assert!(err.contains("To approve reveals without the app"), "{err}");
        assert!(err.contains("a vault's key is held by the app"), "{err}");
        assert!(load_peers(dir.path()).unwrap().is_empty());
    }

    #[test]
    fn a_response_from_another_pairing_is_refused_before_verification() {
        let dir = tempfile::tempdir().unwrap();
        // A different ceremony's pairing: fresh secret, fresh request.
        let other_cli = IdentityKeys::generate(&mut OsRng).unwrap();
        let other_secret = PairingSecret::generate(&mut OsRng);
        let other_request = seal_pairing_request(
            &mut OsRng,
            &other_secret,
            &other_cli,
            DeviceInfo {
                kind: "cli".into(),
                name: "other".into(),
                version: "1".into(),
            },
            now_secs(),
            &Policy::default().for_ceremony(),
        )
        .unwrap();
        let app = MockApp::new("anssi-iphone");
        let other_response = seal_pairing_response(
            &mut OsRng,
            &other_secret,
            &app.keys,
            &MockApp::cli_pin(&other_cli),
            &other_request,
            DeviceInfo {
                kind: "phone".into(),
                name: "anssi-iphone".into(),
                version: "1".into(),
            },
            now_secs(),
            &Policy::default(),
        )
        .unwrap()
        .to_base64url();

        let ui = ScriptedUi {
            paste: RefCell::new(Some(other_response)),
            ..ScriptedUi::new(true, None)
        };
        let err = pair_app(dir.path(), None, None, &ui).unwrap_err();
        assert!(
            err.contains("does not answer this pairing request"),
            "{err}"
        );
        // Refused before verification, so nothing was spent or pinned —
        // and the mutual code was never even asked.
        assert!(load_peers(dir.path()).unwrap().is_empty());
        assert!(ui.confirmations.borrow().is_empty());
    }

    /// The pairing screen follows the approval block's rules for its QR
    /// code and its link (passlane#116): the code alone by default, both
    /// with `--link`, the link alone when the code is off or cannot be
    /// shown — with one line saying why when the person did not ask.
    #[test]
    fn the_pairing_lines_follow_what_is_shown() {
        let drawn = Qr::Drawn("█".into());
        assert_eq!(
            PairingLines::new(&drawn, false),
            PairingLines {
                qr_note: None,
                heading: "Pair with the passlane app — scan this code there:",
            }
        );
        assert_eq!(
            PairingLines::new(&drawn, true),
            PairingLines {
                qr_note: None,
                heading: "Pair with the passlane app — open this link there (scan or paste it):",
            }
        );
        for unasked in [Qr::Off, Qr::Unseen] {
            assert_eq!(
                PairingLines::new(&unasked, true),
                PairingLines {
                    qr_note: None,
                    heading: "Pair with the passlane app — open this link there:",
                }
            );
        }
        assert_eq!(
            PairingLines::new(
                &Qr::TooNarrow {
                    columns: 80,
                    needed: 105
                },
                true
            ),
            PairingLines {
                qr_note: Some(
                    "The terminal is 80 columns wide and the QR code needs 105. Widen the window \
                     and run the command again, or use the link."
                        .into()
                ),
                heading: "Pair with the passlane app — open this link there:",
            }
        );
        assert_eq!(
            PairingLines::new(&Qr::Failed("too long".into()), true)
                .qr_note
                .as_deref(),
            Some("No QR code (too long).")
        );
    }

    /// A pairing link is never left without a way to the phone: every
    /// state the QR code can be in that is not "drawn" shows the link,
    /// and only `--link` copies it.
    #[test]
    fn a_pairing_without_its_qr_code_shows_the_link() {
        use display::{DisplayOptions, link_plan, qr_for};
        let link = pair_link("https://page.test", &"ab".repeat(32), "UExBUA");
        let show = |link_opt: bool, no_qr: bool, stderr_tty: bool, columns: Option<usize>| {
            let options = DisplayOptions {
                link: link_opt,
                no_qr,
            };
            let qr = qr_for(&link, options, stderr_tty, columns);
            let plan = link_plan(options, qr.is_drawn());
            (qr.is_drawn(), plan.shown, plan.copied)
        };
        assert_eq!(show(false, false, true, Some(200)), (true, false, false));
        assert_eq!(show(true, false, true, Some(200)), (true, true, true));
        assert_eq!(show(false, true, true, Some(200)), (false, true, false));
        assert_eq!(show(true, true, true, Some(200)), (false, true, true));
        assert_eq!(show(false, false, true, Some(20)), (false, true, false));
        assert_eq!(show(false, false, false, None), (false, true, false));
    }
}
