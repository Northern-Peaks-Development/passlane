//! `passlane approvals …` (passlane#51): manage the approvers that can
//! answer requests over the link transport.
//!
//! - `pair` — the SPEC §5 app ceremony (passlane#84): a QR-borne pairing
//!   secret, both confirmation codes, and the app's sealed response
//!   pasted back before the phone is pinned.
//! - `enroll` — the SPEC §6 Phase 0 ceremony: print the enrollment link,
//!   the page enrolls its ECDH key + passkey, and the pasted blob is
//!   verified (passkey binding assertion) before the keys are pinned.
//!   This stays the explicit page path — the one a user without the
//!   app needs.
//! - `list` / `rename` / `remove` — pin bookkeeping.
//! - `pending` — the pending-request store, for the owner to see what is
//!   awaiting an answer.

use clap::ArgMatches;
use inquire::validator::Validation;

use passlane_approval::keys::{PeerPin, WebauthnPin};
use passlane_approval::policy::Policy;
use passlane_core::vault::entities::Error;

use crate::actions::Action;
use crate::approvals::pending::{PendingRequest, RequestKind, RequestState};
use crate::approvals::{self, pairing::TerminalPairingUi, pending::PendingStore};

pub struct ApprovalsAction {
    subcommand: Subcommand,
}

enum Subcommand {
    Enroll {
        page: Option<String>,
    },
    Pair {
        page: Option<String>,
        label: Option<String>,
    },
    List,
    Pending,
    Link {
        rid: String,
    },
    Rename {
        old: String,
        new: String,
    },
    Remove {
        label: String,
    },
}

/// One line of `approvals list`: the name, when it was paired (or, for
/// the approval page, enrolled) and where the page's passkey lives. The
/// app has no passkey, and its line ends at the date.
fn peer_line(peer: &PeerPin) -> String {
    let since = chrono::DateTime::from_timestamp(i64::try_from(peer.paired_at).unwrap_or(0), 0)
        .map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| peer.paired_at.to_string());
    match &peer.webauthn {
        Some(w) => format!(
            "  {} (enrolled {since}, passkey on {})",
            peer.label, w.rp_id
        ),
        None => format!("  {} (paired {since})", peer.label),
    }
}

/// The text of `approvals list`: the paired phones, the enrolled approval
/// page under a heading of its own (it is no phone and holds no vault
/// key), then this computer as a paired phone lists it — the name it
/// declares and its short key id. A computer that has no identity yet
/// (nothing was ever paired or requested) has no key id, and no such line.
fn list_text(peers: &[PeerPin], computer_name: &str, own_key_id: Option<&str>) -> String {
    let (pages, phones): (Vec<&PeerPin>, Vec<&PeerPin>) =
        peers.iter().partition(|peer| peer.webauthn.is_some());
    let mut out = String::new();
    if peers.is_empty() {
        out.push_str(
            "No phone is paired. Pair the Passlane app ('passlane approvals pair') or enroll the \
             approval page ('passlane approvals enroll').\n",
        );
    }
    let page_heading = if pages.len() > 1 {
        "Approval pages:"
    } else {
        "Approval page:"
    };
    for (heading, group) in [("Paired phones:", phones), (page_heading, pages)] {
        if group.is_empty() {
            continue;
        }
        out.push_str(heading);
        out.push('\n');
        for peer in group {
            out.push_str(&peer_line(peer));
            out.push('\n');
        }
    }
    if let Some(key_id) = own_key_id {
        out.push_str(&approvals::computer::this_computer_line(
            computer_name,
            key_id,
        ));
    }
    out.trim_end().to_string()
}

impl ApprovalsAction {
    pub fn new(matches: &ArgMatches) -> Self {
        let subcommand = match matches.subcommand() {
            Some(("enroll", sub)) => Subcommand::Enroll {
                page: sub.get_one::<String>("page").cloned(),
            },
            Some(("pair", sub)) => Subcommand::Pair {
                page: sub.get_one::<String>("page").cloned(),
                label: sub.get_one::<String>("label").cloned(),
            },
            Some(("list", _)) => Subcommand::List,
            Some(("pending", _)) => Subcommand::Pending,
            Some(("link", sub)) => Subcommand::Link {
                rid: sub.get_one::<String>("RID").cloned().unwrap_or_default(),
            },
            Some(("rename", sub)) => Subcommand::Rename {
                old: sub.get_one::<String>("OLD").cloned().unwrap_or_default(),
                new: sub.get_one::<String>("NEW").cloned().unwrap_or_default(),
            },
            Some(("remove", sub)) => Subcommand::Remove {
                label: sub.get_one::<String>("LABEL").cloned().unwrap_or_default(),
            },
            _ => Subcommand::List,
        };
        Self { subcommand }
    }

    fn run_pair(page_explicit: Option<&str>, label: Option<&str>) -> Result<String, Error> {
        // The QR scan is the out-of-band channel (SPEC §5): pairing
        // must not travel over a relay, and the app's response is
        // pasted right here, so a terminal is part of the ceremony.
        if !crate::actions::at_a_terminal() {
            return Err(Error::new(
                "Pairing needs an interactive terminal: the app's response is pasted back here, \
                 and a relayed pairing is forbidden (SPEC §5). Run 'passlane approvals pair' at \
                 a terminal.",
            ));
        }
        let pin = pair_approver(page_explicit, label)?;
        let enc_kid = pin.enc_kid().map_err(|e| Error::new(&e.to_string()))?;
        Ok(format!(
            "Your phone '{}' (key id {}) is paired. It can hold the key of a vault \
             ('passlane hwkey add --phone'), and requests to reveal an entry go to it from now \
             on. 'passlane approvals list' shows the paired phones.",
            pin.label,
            approvals::computer::short_key_id(&enc_kid),
        ))
    }

    fn run_enroll(page_explicit: Option<String>) -> Result<String, Error> {
        let (pin, _page, enc_kid) = enroll_approver(page_explicit.as_deref())?;
        Ok(format!(
            "The approval page '{}' (key id {}) is enrolled. Requests to reveal an entry go to it \
             from now on. 'passlane approvals list' shows it.",
            pin.label,
            approvals::computer::short_key_id(&enc_kid),
        ))
    }
    fn run_list() -> Result<String, Error> {
        let dir = approvals::state_dir();
        let peers = approvals::load_peers_pinned(&dir).map_err(|e| Error::new(&e))?;
        let own_key_id = approvals::own_key_id(&dir).map_err(|e| Error::new(&e))?;
        Ok(list_text(
            &peers,
            &approvals::computer::name(),
            own_key_id.as_deref(),
        ))
    }

    fn run_pending() -> Result<String, Error> {
        // The transaction holds the lock and persists the pruning of dead
        // records; pruning inside the closure means the displayed snapshot
        // is already pruned on the *first* invocation after expiry.
        let store = PendingStore::transaction(&approvals::state_dir(), |store| {
            store.prune(approvals::now_secs());
            store.records().to_vec()
        })
        .map_err(|e| Error::new(&format!("could not load the pending-request store: {e}")))?;
        if store.is_empty() {
            return Ok("No pending approval requests.".to_string());
        }
        let mut out = String::from("Pending approval requests:\n");
        for record in &store {
            let state = match &record.state {
                RequestState::Pending => "awaiting approval".to_string(),
                RequestState::Granted { once, until } => {
                    if *once {
                        "granted (single use, unconsumed)".to_string()
                    } else {
                        format!("granted (reusable until {until})")
                    }
                }
                RequestState::Consumed => "granted and used".to_string(),
                RequestState::Denied => "denied".to_string(),
            };
            out.push_str(&format!(
                "  {} … {} — {state}\n",
                &record.rid[..record.rid.len().min(8)],
                describe_request(record)
            ));
        }
        Ok(out.trim_end().to_string())
    }

    /// `approvals link <RID>`: the link of a still-pending request, to
    /// relay it again (for a command that is waiting on an answer, or
    /// one whose output was not captured).
    fn run_link(rid: &str) -> Result<String, Error> {
        let records = PendingStore::transaction(&approvals::state_dir(), |store| {
            store.prune(approvals::now_secs());
            store.records().to_vec()
        })
        .map_err(|e| Error::new(&format!("could not load the pending-request store: {e}")))?;
        let matches: Vec<_> = records
            .iter()
            .filter(|record| record.rid.starts_with(rid))
            .collect();
        let [record] = matches.as_slice() else {
            return Err(Error::new(&format!(
                "'{rid}' matches {} pending requests (see 'passlane approvals pending')",
                matches.len()
            )));
        };
        // A pending record outlives its request so a decision already
        // made can be redeemed late (SPEC §4) — but relaying its *link*
        // starts a fresh decision, and the decision window may have
        // closed while the record lives on. The decision is stamped on
        // the approver's clock, which may lag this machine's by up to the
        // skew window, so a link can still produce an acceptable decision
        // until `exp + 2 × skew` local time — never past the redemption
        // deadline, past which nothing redeems anyway.
        let policy = Policy::default();
        let decision_deadline = (record.exp + 2 * policy.max_clock_skew_secs)
            .min(policy.redemption_deadline(record.created, record.exp));
        if approvals::now_secs() >= decision_deadline {
            return Err(Error::new(&format!(
                "request {} expired at {} — its decision window closed at {}, so relaying the \
                 link can no longer produce an approval (a response already made in time is \
                 still redeemable until {}); emit a new one by re-running the command",
                &record.rid[..record.rid.len().min(8)],
                record.exp,
                decision_deadline,
                policy.redemption_deadline(record.created, record.exp),
            )));
        }
        match (&record.state, &record.link) {
            (RequestState::Pending, Some(link)) => {
                // Re-presenting a request link (passlane#93's recovery
                // command): the clipboard gets the exact bytes too, as
                // at first print — interactive terminals only.
                crate::actions::copy_approval_link(link);
                Ok(link.clone())
            }
            (state, _) => Err(Error::new(&nothing_left_to_approve(&record.rid, state))),
        }
    }

    fn run_rename(old: &str, new: &str) -> Result<String, Error> {
        let pin = approvals::rename_approver(&approvals::state_dir(), old, new)
            .map_err(|e| Error::new(&e))?;
        let what = if pin.webauthn.is_some() {
            "Approval page"
        } else {
            "Phone"
        };
        Ok(format!("{what} '{old}' renamed to '{}'.", pin.label))
    }

    fn run_remove(label: &str) -> Result<String, Error> {
        let removed = approvals::unpin_approver(&approvals::state_dir(), label)
            .map_err(|e| Error::new(&e))?;
        removed_text(label, removed.as_ref()).map_err(|e| Error::new(&e))
    }
}

/// What `approvals remove` says: which kind of thing is gone, or that
/// nothing has that name.
fn removed_text(label: &str, removed: Option<&PeerPin>) -> Result<String, String> {
    match removed {
        Some(pin) if pin.webauthn.is_some() => Ok(format!("Approval page '{label}' removed.")),
        Some(_) => Ok(format!("Phone '{label}' is no longer paired.")),
        None => Err(format!(
            "No paired phone or approval page is named '{label}' (see 'passlane approvals list')."
        )),
    }
}

/// One line saying what a recorded request asks for.
pub(crate) fn describe_request(record: &PendingRequest) -> String {
    match record.kind {
        RequestKind::Reveal => format!(
            "reveal '{}' of '{}' (vault {})",
            record.field, record.entry, record.vault
        ),
        // The operation names every message of the phone-held key uses
        // (passlane#120), with what kind of approval it is: this list
        // mixes them with reveals.
        RequestKind::Unlock | RequestKind::Save => format!(
            "{} with its phone-held key",
            crate::phone_key::action_name(record.kind, &record.vault)
        ),
        RequestKind::EnrollKey | RequestKind::RemoveKey => format!(
            "{} (a phone-held key)",
            crate::phone_key::action_name(record.kind, &record.vault)
        ),
    }
}

/// The error of `approvals link` for a request that is no longer
/// pending: there is no link left to relay.
fn nothing_left_to_approve(rid: &str, state: &RequestState) -> String {
    format!(
        "request {} is {} — there is nothing left to approve; re-run the command that asked \
         to emit a fresh request",
        &rid[..rid.len().min(8)],
        state_label(state)
    )
}

/// How a request's state reads in a message.
fn state_label(state: &RequestState) -> &'static str {
    match state {
        RequestState::Pending => "awaiting approval",
        RequestState::Granted { .. } => "already approved",
        RequestState::Consumed => "already approved and used",
        RequestState::Denied => "denied",
    }
}

/// The enrollment ceremony (SPEC §6): print the link, wait for the page's
/// blob, verify the passkey binding against this CLI's own keys, and pin
/// only once the human confirms both devices show the same code.
///
/// Returns the pin, the page base it was enrolled under, and the pin's
/// encryption key id. Interactive: it prompts. The explicit page path —
/// the one a user without the app takes, before `hwkey add --phone` can
/// find a pinned approver.
pub(crate) fn enroll_approver(
    page_explicit: Option<&str>,
) -> Result<(PeerPin, String, String), Error> {
    let page = approvals::page_url(page_explicit);
    let origin = approvals::page_origin(&page).map_err(|e| Error::new(&e))?;

    // 1. Fresh nonce + link + QR. The nonce is single-use and lives
    //    only in this process (SPEC §6); the link also carries this
    //    CLI's public keys — its encryption key (`c`) so the page
    //    knows who to seal approvals to, and its verifying key (`s`)
    //    so the page can check request signatures (fragment-only,
    //    like every link).
    let nonce = approvals::generate_enrollment_nonce();
    let identity = approvals::load_identity(&approvals::state_dir()).map_err(|e| Error::new(&e))?;
    let cli_pub = passlane_approval::encoding::hex_encode(&identity.encryption_public());
    let cli_sig =
        passlane_approval::encoding::hex_encode(&identity.verifying_key().to_sec1_bytes());
    let link = approvals::enroll_link(&page, &nonce, &cli_pub, &cli_sig);
    println!("Open this link on the approval page (scan or paste it):");
    println!("{link}");
    println!(
        "Link id: {} — the page must show the same id before you confirm anything.",
        &nonce[..8]
    );
    // The exact link on the clipboard too (passlane#93): this ceremony
    // pastes back as well, and a terminal selection of a wrapped line
    // is how enrollments used to fail.
    crate::actions::copy_approval_link(&link);
    print_qr(&link);

    // 2. The page enrolls: ECDH key + passkey, then the binding
    //    assertion over the enrollment challenge (SPEC §6).
    //    Read without echo, like every long paste (passlane#100).
    let blob = crate::ui::paste::read_pasted_line(
        "Paste the enrollment response the page produced (one line of JSON)",
    )
    .ok_or_else(|| Error::new("enrollment aborted: no enrollment response was pasted"))?;

    let peers =
        approvals::load_peers_pinned(&approvals::state_dir()).map_err(|e| Error::new(&e))?;
    let label = inquire::Text::new("Name for the approval page:")
        .with_default(&origin.rp_id)
        .with_validator(move |label: &str| {
            Ok(match approvals::enrollment_label(label, &peers) {
                Ok(_) => Validation::Valid,
                Err(e) => Validation::Invalid(e.into()),
            })
        })
        .prompt()
        .map_err(|_| Error::new("enrollment aborted: no name was given"))?
        .trim()
        .to_string();

    // 3. Verify the ceremony before pinning anything. The challenge is
    //    recomputed from THIS CLI's identity keys — never from the
    //    link — so relay-swapped key material cannot pass.
    let (enc_pub, sig_pub) = approvals::verify_enrollment(&blob, &nonce, &origin, &identity)
        .map_err(|e| Error::new(&e))?;

    // 4. The human check (SPEC §5 adapted): both sides display a code
    //    over this run's nonce and BOTH parties' keys; the pin is persisted only when the
    //    human confirms they match. A substituted responder (someone
    //    who read the link and raced their own blob in) shows a
    //    different code on the terminal than the genuine page does.
    let page_enc = passlane_approval::encoding::hex_decode(&enc_pub)
        .map_err(|e| Error::new(&format!("the ECDH public key is not valid hex: {e}")))?;
    let page_sig = passlane_approval::encoding::hex_decode(&sig_pub)
        .map_err(|e| Error::new(&format!("the passkey public key is not valid hex: {e}")))?;
    let nonce_bytes = passlane_approval::encoding::hex_decode(&nonce)
        .map_err(|e| Error::new(&format!("internal: the enrollment nonce is invalid: {e}")))?;
    let code = passlane_approval::webauthn::enrollment_confirmation_code(
        &nonce_bytes,
        &identity.encryption_public(),
        &identity.verifying_key().to_sec1_bytes(),
        &page_enc,
        &page_sig,
    );
    let confirmed = inquire::Confirm::new(&format!(
        "Confirmation code: {code} — does the approval page show the same code?"
    ))
    .with_default(false)
    .prompt()
    .unwrap_or(false);
    if !confirmed {
        return Err(Error::new(
            "Enrollment aborted: the codes did not match, so nothing was enrolled. If you \
             suspect a substituted link or response, compare full key fingerprints instead \
             (see crates/passlane-approval/SPEC.md §5).",
        ));
    }

    let pin = PeerPin {
        label: label.clone(),
        enc_pub,
        sig_pub,
        paired_at: approvals::now_secs(),
        webauthn: Some(WebauthnPin {
            rp_id: origin.rp_id.clone(),
            origin: origin.origin.clone(),
        }),
    };
    let enc_kid = passlane_approval::keys::kid(
        b"enc",
        &pin.enc_pub_bytes()
            .map_err(|e| Error::new(&e.to_string()))?,
    );
    approvals::pin_approver(&approvals::state_dir(), pin.clone(), Some(&page))
        .map_err(|e| Error::new(&e))?;

    Ok((pin, page, enc_kid))
}

/// Pair with the iOS app (SPEC §5, passlane#84) and return the phone's
/// pin: the pairing link and QR, both confirmation codes, and the app's
/// sealed response pasted back before anything is pinned.
///
/// This is the ceremony `passlane approvals pair` runs, and the one
/// `hwkey add --phone` runs when no approver is pinned. Interactive: it
/// prompts, so the caller must have gated on a terminal — the QR scan is
/// the out-of-band channel, and a relayed pairing is forbidden (SPEC §5).
///
/// `label` is the name to pin the phone under, instead of the one the
/// device reports.
pub(crate) fn pair_approver(
    page_explicit: Option<&str>,
    label: Option<&str>,
) -> Result<PeerPin, Error> {
    approvals::pairing::pair_app(
        &approvals::state_dir(),
        page_explicit,
        label,
        &TerminalPairingUi,
    )
    .map_err(|e| Error::new(&e))
}

/// One line about a phone-held key's holder: its label if it is still
/// pinned, and when it was enrolled. A pinned-approvers file that cannot
/// be read is reported as such, not mistaken for "not pinned". `vault`
/// is the vault's name, for the commands the line gives.
pub(crate) fn describe_holder(
    vault: &str,
    phone_key: &crate::vault_registry::PhoneKeyConfig,
    peers: Result<Vec<PeerPin>, String>,
) -> String {
    let who = match peers {
        Ok(peers) => peers
            .iter()
            .find(|peer| peer.enc_kid().ok().as_deref() == Some(phone_key.holder_kid.as_str()))
            .map(|peer| {
                if crate::actions::hwkey::is_approval_page(peer) {
                    // The approval page holds no vault key (passlane#149).
                    format!(
                        "was held by the approval page '{}', which no longer holds keys \
                         (recover with 'passlane --vault {vault} hwkey remove --secret', then \
                         enroll again with 'passlane --vault {vault} hwkey add --phone')",
                        peer.label
                    )
                } else {
                    format!("held by '{}'", peer.label)
                }
            })
            .unwrap_or_else(|| {
                format!(
                    "held by a phone that is not paired with this computer (key id {}; if Phone Key in \
                     its app still lists this vault's key, pair the phone again with 'passlane approvals pair'; if the phone is \
                     lost, erased or replaced, recover with 'passlane --vault {vault} hwkey remove --secret', then \
                     enroll again with 'passlane --vault {vault} hwkey add --phone')",
                    phone_key.holder_kid
                )
            }),
        Err(e) => format!(
            "held by the phone with key id {} ({e})",
            phone_key.holder_kid
        ),
    };
    format!(
        "{who}, since {}",
        chrono::DateTime::from_timestamp(phone_key.enrolled_at as i64, 0)
            .map(|t| t.format("%Y-%m-%d").to_string())
            .unwrap_or_else(|| phone_key.enrolled_at.to_string())
    )
}

/// The QR goes to stderr: it is for the human at the terminal, while the
/// link on stdout may be captured and relayed by an agent.
fn print_qr(data: &str) {
    // Not with --no-qr, not into a stderr that is not a terminal, and
    // not wider than the terminal (passlane#116).
    approvals::display::print_qr_beside_its_link(data);
}

impl Action for ApprovalsAction {
    fn run(&self) -> Result<String, Error> {
        match &self.subcommand {
            Subcommand::Enroll { page } => Self::run_enroll(page.clone()),
            Subcommand::Pair { page, label } => Self::run_pair(page.as_deref(), label.as_deref()),
            Subcommand::List => Self::run_list(),
            Subcommand::Pending => Self::run_pending(),
            Subcommand::Link { rid } => Self::run_link(rid),
            Subcommand::Rename { old, new } => Self::run_rename(old, new),
            Subcommand::Remove { label } => Self::run_remove(label),
        }
    }
}

#[cfg(test)]
mod list_tests {
    use super::*;

    fn pin(label: &str, webauthn: Option<WebauthnPin>) -> PeerPin {
        PeerPin {
            label: label.to_string(),
            enc_pub: String::new(),
            sig_pub: String::new(),
            // 2026-12-07 08:17:00 UTC
            paired_at: 1_796_631_420,
            webauthn,
        }
    }

    /// The paired app has no passkey: its line ends at the date, with
    /// no separator left dangling ("…UTC,)", found on a real list).
    #[test]
    fn the_list_ends_with_this_computer_s_name_and_key_id() {
        let text = list_text(&[pin("iPhone", None)], "ada on mbp", Some("0a1b2c3d"));
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{text}");
        assert_eq!(lines[0], "Paired phones:");
        assert!(lines[1].starts_with("  iPhone (paired "), "{text}");
        assert_eq!(lines[2], "This computer: ada on mbp (key id 0a1b2c3d)");
    }

    #[test]
    fn a_computer_without_an_identity_has_no_line_of_its_own() {
        let text = list_text(&[], "ada on mbp", None);
        assert!(text.starts_with("No phone is paired."), "{text}");
        assert!(!text.contains("This computer"), "{text}");
        // With an identity and nothing paired, the key id is still shown.
        let text = list_text(&[], "ada on mbp", Some("0a1b2c3d"));
        assert!(text.starts_with("No phone is paired."), "{text}");
        assert!(
            text.ends_with("\nThis computer: ada on mbp (key id 0a1b2c3d)"),
            "{text}"
        );
    }

    /// The page is no phone, so it is not listed as one.
    #[test]
    fn the_approval_page_has_a_heading_of_its_own() {
        let webauthn = || {
            Some(WebauthnPin {
                rp_id: "a.example".to_string(),
                origin: "https://a.example".to_string(),
            })
        };
        let text = list_text(&[pin("page", webauthn()), pin("iPhone", None)], "ada", None);
        assert_eq!(
            text,
            "Paired phones:\n  iPhone (paired 2026-12-07 08:17 UTC)\n\
             Approval page:\n  page (enrolled 2026-12-07 08:17 UTC, passkey on a.example)"
        );
        let text = list_text(&[pin("page", webauthn())], "ada", None);
        assert!(text.starts_with("Approval page:\n"), "{text}");
        let text = list_text(&[pin("a", webauthn()), pin("b", webauthn())], "ada", None);
        assert!(text.starts_with("Approval pages:\n"), "{text}");
    }

    #[test]
    fn a_removal_says_what_was_removed() {
        let phone = pin("iPhone", None);
        assert_eq!(
            removed_text("iPhone", Some(&phone)).unwrap(),
            "Phone 'iPhone' is no longer paired."
        );
        let page = pin(
            "page",
            Some(WebauthnPin {
                rp_id: "a.example".to_string(),
                origin: "https://a.example".to_string(),
            }),
        );
        assert_eq!(
            removed_text("page", Some(&page)).unwrap(),
            "Approval page 'page' removed."
        );
        assert_eq!(
            removed_text("x", None).unwrap_err(),
            "No paired phone or approval page is named 'x' (see 'passlane approvals list')."
        );
    }

    #[test]
    fn a_phone_s_line_ends_at_the_date() {
        assert_eq!(
            peer_line(&pin("iPhone", None)),
            "  iPhone (paired 2026-12-07 08:17 UTC)"
        );
    }

    #[test]
    fn the_approval_page_s_line_names_where_its_passkey_lives() {
        let page = pin(
            "approve.northernpeaks.dev",
            Some(WebauthnPin {
                rp_id: "approve.northernpeaks.dev".to_string(),
                origin: "https://approve.northernpeaks.dev".to_string(),
            }),
        );
        assert_eq!(
            peer_line(&page),
            "  approve.northernpeaks.dev (enrolled 2026-12-07 08:17 UTC, passkey on approve.northernpeaks.dev)"
        );
    }
}

#[cfg(test)]
mod link_tests {
    use super::*;

    /// The message is one sentence with single spaces: a missing line
    /// continuation once left the literal's indentation in it (issue #127).
    #[test]
    fn a_request_that_is_no_longer_pending_is_refused_in_one_clean_sentence() {
        assert_eq!(
            nothing_left_to_approve("0123456789abcdef", &RequestState::Denied),
            "request 01234567 is denied — there is nothing left to approve; re-run the command \
             that asked to emit a fresh request"
        );
    }

    #[test]
    fn no_state_leaves_a_run_of_spaces_in_the_message() {
        for state in [
            RequestState::Pending,
            RequestState::Consumed,
            RequestState::Denied,
        ] {
            let message = nothing_left_to_approve("abc", &state);
            assert!(!message.contains("  "), "{message:?}");
            assert!(message.starts_with("request abc is "), "{message:?}");
        }
    }
}

#[cfg(test)]
mod pending_tests {
    use super::*;

    fn record(kind: RequestKind) -> PendingRequest {
        PendingRequest {
            rid: "0123456789abcdef".into(),
            vault: "work".into(),
            entry_id: "uuid".into(),
            entry: "example.com".into(),
            field: "password".into(),
            created: 1000,
            exp: 1300,
            requested_timed: None,
            kind,
            challenge: None,
            link: None,
            holder_kid: None,
            response_key: None,
            state: RequestState::Pending,
        }
    }

    /// `approvals pending` names a phone-held key's requests with the
    /// words the approval block uses for them (passlane#120): open, save,
    /// create the key for.
    #[test]
    fn pending_requests_are_named_as_the_approval_block_names_them() {
        assert_eq!(
            describe_request(&record(RequestKind::Unlock)),
            "open vault 'work' with its phone-held key"
        );
        assert_eq!(
            describe_request(&record(RequestKind::Save)),
            "save vault 'work' with its phone-held key"
        );
        assert_eq!(
            describe_request(&record(RequestKind::EnrollKey)),
            "create the key for vault 'work' (a phone-held key)"
        );
        assert_eq!(
            describe_request(&record(RequestKind::Reveal)),
            "reveal 'password' of 'example.com' (vault work)"
        );
    }

    /// The line about a holder that is no longer paired gives its
    /// recovery commands for the vault it is about, which need not be the
    /// active vault (passlane#153).
    #[test]
    fn a_holder_that_is_not_paired_gets_commands_for_its_own_vault() {
        let phone_key = crate::vault_registry::PhoneKeyConfig {
            holder_kid: "0123456789abcdef".into(),
            vault_uid: None,
            enrolled_at: 1_765_238_400,
        };
        assert_eq!(
            describe_holder("work", &phone_key, Ok(Vec::new())),
            "held by a phone that is not paired with this computer (key id 0123456789abcdef; if Phone \
             Key in its app still lists this vault's \
             key, pair the phone again with 'passlane approvals pair'; if the phone is lost, \
             erased or replaced, recover with 'passlane --vault work hwkey remove --secret', then enroll again with \
             'passlane --vault work hwkey add --phone'), since 2025-12-09"
        );
    }
}
