//! `passlane approve --response <blob>` (passlane#51): verify the
//! approver's answer with the protocol crate and release (or refuse) the
//! pending request it answers.
//!
//! A reveal's answer is a grant the ask flow consumes on re-run. The
//! answer to an unlock or save request is different in kind: it is the
//! bytes that open a vault (passlane#53). They are handed to the session
//! agent — memory only — for the command that is waiting or will be
//! re-run, and to nothing else: with no agent running the command refuses
//! before anything is recorded, so the same response can be presented
//! again once one is.

use clap::ArgMatches;

use passlane_approval::message::Scope;

use passlane_core::vault::entities::{AgentPolicy, Error};

use crate::actions::Action;
use crate::agent::{ApprovalLog, Decision};
use crate::approvals::pending::RequestKind;
use crate::approvals::{ApproveOutcome, Disposition, ResponseHandoff};

pub struct ApproveAction {
    /// What `--response` was given: `-` for standard input (also what
    /// the flag without a value means), `@<file>` for a file that is
    /// removed once read, or the response itself (deprecated). `None`
    /// when the flag was not given.
    response: Option<String>,
}

/// The longest response read from standard input or a file. A response
/// is under two thousand characters; this only stops a wrong pipe.
const MAX_RESPONSE_BYTES: u64 = 64 * 1024;

/// What the response is read with, injected for the tests.
struct Sources<'a> {
    /// Whether standard input is a terminal.
    at_a_terminal: bool,
    /// The prompt that does not echo; `None` when nothing was pasted.
    paste: &'a dyn Fn() -> Option<String>,
    /// Everything on standard input.
    stdin: &'a dyn Fn() -> std::io::Result<String>,
    /// A notice for the user (stderr).
    notice: &'a dyn Fn(&str),
}

impl ApproveAction {
    pub fn new(matches: &ArgMatches) -> Self {
        Self {
            response: matches.get_one::<String>("response").cloned(),
        }
    }

    /// The response itself. At a terminal it is pasted at a prompt that
    /// does not echo it; without one it is read from standard input —
    /// both with `--response -`, with a bare `--response`, and with no
    /// flag at all. `--response @file` reads a file and removes it. A
    /// response several hundred characters long then never is a
    /// command-line argument (passlane#100).
    fn response_blob(&self) -> Result<String, Error> {
        self.response_blob_with(&Sources {
            at_a_terminal: crate::actions::at_a_terminal(),
            paste: &|| {
                crate::ui::paste::read_pasted_line(
                    "Paste the approval response (leave empty to cancel)",
                )
            },
            stdin: &|| {
                use std::io::Read;
                let mut text = String::new();
                std::io::stdin()
                    .take(MAX_RESPONSE_BYTES)
                    .read_to_string(&mut text)?;
                Ok(text)
            },
            notice: &|text| eprintln!("{text}"),
        })
    }

    fn response_blob_with(&self, sources: &Sources<'_>) -> Result<String, Error> {
        let given = self.response.as_deref().map(str::trim);
        match given {
            None | Some("-") | Some("") => {
                if sources.at_a_terminal {
                    return (sources.paste)().ok_or_else(|| {
                        Error::new("cancelled: no response was given, nothing changed")
                    });
                }
                let text = (sources.stdin)().map_err(|e| {
                    Error::new(&format!(
                        "could not read the response from standard input: {e}"
                    ))
                })?;
                // The response is one line; surrounding blank lines and
                // a trailing newline are a pipe's, not the response's.
                match text.lines().map(str::trim).find(|line| !line.is_empty()) {
                    Some(line) => Ok(line.to_string()),
                    None => Err(Error::new(
                        "no response given: standard input was empty. Pipe the response in \
                         ('passlane approve --response -'), name a file that holds it \
                         ('--response @file', removed once read), or run 'passlane approve' \
                         at a terminal and paste it at the prompt",
                    )),
                }
            }
            Some(named) if named.starts_with('@') => {
                let path = &named[1..];
                let text = read_response_file(path)?;
                // The file held a one-time response: it is not left
                // behind. A file that cannot be removed does not stop
                // the approval.
                if let Err(e) = std::fs::remove_file(path) {
                    (sources.notice)(&format!(
                        "Warning: the response file '{path}' was read but could not be \
                         removed: {e}"
                    ));
                }
                Ok(text.trim().to_string())
            }
            Some(blob) => {
                (sources.notice)(
                    "Note: giving the response as a command-line argument is deprecated and \
                     will be removed: an argument stays in the shell's history and shows in \
                     the process list. Pipe it in instead ('passlane approve --response -'), \
                     or use '--response @file'.",
                );
                Ok(blob.to_string())
            }
        }
    }
}

fn read_response_file(path: &str) -> Result<String, Error> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(MAX_RESPONSE_BYTES).read_to_string(&mut text))
        .map_err(|e| Error::new(&format!("could not read the response file '{path}': {e}")))?;
    Ok(text)
}

/// What the verification hands a challenge response over to: the session
/// agent. Failing here leaves the response unrecorded and presentable
/// again.
fn keep_in_session_agent(handoff: &ResponseHandoff<'_>) -> Result<(), String> {
    // The agent that takes the answer must be able to hold it as long as
    // the approver granted it: an agent started here (passlane#77) gets
    // a cap accommodating that scope.
    let needed = match handoff.scope {
        Scope::Once => 0,
        Scope::Timed { seconds } => seconds as u64,
    };
    hand_over(
        handoff,
        &move || {
            crate::session_agent::connect_or_start(needed)
                .map(|_| ())
                .map_err(|e| e.message)
        },
        // The agent takes the answer and erases the request's response
        // key as one step, and only while it still holds that key: a
        // lock or a revocation in between leaves nothing to redeem.
        &|vault, challenge, answer, scope| {
            crate::session_agent::redeem_challenge_response(
                handoff.rid,
                vault,
                challenge,
                answer,
                scope,
            )
        },
    )
}

/// An agent that can take an answer: (vault, challenge, answer-hex, scope).
type Hold<'a> = dyn Fn(&str, &str, &str, Scope) -> Result<(), Error> + 'a;

/// Makes an agent reachable (starting one when allowed); `Err` explains
/// why none could serve, and nothing has been handed over.
type Connect = dyn Fn() -> Result<(), String>;

/// [`keep_in_session_agent`] with the agent injected: `connect` ensures
/// an agent is reachable (or says why not), `hold` hands the answer over.
fn hand_over(
    handoff: &ResponseHandoff<'_>,
    connect: &Connect,
    hold: &Hold<'_>,
) -> Result<(), String> {
    // A removal's answer belongs to the command that asked for it, at
    // whose prompt it is pasted: it is never held for another.
    if handoff.kind == RequestKind::RemoveKey {
        return Err(format!(
            "this response (request {}…) approves removing the key from vault '{}': paste it \
             at the prompt of the 'passlane hwkey remove' that asked for it. Nothing was kept",
            rid_short(handoff.rid),
            handoff.vault
        ));
    }
    if let Err(why) = connect() {
        return Err(format!(
            "this response (request {}…) carries the answer that {} but there is nowhere to \
             keep it: {why} Start 'passlane-agent' (see docs/features/session-agent.md) and \
             present the response again, or re-run the command in an interactive terminal \
             and paste the response at its prompt",
            rid_short(handoff.rid),
            match handoff.kind {
                RequestKind::Save => format!("saves vault '{}'", handoff.vault),
                _ => format!("opens vault '{}'", handoff.vault),
            }
        ));
    }
    let scope = match handoff.scope {
        Scope::Once => Scope::Once,
        Scope::Timed { seconds } => Scope::Timed { seconds },
    };
    let answer = passlane_approval::encoding::hex_encode(handoff.response);
    hold(
        handoff.vault,
        handoff.challenge.unwrap_or_default(),
        &answer,
        scope,
    )
    .map_err(|e| e.message)
}

/// The first characters of a request id, for messages.
fn rid_short(rid: &str) -> &str {
    &rid[..rid.len().min(8)]
}

/// The message of a verification that failed. The agent takes the answer
/// before the approval is written down, so that a handoff that fails
/// leaves the response presentable again; when writing it down is what
/// failed, the answer is with the agent and usable, and the message has
/// to say so — the response itself cannot be presented a second time.
fn after_the_handoff(error: &str, handed_over: bool) -> String {
    if !handed_over {
        return error.to_string();
    }
    format!(
        "{error}. The approval itself reached the session agent before this failed, and its \
         answer is held there: re-run the command that asked (one that is waiting continues \
         by itself). The request stays listed as pending until it runs out of time; this \
         response cannot be presented again."
    )
}

impl Action for ApproveAction {
    fn run(&self) -> Result<String, Error> {
        let blob = self.response_blob()?;
        // Whether the agent took the answer (and erased the request's
        // response key) before verification ended.
        let handed_over = std::cell::Cell::new(false);
        let verified = crate::approvals::verify_response(
            &crate::approvals::state_dir(),
            &blob,
            Disposition::Grant,
            // A reveal's key is in its pending record; every other
            // request's is in the session agent's memory, if anywhere.
            &crate::session_agent::AgentResponseKeys,
            &|handoff| {
                keep_in_session_agent(handoff)?;
                handed_over.set(true);
                Ok(())
            },
        )
        .map_err(|e| Error::new(&after_the_handoff(&e, handed_over.get())))?;
        let log = ApprovalLog::default_path();

        let is_reveal = verified.kind == RequestKind::Reveal;

        match verified.outcome {
            ApproveOutcome::Allowed {
                rid,
                vault,
                entry,
                field,
                once,
                until,
                ..
            } => {
                if is_reveal {
                    log.log_decision(&rid, &vault, &entry, &field, AgentPolicy::Ask, true);
                    let reuse = if once {
                        "The grant is single-use.".to_string()
                    } else {
                        format!(
                            "The grant is reusable until {}.",
                            chrono::DateTime::from_timestamp(i64::try_from(until).unwrap_or(0), 0)
                                .map(|t| t.to_rfc3339())
                                .unwrap_or_else(|| until.to_string())
                        )
                    };
                    return Ok(format!(
                        "Approved: revealing the {field} of '{entry}' in vault '{vault}' \
                         (request {}…). {reuse} Re-run the command that asked for it to proceed.",
                        rid_short(&rid)
                    ));
                }
                log.log_challenge_decision(&rid, &vault, verified.kind.label(), Decision::Approved);
                Ok(approved_message(verified.kind, &vault, &rid))
            }
            ApproveOutcome::Denied {
                rid,
                vault,
                entry,
                field,
                reason,
            } => {
                if is_reveal {
                    log.log_decision(&rid, &vault, &entry, &field, AgentPolicy::Ask, false);
                    let why = reason.map(|r| format!(" Reason: {r}.")).unwrap_or_default();
                    return Err(Error::new(&format!(
                        "The approver denied revealing the {field} of '{entry}' in vault \
                         '{vault}' (request {}…). The entry stays withheld.{why}",
                        rid_short(&rid)
                    )));
                }
                log.log_challenge_decision(&rid, &vault, verified.kind.label(), Decision::Denied);
                let why = reason.map(|r| format!(" Reason: {r}.")).unwrap_or_default();
                Err(Error::new(&denied_message(
                    verified.kind,
                    &vault,
                    &rid,
                    &why,
                )))
            }
        }
    }
}

/// What `passlane approve` says after an approval for a phone-held key:
/// what was approved, in the words of the approval block (passlane#120),
/// where the answer is, and what happens next.
fn approved_message(kind: RequestKind, vault: &str, rid: &str) -> String {
    let next = match kind {
        // The command that is saving is still running, waiting.
        RequestKind::Save => "The command that is saving continues now.",
        // The command that creates the key is running and waiting too
        // (passlane#89: its single approval is minted inside the re-key
        // write, so it cannot exit and be re-run — the deposit continues
        // it).
        RequestKind::EnrollKey => "The command that is creating the key continues now.",
        // Commands that could not wait have exited: re-run them.
        _ => "Re-run the command to proceed; the answer is used once.",
    };
    format!(
        "Approved: {} (request {}…). The answer is held in memory by the session agent — \
         nowhere else. {next}",
        crate::phone_key::action_name(kind, vault),
        rid_short(rid)
    )
}

/// The error of `passlane approve` for a refusal of a phone-held key's
/// request. `why` is the approver's reason as a sentence, or empty.
fn denied_message(kind: RequestKind, vault: &str, rid: &str, why: &str) -> String {
    format!(
        "Denied: {} (request {}…). Nothing was opened or saved.{why}",
        crate::phone_key::action_name(kind, vault),
        rid_short(rid)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_paste() -> Option<String> {
        panic!("no prompt may be shown here")
    }

    /// The three approvals of a phone-held key are named as the approval
    /// block names them (passlane#120), and only an open is re-run.
    #[test]
    fn a_failure_after_the_handoff_says_where_the_answer_is() {
        assert_eq!(
            after_the_handoff("no such request", false),
            "no such request"
        );
        let message = after_the_handoff("could not persist the replay store: disk full", true);
        assert!(message.starts_with("could not persist the replay store: disk full. "));
        assert!(message.contains("its answer is held there"), "{message}");
        assert!(message.contains("cannot be presented again"), "{message}");
    }

    #[test]
    fn an_approval_is_reported_in_the_words_of_the_approval_block() {
        let rid = "0123456789abcdef";
        assert_eq!(
            approved_message(RequestKind::Unlock, "work", rid),
            "Approved: open vault 'work' (request 01234567…). The answer is held in memory by \
             the session agent — nowhere else. Re-run the command to proceed; the answer is \
             used once."
        );
        assert_eq!(
            approved_message(RequestKind::Save, "work", rid),
            "Approved: save vault 'work' (request 01234567…). The answer is held in memory by \
             the session agent — nowhere else. The command that is saving continues now."
        );
        assert_eq!(
            approved_message(RequestKind::EnrollKey, "work", rid),
            "Approved: create the key for vault 'work' (request 01234567…). The answer is held \
             in memory by the session agent — nowhere else. The command that is creating the \
             key continues now."
        );
        assert_eq!(
            denied_message(RequestKind::Save, "work", rid, " Reason: no."),
            "Denied: save vault 'work' (request 01234567…). Nothing was opened or saved. \
             Reason: no."
        );
        assert_eq!(
            denied_message(RequestKind::EnrollKey, "work", rid, ""),
            "Denied: create the key for vault 'work' (request 01234567…). Nothing was opened \
             or saved."
        );
    }

    /// Sources that record the notices and serve `stdin` and `paste`.
    fn blob_with(
        action: &ApproveAction,
        at_a_terminal: bool,
        paste: Option<&str>,
        stdin: &str,
    ) -> (Result<String, Error>, Vec<String>) {
        let notices = std::cell::RefCell::new(Vec::new());
        let result = action.response_blob_with(&Sources {
            at_a_terminal,
            paste: &|| paste.map(str::to_string),
            stdin: &|| Ok(stdin.to_string()),
            notice: &|text| notices.borrow_mut().push(text.to_string()),
        });
        (result, notices.into_inner())
    }

    fn given(response: Option<&str>) -> ApproveAction {
        ApproveAction {
            response: response.map(str::to_string),
        }
    }

    #[test]
    fn a_response_given_as_an_argument_still_works_with_a_deprecation_notice() {
        for at_a_terminal in [true, false] {
            let (blob, notices) = blob_with(&given(Some(" blob ")), at_a_terminal, None, "");
            assert_eq!(blob.unwrap(), "blob");
            assert_eq!(notices.len(), 1);
            assert!(notices[0].contains("deprecated"), "{}", notices[0]);
            assert!(notices[0].contains("--response -"), "{}", notices[0]);
        }
    }

    #[test]
    fn a_response_file_is_read_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("response.txt");
        std::fs::write(&path, "from-file\n").unwrap();
        let action = given(Some(&format!("@{}", path.display())));
        let (blob, notices) = blob_with(&action, false, None, "");
        assert_eq!(blob.unwrap(), "from-file");
        assert!(notices.is_empty(), "{notices:?}");
        assert!(!path.exists(), "the file is removed once read");

        // A file that is not there is an error that names it.
        let (missing, _) = blob_with(&action, false, None, "");
        let message = missing.unwrap_err().message;
        assert!(
            message.contains("could not read the response file"),
            "{message}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_response_file_that_cannot_be_removed_is_a_warning_not_a_failure() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("response.txt");
        std::fs::write(&path, "from-file").unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let (blob, notices) = blob_with(
            &given(Some(&format!("@{}", path.display()))),
            false,
            None,
            "",
        );
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(blob.unwrap(), "from-file");
        assert_eq!(notices.len(), 1);
        assert!(
            notices[0].contains("could not be removed"),
            "{}",
            notices[0]
        );
    }

    #[test]
    fn without_a_terminal_the_response_is_read_from_standard_input() {
        // A dash, a bare flag (clap gives it the dash) and no flag at
        // all read the same way.
        for response in [Some("-"), Some(""), None] {
            let (blob, notices) = blob_with(&given(response), false, None, "\n  piped-blob  \n\n");
            assert_eq!(blob.unwrap(), "piped-blob");
            assert!(notices.is_empty(), "{notices:?}");
        }
    }

    #[test]
    fn at_a_terminal_the_response_is_pasted_at_the_prompt() {
        for response in [Some("-"), None] {
            let (blob, _) = blob_with(&given(response), true, Some("pasted"), "not-read");
            assert_eq!(blob.unwrap(), "pasted");
            let (cancelled, _) = blob_with(&given(response), true, None, "not-read");
            let message = cancelled.unwrap_err().message;
            assert!(message.contains("cancelled"), "{message}");
        }
    }

    #[test]
    fn an_empty_standard_input_says_how_to_give_a_response() {
        let (err, _) = blob_with(&given(None), false, None, " \n");
        let message = err.unwrap_err().message;
        for expected in [
            "standard input was empty",
            "--response -",
            "@file",
            "at a terminal",
        ] {
            assert!(message.contains(expected), "{message}");
        }
    }

    fn handoff(kind: RequestKind) -> ResponseHandoff<'static> {
        let challenge = Box::leak("ab".repeat(32).into_boxed_str());
        let rid = Box::leak("a".repeat(32).into_boxed_str());
        ResponseHandoff {
            rid,
            vault: "work",
            kind,
            challenge: Some(challenge),
            response: &[7u8; 20],
            scope: Scope::Once,
        }
    }

    /// Without an agent the answer has nowhere to go: refused with a way
    /// forward, the reason carried through, and nothing handed over.
    #[test]
    fn without_an_agent_the_handoff_refuses_with_a_way_forward() {
        let not_running = "the session agent is not running (no listener on \
                           /run/user/501/passlane-agent.sock)";
        for kind in [RequestKind::Unlock, RequestKind::Save] {
            let err = hand_over(
                &handoff(kind),
                &move || Err(not_running.to_string()),
                &|_, _, _, _| panic!("nothing may be handed over without an agent"),
            )
            .unwrap_err();
            assert!(err.contains("nowhere to keep it"), "{err}");
            assert!(err.contains(not_running), "{err}");
            assert!(err.contains("'passlane-agent'"), "{err}");
            assert!(err.contains("present the response again"), "{err}");
            assert!(err.contains("interactive terminal"), "{err}");
        }
        let err = hand_over(
            &handoff(RequestKind::Unlock),
            &move || Err(not_running.to_string()),
            &|_, _, _, _| panic!(),
        )
        .unwrap_err();
        assert!(err.contains("opens vault 'work'"), "{err}");
        let err = hand_over(
            &handoff(RequestKind::Save),
            &move || Err(not_running.to_string()),
            &|_, _, _, _| panic!(),
        )
        .unwrap_err();
        assert!(err.contains("saves vault 'work'"), "{err}");
    }

    /// An agent that cannot be reached for a configured-socket reason
    /// (or any other) surfaces its own explanation, not a generic
    /// "not running" — the depositor must see what is actually wrong.
    #[test]
    fn an_unusable_agent_surfaces_its_own_reason() {
        let err = hand_over(
            &handoff(RequestKind::Unlock),
            &move || {
                Err("session agent error: no passlane-agent is listening on \
                     /tmp/dead.sock, the socket named by PASSLANE_AGENT_SOCK. Start it with \
                     'passlane-agent' (see docs/features/session-agent.md for autostart \
                     setup), or unset PASSLANE_AGENT_SOCK to use the keychain or the \
                     password prompt instead."
                    .to_string())
            },
            &|_, _, _, _| panic!("nothing may be handed over"),
        )
        .unwrap_err();
        assert!(err.contains("nowhere to keep it"), "{err}");
        assert!(err.contains("unset PASSLANE_AGENT_SOCK"), "{err}");
    }

    /// With an agent the answer goes there as lower-case hex, keyed by
    /// its challenge, with the scope the approver granted.
    #[test]
    fn with_an_agent_the_answer_is_held_in_memory() {
        for kind in [RequestKind::Unlock, RequestKind::Save] {
            hand_over(
                &handoff(kind),
                &|| Ok(()),
                &|vault, challenge, answer, scope| {
                    assert_eq!(vault, "work");
                    assert_eq!(challenge, "ab".repeat(32));
                    assert_eq!(answer, "07".repeat(20));
                    assert_eq!(scope, Scope::Once);
                    Ok(())
                },
            )
            .unwrap();
        }
    }

    #[test]
    fn an_enrollment_answer_is_held_for_the_re_run() {
        // 'hwkey add --phone' without a terminal exits with its link and
        // is re-run once the owner has approved from elsewhere.
        hand_over(
            &handoff(RequestKind::EnrollKey),
            &|| Ok(()),
            &|vault, challenge, answer, scope| {
                assert_eq!(vault, "work");
                assert_eq!(challenge, "ab".repeat(32));
                assert_eq!(answer, "07".repeat(20));
                assert_eq!(scope, Scope::Once);
                Ok(())
            },
        )
        .unwrap();
    }

    /// A removal's answer is for the command that asked, at its own
    /// prompt: `passlane approve` keeps it nowhere.
    #[test]
    fn a_removal_s_answer_is_never_handed_to_the_agent() {
        let err = hand_over(
            &handoff(RequestKind::RemoveKey),
            &|| panic!("the agent is not even looked for"),
            &|_, _, _, _| panic!("a removal's answer is never held"),
        )
        .unwrap_err();
        assert!(err.contains("removing the key from vault 'work'"), "{err}");
        assert!(err.contains("'passlane hwkey remove'"), "{err}");
        assert!(err.contains("Nothing was kept"), "{err}");
    }

    #[test]
    fn an_agent_that_refuses_is_reported() {
        let err = hand_over(&handoff(RequestKind::Unlock), &|| Ok(()), &|_, _, _, _| {
            Err(Error::new("session agent error: socket closed"))
        })
        .unwrap_err();
        assert!(err.contains("socket closed"), "{err}");
    }
}
