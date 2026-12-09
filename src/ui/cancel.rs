//! What a prompt does when no answer comes: Ctrl+C, Esc, or a prompt that
//! cannot be shown (issue #123).
//!
//! The prompt functions in `ui::input` return plain values, and dozens of
//! call sites ask one question after another. A prompt that gets no answer
//! therefore ends the *command*, not just the question: it unwinds with a
//! [`Stop`] as the payload, and the two places that run commands — `main`
//! and the REPL's dispatch — [`catch`] it. `main` prints the message and
//! exits with the stop's code; the REPL prints the message and shows its
//! own prompt again.
//!
//! The unwind is started with `resume_unwind`, which does not call the
//! panic hook: nothing but the message is printed. Values dropped on the
//! way out are dropped as on any return, so a master password already
//! typed is zeroized where its type does that.
//!
//! A prompt ends this way through [`OrCancel::or_cancel`], in place of
//! `unwrap()`, or through [`stop`] directly.

use inquire::InquireError;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};

/// The line printed when a prompt is cancelled, by either key.
pub const CANCELLED_MESSAGE: &str = "Cancelled.";

/// Why a prompt ended without an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// Ctrl+C.
    Interrupted,
    /// Esc.
    Escaped,
    /// The prompt could not be shown or read: no terminal, an I/O error.
    Failed(String),
    /// A stop inside [`noting`]: the stop, and what the command had
    /// already done by then.
    Noted(Box<Stop>, String),
}

impl Stop {
    /// The one line for stderr.
    pub fn message(&self) -> String {
        match self {
            Stop::Interrupted | Stop::Escaped => CANCELLED_MESSAGE.to_string(),
            Stop::Failed(reason) => format!("The prompt could not be shown: {reason}"),
            Stop::Noted(stop, note) => format!("{}\n{note}", stop.message()),
        }
    }

    /// The exit code of a command ended by this stop: 130 for Ctrl+C —
    /// what a shell reports for a command ended by SIGINT, which is what
    /// Ctrl+C is outside a prompt — and 1, the code of every other failed
    /// command, for Esc and for a prompt that could not be shown.
    pub fn exit_code(&self) -> i32 {
        match self {
            Stop::Interrupted => 130,
            Stop::Escaped | Stop::Failed(_) => 1,
            Stop::Noted(stop, _) => stop.exit_code(),
        }
    }
}

impl From<InquireError> for Stop {
    fn from(error: InquireError) -> Self {
        match error {
            InquireError::OperationInterrupted => Stop::Interrupted,
            InquireError::OperationCanceled => Stop::Escaped,
            other => Stop::Failed(other.to_string()),
        }
    }
}

/// End the running command: unwind to the nearest [`catch`].
pub fn stop(stop: Stop) -> ! {
    resume_unwind(Box::new(stop))
}

/// The answer of a prompt, or the end of the command when there is none.
pub trait OrCancel<T> {
    fn or_cancel(self) -> T;
}

impl<T> OrCancel<T> for Result<T, InquireError> {
    fn or_cancel(self) -> T {
        match self {
            Ok(answer) => answer,
            Err(error) => stop(error.into()),
        }
    }
}

/// Run a command, and return the [`Stop`] of a prompt that ended it. A
/// real panic is not caught: it continues as the panic it is.
pub fn catch<T>(command: impl FnOnce() -> T) -> Result<T, Stop> {
    match catch_unwind(AssertUnwindSafe(command)) {
        Ok(value) => Ok(value),
        Err(payload) => match payload.downcast::<Stop>() {
            Ok(stop) => Err(*stop),
            Err(payload) => resume_unwind(payload),
        },
    }
}

/// Run the closing prompts of a command that has already done its work:
/// a stop among them carries `note` — what was done — under its message,
/// so that "Cancelled." is not read as "nothing happened".
pub fn noting<T>(note: &str, prompts: impl FnOnce() -> T) -> T {
    match catch(prompts) {
        Ok(value) => value,
        Err(inner) => stop(Stop::Noted(Box::new(inner), note.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_passes_through() {
        let answer: Result<&str, InquireError> = Ok("work");
        assert_eq!(catch(|| answer.or_cancel()), Ok("work"));
    }

    #[test]
    fn ctrl_c_ends_the_command_as_an_interrupt() {
        let prompt: Result<String, InquireError> = Err(InquireError::OperationInterrupted);
        let stop = catch(|| prompt.or_cancel()).unwrap_err();
        assert_eq!(stop, Stop::Interrupted);
        assert_eq!(stop.message(), "Cancelled.");
        assert_eq!(stop.exit_code(), 130);
    }

    #[test]
    fn esc_ends_the_command_as_a_failure() {
        let prompt: Result<bool, InquireError> = Err(InquireError::OperationCanceled);
        let stop = catch(|| prompt.or_cancel()).unwrap_err();
        assert_eq!(stop, Stop::Escaped);
        assert_eq!(stop.message(), "Cancelled.");
        assert_eq!(stop.exit_code(), 1);
    }

    #[test]
    fn a_prompt_without_a_terminal_ends_the_command_with_the_reason() {
        let prompt: Result<String, InquireError> = Err(InquireError::NotTTY);
        let stop = catch(|| prompt.or_cancel()).unwrap_err();
        assert_eq!(stop.exit_code(), 1);
        assert_eq!(
            stop.message(),
            format!("The prompt could not be shown: {}", InquireError::NotTTY)
        );
    }

    #[test]
    fn nothing_after_the_cancelled_prompt_runs() {
        let mut saved = false;
        let stop = catch(|| {
            let prompt: Result<String, InquireError> = Err(InquireError::OperationCanceled);
            let _answer = prompt.or_cancel();
            saved = true;
        });
        assert_eq!(stop, Err(Stop::Escaped));
        assert!(!saved, "the step after the prompt must not run");
    }

    #[test]
    fn what_the_command_held_is_dropped_on_the_way_out() {
        struct Held<'a>(&'a mut bool);
        impl Drop for Held<'_> {
            fn drop(&mut self) {
                *self.0 = true;
            }
        }
        let mut dropped = false;
        let stop = catch(|| {
            let _held = Held(&mut dropped);
            stop(Stop::Interrupted)
        });
        assert_eq!(stop, Err(Stop::Interrupted));
        assert!(dropped);
    }

    #[test]
    fn a_cancel_after_the_work_is_done_says_what_was_done() {
        let stopped =
            catch(|| noting("Vault 'work' is already added.", || stop(Stop::Interrupted)))
                .map(|_: ()| ())
                .unwrap_err();
        assert_eq!(
            stopped.message(),
            "Cancelled.\nVault 'work' is already added."
        );
        assert_eq!(stopped.exit_code(), 130);
        assert_eq!(noting("unused", || 7), 7);
    }

    #[test]
    fn a_real_panic_is_not_taken_for_a_cancel() {
        let outcome = std::panic::catch_unwind(|| catch(|| panic!("a bug")));
        let payload = outcome.expect_err("the panic must continue");
        assert_eq!(payload.downcast_ref::<&str>(), Some(&"a bug"));
    }
}
