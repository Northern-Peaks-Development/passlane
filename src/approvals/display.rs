//! When an approval's QR code and its link are shown (passlane#116).
//!
//! The phone is the default approval device, so a request is shown as a
//! QR code for the Passlane app. The `https://…/approve.html#…` link —
//! the way to the approval web page — is printed only when it is asked
//! for (`--link`), when the QR code cannot be shown, or when the vault's
//! key is held by the approval page. The clipboard is touched only where
//! the link was asked for.
//!
//! | Situation | QR code | Link | Clipboard |
//! |---|---|---|---|
//! | Terminal, key on a phone (the default) | yes | no | no |
//! | `--link` | yes | yes | yes |
//! | `--no-qr` | no | yes | no |
//! | `--link --no-qr` | no | yes | yes |
//! | The key is held by the approval page | yes | yes | yes |
//! | Terminal narrower than the QR code | no; one line says why | yes | no |
//! | stderr is not a terminal | no | yes | no |
//! | stdin is not a terminal | only if stderr is a terminal | on stdout | no |
//!
//! The decisions are pure functions ([`qr_for`], [`link_plan`]); the
//! options of the running command are a process global set once by
//! `main`, like the current vault.

use std::ffi::OsStr;
use std::io::IsTerminal;
use std::sync::OnceLock;

/// Turns `--link` on for every command of a shell.
pub const LINK_ENV: &str = "PASSLANE_APPROVAL_LINK";
/// Turns `--no-qr` on for every command of a shell.
pub const NO_QR_ENV: &str = "PASSLANE_NO_QR";

/// The two global options that put the approval link and its QR code on
/// or off the screen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DisplayOptions {
    /// `--link`: also print the approval link and copy it to the
    /// clipboard.
    pub link: bool,
    /// `--no-qr`: do not draw the QR code; the link is printed instead.
    pub no_qr: bool,
}

impl DisplayOptions {
    /// The options of one command: each is on when its flag was given or
    /// its environment variable says so. There are no negative flags; a
    /// variable is turned off for one command by setting it to `0` or to
    /// nothing.
    pub fn resolve(
        link_flag: bool,
        no_qr_flag: bool,
        env: impl Fn(&str) -> Option<std::ffi::OsString>,
    ) -> Self {
        Self {
            link: link_flag || env_on(env(LINK_ENV).as_deref()),
            no_qr: no_qr_flag || env_on(env(NO_QR_ENV).as_deref()),
        }
    }
}

/// Whether an environment variable's value turns its option on: `1`,
/// `true`, `yes` or `on`, in any case — the spellings
/// `PASSLANE_AGENT_AUTOSTART` reads. Anything else, an empty value and an
/// unset variable leave the option off.
fn env_on(value: Option<&OsStr>) -> bool {
    value.is_some_and(|value| {
        matches!(
            value.to_string_lossy().trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

static OPTIONS: OnceLock<DisplayOptions> = OnceLock::new();

/// Record the running command's options. Called once, by `main`, before
/// any action runs; a later call changes nothing.
pub fn install(options: DisplayOptions) {
    let _ = OPTIONS.set(options);
}

/// The running command's options; the defaults when none were installed.
pub fn options() -> DisplayOptions {
    OPTIONS.get().copied().unwrap_or_default()
}

/// The QR code of one link, or why it is not drawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Qr {
    /// The code, as terminal text, to print on stderr.
    Drawn(String),
    /// `--no-qr`.
    Off,
    /// stderr is not a terminal: nobody would see the code.
    Unseen,
    /// The terminal is narrower than the code, and a wrapped code cannot
    /// be scanned.
    TooNarrow { columns: usize, needed: usize },
    /// The link does not fit a QR code.
    Failed(String),
}

impl Qr {
    pub fn is_drawn(&self) -> bool {
        matches!(self, Qr::Drawn(_))
    }
}

/// Whether the QR code of `data` is drawn, given the options, whether
/// stderr is a terminal and how wide that terminal is. A terminal whose
/// width is unknown is taken to be wide enough.
pub fn qr_for(
    data: &str,
    options: DisplayOptions,
    stderr_is_terminal: bool,
    columns: Option<usize>,
) -> Qr {
    if options.no_qr {
        return Qr::Off;
    }
    if !stderr_is_terminal {
        return Qr::Unseen;
    }
    let qr = match super::render_qr(data) {
        Ok(qr) => qr,
        Err(e) => return Qr::Failed(e),
    };
    let needed = qr
        .lines()
        .map(|line| line.chars().count())
        .max()
        .unwrap_or(0);
    match columns {
        Some(columns) if columns < needed => Qr::TooNarrow { columns, needed },
        _ => Qr::Drawn(qr),
    }
}

/// [`qr_for`] for the running command: its options, its stderr.
pub fn qr_on_stderr(data: &str) -> Qr {
    qr_for(
        data,
        options(),
        std::io::stderr().is_terminal(),
        stderr_columns(),
    )
}

/// How many columns the terminal on stderr has, when it says.
#[cfg(unix)]
fn stderr_columns() -> Option<usize> {
    // SAFETY: TIOCGWINSZ writes one `winsize` through the pointer, which
    // is valid for the call; a zeroed `winsize` is a valid value.
    let size = unsafe {
        let mut size: libc::winsize = std::mem::zeroed();
        if libc::ioctl(libc::STDERR_FILENO, libc::TIOCGWINSZ, &mut size) != 0 {
            return None;
        }
        size
    };
    // A terminal that reports no size (0 columns) says nothing.
    (size.ws_col > 0).then_some(usize::from(size.ws_col))
}

#[cfg(not(unix))]
fn stderr_columns() -> Option<usize> {
    crossterm::terminal::size()
        .ok()
        .map(|(columns, _)| usize::from(columns))
        .filter(|columns| *columns > 0)
}

/// The one line that says why a terminal gets no QR code.
pub fn too_narrow_line(columns: usize, needed: usize) -> String {
    format!("The terminal is {columns} columns wide and the QR code needs {needed}.")
}

/// Whether the link is printed, and whether it goes to the clipboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkPlan {
    /// The link is printed where the person reads.
    pub shown: bool,
    /// The link is copied to the clipboard. Only ever with a link that is
    /// shown, and only where it was asked for: by `--link`, or by the
    /// vault's key being on the approval page, where the link is the way
    /// in. A link printed because the QR code could not be is not copied.
    pub copied: bool,
}

/// The link's place for a person at the terminal: `held_by_page` says
/// the approval happens on the approval page, `qr_drawn` whether the QR
/// code made it to the screen.
pub fn link_plan(options: DisplayOptions, held_by_page: bool, qr_drawn: bool) -> LinkPlan {
    let asked_for = options.link || held_by_page;
    LinkPlan {
        shown: asked_for || !qr_drawn,
        copied: asked_for,
    }
}

/// Draw the QR code of a link that is printed whatever happens (the
/// approval page's own enrollment, a reveal request): the code on stderr
/// when it can be seen and scanned, one line when the terminal is too
/// narrow for it, nothing with `--no-qr` or a stderr nobody reads.
pub fn print_qr_beside_its_link(data: &str) {
    match qr_on_stderr(data) {
        Qr::Drawn(qr) => eprintln!("{qr}"),
        Qr::TooNarrow { columns, needed } => {
            eprintln!("{} Use the link.", too_narrow_line(columns, needed))
        }
        Qr::Failed(e) => eprintln!("(no QR: {e})"),
        Qr::Off | Qr::Unseen => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;

    const LINK: &str = "https://page.test/approve.html#UExBUAED";

    fn options(link: bool, no_qr: bool) -> DisplayOptions {
        DisplayOptions { link, no_qr }
    }

    /// What one row of the table shows: (QR code, link, clipboard).
    fn row(
        options: DisplayOptions,
        held_by_page: bool,
        stderr_is_terminal: bool,
        columns: Option<usize>,
    ) -> (bool, bool, bool) {
        let qr = qr_for(LINK, options, stderr_is_terminal, columns);
        let plan = link_plan(options, held_by_page, qr.is_drawn());
        (qr.is_drawn(), plan.shown, plan.copied)
    }

    /// Every row of the design's "What is shown when" table for a person
    /// at the terminal.
    #[test]
    fn what_is_shown_when() {
        let wide = Some(200);
        let plain = options(false, false);
        // Terminal, key on a phone (the default).
        assert_eq!(row(plain, false, true, wide), (true, false, false));
        // --link
        assert_eq!(
            row(options(true, false), false, true, wide),
            (true, true, true)
        );
        // --no-qr
        assert_eq!(
            row(options(false, true), false, true, wide),
            (false, true, false)
        );
        // --link --no-qr
        assert_eq!(
            row(options(true, true), false, true, wide),
            (false, true, true)
        );
        // The vault's key is held by the approval page.
        assert_eq!(row(plain, true, true, wide), (true, true, true));
        // Terminal narrower than the QR code.
        assert_eq!(row(plain, false, true, Some(20)), (false, true, false));
        // stderr is not a terminal.
        assert_eq!(row(plain, false, false, wide), (false, true, false));
        assert_eq!(row(plain, false, false, None), (false, true, false));
    }

    /// The fallbacks print the link but leave the clipboard alone, unless
    /// the link was asked for as well.
    #[test]
    fn a_fallback_link_is_copied_only_when_the_link_was_asked_for() {
        assert_eq!(
            row(options(true, false), false, true, Some(20)),
            (false, true, true)
        );
        assert_eq!(
            row(options(true, false), false, false, None),
            (false, true, true)
        );
        // A page holder keeps its link and its copy without a QR code.
        assert_eq!(
            row(options(false, true), true, true, Some(200)),
            (false, true, true)
        );
    }

    #[test]
    fn the_qr_code_is_drawn_only_where_it_can_be_seen_and_scanned() {
        let plain = options(false, false);
        let Qr::Drawn(qr) = qr_for(LINK, plain, true, None) else {
            panic!("a terminal of unknown width gets the code");
        };
        let needed = qr.lines().map(|line| line.chars().count()).max().unwrap();
        assert!(needed > 20, "{needed}");
        // Exactly wide enough is wide enough; one column less is not.
        assert!(qr_for(LINK, plain, true, Some(needed)).is_drawn());
        assert_eq!(
            qr_for(LINK, plain, true, Some(needed - 1)),
            Qr::TooNarrow {
                columns: needed - 1,
                needed
            }
        );
        assert_eq!(qr_for(LINK, plain, false, Some(200)), Qr::Unseen);
        // --no-qr wins over everything, without rendering anything.
        assert_eq!(qr_for(LINK, options(false, true), true, Some(200)), Qr::Off);
        assert_eq!(qr_for(LINK, options(true, true), false, None), Qr::Off);
        // A link too long for any QR code.
        assert!(matches!(
            qr_for(&"x".repeat(10_000), plain, true, Some(200)),
            Qr::Failed(_)
        ));
    }

    #[test]
    fn the_narrow_line_names_both_widths() {
        assert_eq!(
            too_narrow_line(80, 105),
            "The terminal is 80 columns wide and the QR code needs 105."
        );
    }

    fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<OsString> {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| OsString::from(value))
        }
    }

    /// On with the flag or the variable; `1`, `true`, `yes` and `on` in
    /// any case turn a variable on, and nothing else does.
    #[test]
    fn options_come_from_the_flags_and_the_environment() {
        assert_eq!(
            DisplayOptions::resolve(false, false, env_of(&[])),
            options(false, false)
        );
        assert_eq!(
            DisplayOptions::resolve(true, false, env_of(&[])),
            options(true, false)
        );
        assert_eq!(
            DisplayOptions::resolve(false, true, env_of(&[])),
            options(false, true)
        );
        assert_eq!(
            DisplayOptions::resolve(false, false, env_of(&[(LINK_ENV, "1")])),
            options(true, false)
        );
        assert_eq!(
            DisplayOptions::resolve(false, false, env_of(&[(NO_QR_ENV, "1")])),
            options(false, true)
        );
        assert_eq!(
            DisplayOptions::resolve(
                false,
                false,
                env_of(&[(LINK_ENV, "yes"), (NO_QR_ENV, "ON")])
            ),
            options(true, true)
        );
        // A variable set to 0 does not turn off a flag that was given.
        assert_eq!(
            DisplayOptions::resolve(true, true, env_of(&[(LINK_ENV, "0"), (NO_QR_ENV, "0")])),
            options(true, true)
        );
    }

    #[test]
    fn a_variable_is_on_only_for_the_four_spellings() {
        for on in ["1", "true", "TRUE", "True", "yes", "Yes", "on", "ON", " 1 "] {
            assert!(env_on(Some(OsStr::new(on))), "{on:?}");
        }
        for off in ["", "0", "false", "no", "off", "2", "enabled", "y"] {
            assert!(!env_on(Some(OsStr::new(off))), "{off:?}");
        }
        assert!(!env_on(None));
    }
}
