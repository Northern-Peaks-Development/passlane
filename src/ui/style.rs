//! Text styling, and the one switch that turns it off.
//!
//! This module is the only place in the CLI that produces escape codes
//! for colour and text attributes: plain lines go through the role
//! functions here, inquire's prompts through [`render_config`], and the
//! tables of `ui::output` ask [`enabled`] before they colour a cell.
//!
//! Colour and attributes are off, checked per stream, when any of these
//! holds:
//!
//! - `NO_COLOR` is set to a non-empty value;
//! - `TERM` is `dumb`;
//! - the stream is not a terminal.
//!
//! The structure of the output never depends on colour: a warning keeps
//! its `!` prefix and a heading its text when styling is off.
//!
//! The paste prompt (`ui::paste`) is deliberately not styled and does not
//! use this module: `tests/link_transport.rs` asserts that it carries no
//! escape codes.

use std::ffi::OsStr;
use std::io::IsTerminal;

use crossterm::style::Stylize;
use inquire::ui::{Color, ErrorMessageRenderConfig, RenderConfig, StyleSheet, Styled};

/// The stream a piece of text is written to. Prompts, instructions,
/// warnings and errors go to stderr; results go to stdout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

/// What a piece of text is, which decides how it looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// A section heading: bold.
    Heading,
    /// The one thing on the screen the user has to act on: bold.
    Emphasis,
    /// Secondary text (expiry, tips, help lines): dim.
    Dim,
    /// A warning: a yellow `!` prefix; the prefix is text and stays
    /// when colour is off.
    Warning,
    /// An error line: red.
    Error,
    /// A success line: green.
    Success,
}

/// The switch itself, on the three inputs it depends on.
pub fn colour_allowed(no_color: Option<&OsStr>, term: Option<&OsStr>, is_terminal: bool) -> bool {
    let no_color = no_color.is_some_and(|value| !value.is_empty());
    let dumb = term.is_some_and(|value| value == "dumb");
    is_terminal && !no_color && !dumb
}

/// Whether text written to `stream` may carry colour and attributes.
pub fn enabled(stream: Stream) -> bool {
    let is_terminal = match stream {
        Stream::Stdout => std::io::stdout().is_terminal(),
        Stream::Stderr => std::io::stderr().is_terminal(),
    };
    colour_allowed(
        std::env::var_os("NO_COLOR").as_deref(),
        std::env::var_os("TERM").as_deref(),
        is_terminal,
    )
}

/// `text` in the look of `role`, with escape codes only when `enabled`.
/// Each line is styled on its own, so a line cut out of the output (by a
/// pager, or `head`) never leaves a style switched on.
pub fn paint(role: Role, text: &str, enabled: bool) -> String {
    if role == Role::Warning {
        let mark = if enabled {
            "!".yellow().to_string()
        } else {
            "!".to_string()
        };
        return format!("{mark} {text}");
    }
    if !enabled {
        return text.to_string();
    }
    text.split('\n')
        .map(|line| {
            if line.is_empty() {
                return String::new();
            }
            match role {
                Role::Heading | Role::Emphasis => line.bold().to_string(),
                Role::Dim => line.dim().to_string(),
                Role::Error => line.red().to_string(),
                Role::Success => line.green().to_string(),
                Role::Warning => unreachable!("handled above"),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// A section heading for `stream`.
#[allow(dead_code)] // first used by the phone-first flow texts (design section 5)
pub fn heading(stream: Stream, text: &str) -> String {
    paint(Role::Heading, text, enabled(stream))
}

/// The line the user has to act on, for `stream`.
#[allow(dead_code)] // first used by the approval block (design section 3)
pub fn emphasis(stream: Stream, text: &str) -> String {
    paint(Role::Emphasis, text, enabled(stream))
}

/// Secondary text for `stream`.
#[allow(dead_code)] // first used by the approval block (design section 3)
pub fn dim(stream: Stream, text: &str) -> String {
    paint(Role::Dim, text, enabled(stream))
}

/// A warning for `stream`: `! text`.
#[allow(dead_code)] // first used by the enrollment texts (design section 6)
pub fn warning(stream: Stream, text: &str) -> String {
    paint(Role::Warning, text, enabled(stream))
}

/// An error line for `stream`.
pub fn error(stream: Stream, text: &str) -> String {
    paint(Role::Error, text, enabled(stream))
}

/// A success line for `stream`.
#[allow(dead_code)] // first used by the closing summaries (design section 5)
pub fn success(stream: Stream, text: &str) -> String {
    paint(Role::Success, text, enabled(stream))
}

/// The render config of every inquire prompt. With styling on it is
/// inquire's coloured default with dimmed help lines (validation errors
/// are red there already). With styling off the same characters are
/// shown — the `?` and `>` markers included — with no colour or
/// attribute on anything.
pub fn render_config(enabled: bool) -> RenderConfig<'static> {
    if enabled {
        RenderConfig::default_colored()
            .with_help_message(StyleSheet::new().with_fg(Color::DarkGrey))
            .with_error_message(ErrorMessageRenderConfig::default_colored())
    } else {
        let coloured = RenderConfig::default_colored();
        RenderConfig::empty()
            .with_answered_prompt_prefix(Styled::new(coloured.answered_prompt_prefix.content))
    }
}

/// Sets the render config of all prompts, once, at start-up. inquire
/// draws on stderr, so that is the stream the switch looks at.
pub fn install() {
    inquire::set_global_render_config(render_config(enabled(Stream::Stderr)));
}

#[cfg(test)]
mod tests {
    use super::*;

    const ESC: char = '\x1b';

    fn os(value: &str) -> Option<&OsStr> {
        Some(OsStr::new(value))
    }

    #[test]
    fn colour_is_on_at_a_terminal_with_nothing_set() {
        assert!(colour_allowed(None, None, true));
        assert!(colour_allowed(None, os("xterm-256color"), true));
    }

    #[test]
    fn a_non_empty_no_color_turns_colour_off() {
        assert!(!colour_allowed(os("1"), os("xterm-256color"), true));
        // Any value counts, not only "1" or "true".
        assert!(!colour_allowed(os("0"), os("xterm-256color"), true));
        assert!(!colour_allowed(os("false"), None, true));
    }

    #[test]
    fn an_empty_no_color_is_not_set() {
        assert!(colour_allowed(os(""), os("xterm-256color"), true));
    }

    #[test]
    fn term_dumb_turns_colour_off() {
        assert!(!colour_allowed(None, os("dumb"), true));
        // Only the exact value: a terminal named otherwise keeps colour.
        assert!(colour_allowed(None, os("dumber"), true));
        assert!(colour_allowed(None, os(""), true));
    }

    #[test]
    fn a_stream_that_is_not_a_terminal_gets_no_colour() {
        assert!(!colour_allowed(None, None, false));
        assert!(!colour_allowed(None, os("xterm-256color"), false));
        assert!(!colour_allowed(os(""), os("xterm-256color"), false));
    }

    const ROLES: [Role; 6] = [
        Role::Heading,
        Role::Emphasis,
        Role::Dim,
        Role::Warning,
        Role::Error,
        Role::Success,
    ];

    #[test]
    fn nothing_is_styled_when_the_switch_is_off() {
        for role in ROLES {
            let painted = paint(role, "Vault 'work' added.", false);
            assert!(!painted.contains(ESC), "{role:?}: {painted:?}");
        }
        assert_eq!(paint(Role::Heading, "Vault", false), "Vault");
        assert_eq!(
            paint(Role::Error, "No vault selected", false),
            "No vault selected"
        );
    }

    #[test]
    fn every_role_is_styled_when_the_switch_is_on_and_ends_reset() {
        for role in ROLES {
            let painted = paint(role, "text", true);
            assert!(painted.contains(ESC), "{role:?}: {painted:?}");
            assert!(painted.contains("text"), "{role:?}: {painted:?}");
            // Whatever was switched on is switched off again.
            let last_escape = &painted[painted.rfind(ESC).unwrap()..];
            assert!(
                last_escape.starts_with("\x1b[0m") || last_escape.starts_with("\x1b[39m"),
                "{role:?}: {painted:?}"
            );
        }
    }

    #[test]
    fn the_looks_are_the_ones_of_the_design() {
        assert!(paint(Role::Heading, "Vault", true).starts_with("\x1b[1m"));
        assert!(paint(Role::Emphasis, "Approve", true).starts_with("\x1b[1m"));
        assert!(paint(Role::Dim, "Expires", true).starts_with("\x1b[2m"));
        // crossterm's named colours are the 256-colour palette entries:
        // 9 red, 10 green, 11 yellow.
        assert!(paint(Role::Error, "failed", true).starts_with("\x1b[38;5;9m"));
        assert!(paint(Role::Success, "added", true).starts_with("\x1b[38;5;10m"));
        assert!(paint(Role::Warning, "careful", true).starts_with("\x1b[38;5;11m!"));
    }

    #[test]
    fn a_warning_keeps_its_prefix_without_colour() {
        assert_eq!(
            paint(Role::Warning, "Keep the sheet.", false),
            "! Keep the sheet."
        );
        // With colour only the prefix is coloured; the text is plain.
        assert!(paint(Role::Warning, "Keep the sheet.", true).ends_with(" Keep the sheet."));
    }

    #[test]
    fn each_line_is_styled_on_its_own() {
        let painted = paint(Role::Error, "first\n\nsecond", true);
        let lines: Vec<&str> = painted.split('\n').collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].starts_with(ESC) && lines[0].ends_with('m'));
        assert_eq!(lines[1], "");
        assert!(lines[2].starts_with(ESC) && lines[2].ends_with('m'));
        // And the text itself is untouched when styling is off.
        assert_eq!(
            paint(Role::Error, "first\n\nsecond", false),
            "first\n\nsecond"
        );
    }

    fn is_plain(sheet: StyleSheet) -> bool {
        sheet.is_empty()
    }

    #[test]
    fn the_plain_render_config_has_no_colour_or_attribute_anywhere() {
        let config = render_config(false);
        for sheet in [
            config.prompt_prefix.style,
            config.answered_prompt_prefix.style,
            config.prompt,
            config.default_value,
            config.placeholder,
            config.help_message,
            config.text_input,
            config.answer,
            config.canceled_prompt_indicator.style,
            config.error_message.prefix.style,
            config.error_message.separator,
            config.error_message.message,
            config.highlighted_option_prefix.style,
            config.scroll_up_prefix.style,
            config.scroll_down_prefix.style,
            config.selected_checkbox.style,
            config.unselected_checkbox.style,
            config.option,
        ] {
            assert!(is_plain(sheet), "{sheet:?}");
        }
        assert!(config.selected_option.is_none());
    }

    #[test]
    fn both_render_configs_show_the_same_characters() {
        let plain = render_config(false);
        let styled = render_config(true);
        assert_eq!(plain.prompt_prefix.content, styled.prompt_prefix.content);
        assert_eq!(
            plain.answered_prompt_prefix.content,
            styled.answered_prompt_prefix.content
        );
        assert_eq!(
            plain.canceled_prompt_indicator.content,
            styled.canceled_prompt_indicator.content
        );
        assert_eq!(
            plain.error_message.prefix.content,
            styled.error_message.prefix.content
        );
        assert_eq!(
            plain.error_message.default_message,
            styled.error_message.default_message
        );
        assert_eq!(
            plain.highlighted_option_prefix.content,
            styled.highlighted_option_prefix.content
        );
        assert_eq!(
            plain.scroll_up_prefix.content,
            styled.scroll_up_prefix.content
        );
        assert_eq!(
            plain.scroll_down_prefix.content,
            styled.scroll_down_prefix.content
        );
        assert_eq!(
            plain.selected_checkbox.content,
            styled.selected_checkbox.content
        );
        assert_eq!(
            plain.unselected_checkbox.content,
            styled.unselected_checkbox.content
        );
        assert_eq!(plain.password_mask, styled.password_mask);
        assert_eq!(plain.option_index_prefix, styled.option_index_prefix);
    }

    #[test]
    fn the_styled_render_config_keeps_the_markers_dims_help_and_reddens_errors() {
        let config = render_config(true);
        let default = RenderConfig::default_colored();
        // The prompt marker and the answered-prompt marker are inquire's.
        assert_eq!(config.prompt_prefix.content, "?");
        assert_eq!(config.prompt_prefix.style, default.prompt_prefix.style);
        assert_eq!(config.answered_prompt_prefix.content, ">");
        assert_eq!(
            config.answered_prompt_prefix.style,
            default.answered_prompt_prefix.style
        );
        assert_eq!(config.help_message.fg, Some(Color::DarkGrey));
        assert_eq!(config.error_message.message.fg, Some(Color::LightRed));
        assert_eq!(config.error_message.prefix.style.fg, Some(Color::LightRed));
    }
}
