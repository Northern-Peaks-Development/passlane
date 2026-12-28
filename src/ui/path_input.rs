//! Path answers of the vault-location and keyfile prompts (section 8 of
//! `docs/design/phone-first-cli-flows.md`).
//!
//! One function, [`parse_path`], turns what was typed, pasted or dragged
//! into the terminal into an absolute path; the three `*_location`
//! functions then check it for the prompt that asked. They return the
//! message the prompt shows under the answer, so the prompts in
//! `ui::input` only wire them into inquire and everything here is testable
//! without a terminal.

use std::path::{Path, PathBuf};

/// What a path answer is resolved against. The prompts use
/// [`PathContext::current`]; the tests build their own.
#[derive(Clone, Debug)]
pub(crate) struct PathContext {
    /// The home folder a leading `~` expands to.
    pub home: Option<PathBuf>,
    /// The folder a relative answer is made absolute from.
    pub cwd: Option<PathBuf>,
    /// Whether a backslash in an unquoted answer escapes the next character
    /// (Unix) or separates folders (Windows).
    pub backslash_escapes: bool,
}

impl PathContext {
    pub(crate) fn current() -> PathContext {
        PathContext {
            home: dirs::home_dir(),
            cwd: std::env::current_dir().ok(),
            backslash_escapes: cfg!(unix),
        }
    }
}

/// A parsed, absolute path answer.
#[derive(Debug, PartialEq)]
pub(crate) struct ParsedPath {
    pub path: PathBuf,
    /// The answer ended with a path separator, so it names a folder.
    pub names_folder: bool,
}

/// Turn a prompt answer into an absolute path, or `None` for an empty or
/// whitespace-only answer:
///
/// 1. surrounding whitespace is trimmed (a path dragged into the terminal
///    ends with a space);
/// 2. one pair of surrounding quotes, single or double, is removed;
/// 3. in an unquoted answer a backslash escapes the next character when
///    `ctx.backslash_escapes` is set (`Mobile\ Documents`);
/// 4. a leading `~` or `~/` becomes the home folder;
/// 5. a relative path is made absolute from the current folder.
///
/// `~user` and `$VARIABLES` are not expanded, and the error says so rather
/// than letting a folder named `$HOME` appear. A `$` is taken literally in
/// a single-quoted answer and after an escaping backslash, and a `~` after
/// an escaping backslash.
pub(crate) fn parse_path(answer: &str, ctx: &PathContext) -> Result<Option<ParsedPath>, String> {
    let trimmed = answer.trim();
    let (body, quote) = unquote(trimmed);
    if body.is_empty() {
        return Ok(None);
    }

    let escapes = quote.is_none() && ctx.backslash_escapes;
    let variables = quote != Some('\'');
    let mut text = String::with_capacity(body.len());
    let mut tilde_is_literal = false;
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && escapes {
            // A backslash with nothing after it stays what it is.
            match chars.next() {
                Some(next) => {
                    tilde_is_literal |= text.is_empty() && next == '~';
                    text.push(next);
                }
                None => text.push(c),
            }
            continue;
        }
        if c == '$' && variables && chars.peek().is_some_and(|n| starts_variable(*n)) {
            let name: String = std::iter::once(c)
                .chain(chars.clone().take_while(|n| !is_separator(*n, ctx)))
                .collect();
            return Err(format!(
                "'{}' is not expanded: variables are not supported. Enter the full path (in \
                 single quotes if the name really contains '$').",
                name
            ));
        }
        text.push(c);
    }

    let names_folder = text.chars().last().is_some_and(|c| is_separator(c, ctx));

    let expanded = if text.starts_with('~') && !tilde_is_literal {
        let rest = &text[1..];
        match rest.chars().next() {
            None => home(ctx)?,
            Some(c) if is_separator(c, ctx) => {
                home(ctx)?.join(rest.trim_start_matches(|c| is_separator(c, ctx)))
            }
            Some(_) => {
                let user: String = text
                    .chars()
                    .take_while(|c| !is_separator(*c, ctx))
                    .collect();
                return Err(format!(
                    "'{}' is not expanded: only '~' for your own home folder is. Enter the full \
                     path.",
                    user
                ));
            }
        }
    } else {
        PathBuf::from(&text)
    };

    let absolute = if expanded.is_absolute() {
        expanded
    } else {
        match &ctx.cwd {
            Some(cwd) => cwd.join(expanded),
            None => {
                return Err(
                    "The current folder could not be determined. Enter the full path.".to_string(),
                );
            }
        }
    };
    // Through its components the path loses `.` parts and a trailing
    // separator, so the registry stores one spelling of it.
    Ok(Some(ParsedPath {
        path: absolute.components().collect(),
        names_folder,
    }))
}

/// Remove one pair of surrounding quotes; the quote character is returned
/// when there was one.
fn unquote(text: &str) -> (&str, Option<char>) {
    for quote in ['"', '\''] {
        if text.len() >= 2 && text.starts_with(quote) && text.ends_with(quote) {
            return (&text[1..text.len() - 1], Some(quote));
        }
    }
    (text, None)
}

fn starts_variable(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '{' || c == '('
}

/// A path separator of the platform the answer is parsed for. Where the
/// backslash escapes it is not one; elsewhere (Windows) it is.
fn is_separator(c: char, ctx: &PathContext) -> bool {
    c == '/' || (c == '\\' && !ctx.backslash_escapes)
}

fn home(ctx: &PathContext) -> Result<PathBuf, String> {
    ctx.home.clone().ok_or_else(|| {
        "Your home folder could not be determined, so '~' cannot be expanded. Enter the full path."
            .to_string()
    })
}

fn parse_location(answer: &str, ctx: &PathContext) -> Result<ParsedPath, String> {
    parse_path(answer, ctx)?.ok_or_else(|| "Enter a location.".to_string())
}

fn folder_missing(folder: &Path) -> String {
    format!(
        "The folder '{}' does not exist. Create it first, or choose another location.",
        folder.display()
    )
}

/// The folder a file would be created in or read from must exist.
fn check_parent(path: &Path) -> Result<(), String> {
    match path.parent() {
        Some(parent) if !parent.is_dir() => Err(folder_missing(parent)),
        _ => Ok(()),
    }
}

/// Whether anything is at `path`: a file, a folder, or a symbolic link —
/// one that points nowhere included, since writing would follow or replace
/// it.
fn occupied(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

fn display(path: PathBuf) -> String {
    path.to_string_lossy().to_string()
}

/// The file a **new** vault is created at. An existing folder becomes
/// `<folder>/<vault_name>.kdbx`, a name without an extension gets `.kdbx`,
/// and the result is then checked as a file: its folder must exist and
/// nothing may be there yet — creating a vault never replaces a file
/// (issue #124).
pub(crate) fn new_vault_location(
    answer: &str,
    vault_name: &str,
    ctx: &PathContext,
) -> Result<String, String> {
    let parsed = parse_location(answer, ctx)?;
    let mut path = parsed.path;
    if path.is_dir() {
        path = path.join(format!("{}.kdbx", vault_name));
    } else if parsed.names_folder {
        return Err(folder_missing(&path));
    } else if path.extension().is_none() {
        let mut with_extension = path.into_os_string();
        with_extension.push(".kdbx");
        path = PathBuf::from(with_extension);
    }
    check_parent(&path)?;
    if path.is_dir() {
        return Err(format!(
            "'{}' is a folder. Choose another location.",
            path.display()
        ));
    }
    if occupied(&path) {
        return Err(format!(
            "A file already exists at '{}'. To add it, choose 'Existing'.",
            path.display()
        ));
    }
    Ok(display(path))
}

/// The file of an **existing** vault: it must be there, and be a file.
pub(crate) fn existing_vault_location(answer: &str, ctx: &PathContext) -> Result<String, String> {
    let path = parse_location(answer, ctx)?.path;
    if path.is_dir() {
        return Err(format!(
            "'{}' is a folder. Enter the vault file inside it.",
            path.display()
        ));
    }
    check_parent(&path)?;
    if !path.is_file() {
        return Err(format!("There is no file at '{}'.", path.display()));
    }
    Ok(display(path))
}

/// The keyfile, or `None` for an empty or whitespace-only answer (issue
/// #125). A keyfile that is named must be an existing file.
pub(crate) fn keyfile_location(answer: &str, ctx: &PathContext) -> Result<Option<String>, String> {
    let Some(parsed) = parse_path(answer, ctx)? else {
        return Ok(None);
    };
    let path = parsed.path;
    if path.is_dir() {
        return Err(format!(
            "'{}' is a folder. Enter the keyfile itself, or leave the answer empty for no keyfile.",
            path.display()
        ));
    }
    if !path.is_file() {
        return Err(format!("There is no file at '{}'.", path.display()));
    }
    Ok(Some(display(path)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn unix() -> PathContext {
        PathContext {
            home: Some(PathBuf::from("/home/ada")),
            cwd: Some(PathBuf::from("/work/here")),
            backslash_escapes: true,
        }
    }

    /// The parsing rules of Windows, run wherever the tests run: only the
    /// backslash differs, and it is kept instead of unescaped.
    fn windows_rules() -> PathContext {
        PathContext {
            backslash_escapes: false,
            ..unix()
        }
    }

    fn in_dir(dir: &Path) -> PathContext {
        PathContext {
            home: Some(dir.join("home")),
            cwd: Some(dir.to_path_buf()),
            backslash_escapes: true,
        }
    }

    fn parsed(answer: &str, ctx: &PathContext) -> PathBuf {
        parse_path(answer, ctx).unwrap().unwrap().path
    }

    #[test]
    fn surrounding_whitespace_is_trimmed() {
        assert_eq!(
            parsed("  /vaults/work.kdbx \t", &unix()),
            Path::new("/vaults/work.kdbx")
        );
    }

    #[test]
    fn an_empty_or_whitespace_answer_is_no_path() {
        for answer in ["", " ", "   \t ", "\"\"", "''"] {
            assert_eq!(parse_path(answer, &unix()), Ok(None), "{answer:?}");
        }
    }

    #[test]
    fn one_pair_of_surrounding_quotes_is_removed() {
        assert_eq!(
            parsed("\"/vaults/My Vault.kdbx\"", &unix()),
            Path::new("/vaults/My Vault.kdbx")
        );
        assert_eq!(
            parsed(" '/vaults/My Vault.kdbx' ", &unix()),
            Path::new("/vaults/My Vault.kdbx")
        );
        // One pair only, and only a matching pair. What is left starts with a
        // quote, so it is a relative name.
        assert_eq!(
            parsed("'\"/vaults/a.kdbx\"'", &unix()),
            Path::new("/work/here/\"/vaults/a.kdbx\"")
        );
        assert_eq!(
            parsed("'/vaults/a.kdbx\"", &unix()),
            Path::new("/work/here/'/vaults/a.kdbx\"")
        );
        assert_eq!(
            parsed("/vaults/it's.kdbx", &unix()),
            Path::new("/vaults/it's.kdbx")
        );
    }

    #[test]
    fn a_backslash_escapes_the_next_character_in_an_unquoted_answer() {
        // What macOS Terminal types for a file dragged into it.
        assert_eq!(
            parsed(
                "/Users/ada/Library/Mobile\\ Documents/My\\ Vault.kdbx ",
                &unix()
            ),
            Path::new("/Users/ada/Library/Mobile Documents/My Vault.kdbx")
        );
        assert_eq!(
            parsed("/vaults/a\\\\b.kdbx", &unix()),
            Path::new("/vaults/a\\b.kdbx")
        );
        assert_eq!(
            parsed("/vaults/a\\'b.kdbx", &unix()),
            Path::new("/vaults/a'b.kdbx")
        );
        // Nothing to escape: the backslash stays.
        assert_eq!(parsed("/vaults/odd\\", &unix()), Path::new("/vaults/odd\\"));
    }

    #[test]
    fn a_backslash_is_kept_inside_quotes() {
        assert_eq!(
            parsed("\"/vaults/a\\ b.kdbx\"", &unix()),
            Path::new("/vaults/a\\ b.kdbx")
        );
        assert_eq!(
            parsed("'/vaults/a\\ b.kdbx'", &unix()),
            Path::new("/vaults/a\\ b.kdbx")
        );
    }

    #[test]
    fn a_backslash_is_kept_where_it_separates_folders() {
        let text = |answer: &str| {
            parsed(answer, &windows_rules())
                .to_string_lossy()
                .to_string()
        };
        assert!(text("vaults\\My Vault.kdbx").ends_with("vaults\\My Vault.kdbx"));
        assert!(text("~\\vaults\\work.kdbx").ends_with("vaults\\work.kdbx"));
        // Compared as a path: on Windows the result is spelled with
        // backslashes all the way.
        assert!(Path::new(&text("~\\vaults\\work.kdbx")).starts_with("/home/ada"));
        assert!(
            parse_path("vaults\\", &windows_rules())
                .unwrap()
                .unwrap()
                .names_folder
        );
        assert!(
            !parse_path("vaults\\", &unix())
                .unwrap()
                .unwrap()
                .names_folder
        );
    }

    #[test]
    fn a_leading_tilde_is_the_home_folder() {
        assert_eq!(parsed("~", &unix()), Path::new("/home/ada"));
        assert_eq!(parsed("~/", &unix()), Path::new("/home/ada"));
        assert_eq!(
            parsed("~/vaults/work.kdbx", &unix()),
            Path::new("/home/ada/vaults/work.kdbx")
        );
        assert_eq!(
            parsed("\"~/My Vaults/work.kdbx\"", &unix()),
            Path::new("/home/ada/My Vaults/work.kdbx")
        );
        assert_eq!(
            parsed("~/Mobile\\ Documents/work.kdbx", &unix()),
            Path::new("/home/ada/Mobile Documents/work.kdbx")
        );
        // Only a leading one.
        assert_eq!(
            parsed("/vaults/~/a.kdbx", &unix()),
            Path::new("/vaults/~/a.kdbx")
        );
        assert_eq!(
            parsed("a~b.kdbx", &unix()),
            Path::new("/work/here/a~b.kdbx")
        );
    }

    #[test]
    fn an_escaped_tilde_is_a_name() {
        assert_eq!(
            parsed("\\~/a.kdbx", &unix()),
            Path::new("/work/here/~/a.kdbx")
        );
        assert_eq!(
            parsed("./~/a.kdbx", &unix()),
            Path::new("/work/here/~/a.kdbx")
        );
    }

    #[test]
    fn a_tilde_without_a_known_home_folder_is_an_error() {
        let ctx = PathContext {
            home: None,
            ..unix()
        };
        let error = parse_path("~/a.kdbx", &ctx).unwrap_err();
        assert!(
            error.contains("home folder could not be determined"),
            "{error}"
        );
        // No home is needed for a path that does not ask for it.
        assert_eq!(parsed("/vaults/a.kdbx", &ctx), Path::new("/vaults/a.kdbx"));
    }

    #[test]
    fn another_users_home_is_not_expanded_and_the_error_says_so() {
        for answer in ["~bob/vaults/a.kdbx", "~bob", "'~bob/a.kdbx'"] {
            let error = parse_path(answer, &unix()).unwrap_err();
            assert!(
                error.starts_with("'~bob' is not expanded"),
                "{answer}: {error}"
            );
            assert!(error.contains("Enter the full path"), "{error}");
        }
    }

    #[test]
    fn variables_are_not_expanded_and_the_error_says_so() {
        for (answer, name) in [
            ("$HOME/vaults/a.kdbx", "$HOME"),
            ("/vaults/$USER/a.kdbx", "$USER"),
            ("\"$HOME/My Vaults/a.kdbx\"", "$HOME"),
            ("${HOME}/a.kdbx", "${HOME}"),
            ("$(pwd)/a.kdbx", "$(pwd)"),
        ] {
            let error = parse_path(answer, &unix()).unwrap_err();
            assert!(
                error.starts_with(&format!("'{name}' is not expanded")),
                "{answer}: {error}"
            );
            assert!(error.contains("variables are not supported"), "{error}");
        }
    }

    #[test]
    fn a_dollar_that_names_no_variable_is_kept() {
        // Single quotes and the backslash make it literal, as in a shell.
        assert_eq!(
            parsed("'/vaults/$HOME.kdbx'", &unix()),
            Path::new("/vaults/$HOME.kdbx")
        );
        assert_eq!(
            parsed("/vaults/\\$HOME.kdbx", &unix()),
            Path::new("/vaults/$HOME.kdbx")
        );
        // A `$` followed by nothing a variable starts with.
        assert_eq!(
            parsed("/vaults/cash$.kdbx", &unix()),
            Path::new("/vaults/cash$.kdbx")
        );
        assert_eq!(
            parsed("/vaults/a$/b.kdbx", &unix()),
            Path::new("/vaults/a$/b.kdbx")
        );
    }

    #[test]
    fn a_relative_path_is_made_absolute_from_the_current_folder() {
        assert_eq!(
            parsed("vaults/work.kdbx", &unix()),
            Path::new("/work/here/vaults/work.kdbx")
        );
        assert_eq!(
            parsed("./work.kdbx", &unix()),
            Path::new("/work/here/work.kdbx")
        );
        assert_eq!(parsed(".", &unix()), Path::new("/work/here"));
        assert_eq!(
            parsed("../work.kdbx", &unix()),
            Path::new("/work/here/../work.kdbx")
        );
        assert_eq!(
            parsed("/abs/work.kdbx", &unix()),
            Path::new("/abs/work.kdbx")
        );

        let ctx = PathContext {
            cwd: None,
            ..unix()
        };
        assert!(
            parse_path("work.kdbx", &ctx)
                .unwrap_err()
                .contains("current folder")
        );
        // An absolute path needs no current folder. On Windows that is a
        // path with a drive: `/abs` alone is the root of the current one.
        let absolute = crate::vault_registry::platform_absolute("/abs/work.kdbx");
        assert_eq!(parsed(&absolute, &ctx), Path::new(&absolute));
    }

    #[test]
    fn a_trailing_separator_names_a_folder() {
        let folder = parse_path("/vaults/new/", &unix()).unwrap().unwrap();
        assert_eq!(folder.path, Path::new("/vaults/new"));
        assert!(folder.names_folder);
        assert!(
            !parse_path("/vaults/new", &unix())
                .unwrap()
                .unwrap()
                .names_folder
        );
    }

    // --- a new vault's location ---

    #[test]
    fn a_new_vault_in_an_existing_folder_is_named_after_the_vault() {
        let dir = tempdir().unwrap();
        fs::create_dir(dir.path().join("vaults")).unwrap();
        let ctx = in_dir(dir.path());
        let expected = dir.path().join("vaults").join("work.kdbx");
        for answer in ["vaults", "vaults/", " ./vaults "] {
            assert_eq!(
                new_vault_location(answer, "work", &ctx).as_deref(),
                Ok(expected.to_str().unwrap()),
                "{answer:?}"
            );
        }
    }

    /// Issue #124: a folder answer used to become `<folder>/store.kdbx`
    /// unchecked, and the vault that was already there was replaced.
    #[test]
    fn a_folder_answer_never_names_a_file_that_exists() {
        let dir = tempdir().unwrap();
        let existing = dir.path().join("work.kdbx");
        fs::write(&existing, b"someone's vault").unwrap();
        let ctx = in_dir(dir.path());

        let error = new_vault_location(".", "work", &ctx).unwrap_err();
        assert_eq!(
            error,
            format!(
                "A file already exists at '{}'. To add it, choose 'Existing'.",
                existing.display()
            )
        );
        assert_eq!(fs::read(&existing).unwrap(), b"someone's vault");
        // The old default name is no longer what a folder answer means.
        assert!(
            new_vault_location(".", "other", &ctx)
                .unwrap()
                .ends_with("other.kdbx")
        );
    }

    #[test]
    fn a_new_vault_is_never_placed_on_an_existing_file() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("work.kdbx"), b"x").unwrap();
        fs::write(dir.path().join("plain"), b"x").unwrap();
        let ctx = in_dir(dir.path());
        for answer in ["work.kdbx", "work", "'work.kdbx'", "./work.kdbx"] {
            let error = new_vault_location(answer, "n", &ctx).unwrap_err();
            assert!(
                error.starts_with("A file already exists at '"),
                "{answer}: {error}"
            );
            assert!(error.ends_with("To add it, choose 'Existing'."), "{error}");
        }
        // A file without an extension is not the vault's file: `.kdbx` is
        // added and that path is free.
        assert!(
            new_vault_location("plain", "n", &ctx)
                .unwrap()
                .ends_with("plain.kdbx")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_new_vault_is_never_placed_on_a_symbolic_link() {
        let dir = tempdir().unwrap();
        std::os::unix::fs::symlink(dir.path().join("nowhere"), dir.path().join("link.kdbx"))
            .unwrap();
        let error = new_vault_location("link.kdbx", "n", &in_dir(dir.path())).unwrap_err();
        assert!(error.starts_with("A file already exists at '"), "{error}");
    }

    #[test]
    fn a_new_vault_without_an_extension_gets_kdbx() {
        let dir = tempdir().unwrap();
        let ctx = in_dir(dir.path());
        assert_eq!(
            new_vault_location("work", "n", &ctx).as_deref(),
            Ok(dir.path().join("work.kdbx").to_str().unwrap())
        );
        // An extension that was given is kept.
        assert!(
            new_vault_location("work.kdbx", "n", &ctx)
                .unwrap()
                .ends_with("work.kdbx")
        );
        assert!(
            new_vault_location("work.db", "n", &ctx)
                .unwrap()
                .ends_with("work.db")
        );
    }

    #[test]
    fn a_new_vault_needs_its_folder_to_exist() {
        let dir = tempdir().unwrap();
        let ctx = in_dir(dir.path());
        let missing = dir.path().join("missing");
        let expected = format!(
            "The folder '{}' does not exist. Create it first, or choose another location.",
            missing.display()
        );
        assert_eq!(
            new_vault_location("missing/work.kdbx", "n", &ctx),
            Err(expected.clone())
        );
        assert_eq!(
            new_vault_location("missing/work", "n", &ctx),
            Err(expected.clone())
        );
        // A trailing separator names the folder itself, not `missing.kdbx`.
        assert_eq!(new_vault_location("missing/", "n", &ctx), Err(expected));
        assert!(!missing.exists());
    }

    #[test]
    fn a_new_vault_cannot_take_the_place_of_a_folder() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("vaults/work.kdbx")).unwrap();
        let ctx = in_dir(dir.path());
        let error = new_vault_location("vaults", "work", &ctx).unwrap_err();
        assert!(
            error.ends_with("is a folder. Choose another location."),
            "{error}"
        );
    }

    #[test]
    fn a_location_is_required() {
        let ctx = unix();
        assert_eq!(
            new_vault_location("  ", "n", &ctx),
            Err("Enter a location.".to_string())
        );
        assert_eq!(
            existing_vault_location("", &ctx),
            Err("Enter a location.".to_string())
        );
    }

    #[test]
    fn parse_errors_reach_every_prompt() {
        let ctx = unix();
        assert!(
            new_vault_location("$HOME/a.kdbx", "n", &ctx)
                .unwrap_err()
                .contains("not expanded")
        );
        assert!(
            existing_vault_location("~bob/a.kdbx", &ctx)
                .unwrap_err()
                .contains("not expanded")
        );
        assert!(
            keyfile_location("$HOME/key", &ctx)
                .unwrap_err()
                .contains("not expanded")
        );
    }

    // --- an existing vault's location ---

    #[test]
    fn an_existing_vault_is_a_file_that_is_there() {
        let dir = tempdir().unwrap();
        fs::create_dir(dir.path().join("My Vaults")).unwrap();
        let file = dir.path().join("My Vaults").join("work.kdbx");
        fs::write(&file, b"x").unwrap();
        let ctx = in_dir(dir.path());
        for answer in [
            "My\\ Vaults/work.kdbx ",
            "'My Vaults/work.kdbx'",
            "\"./My Vaults/work.kdbx\"",
        ] {
            assert_eq!(
                existing_vault_location(answer, &ctx).as_deref(),
                Ok(file.to_str().unwrap()),
                "{answer:?}"
            );
        }
    }

    #[test]
    fn an_existing_vault_answer_has_one_error_per_cause() {
        let dir = tempdir().unwrap();
        fs::create_dir(dir.path().join("vaults")).unwrap();
        let ctx = in_dir(dir.path());
        assert_eq!(
            existing_vault_location("vaults", &ctx),
            Err(format!(
                "'{}' is a folder. Enter the vault file inside it.",
                dir.path().join("vaults").display()
            ))
        );
        assert_eq!(
            existing_vault_location("vaults/work.kdbx", &ctx),
            Err(format!(
                "There is no file at '{}'.",
                dir.path().join("vaults").join("work.kdbx").display()
            ))
        );
        // As given: no `.kdbx` is added to the name of an existing vault.
        assert_eq!(
            existing_vault_location("vaults/work", &ctx),
            Err(format!(
                "There is no file at '{}'.",
                dir.path().join("vaults").join("work").display()
            ))
        );
        assert_eq!(
            existing_vault_location("missing/work.kdbx", &ctx),
            Err(format!(
                "The folder '{}' does not exist. Create it first, or choose another location.",
                dir.path().join("missing").display()
            ))
        );
    }

    // --- the keyfile ---

    /// Issue #125: an answer of only spaces used to become the current
    /// folder.
    #[test]
    fn an_empty_or_whitespace_keyfile_answer_means_no_keyfile() {
        let dir = tempdir().unwrap();
        let ctx = in_dir(dir.path());
        for answer in ["", " ", "    ", "\t", " \t "] {
            assert_eq!(keyfile_location(answer, &ctx), Ok(None), "{answer:?}");
        }
    }

    #[test]
    fn a_keyfile_must_be_an_existing_file() {
        let dir = tempdir().unwrap();
        fs::create_dir(dir.path().join("home")).unwrap();
        fs::create_dir(dir.path().join("keys")).unwrap();
        let keyfile = dir.path().join("home").join("my key.keyx");
        fs::write(&keyfile, b"k").unwrap();
        let ctx = in_dir(dir.path());

        for answer in ["~/my\\ key.keyx ", "'~/my key.keyx'", "home/my\\ key.keyx"] {
            assert_eq!(
                keyfile_location(answer, &ctx),
                Ok(Some(keyfile.to_str().unwrap().to_string())),
                "{answer:?}"
            );
        }
        assert_eq!(
            keyfile_location("keys/missing.keyx", &ctx),
            Err(format!(
                "There is no file at '{}'.",
                dir.path().join("keys").join("missing.keyx").display()
            ))
        );
        let error = keyfile_location("keys", &ctx).unwrap_err();
        assert!(
            error.contains("is a folder. Enter the keyfile itself"),
            "{error}"
        );
        let error = keyfile_location(".", &ctx).unwrap_err();
        assert!(error.contains("is a folder."), "{error}");
    }
}
