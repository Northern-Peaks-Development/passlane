pub mod commands;
pub mod completer;
pub mod help;

use std::sync::{Arc, Mutex};

use rustyline::error::ReadlineError;
use rustyline::{Config, Editor};

use crate::actions::add::AddAction;
use crate::actions::copy_to_clipboard;
use crate::actions::delete::DeleteAction;
use crate::actions::edit::EditAction;
use crate::actions::export::ExportAction;
use crate::actions::import::ImportCsvAction;
use crate::actions::init::InitAction;
use crate::actions::lock::LockAction;
use crate::actions::show::ShowAction;
use crate::actions::unlock::UnlockAction;
use crate::actions::vault::{VaultAction, VaultCommand};
use crate::actions::{Action, ItemType, UnlockingAction};
use crate::completion_cache;
use crate::ui::path_input::{PathContext, parse_path};
use crate::vault_registry;

use commands::{ReplCommand, parse_input};
use completer::ReplHelper;

const PROMPT: &str = "passlane> ";

fn history_path() -> String {
    let home = dirs::home_dir().unwrap_or_else(|| std::path::PathBuf::from("~"));
    home.join(".passlane")
        .join(".repl_history")
        .to_str()
        .unwrap()
        .to_string()
}

/// History reveals which services the user has accounts with — keep it 0o600.
#[cfg(unix)]
fn restrict_history_permissions(path: &str) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
        eprintln!(
            "Warning: could not restrict permissions on '{}': {}",
            path, e
        );
    }
}

#[cfg(not(unix))]
fn restrict_history_permissions(_path: &str) {}

fn print_banner() {
    println!("🔐 Passlane — interactive mode");
    println!("Type 'help' for commands, 'quit' to exit.");
    println!();
}

pub fn start_repl() {
    // First-run detection. A registry that exists but cannot be read must
    // not be mistaken for a fresh install — surface the error instead of
    // offering init over a possibly corrupt configuration.
    let vaults = match vault_registry::load() {
        Ok(vaults) => vaults,
        Err(e) => {
            eprintln!("Error: {}", e);
            return;
        }
    };
    if vaults.is_empty() {
        println!("Welcome to Passlane! No vault configured — let's set one up.\n");
        let init = InitAction { phone_label: None };
        // A prompt cancelled during the setup ends the setup, not the
        // REPL — like a setup that fails.
        match crate::ui::cancel::catch(|| init.run()) {
            Ok(Ok(msg)) => println!("{}", msg),
            Ok(Err(e)) => eprintln!("Init error: {}", e),
            Err(stop) => eprintln!("{}", stop.message()),
        }
        // The session was resolved before the first vault existed; pick up
        // the vault init just created so the following commands work on it.
        let _ = vault_registry::init_current(None);
        println!();
    }

    print_banner();

    // Initialize shared entry names for tab completion
    let entry_names = Arc::new(Mutex::new(load_entry_names()));

    let config = Config::builder()
        .edit_mode(rustyline::EditMode::Emacs)
        .auto_add_history(true)
        .build();

    let mut rl = Editor::with_config(config).unwrap();
    rl.set_helper(Some(ReplHelper::new(entry_names.clone())));

    // Load history (ignore error if file doesn't exist)
    let hist_path = history_path();
    let _ = rl.load_history(&hist_path);

    loop {
        match rl.readline(PROMPT) {
            Ok(line) => {
                let command = parse_input(&line);
                match command {
                    ReplCommand::Quit => {
                        let _ = rl.save_history(&hist_path);
                        restrict_history_permissions(&hist_path);
                        break;
                    }
                    ReplCommand::Empty => continue,
                    _ => {
                        let should_refresh = is_vault_modifying(&command);
                        // A prompt cancelled inside the command ends the
                        // command, not the REPL.
                        let outcome = crate::ui::cancel::catch(|| dispatch(command))
                            .unwrap_or_else(|stop| Err(stop.message()));
                        if let Err(e) = outcome {
                            eprintln!("{}", e);
                        } else if should_refresh {
                            refresh_entry_names(&entry_names);
                        }
                    }
                }
            }
            Err(ReadlineError::Interrupted) => {
                // Ctrl-C: return to prompt
                continue;
            }
            Err(ReadlineError::Eof) => {
                // Ctrl-D: exit
                let _ = rl.save_history(&hist_path);
                restrict_history_permissions(&hist_path);
                break;
            }
            Err(err) => {
                eprintln!("Error: {:?}", err);
                break;
            }
        }
    }
}

/// Load entry names from the completion cache (populated by unlock/modify actions)
fn load_entry_names() -> Vec<String> {
    completion_cache::read_cache()
}

/// Refresh the shared entry name list from the cache
fn refresh_entry_names(entry_names: &Arc<Mutex<Vec<String>>>) {
    let names = load_entry_names();
    if let Ok(mut locked) = entry_names.lock() {
        *locked = names;
    }
}

/// Check if a command modifies the vault (and should trigger entry name refresh)
fn is_vault_modifying(command: &ReplCommand) -> bool {
    matches!(
        command,
        ReplCommand::Add { .. }
            | ReplCommand::Edit { .. }
            | ReplCommand::Delete { .. }
            | ReplCommand::Import { .. }
            | ReplCommand::Unlock
            | ReplCommand::VaultUse { .. }
    )
}

fn dispatch(command: ReplCommand) -> Result<(), String> {
    match command {
        ReplCommand::Show { item_type, grep } => {
            let action = ShowAction {
                grep,
                verbose: false,
                item_type,
                stdout_only: false,
                plain: false,
                once: false,
            };
            match action.execute() {
                Ok(Some(msg)) => println!("{}", msg),
                Ok(None) => {}
                Err(e) => return Err(e.message),
            }
        }
        ReplCommand::Add { item_type } => {
            let action = AddAction {
                generate: false,
                clipboard: false,
                item_type,
            };
            match action.execute() {
                Ok(Some(msg)) => println!("{}", msg),
                Ok(None) => {}
                Err(e) => return Err(e.message),
            }
        }
        ReplCommand::Edit { item_type, grep } => {
            if item_type == ItemType::Credential && grep.is_none() {
                return Err(
                    "Usage: edit <pattern> — a search pattern is required for credentials"
                        .to_string(),
                );
            }
            let action = EditAction { grep, item_type };
            match action.execute() {
                Ok(Some(msg)) => println!("{}", msg),
                Ok(None) => {}
                Err(e) => return Err(e.message),
            }
        }
        ReplCommand::Delete { item_type, grep } => {
            if item_type == ItemType::Credential && grep.is_none() {
                return Err(
                    "Usage: delete <pattern> — a search pattern is required for credentials"
                        .to_string(),
                );
            }
            let action = DeleteAction { grep, item_type };
            match action.execute() {
                Ok(Some(msg)) => println!("{}", msg),
                Ok(None) => {}
                Err(e) => return Err(e.message),
            }
        }
        ReplCommand::Gen => {
            let password = passlane_core::generator::generate();
            copy_to_clipboard(&password);
            println!("{}", password);
            println!("Password copied to clipboard.");
        }
        ReplCommand::Import {
            item_type,
            file_path,
            duplicates,
        } => {
            let file_path = resolve_file_argument(
                file_path.as_deref(),
                "Usage: import [cards|notes|otp] [--duplicates] <file> — a CSV file path is required",
            )?;
            let action = ImportCsvAction {
                file_path,
                item_type,
                duplicates,
            };
            match action.execute() {
                Ok(Some(msg)) => println!("{}", msg),
                Ok(None) => {}
                Err(e) => return Err(e.message),
            }
        }
        ReplCommand::Export {
            item_type,
            file_path,
        } => {
            let file_path = resolve_file_argument(
                file_path.as_deref(),
                "Usage: export [type] <file> — a file path is required",
            )?;
            let action = ExportAction {
                file_path,
                item_type,
            };
            match action.execute() {
                Ok(Some(msg)) => println!("{}", msg),
                Ok(None) => {}
                Err(e) => return Err(e.message),
            }
        }
        ReplCommand::Lock => {
            let action = LockAction::new(false);
            match action.run() {
                Ok(msg) => println!("{}", msg),
                Err(e) => return Err(e.message),
            }
        }
        ReplCommand::Unlock => {
            let action = UnlockAction::new(None);
            match action.run() {
                Ok(msg) => println!("{}", msg),
                Err(e) => return Err(e.message),
            }
        }
        ReplCommand::VaultList => {
            let action = VaultAction {
                command: VaultCommand::List,
            };
            match action.run() {
                Ok(msg) => println!("{}", msg),
                Err(e) => return Err(e.message),
            }
        }
        ReplCommand::VaultUse { name } => {
            let action = VaultAction {
                command: VaultCommand::Use { name: name.clone() },
            };
            match action.run() {
                Ok(msg) => {
                    println!("{}", msg);
                    // The rest of this REPL session now works on the new
                    // active vault.
                    match vault_registry::resolve(Some(&name)) {
                        Ok(vault) => vault_registry::set_current(vault),
                        Err(e) => return Err(e.message),
                    }
                }
                Err(e) => return Err(e.message),
            }
        }
        ReplCommand::Status => {
            print_status();
        }
        ReplCommand::Completions => {
            print_completions_instructions();
        }
        ReplCommand::Help { command } => {
            help::print_help(command.as_deref());
        }
        ReplCommand::Hint(message) => {
            println!("{}", message);
        }
        ReplCommand::Unknown(cmd) => {
            return Err(format!(
                "Unknown command: '{}'. Type 'help' for available commands.",
                cmd
            ));
        }
        ReplCommand::Empty | ReplCommand::Quit => {
            // Already handled in the main loop
        }
    }
    Ok(())
}

/// The file of `import` and `export` as a path. No shell reads a REPL
/// line, so what a shell does for the same commands is done here: `~` is
/// the home folder, quotes and `\ ` keep a name with spaces together (an
/// unquoted space is kept too), and a relative path starts at the current
/// folder. `usage` is the answer when no file was named.
fn resolve_file_argument(argument: Option<&str>, usage: &str) -> Result<String, String> {
    resolve_file_argument_in(argument, usage, &PathContext::current())
}

fn resolve_file_argument_in(
    argument: Option<&str>,
    usage: &str,
    ctx: &PathContext,
) -> Result<String, String> {
    match parse_path(argument.unwrap_or(""), ctx)? {
        Some(parsed) => Ok(parsed.path.to_string_lossy().into_owned()),
        None => Err(usage.to_string()),
    }
}

fn print_completions_instructions() {
    let instructions = r#"
Shell completions let you press Tab to auto-complete passlane commands and flags.

To set up completions, run this from your terminal (not the REPL):

  passlane completions

This auto-detects your shell, saves the completion script to ~/.passlane/,
and tells you which line to add to your shell rc file.

You can also specify a shell explicitly:

  passlane completions bash
  passlane completions zsh
  passlane completions fish

When the vault is unlocked, completions also suggest service names and usernames.
Note: the REPL already has built-in tab completion for commands and types."#;
    println!("{}", instructions);
}

fn print_status() {
    let vaults = match vault_registry::load() {
        Ok(vaults) if !vaults.is_empty() => vaults,
        Ok(_) => {
            println!("No vaults configured. Run 'init' to create one.");
            return;
        }
        // A registry that exists but cannot be read must not be reported as
        // "no vaults configured" — surface the real error.
        Err(e) => {
            println!("Error: {}", e);
            return;
        }
    };
    let active = vault_registry::get_active();
    for vault in &vaults {
        // A keychain error is not "locked": report it instead of guessing.
        let state = match crate::keychain::has_master_password(&vault.name) {
            Ok(true) => "unlocked",
            Ok(false) => "locked",
            Err(e) => {
                eprintln!(
                    "Warning: could not read the keychain state of vault '{}': {}",
                    vault.name, e
                );
                "unknown"
            }
        };
        let marker = if active.as_deref() == Some(vault.name.as_str()) {
            "*"
        } else {
            " "
        };
        println!("{} {:<12} {} ({})", marker, vault.name, vault.path, state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn ctx() -> PathContext {
        PathContext {
            home: Some(PathBuf::from("/home/alice")),
            cwd: Some(PathBuf::from("/work")),
            backslash_escapes: true,
        }
    }

    #[test]
    fn a_file_argument_becomes_the_path_a_shell_would_pass() {
        for (typed, path) in [
            ("/tmp/codes.csv", "/tmp/codes.csv"),
            ("codes.csv", "/work/codes.csv"),
            ("~/codes.csv", "/home/alice/codes.csv"),
            ("\"/tmp/my codes/a.csv\"", "/tmp/my codes/a.csv"),
            ("'~/my codes.csv'", "/home/alice/my codes.csv"),
            ("/tmp/my\\ codes.csv", "/tmp/my codes.csv"),
            // A space needs no quoting: the file is the rest of the line.
            ("/tmp/my codes.csv", "/tmp/my codes.csv"),
        ] {
            // Compared as paths: Windows writes them with its own separator.
            let resolved = resolve_file_argument_in(Some(typed), "usage", &ctx()).unwrap();
            assert_eq!(Path::new(&resolved), Path::new(path), "{typed}");
        }
    }

    #[test]
    fn no_file_argument_is_answered_with_the_usage() {
        for typed in [None, Some(""), Some("  "), Some("\"\"")] {
            assert_eq!(
                resolve_file_argument_in(typed, "Usage: import", &ctx()),
                Err("Usage: import".to_string())
            );
        }
    }

    #[test]
    fn what_is_not_expanded_is_said_instead_of_used_as_a_name() {
        let error = resolve_file_argument_in(Some("$HOME/codes.csv"), "usage", &ctx()).unwrap_err();
        assert!(error.contains("'$HOME' is not expanded"), "{error}");
        let error = resolve_file_argument_in(Some("~bob/codes.csv"), "usage", &ctx()).unwrap_err();
        assert!(error.contains("'~bob' is not expanded"), "{error}");
    }
}
