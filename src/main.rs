mod actions;
mod agent;
mod approvals;
mod completion_cache;
mod hwkey;
mod keychain;
mod phone_key;
mod repl;
mod session_agent;
mod store;
mod ui;
mod vault_registry;

use crate::actions::add::AddAction;
use crate::actions::approvals::ApprovalsAction;
use crate::actions::approve::ApproveAction;
use crate::actions::change_password::ChangePasswordAction;
use crate::actions::completions::CompletionsAction;
use crate::actions::delete::DeleteAction;
use crate::actions::edit::EditAction;
use crate::actions::export::ExportAction;
use crate::actions::generate::GeneratePasswordAction;
use crate::actions::help::PrintHelpAction;
use crate::actions::hwkey::HwKeyAction;
use crate::actions::import::ImportCsvAction;
use crate::actions::list::ListAction;
use crate::actions::lock::LockAction;
use crate::actions::sessions::{SessionsListAction, SessionsLockAction, SessionsRevokeAction};
use crate::actions::show::ShowAction;
use crate::actions::unlock::UnlockAction;
use crate::actions::vault::VaultAction;
use actions::*;
use clap::{Arg, ArgAction, Command, arg};
use init::InitAction;
use std::env;

/// `--label` of the commands that can pair a phone (passlane#142): every
/// iPhone reports the name 'iPhone', so the name has to be choosable.
fn phone_label_arg() -> Arg {
    arg!(
        --label <NAME> "Name for the phone this command pairs, as 'approvals list' and --approver use it. Defaults to the name the phone reports, which is 'iPhone' for every iPhone."
    )
    .value_parser(approvals::valid_label)
}

/// `--vault-id` of the commands that record a phone-held key created on
/// another computer (passlane#236).
fn vault_id_arg() -> Arg {
    Arg::new("vault-id")
        .long("vault-id")
        .value_name("ID")
        .help("The vault's id on your phone, for a vault file that is at another path here than on the computer where the key was created. 'passlane vault info' shows it there.")
        .value_parser(vault_registry::parse_vault_id)
}

/// `--name` of the commands that can pair a phone: what this computer
/// calls itself there. The variable is read in `approvals::computer`, not
/// by clap, so that an empty value counts as not set.
fn computer_name_arg() -> Arg {
    Arg::new(COMPUTER_NAME_ARG)
        .long("name")
        .value_name("NAME")
        .help("Name this computer gives the phone this command pairs, as the Passlane app lists it. Defaults to $PASSLANE_COMPUTER_NAME, then '<user> on <host>'.")
        .value_parser(approvals::computer::valid_name)
}

const COMPUTER_NAME_ARG: &str = "computer-name";

/// The `--name` of the command that runs, whichever subcommand has it.
fn computer_name_option(matches: &clap::ArgMatches) -> Option<String> {
    let mut matches = matches;
    loop {
        if let Ok(Some(name)) = matches.try_get_one::<String>(COMPUTER_NAME_ARG) {
            return Some(name.clone());
        }
        matches = matches.subcommand()?.1;
    }
}

pub fn cli() -> Command {
    Command::new("passlane")
        .about("A password manager using Keepass as the storage backend.")
        .subcommand_required(false)
        .arg_required_else_help(false)
        .allow_external_subcommands(true)
        .arg(
            arg!(--vault <NAME> "Name of the vault to use for this command. Defaults to $PASSLANE_VAULT, then the active vault (see 'passlane vault use').")
                .global(true)
                .env("PASSLANE_VAULT"),
        )
        // The approval link and its QR code (passlane#116). The
        // environment variables are read in `run`, not by clap: a value
        // like `0` turns the option off instead of being an error.
        .arg(
            arg!(--link "When a command needs an approval, also print the approval link and copy it to the clipboard, for opening on the phone or passing on. Without it only the QR code for the Passlane app is shown. Also on with PASSLANE_APPROVAL_LINK=1.")
                .global(true)
                .action(ArgAction::SetTrue),
        )
        .arg(
            arg!(--"no-qr" "When a command needs an approval, do not draw the QR code; the approval link is printed instead. Also on with PASSLANE_NO_QR=1.")
                .global(true)
                .action(ArgAction::SetTrue),
        )
        .subcommand(
            Command::new("init")
                .about("Initialize passlane. Walks you through the configuration process.")
                .arg(phone_label_arg())
                .arg(computer_name_arg())
        )
        .subcommand(
            Command::new("vault")
                .about("Manage vaults: list them, add one, switch the active vault, remove or rename.")
                .subcommand(
                    Command::new("list")
                        .about("List configured vaults and their state.")
                )
                .subcommand(
                    Command::new("add")
                        .about("Create a new vault or register an existing vault file.")
                        .arg(arg!([NAME] "Name for the vault, e.g. personal, work, family."))
                        .arg(phone_label_arg())
                        .arg(computer_name_arg())
                        .arg(vault_id_arg().long_help(
                            "The vault's id on your phone, for an existing vault file that is at another path here than on \
                             the computer where its phone-held key was created. 'passlane vault info' shows the id there. \
                             With it the vault is added as an existing one that opens with the key on your phone, and \
                             those two questions are not asked."
                        ))
                )
                .subcommand(
                    Command::new("use")
                        .about("Make a vault the active one used by default.")
                        .alias("switch")
                        .arg(arg!(<NAME> "Vault name."))
                )
                .subcommand(
                    Command::new("remove")
                        .about("Remove a vault from the configuration. The vault file is not deleted.")
                        .arg(arg!(<NAME> "Vault name."))
                )
                .subcommand(
                    Command::new("rename")
                        .about("Rename a vault.")
                        .arg(arg!(<OLD_NAME> "Current vault name."))
                        .arg(arg!(<NEW_NAME> "New vault name."))
                )
                .subcommand(
                    Command::new("info")
                        .about("Show details of a vault. Defaults to the active vault.")
                        .arg(arg!([NAME] "Vault name."))
                )
                .subcommand(
                    Command::new("kdf")
                        .about("Show a vault's key derivation settings, or change them with --upgrade. Defaults to the active vault.")
                        .arg(arg!([NAME] "Vault name."))
                        .arg(arg!(--upgrade "Set the key derivation to the current default and save the vault. The master password, the keyfile and the second factor stay the same.").action(ArgAction::SetTrue))
                        .arg(arg!(--memory <MIB> "With --upgrade: the memory in MiB, in place of the default's.").value_parser(clap::value_parser!(u64)).requires("upgrade"))
                        .arg(arg!(--passes <COUNT> "With --upgrade: the number of passes, in place of the default's.").value_parser(clap::value_parser!(u64)).requires("upgrade"))
                        .arg(arg!(--lanes <COUNT> "With --upgrade: the number of lanes, in place of the default's.").value_parser(clap::value_parser!(u32)).requires("upgrade"))
                )
        )
        .subcommand(
            Command::new("add")
                .about("Adds an item to the vault. Without arguments adds a new credential, use -p to add a payment card and -n to add a secure note.")
                .arg(arg!(
                    -p --payments "Add a payment card."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -n --notes "Add a secure note."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -o --otp "Add a One Time Password authorizer."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -g --generate "Generate the password to be saved."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -l --clipboard "Get the password to save from the clipboard."
                ).action(ArgAction::SetTrue))
        )
        .subcommand(
            Command::new("edit")
                .about("Edit an entry.")
                .arg(arg!(-c --credentials "Edit credentials.").action(ArgAction::SetTrue).requires("search"))
                .arg(arg!(-p --payments "Edit payment cards.").action(ArgAction::SetTrue))
                .arg(arg!(-n --notes "Edit secure notes.").action(ArgAction::SetTrue))
                .arg(arg!(-o --otp "Edit One Time Password authorizer.").action(ArgAction::SetTrue))
                .arg(arg!(<REGEXP> "The regular expression used to search services whose credentials to edit.").group("search").required(false))
                .arg_required_else_help(true)
        )
        .subcommand(
            Command::new("csv")
                .about("Imports credentials, or with -p, -n and -o payment cards, secure notes and one time password (OTP) entries, from a CSV file.")
                .arg(arg!(
                    -p --payments "Import payment cards from a file written by 'export -p'. Columns: name, number and expiry (MM/YYYY); optionally name_on_card, cvv, color and the billing address (billing_street, billing_zip, billing_city, billing_state, billing_country)."
                ).action(ArgAction::SetTrue).conflicts_with_all(["notes", "otp"]))
                .arg(arg!(
                    -n --notes "Import secure notes from a file written by 'export -n'. Columns: title and note."
                ).action(ArgAction::SetTrue).conflicts_with("otp"))
                .arg(arg!(
                    -o --otp "Import one time password (OTP) entries. Columns: label and secret; optionally issuer, algorithm, period, digits and website."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -d --duplicates "Import also the rows whose entry is already in the vault. They are skipped by default: a credential with the same title and username, a payment card with the same name and number, a secure note with the same title and content, an OTP entry with the same label and issuer."
                ).action(ArgAction::SetTrue))
                .arg(arg!(<FILE_PATH> "The CSV file to import."))
        )
        .subcommand(
            Command::new("delete")
                .about("Deletes one or more entries.")
                .arg(arg!(
                    -c --credentials "Delete credentials."
                ).action(ArgAction::SetTrue).requires("search"))
                .arg(arg!(
                    -p --payments "Delete payment cards."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -n --notes "Delete secure notes."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -o --otp "Delete One Time Password authorizer."
                ).action(ArgAction::SetTrue))
                .arg(arg!(<REGEXP> "The regular expression used to search services whose credentials to delete.").group("search").required(false))
                .arg_required_else_help(true)
        )
        .subcommand(
            Command::new("show")
                .about("Shows one or more entries.")
                .arg(arg!(
                    -v --verbose "Verbosely display matches table in clear text."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -p --payments "Shows payment cards."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -o --otp "Shows one time passwords (OTPs)"
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -n --notes "Shows secure notes."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -c --credentials "Shows credentials by searching with the specified regular expression."
                ).action(ArgAction::SetTrue).requires("search"))
                .arg(arg!(
                    --out "Print password to stdout instead of copying to clipboard. This is an agent-facing reveal: the entry's 'agent' attribute (never|ask|allow, default never) applies and restricted entries are withheld."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    --plain "Render tables without borders for narrower output."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    --once "With -o, print the single matching OTP code to stdout and exit (no clipboard, no countdown). Errors if zero or multiple authorizers match. The code is valid only briefly. The entry's 'agent' attribute (never|ask|allow, default never) applies."
                ).action(ArgAction::SetTrue))
                .arg(arg!(<REGEXP> "Regular expression used to search services to show.").group("search").required(false))
                .arg_required_else_help(true)
        )
        .subcommand(
            Command::new("list")
                .about("Lists entries from the vault for scripting and automation. WARNING: outputs passwords to stdout. Secret fields follow each entry's 'agent' attribute (never|ask|allow, default never): restricted entries come back redacted.")
                .arg(arg!(
                    --json "Output as JSON"
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -v --verbose "Show full details in plain text output."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -p --payments "List payment cards."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -n --notes "List secure notes."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -o --otp "List TOTP entries."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -c --credentials "List credentials (default)."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    --code "With -o, output the currently generated TOTP code for each match instead of the stored secret. Codes are valid only briefly (see valid_for_seconds)."
                ).action(ArgAction::SetTrue))
                .arg(arg!(<REGEXP> "Regular expression to filter entries.").required(false))
        )
        .subcommand(
            Command::new("lock")
                .about("Lock a vault by removing its stored master password and revoking its session-agent sessions. Use --all to lock every vault.")
                .arg(arg!(
                    --all "Lock all configured vaults."
                ).action(ArgAction::SetTrue))
        )
        .subcommand(
            Command::new("unlock")
                .about("Unlock a vault: open it and store the master password in the keychain. With --session, hold the unlock factors in the session agent instead (memory only).")
                .arg(arg!(
                    -o --otp "Legacy alias for --vault totp, the vault that held the one-time passwords before multi-vault support."
                ).action(ArgAction::SetTrue))
                .arg(
                    arg!(--session [SECS] "Hold the vault's unlock factors in the running passlane-agent (memory only, nothing in the keychain) for SECS seconds (default 3600, the one-hour tier, capped by the agent). Starts the agent when none is running and a default socket path is in use.")
                        .num_args(0..=1)
                        .default_missing_value("3600")
                        .value_parser(clap::value_parser!(u64))
                )
        )
        .subcommand(
            Command::new("sessions")
                .about("Manage the in-memory sessions held by the passlane session agent: unlock factors and timed approvals that live until expiry, revoke or lock. See docs/features/session-agent.md.")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(
                    Command::new("list")
                        .about("List the agent's live sessions (id, vault, grant, scope, expiry).")
                )
                .subcommand(
                    Command::new("revoke")
                        .about("Revoke sessions: one by id (or its short prefix), a vault's with the --vault flag, or all with 'revoke all'.")
                        .arg(arg!(<TARGET> "Session id (or short prefix from 'sessions list'), or 'all'."))
                )
                .subcommand(
                    Command::new("lock")
                        .about("Lock the session agent: revoke every session it holds (the agent keeps running).")
                )
        )
        .subcommand(
            Command::new("passwd")
                .about("Change the master password of the vault.")
                .arg(arg!(
                    -o --otp "Legacy alias for --vault totp, the vault that held the one-time passwords before multi-vault support."
                ).action(ArgAction::SetTrue))
        )
        .subcommand(
            Command::new("hwkey")
                .about("Manage the vault's second factor: a hardware key (e.g. a YubiKey) or a phone-held key, protecting the vault with challenge-response.")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(
                    Command::new("add")
                        .about("Enrol a second factor for the vault: a hardware key, or with --phone a key held by the Passlane app on your phone.")
                        .long_about(
                            "Without --phone, enrolls one of the connected key's HMAC-SHA1 challenge-response slots \
                             (program it first with e.g. 'ykman otp chalresp'). The vault then opens only with the master \
                             password (and keyfile) plus that key; every save needs a touch.\n\nWith --phone, the Passlane app on your phone creates and holds the challenge-response secret — it never \
                             exists on this computer — and every open and save asks the phone for an approval over the \
                             link transport (a QR code to scan, or a link to relay). The app shows a recovery sheet; \
                             the key is not enrolled until you scan that sheet back in the app. With no phone \
                             paired yet, this command pairs the app first (or pair it yourself beforehand with \
                             'passlane approvals pair'). The approval page approves reveals and holds no vault key. See \
                             docs/features/phone-held-key.md."
                        )
                        .arg(
                            arg!(
                                --phone "Enrol a key held by the Passlane app on your phone instead of a hardware key: the paired phone, or when none is paired the phone this command pairs first."
                            ).action(ArgAction::SetTrue).conflicts_with_all(["slot", "serial"])
                        )
                        .arg(arg!(
                            --slot <SLOT> "Challenge-response slot to use (1 or 2)."
                        ).value_parser(["1", "2"]))
                        .arg(arg!(
                            --serial <SERIAL> "Serial number of the key to enroll, when several are connected."
                        ).value_parser(clap::value_parser!(u32)))
                        .arg(arg!(
                            --page <URL> "Approval page base URL — the domain the pairing link for the app rides on, used when --phone has to pair the device first. Defaults to $PASSLANE_APPROVAL_PAGE, then https://approve.northernpeaks.dev."
                        ).conflicts_with_all(["slot", "serial"]).requires("phone"))
                        .arg(arg!(
                            --approver <LABEL> "Name of the paired phone that should hold the key. Defaults to the only paired phone; with several, you are asked."
                        ).conflicts_with_all(["slot", "serial"]).requires("phone"))
                        .arg(
                            phone_label_arg()
                                .conflicts_with_all(["slot", "serial", "approver"])
                                .requires("phone"),
                        )
                        .arg(
                            computer_name_arg()
                                .conflicts_with_all(["slot", "serial", "approver"])
                                .requires("phone"),
                        )
                )
                .subcommand(
                    Command::new("remove")
                        .about("Remove the second factor from the vault: the hardware key or the phone-held key.")
                        .arg(arg!(
                            --secret "Recover with a backed-up secret instead of the enrolled factor: the HMAC-SHA1 slot secret of the hardware key, or the secret on the phone-held key's recovery sheet (lost key or phone)."
                        ).action(ArgAction::SetTrue))
                )
                .subcommand(
                    Command::new("use")
                        .about("Record a second factor the vault already has, set up on another computer: with --phone the key on your phone, otherwise a connected hardware key. The vault file is not changed.")
                        .long_about(
                            "For a vault that is registered on this computer without its second factor, so that every \
                             open fails with 'Incorrect key'. The factor is proved by opening the vault with it once \
                             (one approval on your phone, or a touch of the hardware key) and only then recorded; \
                             nothing in the vault file is changed. With --phone, this command pairs the \
                             phone first when none is paired on this computer. The phone finds the key by an id made \
                             from the path of the vault file. When the file is at another path here than on the \
                             computer where the key was created, give that id with --vault-id: 'passlane vault info' \
                             shows it there."
                        )
                        .arg(
                            arg!(
                                --phone "The key on your phone instead of a hardware key: the paired phone, or when none is paired the phone this command pairs first."
                            ).action(ArgAction::SetTrue).conflicts_with_all(["slot", "serial"])
                        )
                        .arg(arg!(
                            --slot <SLOT> "Challenge-response slot of the hardware key (1 or 2)."
                        ).value_parser(["1", "2"]))
                        .arg(arg!(
                            --serial <SERIAL> "Serial number of the hardware key, when several are connected."
                        ).value_parser(clap::value_parser!(u32)))
                        .arg(arg!(
                            --page <URL> "Approval page base URL — the domain the pairing link for the app rides on, used when --phone has to pair the device first. Defaults to $PASSLANE_APPROVAL_PAGE, then https://approve.northernpeaks.dev."
                        ).conflicts_with_all(["slot", "serial"]).requires("phone"))
                        .arg(arg!(
                            --approver <LABEL> "Name of the paired phone that holds the key. Defaults to the only paired phone; with several, you are asked."
                        ).conflicts_with_all(["slot", "serial"]).requires("phone"))
                        .arg(
                            vault_id_arg()
                                .conflicts_with_all(["slot", "serial"])
                                .requires("phone"),
                        )
                        .arg(
                            phone_label_arg()
                                .conflicts_with_all(["slot", "serial", "approver"])
                                .requires("phone"),
                        )
                        .arg(
                            computer_name_arg()
                                .conflicts_with_all(["slot", "serial", "approver"])
                                .requires("phone"),
                        )
                )
                .subcommand(
                    Command::new("status")
                        .about("Show the enrolled second factor (hardware key or phone-held key) and connected keys.")
                )
        )
        .subcommand(
            Command::new("export")
                .about("Exports the vault contents to a CSV file.")
                .arg(arg!(
                    -p --payments "Export payment cards."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -n --notes "Export secure notes."
                ).action(ArgAction::SetTrue))
                .arg(arg!(
                    -o --otp "Export one time password (OTP) entries, with their secrets."
                ).action(ArgAction::SetTrue))
                .arg(arg!(<file_path> "The CSV file to export to."))
        )
        .subcommand(
            Command::new("gen")
                .about("Generate a random password and copy it to the clipboard.")
                .arg(arg!(
                    --out "Print password to stdout instead of copying to clipboard."
                ).action(ArgAction::SetTrue))
        )
        .subcommand(
            Command::new("approve")
                .about("Verify an approval response pasted from the approval page and release the pending request it answers.")
                .long_about("Verifies the response envelope against the keys of your paired phone or the approval page (replay-protected, request-id matched), then releases the pending request: an Allow turns into a grant the original command consumes on re-run. At a terminal the response is pasted at a prompt (one that does not echo it, on macOS and Linux). Without a terminal it is read from standard input: 'passlane approve --response -', or just 'passlane approve'. '--response @FILE' reads it from a file and removes the file. Giving the response itself as the argument still works and is deprecated.")
                .arg(arg!(
                    --response [RESPONSE] "Where the response is: '-' (or no value) for standard input, or @FILE for a file that is removed once read. Omit it at a terminal to paste the response at a prompt."
                ).required(false).num_args(0..=1).default_missing_value("-"))
        )
        .subcommand(
            Command::new("approvals")
                .about("Manage what approves requests: pair the Passlane app on your phone or enroll the approval page, list, rename and remove them, inspect pending requests.")
                .subcommand_required(true)
                .arg_required_else_help(true)
                .subcommand(
                    Command::new("pair")
                        .about("Pair the Passlane app on your phone with this computer (SPEC §5: QR-borne pairing secret, mutual confirmation codes).")
                        .long_about(
                            "Prints a pairing link and terminal QR for the passlane app. The app scans it, \
                             both sides show two confirmation codes, and its sealed pairing response is \
                             pasted back here; the phone is paired only after the mutual code is \
                             confirmed. The pairing secret and the request envelope ride the URL \
                             fragment, so the domain never sees either. To approve reveals without the app \
                             there is the approval page: 'passlane approvals enroll'."
                        )
                        .arg(arg!(
                            --page <URL> "Approval page base URL — the domain the pairing link rides on. Defaults to $PASSLANE_APPROVAL_PAGE, then https://approve.northernpeaks.dev."
                        ))
                        .arg(phone_label_arg())
                        .arg(computer_name_arg())
                )
                .subcommand(
                    Command::new("enroll")
                        .about("Enroll the approval page, which approves reveals and holds no vault key (SPEC §6: ECDH key + passkey binding ceremony).")
                        .long_about("Prints an enrollment link for the approval page. The page enrolls a WebCrypto ECDH encryption key and a WebAuthn passkey, and its passkey signs SHA-256(enrollment_nonce ‖ ECDH public key); the pasted enrollment response is verified, and both keys are stored, before any approval travels.")
                        .arg(arg!(
                            --page <URL> "Approval page base URL. Defaults to $PASSLANE_APPROVAL_PAGE, then https://approve.northernpeaks.dev."
                        ))
                )
                .subcommand(
                    Command::new("list")
                        .about("List the paired phones, the approval page and this computer's name and key id.")
                )
                .subcommand(
                    Command::new("pending")
                        .about("List pending approval requests and their state.")
                )
                .subcommand(
                    Command::new("link")
                        .about("Print the link of a still-pending request again, to relay it to your phone or the approval page (open and save requests of a phone-held key included).")
                        .arg(arg!(<RID> "Request id, or its first characters as 'approvals pending' shows them."))
                )
                .subcommand(
                    Command::new("rename")
                        .about("Rename a paired phone or the approval page. A phone's keys stay, so vaults whose key it holds keep working.")
                        .arg(arg!(<OLD> "Current name, as 'approvals list' shows it."))
                        .arg(arg!(<NEW> "New name.").value_parser(approvals::valid_label))
                )
                .subcommand(
                    Command::new("remove")
                        .about("Remove a paired phone or the approval page. This computer then opens a vault whose key the phone holds only with the recovery sheet, or once the phone is paired again.")
                        .arg(arg!(<LABEL> "Name of the phone or page, as 'approvals list' shows it."))
                )
        )
        .subcommand(
            Command::new("repl")
                .about("Launch the interactive REPL session.")
        )
        .subcommand(
            Command::new("completions")
                .about("Generate shell completions and save to ~/.passlane/. Shows the line to add to your shell rc file.")
                .arg(arg!([SHELL] "Target shell (bash, zsh, fish). Auto-detected from $SHELL if omitted."))
        )
}

/// The vault a command targets: the --vault flag or $PASSLANE_VAULT first,
/// then the legacy unlock -o / passwd -o alias for the migrated TOTP vault.
fn explicit_vault(matches: &clap::ArgMatches) -> Option<String> {
    if let Some(name) = matches.get_one::<String>("vault") {
        return Some(name.clone());
    }
    match matches.subcommand() {
        Some(("unlock", sub)) | Some(("passwd", sub))
            if sub.get_one::<bool>("otp").map_or(false, |v| *v) =>
        {
            Some("totp".to_string())
        }
        _ => None,
    }
}

/// Of the vault-management commands only `vault kdf` needs the resolved
/// vault: without a name it works on it, and may write it, so an unknown
/// `--vault` name is an error and does not turn into another vault. With a
/// name and no `--vault` it needs no active vault.
fn vault_command_needs_vault(matches: &clap::ArgMatches) -> bool {
    matches
        .subcommand_matches("vault")
        .and_then(|vault| vault.subcommand_matches("kdf"))
        .is_some_and(|kdf| !kdf.contains_id("NAME") || explicit_vault(matches).is_some())
}

/// The error line of a failed command, for stderr: the text of the error
/// unchanged, in the error colour when stderr may carry colour.
fn error_line(error: &dyn std::fmt::Display) -> String {
    ui::style::error(ui::style::Stream::Stderr, &error.to_string())
}

fn main() {
    // A prompt that got no answer — Ctrl+C, Esc, no terminal — ends the
    // command here: one line on stderr and the stop's exit code.
    if let Err(stop) = ui::cancel::catch(run) {
        eprintln!("{}", error_line(&stop.message()));
        std::process::exit(stop.exit_code());
    }
}

fn run() {
    env_logger::init();
    let matches = cli().get_matches();
    // One colour switch for every prompt (NO_COLOR, TERM=dumb, stderr not
    // a terminal), set before anything can ask a question.
    ui::style::install();
    // Whether approvals show their link and their QR code: --link and
    // --no-qr, or their environment variables.
    approvals::display::install(approvals::display::DisplayOptions::resolve(
        matches.get_flag("link"),
        matches.get_flag("no-qr"),
        |name| env::var_os(name),
    ));
    // What this computer calls itself to a phone it pairs: --name.
    approvals::computer::install(computer_name_option(&matches));

    // Migrate the pre-multi-vault configuration before anything reads it.
    if let Err(e) = vault_registry::migrate_legacy() {
        eprintln!("{}", error_line(&e));
        std::process::exit(1);
    }
    // Pick the target vault up front so every action, including the REPL,
    // works on the same vault. An explicitly named vault must resolve or the
    // command aborts; the implicit (active) vault may be missing for commands
    // like init or gen, which surface the error later via current().
    // Vault-management commands, vault-independent commands and the REPL are
    // exempt: a stale --vault/PASSLANE_VAULT name must not lock the user out
    // of the very commands ('vault list', 'vault add', 'init') that fix the
    // situation — and inside the REPL, 'vault use <name>' recovers. Exempted
    // commands fall back to the active (or only) vault when the explicit
    // name doesn't resolve.
    let subcommand = matches.subcommand().map(|(name, _)| name);
    // No subcommand at all means help output (or the bare REPL): never gate
    // that on vault resolution, so 'passlane --vault bogus' still shows help.
    let needs_vault = match subcommand {
        Some("vault") => vault_command_needs_vault(&matches),
        Some("init" | "gen" | "completions" | "repl" | "approvals" | "approve" | "sessions") => {
            false
        }
        // 'lock --all' is about every vault and the session agent, not
        // about one vault: it runs with none registered or none active.
        Some("lock") => !matches
            .subcommand_matches("lock")
            .is_some_and(|lock| lock.get_flag("all")),
        Some(_) => true,
        None => false,
    };
    if let Some(name) = explicit_vault(&matches) {
        if let Err(e) = vault_registry::init_current(Some(name.as_str())) {
            if needs_vault {
                eprintln!("{}", error_line(&e));
                std::process::exit(1);
            }
            eprintln!(
                "Warning: ignoring the unknown vault '{}' — using the active vault instead.",
                name
            );
            let _ = vault_registry::init_current(None);
        }
    } else if let Err(e) = vault_registry::init_current(None) {
        // Fail fast with the actionable resolution error (e.g. "several
        // vaults are configured and none is active") instead of letting the
        // command die later on the generic "No vault selected".
        if needs_vault {
            eprintln!("{}", error_line(&e));
            std::process::exit(1);
        }
    }
    enum RoutedAction {
        Action(Box<dyn Action>),
        UnlockingAction(Box<dyn UnlockingAction>),
    }

    let action = match matches.subcommand() {
        Some(("init", sub_matches)) => RoutedAction::Action(Box::new(InitAction {
            phone_label: sub_matches.get_one::<String>("label").cloned(),
        })),
        Some(("vault", sub_matches)) => {
            RoutedAction::Action(Box::new(VaultAction::new(sub_matches)))
        }
        Some(("add", sub_matches)) => {
            RoutedAction::UnlockingAction(Box::new(AddAction::new(sub_matches)))
        }
        Some(("show", sub_matches)) => {
            RoutedAction::UnlockingAction(Box::new(ShowAction::new(sub_matches)))
        }
        Some(("list", sub_matches)) => {
            RoutedAction::UnlockingAction(Box::new(ListAction::new(sub_matches)))
        }
        Some(("delete", sub_matches)) => {
            RoutedAction::UnlockingAction(Box::new(DeleteAction::new(sub_matches)))
        }
        Some(("csv", sub_matches)) => {
            RoutedAction::UnlockingAction(Box::new(ImportCsvAction::new(sub_matches)))
        }
        Some(("lock", sub_matches)) => RoutedAction::Action(Box::new(LockAction::new(
            sub_matches.get_one::<bool>("all").map_or(false, |v| *v),
        ))),
        Some(("unlock", sub_matches)) => RoutedAction::Action(Box::new(UnlockAction::new(
            sub_matches.get_one::<u64>("session").copied(),
        ))),
        Some(("passwd", _)) => RoutedAction::Action(Box::new(ChangePasswordAction::new())),
        Some(("sessions", sub_matches)) => {
            let action: Box<dyn Action> = match sub_matches.subcommand() {
                Some(("list", _)) => Box::new(SessionsListAction::new()),
                Some(("revoke", revoke_matches)) => {
                    // The global --vault flag scopes 'revoke all' to one
                    // vault; plain 'revoke all' drops everything.
                    let vault = revoke_matches.get_one::<String>("vault").cloned();
                    let target = revoke_matches
                        .get_one::<String>("TARGET")
                        .cloned()
                        .unwrap_or_else(|| "all".to_string());
                    Box::new(SessionsRevokeAction::new(target, vault))
                }
                Some(("lock", _)) => Box::new(SessionsLockAction::new()),
                _ => Box::new(PrintHelpAction::new(cli())),
            };
            RoutedAction::Action(action)
        }
        Some(("hwkey", sub_matches)) => {
            RoutedAction::Action(Box::new(HwKeyAction::new(sub_matches)))
        }
        Some(("approve", sub_matches)) => {
            RoutedAction::Action(Box::new(ApproveAction::new(sub_matches)))
        }
        Some(("approvals", sub_matches)) => {
            RoutedAction::Action(Box::new(ApprovalsAction::new(sub_matches)))
        }
        Some(("export", sub_matches)) => {
            RoutedAction::UnlockingAction(Box::new(ExportAction::new(sub_matches)))
        }
        Some(("edit", sub_matches)) => {
            RoutedAction::UnlockingAction(Box::new(EditAction::new(sub_matches)))
        }
        Some(("gen", sub_matches)) => {
            RoutedAction::Action(Box::new(GeneratePasswordAction::new(sub_matches)))
        }
        Some(("completions", sub_matches)) => {
            let shell = sub_matches.get_one::<String>("SHELL").cloned();
            RoutedAction::Action(Box::new(CompletionsAction::new(shell, cli())))
        }
        Some(("repl", _)) => {
            // The REPL opens no vault up front: its cache is refreshed the
            // way every command's used to be.
            completion_cache::refresh_if_stale();
            repl::start_repl();
            return;
        }
        _ => {
            if env::args().len() == 1 {
                repl::start_repl();
                return;
            } else {
                RoutedAction::Action(Box::new(PrintHelpAction::new(cli())))
            }
        }
    };
    // A command that opens the vault brings the completion cache up to
    // date from that vault after the unlock, with no keychain read. Every
    // other command refreshes a stale cache here, as before (the refresh
    // is skipped without a terminal and while a session serves the vault).
    if matches!(action, RoutedAction::Action(_)) {
        completion_cache::refresh_if_stale();
    }
    match action {
        RoutedAction::Action(action) => {
            action
                .run()
                .map(|msg| println!("{}", msg))
                .unwrap_or_else(|e| {
                    eprintln!("{}", error_line(&e));
                    std::process::exit(1);
                });
        }
        RoutedAction::UnlockingAction(action) => {
            action
                .execute()
                .map(|msg| println!("{}", msg.unwrap_or("".to_string())))
                .unwrap_or_else(|e| {
                    eprintln!("{}", error_line(&e));
                    std::process::exit(1);
                });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name_of(args: &[&str]) -> Result<Option<String>, clap::Error> {
        cli()
            .try_get_matches_from(args)
            .map(|matches| computer_name_option(&matches))
    }

    #[test]
    fn every_command_that_pairs_takes_the_computer_s_name() {
        for args in [
            &["passlane", "approvals", "pair", "--name", "Study iMac"][..],
            &["passlane", "init", "--name", "Study iMac"],
            &["passlane", "vault", "add", "work", "--name", "Study iMac"],
            &[
                "passlane",
                "hwkey",
                "add",
                "--phone",
                "--name",
                "Study iMac",
            ],
            &[
                "passlane",
                "hwkey",
                "use",
                "--phone",
                "--name",
                "Study iMac",
            ],
        ] {
            assert_eq!(
                name_of(args).unwrap().as_deref(),
                Some("Study iMac"),
                "{args:?}"
            );
        }
    }

    #[test]
    fn without_the_option_there_is_no_name_from_the_command_line() {
        for args in [
            &["passlane", "approvals", "pair"][..],
            &["passlane", "approvals", "list"],
            &["passlane", "vault", "add", "work"],
            &["passlane"],
        ] {
            assert_eq!(name_of(args).unwrap(), None, "{args:?}");
        }
    }

    #[test]
    fn the_computer_s_name_is_trimmed_and_checked() {
        let args = ["passlane", "approvals", "pair", "--name", "  Study iMac "];
        assert_eq!(name_of(&args).unwrap().as_deref(), Some("Study iMac"));
        for bad in ["", "  ", "a\nb", &"n".repeat(65)] {
            assert!(
                name_of(&["passlane", "approvals", "pair", "--name", bad]).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn the_name_and_the_phone_s_label_are_separate_options() {
        let matches = cli()
            .try_get_matches_from([
                "passlane",
                "approvals",
                "pair",
                "--label",
                "Work phone",
                "--name",
                "Study iMac",
            ])
            .unwrap();
        assert_eq!(
            computer_name_option(&matches).as_deref(),
            Some("Study iMac")
        );
        let (_, approvals) = matches.subcommand().unwrap();
        let (_, pair) = approvals.subcommand().unwrap();
        assert_eq!(
            pair.get_one::<String>("label").map(String::as_str),
            Some("Work phone")
        );
    }

    #[test]
    fn vault_kdf_does_not_go_past_an_unknown_vault_name() {
        let needs =
            |args: &[&str]| vault_command_needs_vault(&cli().try_get_matches_from(args).unwrap());
        assert!(needs(&["passlane", "vault", "kdf"]));
        assert!(needs(&["passlane", "--vault", "x", "vault", "kdf"]));
        assert!(needs(&["passlane", "--vault", "x", "vault", "kdf", "work"]));
        // The commands that repair a stale name keep working.
        assert!(!needs(&["passlane", "--vault", "x", "vault", "list"]));
        assert!(!needs(&["passlane", "--vault", "x", "vault", "info"]));
        if std::env::var_os("PASSLANE_VAULT").is_none() {
            assert!(!needs(&["passlane", "vault", "kdf", "work"]));
        }
    }

    #[test]
    fn a_hardware_key_enrollment_takes_no_computer_name() {
        assert!(name_of(&["passlane", "hwkey", "add", "--name", "Study iMac"]).is_err());
    }
}
