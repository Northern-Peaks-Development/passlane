# Changelog

## [Unreleased]

**Passlane for iPhone is in testing.** The app opens your KeePass vault on the phone, behind Face ID and with AutoFill. With this release it is also the second factor of a vault on your computer, and the place where you approve what AI agents and scripts may read. [northernpeaks.dev/passlane](https://northernpeaks.dev/passlane/) says how to take part in the test.

### Upgrading from 4.0.0

Your vaults and `~/.passlane` stay as they are, and nothing has to be converted. That includes the key derivation settings of your vaults: `passlane vault kdf --upgrade` is there if you want the default of new vaults for an existing one. What to do:

- **Scripts and agents that read secrets: set the `agent` attribute of the entries they use.** Every entry now has an agent policy, `never`, `ask` or `allow`, and an entry without one counts as `never`: programs see that it exists and not its secrets. This covers `list` with `--json`, `-v`, `-p`, `-n` or `--code`, `show --out`, `show -o --once`, `export`, and every command that runs without a terminal. For a credential, run `passlane edit <regexp>`, answer yes to `Configure advanced fields?` and add the custom attribute `agent` with the value `allow`; for payment cards, notes and one-time passwords, set it in another KeePass client. Your own use at the terminal is not limited. See `docs/features/agent-approvals.md`.
- **Scripts that parse `list --json`:** a withheld field is `null`, entries have a new `agent` field, and an empty `url`, `note` or `expiry_time` is left out where it was `null`.
- **Scripts that read stdout:** `Unlocking vault...` goes to stderr now. Remove any code that skips that line.
- **Scripts that answer prompts (`expect`):** the password prompt reads `Master password of vault 'work':` (it read `Please enter master password of vault 'work'`). `add` opens the vault before it asks for the entry's fields. The questions of `init` and `vault add` have new texts and a new order.
- **Scripts that import CSV files:** a row whose entry is already in the vault is skipped; add `--duplicates` to import every row. The result line reads `Imported 1 entry` for one, and `Imported 2 entries, skipped 1 already in the vault` when rows were skipped.
- **Scripts that export:** give the path of a regular file. A symbolic link is refused on macOS and Linux.
- **Jobs without a terminal:** a command that would have to ask something ends with an error and does not wait. Run `passlane unlock` once, or `passlane unlock --session` for a limited time. A vault whose second factor is a connected hardware key (a YubiKey) needs a touch every time, so such a job cannot open it.
- **`hwkey remove`** asks for a confirmation and needs a terminal.
- **`delete` with the answer `a`** deletes the listed entries, of every type, after a confirmation.
- **Windows and Linux: run `passlane unlock` again.** The master password is now kept in Credential Manager and in the Secret Service. On a Linux system without a Secret Service use `passlane unlock --session`.
- **Shell completion:** run `passlane completions` again for the new commands.
- **Building from source:** Rust 1.89 or later, and on Linux a C compiler. `passlane-agent` is a program of its own: `cargo build --release -p passlane -p passlane-agent`.

4.0.0 had no pairing and no session agent, so there is nothing to pair again. **If you ran a build of `master` between the releases:** update the Passlane app and passlane together, reload the approval page if you use it, and restart `passlane-agent`. Paired phones stay paired; a new pairing or enrollment needs both sides from this release.

### New

- **A key held by your phone** as a vault's second factor. `passlane hwkey add --phone` pairs the Passlane app if needed and has it create the key, which never exists on the computer; `init` and `vault add` offer it as the default second factor. Every open and every save is then approved on the phone: scan the QR code, approve, paste the response. A time limit chosen at the approval lets later commands open the vault without asking. The app shows a recovery sheet, and the key is enrolled only after the sheet has been scanned back; `hwkey remove --secret` recovers the vault with it when the phone is lost. `hwkey remove` is approved on the phone as a removal. See `docs/features/phone-held-key.md`.
  - `--link` (`PASSLANE_APPROVAL_LINK=1`) also prints the approval link and copies it to the clipboard; `--no-qr` (`PASSLANE_NO_QR=1`) prints the link in place of the QR code.
  - `approvals pair`, `list`, `rename` and `remove` manage paired phones. `--label` names a phone when it is paired, so several iPhones can be told apart. `--name` or `PASSLANE_COMPUTER_NAME` sets the name this computer gives the phone, `<user> on <host>` by default.
  - A second computer uses the same key on the same phone: pair the phone there, and add the vault with `vault add` (`Existing`, `Phone`). If the vault file is at another path there, give the vault id that `passlane vault info` shows on the first computer: `vault add <NAME> --vault-id <ID>`, or `hwkey use --phone --vault-id <ID>`. The app asks once whether that computer may use the key. `passlane hwkey use --phone` records the phone for a vault that is already registered on the computer without it, pairing it first when no phone is paired, and `passlane hwkey use` a connected hardware key; the vault file is not changed. An open that fails because the registry does not record the vault's second factor says so.
  - If a phone's pairing was removed on the computer and Phone Key in the app still lists the vault's key, pair the same phone again with `passlane approvals pair`: it opens the vault as before. The recovery sheet is for a phone that is lost, erased or replaced.
- **An agent policy on every entry:** `agent = never | ask | allow`, a KeePass custom attribute that other KeePass clients keep. An `ask` entry is revealed to a program after you approve the request: in the Passlane app, on the approval page, or at the terminal. `passlane approve` takes the response, at its prompt or from standard input (`--response -`, `--response @file`). `~/.passlane/approvals.log` records requests, decisions and reveals. See `docs/features/agent-approvals.md`.
- **The approval page**, `https://approve.northernpeaks.dev`, approves reveals from any browser with a passkey (`passlane approvals enroll`). It holds no vault key.
- **A session agent**, `passlane-agent`, for macOS and Linux. `passlane unlock --session [SECS]` holds a vault's unlock factors in memory for a limited time, one hour by default, and nothing is written to disk. `passlane sessions list`, `revoke` and `lock` manage the sessions; `passlane lock`, `vault rename` and `vault remove` end those of the vault. Commands ask the agent first, then the keychain, then you. The release archives for macOS and Linux hold `passlane-agent` next to `passlane`; the Windows archive holds `passlane` alone. See `docs/features/session-agent.md`.
- **The keychain on Windows and Linux:** `passlane unlock` stores the master password in Credential Manager, or in the Secret Service (GNOME Keyring, KWallet, KeePassXC). On a system without a keychain it says so and ends with an error. See `docs/features/keychain.md`.
- **Import and export of every entry type.** `csv -p`, `csv -n` and `csv -o` import payment cards, secure notes and one-time-password entries, and `export -o` exports the last. A file is checked whole before the vault is opened, and a bad row is named by its number. `export -p` has a column for each field of the billing address. See `docs/features/csv-import-export.md`.
- **`passlane vault kdf`** shows a vault's key derivation settings, and `passlane vault kdf --upgrade` sets the current default, or the values given with `--memory`, `--passes` and `--lanes`. The master password, the keyfile and the second factor stay the same. `vault info` shows the settings too, and a command that opens a vault below the default at a terminal says so, at most once a day. See `docs/features/key-derivation.md`.
- **One-time-password entries have a website:** `add -o` asks for it, `edit -o` changes it, `show -o` and `list -o` show it and search by it. It is stored in the entry's URL field.

### Changed

- **New vaults use Argon2id** with 32 MiB of memory, 6 passes and 2 lanes. Existing vaults keep their settings until you change them.
- **`init` and `vault add`** ask their questions in one order, under `Vault`, `Protection` and `Finish`, and end with a summary of the vault. A second factor that cannot be used does not end the command: the question is asked again. Locations and keyfiles may be given with `~`, in quotes or with `\ `, and creating a vault never replaces a file.
- **A save does not replace a vault file that something else changed meanwhile.** `add`, `edit` and `delete` open the vault again and continue on what it holds now; other commands end with a message, and are run again. Passlane keeps an empty lock file, `.<vault file name>.lock`, next to the vault.
- **`add` opens the vault first,** and `add`, `edit` and `delete` ask `Try to save again?` when a save fails, so what you typed is kept.
- **A keyfile is read once,** when the vault is opened, and the save uses what was read.
- **A hardware key that is not connected** is noticed before anything is asked, and the message names the vault and the key. `hwkey add` opens the vault before it asks for the slot.
- **`list -o --code`** goes on past an entry that cannot give a code. The row has `"code": null` and the reason in `error`.
- **Prompts check their answers:** a card's expiry month and year, and a one-time password's period (1 second or more), digits (1 to 10) and algorithm (SHA1, SHA256 or SHA512). `csv` applies the same rules.
- **A vault whose key derivation asks for more than 1 GiB of memory** (or 1000 passes, 64 lanes, 4,000,000,000 AES-KDF rounds) is refused with a message that says what to lower.
- **Colour** is off when `NO_COLOR` is set, with `TERM=dumb`, and when the output is not a terminal.
- **The REPL's `import` and `export`** take a file name with `~`, spaces or quotes.

### Fixed

- One-time codes have 6 digits for an entry whose `otpauth://` URL does not say how many.
- The label of a one-time-password entry is shown, searched and exported as text: `Example Mail`, not `Example%20Mail`. An entry that still shows `%20` was saved that way by an earlier `edit -o`; `edit -o` corrects it.
- An entry whose period or digit count gives no code is reported by name, and other entries are not affected.
- Ctrl+C or Esc at a prompt ends the command with `Cancelled.` and a non-zero exit code (130 for Ctrl+C).
- Ctrl+C works in the REPL after a password was copied to the clipboard.
- `hwkey remove --secret` takes a secret that is pasted as two lines (macOS and Linux).
- A vault file that cannot be read, for example while Dropbox is syncing it, is reported as that before the hardware key is asked for, after a few tries. A keyfile in a synced folder is tried again the same way, and the message names it.
- A missed touch of a hardware key is reported as such.
- Import and export errors name the file.

### For developers

- The code is split into crates, which are published with this release: `passlane-core` (the vault, the password generator and the hardware-key logic, without USB unless its `usb` feature is on), `passlane-approval` (the approval protocol, version 2; `crates/passlane-approval/SPEC.md`) and `passlane-agent`.
- `passlane-ffi` holds the bindings the iPhone app uses, and `make ios-framework` builds its library. See `docs/features/ios-framework.md`.
- `rust-toolchain.toml` names the compiler every build uses, and CI fails when `Cargo.lock` names a yanked version.
- `CONTRIBUTING.md` says how to contribute, and which crates need a signed contributor agreement.

## [4.0.0]

- **Breaking:** Add multi-vault support: manage any number of named vaults (`vault add`, `vault list`, `vault use`, `vault remove`, `vault rename`, `vault info`), switch with the global `--vault <NAME>` flag or `PASSLANE_VAULT` env var, and track the active vault. All entry types (credentials, payment cards, notes, TOTP) can now live in any vault. The pre-multi-vault config is migrated automatically on first run (main vault → `default`, TOTP vault → `totp`); `unlock -o`/`passwd -o` remain as legacy aliases for `--vault totp`
- Add hardware key (YubiKey) challenge-response as an additional unlock factor for the main vault
- Align the stored entry format with the KeePass entry model: credentials and payment cards are stored in custom fields instead of notes, improving compatibility with other KeePass clients
- Upgrade keepass-ng from 0.9 to 0.11. Existing vaults are upgraded in memory from KDBX 4.0 to KDBX 4.1 on open, so the first save after upgrading works (keepass-ng 0.11 only writes KDBX 4.1; the format is a superset of 4.0 that all current KeePass clients read). Verified round-trip with KeePassXC, including TOTP entries
- Fix: payment cards saved without a billing address no longer fail to load ("InvalidFormat" panic); card fields in the notes are now matched by name instead of line position, so notes reordered in another KeePass client still load, and an unparseable expiry skips the entry instead of panicking

## [3.2.0]

Security release: fixes all findings from a full-codebase security audit (see `docs/security-audit-2026-07-19.md`).

- Save the vault atomically (temp file + rename) so a crash mid-save can no longer corrupt the vault file
- Fail with a clear error when the vault file is missing (e.g. unmounted sync folder) instead of silently opening an empty vault
- Stop logging TOTP secrets in debug output
- **Breaking:** `list -o` no longer prints stored TOTP secrets unless `--verbose` is passed; use `list -o --code` for codes
- Create sensitive files (CSV exports, completion cache, REPL history, vault files) with owner-only permissions, and warn that exports are plaintext
- Fix password generator: restore missing `w`/`W` in alphabets, fix an off-by-one that excluded the last character of each character set, and guarantee every generated password contains all four character classes
- Fix: `add --clipboard` now actually rejects clipboard content that fails password validation
- Use the timed 20-second clipboard clear in `add` and payment-card `show`
- Fix `otpauth://` URL construction: correct the misspelled `algorithm` parameter (SHA256/SHA512 authorizers no longer silently fall back to SHA1) and percent-encode label, secret, and issuer
- Zeroize master passwords in memory during password changes; replace the unmaintained clipboard dependency with `arboard`; remove unused `magic-crypt`; run `cargo audit` in CI

## [3.1.0]

- Add scriptable, non-interactive TOTP code retrieval: `passlane list -o --code` prints the current codes (with `valid_for_seconds` in `--json`) and `passlane show -o --once` prints a single matching code to stdout for use in scripts
- Add a Claude agent skill (`.claude/skills/passlane`) that teaches an AI agent how to use passlane in automations, such as programmatically logging into websites and APIs

## [3.0.2]

- Accept Firefox-exported CSV in `passlane csv` import
- Make `show` output narrower. Add `--plain` option for plain non-table output.
- Fix: Accept lenient TOTP secrets when reading from Keepass files
- Fix: `show` now finds entries stored anywhere in the Keepass file, including at the root and in groups created by other Keepass clients. Search also matches against the entry title, not just the URL.
- Added `passwd` command to change the master password of the vault file.

## [3.0.1]

- Fix completions from the cached completions file (dynamic completion of credentialsgit)

## [3.0.0]

- Add interactive REPL mode
- Add `list` command for JSON output and scripting
- Add optional note field to credentials
- Add shell completion support for bash/zsh/fish, with dynamic completions for commands and saved service/username completions
- Show last 4 digits of card number in non-verbose payment cards table
- Clipboard auto-clear after 10 seconds and `--out` flag for show/gen commands
- Fix to ask master password only once when unlocking vault
- Fix zsh completion clearing input when no exact match
- Fix table layout

## [2.5.1]

- Fix to not clear the password prompt when editing a credential and skipping the password change

## [2.5.0]

- Added the init command to easily start using this tool
- Made the UI prompts more user friendly and look better

## [2.4.3]

- Added the edit command to edit entries in the vault
- Fixed a panic that occurred when generating passwords with running passlane without any options

## [2.4.2]

- Fix to validate all input from the command line to be stored (to remove all characters not allowed in Keepass XML)
- Show last modified date for each entry in the results tables
- Fix to store OTPs as protected values in the Keepass file

## [2.4.1]

(skipped)

## [2.4.0]

- Added support for TOTP (Time-based One-Time Password) codes
- Refactor the code base significantly

## [2.3.2]

- Switch to keepass-ng dependency

## [2.3.1]

- Fix to show a proper error message when entering incorrect master password
- Fix to initial creation of the Keepass file

## [2.3.0]

- Switch to Keepass storage format
- Remove online vault

## [2.2.2]

- Fix login

## [2.2.1]

- Fix to allow multiline notes
- Export of vault contents (credentials, secure notes, payment cards)

## [2.2.0]

- Added secure notes

## [2.1.1]

- Fixed to allow null values in the user account first name and last name. [#4](https://github.com/anssip/passlane/issues/4)

## [2.1.0]

- Added possibility to manage payment cards.

## [2.0.0]

- Introduced encryption keys.
- Added the possibility to keep the vault open (with `passlane unlock`) so that the master password is not prompted with every password query.
- Encryption keys are kept on client device, only the end user can decrypt and access sensitive password info.

## [1.0.1]

- Add ability to update the master password in the online vault. Changing the master password updates every credential with newly encrypted passwords.

## [1.0.0]

- Online vault at https://passlanevault.com
- Switch to use commands instead of options in the command line
- Generate & save at the same time using `passlane add -g`
- Delete should not ask master password
- `migrate` command to migrate from old format without iv

## [0.1.4]

- New feature: Show results in table when querying for passwords using `--gerp`
- New feature: Add possibility to delete passwords using `--delete`
- Fixed: "Failed: Unable to retrieve value from clipboard" --> prompt for the password to be saved

## [0.1.3]

- Add ability to save passwords entered by the user - not just saving of the previously genereted one from clipboard.
- Added `--verbose` option to show passwords when grepping with the `--g` option.
- Passwords prompt input no longer shows the entered passwords.

# [0.1.0]

- Initial release
