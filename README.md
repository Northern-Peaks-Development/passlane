# Passlane

![passlane-logo-small](https://github.com/anssip/passlane/assets/271711/6041f6fb-816f-43e9-b54c-325180addef1)

A password manager and authenticator CLI using Keepass as the storage backend. Your iPhone or a YubiKey can be a
vault's second factor, and you decide which entries AI agents and scripts may read. In addition to passwords, it supports
**authenticator functionality** with Timed One Time Passwords (TOTP), secure saving and managing of
**payment cards** and **secure notes**.

Passlane uses the Keepass encrypted file format for storing the data.

Passlane is written in Rust.

## Passlane for iPhone

Passlane for iPhone is not released yet: [northernpeaks.dev/passlane](https://northernpeaks.dev/passlane/) has the
news. What it will do:

- **Your KeePass vault on the phone.** Open the vault file you use on your computer with Face ID, and fill passwords
  and verification codes in Safari and other apps with AutoFill. The app never changes the vault file.
- **The phone as a vault's second factor.** The vault on your computer opens only after you approve it on the phone.
  See [Phone-held key unlock](#phone-held-key-unlock).
- **The phone as the approver of reveals.** An AI agent or a script gets an entry you set to `ask` only after you
  approve it. See [What agents and scripts may read](#what-agents-and-scripts-may-read).

The app will be on the App Store as a paid app that you buy once. It is made by Northern Peaks
Development Oy, and its source is not public. What it is built on is open: the vault is an ordinary KeePass file, and
the core that opens it and the protocol that carries approvals are in this repository, under
[GPL-3.0-or-later](LICENSE). The command line tool is free and does not need the app.

## Coming in the next release

These are on `master` and not in v4.0.0, the latest release. To use them now, [build from source](#to-compile-from-sources).

- **Phone-held key:** your iPhone holds a vault's second factor and approves every open and save (`passlane hwkey add --phone`)
- **Agent policy:** each entry says whether programs may read it: `never` (the default), `ask` or `allow`
- **Session agent:** `passlane unlock --session` holds a vault's unlock factors in memory for a limited time
- **Import and export of every entry type,** and a file imported a second time adds nothing
- **`passlane unlock` on Windows and Linux** keeps the master password in Credential Manager, or in the Secret Service
  where the Linux system has one

Upgrading from v4.0.0, then or with a build of `master`? **Scripts that read passwords need a change**: read
[Upgrading from 4.0.0](CHANGELOG.md#upgrading-from-400) first. The [full changelog](CHANGELOG.md) has everything else,
and the earlier releases.

## Features

- Keepass storage format which allows you to use the vault with other Keepass compatible applications
  - Supports KDB, KDBX3 and KDBX4 file formats
  - The keepass storage file can be optionally secured using a [key file](https://keepassxc.org/docs/) to provide additional protection
  - Optional second factor for a vault: a key held by your iPhone, or a hardware key (e.g. a YubiKey)
- Any number of named vaults, each with its own file, master password and second factor
- A policy on each entry that says whether AI agents and scripts may read it, with approval on your phone
- A session agent that holds a vault's unlock factors in memory for a limited time
- Generate and save passwords
- Full KeePass entry format for credentials: title, URL, note, tags, expiry date and custom attributes (custom fields) — all fields are visible in other KeePass compatible applications
- Add optional notes to credentials (useful when you have several accounts on the same service)
- Save and view payment card information
- Save and view secure notes
- Authenticator functionality with TOTP
- Import and export credentials, payment cards, secure notes and one time password entries as CSV files
- Clipboard auto-clear: passwords are automatically cleared from the clipboard after 20 seconds
- `--out` flag for scripting: output passwords to stdout instead of the clipboard
- Shell tab completion for bash, zsh, and fish with dynamic title/username suggestions
- REPL mode (interactive mode)

## Table of contents

- [Passlane for iPhone](#passlane-for-iphone)
- [Interactive Mode (REPL)](#interactive-mode-repl)
- [Installation](#installation)
  - [Windows](#windows)
- [Usage](#usage)
  - [First time setup](#first-time-setup)
  - [Hardware key (YubiKey) unlock](#hardware-key-yubikey-unlock)
  - [Phone-held key unlock](#phone-held-key-unlock)
  - [Locking and unlocking the vault](#locking-and-unlocking-the-vault)
  - [Multiple vaults](#multiple-vaults)
  - [Generating and saving passwords](#generating-and-saving-passwords)
  - [Using saved credentials](#using-saved-credentials)
  - [Payment cards](#payment-cards)
  - [Secure notes](#secure-notes)
  - [Authenticator functionality](#authenticator-functionality)
  - [Import from CSV](#import-from-csv) (and moving from 1Password, LastPass, Dashlane etc.)
  - [Export to CSV](#export-to-csv)
  - [Scripting and Automation](#scripting-and-automation)
    - [What agents and scripts may read](#what-agents-and-scripts-may-read)
    - [AI Agent Skill](#ai-agent-skill)
  - [Shell Completion](#shell-completion)
- [Syncing data to your devices](#syncing-data-to-your-devices)
- [Security](#security)
- [Contributing and licence](#contributing-and-licence)
- [Other Keepass compatible applications](#other-keepass-compatible-applications)

## Interactive Mode (REPL)

The easiest way to get started with Passlane is to simply run it:

```bash
passlane
```

This launches an interactive session where you can use all of Passlane's features with short, easy-to-remember commands. If this is your first time, Passlane will walk you through creating a vault automatically.

```
🔐 Passlane — interactive mode
Type 'help' for commands, 'quit' to exit.

passlane> show user@
Found 3 credentials:
+---+------------------+---------------------+
|   | Title            | Username/email      |
+===+==================+=====================+
| 0 | github.com       | user@example.com    |
| 1 | google.com       | user@gmail.com      |
| 2 | aws.amazon.com   | user@company.com   |
+---+------------------+---------------------+
> To show one of these credentials, please enter a row number from the table above: 0
Unlocking vault...
+----------------+----------------------+
| Title          | github.com           |
|----------------+----------------------|
| URL            | https://github.com   |
|----------------+----------------------|
| Username       | user@example.com     |
|----------------+----------------------|
| Tags           | work                 |
|----------------+----------------------|
| Expires        | -                    |
|----------------+----------------------|
| Last modified  | 23.08.2026 09:34     |
+----------------+----------------------+
Password copied to clipboard!

passlane> add card
Enter card name: ...

passlane> gen
kX9#mP2$vL5@nQ8w
Password copied to clipboard.

passlane> quit
```

### Available REPL commands

| Command                   | Description                             |
| ------------------------- | --------------------------------------- |
| `show [type] [pattern]`   | Show entries (default: all credentials) |
| `add [type]`              | Add a new entry (default: credential)   |
| `edit [type] [pattern]`   | Edit an existing entry                  |
| `delete [type] [pattern]` | Delete an entry                         |
| `gen`                     | Generate a random password              |
| `import [type] <file>`    | Import entries from a CSV file          |
| `export [type] <file>`    | Export entries to a CSV file            |
| `unlock`                  | Store the active vault's master password in the keychain |
| `lock`                    | Remove it from the keychain             |
| `vault [list]`            | List configured vaults                  |
| `vault use <name>`        | Switch the active vault                 |
| `status`                  | Show vault status                       |
| `completions`             | Show how to install shell completions   |
| `help [command]`          | Show help for a command                 |
| `quit` / `exit`           | Exit the session                        |

**Types:** `creds` (default), `cards`, `notes`, `otp` — with aliases like `cred`, `card`, `note`, `totp`, `payments`, `credentials`.

The REPL supports **tab completion** for commands and types, and **command history** (up/down arrows) that persists across sessions.

> **Note:** All REPL functionality is available as CLI subcommands (`passlane show`, `passlane add`, etc.). For example, to generate a password from the command line without entering the REPL, use `passlane gen`.

## Installation

1. Download the [latest release](https://github.com/Northern-Peaks-Development/passlane/releases)
2. Unpack the archive
3. Move the programs in it to a directory on your `$PATH`

v4.0.0's archives and `cargo install` give `passlane` alone; `passlane-agent` comes with the next release, and until
then it is [built from source](#to-compile-from-sources). From that release on, the archives for macOS and Linux hold two programs: `passlane`, and `passlane-agent`, the
[session agent](#session-agent-unlocking-memory-only-ssh-agent-style). Put both in the same directory: `passlane` looks
for the agent next to itself first. The Windows archive holds `passlane` alone, because the session agent runs on macOS
and Linux only.

### With cargo

```bash
cargo install passlane
# from the next release on, optional: cargo install passlane-agent   (the session agent, macOS and Linux)
```

Both build from source, so they need what the next section lists.

### To compile from sources

1. Install rust development environment: [rustup](https://rustup.rs)
2. On Linux, install the USB development packages needed by the hardware key support: `libusb-1.0-0-dev` and `libudev-dev` on Debian/Ubuntu, or `libusb-devel` and `systemd-devel` on Fedora, and a C compiler. macOS and Windows need no extra prerequisites.
3. Clone this repo
4. Run build: `cargo build --release -p passlane -p passlane-agent` (on Windows `cargo build --release`: the session agent does not run there)
5. Add the built binaries from `target/release` to your `$PATH`: `passlane` on Windows, or both `passlane` and `passlane-agent` on macOS and Linux

### Nix

Run with nix - following launches the interactive REPL:

```bash
nix run github:Northern-Peaks-Development/passlane
```

To generate a password directly:

```bash
nix run github:Northern-Peaks-Development/passlane -- gen
```

See below for more information on how to use the CLI.

### Windows

Passlane builds on Windows, and its whole test suite runs there on every
change. What that covers and what it does not:

- **Works, and is covered by the tests:** vaults and all entry types, multiple vaults,
  import and export, master passwords in Credential Manager
  (`passlane unlock`), and approvals (pairing, `passlane approve`,
  `~\.passlane\approvals.log`).
- **Not available:** the [session agent](docs/features/session-agent.md)
  (`passlane-agent`, `passlane sessions`). It talks over a Unix domain
  socket, which the Windows build does not have.
- **Not checked by hand yet:** the interactive prompts, the QR code and
  the colours in Windows Terminal and the old console, the clipboard, and
  hardware keys. They are built for Windows, but nobody has run them at a
  Windows terminal.
- The files in `~\.passlane` get the permissions of your profile folder.
  On macOS and Linux Passlane makes them readable by you alone; on Windows
  it does not change them.

## Usage

### First time setup

Run the init command to create a new vault file, or to link passlane to an existing Keepass compatible vault file. The command will interactively ask you for the required information.

```bash
passlane init
```

The questions come in three groups, in the same order for a new and an existing vault, and `passlane vault add`
asks them too: **Vault** (`Name:`, new or existing, `Location:`), **Protection** (the master password, `Keyfile
(optional):`, the second factor — your phone, a hardware key, or none) and **Finish** (make it the active vault,
store the master password in the keychain). Two prompts differ by path: a new vault asks `Master password:` and
then `Repeat master password:`, and `Second factor:`; an existing vault asks for the master password once, and
`Second factor this vault opens with:`. The location may be a file or a folder, and a path with `~`, quotes or `\ ` (as a
terminal writes a dragged file) is accepted. The command ends with a summary of the vault:

```
Vault 'default' added.

  Location       /Users/me/Dropbox/default.kdbx
  Opens with     master password
  Active vault   yes
  Keychain       master password stored

Passlane is set up. 'passlane add' stores your first entry.
```

You place the vault file to the cloud allowing access from all your devices. [See below for more info](#syncing-data-to-your-devices).

### Keypass key file

In addition to the master password, you can use a key file to provide additional protection for the vault file. At this
time, Passlane cannot be used to create a key file, but you can create one with KeepassXC or other Keepass compatible
app. Once you have the file, give its location when you set the vault up: `passlane init` (the first vault) and
`passlane vault add <NAME>` both ask for it. The keyfile is recorded per vault in `~/.passlane/vaults.json`, and
`passlane vault info <NAME>` shows which keyfile a vault uses.

A command reads the keyfile once, when it opens the vault, and saves with what it read. A keyfile that is replaced,
changed or removed while a command runs does not change the vault's key.

### Hardware key (YubiKey) unlock

You can require a hardware security key (such as a YubiKey) as an additional unlock factor for a vault, using the
same HMAC-SHA1 challenge-response mechanism as KeepassXC. The vault is then encrypted with the master password (and key
file, if configured) plus the hardware key: something you know + something you have.

Note that this is *not* the same as passkeys (FIDO2/WebAuthn): it uses the key's HMAC-SHA1 challenge-response slots. A
YubiKey supports both, independently — enrolling a slot does not interfere with passkey use on the same device.

Prerequisite: program one of the key's challenge-response slots and save the printed secret. It is the only way to
recover the vault if the key is lost:

```bash
ykman otp chalresp --generate 2
```

Enroll the key (or choose the hardware key when `passlane init` asks for a second factor while creating a new vault):

```bash
passlane hwkey add
```

The key has to be connected. Passlane opens the vault first (the master password, unless the vault is unlocked) and
then asks which slot the key uses; `--slot 1` or `--slot 2` answers that on the command line.

After enrolling, the hardware key must be connected whenever the vault is opened or saved:

- Read commands (`show`, `list`, `export`) need one touch, when opening the vault.
- Commands that modify the vault (`add`, `edit`, `delete`, `csv`, `passwd`) touch the key twice: once to open the vault, and once to authorize saving.

`passlane unlock` still caches the master password in the keychain — the hardware key does not replace the password, it
adds a factor on top of it.

Check the enrollment status and connected keys:

```bash
passlane hwkey status
```

Remove the hardware key from the vault (requires one last touch):

```bash
passlane hwkey remove
```

If the key is lost, recover using the backed-up slot secret printed by ykman:

```bash
passlane hwkey remove --secret
```

Both run at a terminal and ask `Remove the hardware key from vault '…'? (y/N)` first; the default is No. The key is
touched, or the secret typed, for the removal itself, also while a session (`unlock --session`) holds the vault's unlock factors.
The removal is recorded in `~/.passlane/approvals.log` as a `key_removed` event.

The secret is pasted or typed at a prompt that does not show it; spaces and line breaks in it are ignored, so a secret
copied as two lines is pasted as it is (macOS and Linux; on Windows, paste it as one line).

The vault remains usable in other Keepass compatible applications: register the same challenge-response slot in e.g.
KeepassXC's database security settings. On Linux, USB access to the key requires libusb to be installed.

### Phone-held key unlock

Instead of a USB key, the challenge-response secret can live on your phone, in the Passlane app, paired
through `passlane approvals pair`. The secret is generated there and never exists on this computer; every open and
save of the vault asks the phone for an approval (a QR code to scan, or a link to relay), answered from
anywhere:

```bash
passlane hwkey add --phone
```

Every iPhone pairs under the name `iPhone`. When you pair a second one, passlane asks for another name; you can also
choose it with `passlane approvals pair --label <NAME>`, or change it later with `passlane approvals rename <OLD> <NEW>`.

This computer tells the phone its name as `<user> on <host>`, so two of your computers are listed apart in the app;
`--name <NAME>` (or `PASSLANE_COMPUTER_NAME`) sets another. `passlane approvals list` ends with
`This computer: <name> (key id …)`: the same 8 characters the app shows beside this computer.

With no phone paired yet, the command pairs one first. From then on a command that opens the vault shows one
block, on stderr, and waits for the response the app gives after you approve:

```
$ passlane show github
Unlocking vault...

Approve on your phone: open vault 'work'

    (QR code)

Scan the code with the Passlane app and approve, then paste the response here.
Expires 08:03 (5 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received 630 characters.
```

A command that changes the vault asks a second time, to save. Choosing a time limit when you approve an open lets
later commands open the vault without asking the phone, until the limit passes or the vault is saved.

An approval is shown as a QR code for the Passlane app. To get the approval link as well, add the
global `--link` option (or set `PASSLANE_APPROVAL_LINK=1`): the link is printed under the heading and
copied to the clipboard. `--no-qr` (or `PASSLANE_NO_QR=1`) prints the link instead of the QR code. A terminal too
narrow for the QR code gets the link without being asked. See
[docs/features/phone-held-key.md](docs/features/phone-held-key.md).

The [approval page](https://github.com/Northern-Peaks-Development/passlane/tree/master/page) (`passlane approvals
enroll`) approves reveals for agents and scripts. It holds no vault key: a vault's key is held by the Passlane app.

The phone is also the **default second factor when creating a vault**: `passlane init` and
`passlane vault add` offer it first — choosing it pairs the phone inline and runs the enrollment
ceremony during setup. Registering an existing phone-protected vault (e.g. from another machine)
records the factor, so unlocks ask the phone instead of failing with a wrong-password error.

A second computer uses the same key on the same phone: pair the phone there too. The phone finds the key by a vault id
made from the path of the vault file. If the file is at another path on the second computer (a synced folder under the
home folder of another user name, for example), run `passlane vault info` on the first computer, which shows the vault
id. Then run `passlane hwkey use --phone --vault-id <ID>` or `passlane vault add <NAME> --vault-id <ID>` on the second
computer.
The app asks once whether the new computer may use the key. A vault that is already registered on the second computer without the phone gets it with
`passlane hwkey use --phone` (it pairs the phone first when none is paired, then takes one approval; the vault file
is not changed). See
[docs/features/phone-held-key.md](docs/features/phone-held-key.md#on-a-second-computer-passlane230).

`passlane hwkey remove` takes the key off the vault again: it is confirmed at a terminal and approved on the phone as a
removal, each time, whatever approval is already held.

The device shows a recovery sheet during enrollment and the key is not enrolled until its secret has been read back
from a copy of that sheet — losing the device without the sheet loses the vault. The sheet secret also recovers a lost
device (`passlane hwkey remove --secret`) and can be programmed into a YubiKey as a physical fallback. See
[docs/features/phone-held-key.md](docs/features/phone-held-key.md) for the full flow, including how answers are held in
memory by the session agent and never written to disk.

### Locking and unlocking the vault

Use the unlock command to store the active vault's master password in your computer's keychain. This way you don't have to enter the
master password every time you access your passwords and other vault contents. On Macs you can then use biometric authentication
to gain access to the keychain and further to the vault without typing any passwords.

| System  | Where the master password is stored                                  |
|---------|-----------------------------------------------------------------------|
| macOS   | Keychain                                                              |
| Windows | Credential Manager                                                    |
| Linux   | the Secret Service of the desktop session (GNOME Keyring, KWallet, KeePassXC) |

A Linux system without a Secret Service — a server, a container, an SSH login — has no keychain. `passlane unlock` then
says `no keychain on this system: the password is not stored` and does not report the vault as unlocked; use
`passlane unlock --session` (below) to hold the password in memory instead. See
[docs/features/keychain.md](docs/features/keychain.md).

```bash
passlane unlock
```

You can later remove the master password from the keychain with the lock command. It locks the vault given
with `--vault`, or the active vault; `passlane lock --all` locks every configured vault. Locking also revokes
any session-agent sessions held for the vault, so the vault is locked everywhere at once.

```bash
passlane lock
```

#### Session-agent unlocking (memory only, ssh-agent style)

Instead of the keychain, you can hold a vault's unlock factors in the [session agent](docs/features/session-agent.md)
for a bounded time — in memory only, never written to disk, revocable at any moment:

```bash
passlane-agent &                     # start the daemon (see the doc for autostart)
passlane --vault work unlock --session 3600   # hold the factors for one hour
passlane --vault work show github.com         # no prompt: the agent serves the unlock
passlane sessions list                        # see what the agent holds
passlane sessions revoke all                  # or: passlane lock
```

Timed `agent = ask` approvals work the same way: the ask flow's *Approve for this session* records a
reusable approval in the agent instead of granting a single use. Sessions expire on their own, die with
the agent, and are capped at 8 hours no matter what.

Commands that run **without a terminal** — agent daemons, scheduled jobs — are served the same way: the
agent is asked first, so nothing waits on a keychain dialog, a hardware-key touch or a password prompt.
Export `PASSLANE_AGENT_SOCK` in that environment (agent platforms often override `TMPDIR`, which the
default socket lookup relies on); with it set, a socket that cannot be used is reported as an error
instead of quietly falling through to a prompt nobody can answer. A hardware key whose secret stays in
the device still needs a touch for every command.

#### Changing the master password

Rotate the master password of the vault with the `passwd` command. You'll be prompted for the current master password (always — the keychain-stored value is not used here), and then twice for the new one. The vault file is re-encrypted in place with a key derived from the new password. If the current master password was stored in the system keychain, the entry is updated automatically so that subsequent unlocks keep working seamlessly.

```bash
passlane passwd
```

To change the master password of another vault, target it with `--vault`:

```bash
passlane passwd --vault work
```

### Multiple vaults

Passlane can manage any number of named vaults — for example personal, work and family. Each vault is a
separate Keepass file with its own location, master password, optional keyfile and optional second factor
(a phone-held key or a hardware key). Any vault can hold credentials, payment cards, secure notes **and** one time
passwords.

Vaults are registered in `~/.passlane/vaults.json`; one vault is marked as the **active vault** and is
used by all commands by default.

```bash
# List vaults (the * marks the active one) and their lock state
passlane vault list

# Create a new vault, or register an existing Keepass file, interactively
passlane vault add work

# Switch the active vault
passlane vault use work

# Show details of one vault
passlane vault info work

# Rename or deregister (the vault file is never deleted)
passlane vault rename work company
passlane vault remove work
```

Every command accepts the global `--vault <name>` flag (or the `PASSLANE_VAULT` environment variable)
to operate on another vault without switching:

```bash
passlane --vault work show google
PASSLANE_VAULT=work passlane list --json
```

Each vault is unlocked and locked separately, so your personal vault can stay unlocked while the work
vault stays locked (`passlane unlock --vault work`, `passlane lock --vault work`).

To get help on the available commands:

```
➜ passlane -h

A password manager using Keepass as the storage backend.

Usage: passlane [OPTIONS] [COMMAND]

Commands:
  init         Initialize passlane. Walks you through the configuration process.
  vault        Manage vaults: list them, add one, switch the active vault, remove or rename.
  add          Adds an item to the vault. Without arguments adds a new credential, use -p to add a payment card and -n to add a secure note.
  edit         Edit an entry.
  csv          Imports credentials, or with -p, -n and -o payment cards, secure notes and one time password (OTP) entries, from a CSV file.
  delete       Deletes one or more entries.
  show         Shows one or more entries.
  list         Lists entries from the vault for scripting and automation. WARNING: outputs passwords to stdout. Secret fields follow each entry's 'agent' attribute (never|ask|allow, default never): restricted entries come back redacted.
  lock         Lock a vault by removing its stored master password and revoking its session-agent sessions. Use --all to lock every vault.
  unlock       Unlock a vault: open it and store the master password in the keychain. With --session, hold the unlock factors in the session agent instead (memory only).
  sessions     Manage the in-memory sessions held by the passlane session agent: unlock factors and timed approvals that live until expiry, revoke or lock. See docs/features/session-agent.md.
  passwd       Change the master password of the vault.
  hwkey        Manage the vault's second factor: a hardware key (e.g. a YubiKey) or a phone-held key, protecting the vault with challenge-response.
  export       Exports the vault contents to a CSV file.
  gen          Generate a random password and copy it to the clipboard.
  approve      Verify an approval response pasted from the approval page and release the pending request it answers.
  approvals    Manage what approves requests: pair the Passlane app on your phone or enroll the approval page, list, rename and remove them, inspect pending requests.
  repl         Launch the interactive REPL session.
  completions  Generate shell completions and save to ~/.passlane/. Shows the line to add to your shell rc file.
  help         Print this message or the help of the given subcommand(s)

Options:
      --vault <NAME>  Name of the vault to use for this command. Defaults to $PASSLANE_VAULT, then the active vault (see 'passlane vault use'). [env: PASSLANE_VAULT=]
      --link          When a command needs an approval, also print the approval link and copy it to the clipboard, for opening on the phone or passing on. Without it only the QR code for the Passlane app is shown. Also on with PASSLANE_APPROVAL_LINK=1.
      --no-qr         When a command needs an approval, do not draw the QR code; the approval link is printed instead. Also on with PASSLANE_NO_QR=1.
  -h, --help          Print help
```

#### Key derivation settings

New vaults use Argon2id with 32 MiB of memory, 6 passes and 2 lanes. An existing vault keeps the settings
its file has until you change them:

```bash
# Show the settings of the active vault, or of the vault you name
passlane vault kdf

# Set the current default; the password, keyfile and second factor stay the same
passlane vault kdf --upgrade
```

See [docs/features/key-derivation.md](docs/features/key-derivation.md) for other values and the limits.

### Generating and saving passwords

To generate a new password without saving it. The generated password value is copied to the clipboard and **automatically cleared after 20 seconds**. If you press Ctrl+C during the wait, the clipboard is cleared immediately before exiting.

```bash
passlane gen
```

To generate a password and print it to stdout without copying to the clipboard (useful for scripting):

```bash
passlane gen --out
```

To save new credentials by copying the password from clipboard:

```bash
passlane add --clipboard
```

To generate a new password and save credentials with one command:

```bash
passlane add -g
```

When adding credentials, you will be prompted for a title, an optional URL, the username and an optional note. The note is useful for annotating entries, e.g., "work account" or "admin access".

`add` opens the vault first (the master password, the hardware key's touch or your phone's approval) and asks for the entry's fields after that, so a vault that cannot be opened is found before anything is typed. This holds for `add -p`, `add -n` and `add -o` as well. If the save fails after the fields were typed, for example because the hardware key was unplugged, passlane shows the error and asks `Try to save again?`: what you typed is kept until you answer. If the vault's file was changed while you typed (by another passlane command, another KeePass client or a file sync), `add` opens it again and adds your entry to what it holds now. `edit` does the same with your edit, and asks `Try to save again?` after a save that failed; when the entry you edited was itself changed elsewhere meanwhile, it asks before it saves your edit over that version. See [Two programs writing one vault](#two-programs-writing-one-vault).

Credentials also support **advanced fields** — tags, an expiry date and custom attributes (KeePass custom fields). They are never prompted by default; answer yes to the "Configure advanced fields?" question when adding or editing a credential to set them:

- **Tags** — free-form labels, separated by semicolons; entries can be searched by tag with `show`/`list`
- **Expiry date** — marks the credential as expiring on a given date (`YYYY-MM-DD`)
- **Custom attributes** — extra name/value fields stored on the entry, e.g., a recovery code or a customer number; they are also visible in other KeePass compatible applications

When editing, skipping the advanced prompt keeps any existing tags, expiry date and custom attributes unchanged.

### Using saved credentials

You can search and show saved credentials with regular expressions

```bash
passlane show <regexp>
```

Run `passlane show foobar.com` → shows the full details of the matching credential (title, URL, username, note, tags, expiry date and custom attributes) and copies its password to the clipboard. The clipboard is **automatically cleared after 20 seconds**. If you press Ctrl+C during the wait, the clipboard is cleared immediately before exiting.

To print the password to stdout instead of copying to the clipboard (useful for scripting):

```bash
passlane show <regexp> --out
```

If the search finds more than one matches:

```bash
➜  bin passlane show google
Unlocking vault...
Found 5 credentials:
+---+------------------------------------------+--------------------------------+
|   | Title                                    | Username/email                 |
+===+==========================================+================================+
| 0 | google.com                               | anssi@emmy.fi                  |
|   | 📝 personal         Modified: 23.10.2024 |                                |
|---+------------------------------------------+--------------------------------|
| 1 | accounts.google.com                      | anssi@amm.co.jp                |
|   | 🔗 https://accounts.google.com           |                                |
|   | 🏷 work          Modified: 23.04.2024    |                                |
|---+------------------------------------------+--------------------------------|
| 2 | google.com                               | anssi.piirainen@flowplayer.com |
|   | 📝 work account  Modified: 23.04.2024    |                                |
|---+------------------------------------------+--------------------------------|
| 3 | google.com                               | anssip                         |
|   | Modified: 23.04.2024 14:15               |                                |
|---+------------------------------------------+--------------------------------|
| 4 | google.com                               | anssi@carbon.video             |
|   | 📝 Carbon Video  Modified: 23.04.2024    |                                |
+---+------------------------------------------+--------------------------------+
? To show one of these credentials, please enter a row number from the table above
[Press q to exit without showing the credential]
```

Each credential row shows the title and username on the first line, and optional details — URL (🔗), tags (🏷), note (📝) and the last modified date — on the following lines. Notes are useful for distinguishing between multiple accounts on the same service.

Selecting a row shows the full entry details, including tags, expiry date and custom attributes, and copies the password to the clipboard. Add `-v` to also display the password in the detail view.

### Payment cards

To list all your saved payment cards.

```bash
➜  bin passlane show -p
Unlocking vault...
Found 3 payment cards:
+---+-------------------------+------------+-------+--------+------------------+
|   | Name                    | Last 4     | Color | Expiry | Modified         |
+==============================================================================+
| 0 | OP Corporate Gold (NPD) | •••• 4821  | Gold  | 1/2029 | 23.10.2024 13:15 |
|---+-------------------------+------------+-------+--------+------------------|
| 1 | Binance                 | •••• 7703  | black | 4/2010 | 23.10.2024 13:15 |
|---+-------------------------+------------+-------+--------+------------------|
| 2 | Visa Gold (personal)    | •••• 9156  | Gold  | 6/2025 | 23.10.2024 13:15 |
+---+-------------------------+------------+-------+--------+------------------+
? To see card details, enter a row number from the table above
[Press q to exit without showing]
```

To save a payment card:

```bash
passlane add -p
```

You can delete a card with the delete command and the -p option.

### Secure notes

You can also save and manage **secure notes** in Passlane. The contents of notes, the title and the note text itself, are all fully encrypted and only visible to you.

You can store multiline notes in the vault. To add a secure note:

```
passlane add -n
```

To delete secure notes:

```
passlane delete -n
```

To show secure notes:

```
passlane show -n
```

### Authenticator functionality

One time passwords (OTPs) are entries in a vault, just like credentials, cards and notes — any vault
can hold them. Fresh installs get a single vault; if you want the two-factor-authentication benefit of
keeping the OTP seeds in a different file (and behind a different password) than your passwords,
create a second vault for them:

```bash
passlane vault add totp
```

That vault gets its own master password, which you can store in your computer's keychain to avoid
typing it every time:

```bash
passlane unlock --vault totp
```

To add a new one time password authentication entry to the current vault:

```bash
passlane add -o
```

`add -o` asks for the label, the issuer and the secret, and for the **website** the codes are for
(optional, for example `https://github.com`). The website is stored in the entry's URL field, where
other KeePass clients show it; `passlane edit -o <name>` changes or clears it. `show -o` has a
Website column, `list -o` a `Website:` line (`website` in the JSON), and both commands also find an
entry by its website. An entry without a stored website still shows one when its issuer, or the part
of its label before the `:`, is a host name such as `github.com`.

Answer `n` at the defaults question to give the number of digits, the period and the algorithm
yourself. The period is 1 second or more and a code has 1 to 10 digits: `add -o` and `edit -o` keep
another answer at its prompt with the reason under it (`A code cannot have 12 digits: it has 1 to
10. The usual number is 6.`), and `csv -o` refuses such a row with the same sentence.
The algorithm is SHA1, SHA256 or SHA512, in either case, and is checked the same way in all three.

Use -o to show the one time passwords. Following lists all OTP entries in the active vault:

```bash
passlane show -o
```

To look up by name of the issuer, use the following command:

```bash
passlane show -o heroku
```

the output will be:

```bash
Unlocking vault...
Found 1 matching OTP authorizers:

Code 447091 (also copied to clipboard). Press q to exit.
Next code in 23 seconds
.......................
.......................
Code 942344 (also copied to clipboard). Press q to exit.
Next code in 30 seconds
..............................
...
```

Upgrading from an older Passlane that had a separate TOTP vault file? The first run of the new version
migrates it automatically: the old TOTP vault becomes a regular vault named `totp`, and the old
password vault becomes the vault named `default`. `passlane unlock -o` keeps working as an alias for
`passlane --vault totp unlock`.

#### Getting a single code for scripts

The interactive `show -o` above never exits on its own. For scripting, use `show -o --once <regexp>` to print the current code for the single matching authorizer to stdout and exit immediately — no clipboard, no countdown, no keypress:

```bash
passlane show -o --once braintree
# 447091
```

It exits non-zero if no authorizer matches, or if more than one matches (it lists the matched labels instead of prompting). Codes are short-lived, so fetch them right before use.

To get codes for one or more authorizers non-interactively, use `list -o --code` (see [Scripting and Automation](#scripting-and-automation) below).

### Import from CSV

You can import credentials from a CSV file. With this approach, you can easily migrate from less elegant and often expensive commercial services.

First, make sure that the CSV file has a header line (1st line) with the following column titles:

- username
- password
- title (or `service` / `url` — older Passlane exports and [Firefox exports](https://support.mozilla.org/en-US/kb/export-login-data-firefox) work out of the box)
- url (optional)
- note (optional)
- tags (optional, separated by semicolons)
- expires (optional, `true`/`false`) and expiry_time (optional, RFC 3339 timestamp, e.g. `2027-01-31T00:00:00Z`)
- custom_attributes (optional, `key=value` pairs separated by semicolons)

The `title` field is the name of the service. The `service` and `url` columns are accepted as aliases for it, so no preparation is needed for older Passlane exports or Firefox-exported CSVs — in Firefox exports the URL doubles as the title. All other columns are optional — if omitted, credentials will be imported without them.

One time password entries are imported with `passlane csv -o <path_to_csv_file>`. That file has the
columns `label` and `secret`, and optionally `issuer`, `algorithm` (SHA1, SHA256 or SHA512; default
SHA1), `period` (default 30), `digits` (default 6) and `website`. A row that cannot give codes ends
the import with its row number, and nothing is imported.

Payment cards and secure notes are imported with `passlane csv -p <path_to_csv_file>` and
`passlane csv -n <path_to_csv_file>`, from the files `passlane export -p` and `passlane export -n`
write. A cards file has the columns `name`, `number` and `expiry` (`MM/YYYY`: a month from 1 to 12 and a four-digit year, as `add -p` asks for them), and optionally
`name_on_card`, `cvv`, `color` and the billing address (`billing_street`, `billing_zip`,
`billing_city`, `billing_state`, `billing_country`); a notes file has `title` and `note`. As for
one time passwords, a row that cannot be imported ends the import with its row number, and nothing
is imported.

A row whose entry is already in the vault is skipped, so the same file can be imported again: a
credential with the same title and username, a payment card with the same name and number, a
secure note with the same title and content, a one time password entry with the same label and
issuer. The import says how many rows it added and how many it skipped
(`Imported 1 entry, skipped 2 already in the vault`). A skipped row changes nothing: an entry
that the file gives another password keeps the one it has. To import every row whatever the vault
holds, add `--duplicates`: `passlane csv --duplicates <path_to_csv_file>`.

To import a file of credentials:

```bash
passlane csv <path_to_csv_file>
```

Here are links to instructions for exporting a CSV file from other password managers:

- [Firefox](https://support.mozilla.org/en-US/kb/export-login-data-firefox)
- [LastPass](https://support.lastpass.com/help/how-do-i-nbsp-export-stored-data-from-lastpass-using-a-generic-csv-file)
- [1Password](https://support.1password.com/export/)
- [Dashlane](https://support.dashlane.com/hc/en-us/articles/202625092-Export-your-passwords-from-Dashlane)

### Export to CSV

You can export all your vault contents to CSV files. The exported files can be imported to other password managers or to a spreadsheet program.

To export credentials to a file called creds.csv

```bash
passlane export creds.csv
```

The credentials CSV includes all entry fields: title, url, username, note, tags, expiry and custom_attributes — using the same column format that [import accepts](#import-from-csv).

To export payment cards to a file called cards.csv.

```bash
passlane export -p cards.csv
```

To export secure notes to a file called notes.csv

```bash
passlane export -n notes.csv
```

Both files are what `passlane csv -p` and `passlane csv -n` import, so cards and notes can be moved
to another vault: `passlane --vault work csv -p cards.csv`. See
[docs/features/csv-import-export.md](docs/features/csv-import-export.md) for the columns of every
type.

To export one time password entries, with their secrets, to a file called codes.csv

```bash
passlane export -o codes.csv
```

The file has the columns label, issuer, secret, algorithm, period, digits and website, which is the
format `passlane csv -o` imports.

An export follows each entry's [agent policy](#what-agents-and-scripts-may-read): at a terminal it asks once
whether to include the entries that are not set to `allow`, and without a terminal it leaves them out.

An export checks first that it can write the file: when its folder does not exist, or the path is
a folder or something else that is not a regular file, the export ends with
`Could not write '<file>': …` before the vault is opened and before anything is asked.
On macOS and Linux an export does not write through a symbolic link: a link at the export's path is
refused, and an existing regular file is overwritten.

### Scripting and Automation

The `list` command provides machine-readable output for scripting and automation. Unlike `show`, it prints all matches to stdout without clipboard interaction or interactive prompts.

For quick single-password lookups in scripts, you can also use `show --out` or `gen --out` to print a password to stdout without clipboard interaction:

```bash
# Get a single password to stdout
passlane show github --out

# Generate a password to stdout
passlane gen --out
```

> **⚠️ Security Warning:** The `list` command and `--out` flag output passwords and secrets to stdout. Be careful when redirecting output to files or using in scripts that log output.

```bash
# List all credentials
passlane list

# List credentials matching a regex
passlane list google

# List all credentials as JSON
passlane list --json

# List specific entry types
passlane list -p              # payment cards
passlane list -n              # secure notes
passlane list -o              # TOTP entries (add -v or --json for the stored secrets)
passlane list -p --json       # payment cards as JSON

# Generate the currently valid TOTP codes (not the stored secrets)
passlane list -o --code              # plain text: label + current code
passlane list -o --code braintree    # only authorizers matching the regex
passlane list -o --code --json       # JSON envelope: type "totp_codes"

# Verbose plain text (includes passwords)
passlane list -v
```

`list -o --code` outputs the *generated* code for each matching authorizer instead of the stored secret. The JSON form uses the envelope `{ "type": "totp_codes", "count": <n>, "entries": [{ "label", "issuer", "code", "valid_for_seconds", "agent" }] }`. The stored secret is never included in code output, and codes are valid only for `valid_for_seconds`, so fetch them right before use.

`code` is `null` in two cases, and the list goes on to the entries after such a row. The entry's `agent` policy withholds the code: `agent` says which policy. Or no code can be computed for the entry (its `otpauth://` URL has a period of 0, or a digit count outside 1 to 10): the row then has an `error` member with the reason, which other rows do not have. In plain text the two read `Code: [withheld: agent=never]` and `Code: [no code: …]`.

#### What agents and scripts may read

Every entry has an **agent policy**, a KeePass custom attribute named `agent`. It decides what passlane gives to a
program: `list` with `--json`, `-v`, `-p`, `-n` or `--code`, `show --out`, `show -o --once`, `export`, and every command
that runs without a terminal.

| `agent`           | What a program gets                                             |
| ----------------- | --------------------------------------------------------------- |
| `never` (default) | the entry is listed, its secret fields are withheld             |
| `ask`             | withheld until you approve; then the same command, run again, gets the secret |
| `allow`           | the secret                                                      |

What you do yourself at a terminal (`show`, the clipboard, `edit`, the REPL) is not limited by `never`; an `ask` entry
asks you once.

- In `list --json` a withheld field is `null`, and the entry's `agent` field says which policy applied. The command
  succeeds, and a summary of what was withheld goes to stderr.
- `show --out` and `show -o --once` end with exit code 1 and a message on stderr.

**To let scripts read a credential**, run `passlane edit <regexp>`, answer yes to "Configure advanced fields?" and add
the custom attribute `agent` with the value `allow` or `ask`. For payment cards, notes and one time passwords, set the
attribute in another KeePass client, such as KeePassXC.

**To approve `ask` entries on your phone**, pair it once with `passlane approvals pair`. `passlane show <regexp> --out`
then prints an approval link that the agent can pass on to you; you approve in the Passlane app and give back the
response, which `passlane approve` takes. Run the first command again to get the secret, once. Without a paired phone you approve at
the terminal. See [docs/features/agent-approvals.md](docs/features/agent-approvals.md), which also says what the policy
does not protect against: it is passlane that applies it, not the vault's encryption.

#### Scripting Examples

These need entries whose [agent policy](#what-agents-and-scripts-may-read) is `allow`; the passwords of others are `null`.


Find duplicate passwords using `jq`:

```bash
passlane list --json | jq -r '
  [.entries[] | select(.password)] | group_by(.password) |
  map(select(length > 1) | {
    password: .[0].password,
    titles: [.[].title]
  })
'
```

Extract credentials for a specific service:

```bash
CREDS=$(passlane list github --json)
USERNAME=$(echo "$CREDS" | jq -r '.entries[0].username')
PASSWORD=$(echo "$CREDS" | jq -r '.entries[0].password')
NOTE=$(echo "$CREDS" | jq -r '.entries[0].note // empty')
```

Export to another format:

```bash
passlane list --json | jq '.entries[] | {title, username, password}' > export.json
```

Fetch a TOTP code to log in non-interactively:

```bash
# Single authorizer: print just the code and exit
CODE=$(passlane show -o --once braintree)

# Or pick a code out of the JSON envelope
CODE=$(passlane list -o --code braintree --json | jq -r '.entries[0].code')
```

#### AI Agent Skill

Passlane ships with a **Claude Agent Skill** that teaches an AI agent how to drive these scripting
features — fetching credentials, generating TOTP codes, and wiring them into website/API login
automations. The skill lives in [`.claude/skills/passlane/`](.claude/skills/passlane/) (also
reachable via the top-level `skills/` symlink).

Install it into your own agent by copying the folder into your skills directory:

```bash
# User-level (available to all your projects)
cp -r /path/to/passlane/.claude/skills/passlane ~/.claude/skills/

# Or project-level
cp -r /path/to/passlane/.claude/skills/passlane <your-project>/.claude/skills/
```

The agent can only read your vault non-interactively while it is unlocked — run `passlane unlock`
first (and `passlane unlock --vault totp` if your OTP entries live in a separate vault), or
`passlane unlock --session` for a limited time, since there is no way to supply the master password
unattended. It gets the entries whose [agent policy](#what-agents-and-scripts-may-read) allows it.

### Shell Completion

Passlane supports tab completion for bash, zsh, and fish. In addition to completing subcommands and flags, it provides **dynamic completions** that suggest entry titles and usernames from your vault.

#### Enabling shell completion

Run the `completions` command to generate and install the completion script for your shell:

```bash
# Auto-detect your shell
passlane completions

# Or specify the shell explicitly
passlane completions zsh
passlane completions bash
passlane completions fish
```

This saves the completion script to `~/.passlane/completions.<shell>` and prints the `source` command to add to your shell rc file. For example, for zsh:

```
Completions saved to /Users/you/.passlane/completions.zsh

Add this line to ~/.zshrc:

  source "/Users/you/.passlane/completions.zsh"

Then restart your shell or run the command above.
```

Add the printed `source` line to your rc file (`~/.zshrc`, `~/.bashrc`, or `~/.config/fish/config.fish`), then restart your shell.

> **Tip:** After upgrading Passlane, re-run `passlane completions` to regenerate the script with any new commands.

#### Dynamic completions

When your vault is unlocked, Passlane maintains a lightweight completion cache per vault at `~/.passlane/.completion_cache.<name>` containing entry titles and usernames (no passwords or secrets). This enables dynamic tab completions for `show`, `edit`, `delete`, and `list` commands; the completions follow the active vault.

The cache is automatically:

- **Created** when you run `passlane unlock` or any command that opens the vault
- **Updated** when you add, edit, delete, or import entries
- **Refreshed** when older than 7 days (if the vault is unlocked via keychain)
- **Deleted** when you run `passlane lock`

#### Examples

Complete subcommands:

```bash
$ passlane sh<TAB>
show
```

Complete flags:

```bash
$ passlane show -<TAB>
-p  -n  -o  -v  -c  --out  --once  --plain  ...
```

Complete entry titles and usernames from your vault:

```bash
$ passlane show gi<TAB>
github.com:alice@example.com    gitlab.com:bob@company.com

$ passlane show goo<TAB>
google.com:user@gmail.com    google.com:user@work.com

$ passlane edit git<TAB>
github.com:alice@example.com    gitlab.com:bob@company.com

$ passlane delete drop<TAB>
dropbox.com:user@example.com
```

When the vault is locked (cache file doesn't exist), completions fall back to subcommands and flags only — no entry titles are suggested.

## Syncing data to your devices

You can place vault files in a cloud storage service like Dropbox, Google Drive, or iCloud Drive.
This way you can access your passwords from all your devices.
By default, Passlane creates new vaults in the `~/.passlane/` directory; when adding a vault you can
point it at any location (e.g. a folder inside Dropbox). Existing vault files are registered the same
way with `passlane vault add` — or, since vaults are plain Keepass databases, moved and re-registered
at any time.

### Two programs writing one vault

A save writes the whole vault file. Passlane never replaces a file that changed since the command opened
it: before it saves, it compares the file with what it read, and when another passlane command, another
KeePass client or a file sync wrote the file in between, nothing is saved and the other change stays.
`add` and `edit` then open the vault again and save what you typed to what it holds now. `delete` opens
it again too and deletes the entries you chose, unless one of them was itself changed or deleted in
between: then nothing is deleted, and you run it again to see the entry as it is now. After a save that
failed for another reason (a hardware key that was not touched, a refused approval), `delete` asks
`Try to save again?` like `add` and `edit`; nothing is deleted until a save goes through. Every other
command (`csv`, `passwd`, `hwkey add`, ...) ends with a message that says so: run it again.

Passlane's own commands also take a lock file next to the vault for the last step of a save
(`.<vault file name>.lock`, empty, and left in place), so two of them cannot both pass the comparison and
then both write. Another program does not take that lock: a write that lands in the instant between
passlane's comparison and its own write can still be replaced. If your sync client reports a conflicted
copy, both versions are complete vaults: open each and move what is missing.

## Security

In July 2026 the full codebase went through a security audit, performed with Claude Fable 5,
covering cryptography, secret handling, vault file I/O, file permissions, logging, and
dependencies. The audit found 9 issues —
3 high, 3 medium, and 3 low severity — plus a handful of informational hardening recommendations.
All of them have been fixed.

The full report is available in [docs/security-audit-2026-07-19.md](docs/security-audit-2026-07-19.md).

## Contributing and licence

Passlane is free software under [GPL-3.0-or-later](LICENSE). [CONTRIBUTING.md](CONTRIBUTING.md) says
how to contribute, and which changes (those to the crates the iOS app links) need a signed
contributor agreement first.

## Other Keepass compatible applications

There are several other Keepass compatible applications that you can use to access the vault file:

- [KeepassXC](https://keepassxc.org/) is a desktop application for Windows, macOS, and Linux
- [KeepassXC-Browser](https://github.com/keepassxreboot/keepassxc-browser)
- [KeePassium](https://keepassium.com/) is a mobile application for iOS
- ... and many others
