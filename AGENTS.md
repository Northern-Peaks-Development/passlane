# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Passlane is a password manager and authenticator CLI written in Rust that uses Keepass as the storage backend. It supports storing credentials, payment cards, secure notes, and TOTP (Time-based One-Time Passwords). The application supports KDB, KDBX3, and KDBX4 file formats and can optionally use key files for additional security.

## Related Repositories and Roadmap

The iOS app and the phone-as-key / approval-protocol work are planned in the `passlane-ios` repository of the same organization, which is private: only maintainers can open it, usually as the checkout `../passlane-ios`. Its `PLAN.md` is the roadmap of record for Phase 0, the v1 wedge, and later phases. Implementation is tracked in this repo's issues #42–54: the cargo workspace split (`passlane-core`, `passlane-ffi`), the keepass-ng challenge-response feature split and `ChallengeResponseKey::External` variant (both released upstream in keepass-ng 0.12, via ssrlive/keepass-ng#2 and #3), virtual and phone-held hardware keys, the approval protocol crate, link transport, and the session agent. Upcoming structural changes (crate layout, feature gates) follow that plan — read it before large refactors.

Public text (README, FAQ, `docs/`, `page/`, the crates' documents and doc comments) does not link to a private repository, its issues or its plan, because readers cannot open them. Link to the website, <https://northernpeaks.dev/passlane/>, or say the thing in a sentence.

The documentation website for Passlane and passlane-ios is in `../northernpeaks.dev` (the `northernpeaks.dev` repository, private as well), an Astro site with Starlight for the docs: the docs pages are in `src/content/docs/passlane/docs/`, the landing page is `src/pages/passlane/index.astro`. Read that repo's `CLAUDE.md` before editing it. The docs describe released features, not what is only on `master`. The approval page, `approve.northernpeaks.dev`, is a separate site that lives in this repo. It approves reveals only (`ask` entries); a vault's phone-held key is held by the Passlane app, never by the page.

## Development Commands

### Building
```bash
cargo build --release
```

### Running
```bash
cargo run
```

### Testing
```bash
cargo test
```

### Running with specific features
```bash
# Run with logging enabled
RUST_LOG=debug cargo run
```

### Single test execution
```bash
cargo test <test_name>
```

### Formatting
```bash
cargo fmt --all
```
CI fails on unformatted code (`cargo fmt --all -- --check`). The style is rustfmt's defaults — there is no `rustfmt.toml`; the edition (2024) comes from each crate's `Cargo.toml`, so format through `cargo fmt`, not bare `rustfmt`.

### Mobile (no-USB) build check
`passlane-core` without its `usb` feature is what the iOS app consumes: libusb does not exist there, so virtual challenge-response keys are in and the USB backend is out. Check that configuration with (needs Xcode; the targets are named in `rust-toolchain.toml`, so rustup installs them with the compiler):
```bash
cargo build -p passlane-core --no-default-features --target aarch64-apple-ios
cargo build -p passlane-core --no-default-features --target aarch64-apple-ios-sim
cargo test -p passlane-core --no-default-features
```
CI runs all three; code in `passlane-core` that needs a YubiKey must sit behind `#[cfg(feature = "usb")]`, imports included.

### Linux keychain check
What `unlock`, `vault add` and `lock` say and do on Linux, with and without a Secret Service, is checked with the real CLI in two containers (needs Docker; CI's `linux-keychain` job runs it):
```bash
tests/linux-keychain/run.sh
```
What it checks, and how Windows is covered (CI's `windows` job): `docs/features/keychain.md`. The unit tests that write to a real store are ignored by default; `cargo test --bin passlane the_real_ -- --ignored` runs them against the keychain of whoever runs it.

### iOS framework build (passlane-ffi)
The artifact the iOS app links — `PasslaneCore.xcframework` + the generated `PasslaneCore.swift` — is one command (CI's `ios-framework` job runs it on every push and uploads the artifact):
```bash
make ios-framework
```
That is the library the app ships. Its build maps the build machine's paths away and fails if a slice still carries one, or if it holds one of the exports behind `passlane-ffi`'s `computer-side` feature: the computer's part of the approval protocol, which the app does not call. An export that only the computer's side or a test uses goes into `crates/passlane-ffi/src/approval/computer_side.rs` and into `GATED_EXPORTS` of `build-ios.sh`. The app's unit tests link a second library that has them, `make ios-framework-tests` (output in `target/ios-tests/`). Consumer wiring and prerequisites: `docs/features/ios-framework.md`.

### Warnings
CI fails on a warning in one of the workspace's own crates, a compiler warning or one of cargo's about a manifest (`CARGO_BUILD_WARNINGS=deny` in `ci.yml`; warnings inside dependencies do not count). The same locally:
```bash
CARGO_BUILD_WARNINGS=deny cargo build --workspace --all-targets
```

### Toolchain and lock file
`rust-toolchain.toml` names the one compiler every build uses (release builds, CI, the iOS framework); rustup installs it on the first cargo call. CI names no channel: its jobs run `rustup toolchain install`. To move the compiler, change that file and run the gate. `Cargo.lock` may hold no version that crates.io has yanked; CI's `yanked` job checks it, and so does:
```bash
make yanked-check
```

## Development Workflow

- All new features from GitHub issues are implemented on a new branch and merged via a pull request on GitHub — never committed directly to master.
- CoPilot reviews every PR. Use the `copilot-review-loop` skill to drive the review loop and address all review comments until the PR is approved.
- Verification must include exercising the CLI itself with all affected options and commands — building and running the real flows, not just `cargo test` — in addition to unit tests.
- Unit tests are added for every new feature as part of the change, not as a follow-up.
- A pull request from outside the organization that changes `crates/passlane-core`, `crates/passlane-approval` or `crates/passlane-ffi` needs its author's signed contributor agreement before the merge: the iOS app links those crates and is proprietary, not under the GPL (`CONTRIBUTING.md`). The `Contributor agreement` workflow flags such a pull request; the signature is recorded in `docs/outside-contributions.md` before the `agreement-signed` label is added. Never move outside-contributed code into those three crates.

## Architecture

### Core Design Pattern: Action-Based Architecture

The codebase uses an action-based pattern where all user commands are implemented as actions that implement either:
- `Action` trait: Simple actions that don't require vault access (e.g., init, lock, unlock, generate password)
- `UnlockingAction` trait: Actions that require unlocking a vault (e.g., show, add, delete, edit, import, export)

### Workspace Layout

The repo is a cargo workspace: the root package is the `passlane` CLI, and `crates/*` holds shared library crates (`passlane-core`, `passlane-approval`, `passlane-agent`, and `passlane-ffi` — the UniFFI surface the iOS app consumes: the read-only vault wedge from issue #44 plus the approval-protocol surface from issue #82; `crates/uniffi-bindgen*` are the workspace-bin bindgen CLIs it generates bindings with). `passlane-core` carries the platform-independent logic (KeePass vault, password generator, pure hardware-key config) so the CLI and the iOS app share a single kdbx implementation; its `usb` cargo feature (off by default, enabled by the CLI) gates real YubiKey support, keeping libusb out of mobile builds.

```
crates/passlane-core/    # Platform-independent core (lib crate), consumed by the CLI
├── src/vault/           # Vault abstraction layer
│   ├── vault_trait.rs   # Traits: Vault, PasswordVault, PaymentVault, NoteVault, TotpVault
│   ├── keepass_vault.rs # Keepass implementation (only implementation currently)
│   ├── kdf_params.rs    # A file's key derivation settings, read from its header and held to KdfLimits before anything is derived
│   ├── summary.rs       # EntryKind, EntrySummary: what a list shows of an entry, with none of its secret fields
│   └── entities.rs      # Data models: Credential, PaymentCard, Note, Totp, Error
├── src/generator.rs     # Password generation/validation
├── src/challenge.rs     # ChallengeFactor: virtual keys (everywhere) and YubiKey (usb feature)
└── src/hwkey.rs         # HwKeyConfig parsing, user-facing device-error messages

src/                     # The passlane CLI package
├── main.rs              # CLI definition using clap, command routing to actions
├── actions/             # All user commands implemented as actions
│   ├── mod.rs          # Action traits and common utilities
│   ├── add.rs          # Add credentials, payment cards, notes, or TOTP
│   ├── delete.rs       # Delete entries
│   ├── edit.rs         # Edit existing entries
│   ├── export.rs       # Export to CSV
│   ├── generate.rs     # Generate passwords
│   ├── import.rs       # Import from CSV
│   ├── init.rs         # First-time setup (creates the first vault)
│   ├── kdf.rs          # vault kdf: show and change the key derivation; the hint at an unlock
│   ├── lock.rs         # Lock vaults (remove from keychain)
│   ├── saving.rs       # The save of add, edit and delete: retry a failed save, reopen a vault that changed
│   ├── show.rs         # Display entries
│   ├── unlock.rs       # Unlock vaults (store in keychain)
│   └── vault.rs        # Manage vaults: list/add/use/remove/rename/info/kdf
├── vault_registry.rs    # Named-vault registry (vaults.json), active vault, current-vault global, migration
├── store.rs            # File I/O: CSV operations, low-level config-dir helpers
├── keychain.rs         # OS keychain integration for master password storage
├── hwkey.rs            # Interactive hardware-key flows: enrollment prompts, recovery, backup reminder
├── phone_key/          # Phone-held key (issue #53): KDF-seed reader, link transport,
│   │                   #   enrollment; answers arrive as keepass-ng External challenges
│   ├── kdf_seed.rs     #   Read a vault's challenge from the cleartext kdbx outer header
│   ├── transport.rs    #   The link transport: QR/link out, pasted or agent-held answer in
│   └── enroll.rs       #   The enrollment sequence (sheet scan-back gates the re-key)
├── approvals/          # CLI side of the approval link transport: pairing, pending requests
│   ├── computer.rs     #   The name this computer declares to a phone (--name) and its short key id
│   └── display.rs      #   When the QR code and the link are shown (--link, --no-qr)
└── ui/                 # User interface components
    ├── input.rs        # Interactive prompts and input handling
    ├── path_input.rs   # Path answers of the location and keyfile prompts (~, quotes, "\ ")
    ├── paste.rs        # Long pasted lines (approval responses), read without echo
    ├── cancel.rs       # A prompt with no answer ends the command: prompts end in .or_cancel()
    ├── output.rs       # Formatted output and table rendering
    └── style.rs        # Text roles and the one colour switch (NO_COLOR, TERM=dumb, not a terminal)
```

### CLI Text and Styling

The texts of the phone flows (`vault add`, `init`, `hwkey add --phone`, the approval block of every open and save of a phone-keyed vault) follow `docs/design/phone-first-cli-flows.md`: its section 2 is the wording table (say "your phone", "paired", "approval response", "recovery sheet"; not "approver", "pinned", "blob"), and the "after" transcripts of its section 10 were checked against the built CLI. When a message of these flows changes, change the design's transcript, `docs/features/phone-held-key.md` and the `expect` patterns of the `passlane-cli-verify` skill in the same PR.

- A prompt is a short question that ends in a colon or a question mark (`Master password of vault 'work':`); the explanation goes in the help line under it.
- Prompts end in `.or_cancel()` (`ui::cancel`), never `.unwrap()`: Ctrl+C or Esc ends the command with `Cancelled.` and a non-zero exit code.
- Escape codes come only from `ui::style`: `style::paint(Role, text, enabled)` where the caller already knows whether the stream is styled (and wants to test both), or the per-stream helpers `heading`, `emphasis`, `dim` and `error`. A warning's `!` prefix is text and stays when colour is off.
- Results go to stdout; prompts, the QR code, instructions, notices such as `Unlocking vault...`, warnings and errors go to stderr.

### Multiple Vaults

Passlane manages any number of **named vaults**; each is one kdbx file plus optional keyfile and hardware-key factors, and any vault can hold all entry types (credentials, payment cards, notes, TOTP). Vault configurations live in `~/.passlane/vaults.json`; the vault used by default is the **active vault**, recorded in `~/.passlane/.active_vault`. Every command accepts a global `--vault <NAME>` flag (or `PASSLANE_VAULT` env var) to target another vault; `main.rs` resolves the target before dispatch and stores it in the process-global current vault (`vault_registry::current()`), which `unlock()` and friends read. `unlock -o`/`passwd -o` are legacy aliases for `--vault totp` (the migrated TOTP vault). On first run after upgrading, the pre-multi-vault dot-file config is migrated automatically (main vault → `default`, TOTP vault → `totp`).

### Challenge-Response Factors

A vault's composite key can include a challenge-response factor (HMAC-SHA1 over the vault's challenge), represented by `passlane_core::challenge::ChallengeFactor`:

- `Virtual { secret_hex }` — the 20-byte HMAC-SHA1 secret as 40 hex characters, answered locally with no device and no touch. It is both the **virtual key** that is the mobile path and the **recovery secret** of a lost hardware key (`hwkey remove --secret`): the same key material. Build it with `ChallengeFactor::from_secret_hex`, which validates the secret.
- `Yubikey { slot, serial }` — a connected key's HMAC-SHA1 slot; it exists only with the `usb` cargo feature and every open and save waits for a touch. Build it with `ChallengeFactor::yubikey`, which checks that the key is connected.

Both map onto keepass-ng's `ChallengeResponseKey` and protect one vault format, so a vault enrolled with a virtual key opens with a `LocalChallenge` and vice versa. A **new** virtual key is always a 20-byte key in hex: `from_secret_hex` validates it, and so do `new_with_challenge_factor` and `update_challenge_factor` — keepass-ng alone would accept any hex string, an empty one included. Opening is never stricter than the file format: a vault that another tool protected with a secret of another length still opens and re-saves, and `from_existing_secret_hex` builds the factor for it (`hwkey remove --secret` tries it with a note when the secret is not 40 characters). `KeepassVault::open_with_challenge_factor`, `new_with_challenge_factor` and `update_challenge_factor` take the factor (and re-challenge it on every save); `open`, `new` and `update_challenge_response` still accept keepass-ng's own key type. Only a YubiKey gets the "Touch your hardware key" notice. A YubiKey that is not connected is reported by `passlane_core::hwkey` alone: `enrolled_key_factor(vault, config)` resolves a vault's enrolled key and fails with `key_lookup_error`'s message, which names the vault, the recorded serial and slot and the recovery route; use it (not `ChallengeFactor::yubikey`) wherever the vault is known, so that the USB library's own `Device not found` is never printed. The vault registry (`vaults.json`) records physical keys only (`hwkey: {slot, serial}`) and never a secret.

Never match keepass-ng's `ChallengeResponseKey` in `passlane-core` without a wildcard fallback arm: its YubiKey variant exists whenever *any* crate in the build enables keepass-ng's USB feature, which need not be core's `usb`, so an exhaustive match with a cfg-gated arm does not compile in that combination (see `ChallengeFactor::try_from`; CI builds it).

### Saving

A save replaces the whole vault file, so `KeepassVault` (passlane#190) replaces it only while it still holds what was read: it keeps a SHA-256 digest of the bytes it was opened from (or last wrote) and compares the file with it before the factor is challenged and again immediately before the rename, with the vault's lock file held (`.<file name>.lock` next to the vault; `std::fs::File::try_lock`, no dependency). A file that changed gives the error `is_changed_elsewhere` recognises, and nothing is written; a file that cannot be read fails the save too. Never write a vault file around `KeepassVault` (a copy, a rename over it) while a handle is open, and in tests give each writer its own handle: the second handle's save is refused until it calls `reload`.

- The keyfile is read once, at the open or the creation, and kept as bytes: no save reads its path again, so only `change_master_password` and `update_challenge_factor` change the composite key. A test that needs a failing save uses an `External` factor that can be switched off, not a keyfile that is moved away.
- A failed save leaves the vault in memory as its file is (`save_*` take the new entries out again, `update_*` put the entry back, `delete_*` and `delete_entries` put the whole database back as it was copied before the first removal: passlane#195), so the call can be repeated.
- In the CLI, `actions/saving.rs` (`save_with`) is the save of a command that asked for something first: it retries a failed save (`Try to save again?`) and, on a changed vault, calls `Vault::reload` and makes the change to what the file holds now. `add`, `edit` and `delete` use it (`delete` deletes from the reopened vault only while every listed entry is still what was listed); every other command ends with core's message.

### Key Derivation Limits

A vault file states its own key derivation settings in its header, and an open runs them before the key can be checked. `passlane_core::vault::kdf_params` reads them first (KDBX 4, KDBX 3 and KDB), and every open and `reload` holds them to `KdfLimits`: the defaults for the CLI and the app (`open`, `open_with_challenge_factor`), or the caller's own with `KeepassVault::open_with_limits`, which the FFI's `maxKdfMemoryBytes` uses for a process with a small memory budget. A vault above a limit is an `OpenError::KdfLimit` with the setting, what the file asks for and the limit; no factor is challenged for it. Any new path that parses a vault file goes through this check.

What passlane writes is in the same module: `NEW_VAULT_KDF` is the one constant for the key derivation of a new vault and for `vault kdf --upgrade` (`KeepassVault::update_kdf`), and `Argon2idSettings::check` holds other values to `KdfLimits::default` and to the default as the floor. Create a vault's database from `new_vault_config()`, never from keepass-ng's `DatabaseConfig::default()`. No other save changes a vault's settings. What counts as below the default, and the once-a-day hint (`actions/kdf.rs`): `docs/features/key-derivation.md`.

The FFI turns a panic on the vault's worker thread into an error (`guard_panic`: the open and every request), which needs panics to unwind; the workspace's profiles say `panic = "unwind"`, and that line stays.

### Lists and Read-Only Opens

Two reads exist for a caller that lists entries and fetches one secret field later (`get_secret_field`, `get_totp_code`), which is what the FFI does:

- `KeepassVault::summaries(kind, query)` gives `EntrySummary` values (`vault::summary`) read from the stored entries. It builds no entity and copies no secret field (the kind rules look at the stored fields in place: whether a password is empty, a card's note lines); its entries, order and texts are those of `grep`, `find_totp`, `find_payments` and `find_notes`, and a test holds it to that. A change to what an entity list shows or matches is made in the summary too.
- `KeepassVault::open_for_reading` opens a vault that keeps no master password, keyfile content or challenge-response factor. Its saves and `reload` fail with a message; every new write path calls `refuse_if_opened_for_reading` (`write_atomically` does).

Whether an entry is a one-time-password entry is decided by `entry_otp_metadata`, once per entry per question, through `otp_url::parse_otp_url_metadata`: it parses the `otpauth://` URL with a stand-in for the seed and checks the seed in place, and is `Ok` exactly when `parse_otp_url` is. Use `parse_otp_url` itself only where the seed is needed (a code, the seed field, an entity). `crates/passlane-ffi/tests/freed_memory.rs` runs the FFI's searches under an allocator that looks into every freed block for the fixture's secret fields; a list that starts building entities fails it.

### Configuration Files

Passlane stores configuration in `~/.passlane/`:
- `vaults.json`: The vault registry — `{"version": 1, "vaults": [{name, path, keyfile?, hwkey?}]}`, one object per vault
- `.active_vault`: Name of the vault commands use by default
- `.kdf_hint.<name>`: Empty; its modification time is when the key derivation hint was last shown for the vault
- `.completion_cache.<name>`: Per-vault shell-completion caches (entry titles/usernames)

### Vault Trait System

The vault abstraction uses composition of traits:
- `PasswordVault`: Credential CRUD operations
- `PaymentVault`: Payment card CRUD operations
- `NoteVault`: Secure note CRUD operations
- `TotpVault`: TOTP entry CRUD operations
- `Vault`: Combines all four traits

This design allows for potential alternative storage backends beyond Keepass, though currently only `KeepassVault` is implemented.

### Action Execution Flow

1. `main.rs` parses CLI arguments using clap, migrates legacy config if needed, and resolves the target vault (`--vault`/env/active) into the current-vault global
2. Subcommand is matched to an Action implementation
3. Actions are categorized as `RoutedAction::Action` or `RoutedAction::UnlockingAction`
4. `UnlockingAction` types automatically unlock the current vault before execution
5. Vault unlocking walks one chain for every command (`actions/mod.rs`, sources injected for the tests): a live session-agent session first — the only source guaranteed prompt-free — then the OS keychain, then the password prompt, taking the first that opens the vault. At a terminal, a vault's recorded hardware key is looked for (`Candidates::device_key`, the `hardware_key` source) before the keychain is read and before the password is asked for, unless the session holds the factor or the command chose the key: a key that is not connected ends the command with nothing typed. `passwd` and the completion-cache build resolve `enrolled_challenge_factor` before their own prompt for the same reason. Without a terminal on stdin nothing may block: no hardware-key touch, no unbounded keychain wait, no password prompt; an agent named by `PASSLANE_AGENT_SOCK` that cannot be used is an error, never a silent fallback (see `docs/features/session-agent.md`)
6. Actions use the `MatchHandlerTemplate` pattern to handle single vs. multiple search results uniformly

### ItemType Pattern

Commands that work with different entry types (credentials, payments, notes, TOTP) use the `ItemType` enum to determine which vault trait methods to call. This is determined from command-line flags (`-p` for payments, `-n` for notes, `-o` for OTP); the entries live in whatever vault the command targets.

### Master Password Storage

The `keychain` module uses the OS keychain (Keychain on macOS, Credential Manager on Windows, Secret Service on Linux) to securely store master passwords — one entry per vault (`passlane_master_pwd` service, vault name as the account). Each store is a feature of the `keyring` crate in `Cargo.toml`; without the feature for a target, `keyring` silently keeps passwords in the process's memory. A Linux system may have no Secret Service at run time: reads and deletes then behave as "nothing stored", and only the commands that would store a password say `no keychain on this system: the password is not stored` — never "unlocked" or "stored" (`keychain::store_master_password`, `keychain::is_available`; see `docs/features/keychain.md`). Users can "unlock" vaults to store passwords, enabling seamless access, or "lock" them to remove the stored passwords and require manual entry; several vaults can be unlocked at once (`lock` targets one vault, `lock --all` locks everything). Every call to `keyring` goes through `keychain::store_call`: on Windows it lets one call into Credential Manager at a time, because calls that overlap in one process get wrong answers there (passlane#166, `docs/features/keychain.md`).

## Key Dependencies

- `keepass-ng`: Keepass file format support with save_kdbx4 and totp features
- `clap`: CLI argument parsing
- `keyring`: Cross-platform keychain access
- `clipboard`: Clipboard integration for copying passwords
- `comfy-table`: Table rendering for list views
- `inquire`: Interactive prompts
- `csv`: CSV import/export
- `serde`: Serialization for data models
- `uuid`: Entry identification

## Development Notes

- The CLI starts the interactive REPL when run without arguments
- All entry types (credentials, payments, notes, TOTP) use UUIDs for identification
- Search functionality uses regex patterns
- Clipboard integration automatically copies passwords/OTPs when displaying single results
- The TOTP implementation continuously refreshes and copies codes to clipboard
- A stored `otpauth://` URL is parsed only with `passlane_core`'s `vault::otp_url::parse_otp_url`, never with keepass-ng's `TOTP::from_str` directly: other clients leave `digits` out, the key-URI default is 6, and keepass-ng 0.12 reads it as 8. The stored URL is not rewritten on a read
- CSV import expects columns: username, password, title (older exports with a `service` column are accepted; `url`, `tags`, `expires`, `expiry_time` and `custom_attributes` columns are optional)
- `csv -p`, `csv -n` and `csv -o` import what `export -p`, `-n` and `-o` write (payment cards, secure notes, TOTP entries); the columns, the whole-file check before the vault is opened and the rule for rows already in the vault are in `docs/features/csv-import-export.md`
- Keepass compatibility is maintained through the `keepass-ng` crate
