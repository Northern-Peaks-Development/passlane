---
name: passlane-cli-verify
description: Exercise the real passlane CLI against a scratch vault on this Mac — build the binary, register a uniquely-named test vault in the real config (never active, keychain-seeded), drive interactive prompts through a pty with script, and clean everything up afterwards. Use whenever a passlane change needs CLI-level verification (AGENTS.md requires it for every PR), when testing show/list/export/reveal behavior including the agent policy, or when a scripted passlane invocation hangs on an interactive prompt.
---

# Verifying the passlane CLI with a scratch vault

AGENTS.md requires exercising the real CLI (all affected options and commands), not just
`cargo test`. This is the working recipe on this Mac. Everything here is fire-and-forget
scriptable except where noted.

## Principles

- **Never touch the user's real vaults or active vault.** Register a uniquely named test
  vault (e.g. `cli-verify-<issue>`) whose *file* lives in the session temp dir, always
  address it with `--vault <name>`, and answer **No** to "make it the active vault".
- **Use the real `~/.passlane` config, not a scratch `$HOME`.** On macOS the keychain
  domain is resolved per-`HOME`; with `HOME=<scratch>` passlane fails with "A default
  keychain could not be found" and `security` commands hang. A scratch vault registered
  in the real config works and is fully removable.
- **`PASSLANE_APPROVAL_LOG=<tmp>/approvals.log`** on every verification run that can
  trigger the agent policy, or test events land in the user's real
  `~/.passlane/approvals.log`. Each shell block starts with a fresh environment — set the
  env var in the *same* command, not an earlier one.

## Setup

```bash
cargo build          # cargo test does NOT refresh target/debug/passlane — build explicitly
T=$PWD/../agent-verify   # or a session temp dir; anywhere outside the repo
mkdir -p $T
P=$PWD/target/debug/passlane
NAME=clitest-<unique>
```

Create the vault with **`/usr/bin/expect`** (ships with macOS). Expect waits for each
prompt *pattern* instead of sleeping, and matching the final message tells you the run
**completed** — with printf+sleep, an Argon2 build that outlasts the sleeps wedges the
flow at a prompt invisibly (the transcript is buffered until EOF):

```bash
/usr/bin/expect -c '
set timeout 120
spawn '"$P"' vault add '"$NAME"'
expect "existing one?"           ; send "\r"                  ;# New
expect "Location:"               ; send "'$T'/'$NAME'.kdbx\r"
expect "Master password:"        ; send "<pw>\r"
expect "Repeat master password:" ; send "<pw>\r"
expect "Keyfile (optional):"     ; send "\r"                  ;# none
expect "Second factor:"          ; send "None\r"              ;# NOT a bare Enter: that is Phone
expect "active vault?"           ; send "n\r"                 ;# not active
expect "keychain?"               ; send "\r"                  ;# Yes: passlane creates the keychain item
expect "added."                  ;# completion marker — without this you cannot tell wedged from done
'
```

Prompt patterns in order, under the headings `Vault`, `Protection` and `Finish`:
New/Existing select → `Location:` → `Master password:` + `Repeat master password:` →
`Keyfile (optional):` → `Second factor:` select → make-active (**`n`**) → store-keychain
(Y/n) → the closing summary, whose first line is `Vault '<name>' added.`

- The name is given on the command line here; without it `Name:` is the first prompt.
- **`Second factor:` is a select whose default is `Phone`** — a bare Enter starts
  pairing a phone. Type `None` (the select filters as you type) and then Enter. A factor
  that cannot be used (pairing cancelled with an empty paste, no hardware key connected)
  prints the reason and asks `Second factor:` again.
- Adding an *existing* vault file: choose `Existing` (`\033\[B\r`), then `Location:` →
  `Master password:` (once) → `Keyfile (optional):` → `Second factor this vault opens
  with:` (default `None`, so Enter) → `The vault opens.` → the two closing questions.
- Under expect, answer a confirm (Y/n) with the letter and Enter (`n\r`), after waiting
  for its own prompt text — each `expect` above does that, so no Enter reaches the next
  prompt.

Whatever the add flow's store-keychain answer was, **seed the keychain with `unlock`
next** (single prompt, deterministic) before relying on the item:

```bash
/usr/bin/expect -c '
set timeout 60
spawn '"$P"' --vault '"$NAME"' unlock
expect "Master password of vault"   ;# the prompt reads: Master password of vault '<name>':
send "<pw>\r"
expect "unlocked"
'
```

Completion markers (`added.`, `unlocked`, `Imported N`, `Exported N`) are the signal to
move on. If an expect step times out, the transcript printed so far shows exactly which
prompt is stuck — kill by the vault name (`pkill -f "passlane.*$NAME"`), never a bare
`pkill -f passlane`.

### Keychain: never seed it with `security` — stay popup-free

A `security add-generic-password`-seeded item triggers a "passlane wants to access a key"
dialog on the first read, and **clicking Always Allow only lasts until the next rebuild**
(the debug binary is ad-hoc signed; every build gets a new signature). `-T "$P"` on the
item does not help, and keyring never sees items in custom keychains, so the
dedicated-keychain CI trick is out too.

The popup-free way is to let **passlane itself create the item** — the creating binary is
trusted for later reads, no dialogs at all (verified: reads return instantly; a dialog
blocks the process, so a hang *is* the symptom):

```bash
(printf '<pw>\n'; sleep 8) | script -q /dev/null $P --vault $NAME unlock
```

Rules:

- Build once per session (`cargo build`) and reuse that binary; a rebuild changes the
  signature, after which the old item prompts again. After a rebuild:
  `security delete-generic-password -s passlane_master_pwd -a $NAME`, then re-run the
  `unlock` line to re-create it popup-free.
- For the same reason the vault-add flow must complete the final "Store the master
  password in the keychain? (Y/n)" step with Yes (Enter).

### Seeding entries

- **Credentials (incl. custom attributes — the `agent` policy travels in the
  `custom_attributes` CSV column):**

  ```bash
  cat > $T/fixture.csv <<'EOF'
  username,password,title,custom_attributes
  alice,allow-pw,github.com,agent=allow
  bob,ask-pw,stripe-test,agent=ask
  carol,never-pw,root-server,
  EOF
  $P --vault $NAME csv $T/fixture.csv
  ```

  Do **not** add `expires`/`expiry_time` columns with empty values — an empty string fails
  bool/DateTime parsing; omit the columns entirely. Mind CSV column counts: a trailing
  `,,` row means *empty* custom attributes, and the entry silently lands on the default
  policy — check with a plain `list` run that `agent: ask` actually shows.

- **TOTP / payment cards:** interactive `add -o` / `add -p` via expect (same pattern as
  above). Every `add` opens the vault **before** its fields (passlane#187): with the vault
  locked the first prompt is `Master password of vault '<name>':`, and a vault that does
  not open ends the command with no field asked. Then TOTP asks label → issuer → website
  (optional, Enter skips) → secret → defaults-confirm (`n` there asks `Enter number of
  digits:` → `Enter period:` → algorithm; `edit -o` asks `Digits:` and `Period:` with the
  entry's values as defaults. A digit count outside 1 to 10 stays at its prompt with
  `A code cannot have <n> digits: it has 1 to 10. The usual number is 6.`, a period of 0
  with `A period of 0 seconds gives no code: the period is 1 second or more. The usual
  period is 30.`, an answer that is no number with `'<answer>' is not a period: …` /
  `… is not a number of digits: …`, an algorithm other than SHA1, SHA256 and SHA512 (either case) with
  `'<answer>' is not one of the algorithms SHA1, SHA256 and SHA512. The usual one is SHA1.`;
  the algorithm prompts are `Enter algorithm:` and `Algorithm:`, default `SHA1` or the entry's), cards ask name → color →
  number → holder → month → year → cvv → address (a month outside 1 to 12 stays at its
  prompt with `The month is a number from 1 to 12.`, a year that is not four digits with
  `The year has four digits, such as 2030.`; inquire keeps that line on screen while the
  answer is edited, so `expect` it once and check a second refusal by the next prompt
  not coming; erase an answer with `\x7f` per character), and a credential asks `Enter password
  to save` → title → URL → username → note → `Configure advanced fields` (y/N).
- **A save that fails after the fields:** the error, then `Try to save again? (Y/n)`.
  To get there at a pty, move the vault's file away once the vault is open (expect's
  `exec mv` at the first field prompt): the save fails with `Failed to read vault file
  ... nothing was saved.`; move it back before answering `y`. `n` ends with `The entry
  was not saved.` (`The edit was not saved.` in `edit`) and exit code 1. A keyfile that
  is moved away no longer fails a save: it is read once, at the unlock (passlane#190).
- **Two processes on one vault (passlane#190):** hold one command at a prompt and let a
  second one write (a `csv` import or an `edit` run from the shell, or expect's `exec`
  of a second expect script at the first field prompt). `add` and `edit` then print
  `The vault's file changed while the entry was typed.` / `... was edited. Opening it
  again ...` and save; an `edit` of an entry the other process changed too asks
  `'<title>' was also changed elsewhere. Save your edit over it? (y/N)` (match `also
  changed elsewhere`: at 80 columns a long question wraps, and a pattern that spans the
  wrap never matches); `delete` prints `The vault's file changed after the
  entries were listed. Opening it again ...` and deletes (passlane#195), or ends with
  `'<title>' was changed in the vault after it was listed. Nothing was deleted.` (`was
  deleted from the vault` for an entry that is gone) and exit code 1 when the other
  process touched a listed entry; a `delete` whose save fails asks `Try to save again?`
  and ends with `Nothing was deleted.` after `n`; every other command ends with `The
  vault's file was changed after it was opened, ...` and exit code 1. The prompts of `edit` for a
  credential: title → URL → username → `Do you want to change the password?` (a select,
  Enter is `y`) → `Enter new password` → `Confirmation:` → note → `Configure advanced
  fields`. `delete <pattern>` asks for a row only when several entries match. Each
  vault gets an empty `.<file name>.lock` beside it at its first save.
- **Payment cards and notes from a file:** `$P --vault $NAME csv -p cards.csv` (columns
  `name`, `number`, `expiry` as `MM/YYYY`; optionally `name_on_card`, `cvv`, `color`,
  `billing_street`, `billing_zip`, `billing_city`, `billing_state`, `billing_country`) and
  `$P --vault $NAME csv -n notes.csv` (columns `title`, `note`). Quicker than the `add -p`
  prompts, and the entries have the default policy (`never`).
- **TOTP entries from a file:** `$P --vault $NAME csv -o codes.csv` (columns `label`,
  `secret`; optionally `issuer`, `algorithm`, `period`, `digits`, `website`). Imported
  entries have the default policy (`never`), and no passlane command sets the `agent`
  attribute of a TOTP entry. For a vault with one TOTP entry of each policy
  (`Allowed:alice`, `Asked:bob`, `Refused:carol`), let the test fixture write one:
  `PASSLANE_VERIFY_VAULT_DIR=$T cargo test --test repl_otp -- --ignored verification_fixture`
  writes `$T/otp-policies.kdbx` (master password `repl175-master-password`); add it as an
  existing vault.
- **Notes via `add -n` don't work under a pty** — the multiline editor only ends on
  EOF, which neither `script` nor expect forwards cleanly. Verify note behavior with
  unit tests, or add the note another way.

## Driving interactive prompts: the pty recipe

inquire/rustyline need a terminal; feeding a plain pipe hangs or panics. Wrap in
`script`:

```bash
(printf '<answers>'; sleep N; printf '\x03'; ...) \
  | script -q /dev/null env PASSLANE_APPROVAL_LOG=$T/approvals.log $P --vault $NAME <cmd>
```

- **Select** (arrow menus): Enter picks the highlighted first option; send `\x1b[B\n`
  (down + Enter) for the second.
- **Confirm (Y/n)**: Enter = default; otherwise the letter **and Enter** (`y\n`). A
  letter alone is only typed into the prompt and answers nothing. Send the next answer
  after the next prompt has appeared, not in the same write.
- **Text/Password**: value + `\n`.
- **`show` copies to the clipboard and blocks 20 s**: send `\x03` (Ctrl+C) once the
  output appears to skip the wait.
- **Keep the pipe open with sleeps** between answers — if printf's output ends and the
  pipe closes while passlane is still working (Argon2 unlock takes seconds), prompts see
  EOF and cancel/panic. Budget ~2 s per prompt plus ~4 s for the first unlock.
- **`script` never forwards EOF to the pty** — anything that ends on EOF (multiline note
  editor) hangs forever. Kill the stuck process and redesign the input.
- A stuck session: kill it **by the test vault's unique name**, never with a bare
  `pkill -f passlane` — that pattern also matches the *user's own* passlane processes and
  would terminate an unrelated vault operation mid-save or mid hardware-key challenge:
  ```bash
  pkill -f "passlane.*--vault $NAME"; pkill -f "passlane.*vault add $NAME"
  ```
- Remember: under `script`, passlane's stdin and stdout **are** TTYs, so non-stdout
  reveals run in the *owner* context (an `agent=ask` entry prompts "Approve revealing…?").
  To exercise the *agent* context (no prompts, refusals), run the binary with `</dev/null`
  stdin or a stdout-revealing flag (`--out`, `--once`, `list --json`), or redirect stdout.

## The REPL's `import otp` and `export otp`

The REPL runs under a pty like any prompt, and `tests/repl_otp.rs` drives the same two
commands without one (lines on a pipe, the vault opened through a session-agent session
in a scratch `HOME`). What only a terminal shows is the owner's question on export, so
check that here. In the REPL (`$P --vault $NAME`, or `$P` with a scratch `HOME` whose
active vault is the test vault), wait for `passlane> ` before each line:

| Line | Marker |
| --- | --- |
| `import otp <good file>` (every column) | `Imported 2 entries` |
| `import otp <minimal file>` (`label,secret`) | `Imported 1 entry` |
| `import otp <bad file>` (a row with algorithm `MD5`) | `row 3 (label '…'): 'MD5' is not one of the algorithms SHA1, SHA256 and SHA512. …`, and no master-password prompt before it |
| `import otp <missing file>` | `Could not read '<absolute path>': No such file or directory` |
| `import otp <good file>` again | `2 rows are already in the vault (same label and issuer) and were skipped. Import them anyway with --duplicates.`, `Imported 0 entries, skipped 2 already in the vault`, and, for a phone-keyed vault, the `open vault` approval block only (nothing is saved) |
| `import otp --duplicates <good file>` | `Imported 2 entries` |
| `import otp` | `Usage: import [cards\|notes\|otp] [--duplicates] <file>` |
| `import otp ~/codes.csv`, `import otp "<dir with space>/m.csv"`, `…/my\ dir/m.csv` | `Imported 1 entry` each |
| `import otp $HOME/x.csv` | `'$HOME' is not expanded: …` |
| `export otp` | `Usage: export [type] <file>` |
| `export otp <file>`, answer `n` | `Skipped N entries restricted by their agent policy.`, the plaintext warning, `Exported 1 entries` (the `allow` entry) |
| `export otp '~/out yes.csv'`, answer `y` | the warning with the absolute path, `Exported <all> entries` |
| `export otp <missing dir>/x.csv` | `Could not write '<path>': …`, with no master-password prompt and no question before it, and no new line in the approval log |

- The export asks `N entries are restricted by their agent policy (agent=never/ask).
  Include them in the export anyway? (y/N)` only when the vault has such entries and
  stdin is a terminal. inquire redraws the prompt, so in expect answer it **once** (a flag
  around the `send`), or the second answer is typed at the next `passlane> `. The same
  holds for `Master password of vault` in a scratch `HOME`, where every command asks.
- Afterwards read the files: the `n` export holds only the `allow` entry, both are mode
  `0600`, and `PASSLANE_APPROVAL_LOG` has a `request` line for the `ask` entry per export
  (plus a `decision … approved` line for the `y` one) and nothing for the other two.
- Importing the same file twice adds its entries once (the second run skips them), so the
  counts of a rerun are those of the table. After an `import otp --duplicates` run the
  vault holds the entries twice: recreate it when the counts matter.

## Importing cards and notes (`csv -p`, `csv -n`)

`tests/repl_otp.rs` moves cards and notes between two vaults in the REPL without a
terminal. At a terminal, on the command line (the REPL lines are `import cards <file>` and
`import notes <file>`):

| Command | Marker |
| --- | --- |
| `csv -p <cards file>` (3 rows) | `Imported 3 entries` |
| the same again | `3 rows are already in the vault (same name and number) and were skipped. Import them anyway with --duplicates.`, `Imported 0 entries, skipped 3 already in the vault` |
| `csv -p <one row>` | `Imported 1 entry` |
| `csv -n <notes file>` twice | `Imported 2 entries`, then `2 rows are already in the vault (same title and content) and were skipped. …` |
| `csv -n -d <notes file>` | `Imported 2 entries` |
| `csv -p <a row with expiry 'soon'>` | `row 3 (card '…'): the expiry 'soon' is not MM/YYYY`, exit 1, no master-password prompt |
| `csv -p <a row with expiry '13/2031' or '12/30'>` | the same line with that expiry: the month is 1 to 12 and the year four digits, as at the `add -p` prompts |
| `csv -n <a row without content>` | `row 3 (note '…'): the note is empty`, exit 1, no master-password prompt |
| `csv -p <a notes file>` | ``row 2: CSV deserialize error: … missing field `name` `` |
| `csv -p -n <file>` | clap's `the argument '--payments' cannot be used with '--notes'`, exit 2 |
| `export -p out.csv` (answer `y`), then `--vault <second> csv -p out.csv`, then `--vault <second> export -p again.csv` | `Imported <all> entries`; `again.csv` has the rows of `out.csv` (the order of the rows may differ) |
| `export -p <a FIFO>` (`mkfifo`) | `Could not write '<file>': it is not a regular file`, at once, exit 1 |
| `export -n <a folder>` | `Could not write '<folder>': it is a folder, not a file` |

- `export -p` writes the address on one line (`billing_address`) and field by field
  (`billing_street` … `billing_country`); the import reads the fields, and the line only
  when the file has no fields. Put a comma in a street and a state in one card to see both
  survive the move.

## Key derivation (`vault kdf`, the hint at an unlock)

- `$P vault kdf $NAME` and the `KDF:` line of `vault info` read the file's header and ask
  nothing. `$P vault kdf $NAME --upgrade` asks what an open asks (and, with a phone key, one
  approval more for the save), then prints `Key derivation of vault '<name>' changed.` with
  `Before:` and `Now:`. A vault that needs no change, and refused values, end before any prompt.
- A vault below the default comes from another KeePass client, for example KeePassXC with
  AES-KDF: passlane does not write one. `keepassxc-cli db-info` shows the result.
- The hint (`Tip: the key derivation settings of vault …`) needs a pty and comes once in
  24 hours: `rm` or `touch -t` the mark, `~/.passlane/.kdf_hint.<name>`, to see it again.
- Under expect, the password prompt is drawn more than once: answer its first match only, or
  the password is typed into the next prompt.

## Phone-keyed vaults: the simulated phone

`examples/sim-app.rs` plays the Passlane app (pairing, answering approval requests,
the recovery sheet), so `vault add` with `Phone`, `hwkey add --phone` and the approval
block of every open and save can be exercised without a phone. These runs use a
**scratch world**, not the real config: the pairing state must not land in the real
`~/.passlane`.

```bash
cargo build && cargo build --example sim-app
S=<session temp dir>; mkdir -p $S/home $S/approvals
export HOME=$S/home PASSLANE_APPROVALS_DIR=$S/approvals PASSLANE_APPROVAL_LOG=$S/approvals.log
export PASSLANE_AGENT_AUTOSTART=0        # no session agent is started by a hold
export PASSLANE_APPROVAL_IDENTITY_STORE=file   # a scratch HOME has no keychain for the identity
mkdir -m 700 $S/run; export TMPDIR=$S/run; unset XDG_RUNTIME_DIR PASSLANE_AGENT_SOCK
SIM="$PWD/target/debug/examples/sim-app"; AG="$PWD/target/debug/passlane-agent"   # cargo build -p passlane-agent
```

- **The session agent is found through `TMPDIR`** (or `XDG_RUNTIME_DIR`): without the two
  lines above a scratch run talks to the user's own running agent. Set them, and start a
  scratch agent only when the run needs one: `$AG --socket $S/run/passlane-agent.sock &`
  (keep its pid and stop that pid afterwards). `cargo`, `rustup` and `npm` need the real
  `HOME`: build first, export the scratch one after.
- **Who can redeem a response** (the request's one-time response key, SPEC §2): a request
  made at a terminal is answered at that command's own prompt, and `$P approve --response -`
  (the response on standard input) from a second shell refuses it with `this response (request …) cannot be opened: …`. A
  request made without a terminal (`< /dev/null`) is answered with `echo "$BLOB" | $P approve` (or `--response @file`, which removes the file;
  the response as an argument still works and prints a deprecation notice),
  and needs the scratch agent to be running *before* the command asks; a vault that is
  locked needs `$P unlock --session` (pty) first, since a scratch `HOME` has no keychain.
  Stopping the agent, `sessions revoke all` or `lock` between the request and the response
  drops the key: the response is then refused and the command is run again.

- **What the scratch agent holds** is read with `$P sessions list`. An answer handed over
  by `approve` with the once scope is listed as `challenge-response | once | on first use,
  or in <N>s (…)`; with the agent started with `--max-session-secs 45` it is gone 45 s
  later, unused. After a save, the timed `challenge-response` row of the earlier file stays
  until the next open of the vault (`list < /dev/null`) and is gone after it. `vault rename`
  and `vault remove` (a confirm under a pty) end with `Revoked <N> agent session(s) of vault
  '<old name>'.`, and `lock --all` with no vault registered prints `No vaults configured`
  (and `Revoked <N> agent session(s) of unregistered vaults` when the agent held any).
- With a scratch `HOME` the macOS keychain is unreachable: every command prints
  `Warning: the master password stored for vault '<name>' could not be used (… A default
  keychain could not be found.); asking for it instead.` and asks `Master password of
  vault '<name>':`. That is expected here; answer the prompt. Answer **No** to the
  keychain question of `vault add`.
- **Pair once**: `$P approvals pair --no-qr` in a pty prints the `…/pair.html#…` link;
  `$SIM pair '<link>' --state $S/sim.json` prints the pairing response on its last line;
  paste it at `Paste the pairing response`, then answer the `Mutual confirmation code …
  same code?` confirm with `y` and Enter. The phone is then named `simulator`.
  The pairing ends with `This computer: <name> (key id <8 characters>)` and `The app lists
  this computer under that name, with the same key id.` on stderr; the simulator prints
  what the app would list as `App lists — computer:    <name> (<8 characters>)`, and the
  two must agree. `$P approvals list` ends with the same `This computer:` line. The name
  is `<user> on <host>`; `--name <NAME>` on the pairing command or
  `PASSLANE_COMPUTER_NAME=<NAME>` sets it (unset the variable in the scratch environment
  unless it is what is being verified). `$SIM answer` prints the requester of a request
  as `App shows — asked by:    <name>`.
- **Pair a second phone**: the same with another `--state` file (one file is one
  phone: pairing with the same file again keeps its identity and its keys, as the app
  does). It reports `simulator` too, so `Name for this phone:` follows the confirm, with
  `simulator 2` filled in: Enter accepts it, and clearing the line (backspaces) and Enter
  cancels with `no name was given`. `approvals pair --label <NAME>` skips the question.
  `approvals rename <OLD> <NEW>` needs no pty and prints `Phone '<OLD>' renamed to '<NEW>'.`
- **Answer an approval**: by default the block shows only the QR code, no link. While
  the command waits at `> Paste the approval response (empty to cancel) [input is not
  shown]:`, take the link from a second shell (same environment, no pty needed):
  `$P approvals pending` lists the request (`<id> … awaiting approval`), `$P approvals
  link <id>` prints its link. `$SIM answer '<link>' --state $S/sim.json` prints the
  response on its last line; send it and Enter to the waiting command. A "create the key"
  request (`vault add`, `init`, `hwkey add --phone`) needs `--scan-back`; `--timed <secs>`
  approves an open with a time limit; `--deny` refuses; `--allow-computer` answers the one-time
  question for a computer that is new to the key (see "Two computers" below). The simulator also answers an
  agent's reveal request (`show '<ask entry>' < /dev/null` prints the link on stdout).
- `--no-qr` puts the link in the block itself, which is the simpler way when the QR code
  is not what is being verified. `--link` also **copies the link to the real
  clipboard**; so does a plain `show` with the password. Prefer `list` to `show`, and
  use `--link` only when the clipboard line is what is being verified.
- The QR code's width depends on the request's size (113 columns for pairing, 117 for a
  request of a vault with a short name, 121 with a long one). A pty narrower than that gets
  `The terminal is 80 columns wide and the QR code needs 117.` and the link instead, so
  set the pty's size when the block with the QR code is the thing to verify (expect:
  `set stty_init "columns 130 rows 70"` before `spawn`; python: `TIOCSWINSZ` on the pty).
- A command that saves (`csv`, `add`, `edit`) shows two blocks: `open vault`, then
  `save vault`. Wait for the second heading before fetching the second link, and skip
  the requests already answered when reading `approvals pending`.
- Markers: `Received N characters.` after a paste, `The vault opens.` when an existing
  vault is added, `Vault '<name>' now needs your phone 'simulator' to open and save.`
  after `hwkey add --phone`, `The approval was cancelled: nothing was pasted.` after an
  empty paste.
- `hwkey remove` (any kind of key) is refused without a terminal and asks
  `Remove the hardware key from vault '<name>'? (y/N)` (or `… the phone-held key …`) under
  the pty: `expect` that question and send `y`. With no YubiKey, the removal that can be
  run to its end is `hwkey remove --secret` on a vault created with a virtual key: after
  the question, `expect "Enter the backed-up"` and send the 40 hex characters. A session
  (`unlock --session`) that holds the key factor does not answer for it. The result is
  `Second factor removed from vault '<name>'.` and a `key_removed` line in
  `approvals.log`.
- **An approval that fails ends the command** (exit code 1, one approval block, no
  password prompt after it): `That approval response answers request …` for a response
  to an earlier request (keep the response of a successful run and paste it again),
  `The approval response was not accepted: <reason>. This prompt waits for request …` for
  anything that is no response,
  `The approval was denied: denied on the simulator` after `--deny`. To check it for a
  master password that was not typed, start the scratch agent, run `unlock --session`,
  then a command that saves (the held answer ends at the save): the next `list` prints
  `Unlocking vault via the session agent...` and its own approval block.
- A vault whose registry entry lacks a factor the file needs (delete `phone_key` from the
  scratch `vaults.json`) ends with `Incorrect key. The password may still be right: …`, and then
  `If the key on your phone protects it, 'passlane … hwkey use --phone' records that with one
  approval; the vault file is not changed.` when a phone is paired (`If a key on your phone
  protects it, run 'passlane … hwkey use --phone', which pairs the phone first; if a hardware key
  does, connect it and run 'passlane … hwkey use'. …` when none is).
- **Two computers** (#230): one scratch world per computer (its own `HOME`,
  `PASSLANE_APPROVALS_DIR`, `PASSLANE_APPROVAL_LOG` and `TMPDIR`; `PASSLANE_COMPUTER_NAME` tells
  them apart on the phone), one `--state` file for the phone, and the vault file at one path both
  use. Enroll on A, then on B either `hwkey use --phone` (vault registered password-only: write it
  into B's `vaults.json`), which pairs first when B has no phone (`No phone is paired yet, so pair
  first: pair the phone that holds the key of this vault.`, the pairing prompts, then the password),
  or `approvals pair` and `vault remove` + `vault add` (`Existing`, `Phone`; with no phone paired:
  `No phone is paired on this computer, so the phone that holds the key of this vault cannot be
  asked. …`, and the question again). The simulator asks the app's one-time question for a computer new to a key: the
  first open or save from B prints `App asks first — Let '<computer>' use the key of '<vault>'?`
  and answers nothing; answer that link again with `--allow-computer` (or `--deny`). Markers:
  `Vault '<name>' opens with your phone 'simulator' on this computer from now on. The vault file
  was not changed.` after `hwkey use --phone`; `… so nothing was recorded, and the vault file was
  not changed.` when it did not open (`vault add`: `… The vault did not open with this master
  password and the key on your phone, so it was not added, and the vault file was not changed.`), with `Your phone finds the key by an id made from the path of
  the vault file …` (after a cancelled paste: `If your phone said that it does not hold the key:
  Your phone finds …`, since neither the app nor the simulator gives a response then). A file at another path on B is asked for under
  another id, and the simulator says `this app holds no key for vault '<id>'`; with the `Vault id:`
  that `vault info` prints on A, `hwkey use --phone --vault-id <id>` and `vault add <name>
  --vault-id <id>` (location, password, keyfile, then the approval; no `New`/`Existing` and no
  factor question) open it there (#236).
- **The approval page is no holder** (#149). `$P approvals enroll` enrolls the page for reveals
  only (`The approval page '<label>' (key id …) is enrolled. …`; `approvals list` shows it under
  `Approval page:`, phones under `Paired phones:`). With only the page enrolled, `hwkey add --phone` and the phone step of `vault add`
  print `No phone is paired yet, so pair first: …` and pair; with phones paired the question
  is `Which phone?` and the page is not listed. `--approver <the page's label>` ends, before
  the master-password prompt, with `'<label>' is the approval page, which approves reveals
  and holds no vault key. …`. A vault whose `phone_key.holder_kid` in the scratch
  `vaults.json` is the page's kid ends every open with `This vault's key was held by the
  approval page '<label>', and the approval page no longer holds keys. …`.
- **The page itself** (reveals, its fixed message for an open, save or create-key link, the
  notice about keys a browser still stores) is exercised in the same scratch world: serve
  `page/` locally over https, open it in a headless browser with a virtual passkey
  authenticator, enroll with `$P approvals enroll --page <local URL>`, and approve the link
  an `ask` entry's refused read prints. Never the deployed page. Its unit tests are
  `cd page && node tests/run.mjs`. Serve it with the deployment's response headers:
  `page/tests/serve.mjs` exports `handler` (plain http when run directly; for https wrap
  it in `node:https` with a throwaway `openssl` certificate for `localhost`, and start
  Chrome with `--ignore-certificate-errors`, which WebAuthn accepts). A script or a style
  the content policy refuses then fails here as it would in production; the browser's
  log (CDP `Log.entryAdded`) shows the refusal. `enroll` copies its link to the real
  clipboard at a pty: save and restore the clipboard around it.

## Gotchas

- **Never run the freshly built binary against the user's real vaults.** Any
  rebuild changes the ad-hoc signature, so the first keychain access to *real*
  items (`vault list` and `status` read the lock state of every configured
  vault!) triggers a permission popup per item — which also **blocks the run
  until a human answers**, so an unattended verification session wedges there.
  Scope every invocation to the test vault (`--vault $NAME`); check
  registration with
  `python3 -c "import json; print([v['name'] for v in json.load(open('$HOME/.passlane/vaults.json'))['vaults']])"`
  instead of `vault list`, and never use `vault list`/`status`/`vault info`
  with the debug binary outside the test vault.
- Unit tests (`cargo test`) are hermetic — no test reads the keychain. If a
  popup appears "during tests", it came from a stray binary invocation around
  them (often a sanity-check `vault list` after a rebuild).
- `Unlocking vault...` is a notice on **stderr**: stdout of `list --json` is pure
  JSON and pipes straight into `jq`/`python`. Under `script` the pty merges the
  two streams, so capture JSON from a run without a pty (keychain-seeded vault).
- Exit codes: capture them on an unpiped run (`$P ... ; echo $?`) — in a pipeline you get
  the last command's status (zsh: `$pipestatus[1]`, bash: `${PIPESTATUS[0]}`).
- The REPL works under `script`: `(printf 'show <pat>\n'; sleep 5; printf '\n'; ...;
  printf 'quit\n'; sleep 2) | script -q /dev/null $P --vault $NAME repl`.
- Verify file side effects directly: `ls -l ~/.passlane/.completion_cache.$NAME`
  (owner-only, `title:username` lines only), `~/.passlane/approvals.log` or your
  `PASSLANE_APPROVAL_LOG` (JSONL, 0600).

## Cleanup — always

```bash
security delete-generic-password -s passlane_master_pwd -a $NAME  # deterministic, never prompts
rm -f ~/.passlane/.completion_cache.$NAME
rm -rf $T
```

Prefer the direct `security` delete for the keychain item: `passlane --vault $NAME lock`
removes it too, but if the binary was rebuilt since the item was created, the delete
triggers a keychain permission prompt that **blocks the run until a human answers** —
fine interactively, a wedge in unattended cleanup. (`security` never prompts for its own
partition.) Run `lock` only when you know the binary is the one that created the item.

`vault remove <name>` asks a `(y/N)` confirm — under the pty, send `y` and Enter with a
generous delay (`sleep 3; printf 'y\n'`; the letter alone does not answer). If the pty
answer doesn't land, remove the registry entry directly instead of fighting the prompt
(safe equivalent for a non-active vault — `vault remove` only rewrites the registry,
clears the cache, and moves the active pointer when the removed vault was active):

```bash
python3 - <<EOF
import json
p = '$HOME/.passlane/vaults.json'
d = json.load(open(p))
d['vaults'] = [v for v in d['vaults'] if v['name'] != '$NAME']
json.dump(d, open(p, 'w'), indent=2)
EOF
```

Then confirm the user's world is intact **without running the debug binary**: read
`~/.passlane/.active_vault` (unchanged), and re-run the registry python check above (no
`$NAME` entry) — do **not** use `$P vault list` here, it reads the keychain lock state of
every real vault through the freshly built binary and blocks on permission dialogs (see
Gotchas). Also confirm no `approvals.log` test entries were left in `~/.passlane` (delete
the file if it only contains test events — check the `vault` field on each line first).
