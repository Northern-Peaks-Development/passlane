# Phone-first CLI flows

Design for issue #111. Status: **agreed** (2026-12-09) and **implemented** (2026-12-10) by the
issues of [section 11](#11-implementation-issues), #114 to #121, with one part still open: the
no-terminal output of the phone transport (item 7, issue #120, [section 10.9](#109-show-without-a-terminal)),
whose "after" transcript is still the design's text. The open questions are answered in
[Decisions](#decisions). Where the implementation corrected the design, the section says so; the
"Today" columns and the "before" transcripts describe the CLI as it was at `77df467`.

## 1. Summary

The flows that involve the phone (`vault add`, `init`, `hwkey add --phone`, and the approval
prompt on every open and save of a phone-keyed vault) are rewritten around two decisions:

- **The phone is the default approval device.** The text is written for someone holding the
  Passlane app.
- **The approval link is behind options.** By default the CLI shows the QR code for the app.
  The `https://…/approve.html#…` link is printed only when asked for (`--link`) or when the QR code
  cannot be shown. Since #149 the approval page approves reveals only: a vault's key is held by the
  Passlane app, and the page is not offered as its holder ([section 4](#4-the-web-page-path)).

What changes for the person at the terminal:

| | Today | Proposed |
|---|---|---|
| Lines of text around the QR code | 6, plus the link (about 830 characters) | 3 |
| Times the enrollment is explained before one approval | 3 | 1, at the QR code |
| Approval link | always printed and copied to the clipboard | only with `--link`, or as a fallback |
| QR code off | not possible | `--no-qr` |
| Visual structure | none | section headings, one emphasised action line, distinct warnings |
| Paths with `\ `, quotes | rejected | accepted |

The observations about today's behaviour come from reading the code at `77df467` and from running
the built CLI in a pseudo-terminal against scratch state ([section 10](#10-beforeafter-transcripts)).

## 2. Wording rules

One term per thing, used in every message of these flows.

| Say | For | Instead of |
|---|---|---|
| **your phone**, or its name in quotes (`'iPhone'`) when several are paired | the device with the Passlane app | pinned approver, approver, holder, "the device that holds the key" |
| **paired** | a phone this computer knows | pinned |
| **phone-held key** (in names and headings), **the key on your phone** (in sentences) | the vault's second factor on the phone | virtual key, challenge-response factor |
| **approve**, **approval** | one answer from the phone | request, `request 1e64b0eb…` |
| **approval response** | the text pasted back into the terminal | blob, response blob |
| **open**, **save**, **create the key for**, **remove the key from** | the four things an approval is for | opening / unlock, saving, creating / enrolling / enroll the phone-held key for |
| **the approval page**, which **approves reveals** and **holds no vault key** | the web page of `approvals enroll` | a phone, a holder, "phone or approval page" |
| **this computer**, with its name and **key id** (`This computer: ada on mbp (key id 2383a4c0)`) | the computer as the phone lists it | requester, CLI identity |
| **recovery sheet** | the printed or saved copy of the key | backed-up HMAC-SHA1 secret, slot secret |
| **recovery secret** | the 40 characters on the recovery sheet | HMAC-SHA1 secret (hex) |
| **the vault now needs your phone** | the result of adding the key | re-keys the vault, enrolled |
| **keep the vault open for N minutes** | one approval covering later commands | timed session, "holds one approval in the session agent" |
| **expires HH:MM (N min)** | the time to approve by | "expires at 17:43:05 (in about 15 minute(s))" |

Rules:

1. Say each thing once, at the step it belongs to.
2. A question is a question. Explanations go in the help line under the prompt, which inquire
   removes when the prompt is answered.
3. One line tells the person what to do next. It is the only emphasised line on screen.
4. Request ids, the session agent, seeds and file names of internal state appear only in
   no-terminal output and error messages, where a script or a person debugging needs them.
5. Sentences end with a full stop. Times are local `HH:MM`. No "(s)" plurals.

"Enroll" stays in command names and their help (`hwkey add`, `approvals enroll`), which this design
does not rename.

## 3. The approval block

One layout for the approvals a vault's phone-held key gives: open, save and create the key — and, since
the removal became an approval of its own, remove the key (`Approve on your phone: remove the key from
vault 'work'`, after the confirmation `Remove the phone-held key from vault 'work'?`).
It is printed by one function today (`RealTerminal::show` in `src/phone_key/transport.rs`), and
stays that way.

Pairing (`approvals pair`, and pairing inside `vault add`) and `approvals enroll` are not this
block. They have their own screens with their own steps, and those steps stay: the confirmation
code, the pairing response, and the question whether the phone shows the same code. This design
changes only their wording (section 2) and when their link is printed (section 4).

**Open** (every command that reads a phone-keyed vault):

```
Approve on your phone: open vault 'work'

    (QR code)

Scan the code with the Passlane app and approve, then paste the response here.
Expires 08:03 (5 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received 1007 characters.
```

**Save** (the second approval of a command that writes):

```
Approve on your phone: save vault 'work'
This command needs two approvals: one to open, one to save. A save always asks;
to skip the open in later commands, choose a time limit when you approve it.

    (QR code)
…
```

**Create the key** (`vault add`, `init`, `hwkey add --phone`):

```
Approve on your phone: create the key for vault 'work'

    (QR code)

Scan the code with the Passlane app. It creates the key and shows a recovery sheet:
save or print the sheet, then scan it back in the app. Paste the response here.
Expires 08:13 (15 min).
> Paste the approval response (empty to cancel) [input is not shown]:
```

Decisions:

| Element | Today | Proposed |
|---|---|---|
| Heading | `Approval needed to opening vault 'work' (request 3c75ad75…): <link>` | `Approve on your phone: open vault 'work'`, emphasised |
| Link | always, on the heading line | not printed ([section 4](#4-the-web-page-path)) |
| Instruction | "Scan the QR code with the device that holds the key for vault 'work' (or open the link there), approve the request, and paste the response below." | one sentence, written for the app |
| Expiry | "The request expires at 08:03:27 (in about 5 minute(s))." | `Expires 08:03 (5 min).` |
| Grace period | "An answer approved in time is accepted until 08:08:27 even if it arrives later." | **dropped from the block.** The time appears only in the message for a request that expired: `The approval for open vault 'work' expired at 08:03. Run the command again.` |
| Request id | in the heading | **dropped from the block.** Kept in no-terminal output and in errors, where `passlane approve` and `passlane approvals pending` use it |
| Clipboard notice | "Approval link copied to the clipboard." | only with the link ([section 4](#4-the-web-page-path)) |
| Paste prompt | "Paste the approval response for opening vault 'work' (leave empty to cancel)" | `Paste the approval response (empty to cancel)`; the heading already says what for |
| `Received N characters.` | kept | kept, dimmed |
| Tip after the approval | "Approve with a timed session to skip re-asking while it lasts." after every once-only approval, enrollment and save included | **dropped as a separate line.** The advice moves to the two places it can be acted on: the second line of a save block (above), and the closing summary of an enrollment |
| Second-approval note | printed after the block, before the prompt | the second line of the save block |

The design had a second form of the block for a vault whose key was held by the approval page
(`Approve on the approval page: …`, with the link under the heading). It was removed with #149: the
page holds no vault key, so the heading is always `Approve on your phone: …`.

No new `--verbose` option is introduced for the grace period or the request id.

The hold offer after an open (`Hold this approval in the session agent for 60 minutes, so commands
until then do not ask the phone again?`) keeps its place and default. Its text becomes
`Skip the phone for vault 'work' for 60 minutes, or until the next save?`

Both texts were corrected while implementing #115 (2026-12-09): a save always needs its own
approval, because it rotates the seed, so no time limit covers the open and the save with one; and
the hold keeps the phone's answer, not the master password, and ends at the next save. The first
wording said "To cover both with one, choose a time limit when you approve the open" and "Keep
vault 'work' open for 60 minutes, so commands until then do not ask your phone?".

A cancelled paste ends the command with `The approval was cancelled: nothing was pasted.` Today it reads
`External challenge-response failed: cancelled at the terminal: no response was given`; the
`External challenge-response failed:` prefix comes from keepass-ng and is removed from every message
of the phone transport.

The messages that guide a wrong paste (a recovery secret or a request link pasted at the prompt)
keep their meaning and are reworded to the terms in section 2.

An approval that ends without an answer ends the command there (passlane#146), with the approval's
own message as the whole error and exit code 1, wherever the master password came from (the session
agent, the keychain, the prompt). Nothing is said about the password, it is not asked for again, and
no second request is made:

| How it ended | The error |
|---|---|
| A response to another request was pasted | `That approval response answers request c5ecffce… (already approved and used); this prompt waits for request da0c18b4… (open vault 'work'). It was not used, and nothing was spent. Run the command again.` |
| The response did not verify | `The approval response was not accepted: <reason>. This prompt waits for request da0c18b4… (open vault 'work'). Run the command again.` |
| Denied on the phone | `The approval was denied: <reason>` (it read `refused by the approver: <reason>`) |
| Expired | `The approval for open vault 'work' expired at 08:03. Run the command again.` |
| Empty paste | `The approval was cancelled: nothing was pasted.` |

Before, a master password from the keychain was followed by `Warning: the master password stored for
vault 'work' could not be used (<the error above>); asking for it instead.`, the password prompt and
a second approval block. That warning is now only for a stored password that could not be read or
that the vault refused. In the second case, and in the `Incorrect key` error of a typed password, a
sentence says that the password may still be right, since a KeePass file does not say which part of
its key was refused: `… vault 'work' may need a second factor that is not recorded for it on this
computer (a keyfile, a hardware key or a phone-held key that was set up on another computer).` Only
the kinds of factor that the vault's registry entry does not record are named.

## 4. The web-page path

### Options

Two global options, declared like `--vault` (usable with every command), each with an environment
variable:

| Option | Environment variable | Effect |
|---|---|---|
| `--link` | `PASSLANE_APPROVAL_LINK=1` | Also print the approval link, on its own line under the heading, and copy it to the clipboard. For opening on the phone, or for passing the request on. |
| `--no-qr` | `PASSLANE_NO_QR=1` | Do not draw the QR code. The link is printed instead (not copied unless `--link` is also given). |

Each is on when the option is given or the variable is set to `1`, `true`, `yes` or `on` (any
case, the spellings `PASSLANE_AGENT_AUTOSTART` already reads). There are no negative options
(`--no-link`, `--qr`): to turn a variable off for one command, set it to `0` or empty for that
command (`PASSLANE_NO_QR=0 passlane show example`).

With `--link`:

```
Approve on your phone: open vault 'work'
https://approve.example/approve.html#UExBUAED… (about 830 characters)
Link copied to the clipboard.

    (QR code)

Scan the code with the Passlane app, or open the link, and approve. Then paste the response here.
Expires 08:03 (5 min).
> Paste the approval response (empty to cancel) [input is not shown]:
```

There is no existing way to turn the QR code or the link off: no option, no environment variable,
no terminal-width check. `--page <URL>` and `PASSLANE_APPROVAL_PAGE` choose *which* page a pairing
link points at and are unchanged.

### What is shown when

| Situation | QR code | Link | Clipboard |
|---|---|---|---|
| Terminal, key on a phone (the default) | yes | no | no |
| `--link` | yes | yes | yes |
| `--no-qr` | no | yes | no |
| `--link --no-qr` | no | yes | yes |
| Terminal narrower than the QR code | no; one line says why | yes | no |
| stderr is not a terminal (redirected) | no | yes | no |
| stdin is not a terminal (scripts, agents) | only if stderr is a terminal | yes, on stdout, as today | no |

Notes:

- **Narrow terminal.** The QR code's width depends on the size of the request, which grows with
  the vault's name. It was about 105 columns wide and 55 rows tall when this was designed; the CLI
  built for #153 drew a pairing code 113 columns wide and the code of an open, a save or a new key
  117 columns wide (121 for a vault with a 47-character name). When
  the terminal is narrower, a wrapped code cannot be scanned, so it is not drawn:
  `The terminal is 80 columns wide and the QR code needs 117. Widen the window and run the command
  again, or open this link:` followed by the link. The fallback is automatic so that nobody is
  stuck in the middle of `vault add`.
- **The approval page is no holder (#149).** The page approves reveals (`ask` entries) and holds no
  vault key: the app keeps a key in the device's Keychain behind Face ID, and a web page can only
  keep one in the browser's site storage, which the browser may evict and which has no such
  protection. `hwkey add --phone`, `vault add` and `init` choose among paired phones only; with only
  the page enrolled they start the phone pairing. `--approver` with the page's name is refused:
  `'approval-page' is the approval page, which approves reveals and holds no vault key. A vault's
  key is held by the Passlane app: pair it with 'passlane approvals pair', then run this command
  again.` A vault whose registry entry names the page as its holder ends every open with `This
  vault's key was held by the approval page 'approval-page', and the approval page no longer holds
  keys. Remove the factor with the recovery sheet ('passlane --vault work hwkey remove --secret'),
  then run 'passlane --vault work hwkey add --phone' to keep the key in the Passlane app.` An open, save or create-key
  link opened on the page gets a fixed message there and no answer.
- **No terminal.** Unchanged in substance: the link is on stdout, as one whitespace-separated word,
  on a line that also carries the request id; the command then exits with guidance or waits for the
  session agent. What changes is that the QR code is no longer written to a stderr that nobody can
  see, and the instruction "paste the response below" is not printed where there is no prompt.
- **Pairing** (`approvals pair`, and pairing inside `vault add`) follows the same table for its QR
  code and link only: QR code by default, link with `--link` or as a fallback. Its confirmation
  codes and its other steps are unchanged, but for one added since (#142): a phone that reports a
  name another paired phone has is asked for another one (10.10). `approvals enroll` is the page's own pairing
  command and always prints its link. `approvals link <request>` exists to print a link and is
  unchanged.
- **Session agent, agent-held answers.** Unaffected. A held answer opens the vault with no block at
  all, as today.

## 5. `vault add` and `init`

Both already run the same function (`setup_vault` in `src/actions/vault.rs`). The design changes
the order, the texts and the ending.

### Step order

The same order for a new and an existing vault:

| # | Section | Prompt | Notes |
|---|---|---|---|
| 1 | Vault | `Name:` | skipped when given on the command line |
| 2 | | `Create a new vault or add an existing one?` — `New` / `Existing` | |
| 3 | | `Location:` | [section 8](#8-input-handling) |
| 4 | Protection | `Master password:` (new: then `Repeat master password:`) | |
| 5 | | `Keyfile (optional):` | |
| 6 | | New: `Second factor:` — `Phone` / `Hardware key` / `None`. Existing: `Second factor this vault opens with:` — `None` / `Phone` / `Hardware key` | the option labels are the same in both |
| 7 | | Phone: pair if no phone is paired, then the approval block. Hardware key: slot, then touch | the new vault's file is written before this step |
| 8 | Finish | `Make 'work' the active vault?` | |
| 9 | | `Store the master password in the keychain?` | |
| 10 | | closing summary | |

What moves, and why:

- **The master password comes before the second factor** in both branches. Today a new vault asks
  for the factor first and an existing vault for the password first.
- **Nothing is explained ahead of time.** Today three paragraphs about the phone print between the
  factor question and the password prompts. The one explanation now sits in the approval block
  (section 3).
- **Choosing a factor that cannot be used re-asks the question** instead of ending the command: no
  hardware key connected, or pairing cancelled. The answers given so far are kept. For a new vault
  the choice `None` is then still available, and the closing summary says how to add the phone
  later (`passlane hwkey add --phone`).
- **The phone's name is stated in half a line**, under the factor answer: `Using your phone
  'iPhone'.` With several phones paired the existing question stays, as `Which phone?`

### Prompt texts

| Today | Proposed prompt | Help line under the prompt |
|---|---|---|
| Enter a name for the vault | `Name:` | A short name like 'personal' or 'work'. You pick the vault with --vault <name>. |
| Do you want to create a new vault or open an existing one? | `Create a new vault or add an existing one?` | |
| Enter vault location | `Location:` | A file path, or a folder to put <name>.kdbx in. A synced folder (iCloud Drive, Dropbox) makes the vault available on your phone. |
| Enter path to existing vault file | `Location:` | The .kdbx file to add. |
| Please enter new master password / Retype new master password | `Master password:` / `Repeat master password:` | |
| Please enter master password of the vault at <path> | `Master password:` | |
| Enter location for the Keyfile to encrypt the vaults with, or leave empty to not use a keyfile | `Keyfile (optional):` | Leave empty for no keyfile. A keyfile is a second secret stored as a file; create one with KeePassXC. |
| Protect the vault with a second factor? | `Second factor:` | Phone: your phone approves every open and save. Hardware key: a YubiKey you touch on every open and save. |
| Does this vault require a second factor to open? | `Second factor this vault opens with:` | What the vault was protected with when it was created. |
| Store master password in keychain? You can also save it later using the 'unlock' command. | `Store the master password in the keychain?` | You can do this later with 'passlane unlock'. |

The option labels `Phone (approve on your phone)`, `Phone-held key` and `Hardware key (e.g. a
YubiKey)` become `Phone`, `Hardware key` and `None` in both questions.

### Closing summary

One block, the action's result on stdout. Its first line keeps the words `Vault '<name>' added.`

```
Vault 'work' added.

  Location       ~/Dropbox/work.kdbx
  Opens with     master password and your phone 'iPhone'
  Active vault   no — use --vault work, or 'passlane vault use work'
  Keychain       master password not stored — 'passlane --vault work unlock' stores it

! Keep the recovery sheet offline. Without your phone it is the only way into this vault
  ('passlane --vault work hwkey remove --secret').
Tip: a save always asks. To skip the open in later commands, choose a time limit when you
  approve it.
```

On a system without a keychain (passlane#156: Linux with no Secret Service) question 9 is not asked and the
row reads `Keychain       no keychain on this system: the password is not stored`.

The commands in the block carry `--vault <name>` unless the vault was made the active one: a plain
`passlane unlock` or `passlane hwkey remove` works on the active vault. (Corrected in #121: the
first version of this block showed the plain commands for a vault that is not active.)

The warning appears only for a vault with a second factor (the hardware-key variant names the
slot's secret instead of the sheet). The tip appears only for a phone-keyed vault
([section 6](#6-enrollment)).

`init` prints the same block and one more line: `Passlane is set up. 'passlane add' stores your
first entry.`

## 6. Enrollment

`hwkey add --phone` and the phone step of `vault add` / `init` print the same three things:

1. `Using your phone 'iPhone'.` (or the pairing, or `Which phone?`)
2. The "create the key" approval block of section 3. Its instruction is the one statement of what
   happens on the phone: the app creates the key, shows the recovery sheet, and wants it scanned
   back.
3. One closing statement:

   ```
   Vault 'work' now needs your phone 'iPhone' to open and save.
   ! Keep the recovery sheet offline. Without your phone it is the only way into this vault
     ('passlane hwkey remove --secret').
   Tip: a save always asks. To skip the open in later commands, choose a time limit when you
     approve it.
   ```

   In `vault add` the warning and the tip are part of the closing summary instead, and its
   `Opens with` row is the first line, so nothing is said twice.

The tip was corrected while implementing #119 (2026-12-10), as the save block's second line was in
#115: a save rotates the seed and always needs its own approval, so no time limit makes commands
"not ask again". The first wording said "Tip: choose a time limit when you approve, and commands in
that time do not ask again."

The commands in the warning and the tip carry `--vault <name>` unless the vault is the active one.

The question is `Which phone?` whatever else is enrolled: the approval page is not among the
choices (#149).

Removed: "The pinned approver 'iPhone' will hold the key for this vault.", "Asking 'iPhone' to
create the key…", "This enrollment needs one approval from that device…", and the paragraph
"Every open and save of vault … now asks the phone holding its key (held by 'iPhone', since
2026-12-08)…". The sentence "Paste only the response the terminal is waiting for; a response from
an earlier request is refused" moves into the error a stale response already gets.

In `hwkey add --phone` the master-password prompt is first, since nothing is explained before it
any more: what can be refused without a prompt (no phone paired and no terminal to pair at, an
unknown `--approver`, an `--approver` that names the approval page) is refused before it, and the
phone is named, paired or chosen after it.

Before the pairing of a first enrollment one line says why it starts: `No phone is paired yet, so
pair first: the Passlane app you pair now will hold the key for this vault.` (Until #149 it went on
to name the approval page for those without the app.) After a
pairing, `Using your phone …` is not printed: the pairing has just named the phone.

## 7. Formatting and colour

**No new crate is needed.** What the CLI already has is enough:

- **inquire** — a render config set once at start-up (`set_global_render_config`): the prompt
  marker and the answered-prompt marker keep their defaults, help lines are dimmed, validation
  errors are red. `with_help_message` carries the explanations of section 5; `with_validator` shows
  an input error under the prompt and keeps what was typed (today a failed answer prints a line and
  asks again from scratch); `with_formatter` shows the resolved path as the answer.
- **comfy-table** — the key/value rows of the closing summary, with the `NOTHING` preset (no
  borders).
- **qrcode** — unchanged.
- **crossterm** — already in the tree at the version inquire uses (0.25); made a direct dependency
  for the terminal width (section 4) and for text attributes.

A small module, `src/ui/style.rs`, is the only place that produces escape codes:

| Role | Look | Used for |
|---|---|---|
| heading | bold | `Vault`, `Protection`, `Finish` |
| action | bold | `Approve on your phone: …` — one per screen |
| dim | dim | expiry, `Received N characters.`, tips, help lines |
| warning | yellow `!` prefix | recovery-sheet warning, fallbacks |
| error | red | the error line `main.rs` prints, text unchanged |
| success | green | `Vault 'work' added.` |

Colour and attributes are **off** when any of these holds, checked per stream (stderr for prompts
and the approval block, stdout for results):

- `NO_COLOR` is set to a non-empty value;
- `TERM=dumb`;
- the stream is not a terminal.

The paste prompt is never styled: `tests/link_transport.rs` asserts that it contains no escape
codes. Tables get the same switch (comfy-table checks only for a terminal today, not `NO_COLOR`).
The `!` prefix and the headings are text, so the structure survives without colour.

## 8. Input handling

For the location and keyfile prompts, one function turns the answer into a path:

1. Trim surrounding whitespace (a path dragged into the terminal ends with a space).
2. Remove one pair of surrounding quotes, single or double.
3. In an unquoted answer on Unix, a backslash escapes the next character (`Mobile\ Documents` →
   `Mobile Documents`). Not on Windows, where the backslash separates folders.
4. Expand a leading `~` or `~/`. `~user` and `$VARIABLES` are not expanded; the error says so.
5. Make a relative path absolute from the current directory.

Validation, shown under the prompt with the answer kept for editing:

| Answer | New vault | Existing vault |
|---|---|---|
| An existing folder | becomes `<folder>/<name>.kdbx` (today: `store.kdbx`), then checked as a file | `'<path>' is a folder. Enter the vault file inside it.` |
| A path with no extension that is not a folder | `.kdbx` is added | as given |
| The folder of the file does not exist | `The folder '<folder>' does not exist. Create it first, or choose another location.` | same |
| The file exists | `A file already exists at '<path>'. To add it, choose 'Existing'.` | accepted |
| The file does not exist | accepted | `There is no file at '<path>'.` |

The keyfile answer must name an existing file; an empty or whitespace-only answer means no keyfile.

**Path completion** (Tab completes file and folder names, through inquire's `Autocomplete`) is
worth having but is separate work with its own edge cases, so it is its own optional issue.

## 9. What must not change

For scripts, agents and the passlane skill:

- **Exit codes.** 0 on success, 1 on an error or a refused approval.
- **Streams.** Results on stdout; prompts, the QR code, instructions, warnings and errors on
  stderr. Without a terminal on stdin the approval link is on stdout.
- **Nothing blocks without a terminal.** No prompt, no unbounded keychain wait, no hardware-key
  touch; an unusable agent named by `PASSLANE_AGENT_SOCK` is an error.
- **The session agent path.** A held answer or a held session opens the vault with no approval
  block. `passlane approve --response`, `approvals pending`, `approvals link`, `unlock --session`
  and their outputs keep working as documented in `docs/features/session-agent.md`.
- **`--json` output** of the commands that have it (`list` today).

Text that tests or skills match, and what this design does with it:

| Text | Matched by | Design |
|---|---|---|
| a word containing `/approve.html#` on stdout (no terminal) | `tests/phone_key.rs` (`first_link`) | unchanged |
| `> Paste the approval response` … `[input is not shown]:`, no escape codes | `tests/link_transport.rs` | start and end kept; unstyled |
| `Received N characters.` | `tests/link_transport.rs`, `src/ui/paste.rs` | unchanged |
| `one approval`, `re-keys the vault`, `recovery sheet` before the link | `tests/phone_key.rs`, `src/actions/hwkey.rs` | **changes**: the announcement is removed; the tests assert the new block instead |
| `Phone-held key enrolled`, `recovery sheet` | `tests/phone_key.rs` | **changes** to `Vault '…' now needs your phone …`; `recovery sheet` stays |
| `Every open and save of vault '…'`, `asks the phone holding its key (held by '…'` | `src/actions/vault.rs` | **changes** (closing summary) |
| `opening vault`, `saving vault`, `enrolling a phone-held key` in `approve` output | `tests/phone_key.rs` | **changes** to `open vault`, `save vault`, `create the key for vault` |
| second-factor option labels | `src/ui/input.rs` (labels duplicated as match arms) | **changes**; the mapping moves from label text to position |
| tip and second-approval wording | `src/phone_key/transport.rs` unit tests | **changes** (section 3) |
| `Second factor removed`, `A phone-held key is already enrolled`, `'passlane approvals pair' at a terminal`, `re-run this command`, `phone-held key`, `held in memory`, `cannot exit and be re-run` and the other error substrings | `tests/phone_key.rs`, `tests/session_agent_unlock.rs`, unit tests | unchanged |
| `existing one?`, `Enter vault location`, `Keyfile`, `hardware key`, `new master password`, `Retype`, `active vault?`, `added.` | the `passlane-cli-verify` skill's `expect` recipe | `added.` and `active vault?` kept; the rest **changes**, and the recipe is updated in the same PR. (The recipe is already stale: it waits for `hardware key`, which the second-factor question no longer prints.) |
| `'passlane approve --response <blob-from-the-holder>'` | `src/phone_key/transport.rs` unit tests | **changes** to `give the response to 'passlane approve' (paste it at its prompt, or pipe it in)`: the response is not a command-line argument |
| `Unlocking vault...` on stdout | the `passlane-cli-verify` skill filters it out | moves to stderr (see the bug list) |

Each implementation issue updates the tests for the text it changes in the same PR.

## 10. Before/after transcripts

**Before** transcripts are the output of the CLI built from `77df467`, run in a pseudo-terminal with
a scratch home directory and throwaway vaults, then edited only as follows: lines are wrapped at 100
columns (a wrapped line is one line of output: the link, for one, follows its heading on the same
line); the QR code and the link are cut; paths are shortened; a generated
vault name is replaced by `work`; a keychain warning caused by the
scratch home directory is removed. The phone was played by the test suite's mock, which is an
approval-page approver named `approval-page` (the page could hold a vault's key then; since #149 it
cannot, and these transcripts stay as the record of that CLI). With the iOS app as the phone, the name is the phone's
(`'iPhone'`) and the tip line reads "Approve with a timed session to skip re-asking while it lasts."

**After** transcripts were written by hand from this design and, once it was implemented, checked
against the CLI built from the branch of #121 (master at `adb3950` plus that issue's change of the
unlock prompt) and run the same way, with the repository's simulated
Passlane app as the phone. They are edited like the before transcripts, and the phone's name is
written `'iPhone'` where the simulator's was printed. What the check changed: the commands of a
closing summary carry `--vault <name>` for a vault that is not the active one (10.1 to 10.4), and
the notice `Unlocking vault...` follows the master-password prompt of a command that opens a
registered vault (10.6 to 10.8). The length of a response (`Received N characters.`) depends on
the approver and is left as first written.

### 10.1 `vault add`: new vault, phone key

Before:

```
$ passlane vault add
> Enter a name for the vault work
> Do you want to create a new vault or open an existing one? New
> Enter vault location ~/vaults/work.kdbx
> Enter location for the Keyfile to encrypt the vaults with, or leave empty to not use a keyfile
> Protect the vault with a second factor? Phone (approve on your phone)
The pinned approver 'approval-page' will hold the key for this vault.
Asking 'approval-page' to create the key for vault 'work'. On that device: print or save the
recovery sheet it shows, then scan or type the secret back from that copy — the key is not enrolled
until you do.
This enrollment needs one approval from that device: create the key on it (print or save the
recovery sheet, then scan it back) — answering that request also re-keys the vault with the key.
Paste only the response the terminal is waiting for; a response from an earlier request is refused.
Initializing new vault 'work' at ~/vaults/work.kdbx...
> Please enter new master password ********
> Retype new master password ********
Approval needed to creating a phone-held key for vault 'work' (request eb8a7ac9…):
https://page.test/approve.html#UExBUAED… (826 characters)

    (QR code: 101 columns wide, 52 rows tall)

Scan the QR code with the device that holds the key for vault 'work' (or open the link there),
approve the request, and paste the response below.
The request expires at 08:13:01 (in about 15 minute(s)).
An answer approved in time is accepted until 08:28:01 even if it arrives later.
Approval link copied to the clipboard.
> Paste the approval response for creating a phone-held key for vault 'work' (leave empty to cancel)
[input is not shown]:
Received 1007 characters.
Tip: 'passlane unlock --session' holds one approval in the session agent, so commands until it
expires do not ask again.
Every open and save of vault 'work' now asks the phone holding its key (held by 'approval-page',
since 2026-12-09) for an approval. 'passlane unlock --session <secs>' holds one approval in the
session agent for repeated use. Keep the recovery sheet offline: without that device, it is the only
way in ('passlane hwkey remove --secret').
> Make 'work' the active vault? No
> Store master password in keychain? You can also save it later using the 'unlock' command. No

Vault 'work' added. Use 'passlane --vault work <command>' or 'passlane vault use work' to work with
it.
```

After:

```
$ passlane vault add

Vault
> Name: work
> Create a new vault or add an existing one? New
> Location: ~/vaults/work.kdbx

Protection
> Master password: ********
> Repeat master password: ********
> Keyfile (optional):
> Second factor: Phone
Using your phone 'iPhone'.

Approve on your phone: create the key for vault 'work'

    (QR code)

Scan the code with the Passlane app. It creates the key and shows a recovery sheet:
save or print the sheet, then scan it back in the app. Paste the response here.
Expires 08:13 (15 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received 1007 characters.

Finish
> Make 'work' the active vault? No
> Store the master password in the keychain? No

Vault 'work' added.

  Location       ~/vaults/work.kdbx
  Opens with     master password and your phone 'iPhone'
  Active vault   no — use --vault work, or 'passlane vault use work'
  Keychain       master password not stored — 'passlane --vault work unlock' stores it

! Keep the recovery sheet offline. Without your phone it is the only way into this vault
  ('passlane --vault work hwkey remove --secret').
Tip: a save always asks. To skip the open in later commands, choose a time limit when you
  approve it.
```

### 10.2 `vault add`: new vault, no second factor

Before:

```
$ passlane vault add
> Enter a name for the vault plain
> Do you want to create a new vault or open an existing one? New
> Enter vault location ~/vaults/plain.kdbx
> Enter location for the Keyfile to encrypt the vaults with, or leave empty to not use a keyfile
> Protect the vault with a second factor? No second factor
Initializing new vault 'plain' at ~/vaults/plain.kdbx...
> Please enter new master password ********
> Retype new master password ********
> Make 'plain' the active vault? No
> Store master password in keychain? You can also save it later using the 'unlock' command. No

Vault 'plain' added. Use 'passlane --vault plain <command>' or 'passlane vault use plain' to work
with it.
```

After:

```
$ passlane vault add

Vault
> Name: plain
> Create a new vault or add an existing one? New
> Location: ~/vaults/plain.kdbx

Protection
> Master password: ********
> Repeat master password: ********
> Keyfile (optional):
> Second factor: None

Finish
> Make 'plain' the active vault? No
> Store the master password in the keychain? No

Vault 'plain' added.

  Location       ~/vaults/plain.kdbx
  Opens with     master password
  Active vault   no — use --vault plain, or 'passlane vault use plain'
  Keychain       master password not stored — 'passlane --vault plain unlock' stores it
```

### 10.3 `vault add`: existing vault, phone key

Before:

```
$ passlane vault add
> Enter a name for the vault work
> Do you want to create a new vault or open an existing one? Existing
> Enter path to existing vault file ~/vaults/work.kdbx
> Enter location for the Keyfile to encrypt the vaults with, or leave empty to not use a keyfile
> Please enter master password of the vault at ~/vaults/work.kdbx ********
> Does this vault require a second factor to open? Phone-held key
The pinned approver 'approval-page' will be asked for the vault's key (it must be the device the
vault was enrolled with).
Verifying that the vault opens with the given password and the phone-held key (the phone is asked
for an approval)...
Approval needed to opening vault 'work' (request 3fd99777…):
https://page.test/approve.html#UExBUAED… (842 characters)

    (QR code: 101 columns wide, 52 rows tall)

Scan the QR code with the device that holds the key for vault 'work' (or open the link there),
approve the request, and paste the response below.
The request expires at 08:03:10 (in about 5 minute(s)).
An answer approved in time is accepted until 08:08:10 even if it arrives later.
Approval link copied to the clipboard.
> Paste the approval response for opening vault 'work' (leave empty to cancel) [input is not shown]:
Received 1007 characters.
Tip: 'passlane unlock --session' holds one approval in the session agent, so commands until it
expires do not ask again.
Every open and save of vault 'work' now asks the phone holding its key (held by 'approval-page',
since 2026-12-09) for an approval. 'passlane unlock --session <secs>' holds one approval in the
session agent for repeated use. Keep the recovery sheet offline: without that device, it is the only
way in ('passlane hwkey remove --secret').
> Make 'work' the active vault? No
> Store master password in keychain? You can also save it later using the 'unlock' command. No

Vault 'work' added. Use 'passlane --vault work <command>' or 'passlane vault use work' to work with
it.
```

After:

```
$ passlane vault add

Vault
> Name: work
> Create a new vault or add an existing one? Existing
> Location: ~/vaults/work.kdbx

Protection
> Master password: ********
> Keyfile (optional):
> Second factor this vault opens with: Phone
Using your phone 'iPhone'.

Approve on your phone: open vault 'work'

    (QR code)

Scan the code with the Passlane app and approve, then paste the response here.
Expires 08:03 (5 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received 1007 characters.
The vault opens.

Finish
> Make 'work' the active vault? No
> Store the master password in the keychain? No

Vault 'work' added.

  Location       ~/vaults/work.kdbx
  Opens with     master password and your phone 'iPhone'
  Active vault   no — use --vault work, or 'passlane vault use work'
  Keychain       master password not stored — 'passlane --vault work unlock' stores it

! Keep the recovery sheet offline. Without your phone it is the only way into this vault
  ('passlane --vault work hwkey remove --secret').
Tip: a save always asks. To skip the open in later commands, choose a time limit when you
  approve it.
```

### 10.4 `vault add`: existing vault, no second factor

Before:

```
$ passlane vault add
> Enter a name for the vault plain
> Do you want to create a new vault or open an existing one? Existing
> Enter path to existing vault file ~/vaults/plain.kdbx
> Enter location for the Keyfile to encrypt the vaults with, or leave empty to not use a keyfile
> Please enter master password of the vault at ~/vaults/plain.kdbx ********
> Does this vault require a second factor to open? No second factor
Verifying that the vault opens with the given password...
> Make 'plain' the active vault? No
> Store master password in keychain? You can also save it later using the 'unlock' command. No

Vault 'plain' added. Use 'passlane --vault plain <command>' or 'passlane vault use plain' to work
with it.
```

After:

```
$ passlane vault add

Vault
> Name: plain
> Create a new vault or add an existing one? Existing
> Location: ~/vaults/plain.kdbx

Protection
> Master password: ********
> Keyfile (optional):
> Second factor this vault opens with: None
The vault opens.

Finish
> Make 'plain' the active vault? No
> Store the master password in the keychain? No

Vault 'plain' added.

  Location       ~/vaults/plain.kdbx
  Opens with     master password
  Active vault   no — use --vault plain, or 'passlane vault use plain'
  Keychain       master password not stored — 'passlane --vault plain unlock' stores it
```

### 10.5 `init`: new vault, phone key

Before:

```
$ passlane init
> Enter a name for the vault default
> Do you want to create a new vault or open an existing one? New
> Enter vault location ~/vaults/first.kdbx
> Enter location for the Keyfile to encrypt the vaults with, or leave empty to not use a keyfile
> Protect the vault with a second factor? Phone (approve on your phone)
The pinned approver 'approval-page' will hold the key for this vault.
Asking 'approval-page' to create the key for vault 'default'. On that device: print or save the
recovery sheet it shows, then scan or type the secret back from that copy — the key is not enrolled
until you do.
This enrollment needs one approval from that device: create the key on it (print or save the
recovery sheet, then scan it back) — answering that request also re-keys the vault with the key.
Paste only the response the terminal is waiting for; a response from an earlier request is refused.
Initializing new vault 'default' at ~/vaults/first.kdbx...
> Please enter new master password ********
> Retype new master password ********
Approval needed to creating a phone-held key for vault 'default' (request 415021e1…):
https://page.test/approve.html#UExBUAED… (831 characters)

    (QR code: 101 columns wide, 52 rows tall)

Scan the QR code with the device that holds the key for vault 'default' (or open the link there),
approve the request, and paste the response below.
The request expires at 08:13:20 (in about 15 minute(s)).
An answer approved in time is accepted until 08:28:20 even if it arrives later.
Approval link copied to the clipboard.
> Paste the approval response for creating a phone-held key for vault 'default' (leave empty to
cancel) [input is not shown]:
Received 1007 characters.
Tip: 'passlane unlock --session' holds one approval in the session agent, so commands until it
expires do not ask again.
Every open and save of vault 'default' now asks the phone holding its key (held by 'approval-page',
since 2026-12-09) for an approval. 'passlane unlock --session <secs>' holds one approval in the
session agent for repeated use. Keep the recovery sheet offline: without that device, it is the only
way in ('passlane hwkey remove --secret').
> Make 'default' the active vault? Yes
> Store master password in keychain? You can also save it later using the 'unlock' command. No

Vault 'default' added. Use 'passlane --vault default <command>' or 'passlane vault use default' to
work with it.
```

After: as 10.1 with the name `default`, ending:

```
Vault 'default' added.

  Location       ~/vaults/first.kdbx
  Opens with     master password and your phone 'iPhone'
  Active vault   yes
  Keychain       master password not stored — 'passlane unlock' stores it

! Keep the recovery sheet offline. Without your phone it is the only way into this vault
  ('passlane hwkey remove --secret').
Tip: a save always asks. To skip the open in later commands, choose a time limit when you
  approve it.

Passlane is set up. 'passlane add' stores your first entry.
```

### 10.6 `hwkey add --phone`

Before:

```
$ passlane --vault plain hwkey add --phone
The pinned approver 'approval-page' will hold the key for this vault.
Asking 'approval-page' to create the key for vault 'plain'. On that device: print or save the
recovery sheet it shows, then scan or type the secret back from that copy — the key is not enrolled
until you do.
This enrollment needs one approval from that device: create the key on it (print or save the
recovery sheet, then scan it back) — answering that request also re-keys the vault with the key.
Paste only the response the terminal is waiting for; a response from an earlier request is refused.
> Please enter master password of vault 'plain' ********
Unlocking vault...
Approval needed to creating a phone-held key for vault 'plain' (request 5fb313c5…):
https://page.test/approve.html#UExBUAED… (827 characters)

    (QR code: 101 columns wide, 52 rows tall)

Scan the QR code with the device that holds the key for vault 'plain' (or open the link there),
approve the request, and paste the response below.
The request expires at 08:13:22 (in about 15 minute(s)).
An answer approved in time is accepted until 08:28:22 even if it arrives later.
Approval link copied to the clipboard.
> Paste the approval response for creating a phone-held key for vault 'plain' (leave empty to
cancel) [input is not shown]:
Received 1008 characters.
Tip: 'passlane unlock --session' holds one approval in the session agent, so commands until it
expires do not ask again.
Phone-held key enrolled for vault 'plain' (held by 'approval-page', since 2026-12-09). Every open
and save now asks that device for an approval; 'passlane unlock --session <secs>' holds one approval
in the session agent for repeated use. Keep the recovery sheet offline: without that device, it is
the only way in ('passlane hwkey remove --secret').
```

After:

```
$ passlane --vault plain hwkey add --phone
> Master password of vault 'plain': ********
Unlocking vault...
Using your phone 'iPhone'.

Approve on your phone: create the key for vault 'plain'

    (QR code)

Scan the code with the Passlane app. It creates the key and shows a recovery sheet:
save or print the sheet, then scan it back in the app. Paste the response here.
Expires 08:13 (15 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received 1008 characters.

Vault 'plain' now needs your phone 'iPhone' to open and save.
! Keep the recovery sheet offline. Without your phone it is the only way into this vault
  ('passlane --vault plain hwkey remove --secret').
Tip: a save always asks. To skip the open in later commands, choose a time limit when you
  approve it.
```

### 10.7 `show` on a phone-keyed vault

Before:

```
$ passlane --vault work show example
> Please enter master password of vault 'work' ********
Unlocking vault...
Approval needed to opening vault 'work' (request 3c75ad75…):
https://page.test/approve.html#UExBUAED… (845 characters)

    (QR code: 101 columns wide, 52 rows tall)

Scan the QR code with the device that holds the key for vault 'work' (or open the link there),
approve the request, and paste the response below.
The request expires at 08:03:27 (in about 5 minute(s)).
An answer approved in time is accepted until 08:08:27 even if it arrives later.
Approval link copied to the clipboard.
> Paste the approval response for opening vault 'work' (leave empty to cancel) [input is not shown]:
Received 1007 characters.
Tip: 'passlane unlock --session' holds one approval in the session agent, so commands until it
expires do not ask again.
Found 1 credentials:
+---------------+------------------+
| Title         | example.com      |
|---------------+------------------|
| URL           | -                |
|---------------+------------------|
| Username      | alice            |
|---------------+------------------|
| Note          | -                |
|---------------+------------------|
| Tags          | -                |
|---------------+------------------|
| Expires       | -                |
|---------------+------------------|
| Last modified | 09.12.2026 05:58 |
+---------------+------------------+
Password copied to clipboard! Clipboard will be cleared in 20 seconds.
^C
```

After (the table and the clipboard line are unchanged and cut here):

```
$ passlane --vault work show example
> Master password of vault 'work': ********
Unlocking vault...

Approve on your phone: open vault 'work'

    (QR code)

Scan the code with the Passlane app and approve, then paste the response here.
Expires 08:03 (5 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received 1007 characters.
Found 1 credentials:
…
```

After, with `--link`:

```
$ passlane --vault work --link show example
> Master password of vault 'work': ********
Unlocking vault...

Approve on your phone: open vault 'work'
https://approve.example/approve.html#UExBUAED… (845 characters)
Link copied to the clipboard.

    (QR code)

Scan the code with the Passlane app, or open the link, and approve. Then paste the response here.
Expires 08:03 (5 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received 1007 characters.
Found 1 credentials:
…
```

### 10.8 A command that saves (two approvals)

Not asked for by the issue, but it is where the second-approval note and the tip appear today.

Before:

```
$ passlane --vault work csv entries.csv
> Please enter master password of vault 'work' ********
Unlocking vault...
Approval needed to opening vault 'work' (request 3fb78571…):
https://page.test/approve.html#UExBUAED… (843 characters)

    (QR code: 101 columns wide, 52 rows tall)

Scan the QR code with the device that holds the key for vault 'work' (or open the link there),
approve the request, and paste the response below.
The request expires at 08:03:24 (in about 5 minute(s)).
An answer approved in time is accepted until 08:08:24 even if it arrives later.
Approval link copied to the clipboard.
> Paste the approval response for opening vault 'work' (leave empty to cancel) [input is not shown]:
Received 1007 characters.
Tip: 'passlane unlock --session' holds one approval in the session agent, so commands until it
expires do not ask again.
Approval needed to saving vault 'work' (request 3591507d…): https://page.test/approve.html#UExBUAED…
(818 characters)

    (QR code: 101 columns wide, 52 rows tall)

Scan the QR code with the device that holds the key for vault 'work' (or open the link there),
approve the request, and paste the response below.
The request expires at 08:13:25 (in about 15 minute(s)).
An answer approved in time is accepted until 08:28:25 even if it arrives later.
Approval link copied to the clipboard.
This is the second approval in one command (the save after the unlock). 'passlane unlock --session'
would have held the unlock's approval — and holds the commands that follow, until it expires or a
save rotates the vault's seed.
> Paste the approval response for saving vault 'work' (leave empty to cancel) [input is not shown]:
Received 1008 characters.
Imported 1 entries
```

After:

```
$ passlane --vault work csv entries.csv
> Master password of vault 'work': ********
Unlocking vault...

Approve on your phone: open vault 'work'

    (QR code)

Scan the code with the Passlane app and approve, then paste the response here.
Expires 08:03 (5 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received 1007 characters.

Approve on your phone: save vault 'work'
This command needs two approvals: one to open, one to save. A save always asks;
to skip the open in later commands, choose a time limit when you approve it.

    (QR code)

Scan the code with the Passlane app and approve, then paste the response here.
Expires 08:13 (15 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received 1008 characters.
Imported 1 entry
```

### 10.9 `show` without a terminal

Before, with the master password held by the session agent (stdout, then stderr):

```
$ passlane show example < /dev/null    # stdout
Approval needed to opening vault 'work' (request ecfd8127…):
https://page.test/approve.html#UExBUAED… (857 characters)

$ # stderr
Unlocking vault via the session agent...

    (QR code: 109 columns wide, 56 rows tall)

Scan the QR code with the device that holds the key for vault 'work' (or open the link there),
approve the request, and paste the response below.
The request expires at 08:02:59 (in about 5 minute(s)).
An answer approved in time is accepted until 08:07:59 even if it arrives later.
Warning: the session agent's factors did not open vault 'work': External challenge-response failed:
Vault 'work' needs its phone-held key to open it (request ecfd8127…). The approval request has been
emitted: scan the QR code or relay the link to the holder, approve it there, then run 'passlane
approve --response <blob-from-the-holder>' and re-run this command.. Trying the other unlock
sources; if the vault was re-keyed, drop the stale session with 'passlane sessions revoke'.
Vault 'work' is locked and this command is running without a terminal, so the master password cannot
be asked for. From a terminal, run 'passlane --vault work unlock --session' — the session agent then
holds the unlock factors and commands like this one open the vault with no prompt — or 'passlane
--vault work unlock' to store the password in the keychain. Also tried: the session agent: External
challenge-response failed: Vault 'work' needs its phone-held key to open it (request ecfd8127…). The
approval request has been emitted: scan the QR code or relay the link to the holder, approve it
there, then run 'passlane approve --response <blob-from-the-holder>' and re-run this command.; the
keychain: Platform secure storage failure: A default keychain could not be found..
```

The last clause, about the keychain, comes from the scratch home directory of the capture.

After:

```
$ passlane show example < /dev/null    # stdout
Approval needed: open vault 'work' (request ecfd8127…): https://approve.example/approve.html#UExBUAED…

$ # stderr
Vault 'work' needs its phone-held key to open (request ecfd8127…). The link is on stdout: open it
on your phone and approve, then give the response to 'passlane approve' (paste it at its prompt, or
pipe it in) and re-run this command.
```

The link line stays on stdout with the request id. The QR code, the "paste the response below"
instruction, the grace-period line, the session-agent warning and the second copy of the guidance
are gone; the guidance is printed once.

A request made without a terminal is answered through `passlane approve`, and until then the
session agent keeps the request's one-time response key in memory (`docs/features/phone-held-key.md`,
"The response key"). The command starts an agent when it may. When no agent can be had, no request
is made: stdout stays empty, and stderr carries one message — what the vault needs, why nothing was
asked, the agent's own reason, and the two ways on:

```
$ PASSLANE_AGENT_AUTOSTART=0 passlane show example < /dev/null    # stderr; stdout is empty
Vault 'work' needs its phone-held key to open. There is no terminal here to paste the approval
response at, so the response would come back through 'passlane approve' — and until then the
session agent has to keep the request's one-time response key, in memory. The passlane session
agent is not running, and starting it automatically is turned off (PASSLANE_AGENT_AUTOSTART is set
to off). Start it with 'passlane-agent' (see docs/features/session-agent.md for autostart setup),
or unset PASSLANE_AGENT_AUTOSTART, then try again. No request was made: run this command again once
the agent runs, or run it in an interactive terminal.
```

### 10.10 `approvals pair`: a second phone with the same name

Every iPhone reports the name 'iPhone', so the second one needs a name of its own (#142). The
question comes after the mutual code is confirmed and before anything is stored; `iPhone 2` is
already typed in, to accept or edit. `--label <NAME>` gives the name up front, here and in
`vault add`, `init`, `hwkey add --phone` and `hwkey use --phone`.

Before:

```
$ passlane approvals pair
...
> Mutual confirmation code: 539695-897997 — does the app show the same code? Yes
a different approver is already pinned as 'iPhone' — pairing would silently replace a pin that may
hold vault keys. Remove it first ('passlane approvals remove iPhone'), or rename one of the devices
and pair again.
```

After, while the question is open:

```
$ passlane approvals pair
...
> Mutual confirmation code: 539695-897997 — does the app show the same code? Yes
? Name for this phone: iPhone 2
['iPhone' is already the name of a paired phone. Leave empty to cancel.]
```

and once it is answered:

```
> Name for this phone: iPhone 2
This computer: ada on Ada’s MacBook Pro (key id 2383a4c0)
The app lists this computer under that name, with the same key id.
Your phone 'iPhone 2' (key id 7c886a02) is paired. It can hold the key of a vault ('passlane hwkey add
--phone'), and requests to reveal an entry go to it from now on. 'passlane approvals list' shows the
paired phones.
```

The two `This computer` lines end every pairing, also the one inside `vault add`, `init`,
`hwkey add --phone` and `hwkey use --phone` (#162). The name is `<user> on <host>`, or the one given with `--name <NAME>` or
`PASSLANE_COMPUTER_NAME`; the key id is the 8 characters the app shows beside the computer in its
list. `approvals list` ends with the first of the two lines:

```
$ passlane approvals list
Paired phones:
  iPhone (paired 2026-12-09 08:02 UTC)
  iPhone 2 (paired 2026-12-28 17:52 UTC)
This computer: ada on Ada’s MacBook Pro (key id 2383a4c0)
```

An enrolled approval page is listed after the phones, under `Approval page:`, with `enrolled` in
place of `paired`. With nothing paired or enrolled the list says `No phone is paired.` and how to
pair one.

A paired phone is renamed with `approvals rename` and removed with `approvals remove`:

```
$ passlane approvals rename 'iPhone 2' 'Work phone'
Phone 'iPhone 2' renamed to 'Work phone'.
$ passlane approvals remove 'Work phone'
Phone 'Work phone' is no longer paired.
```

### 10.11 A second computer: the failed open and `hwkey use --phone`

A vault whose key was created from another computer, registered here without it (#230). The
failed open keeps its note and adds the way forward in one sentence, naming the phone when one is
paired here (with none, `If a key on your phone protects it, run 'passlane hwkey use --phone', which
pairs the phone first; if a hardware key does, connect it and run 'passlane hwkey use'. The vault file
is not changed.`, since #232).

Before:

```
$ passlane list
> Master password of vault 'work': ********
Unlocking vault...
Incorrect key. The password may still be right: a KeePass file does not say which part of its key
was refused, and vault 'work' may need a second factor that is not recorded for it on this computer
(a keyfile, a hardware key or a phone-held key that was set up on another computer).
```

After:

```
$ passlane list
> Master password of vault 'work': ********
Unlocking vault...
Incorrect key. The password may still be right: a KeePass file does not say which part of its key
was refused, and vault 'work' may need a second factor that is not recorded for it on this computer
(a keyfile, a hardware key or a phone-held key that was set up on another computer). If the key on
your phone protects it, 'passlane hwkey use --phone' records that with one approval; the vault file
is not changed.
```

With one phone paired, `hwkey use --phone` says nothing before the password prompt (with several it asks
`Which phone?` first); the approval block is the open's, and the phone asks there, once, whether
this computer may use the key. The result is one line:

```
$ passlane hwkey use --phone
> Master password of vault 'work': ********
Unlocking vault...

Approve on your phone: open vault 'work'

    (QR code)

Scan the code with the Passlane app and approve, then paste the response here.
Expires 08:03 (5 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received 630 characters.

Vault 'work' opens with your phone 'iPhone' on this computer from now on. The vault file was not
changed.
```

With no phone paired, `hwkey use --phone` pairs first, before the password prompt (#232), and takes
`--label`, `--name` and `--page` for it like `hwkey add --phone`. The line before the pairing says which
phone to take, since the key exists already; the rest is as above:

```
$ passlane hwkey use --phone
No phone is paired yet, so pair first: pair the phone that holds the key of this vault.
Pair with the passlane app — scan this code there:
...
> Mutual confirmation code: 539695-897997 — does the app show the same code? Yes
This computer: ada on Ada’s MacBook Pro (key id 2383a4c0)
The app lists this computer under that name, with the same key id.
> Master password of vault 'work': ********
...
```

`vault add` (`Existing`, `Phone`) with no phone paired says what to do and asks the question again.
Before:

```
No phone is paired on this machine, so the phone that holds this vault's key cannot be asked to verify
it. The phone answers only the CLI it was paired with. If the vault's file has the same path here as on
the machine where it was enrolled, [... how to bring the approval state over ...]
```

After:

```
No phone is paired on this computer, so the phone that holds the key of this vault cannot be asked.
Pair that phone with 'passlane approvals pair', then add the vault again.
That second factor cannot be used now. Choose again.
```

and when the vault does not open with the phone's answer, before:

```
The vault did not open with the given password and the phone-held key: The approval was denied: …
Nothing was registered. If the vault was enrolled on another machine, the approver pinned here must be
the one that holds its key, and the vault file must be at the same location it was enrolled under — the
phone otherwise does not recognize this vault.
```

After (the app has nothing to paste for a key it does not hold, so there the approval ends cancelled; the
sentences about the id then begin with `If your phone said that it does not hold the key:`):

```
The approval was denied: …. The vault did not open with this master password and the key on your phone,
so it was not added, and the vault file was not changed. Your phone finds the key by an id made from
the path of the vault file on the computer where the key was created. If the path there is not the same
as here (/Users/ada/Sync/work.kdbx), run 'passlane vault info' for the vault there and give the vault
id it shows: 'passlane vault add work --vault-id <ID>'.
```

The id (#236) is the way forward for a file at another path, such as a synced folder under the home
folder of another user name. `vault info` shows it under the phone key, as `Vault id:`, and `hwkey use
--phone` and `vault add` take it as `--vault-id <ID>`. `vault add --vault-id` asks neither `New` or
`Existing` nor the second factor, since the id answers both. When the vault does not open with a given
id, the last sentences are about the id:

```
The vault id given was 5b0c1c9e6f0d4a7b8e2f3a4d5c6b7a89: check that 'passlane vault info' shows the same
id for the vault on the computer where the key was created, and that your phone holds the key.
```

## 11. Implementation issues

Each is one PR; the order is the suggested order.

1. **`ui::style` and colour switch.** The style module, inquire's render config, `NO_COLOR` /
   `TERM=dumb` / not-a-terminal for prompts, plain lines and tables. No text changes.
2. **The compact approval block.** Section 3: heading, instruction, expiry, the save block's second
   line; the grace-period line, request id and separate tip leave the block; cancel and expiry
   messages; the keepass-ng prefix removed. Link behaviour unchanged in this PR.
3. **`--link` and `--no-qr`.** Section 4: the two global options and their environment variables,
   the clipboard only with the link, the narrow-terminal and not-a-terminal fallbacks, the
   approval-page rule (removed again with #149), pairing.
4. **Path input.** Section 8: one parsing function with unit tests, validators under the prompt,
   folder answers, keyfile check.
5. **`vault add` and `init`: order and texts.** Section 5: step order, prompt texts and help lines,
   re-asking the factor question, the closing summary, `init`'s last line.
6. **Enrollment texts.** Section 6: `hwkey add --phone` and the phone step of `vault add`; the three
   announcements removed; one closing statement.
7. **No-terminal output of the phone transport.** Section 10.9: guidance printed once, no QR code
   into an unseen stderr, the operation names of section 2 in `approve` and `approvals pending`.
8. **Docs and skills.** `docs/features/phone-held-key.md` (its transcripts), `README.md`, the
   `passlane` and `passlane-cli-verify` skills. Parts land with the PRs above; this issue is the
   final pass.
9. **Optional: path completion** in the location and keyfile prompts.

Bugs found while reading and running the code, independent of the design. One issue each:

- Every interactive prompt panics on Ctrl+C or Esc (`.prompt().unwrap()`), instead of ending the
  command with a message.
- Answering the new-vault location with a folder writes `<folder>/store.kdbx` without checking
  whether that file exists, and replaces it.
- A whitespace-only keyfile answer is taken as the current directory.
- `Unlocking vault...` is printed on stdout (its session-agent variant is on stderr), so it mixes
  with `--json` output.
- Without a terminal, the phone transport's guidance is printed twice, once inside a warning that
  blames the session agent's factors (10.9).
- The message of `approvals link` for an unknown request contains a run of spaces (a missing line
  continuation in `src/actions/approvals.rs`).
- `README.md` still tells the reader to put the keyfile path in `~/.passlane/.keyfile_path`.

## 12. Out of scope, and notes

- **The QR code's size** follows from the approval envelope (about 830 characters of link and a
  code of about 105 × 55 character cells when this was written; 1030 to 1115 characters and a code
  117 to 121 columns wide in the CLI built for #153). Making it smaller is a protocol question: a shorter envelope,
  or a short link that the phone resolves. Not solved here; the narrow-terminal fallback is the
  mitigation.
- **The iOS app's screens**, including what the app calls an approval with a time limit. The CLI's
  tip must use the app's own words once they are fixed.
- **Bluetooth** removes the scan and the paste. The block of section 3 then loses
  its QR code and prompt and keeps its heading and expiry; nothing in this design stands in its
  way.
- **The hardware-key (YubiKey) variants** of these flows get the same order, prompts and closing
  summary. They were not captured: they need a physical key.
- **Renaming commands or options** (`hwkey`, `approvals enroll`, `approvals pair`).

## Decisions

The questions this design left open, as Anssi answered them on 2026-12-09. Every answer is the
proposal as written above, so no section changes.

1. **Option names:** two plain options, `--link` and `--no-qr`, with `PASSLANE_APPROVAL_LINK` and
   `PASSLANE_NO_QR`. No single `--approve-with phone|page` option.
2. **Narrow terminal:** the CLI says in one line that the window is too narrow for the QR code and
   prints the link, without being asked.
3. **Approval-page holders:** a vault whose key is held by the approval page gets the link without
   `--link`. (Superseded by #149: the approval page holds no vault key, so there is no such vault.)
4. **Grace period and request id:** both leave the approval block. No `--verbose` option brings
   them back.
5. **Tip:** no separate tip line after an approval. The advice is the second line of a save block
   and part of an enrollment's closing summary.
6. **Feature name:** "phone-held key" stays.
7. **Re-asking the factor question** in `vault add` and `init`, when pairing is cancelled or no
   hardware key is connected, is in.

Also agreed: no new crate for styling ([section 7](#7-formatting-and-colour)), and this document
stays in `docs/design/`.
