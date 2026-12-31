# The phone-held key

The vault's challenge-response secret lives on another device — the
iPhone, in the Passlane app, paired over the pairing QR — and this
computer only ever sees 20-byte answers. The [approval
page](../../page/README.md) approves reveals for agents and scripts and
holds no vault key ([below](#the-approval-page-holds-no-vault-key-passlane149)).
It is the **default second
factor at vault setup**: `passlane init` and `passlane vault add` offer
it first (passlane#85), enrolling inline during setup. It is the same
HMAC-SHA1 challenge-response KeePass uses for YubiKeys, so the vault
stays readable by a physical key programmed with the same secret, and
the recovery sheet works everywhere KeePass works.

```
$ passlane hwkey add --phone
> Master password of vault 'work': ********
Unlocking vault...
No phone is paired yet, so pair first: the Passlane app you pair now will
hold the key for this vault.
Pair with the passlane app — scan this code there:
█████▀▀█▀ …                                          ← QR (stderr)
Confirmation code: 123456-789012 — the app must show the same code …
> Paste the pairing response the app produced (leave empty to cancel) [input is not shown]:
Received 1068 characters.
> Mutual confirmation code: 987654-321098 — does the app show the same code? Yes
This computer: ada on Ada’s MacBook Pro (key id 2383a4c0)
The app lists this computer under that name, with the same key id.

Approve on your phone: create the key for vault 'work'

█████▀▀█▀ …                                           ← QR

Scan the code with the Passlane app. It creates the key and shows a recovery sheet:
save or print the sheet, then scan it back in the app. Paste the response here.
Expires 08:13 (15 min).
> Paste the approval response (empty to cancel) [input is not shown]:
```

That block — a heading that says what the approval is for, the QR code,
one instruction and the expiry — is the same for the approvals a
phone-held key gives: **open**, **save**, **create the key** and
**remove the key**. The
block goes to stderr; without a terminal on
stdin the link is printed on stdout instead, with the request id, for an
agent to relay.

### The link and the QR code: `--link`, `--no-qr`

The phone is the default approval device, so a request is shown as a QR
code for the Passlane app and the `https://…/approve.html#…` link is not
printed. Two global options (usable with every command, like `--vault`)
change that, each with an environment variable for a whole shell:

| Option | Environment variable | Effect |
|---|---|---|
| `--link` | `PASSLANE_APPROVAL_LINK=1` | Also print the link, on its own line under the heading, and copy it to the clipboard. For opening on the phone, or for passing the request on. |
| `--no-qr` | `PASSLANE_NO_QR=1` | Do not draw the QR code. The link is printed instead (not copied unless `--link` is also given). |

A variable turns its option on when it is `1`, `true`, `yes` or `on`
(any case). There are no negative options: to turn a variable off for
one command, set it to `0` or to nothing (`PASSLANE_NO_QR=0 passlane
show example`).

| Situation | QR code | Link | Clipboard |
|---|---|---|---|
| Terminal, key on a phone (the default) | yes | no | no |
| `--link` | yes | yes | yes |
| `--no-qr` | no | yes | no |
| `--link --no-qr` | no | yes | yes |
| Terminal narrower than the QR code | no; one line says why | yes | no |
| stderr is not a terminal (redirected) | no | yes | no |
| stdin is not a terminal (scripts, agents) | only if stderr is a terminal | yes, on stdout | no |

- **Narrow terminal.** How wide the QR code is depends on the size of
  the request, which grows with the vault's name: today a pairing code
  is 113 columns wide and the code of an open, a save or a new key is
  117, or 121 for a vault with a long name. A terminal of 125 columns
  shows them all. A wrapped code cannot be scanned, so a narrower
  terminal gets `The terminal is 80 columns wide and the QR code needs
  117.` `Widen the window and run the command again, or open this
  link:` and the link, without being asked.
- **No terminal on stdin.** The link is on stdout as before, whatever
  the options say, and the clipboard is never touched. The QR code is
  drawn only on a stderr that is a terminal.
- **Pairing** (`approvals pair`, and pairing inside `vault add`, `init`
  and `hwkey add --phone`) follows the same table for its QR code and
  link. `approvals enroll` is the approval page's own pairing command
  and always prints its link; `approvals link <request>` exists to
  print a link. Both draw their QR code under the same rules (not with
  `--no-qr`, not on a stderr that is not a terminal, not wider than the
  terminal), and so does the reveal request of `show`.
- **The link of a request that is on screen without it** is one command
  away, from another terminal: `passlane approvals pending` lists the
  request, `passlane approvals link <request>` prints its link.

Nothing is explained ahead of the block: its instruction is the one
statement of what happens on the phone. With a phone already paired, the
only line before it names the phone — `Using your phone 'iPhone'.` (with
several paired, the question `Which phone?`). The master password is
asked for before that, and what can be refused without a prompt — no
phone paired and no terminal to pair at, an unknown `--approver`, an
`--approver` that names the approval page — is refused before the
password.

On the phone: the request appears, the key is created, and the recovery
sheet is shown. **The sheet is printed or written down**, and scanned
back in the app from that copy. Only then is the request answered. Back at the
computer, that one answer re-keys the vault in the same breath — the
request's challenge is the very seed the re-key write uses, so there is
no second approval — and the command that asked completes:

```
$ passlane hwkey add --phone
… (the master password, one approval, then)
Vault 'work' now needs your phone 'iPhone' to open and save.
! Keep the recovery sheet offline. Without your phone it is the only way into this vault
  ('passlane hwkey remove --secret').
Tip: a save always asks. To skip the open in later commands, choose a time limit when you
  approve it.
```

That closing statement is the command's result, on stdout. `vault add`
and `init` say the same three things in their closing summary. The
commands carry `--vault <name>` unless the vault is the active one.

Approved from anywhere else, the answer reaches the waiting command
through the session agent (`passlane approve --response` deposits it)
and the enrollment completes on that same single approval.

From then on, every **open** and every **save** needs the phone's
approval: the challenge is the vault's KDF seed, which sits in the kdbx
outer header in cleartext, so a request can be minted while the vault is
locked — and it rotates on every save, which is why saving asks too.

Without a terminal the command cannot take the response itself. It
prints the link on stdout, says once on stderr what to do, and exits
with status 1; the approval goes to the session agent, and the same
command run again opens the vault:

```
$ passlane show github < /dev/null
Approval needed: open vault 'work' (request ecfd8127…): https://…/approve.html#…
Vault 'work' needs its phone-held key to open (request ecfd8127…). The link is on stdout: open
it on your phone and approve, then give the response to 'passlane approve' (paste it at its
prompt, or pipe it in) and re-run this command.
$ passlane approve --response - < response
Approved: open vault 'work' (request ecfd8127…). …
$ passlane show github < /dev/null         ← re-run: the vault opens
```

The first line is stdout, the second stderr. The link is the last word
of its line, one whitespace-separated word containing `/approve.html#`.
No QR code is drawn unless stderr is a terminal. A save or an enrollment
without a terminal prints the same stdout line and waits instead of
exiting: its stderr line ends with `This command waits for it until
HH:MM.`

A request made without a terminal needs the [session
agent](session-agent.md): the response comes back through `passlane
approve`, another process, and until then the agent keeps the request's
one-time response key in memory (see [The response
key](#the-response-key)). The command starts an agent when none is
running and that is allowed. When none can be had, it makes no request
— no link, nothing pending — and says what is missing:

```
$ PASSLANE_AGENT_AUTOSTART=0 passlane show github < /dev/null
Vault 'work' needs its phone-held key to open. There is no terminal here to paste the approval
response at, so the response would come back through 'passlane approve' — and until then the
session agent has to keep the request's one-time response key, in memory. The passlane session
agent is not running, and starting it automatically is turned off (PASSLANE_AGENT_AUTOSTART is
set to off). Start it with 'passlane-agent' (see docs/features/session-agent.md for autostart
setup), or unset PASSLANE_AGENT_AUTOSTART, then try again. No request was made: run this command
again once the agent runs, or run it in an interactive terminal.
```

## The response key

Every approval request carries a **one-time response key**, and the
phone (or the approval page) seals its answer to that key and to nothing
else (`crates/passlane-approval/SPEC.md` §2). The computer's long-lived
approval identity does not open an approval response. The private half
of the key exists only while the request is pending, and where it is
decides who can redeem the answer:

| The command that asks… | keeps the key… | so the response is redeemed… |
| --- | --- | --- |
| runs at a terminal | in its own memory | by pasting it at that command's prompt, and nowhere else |
| runs without a terminal | in the session agent's memory | by `passlane approve`, from any shell |

The key of a request that opens or saves a vault, or enrolls a key, is
**never written to a file**. It is erased when the response is redeemed
— approved or denied — and otherwise when the request can no longer be
redeemed (twice its lifetime, SPEC §4). After that the response opens
with nothing: not with the identity key, not with anything on disk.

What follows from it:

- A response to a request that a command is waiting for **at its own
  prompt** is pasted there. `passlane approve` from another shell
  refuses it and says so: the key is with the waiting command.
- `passlane lock --all`, `passlane sessions revoke all`, and stopping
  or restarting `passlane-agent` erase the keys of the requests that are
  pending in the agent (locking or revoking one vault erases that
  vault's). A response that arrives afterwards cannot be opened; nothing
  is spent, and running the command again asks again.
- The phone app and the approval page have to speak the same protocol
  version as this passlane (version 2). A response made by an older
  one is refused without being opened: `this approval response was made
  by an older version of the Passlane app or approval page … Update the
  app — or reload the approval page — and approve the request again.`
  An older app or page, shown a link from this passlane, refuses the
  link the same way.

## Where the answer lives

The 20-byte answer is a vault unlock factor. It is verified, used, and
dropped; it is **never written to disk** (this is test-asserted end to
end). The unlock chain asks for a held answer **before** the keychain —
a command with no terminal and no keychain opens through one, which is
the point (#61 finding 4). Two paths deliver it to the command that
needs it:
- **Interactive terminal**: the response is pasted into the waiting
  command and consumed on the spot. One paste, one verdict: a rejected
  paste ends the command — the message names which request the response
  answered (the rid travels in the response envelope header, decodable
  even on a rejection) versus which one the prompt waited for, with the
  re-run guidance. There is no re-prompt; the recovery for a dead response
  is a fresh request, and that comes from re-running the command.
  The exceptions that stay live — pastes that are not dead responses but
  the wrong *kind* of string, refused with guidance while the prompt
  keeps waiting for the response the phone app copies after approving:
  - the recovery sheet's **secret** — 40 hex characters, bare or as the
    versioned `passlane-vkey:v=1;k=…` payload a scan of the sheet's QR
    gives — refused with guidance naming the phone as the secret's
    destination: where the app asks for the sheet back, or a restore of
    the key from the sheet (#88);
  - the **approval link** — this command's own link pasted back at the
    prompt, in scheme form (`https://…/approve.html#…`) or the domain
    form a stripped-scheme hand-off leaves — refused with guidance
    naming the phone as the link's destination and the approval
    response this prompt wants instead (#92).

  An empty paste cancels: `The approval was cancelled: nothing was
  pasted.` An approval that can no longer be given ends the command with
  `The approval for open vault 'work' expired at 08:03. Run the command
  again.`

  **The paste is never shown** (#100). A response is several hundred
  characters — more than one terminal row at any width — and a line
  editor that redraws its prompt per keystroke left a partial copy of
  the paste behind for every pasted character, some of them over lines
  printed earlier. Every long-paste prompt (the approval response, the
  pairing response of `approvals pair`, the enrollment response of
  `approvals enroll`, and `passlane approve` run without `--response`)
  therefore reads its line the way a password is read: the prompt says
  `[input is not shown]`, nothing of the paste is written to the
  terminal, and one line confirms it — `Received 630 characters.` —
  the count being what tells a truncated paste from a
  whole one. The blob also stays out of the terminal's scrollback.
  Enter ends the line, an empty line or Ctrl+C cancels, Backspace and
  Ctrl+U still correct a mistyped line; the terminal leaves canonical
  mode for the read, so a paste longer than the kernel's line buffer
  (1024 bytes on macOS — a pairing response is longer) arrives whole.
  This is the behavior on Unix builds (macOS, Linux), where the read
  is done through termios. A non-Unix build (Windows) has no such
  path and keeps the line-editor prompt: there the paste is echoed,
  redrawn as before, and lands in scrollback.
  A response to another request — an earlier command's, or one that
  expired — is refused with a message that names both requests.
  An approval that ends without an answer — such a response, one that
  does not verify, a denied or expired request, an empty paste — **ends
  the command** with its own message and exit code 1 (passlane#146). It
  says nothing about the master password, whichever source it came from
  (the session agent, the keychain, the prompt): the password is not
  asked for again and no second request is made. Run the command again
  to ask again. A denied approval reads `The approval was denied:
  <reason>`.
- **Anywhere else** (`passlane approve --response` from another shell,
  an agent relaying over chat) — for a request made without a terminal,
  whose response key the session agent keeps: the answer is held **in memory by the
  session agent**, keyed by the exact challenge it answers — the seed
  changes on every save, so a stale answer can never open a re-saved
  vault. A single-use answer serves one command; `passlane unlock
  --session <secs>` holds one approval (with the master password) for
  repeated use until it expires. `passlane lock` drops it with
  everything else.

A link that was asked for with `--link` goes to the **clipboard** at the moment
it is printed (#93, #116) — request links and pairing links alike: one
line says so, and the desk ceremony needs no terminal selection (wrapped
lines, adjacent QR rows and two-line selections were the recurring
failure class). Paste it where the approval happens, approve, paste the
response back. A link printed only because the QR code could not be
shown is not copied: the clipboard is touched only with a link that was
asked for. The
copy happens only where the paste-prompt does, at a real terminal; a
headless run's link is stdout, for an agent to relay, and its clipboard
is untouched. The clipboard handle lives as long as the command, so the
copy outlives the paste on X11 (where clipboard content needs an owning
process — the interactive ceremonies are exactly that). No clearing
timer, unlike password copies: an approval link is HPKE ciphertext
sealed to the paired phone, nonce-guarded and expiring in minutes —
not a secret. A pairing link is the exception: its fragment carries
the raw pairing secret, so the pairing ceremony clears the clipboard
when it ends, if the link is still there.

## The timed scope (one approval, one hour)

Every *unlock* request offers the timed scope (#94): the approval
screen shows the choice — approve once, or approve for the window —
and an answer granted with it is held as a session by the session
agent, in memory, for exactly what the approver granted. Until it
expires (or a save rotates the seed), every command opens the vault
without asking the phone again; a command that writes — `add`, `edit`,
`passwd` — still asks for its save, because every save needs the new
seed's own answer. That is the bridge over `add`'s double ask: with a
session live, `add` is one approval, the save's.

The window is the approval protocol's cap, **one hour** — the first
15-minute tier was shorter than a desk sitting, and timed sessions are
the normal mode for unattended work. The trade-off, recorded where
the cap lives: for the window's duration, a held answer opens the vault
without re-asking.

The CLI says this in one place, where it can be acted on (#94, #115):
when a command's **second approval arrives** — the save after the open
— the save's block carries it as its second line:

```
Approve on your phone: save vault 'work'
This command needs two approvals: one to open, one to save. A save always asks;
to skip the open in later commands, choose a time limit when you approve it.
```

The wording follows the app's approval screen, which has the choice of
a time limit. The line stays away when the
approver already granted a time limit in this run, or when the run
landed a hold of its own. No separate tip line follows an approval.

The approver's chosen window is the bound on every hold of their
answer, measured as the verifier's own deadline: a hold landing later
keeps only what remains of the window (the work between the paste and
the deposit cannot stretch it), a grant whose window has passed is not
held at all, and an answer a live session already holds is not
re-deposited. `passlane unlock --session` reports the phone answer's
own expiry when it is shorter than the password session's. One edge
remains by design: the remaining window is measured when the deposit
starts, and the agent's session clock begins when the agent accepts
the session — so the end can sit past the deadline by the deposit's
own duration: milliseconds from an agent that is already running, and
more when the hold has to start one — the spawn, its accept wait, and
the session request each add theirs (passlane#96). The "Held until"
the run prints is the agent's own expiry, which is the truth of when
the answer stops being served.

With no agent running, the hold starts one — the approver chose the
window, which is exactly what an empty, memory-only daemon is for
([session-agent.md](session-agent.md): the fourth auto-start path,
passlane#96). A socket named by `PASSLANE_AGENT_SOCK` that nothing
serves, a missing `passlane-agent` binary, or an opted-out environment
keeps the hold's warning instead: the vault is already open, but the
answer dies with this command.

The deposit-offer (see [session-agent.md](session-agent.md)) remains
the once-scoped approval's way in: the CLI's own question, asked after
a verified paste. Saves and enrollments never offer the timed scope —
their answers belong to the writes that asked for them.

**One approval per `add` is out of scope, deliberately** (passlane#94,
so the idea is not re-chased): `add` asks twice — the unlock, then the
save — because every save rotates the KDF seed and the write always
needs its own fresh answer; #89's mint-inside-the-write escape applies
only to enrollment, where no prior unlock exists to piggyback on.
Making `add` one approval would need the CLI to choose the next seed
before the write — keepass-ng generates the KDF seed inside the save
with no public API that accepts a caller-chosen one (the #89 finding),
so it is an upstream keepass-ng change, not a passlane one. The timed
session is the bridge.

Without a session agent there is nowhere to keep an answer, or the
response key of a request made without a terminal: such a command makes
no request at all. If the agent stops after the request was made, the
response cannot be opened — its key went with the agent — and it is
refused *before* anything is recorded: run the command again for a
fresh request.

## Enrollment, in order

1. The holder is a paired phone — the app, paired with
   `passlane approvals pair` (or this command, when no phone is paired
   yet). The approval page is not a holder: with only the page enrolled
   this command pairs a phone as if nothing were paired. With
   several phones, `--approver <label>` picks one (choosing needs a
   terminal). Pairing itself is the SPEC §5 ceremony: the QR-borne
   pairing secret, the CLI-side confirmation code, then the mutual code
   the app shows from the response — the phone is paired only when both
   match. The phone is paired under the name it reports, or under
   `--label <NAME>`; see [Names of paired phones](#names-of-paired-phones).
2. The app creates the secret and shows the **recovery sheet**. The
   enrollment request is not answered until the sheet has been scanned
   back from a copy. The app keeps the secret in the device's Keychain,
   behind Face ID.
3. The CLI re-keys the vault **inside that same approval** (passlane#89):
   the request's challenge is the seed the re-key write itself generates
   and encrypts the vault with, so the holder's one answer is also the
   write's challenge response — then the CLI opens the saved file with
   that one answer to prove the enrollment before recording the factor.
4. The registry records only *which holder* to ask —
   `phone_key: { holder_kid, vault_uid, enrolled_at }` — never anything
   secret. `vault_uid` is the vault's holder-side identity: derived
   from the holder and the vault's path — the directory resolved to
   its canonical form, the spoken file name kept (the atomic save
   replaces a file's name-entry rather than following it, so an
   enrollment spoken through an alias makes the spoken path the vault)
   — one derivation, used by enrollment and registration alike, so
   `./`-segments and symlinked directories spelling the same location
   derive the same id. An enrollment asked again after a refusal or
   expiry asks under the same id the first run did, and
   `passlane vault rename` (which changes the name) does not orphan
   the holder's key — requests carry the uid, and the name only ever
   for display.

If anything fails along the way (a refusal, an abandoned sheet, a
registry that cannot be written), the re-key is rolled back and the
vault is exactly as it was. One failure is exempt from the rollback: a
vault file that a sync client replaced mid-enrollment is left exactly
as the sync client wrote it — the rollback's save would clobber it with
our older in-memory copy — and the enrollment simply did not happen.
The same protection runs at the write itself: a file that a sync client
replaced while the key-creation approval was being waited for is never
saved over (the write is refused while the answer is still only in
memory, before any byte lands), so what landed at the path survives.

## Why one approval (passlane#89)

Enrollment once needed **two approvals** — create the key, then save the
vault with it — because saves rotate the vault's KDF seed, answers are
seed-bound, and the CLI never holds the secret: the write that protects
the vault needed its own fresh answer for the new seed. The live desk
verification of the whole ceremony showed the UX cost was real: the
second approval is where the flow most often stalls (paste
contamination, empty-prompt cancellations), and it asks the user to
approve what is perceptibly one action, twice. The recorded decision:

- **Can the CLI choose the seed a challenge-response write uses?** No.
  keepass-ng generates the KDF seed *inside* the save (`dump_kdbx4` →
  `KdfConfig::get_kdf_and_seed()`, both crate-private, filled from the
  OS RNG) and derives the whole file's crypto from it; there is no
  public API that accepts a caller-chosen seed, so
  `new_with_challenge_factor` / `update_challenge_factor` cannot take
  one, and a passlane-core extension cannot reach the seed without
  re-implementing the entire KDBX4 dump. A pre-picked seed would need
  an upstream keepass-ng change and release.
- **The design that reached the goal anyway**: mint the `enroll_key`
  request *inside the re-key write*. The save generates its fresh seed
  and challenges the CLI's responder with it — that challenge is issued
  as the single create-key approval, so the request carries the
  challenge the vault is *written with*, literally, and the holder's
  answer is that write's challenge response. One approval, no upstream
  change, no new core API.
- **App-side changes: none.** The request shape is unchanged
  (`EnrollKey`, a 32-byte challenge, the vault's holder-side id), and the
  iOS app (`approvalAnswerChallenge`) answers whatever challenge the
  request carries — it does not inspect what the challenge *is*. Its
  phone-key service persists the key when it answers the `enroll_key`
  request, and that answer is now also the re-key, which is exactly when
  the key becomes real.
- **The security note, accepted**: the single answer's lifetime is
  "valid until the next save" — identical to a normal open approval's
  answer, which the session agent holds and `unlock --session` extends
  for minutes. The two-approval design's extra property (the
  enrollment answer, to the pre-rekey seed, never opened the re-keyed
  vault) is lost; nothing is worse than the steady state of any
  approval — the answer is one more live unlock factor for a vault
  whose every open already requires an approval, it dies at the first
  save, and it transited the same channels (paste, agent memory) the
  old save approval's answer did. No mitigation warranted.
- **The trade-off**: the enrollment request is no longer mintable
  before the save with a stable challenge, so an enrollment without a
  terminal cannot exit and be re-run to consume an approval given
  elsewhere. It now waits in-process for the session agent — exactly
  like a non-interactive save, which has always worked this way — and
  without an agent it refuses up front with guidance. The old resume
  needed an agent to hold the answer anyway, so the practical outcomes
  match: with an agent, one run and one approval; without one, an
  interactive terminal.

## Removing the key

`passlane hwkey remove` takes the key off the vault. It is confirmed at
the terminal and approved on the phone **as a removal**: the request's
operation is `remove_key`, and the Passlane app shows "Remove the key
from vault …", apart from an open or a save.

```text
$ passlane --vault work hwkey remove
? Remove the phone-held key from vault 'work'? (y/N) y
[The vault then opens with the master password (and keyfile) alone.]

Approve on your phone: remove the key from vault 'work'
<QR code>
Scan the code with the Passlane app and approve, then paste the response here.
Expires 21:53 (5 min).
> Paste the approval response (empty to cancel) [input is not shown]:
Received 628 characters.
Second factor removed from vault 'work'. It now opens with the master password (and keyfile) only.
The recovery sheet and the device's key no longer open this vault. The Passlane app still holds its
copy of the key: remove it there too (Phone Key).
```

- **It runs at a terminal.** Without one the command makes no request
  and says so: `Removing the phone-held key from vault 'work' is
  confirmed and approved at a terminal. No request was made: …`. The
  confirmation's default is No, and `Aborted. Nothing was changed.`
  ends a removal that was not confirmed, before the phone is asked.
- **The phone is asked every time.** An approval to open the vault that
  the session agent holds (`unlock --session`, a timed approval, an
  approval given through `passlane approve`) opens the vault for other
  commands; it does not remove the key. The removal's request is
  single-use, and its answer is used by this command and kept nowhere:
  no "keep the vault open" offer follows it, and `passlane approve`
  refuses a removal's response.
- **Denied on the phone**, the command ends with `The approval was
  denied: <reason>` and the vault keeps its key.
- **The approval log** has the removal under its own name: the `request`
  and `decision` lines carry `"field":"remove_key"`, and a `key_removed`
  line follows once the vault is saved without the key (also for a
  removal with the recovery sheet, where `by` is `recovery_secret`).
- The app keeps its copy of the key until it is removed there; it opens
  nothing once the vault is saved without it.
- A phone with a version of the app from before this operation answers
  the request with nothing: it says `The request could not be verified:
  …` with its parser's reason, an unknown `remove_key`. (From this
  version on, an app that meets an operation it does not know says so
  and says to update the app.) passlane asks for nothing else in the
  removal's place. Update the app, or remove the key with the recovery sheet (below).

## Recovery

- **The sheet**: `passlane hwkey remove --secret` asks `Remove the
  phone-held key from vault '…'?` (the default is No), then prompts for the
  secret printed on it (or a backed-up YubiKey slot secret — same
  thing), opens the vault, and strips the factor. The prompt accepts
  the secret bare or as the `passlane-vkey:…` payload a scan of the
  sheet's QR gives, pasted or typed. Nothing of it is echoed, and spaces
  and line breaks are ignored: a secret copied from a sheet that lays
  it out on two lines is pasted as it is, and all of the paste belongs
  to the secret prompt — none of it reaches the master-password prompt
  (passlane#109). A secret that is not all there is named as such, by
  its length, instead of failing as an incorrect key. (The multi-line
  paste is read on macOS and Linux; on Windows the prompt reads one
  line, so the secret is pasted as one.) A YubiKey programmed from the sheet secret opens
  the vault too, without removing anything.
- **The pin was removed, the phone is still there**: pair the same phone
  again (`passlane approvals pair`). The app keeps one identity for every
  pairing, so the new pin has the key id the registry references. This
  needs the vault's key still on the phone: Phone Key in the app lists it.
- **The holder is gone** (phone lost, erased or replaced: the key does not
  move to another phone): `hwkey remove
  --secret` from the sheet is the way in. Recover first, then pair
  (`passlane approvals pair`) and enroll the key again
  (`passlane hwkey add --phone`).

## Names of paired phones

A paired phone's name is what `approvals list`, `--approver`, `Using
your phone '…'` and the `Which phone?` question show. It is this
computer's own label: vaults refer to the key on the phone by its id,
and the pairing codes do not cover the name.

- **By default** it is the name the phone reports. Every iPhone reports
  `iPhone`, whatever it is called in Settings, so a second one needs
  another name (passlane#142).
- **A name that is taken** is never taken over: after the codes are
  confirmed, pairing asks `Name for this phone:` with a free name
  (`iPhone 2`) filled in. An empty answer cancels, and the phone that is
  already paired stays as it is either way.
- **`--label <NAME>`** chooses the name up front, for `approvals pair`
  and for the pairing inside `hwkey add --phone`, `hwkey use --phone`,
  `vault add` and `init`. Those four pair only when nothing is paired
  yet; otherwise they say that the label was not used.
- **`passlane approvals rename <OLD> <NEW>`** renames a paired phone (or
  the approval page). A phone's keys stay, so the vaults whose key it
  holds keep working.

Names are unique, not empty, and one line of text. `approvals enroll`
refuses the name of a paired phone; enrolling the page again under its
own name replaces the earlier enrollment, as before. `approvals list`
shows the page under a heading of its own, `Approval page:`, after
`Paired phones:`.

## This computer's name and key id (passlane#162)

The app lists every computer it is paired with: a name, the day it was
paired, and the first 8 characters of the computer's key id.

- **The name** is the one this computer declares when it pairs:
  `<user> on <host>`, for example `ada on Ada’s MacBook Pro`. The host is
  the computer's name where the system has one (macOS: Settings › General
  › About › Name), else the host name without its domain (`ada on
  build-7`). Two computers of one person therefore have different
  names. An approval request names the asking computer in the same way.
- **`--name <NAME>`** sets the whole name for the phone a command pairs:
  `approvals pair`, and the pairing inside `hwkey add --phone`,
  `hwkey use --phone`, `vault add` and `init`. **`PASSLANE_COMPUTER_NAME`** sets it for every
  command of a shell, pairing and approval requests alike; the option
  comes first, and an empty value counts as not set. A name is one line
  of at most 64 characters.
- **A computer that is already paired keeps its name on the phone.** The
  phone stores the name at pairing and is not told about a later change,
  so a computer paired by an earlier passlane is still listed under the
  user name alone. Rename it in the app, in the list of paired computers
  under Phone Key. The new name is the phone's own; nothing changes on
  this computer.
- **The key id** tells two computers apart whatever they are called.
  `passlane approvals list` ends with this computer's own line, and a
  finished pairing prints the same line:

  ```
  $ passlane approvals list
  Paired phones:
    iPhone (paired 2026-12-28 17:52 UTC)
  This computer: ada on Ada’s MacBook Pro (key id 2383a4c0)
  ```

  The 8 characters are the ones the app shows beside this computer, so
  the two can be compared. The name on that line is the one this
  computer declares now, which a phone paired earlier may not have. A
  computer that has never paired or asked for an approval has no
  identity yet, and no such line.

## The approval page holds no vault key (passlane#149)

A vault's phone-held key is held by the Passlane app, and by nothing
else. The app keeps a key in the device's Keychain behind Face ID; a web
page can only keep one in the browser's site storage, which the browser
may evict and which has no such protection. The [approval
page](../../page/README.md) keeps its other job: approving reveals for
agents and scripts (`ask` entries, see
[agent-approvals.md](agent-approvals.md)), which carry a decision and no
key. `approvals enroll`, `approvals list`, `approve` and the reveal flow
are as they were.

- **Choosing a holder.** `hwkey add --phone`, `vault add` and `init`
  choose among paired phones only. An enrolled page is not offered, and
  with only the page enrolled these commands start the phone pairing, as
  they do when nothing is paired.
- **`--approver` with the page's name** is refused before the master
  password is asked for: `'approval-page' is the approval page, which
  approves reveals and holds no vault key. A vault's key is held by the
  Passlane app: pair it with 'passlane approvals pair', then run this
  command again.`
- **A request for a key that reaches the page** — an open, a save or a
  create-key link opened in a browser — gets one fixed message and no
  buttons: `This page approves reveals only. This request needs the key
  of a vault, and a vault's key is held by the Passlane app: open the
  request in the app on your phone (scan the QR code the computer
  shows). Nothing was answered.`
- **A vault whose registry entry names the page as its holder.** This
  exists only on a development set-up: the phone-held key has not been
  in a release. Every open ends with `This vault's key was held by the
  approval page 'approval-page', and the approval page no longer holds
  keys. Remove the factor with the recovery sheet ('passlane --vault work
  hwkey remove --secret'), then run 'passlane --vault work hwkey add
  --phone' to keep the key in the Passlane app.` The commands name the
  vault, so they act on it whichever vault is active. Nothing is sent to
  the page. `hwkey status`
  and `vault info` say the same in their holder line (`was held by the
  approval page 'approval-page', which no longer holds keys (recover
  with …)`).
- **Keys a browser still stores.** The next time the approval,
  enrollment or landing page loads in that browser, the keys are deleted and a notice names their
  vaults: `This page no longer holds vault keys. The key it held in this
  browser for 'work' was deleted. A vault's key is held by the Passlane
  app. The recovery sheet of the vault is the way back in: on the
  computer, run 'passlane --vault <name> hwkey remove --secret' with the
  sheet, then 'passlane --vault <name> hwkey add --phone' to create the
  key in the app (<name> is the vault's name on that computer).` The notice
  stays until `OK, I have read this` is pressed. The page's enrollment
  itself stays, so it goes on approving reveals.

## At vault setup (passlane#85)

`passlane init` and `passlane vault add` ask their questions in three
sections — **Vault** (name, new or existing, location), **Protection**
(master password, keyfile, second factor) and **Finish** (active vault,
keychain) — in the same order for a new and an existing vault. The
phone-held key is the **default** second factor when creating a vault —
phone first, the hardware key as the alternative, none still available:

```
? Second factor:
> Phone                               ← the lead choice
  Hardware key
  None
```

The new vault's file is written, opening with the master password (and
keyfile) alone, **before** the second factor is asked about, so neither
the phone nor a hardware key is involved until the file exists.
Choosing the phone pairs it inline (the SPEC §5 ceremony, when no
phone is paired yet) and runs the enrollment ceremony — the recovery
sheet and its scan-back, then the one approval whose answer re-keys the
vault: the re-key rides that
single create-key approval (this machine never sees the secret), and the
factor is recorded in the registry only once the vault
opens with the holder's answer. A ceremony that is refused or expires
records no factor; the vault stays the password-only vault that was
written, and nothing is ever deleted (whether the path still holds
that untouched creation cannot be proven race-free, and deleting
anything but our own empty vault is the worse failure). A registry
write that fails rolls the re-key back — the same failure semantics a
hardware key gets.

A chosen factor that **cannot be used** — the pairing is cancelled, no
hardware key is connected, or the phone refuses the key creation (or
its approval expires or is cancelled) — does not end the command: the
reason is printed and the second-factor question is asked again, with
every earlier answer kept. `None` is then still available for a new
vault, and the closing summary says how to add the phone later
(`passlane hwkey add --phone`).

**The new vault is in the registry from the moment its file exists**,
as the password-only vault it is; the factor chosen next is recorded on
that entry. A vault file is therefore never without its registry entry,
whatever ends the command at the second-factor step. Ctrl+C or Esc
there ends it with `Cancelled.` and a line saying that the vault is
already added without a second factor, how to add the phone, and that
`passlane vault remove <name>` takes it out again (the file is never
deleted by passlane). One case takes the entry out again: a file that
was replaced while the key-creation approval was pending is no longer
the vault that was added, so it is left untouched and unregistered, and
the error says so. The same holds for a file that changed between
its creation and the moment a factor is added: the file is recognized
by its KDF seed, not by whether the master password opens it, and a
file that is not the one the setup wrote is never saved over.
A key creation that was undone after a failed registry write counts
as such a change too: the file is password-only again, but no longer
provably the one the setup wrote, so the error says to add it with
`Existing`.

If the command is killed in the instant between the re-key of the file
and the registry write that records the factor — the window
`passlane hwkey add` has too — the vault is registered without the
factor its file now needs, and opening it fails as if the password were
wrong. `passlane vault remove <name>` followed by
`passlane vault add <name>` (choose `Existing`, then the factor) puts
the registry right; nothing in the file is lost.

The setup ends with a closing summary — where the vault is, what it
opens with, whether it is the active vault and whether its master
password is in the keychain — and, for a vault with a second factor,
the one warning that matters; a phone-keyed vault gets the tip of the
enrollment under it:

```
Vault 'work' added.

  Location       /Users/me/Dropbox/work.kdbx
  Opens with     master password and your phone 'iPhone'
  Active vault   no — use --vault work, or 'passlane vault use work'
  Keychain       master password not stored — 'passlane --vault work unlock' stores it

! Keep the recovery sheet offline. Without your phone it is the only way into this vault
  ('passlane --vault work hwkey remove --secret').
Tip: a save always asks. To skip the open in later commands, choose a time limit when you
  approve it.
```

The commands in the summary name the vault (`--vault work`) unless it
was made the active vault, since a plain `passlane unlock` or
`passlane hwkey remove` works on the active one.

On a system without a keychain (Linux with no Secret Service, see
[keychain.md](keychain.md)) the question `Store the master password in
the keychain?` is not asked, and the `Keychain` row reads `no keychain
on this system: the password is not stored`.

Adding an **existing** phone-protected vault (created on another
machine) asks which second factor it opens with (`None` first there),
and `Phone` records the factor: the paired phone is asked for the
approval the vault's own challenge needs, and only a vault that opens
with the password and that approval is added — so unlocks route through
the approval flow instead of failing with a misleading wrong-password
error. The holder-side vault id is derived from the holder and the
vault's path — the directory resolved, the spoken file name kept — so
equivalent spellings (`./vault.kdbx`, a symlinked directory) derive the
same id. A file at a different path needs the id given with
`--vault-id` (see the next section); without it the same phone refuses:

```
The approval was denied: …. The vault did not open with this master password and
the key on your phone, so it was not added, and the vault file was not changed.
Your phone finds the key by an id made from the path of the vault file on the
computer where the key was created. If the path there is not the same as here
(/Users/me/Sync/work.kdbx), run 'passlane vault info' for the vault there and give
the vault id it shows: 'passlane vault add work --vault-id <ID>'.
```

With no phone paired here, a message says to pair the phone that holds
the key, and the question is asked again:

```
No phone is paired on this computer, so the phone that holds the key of this
vault cannot be asked. Pair that phone with 'passlane approvals pair', then add
the vault again.
```

The next section is the second computer from start to end.

## On a second computer (passlane#230)

One vault file, synced between two computers, with a phone-held key that
was created from the first. The second computer uses the **same key on
the same phone**: nothing is enrolled again, the file is not written, and
the recovery sheet stays the one from the enrollment. Three things must
hold:

- **The same phone is paired on both computers.** Each computer pairs it
  on its own (`passlane approvals pair`, or `hwkey use --phone`, which
  pairs first when no phone is paired); a pairing is between one
  computer and one phone.
- **The second computer knows the vault's id.** The phone keeps the key
  under an id made from the phone and the file's path on the computer
  that created the key (its directory resolved, so `./work.kdbx` or a
  symlinked directory count as the same place). A file at the same path
  on the second computer gives the same id, and nothing has to be said.
  At another path the id is given with `--vault-id`, see below. A path
  under the home folder, such as iCloud Drive's `~/Library/Mobile
  Documents/com~apple~CloudDocs/`, is the same only when the user name is
  the same on both computers.
- **The app allows the second computer.** A key may be used by the
  computer that created it. The first open or save from another paired
  computer asks on the phone, once, whether that computer may use the key
  of the vault; allowing it is a Face ID, and the approval itself follows
  as usual. Not allowing it denies that request, and the question comes
  again with the next one.

The vault is registered on the second computer with the phone in one of
two ways:

- **Not registered there yet:** `passlane vault add <name>`, then
  `Existing`, the location, the master password, the keyfile if the vault
  has one, and `Phone` at `Second factor this vault opens with:`. One
  approval opens the vault (`The vault opens.`), and only then is it
  added.
- **Already registered there without the phone** (it was added before the
  key existed): every open ends with `Incorrect key. The password may
  still be right: …`, and the message ends with the way forward. When a
  phone is paired on the computer:

  ```
  … If the key on your phone protects it, 'passlane --vault work hwkey use
  --phone' records that with one approval; the vault file is not changed.
  ```

  `passlane hwkey use --phone` opens the vault once with the key on the
  paired phone (the master password, then one approval) and only then
  records the phone in the registry. `--approver <name>` picks the phone
  when several are paired. With no phone paired on the computer, it pairs
  first (passlane#232), so the second computer needs this one command:

  ```
  $ passlane hwkey use --phone
  No phone is paired yet, so pair first: pair the phone that holds the key of
  this vault.
  Pair with the passlane app — scan this code there:
  …
  > Master password of vault 'work': ********
  ```

  `--label`, `--name` and `--page` are for that pairing, as in `hwkey add
  --phone`. The pairing stays when the vault does not open afterwards.
  `passlane vault remove <name>` followed by
  `passlane vault add <name>` (`Existing`, `Phone`) gives the same result;
  `vault remove` never deletes the file.

**The file is at another path** (passlane#236). `passlane vault info` on
the computer where the key was created shows the id:

```
$ passlane vault info work
Name:         work
Location:     /Users/ada/Sync/work.kdbx
…
Phone key:    held by 'iPhone', since 2026-12-31
Vault id:     5b0c1c9e6f0d4a7b8e2f3a4d5c6b7a89
```

The second computer takes it in either way of registering the vault:

```
passlane hwkey use --phone --vault-id 5b0c1c9e6f0d4a7b8e2f3a4d5c6b7a89
passlane vault add work --vault-id 5b0c1c9e6f0d4a7b8e2f3a4d5c6b7a89
```

The id is not a secret: every request to the phone carries it, and
without the phone's approval it opens nothing. It is recorded only after
the vault opened with it, and later opens and saves use it. With
`--vault-id`, `vault add` does not ask `New` or `Existing`, nor for the
second factor: only an existing vault with a key on a phone has an id. If
no phone is paired, it ends and says how to pair one. `vault info` shows
no id for a key recorded by a build from before ids existed; the phone
keeps that key under the vault's name.

With no phone paired, the message of the failed open names both ways:

```
… If a key on your phone protects it, run 'passlane --vault work hwkey use
--phone', which pairs the phone first; if a hardware key does, connect it and run
'passlane --vault work hwkey use'. The vault file is not changed.
```

`passlane hwkey use` (no `--phone`) records a connected YubiKey the same
way, proved by one touch, with `--slot` and `--serial` as for `hwkey
add`. `hwkey use` needs a terminal, and it refuses a vault that already
has a second factor recorded on the computer (`Vault 'work' already opens
with a phone-held key on this computer …`).

When the vault did not open, nothing is recorded:

```
The approval was denied: …. The vault did not open with that, so nothing was
recorded, and the vault file was not changed. Your phone finds the key by an id
made from the path of the vault file on the computer where the key was created. If
the path there is not the same as here (/Users/me/Sync/work.kdbx), run 'passlane
vault info' for the vault there and give the vault id it shows: 'passlane --vault
work hwkey use --phone --vault-id <ID>'.
```

The app shows an error and has nothing to paste when it does not hold the
key. An empty paste then ends the command, and the same sentences follow
after `If your phone said that it does not hold the key:`.

With an id given, the end is about the id instead: `The vault id given was
…: check that 'passlane vault info' shows the same id for the vault on the
computer where the key was created, and that your phone holds the key.`

What was checked, with two scratch home folders as the two computers and
the simulated phone (`examples/sim-app.rs`, which asks the app's one-time
question for a new computer: `--allow-computer` allows it, `--deny`
refuses):

1. Computer A: `vault add work`, `New`, `Phone`: the phone is paired, the
   key created, the recovery sheet scanned back. A open and save work.
2. Computer B, with the vault registered password-only at the same path:
   `list` ends with `Incorrect key …` and the sentence that names both
   ways; with the same phone paired, with the phone sentence.
3. B: `hwkey use --phone`, which pairs the phone first when B has none.
   The phone first asks whether B may use the
   key; with that undecided nothing is answered, and an empty paste ends
   the command with nothing recorded. Allowed, the one approval opens the
   vault and the registry entry gets the same holder-side id as on A.
   `Vault 'work' opens with your phone 'simulator' on this computer from
   now on. The vault file was not changed.`
4. B saves (two approvals, no question this time), A opens and sees B's
   entry, A saves, B opens and sees both.
5. Computer C: `approvals pair`, `vault remove work`, `vault add work`,
   `Existing`, `Phone`: the phone asks about C once, then `The vault
   opens.`, and C opens it.
6. The file copied to another path on B: `hwkey use --phone` (and `vault
   add`, `Existing`, `Phone`) ask under another id, for which the phone
   has no key, and nothing is recorded. With the id that `vault info`
   shows on A, `hwkey use --phone --vault-id` and `vault add --vault-id`
   open the vault at that path, and B saves there.

`a_phone_keyed_vault_opens_and_saves_on_a_second_computer_at_the_same_path`
(`src/actions/vault.rs`) runs steps 1, 2, 4 and 6 as a unit test.

## Limits, honestly

- Every open needs a human approval. That is the point; approve with
  the timed scope (or `unlock --session`) when a task needs many
  commands.
- Saving — or enrolling a phone-held key — without a terminal blocks
  waiting for the approval (the seed each needs only exists during its
  write) — with the session agent it completes as soon as the owner
  approves; without it, the command refuses up front with guidance and
  makes no request.
  An enrollment, unlike an open, cannot exit and be re-run to consume
  an approval: its request is minted inside the write (passlane#89).
- A command that writes always pays two approvals (the unlock, then the
  save): the save's seed is fresh, and only the timed session bridges
  the unlock half — one approval per write is out of scope (see the
  timed-scope section above for the recorded reason).
- Enrollment while a hardware key is enrolled (or the reverse) is
  refused: one challenge-response factor per vault, like the kdbx
  format.
- A pending request does not survive the process that keeps its
  response key: the command at whose prompt it waits, or the session
  agent. Ending either one means asking again.
- The link transport carries no proximity signal.

See `crates/passlane-approval/SPEC.md` §7 for the protocol view, and
`docs/features/session-agent.md` for the agent that holds answers.
