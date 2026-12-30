# The session agent (`passlane-agent`)

The session agent is passlane's `ssh-agent`: a small, long-running
daemon that holds vault unlock factors and timed approvals **in memory
only**, until they expire, are revoked, the agent is locked, or it stops.
It exists so that one approval can serve many CLI uses without anything
secret ever being written to disk (passlane#54).

```
$ passlane-agent &
passlane-agent 0.1.0 listening on /run/user/501/passlane-agent.sock (session cap 3600s)

$ passlane --vault work unlock --session 3600
Unlocking vault...
Vault 'work' unlocked — the session agent holds the unlock factors until
2026-11-20T11:20:00+00:00 (memory only, nothing stored in the keychain)

$ passlane --vault work show github.com     # no password prompt: the agent serves the unlock
$ passlane sessions list
```

## Why a separate binary (not `passlane agent`)

The daemon is its own binary, `passlane-agent`, for the same reasons
`ssh` and `ssh-agent` are separate:

- **Lifetime.** The agent outlives every CLI invocation; it is started
  by the session manager (launchd, systemd) or the shell, and stops on
  logout. A subcommand would blur "the CLI process" with "the daemon
  process" and make autostart units awkward (`passlane agent` re-parses
  the full CLI grammar, inherits `--vault` resolution, etc.).
- **Attack surface.** The daemon holds key material for up to hours, so
  it should run the smallest code possible: a socket loop and a session
  map. It does not link the CLI's CSV import, REPL, clipboard, USB
  stacks or completion machinery; the CLI conversely only links the
  agent's *client* code.
- **Crash isolation.** A panicking CLI command cannot dump the agent's
  memory; a restarted agent starts clean (sessions die with it, by
  design).

The CLI still controls everything over the socket: `passlane sessions
list|revoke|lock`, `passlane unlock --session`, and every unlock
consults the agent transparently.

## The session model

A **session** is one granted approval:

| Kind | Holds | Created by | Ends |
| --- | --- | --- | --- |
| `unlock` | what opens the vault with no prompt: the master password, plus the hardware-key factor when it is one a session can hold (see below) | `passlane unlock --session` (later: a phone approval of `Operation::Unlock`) | expiry, revoke, `lock`, agent stop |
| `challenge_response` | a phone-held key's 20-byte answer for one vault file version, keyed by the challenge it answers | `passlane approve --response`, `unlock --session`, an approval granted with the **timed scope** pasted at the terminal (passlane#94) | first use or the deadline (single-use ones), expiry, an open of the vault after its file was saved again (timed ones), revoke, `lock`, agent stop |
| `reveal` | no secret — a recorded "approve for this session" covering one entry field | the ask flow's *Approve for this session* | first use or the deadline (`once`), expiry, revoke, `lock`, agent stop |

Reveal sessions are keyed by the entry's **stable UUID** (the title travels
along for display and audit only), so a different entry that reuses a
title — or a new one created with it — never inherits an approval.

Scopes come from the approval protocol (`passlane-approval`): `once`
dies on first use, `timed { seconds }` is reusable until it expires.

**How long a `once` session lives.** A session granted once is for the
command that asked, and it waits for that command for a bounded time:
at most 30 minutes (the window in which an approval response can be
redeemed), never longer than the agent's cap, and for an answer handed
over by `passlane approve` until the redemption deadline of its request,
which is when the waiting command gives up. Unused at that deadline it
ends like a timed session at its expiry: it is erased, subscribers get
`session_expired`, and nothing serves it afterwards. `passlane sessions
list` shows both ends: `on first use, or in 1764s (…)`.

**Answers for a file that was saved again.** A phone-held key's answer
opens one version of the vault file. Every open of such a vault tells
the agent the challenge the file carries now, and the agent ends the
vault's timed answers for any other challenge. A single-use answer for
another challenge is left to its deadline: it may be a save's answer on
its way to the command that waits for it.

**Sessions follow the vault's name.** The agent files what it holds
under the vault's name. `passlane vault rename` and `passlane vault
remove` therefore end the sessions, and erase the pending response
keys, held under the name the vault had, and say how many
(`Revoked 1 agent session(s) of vault 'work'.`); when the agent is
running and the revocation fails they say so, as `lock` does. After a
rename the vault is locked as far as the agent goes: `passlane unlock
--session` under the new name starts a new session.
A `timed` unlock session is what lets **one approval serve many CLI
uses** — every command that opens the vault asks the agent first, so no
password prompt and no keychain write happens until the session ends.

**Duration cap.** No session may outlive the agent's cap
(`--max-session-secs`, default 3600 = the approval protocol's default).
The one-hour tier is a deliberate decision (passlane#94): the first
15-minute tier was shorter than a desk work session, and timed sessions
are the normal mode for unattended work. The trade-off: for the
window's duration, a held answer opens the vault without re-asking — the
cap is exactly the width of that door. The cap is a hard ceiling of **8 hours** even when configured higher:
long-lived unlock factors widen the window on a compromised host. The
agent refuses over-cap requests with a `too_long` error rather than
silently clamping them.

**Response keys of pending requests.** Besides sessions, the agent
keeps the one-time **response key** of each approval request that a
command made without a terminal (`passlane-approval` SPEC §2; see [the
phone-held key](phone-held-key.md#the-response-key)): the response to
such a request comes back through `passlane approve`, which reads the
key from the agent and opens the response with it. Redeeming is one
step in the agent: it takes the answer as a session and erases the key
together, and only while it still holds the key — after a lock or a
revocation there is no key, and no session is created. A key is not a session — it grants
nothing, `passlane sessions list` does not show it, and it opens no
vault by itself. It is held in memory only and erased at redemption, at
the request's redemption deadline (twice the request's lifetime, so at
most 30 minutes), by `lock` and `sessions revoke` (for one vault or for
all), and when the agent stops. The agent holds at most 64 at a time
and refuses one that asks to be kept longer than an hour.

**Zeroization and memory locking.** Every secret the agent holds — a
vault's master password, a secret-backed key's challenge-response
secret, a phone-held key's answer, and a pending request's response
key — sits in pages of its own that
the agent locks with `mlock` (via the `memsec` crate), so they are kept
out of swap; on Linux they are also left out of core dumps. Locking is
best-effort: when the OS refuses it (a low `RLIMIT_MEMLOCK`, such as
Docker's 64 KiB default, or a limit of zero), the agent logs one
warning and holds the secret in an ordinary `zeroize` buffer, as it did
before locking existed. A refused lock never refuses a grant, and
reading a held secret cannot fail. Either way, key material is wiped on
expiry, revocation, lock and shutdown. The agent writes **nothing to
disk** — the only file it ever creates is its socket (mode 0600). This
is test-asserted: the test suite creates sessions with canary secrets,
kills the agent, and scans every file it could have touched.

**Cooperative revocation.** Clients that subscribe receive pushed
events (`session_revoked`, `session_expired`, `sessions_locked`) so a
connected CLI knows to forget session-backed state instead of failing
obscurely later: cooperative, same-trust-domain enforcement. The
protocol crate defines a message of the same purpose for the phone,
`Body::SessionRevoke`; nothing sends or handles it yet.

## The socket

Discovery, in order:

1. `$PASSLANE_AGENT_SOCK` (both daemon and clients honor it)
2. `$XDG_RUNTIME_DIR/passlane-agent.sock` (Linux; per-user, 0700)
3. `$TMPDIR/passlane-agent.sock` (macOS; `TMPDIR` is per-user)

There is deliberately **no `/tmp` fallback**: a shared directory with a
guessed name is a slot for pre-created sockets. Discovery skips any
candidate runtime directory that is writable by group or others (a
stray `TMPDIR=/tmp` is rejected, not honored), and on Linux without
`XDG_RUNTIME_DIR` you set `PASSLANE_AGENT_SOCK` explicitly.

**Agent platforms should always set `PASSLANE_AGENT_SOCK`.** They
routinely override `TMPDIR` (so the default lookup misses) and run
commands without a terminal. With the variable set, a live session is
found whatever `TMPDIR` is, and a socket that cannot be used is an
error rather than a silent fall-through to a prompt nobody can answer.

**Socket trust.** Before a client sends anything, it validates the
socket path — and after connecting, re-validates it: it must be an
actual socket, carry no group/other permission bits, and be owned by
the connecting user (verified without libc by probing with a file the
client itself creates next to the socket). Nothing is transmitted
during `connect`, so the create/replace race on a shared-directory
path is closed by the second check before any secret can be sent;
metadata errors fail closed. A socket pre-created by another user in a
shared directory — e.g. an explicit `PASSLANE_AGENT_SOCK` pointing
into `/tmp` — is refused as *untrusted* instead of receiving your
master password. The daemon also refuses to delete a non-socket file
that happens to sit on the path (a `--socket` typo should not destroy
data).

On Windows there is no Unix domain socket support: the agent crate
compiles (so the CLI builds unchanged) but reports the agent as absent,
and the CLI falls back to its keychain/prompt flow.

The wire protocol is 4-byte big-endian length + JSON frames of
requests/responses (`ping`, `create_session`, `get_unlock_factors`,
`check_reveal`, `list_sessions`, `revoke_session`, `revoke_vault`,
`revoke_all`, `lock`, `subscribe`, `drop_other_challenge_responses`, and `hold_response_key`,
`get_response_key`, `drop_response_key`, `redeem_response_key` for the
response keys of pending requests); see `crates/passlane-agent/src/protocol.rs`.
A client checks the agent's protocol dialect (`ping`) before trusting it
with a session. The dialect is 5 since `once` sessions got a deadline and
`drop_other_challenge_responses` was added (4 added the response keys): an
agent left running from an older passlane is refused with a message
that says to restart it. Secrets travel only over the local socket in
`SecretString` wrappers that zeroize on drop and redact in `Debug`
output.

## CLI integration

### How a command opens the vault

Every command that opens the vault walks the same unlock chain and takes
the **first source that opens it**:

1. **The session agent.** It is the only source guaranteed prompt-free, so
   it is asked first. With a live session the vault opens with no keychain
   dialog from any context — a terminal, a pipe, or a daemon with no
   terminal at all — and with no hardware-key prompt either when the
   session holds the vault's key factor (see below).
2. **The OS keychain.**
3. **The master-password prompt** — only when there is a terminal on
   stdin to ask at.

A source that fails does not end the chain: a session whose factors no
longer open the vault (it was re-keyed elsewhere) is reported and the
keychain is tried, a stale keychain password gives way to the prompt. The
hardware-key commands open the vault through the same chain, with the key
they chose (the recovery secret, or none while the first key is enrolled).
When several live sessions cover one vault, the agent serves the one that
holds the key factor, if any.

**A hardware key is looked for first.** At a terminal, a vault with a
hardware key needs the key connected whenever the session does not hold
its factor. The chain looks for the key as soon as that is known — after
the session agent is asked, before the keychain is read and before the
master password is asked for — so a key that is not connected ends the
command with nothing typed, with the message that names the vault and its
key. Looking for the key waits for nothing; the touch comes when the vault
is opened. A session that holds the factor opens the vault with no key
connected, and a command that chose its own key (`hwkey remove --secret`)
does not look for the device. `passwd` and the completion-cache build of
`completions`, which open the vault themselves, look for the key before
they ask for the password too.

**What a session holds.** `passlane unlock --session` hands the agent
everything a command needs to open the vault without a prompt: the master
password, and — when the vault has a hardware-key factor a session *can*
hold — that factor too. A session can hold a **secret-backed** key (a
recovery secret, a virtual key): the factor answers every challenge,
including the fresh one a save issues, so such a vault stays writable
through the session. A **physical** key's secret never leaves the device,
so it cannot be handed over: for such a vault the session covers the
master password only and the key is still touched for every command, as
without a session. `passlane sessions list` shows which is which —
`unlock` versus `unlock + hwkey` — and `unlock --session` says so when it
creates the session.

**Without a terminal, nothing waits.** A command whose stdin is not a
terminal (an agent daemon, a scheduled job, `passlane … < /dev/null`) can
expect no answer to any prompt, so the chain never blocks on one:

- a hardware-key vault whose key factor the session does not hold fails
  at once, before the keychain is even asked, with a message that names
  the key and the session;
- the keychain is given a few seconds (the dialog macOS shows for a
  password stored by another build of passlane never closes by itself);
  a keychain that has not answered is reported as such;
- the master password is never prompted for; the error says how to open a
  session instead;
- `hwkey add` and `hwkey remove` are refused outright, whatever a session
  holds. Adding needs the new key touched to save. Removing a second
  factor is confirmed at a terminal (`Remove the hardware key from vault
  'work'? (y/N)`) and done with the factor itself, never with what a
  session holds for it: a hardware key is touched, the backed-up secret
  is typed (`--secret`), and a phone-held key's removal is approved on
  the phone (docs/features/phone-held-key.md, "Removing the key").
  Without a terminal: `Removing the hardware key from vault 'work' is
  confirmed at a terminal, and the key is touched for it. Nothing was
  changed: …`. A session's master password still opens the vault for the
  removal, so only the confirmation and the factor are asked for;
- a request to the agent is given a few seconds too: a daemon that accepts
  connections and never answers them is reported as wedged instead of
  holding every command for good. (Subscribed event streams are not
  bounded — waiting for an event is their job.)

The completion cache follows the same rule. A command that opens the vault
brings a missing or stale cache up to date *from that vault*, with no
keychain read. Only the commands that open no vault refresh a stale cache
through the keychain, and only at a terminal while no live session serves
the vault.

**A configured agent is not optional.** When `PASSLANE_AGENT_SOCK` names
a socket, a command that cannot use it stops with an error saying what
is wrong and what to do — nothing is listening there, the socket is
untrusted, the agent speaks another protocol dialect (an agent left
running from an older binary; restart it), or it does not answer. Quietly moving on to the
keychain or a prompt is how an agent context used to end up waiting
forever (passlane#65). Without `PASSLANE_AGENT_SOCK` an absent agent is
just absent, and the chain continues with the keychain.

- **`passlane unlock --session [SECS]`** opens the vault and hands the
  factors to the agent *instead of* the keychain. Needs the agent — and
  starts one itself when none is running and that is allowed (see
  [Auto-start](#auto-start)); fails early with a hint when it is not
  running and could not be started, or cannot be used.
- **`passlane lock`** removes the keychain password *and* revokes the
  vault's agent sessions (`--all` drops every session). Locking must not
  leave a vault effectively unlocked through a live session. `lock
  --all` asks the agent whatever the registry holds: with no vault
  registered, or several and none active, it still ends every session
  (`No vaults configured`, then `Revoked 1 agent session(s) of
  unregistered vaults` when there were any).
- **The ask flow** (`agent = ask`) offers *Approve once* / *Approve for
  this session* / *Deny*. "For this session" records a `reveal` session
  (one hour by default) in the agent: agent-facing reveals of that
  entry field — `show --out`, `list --json`, non-interactive runs — then
  pass without re-prompting until it expires, matched by the entry's
  UUID. Every such reveal is audited in `approvals.log` (`session`
  events); the grant is audited as a `session_granted` event. If the
  agent is not running, the choice downgrades to a single-use approval
  with a warning — never silently.
- **Session-backed long-running actions stop when the session ends.**
  The continuous TOTP view (`show -o`) subscribes to the agent's push
  events when the vault was unlocked through a session (or the reveal
  gate itself used one), revalidates the session's expiry after
  subscribing, and stops generating and copying codes the moment the
  session is revoked, expires, the agent locks — or the agent itself
  dies (the stream loss is treated as the end of session-backed
  access).
- **`passlane sessions list | revoke <id|all> | lock`** manage the
  agent's sessions. `revoke` accepts the short id prefix shown by
  `list`; `--vault work sessions revoke all` scopes the revocation.

## The deposit-offer

The scenario auto-start exists for (passlane#77): with no agent running,
`passlane show` on a phone-held-key vault needs the full approval dance
*every* time — the pasted answer dies with the command that used it.
The answer can instead outlive that one process.

After an interactive approval is pasted and verified for a **vault
open** (an `Unlock` approval — a save's answer belongs to the save that
asked for it, an enrollment's completes the enrollment, and neither is
offered), the CLI asks once:

```
Skip the phone for vault 'work' for 60 minutes, or until the next save? (y/N)
```

- **The default is No**: extending an approval's reach past the command
  that asked for it is an affirmative act, and declining leaves exactly
  today's behavior.
- The offer is made **only when holding could work**: an agent is
  running, or one would be auto-started on acceptance (see
  [Auto-start](#auto-start)). It never appears in non-terminal contexts
  (the non-interactive arm never reaches it) and never for answers that
  came from the agent itself.
- An accepted offer holds the answer for 3600 s (the approval protocol's
  default cap, like an "Approve for this session" reveal) as a timed
  `challenge_response` session, keyed by the vault's current seed —
  every command until expiry opens without asking the phone again; the
  first save after it still asks, because the seed rotates.
- The agent's cap rules are obeyed, never bent: an agent started with a
  lower `--max-session-secs` refuses the deposit, and the command says
  so as a warning — the vault is already open, the offer was never a
  requirement. `passlane lock` and `passlane sessions revoke` drop the
  held answer like any other session.

**The approver can choose the hold themselves (passlane#94).** Unlock
requests now offer the timed scope — the approval screen's "once /
timed" choice — so the approver can grant a reusable window where the
CLI's question would only be noise (a relayed approval, say). A
response granted with the timed scope is held as a `challenge_response`
session for exactly the window the approver granted, no question asked,
the moment it is pasted (or deposited by `approve --response`). See
[phone-held-key.md](phone-held-key.md) for the whole desk ceremony.

## Auto-start

An idle agent holds no secrets — memory-only, empty until a human
approves — so a command that needs one can start it itself
(passlane#77). `session_agent::connect_or_start` runs wherever the CLI
is otherwise about to fail with "the session agent is not running",
or, on one path, about to drop an approval the approver asked to hold:

- **`unlock --session`** — the headline case;
- **`approve --response`** when the answer is destined for the agent
  (the no-terminal deposit flow);
- an **accepted deposit-offer** (above) — the started agent is what the
  answer is held in;
- the **interactive hold of a timed-scoped approval** (passlane#96) —
  the fourth deposit path. The approver granted the window on the
  approval screen, so the pasted answer is held for what remains of it,
  no question asked. What remains is measured when the deposit starts;
  the session's own clock begins when the agent accepts it, so the end
  can sit past the deadline by however long the deposit took —
  milliseconds from an agent that is already running, and more when
  one has to be started: the spawn, its accept wait, and the session
  request each add theirs — and the "Held until" the run prints is the
  agent's own expiry, never a guess. Nothing fails without an agent —
  the vault is already open — but the hold would be dropped with a
  warning whose "then try again" races the answer's reuse window; the
  started agent is what keeps it instead.

How it starts the daemon:

- the release archives for macOS and Linux hold `passlane` and
  `passlane-agent` (from the release after 4.0.0), so both are found when
  they are unpacked into one directory. The Windows archive holds
  `passlane` alone: the agent does not run there;
- the `passlane-agent` binary is located **next to the running `passlane`
  executable** first — beside the real file once symlinks are resolved
  (a `~/bin/passlane` symlink into a `target/release` checkout finds the
  `passlane-agent` beside the real binary), then beside the path it was
  started through — then on `PATH`. `$PASSLANE_AGENT_BIN` overrides the
  lookup and is authoritative: when it names no executable, nothing is
  started;
- it is spawned **detached** — its own process group, so it survives the
  closing terminal — with stdio appended to `~/.passlane/agent.log` and
  **no other file descriptor inherited**: a daemon that outlives its
  spawner must not hold the spawning command's pipes open;
- it gets `--max-session-secs` **accommodating the triggering request**
  (an `unlock --session 3600` that spawns an agent must not be refused
  by it; the value is floored at the default cap and bounded by the hard
  cap of 28800 s);
- the CLI then waits — bounded at about two seconds — for the socket to
  **accept** a connection, because a socket file's existence is not
  readiness. Two racing commands each spawn an agent and both connect to
  the one that wins the bind; the loser exits on its own (the server
  replaces only stale sockets and refuses a live one).

The boundaries that make auto-start safe:

- **Only discovered default socket paths.** A socket named by
  `PASSLANE_AGENT_SOCK` that nothing serves stays the error it has
  always been — never a silent fallback (passlane#65). Auto-start never
  happens behind an explicitly configured socket.
- **An empty daemon only.** Starting an agent creates no session and
  approves nothing; it holds key material only after a human hands it
  over. Non-terminal contexts (agents, cron) auto-start too: spawning
  blocks on nothing, and the "nothing may block on stdin" rule is
  untouched.
- **Opt-out**: `PASSLANE_AGENT_AUTOSTART=0` restores today's behavior —
  for setups where launchd/systemd own the daemon and a second,
  privately-started one is unwanted. A live socket short-circuits
  everything regardless.
- **A missing binary degrades** to an error — no surprise downloads —
  that says `passlane-agent` was not found, lists where it was looked
  for, and names `PASSLANE_AGENT_BIN`. Each refusal names its own cause
  (auto-start turned off, no private runtime directory, no binary)
  instead of a shared "start it with 'passlane-agent'".

launchd/systemd setups are unaffected: a running unit's socket answers
before any spawn is considered, and a pinned-socket unit exports
`PASSLANE_AGENT_SOCK`, which disables auto-start on that path entirely.
The launchd plist below remains the recommended path for pinned sockets
and a central `--max-session-secs` policy.

## Autostart (optional)

### macOS — launchd

`~/Library/LaunchAgents/net.passlane.agent.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>net.passlane.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/passlane-agent</string>
    <string>--socket</string><string>/Users/YOU/.passlane/agent.sock</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
```

launchd does not export per-user `TMPDIR` to agents, so the unit pins an
explicit socket and exports it to the session:

```sh
launchctl setenv PASSLANE_AGENT_SOCK "$HOME/.passlane/agent.sock"
launchctl load ~/Library/LaunchAgents/net.passlane.agent.plist
```

(Put the `setenv` in your shell profile too, for terminal use.)

### Linux — systemd user unit

`~/.config/systemd/user/passlane-agent.service`:

```ini
[Unit]
Description=Passlane session agent (in-memory vault unlock sessions)

[Service]
ExecStart=%h/.cargo/bin/passlane-agent
# systemd exports XDG_RUNTIME_DIR, so the default socket path already
# resolves to /run/user/<uid>/passlane-agent.sock for every CLI.
Restart=on-failure

[Install]
WantedBy=default.target
```

```sh
systemctl --user enable --now passlane-agent.service
```

## Security notes

- **Local, same-user trust domain.** The 0600 socket restricts access
  to the user's own processes. Anything running as the same user can
  already read an open vault or the keychain entry; the agent does not
  (and cannot, in-process) defend against a fully compromised host.
  What it *does* provide: bounded, revocable,
  never-on-disk key material instead of an unbounded keychain copy.
- **IPC buffers** holding serialized secrets are zeroized on both sides
  after use; `Debug` output redacts them; log lines never contain them.
- **A held hardware-key factor is the key's secret, never a key's
  response.** A session carries a challenge-response factor only as the
  secret of a secret-backed key, held and wiped like the master password
  beside it (the test suite plants a canary secret and scans for it). A
  physical key contributes nothing to a session: its secret stays in the
  device, and so does every response it computes.
- **A locked vault is locked everywhere**: `passlane lock` clears the
  keychain *and* the agent's sessions for that vault.
- Sessions die with the agent: there is no persistence file, by design.
  If you need a session across reboots, that is what the keychain (or a
  phone approval) is for.

## Relationship to the phone-key work

The phone-held key has landed (passlane#53, `passlane hwkey add
--phone`); see [phone-held-key.md](phone-held-key.md). The distinction
this section's earlier draft asked about is now real: the material an
`unlock` session holds is a *secret* (a recovery secret, a virtual key)
that answers every challenge, while a phone's approval is a *response to
one challenge* — valid only until the vault is saved. That answer arrives
through `passlane approve --response` and is held as a
`challenge_response` session keyed by the exact challenge it answers —
the vault's KDF seed, which rotates on every save, so a stale answer
can never open a re-saved vault. `passlane unlock --session` holds the
opening answer beside the master password, so one approval serves until
expiry; `passlane lock` drops it with everything else. Single-use
answers are consumed by the one command that uses them. A response to a
request whose response key the agent no longer holds — the agent was
stopped, restarted or locked in between — cannot be opened and is
refused before anything is recorded; the command that asked is run
again for a fresh request. The
[deposit-offer](#the-deposit-offer) is the interactive counterpart: a
pasted answer can be held for the commands that follow.
The phone cannot end a session: `passlane sessions revoke` and `passlane
lock` on the computer do. A physical key's one touch still cannot
serve a whole session — its secret never leaves the device — which is
why `unlock --session` says so plainly for those.
