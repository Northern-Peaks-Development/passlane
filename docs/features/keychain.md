# The keychain: where `unlock` keeps the master password

`passlane unlock` opens a vault and stores its master password in the
operating system's keychain, so that later commands open the vault
without asking. `passlane lock` removes it. The approval identity's
private keys ([agent-approvals.md](agent-approvals.md#the-ask-flow)) are
kept in the same store.

| System | Store | When it is there |
|---|---|---|
| macOS | Keychain (the login keychain) | always |
| Windows | Credential Manager | always |
| Linux, FreeBSD, OpenBSD | the Secret Service: GNOME Keyring, KWallet, KeePassXC | in a desktop session; not in a container, on most servers, or in an SSH login without a session bus |

A master password is one item per vault: service `passlane_master_pwd`,
account the vault's name. On Linux the item is in the default
collection (the login keyring), which the desktop unlocks at login.
Passlane's D-Bus client (libdbus) is built into the binary: building it
needs a C compiler and no system package, and the binary starts on a
system that has no libdbus.

## A system without a keychain

The Secret Service is a service of the desktop session. Where there is
none — no session bus, or nothing on it that provides
`org.freedesktop.secrets` — there is nowhere to keep a password, and
passlane says so instead of reporting a vault as unlocked:

```
$ passlane unlock
Master password of vault 'work': ********
Unlocking vault...
Vault 'work' opens with this password, but there is no keychain on this system: the password is not stored. The vault stays locked and the next command asks for the password again. 'passlane --vault work unlock --session' holds it in memory instead (docs/features/session-agent.md).
$ echo $?
1
```

- `unlock` checks the password, says the above once and ends with a
  non-zero exit code.
- `vault add` and `init` do not ask `Store the master password in the
  keychain?`; the closing summary has
  `Keychain       no keychain on this system: the password is not stored`.
- Every other command behaves as with a locked vault: it asks for the
  master password at a terminal, and ends with an error without one.
  `vault list` and `vault info` show the vault as `locked`, and `lock`
  says it `was already locked`. None of them mention the keychain.
- The approval identity's private keys stay in
  `approval_identity.json` (owner-only), as on any system before the
  keychain home.

To work without typing the password each time on such a system, use
the [session agent](session-agent.md): `passlane unlock --session`
holds the unlock factors in memory for a limited time.

Passlane does not fall back to the kernel keyring (`keyutils`) on
Linux. Its items are gone at logout or reboot and are not protected by
a login password; the session agent covers the same need — memory
only, for a limited time — and says so.

A keychain that is there but does not take or give the password is a
different case and is reported as the error it is: a Secret Service
whose default collection is locked and whose unlock prompt was
dismissed, or a macOS login without a default keychain. `unlock` then
ends with `The master password of vault 'work' could not be stored in
the keychain (<reason>). The vault stays locked.`, and a command that
could not read a stored password warns and asks for it. A GNOME
Keyring that has to ask for its password and has no display to ask on
(an SSH login into a machine with the daemon installed) is this case
too.

## Checking it on Linux

`tests/linux-keychain/` holds the check of both Linux cases, run with
the real CLI in two containers (needs Docker; the first run builds the
workspace and takes a few minutes):

```bash
tests/linux-keychain/run.sh            # both
tests/linux-keychain/run.sh absent     # no Secret Service
tests/linux-keychain/run.sh present    # D-Bus session + GNOME Keyring
```

- **`absent`** — Debian with no D-Bus and no keyring daemon. `vault
  add` must not ask the keychain question and must not say `master
  password stored`; `unlock` must fail, say `no keychain on this
  system: the password is not stored` exactly once and never `Vault
  '…' unlocked`; `vault list` must show `locked`; the next command must
  ask for the master password; the approval identity must stay in its
  file.
- **`present`** — the same system with `dbus-run-session` and
  `gnome-keyring-daemon --unlock` (its password on standard input, so
  nothing is asked). `vault add` and `unlock` must store the password;
  the next command must open the vault without asking, with and
  without a terminal; `lock` must remove it; the approval identity's
  private keys must be in the keychain and `approval_identity.json`
  public only. It also runs the two unit tests that write to a real
  store (`the_real_…`, ignored in a plain `cargo test`).

`check.sh` is the scenario and `Dockerfile` the two systems; `check.sh`
works in a scratch `HOME` with a keyring and a session bus of its own.
CI runs `run.sh` on every push (the `linux-keychain` job).

## Windows

Credential Manager cannot run in a container on a Mac or Linux host,
so Windows is covered by CI: the `windows` job builds the workspace on
`windows-latest`, runs the whole test suite, and runs the two
real-store tests against the runner's Credential Manager.

```bash
cargo test --bin passlane the_real_ -- --ignored
```

That command works on any system with a keychain. It writes items
under names of its own (`passlane-test-<uuid>`,
`passlane_test_identity_<pid>`) and removes them at the end.

### One call at a time

Credential Manager answers wrongly when calls from several threads of
one process overlap (passlane#166). Measured on `windows-latest`, each
thread using an item of its own:

| Calls | Rounds of write, read, delete, read that went wrong |
| --- | --- |
| one thread, nothing else in the store | 0 of 6404 |
| one thread, other processes in the store | 0 of 22371 |
| one thread, other threads in the store | 27 of 6000 |
| the same, every call made in turn | 0 of 2991 |

A round that went wrong read the item after its delete had succeeded,
or did not find it after its write had succeeded; some of those items
appeared a moment later. The two real-store tests failed that way when
they ran in parallel (2 runs in 200, and two CI runs) and not in turn
or alone (0 in 600).

So every call passlane makes to the store goes through
`keychain::store_call`, which on Windows lets one call in at a time
(1500 parallel runs of the two tests passed with it). On macOS and
Linux the calls are not serialized: a Keychain read may be waiting on a
permission dialog, and must not hold up the calls after it. A call
waits for the one before it for at most 10 seconds and then fails with
`an earlier call to the keychain has not returned after 10 seconds`,
without reaching the store: a read without a terminal is given up on
after five seconds and left behind on its thread, and the calls after
it must not wait for as long as Credential Manager takes. The two
real-store tests run in parallel in CI, as they did when they failed.
There is no test that keeps several threads in the store for longer:
such a test waits on Credential Manager itself (see the end of this
section) and holds up the tests beside it.

`passlane lock` followed at once by another command is two processes,
and was measured as such: an item deleted by one new process was never
there for the next one (0 of 1291, with a third process using the
store without a pause, and 0 of 300 on a quiet store).
The `windows` job checks it with the real CLI on every push
(`tests/windows-keychain/check.sh`): 40 times over, a password is put
into Credential Manager, `passlane lock` removes it, and the
`passlane vault list` that follows at once must show the vault as
locked.

One thing the measurement found and passlane does not change: a write
to Credential Manager waits for as long as another process keeps
writing to it at short intervals. A process that wrote, read and
deleted items with a pause of 5 ms or less kept another process's
first write waiting for all of its 12 seconds; with pauses of 50 ms no
call took longer than 0.2 seconds. `passlane unlock` would wait the
same way beside a program that writes credentials without a pause. A
test or script that keeps several processes writing in a loop each
until the other is done can therefore wait forever.

Credential Manager holds at most 2560 bytes per item, which is 1280
UTF-16 code units: a longer master password is not stored, and
`unlock` says so.
