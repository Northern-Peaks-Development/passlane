#!/bin/sh
# The Linux keychain check (passlane#156): drives the real CLI through
# `passlane vault add`, `unlock`, `lock` and a command that opens the
# vault, and fails when what the CLI says is not what happened.
#
#   check.sh absent    a system with no Secret Service: nothing may be
#                      reported as stored, and no vault as unlocked
#   check.sh present   a D-Bus session with GNOME Keyring, started and
#                      unlocked here: `unlock` keeps the master password
#                      and the next command does not ask for it
#
# It is written for the containers of tests/linux-keychain/Dockerfile
# (run.sh builds and runs them). It needs `passlane` and `expect` on the
# PATH, and for `present` also dbus-run-session and gnome-keyring-daemon.
# Everything it creates is in a scratch HOME: a scratch vault, a scratch
# passlane configuration and, for `present`, a keyring of its own in a
# D-Bus session of its own.
set -eu

mode=${1:-}
case "$mode" in
absent | present) ;;
*)
    echo "usage: $0 absent|present" >&2
    exit 2
    ;;
esac

if [ "$mode" = present ] && [ -z "${PASSLANE_CHECK_SESSION:-}" ]; then
    # A session bus of our own, gone when the check ends.
    exec env PASSLANE_CHECK_SESSION=1 dbus-run-session -- "$0" present
fi

HOME=$(mktemp -d)
export HOME
unset XDG_DATA_HOME XDG_CONFIG_HOME XDG_CACHE_HOME PASSLANE_VAULT PASSLANE_AGENT_SOCK
out=$HOME/output
VAULT=scratch
PASSWORD=correct-horse-battery
export VAULT PASSWORD

if [ "$mode" = absent ]; then
    if [ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ] || [ -e "/run/user/$(id -u)/bus" ]; then
        echo "This system has a D-Bus session, so it may have a Secret Service:" >&2
        echo "run the 'absent' check in its container (tests/linux-keychain/run.sh)." >&2
        exit 2
    fi
else
    # GNOME Keyring, unlocked with a password on standard input: this
    # creates the login keyring, which becomes the default collection.
    printf %s "keyring-password" | gnome-keyring-daemon --unlock --components=secrets >/dev/null
fi

step() {
    printf '\n== %s\n' "$1"
}

fail() {
    printf '\nFAILED: %s\n' "$1" >&2
    if [ -f "$out" ]; then
        echo "--- output of the last command" >&2
        cat "$out" >&2
    fi
    exit 1
}

# Run an expect script; its transcript, without escape codes, is in $out.
# The script's exit status is the status of the command it spawned.
with_terminal() {
    status=0
    expect -c "$1" >"$out.raw" 2>&1 || status=$?
    sed -e 's/\x1b\[[0-9;?]*[a-zA-Z]//g' -e 's/\r//g' "$out.raw" >"$out"
    cat "$out"
    return "$status"
}

# Run a command with no terminal: nothing can be asked.
without_terminal() {
    status=0
    "$@" </dev/null >"$out" 2>&1 || status=$?
    cat "$out"
    return "$status"
}

says() {
    grep -q -e "$1" "$out" || fail "expected: $1"
}

does_not_say() {
    if grep -q -e "$1" "$out"; then
        fail "must not say: $1"
    fi
}

end_of_expect='
expect eof
lassign [wait] pid spawn_id os_error status
exit $status
'

add_vault="
set timeout 180
spawn passlane vault add $VAULT
expect \"existing one?\"           ; send \"\\r\"
expect \"Location:\"               ; send \"$HOME/$VAULT.kdbx\\r\"
expect \"Master password:\"        ; send \"$PASSWORD\\r\"
expect \"Repeat master password:\" ; send \"$PASSWORD\\r\"
expect \"Keyfile (optional):\"     ; send \"\\r\"
expect \"Second factor:\"          ; send \"None\\r\"
expect \"active vault?\"           ; send \"y\\r\"
expect {
    \"keychain?\" { send \"y\\r\"; exp_continue }
    \"added.\"    {}
    timeout     { exit 98 }
}
$end_of_expect"

unlock="
set timeout 120
spawn passlane unlock
expect {
    \"Master password of vault\" { send \"$PASSWORD\\r\" }
    timeout { exit 98 }
}
$end_of_expect"

# A command that opens the vault, at a terminal: it answers the password
# prompt if there is one, and says so.
list_at_terminal="
set timeout 120
spawn passlane list
expect {
    \"Master password of vault\" { puts \"\\n(the password was asked for)\"; send \"$PASSWORD\\r\"; exp_continue }
    eof {}
    timeout { exit 98 }
}
lassign [wait] pid spawn_id os_error status
exit \$status
"

# Pairing makes this computer's approval identity before it shows
# anything; that is all this needs, so it is interrupted then.
make_identity="
set timeout 60
spawn passlane approvals pair --no-qr
set waited 0
while {![file exists $HOME/.passlane/approval_identity.json] && \$waited < 200} {
    after 100
    incr waited
}
after 500
send \"\\003\"
expect eof
"

if [ "$mode" = absent ]; then
    step "vault add: the keychain question is not asked, nothing is reported as stored"
    with_terminal "$add_vault" || fail "vault add failed"
    says "Vault '$VAULT' added."
    says "Keychain *no keychain on this system: the password is not stored"
    does_not_say "Store the master password in the keychain?"
    does_not_say "master password stored"

    step "unlock: says once that nothing is stored, does not report the vault as unlocked"
    if with_terminal "$unlock"; then
        fail "unlock must fail when the password is not stored"
    fi
    says "no keychain on this system: the password is not stored"
    says "stays locked"
    does_not_say "Vault '$VAULT' unlocked"
    [ "$(grep -c "no keychain on this system" "$out")" = 1 ] || fail "said more than once"

    step "vault list: the vault is locked"
    without_terminal passlane vault list || fail "vault list failed"
    says "$VAULT.*locked"
    does_not_say "unlocked"

    step "the next command asks for the master password"
    with_terminal "$list_at_terminal" || fail "list failed"
    says "(the password was asked for)"
    does_not_say "no keychain"

    step "without a terminal the vault does not open"
    if without_terminal passlane list; then
        fail "a locked vault opened without a terminal"
    fi
    says "is locked"

    step "lock: there was nothing to remove"
    without_terminal passlane lock || fail "lock failed"
    says "Vault '$VAULT' was already locked"

    step "the approval identity's private keys stay in approval_identity.json"
    with_terminal "$make_identity" || true
    cp "$HOME/.passlane/approval_identity.json" "$out" || fail "no approval identity was made"
    does_not_say '"store"'
    says "secret"
else
    step "vault add: the master password goes into the keychain"
    with_terminal "$add_vault" || fail "vault add failed"
    says "Store the master password in the keychain?"
    says "Keychain *master password stored"

    step "the next command opens the vault without asking"
    without_terminal passlane list || fail "the stored password did not open the vault"
    without_terminal passlane vault list || fail "vault list failed"
    says "$VAULT.*unlocked"

    step "lock removes the password"
    without_terminal passlane lock || fail "lock failed"
    says "Vault '$VAULT' locked"
    if without_terminal passlane list; then
        fail "a locked vault opened without a terminal"
    fi
    says "is locked"
    without_terminal passlane vault list || fail "vault list failed"
    does_not_say "unlocked"

    step "unlock keeps the master password"
    with_terminal "$unlock" || fail "unlock failed"
    says "Vault '$VAULT' unlocked"
    does_not_say "no keychain"

    step "the next command does not ask for it, with or without a terminal"
    with_terminal "$list_at_terminal" || fail "list failed"
    does_not_say "(the password was asked for)"
    without_terminal passlane list || fail "the stored password did not open the vault"
    without_terminal passlane vault list || fail "vault list failed"
    says "$VAULT.*unlocked"

    step "the approval identity's private keys go into the keychain"
    with_terminal "$make_identity" || true
    cp "$HOME/.passlane/approval_identity.json" "$out" || fail "no approval identity was made"
    says '"store":"keychain"'
    does_not_say "secret"

    if command -v passlane-unit-tests >/dev/null; then
        step "the unit tests that write to a real store"
        without_terminal passlane-unit-tests --ignored the_real_ || fail "the real-store tests failed"
        says "test result: ok. 2 passed"
    fi
fi

rm -f "$out" "$out.raw"
printf '\nOK: %s\n' "$mode"
