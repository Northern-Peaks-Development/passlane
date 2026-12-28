#!/usr/bin/env bash
# `passlane lock`, and at once the next command, on Windows (passlane#166):
# the password that `lock` removed from Credential Manager must not be
# there for the command that follows. Run by the `windows` CI job, in Git
# Bash, against the runner's own Credential Manager:
#
#   tests/windows-keychain/check.sh target/debug/passlane.exe
#
# It writes a vault registry of its own, so it refuses to run where there
# is one already: it is for a throwaway account. (The directory itself
# may be there: the test suite that runs before it creates it.)
set -u

passlane=${1:?the passlane binary}
rounds=${2:-40}
vault="lock-check-$$"
# What `keyring` names the item: <account>.<service>.
item="$vault.passlane_master_pwd"

fail() {
    echo "FAILED: $*" >&2
    echo "--- last output" >&2
    cat "$out" >&2
    exit 1
}

if [ -e "$HOME/.passlane/vaults.json" ] || [ -e "$HOME/.passlane/.active_vault" ]; then
    echo "$HOME/.passlane has a vault registry: this check is for an account without one" >&2
    exit 2
fi

out=$(mktemp)
# However the check ends, it leaves nothing behind: not the item in
# Credential Manager (there after a failure between storing and lock),
# not the registry.
clean_up() {
    cmd //c "cmdkey /delete:$item" > /dev/null 2>&1
    rm -f "$HOME/.passlane/vaults.json" "$HOME/.passlane/.active_vault" "$out"
}
trap clean_up EXIT
trap 'exit 130' INT TERM
mkdir -p "$HOME/.passlane"
# The vault's file is never opened: the lock state is the keychain's.
printf '{"version":1,"vaults":[{"name":"%s","path":"C:\\\\lock-check\\\\none.kdbx"}]}' "$vault" > "$HOME/.passlane/vaults.json"
printf '%s' "$vault" > "$HOME/.passlane/.active_vault"

# Through cmd: cmdkey's arguments start with a slash, which Git Bash
# would rewrite as paths if it were given them one by one.
store_password() {
    cmd //c "cmdkey /generic:$item /user:$vault /pass:a-stored-master-password" > "$out" 2>&1
}

run() {
    "$passlane" "$@" < /dev/null > "$out" 2>&1
}

i=0
while [ "$i" -lt "$rounds" ]; do
    i=$((i + 1))
    store_password || fail "round $i: cmdkey could not store the password"

    run vault list || fail "round $i: vault list failed"
    grep -q "$vault.*unlocked" "$out" || fail "round $i: a stored password is not reported as unlocked"

    run lock || fail "round $i: lock failed"
    grep -q "Vault '$vault' locked" "$out" || fail "round $i: lock did not say that it locked the vault"

    # The next command, at once.
    run vault list || fail "round $i: vault list failed after lock"
    if grep -q "unlocked\|unknown" "$out"; then
        fail "round $i: the password was still there for the command after lock"
    fi
    grep -q "$vault.*locked" "$out" || fail "round $i: the vault is not listed as locked"

    run lock || fail "round $i: the second lock failed"
    grep -q "Vault '$vault' was already locked" "$out" || fail "round $i: the second lock found something to remove"
done

echo "lock, then the next command: the password was gone in all $rounds rounds"
