#!/usr/bin/env bash
# Tests of contributor-agreement-check.sh: run it, no arguments.
set -uo pipefail

check="$(cd "$(dirname "$0")" && pwd)/contributor-agreement-check.sh"
failures=0
cases=0
# The event of the cases that do not say otherwise: the label was just added.
action=labeled
label=agreement-signed
commits=1
sender=maintainer

# expect <status> <name> <head repo> <association> <labels json> <file count> <paths...>
expect() {
  local want="$1" name="$2" head="$3" association="$4" labels="$5" count="$6"
  shift 6
  local out got
  out=$(printf '%s\n' "$@" | HEAD_REPO="$head" BASE_REPO="npd/passlane" \
    AUTHOR_ASSOCIATION="$association" LABELS_JSON="$labels" FILE_COUNT="$count" \
    EVENT_ACTION="$action" EVENT_LABEL="$label" EVENT_SENDER="$sender" PR_AUTHOR=someone COMMIT_COUNT="$commits" \
    bash "$check" 2>&1)
  got=$?
  cases=$((cases + 1))
  if [ "$got" -ne "$want" ]; then
    failures=$((failures + 1))
    echo "FAIL: $name: exit $got, expected $want"
    echo "$out" | sed 's/^/    /'
  else
    echo "ok: $name"
  fi
}

core="crates/passlane-core/src/vault/keepass_vault.rs"
approval="crates/passlane-approval/src/lib.rs"
ffi="crates/passlane-ffi/Cargo.toml"

# Outside, core crates touched, not signed: flagged.
expect 1 "fork, first-time contributor, core" "someone/passlane" FIRST_TIME_CONTRIBUTOR '[]' 1 "$core"
expect 1 "fork, contributor, approval" "someone/passlane" CONTRIBUTOR '[]' 1 "$approval"
expect 1 "fork, no association, ffi" "someone/passlane" NONE '[]' 1 "$ffi"
expect 1 "fork, core among other files" "someone/passlane" CONTRIBUTOR '[]' 3 "README.md" "$core" "src/main.rs"
expect 1 "fork, other labels only" "someone/passlane" CONTRIBUTOR '["bug","agreement-signed-not"]' 1 "$core"
expect 1 "fork, outside collaborator" "someone/passlane" COLLABORATOR '[]' 1 "$core"
expect 1 "fork was deleted" "" CONTRIBUTOR '[]' 1 "$core"
expect 1 "file moved out of core (old path listed)" "someone/passlane" CONTRIBUTOR '[]' 1 "src/moved.rs" "$core"

# Outside, core crates touched, signed: passes.
expect 0 "fork, core, signed" "someone/passlane" CONTRIBUTOR '["agreement-signed"]' 1 "$core"
expect 0 "fork, core, signed among labels" "someone/passlane" CONTRIBUTOR '["bug","agreement-signed"]' 1 "$core"

# Outside, core crates not touched: passes.
expect 0 "fork, CLI only" "someone/passlane" FIRST_TIME_CONTRIBUTOR '[]' 2 "src/actions/mod.rs" "Cargo.toml"
expect 0 "fork, agent crate" "someone/passlane" CONTRIBUTOR '[]' 1 "crates/passlane-agent/src/locked.rs"
expect 0 "fork, bindgen crates" "someone/passlane" CONTRIBUTOR '[]' 1 "crates/uniffi-bindgen/src/main.rs"
expect 0 "fork, a path that only starts like a core crate" "someone/passlane" CONTRIBUTOR '[]' 2 \
  "crates/passlane-core-extras/src/lib.rs" "docs/crates/passlane-core/notes.md"
expect 0 "fork, no files" "someone/passlane" CONTRIBUTOR '[]' 0

# Inside: passes whatever it touches.
expect 0 "branch in this repository, core" "npd/passlane" CONTRIBUTOR '[]' 1 "$core"
expect 0 "branch in this repository, private member" "npd/passlane" NONE '[]' 1 "$core" "$ffi"
expect 0 "member's fork, core" "member/passlane" MEMBER '[]' 1 "$core"
expect 0 "owner's fork, core" "owner/passlane" OWNER '[]' 1 "$core"

# More files than could be listed: flagged unless signed.
expect 1 "fork, file list cut short" "someone/passlane" CONTRIBUTOR '[]' 3500 "README.md"
expect 0 "fork, file list cut short, signed" "someone/passlane" CONTRIBUTOR '["agreement-signed"]' 3500 "README.md"
expect 0 "branch in this repository, file list cut short" "npd/passlane" CONTRIBUTOR '[]' 3500 "README.md"

# The label counts only in the run that adding it started.
signed='["agreement-signed"]'
action=synchronize label=""
expect 1 "signed, then a push" "someone/passlane" CONTRIBUTOR "$signed" 1 "$core"
expect 0 "signed, then a push, CLI only" "someone/passlane" CONTRIBUTOR "$signed" 1 "src/main.rs"
expect 0 "push to a branch in this repository, core" "npd/passlane" CONTRIBUTOR '[]' 1 "$core"
action=reopened label=""
expect 1 "signed, then reopened" "someone/passlane" CONTRIBUTOR "$signed" 1 "$core"
action=labeled label=bug
expect 1 "signed, then another label" "someone/passlane" CONTRIBUTOR '["agreement-signed","bug"]' 1 "$core"
action=unlabeled label=agreement-signed
expect 1 "the label was removed" "someone/passlane" CONTRIBUTOR '[]' 1 "$core"
action=labeled label=agreement-signed

# Not by the pull request's own author.
sender=someone
expect 1 "signed, labelled by the author" "someone/passlane" CONTRIBUTOR "$signed" 1 "$core"
sender=""
expect 1 "signed, labelled by nobody known" "someone/passlane" CONTRIBUTOR "$signed" 1 "$core"
sender=maintainer

# More commits than GitHub lists: not everybody can be listed.
commits=250
expect 0 "signed, 250 commits" "someone/passlane" CONTRIBUTOR "$signed" 1 "$core"
commits=251
expect 1 "signed, 251 commits" "someone/passlane" CONTRIBUTOR "$signed" 1 "$core"
expect 0 "251 commits, CLI only" "someone/passlane" CONTRIBUTOR '[]' 1 "src/main.rs"
commits=many
expect 2 "commit count is not a number" "someone/passlane" CONTRIBUTOR '[]' 1 "$core"
commits=1

# The authors and co-authors are listed, once each, signed or not.
people=$(mktemp)
trap 'rm -f "$people"' EXIT
printf '%s\n' "Ann <ann@example.com>" "Bob <bob@example.com>" "Ann <ann@example.com>" > "$people"
for head in someone/passlane npd/passlane; do
for labels in '[]' '["agreement-signed"]'; do
  cases=$((cases + 1))
  listed=$(printf '%s\n' "$core" | HEAD_REPO="$head" BASE_REPO="npd/passlane" \
    AUTHOR_ASSOCIATION=CONTRIBUTOR LABELS_JSON="$labels" CONTRIBUTORS_FILE="$people" \
    EVENT_ACTION="$action" EVENT_LABEL="$label" EVENT_SENDER="$sender" PR_AUTHOR=someone \
    bash "$check" 2>&1 | grep '^  - ')
  if [ "$listed" = "  - Ann <ann@example.com>
  - Bob <bob@example.com>" ]; then
    echo "ok: authors and co-authors listed, $head, labels $labels"
  else
    failures=$((failures + 1))
    echo "FAIL: authors and co-authors listed, $head, labels $labels: got '$listed'"
  fi
done
done

# Unusable input.
expect 2 "labels are not JSON" "someone/passlane" CONTRIBUTOR 'nonsense' 1 "$core"
expect 2 "labels are not an array" "someone/passlane" CONTRIBUTOR '"agreement-signed"' 1 "$core"
expect 2 "no association" "someone/passlane" "" '[]' 1 "$core"
expect 2 "file count is not a number" "someone/passlane" CONTRIBUTOR '[]' "many" "$core"

echo
if [ "$failures" -ne 0 ]; then
  echo "$failures of $cases cases failed"
  exit 1
fi
echo "all $cases cases passed"
