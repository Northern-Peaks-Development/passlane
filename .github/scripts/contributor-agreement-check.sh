#!/usr/bin/env bash
# Decides whether a pull request needs a signed contributor agreement
# (CONTRIBUTING.md, passlane#204).
#
# The iOS app links passlane-core, passlane-approval and passlane-ffi and is
# proprietary, not under the GPL, so an outside change to those crates can
# be merged only after its author signed the agreement.
#
# Input:
#   stdin               the paths the pull request changes, one per line (for a
#                       renamed file both the new and the old path)
#   HEAD_REPO           full name of the repository the branch is in
#                       (empty when the fork was deleted)
#   BASE_REPO           full name of this repository
#   AUTHOR_ASSOCIATION  the author's association, as GitHub reports it
#   LABELS_JSON         the pull request's label names, a JSON array
#   FILE_COUNT          optional: the number of changed files GitHub reports
#   EVENT_ACTION        what happened to the pull request (labeled, synchronize, ...)
#   EVENT_LABEL         the label that was added or removed, if any
#   EVENT_SENDER        who did it
#   RUN_ATTEMPT         1, or more when the workflow run was run again
#   PR_AUTHOR           who opened the pull request
#   COMMIT_COUNT        optional: the number of commits GitHub reports
#   CONTRIBUTORS_FILE   the commit authors and co-authors of the pull request,
#                       one per line: login, e-mail address and name, with
#                       tabs between them and "-" for what is not known (only
#                       read when the core crates are touched)
#
# Whoever opens the pull request, outside code must not enter the core crates
# without the agreement: one from inside needs the label too when its commits
# name an author or co-author who is not in organization-identities.txt.
#
# Exit status: 0 no signature needed, or signed; 1 a signature is needed;
# 2 the input is unusable.
#
# This script reads text only. It never runs anything from the pull request.
set -euo pipefail

SIGNED_LABEL="agreement-signed"
IDENTITIES="$(cd "$(dirname "$0")" && pwd)/organization-identities.txt"
PROTECTED_PATHS=(
  "crates/passlane-core/"
  "crates/passlane-approval/"
  "crates/passlane-ffi/"
)
# The pull request files API lists at most this many files.
API_FILE_LIMIT=3000
# The pull request commits API lists at most this many commits.
API_COMMIT_LIMIT=250

BASE_REPO="${BASE_REPO:-}"
AUTHOR_ASSOCIATION="${AUTHOR_ASSOCIATION:-}"
HEAD_REPO="${HEAD_REPO:-}"
LABELS_JSON="${LABELS_JSON:-[]}"
FILE_COUNT="${FILE_COUNT:-}"
CONTRIBUTORS_FILE="${CONTRIBUTORS_FILE:-}"
EVENT_ACTION="${EVENT_ACTION:-}"
EVENT_LABEL="${EVENT_LABEL:-}"
EVENT_SENDER="${EVENT_SENDER:-}"
PR_AUTHOR="${PR_AUTHOR:-}"
RUN_ATTEMPT="${RUN_ATTEMPT:-}"
COMMIT_COUNT="${COMMIT_COUNT:-}"

if [ -z "$BASE_REPO" ] || [ -z "$AUTHOR_ASSOCIATION" ]; then
  echo "BASE_REPO and AUTHOR_ASSOCIATION must be set." >&2
  exit 2
fi
case "$FILE_COUNT" in
  *[!0-9]*)
    echo "FILE_COUNT is not a number: $FILE_COUNT" >&2
    exit 2
    ;;
esac
case "$COMMIT_COUNT" in
  *[!0-9]*)
    echo "COMMIT_COUNT is not a number: $COMMIT_COUNT" >&2
    exit 2
    ;;
esac

if ! signed=$(jq -r --arg label "$SIGNED_LABEL" \
  'if type == "array" then (if index($label) then "yes" else "no" end) else error("not an array") end' \
  <<<"$LABELS_JSON" 2>/dev/null); then
  echo "LABELS_JSON is not a JSON array: cannot tell whether the agreement is signed." >&2
  exit 2
fi

touched=()
listed=0
while IFS= read -r path || [ -n "$path" ]; do
  [ -n "$path" ] || continue
  listed=$((listed + 1))
  for prefix in "${PROTECTED_PATHS[@]}"; do
    case "$path" in
      "$prefix"*) touched+=("$path") ;;
    esac
  done
done

# A branch in this repository can only be pushed by somebody the owner gave
# write access to. A fork of a member of the organization counts as inside
# too. Everything else is outside. (The association alone is not used: GitHub
# does not always report MEMBER for a member whose membership is private.)
outside=yes
if [ -n "$HEAD_REPO" ] && [ "$HEAD_REPO" = "$BASE_REPO" ]; then
  outside=no
fi
case "$AUTHOR_ASSOCIATION" in
  OWNER | MEMBER) outside=no ;;
esac

# More files than the API lists: the ones under the three paths may be among
# those that were not listed.
truncated=no
if [ -n "$FILE_COUNT" ] && { [ "$FILE_COUNT" -gt "$API_FILE_LIMIT" ] || [ "$FILE_COUNT" -gt "$listed" ]; }; then
  truncated=yes
fi

if [ "${#touched[@]}" -eq 0 ] && [ "$truncated" = no ]; then
  echo "The pull request changes none of the core crates: no agreement needed."
  exit 0
fi

if [ ! -r "$CONTRIBUTORS_FILE" ] || [ ! -r "$IDENTITIES" ]; then
  echo "CONTRIBUTORS_FILE or $IDENTITIES cannot be read: cannot tell who wrote the change." >&2
  exit 2
fi

lower() { printf '%s' "$1" | LC_ALL=C tr '[:upper:]' '[:lower:]'; }

# is_member <@login or e-mail address>
is_member() {
  local wanted entry
  wanted=$(lower "$1")
  while IFS= read -r entry || [ -n "$entry" ]; do
    case "$entry" in '' | '#'*) continue ;; esac
    [ "$(lower "$entry")" = "$wanted" ] && return 0
  done < "$IDENTITIES"
  return 1
}

# The names are what the commits say. Nothing here proves them: whoever writes
# a commit can put any author in it. The list catches outside code that is
# honestly attributed, not somebody who lies about who wrote it.
named=0
outside_people=()
while IFS=$'\t' read -r login email name || [ -n "$login" ]; do
  [ -n "$login" ] || continue
  named=$((named + 1))
  # GitHub's own no-reply addresses carry the login.
  if [ "$login" = "-" ] && [[ "$email" =~ ^([0-9]+\+)?(.+)@users\.noreply\.github\.com$ ]]; then
    login="${BASH_REMATCH[2]}"
  fi
  if ! is_member "@$login" && ! is_member "$email"; then
    person="$name <$email>"
    [ "$login" = "-" ] || person="$person @$login"
    outside_people+=("$person")
  fi
done < <(LC_ALL=C tr -d '\000-\010\013-\037\177' < "$CONTRIBUTORS_FILE" | LC_ALL=C sort -u)

if [ "$named" -eq 0 ]; then
  echo "CONTRIBUTORS_FILE names nobody: cannot tell who wrote the change." >&2
  exit 2
fi

too_many_commits=no
if [ -n "$COMMIT_COUNT" ] && [ "$COMMIT_COUNT" -gt "$API_COMMIT_LIMIT" ]; then
  too_many_commits=yes
fi

if [ "$outside" = no ] && [ "${#outside_people[@]}" -eq 0 ] && [ "$too_many_commits" = no ]; then
  echo "The pull request and all its authors come from inside the organization: no agreement needed."
  exit 0
fi

if [ "$outside" = yes ]; then
  echo "This pull request comes from outside the organization."
else
  echo "This pull request comes from inside the organization."
fi
if [ "${#touched[@]}" -gt 0 ]; then
  echo "It changes the core crates:"
  printf '  %s\n' "${touched[@]}"
else
  echo "It changes $FILE_COUNT files, of which only $listed could be listed: the core crates may be"
  echo "among the rest."
fi
if [ "${#outside_people[@]}" -gt 0 ]; then
  echo "These authors and co-authors are from outside, and each must have signed the agreement:"
  printf '  - %s\n' "${outside_people[@]}"
fi
echo

if [ "$too_many_commits" = yes ]; then
  echo "It has $COMMIT_COUNT commits, and GitHub lists only $API_COMMIT_LIMIT: not all of its authors can be"
  echo "listed, so the label does not count. Combine the commits, keeping the Co-authored-by lines."
  exit 1
fi

# The label speaks for the commits the maintainer looked at. It counts only in
# the run its own adding started, whose result belongs to the commit that was
# the head then. Every other event (a push above all) fails until it is added
# again. That needs no write access to take a stale label away.
# A run that is run again repeats its old event, so it does not count either.
if [ "$signed" = yes ] && { [ "$EVENT_ACTION" != labeled ] || [ "$EVENT_LABEL" != "$SIGNED_LABEL" ] || [ "$RUN_ATTEMPT" != 1 ]; }; then
  echo "It has the '$SIGNED_LABEL' label, but the label was added before the latest change to the"
  echo "pull request (a push, an edit, another label), or this is a repeated run. Maintainers: compare the list with the recorded"
  echo "signatures again, then remove the label and add it again."
  exit 1
fi

# The author of an outside pull request cannot confirm the signature. On one
# from inside any member can, its author included: the label is a deliberate
# statement that the outside authors have signed, not a second pair of eyes.
if [ "$signed" = yes ]; then
  if [ "$outside" = yes ]; then
    if [ -z "$EVENT_SENDER" ] || [ "$EVENT_SENDER" = "$PR_AUTHOR" ]; then
      echo "The '$SIGNED_LABEL' label was added by the pull request's own author: a maintainer must add it."
      exit 1
    fi
  elif ! is_member "@$EVENT_SENDER"; then
    echo "The '$SIGNED_LABEL' label was not added by a member of the organization: a member must add it."
    exit 1
  fi
  echo "It was labelled '$SIGNED_LABEL': everybody who wrote it has signed the contributor agreement."
  exit 0
fi

cat <<EOF
The Passlane iOS app links these crates and is proprietary, not under the
GPL, so this change can be merged only after everybody who wrote it has signed
the contributor agreement. CONTRIBUTING.md says why and how:
  https://github.com/$BASE_REPO/blob/master/CONTRIBUTING.md#the-contributor-agreement-for-the-core-crates

Maintainers: when every signature is recorded in docs/outside-contributions.md,
add the '$SIGNED_LABEL' label and this check passes.
EOF
exit 1
