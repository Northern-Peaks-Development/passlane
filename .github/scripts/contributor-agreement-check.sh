#!/usr/bin/env bash
# Decides whether a pull request needs a signed contributor agreement
# (CONTRIBUTING.md, passlane#204).
#
# The iOS app links passlane-core, passlane-approval and passlane-ffi and is
# distributed under its own licence, so an outside change to those crates can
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
#
# Exit status: 0 no signature needed, or signed; 1 a signature is needed;
# 2 the input is unusable.
#
# This script reads text only. It never runs anything from the pull request.
set -euo pipefail

SIGNED_LABEL="agreement-signed"
PROTECTED_PATHS=(
  "crates/passlane-core/"
  "crates/passlane-approval/"
  "crates/passlane-ffi/"
)
# The pull request files API lists at most this many files.
API_FILE_LIMIT=3000

BASE_REPO="${BASE_REPO:-}"
AUTHOR_ASSOCIATION="${AUTHOR_ASSOCIATION:-}"
HEAD_REPO="${HEAD_REPO:-}"
LABELS_JSON="${LABELS_JSON:-[]}"
FILE_COUNT="${FILE_COUNT:-}"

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

if [ "$outside" = no ]; then
  echo "The pull request comes from inside the organization: no agreement needed."
  exit 0
fi

# More files than the API lists: the ones under the three paths may be among
# those that were not listed.
truncated=no
if [ -n "$FILE_COUNT" ] && { [ "$FILE_COUNT" -gt "$API_FILE_LIMIT" ] || [ "$FILE_COUNT" -gt "$listed" ]; }; then
  truncated=yes
fi

if [ "${#touched[@]}" -eq 0 ] && [ "$truncated" = no ]; then
  echo "An outside pull request that changes none of the core crates: no agreement needed."
  exit 0
fi

if [ "${#touched[@]}" -gt 0 ]; then
  echo "This pull request comes from outside the organization and changes the core crates:"
  printf '  %s\n' "${touched[@]}"
else
  echo "This pull request comes from outside the organization and changes $FILE_COUNT files,"
  echo "of which only $listed could be listed: the core crates may be among the rest."
fi

if [ "$signed" = yes ]; then
  echo "A maintainer labelled it '$SIGNED_LABEL': the author has signed the contributor agreement."
  exit 0
fi

cat <<EOF

The Passlane iOS app links these crates and is distributed under its own
licence, so this change can be merged only after its author has signed the
contributor agreement. CONTRIBUTING.md says why and how:
  https://github.com/$BASE_REPO/blob/master/CONTRIBUTING.md#the-contributor-agreement-for-the-core-crates

Maintainers: when the signature is recorded in docs/outside-contributions.md,
add the '$SIGNED_LABEL' label and this check passes.
EOF
exit 1
