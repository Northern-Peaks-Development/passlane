#!/usr/bin/env bash
# What a publish to crates.io would hold. Run it from the repository.
#
#   check-crates.sh          names the crates the workspace publishes, with
#                            their versions, and fails on a packaged file
#                            that does not belong in a crate
#   check-crates.sh --names  prints the names only, one per line
#
# A crate is published unless its manifest says `publish = false`.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

crates=$(cargo metadata --locked --no-deps --format-version 1 |
  jq -r '.packages[] | select(.publish != []) | "\(.name) \(.version)"' | sort)
if [ "${1:-}" = "--names" ]; then
  cut -d' ' -f1 <<<"$crates"
  exit
fi

# In every crate: what cargo writes, sources, tests, and documents.
common='^(\.cargo_vcs_info\.json|Cargo\.(toml|toml\.orig|lock)|LICENSE|[A-Z]+\.md|(src|tests|examples|vectors)/.+)$'
# In passlane also its documents, the agent skill the README tells readers
# to copy, and the page's fixtures, which its tests read.
root='^(docs/.+|\.claude/skills/passlane/.+|page/README\.md|page/tests/fixtures/.+)$'
# In none, although they match a line above: notes to ourselves and local
# files, and a vault or a key anywhere but among the tests.
never='(^|/)(TODO\.md|\.DS_Store|\.env[^/]*)$'
vault='\.(kdbx?|keyx?|pem|p8|p12)$'

status=0
while read -r name version; do
  files=$(cargo package --locked --allow-dirty --list -p "$name")
  allowed=$common
  [ "$name" = passlane ] && allowed="$common|$root"
  wrong=$({ grep -Ev "$allowed" <<<"$files" || true; grep -E "$never" <<<"$files" || true
    { grep -E "$vault" <<<"$files" || true; } | { grep -v '^tests/' || true; }; } | sort -u)
  echo "$name $version: $(wc -l <<<"$files" | tr -d ' ') files"
  if [ -n "$wrong" ]; then
    status=1
    echo "  does not belong in the crate (limit it with 'include' in the manifest):"
    sed 's/^/    /' <<<"$wrong"
  fi
done <<<"$crates"
exit $status
