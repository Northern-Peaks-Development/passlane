#!/usr/bin/env bash
# Checks a release archive (.github/workflows/release.yml): it holds
# exactly the named programs, and each of them starts.
#
#   release-archive-check.sh <archive.tar.gz | archive.zip> <program>...
set -euo pipefail

archive=${1:?usage: release-archive-check.sh <archive> <program>...}
shift
[ $# -gt 0 ] || { echo "no program named" >&2; exit 2; }

dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT

exe=""
case "$archive" in
  *.tar.gz) tar xzf "$archive" -C "$dir" ;;
  *.zip)
    # 7z is what the Windows runner has (and what made the archive).
    case "$archive" in /*) path=$archive ;; *) path=$PWD/$archive ;; esac
    if command -v 7z >/dev/null; then
      (cd "$dir" && 7z x "$path" >/dev/null)
    else
      unzip -q "$path" -d "$dir"
    fi
    exe=.exe
    ;;
  *) echo "not a release archive: $archive" >&2; exit 2 ;;
esac

expected=$(for program in "$@"; do echo "$program$exe"; done | LC_ALL=C sort)
found=$(cd "$dir" && find . -type f | sed 's#^\./##' | LC_ALL=C sort)
if [ "$found" != "$expected" ]; then
  printf '%s holds:\n%s\nexpected:\n%s\n' "$archive" "$found" "$expected" >&2
  exit 1
fi

for program in "$@"; do
  "$dir/$program$exe" --help >/dev/null || { echo "$program does not start" >&2; exit 1; }
done
echo "$archive: $*"
