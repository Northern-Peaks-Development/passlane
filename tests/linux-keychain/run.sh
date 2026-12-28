#!/bin/sh
# Build the two Linux systems of tests/linux-keychain/Dockerfile and run
# the keychain check in each (docs/features/keychain.md). Needs Docker.
#
#   tests/linux-keychain/run.sh            both checks
#   tests/linux-keychain/run.sh absent     only the system without a Secret Service
#   tests/linux-keychain/run.sh present    only the system with GNOME Keyring
#
# PASSLANE_CHECK_IMAGE names the images (default passlane-linux-keychain).
set -eu

cd "$(dirname "$0")/../.."
image=${PASSLANE_CHECK_IMAGE:-passlane-linux-keychain}

check() {
    # $1: the check, $2: the Dockerfile stage it runs in
    docker build -f tests/linux-keychain/Dockerfile --target "$2" -t "$image:$2" .
    docker run --rm --name "$image-$2" "$image:$2" check.sh "$1"
}

case "${1:-both}" in
absent) check absent bare ;;
present) check present keyring ;;
both)
    check absent bare
    check present keyring
    ;;
*)
    echo "usage: $0 [absent|present]" >&2
    exit 2
    ;;
esac
