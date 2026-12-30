#!/bin/sh
# Build PasslaneCore.xcframework — the artifact the iOS app links
# (passlane#45).
#
# Usage: make ios-framework          (from the repo root)
#        sh crates/passlane-ffi/build-ios.sh
#        make ios-framework-tests    (the library for the app's unit tests)
#        sh crates/passlane-ffi/build-ios.sh --tests
#
# Two libraries (passlane#212):
#   make ios-framework        -> target/ios/        the library the app
#       ships: passlane-ffi without its `computer-side` feature, so the
#       exports only the computer's side of the protocol uses are not in
#       it. The build fails if one is.
#   make ios-framework-tests  -> target/ios-tests/  the same build with
#       `computer-side`: for the app's unit tests, which play the computer
#       in a round trip. Never for an archive. The build fails if the
#       exports are missing.
# Each has its own generated PasslaneCore.swift, which matches its own
# library and not the other one.
#
# Both builds map the build machine's paths away (--remap-path-prefix:
# the home directory, the cargo and rustup homes, this workspace), and
# both end with a check of the built libraries that fails when one still
# carries such a path. See "Paths" below.
#
# Output, in target/ios/ or target/ios-tests/ (gitignored build output):
#   PasslaneCore.xcframework/   the linked artifact: a static-lib slice for
#                               every target below, each carrying the C FFI
#                               header and module.modulemap in its Headers/
#                               directory — Xcode discovers the Clang module
#                               through the linked framework, so the consumer
#                               needs no extra module wiring
#   PasslaneCore.swift          the UniFFI-generated Swift module — the
#                               consumer compiles it into the app target
#
# Consumer wiring is those two items and nothing else; see
# docs/features/ios-framework.md for the full story.
#
# Prerequisites:
#   - Xcode (xcodebuild)
#   - rustup targets: rustup target add aarch64-apple-ios aarch64-apple-ios-sim
#   - nothing to cargo-install: the bindgen CLI is a workspace bin
#     (uniffi-bindgen is not cargo-installable since UniFFI ~0.30) and cargo
#     run resolves it on the same UniFFI version line as the scaffolding
#
# The platform slices are the two the v1 app needs: device and Apple
# Silicon simulator. Future slices (the v1.1 Mac helper's
# arm64-apple-darwin, Catalyst, watchOS) are one entry in TARGETS away,
# plus a lipo step should a fat slice ever be needed.
set -eu

MODULE_NAME=PasslaneCore
# The Clang module name the generated Swift imports: crate name + FFI,
# derived by uniffi-bindgen-swift. Not chosen, just matched.
FFI_MODULE_NAME=passlane_ffiFFI
# The output location is a consumer contract (docs/features/ios-framework.md
# references target/ios/ from the app repo), so it stays fixed. The build
# INPUTS below follow cargo wherever it actually writes: CARGO_TARGET_DIR or
# build.target-dir in .cargo/config.toml — the repo .gitignores a local
# config.toml, so asking cargo is the only reliable answer.
OUT_DIR=target/ios
TARGETS="aarch64-apple-ios aarch64-apple-ios-sim"
# The cargo feature of the test library, and one export symbol of each
# function it gates (uniffi's name for it): what `nm` is asked about.
FEATURE=computer-side
GATED_EXPORTS="approval_ceremony_policy approval_kid
approval_seal_pairing_request approval_open_pairing_response
approval_enrollment_challenge approval_enrollment_confirmation_code
approval_verify_webauthn_assertion"

tests=0
case "${1:-}" in
    "") ;;
    --tests) tests=1; OUT_DIR=target/ios-tests ;;
    *) echo "usage: build-ios.sh [--tests]" >&2; exit 2 ;;
esac
# The feature flags of every passlane-ffi build below: the host build the
# bindings are read from and the slices must have the same exports, or
# the generated Swift names functions the library does not have.
set --
[ "$tests" -eq 0 ] || set -- --features "$FEATURE"

cd "$(dirname "$0")/../.."

if ! command -v xcodebuild >/dev/null 2>&1; then
    echo "error: xcodebuild not found — install Xcode and run:" >&2
    echo "       sudo xcode-select -s /Applications/Xcode.app" >&2
    exit 1
fi

# Where cargo writes build output for this workspace (absolute, or relative
# to the workspace root). Fallback covers cargo metadata failing for any
# reason: the default is the plain target/ next to the workspace manifest.
target_dir=$(cargo metadata --locked --format-version 1 --no-deps 2>/dev/null \
    | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')
[ -n "$target_dir" ] || target_dir=target
case "$target_dir" in /*) ;; *) target_dir=$PWD/$target_dir ;; esac

# The pipeline owns OUT_DIR and clears it on every run. Refuse rather than
# eat a cargo target directory somebody pointed inside it
# (CARGO_TARGET_DIR=target/ios/cargo would lose its cache each run).
case "$target_dir/" in
    "$PWD/$OUT_DIR"/*)
        echo "error: cargo's target directory ($target_dir) is inside" >&2
        echo "       $PWD/$OUT_DIR, which this pipeline clears on every run" >&2
        exit 1
        ;;
esac

# The host build and the bindgen run must execute on the host: an ambient
# build.target (a .cargo/config.toml up the tree — a consumer repo could
# carry one for its other Rust work) would redirect them to another triple
# and the cdylib would never land where this script looks. Pinning the
# triple makes discovery deterministic. The slice builds below pass
# --target explicitly already.
host_triple=$(rustc -vV | sed -n 's/^host: //p')
[ -n "$host_triple" ] || {
    echo "error: could not read the host triple from rustc -vV" >&2
    exit 1
}

# Paths. A panic message, and every `file!()` of a dependency, names its
# source file: /Users/<name>/.cargo/registry/…, the workspace's own
# directory. Those strings are data of the library, which stripping the
# app does not remove, so without this the shipped app would name the
# build machine's user and directories. Each such prefix is mapped to a
# fixed name:
#
#   the home directory                 -> /builder
#   RUSTUP_HOME (default ~/.rustup)    -> /rustup
#   CARGO_HOME  (default ~/.cargo)     -> /cargo
#   this workspace                     -> /passlane
#
# rustc takes the last flag that matches a path, so the home directory is
# first and what is inside it after. Each path is given as the shell has
# it and as the system resolves it (a home directory behind a symbolic
# link). The flags go to rustc through CARGO_ENCODED_RUSTFLAGS, whose
# separator is the 0x1f character, so a path with a space is one flag.
# What the caller already set (CARGO_ENCODED_RUSTFLAGS, or RUSTFLAGS) is
# kept and comes first; a mapping the caller already gave is not repeated.
# The app repository's script/build-framework gives these same four with
# these same names, so a library built through it is the library built
# here. Every cargo call below names --target, so these flags reach the
# library's crates and not build scripts or proc macros, which run on the
# build machine and are not in the library.
sep=$(printf '\037')
flags=${CARGO_ENCODED_RUSTFLAGS:-}
if [ -z "$flags" ] && [ -n "${RUSTFLAGS:-}" ]; then
    flags=$(printf '%s' "$RUSTFLAGS" | tr -s ' ' "$sep")
fi
# The prefixes the check at the end looks for, one a line.
machine_paths=
remap() { # <path> <name>
    [ -n "$1" ] || return 0
    for from in "$1" "$(cd "$1" 2>/dev/null && pwd -P || true)"; do
        [ -n "$from" ] || continue
        case "$from" in /) continue ;; esac
        machine_paths="$machine_paths$from
"
        case "$sep$flags$sep" in *"$sep--remap-path-prefix=$from=$2$sep"*) continue ;; esac
        flags="${flags:+$flags$sep}--remap-path-prefix=$from=$2"
    done
}
remap "${HOME:-}" /builder
remap "${RUSTUP_HOME:-${HOME:+$HOME/.rustup}}" /rustup
remap "${CARGO_HOME:-${HOME:+$HOME/.cargo}}" /cargo
remap "$PWD" /passlane
export CARGO_ENCODED_RUSTFLAGS="$flags"
unset RUSTFLAGS

# 1. Host build: the Swift bindgen reads the component metadata straight
#    out of the compiled cdylib (--library mode), so the bindings cannot
#    drift from the scaffolding.
cargo build --release --locked -p passlane-ffi "$@" --target "$host_triple"
host_lib=$target_dir/$host_triple/release/libpasslane_ffi.dylib

# 2. The binding artifacts, generated into a staging dir and placed where
#    the consumer expects them. rm only touches this pipeline's own output.
rm -rf "$OUT_DIR"
stage=$OUT_DIR/stage
headers=$OUT_DIR/headers
mkdir -p "$stage" "$headers"

# Swift sources. --module-name is a modulemap concern only; the Swift file
# and its import line are namespace-derived, so it is not passed here.
cargo run -q --locked -p uniffi-bindgen-swift --target "$host_triple" -- "$host_lib" "$stage" --swift-sources
mv "$stage/passlane_ffi.swift" "$OUT_DIR/$MODULE_NAME.swift"

# The C header, and the modulemap declaring it as the Clang module the
# Swift file imports (`#if canImport(passlane_ffiFFI)` takes its
# separate-module branch because of it). Both land in the headers dir that
# step 4 packs into every framework slice. The modulemap must be called
# module.modulemap: that is the only name clang's implicit module lookup
# discovers on an include path.
cargo run -q --locked -p uniffi-bindgen-swift --target "$host_triple" -- "$host_lib" "$stage" --headers
cp "$stage/$FFI_MODULE_NAME.h" "$headers/"
cargo run -q --locked -p uniffi-bindgen-swift --target "$host_triple" -- "$host_lib" "$stage" \
    --modulemap \
    --module-name "$FFI_MODULE_NAME" \
    --modulemap-filename "$FFI_MODULE_NAME.modulemap"
mv "$stage/$FFI_MODULE_NAME.modulemap" "$headers/module.modulemap"

# 3. The static libs, one release build per slice.
for t in $TARGETS; do
    cargo build --release --locked -p passlane-ffi --no-default-features "$@" --target "$t"
done

# 3a. What the slices must and must not hold, read off the libraries
#     themselves before anything is packed.
#
#     Paths: no slice may carry one of the prefixes mapped above. The
#     count is printed either way, so a pull request can quote it.
#     Exports: the shipped library defines none of the computer's side;
#     the test library defines every one.
failed=0
for t in $TARGETS; do
    lib=$target_dir/$t/release/libpasslane_ffi.a
    strings_out=$OUT_DIR/strings.txt
    strings -a "$lib" > "$strings_out"
    total=0
    while IFS= read -r prefix; do
        [ -n "$prefix" ] || continue
        n=$(grep -cF -- "$prefix" "$strings_out" || true)
        total=$((total + n))
    done <<EOF_PATHS
$machine_paths
EOF_PATHS
    remapped=$(grep -cE '^/(builder|rustup|cargo|passlane)/' "$strings_out" || true)
    rm -f "$strings_out"
    echo "paths of this machine in $t: $total (strings that start with a mapped name: $remapped)"
    if [ "$total" -ne 0 ]; then
        echo "error: $lib carries paths of the build machine" >&2
        failed=1
    fi

    defined=$(nm -g -U "$lib" 2>/dev/null | awk '{print $NF}' | sort -u)
    for export in $GATED_EXPORTS; do
        symbol=_uniffi_passlane_ffi_fn_func_$export
        if printf '%s\n' "$defined" | grep -qx -- "$symbol"; then present=1; else present=0; fi
        if [ "$tests" -eq 0 ] && [ "$present" -eq 1 ]; then
            echo "error: the shipped library ($t) exports $export, which is behind '$FEATURE'" >&2
            failed=1
        fi
        if [ "$tests" -eq 1 ] && [ "$present" -eq 0 ]; then
            echo "error: the test library ($t) does not export $export" >&2
            failed=1
        fi
    done
done
[ "$failed" -eq 0 ] || exit 1
if [ "$tests" -eq 0 ]; then
    echo "exports behind '$FEATURE' in the library: none"
else
    echo "exports behind '$FEATURE' in the library: all (a test library, never for an archive)"
fi

# 4. Assemble the xcframework: one -library per slice, all carrying the
#    same headers dir. xcodebuild picks the slice matching the consumer's
#    build destination at link time.
# The arguments accumulate in the positional parameters: $target_dir is
# absolute (cargo metadata) and may contain spaces, and "$@" is the one
# POSIX-sh expansion that preserves word boundaries.
set --
for t in $TARGETS; do
    set -- "$@" -library "$target_dir/$t/release/libpasslane_ffi.a" -headers "$headers"
done
xcodebuild -create-xcframework "$@" \
    -output "$OUT_DIR/$MODULE_NAME.xcframework" >/dev/null

rm -rf "$stage" "$headers"

# Smoke-check the product rather than trust the quiet exit: the framework
# manifest, the Swift module, and the Clang module packed into every slice.
test -f "$OUT_DIR/$MODULE_NAME.xcframework/Info.plist"
test -f "$OUT_DIR/$MODULE_NAME.swift"
find "$OUT_DIR/$MODULE_NAME.xcframework" -name module.modulemap | grep -q .

# The generated Swift agrees with the library: it names the computer's
# functions in the test build and in no other.
if grep -q 'approvalSealPairingRequest' "$OUT_DIR/$MODULE_NAME.swift"; then swift_has=1; else swift_has=0; fi
if [ "$swift_has" -ne "$tests" ]; then
    echo "error: $OUT_DIR/$MODULE_NAME.swift does not match the library's exports" >&2
    exit 1
fi

echo "$MODULE_NAME.xcframework and $MODULE_NAME.swift are in $OUT_DIR/:"
find "$OUT_DIR/$MODULE_NAME.xcframework" -name '*.a' -exec lipo -info {} \; | sed 's/^/  /'
echo "Consumer wiring (docs/features/ios-framework.md): link the xcframework and"
echo "compile $MODULE_NAME.swift into the app target — nothing else."
