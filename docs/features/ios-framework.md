# The iOS XCFramework (`make ios-framework`)

One command turns `passlane-ffi` into what the iOS app links: a
`PasslaneCore.xcframework` with the Rust core compiled for device and
Apple Silicon simulator, plus the UniFFI-generated `PasslaneCore.swift`
(passlane#45, [passlane-ios PLAN §2/§3]). The app repo pins a passlane
revision and consumes exactly those two items — no Rust toolchain
knowledge ever enters an Xcode project.

```
$ make ios-framework
PasslaneCore.xcframework and PasslaneCore.swift are in target/ios/:
  Non-fat file: target/ios/PasslaneCore.xcframework/ios-arm64-simulator/libpasslane_ffi.a is architecture: arm64
  Non-fat file: target/ios/PasslaneCore.xcframework/ios-arm64/libpasslane_ffi.a is architecture: arm64
Consumer wiring (docs/features/ios-framework.md): link the xcframework and
compile PasslaneCore.swift into the app target — nothing else.
```

## What the artifact is

The pipeline (`crates/passlane-ffi/build-ios.sh`) does four things:

1. Builds the host cdylib and runs the workspace `uniffi-bindgen-swift`
   bin against it (`--library` mode: the bindings are read out of the
   compiled library, so they cannot drift from the scaffolding).
2. Generates the Swift sources and the C FFI header.
3. Builds `libpasslane_ffi.a` for every target in the script's `TARGETS`
   list — today `aarch64-apple-ios` (device) and `aarch64-apple-ios-sim`
   (Apple Silicon simulator).
4. Packs the libs into one xcframework with `xcodebuild
   -create-xcframework`, each slice carrying `Headers/` with the C header
   and `module.modulemap`.

Output in `target/ios/` (gitignored):

| File | What it is |
|---|---|
| `PasslaneCore.xcframework/` | The linked artifact; per slice: `libpasslane_ffi.a` + `Headers/{module.modulemap, passlane_ffiFFI.h}` |
| `PasslaneCore.swift` | The generated Swift module, compiled into the consuming app target |

## Consumer wiring

Two items, nothing else:

1. **Link `PasslaneCore.xcframework`** in the app target (Link Binary
   With Libraries; static, so nothing is embedded or signed). Xcode picks
   the slice matching the build destination automatically.
2. **Compile `PasslaneCore.swift`** into the same target.

That is all — in particular, no `SWIFT_INCLUDE_PATHS`, no bridging
header. The generated Swift starts with
`#if canImport(passlane_ffiFFI)`; the Clang module that satisfies it is
`module.modulemap` packed in the framework's `Headers/`, which Xcode
discovers through the linked framework. (The module is named
`passlane_ffiFFI` — crate name + FFI, derived by the generator, not
chosen. `PasslaneCore` is only the framework and Swift module name.)

### Getting the artifact

Today (the app repo tracks it as ios#2 wiring): check passlane out as a
git submodule at a pinned revision and run `make ios-framework` from the
app repo's bootstrap; the Xcode project references
`../passlane/target/ios/` with the two items above. That guarantees the
app runs the Rust code of exactly the pinned revision.

Later: CI's `ios-framework` job already uploads `target/ios/` as an
artifact of every master push. When the app track wants it, cut a GitHub
Release with that zip and point an SPM `binaryTarget` at the release URL
— the artifact's layout is chosen so that step is mechanical.

## The approval surface (passlane#82)

The same two artifacts carry the approval-protocol types the phone-key
service (passlane-ios#2) drives. The FFI stays thin — every function
maps types and bytes onto `passlane-approval`, where the protocol logic
lives — and stateless where possible: the app persists its identity
secret bytes and its peer pins in its own Keychain, and drives replay
protection over a file in its app-group container; nothing on the Rust
side reads or writes a directory the CLI owns. Records and enums map to
Swift *value* types holding only values (strings, integers, `Data`), so
no `Sendable` escapes; secrets cross as `Data` parameters (scrubbed by
the callee) or as zeroizing `SecretBytes` objects, never as record
fields. Envelopes cross as the unpadded base64url string that is the
wire form in links and QR codes.

What the app drives:

- **Pairing** — `approvalOpenPairingRequest` (the QR's secret and the
  request envelope in, the CLI's pin out), the two confirmation-code
  functions for the human checks, `approvalSealPairingResponse` back.
  Each confirmation-code function is an Argon2id derivation over 64 MiB
  (SPEC §5) and takes a few tenths of a second: call it off the main
  thread, and in the app, not in an extension with a small memory limit.
  The computer's halves (`approvalSealPairingRequest`,
  `approvalOpenPairingResponse`) are in the test library only (see "Two
  libraries" below).
- **Approving** — `approvalOpenRequest` verifies a request envelope
  (pin check, freshness, signature, replay) and returns an
  `OpenedApprovalRequest` whose `view()` feeds the approval screen
  (vault, operation, requester, scope, expiry) and carries the request's
  one-time **response key** (`responseKey`, 65 bytes), and whose
  `challenge()` fetches the request's challenge when the decision needs
  to answer it; Face ID gates the next step; `approvalAnswerChallenge`
  turns the held phone-key secret plus the challenge into the 20-byte
  answer; `approvalSealDecision` signs the decision (echoing the request
  id) and seals it **to that response key** — it takes the key, not the
  CLI's pin, so there is no way to seal a decision to an identity key —
  as the blob the CLI redeems.
- **Versions** — the surface speaks envelope version 2 only (SPEC §3,
  "Versions"). An envelope of another version fails with
  `ApprovalError.UnsupportedVersion { got, supported }`, whose message
  says which side to update (`Update passlane on the computer…` when
  the envelope is older, `Update this app…` when it is newer) and that
  nothing was answered. The app shows it as is; it must not retry under
  another version's rules, and the surface offers none.
- **Enrollment (the sheet scan-back check)** —
  `approvalGeneratePhoneKeySecret` for the key the recovery sheet
  carries. The approval page's enrollment checks
  (`approvalEnrollmentChallenge`, `approvalEnrollmentConfirmationCode`,
  `approvalVerifyWebauthnAssertion`) are in the test library only.
- **Pins and routing** — `ApprovalPeerPin` (public material, the pin's
  exact persisted form), `approvalNewPin`, `approvalPinEncKid`.
  `approvalKid` is in the test library only.

The identity is `ApprovalIdentity` — software keys in v1, restored per
run from the Keychain bytes its secret accessors hand out. A
Secure-Enclave identity (non-extractable, biometry-gated) would need a
signing callback in a later revision; this surface deliberately has no
callbacks, Swift calls Rust only.

### The agent-answer path (recorded decision)

The HMAC-SHA1 answer the session agent redeems — HMAC over the vault
challenge with the phone-held secret — is **not** covered by the vault
surface: `ChallengeFactor` + `PasslaneVault.open` *verify* a secret by
opening a vault **file**, and the phone-key service has no vault file at
hand — the challenge arrives inside the request envelope. So the
computation joined the protocol crate
(`passlane_approval::message::answer_challenge`, the same construction
keepass-ng's `LocalChallenge` and CryptoKit implement) and crosses the
FFI byte-oriented as `approvalAnswerChallenge(secret, challenge)`:
secret and challenge in as `Data`, the 20-byte answer out as a
zeroizing `SecretBytes`.

### Replay protection (recorded decision)

The app drives the nonce check against its app-group container by
passing `ApprovalNonceStore.load(path)` a file path in it, reusing the
protocol crate's `FileNonceStore` rather than a byte-snapshot API: the
file-backed store already gives what a snapshot would make the app
reimplement in Swift — atomic write-then-rename persistence, owner-only
permissions, and an exclusive advisory lock that serializes the app and
its extensions on one view of the nonces. The open functions record a
verified envelope's nonce and persist it before returning (a crash
cannot reopen a replay window), so the object is meant to be held only
while processing one envelope — the lock lives for the object's
lifetime.

A store file that is there and does not parse fails `load` with
`ApprovalError.ReplayStore`, not `Malformed`: the message that was being
opened is not at fault, and the app says so in the store's own words. The
file is left as it is. Moving it aside and loading again starts a new
store, which has forgotten what it had seen: a message that is still
inside its validity window could be accepted once more, and the app says
that where it offers the step.

### Opening a vault: the memory ceiling and panics

`PasslaneVault.open` takes `maxKdfMemoryBytes`, the most memory the
vault's key derivation may ask for; left out, core's limits apply (1 GiB
of Argon2 memory, 1000 passes, 64 lanes, 4,000,000,000 AES-KDF rounds).
A process with a small budget passes its own: the AutoFill extension
passes what it measured as fitting. The file's settings are read from its
header before anything is derived, and a vault above a limit fails at
once with `CoreError.KdfLimit { parameter, asked, limit, message }`
(`asked` and `limit` are bytes for `argon2Memory`), which the app words
itself or shows as `message`. It says nothing about the password: no key
was tried.

The open and every request run under a guard that turns a Rust panic into
a `CoreError.Vault`, so the vault object keeps answering. The guard needs
panics to unwind, which the workspace's `Cargo.toml` states for the
release profile; a build of the framework with `panic = "abort"` would
end the app's process instead.

### Lists, and what an open vault holds

`PasslaneVault.search` is core's list read (`KeepassVault::summaries`):
it takes the id, the title, the user name, the URL and the website from
the stored entries and copies no secret field of any entry (deciding an
entry's kind looks at its fields where they lie), so a list of
the whole vault costs a walk over it and no copy of a password, a card
number, a note body or a one-time-password seed. The entries, their
order and their texts are those of the entity lists the CLI shows. Each
call walks the vault once for one kind: a caller that shows one kind asks
for that kind.

The vault behind the object is opened for reading
(`KeepassVault::open_for_reading`): the master password, the keyfile's
content and the challenge secret are used for the open and not kept, so
an open vault holds the decrypted entries and nothing of its key. When
the surface gains a save, the open that keeps the key
(`open_with_limits`) is the one to use for it.

Two things are the consumer's:

- `ChallengeFactor` is generated as a plain Swift enum with the secret as
  a `String`. The redacted `Debug` output is the Rust type's; the app
  gives the Swift type its own `description` and `debugDescription`.
- `SecretBytes.asBytes()` copies: each call leaves the returned byte
  vector and UniFFI's transport buffer on the Rust side, freed without a
  wipe, next to whatever Swift builds from the bytes. Call it once per
  use.

`crates/passlane-ffi/tests/freed_memory.rs` runs the searches with an
allocator that looks into every freed block, over a vault whose secret
fields are marker texts.

### The submodule pin

The app repo consumes this surface by moving its passlane git-submodule
pin to the revision this merges into (see *Getting the artifact*): the
submodule build produces the same two items, now with the approval
types in `PasslaneCore.swift`. Swift-side consumption is ios#2's
verification; until that pin moves, the Rust-side tests
(`crates/passlane-ffi/tests/approval_smoke.rs`) exercise exactly the
FFI-visible functions — each round-trip plays the phone through this
crate's exported surface and the CLI through `passlane-approval`
directly, proving the app opens and answers what the CLI seals.

## Prerequisites and reproducibility

- Xcode (for `xcodebuild`) — `sudo xcode-select -s /Applications/Xcode.app`
- rustup. The compiler and the two iOS targets are named by
  `rust-toolchain.toml` at the root of the repository; rustup installs
  them on the first cargo call in the checkout (or at once, with
  `rustup toolchain install` and no argument). No `rustup target add`.
- Nothing to `cargo install`: `uniffi-bindgen` has shipped no binaries
  since UniFFI ~0.30, so the CLI is a workspace bin
  (`crates/uniffi-bindgen-swift`), resolved by `cargo run` on the same
  UniFFI version line as the `passlane-ffi` scaffolding — the generated
  bindings and the Rust side cannot mismatch.

Three things are fixed for a build of one revision (passlane#212):

- **The crate versions.** Every cargo invocation in `build-ios.sh` and
  in `generate-bindings.sh` passes `--locked`, so the build resolves
  exactly the checked-in dependency set. CI's `yanked` job fails when
  `Cargo.lock` names a version that crates.io has yanked
  (`tests/yanked/check.py`, also `make yanked-check`).
- **The compiler.** `rust-toolchain.toml` names one Rust release, and
  every build uses it: `make ios-framework`, the app repository's build
  of its pin, CI and the release workflow (their jobs run
  `rustup toolchain install`, which reads the file, and name no channel).
  The manifests' `rust-version` remains the minimum a build accepts.
  Moving the compiler is a change to that one file, with the gate run
  again.
- **The paths in the library.** See the next section.

What is not fixed: Xcode and the SDK (the `macos-latest` runner image
floats, and so does the Xcode of the Mac that builds the app), so two
builds of one revision need not be the same bytes.

### No path of the build machine in the library

A panic message names its source file, and the files of the
dependencies are under the build machine's home directory
(`~/.cargo/registry/…`). Those strings are data of the static library,
and stripping the app does not remove them. `build-ios.sh` maps each
such prefix to a fixed name with `--remap-path-prefix`:

| Path on the build machine | In the library |
|---|---|
| the home directory | `/builder` |
| `RUSTUP_HOME` (default `~/.rustup`) | `/rustup` |
| `CARGO_HOME` (default `~/.cargo`) | `/cargo` |
| the passlane checkout | `/passlane` |

The flags are added to what the caller set in `CARGO_ENCODED_RUSTFLAGS`
(or `RUSTFLAGS`), and a mapping the caller already gave is not
repeated. The app repository's `script/build-framework` gives the same
four with the same names, so its build and a plain `make ios-framework`
compile the same thing; the app's script no longer has to give them.

After the slices are built the script runs `strings` over each and
counts the lines that contain one of those prefixes as the machine has
them. It prints the count and fails when it is not zero:

```
paths of this machine in aarch64-apple-ios: 0 (strings that start with a mapped name: 388)
```

The second number is the count of strings that start with one of the
four names: the paths that were mapped.

### Two libraries: the one that ships and the one for tests

Seven exports of `passlane-ffi` are the computer's part of the approval
protocol: `approvalCeremonyPolicy`, `approvalKid`,
`approvalSealPairingRequest`, `approvalOpenPairingResponse`,
`approvalEnrollmentChallenge`, `approvalEnrollmentConfirmationCode` and
`approvalVerifyWebauthnAssertion`. The app is the phone's side and calls
none of them; its unit tests call three, to play the computer in a
round trip. They are behind the cargo feature **`computer-side`** of
`passlane-ffi` (`src/approval/computer_side.rs`), which is off by
default.

| Command | Output | `computer-side` | For |
|---|---|---|---|
| `make ios-framework` | `target/ios/` | off | the app: every build that can be archived |
| `make ios-framework-tests` | `target/ios-tests/` | on | the app's unit tests |

Each directory holds a `PasslaneCore.xcframework` and the
`PasslaneCore.swift` generated from that library. The two Swift files
differ (one has the seven functions), and a Swift file works only with
its own library: the generated code checks the library's exports when
it loads.

Both builds read the result off the built slices with `nm`: the
shipped library must define none of the seven, the test library all of
them, and the build fails otherwise. Both libraries get the path
mapping and its check.

The output location is fixed at `target/ios/` (the consumer contract;
`target/ios-tests/` for the test library);
the build inputs follow `CARGO_TARGET_DIR` / `.cargo/config.toml`
wherever cargo actually writes them — the script asks cargo for its
target directory rather than assuming `target/`. An ambient
`build.target` (a `.cargo/config.toml` up the tree — a consumer repo
could carry one for its other Rust work) is likewise overridden: every
cargo invocation in the script pins `--target` explicitly, the host
build and the bindgen runs to the host triple. And if anyone points
cargo's target directory inside the output directory — which this
pipeline clears on every run — the script refuses rather than eat the
cache.

## How it is verified

- CI (`ios-framework` job) runs the script from a clean checkout on every
  PR and push, asserts the framework structure, and uploads the artifact.
  The script's own checks run there too: no path of the runner in a
  slice, none of the `computer-side` exports in the shipped library. The
  job also builds the test library (`make ios-framework-tests`), which
  is not uploaded.
- The acceptance test for the pipeline: a blank xcodegen SwiftUI app in a
  scratch directory that links the framework and compiles
  `PasslaneCore.swift` (nothing else), built for the iPhone simulator and
  for generic iOS device with code signing disabled — both slices link —
  and a test case that opens a scratch vault through the real FFI
  (`PasslaneVault.open` → `search` → `secret`) on the simulator.

## Future slices

New platforms are one entry in the script's `TARGETS` (plus a `lipo`
step if a fat slice is ever wanted): `arm64-apple-darwin` for the v1.1
Mac helper (Bluetooth LE transport), Catalyst, watchOS — the order the
[passlane-ios PLAN] phases need them.
