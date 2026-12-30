# passlane approval protocol — specification (draft 2)

Status: **implementable draft** for passlane#49, protocol **version 2**.
The reference implementation is this crate; the Swift (UniFFI,
passlane#44) and JavaScript (static approval page, passlane#51) ports must
interoperate with it via [`vectors/v2.json`](vectors/v2.json).

Version 2 seals every approval response to a one-time key that its request
carries (§2, "Response keys"). The versions do not interoperate, by rule:
see "Versions" in §3.

## 1. Purpose and constraints

Two features share one protocol:

- **Phone-as-key** (passlane-ios PLAN §3.1): the vault's HMAC-SHA1
  challenge-response secret lives only on the iPhone; the CLI asks, the owner
  approves with Face ID, the CLI gets its 20-byte answer.
- **Agent approvals** (PLAN §3.3): an agent wanting a secret marked
  `agent = ask` triggers the same human approval.

The transport is never trusted. v1 carries envelopes in a terminal QR code /
URL fragment and pastes the reply back over Universal Clipboard; later
transports (BLE v1.1, private CloudKit v1.2) change only the carrier. A
malicious relay sees opaque bytes, and can drop, delay or replay them —
nothing else.

Non-goals: hiding *that* a request exists from the approver's own device;
post-quantum security; proximity binding (BLE adds that later).

## 2. Cryptographic profile (ADR: HPKE, not Noise)

**Decision: RFC 9180 HPKE, base mode, `DHKEM(P-256)` + `HKDF-SHA256` +
`AES-256-GCM`, plus ECDSA-P256/SHA-256 sender signatures.**

Alternatives considered:

| | HPKE (RFC 9180) | Noise (XX/IK) | custom ECIES |
|---|---|---|---|
| Message model | one-shot, store-and-forward | interactive session handshake | one-shot |
| Secure Enclave | P-256 ECDH ✓ P-256 ECDSA ✓ | ECDH per message with custom DH plumbing | ✓ |
| WebCrypto (Phase 0 page) | ECDH+HKDF+AESGCM, DHKEM is thin composition over natives | no native support | fully native |
| swift-crypto | native HPKE ✓ | manual | manual |
| Vectors / analysis | RFC test vectors, used by MLS/ECH | framework vectors, not of our protocol | none |

Why HPKE wins: our messages are **asynchronous** — the approver answers
minutes later over a relay, with no live connection and possibly no
connectivity at all (QR scan). Noise's security model is built around
interactive handshakes; bending it to one-shot relayed messages buys nothing
and costs a state machine on every platform. HPKE's single-shot seal/open is
exactly our shape, and every consumer platform has either a native
implementation (swift-crypto) or the primitives to compose the KEM
deterministically (WebCrypto). Sender authentication is layered as a
signature rather than HPKE `mode_auth`, because `mode_auth` makes the sender's
key a KEM key: the approver would have to run ECDH with the key that
authenticates it. A WebAuthn authenticator (the approval page) signs and does
no ECDH for us at all. The phone's **Secure Enclave** can do both, but with a
separate key for each: a signing key there signs and nothing else. HPKE-base +
signature fits both. In v1 the phone's two keys are software keys that the app
keeps in the Keychain; the choice leaves room for Secure Enclave keys without
a change of the wire format.

Pairing messages cannot use HPKE (no pinned recipient exists yet), so they
use `AES-256-GCM` under a key derived by `HKDF-SHA256` from a 32-byte
QR-borne secret (§5).

Libraries: Rust uses `hpke-rs` 0.8 (Cryspen; MPL-2.0, GPL-compatible) with
its RustCrypto backend — this crate never implements HPKE itself.

### Response keys

**Decision: an approval response is sealed to a one-time P-256 key that its
request carries, and to nothing else. It is never sealed to an identity
key.**

- The requester generates a fresh key pair for every approval request (a
  *response key*; `ResponseKey` in `src/keys.rs`) and puts the public half
  in the request body (`response_key`, §3). The body is encrypted to the
  approver and the whole envelope is signed by the requester, so the
  approver knows the key came from the pinned requester, and nobody on the
  path learns or replaces it.
- The responder seals its `approval_response` with HPKE base mode, exactly
  as §2 describes for every other envelope, with that public key as the
  recipient. The response header's `rkid` is the key id of the response
  key, `kid("rsp", key)` (§3), never the requester's identity key id.
- The requester keeps the private half **only while the request is
  pending**. It is erased when the response is redeemed (an approval or a
  denial), and otherwise when the request's redemption deadline (§4)
  passes — whichever comes first. A response that fails verification does
  not erase it: the genuine response must still be redeemable.

What this gives. The requester's identity encryption key receives the
pairing response and nothing after it; in particular it does not open an
approval response, the one message that can carry a vault's challenge
response (§7). A response can be opened only with its request's one-time
key, and only until that key is erased — which is, at the latest, the
moment the response would be refused as too late anyway. The bytes of a
response, kept by anyone, are of no use afterwards, whatever else they
hold.

A response is bound to its request three ways: it is sealed to a key only
that request carried; `rid` is in the header, and so in the AEAD's
associated data; and its decision time must fall in the request's window
(§4).

**Where the private half lives** is the requester's choice, under one rule:

> The response key of a request that is answered with a challenge response
> (`unlock`, `save`, `enroll_key`, `remove_key`) MUST NOT be written to persistent
> storage.

The reference CLI follows it this way, and refuses to emit a request it
could not follow it for:

| Request | The response comes back… | The private half is kept… |
|---|---|---|
| `unlock`, `save`, `enroll_key` at a terminal | pasted at the prompt of the command that asked | in that command's memory; nothing else can redeem the response |
| `unlock`, `save`, `enroll_key` without a terminal | through `passlane approve`, another process | in the session agent's memory (`passlane-agent`), where `passlane approve` reads it and erases it once the response is redeemed; with no agent the request is not made |
| `remove_key` | pasted at the prompt of the command that asked; without a terminal the request is not made | in that command's memory |
| `reveal` | through `passlane approve`, another process | in the pending-request record (an owner-only file) — its response is a decision and carries no secret |

What remains, stated plainly:

- While a request is pending, its response key is in the memory of a
  running process: the command, or the agent (which locks that memory
  against swapping where the platform allows it, best-effort). That window
  ends at redemption or at the deadline: at most 2 × 300 s for an unlock
  request, 2 × 900 s for a save or an enrollment. A compromised live host
  is out of scope (§8), as it is for the vault itself.
- A `reveal` request's key is in a file until its response is redeemed. If
  it never is, the key is erased by the first passlane command that
  touches the pending store after the deadline — there is no timer. What
  that key opens is an Allow or a Deny for one entry field.
- Erasure is of the key material this implementation holds (zeroized
  memory, a rewritten file). It makes no claim about copies a storage
  medium or a backup keeps of a file's earlier contents; that is why the
  keys that matter are never written to one.

Alternatives considered, and what was chosen:

- *An HPKE mode keyed by the request* (PSK mode with a per-request secret)
  would bind the response to the request as well, but needs HPKE PSK
  mode on every responder platform and still leaves the identity key as
  the KEM recipient. A per-request recipient key keeps the suite, the
  one-shot shape and base mode — each platform already seals to a P-256
  public key — and takes the identity key out of responses entirely.
- *HPKE base mode plus a signature is kept* for sender authentication, for
  the reason given above (an approver's signing key may be a WebAuthn or a
  Secure Enclave signing key, which cannot be a KEM key).
- *A hash of the request inside the response* is not added. The response
  key is unique to the request and travels only inside it, so a response
  sealed to it is already a response to that request and no other; `rid`
  stays in the header for matching. Both points are open to an external
  review of this draft.

## 3. Envelope wire format

All integers little-endian. One envelope = one message.

```text
offset size field
0      4    magic "PLAP"
4      1    version (= 2)
5      1    message type: 1 pairing_req, 2 pairing_resp, 3 approval_req,
                      4 approval_resp, 5 session_revoke
6      1    signature kind: 0 none, 1 ECDSA-P256 DER, 2 WebAuthn ES256
7      2    header length
9      n    header — compact JSON, cleartext
.      2    enc length     65 for HPKE envelopes, 0 for PSK pairing
.      n    enc             HPKE ephemeral public key (uncompressed SEC1)
.      4    ciphertext length
.      n    ciphertext      AEAD ct ‖ tag
.      2    signature length
.      n    signature       kind 1: DER ECDSA; kind 2: JSON WebauthnAssertion
```

**Header** (cleartext, deliberately compact — it rides in QR codes):

```json
{ "v":2, "t":3, "n":"<16B nonce hex>", "ts":1732000000, "exp":1732000300,
  "skid":"<sender enc kid>", "rkid":"<recipient enc kid>", "rid":"<16B request id hex>" }
```

Everything sensitive (vault name, entry titles, challenges, responses) is in
the encrypted body, never the header. A relay learns only: a message exists,
its lifetime, and opaque key ids. `skid`/`rkid` are the first 8 bytes of
`SHA-256("enc" ‖ public_key)` in hex — routing/pinning handles, not
identities. An `approval_response` is the exception for `rkid`: its
recipient is the request's response key (§2), so its `rkid` is the first 8
bytes of `SHA-256("rsp" ‖ response_public_key)`. A receiver refuses a
response whose `rkid` is not that of the response key it holds for `rid`.

**Body** (inside the ciphertext, JSON, `#[serde(tag="type")]`):
`pairing_request`, `pairing_response`, `approval_request`,
`approval_response`, `session_revoke` — see `src/message.rs` for the
authoritative field list. Bodies wipe themselves on drop
(`zeroize`); `Debug` prints secrets as `[redacted]`.

An `approval_request` carries `response_key`: the public half of the
request's response key (§2) as an uncompressed SEC1 point, 130 lower-case
hex characters. It is required. A receiver refuses a request whose
`response_key` is missing, malformed or not a point on P-256 — before
showing it to anyone — because nothing it could answer would be readable.

**Versions.** The version byte is 2 and is also the header's `v`. An
envelope of any other version is refused when it is parsed, by every
implementation and for every message type; nothing is negotiated and there
is no fallback to another version's rules. So:

- a responder that speaks only version 1 cannot read a version 2 request,
  and never produces a response to one;
- a version 2 responder refuses a version 1 request and tells its user to
  update passlane on the computer;
- a version 2 requester refuses a version 1 response without opening it,
  and tells its user to update the app (or reload the approval page) and
  approve again.

On top of the version check, the identity-key functions (`seal`,
`seal_reply`, `open`) refuse the `approval_response` type outright
(`Error::ResponseKeyRequired`): no code path seals a response to an
identity key or opens one with it. The CLI, the app and the approval page
therefore have to be updated together. Pairings made before the update
stay valid — identity keys and pins did not change, only the envelopes.

**AEAD binding**: AAD = `magic ‖ version ‖ type ‖ sig_kind ‖ header_len ‖
header`. HPKE `info` = `"passlane-approval/v1" ‖ type` — a fixed label,
the same in protocol version 2 (the version is bound through the AAD).
The header is cleartext but cannot be modified without breaking
decryption.

**Signatures** cover the entire prefix through the ciphertext (AAD ‖ `enc_len
‖ enc ‖ ct_len ‖ ct`), including the signature-kind byte. ECDSA nonces are
RFC 6979 deterministic on the CLI; the SE randomizes.

**WebAuthn (Phase 0)**: the signature-kind-2 block is the JSON
serialization of the assertion — field names `authenticator_data`,
`client_data_json`, `signature` (snake_case, base64url values), matching
the crate's serde representation exactly. Implementations on other
platforms must use these key names verbatim. The
WebAuthn challenge is `base64url(SHA-256(transcript))` — the passkey
signature thus commits to the exact envelope bytes. Verification additionally
checks `type == "webauthn.get"`, the pinned origin, the RP-id hash, and the
user-present flag (`src/webauthn.rs`).

Envelope sizes: a typical approval request is ~600 bytes → ~800 base64url
characters, comfortably inside QR capacity and URL fragments.

## 4. Freshness and replay

- `nonce`: 16 random bytes per envelope. Receivers record
  `(skid, nonce) → expiry` **only after** full verification, so unverified
  envelopes cannot poison the store. Entries are pruned once expired.
- `ts`/`exp` for **requests** (and any message opened on its own): receiver
  policy (defaults): reject `ts > now + 120s` (skew), reject `exp - ts >
  900s` (TTL cap), reject `now >= exp`.
- `ts`/`exp` for **responses** are validated by *decision time, not
  redemption time* (passlane#73): a relay round trip — link, phone,
  passkey, copy, paste — can outlast the request, and an approval the
  owner made in time must not be voided by slow transport. The decision
  time is the response header's `ts`, authenticated by the signature and
  bound into the AEAD (the header is AAD). A response answering a request
  with window `[ts, exp]` is accepted when, at redemption time `now`:
  - the response is not future-dated beyond skew: `response.ts ≤ now +
    120s` (a decision stamped in the future is bogus regardless of the
    window);
  - the decision was in time: `ts - 120s ≤ response.ts ≤ exp + 120s`
    (skew on the approver's clock, observed at 20–40 s in the field);
  - the redemption is bounded: `now < request.ts + 2 × (request.exp -
    request.ts)` — the total-lifetime bound, which keeps the replay
    window small;
  - the response's own TTL shape is sane (`exp - ts ≤ 900s`), though its
    `exp` no longer caps redemption.
  The replay nonce for such a response is recorded until the redemption
  deadline (not the response expiry), so pruning cannot resurrect a blob
  while its request is still redeemable; the pending-request store
  refuses a second redemption of the same `rid` on top of that.
- `rid`: request id; a response for a request must echo it (the CLI matches
  pending requests by `rid` before accepting an approval).
- The request's **response key** (§2) lives exactly as long as the request
  is redeemable: its private half is erased when the response is redeemed
  and, failing that, at the redemption deadline `request.ts + 2 ×
  (request.exp - request.ts)`. After that no response to the request can
  be opened, in time or not.
- Request TTLs: 300 s for repeated asks (agent reveals), 900 s for the
  single-shot human ceremonies (`enroll_key`, `save`), whose round trip
  includes printing a recovery sheet and finding a terminal. The
  redemption bound scales with the request's actual TTL, so a ceremony's
  answers stay redeemable for 2 × 900 s.
- Rate limiting is a **hook** (`RateLimiter` trait, sliding-window reference
  impl): the phone throttles *displays* (approval fatigue), the CLI
  throttles *emission*.

## 5. Pairing

1. CLI generates a 32-byte `PairingSecret`, embeds it (with its public keys
   and a request envelope) in the enrollment QR — URL fragment, never sent
   to any server.
2. `pairing_request` travels PSK-sealed (key = `HKDF-SHA256(salt =
   "passlane-pairing/v1", ikm = secret, info = "passlane-approval/v1" ‖
   type)`), signed by the CLI's signing key (carried inside the ciphertext).
3. **First human check** — the CLI-side code. Both sides display twelve
   digits (two six-digit groups): terminal over its own keys, phone over
   the keys from the decrypted request.
   `code("passlane-pairing/confirmation-code/v2", cli_enc_pub,
   cli_sig_pub)`, with `code` as defined under "The codes and the proof"
   below. The identity binding catches a swapped QR carrying substituted
   *CLI* keys.
4. `pairing_response` is normal HPKE to the CLI's key, signed by the
   approver, **and carries a binding proof**:
   `HMAC-SHA256(k_bind, framed("passlane-pairing/response-binding/v2",
   request.rid, cli_enc_pub, cli_sig_pub, responder_enc_pub,
   responder_sig_pub))` with `k_bind = HKDF-SHA256(salt =
   "passlane-pairing/v1", ikm = secret, info = "response-binding")`. The
   proof binds the response to the exact request (by `rid`) and to
   **both** identities being pinned, each with its encryption key and its
   signing key: the responder computes it over the two keys the request
   it opened declared, the CLI verifies it over its own two keys.
5. **Second human check** — the mutual code. Anyone holding the pairing
   secret (e.g. an attacker who read the QR) can produce a valid proof for
   *their own* keys, so cryptography alone cannot authenticate the
   responder. After the response arrives, the terminal displays
   `code("passlane-pairing/mutual-confirmation-code/v2", cli_enc_pub,
   cli_sig_pub, responder_enc_pub, responder_sig_pub)` computed from the
   decrypted response, and the responder displays the same value computed
   from the request. **Both codes must match before either side persists
   its pin.**
6. The secret is discarded; both sides store a `PeerPin`
   (`label`, `enc_pub`, `sig_pub`, `paired_at`, optional WebAuthn RP data).

**The codes and the proof.** Their inputs are framed: `framed(label,
f1, …, fn)` is the label and then each field, every one of them preceded
by its length in bytes as a four-byte big-endian integer. The label is
ASCII, `rid` is the request id as the header carries it, and a public key
is its lower-case hex text as the message bodies carry it (130 ASCII
characters). With lengths in front, two different lists of fields never
give the same bytes, and each value has a label of its own.

```text
k_display = HKDF-SHA256(salt = "passlane-pairing/v1", ikm = secret,
                        info = "display-code")                  32 bytes
salt      = SHA-256(framed(label, key, …))
tag       = Argon2id(password = k_display, salt = salt,
                     m = 65536 KiB, t = 3, p = 1,
                     version 0x13, no secret, no associated data,
                     tag length 32)
code(label, key, …) = u64_be(tag[0..8]) mod 10^12, as "123456-789012"
```

The Argon2id parameters are fixed (`policy::PAIRING_CODE_MEMORY_KIB`,
`PAIRING_CODE_PASSES`, `PAIRING_CODE_LANES`): they are part of the
protocol, and a side with other values shows other codes. One code takes
64 MiB and between a tenth and a few tenths of a second (0.15 s on a
2020s desktop core with this crate);
a pairing computes two on each device. An implementation derives them off
the thread that draws its screen. The app derives them in the app itself,
never in an extension with a small memory limit.

**Entropy honesty**: a code has twelve digits, so a second input that
shows the same digits exists and can be searched for: another secret for
the first code (a substituted QR, by someone who can also read the code
the terminal displays), another key set for the mutual code (by someone
who read the QR). What bounds the search is the cost of a trial. Each
trial is one Argon2id computation with the parameters above — the keys
are in the salt, so a trial with other keys is a computation of its own,
and nothing but `k_display` carries over from one to the next. Matching
one given code takes about 10^12 trials, which at 0.15 s each is some
4 500 core-years, with 64 MiB held for every trial that runs at once; a
table prepared beforehand that matches with probability `p` costs `p ×
10^12` trials. Inside one pairing, which lives 900 s, a thousand cores
have about six chances in a million of a match. Six digits would not have held, and
neither would twelve digits of a plain HMAC, which costs a microsecond a
trial. If substitution is suspected, the out-of-band escape hatch is
comparing full key fingerprints (the hex `enc_pub`/`sig_pub` of both
pins) — the iOS app will later support scanning the responder's
fingerprint QR directly.

**Two sides of different builds.** The framing, the labels ending in
`/v2`, the CLI's signing key in the proof and the Argon2id derivation
came into protocol version 2 together, without a change to any message:
the envelope, the bodies and the pins are as before, so devices that are
paired stay paired and their approvals are unaffected. A *new* pairing
between a side from before and a side from after does not complete: the
two show different first codes, and a response that is pasted anyway is
refused with `pairing proof mismatch`. Both sides are updated, and the
pairing is run again.

**Away-from-desk pairing is forbidden for initial pairing.** The QR scan is
the out-of-band channel; a chat-relayed "pairing" is a social-engineering
vector. Existing pairs may re-approve over relays.

## 6. Phase 0 bootstrap (passkeys before the app exists)

The static approval page is an approver without the app. It approves
reveals (`operation` `reveal`): its answer is a decision and carries no
`response`. It holds no vault key and does not answer `unlock`, `save`,
`enroll_key` or `remove_key` (§7); those are the app's. The page is a static page plus
**two** keys it manages, because a WebAuthn passkey can *sign* but cannot *decrypt*:
its private key never leaves the authenticator, so it cannot perform the
ECDH that HPKE needs. The page therefore enrolls:

- an **encryption key**: a WebCrypto ECDH P-256 key pair, generated by the
  page, `extractable = false`, stored in IndexedDB (non-extractable keys
  survive reloads and cannot be read out by script);
- a **signing identity**: a WebAuthn passkey on the page's domain (the
  hardware-backed, human-present factor).

**Enrollment** (one-time, at the computer): `passlane approvals enroll`
prints a QR/link to `https://<domain>/enroll` carrying a fresh CLI
enrollment nonce plus the CLI's two public keys. The page generates the
ECDH keypair, creates the passkey with
`navigator.credentials.create()` (`attestation: "none"` is fine —
attestation statements are signed by vendor attestation keys, not the
credential key, so they cannot bind anything to this user's passkey), and
then — the binding step — requests a **subsequent assertion** with
`navigator.credentials.get()`, whose challenge is
`SHA-256(framed("passlane-enrollment-challenge/v2", enrollment_nonce,
ECDH_public_key, cli_enc_pub, cli_sig_pub))` (`framed` as in §5; the
nonce is its 16 bytes and each key its 65 SEC1 bytes). The label keeps
this challenge apart from the other value the passkey signs, the
challenge of a response envelope (§3), whose input begins with the
envelope's magic bytes.
Covering the CLI's keys closes the swapped-link hole: a relay that
substitutes its own `c=`/`s=` key material produces a challenge the
genuine CLI never issued, so the assertion it elicits fails on the CLI,
which recomputes the challenge from **its own** identity keys — never
from the link. The credential-key
signature over that challenge is what proves the passkey (and the human
behind it) vouches for this exact ECDH key. Both sides then display a
twelve-digit confirmation code over the enrollment nonce and both
parties' keys (SPEC §5's human check,
`webauthn::enrollment_confirmation_code`):
`u64_be(SHA-256(framed("passlane-enrollment-code/v2", enrollment_nonce,
cli_enc_pub, cli_sig_pub, ECDH_public_key, passkey_public_key))[0..8])
mod 10^12`, formatted as in §5. The nonce makes the code one of this run:
the same keys in another enrollment show other digits. There is no secret
in it, so it is a plain hash; what it protects is compared by the human
on two displays. The CLI persists the
pin only after the human confirms the two displays match — a substituted
link or raced-in blob produces mismatched codes. The enrollment blob the
page hands back carries `"v": 2`, the version of this ceremony: a CLI
refuses a blob of another version and says which side is the older one.
The CLI verifies the
assertion (`webauthn::verify_assertion`, below) and pins
`enc_pub = ECDH public key`, `sig_pub = passkey public key`,
`webauthn = { rp_id, origin }`. (COSE parsing and this ceremony land with
the CLI command — passlane#51.)

**What the passkey check verifies.** For the enrollment's binding
assertion and for every signature of kind 2, `webauthn::verify_assertion`
requires all of:

1. the client data's `type` is `webauthn.get`;
2. its `challenge` is the expected one (the enrollment challenge above,
   or the envelope's transcript challenge, §3);
3. its `origin` is the pinned page origin, compared exactly;
4. its `crossOrigin` member is absent or `false`. A browser sets it when
   the assertion is asked for in a frame whose top-level page is another
   site; the page is never used that way (its response headers forbid
   framing it), so such an assertion is refused. A `crossOrigin` that is
   not a boolean is refused as well;
5. the authenticator data's RP-id hash is `SHA-256(rp_id)` of the pinned
   RP id;
6. the user-present (UP) flag is set;
7. the signature over `authenticator_data ‖ SHA-256(client_data_json)`
   verifies under the pinned passkey public key.

Other members of the client data are not read. The check is for
**presence**, not for verification: the user-verified (UV) flag is not
required. The page asks for `userVerification: "preferred"`, so a
platform passkey verifies the user with its biometric or the device
passcode, and a security key that has no PIN can still approve.
Requiring UV would turn such keys away; who may approve is decided by
who holds the enrolled authenticator.

**Approvals**: request envelopes are HPKE-sealed to the pinned ECDH key;
the page decrypts with WebCrypto (ECDH + HKDF + AES-GCM composing DHKEM
exactly as §3 specifies), shows the request, and — for a reveal —
produces an
`approval_response` HPKE-sealed to the request's one-time response key (§2)
with signature-kind 2 —
the WebAuthn assertion over the envelope transcript (§3). The passkey
proves the human is present; the ECDH key provides confidentiality;
enrollment binds the two together. A request whose operation carries a
challenge is shown as one the page does not answer, and no response is
produced for it.

**Domain**: the page domain later serves the app's
`apple-app-site-association`, so the universal link routes to the app
instead. The envelope always rides the URL **fragment**, which browsers
never send to the domain. The enrollment and the approval page take the
fragment out of their address as soon as they have read it; §8 says what
a browser keeps of a link all the same. The pairing link's path
(`/pair.html`) is the app's: in a browser it is a fixed page with no
script, which says to open the link in the app.

## 7. The unlock application flow (phone-held key)

Enrollment (`hwkey add --phone`, passlane#53) and every vault open reuse this
sequence; the HMAC-SHA1 semantics are exactly KeePass's challenge-response
(the vault stays readable by a physical YubiKey programmed with the same
secret). The challenge is the vault's 32-byte KDBX4 KDF seed; the response
is the 20-byte HMAC-SHA1 digest of it:

```text
CLI                                              Phone (the app)
---                                              ---------------
pair: QR(secret, pubs) ─── scan, confirm code ──> pin CLI
      <──────── pairing_response (HPKE, signed) ── pin phone
open: make a one-time response key (k, K)
      approval_request{ Unlock, challenge, response_key = K }
      ── QR/link fragment ──────────────────────> display, Face ID
      <─ approval_response{ response = HMAC-SHA1(secret, challenge) } ─
         (HPKE-sealed to K)
open it with k, erase k; derive composite key with the response
```

The response crosses only inside an HPKE ciphertext that the request's
one-time key opens (§2); `k` is held in memory only and is gone once the
response is redeemed or can no longer be. Sessions
(`Scope::Timed`, passlane#54) let one approval serve until expiry while the
vault's challenge is unchanged (it rotates on save).

Four operations carry a challenge and are answered with a response:

| `operation`  | Challenge                                   | When                                   |
|--------------|---------------------------------------------|----------------------------------------|
| `unlock`     | the file's KDF seed                         | every vault open                       |
| `save`       | the new KDF seed                            | every save: the seed rotates each time |
| `enroll_key` | the KDF seed the enrollment's write uses    | enrollment only: create the key        |
| `remove_key` | the file's KDF seed                         | removal only: take the key off the vault |

**Removal** is asked for by name. The command that takes the phone-held
key off a vault opens the vault with the answer to a `remove_key` request
and saves it without the key; that save needs no challenge:

```text
remove: approval_request{ RemoveKey, scope = once, challenge = the file's KDF seed }
      [the approver shows a removal, not an open]
      <─ approval_response{ response = HMAC(secret, challenge) }
open with the response, save without the key
```

- A `remove_key` request MUST have the scope `once` and MUST carry a
  challenge; a request of another shape is malformed, and a responder
  refuses it when the body is validated.
- A requester MUST obtain the answer from a new `remove_key` request each
  time. It MUST NOT open the vault for a removal with an answer it holds
  from an `unlock` approval, and it MUST NOT keep the answer of a
  `remove_key` request for a later command.
- A responder MUST show a `remove_key` request as a removal of the key,
  apart from an open or a save, and MUST record it as one. It answers with
  the key it holds and keeps the key: whether the approver then deletes
  its copy is the owner's choice.
- `remove_key` was added inside version 2: `unlock`, `save`, `enroll_key`
  and `reveal` are unchanged, and builds from before and after it open
  and save together. Only a removal needs both sides to know it. A
  requester built before it never sends one, and removes nothing by
  another approval in its place.

**An operation the approver does not know.** An approver that reads an
approval request whose `operation.kind` it does not know MUST answer
nothing, and says that it is the side to update: the request comes from a
newer requester. The reference crate refuses such a body with
`UnknownOperation` (the FFI's `UnsupportedOperation`), carrying the name
when it is shaped like one. A requester MUST NOT answer that refusal by
asking for another operation instead. Builds from before this rule (the
ones that predate `remove_key`) refuse the request too, with their
parser's error for the unknown name.

**Enrollment** is a single round (passlane#89): the re-key write itself
issues the create-key request, so the one approval's answer is also the
response that write encrypts the vault with:

```text
re-key: approval_request{ EnrollKey, challenge = the seed this write uses }
      [create the secret, show the recovery sheet, scan it back]
      <─ approval_response{ response = HMAC(secret, challenge) }
save with the response, then open the saved file: that open proves the enrollment
```

**The scan-back is a protocol requirement.** A responder to `enroll_key`
creates the secret, shows the recovery sheet, and must not answer before the
sheet has been scanned back from an external copy. The CLI treats the answer as
the scan-back confirmation: it does not re-key the vault, or record the factor,
until the answer arrives, so an abandoned scan-back leaves the vault unchanged.
The `enroll_key` challenge is the seed the re-key write itself generated — the
CLI cannot pick it (the save generates it internally) and cannot check the
answer itself (it never learns the secret); the open that follows the write is
what proves the holder's key is the one the vault now needs. One approval
suffices because the challenge the holder answers and the seed the vault is
written with are the same bytes.

A holder keys its secrets by `vault_id`. It denies `unlock` and `save` requests
for a vault it holds no key for — answering one would only produce a wrong key.

The holder is the Passlane app, which keeps the secret in the device's
Keychain behind Face ID. The approval page of §6 is not a holder: it has no
storage of that kind (a browser's site storage can be evicted, and nothing
gates it), so it answers none of the four operations above, and the CLI
does not offer a pin with WebAuthn data as the holder of a vault's key. The
wire format is unchanged by this: it is a rule about who answers.

## 8. Threat model

| Attacker | Capability | Result |
|---|---|---|
| Relay/chat/link host | read, drop, delay, replay envelopes | sees opaque bytes; replays rejected (§4); drops = DoS only |
| Malicious page host | serves its own JS on the domain | cannot decrypt a request without the browser that enrolled (fragment never sent; keys pinned at enrollment, the encryption key non-extractable); origin pinning fails closed; the page holds no vault key (§6). The pairing link is the one link whose fragment alone is enough to act on: see "What a link leaves in a browser" below |
| Another site that embeds the page | frames the approval page and steers clicks | the page's response headers forbid framing (`frame-ancestors 'none'`), and an assertion made in a cross-origin frame is refused by the CLI (§6) |
| Stolen Mac, locked vault | full disk + memory of a dead process | no factors; unlock requires the phone's approval |
| The computer's stored keys and files, at any later time | the identity keys, the pending store, any envelope that was ever relayed | approval responses do not open: each was sealed to a one-time key that was erased at redemption or at its deadline, and the ones that carry a challenge response never had their key in a file (§2) |
| Compromised Mac (live) | anything | **out of scope** — the CLI holds decrypted vault data by design; approvals defend entry *access*, not a rooted host |
| Phone thief | the device and its biometrics | `biometryCurrentSet` invalidation + recovery sheet re-import (PLAN §9) |
| QR swap at enrollment | attacker's QR in place of the CLI's | confirmation-code mismatch — pairing aborts |
| Approval-fatigue flood | many requests | display rate limiting (§4); `request_id` dedupe |

Honest limitations: revocation of a stolen *phone's* approvals is cooperative
(the owner removes the phone's pin on the computer with `passlane approvals
remove`; the `session_revoke` message is defined, and nothing sends or
handles it yet; the HMAC secret the phone holds does not rotate without
re-keying the vault — re-key guidance lives in passlane#53); the link transport carries no proximity signal (shown on the
approval screen; BLE adds it in v1.1).

**What a link leaves in a browser.** A fragment is not sent to the
domain, but the browser that opens a link keeps its address locally. The
enrollment and the approval page replace their address with the bare
path as soon as the fragment is read (`history.replaceState`), which
takes it out of the address bar, of the tab's current entry, and of what
a reload, a bookmark or a copied address would carry. A browser's
history is not the page's to edit: Chrome, for one, keeps the address a
link was opened with in its history, beside the rewritten one. What a
kept link is worth differs by link:

- an **approval link** is a request sealed to the encryption key of the
  browser that enrolled. Elsewhere it is opaque bytes; in that browser
  it shows the request again, and after the request's lifetime (§4) no
  answer to it is redeemed;
- an **enrollment link** holds the CLI's two public keys and the
  enrollment nonce, none of them secret, and the confirmation code
  decides the ceremony (§6);
- a **pairing link** holds the pairing secret (§5), which is all the
  phone's side of the ceremony needs until the computer stops waiting.
  It is the one link the domain must never be in a position to read, so
  its page carries no script: a browser that opens the link (the app is
  not installed, the link was pasted into the address bar, another
  app's built-in browser took it) shows a fixed text and does nothing
  with the fragment, the page declares a content policy that allows no
  script, and the deployment ends by comparing what the domain serves at
  that path with the repository's file, byte for byte. The confirmation
  code compared on both screens remains the check that the phone that
  paired is the one in the owner's hand.

## 9. Test vectors

[`vectors/v2.json`](vectors/v2.json) — fixed keys, exact envelope bytes, and
expected bodies for: an unlock request with challenge and response key, the
response to it carrying the HMAC answer, a PSK pairing request with its
confirmation code, and the pairing response that answers it, with the
proof its body carries and both confirmation codes of the pairing. The
approval response case gives the response key
(`response_key.secret`, `.public`, `.kid`), the window of the request it
answers, and the requester's identity keys, which must **not** open it.
`cargo run --example gen-vectors` writes the file again, but not byte for
byte: the three HPKE envelopes get a new random ephemeral key each time,
and only the PSK pairing request comes out the same. So the committed file
is the reference, and a run replaces it. The vectors hold no
passkey-signed envelope (signature kind 2), no `reveal` and no
`remove_key` request. Cross-implementation
tests (Swift, JS) open these exact envelopes — no shared code required.

## 10. Implementation notes

- `#![forbid(unsafe_code)]`; zeroize on keys, bodies, and HPKE secrets.
- `open()` order: version → freshness → sender pinning → signature →
  AEAD → body consistency → replay record (never before verification).
  `open_response()` runs the same order with the request's response key as
  the recipient and the decision-time rules of §4 for freshness; it is the
  only function that opens an `approval_response`.
- A `ResponseKey` zeroizes its scalar on drop and prints nothing of it.
- Decode limits (header 4 KiB, enc 1 KiB, ct 1 MiB) cap hostile allocations.
- Keys, nonces, ids and secrets are drawn from caller-provided RNGs. The
  exception is HPKE's ephemeral key: the HPKE library draws it from the
  operating system's generator when it seals.
- `rand` 0.8 at the API boundary (matches the CLI); p256 0.14 shares one
  version with the hpke-rs backend.
