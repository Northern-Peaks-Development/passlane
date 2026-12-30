# passlane-approval

Message format and crypto for the [passlane](https://github.com/Northern-Peaks-Development/passlane)
approval protocol — the shared implementation behind **phone-as-key** vault
unlocking and **agent approvals**.

Self-contained, end-to-end-encrypted, one-shot envelopes over untrusted
relays (QR/link now, BLE and CloudKit later). No keepass-ng dependency, no
I/O, no CLI concepts: the CLI, the session agent, and — via UniFFI — the iOS
app and the static approval page all speak this one wire format.

- **Spec**: [SPEC.md](SPEC.md) — wire format, pairing, freshness, threat
  model, and the decision records: HPKE versus Noise, and the one-time
  response key every approval request carries.
- **Crypto**: RFC 9180 HPKE (`DHKEM(P-256)` + `HKDF-SHA256` +
  `AES-256-GCM`) via [hpke-rs](https://crates.io/crates/hpke-rs); ECDSA
  P-256 sender signatures (Secure-Enclave- and WebAuthn-compatible); HKDF
  PSK mode for pairing. An approval response is sealed to a one-time key
  from its request (`ResponseKey`, `seal_response`, `open_response`) and is
  never opened with an identity key.
- **Version**: envelope version 2. Envelopes of any other version are
  refused at parse; there is no fallback (SPEC §3, "Versions").
- **Vectors**: [`vectors/v2.json`](vectors/v2.json) — consumed by the
  Swift/JS ports. `cargo run --example gen-vectors` writes a new file, with
  new HPKE envelopes: it does not reproduce the committed bytes (SPEC §9).

```sh
cargo test                # unit + property + flow + vector tests
cargo run --example gen-vectors
```

Tracking: [passlane#49](https://github.com/Northern-Peaks-Development/passlane/issues/49).
License: GPL-3.0-or-later.
