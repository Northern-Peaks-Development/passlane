// The page's test suite — pure logic, no DOM, runnable in node
// (tests/run.mjs) and in the browser (test.html). It proves the wasm-free
// protocol layer composes DHKEM exactly as SPEC §3 specifies by opening
// the crate's committed cross-implementation vectors
// (crates/passlane-approval/vectors/v2.json), and by sealing envelopes
// the Rust side opens (tests/fixtures/, verified by the CLI's Rust tests).

import * as cbor from "./cbor.js";
import * as hpke from "./hpke.js";
import * as envelope from "./envelope.js";
import {
  concat,
  ecdsaDerToRaw,
  ecdsaRawToDer,
  fromBase64Url,
  fromHex,
  sha256,
  toBase64Url,
  toHex,
  utf8,
} from "./lib.js";

const CASES = new Map();
let passed = 0;
let failed = 0;

function test(name, fn) {
  CASES.set(name, fn);
}

export function suite() {
  return [...CASES.keys()];
}

export async function runTests() {
  const results = [];
  for (const [name, fn] of CASES) {
    try {
      await fn();
      passed++;
      results.push({ name, ok: true });
    } catch (e) {
      failed++;
      results.push({ name, ok: false, error: e.message });
    }
  }
  return { passed, failed, results };
}

function eq(actual, expected, what) {
  const a = show(actual);
  const b = show(expected);
  if (a !== b) throw new Error(`${what}: expected ${b}, got ${a}`);
}

/** Stable, key-order-insensitive serialization for deep comparisons. */
function show(value) {
  if (value instanceof Uint8Array) return `0x${toHex(value)}`;
  if (Array.isArray(value)) return `[${value.map(show).join(",")}]`;
  if (value && typeof value === "object") {
    const keys = Object.keys(value).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${show(value[k])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

// -- codecs ------------------------------------------------------------------

test("base64url: RFC 4648 §5 vectors (unpadded)", () => {
  eq(toBase64Url(new Uint8Array(0)), "", "empty");
  eq(toBase64Url(utf8("f")), "Zg", "f");
  eq(toBase64Url(utf8("fo")), "Zm8", "fo");
  eq(toBase64Url(utf8("foo")), "Zm9v", "foo");
  eq(toBase64Url(utf8("foob")), "Zm9vYg", "foob");
  eq(toBase64Url(utf8("fooba")), "Zm9vYmE", "fooba");
  eq(toBase64Url(utf8("foobar")), "Zm9vYmFy", "foobar");
  for (const [plain, enc] of [
    ["f", "Zg"],
    ["foobar", "Zm9vYmFy"],
  ]) {
    eq(fromBase64Url(enc), utf8(plain), `decode ${enc}`);
  }
});

test("base64url: rejects padding and standard alphabet", () => {
  let threw = 0;
  for (const bad of ["Zg==", "Zg=", "Zm9v+", "A"]) {
    try {
      fromBase64Url(bad);
    } catch {
      threw++;
    }
  }
  if (threw !== 4) throw new Error("invalid input must be rejected");
});

test("hex: roundtrip and rejection", () => {
  for (const n of [0, 1, 20, 32, 65]) {
    const bytes = new Uint8Array(n).map((_, i) => i * 37);
    eq(toHex(bytes).length, 2 * n, `length ${n}`);
    eq(fromHex(toHex(bytes)), bytes, `roundtrip ${n}`);
  }
  let threw = 0;
  for (const bad of ["AB", "0", "0g"]) {
    try {
      fromHex(bad);
    } catch {
      threw++;
    }
  }
  if (threw !== 3) throw new Error("invalid hex must be rejected");
});

test("ecdsaRawToDer: canonical DER with sign padding", () => {
  const raw = new Uint8Array(64);
  raw[0] = 0xff; // forces the 0x00 INTEGER pad on r
  raw.fill(0x7f, 32);
  const der = ecdsaRawToDer(raw);
  // 30 45 02 21 00 ff..(32) 02 1f 7f..(31)  — leading 0x7f stays, so 0x00
  // pad only applies where the high bit is set. 0x7f*32 has no leading
  // zero bytes, so s is 02 20 7f*32.
  const expected = concat(
    new Uint8Array([0x30, 0x45, 0x02, 0x21, 0x00]),
    raw.subarray(0, 32),
    new Uint8Array([0x02, 0x20]),
    raw.subarray(32),
  );
  eq(der, expected, "DER structure");
});

test("ecdsaDerToRaw inverts ecdsaRawToDer", () => {
  // Round-trip both padded and short-integer shapes; WebCrypto verify
  // needs the raw form the inverse produces.
  const cases = [
    [0xff, 0x7f], // padded r, plain s
    [0x01, 0xff], // plain r, padded s
    [0x80, 0x80], // both padded
  ];
  for (const [rHead, sHead] of cases) {
    const raw = new Uint8Array(64);
    raw[0] = rHead;
    raw.fill(rHead, 1, 32);
    raw[32] = sHead;
    raw.fill(sHead, 33, 64);
    eq(ecdsaDerToRaw(ecdsaRawToDer(raw)), raw, `roundtrip r=${rHead} s=${sHead}`);
  }
  // Garbage is rejected, not coerced.
  let threw = 0;
  for (const bad of [new Uint8Array(0), new Uint8Array([0x30, 0x02, 0x02, 0x01])]) {
    try {
      ecdsaDerToRaw(bad);
    } catch {
      threw++;
    }
  }
  if (threw !== 2) throw new Error("malformed DER must be rejected");
});

// -- CBOR --------------------------------------------------------------------

test("cbor: decodes a COSE ES256 key", () => {
  // {1:2, 3:-7, -1:1, -2: x32, -3: y32}
  const bytes = concat(
    new Uint8Array([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]),
    new Uint8Array(32).fill(0x11),
    new Uint8Array([0x22, 0x58, 0x20]),
    new Uint8Array(32).fill(0x22),
  );
  const [map, consumed] = cbor.decode(bytes);
  eq(consumed, bytes.length, "consumed all");
  eq(map.get(1), 2, "kty");
  eq(map.get(3), -7, "alg");
  eq(map.get(-1), 1, "crv");
  eq(map.get(-2), new Uint8Array(32).fill(0x11), "x");
  eq(map.get(-3), new Uint8Array(32).fill(0x22), "y");
});

test("cbor: authenticator data parsing (fixed offsets)", () => {
  const rpIdHash = fromHex(
    "6f9f90a1eec3636b05ce104cf6c8a0a99a83b17c55e2b6c2cc9b3d3c7cd67c26",
  ); // arbitrary fixed bytes; parsing does not check the hash
  const authData = concat(rpIdHash, new Uint8Array([0x01, 0, 0, 0, 0])); // UP only
  const parsed = cbor.parseAuthenticatorData(authData);
  eq(parsed.rpIdHash, rpIdHash, "rp id hash");
  if (parsed.attestedCredentialData !== null) throw new Error("no AT flag, no ACD");
  if (!cbor.userPresent(authData)) throw new Error("UP flag");

  // Truncated attested credential data fails with a clear error.
  let threw = null;
  try {
    cbor.parseAuthenticatorData(concat(rpIdHash, new Uint8Array([0x41, 0, 0, 0, 0])));
  } catch (e) {
    threw = e.message;
  }
  if (!threw?.includes("attested credential data")) throw new Error(`expected clear error, got ${threw}`);
});

test("cbor: rejects truncated input instead of clamping", () => {
  // [0x42, 0x11]: a byte string claiming 17 bytes with one present — JS
  // slice() would clamp to a short string; decoding must refuse.
  let threw = null;
  try {
    cbor.decode(new Uint8Array([0x42, 0x11]));
  } catch (e) {
    threw = e.message;
  }
  if (!threw?.includes("truncated")) throw new Error(`byte string: ${threw}`);

  // [0xa1, 0x01]: map(1) with a key but no value — the value read is out
  // of bounds and must error, not fabricate.
  threw = null;
  try {
    cbor.decode(new Uint8Array([0xa1, 0x01]));
  } catch (e) {
    threw = e.message;
  }
  if (threw === null) throw new Error("map without value must fail");

  // A truncated item header (8-byte length prefix cut short).
  threw = null;
  try {
    cbor.decode(new Uint8Array([0x1b, 0xff]));
  } catch (e) {
    threw = e.message;
  }
  if (!threw?.includes("truncated")) throw new Error(`header: ${threw}`);

  // An oversized declared container with no elements present
  // (array(5), nothing follows).
  threw = null;
  try {
    cbor.decode(new Uint8Array([0x99, 0x00, 0x05]));
  } catch (e) {
    threw = e.message;
  }
  if (threw === null) throw new Error("oversized array must fail");

  // Empty input.
  try {
    cbor.decode(new Uint8Array(0));
  } catch {
    /* expected */
  }

  // Deeply nested containers hit the depth limit instead of recursing
  // toward stack exhaustion.
  threw = null;
  try {
    const deep = new Uint8Array(100).fill(0x81); // array(1) x100
    cbor.decode(deep);
  } catch (e) {
    threw = e.message;
  }
  if (!threw?.includes("depth")) throw new Error(`deep nesting: ${threw}`);

  // The same limit must hold for the COSE key slot INSIDE authenticator
  // data (where credential public keys are parsed): a nested-bomb COSE
  // key must be rejected, not recursed into.
  threw = null;
  try {
    const rpIdHash = new Uint8Array(32).fill(0xaa);
    const bomb = new Uint8Array(100).fill(0x81); // array(1) x100
    const authData = concat(
      rpIdHash,
      new Uint8Array([0x41, 0, 0, 0, 0]), // UP | AT
      new Uint8Array(16), // aaguid
      new Uint8Array([0, 4]), // credential id length
      new Uint8Array(4), // credential id
      bomb,
    );
    cbor.parseAuthenticatorData(authData);
  } catch (e) {
    threw = e.message;
  }
  if (!threw?.includes("depth")) throw new Error(`nested COSE in authData: ${threw}`);
});

test("cbor: attested credential data and the COSE key slice", () => {
  const rpIdHash = new Uint8Array(32).fill(0xaa);
  const aaguid = new Uint8Array(16).fill(0xbb);
  const credentialId = new Uint8Array(8).fill(0xcc);
  const coseKey = concat(
    new Uint8Array([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]),
    new Uint8Array(32).fill(0x11),
    new Uint8Array([0x22, 0x58, 0x20]),
    new Uint8Array(32).fill(0x22),
  );
  const authData = concat(
    rpIdHash,
    new Uint8Array([0x41, 0, 0, 0, 0]), // UP|AT
    aaguid,
    new Uint8Array([0, credentialId.length]), // credential id length, BE
    credentialId,
    coseKey,
  );
  const parsed = cbor.parseAuthenticatorData(authData);
  const acd = parsed.attestedCredentialData;
  if (!acd) throw new Error("attested credential data expected");
  eq(acd.credentialId, credentialId, "credential id");
  eq(acd.credentialPublicKey, coseKey, "COSE key sliced verbatim");
});

// -- vectors: kid + envelope parse + HPKE open --------------------------------

/** The vectors document (injected by the runner). */
let vectors = null;
export function setVectors(doc) {
  vectors = doc;
}

function caseByName(name) {
  const c = vectors?.cases?.find((c) => c.name === name);
  if (!c) throw new Error(`vector case '${name}' missing`);
  return c;
}

test("vectors: key ids derive as the headers claim", async () => {
  const c = caseByName("approval_request_unlock");
  const pub = fromHex(c.sender_pin.enc_pub);
  eq(await hpke.kid("enc", pub), c.expected_header.skid, "skid");
});

test("vectors: envelope parses with exact header", () => {
  const c = caseByName("approval_request_unlock");
  const e = envelope.parseEnvelopeB64Url(c.envelope_base64url);
  eq(e.version, 2, "version");
  eq(e.msgType, 3, "type");
  eq(e.sigKind, 1, "sig kind");
  for (const [k, v] of Object.entries(c.expected_header)) {
    eq(e.header[k], v, `header.${k}`);
  }
  eq(e.enc.length, 65, "enc is the ephemeral public key");
});

/** Import a scalar (hex) as a non-extractable ECDH private key. */
async function importEcdhPrivate(hexScalar, publicSec1) {
  const d = fromHex(hexScalar);
  const jwk = {
    kty: "EC",
    crv: "P-256",
    x: toBase64Url(publicSec1.subarray(1, 33)),
    y: toBase64Url(publicSec1.subarray(33, 65)),
    d: toBase64Url(d),
  };
  return crypto.subtle.importKey("jwk", jwk, { name: "ECDH", namedCurve: "P-256" }, false, [
    "deriveBits",
  ]);
}

test("vectors: page opens the CLI's approval request (DHKEM over WebCrypto)", async () => {
  const c = caseByName("approval_request_unlock");
  const e = envelope.parseEnvelopeB64Url(c.envelope_base64url);
  // The recipient (the approver) has this public key: the sibling case's
  // sender pin describes the same party.
  const recipientPub = fromHex(caseByName("approval_response_with_secret").sender_pin.enc_pub);
  const priv = await importEcdhPrivate(c.recipient.enc_secret, recipientPub);
  const plaintext = await hpke.hpkeOpen(
    e.enc,
    priv,
    recipientPub,
    e.msgType,
    e.aad,
    e.ct,
  );
  const body = JSON.parse(new TextDecoder().decode(plaintext));
  eq(body, c.body, "decrypted body equals the vector body");
});

test("vectors: the page verifies the CLI's request signature", async () => {
  // HPKE base mode does not authenticate the sender; the page checks the
  // ECDSA signature over the transcript against the CLI verifying key
  // pinned at enrollment (sender_pin.sig_pub) before showing anything
  // actionable.
  const c = caseByName("approval_request_unlock");
  const e = envelope.parseEnvelopeB64Url(c.envelope_base64url);
  const verify = async (pubHex) => {
    const key = await crypto.subtle.importKey(
      "raw",
      fromHex(pubHex),
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    return crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      ecdsaDerToRaw(e.sig),
      e.transcript,
    );
  };
  if (!(await verify(c.sender_pin.sig_pub))) throw new Error("genuine CLI signature must verify");
  // The approver's own key (or any other) must not verify it.
  const other = caseByName("approval_response_with_secret").sender_pin.sig_pub;
  if (await verify(other)) throw new Error("a foreign key must not verify the request");
});

test("vectors: the response opens with the request's response key", async () => {
  const c = caseByName("approval_response_with_secret");
  const e = envelope.parseEnvelopeB64Url(c.envelope_base64url);
  const responsePub = fromHex(c.response_key.public);
  eq(await hpke.kid("rsp", responsePub), c.response_key.kid, "kid('rsp', key)");
  eq(e.header.rkid, c.response_key.kid, "the header names the response key");
  // The request carried exactly this key.
  eq(caseByName("approval_request_unlock").body.response_key, c.response_key.public, "request");
  const priv = await importEcdhPrivate(c.response_key.secret, responsePub);
  const plaintext = await hpke.hpkeOpen(e.enc, priv, responsePub, e.msgType, e.aad, e.ct);
  const body = JSON.parse(new TextDecoder().decode(plaintext));
  eq(body, c.body, "decrypted body equals the vector body");
});

test("vectors: the requester's identity key does not open the response", async () => {
  const c = caseByName("approval_response_with_secret");
  const e = envelope.parseEnvelopeB64Url(c.envelope_base64url);
  const identityPub = fromHex(caseByName("approval_request_unlock").sender_pin.enc_pub);
  const identity = await importEcdhPrivate(c.requester.enc_secret, identityPub);
  // Both ways of trying: as the key it is, and claiming to be the
  // response key.
  for (const claimed of [identityPub, fromHex(c.response_key.public)]) {
    let opened = false;
    try {
      await hpke.hpkeOpen(e.enc, identity, claimed, e.msgType, e.aad, e.ct);
      opened = true;
    } catch {
      // expected
    }
    if (opened) throw new Error("the identity key must not open a response");
  }
});

test("an envelope of another version is refused at parse", () => {
  const c = caseByName("approval_request_unlock");
  const bytes = fromBase64Url(c.envelope_base64url);
  for (const other of [1, 3]) {
    const copy = new Uint8Array(bytes);
    copy[4] = other;
    let error = null;
    try {
      envelope.parseEnvelope(copy);
    } catch (e) {
      error = e;
    }
    if (!(error instanceof envelope.UnsupportedVersionError)) {
      throw new Error(`version ${other} must be refused as unsupported, got ${error}`);
    }
    eq(error.got, other, "the refused version");
    eq(error.supported, 2, "the supported version");
  }
});

test("a request's response key: well-formed or nothing", () => {
  const good = caseByName("approval_request_unlock").body.response_key;
  eq(envelope.responseKeyBytes({ response_key: good }).length, 65, "65 bytes");
  for (const bad of [
    undefined,
    "",
    good.slice(2), // short
    good.toUpperCase(),
    "02" + good.slice(2, 66), // compressed
    "05" + good.slice(2), // not an uncompressed point
    42,
  ]) {
    if (envelope.responseKeyBytes({ response_key: bad }) !== null) {
      throw new Error(`a malformed response key must be refused: ${bad}`);
    }
  }
  if (envelope.responseKeyBytes({}) !== null) throw new Error("a missing key is refused");
});

test("a response is never built without a response key", async () => {
  const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, [
    "deriveBits",
  ]);
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const base = {
    rid: "d13451de7160efa2b23076fd782de967",
    senderKid: "0011223344556677",
    decision: "Allow",
    scope: { kind: "once" },
    seal: hpke.hpkeSeal,
    now: 1_760_000_000,
  };
  for (const missing of [{}, { responseKeySec1: pub.subarray(0, 33) }]) {
    let threw = false;
    try {
      await envelope.buildApprovalResponse({ ...base, ...missing });
    } catch {
      threw = true;
    }
    if (!threw) throw new Error("a response without its response key must not be built");
  }
  // The recipient id is derived from the key the response is sealed to;
  // a caller cannot name another one.
  const built = await envelope.buildApprovalResponse({
    ...base,
    responseKeySec1: pub,
    responseKid: "ffffffffffffffff",
  });
  eq(built.header.rkid, await hpke.kid("rsp", pub), "rkid is kid('rsp', key)");
  eq(
    envelope.parseEnvelope(built.framedBytes).header.rkid,
    built.header.rkid,
    "the framed header carries it",
  );
});

test("seal→open roundtrip with fresh keys", async () => {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  );
  const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const message = utf8(JSON.stringify({ type: "approval_response", decision: "Allow" }));
  const [enc, ct] = await hpke.hpkeSeal(pub, 4, utf8("aad-test"), message);
  const priv = pair.privateKey;
  const opened = await hpke.hpkeOpen(enc, priv, pub, 4, utf8("aad-test"), ct);
  eq(opened, message, "roundtrip");
  // AAD binding: wrong AAD fails.
  let threw = false;
  try {
    await hpke.hpkeOpen(enc, priv, pub, 4, utf8("aad-other"), ct);
  } catch {
    threw = true;
  }
  if (!threw) throw new Error("wrong AAD must fail");
});

// -- the response builder (what the approve page produces) --------------------

test("response envelope: framing, challenge stability, rid echo", async () => {
  const cliPair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  );
  const cliPub = new Uint8Array(await crypto.subtle.exportKey("raw", cliPair.publicKey));
  const pagePair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  );
  const pagePub = new Uint8Array(await crypto.subtle.exportKey("raw", pagePair.publicKey));
  const rid = "d13451de7160efa2b23076fd782de967"; // vector request id

  const built = await envelope.buildApprovalResponse({
    rid,
    senderKid: await hpke.kid("enc", pagePub),
    decision: "Allow",
    scope: { kind: "once" },
    responseKeySec1: cliPub,
    seal: hpke.hpkeSeal,
    now: 1_760_000_000,
    ttl: 300,
    nonceHex: "ea9f11f8dfb0ca08a8810f9ea39c3a6a",
  });

  // Placeholder framing parses, and the challenge is the transcript hash.
  const parsed = envelope.parseEnvelope(built.framedBytes);
  eq(parsed.header.rid, rid, "rid echo");
  eq(parsed.msgType, 4, "type");
  eq(parsed.sigKind, 2, "sig kind 2");
  eq(parsed.sig, utf8(JSON.stringify(envelope.emptyAssertion())), "placeholder sig");
  eq(built.challenge, await envelope.webauthnChallenge(parsed), "challenge stability");

  // Attach an assertion: the framing stays valid, transcript unchanged.
  const final = envelope.attachAssertion(
    built.transcript,
    envelope.assertionToJson({
      authenticator_data: "YXV0aERhdGE",
      client_data_json: "Y2xpZW50RGF0YQ",
      signature: "c2ln",
    }),
  );
  const finalParsed = envelope.parseEnvelope(final);
  eq(finalParsed.transcript, parsed.transcript, "transcript unchanged by the assertion");
  eq(finalParsed.header, parsed.header, "header unchanged");

  // The CLI (holder of cliPair) can decrypt the body.
  const body = JSON.parse(
    new TextDecoder().decode(
      await hpke.hpkeOpen(
        finalParsed.enc,
        cliPair.privateKey,
        cliPub,
        4,
        finalParsed.aad,
        finalParsed.ct,
      ),
    ),
  );
  eq(body, { type: "approval_response", decision: "Allow", scope: { kind: "once" } }, "body");
});

// -- the full mocked approval (page side), also used for the fixture ----------

/**
 * Run the page side of an approval with a WebCrypto ECDSA key standing in
 * for the passkey (exactly the mock the Rust tests use). Produces the
 * final response envelope, sealed to `responseKeySec1` — the one-time
 * key the request carried.
 */
export async function mockedApprovalResponse({
  pagePrivateScalarHex,
  pagePublicSec1,
  responseKeySec1,
  rid,
  decision,
  origin,
  rpId,
  now,
  nonceHex,
  passkeyJwk, // optional: reuse an enrolled "passkey" instead of a fresh one
}) {
  const priv = await importEcdhPrivate(pagePrivateScalarHex, pagePublicSec1);
  const built = await envelope.buildApprovalResponse({
    rid,
    senderKid: await hpke.kid("enc", pagePublicSec1),
    decision,
    scope: { kind: "once" },
    responseKeySec1,
    seal: hpke.hpkeSeal,
    now,
    ttl: 300,
    nonceHex,
  });

  // The passkey stand-in signs authenticator_data || SHA-256(client_data).
  const passkey = passkeyJwk
    ? await crypto.subtle.importKey(
        "jwk",
        passkeyJwk,
        { name: "ECDSA", namedCurve: "P-256" },
        false,
        ["sign"],
      )
    : await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
        "sign",
        "verify",
      ]);
  const passkeyPub = passkeyJwk
    ? concat(
        new Uint8Array([0x04]),
        fromBase64Url(passkeyJwk.x),
        fromBase64Url(passkeyJwk.y),
      )
    : new Uint8Array(await crypto.subtle.exportKey("raw", passkey.publicKey));
  const passkeyPrivate = passkeyJwk ? passkey : passkey.privateKey;
  const rpHash = await sha256(utf8(rpId));
  const authData = concat(rpHash, new Uint8Array([0x01, 0, 0, 0, 0])); // UP
  const clientDataJson = JSON.stringify({
    type: "webauthn.get",
    challenge: built.challenge,
    origin,
  });
  const signatureRaw = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      passkeyPrivate,
      concat(authData, await sha256(utf8(clientDataJson))),
    ),
  );
  const finalBytes = envelope.attachAssertion(
    built.transcript,
    envelope.assertionToJson({
      authenticator_data: toBase64Url(authData),
      client_data_json: toBase64Url(utf8(clientDataJson)),
      signature: toBase64Url(ecdsaRawToDer(signatureRaw)),
    }),
  );
  return {
    envelopeBase64Url: toBase64Url(finalBytes),
    passkeyPublicSec1Hex: toHex(passkeyPub),
    body: JSON.parse(built.bodyJson),
  };
}

test("mocked approval: JS produces a response the same JS framing accepts", async () => {
  const responseKey = caseByName("approval_response_with_secret").response_key.public;
  const page = caseByName("approval_response_with_secret").sender_pin.enc_pub; // iphone = page
  const out = await mockedApprovalResponse({
    pagePrivateScalarHex: caseByName("approval_response_with_secret").sender.enc_secret,
    pagePublicSec1: fromHex(page),
    responseKeySec1: fromHex(responseKey),
    rid: "d13451de7160efa2b23076fd782de967",
    decision: "Allow",
    origin: "https://approve.passlane.test",
    rpId: "approve.passlane.test",
    now: 1_760_000_050,
    nonceHex: "11223344556677881122334455667788",
  });
  const parsed = envelope.parseEnvelopeB64Url(out.envelopeBase64Url);
  eq(parsed.sigKind, 2, "webauthn sig kind");
  if (out.passkeyPublicSec1Hex.length !== 130) throw new Error("passkey pub must be SEC1 hex");
});

test("response envelope: an answer rides the encrypted body", async () => {
  const cliPair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  );
  const cliPub = new Uint8Array(await crypto.subtle.exportKey("raw", cliPair.publicKey));
  const pagePair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  );
  const pagePub = new Uint8Array(await crypto.subtle.exportKey("raw", pagePair.publicKey));
  const rid = "d13451de7160efa2b23076fd782de967";
  const answerHex = "77".repeat(20);

  const built = await envelope.buildApprovalResponse({
    rid,
    senderKid: await hpke.kid("enc", pagePub),
    decision: "Allow",
    scope: { kind: "once" },
    response: answerHex,
    responseKeySec1: cliPub,
    seal: hpke.hpkeSeal,
    now: 1_760_000_000,
    ttl: 300,
    nonceHex: "ea9f11f8dfb0ca08a8810f9ea39c3a6a",
  });
  const parsed = envelope.parseEnvelope(built.framedBytes);
  const body = JSON.parse(
    new TextDecoder().decode(
      await hpke.hpkeOpen(parsed.enc, cliPair.privateKey, cliPub, 4, parsed.aad, parsed.ct),
    ),
  );
  eq(body.response, answerHex, "the answer is in the body");

  // A body without an answer stays exactly as it was (optional field).
  const bare = await envelope.buildApprovalResponse({
    rid,
    senderKid: await hpke.kid("enc", pagePub),
    decision: "Deny",
    scope: { kind: "once" },
    responseKeySec1: cliPub,
    seal: hpke.hpkeSeal,
    now: 1_760_000_000,
    ttl: 300,
    nonceHex: "11223344556677881122334455667788",
  });
  eq(
    bare.bodyJson,
    '{"type":"approval_response","decision":"Deny","scope":{"kind":"once"}}',
    "no stray field",
  );

  // Malformed answers are refused at build time, not on the wire.
  for (const bad of ["ZZ".repeat(20), "77".repeat(19), "77".repeat(21), 42]) {
    let threw = 0;
    try {
      await envelope.buildApprovalResponse({
        rid,
        senderKid: await hpke.kid("enc", pagePub),
        decision: "Allow",
        scope: { kind: "once" },
        response: bad,
        responseKeySec1: cliPub,
        seal: hpke.hpkeSeal,
        now: 1_760_000_000,
        ttl: 300,
        nonceHex: "11223344556677881122334455667789",
      });
    } catch {
      threw++;
    }
    if (!threw) throw new Error(`a bad answer must be refused: ${bad}`);
  }
});

const { describeBody, isKeyOperation, keyRequestMessage } = await import("./approve.js");

// -- the page's answer is sealed to the request's response key ----------------

test("respond: sealed to the request's response key, not to the computer's key", async () => {
  const { respond } = await import("./approve.js");
  const gen = () =>
    crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const raw = async (pair) => new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const cli = await gen(); // the computer's long-lived key, as the page pinned it
  const oneTime = await gen(); // the key this one request carried
  const cliPub = await raw(cli);
  const oneTimePub = await raw(oneTime);
  const record = {
    rkid: "0011223344556677",
    credentialId: new Uint8Array(8),
    cliPublicSec1: cliPub,
  };
  const request = { header: { rid: "d13451de7160efa2b23076fd782de967" } };
  const assert = async () => ({
    authenticatorData: new Uint8Array(37).buffer,
    clientDataJSON: utf8("{}").buffer,
    signature: new Uint8Array(8).buffer,
  });

  for (const decision of ["allow", "deny"]) {
    const blob = await respond({
      envelope: request,
      record,
      decision,
      assert,
      responseKey: oneTimePub,
    });
    const e = envelope.parseEnvelopeB64Url(blob);
    eq(e.header.rkid, await hpke.kid("rsp", oneTimePub), "rkid names the response key");
    eq(e.header.rid, request.header.rid, "rid echo");
    const body = JSON.parse(
      new TextDecoder().decode(
        await hpke.hpkeOpen(e.enc, oneTime.privateKey, oneTimePub, 4, e.aad, e.ct),
      ),
    );
    eq(body.decision, decision === "allow" ? "Allow" : { Deny: {} }, "the decision");
    eq(Object.keys(body).sort(), ["decision", "scope", "type"], "a decision and nothing else");
    // The computer's long-lived key opens nothing.
    for (const claimed of [cliPub, oneTimePub]) {
      let opened = false;
      try {
        await hpke.hpkeOpen(e.enc, cli.privateKey, claimed, 4, e.aad, e.ct);
        opened = true;
      } catch {
        // expected
      }
      if (opened) throw new Error("the computer's identity key must not open the answer");
    }
  }

  // Without the request's key there is no answer at all — no fallback
  // to the pinned key.
  for (const responseKey of [undefined, null, cliPub.subarray(0, 33)]) {
    let threw = false;
    try {
      await respond({ envelope: request, record, decision: "allow", assert, responseKey });
    } catch {
      threw = true;
    }
    if (!threw) throw new Error("no response key, no response");
  }
});

test("a request's response key must be a point on the curve", async () => {
  const { usableResponseKey } = await import("./approve.js");
  const good = caseByName("approval_request_unlock").body.response_key;
  eq((await usableResponseKey({ response_key: good })).length, 65, "a real key");
  // Well-formed hex that is not a curve point.
  const offCurve = "04" + "00".repeat(31) + "01" + "00".repeat(31) + "01";
  eq(await usableResponseKey({ response_key: offCurve }), null, "off the curve");
  eq(await usableResponseKey({}), null, "missing");
  eq(await usableResponseKey({ response_key: good.slice(0, 128) }), null, "short");
});

test("a link in another protocol version says which side to update", async () => {
  const { versionMismatchMessage } = await import("./approve.js");
  const older = versionMismatchMessage(1, 2);
  if (!older.includes("Update passlane on the computer")) throw new Error(older);
  if (!older.includes("Nothing was answered")) throw new Error(older);
  const newer = versionMismatchMessage(3, 2);
  if (!newer.includes("Reload this page")) throw new Error(newer);
  if (!newer.includes("Nothing was answered")) throw new Error(newer);
});

// -- what the page answers (passlane#149) ---------------------------------------

test("approve page: a request for a vault's key gets the fixed message", () => {
  for (const kind of ["unlock", "save", "enroll_key", "remove_key"]) {
    if (!isKeyOperation({ kind })) throw new Error(kind);
    // Such a request is never described as something to decide.
    let threw = false;
    try {
      describeBody({
        type: "approval_request",
        vault_id: "work",
        vault_name: "work",
        operation: { kind },
        requester: "anssi@macbook",
        scope: { kind: "once" },
        challenge: "5a".repeat(32),
      });
    } catch {
      threw = true;
    }
    if (!threw) throw new Error(`${kind} must not get an approval card`);
  }
  for (const operation of [{ kind: "reveal" }, { kind: "weird" }, {}, null, undefined]) {
    if (isKeyOperation(operation)) throw new Error(JSON.stringify(operation));
  }
  const message = keyRequestMessage();
  for (const part of ["approves reveals only", "held by the Passlane app", "Nothing was answered"]) {
    if (!message.includes(part)) throw new Error(`missing '${part}': ${message}`);
  }
  // One text for all three: it shows nothing of the request.
  eq(keyRequestMessage(), message);
});

test("approve page: the card describes a reveal", () => {
  const body = {
    type: "approval_request",
    vault_id: "work",
    vault_name: "work",
    operation: { kind: "reveal", entry: "github.com", field: "password" },
    requester: "anssi@macbook",
    scope: { kind: "once" },
  };
  eq(describeBody(body), {
    op: "Reveal the password of 'github.com'",
    scope: "single approval",
    requester: "anssi@macbook",
    vault: "work",
  });
  eq(describeBody({ ...body, scope: { kind: "timed", seconds: 900 } }).scope, "reusable for 900s");
  let threw = false;
  try {
    describeBody({ ...body, type: "approval_response" });
  } catch {
    threw = true;
  }
  if (!threw) throw new Error("only an approval request is described");
});

// -- vault keys an earlier version stored (passlane#149) -------------------------

const retired = await import("./retired-keys.js");

/** A record as an earlier version of the page could have left it. */
function recordWithKeys() {
  return {
    rkid: "r1",
    label: "cli-aaaa",
    encPrivate: { type: "private" },
    encPub: new Uint8Array([4, 1]),
    cliPublicSec1: new Uint8Array([4, 2]),
    cliSigPubSec1: new Uint8Array([4, 3]),
    credentialId: new Uint8Array([1, 2, 3]),
    createdAt: 1000,
    keys: {
      v1: { vault: "v1", vaultName: "work", key: { type: "secret" }, id: "g1" },
      v2: { vault: "v2", key: { type: "secret" }, id: "g2" },
    },
    staged: {
      // A list of outstanding keys, and the older single-key shape.
      v1: [{ vaultName: "work", id: "g3" }, { vaultName: "work (new)", id: "g4" }],
      v3: { vaultName: "home", id: "g5" },
    },
  };
}

test("stored keys: the vaults are named once each, from held and outstanding keys", () => {
  eq(retired.storedVaultNames(recordWithKeys()), ["work", "vault v2…", "work (new)", "home"]);
  eq(retired.storedVaultNames({ rkid: "r" }), []);
  eq(retired.storedVaultNames({ rkid: "r", keys: {}, staged: {} }), []);
  // A stored name is shown as one line of bounded length.
  const long = { keys: { v: { vaultName: `a\nb ${"x".repeat(200)}` } } };
  const [name] = retired.storedVaultNames(long);
  if (name.includes("\n")) throw new Error("a line break reached the notice");
  eq(Array.from(name).length, retired.NAME_LIMIT + 1, "cut, with an ellipsis");
});

test("stored keys: removal leaves the rest of the record as it was", () => {
  const record = recordWithKeys();
  const next = retired.withoutVaultKeys(record);
  eq("keys" in next, false, "no held keys");
  eq("staged" in next, false, "no outstanding keys");
  eq(retired.holdsVaultKeys(next), false);
  for (const field of [
    "rkid",
    "label",
    "encPrivate",
    "encPub",
    "cliPublicSec1",
    "cliSigPubSec1",
    "credentialId",
    "createdAt",
  ]) {
    eq(next[field], record[field], field);
  }
  eq(next.removedVaultKeys, ["work", "vault v2…", "work (new)", "home"]);
  // Pure: the record passed in still has its keys.
  eq(Object.keys(record.keys), ["v1", "v2"]);
  // A record without keys comes back as it is, and gets no list.
  const clean = { rkid: "r2", credentialId: new Uint8Array([9]) };
  eq(retired.withoutVaultKeys(clean), clean);
  // Empty containers are removed without a notice.
  const empty = retired.withoutVaultKeys({ rkid: "r3", keys: {}, staged: {} });
  eq(empty, { rkid: "r3" });
  // Names already waiting to be shown are kept.
  const again = retired.withoutVaultKeys({
    rkid: "r4",
    removedVaultKeys: ["old"],
    keys: { v: { vaultName: "work" } },
  });
  eq(again.removedVaultKeys, ["old", "work"]);
});

test("stored keys: the notice names the vaults and the way back", () => {
  const one = retired.removalNotice(["work"]);
  for (const part of [
    "no longer holds vault keys",
    "The key it held in this browser for 'work' was deleted",
    "held by the Passlane app",
    "recovery sheet of the vault",
    "'passlane --vault <name> hwkey remove --secret'",
    "'passlane --vault <name> hwkey add --phone'",
    "(<name> is the vault's name on that computer)",
  ]) {
    if (!one.includes(part)) throw new Error(`missing '${part}': ${one}`);
  }
  const two = retired.removalNotice(["work", "home"]);
  if (!two.includes("The keys it held in this browser for 'work', 'home' were deleted")) {
    throw new Error(two);
  }
  if (!two.includes("recovery sheet of each vault")) throw new Error(two);
});

test("stored keys: deleted on load, shown until acknowledged", async () => {
  const records = new Map(
    [recordWithKeys(), { rkid: "r2", credentialId: new Uint8Array([9]) }].map((r) => [r.rkid, r]),
  );
  const writes = [];
  const store = {
    list: async () => [...records.values()],
    mutate: async (rkid, fn) => {
      const next = fn(records.get(rkid));
      if (next) {
        records.set(rkid, next);
        writes.push(rkid);
      }
    },
  };
  eq(await retired.removeStoredKeys(store), ["work", "vault v2…", "work (new)", "home"]);
  eq(writes, ["r1"], "only the record that held keys is rewritten");
  eq(retired.holdsVaultKeys(records.get("r1")), false);
  eq(records.get("r1").credentialId, new Uint8Array([1, 2, 3]), "the enrollment stays");
  // A reload before the notice was acknowledged shows it again, and
  // writes nothing.
  eq(await retired.removeStoredKeys(store), ["work", "vault v2…", "work (new)", "home"]);
  eq(writes, ["r1"]);
  eq(retired.namesToShow([...records.values()]).length, 4);

  await retired.acknowledgeRemoval(store);
  eq("removedVaultKeys" in records.get("r1"), false, "the list is cleared");
  eq(records.get("r1").rkid, "r1");
  eq(await retired.removeStoredKeys(store), [], "nothing left to show");
  eq(retired.acknowledged({ rkid: "r" }), { rkid: "r" });
});

test("stored keys: the notice is built on the page and goes away when acknowledged", async () => {
  const records = new Map([["r1", recordWithKeys()]]);
  const store = {
    list: async () => [...records.values()],
    mutate: async (rkid, fn) => {
      const next = fn(records.get(rkid));
      if (next) records.set(rkid, next);
    },
  };
  const element = () => ({
    children: [],
    listeners: {},
    removed: false,
    setAttribute() {},
    addEventListener(type, fn) {
      this.listeners[type] = fn;
    },
    append(...nodes) {
      this.children.push(...nodes);
    },
    prepend(node) {
      this.children.unshift(node);
    },
    remove() {
      this.removed = true;
    },
    querySelector: () => null,
  });
  const main = element();
  const doc = {
    getElementById: (id) => main.children.find((c) => c.id === id) ?? null,
    createElement: element,
    querySelector: (sel) => (sel === "main" ? main : null),
    body: main,
  };
  await retired.showRemovedKeysNotice(doc, store);
  const [box] = main.children;
  eq(box.id, "removed-keys");
  const [text, ok] = box.children;
  eq(text.textContent, retired.removalNotice(["work", "vault v2…", "work (new)", "home"]));
  eq(ok.textContent, retired.ACKNOWLEDGE_TITLE);
  // Shown once per page, however often it is asked for.
  await retired.showRemovedKeysNotice(doc, store);
  eq(main.children.length, 1);
  await ok.listeners.click();
  eq(box.removed, true);
  eq("removedVaultKeys" in records.get("r1"), false);

  // Without storage nothing is shown and nothing throws.
  const bare = element();
  await retired.showRemovedKeysNotice(
    { ...doc, querySelector: () => bare, getElementById: () => null },
    { list: async () => Promise.reject(new Error("no storage")), mutate: async () => {} },
  );
  eq(bare.children.length, 0);
});

// -- labeled, expiring responses (passlane#72) ----------------------------------

const { responseLabel, expiredResponseLabel, scheduleResponseExpiry, shortRid } = await import(
  "./approve.js"
);

test("approve page: a response is labeled with the request it answers", () => {
  const rid = "51d9af44c2b3e4d5f60718293a4b5c6d";
  eq(
    responseLabel(
      { operation: { kind: "reveal", entry: "github", field: "password" } },
      rid,
    ),
    `answers: REVEAL password of 'github' · 51d9af44…`,
  );
  // Two requests a person could mix up must be tellable apart by the label.
  const other = "fe523a8199b7c6d5e4f3021122334455";
  const reveal = { operation: { kind: "reveal", entry: "github", field: "password" } };
  const a = responseLabel(reveal, rid);
  const b = responseLabel(reveal, other);
  if (a === b) throw new Error("labels of different requests must differ");
  if (!a.includes("51d9af44") || !b.includes("fe523a81")) throw new Error(`${a} / ${b}`);
});

test("approve page: response labels survive short or absent ids", () => {
  eq(shortRid("51d9af44"), "51d9af44…");
  eq(shortRid(null), "…");
  eq(shortRid(undefined), "…");
  eq(
    responseLabel({ operation: { kind: "reveal", entry: "e", field: "password" } }, null),
    "answers: REVEAL password of 'e' · …",
  );
  eq(responseLabel({ vault_name: "w", operation: { kind: "weird" } }, "51d9af44…"), "answers: weird · 51d9af44…");
});

test("approve page: a lapsed response says it is no longer redeemable", () => {
  const label = expiredResponseLabel("answers: REVEAL password of 'github' · 51d9af44…");
  if (!label.startsWith("EXPIRED — answers: REVEAL password of 'github' · 51d9af44…")) throw new Error(label);
  if (!label.includes("no longer redeemable")) throw new Error(label);
  if (!label.includes("fresh request")) throw new Error(label);
});

test("approve page: response expiry fires at the request's deadline", () => {
  const now = 1_000;
  // Already lapsed: expires at once, no timer.
  let fired = 0;
  eq(scheduleResponseExpiry(now - 1, now, () => fired++), null);
  eq(fired, 1, "a lapsed request's response is expired immediately");
  // Live: scheduled with the exact remaining time, fires when run.
  let ran = null;
  const handle = scheduleResponseExpiry(
    now + 5,
    now,
    () => fired++,
    (fn, ms) => {
      ran = ms;
      return "timer-handle";
    },
  );
  eq(ran, 5_000, "the timer waits exactly the request's remaining life");
  eq(handle, "timer-handle");
  // Exactly at the deadline is already lapsed, not scheduled.
  eq(scheduleResponseExpiry(now, now, () => fired++, () => { throw new Error("no timer"); }), null);
  eq(fired, 2);
  // Fractional "now" (Date.now()/1000): the sub-second remainder is
  // kept, so the visual expiry never lags the true deadline by a
  // second — and never fires early either.
  let fractional = null;
  scheduleResponseExpiry(
    1_005,
    1_000.999,
    () => fired++,
    (fn, ms) => {
      fractional = ms;
      return null;
    },
  );
  eq(fractional, 4_001, "4000.1 ms rounds up, never truncates early");
});

// -- the handoff: copy with fallbacks, feedback, share (passlane#76) ------------

const { canShare, copyWithFallback, copyFeedback, wireHandoff } = await import("./lib.js");

test("handoff: copy tries the clipboard API, then selection copy, then gives up", async () => {
  const textarea = { value: "the-blob", selectCalls: 0, select() { this.selectCalls++; } };
  // API works: used alone.
  let apiText = null;
  eq(
    await copyWithFallback("the-blob", textarea, {
      clipboard: { writeText: async (t) => { apiText = t; } },
    }),
    { ok: true, how: "clipboard-api" },
  );
  eq(apiText, "the-blob");
  eq(textarea.selectCalls, 0, "no selection needed");
  // API rejects: execCommand over the selection carries it.
  eq(
    await copyWithFallback("the-blob", textarea, {
      clipboard: { writeText: async () => { throw new Error("not allowed"); } },
    }, { execCommand: () => true }),
    { ok: true, how: "selection-copy" },
  );
  eq(textarea.selectCalls, 1, "the textarea was selected for the fallback");
  // Both fail: a visible failure, not a silent one.
  eq(
    await copyWithFallback("the-blob", textarea, {
      clipboard: { writeText: async () => { throw new Error("not allowed"); } },
    }, { execCommand: () => false }),
    { ok: false, how: "none" },
  );
  eq(textarea.selectCalls, 2);
  // No clipboard API at all: straight to the selection copy.
  eq(await copyWithFallback("the-blob", textarea, {}, { execCommand: () => true }), {
    ok: true,
    how: "selection-copy",
  });
  // The pages call this with no `doc`: the browser document is the
  // default, so the execCommand fallback actually runs in production
  // (passlane#76, Copilot review) — proved by installing one. In a
  // browser `document` is a getter-only property of the window and
  // cannot be replaced (assigning it throws — what failed test.html on
  // the deployed page, passlane#103), so there the real document's
  // `execCommand` is shadowed instead; node has no document, and gets
  // a stand-in.
  const failingApi = { clipboard: { writeText: async () => { throw new Error("nope"); } } };
  const realDoc = globalThis.document;
  let execCalls = 0;
  const execCommand = (command) => {
    execCalls++;
    return command === "copy";
  };
  if (realDoc === undefined) globalThis.document = { execCommand };
  else Object.defineProperty(realDoc, "execCommand", { value: execCommand, configurable: true });
  try {
    eq(
      await copyWithFallback("the-blob", textarea, failingApi),
      { ok: true, how: "selection-copy" },
      "the default document's execCommand is used",
    );
    eq(execCalls, 1, "the installed execCommand is the one that ran");
  } finally {
    // Deleting the own property uncovers the prototype's method again.
    if (realDoc === undefined) delete globalThis.document;
    else delete realDoc.execCommand;
  }
});

test("handoff: feedback names Universal Clipboard on success, long-press on failure", () => {
  const ok = copyFeedback({ ok: true, how: "clipboard-api" });
  eq(ok.button, "Copied ✓");
  if (!ok.note.includes("Universal Clipboard can take a few seconds")) throw new Error(ok.note);
  const fell = copyFeedback({ ok: true, how: "selection-copy" });
  eq(fell.button, "Copied ✓");
  const bad = copyFeedback({ ok: false, how: "none" });
  if (!bad.button.startsWith("Copy failed")) throw new Error(bad.button);
  if (!bad.note.includes("Long-press")) throw new Error(bad.note);
  if (!bad.note.includes("Copy")) throw new Error(bad.note);
});

/** A stub element good enough for wireHandoff: listeners it can fire. */
function stubElement() {
  return {
    hidden: false,
    disabled: false,
    textContent: "",
    listeners: {},
    addEventListener(type, fn) {
      (this.listeners[type] ??= []).push(fn);
    },
    async click() {
      await Promise.all((this.listeners.click ?? []).map((fn) => fn()));
    },
  };
}

test("handoff: the Copy button shows what happened and falls back", async () => {
  const textarea = Object.assign(stubElement(), {
    value: "the-blob",
    select() {},
  });
  const copy = stubElement();
  const note = stubElement();
  wireHandoff({
    textarea,
    copy,
    share: null,
    note,
    nav: { clipboard: { writeText: async () => { throw new Error("nope"); } } },
    doc: { execCommand: () => true },
  });
  await copy.click();
  eq(copy.textContent, "Copied ✓", "the fallback copied");
  if (!note.textContent.includes("Universal Clipboard")) throw new Error(note.textContent);

  // And says so when nothing worked.
  const copy2 = stubElement();
  const note2 = stubElement();
  wireHandoff({
    textarea,
    copy: copy2,
    share: null,
    note: note2,
    nav: { clipboard: { writeText: async () => { throw new Error("nope"); } } },
    doc: { execCommand: () => false },
  });
  await copy2.click();
  if (!copy2.textContent.startsWith("Copy failed")) throw new Error(copy2.textContent);
  if (!note2.textContent.includes("Long-press")) throw new Error(note2.textContent);
});

test("handoff: Share offers the sheet and hides where there is none", async () => {
  eq(canShare({ share: async () => {} }), true);
  eq(canShare({}), false);
  // `null`, not `undefined`: an omitted argument defaults to the real
  // navigator, which has a share sheet in Safari and Chrome — the
  // verdict would then be the browser's, not this test's.
  eq(canShare(null), false);

  // No navigator.share: the button is hidden, clicking does nothing.
  const hidden = stubElement();
  wireHandoff({ textarea: { value: "b" }, copy: null, share: hidden, note: null, nav: {} });
  eq(hidden.hidden, true, "hidden without navigator.share");
  eq(hidden.listeners.click?.length ?? 0, 0, "and inert");

  // With it: the blob is handed to the sheet; a dismissed sheet is not
  // a failure; a real error says how to escape.
  const shared = [];
  const share = stubElement();
  const note = stubElement();
  wireHandoff({
    textarea: { value: "the-blob" },
    copy: null,
    share,
    note,
    nav: {
      share: async (payload) => {
        shared.push(payload);
        if (shared.length === 2) throw Object.assign(new Error("aborted"), { name: "AbortError" });
        if (shared.length === 3) throw new Error("no targets");
      },
    },
  });
  eq(share.hidden, false);
  await share.click();
  eq(shared, [{ text: "the-blob" }]);
  eq(note.textContent, "Shared.");
  await share.click();
  eq(note.textContent, "Shared.", "a dismissed sheet is not a failure");
  await share.click();
  if (!note.textContent.includes("long-press")) throw new Error(note.textContent);
});



// -- the enrollment ceremony (SPEC §6, with both CLI keys bound) --------------

test("enrollment confirmation code mirrors the Rust derivation", async () => {
  const { enrollmentConfirmationCode } = await import("./enroll.js");
  const k = (b) => new Uint8Array(65).fill(b);
  // The exact value the Rust implementation (passlane-approval) produces
  // for these keys — regenerable via its unit tests; both sides must
  // show identical digits for the human comparison to work.
  const n = new Uint8Array(16).fill(0x0a);
  const code = await enrollmentConfirmationCode(n, k(0x01), k(0x02), k(0x03), k(0x04));
  if (code !== "930871-601747") {
    throw new Error(`mirror mismatch: got ${code}, want 930871-601747`);
  }
  // Bound to the run and to every key; the format is two six-digit groups.
  const otherRun = await enrollmentConfirmationCode(
    new Uint8Array(16).fill(0x0b), k(0x01), k(0x02), k(0x03), k(0x04),
  );
  if (otherRun === code) throw new Error("another nonce must change the code");
  const swapped = await enrollmentConfirmationCode(n, k(0x09), k(0x02), k(0x03), k(0x04));
  if (swapped === code) throw new Error("substituted CLI key must change the code");
  if (!/^\d{6}-\d{6}$/.test(code)) throw new Error(`bad format: ${code}`);
});

test("enrollment challenge mirrors the Rust derivation", async () => {
  const { enrollmentChallenge, framed } = await import("./enroll.js");
  const k = (b) => new Uint8Array(65).fill(b);
  const n = new Uint8Array(16).fill(0x0a);
  // The exact value the Rust implementation (passlane-approval) produces
  // for these inputs: its unit tests expect the same string.
  const challenge = toBase64Url(await enrollmentChallenge(n, k(0x04), k(0x11), k(0x22)));
  if (challenge !== "agkh7v9DfjBXPN-q3uBZPpC-IATCN-DDRv4S7VGks_w") {
    throw new Error(`mirror mismatch: got ${challenge}, want agkh7v9DfjBXPN-q3uBZPpC-IATCN-DDRv4S7VGks_w`);
  }
  // Each field carries its length: the same bytes divided differently
  // between two fields are another input.
  const a = framed("l", new Uint8Array([1, 2]), new Uint8Array([3]));
  const b = framed("l", new Uint8Array([1]), new Uint8Array([2, 3]));
  assertNotEqual(toHex(a), toHex(b), "moved field boundary");
  eq(toHex(framed("l", new Uint8Array([1, 2]))), "000000016c000000020102", "framing");
});

test("enrollment ceremony: the binding challenge covers both CLI keys, in order", async () => {
  const { runEnrollment } = await import("./enroll.js");
  const cli = caseByName("approval_request_unlock").sender_pin; // the "CLI"
  const cliEnc = fromHex(cli.enc_pub);
  const cliSig = fromHex(cli.sig_pub);
  const nonce = fromHex("0a0b0c0d0e0f00112223334445556667");

  // Deterministic seams: fixed page key, fixed credential, and an assert
  // seam that captures the challenge it was handed.
  const pagePair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"],
  );
  const pagePub = new Uint8Array(await crypto.subtle.exportKey("raw", pagePair.publicKey));

  const passkey = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const passkeyPub = new Uint8Array(await crypto.subtle.exportKey("raw", passkey.publicKey));
  const credentialId = new Uint8Array(8).fill(0xc0);
  const rpId = "page.test";
  // Full authenticator data with attested credential data (aaguid ‖ id
  // length ‖ id ‖ COSE key), as a real authenticator emits.
  const coseKey = concat(
    new Uint8Array([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]),
    passkeyPub.subarray(1, 33),
    new Uint8Array([0x22, 0x58, 0x20]),
    passkeyPub.subarray(33, 65),
  );
  const authData = concat(
    await sha256(utf8(rpId)),
    new Uint8Array([0x41, 0, 0, 0, 0]), // UP | AT
    new Uint8Array(16), // aaguid
    new Uint8Array([0, credentialId.length]),
    credentialId,
    coseKey,
  );
  const attestationObject = concat(
    new Uint8Array([0xa3]),
    cborText("fmt"), cborText("none"),
    cborText("attStmt"), new Uint8Array([0xa0]),
    cborText("authData"),
    new Uint8Array([0x58, authData.length]),
    authData,
  );

  let seenChallenge = null;
  const { blob, confirmationCode } = await runEnrollment(
    { nonce, cliPublicSec1: cliEnc, cliSigPubSec1: cliSig },
    {
      noStore: true,
      generateKey: () => ({ privateNonExportable: pagePair.privateKey, publicSec1: pagePub }),
      createCredential: async () => ({
        response: { attestationObject: attestationObject.buffer.slice(0) },
      }),
      assert: async (_credId, challengeBytes) => {
        // Record and answer like a real authenticator would.
        seenChallenge = toBase64Url(new Uint8Array(challengeBytes));
        const clientDataJson = JSON.stringify({
          type: "webauthn.get",
          challenge: seenChallenge,
          origin: `https://${rpId}`,
        });
        const raw = new Uint8Array(
          await crypto.subtle.sign(
            { name: "ECDSA", hash: "SHA-256" },
            passkey.privateKey,
            concat(authData, await sha256(utf8(clientDataJson))),
          ),
        );
        const { ecdsaRawToDer } = await import("./lib.js");
        return {
          authenticatorData: authData.buffer.slice(0),
          clientDataJSON: utf8(clientDataJson).buffer.slice(0),
          signature: ecdsaRawToDer(raw).buffer.slice(0),
        };
      },
    },
  );

  // The exact SPEC §6 construction: the label, then nonce, ECDH pub,
  // cli_enc and cli_sig, each preceded by its length.
  const { enrollmentChallenge, framed } = await import("./enroll.js");
  const label = "passlane-enrollment-challenge/v2";
  const expected = toBase64Url(await sha256(framed(label, nonce, pagePub, cliEnc, cliSig)));
  if (seenChallenge !== expected) {
    throw new Error(`challenge mismatch: got ${seenChallenge}, want ${expected}`);
  }
  eq(
    seenChallenge,
    toBase64Url(await enrollmentChallenge(nonce, pagePub, cliEnc, cliSig)),
    "the ceremony signs the enrollment challenge",
  );
  // Omitting or reordering either CLI key must change it — the relay-swap
  // defense only works if both keys are covered, in this order.
  assertNotEqual(
    seenChallenge,
    toBase64Url(await sha256(framed(label, nonce, pagePub, cliSig, cliEnc))),
    "reordered keys",
  );
  assertNotEqual(
    seenChallenge,
    toBase64Url(await sha256(framed(label, nonce, pagePub))),
    "omitted CLI keys",
  );
  // And the blob is shaped for the CLI verifier, with the mutual
  // confirmation code the terminal will display alongside.
  eq(blob.v, 2, "blob version");
  eq(blob.enc_pub, toHex(pagePub), "page ECDH pub");
  if (!blob.cose_key || !blob.assertion.signature) throw new Error("blob incomplete");
  const { enrollmentConfirmationCode } = await import("./enroll.js");
  eq(
    confirmationCode,
    await enrollmentConfirmationCode(nonce, cliEnc, cliSig, pagePub, passkeyPub),
    "ceremony returns the confirmation code",
  );
});

test("enroll page: the closing text names the steps in the terminal's order", async () => {
  const { ENROLLED_MESSAGE } = await import("./enroll.js");
  const paste = ENROLLED_MESSAGE.indexOf("Paste the enrollment response");
  const compare = ENROLLED_MESSAGE.indexOf("confirm there only if it is the same");
  if (paste < 0 || compare < paste) throw new Error(ENROLLED_MESSAGE);
});

test("enroll page: a new passkey is named 'Passlane approval page', under a random user handle", async () => {
  const { passkeyCreationOptions } = await import("./enroll.js");
  const first = passkeyCreationOptions("approve.example");
  const second = passkeyCreationOptions("approve.example");
  eq(first.user.name, "passlane-approval-page", "user name");
  eq(first.user.displayName, "Passlane approval page", "display name");
  eq(first.rp.id, "approve.example", "relying party id: the page's host");
  eq(first.rp.name, "Passlane approvals", "relying party name");
  // The user handle is what a passkey is found by, with the credential id
  // and the relying party: random for every passkey, as before the rename.
  if (!(first.user.id instanceof Uint8Array) || first.user.id.length !== 16) {
    throw new Error("user handle: 16 random bytes");
  }
  assertNotEqual(toHex(first.user.id), toHex(second.user.id), "two passkeys' user handles");
  assertNotEqual(toHex(first.challenge), toHex(second.challenge), "two creation challenges");
});

function assertNotEqual(a, b, what) {
  if (a === b) throw new Error(`${what}: values must differ (${a})`);
}

// -- decision window (late redemption, SPEC §4 / passlane#73) ---------------

{
  const { decisionWindow, expiryText, MAX_CLOCK_SKEW_SECS } = await import("./approve.js");
  const header = { ts: 1000, exp: 1300 };

  test("decision window: in time shows the expiry countdown", () => {
    const w = decisionWindow(header, 1100);
    eq(w.decidable, true, "decidable");
    eq(w.secondsLeft, 200 + MAX_CLOCK_SKEW_SECS, "skew-extended seconds left");
    // Local time, as the terminal shows it.
    const at = new Date(1300 * 1000);
    const clock = [at.getHours(), at.getMinutes()].map((n) => String(n).padStart(2, "0")).join(":");
    if (!w.label.startsWith(`expires ${clock} (4 min)`)) throw new Error(`label: ${w.label}`);
  });

  test("expiry text: minutes round up, and none are left at the end", () => {
    eq(expiryText(1300, 1000).slice(-7), "(5 min)", "300 s");
    eq(expiryText(1300, 1239).slice(-7), "(2 min)", "61 s");
    eq(expiryText(1300, 1299).slice(-7), "(1 min)", "1 s");
    eq(expiryText(1300, 1300).slice(-7), "(0 min)", "0 s");
  });

  test("decision window: past expiry but inside skew still decides", () => {
    // The relay round trip took past the request's expiry: the owner's
    // decision is stamped now and the CLI honors it within skew.
    const w = decisionWindow(header, 1300 + 40);
    eq(w.decidable, true, "decidable inside skew");
    eq(w.secondsLeft, MAX_CLOCK_SKEW_SECS - 40, "grace seconds left");
    if (!w.label.includes("clock skew")) throw new Error(`label: ${w.label}`);
  });

  test("decision window: boundaries match the CLI's inclusive interval", () => {
    // The same skew-extended window the Rust Policy::validate_reply
    // enforces, inclusively on both ends: a decision stamped exactly at
    // either edge is accepted by the CLI, so the page must allow it too.
    eq(decisionWindow(header, 1300 + MAX_CLOCK_SKEW_SECS).decidable, true, "upper edge");
    eq(decisionWindow(header, 1000 - MAX_CLOCK_SKEW_SECS).decidable, true, "lower edge");
    // One second past either edge the CLI refuses (DecisionOutsideWindow)
    // — pressing Approve there would only produce a refused paste.
    eq(
      decisionWindow(header, 1300 + MAX_CLOCK_SKEW_SECS + 1).decidable,
      false,
      "past the upper edge",
    );
    eq(
      decisionWindow(header, 1000 - MAX_CLOCK_SKEW_SECS - 1).decidable,
      false,
      "before the lower edge",
    );
    const closed = decisionWindow(header, 1300 + MAX_CLOCK_SKEW_SECS + 1);
    eq(closed.secondsLeft, 0, "no seconds left");
    if (!closed.label.includes("EXPIRED")) throw new Error(`label: ${closed.label}`);
  });
}

{
  const { redemptionDeadline } = await import("./approve.js");

  test("redemption deadline: creation plus two of the request's TTLs", () => {
    // The mirror of the Rust Policy::redemption_deadline (SPEC §4,
    // passlane#73): an in-time decision stays redeemable until then, and
    // the produced response ages out visually at exactly that moment.
    eq(redemptionDeadline({ ts: 1000, exp: 1300 }), 1600, "300 s request → +600 s");
    eq(redemptionDeadline({ ts: 1000, exp: 1900 }), 2800, "900 s ceremony → +1800 s");
  });
}

/** CBOR text string header + bytes (lengths under 24 only). */
function cborText(s) {
  const bytes = utf8(s);
  if (bytes.length >= 24) throw new Error("test helper: text too long");
  return concat(new Uint8Array([0x60 | bytes.length]), bytes);
}

// -- the fragment leaves the address once it is read --------------------------

{
  const { takeFragment } = await import("./fragment.js");

  /** A location and a history that behave like a browser's for replaceState. */
  const fakeAddress = (pathname, search, hash) => {
    const loc = { pathname, search, hash };
    const calls = [];
    const hist = {
      state: { kept: true },
      replaceState(state, unused, url) {
        calls.push({ state, unused, url });
        const at = url.indexOf("#");
        loc.hash = at < 0 ? "" : url.slice(at);
      },
    };
    return { loc, hist, calls };
  };

  test("fragment: returned whole and removed from the address", () => {
    const { loc, hist, calls } = fakeAddress("/approve.html", "", "#UExBUAID");
    eq(takeFragment(loc, hist), "#UExBUAID", "the fragment as the page reads it");
    eq(loc.hash, "", "nothing of it is left in the address");
    eq(calls.length, 1, "one replacement, no new history entry");
    eq(calls[0].url, "/approve.html", "the bare path");
    eq(calls[0].state, { kept: true }, "the entry's state is kept");
  });

  test("fragment: the query of the address stays", () => {
    const { loc, hist, calls } = fakeAddress("/enroll.html", "?x=1", "#n=00&c=04&s=04");
    takeFragment(loc, hist);
    eq(calls[0].url, "/enroll.html?x=1", "path and query");
  });

  test("fragment: an address without one is left alone", () => {
    const { loc, hist, calls } = fakeAddress("/approve.html", "", "");
    eq(takeFragment(loc, hist), "", "nothing to read");
    eq(calls.length, 0, "nothing replaced");
  });

  test("fragment: still read where the address cannot be rewritten", () => {
    const loc = { pathname: "/approve.html", search: "", hash: "#abc" };
    const refusing = {
      replaceState() {
        throw new Error("SecurityError");
      },
    };
    eq(takeFragment(loc, refusing), "#abc", "a refusing history");
    eq(takeFragment(loc, undefined), "#abc", "no history at all");
    eq(takeFragment(undefined, undefined), "", "no address at all");
  });

  // In a browser (test.html) the real address is used: a fragment put
  // there is gone after the read, and going back does not bring it up.
  if (
    typeof window !== "undefined" &&
    typeof window.history?.replaceState === "function" &&
    typeof window.location?.href === "string"
  ) {
    test("fragment: removed from this page's own address (browser)", () => {
      const before = window.location.href;
      const entries = window.history.length;
      window.history.replaceState(window.history.state, "", "#probe-fragment");
      eq(window.location.hash, "#probe-fragment", "the probe is in the address");
      eq(takeFragment(), "#probe-fragment", "read");
      eq(window.location.hash, "", "and gone from the address");
      eq(window.location.href.includes("probe-fragment"), false, "nowhere in the address");
      eq(window.history.length, entries, "no history entry was added");
      window.history.replaceState(window.history.state, "", before);
    });
  }
}
