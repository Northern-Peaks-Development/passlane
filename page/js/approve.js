// The approval page: show what the CLI asked, let the human decide, and
// produce the signed, encrypted reply to paste back into the terminal.
//
// The page approves reveals: an agent or a script asks to read one field
// of one entry, and the answer is a decision and nothing else. It holds
// no vault key. A request to open or save a vault, or to create its key,
// is the Passlane app's: the page says so and answers nothing.
//
// Fragment: #<envelope base64url> — the request travels entirely in the
// fragment; the page host never receives it (SPEC §1/§6). The page
// removes it from its address as soon as it is read (js/fragment.js).
//
// The request is HPKE-sealed to the page's pinned ECDH key (routed by the
// header's rkid); the reply is sealed back to the CLI's key and signed
// with a WebAuthn assertion over the reply envelope's transcript
// (signature kind 2, SPEC §3) — the passkey is the human-present factor,
// the ECDH key the confidentiality, and enrollment bound the two.

import {
  MSG,
  attachAssertion,
  assertionToJson,
  buildApprovalResponse,
  parseEnvelopeB64Url,
  responseKeyBytes,
  UnsupportedVersionError,
} from "./envelope.js";
import { takeFragment } from "./fragment.js";
import { hpkeOpen, hpkeSeal, kid } from "./hpke.js";
import { getApprover } from "./keystore.js";
import { ecdsaDerToRaw, fromUtf8, nowSeconds, toBase64Url } from "./lib.js";
import { showRemovedKeysNotice } from "./retired-keys.js";

const $ = (id) => document.getElementById(id);

/**
 * The maximum device clock skew the CLI's freshness rules tolerate
 * (SPEC §4; the Rust `Policy` default `max_clock_skew_secs`). Observed
 * phone/Mac skew in the field: 20–40 s.
 */
export const MAX_CLOCK_SKEW_SECS = 120;

/**
 * When a request expires, in the words the terminal uses:
 * `expires HH:MM (N min)`, in local time, the minutes rounded up.
 */
export function expiryText(exp, now) {
  const at = new Date(exp * 1000);
  const two = (n) => String(n).padStart(2, "0");
  const minutes = Math.ceil(Math.max(0, exp - now) / 60);
  return `expires ${two(at.getHours())}:${two(at.getMinutes())} (${minutes} min)`;
}

/**
 * The decision window of a request as this device's clock sees it
 * (SPEC §4, passlane#73): the CLI honors an answer whose authenticated
 * `ts` falls inside the request's skew-extended window — inclusively on
 * both ends, exactly like the Rust `Policy::validate_reply`:
 * `header.ts - skew ≤ decision ≤ header.exp + skew`. The decision time
 * is *this device's* clock at the moment of deciding, so Approve stays
 * usable a skew-window past the displayed expiry (and a skew-window
 * before the request seems to have existed, for a clock running behind).
 * Redemption at the terminal is bounded separately, by the request's
 * total lifetime. Pure, so the node tests cover the wiring.
 */
export function decisionWindow(header, now) {
  const from = header.ts - MAX_CLOCK_SKEW_SECS;
  const to = header.exp + MAX_CLOCK_SKEW_SECS;
  const decidable = from <= now && now <= to;
  const secondsLeft = decidable ? Math.max(0, to - now) : 0;
  const label = decidable
    ? now < header.exp
      ? `${expiryText(header.exp, now)} — link transport, no proximity signal`
      : `past expiry — an answer made now still counts within clock skew (${secondsLeft}s left); the terminal accepts it late`
    : "EXPIRED — re-run the command to emit a fresh request";
  return { decidable, secondsLeft, label };
}

/**
 * When a response to this request can no longer be redeemed: the request's
 * total-lifetime bound — creation plus two of its TTLs (SPEC §4,
 * passlane#73), the mirror of the Rust `Policy::redemption_deadline`.
 * A decision made in time stays redeemable until then, however long the
 * relay round trip took.
 */
export function redemptionDeadline(header) {
  return header.ts + 2 * (header.exp - header.ts);
}

/**
 * Verify the request envelope's sender signature (SPEC §3: ECDSA P-256
 * over the transcript). HPKE base mode encrypts but does not authenticate
 * the sender, so the page must check this before showing anything
 * actionable: only the CLI whose verifying key was pinned at enrollment
 * can have produced the request. A forged envelope (sealed to the page's
 * public key with a doctored body) fails here.
 */
export async function verifySenderSignature(envelope, cliSigPubSec1) {
  if (envelope.sigKind !== 1) {
    throw new Error(`unexpected signature kind ${envelope.sigKind}; a computer signs its requests with ECDSA`);
  }
  const key = await crypto.subtle.importKey(
    "raw",
    cliSigPubSec1,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
  const ok = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    ecdsaDerToRaw(envelope.sig),
    envelope.transcript,
  );
  if (!ok) {
    throw new Error("the request is not signed by the computer this page is enrolled with");
  }
}

/**
 * Whether a request asks for a vault's key: to open a vault, to save
 * it, to create the key or to remove it. Those are answered by the
 * Passlane app, which holds the key; this page answers none of them.
 */
export function isKeyOperation(operation) {
  return ["unlock", "save", "enroll_key", "remove_key"].includes(operation?.kind);
}

/**
 * What the page says to a request for a vault's key, whichever of them
 * it is. Fixed text: nothing of the request is shown, and nothing
 * is answered.
 */
export function keyRequestMessage() {
  return (
    "This page approves reveals only. This request needs the key of a vault, and a " +
    "vault's key is held by the Passlane app: open the request in the app on your phone " +
    "(scan the QR code the computer shows). Nothing was answered."
  );
}

/**
 * Describe a reveal for the approval card. A reveal is the one request
 * the page answers; anything else throws.
 */
export function describeBody(body) {
  if (body.type !== "approval_request") throw new Error(`not an approval request: ${body.type}`);
  if (body.operation?.kind !== "reveal") {
    throw new Error(`not a reveal: ${body.operation?.kind}`);
  }
  const op = `Reveal the ${body.operation.field} of '${body.operation.entry}'`;
  const scope =
    body.scope.kind === "once" ? "single approval" : `reusable for ${body.scope.seconds}s`;
  return { op, scope, requester: body.requester, vault: body.vault_name };
}

/** The first eight hex of a request id — enough to tell two apart. */
export function shortRid(rid) {
  return `${String(rid ?? "").slice(0, 8)}…`;
}

/**
 * The label that ties a produced response to the request it answers
 * (passlane#72): purpose + short request id. When two requests follow
 * each other, "the latest thing on my phone screen" stops being a trap:
 * each response says which request it belongs to, matching the id the
 * terminal's messages name.
 */
export function responseLabel(body, rid) {
  const kind = body?.operation?.kind;
  const purpose =
    kind === "reveal"
      ? `REVEAL ${body.operation.field} of '${body.operation.entry}'`
      : String(kind);
  return `answers: ${purpose} · ${shortRid(rid)}`;
}

/**
 * What the label becomes once the request's redemption window lapses:
 * the blob is dead — the CLI refuses to redeem it — and the person
 * holding the phone should know before walking it to a terminal that
 * can no longer accept it.
 */
export function expiredResponseLabel(label) {
  return `EXPIRED — ${label} (no longer redeemable; the computer must emit a fresh request)`;
}

/**
 * Run `expire` when the request's clock runs out. Pure scheduling: the
 * timer is injected so the node tests can fire it deterministically.
 * `nowSeconds` may be fractional — flooring it to whole seconds would
 * let the visual expiry lag the true deadline by up to a second, past
 * the point where the CLI already refuses the blob — so the remaining
 * milliseconds are computed from the (possibly fractional) timestamps
 * and rounded up: never early, at most a millisecond late.
 */
export function scheduleResponseExpiry(expSeconds, nowSeconds, expire, timer = setTimeout) {
  const ms = Math.ceil(expSeconds * 1000 - nowSeconds * 1000);
  if (ms <= 0) {
    expire();
    return null;
  }
  return timer(expire, ms);
}

/**
 * The response label element for `#response-wrap`, created when absent.
 * The page deploys versionlessly, file by file (page/deploy.md): this
 * script can briefly run against cached HTML that predates the label
 * (passlane#72). Creating it keeps the produced response labeled — and
 * keeps the expiry callback alive — instead of throwing after the
 * response is already shown. `null` only when even `#response-wrap` is
 * missing, in which case nothing was produced to label.
 */
export function ensureResponseLabel(doc = document) {
  let el = doc.getElementById("response-label");
  if (!el) {
    el = doc.createElement("p");
    el.id = "response-label";
    el.className = "note";
    const wrap = doc.getElementById("response-wrap");
    if (!wrap) return null;
    wrap.prepend(el);
  }
  return el;
}


/**
 * What to say about a link made in another protocol version. Nothing was
 * decrypted and nothing is answered: which side to update is the whole
 * message.
 */
export function versionMismatchMessage(got, supported) {
  return got < supported
    ? `This link was made by an older version of passlane on the computer (protocol ${got}; ` +
        `this page speaks protocol ${supported}). Nothing was answered. Update passlane on ` +
        "the computer and run the command again."
    : `This link was made by a newer version of passlane (protocol ${got}; this page speaks ` +
        `protocol ${supported}). Nothing was answered. Reload this page to get its current ` +
        "version, then open the link again.";
}

/**
 * The request's response key as bytes when it is a point on P-256, else
 * null. WebCrypto's import is the on-curve check.
 */
export async function usableResponseKey(body) {
  const bytes = responseKeyBytes(body);
  if (!bytes) return null;
  try {
    await crypto.subtle.importKey("raw", bytes, { name: "ECDH", namedCurve: "P-256" }, false, []);
  } catch {
    return null;
  }
  return bytes;
}

/**
 * Build the page's decision envelope and assert it with the passkey.
 * The body carries the decision and nothing else. It is sealed before
 * the assertion is made, and it leaves this page only together with a
 * valid passkey assertion over it.
 */
export async function respond({
  envelope,
  record,
  decision,
  reason,
  assert,
  responseKey,
}) {
  const myKid = record.rkid;
  // The answer — a denial too — is sealed to the one-time key the
  // request carried, never to the computer's long-lived key.
  if (!(responseKey instanceof Uint8Array) || responseKey.length !== 65) {
    throw new Error("the request carries no response key; it cannot be answered");
  }
  const built = await buildApprovalResponse({
    rid: envelope.header.rid,
    senderKid: myKid,
    decision:
      decision === "allow"
        ? "Allow"
        : { Deny: reason ? { reason } : {} },
    scope: { kind: "once" },
    responseKeySec1: responseKey,
    seal: hpkeSeal,
    now: nowSeconds(),
  });

  // The passkey signs the transcript challenge: user presence is the
  // approval itself.
  const assertionResponse = await assert(record.credentialId, built.challenge);
  const assertionJson = assertionToJson({
    authenticator_data: toBase64Url(new Uint8Array(assertionResponse.authenticatorData)),
    client_data_json: toBase64Url(new Uint8Array(assertionResponse.clientDataJSON)),
    signature: toBase64Url(new Uint8Array(assertionResponse.signature)),
  });
  const finalBytes = attachAssertion(built.transcript, assertionJson);
  return toBase64Url(finalBytes);
}

// -- page wiring --------------------------------------------------------------

async function assertWithPasskey(credentialId, challenge) {
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: fromChallenge(challenge),
      allowCredentials: [{ type: "public-key", id: credentialId }],
      userVerification: "preferred",
    },
  });
  if (!assertion) throw new Error("no assertion was produced (the approval needs the passkey)");
  return assertion.response;
}

/** The transcript challenge string is base64url; WebAuthn wants raw bytes. */
function fromChallenge(challengeB64Url) {
  // Local decode avoids importing a base64url decoder for one call.
  const binary = atob(challengeB64Url.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

async function main() {
  // The request is read out of the address and taken out of it, before
  // anything else happens on the page (js/fragment.js).
  const hash = takeFragment();
  // Vault keys an earlier version of this page stored in this browser
  // are deleted on load, with a notice that names their vaults.
  await showRemovedKeysNotice();
  const fragment = decodeURIComponent(hash.replace(/^#/, ""));
  if (!fragment) {
    $("status").textContent =
      "Nothing to approve: open this page through the link passlane printed (the request rides the link's #fragment). " +
      "The page takes the request out of its address once it is read, so after a reload the link has to be opened again.";
    return;
  }
  let envelope;
  try {
    envelope = parseEnvelopeB64Url(fragment);
  } catch (e) {
    $("status").textContent =
      e instanceof UnsupportedVersionError
        ? versionMismatchMessage(e.got, e.supported)
        : `The link does not carry a valid request envelope: ${e.message}`;
    return;
  }

  const record = await getApprover(envelope.header.rkid);
  if (!record) {
    $("status").textContent =
      `This device holds no key for request recipient '${envelope.header.rkid}'. ` +
      "Approving needs the device and browser profile that enrolled (passlane approvals enroll).";
    return;
  }

  let plaintext;
  try {
    plaintext = await hpkeOpen(
      envelope.enc,
      record.encPrivate,
      record.encPub,
      MSG.APPROVAL_REQUEST,
      envelope.aad,
      envelope.ct,
    );
  } catch {
    $("status").textContent =
      "Could not decrypt the request with the enrolled key — it was not sealed to this device's key.";
    return;
  }

  // Authenticate the sender before treating the (decrypted) body as
  // actionable: the signature binds the displayed operation to the CLI
  // that signed the exact envelope bytes.
  try {
    await verifySenderSignature(envelope, record.cliSigPubSec1);
  } catch (e) {
    $("status").textContent =
      `Refused: ${e.message}. Do not approve a request that fails this check.`;
    return;
  }
  // Display identity: the sender key id must match the enrolled CLI.
  const expectedSkid = await kid("enc", record.cliPublicSec1);
  if (envelope.header.skid !== expectedSkid) {
    $("status").textContent =
      `Refused: the request says it comes from the computer with key id '${envelope.header.skid}', ` +
      `but this page is enrolled with the computer with key id '${expectedSkid}'.`;
    return;
  }

  const body = JSON.parse(fromUtf8(plaintext));
  // The answer is sealed to the request's one-time response key. A
  // request without a usable one is not shown as something to decide:
  // nothing this page produced for it could be opened.
  const responseKey = await usableResponseKey(body);
  if (!responseKey) {
    $("status").textContent =
      "Refused: this request carries no usable response key, so it cannot be answered. " +
      "Update passlane on the computer and ask again.";
    return;
  }
  // A request for a vault's key is the Passlane app's to answer: no
  // card, no buttons, one fixed message.
  if (isKeyOperation(body.operation)) {
    $("status").textContent = keyRequestMessage();
    return;
  }
  if (body.operation?.kind !== "reveal") {
    $("status").textContent =
      "This page cannot answer this kind of request. Nothing was answered.";
    return;
  }
  const view = describeBody(body);

  // The countdown follows the decision window (SPEC §4): the request's
  // expiry bounds the *decision*, with a clock-skew grace on top —
  // redemption at the terminal is allowed to run later still. It is
  // refreshed while the page stays open, so the grace message and the
  // closed window appear when they actually happen.
  const refreshWindow = () => {
    const w = decisionWindow(envelope.header, nowSeconds());
    $("expires").textContent = w.label;
    if (!w.decidable) {
      $("approve").disabled = true;
      $("deny").disabled = true;
      clearInterval(ticker);
    }
  };
  const ticker = setInterval(refreshWindow, 1000);

  $("request").hidden = false;
  $("op").textContent = view.op;
  $("vault").textContent = view.vault;
  $("requester").textContent = view.requester;
  $("scope").textContent = view.scope;
  refreshWindow();

  const decide = async (decision, reason) => {
    // Recheck the clock at decision time: the decision must fall inside
    // the request's skew-extended window (SPEC §4) — the CLI judges the
    // answer by this timestamp, not by when the paste lands at the
    // terminal.
    const window = decisionWindow(envelope.header, nowSeconds());
    if (!window.decidable) {
      $("approve").disabled = true;
      $("deny").disabled = true;
      $("status").textContent =
        "The request expired while this page was open (beyond what clock skew can cover); " +
          "nothing was answered. Re-run the command to emit a fresh request.";
      return;
    }
    try {
      $("approve").disabled = true;
      $("deny").disabled = true;
      $("status").textContent = "Confirm with the passkey…";
      const blob = await respond({
        envelope,
        record,
        decision,
        reason,
        assert: assertWithPasskey,
        responseKey,
      });
      // The envelope's ts was stamped when this decision started; the
      // human-present authorization has only just completed, and a
      // passkey prompt left open can outlast the window. An
      // authorization that closed the decision window is not an
      // in-time decision: discard the response before it leaves this
      // page.
      if (!decisionWindow(envelope.header, nowSeconds()).decidable) {
        $("approve").disabled = true;
        $("deny").disabled = true;
        $("status").textContent =
          "The request's decision window closed while the passkey prompt was open; " +
            "nothing was answered. Re-run the command to emit a fresh request.";
        return;
      }
      $("response").value = blob;
      $("response-wrap").hidden = false;
      // Auto-selected the moment it appears: the long-press → Copy
      // fallback (the path that reliably reaches Universal Clipboard)
      // is one gesture shorter (passlane#76).
      $("response")?.select?.();
      // An answer exists: the countdown has nothing left to track.
      clearInterval(ticker);
      // Label the response with the request it answers, and let it age
      // with that request: an in-time decision is redeemed until the
      // request's total-lifetime bound — creation + 2 × its TTL (SPEC
      // §4, passlane#73) — so that, not the request's expiry, is when
      // the blob is dead and must stop looking current (passlane#72).
      // The label element is created when cached HTML predates it, so
      // labeling and expiry never depend on the markup landing first.
      const labelEl = ensureResponseLabel();
      const label = responseLabel(body, envelope.header.rid);
      if (labelEl) labelEl.textContent = label;
      // Date.now()/1000, not the flooring nowSeconds(): a fractional
      // "now" keeps the deadline honest to the millisecond. Approver
      // clock skew makes this cosmetic by at most the skew window.
      scheduleResponseExpiry(redemptionDeadline(envelope.header), Date.now() / 1000, () => {
        const wrap = $("response-wrap");
        if (wrap) wrap.classList.add("expired");
        if (labelEl) labelEl.textContent = expiredResponseLabel(label);
        for (const id of ["copy", "share"]) {
          const button = $(id);
          if (button) button.disabled = true;
        }
        // The copy feedback ("paste it on the Mac…") must not outlive
        // the blob it promised.
        const note = $("copy-note");
        if (note) note.textContent = "";
      });
      $("status").textContent =
        decision === "allow"
          ? "Approved. Paste the approval response into the terminal (Universal Clipboard or copy) and re-run the command."
          : "Denied. Paste the approval response into the terminal to record the refusal.";
    } catch (e) {
      $("status").textContent = `Could not answer: ${e.message}`;
      $("approve").disabled = false;
      $("deny").disabled = false;
    }
  };

  $("approve").addEventListener("click", () => decide("allow"));
  $("deny").addEventListener("click", () => decide("deny", $("reason").value || undefined));
}

// Node (the test harness) has no DOM: run only in a browser context.
// Started on the approval page only, which is the page with the request
// section. Node's test harness and the self-test page (test.html) import
// this module for its exports: there, main() would take the fragment out
// of the address and then fail on the first element it does not find.
if (typeof document !== "undefined" && document.getElementById("request")) main();
