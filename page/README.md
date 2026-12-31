# The passlane approval page (Phase 0)

The static approval page of the passlane [approval protocol] (passlane#51;
protocol SPEC §6, "Phase 0 bootstrap"). **It approves reveals**: an agent
or a script asks to read one field of an `ask` entry, and a person
approves or denies it here with a passkey. The answer is a decision and
carries no key.

**The page holds no vault key** (passlane#149). A vault's phone-held key
(`passlane hwkey add --phone`) is held by the Passlane app, which keeps
it in the device's Keychain behind Face ID; a web page can only keep a
key in the browser's site storage, which the browser may evict and which
has no such protection. A request to open or save a vault, or to create
its key, that reaches the page gets one fixed message — this page
approves reveals; open the request in the Passlane app — and no answer.
An earlier version of the page did hold such keys. They are deleted from
a browser's storage the next time the page loads there
(`js/retired-keys.js`), with a notice that names the vaults and says that
each vault's recovery sheet is the way back in (`passlane --vault <name>
hwkey remove --secret`, then `passlane --vault <name> hwkey add --phone`
with the app). The
enrollment itself stays, so reveals go on working.

Two keys live on this page because a WebAuthn passkey can *sign* but
cannot *decrypt* — its private key never leaves the authenticator, so it
cannot do the ECDH that HPKE needs:

- an **encryption key** — a WebCrypto ECDH P-256 key pair, generated with
  `extractable: false` and stored in IndexedDB (non-extractable keys
  survive reloads and cannot be read out by script);
- a **signing identity** — a WebAuthn passkey on this page's domain (the
  hardware-backed, human-present factor).

Enrollment binds the two, and binds them to *your* terminal: the passkey
signs the enrollment challenge (a labelled SHA-256 over the enrollment
nonce, the ECDH public key and both CLI keys, SPEC §6) via a follow-up `credentials.get()` assertion (the CLI recomputes the challenge
from its own identity — a swapped enrollment link fails there), and both
devices then display a twelve-digit **confirmation code** derived from
the enrollment nonce and both parties' keys (SPEC §5's human check); the CLI stores the keys only
after you confirm the codes match, so a substituted link or a raced-in
response cannot take the page's place. From then on approval
requests arrive HPKE-sealed to the ECDH key, and every answer leaves
signed by the passkey (signature kind 2: the assertion covers the exact
envelope bytes, SPEC §3) and sealed to the **one-time response key** its
request carried (SPEC §2) — never to the computer's long-lived key. A
request without a usable response key, or a link in another protocol
version, is refused with a message that says which side to update; the
page has no fallback to an older version's rules.

The page has **no build step and no dependencies**: plain ES modules,
WebCrypto, WebAuthn, IndexedDB. `lib.js`, `cbor.js`, `hpke.js` and
`envelope.js` are the wasm-free protocol layer; the node test harness
runs the exact same files.

## Pages

| Path                | Purpose                                                            |
| ------------------- | ------------------------------------------------------------------ |
| `/enroll.html#…`    | One-time enrollment (`passlane approvals enroll` prints the link). Fragment: `n=<nonce hex>&c=<CLI encryption public key hex>&s=<CLI verifying public key hex>`. |
| `/approve.html#…`   | An approval request envelope (base64url in the fragment). Show, verify the CLI's signature, decide, paste the approval response back into the terminal. Only a reveal is shown as something to decide; a request for a vault's key gets the fixed message above. Each produced response is labeled with the request it answers (purpose + short request id) and visibly expires when that request lapses — a stale response is refused by the CLI, so the page stops offering it as current. |
| `/pair.html#…`      | The iOS app's pairing entry (`passlane approvals pair` shows it as a QR code, and prints the link with `--link` or `--no-qr`). Fragment: `s=<pairing secret hex>&e=<pairing request envelope>`. The path is the app's, which iOS routes there through the domain's `apple-app-site-association`. A browser that opens the link all the same (the app is not installed yet, the link was pasted into the address bar) gets a fixed page that says to open it in the Passlane app. That page has **no script**, and never gets one: the pairing secret in the fragment is for the app alone (SPEC §8). |
| `/test.html`        | In-browser self-test of the protocol layer against pinned vectors. |
| `/`                 | Landing page for people who paste the domain. Like the enrollment and the approval page, it deletes vault keys the browser still stores and shows the notice about them. (The self-test page does not.) |

The links the CLI emits point at the `.html` endpoints, so the site works
on **any** plain static file server with zero routing configuration. A
real deployment can add a `/approve` → `/approve.html` rewrite later; the
bytes are the same.

The envelope always rides the URL **fragment**, which browsers never send
to the host. The enrollment and the approval page read the fragment as
the first thing they do and replace their address with the bare path
(`js/fragment.js`): the address bar, a reload, a bookmark and a restored
tab then carry nothing of the link, and after a reload the link has to
be opened again. A browser's history can still hold the address the
link was opened with; SPEC §8 says what such a link is worth.

### Scripts, styles and response headers

Every page takes its script from a file in `js/` and its style from
`style.css`; no page has a `<script>` with a body, a `style` attribute
or an event-handler attribute. That is what the deployment's content
policy allows, and `tests/run.mjs` checks the pages against it.
`headers.json` lists the response headers the site is served with:

- `Content-Security-Policy`: nothing by default, scripts, styles, images
  and connections from the site itself, no `<base>`, no form target, and
  `frame-ancestors 'none'` (the page cannot be framed);
- `Strict-Transport-Security`, `Referrer-Policy: no-referrer` and
  `X-Content-Type-Options: nosniff`.

`deploy.sh` turns that file into the CloudFront response headers policy
and checks the live answers against it; `tests/serve.mjs` sends the same
headers locally.

The domain also serves the app's
`apple-app-site-association` (see `.well-known/`), so that on an iPhone
with the app installed universal links route to the app instead — the
same envelopes, a different carrier.

### The association file

`.well-known/apple-app-site-association` (passlane#103) is the one file
iOS reads to decide that a tapped link belongs to the app. It must agree
with the app's project settings (`project.yml` in the app's private
repository), which are the source of truth:

- **The app ID** is `V5838KQK7K.com.anssip.passlane` — the development
  team (`DEVELOPMENT_TEAM`) and the app target's bundle id
  (`PRODUCT_BUNDLE_IDENTIFIER`). The AutoFill extension
  (`com.anssip.passlane.autofill`) has no entry: universal links open
  the containing app, never an extension.
- **The paths** are exactly `/approve.html` and `/pair.html`, the two
  the app's link parser (`App/ApprovalLink.swift`) answers.
  `/enroll.html` is deliberately absent — the app refuses it, and it
  must keep opening in the browser, where the page enrolls. A path
  added here without the app handling it sends taps to an app that
  rejects them.
- **No `webcredentials`.** The app's Associated Domains entitlement is
  `applinks:approve.northernpeaks.dev` only: it does not share this
  domain's passkeys or passwords, and the AutoFill extension is a
  credential provider, which needs no association. The page's own
  passkey is the browser's.

`tests/run.mjs` pins all three. The file ships with every deploy, to
either domain; only `approve.northernpeaks.dev` is in the app's
entitlement, so only there does it route links. Apple's CDN caches it,
so a change reaches devices with a delay.

## Getting the response back to the terminal

Both ceremonies end with text that must reach the waiting computer, and
on iOS Safari a bare `navigator.clipboard.writeText` is not enough: it
can reject, and even a successful write syncs to Universal Clipboard
unreliably. The handoff (passlane#76) therefore always shows what
happened: Copy tries the async Clipboard API and falls back to a
selection `execCommand("copy")` inside the click gesture; the textarea
is selected on reveal, so the native long-press → Copy path — the one
that reliably triggers Universal Clipboard — is one gesture away; and a
Share button offers the platform share sheet, which on iOS includes
AirDrop (a web page cannot invoke AirDrop directly; the sheet is the
supported route). One implementation in `js/lib.js` serves both pages.

## Deploying

Any static host serving this directory over HTTPS on a real domain
(WebAuthn needs a secure context and a registrable RP id). For local
development `node tests/serve.mjs [port]` serves the site's files on
`127.0.0.1` with the response headers of the deployment, so a script or
a style the content policy refuses is refused there too (browsers treat
`localhost` as a secure context; some allow it as an RP id too).

There is exactly one deployment choice you should not make lightly: the
domain is pinned into every enrollment (`webauthn.rp_id` /
`webauthn.origin` in the CLI's `approval_peers.json`). Moving the page to
a new domain later means re-enrolling (`passlane approvals enroll`
again). The canonical domain is `https://approve.northernpeaks.dev`
(passlane#84) — the CLI's default and the app's accept list agree on it;
the first deployment lives on at `approve.anssipiirainen.com`, where
page enrollment keeps working — overridable per enrollment with `--page`
or `$PASSLANE_APPROVAL_PAGE`. See `deploy.md` for how the canonical
domain was provisioned and verified.

## Protocol version

The page speaks envelope version 2 (`VERSION` in `js/envelope.js`) and
nothing else. It deploys versionlessly, so it has to go out together
with the passlane release that speaks the same version: between the two,
the side that is behind refuses the other's envelopes — safely, with an
"update" message — and approvals do not complete.

## Testing

```
cd page && node tests/run.mjs                  # protocol suite vs the crate's vectors
cd page && node tests/run.mjs --write-fixture  # regenerate the Rust-verified fixture
cd page && node tests/browser.mjs              # every page in headless Chrome, under the headers
```

CI runs the first and the last (the `page` job) when the rest of CI
runs: on every pull request and on every push to `master`.

`tests/run.mjs` opens the envelopes in
`../crates/passlane-approval/vectors/v2.json` with node's WebCrypto — the
same primitives the browser uses — proving the DHKEM composition in
`hpke.js` matches the Rust reference byte for byte. With
`--write-fixture` it seals a WebAuthn-signed approval response (an ECDSA
WebCrypto key stands in for the passkey, exactly like the Rust tests'
mock) into `tests/fixtures/page-response-v2.json` — sealed, as every
response is, to the one-time response key its request carried — and
drives the real `runEnrollment` ceremony into `tests/fixtures/page-enrollment-v2.json`;
the CLI's Rust tests then open the response envelope and verify the
enrollment response with passlane-approval — the JS↔Rust legs of the
end-to-end proof. `test.html` runs the same suite inside a browser
(the ceremony test included, via deterministic seams), and one test
more that only a browser can run: a fragment put into the page's own
address is gone from it after `takeFragment()`. Open it through
`node tests/serve.mjs` to run it under the content policy. The page
imports `js/approve.js` and `js/enroll.js` for what they export; each of
the two starts only on its own page (the one with `#request`, the one
with `#start`), so the self-test page's console shows nothing but what
is wrong.

`tests/browser.mjs` loads every page of the site in headless Chrome
(the one on the `PATH` or in `/Applications`, or the one `CHROME`
names; node 22 or later, no dependencies) from the local server, and so
under the response headers of `headers.json`. It fails on an uncaught
error or an unhandled rejection, on a console message of level error, on
anything the content policy refused, and on a self-test that does not
end with every test passed. It first loads two pages of its own that are
not part of the site, one with an inline script and one whose script
throws: a run in which the browser reports neither would see nothing on
the real pages either, so it fails. The browser gets a profile directory
of its own, which is deleted afterwards.

The node run also checks the pages themselves: that none carries a
script or a style of its own, that `pair.html` has no script at all,
that `headers.json` allows no source but the site, and that the texts use
the words of the command line (the wording table in
`docs/design/phone-first-cli-flows.md`).

What only a real device can cover: the passkey prompts themselves. The
mocked-assertion paths are identical to the real ones up to
`navigator.credentials.*`.

## Honest limitations

- Approvals over a chat-relayed link carry no proximity signal; the page
  says so on every approval screen (BLE adds it in protocol v1.1).
- The enrollment lives in the browser's site storage (IndexedDB). A
  browser that clears it — a private window, cleared site data, eviction
  — leaves nothing to approve with: enroll again (`passlane approvals
  enroll`). No vault depends on it, since the page holds no vault key.

[approval protocol]: https://github.com/Northern-Peaks-Development/passlane/blob/master/crates/passlane-approval/SPEC.md
