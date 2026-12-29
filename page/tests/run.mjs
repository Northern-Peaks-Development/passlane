#!/usr/bin/env node
// The page's test runner: executes js/tests.js (the wasm-free protocol
// layer — codecs, CBOR, DHKEM/HPKE composition, envelope framing) against
// the crate's committed vectors, node's WebCrypto standing in for the
// browser's. With --write-fixture it also seals a WebAuthn-signed approval
// response (a WebCrypto ECDSA key standing in for the passkey) and writes
// tests/fixtures/page-response-v2.json, which the CLI's Rust integration
// test opens and verifies with passlane-approval — the JS↔Rust leg of the
// end-to-end proof.
//
// Usage:
//   node tests/run.mjs                 # run the suite
//   node tests/run.mjs --write-fixture # also regenerate the Rust fixture

import { existsSync, readFileSync, readdirSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const page = dirname(here);
const root = dirname(page);

const vectors = JSON.parse(
  readFileSync(join(root, "crates", "passlane-approval", "vectors", "v2.json"), "utf8"),
);

const { runTests, setVectors, mockedApprovalResponse } = await import(
  join(page, "js", "tests.js")
);
setVectors(vectors);
const { passed, failed, results } = await runTests();

// DOM-level wiring tests (node-only; see tests/dom.mjs).
const dom = await import(join(here, "dom.mjs"));
const domOut = await dom.runDomTests();
for (const r of domOut.results) {
  if (r.ok) console.log(`ok   ${r.name}`);
  else console.log(`FAIL ${r.name}\n     ${r.error}`);
}

for (const r of results) {
  if (r.ok) console.log(`ok   ${r.name}`);
  else console.log(`FAIL ${r.name}\n     ${r.error}`);
}

if (process.argv.includes("--write-fixture")) {
  const request = vectors.cases.find((c) => c.name === "approval_request_unlock");
  const response = vectors.cases.find((c) => c.name === "approval_response_with_secret");
  const cliKeys = request.sender; // the CLI ("macbook-pro") keys
  const pageKeys = response.sender; // the approver ("anssi-iphone") keys
  const cliPublic = request.sender_pin.enc_pub;
  const pagePublic = response.sender_pin.enc_pub;
  // The one-time key the request carried: what the page seals its
  // answer to, and what the Rust side opens it with.
  const responseKey = response.response_key;
  if (request.body.response_key !== responseKey.public) {
    throw new Error("the vector request does not carry the vector response key");
  }
  const requestWindow = { ts: response.request.ts, exp: response.request.exp };
  const rid = "d13451de7160efa2b23076fd782de967"; // the unlock request's rid (case 1)
  const now = 1_760_000_050;

  const out = await mockedApprovalResponse({
    pagePrivateScalarHex: pageKeys.enc_secret,
    pagePublicSec1: hexToBytes(pagePublic),
    responseKeySec1: hexToBytes(responseKey.public),
    rid,
    decision: "Allow",
    origin: "https://approve.passlane.test",
    rpId: "approve.passlane.test",
    now,
    nonceHex: "ea9f11f8dfb0ca08a8810f9ea39c3a6a",
  });

  const fixture = {
    note: "Produced by page/tests/run.mjs --write-fixture (page/js logic, node WebCrypto). The Rust test opens this envelope with passlane-approval, using the request's response key: the JS page side and the Rust CLI side speak the same protocol. It must not open with requester.enc_secret.",
    version: 2,
    now,
    rid,
    request: requestWindow,
    envelope_base64url: out.envelopeBase64Url,
    response_key: { secret: responseKey.secret, public: responseKey.public },
    requester: cliKeys,
    sender_pin: {
      label: "approval-page",
      enc_pub: pagePublic,
      sig_pub: out.passkeyPublicSec1Hex,
      paired_at: now,
      webauthn: { rp_id: "approve.passlane.test", origin: "https://approve.passlane.test" },
    },
    expected_body: out.body,
  };
  const fixtureDir = join(here, "fixtures");
  mkdirSync(fixtureDir, { recursive: true });
  const fixturePath = join(fixtureDir, "page-response-v2.json");
  writeFileSync(fixturePath, JSON.stringify(fixture, null, 2) + "\n");
  console.log(`fixture written: ${fixturePath}`);

  // The enrollment fixture: run the page's real ceremony (runEnrollment,
  // deterministic seams) against the vector CLI keys, so the Rust
  // verifier proves the page's binding challenge byte-for-byte.
  const { runEnrollment } = await import(join(page, "js", "enroll.js"));
  const { sha256, toBase64Url, utf8, ecdsaRawToDer, toHex } = await import(
    join(page, "js", "lib.js")
  );
  const enrollmentNonce = hexToBytes("0a0b0c0d0e0f00112223334445556667");
  const rpId = "approve.passlane.test";
  const pagePair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"],
  );
  const pageEcdhPub = new Uint8Array(await crypto.subtle.exportKey("raw", pagePair.publicKey));
  const passkey = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const passkeyPub = new Uint8Array(await crypto.subtle.exportKey("raw", passkey.publicKey));
  const credentialId = new Uint8Array(8).fill(0xc0);
  const coseKey = concatU8(
    new Uint8Array([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]),
    passkeyPub.subarray(1, 33),
    new Uint8Array([0x22, 0x58, 0x20]),
    passkeyPub.subarray(33, 65),
  );
  const authData = concatU8(
    await sha256(utf8(rpId)),
    new Uint8Array([0x41, 0, 0, 0, 0]),
    new Uint8Array(16),
    new Uint8Array([0, credentialId.length]),
    credentialId,
    coseKey,
  );
  const text = (s) => {
    const b = utf8(s);
    return concatU8(new Uint8Array([0x60 | b.length]), b);
  };
  const attestationObject = concatU8(
    new Uint8Array([0xa3]),
    text("fmt"), text("none"),
    text("attStmt"), new Uint8Array([0xa0]),
    text("authData"),
    new Uint8Array([0x58, authData.length]),
    authData,
  );
  const { blob } = await runEnrollment(
    {
      nonce: enrollmentNonce,
      cliPublicSec1: hexToBytes(cliPublic),
      cliSigPubSec1: hexToBytes(request.sender_pin.sig_pub),
    },
    {
      noStore: true,
      generateKey: () => ({ privateNonExportable: pagePair.privateKey, publicSec1: pageEcdhPub }),
      createCredential: async () => ({
        response: { attestationObject: attestationObject.buffer.slice(0) },
      }),
      assert: async (_id, challengeBytes) => {
        const challenge = toBase64Url(new Uint8Array(challengeBytes));
        const clientDataJson = JSON.stringify({
          type: "webauthn.get",
          challenge,
          origin: `https://${rpId}`,
        });
        const raw = new Uint8Array(
          await crypto.subtle.sign(
            { name: "ECDSA", hash: "SHA-256" },
            passkey.privateKey,
            concatU8(authData, await sha256(utf8(clientDataJson))),
          ),
        );
        return {
          authenticatorData: authData.buffer.slice(0),
          clientDataJSON: utf8(clientDataJson).buffer.slice(0),
          signature: ecdsaRawToDer(raw).buffer.slice(0),
        };
      },
    },
  );
  const enrollFixture = {
    note: "A page-produced enrollment blob (run.mjs --write-fixture driving page/js/enroll.js with node WebCrypto). The Rust test verifies it with the CLI's real ceremony verifier — the JS page side and the Rust CLI side derive the identical binding challenge.",
    version: 1,
    nonce_hex: "0a0b0c0d0e0f00112223334445556667",
    cli: cliKeys,
    origin: { rp_id: rpId, origin: `https://${rpId}` },
    blob,
    expected: { enc_pub: blob.enc_pub },
  };
  const enrollPath = join(fixtureDir, "page-enrollment-v1.json");
  writeFileSync(enrollPath, JSON.stringify(enrollFixture, null, 2) + "\n");
  console.log(`fixture written: ${enrollPath}`);
}

// A check that needs the file system, so it runs in node only.
{
  const pure = [];
  const pureTest = (name, fn) => {
    try {
      fn();
      pure.push({ ok: true, name });
    } catch (e) {
      pure.push({ ok: false, name, error: String(e && e.message ? e.message : e) });
    }
  };
  const assertEq = (a, b, msg) => {
    if (a !== b) throw new Error(`${msg ?? "values differ"}: ${JSON.stringify(a)} !== ${JSON.stringify(b)}`);
  };

  // The universal-link association file (passlane#103). It is static
  // JSON nothing else parses before Apple's CDN does, and a mistake in
  // it fails silently on the phone: links simply open Safari. So its
  // shape is pinned here against what the iOS app declares and parses
  // (passlane-ios project.yml and App/ApprovalLink.swift).
  pureTest("the association file names the real app and exactly the paths the app parses (passlane#103)", () => {
    const text = readFileSync(join(page, ".well-known", "apple-app-site-association"), "utf8");
    const aasa = JSON.parse(text);
    // <team id>.<bundle id> of the app target: DEVELOPMENT_TEAM and
    // PRODUCT_BUNDLE_IDENTIFIER in passlane-ios project.yml.
    const APP_ID = "V5838KQK7K.com.anssip.passlane";
    assertEq(text.includes("TEAMID"), false, "no placeholder team id");
    assertEq(Object.keys(aasa).join(","), "applinks", "applinks only: the app has no webcredentials entitlement");
    assertEq(aasa.applinks.details.length, 1, "one app");
    const [detail] = aasa.applinks.details;
    // The AutoFill extension (….autofill) is deliberately absent:
    // universal links go to the containing app.
    assertEq(detail.appIDs.join(","), APP_ID, "the app's ID, and no other");
    // ApprovalLink.parse answers approve.html and pair.html on this
    // host and refuses everything else — enroll.html above all, which
    // must keep opening in the browser: the page enrolls there.
    const paths = detail.components.map((c) => {
      assertEq(Object.keys(c).join(","), "/", "path-only components");
      return c["/"];
    });
    assertEq(paths.sort().join(","), "/approve.html,/pair.html", "the app's two entry points");
  });

  // The deployment's content policy (headers.json) allows scripts and
  // styles from the site's own files only. A page that carried a script
  // or a style of its own would work from disk and stop working in
  // production, so the pages are checked here.
  const pages = readdirSync(page).filter((name) => name.endsWith(".html")).sort();
  const scriptTags = (html) => [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];

  pureTest("the pages are the ones the site is known to have", () => {
    assertEq(
      pages.join(","),
      "approve.html,enroll.html,index.html,pair.html,test.html",
      "a new page is added to deploy.sh's closing checks and to this list",
    );
  });

  pureTest("no page carries a script, a style or an event handler of its own", () => {
    for (const name of pages) {
      const html = readFileSync(join(page, name), "utf8");
      for (const [, attributes, body] of scriptTags(html)) {
        assertEq(body.trim(), "", `${name}: a script element with a body`);
        const src = /\bsrc="([^"]*)"/.exec(attributes)?.[1] ?? "";
        assertEq(/^\.\/js\/[a-z-]+\.js$/.test(src), true, `${name}: script source '${src}'`);
        assertEq(existsSync(join(page, src)), true, `${name}: ${src} exists`);
      }
      assertEq(/<style\b/i.test(html), false, `${name}: a style element`);
      assertEq(/\sstyle\s*=/i.test(html), false, `${name}: a style attribute`);
      assertEq(/\son[a-z]+\s*=/i.test(html), false, `${name}: an event handler attribute`);
      assertEq(/javascript:/i.test(html), false, `${name}: a javascript: address`);
      for (const [, href] of html.matchAll(/<link\b[^>]*\bhref="([^"]*)"/gi)) {
        assertEq(href, "./style.css", `${name}: stylesheet`);
      }
    }
  });

  // A pairing link opened in a browser gets a fixed text. The page has
  // no script at all, and says so to the browser as well.
  pureTest("pair.html is a fixed page: no script, and a policy that allows none", () => {
    const html = readFileSync(join(page, "pair.html"), "utf8");
    assertEq(scriptTags(html).length, 0, "script elements");
    assertEq(/<script\b/i.test(html), false, "an unclosed script element");
    assertEq(/<(iframe|object|embed|form|img|a)\b/i.test(html), false, "nothing loads or leads elsewhere");
    const policy = /<meta http-equiv="Content-Security-Policy" content="([^"]*)">/.exec(html)?.[1];
    assertEq(
      policy,
      "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'",
      "the page's own content policy",
    );
    assertEq(html.includes("Passlane app"), true, "it names the app");
  });

  pureTest("the deployment's headers: scripts and styles from the site only, no framing", () => {
    const headers = JSON.parse(readFileSync(join(page, "headers.json"), "utf8"));
    assertEq(
      Object.keys(headers).sort().join(","),
      "Content-Security-Policy,Referrer-Policy,Strict-Transport-Security,X-Content-Type-Options",
      "the headers deploy.sh knows how to set and to check",
    );
    const directives = new Map(
      headers["Content-Security-Policy"].split(";").map((d) => {
        const [name, ...values] = d.trim().split(/\s+/);
        return [name, values.join(" ")];
      }),
    );
    assertEq(directives.get("default-src"), "'none'", "default-src");
    assertEq(directives.get("script-src"), "'self'", "script-src");
    assertEq(directives.get("style-src"), "'self'", "style-src");
    assertEq(directives.get("frame-ancestors"), "'none'", "frame-ancestors");
    assertEq(directives.get("base-uri"), "'none'", "base-uri");
    assertEq(directives.get("form-action"), "'none'", "form-action");
    assertEq(/unsafe|\*|data:|blob:|https?:/.test(headers["Content-Security-Policy"]), false, "no wider source");
    assertEq(/^max-age=\d{8,}/.test(headers["Strict-Transport-Security"]), true, "HSTS of a year or more");
    assertEq(headers["Referrer-Policy"], "no-referrer", "Referrer-Policy");
    assertEq(headers["X-Content-Type-Options"], "nosniff", "X-Content-Type-Options");
  });

  // The local server (tests/serve.mjs) is what the page is opened with
  // in a browser before a deployment: it sends the same headers and
  // serves the same set of files.
  const { siteContentType, SITE_PAGES } = await import(join(here, "serve.mjs"));
  pureTest("deploy.sh and the local server name the same pages, and they are the pages there are", () => {
    const script = readFileSync(join(page, "deploy.sh"), "utf8");
    const listed = /^SITE_PAGES=\(([^)]*)\)$/m.exec(script)?.[1].split(/\s+/) ?? [];
    assertEq([...listed].sort().join(","), pages.join(","), "deploy.sh");
    assertEq([...SITE_PAGES].sort().join(","), pages.join(","), "tests/serve.mjs");
    assertEq(siteContentType("other.html"), null, "a page that is not listed is not served");
    assertEq(siteContentType("debug.css"), null, "nor another stylesheet");
  });
  pureTest("the local server serves the site's files and nothing else of the directory", () => {
    for (const name of pages) assertEq(siteContentType(name), "text/html; charset=utf-8", name);
    assertEq(siteContentType("js/approve.js"), "text/javascript; charset=utf-8", "a script");
    assertEq(siteContentType("style.css"), "text/css; charset=utf-8", "the stylesheet");
    assertEq(siteContentType(".well-known/apple-app-site-association"), "application/json", "the association file");
    for (const path of ["headers.json", "package.json", "deploy.sh", "README.md", "tests/run.mjs",
      "tests/fixtures/page-response-v2.json", "cloudfront-config.json", "r53-alias.json", "../Cargo.toml"]) {
      assertEq(siteContentType(path), null, path);
    }
  });

  let purePassed = 0;
  let pureFailed = 0;
  for (const r of pure) {
    if (r.ok) {
      purePassed++;
      console.log(`ok   ${r.name}`);
    } else {
      pureFailed++;
      console.log(`FAIL ${r.name}\n     ${r.error}`);
    }
  }
  domOut.passed += purePassed;
  domOut.failed += pureFailed;
}

function concatU8(...parts) {
  const len = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(len);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

console.log(`\n${passed + domOut.passed} passed, ${failed + domOut.failed} failed`);

// Both suites contribute to the exit code: a failing DOM test must fail
// the run even when the protocol suite is green.
process.exit(failed + domOut.failed > 0 ? 1 : 0);

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  }
  return out;
}
