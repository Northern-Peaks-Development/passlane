// The handoff of approve.html and enroll.html: Copy with fallbacks and
// visible feedback, plus the share sheet (AirDrop on iOS). One shared
// implementation in js/lib.js; this module wires it to the page's
// buttons. The text to hand over is #response on the approval page and
// #blob on the enrollment page.
//
// A namespace import, because the site deploys without versions and a
// browser may run this file against a js/lib.js it cached earlier
// (scripts are cached for a few minutes). A named import of something
// that copy lacks would stop this module before any button is wired.
// Without wireHandoff, Copy still works in its plain form and Share,
// which only the library can wire, is hidden.

import * as lib from "./lib.js";

const $ = (id) => document.getElementById(id);
const textarea = $("response") ?? $("blob");
const copy = $("copy");
const share = $("share");

if (typeof lib.wireHandoff === "function") {
  lib.wireHandoff({ textarea, copy, share, note: $("copy-note") });
} else {
  copy?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(textarea?.value ?? "");
      copy.textContent = "Copied ✓";
    } catch {
      copy.textContent = "Copy failed — long-press below";
    }
  });
  if (share) share.hidden = true;
}
