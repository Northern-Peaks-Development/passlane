// The handoff of approve.html and enroll.html: Copy with fallbacks and
// visible feedback, plus the share sheet (AirDrop on iOS). One shared
// implementation in js/lib.js; this module wires it to the page's
// buttons. The text to hand over is #response on the approval page and
// #blob on the enrollment page.

import { wireHandoff } from "./lib.js";

const $ = (id) => document.getElementById(id);

wireHandoff({
  textarea: $("response") ?? $("blob"),
  copy: $("copy"),
  share: $("share"),
  note: $("copy-note"),
});
