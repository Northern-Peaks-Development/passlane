// A link's fragment: read once, then taken out of the address.
//
// Everything a passlane link carries rides its fragment, which a browser
// never sends to the site. The browser itself keeps the address of an
// open page, though: in the address bar, in its history, and in the tabs
// it restores after a restart. So a page reads its fragment as the first
// thing it does and replaces the address with its bare path. From then
// on the address holds nothing of the link, and a reload finds nothing
// to read: the link has to be opened again.

/**
 * The fragment of the page's address (`#…`, or "" when there is none),
 * removed from the address in the same step. `loc` and `hist` are
 * injected by the tests.
 */
export function takeFragment(loc = globalThis.location, hist = globalThis.history) {
  const hash = loc?.hash ?? "";
  if (hash && typeof hist?.replaceState === "function") {
    try {
      hist.replaceState(hist.state ?? null, "", `${loc.pathname ?? ""}${loc.search ?? ""}`);
    } catch {
      // An address that cannot be rewritten (a page opened from disk, a
      // sandboxed frame): the page works as before, with its address
      // left as it was.
    }
  }
  return hash;
}
