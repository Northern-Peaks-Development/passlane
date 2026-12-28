// Vault keys this page used to hold (passlane#149).
//
// The page approves reveals and holds no vault key: a vault's
// phone-held key is held by the Passlane app, in the device's Keychain
// behind Face ID. A web page can only keep a key in the browser's site
// storage, which the browser may evict and which has no such
// protection.
//
// An earlier version of the page did store such keys, inside the
// approver records (`keys` and `staged`). They are deleted the next time
// the approval, enrollment or landing page loads in that browser. The rest of a record —
// the page's own encryption key, the passkey's credential id, the
// computer's keys — stays, so reveal approvals go on working. The names
// of the vaults are kept in the record (`removedVaultKeys`) and shown in
// a notice until its owner has acknowledged it: the recovery sheet of
// each vault is the way back in.

import { listApprovers, mutateApprover } from "./keystore.js";

/** The longest vault name the notice shows, in characters. */
export const NAME_LIMIT = 64;

/** Text fit to stand inside a sentence: one line, of bounded length. */
export function singleLine(text, limit = NAME_LIMIT) {
  const flat = String(text ?? "")
    .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]+/g, " ")
    .trim();
  const chars = Array.from(flat);
  return chars.length > limit ? `${chars.slice(0, limit).join("")}…` : flat;
}

/** What the notice calls a stored key: its vault's name, or failing
 *  that the start of the vault's id. */
function nameOf(key, vaultId) {
  return singleLine(key?.vaultName) || `vault ${String(vaultId).slice(0, 8)}…`;
}

function unique(names) {
  return [...new Set(names)];
}

/** Whether a record still carries vault keys in either place. */
export function holdsVaultKeys(record) {
  return record != null && ("keys" in record || "staged" in record);
}

/**
 * The names of the vaults a record holds keys for: the held keys and
 * the ones an unfinished enrollment left (`staged`: a list per vault, or
 * a single key in records of an older shape). Each name once.
 */
export function storedVaultNames(record) {
  const names = [];
  for (const [vaultId, key] of Object.entries(record?.keys ?? {})) {
    names.push(nameOf(key, vaultId));
  }
  for (const [vaultId, entry] of Object.entries(record?.staged ?? {})) {
    for (const key of Array.isArray(entry) ? entry : [entry]) {
      if (key) names.push(nameOf(key, vaultId));
    }
  }
  return unique(names);
}

/**
 * The record without its vault keys, remembering their vaults' names
 * for the notice. A record that carries none comes back as it is.
 * Pure: returns the next record.
 */
export function withoutVaultKeys(record) {
  if (!holdsVaultKeys(record)) return record;
  const { keys: _keys, staged: _staged, ...rest } = record;
  const names = unique([...(record.removedVaultKeys ?? []), ...storedVaultNames(record)]);
  if (names.length) rest.removedVaultKeys = names;
  return rest;
}

/** The vault names still to be shown, across every record. */
export function namesToShow(records) {
  return unique((records ?? []).flatMap((record) => record?.removedVaultKeys ?? []));
}

/** The record once its notice was acknowledged. Pure. */
export function acknowledged(record) {
  if (!record || !("removedVaultKeys" in record)) return record;
  const { removedVaultKeys: _names, ...rest } = record;
  return rest;
}

/** The notice for the vaults whose keys were deleted. */
export function removalNotice(names) {
  const quoted = names.map((name) => `'${name}'`).join(", ");
  const one = names.length === 1;
  return (
    "This page no longer holds vault keys. " +
    `The ${one ? "key" : "keys"} it held in this browser for ${quoted} ` +
    `${one ? "was" : "were"} deleted. A vault's key is held by the Passlane app. ` +
    `The recovery sheet of ${one ? "the vault" : "each vault"} is the way back in: on the ` +
    "computer, run 'passlane --vault <name> hwkey remove --secret' with the sheet, then " +
    "'passlane --vault <name> hwkey add --phone' to create the key in the app " +
    "(<name> is the vault's name on that computer)."
  );
}

/** The button that puts the notice away for good. */
export const ACKNOWLEDGE_TITLE = "OK, I have read this";

/**
 * Delete the vault keys from every record and return the names to
 * show. Each record is rewritten inside its own transaction, from the
 * record as it is then. `store` is injected for the tests.
 */
export async function removeStoredKeys(store = { list: listApprovers, mutate: mutateApprover }) {
  for (const record of await store.list()) {
    if (!holdsVaultKeys(record)) continue;
    await store.mutate(record.rkid, (current) =>
      holdsVaultKeys(current) ? withoutVaultKeys(current) : null,
    );
  }
  return namesToShow(await store.list());
}

/** Forget the names once the notice was acknowledged. */
export async function acknowledgeRemoval(
  store = { list: listApprovers, mutate: mutateApprover },
) {
  for (const record of await store.list()) {
    if (!("removedVaultKeys" in record)) continue;
    await store.mutate(record.rkid, (current) =>
      "removedVaultKeys" in current ? acknowledged(current) : null,
    );
  }
}

/**
 * The page's part: delete what is stored and show the notice, at the
 * top of the page. It builds its own elements, so it does not depend on
 * which copy of a page's HTML a browser has cached, and it never
 * throws: without storage (a private window, for example) there is
 * nothing to delete and nothing to say.
 */
export async function showRemovedKeysNotice(doc = globalThis.document, store) {
  try {
    const names = await removeStoredKeys(store);
    if (!names.length || !doc || doc.getElementById("removed-keys")) return;
    const box = doc.createElement("div");
    box.id = "removed-keys";
    box.className = "notice";
    box.setAttribute("role", "alert");
    const text = doc.createElement("p");
    text.textContent = removalNotice(names);
    const ok = doc.createElement("button");
    ok.textContent = ACKNOWLEDGE_TITLE;
    ok.addEventListener("click", async () => {
      ok.disabled = true;
      try {
        await acknowledgeRemoval(store);
        box.remove();
      } catch {
        ok.disabled = false;
      }
    });
    box.append(text, ok);
    const main = doc.querySelector("main") ?? doc.body;
    const heading = main.querySelector("h1");
    if (heading) heading.after(box);
    else main.prepend(box);
  } catch {
    // No storage here, or no page to show it on.
  }
}
