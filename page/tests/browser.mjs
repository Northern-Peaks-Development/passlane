#!/usr/bin/env node
// The site's pages in a real browser, under the deployment's response
// headers: every page is loaded in headless Chrome from the local server
// (serve.mjs, the headers of ../headers.json), and the run fails on
//
//   - any uncaught error or unhandled rejection,
//   - any console message of level error (console.error, a file that
//     did not load),
//   - anything the content policy refused,
//   - a self-test (test.html) that does not finish with every test
//     passed.
//
// Before the pages, two canary pages that are not part of the site are
// loaded: one with an inline script (the policy must refuse it) and one
// whose script throws. A run in which the browser reports neither would
// pass whatever the pages do, so it fails instead.
//
// No dependencies: Chrome is driven over its DevTools protocol with
// node's own WebSocket (node 22 or later).
//
// Usage: node tests/browser.mjs
//   CHROME=/path/to/chrome   the browser to use (default: the first of
//                            google-chrome, chromium, … that is installed)

import { spawn } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { fileURLToPath } from "node:url";
import { handler, responseHeaders, SITE_PAGES } from "./serve.mjs";

const LOAD_TIMEOUT_MS = 30_000;
const SELF_TEST_TIMEOUT_MS = 120_000;
/** After the load event: time for an async start to fail, if it is going to. */
const SETTLE_MS = 500;
/** How long the self-test is still waited for once the page has reported a problem. */
const AFTER_PROBLEM_MS = 10_000;

/** The pages that are not part of the site, and what the browser must report on each. */
export const CANARIES = [
  {
    path: "__canary-policy.html",
    body: "<!doctype html><title>canary</title><script>document.title = 'ran';</script>",
    expect: "refused",
    what: "an inline script, which the content policy refuses",
  },
  {
    path: "__canary-error.html",
    body: '<!doctype html><title>canary</title><script type="module" src="./__canary-error.js"></script>',
    expect: "uncaught",
    what: "a script that throws",
  },
];
const CANARY_SCRIPT = { path: "__canary-error.js", body: 'throw new Error("canary");' };

/** The site as serve.mjs serves it, plus the canary pages, under the same headers. */
export function handlerWithCanaries(request, response) {
  const path = new URL(request.url, "http://localhost").pathname.replace(/^\/+/, "");
  const canary = CANARIES.find((c) => c.path === path);
  if (canary || path === CANARY_SCRIPT.path) {
    response.writeHead(200, {
      ...responseHeaders(),
      "Content-Type": canary ? "text/html; charset=utf-8" : "text/javascript; charset=utf-8",
    });
    response.end(canary ? canary.body : CANARY_SCRIPT.body);
    return;
  }
  handler(request, response);
}

/**
 * What the browser reported about one page, as problems: `{ kind, text }`
 * with kind "uncaught" (an exception or a rejection nothing handled),
 * "refused" (the content policy) or "console" (any other error-level
 * message). `events` are DevTools protocol events: `{ method, params }`.
 */
export function problemsOf(events) {
  const problems = [];
  // The browser reports one refusal twice, as a console message and as
  // an issue. The issues count only when no message says it.
  const issues = [];
  for (const { method, params } of events) {
    if (method === "Runtime.exceptionThrown") {
      const d = params.exceptionDetails;
      // An error's description is its message and its stack, which
      // names the place already.
      const text = d.exception?.description ?? `${d.exception?.value ?? d.text}${where(d.url, d.lineNumber)}`;
      problems.push({ kind: "uncaught", text });
    } else if (method === "Runtime.consoleAPICalled") {
      if (params.type !== "error" && params.type !== "assert") continue;
      const text = params.args.map((a) => a.description ?? String(a.value)).join(" ");
      problems.push({ kind: "console", text: `console.${params.type}: ${text}` });
    } else if (method === "Log.entryAdded") {
      const e = params.entry;
      if (e.level !== "error") continue;
      problems.push({
        kind: isPolicyRefusal(e.text) ? "refused" : "console",
        text: `${e.text}${where(e.url, e.lineNumber)}`,
      });
    } else if (method === "Audits.issueAdded") {
      const d = params.issue.details?.contentSecurityPolicyIssueDetails;
      if (params.issue.code !== "ContentSecurityPolicyIssue" || !d) continue;
      // A policy that only reports refuses nothing; the site has none.
      if (d.isReportOnly) continue;
      const blocked = d.blockedURL ? ` (${d.blockedURL})` : "";
      issues.push({
        kind: "refused",
        text: `the content policy refused something: ${d.violatedDirective}${blocked}`,
      });
    }
  }
  return problems.some((p) => p.kind === "refused") ? problems : [...problems, ...issues];
}

function isPolicyRefusal(text) {
  return /Content Security Policy/i.test(text);
}

function where(url, line) {
  return url ? ` (${url}${line === undefined ? "" : `:${line + 1}`})` : "";
}

/** The summary line the self-test page ends with, or null while it runs. */
export function selfTestSummary(text) {
  const m = /(\d+) passed, (\d+) failed\s*$/.exec(text ?? "");
  return m ? { passed: Number(m[1]), failed: Number(m[2]) } : null;
}

/** The browser to run: $CHROME, or the first known name found on the PATH or in /Applications. */
export function findChrome(env = process.env, exists = existsSync) {
  if (env.CHROME) return env.CHROME;
  const names = ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome"];
  for (const dir of (env.PATH ?? "").split(delimiter).filter(Boolean)) {
    for (const name of names) {
      if (exists(join(dir, name))) return join(dir, name);
    }
  }
  for (const app of [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
  ]) {
    if (exists(app)) return app;
  }
  return null;
}

/** A DevTools protocol connection: `send` a command, `on` every event. */
function connect(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let nextId = 1;
    const pending = new Map();
    const listeners = new Set();
    ws.addEventListener("error", () => reject(new Error("no DevTools connection to the browser")));
    ws.addEventListener("close", () => {
      for (const { reject: fail } of pending.values()) fail(new Error("the browser closed the connection"));
      pending.clear();
    });
    ws.addEventListener("message", (message) => {
      const data = JSON.parse(message.data);
      if (data.id !== undefined) {
        const waiting = pending.get(data.id);
        pending.delete(data.id);
        if (data.error) waiting?.reject(new Error(`${waiting.method}: ${data.error.message}`));
        else waiting?.resolve(data.result);
      } else {
        for (const listener of listeners) listener(data);
      }
    });
    ws.addEventListener("open", () =>
      resolve({
        send(method, params = {}, sessionId) {
          const id = nextId++;
          return new Promise((res, rej) => {
            pending.set(id, { resolve: res, reject: rej, method });
            ws.send(JSON.stringify({ id, method, params, sessionId }));
          });
        },
        on(listener) {
          listeners.add(listener);
          return () => listeners.delete(listener);
        },
        close: () => ws.close(),
      }),
    );
  });
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/**
 * Load one page in a tab of its own and return what the browser reported
 * while it loaded: `{ events, selfTest }`. With `selfTest`, the page is
 * waited on until its #out carries the summary line.
 */
async function loadPage(cdp, url, { selfTest = false } = {}) {
  const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
  const events = [];
  let loaded;
  const load = new Promise((resolve) => (loaded = resolve));
  const off = cdp.on((event) => {
    if (event.sessionId !== sessionId) return;
    events.push(event);
    if (event.method === "Page.loadEventFired") loaded();
  });
  try {
    for (const domain of ["Page", "Runtime", "Log", "Audits"]) {
      await cdp.send(`${domain}.enable`, {}, sessionId);
    }
    const navigation = await cdp.send("Page.navigate", { url }, sessionId);
    if (navigation.errorText) throw new Error(`${url}: ${navigation.errorText}`);
    await Promise.race([
      load,
      sleep(LOAD_TIMEOUT_MS).then(() => {
        throw new Error(`${url}: not loaded after ${LOAD_TIMEOUT_MS / 1000} s`);
      }),
    ]);
    let summary = null;
    if (selfTest) {
      let deadline = Date.now() + SELF_TEST_TIMEOUT_MS;
      let shortened = false;
      while (summary === null && Date.now() < deadline) {
        const { result } = await cdp.send(
          "Runtime.evaluate",
          { expression: 'document.getElementById("out")?.textContent ?? ""', returnByValue: true },
          sessionId,
        );
        summary = selfTestSummary(result.value);
        if (summary !== null) break;
        // A problem may have stopped the page's script, and then the
        // summary never comes: the run is failed already, so the wait
        // is cut short.
        if (!shortened && problemsOf(events).length > 0) {
          shortened = true;
          deadline = Math.min(deadline, Date.now() + AFTER_PROBLEM_MS);
        }
        await sleep(100);
      }
    }
    await sleep(SETTLE_MS);
    return { events, selfTest: summary };
  } finally {
    off();
    await cdp.send("Target.closeTarget", { targetId }).catch(() => {});
  }
}

/** Start headless Chrome with a profile of its own; resolves with its DevTools address. */
function launch(chrome, profile) {
  const args = [
    "--headless=new",
    "--remote-debugging-port=0",
    `--user-data-dir=${profile}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-extensions",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-sync",
    // Nothing of the machine's own stores: no OS keychain, no saved passwords.
    "--use-mock-keychain",
    "--password-store=basic",
    "about:blank",
  ];
  // A CI runner may not let Chrome set up its sandbox (no user
  // namespaces for an unprivileged process). The only pages loaded are
  // this repository's own, from this machine.
  if (process.env.CI) args.unshift("--no-sandbox");
  const child = spawn(chrome, args, { stdio: ["ignore", "ignore", "pipe"] });
  const address = new Promise((resolve, reject) => {
    let stderr = "";
    const timer = setTimeout(
      () => reject(new Error(`the browser did not start in ${LOAD_TIMEOUT_MS / 1000} s:\n${stderr}`)),
      LOAD_TIMEOUT_MS,
    );
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
      const m = /DevTools listening on (ws:\/\/\S+)/.exec(stderr);
      if (m) {
        clearTimeout(timer);
        resolve(m[1]);
      }
    });
    child.on("error", (e) => {
      clearTimeout(timer);
      reject(new Error(`cannot start ${chrome}: ${e.message}`));
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`the browser exited (${code}) before it listened:\n${stderr}`));
    });
  });
  return { child, address };
}

async function run() {
  const chrome = findChrome();
  if (!chrome) {
    throw new Error("no Chrome or Chromium found: install one, or name it in CHROME");
  }
  const server = createServer(handlerWithCanaries);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const profile = mkdtempSync(join(tmpdir(), "passlane-page-browser-"));
  const { child, address } = launch(chrome, profile);
  let failures = 0;
  let cdp = null;
  const fail = (line) => {
    failures++;
    console.log(`FAIL ${line}`);
  };
  try {
    cdp = await connect(await address);
    const { product } = await cdp.send("Browser.getVersion");
    console.log(`${product}, pages from ${origin} with the headers of headers.json\n`);

    for (const canary of CANARIES) {
      const { events } = await loadPage(cdp, `${origin}/${canary.path}`);
      const seen = problemsOf(events).some((p) => p.kind === canary.expect);
      if (seen) console.log(`ok   canary: the browser reports ${canary.what}`);
      else fail(`canary: the browser did not report ${canary.what} — this run would not see one on a page`);
    }

    for (const page of SITE_PAGES) {
      const isSelfTest = page === "test.html";
      const { events, selfTest } = await loadPage(cdp, `${origin}/${page}`, { selfTest: isSelfTest });
      const problems = problemsOf(events);
      const lines = [...new Set(problems.map((p) => `${p.kind}: ${p.text}`))];
      if (isSelfTest) {
        if (selfTest === null) lines.push("the self-test did not finish");
        else if (selfTest.failed > 0 || selfTest.passed === 0) {
          lines.push(`the self-test: ${selfTest.passed} passed, ${selfTest.failed} failed`);
        }
      }
      if (lines.length === 0) {
        const tests = isSelfTest ? ` (self-test: ${selfTest.passed} passed)` : "";
        console.log(`ok   /${page}: no error, nothing refused${tests}`);
      } else {
        fail(`/${page}\n${lines.map((l) => `     ${l}`).join("\n")}`);
      }
    }
  } finally {
    // The browser is asked to close, so that its other processes have
    // stopped writing to the profile before the profile is deleted, and
    // is killed only when it does not.
    child.removeAllListeners("exit");
    const exited =
      child.exitCode !== null || child.signalCode !== null
        ? Promise.resolve()
        : new Promise((resolve) => child.once("exit", resolve));
    // Neither wait is open-ended: a browser that does not answer the
    // request, or does not exit after it, is killed.
    await Promise.race([cdp?.send("Browser.close").catch(() => {}), sleep(5000)]);
    await Promise.race([exited, sleep(5000)]);
    child.kill("SIGKILL");
    cdp?.close();
    server.close();
    server.closeAllConnections?.();
    // A profile that cannot be deleted is left in the temporary
    // directory and said so; it does not change the result of the run.
    try {
      rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    } catch (e) {
      console.log(`note: the browser's profile was not deleted (${e.message})`);
    }
  }
  console.log(failures === 0 ? "\nevery page is clean" : `\n${failures} failed`);
  return failures === 0 ? 0 : 1;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  run().then(
    (code) => process.exit(code),
    (e) => {
      console.error(`browser run failed: ${e.message}`);
      process.exit(1);
    },
  );
}
