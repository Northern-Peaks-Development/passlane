#!/usr/bin/env node
// Serve the page locally with the response headers of the deployment
// (../headers.json), so that what a browser is allowed to do here is
// what it is allowed to do in production: a script or a style the
// content policy refuses is refused here too.
//
// Only the files the deployment uploads are served (see deploy.sh):
// the pages, style.css, js/ and the association file.
//
// Usage: node tests/serve.mjs [port]      (default 8000, on 127.0.0.1)

import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { dirname, join, normalize, sep } from "node:path";
import { fileURLToPath } from "node:url";

const page = dirname(dirname(fileURLToPath(import.meta.url)));

/** The deployment's response headers, as `headers.json` lists them. */
export function responseHeaders() {
  return JSON.parse(readFileSync(join(page, "headers.json"), "utf8"));
}

/** The site's pages: the same list as SITE_PAGES in deploy.sh. */
export const SITE_PAGES = ["index.html", "approve.html", "enroll.html", "pair.html", "test.html"];

/**
 * The content type a site path is served with, or null for a path that
 * is not part of the site. The same choice deploy.sh makes.
 */
export function siteContentType(path) {
  if (path === ".well-known/apple-app-site-association") return "application/json";
  if (SITE_PAGES.includes(path)) return "text/html; charset=utf-8";
  if (path === "style.css") return "text/css; charset=utf-8";
  if (/^js\/[^/]+\.js$/.test(path)) return "text/javascript; charset=utf-8";
  return null;
}

export function handler(request, response) {
  const headers = responseHeaders();
  const url = new URL(request.url, "http://localhost");
  let path = decodeURIComponent(url.pathname).replace(/^\/+/, "");
  if (path === "") path = "index.html";
  const type = siteContentType(path);
  const file = normalize(join(page, path));
  let body = null;
  if (type && file.startsWith(page + sep)) {
    try {
      body = readFileSync(file);
    } catch {
      body = null;
    }
  }
  if (body === null) {
    response.writeHead(404, { ...headers, "Content-Type": "text/plain; charset=utf-8" });
    response.end("not found\n");
    return;
  }
  response.writeHead(200, { ...headers, "Content-Type": type, "Cache-Control": "no-cache" });
  response.end(request.method === "HEAD" ? undefined : body);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const port = Number(process.argv[2] ?? 8000);
  createServer(handler).listen(port, "127.0.0.1", () => {
    console.log(`serving ${page} with the deployment's headers on http://127.0.0.1:${port}/`);
  });
}
