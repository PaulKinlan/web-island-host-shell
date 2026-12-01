import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import worker from "../src/worker.ts";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

function createMockEnv() {
  return {
    ASSETS: {
      async fetch(request) {
        const url = new URL(request.url);
        const rel = url.pathname === "/" ? "index.html" : url.pathname.replace(/^\//, "");
        const fullPath = path.join(root, "public", rel);
        if (!fs.existsSync(fullPath)) {
          return new Response("Not Found", { status: 404 });
        }
        const body = fs.readFileSync(fullPath);
        const contentType = rel.endsWith(".html")
          ? "text/html; charset=utf-8"
          : rel.endsWith(".css")
            ? "text/css; charset=utf-8"
            : "application/javascript; charset=utf-8";
        return new Response(body, {
          status: 200,
          headers: { "Content-Type": contentType },
        });
      },
    },
  };
}

describe("Worker CSP, caching, island routes, and HTML hygiene", () => {
  it("sets frame-ancestors CSP, omits X-Frame-Options, and sets no-cache on HTML and static assets", async () => {
    const env = createMockEnv();
    const htmlRes = await worker.fetch(new Request("https://web-island-host-shell.example/"), env);
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.headers.get("Cache-Control"), "no-cache");
    assert.equal(htmlRes.headers.get("X-Frame-Options"), null);
    const csp = htmlRes.headers.get("Content-Security-Policy") || "";
    assert.ok(csp.includes("frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*"));

    for (const assetPath of ["/index.html", "/styles.css", "/app.js", "/lib/web-island-element.js", "/lib/syntax-highlight.js"]) {
      const res = await worker.fetch(new Request(`https://web-island-host-shell.example${assetPath}`), env);
      assert.equal(res.status, 200, `Expected 200 for ${assetPath}`);
      assert.equal(res.headers.get("Cache-Control"), "no-cache", `Expected no-cache for ${assetPath}`);
      assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
    }
  });

  it("serves all three islands with external JS/CSS, zero inline scripts, and strict CSP", async () => {
    const env = createMockEnv();
    for (const id of ["seats", "budget", "calendar"]) {
      const res = await worker.fetch(new Request(`https://web-island-host-shell.example/islands/${id}`), env);
      assert.equal(res.status, 200);
      const html = await res.text();
      const csp = res.headers.get("Content-Security-Policy") || "";
      assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), `Island ${id} must not contain inline scripts`);
      assert.ok(!/<style\b/i.test(html), `Island ${id} must not contain inline style blocks`);
      assert.ok(html.includes("/islands/island.js"));
      assert.ok(html.includes("/islands/island.css"));
      assert.ok(csp.includes("script-src https://web-island-host-shell.example"));
      assert.ok(csp.includes("connect-src 'none'"));
      assert.ok(csp.includes("frame-ancestors 'self' https://web-island-host-shell.example https://aifoc.us"));
    }

    const jsRes = await worker.fetch(new Request("https://web-island-host-shell.example/islands/island.js"), env);
    assert.equal(jsRes.status, 200);
    assert.equal(jsRes.headers.get("Cache-Control"), "no-cache");

    const cssRes = await worker.fetch(new Request("https://web-island-host-shell.example/islands/island.css"), env);
    assert.equal(cssRes.status, 200);
    assert.equal(cssRes.headers.get("Cache-Control"), "no-cache");
  });

  it("enforces broker routing policy via /api/check-route and signs verifiable holds via /api/sign-hold", async () => {
    const env = createMockEnv();
    const denyRes = await worker.fetch(
      new Request("https://web-island-host-shell.example/api/check-route", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ fromContext: "seats", targetIslandId: "budget", toolName: "set_line_item" }),
      }),
      env,
    );
    assert.equal(denyRes.status, 403);
    const denyBody = await denyRes.json();
    assert.equal(denyBody.allowed, false);
    assert.equal(denyBody.via, "rejected");

    const signRes = await worker.fetch(
      new Request("https://web-island-host-shell.example/api/sign-hold", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ seatId: "B2", amountUsd: 65, slotIso: "2026-12-10T09:30Z" }),
      }),
      env,
    );
    assert.equal(signRes.status, 200);
    const signed = await signRes.json();
    const key = await crypto.subtle.importKey(
      "jwk",
      signed.publicKeyJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const padded = signed.signatureB64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (signed.signatureB64u.length % 4)) % 4);
    const bin = atob(padded);
    const sigBytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) sigBytes[i] = bin.charCodeAt(i);
    const valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      sigBytes,
      new TextEncoder().encode(signed.canonicalPayload),
    );
    assert.equal(valid, true);
  });

  it("keeps public/index.html free of inline scripts, inline style attributes, and on*= handlers", () => {
    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, "No inline <script> allowed");
    assert.equal(/<[a-z][^>]*\son[a-z]+\s*=/i.test(html), false, "No inline event handlers allowed");
    assert.equal(/<[a-z][^>]*\ssrcdoc\s*=/i.test(html), false, "No srcdoc allowed");
    assert.equal(/<[a-z][^>]*\sstyle\s*=/i.test(html), false, "No inline style attributes in index.html");
  });
});
