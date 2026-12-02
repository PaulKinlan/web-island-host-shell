import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import worker from "../src/worker.ts";
import seatsWorker from "../src/seats-worker.ts";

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

async function verifyEcdsa(canonicalPayload, sigB64u, publicKeyJwk) {
  const key = await crypto.subtle.importKey(
    "jwk",
    publicKeyJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
  const padded = sigB64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (sigB64u.length % 4)) % 4);
  const bin = atob(padded);
  const sigBytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) sigBytes[i] = bin.charCodeAt(i);
  return crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    sigBytes,
    new TextEncoder().encode(canonicalPayload),
  );
}

describe("Host Worker & Separate-Origin Seats Worker security, manifests, and HTML hygiene", () => {
  it("sets frame-ancestors CSP allowing separate seats origin, omits X-Frame-Options, and sets no-cache", async () => {
    const env = createMockEnv();
    const htmlRes = await worker.fetch(new Request("https://web-island-host-shell.example/"), env);
    assert.equal(htmlRes.status, 200);
    assert.equal(htmlRes.headers.get("Cache-Control"), "no-cache");
    assert.equal(htmlRes.headers.get("X-Frame-Options"), null);
    const csp = htmlRes.headers.get("Content-Security-Policy") || "";
    assert.ok(csp.includes("frame-ancestors 'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*"));
    assert.ok(csp.includes("frame-src 'self' https://web-island-seats-origin.kinlan-test.workers.dev"));
    assert.ok(csp.includes("connect-src 'self' https://web-island-seats-origin.kinlan-test.workers.dev"));

    for (const assetPath of ["/index.html", "/styles.css", "/app.js", "/lib/web-island-element.js", "/lib/syntax-highlight.js"]) {
      const res = await worker.fetch(new Request(`https://web-island-host-shell.example${assetPath}`), env);
      assert.equal(res.status, 200, `Expected 200 for ${assetPath}`);
      assert.equal(res.headers.get("Cache-Control"), "no-cache", `Expected no-cache for ${assetPath}`);
      assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
    }
  });

  it("serves /.well-known/web-island.json and per-island manifests with accurate isolation metadata", async () => {
    const env = createMockEnv();
    const rootRes = await worker.fetch(
      new Request("https://web-island-host-shell.example/.well-known/web-island.json"),
      env,
    );
    assert.equal(rootRes.status, 200);
    const rootManifest = await rootRes.json();
    assert.equal(rootManifest.islands.length, 3);
    assert.ok(rootManifest.brokerSigningKey?.publicKeyJwk?.crv === "P-256");

    const seatsEntry = rootManifest.islands.find((i) => i.id === "seats");
    assert.equal(seatsEntry.originModel, "separate-worker-origin");
    assert.equal(seatsEntry.sandbox, "allow-scripts allow-same-origin");
    assert.ok(seatsEntry.islandUrl.startsWith("https://web-island-seats-origin.kinlan-test.workers.dev/"));

    for (const id of ["seats", "budget", "calendar"]) {
      const res = await worker.fetch(
        new Request(`https://web-island-host-shell.example/.well-known/web-island/${id}.json`),
        env,
      );
      assert.equal(res.status, 200);
      const data = await res.json();
      assert.equal(data.id, id);
      assert.ok(Array.isArray(data.tools) && data.tools.length >= 2);
    }

    const unknownRes = await worker.fetch(
      new Request("https://web-island-host-shell.example/.well-known/web-island/unknown.json"),
      env,
    );
    assert.equal(unknownRes.status, 404);
  });

  it("serves host islands with external JS/CSS, locked ISLAND_INIT, and applyTokens url/expression/javascript guard", async () => {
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
    }

    const jsRes = await worker.fetch(new Request("https://web-island-host-shell.example/islands/island.js"), env);
    assert.equal(jsRes.status, 200);
    const jsText = await jsRes.text();
    assert.ok(jsText.includes("initialized"), "island.js must lock ISLAND_INIT once initialized");
    assert.ok(
      jsText.includes("url\\(|expression\\(|javascript:"),
      "island.js applyTokens must reject url(), expression(), and javascript:",
    );
    assert.ok(jsText.includes('source: "user"') && jsText.includes('source: "tool"'), "island.js must distinguish user vs tool events");
  });

  it("serves separate-origin companion seatsWorker with strict frame-ancestors CSP and issuer-pinned ECDSA signing", async () => {
    const htmlRes = await seatsWorker.fetch(
      new Request("https://web-island-seats-origin.kinlan-test.workers.dev/"),
    );
    assert.equal(htmlRes.status, 200);
    const html = await htmlRes.text();
    const csp = htmlRes.headers.get("Content-Security-Policy") || "";
    assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html));
    assert.ok(!/<style\b/i.test(html));
    assert.ok(csp.includes("connect-src https://web-island-seats-origin.kinlan-test.workers.dev"));
    assert.ok(
      csp.includes("frame-ancestors 'self' https://web-island-host-shell.kinlan-test.workers.dev https://aifoc.us"),
    );

    const jsRes = await seatsWorker.fetch(
      new Request("https://web-island-seats-origin.kinlan-test.workers.dev/islands/seats.js"),
    );
    assert.equal(jsRes.status, 200);
    const jsText = await jsRes.text();
    assert.ok(jsText.includes("initialized"), "seats.js must lock ISLAND_INIT");
    assert.ok(jsText.includes("url\\(|expression\\(|javascript:"), "seats.js must strip url/expression/javascript");

    const manifestRes = await seatsWorker.fetch(
      new Request("https://web-island-seats-origin.kinlan-test.workers.dev/.well-known/web-island.json"),
    );
    assert.equal(manifestRes.status, 200);
    const manifest = await manifestRes.json();
    const pinnedIssuerJwk = manifest.issuerSigningKey.publicKeyJwk;
    assert.equal(pinnedIssuerJwk.crv, "P-256");

    const signRes = await seatsWorker.fetch(
      new Request("https://web-island-seats-origin.kinlan-test.workers.dev/api/sign-seat-hold", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ seatId: "B2", priceUsd: 65 }),
      }),
    );
    assert.equal(signRes.status, 200);
    const signed = await signRes.json();
    assert.equal(signed.receipt.issuerOrigin, "https://web-island-seats-origin.kinlan-test.workers.dev");
    assert.equal(await verifyEcdsa(signed.canonicalPayload, signed.signatureB64u, pinnedIssuerJwk), true);
  });

  it("enforces broker routing policy and pins broker JWK from /.well-known/web-island.json against forgery", async () => {
    const env = createMockEnv();
    const manifestRes = await worker.fetch(
      new Request("https://web-island-host-shell.example/.well-known/web-island.json"),
      env,
    );
    const manifest = await manifestRes.json();
    const pinnedBrokerJwk = manifest.brokerSigningKey.publicKeyJwk;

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
    assert.equal(await verifyEcdsa(signed.canonicalPayload, signed.signatureB64u, pinnedBrokerJwk), true);

    // Attacker keypair forgery must fail against pinned manifest JWK
    const attacker = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const forgedPayload = JSON.stringify({ holdId: "forged", amountUsd: 1 });
    const sigBuf = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        attacker.privateKey,
        new TextEncoder().encode(forgedPayload),
      ),
    );
    let bin = "";
    for (let i = 0; i < sigBuf.length; i += 1) bin += String.fromCharCode(sigBuf[i]);
    const forgedSigB64u = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    assert.equal(await verifyEcdsa(forgedPayload, forgedSigB64u, pinnedBrokerJwk), false);
  });

  it("keeps public/index.html free of inline scripts, static SVG text, misleading origin claims, and unsafe links", () => {
    const html = fs.readFileSync(path.join(root, "public/index.html"), "utf8");
    assert.equal(/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), false, "No inline <script> allowed");
    assert.equal(/<[a-z][^>]*\son[a-z]+\s*=/i.test(html), false, "No inline event handlers allowed");
    assert.equal(/<[a-z][^>]*\ssrcdoc\s*=/i.test(html), false, "No srcdoc allowed");
    assert.equal(/<[a-z][^>]*\sstyle\s*=/i.test(html), false, "No inline style attributes in index.html");
    assert.equal(/<text\b/i.test(html), false, "No static <svg><text> diagrams allowed in index.html");
    assert.equal(/three distinct origins|3 distinct origins|3 isolated widget workers/i.test(html), false, "Framing must be honest");

    const blankLinks = html.match(/<a\b[^>]*target="_blank"[^>]*>/gi) || [];
    assert.ok(blankLinks.length > 0);
    for (const tag of blankLinks) {
      assert.ok(tag.includes('rel="noopener noreferrer"'), `External link missing noopener noreferrer: ${tag}`);
    }
  });
});
