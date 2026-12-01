import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  detectLanguage,
  tokenizeCode,
} from "../public/lib/syntax-highlight.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");

describe("CSP-safe syntax highlighter", () => {
  it("tokenizes JS + HTML setup snippets losslessly with expected token classes", () => {
    const sample = [
      "<!-- 1. Page HTML Setup -->",
      '<web-island island-id="seats" src="/islands/seats" title="Venue Seat Inventory"></web-island>',
      "// Comparison must not misparse as an HTML tag",
      "const ready = count < 3 && retries >= 0;",
      'const res = await seatsIsland.invokeTool("select_seat", { seatId: "B2" });',
    ].join("\n");

    assert.equal(detectLanguage(sample), "js");
    const tokens = tokenizeCode(sample, "js");
    assert.equal(tokens.map((t) => t.value).join(""), sample);

    const types = new Set(tokens.map((t) => t.type));
    assert.ok(types.has("cm"));
    assert.ok(types.has("tag"));
    assert.ok(types.has("attr"));
    assert.ok(types.has("str"));
    assert.ok(types.has("kw"));
    assert.ok(types.has("num"));
    assert.ok(types.has("fn"));

    const retriesToken = tokens.find((t) => t.value.includes("retries"));
    assert.equal(retriesToken?.type, "plain");
  });

  it("tokenizes JSON manifests and verdicts losslessly", () => {
    const sample = JSON.stringify(
      {
        allowed: false,
        via: "rejected",
        broker: "host-broker",
        islandCount: 3,
      },
      null,
      2,
    );

    assert.equal(detectLanguage(sample), "json");
    const tokens = tokenizeCode(sample, "json");
    assert.equal(tokens.map((t) => t.value).join(""), sample);
    assert.ok(tokens.some((t) => t.type === "key" && t.value === '"allowed"'));
    assert.ok(tokens.some((t) => t.type === "deny" && t.value === '"rejected"'));
    assert.ok(tokens.some((t) => t.type === "ok" && t.value === '"host-broker"'));
    assert.ok(tokens.some((t) => t.type === "num" && t.value === "3"));
  });

  it("tokenizes MessageChannel wire logs losslessly", () => {
    const sample = [
      '[12:00:00.100] (seats) HOST -> ISLAND {"type":"ISLAND_INIT"}',
      '[12:00:00.120] (seats) ISLAND -> HOST {"type":"ISLAND_READY","height":176}',
      "[POLICY CHECK] DENIED seats -> budget | sandbox=BLOCKED:SecurityError broker=rejected",
    ].join("\n");

    assert.equal(detectLanguage(sample), "wire");
    const tokens = tokenizeCode(sample, "wire");
    assert.equal(tokens.map((t) => t.value).join(""), sample);
    assert.ok(tokens.some((t) => t.type === "hdr" && t.value === "HOST -> ISLAND"));
    assert.ok(tokens.some((t) => t.type === "deny" && t.value === "DENIED"));
    assert.ok(tokens.some((t) => t.type === "deny" && t.value === "SecurityError"));
  });

  it("keeps public client files free of unsafe HTML injection sinks", () => {
    const files = [
      "public/lib/syntax-highlight.js",
      "public/lib/web-island-element.js",
      "public/app.js",
    ];
    const sinkRe = /\b(innerHTML|outerHTML|insertAdjacentHTML|setHTMLUnsafe|createContextualFragment|document\.write)\b|\beval\s*\(|\bnew\s+Function\b/;
    for (const rel of files) {
      const src = fs.readFileSync(path.join(root, rel), "utf8");
      assert.equal(sinkRe.test(src), false, `Unsafe sink found in ${rel}`);
    }
  });
});
