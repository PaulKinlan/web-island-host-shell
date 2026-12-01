import test from "node:test";
import assert from "node:assert/strict";
import { ISLAND_CATALOG, sanitizeTokens, validateBrokerRoute } from "../src/protocol.ts";

test("sanitizeTokens retains allowlisted CSS tokens and rejects URL injection", () => {
  const clean = sanitizeTokens({
    "--island-bg": "#ffffff",
    "--island-accent": "#1d4ed8",
    "--island-font": "url(https://evil.example/a)",
    "--host-override": "fixed",
  });
  assert.deepEqual(clean, {
    "--island-bg": "#ffffff",
    "--island-accent": "#1d4ed8",
  });
});

test("ISLAND_CATALOG declares all three islands with unique manifests and tools", () => {
  const ids = Object.keys(ISLAND_CATALOG);
  assert.deepEqual(ids, ["seats", "budget", "calendar"]);
  for (const def of Object.values(ISLAND_CATALOG)) {
    assert.ok(def.tools.length >= 2);
    assert.match(def.manifestPath, /^\/\.well-known\/web-island\/[a-z]+\.json$/);
  }
});

test("validateBrokerRoute permits host-mediated calls and denies direct peer calls", () => {
  const direct = validateBrokerRoute("seats", "budget", "set_line_item");
  assert.equal(direct.allowed, false);
  assert.equal(direct.via, "rejected");

  const hostOk = validateBrokerRoute("host", "calendar", "reserve_slot");
  assert.equal(hostOk.allowed, true);
  assert.equal(hostOk.via, "host-broker");

  const unknownTool = validateBrokerRoute("host", "seats", "drop_database");
  assert.equal(unknownTool.allowed, false);
});
