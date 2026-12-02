import test from "node:test";
import assert from "node:assert/strict";
import { ISLAND_CATALOG, sanitizeTokens, validateBrokerRoute } from "../src/protocol.ts";
import { cleanTokens, resolveSandboxPolicy, validateManifestTool } from "../public/lib/web-island-element.js";

test("sanitizeTokens and cleanTokens consistently retain allowlisted CSS tokens and reject url/expression/javascript injection", () => {
  const input = {
    "--island-bg": "#ffffff",
    "--island-accent": "#1d4ed8",
    "--island-font": "url(https://evil.example/a)",
    "--island-fg": "expression(alert(1))",
    "--island-radius": "javascript:alert(1)",
    "--host-override": "fixed",
  };
  const expected = {
    "--island-bg": "#ffffff",
    "--island-accent": "#1d4ed8",
  };
  assert.deepEqual(sanitizeTokens(input), expected);
  assert.deepEqual(cleanTokens(input), expected);
});

test("ISLAND_CATALOG declares all three islands with accurate origin models, manifests, and tools", () => {
  const ids = Object.keys(ISLAND_CATALOG);
  assert.deepEqual(ids, ["seats", "budget", "calendar"]);
  assert.equal(ISLAND_CATALOG.seats.originModel, "separate-worker-origin");
  assert.equal(ISLAND_CATALOG.seats.sandbox, "allow-scripts allow-same-origin");
  assert.equal(ISLAND_CATALOG.budget.originModel, "opaque-sandbox-host-worker");
  assert.equal(ISLAND_CATALOG.budget.sandbox, "allow-scripts");
  assert.equal(ISLAND_CATALOG.calendar.originModel, "opaque-sandbox-host-worker");
  assert.equal(ISLAND_CATALOG.calendar.sandbox, "allow-scripts");
  for (const def of Object.values(ISLAND_CATALOG)) {
    assert.ok(def.tools.length >= 2);
    assert.match(def.manifestPath, /^\/\.well-known\/web-island\/[a-z]+\.json$/);
  }
});

test("validateBrokerRoute permits host-mediated calls and denies direct peer or undeclared tool calls", () => {
  const direct = validateBrokerRoute("seats", "budget", "set_line_item");
  assert.equal(direct.allowed, false);
  assert.equal(direct.via, "rejected");

  const hostOk = validateBrokerRoute("host", "calendar", "reserve_slot");
  assert.equal(hostOk.allowed, true);
  assert.equal(hostOk.via, "host-broker");

  const seatsSignOk = validateBrokerRoute("host", "seats", "sign_seat_hold");
  assert.equal(seatsSignOk.allowed, true);

  const unknownTool = validateBrokerRoute("host", "seats", "drop_database");
  assert.equal(unknownTool.allowed, false);

  const unknownIsland = validateBrokerRoute("host", "payments", "charge");
  assert.equal(unknownIsland.allowed, false);
});

test("resolveSandboxPolicy permits allow-same-origin only on cross-origin URLs", () => {
  assert.equal(
    resolveSandboxPolicy(
      "https://web-island-seats-origin.kinlan-test.workers.dev/islands/seats",
      "allow-scripts allow-same-origin",
      "https://web-island-host-shell.kinlan-test.workers.dev",
    ),
    "allow-scripts allow-same-origin",
  );
  // Same-origin must NEVER receive allow-same-origin
  assert.equal(
    resolveSandboxPolicy(
      "/islands/budget",
      "allow-scripts allow-same-origin",
      "https://web-island-host-shell.kinlan-test.workers.dev",
    ),
    "allow-scripts",
  );
  assert.equal(
    resolveSandboxPolicy(
      "https://web-island-host-shell.kinlan-test.workers.dev/islands/calendar",
      "allow-scripts allow-same-origin",
      "https://web-island-host-shell.kinlan-test.workers.dev",
    ),
    "allow-scripts",
  );
});

test("validateManifestTool enforces declared tool names and required parameters", () => {
  const budgetTools = ISLAND_CATALOG.budget.tools;
  assert.deepEqual(
    validateManifestTool(budgetTools, "set_line_item", { label: "Seat A1", amountUsd: 45 }),
    { ok: true },
  );
  const missingParam = validateManifestTool(budgetTools, "set_line_item", { label: "Seat A1" });
  assert.equal(missingParam.ok, false);
  const undeclared = validateManifestTool(budgetTools, "transfer_funds", {});
  assert.equal(undeclared.ok, false);
});
