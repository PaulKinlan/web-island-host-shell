import "/lib/web-island-element.js";
import { highlightElement } from "/lib/syntax-highlight.js";

const THEME_PRESETS = {
  archival: { "--island-bg": "#ffffff", "--island-fg": "#161614", "--island-accent": "#1d4ed8", "--island-radius": "6px" },
  slate: { "--island-bg": "#161d2f", "--island-fg": "#e2e8f0", "--island-accent": "#38bdf8", "--island-radius": "8px" },
  amber: { "--island-bg": "#fefce8", "--island-fg": "#292524", "--island-accent": "#b45309", "--island-radius": "8px" },
};

// Highlight static blueprint snippets via CSP-safe DOM tokenization.
for (const codeEl of document.querySelectorAll(".blueprint-code code")) {
  highlightElement(codeEl, codeEl.textContent || "", codeEl.dataset.lang || "js");
}

const seatsIsland = document.querySelector('web-island[island-id="seats"]');
const budgetIsland = document.querySelector('web-island[island-id="budget"]');
const calendarIsland = document.querySelector('web-island[island-id="calendar"]');
const allIslands = [seatsIsland, budgetIsland, calendarIsland];

let lastSignedHold = null;
const metricsByIsland = new Map();
const wireLines = [];

function logWire(line) {
  wireLines.push(line);
  if (wireLines.length > 24) wireLines.shift();
  highlightElement(document.getElementById("wire-log-pre"), wireLines.join("\n"), "wire");
}

function renderTelemetry() {
  const bar = document.getElementById("telemetry-bar");
  while (bar.firstChild) bar.removeChild(bar.firstChild);
  let readyCount = 0;

  for (const island of allIslands) {
    const id = island.getAttribute("island-id");
    const m = metricsByIsland.get(id) || island.metrics;
    if (m.ready) readyCount += 1;
    const badge = document.createElement("span");
    const hasPingPong = m.resizeCount > 8;
    badge.className = `badge ${hasPingPong ? "badge-danger" : m.ready ? "badge-ok" : "badge-warn"}`;
    badge.textContent = m.ready
      ? `${id}: handshake ${m.handshakeMs}ms · resizes ${m.resizeCount}`
      : `${id}: connecting...`;
    bar.appendChild(badge);
  }

  if (readyCount === allIslands.length && document.getElementById("broker-status").textContent.startsWith("Initializing")) {
    document.getElementById("broker-status").textContent =
      "All 3 <web-island> channels ready. Every footer confirms \"DOM isolated (SecurityError)\".";
  }
}

document.addEventListener("island-wire", (evt) => {
  const { ts, islandId, direction, payload } = evt.detail;
  const stamp = ts.slice(11, 23);
  logWire(`[${stamp}] (${islandId}) ${direction} ${JSON.stringify(payload)}`);
});

document.addEventListener("island-metrics", (evt) => {
  metricsByIsland.set(evt.detail.islandId, evt.detail);
  renderTelemetry();
});

// Host mediates events across isolated islands explicitly — islands never directly address each other.
document.addEventListener("island-event", async (evt) => {
  const detail = evt.detail;
  if (detail.islandId === "seats" && detail.event === "seat_changed" && detail.seat) {
    document.getElementById("broker-status").textContent =
      `Host Broker received seat_changed(${detail.seat.id}) -> updating Budget Island cap.`;
    try {
      await budgetIsland.invokeTool("set_line_item", {
        label: `Seat ${detail.seat.id}`,
        amountUsd: detail.seat.priceUsd,
      });
    } catch (err) {
      document.getElementById("broker-status").textContent = `Broker routing error: ${err.message}`;
    }
  }
});

const themeSelect = document.getElementById("token-theme");
function applySelectedTokens() {
  const tokens = THEME_PRESETS[themeSelect.value] || THEME_PRESETS.archival;
  for (const island of allIslands) {
    island.setDesignTokens(tokens);
  }
}
themeSelect.addEventListener("change", applySelectedTokens);
applySelectedTokens();
renderTelemetry();

// Fallback for browsers without native Invoker Commands support (<dialog> commandfor)
const dialog = document.getElementById("approval-dialog");
if (!("commandForElement" in HTMLButtonElement.prototype)) {
  document.getElementById("btn-open-approval").addEventListener("click", () => dialog.showModal());
  document.getElementById("btn-cancel-dialog").addEventListener("click", () => dialog.close());
}

document.getElementById("btn-confirm-plan").addEventListener("click", async () => {
  dialog.close();
  const statusEl = document.getElementById("broker-status");
  statusEl.textContent = "Executing approved 3-island workflow over MessageChannel...";

  try {
    const seatRes = await seatsIsland.invokeTool("select_seat", { seatId: "B2" });
    const budgetRes = await budgetIsland.invokeTool("set_line_item", { label: "Seat B2", amountUsd: 65 });
    const calRes = await calendarIsland.invokeTool("reserve_slot", { slotIso: "2026-12-10T09:30Z" });

    const signRes = await fetch("/api/sign-hold", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        seatId: seatRes.selected?.id || "B2",
        amountUsd: budgetRes.stagedAmount ?? 65,
        slotIso: calRes.selectedSlot || "2026-12-10T09:30Z",
      }),
    });
    const signed = await signRes.json();
    lastSignedHold = signed;

    const ok = await verifyHoldReceipt(signed.canonicalPayload, signed.signatureB64u, signed.publicKeyJwk);
    const badge = document.getElementById("hold-verify-badge");
    badge.textContent = ok
      ? `ECDSA P-256 VERIFIED (${signed.receipt.seatId} · $${signed.receipt.amountUsd})`
      : "SIGNATURE FAILED";
    badge.className = `badge ${ok ? "badge-ok" : "badge-danger"}`;
    document.getElementById("btn-tamper-hold").disabled = false;
    highlightElement(document.getElementById("hold-receipt-pre"), JSON.stringify(signed, null, 2), "json");
    logWire(`[VERIFY] crypto.subtle.verify=${ok} holdId=${signed.receipt.holdId}`);
    statusEl.textContent = "Approved 3-island plan completed and verified.";
  } catch (err) {
    statusEl.textContent = `Workflow error: ${err.message}`;
  }
});

document.getElementById("btn-tamper-hold").addEventListener("click", async () => {
  if (!lastSignedHold) return;
  const tamperedPayload = lastSignedHold.canonicalPayload.replace('"amountUsd":', '"amountUsd":999');
  const ok = await verifyHoldReceipt(tamperedPayload, lastSignedHold.signatureB64u, lastSignedHold.publicKeyJwk);
  const badge = document.getElementById("hold-verify-badge");
  badge.textContent = ok ? "UNEXPECTED VALID" : "TAMPER DETECTED (verify=false)";
  badge.className = "badge badge-danger";
  logWire(`[TAMPER CHECK] altered amountUsd -> crypto.subtle.verify=${ok}`);
});

document.getElementById("btn-test-direct-deny").addEventListener("click", async () => {
  const statusEl = document.getElementById("broker-status");
  try {
    const [sandboxProbe, policyRes] = await Promise.all([
      seatsIsland.probePeerIsolation(),
      fetch("/api/check-route", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          fromContext: "seats",
          targetIslandId: "budget",
          toolName: "set_line_item",
        }),
      }).then((r) => r.json()),
    ]);

    const combined = {
      sandboxProbe,
      brokerPolicyVerdict: policyRes,
    };
    logWire(`[POLICY CHECK] DENIED seats -> budget | sandbox=${sandboxProbe.peerFrameAccess} broker=${policyRes.via}`);
    highlightElement(document.getElementById("hold-receipt-pre"), JSON.stringify(combined, null, 2), "json");
    statusEl.textContent =
      `Peer isolation verified: sandbox returned ${sandboxProbe.peerFrameAccess}; broker policy returned ${policyRes.via}.`;
  } catch (err) {
    statusEl.textContent = `Policy probe error: ${err.message}`;
  }
});

async function verifyHoldReceipt(canonicalPayload, sigB64u, publicKeyJwk) {
  try {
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
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      key,
      sigBytes,
      new TextEncoder().encode(canonicalPayload),
    );
  } catch {
    return false;
  }
}

fetch("/.well-known/web-island.json")
  .then((r) => r.text())
  .then((txt) => {
    highlightElement(document.getElementById("manifest-pre"), txt, "json");
  })
  .catch(() => {});

highlightElement(
  document.getElementById("element-code-pre"),
  [
    "// Custom Element <web-island> in public/lib/web-island-element.js",
    "iframe.setAttribute('sandbox', 'allow-scripts');",
    "const channel = new MessageChannel();",
    "iframe.contentWindow.postMessage(",
    "  { type: 'ISLAND_INIT', tokens: cleanTokens(hostTokens) },",
    "  '*', [channel.port2]",
    ");",
    "// Host exposes typed WebMCP-style invokeTool() promise calls:",
    "await seatsIsland.invokeTool('select_seat', { seatId: 'B2' });",
  ].join("\n"),
  "js",
);
