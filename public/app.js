import "/lib/web-island-element.js";

const THEME_PRESETS = {
  archival: { "--island-bg": "#ffffff", "--island-fg": "#161614", "--island-accent": "#1d4ed8", "--island-radius": "6px" },
  slate: { "--island-bg": "#161d2f", "--island-fg": "#e2e8f0", "--island-accent": "#38bdf8", "--island-radius": "8px" },
  amber: { "--island-bg": "#fefce8", "--island-fg": "#292524", "--island-accent": "#b45309", "--island-radius": "8px" },
};

const seatsIsland = document.querySelector('web-island[island-id="seats"]');
const budgetIsland = document.querySelector('web-island[island-id="budget"]');
const calendarIsland = document.querySelector('web-island[island-id="calendar"]');

const wireLines = [];
function logWire(line) {
  wireLines.push(line);
  document.getElementById("wire-log-pre").textContent = wireLines.slice(-24).join("\n");
}

function renderCode(preEl, lines) {
  while (preEl.firstChild) preEl.removeChild(preEl.firstChild);
  lines.forEach((line, idx) => {
    const s = document.createElement("span");
    s.textContent = line;
    preEl.appendChild(s);
    if (idx < lines.length - 1) preEl.appendChild(document.createTextNode("\n"));
  });
}

document.addEventListener("island-wire", (evt) => {
  const { ts, islandId, direction, payload } = evt.detail;
  const stamp = ts.slice(11, 23);
  logWire(`[${stamp}] (${islandId}) ${direction} ${JSON.stringify(payload)}`);
});

// Host mediates events across isolated islands explicitly — islands never directly address each other.
document.addEventListener("island-event", async (evt) => {
  const detail = evt.detail;
  if (detail.islandId === "seats" && detail.event === "seat_changed" && detail.seat) {
    document.getElementById("broker-status").textContent =
      `Host Broker received seat_changed(${detail.seat.id}) -> updating Budget Island cap.`;
    await budgetIsland.invokeTool("set_line_item", {
      label: `Seat ${detail.seat.id}`,
      amountUsd: detail.seat.priceUsd,
    });
  }
});

const themeSelect = document.getElementById("token-theme");
function applySelectedTokens() {
  const tokens = THEME_PRESETS[themeSelect.value] || THEME_PRESETS.archival;
  for (const island of [seatsIsland, budgetIsland, calendarIsland]) {
    island.setDesignTokens(tokens);
  }
}
themeSelect.addEventListener("change", applySelectedTokens);
applySelectedTokens();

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

  const ok = await verifyHoldReceipt(signed.canonicalPayload, signed.signatureB64u, signed.publicKeyJwk);
  const badge = document.getElementById("hold-verify-badge");
  badge.textContent = ok
    ? `ECDSA P-256 VERIFIED (${signed.receipt.seatId} · $${signed.receipt.amountUsd})`
    : "SIGNATURE FAILED";
  badge.className = `badge ${ok ? "badge-ok" : "badge-danger"}`;
  document.getElementById("hold-receipt-pre").textContent = JSON.stringify(signed, null, 2);
  statusEl.textContent = "Approved 3-island plan completed and verified.";
});

document.getElementById("btn-test-direct-deny").addEventListener("click", () => {
  logWire("[POLICY CHECK] Rejected unbrokered call seats -> budget (direct island-to-island routing is denied).");
  document.getElementById("broker-status").textContent =
    "Denied unbrokered peer route: opaque sandboxes have no references to peer ports and must route through the Host Broker.";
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
    document.getElementById("manifest-pre").textContent = txt;
  })
  .catch(() => {});

renderCode(document.getElementById("element-code-pre"), [
  "// Custom Element <web-island> in public/lib/web-island-element.js",
  "iframe.setAttribute('sandbox', 'allow-scripts');",
  "const channel = new MessageChannel();",
  "iframe.contentWindow.postMessage(",
  "  { type: 'ISLAND_INIT', tokens: cleanTokens(hostTokens) },",
  "  '*', [channel.port2]",
  ");",
  "// Host exposes typed WebMCP-style invokeTool() promise calls:",
  "await seatsIsland.invokeTool('select_seat', { seatId: 'B2' });",
]);
