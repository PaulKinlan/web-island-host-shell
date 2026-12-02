import { WebIslandElement, validateManifestTool } from "/lib/web-island-element.js";
import { highlightElement } from "/lib/syntax-highlight.js";

// ---------- Embed Mode (?embed=1) + ResizeObserver Height Bridge ----------
const isEmbedMode =
  new URLSearchParams(window.location.search).get("embed") === "1" ||
  window.self !== window.top;

if (isEmbedMode) {
  document.documentElement.dataset.embed = "1";
}

function initEmbedHeightBridge() {
  if (!isEmbedMode || !window.parent || window.parent === window) return;
  let rafId = 0;
  let lastHeight = 0;

  const postHeight = () => {
    rafId = 0;
    const height = Math.ceil(document.documentElement.scrollHeight);
    if (height > 0 && height !== lastHeight) {
      lastHeight = height;
      window.parent.postMessage({ type: "aifocus:lab-height", height }, "*");
    }
  };

  const schedule = () => {
    if (!rafId) {
      rafId = window.requestAnimationFrame(postHeight);
    }
  };

  if (typeof ResizeObserver === "function") {
    const ro = new ResizeObserver(schedule);
    ro.observe(document.documentElement);
    if (document.body) ro.observe(document.body);
  }
  window.addEventListener("load", schedule);
  schedule();
}

initEmbedHeightBridge();

/**
 * @typedef {object} ManifestIslandItem
 * @property {string} id
 * @property {string} title
 * @property {string} publisherLabel
 * @property {string} originModel
 * @property {string} sandbox
 * @property {string} manifestUrl
 * @property {string} islandUrl
 * @property {string} [fallbackUrl]
 * @property {Array<{ name: string, description: string, params: string[] }>} tools
 */

/**
 * @typedef {object} RootManifest
 * @property {string} schema
 * @property {string} hostOrigin
 * @property {string[]} allowedDesignTokens
 * @property {ManifestIslandItem[]} islands
 * @property {{ algorithm: string, publicKeyJwk: JsonWebKey }} brokerSigningKey
 */

/** @type {Record<string, Record<string, string>>} */
const THEME_PRESETS = {
  archival: { "--island-bg": "#ffffff", "--island-fg": "#161614", "--island-accent": "#1d4ed8", "--island-radius": "6px" },
  slate: { "--island-bg": "#161d2f", "--island-fg": "#e2e8f0", "--island-accent": "#38bdf8", "--island-radius": "8px" },
  amber: { "--island-bg": "#fefce8", "--island-fg": "#292524", "--island-accent": "#b45309", "--island-radius": "8px" },
};

/**
 * @param {string} id
 * @returns {HTMLElement | null}
 */
function byId(id) {
  return document.getElementById(id);
}

// Highlight static blueprint snippets via CSP-safe DOM tokenization.
for (const codeEl of document.querySelectorAll(".blueprint-code code")) {
  if (codeEl instanceof HTMLElement) {
    const lang = /** @type {import("/lib/syntax-highlight.js").HighlightLanguage} */ (
      codeEl.dataset.lang || "js"
    );
    highlightElement(codeEl, codeEl.textContent || "", lang);
  }
}

/** @type {Map<string, WebIslandElement>} */
const islandsById = new Map();
/** @type {Map<string, ManifestIslandItem>} */
const manifestById = new Map();
/** @type {Map<string, import("/lib/web-island-element.js").IslandMetrics>} */
const metricsByIsland = new Map();
/** @type {string[]} */
const wireLines = [];

/** @type {JsonWebKey | null} */
let pinnedBrokerPublicKeyJwk = null;
/** @type {JsonWebKey | null} */
let pinnedSeatsIssuerPublicKeyJwk = null;
/** @type {Record<string, any> | null} */
let lastSignedHold = null;
let isOrchestrating = false;

const selectedState = {
  seatId: "A1",
  priceUsd: 45,
  slotIso: "2026-12-10T09:30Z",
};

/**
 * @param {string} line
 */
function logWire(line) {
  wireLines.push(line);
  if (wireLines.length > 28) wireLines.shift();
  highlightElement(byId("wire-log-pre"), wireLines.join("\n"), "wire");
}

function renderTelemetry() {
  const bar = byId("telemetry-bar");
  if (!bar) return;
  while (bar.firstChild) bar.removeChild(bar.firstChild);
  let readyCount = 0;

  for (const [id, island] of islandsById.entries()) {
    const m = metricsByIsland.get(id) || island.metrics;
    if (m.ready) readyCount += 1;
    const badge = document.createElement("span");
    const hasPingPong = m.resizeCount > 8;
    badge.className = `badge ${hasPingPong ? "badge-danger" : m.ready ? "badge-ok" : "badge-warn"}`;
    const originTag = m.reportedOrigin && m.reportedOrigin !== "null" ? "cross-origin" : "opaque";
    badge.textContent = m.ready
      ? `${id} (${originTag}): ${m.handshakeMs}ms · resizes ${m.resizeCount}`
      : `${id}: connecting...`;
    bar.appendChild(badge);
  }

  const statusEl = byId("broker-status");
  if (
    statusEl &&
    islandsById.size > 0 &&
    readyCount === islandsById.size &&
    statusEl.textContent?.startsWith("Mounted")
  ) {
    statusEl.textContent =
      "All 3 <web-island> channels ready (Island 1 on separate companion Worker origin; Islands 2 & 3 opaque on host Worker).";
  }
}

function renderApprovalPlanSteps() {
  const list = byId("approval-steps");
  if (!list) return;
  while (list.firstChild) list.removeChild(list.firstChild);

  const steps = [
    `POST /api/check-route + seats.invokeTool("select_seat", { seatId: "${selectedState.seatId}" })`,
    `seats.invokeTool("sign_seat_hold", {}) -> verify via pinned web-island-seats-origin JWK`,
    `POST /api/check-route + budget.invokeTool("set_line_item", { label: "Seat ${selectedState.seatId}", amountUsd: ${selectedState.priceUsd} })`,
    `POST /api/check-route + calendar.invokeTool("reserve_slot", { slotIso: "${selectedState.slotIso}" })`,
    `POST /api/sign-hold -> verify via pinned /.well-known/web-island.json brokerSigningKey`,
  ];

  for (const text of steps) {
    const li = document.createElement("li");
    const code = document.createElement("code");
    code.textContent = text;
    li.appendChild(code);
    list.appendChild(li);
  }
}

/**
 * Validates against manifest tools + Worker /api/check-route before invoking an island tool.
 * @param {string} islandId
 * @param {string} toolName
 * @param {Record<string, unknown>} [args]
 * @returns {Promise<any>}
 */
async function brokerInvokeTool(islandId, toolName, args = {}) {
  const island = islandsById.get(islandId);
  const spec = manifestById.get(islandId);
  if (!island || !spec) {
    throw new Error(`Island '${islandId}' is not mounted from manifest.`);
  }

  const manifestCheck = validateManifestTool(spec.tools, toolName, args);
  if (!manifestCheck.ok) {
    logWire(`[MANIFEST DENY] ${islandId}.${toolName}(): ${manifestCheck.reason}`);
    throw new Error(manifestCheck.reason);
  }

  const routeRes = await fetch("/api/check-route", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      fromContext: "host",
      targetIslandId: islandId,
      toolName,
    }),
  });
  const verdict = await routeRes.json();
  if (!routeRes.ok || !verdict.allowed) {
    logWire(`[BROKER DENY] ${islandId}.${toolName}(): ${verdict.reason || "Rejected"}`);
    throw new Error(verdict.reason || `Broker rejected ${islandId}.${toolName}()`);
  }

  logWire(`[BROKER ALLOW] ${verdict.reason}`);
  return island.invokeTool(toolName, args);
}

document.addEventListener("island-wire", (evt) => {
  const customEvt = /** @type {CustomEvent} */ (evt);
  const { ts, islandId, direction, payload } = customEvt.detail;
  const stamp = String(ts).slice(11, 23);
  logWire(`[${stamp}] (${islandId}) ${direction} ${JSON.stringify(payload)}`);
});

document.addEventListener("island-metrics", (evt) => {
  const customEvt = /** @type {CustomEvent} */ (evt);
  metricsByIsland.set(customEvt.detail.islandId, customEvt.detail);
  renderTelemetry();
});

// Host mediates user-initiated events across isolated islands explicitly.
// Programmatic tool calls (`source === "tool"`) and active orchestration do NOT re-dispatch budget.set_line_item.
document.addEventListener("island-event", async (evt) => {
  const customEvt = /** @type {CustomEvent} */ (evt);
  const detail = customEvt.detail || {};

  if (detail.islandId === "seats" && detail.event === "seat_changed" && detail.seat) {
    selectedState.seatId = String(detail.seat.id || selectedState.seatId);
    selectedState.priceUsd = Number(detail.seat.priceUsd ?? selectedState.priceUsd);
    renderApprovalPlanSteps();

    if (detail.source === "user" && !isOrchestrating) {
      const statusEl = byId("broker-status");
      if (statusEl) {
        statusEl.textContent = `Host Broker received seat_changed(${selectedState.seatId}) -> updating Budget Island cap.`;
      }
      try {
        await brokerInvokeTool("budget", "set_line_item", {
          label: `Seat ${selectedState.seatId}`,
          amountUsd: selectedState.priceUsd,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (statusEl) statusEl.textContent = `Broker routing error: ${msg}`;
      }
    }
  } else if (detail.islandId === "calendar" && detail.event === "slot_selected" && detail.slotIso) {
    selectedState.slotIso = String(detail.slotIso);
    renderApprovalPlanSteps();
  }
});

const themeSelect = /** @type {HTMLSelectElement | null} */ (byId("token-theme"));
function applySelectedTokens() {
  const key = themeSelect ? themeSelect.value : "archival";
  const tokens = THEME_PRESETS[key] || THEME_PRESETS.archival;
  for (const island of islandsById.values()) {
    island.setDesignTokens(tokens);
  }
}
if (themeSelect) {
  themeSelect.addEventListener("change", applySelectedTokens);
}

// Fallback for browsers without native Invoker Commands support (<dialog> commandfor)
const dialog = /** @type {HTMLDialogElement | null} */ (byId("approval-dialog"));
const openApprovalBtn = byId("btn-open-approval");
const cancelDialogBtn = byId("btn-cancel-dialog");

if (openApprovalBtn) {
  openApprovalBtn.addEventListener("click", () => {
    renderApprovalPlanSteps();
    if (dialog && !("commandForElement" in HTMLButtonElement.prototype) && !dialog.open) {
      dialog.showModal();
    }
  });
}
if (cancelDialogBtn && dialog && !("commandForElement" in HTMLButtonElement.prototype)) {
  cancelDialogBtn.addEventListener("click", () => dialog.close());
}

/**
 * @param {string} canonicalPayload
 * @param {string} sigB64u
 * @param {JsonWebKey | null} publicKeyJwk
 * @returns {Promise<boolean>}
 */
async function verifyHoldReceipt(canonicalPayload, sigB64u, publicKeyJwk) {
  if (!publicKeyJwk || !canonicalPayload || !sigB64u) return false;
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

const confirmPlanBtn = byId("btn-confirm-plan");
if (confirmPlanBtn) {
  confirmPlanBtn.addEventListener("click", async () => {
    if (dialog && dialog.open) dialog.close();
    const statusEl = byId("broker-status");
    if (statusEl) statusEl.textContent = "Executing approved 3-island workflow over MessageChannel...";

    isOrchestrating = true;
    try {
      const seatRes = await brokerInvokeTool("seats", "select_seat", { seatId: selectedState.seatId });
      const chosenSeatId = String(seatRes?.selected?.id || selectedState.seatId);
      const chosenPrice = Number(seatRes?.selected?.priceUsd ?? selectedState.priceUsd);

      /** @type {Record<string, any> | null} */
      let issuerSeatReceipt = null;
      let issuerReceiptVerified = false;
      const seatsSpec = manifestById.get("seats");
      if (seatsSpec?.tools.some((t) => t.name === "sign_seat_hold")) {
        issuerSeatReceipt = await brokerInvokeTool("seats", "sign_seat_hold", {});
        if (issuerSeatReceipt?.canonicalPayload && pinnedSeatsIssuerPublicKeyJwk) {
          issuerReceiptVerified = await verifyHoldReceipt(
            issuerSeatReceipt.canonicalPayload,
            issuerSeatReceipt.signatureB64u,
            pinnedSeatsIssuerPublicKeyJwk,
          );
          logWire(
            `[PINNED ISSUER VERIFY] separate-origin seats verify=${issuerReceiptVerified} origin=${issuerSeatReceipt.receipt?.issuerOrigin || "unknown"}`,
          );
        }
      }

      const budgetRes = await brokerInvokeTool("budget", "set_line_item", {
        label: `Seat ${chosenSeatId}`,
        amountUsd: chosenPrice,
      });
      const calRes = await brokerInvokeTool("calendar", "reserve_slot", {
        slotIso: selectedState.slotIso,
      });

      const signRes = await fetch("/api/sign-hold", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          seatId: chosenSeatId,
          amountUsd: budgetRes?.stagedAmount ?? chosenPrice,
          slotIso: calRes?.selectedSlot || selectedState.slotIso,
        }),
      });
      const signed = await signRes.json();
      lastSignedHold = signed;

      // Verify strictly against the JWK pinned at startup from /.well-known/web-island.json
      const brokerOk = await verifyHoldReceipt(
        signed.canonicalPayload,
        signed.signatureB64u,
        pinnedBrokerPublicKeyJwk,
      );
      const badge = byId("hold-verify-badge");
      if (badge) {
        badge.textContent = brokerOk
          ? `PINNED ECDSA P-256 VERIFIED (${signed.receipt.seatId} · $${signed.receipt.amountUsd}${issuerReceiptVerified ? " · issuer verified" : ""})`
          : "PINNED SIGNATURE FAILED";
        badge.className = `badge ${brokerOk ? "badge-ok" : "badge-danger"}`;
      }
      const tamperBtn = /** @type {HTMLButtonElement | null} */ (byId("btn-tamper-hold"));
      if (tamperBtn) tamperBtn.disabled = false;

      const receiptView = {
        pinnedBrokerVerified: brokerOk,
        pinnedSeatsIssuerVerified: issuerReceiptVerified,
        brokerHoldReceipt: signed,
        seatsOriginReceipt: issuerSeatReceipt,
      };
      highlightElement(byId("hold-receipt-pre"), JSON.stringify(receiptView, null, 2), "json");
      logWire(`[PINNED BROKER VERIFY] crypto.subtle.verify=${brokerOk} holdId=${signed.receipt.holdId}`);
      if (statusEl) {
        statusEl.textContent = `Approved plan completed for Seat ${chosenSeatId} ($${chosenPrice}) at ${selectedState.slotIso}.`;
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (statusEl) statusEl.textContent = `Workflow error: ${msg}`;
    } finally {
      isOrchestrating = false;
    }
  });
}

const tamperHoldBtn = byId("btn-tamper-hold");
if (tamperHoldBtn) {
  tamperHoldBtn.addEventListener("click", async () => {
    if (!lastSignedHold) return;
    const tamperedPayload = String(lastSignedHold.canonicalPayload).replace('"amountUsd":', '"amountUsd":999');
    const ok = await verifyHoldReceipt(tamperedPayload, lastSignedHold.signatureB64u, pinnedBrokerPublicKeyJwk);
    const badge = byId("hold-verify-badge");
    if (badge) {
      badge.textContent = ok ? "UNEXPECTED VALID" : "TAMPER DETECTED (pinned verify=false)";
      badge.className = "badge badge-danger";
    }
    logWire(`[TAMPER CHECK] altered amountUsd -> pinned verify=${ok}`);
  });
}

const forgeHoldBtn = byId("btn-forge-hold");
if (forgeHoldBtn) {
  forgeHoldBtn.addEventListener("click", async () => {
    const attackerPair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    const attackerJwk = await crypto.subtle.exportKey("jwk", attackerPair.publicKey);
    const forgedPayload = JSON.stringify({
      holdId: "forged-attacker-hold",
      issuedAt: new Date().toISOString(),
      seatId: selectedState.seatId,
      amountUsd: 1,
      slotIso: selectedState.slotIso,
      algorithm: "ECDSA-P256-SHA256",
    });
    const sigBuf = await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      attackerPair.privateKey,
      new TextEncoder().encode(forgedPayload),
    );
    const bytes = new Uint8Array(sigBuf);
    let bin = "";
    for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
    const sigB64u = btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");

    const unpinnedSelfCheck = await verifyHoldReceipt(forgedPayload, sigB64u, attackerJwk);
    const pinnedCheck = await verifyHoldReceipt(forgedPayload, sigB64u, pinnedBrokerPublicKeyJwk);

    const badge = byId("hold-verify-badge");
    if (badge) {
      badge.textContent = pinnedCheck
        ? "UNEXPECTED PINNED PASS"
        : "ATTACKER KEY REJECTED (pinned=false)";
      badge.className = "badge badge-danger";
    }
    const report = {
      forgedPayload: JSON.parse(forgedPayload),
      unpinnedSelfVerify: unpinnedSelfCheck,
      pinnedManifestVerify: pinnedCheck,
      note: "Verification against pinned /.well-known/web-island.json brokerSigningKey rejects attacker-signed payloads.",
    };
    highlightElement(byId("hold-receipt-pre"), JSON.stringify(report, null, 2), "json");
    logWire(`[FORGE CHECK] unpinned=${unpinnedSelfCheck} pinnedManifestVerify=${pinnedCheck}`);
  });
}

const directDenyBtn = byId("btn-test-direct-deny");
if (directDenyBtn) {
  directDenyBtn.addEventListener("click", async () => {
    const statusEl = byId("broker-status");
    const seatsIsland = islandsById.get("seats");
    if (!seatsIsland) return;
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
      logWire(
        `[POLICY CHECK] DENIED seats -> budget | origin=${sandboxProbe.origin} parent=${sandboxProbe.parentDomAccess} peer=${sandboxProbe.peerFrameAccess} broker=${policyRes.via}`,
      );
      highlightElement(byId("hold-receipt-pre"), JSON.stringify(combined, null, 2), "json");
      if (statusEl) {
        statusEl.textContent =
          `Isolation verified: Island 1 origin=${sandboxProbe.origin}, parent=${sandboxProbe.parentDomAccess}, peer=${sandboxProbe.peerFrameAccess}, broker=${policyRes.via}.`;
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (statusEl) statusEl.textContent = `Policy probe error: ${msg}`;
    }
  });
}

/**
 * Fetches /.well-known/web-island.json, pins signing JWKs, and dynamically mounts
 * <web-island> elements from manifest.islands[].
 */
async function bootstrapFromManifest() {
  const statusEl = byId("broker-status");
  const grid = byId("islands-grid");
  try {
    const res = await fetch("/.well-known/web-island.json");
    const rawText = await res.text();
    highlightElement(byId("manifest-pre"), rawText, "json");
    const manifest = /** @type {RootManifest} */ (JSON.parse(rawText));

    pinnedBrokerPublicKeyJwk = manifest.brokerSigningKey?.publicKeyJwk || null;
    logWire(
      `[MANIFEST] Loaded ${manifest.islands.length} islands; pinned broker JWK (crv=${pinnedBrokerPublicKeyJwk?.crv || "unknown"})`,
    );

    if (grid) {
      while (grid.firstChild) grid.removeChild(grid.firstChild);
    }

    for (let idx = 0; idx < manifest.islands.length; idx += 1) {
      const item = manifest.islands[idx];
      manifestById.set(item.id, item);

      if (item.originModel === "separate-worker-origin" && item.manifestUrl) {
        void fetch(item.manifestUrl)
          .then((r) => (r.ok ? r.json() : null))
          .then((companionManifest) => {
            const jwk = companionManifest?.issuerSigningKey?.publicKeyJwk || null;
            if (jwk) {
              pinnedSeatsIssuerPublicKeyJwk = jwk;
              logWire(`[PINNED ISSUER KEY] Loaded ECDSA P-256 JWK from ${item.manifestUrl}`);
            }
          })
          .catch(() => {
            logWire(`[WARN] Could not fetch separate-origin manifest ${item.manifestUrl}`);
          });
      }

      const card = document.createElement("div");
      card.className = "panel panel-subtle panel-flush";

      const head = document.createElement("div");
      head.className = "island-card-head";
      const h3 = document.createElement("h3");
      h3.textContent = `Island ${idx + 1} · ${item.title}`;
      head.appendChild(h3);

      const meta = document.createElement("div");
      meta.className = "island-origin-meta";
      meta.textContent =
        item.originModel === "separate-worker-origin"
          ? `Separate Worker Origin · sandbox="${item.sandbox}"`
          : `Host Worker Opaque Frame · sandbox="${item.sandbox}"`;

      const islandEl = /** @type {WebIslandElement} */ (document.createElement("web-island"));
      islandEl.setAttribute("island-id", item.id);
      islandEl.setAttribute("src", item.islandUrl);
      islandEl.setAttribute("title", item.title);
      islandEl.setAttribute("sandbox", item.sandbox);
      islandEl.setDeclaredTools(item.tools);
      islandEl.setAllowedTokenKeys(manifest.allowedDesignTokens);

      card.appendChild(head);
      card.appendChild(meta);
      card.appendChild(islandEl);
      if (grid) grid.appendChild(card);

      islandsById.set(item.id, islandEl);
    }

    applySelectedTokens();
    renderTelemetry();
    renderApprovalPlanSteps();
    if (statusEl) {
      statusEl.textContent = `Mounted ${manifest.islands.length} <web-island> frames dynamically from /.well-known/web-island.json...`;
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (statusEl) statusEl.textContent = `Manifest load error: ${msg}`;
  }
}

highlightElement(
  byId("element-code-pre"),
  [
    "// Custom Element <web-island> in public/lib/web-island-element.js",
    "const effectiveSandbox = resolveSandboxPolicy(src, requestedSandbox, location.origin);",
    "iframe.setAttribute('sandbox', effectiveSandbox);",
    "const channel = new MessageChannel();",
    "iframe.contentWindow.postMessage(",
    "  { type: 'ISLAND_INIT', tokens: cleanTokens(hostTokens) },",
    "  '*', [channel.port2]",
    ");",
    "// disconnectedCallback() closes MessagePort and clears pending RPC timers.",
  ].join("\n"),
  "js",
);

void bootstrapFromManifest();
