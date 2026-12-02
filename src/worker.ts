import {
  ALLOWED_ISLAND_TOKENS,
  ISLAND_CATALOG,
  SEATS_COMPANION_ORIGIN,
  validateBrokerRoute,
} from "./protocol.ts";

interface IsolateKeys {
  privateKey: CryptoKey;
  publicKeyJwk: JsonWebKey;
}

let keysPromise: Promise<IsolateKeys> | null = null;

function getSigningKeys(): Promise<IsolateKeys> {
  if (!keysPromise) {
    keysPromise = (async () => {
      const pair = (await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"],
      )) as CryptoKeyPair;
      const publicKeyJwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
      return { privateKey: pair.privateKey, publicKeyJwk };
    })();
  }
  return keysPromise;
}

const FRAME_ANCESTORS =
  "'self' https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*";

export const APP_CSP_HEADER = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self' https://fonts.googleapis.com",
  "font-src 'self' https://fonts.gstatic.com",
  "img-src 'self' data:",
  `connect-src 'self' ${SEATS_COMPANION_ORIGIN}`,
  `frame-src 'self' ${SEATS_COMPANION_ORIGIN}`,
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  `frame-ancestors ${FRAME_ANCESTORS}`,
].join("; ");

export function buildIslandCsp(origin: string): string {
  return [
    "default-src 'none'",
    `script-src ${origin}`,
    `style-src ${origin}`,
    "connect-src 'none'",
    "object-src 'none'",
    "form-action 'none'",
    "base-uri 'none'",
    `frame-ancestors 'self' ${origin} https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*`,
  ].join("; ");
}

function applySecurityHeaders(headers: Headers, isHtml = false): void {
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  headers.delete("X-Frame-Options");
  if (isHtml) {
    headers.set("Content-Security-Policy", APP_CSP_HEADER);
  }
}

function isNoCacheAssetPath(pathname: string): boolean {
  return (
    pathname === "/" ||
    pathname === "/index.html" ||
    pathname === "/styles.css" ||
    pathname === "/app.js" ||
    pathname.startsWith("/lib/")
  );
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "OPTIONS" && (pathname.startsWith("/api/") || pathname.startsWith("/.well-known/"))) {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    if (pathname === "/.well-known/web-island.json") {
      return handleRootManifest(url);
    }

    if (pathname.startsWith("/.well-known/web-island/") && pathname.endsWith(".json")) {
      const id = pathname.slice("/.well-known/web-island/".length, -".json".length);
      return handleSingleManifest(url, id);
    }

    if (pathname === "/api/sign-hold") {
      return handleSignHold(request, url);
    }

    if (pathname === "/api/check-route") {
      return handleCheckRoute(request);
    }

    if (pathname === "/islands/island.css") {
      return handleIslandStyles(request);
    }

    if (pathname === "/islands/island.js") {
      return handleIslandScript(request);
    }

    if (pathname === "/islands/seats" || pathname === "/islands/budget" || pathname === "/islands/calendar") {
      const id = pathname.slice("/islands/".length) as "seats" | "budget" | "calendar";
      return handleIslandDocument(request, url, id);
    }

    if (pathname === "/" || pathname === "/index.html") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return jsonResponse({ error: "Method not allowed" }, 405);
      }
      const assetReq = new Request(new URL("/index.html", url.origin).toString(), {
        method: request.method,
        headers: request.headers,
      });
      const assetRes = await env.ASSETS.fetch(assetReq);
      const headers = new Headers(assetRes.headers);
      headers.set("Cache-Control", "no-cache");
      applySecurityHeaders(headers, true);
      return new Response(request.method === "HEAD" ? null : assetRes.body, {
        status: assetRes.status,
        statusText: assetRes.statusText,
        headers,
      });
    }

    const assetRes = await env.ASSETS.fetch(request);
    const headers = new Headers(assetRes.headers);
    applySecurityHeaders(headers, false);
    if (isNoCacheAssetPath(pathname)) {
      headers.set("Cache-Control", "no-cache");
    }
    return new Response(request.method === "HEAD" ? null : assetRes.body, {
      status: assetRes.status,
      statusText: assetRes.statusText,
      headers,
    });
  },
};

function corsHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    ...extra,
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: corsHeaders({ "Content-Type": "application/json; charset=utf-8" }),
  });
}

async function handleRootManifest(url: URL): Promise<Response> {
  const keys = await getSigningKeys();
  return jsonResponse({
    schema: "https://aifoc.us/schemas/web-island-shell-v1",
    hostOrigin: url.origin,
    isolationSummary:
      "Island 1 (seats) runs on a separate companion Worker origin (sandbox=allow-scripts allow-same-origin); Islands 2 & 3 (budget, calendar) run as opaque-origin (sandbox=allow-scripts) frames on the host Worker simulating distinct publishers.",
    channelProtocol: "web-island-messagechannel-v1",
    allowedDesignTokens: ALLOWED_ISLAND_TOKENS,
    islands: Object.values(ISLAND_CATALOG).map((item) => {
      const originBase = item.externalOrigin || url.origin;
      return {
        id: item.id,
        title: item.title,
        publisherLabel: item.publisherLabel,
        originModel: item.originModel,
        sandbox: item.sandbox,
        manifestUrl: item.externalOrigin
          ? `${item.externalOrigin}/.well-known/web-island.json`
          : `${url.origin}${item.manifestPath}`,
        islandUrl: `${originBase}${item.mountPath}`,
        fallbackUrl: `${url.origin}${item.mountPath}`,
        tools: item.tools,
      };
    }),
    brokerSigningKey: {
      algorithm: "ECDSA-P256-SHA256",
      publicKeyJwk: keys.publicKeyJwk,
    },
  });
}

async function handleSingleManifest(url: URL, id: string): Promise<Response> {
  const island = ISLAND_CATALOG[id];
  if (!island) {
    return jsonResponse({ error: "Unknown island manifest" }, 404);
  }
  const keys = await getSigningKeys();
  const originBase = island.externalOrigin || url.origin;
  return jsonResponse({
    schema: "https://aifoc.us/schemas/web-island-v1",
    id: island.id,
    title: island.title,
    publisherLabel: island.publisherLabel,
    originModel: island.originModel,
    islandUrl: `${originBase}${island.mountPath}`,
    sandbox: island.sandbox,
    allowedDesignTokens: ALLOWED_ISLAND_TOKENS,
    tools: island.tools,
    publicKeyJwk: keys.publicKeyJwk,
  });
}

async function handleCheckRoute(request: Request): Promise<Response> {
  if (request.method !== "POST") {
    return jsonResponse({ error: "POST required" }, 405);
  }
  let body: Record<string, unknown>;
  try {
    const raw = await request.text();
    if (raw.length > 4096) return jsonResponse({ error: "Payload too large" }, 413);
    body = JSON.parse(raw || "{}") as Record<string, unknown>;
  } catch {
    return jsonResponse({ error: "Invalid JSON" }, 400);
  }

  const fromContext = String(body.fromContext || "").slice(0, 32);
  const targetIslandId = String(body.targetIslandId || "").slice(0, 32);
  const toolName = String(body.toolName || "").slice(0, 64);
  const verdict = validateBrokerRoute(fromContext, targetIslandId, toolName);
  return jsonResponse(verdict, verdict.allowed ? 200 : 403);
}

async function handleSignHold(request: Request, url: URL): Promise<Response> {
  if (request.method !== "POST") {
    return jsonResponse({ error: "POST required" }, 405);
  }
  let body: Record<string, unknown>;
  try {
    const raw = await request.text();
    if (raw.length > 16384) return jsonResponse({ error: "Payload too large" }, 413);
    body = JSON.parse(raw || "{}") as Record<string, unknown>;
  } catch {
    return jsonResponse({ error: "Invalid JSON" }, 400);
  }

  const seatId = String(body.seatId || "B2").slice(0, 12);
  const amountUsd = Number(body.amountUsd ?? 65);
  const slotIso = String(body.slotIso || "2026-12-10T09:30Z").slice(0, 40);
  if (!Number.isFinite(amountUsd) || amountUsd < 0) {
    return jsonResponse({ error: "Invalid amountUsd" }, 400);
  }

  const receipt = {
    holdId: crypto.randomUUID(),
    issuedAt: new Date().toISOString(),
    issuerOrigin: url.origin,
    seatId,
    amountUsd,
    slotIso,
    algorithm: "ECDSA-P256-SHA256",
  };
  const canonicalPayload = JSON.stringify(receipt);
  const keys = await getSigningKeys();
  const sigBuf = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    keys.privateKey,
    new TextEncoder().encode(canonicalPayload),
  );
  const signatureB64u = bytesToBase64Url(new Uint8Array(sigBuf));

  return jsonResponse({ receipt, canonicalPayload, signatureB64u, publicKeyJwk: keys.publicKeyJwk });
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function handleIslandStyles(request: Request): Response {
  const css = `:root {
  color-scheme: light dark;
  --island-bg: #ffffff;
  --island-fg: #161614;
  --island-accent: #1d4ed8;
  --island-radius: 6px;
  --island-font: system-ui, -apple-system, sans-serif;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 10px;
  background: var(--island-bg);
  color: var(--island-fg);
  font-family: var(--island-font);
  font-size: 13px;
}
.shell {
  border: 1px solid rgba(120, 113, 108, 0.35);
  border-radius: var(--island-radius);
  padding: 10px;
}
.head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 6px;
  margin-bottom: 8px;
  font-size: 11.5px;
  opacity: 0.9;
}
.pub { font-family: monospace; font-size: 11px; overflow-wrap: break-word; }
.grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 6px; }
.grid-col { display: grid; gap: 6px; }
button.choice {
  cursor: pointer;
  border: 1px solid rgba(120, 113, 108, 0.4);
  border-radius: var(--island-radius);
  padding: 7px 8px;
  background: transparent;
  color: var(--island-fg);
  font: inherit;
  font-weight: 600;
  text-align: left;
}
button.choice[aria-pressed="true"] {
  background: var(--island-accent);
  color: #ffffff;
  border-color: var(--island-accent);
}
button.choice:focus-visible {
  outline: 2px solid var(--island-accent);
  outline-offset: 2px;
}
.bar-track {
  width: 100%;
  height: 10px;
  background: rgba(120, 113, 108, 0.25);
  border-radius: 999px;
  overflow: hidden;
  margin-bottom: 6px;
}
.bar-fill {
  height: 100%;
  background: var(--island-accent);
  transition: width 160ms ease;
}
.kv { font-size: 12px; margin-bottom: 8px; overflow-wrap: break-word; }
.foot {
  margin-top: 8px;
  padding-top: 6px;
  border-top: 1px dashed rgba(120, 113, 108, 0.3);
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 6px;
  font-size: 11px;
  opacity: 0.85;
}
`;
  return new Response(request.method === "HEAD" ? null : css, {
    status: 200,
    headers: {
      "Content-Type": "text/css; charset=utf-8",
      "Cache-Control": "no-cache",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

function handleIslandScript(request: Request): Response {
  const js = `(() => {
  const islandId = document.body.dataset.islandId || "seats";
  const ALLOWED_TOKENS = new Set(${JSON.stringify(ALLOWED_ISLAND_TOKENS)});
  let hostPort = null;
  let initialized = false;
  let activeObserver = null;
  let lastHeight = 0;

  let parentIsolated = "DOM isolated (SecurityError)";
  try {
    void window.parent.document.title;
    parentIsolated = "UNEXPECTED HOST ACCESS";
  } catch {}
  const isoEl = document.getElementById("iso-check");
  if (isoEl) isoEl.textContent = parentIsolated + " · origin=" + window.origin;

  function emitHost(type, payload) {
    if (hostPort) hostPort.postMessage({ type, ...payload });
  }

  function applyTokens(tokens) {
    if (!tokens || typeof tokens !== "object") return;
    for (const [k, v] of Object.entries(tokens)) {
      if (!ALLOWED_TOKENS.has(k)) continue;
      const clean = String(v).trim().slice(0, 64);
      if (/^[a-zA-Z0-9#(),.%'"\\s-]+$/.test(clean) && !/url\\(|expression\\(|javascript:/i.test(clean)) {
        document.documentElement.style.setProperty(k, clean);
      }
    }
  }

  function probePeerIsolation() {
    let parentDomError = null;
    let peerFrameError = null;
    try {
      void window.parent.document.title;
    } catch (err) {
      parentDomError = err && err.name ? err.name : "SecurityError";
    }
    try {
      void window.parent.frames[1].document.title;
    } catch (err) {
      peerFrameError = err && err.name ? err.name : "SecurityError";
    }
    return {
      islandId,
      origin: window.origin,
      parentDomAccess: parentDomError ? "BLOCKED:" + parentDomError : "ALLOWED",
      peerFrameAccess: peerFrameError ? "BLOCKED:" + peerFrameError : "ALLOWED"
    };
  }

  function createWidget(id) {
    if (id === "seats") {
      const SEATS = [
        { id: "A1", priceUsd: 45, open: true },
        { id: "A2", priceUsd: 45, open: true },
        { id: "B1", priceUsd: 65, open: true },
        { id: "B2", priceUsd: 65, open: true }
      ];
      let current = SEATS[0];
      function renderWidget() {
        const body = document.getElementById("widget-root");
        while (body.firstChild) body.removeChild(body.firstChild);
        const grid = document.createElement("div");
        grid.className = "grid";
        for (const s of SEATS) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "choice";
          btn.setAttribute("aria-pressed", String(s.id === current.id));
          btn.textContent = s.id + " · $" + s.priceUsd;
          btn.addEventListener("click", () => {
            current = s;
            renderWidget();
            emitHost("ISLAND_EVENT", { islandId: "seats", event: "seat_changed", source: "user", seat: current });
          });
          grid.appendChild(btn);
        }
        body.appendChild(grid);
        document.getElementById("summary-line").textContent = "Selected " + current.id + " ($" + current.priceUsd + ")";
      }
      function runTool(tool, args) {
        if (tool === "list_seats") return { seats: SEATS, selected: current };
        if (tool === "select_seat") {
          const hit = SEATS.find((x) => x.id === String((args && args.seatId) || ""));
          if (!hit) return { ok: false, error: "Seat not found" };
          current = hit;
          renderWidget();
          emitHost("ISLAND_EVENT", { islandId: "seats", event: "seat_changed", source: "tool", seat: current });
          return { ok: true, selected: current };
        }
        return { error: "Unsupported tool: " + tool };
      }
      return { renderWidget, runTool };
    }

    if (id === "budget") {
      let capUsd = 200;
      let stagedLabel = "Seat Hold (None)";
      let stagedAmount = 0;
      function renderWidget() {
        const body = document.getElementById("widget-root");
        while (body.firstChild) body.removeChild(body.firstChild);
        const remaining = capUsd - stagedAmount;
        const bar = document.createElement("div");
        bar.className = "bar-track";
        const fill = document.createElement("div");
        fill.className = "bar-fill";
        fill.style.width = Math.min(100, Math.round((stagedAmount / capUsd) * 100)) + "%";
        bar.appendChild(fill);
        body.appendChild(bar);
        const row = document.createElement("div");
        row.className = "kv";
        row.textContent = stagedLabel + ": $" + stagedAmount + " / Cap $" + capUsd + " · Remaining $" + remaining;
        body.appendChild(row);
        const quickBtn = document.createElement("button");
        quickBtn.type = "button";
        quickBtn.className = "choice";
        quickBtn.textContent = "Reset Cap To $250";
        quickBtn.addEventListener("click", () => {
          capUsd = 250;
          renderWidget();
          emitHost("ISLAND_EVENT", { islandId: "budget", event: "cap_updated", capUsd, remaining: capUsd - stagedAmount });
        });
        body.appendChild(quickBtn);
        document.getElementById("summary-line").textContent = "Remaining budget: $" + remaining;
      }
      function runTool(tool, args) {
        if (tool === "get_budget") return { capUsd, stagedAmount, remaining: capUsd - stagedAmount };
        if (tool === "set_line_item") {
          stagedLabel = String((args && args.label) || "Summit Seat");
          stagedAmount = Number((args && args.amountUsd) || 0);
          renderWidget();
          emitHost("ISLAND_EVENT", { islandId: "budget", event: "line_item_staged", stagedLabel, stagedAmount });
          return { ok: true, capUsd, stagedAmount, remaining: capUsd - stagedAmount };
        }
        return { error: "Unsupported tool: " + tool };
      }
      return { renderWidget, runTool };
    }

    const SLOTS = ["2026-12-10T09:30Z", "2026-12-10T14:00Z", "2026-12-11T10:00Z"];
    let selectedSlot = SLOTS[0];
    function renderWidget() {
      const body = document.getElementById("widget-root");
      while (body.firstChild) body.removeChild(body.firstChild);
      const grid = document.createElement("div");
      grid.className = "grid-col";
      for (const slot of SLOTS) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "choice";
        btn.setAttribute("aria-pressed", String(slot === selectedSlot));
        btn.textContent = slot;
        btn.addEventListener("click", () => {
          selectedSlot = slot;
          renderWidget();
          emitHost("ISLAND_EVENT", { islandId: "calendar", event: "slot_selected", source: "user", slotIso: selectedSlot });
        });
        grid.appendChild(btn);
      }
      body.appendChild(grid);
      document.getElementById("summary-line").textContent = "Hold slot: " + selectedSlot;
    }
    function runTool(tool, args) {
      if (tool === "list_slots") return { slots: SLOTS, selectedSlot };
      if (tool === "reserve_slot") {
        const target = String((args && args.slotIso) || "");
        if (!SLOTS.includes(target)) return { ok: false, error: "Slot unavailable" };
        selectedSlot = target;
        renderWidget();
        emitHost("ISLAND_EVENT", { islandId: "calendar", event: "slot_selected", source: "tool", slotIso: selectedSlot });
        return { ok: true, selectedSlot };
      }
      return { error: "Unsupported tool: " + tool };
    }
    return { renderWidget, runTool };
  }

  const widget = createWidget(islandId);

  window.addEventListener("message", (event) => {
    if (initialized || event.source !== window.parent) return;
    if (event.data && event.data.type === "ISLAND_INIT" && event.ports && event.ports[0]) {
      initialized = true;
      hostPort = event.ports[0];
      if (event.data.tokens) applyTokens(event.data.tokens);

      hostPort.onmessage = (msgEvt) => {
        const msg = msgEvt.data || {};
        if (msg.type === "UPDATE_TOKENS") {
          applyTokens(msg.tokens);
        } else if (msg.type === "INVOKE_TOOL") {
          const result = widget.runTool(String(msg.tool || ""), msg.args || {});
          emitHost("TOOL_RESULT", { callId: msg.callId, tool: msg.tool, result });
        } else if (msg.type === "PROBE_PEER") {
          const result = probePeerIsolation();
          emitHost("PEER_PROBE_RESULT", { callId: msg.callId, result });
        }
      };

      if (activeObserver) activeObserver.disconnect();
      const measure = () => Math.ceil(document.body.scrollHeight) + 4;
      lastHeight = measure();
      activeObserver = new ResizeObserver(() => {
        const nextHeight = measure();
        if (nextHeight !== lastHeight) {
          lastHeight = nextHeight;
          emitHost("ISLAND_RESIZE", { height: nextHeight });
        }
      });
      activeObserver.observe(document.body);
      emitHost("ISLAND_READY", { islandId, height: lastHeight });
    }
  });

  widget.renderWidget();
})();
`;
  return new Response(request.method === "HEAD" ? null : js, {
    status: 200,
    headers: {
      "Content-Type": "application/javascript; charset=utf-8",
      "Cache-Control": "no-cache",
      "X-Content-Type-Options": "nosniff",
    },
  });
}

function handleIslandDocument(
  request: Request,
  url: URL,
  id: "seats" | "budget" | "calendar",
): Response {
  const island = ISLAND_CATALOG[id];
  const csp = buildIslandCsp(url.origin);

  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>${island.title}</title>
  <link rel="stylesheet" href="${url.origin}/islands/island.css">
  <script src="${url.origin}/islands/island.js" defer></script>
</head>
<body data-island-id="${id}">
  <div class="shell">
    <div class="head">
      <strong>${island.title}</strong>
      <span class="pub">${island.publisherLabel}</span>
    </div>
    <div id="widget-root"></div>
    <div class="foot">
      <span id="summary-line">Ready</span>
      <span id="iso-check">Checking parent...</span>
    </div>
  </div>
</body>
</html>`;

  return new Response(request.method === "HEAD" ? null : html, {
    status: 200,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-cache",
      "Content-Security-Policy": csp,
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    },
  });
}
