import { ALLOWED_ISLAND_TOKENS, ISLAND_CATALOG } from "./protocol.ts";

interface IssuerKeys {
  privateKey: CryptoKey;
  publicKeyJwk: JsonWebKey;
}

let issuerKeysPromise: Promise<IssuerKeys> | null = null;

function getIssuerKeys(): Promise<IssuerKeys> {
  if (!issuerKeysPromise) {
    issuerKeysPromise = (async () => {
      const pair = (await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"],
      )) as CryptoKeyPair;
      const publicKeyJwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
      return { privateKey: pair.privateKey, publicKeyJwk };
    })();
  }
  return issuerKeysPromise;
}

export function buildSeatsOriginCsp(origin: string): string {
  return [
    "default-src 'none'",
    `script-src ${origin}`,
    `style-src ${origin}`,
    `connect-src ${origin}`,
    "object-src 'none'",
    "form-action 'none'",
    "base-uri 'none'",
    "frame-ancestors 'self' https://web-island-host-shell.kinlan-test.workers.dev https://aifoc.us https://*.aifoc.us http://localhost:* http://127.0.0.1:*",
  ].join("; ");
}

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

function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

async function handleSeatsManifest(url: URL): Promise<Response> {
  const keys = await getIssuerKeys();
  const seats = ISLAND_CATALOG.seats;
  return jsonResponse({
    schema: "https://aifoc.us/schemas/web-island-v1",
    id: "seats",
    title: seats.title,
    origin: url.origin,
    originModel: "separate-worker-origin",
    islandUrl: `${url.origin}/islands/seats`,
    sandbox: "allow-scripts allow-same-origin",
    allowedDesignTokens: ALLOWED_ISLAND_TOKENS,
    tools: seats.tools,
    issuerSigningKey: {
      algorithm: "ECDSA-P256-SHA256",
      publicKeyJwk: keys.publicKeyJwk,
    },
  });
}

async function handleSignSeatHold(request: Request, url: URL): Promise<Response> {
  if (request.method !== "POST") {
    return jsonResponse({ error: "POST required" }, 405);
  }
  let body: Record<string, unknown>;
  try {
    const raw = await request.text();
    if (raw.length > 8192) return jsonResponse({ error: "Payload too large" }, 413);
    body = JSON.parse(raw || "{}") as Record<string, unknown>;
  } catch {
    return jsonResponse({ error: "Invalid JSON" }, 400);
  }

  const seatId = String(body.seatId || "A1").trim().slice(0, 12);
  const priceUsd = Number(body.priceUsd ?? 45);
  if (!/^[A-Z0-9-]{2,12}$/.test(seatId) || !Number.isFinite(priceUsd) || priceUsd < 0) {
    return jsonResponse({ error: "Invalid seatId or priceUsd" }, 400);
  }

  const receipt = {
    seatHoldId: crypto.randomUUID(),
    issuedAt: new Date().toISOString(),
    issuerOrigin: url.origin,
    seatId,
    priceUsd,
    algorithm: "ECDSA-P256-SHA256",
  };
  const canonicalPayload = JSON.stringify(receipt);
  const keys = await getIssuerKeys();
  const sigBuf = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    keys.privateKey,
    new TextEncoder().encode(canonicalPayload),
  );
  const signatureB64u = bytesToBase64Url(new Uint8Array(sigBuf));
  return jsonResponse({
    receipt,
    canonicalPayload,
    signatureB64u,
    issuerManifestUrl: `${url.origin}/.well-known/web-island.json`,
  });
}

function handleSeatsCss(request: Request): Response {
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

function handleSeatsJs(request: Request): Response {
  const js = `(() => {
  const ALLOWED_TOKENS = new Set(${JSON.stringify(ALLOWED_ISLAND_TOKENS)});
  const SEATS = [
    { id: "A1", priceUsd: 45, open: true },
    { id: "A2", priceUsd: 45, open: true },
    { id: "B1", priceUsd: 65, open: true },
    { id: "B2", priceUsd: 65, open: true }
  ];
  let current = SEATS[0];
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
      islandId: "seats",
      origin: window.origin,
      originModel: "separate-worker-origin",
      parentDomAccess: parentDomError ? "BLOCKED:" + parentDomError : "ALLOWED",
      peerFrameAccess: peerFrameError ? "BLOCKED:" + peerFrameError : "ALLOWED"
    };
  }

  function renderWidget() {
    const body = document.getElementById("widget-root");
    if (!body) return;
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
    const summary = document.getElementById("summary-line");
    if (summary) summary.textContent = "Selected " + current.id + " ($" + current.priceUsd + ")";
  }

  async function runTool(tool, args) {
    if (tool === "list_seats") return { seats: SEATS, selected: current, origin: window.origin };
    if (tool === "select_seat") {
      const hit = SEATS.find((x) => x.id === String((args && args.seatId) || ""));
      if (!hit) return { ok: false, error: "Seat not found" };
      current = hit;
      renderWidget();
      emitHost("ISLAND_EVENT", { islandId: "seats", event: "seat_changed", source: "tool", seat: current });
      return { ok: true, selected: current, origin: window.origin };
    }
    if (tool === "sign_seat_hold") {
      const res = await fetch("/api/sign-seat-hold", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ seatId: current.id, priceUsd: current.priceUsd })
      });
      return await res.json();
    }
    return { error: "Unsupported tool: " + tool };
  }

  window.addEventListener("message", (event) => {
    if (initialized || event.source !== window.parent) return;
    if (event.data && event.data.type === "ISLAND_INIT" && event.ports && event.ports[0]) {
      initialized = true;
      hostPort = event.ports[0];
      if (event.data.tokens) applyTokens(event.data.tokens);

      hostPort.onmessage = async (msgEvt) => {
        const msg = msgEvt.data || {};
        if (msg.type === "UPDATE_TOKENS") {
          applyTokens(msg.tokens);
        } else if (msg.type === "INVOKE_TOOL") {
          const result = await runTool(String(msg.tool || ""), msg.args || {});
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
      emitHost("ISLAND_READY", { islandId: "seats", origin: window.origin, height: lastHeight });
    }
  });

  renderWidget();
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

function handleSeatsHtml(request: Request, url: URL): Response {
  const csp = buildSeatsOriginCsp(url.origin);
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Venue Seat Inventory (Separate Origin Worker)</title>
  <link rel="stylesheet" href="${url.origin}/islands/seats.css">
  <script src="${url.origin}/islands/seats.js" defer></script>
</head>
<body data-island-id="seats">
  <div class="shell">
    <div class="head">
      <strong>Venue Seat Inventory</strong>
      <span class="pub">${url.host} (separate Worker origin)</span>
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

export default {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }

    if (pathname === "/.well-known/web-island.json") {
      return handleSeatsManifest(url);
    }

    if (pathname === "/api/sign-seat-hold") {
      return handleSignSeatHold(request, url);
    }

    if (pathname === "/islands/seats.css") {
      return handleSeatsCss(request);
    }

    if (pathname === "/islands/seats.js") {
      return handleSeatsJs(request);
    }

    if (pathname === "/" || pathname === "/islands/seats") {
      if (request.method !== "GET" && request.method !== "HEAD") {
        return jsonResponse({ error: "Method not allowed" }, 405);
      }
      return handleSeatsHtml(request, url);
    }

    return jsonResponse({ error: "Not found" }, 404);
  },
};
