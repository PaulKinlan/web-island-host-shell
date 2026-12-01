const ALLOWED_TOKENS = new Set([
  "--island-bg",
  "--island-fg",
  "--island-accent",
  "--island-radius",
  "--island-font",
]);

function cleanTokens(raw) {
  const out = {};
  if (!raw || typeof raw !== "object") return out;
  for (const [k, v] of Object.entries(raw)) {
    if (!ALLOWED_TOKENS.has(k)) continue;
    const val = String(v).trim().slice(0, 64);
    if (/^[a-zA-Z0-9#(),.%'"\s-]+$/.test(val) && !/url\(|expression\(/i.test(val)) {
      out[k] = val;
    }
  }
  return out;
}

/**
 * Reference Custom Element <web-island> encapsulating an opaque sandboxed iframe,
 * typed MessageChannel handshake, allowlisted design tokens, ResizeObserver sizing,
 * and structured WebMCP-style invokeTool() RPC.
 */
export class WebIslandElement extends HTMLElement {
  #iframe = null;
  #port = null;
  #callSeq = 0;
  #pendingCalls = new Map();
  #tokens = {};
  #handshakeStartedAt = 0;
  #handshakeMs = null;
  #resizeCount = 0;
  #ready = false;

  get metrics() {
    return {
      islandId: this.getAttribute("island-id") || "island",
      ready: this.#ready,
      handshakeMs: this.#handshakeMs,
      resizeCount: this.#resizeCount,
    };
  }

  connectedCallback() {
    if (this.#iframe) return;
    const src = this.getAttribute("src") || "";
    const label = this.getAttribute("title") || this.getAttribute("island-id") || "web-island";
    const iframe = document.createElement("iframe");
    iframe.setAttribute("sandbox", "allow-scripts");
    iframe.setAttribute("title", label);
    iframe.style.width = "100%";
    iframe.style.border = "0";
    iframe.style.display = "block";
    iframe.style.height = "168px";
    iframe.style.borderRadius = "6px";
    iframe.style.transition = "height 140ms ease";

    iframe.addEventListener("load", () => this.#handshake());
    iframe.src = src;
    this.#iframe = iframe;
    this.appendChild(iframe);
  }

  setDesignTokens(tokens) {
    this.#tokens = cleanTokens(tokens);
    if (this.#port) {
      this.#sendToIsland({ type: "UPDATE_TOKENS", tokens: this.#tokens });
    }
  }

  invokeTool(tool, args = {}) {
    return new Promise((resolve, reject) => {
      if (!this.#port) {
        reject(new Error(`Island '${this.getAttribute("island-id")}' MessageChannel not initialized yet`));
        return;
      }
      this.#callSeq += 1;
      const callId = this.#callSeq;
      const timer = setTimeout(() => {
        this.#pendingCalls.delete(callId);
        reject(new Error(`Timeout waiting for ${tool}()`));
      }, 3000);
      this.#pendingCalls.set(callId, { resolve, reject, timer });
      this.#sendToIsland({ type: "INVOKE_TOOL", callId, tool, args });
    });
  }

  probePeerIsolation() {
    return new Promise((resolve, reject) => {
      if (!this.#port) {
        reject(new Error(`Island '${this.getAttribute("island-id")}' MessageChannel not initialized yet`));
        return;
      }
      this.#callSeq += 1;
      const callId = this.#callSeq;
      const timer = setTimeout(() => {
        this.#pendingCalls.delete(callId);
        reject(new Error("Timeout waiting for PROBE_PEER"));
      }, 3000);
      this.#pendingCalls.set(callId, { resolve, reject, timer });
      this.#sendToIsland({ type: "PROBE_PEER", callId });
    });
  }

  #handshake() {
    const channel = new MessageChannel();
    this.#port = channel.port1;
    this.#handshakeStartedAt = performance.now();
    this.#port.onmessage = (event) => this.#onIslandMessage(event.data || {});
    this.#emitWire("HOST -> ISLAND", {
      type: "ISLAND_INIT",
      port: "[MessagePort]",
      tokens: this.#tokens,
    });
    this.#iframe?.contentWindow?.postMessage(
      { type: "ISLAND_INIT", tokens: this.#tokens },
      "*",
      [channel.port2],
    );
  }

  #sendToIsland(msg) {
    this.#emitWire("HOST -> ISLAND", msg);
    this.#port?.postMessage(msg);
  }

  #onIslandMessage(msg) {
    this.#emitWire("ISLAND -> HOST", msg);
    if ((msg.type === "ISLAND_READY" || msg.type === "ISLAND_RESIZE") && this.#iframe) {
      if (msg.type === "ISLAND_READY") {
        this.#ready = true;
        this.#handshakeMs = Math.max(0, Math.round(performance.now() - this.#handshakeStartedAt));
      } else {
        this.#resizeCount += 1;
      }
      const h = Math.max(120, Math.min(420, Number(msg.height) || 168));
      this.#iframe.style.height = `${h}px`;
      this.dispatchEvent(
        new CustomEvent("island-metrics", {
          bubbles: true,
          detail: this.metrics,
        }),
      );
    } else if ((msg.type === "TOOL_RESULT" || msg.type === "PEER_PROBE_RESULT") && msg.callId) {
      const pending = this.#pendingCalls.get(msg.callId);
      if (pending) {
        clearTimeout(pending.timer);
        this.#pendingCalls.delete(msg.callId);
        pending.resolve(msg.result);
      }
    } else if (msg.type === "ISLAND_EVENT") {
      this.dispatchEvent(
        new CustomEvent("island-event", {
          bubbles: true,
          detail: { islandId: this.getAttribute("island-id"), ...msg },
        }),
      );
    }
  }

  #emitWire(direction, payload) {
    this.dispatchEvent(
      new CustomEvent("island-wire", {
        bubbles: true,
        detail: {
          islandId: this.getAttribute("island-id") || "island",
          direction,
          payload,
          ts: new Date().toISOString(),
        },
      }),
    );
  }
}

if (!customElements.get("web-island")) {
  customElements.define("web-island", WebIslandElement);
}
