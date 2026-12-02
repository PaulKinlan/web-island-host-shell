/**
 * @typedef {object} IslandToolManifestEntry
 * @property {string} name
 * @property {string} [description]
 * @property {string[]} [params]
 */

/**
 * @typedef {object} IslandMetrics
 * @property {string} islandId
 * @property {boolean} ready
 * @property {number | null} handshakeMs
 * @property {number} resizeCount
 * @property {string} sandbox
 * @property {string | null} reportedOrigin
 */

export const ALLOWED_TOKENS = new Set([
  "--island-bg",
  "--island-fg",
  "--island-accent",
  "--island-radius",
  "--island-font",
]);

const TOKEN_VALUE_RE = /^[a-zA-Z0-9#(),.%'"\s-]+$/;
const TOKEN_FORBIDDEN_RE = /url\(|expression\(|javascript:/i;

/**
 * Sanitizes CSS custom properties consistently with `src/protocol.ts` and island scripts.
 * @param {Record<string, unknown> | null | undefined} raw
 * @param {Iterable<string>} [allowedKeys]
 * @returns {Record<string, string>}
 */
export function cleanTokens(raw, allowedKeys = ALLOWED_TOKENS) {
  /** @type {Record<string, string>} */
  const out = {};
  if (!raw || typeof raw !== "object") return out;
  const allowSet = allowedKeys instanceof Set ? allowedKeys : new Set(allowedKeys);
  for (const [k, v] of Object.entries(raw)) {
    if (!allowSet.has(k) || !ALLOWED_TOKENS.has(k)) continue;
    const val = String(v).trim().slice(0, 64);
    if (TOKEN_VALUE_RE.test(val) && !TOKEN_FORBIDDEN_RE.test(val)) {
      out[k] = val;
    }
  }
  return out;
}

/**
 * Resolves the safe iframe `sandbox` attribute.
 * `allow-scripts allow-same-origin` is ONLY permitted when `src` is genuinely cross-origin
 * relative to `hostOrigin`; same-origin frames are always forced to opaque `allow-scripts`.
 * @param {string} src
 * @param {string | null | undefined} requestedSandbox
 * @param {string} hostOrigin
 * @returns {"allow-scripts" | "allow-scripts allow-same-origin"}
 */
export function resolveSandboxPolicy(src, requestedSandbox, hostOrigin) {
  if (!src) return "allow-scripts";
  try {
    const resolved = new URL(src, hostOrigin || "https://localhost.invalid");
    const isCrossOrigin = Boolean(hostOrigin) && resolved.origin !== hostOrigin;
    if (isCrossOrigin && String(requestedSandbox || "").trim() === "allow-scripts allow-same-origin") {
      return "allow-scripts allow-same-origin";
    }
  } catch {
    return "allow-scripts";
  }
  return "allow-scripts";
}

/**
 * Validates a tool invocation against an island's manifest-declared tools.
 * @param {IslandToolManifestEntry[] | null} declaredTools
 * @param {string} toolName
 * @param {Record<string, unknown>} [args]
 * @returns {{ ok: true } | { ok: false, reason: string }}
 */
export function validateManifestTool(declaredTools, toolName, args = {}) {
  if (!declaredTools) return { ok: true };
  const spec = declaredTools.find((t) => t.name === toolName);
  if (!spec) {
    return { ok: false, reason: `Tool '${toolName}' is not declared in this island's manifest.` };
  }
  const requiredParams = Array.isArray(spec.params) ? spec.params : [];
  for (const param of requiredParams) {
    if (args[param] === undefined || args[param] === null || args[param] === "") {
      return { ok: false, reason: `Missing required parameter '${param}' for tool '${toolName}'.` };
    }
  }
  return { ok: true };
}

/** @type {typeof HTMLElement} */
const BaseHTMLElement =
  typeof HTMLElement !== "undefined" ? HTMLElement : /** @type {any} */ (class {});

/**
 * Reference Custom Element <web-island> encapsulating a sandboxed iframe,
 * typed MessageChannel handshake, allowlisted design tokens, ResizeObserver sizing,
 * manifest-validated invokeTool() RPC, and deterministic disconnectedCallback() cleanup.
 */
export class WebIslandElement extends BaseHTMLElement {
  static observedAttributes = ["src", "sandbox"];

  /** @type {HTMLIFrameElement | null} */
  #iframe = null;
  /** @type {MessagePort | null} */
  #port = null;
  #callSeq = 0;
  /** @type {Map<number, { resolve: (val: any) => void, reject: (err: Error) => void, timer: ReturnType<typeof setTimeout> }>} */
  #pendingCalls = new Map();
  /** @type {Record<string, string>} */
  #tokens = {};
  /** @type {Set<string>} */
  #allowedTokenKeys = new Set(ALLOWED_TOKENS);
  /** @type {IslandToolManifestEntry[] | null} */
  #declaredTools = null;
  #handshakeStartedAt = 0;
  /** @type {number | null} */
  #handshakeMs = null;
  #resizeCount = 0;
  #ready = false;
  /** @type {"allow-scripts" | "allow-scripts allow-same-origin"} */
  #effectiveSandbox = "allow-scripts";
  /** @type {string | null} */
  #reportedOrigin = null;
  /** @type {() => void} */
  #onIframeLoad = () => this.#handshake();

  /** @returns {IslandMetrics} */
  get metrics() {
    return {
      islandId: this.getAttribute("island-id") || "island",
      ready: this.#ready,
      handshakeMs: this.#handshakeMs,
      resizeCount: this.#resizeCount,
      sandbox: this.#effectiveSandbox,
      reportedOrigin: this.#reportedOrigin,
    };
  }

  /** @returns {number} */
  get pendingCallCount() {
    return this.#pendingCalls.size;
  }

  /**
   * @param {IslandToolManifestEntry[]} tools
   */
  setDeclaredTools(tools) {
    this.#declaredTools = Array.isArray(tools) ? tools : null;
  }

  /**
   * @param {Iterable<string>} allowedKeys
   */
  setAllowedTokenKeys(allowedKeys) {
    this.#allowedTokenKeys = new Set(allowedKeys);
  }

  connectedCallback() {
    if (this.#iframe) return;
    const src = this.getAttribute("src") || "";
    const label = this.getAttribute("title") || this.getAttribute("island-id") || "web-island";
    const hostOrigin = typeof window !== "undefined" && window.location ? window.location.origin : "";
    this.#effectiveSandbox = resolveSandboxPolicy(src, this.getAttribute("sandbox"), hostOrigin);

    const iframe = document.createElement("iframe");
    iframe.setAttribute("sandbox", this.#effectiveSandbox);
    iframe.setAttribute("title", label);
    iframe.style.width = "100%";
    iframe.style.border = "0";
    iframe.style.display = "block";
    iframe.style.height = "168px";
    iframe.style.borderRadius = "6px";
    iframe.style.transition = "height 140ms ease";

    iframe.addEventListener("load", this.#onIframeLoad);
    iframe.src = src;
    this.#iframe = iframe;
    this.appendChild(iframe);
  }

  disconnectedCallback() {
    this.#teardownChannel("Island disconnected");
    if (this.#iframe) {
      this.#iframe.removeEventListener("load", this.#onIframeLoad);
      if (this.#iframe.parentNode === this) {
        this.removeChild(this.#iframe);
      }
      this.#iframe = null;
    }
    this.#ready = false;
    this.#handshakeMs = null;
    this.#resizeCount = 0;
    this.#reportedOrigin = null;
  }

  /**
   * @param {string} name
   * @param {string | null} oldValue
   * @param {string | null} newValue
   */
  attributeChangedCallback(name, oldValue, newValue) {
    if (oldValue === newValue || !this.#iframe) return;
    if (name === "src" || name === "sandbox") {
      const src = this.getAttribute("src") || "";
      const hostOrigin = typeof window !== "undefined" && window.location ? window.location.origin : "";
      this.#effectiveSandbox = resolveSandboxPolicy(src, this.getAttribute("sandbox"), hostOrigin);
      this.#teardownChannel("Island reloaded");
      this.#ready = false;
      this.#iframe.setAttribute("sandbox", this.#effectiveSandbox);
      if (name === "src") {
        this.#iframe.src = src;
      }
    }
  }

  /**
   * @param {Record<string, unknown>} tokens
   */
  setDesignTokens(tokens) {
    this.#tokens = cleanTokens(tokens, this.#allowedTokenKeys);
    if (this.#port) {
      this.#sendToIsland({ type: "UPDATE_TOKENS", tokens: this.#tokens });
    }
  }

  /**
   * @param {string} tool
   * @param {Record<string, unknown>} [args]
   * @returns {Promise<any>}
   */
  invokeTool(tool, args = {}) {
    const check = validateManifestTool(this.#declaredTools, tool, args);
    if (!check.ok) {
      return Promise.reject(new Error(check.reason));
    }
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

  /**
   * @returns {Promise<any>}
   */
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

  /**
   * @param {string} reason
   */
  #teardownChannel(reason) {
    if (this.#port) {
      this.#port.onmessage = null;
      if (typeof this.#port.close === "function") {
        this.#port.close();
      }
      this.#port = null;
    }
    for (const [, pending] of this.#pendingCalls.entries()) {
      clearTimeout(pending.timer);
      pending.reject(new Error(reason));
    }
    this.#pendingCalls.clear();
  }

  #handshake() {
    this.#teardownChannel("Island re-initialized");
    const channel = new MessageChannel();
    this.#port = channel.port1;
    this.#handshakeStartedAt = performance.now();
    this.#port.onmessage = (event) => this.#onIslandMessage(event.data || {});
    this.#emitWire("HOST -> ISLAND", {
      type: "ISLAND_INIT",
      port: "[MessagePort]",
      sandbox: this.#effectiveSandbox,
      tokens: this.#tokens,
    });
    this.#iframe?.contentWindow?.postMessage(
      { type: "ISLAND_INIT", tokens: this.#tokens },
      "*",
      [channel.port2],
    );
  }

  /**
   * @param {Record<string, unknown>} msg
   */
  #sendToIsland(msg) {
    this.#emitWire("HOST -> ISLAND", msg);
    this.#port?.postMessage(msg);
  }

  /**
   * @param {Record<string, any>} msg
   */
  #onIslandMessage(msg) {
    this.#emitWire("ISLAND -> HOST", msg);
    if ((msg.type === "ISLAND_READY" || msg.type === "ISLAND_RESIZE") && this.#iframe) {
      if (msg.type === "ISLAND_READY") {
        this.#ready = true;
        this.#handshakeMs = Math.max(0, Math.round(performance.now() - this.#handshakeStartedAt));
        if (typeof msg.origin === "string") {
          this.#reportedOrigin = msg.origin;
        }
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
      const pending = this.#pendingCalls.get(Number(msg.callId));
      if (pending) {
        clearTimeout(pending.timer);
        this.#pendingCalls.delete(Number(msg.callId));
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

  /**
   * @param {string} direction
   * @param {Record<string, unknown>} payload
   */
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

if (typeof customElements !== "undefined" && !customElements.get("web-island")) {
  customElements.define("web-island", WebIslandElement);
}
