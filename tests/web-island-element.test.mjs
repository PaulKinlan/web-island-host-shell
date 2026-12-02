import test from "node:test";
import assert from "node:assert/strict";
import { WebIslandElement } from "../public/lib/web-island-element.js";

class MockElement {
  constructor() {
    this._attrs = new Map();
    this._children = [];
    this._listeners = new Map();
    this.style = {};
    this.parentNode = null;
    this.src = "";
    this.contentWindow = {
      posted: [],
      postMessage: (msg, origin, transfer) => {
        this.contentWindow.posted.push({ msg, origin, transfer });
      },
    };
  }
  getAttribute(k) {
    return this._attrs.has(k) ? this._attrs.get(k) : null;
  }
  setAttribute(k, v) {
    this._attrs.set(k, String(v));
  }
  appendChild(child) {
    child.parentNode = this;
    this._children.push(child);
    return child;
  }
  removeChild(child) {
    const idx = this._children.indexOf(child);
    if (idx !== -1) this._children.splice(idx, 1);
    child.parentNode = null;
    return child;
  }
  addEventListener(type, fn) {
    const list = this._listeners.get(type) || [];
    list.push(fn);
    this._listeners.set(type, list);
  }
  removeEventListener(type, fn) {
    const list = this._listeners.get(type) || [];
    this._listeners.set(
      type,
      list.filter((x) => x !== fn),
    );
  }
  dispatchEvent(evt) {
    const list = this._listeners.get(evt.type) || [];
    for (const fn of list) fn(evt);
    return true;
  }
}

test("WebIslandElement disconnectedCallback closes port, rejects pending timers, and cleans up listeners", async () => {
  const origDoc = globalThis.document;
  const origWin = globalThis.window;
  const origMC = globalThis.MessageChannel;

  let createdIframe = null;
  let portClosed = false;
  let port1Ref = null;

  globalThis.window = {
    location: { origin: "https://web-island-host-shell.kinlan-test.workers.dev" },
  };
  globalThis.document = {
    createElement(tag) {
      assert.equal(tag, "iframe");
      createdIframe = new MockElement();
      return createdIframe;
    },
  };
  globalThis.MessageChannel = class {
    constructor() {
      this.port1 = {
        onmessage: null,
        posted: [],
        postMessage: (m) => this.port1.posted.push(m),
        close: () => {
          portClosed = true;
        },
      };
      this.port2 = { fakePort2: true };
      port1Ref = this.port1;
    }
  };

  try {
    // Attach MockElement DOM methods onto a WebIslandElement instance for Node testing
    const elem = new WebIslandElement();
    const hostProto = new MockElement();
    Object.assign(elem, {
      _attrs: hostProto._attrs,
      _children: hostProto._children,
      _listeners: hostProto._listeners,
      getAttribute: hostProto.getAttribute.bind(hostProto),
      setAttribute: hostProto.setAttribute.bind(hostProto),
      appendChild: hostProto.appendChild.bind(hostProto),
      removeChild: hostProto.removeChild.bind(hostProto),
      dispatchEvent: hostProto.dispatchEvent.bind(hostProto),
    });

    elem.setAttribute("island-id", "budget");
    elem.setAttribute("src", "/islands/budget");
    elem.setAttribute("sandbox", "allow-scripts allow-same-origin"); // must downgrade to opaque allow-scripts!
    elem.setDeclaredTools([{ name: "set_line_item", params: ["label", "amountUsd"] }]);

    elem.connectedCallback();
    assert.ok(createdIframe, "Iframe should be mounted");
    assert.equal(
      createdIframe.getAttribute("sandbox"),
      "allow-scripts",
      "Same-origin iframe must never receive allow-same-origin",
    );

    // Trigger load -> handshake
    createdIframe.dispatchEvent({ type: "load" });
    assert.ok(port1Ref && typeof port1Ref.onmessage === "function");

    // Simulate ISLAND_READY
    port1Ref.onmessage({ data: { type: "ISLAND_READY", height: 220 } });
    assert.equal(elem.metrics.ready, true);

    // Reject undeclared tool immediately
    await assert.rejects(
      elem.invokeTool("undeclared_tool", {}),
      /not declared in this island's manifest/,
    );

    // Start an in-flight call, then disconnect the element
    const pendingPromise = elem.invokeTool("set_line_item", { label: "Seat B1", amountUsd: 65 });
    assert.equal(elem.pendingCallCount, 1);

    elem.disconnectedCallback();

    assert.equal(portClosed, true, "disconnectedCallback must close MessagePort");
    assert.equal(port1Ref.onmessage, null, "disconnectedCallback must detach port.onmessage");
    assert.equal(elem.pendingCallCount, 0, "disconnectedCallback must clear pendingCalls");
    assert.equal(elem.metrics.ready, false, "disconnectedCallback must reset ready state");
    assert.equal(createdIframe._listeners.get("load").length, 0, "load listener must be removed");
    await assert.rejects(pendingPromise, /Island disconnected/);
  } finally {
    globalThis.document = origDoc;
    globalThis.window = origWin;
    globalThis.MessageChannel = origMC;
  }
});
