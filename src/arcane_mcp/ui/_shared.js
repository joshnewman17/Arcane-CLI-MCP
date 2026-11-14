"use strict";
// Shared by every Arcane MCP App view (inlined at load time by arcane_mcp.ui.load_view).
// A view sets `const TOOL` and `const APP`, then calls bridge.start({ tool: TOOL, onResult: render }).
// The only tool a view may call is TOOL (its own tool); everything from Arcane is written with
// textContent, never parsed as HTML, and nothing is loaded from the network.
const PROTOCOL_VERSION = "2026-01-26";

const bridge = (() => {
  const pending = new Map();
  let nextId = 1;
  let hostCaps = {};
  let lastArgs = {};
  let onResult = () => {};
  let refreshArgs = () => (lastArgs.env_id ? { env_id: String(lastArgs.env_id) } : {});

  // --- JSON-RPC over postMessage (the MCP Apps transport) ---------------------------------
  function send(msg) { window.parent.postMessage({ jsonrpc: "2.0", ...msg }, "*"); }
  function request(method, params) {
    const id = nextId++;
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject });
      send({ id, method, params });
    });
  }
  function notify(method, params) { send({ method, params }); }

  window.addEventListener("message", (event) => {
    if (event.source !== window.parent) return;
    const msg = event.data;
    if (!msg || msg.jsonrpc !== "2.0") return;
    if (msg.id !== undefined && pending.has(msg.id) && !msg.method) {
      const p = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? p.reject(new Error(msg.error.message || "request failed")) : p.resolve(msg.result);
      return;
    }
    switch (msg.method) {
      case "ui/notifications/tool-input":
        lastArgs = (msg.params && msg.params.arguments) || {};
        break;
      case "ui/notifications/tool-result":
        showResult(msg.params);
        break;
      case "ui/notifications/host-context-changed":
        applyContext(msg.params);
        break;
      case "ui/resource-teardown":
        if (msg.id !== undefined) send({ id: msg.id, result: {} });
        break;
      default:
        if (msg.id !== undefined && msg.method) {
          send({ id: msg.id, error: { code: -32601, message: "Method not found" } });
        }
    }
  });

  // The structured payload when there is one, otherwise the text the model got.
  function showResult(result) {
    if (!result) return;
    if (result.structuredContent) {
      onResult(result.structuredContent, null);
    } else {
      const text = (result.content || []).filter((b) => b.type === "text").map((b) => b.text).join("\n");
      onResult(null, text);
    }
  }

  // --- Host theme and size ---------------------------------------------------------------------
  function applyContext(ctx) {
    if (!ctx) return;
    if (ctx.theme === "light" || ctx.theme === "dark") document.documentElement.dataset.theme = ctx.theme;
    const vars = ctx.styles && ctx.styles.variables;
    if (vars) {
      for (const [key, value] of Object.entries(vars)) {
        if (key.startsWith("--") && typeof value === "string") document.documentElement.style.setProperty(key, value);
      }
    }
    const expand = document.getElementById("expand");
    if (expand && Array.isArray(ctx.availableDisplayModes)) {
      expand.hidden = !ctx.availableDisplayModes.includes("fullscreen") || ctx.displayMode === "fullscreen";
    }
  }

  // Same measurement as the ext-apps SDK: the document's natural height, not the iframe's.
  let lastHeight = 0, lastWidth = 0, queued = false;
  function reportSize() {
    if (queued) return;
    queued = true;
    requestAnimationFrame(() => {
      queued = false;
      const root = document.documentElement;
      const saved = root.style.height;
      root.style.height = "max-content";
      const height = Math.ceil(root.getBoundingClientRect().height);
      root.style.height = saved;
      const width = Math.ceil(window.innerWidth);
      if (height !== lastHeight || width !== lastWidth) {
        lastHeight = height;
        lastWidth = width;
        notify("ui/notifications/size-changed", { width, height });
      }
    });
  }
  const sizeObserver = new ResizeObserver(reportSize);
  sizeObserver.observe(document.documentElement);
  sizeObserver.observe(document.body);

  // Calls this view's own tool again (Refresh and drill-downs are just extra arguments).
  async function call(args) {
    const res = await request("tools/call", { name: TOOL, arguments: args || {} });
    showResult(res);
    return res;
  }

  // --- Start: header controls and handshake ------------------------------------------------------
  function start(opts) {
    if (opts.tool !== TOOL) throw new Error("a view may only call its own tool");
    onResult = opts.onResult;
    if (opts.refreshArgs) refreshArgs = opts.refreshArgs;

    const refresh = document.getElementById("refresh");
    if (refresh) {
      refresh.addEventListener("click", async () => {
        refresh.disabled = true;
        refresh.textContent = "Refreshing…";
        try {
          await call(refreshArgs());
        } catch (err) {
          const stamp = document.getElementById("stamp");
          if (stamp) stamp.textContent = "Refresh failed: " + err.message;
        } finally {
          refresh.disabled = false;
          refresh.textContent = "Refresh";
        }
      });
    }
    const expand = document.getElementById("expand");
    if (expand) {
      expand.addEventListener("click", async () => {
        try {
          const res = await request("ui/request-display-mode", { mode: "fullscreen" });
          if (res && res.mode === "fullscreen") expand.hidden = true;
        } catch (_) { /* host said no */ }
      });
    }

    request("ui/initialize", {
      appInfo: { name: APP, version: "1" },
      appCapabilities: { availableDisplayModes: ["inline", "fullscreen"] },
      protocolVersion: PROTOCOL_VERSION,
    }).then((res) => {
      hostCaps = (res && res.hostCapabilities) || {};
      if (refresh) refresh.hidden = !hostCaps.serverTools;
      applyContext(res && res.hostContext);
      notify("ui/notifications/initialized", {});
      reportSize();
    }).catch(() => { /* not inside an MCP Apps host */ });
  }

  return { start, call, reportSize, args: () => lastArgs, canCall: () => !!hostCaps.serverTools };
})();

// --- Rendering helpers (textContent only) ------------------------------------------------------
function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function chip(text, kind) { return el("span", "chip " + kind, text); }
