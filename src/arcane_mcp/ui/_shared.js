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

function tile(value, label) {
  const t = el("div", "tile");
  t.append(el("b", null, value), el("span", null, label));
  return t;
}

// A <details> block: `body` is a Node built with el() (never HTML).
function expandable(title, body, open) {
  const d = el("details", "more");
  d.open = !!open;
  d.append(el("summary", null, title), body);
  return d;
}

// A text box that calls onInput(lower-cased, trimmed text) as the user types.
function filterBox(onInput, placeholder) {
  const input = el("input", "filter");
  input.type = "search";
  input.placeholder = placeholder || "Filter…";
  input.addEventListener("input", () => onInput(input.value.trim().toLowerCase()));
  return input;
}

// A row of pill buttons, one active at a time: options = [{ value, label }].
function chipFilter(options, initial, onChange) {
  const wrap = el("span", "chips");
  const buttons = new Map();
  let current = initial;
  function paint() { for (const [v, b] of buttons) b.classList.toggle("active", v === current); }
  for (const opt of options) {
    const b = el("button", "pill", opt.label);
    b.type = "button";
    b.addEventListener("click", () => { current = opt.value; paint(); onChange(current); });
    buttons.set(opt.value, b);
    wrap.append(b);
  }
  paint();
  return wrap;
}

// A sortable table. columns = [{ key, label, value?(row), render?(row) -> Node|string, sortable? }].
// opts: { key?(row), expand?(row) -> Node, sortKey?, sortDir? }. Returns { node, setRows(rows) }.
function sortableTable(columns, rows, opts) {
  opts = opts || {};
  const wrap = el("div", "tablewrap");
  const table = el("table", "grid");
  const thead = el("thead");
  const tbody = el("tbody");
  table.append(thead, tbody);
  wrap.append(table);
  let data = rows || [];
  let sortKey = opts.sortKey || null;
  let sortDir = opts.sortDir || 1;
  const open = new Set();
  const keyOf = opts.key || ((r) => r);
  const cell = (col, row) => (col.value ? col.value(row) : row[col.key]);

  function compare(a, b) {
    const col = columns.find((c) => c.key === sortKey);
    const x = cell(col, a), y = cell(col, b);
    if (typeof x === "number" && typeof y === "number") return (x - y) * sortDir;
    return String(x === undefined || x === null ? "" : x).localeCompare(String(y === undefined || y === null ? "" : y)) * sortDir;
  }

  function draw() {
    thead.replaceChildren();
    const tr = el("tr");
    for (const col of columns) {
      const sortable = col.sortable !== false;
      const arrow = col.key === sortKey ? (sortDir > 0 ? " ▲" : " ▼") : "";
      const th = el("th", sortable ? "" : "nosort", col.label + arrow);
      if (sortable) {
        th.addEventListener("click", () => {
          if (sortKey === col.key) sortDir = -sortDir; else { sortKey = col.key; sortDir = 1; }
          draw();
        });
      }
      tr.append(th);
    }
    thead.append(tr);

    tbody.replaceChildren();
    const list = sortKey ? data.slice().sort(compare) : data;
    for (const row of list) {
      const key = keyOf(row);
      const rowEl = el("tr", "item");
      for (const col of columns) {
        const td = el("td");
        const content = col.render ? col.render(row) : cell(col, row);
        if (content instanceof Node) td.append(content);
        else if (content !== undefined && content !== null) td.textContent = String(content);
        rowEl.append(td);
      }
      tbody.append(rowEl);
      if (opts.expand) {
        rowEl.tabIndex = 0;
        const toggle = () => {
          if (open.has(key)) open.delete(key); else open.add(key);
          draw();
        };
        rowEl.addEventListener("click", (e) => { if (!e.target.closest("button, a, input")) toggle(); });
        rowEl.addEventListener("keydown", (e) => { if (e.key === "Enter") toggle(); });
        if (open.has(key)) {
          const detail = el("tr", "detail");
          const td = el("td");
          td.colSpan = columns.length;
          td.append(opts.expand(row));
          detail.append(td);
          tbody.append(detail);
        }
      }
    }
    bridge.reportSize();
  }
  draw();
  return { node: wrap, setRows(next) { data = next || []; draw(); } };
}

// Shows a hand-off the server built. It is only displayed or copied: nothing in the view runs it.
// The user pastes it into chat, where Claude decides whether to run it.
function handoffBlock(h) {
  const box = el("div", "handoff");
  const head = el("div", "row");
  head.append(el("span", "name", h.label));
  const chipEl = chip(h.approval, h.approval === "routine" ? "info" : "warn");
  if (h.reason) chipEl.title = h.reason;
  head.append(chipEl);
  box.append(head);
  if (h.reason) box.append(el("div", "sub", h.reason));
  if (h.warning) box.append(el("div", "error", h.warning));
  if (h.self) {
    box.append(el("div", "note", "Update from the Arcane UI"));
    return box;
  }
  const call = { args: h.args };
  if (h.env_id !== null && h.env_id !== undefined) call.env_id = String(h.env_id);
  const text = "arcane_run " + JSON.stringify(call);
  const code = el("code", "cmd", text);
  const copy = el("button", null, "Copy");
  copy.type = "button";
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
      copy.textContent = "Copied";
    } catch (_) {
      // Clipboard can be sandboxed: select the text so Ctrl/Cmd+C works.
      const range = document.createRange();
      range.selectNodeContents(code);
      const sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
      copy.textContent = "Press Ctrl/Cmd+C";
    }
    setTimeout(() => { copy.textContent = "Copy"; }, 2500);
  });
  box.append(code, copy, el("div", "note", "Paste into chat; Claude will ask before running it."));
  return box;
}
