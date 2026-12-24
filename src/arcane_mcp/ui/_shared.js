"use strict";
// Shared by every Arcane MCP App view (inlined at load time by arcane_mcp.ui.load_view).
// A view sets `const TOOL` and `const APP`, then calls bridge.start({ tool: TOOL, onResult: render }).
// The only tool a view may call is TOOL (its own tool); everything from Arcane is written with
// textContent, never parsed as HTML, and nothing is loaded from the network.
// The one other thing a view can do is post a message into the chat (`ui/message`), and only from a
// hand-off button: it is a user message asking Claude to run a command the server built, so Claude's
// own tool and the server's approval rules still decide what happens. It never runs anything itself.
const PROTOCOL_VERSION = "2026-01-26";

let hostLocale;
let hostTimeZone;

// "as of 9:08 PM, 14 min ago" in the host's locale and time zone; stale after 10 minutes.
function stampText(iso, prefix) {
  const when = new Date(iso);
  if (Number.isNaN(when.getTime())) return "";
  let clock;
  try {
    clock = when.toLocaleTimeString(hostLocale || [], { hour: "numeric", minute: "2-digit", timeZone: hostTimeZone });
  } catch (_) {
    clock = when.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  }
  const mins = Math.floor((Date.now() - when.getTime()) / 60000);
  const age = mins < 1 ? "just now" : mins < 60 ? mins + " min ago" : Math.floor(mins / 60) + " h ago";
  return (prefix ? prefix + " " : "") + "as of " + clock + ", " + age;
}

// Sets the header stamp and keeps its age current (tinted once the data is over 10 minutes old).
let stampTimer = null;
function setStamp(iso, prefix) {
  const stamp = document.getElementById("stamp");
  if (!stamp) return;
  const paint = () => {
    stamp.textContent = iso ? stampText(iso, prefix) : "";
    const old = iso && Date.now() - new Date(iso).getTime() > 10 * 60000;
    stamp.style.color = old ? "var(--warn)" : "";
  };
  paint();
  if (stampTimer) clearInterval(stampTimer);
  stampTimer = iso ? setInterval(paint, 60000) : null;
}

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
        showWaiting("Checking" + (lastArgs.env_id ? " " + String(lastArgs.env_id).slice(0, 60) : "") + "…");
        break;
      case "ui/notifications/tool-cancelled":
        showWaiting("This check was cancelled. Ask again in the chat to see the board.");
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

  // Replaces the "Waiting for data…" placeholder only while it is still showing.
  function showWaiting(text) {
    const placeholder = document.querySelector("main .empty.waiting");
    if (placeholder) placeholder.textContent = text;
  }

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
    // Phone fit: touch-sized targets when the host says it's a phone or a touch screen, and the
    // safe-area insets (notch, home bar) as padding in fullscreen.
    const root = document.documentElement;
    if (ctx.platform === "mobile" || (ctx.deviceCapabilities && ctx.deviceCapabilities.touch)) root.dataset.touch = "1";
    const inset = ctx.safeAreaInsets;
    if (inset) {
      for (const side of ["top", "right", "bottom", "left"]) {
        const v = Number(inset[side]);
        root.style.setProperty("--safe-" + side, (Number.isFinite(v) && v > 0 ? Math.min(v, 80) : 0) + "px");
      }
    }
    if (typeof ctx.locale === "string") hostLocale = ctx.locale;
    if (typeof ctx.timeZone === "string") hostTimeZone = ctx.timeZone;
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

  // Posts a user message into the chat, as if the user had typed it. Only when the host says it accepts them.
  function canMessage() { return !!(hostCaps.message && hostCaps.message.text); }
  async function sendToChat(text) {
    if (!canMessage()) throw new Error("this host does not accept messages from views");
    const res = await request("ui/message", { role: "user", content: [{ type: "text", text: String(text) }] });
    if (res && res.isError) throw new Error("the host did not accept the message");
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

  return { start, call, sendToChat, canMessage, reportSize, args: () => lastArgs,
           canCall: () => !!hostCaps.serverTools };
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

// A row of tiles. In a narrow answer (one app, one image, a short list) a tile whose value says nothing
// (0, "no", "0 B", empty) is left out unless it is marked keep, so the card shows only what bears on it.
function emptyValue(v) {
  return v === undefined || v === null || v === "" || v === 0 || v === "0" || v === "no" || /^0(\.0)? ?(B|MB|GB)$/.test(String(v));
}
function tileRow(specs, narrow) {
  const row = el("div", "tiles");
  for (const s of specs) {
    if (narrow && !s.keep && emptyValue(s.value)) continue;
    const t = tile(s.value, s.label);
    if (s.cls) t.classList.add(s.cls);
    row.append(t);
  }
  return row.children.length ? row : null;
}

// Sort, filter and search controls only help a long list: hide them for a narrow answer.
function showControls(show) {
  const c = document.getElementById("controls");
  if (c) c.hidden = !show;
}

// A <details> block: `body` is a Node built with el() (never HTML).
function expandable(title, body, open) {
  const d = el("details", "more");
  d.open = !!open;
  d.append(el("summary", null, title), body);
  return d;
}

// --- Server-side filters (project / container) ----------------------------------------------------
// The arguments that keep the board's current scope (environment and filter) for Refresh and drill-downs.
function scopeArgs(payload, extra) {
  const args = {};
  if (payload && payload.env_id) args.env_id = String(payload.env_id);
  const f = (payload && payload.filter) || {};
  if (f.project) args.project = String(f.project);
  if (f.container) args.container = String(f.container);
  return Object.assign(args, extra || {});
}

// "Showing only …" with a button that asks this board's own tool again without the filter.
function filterBanner(payload) {
  const f = (payload && payload.filter) || {};
  const parts = [];
  if (f.project) parts.push("project name contains \u201c" + f.project + "\u201d");
  if (f.container) parts.push("container name contains \u201c" + f.container + "\u201d");
  if (!parts.length) return null;
  const line = el("div", "summary-line filter-banner");
  line.append(el("span", null, "Showing only items whose " + parts.join(" and ") + "."));
  if (bridge.canCall()) {
    const all = el("button", null, "Show everything");
    all.type = "button";
    all.addEventListener("click", async () => {
      all.disabled = true;
      all.textContent = "Loading…";
      const args = payload.env_id ? { env_id: String(payload.env_id) } : {};
      try { await bridge.call(args); } catch (err) { all.disabled = false; all.textContent = "Failed: " + err.message; }
    });
    line.append(all);
  }
  return line;
}

// "Answered from docker-sw1 …" when the server looked up which agent a one-app question is about.
function locatedNote(payload) {
  const loc = payload && payload.located;
  if (!loc) return null;
  if (!loc.found) return el("div", "note", "Nothing by that name on any agent (looked on " + (loc.searched || []).join(", ") + ").");
  let text = "Answered from " + loc.env_name + ": it " + (loc.running ? "runs" : "is") + " there, not on "
    + loc.from_env_name + " (the default).";
  if ((loc.also_on || []).length) {
    text += " Also on " + loc.also_on.map((a) => a.env_name + " (" + (a.running ? "running" : "stopped") + ")").join(", ") + ".";
  }
  return el("div", "note", text);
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
  // On narrow screens the header row is hidden (rows become cards), so sorting moves to this bar.
  const sortbar = el("div", "sortbar");
  const sortSelect = el("select");
  sortSelect.setAttribute("aria-label", "Sort by");
  const flip = el("button", "pill", "↕");
  flip.type = "button";
  flip.setAttribute("aria-label", "Reverse the order");
  const sortable = columns.filter((c) => c.sortable !== false && c.label);
  if (sortable.length) {
    sortSelect.append(el("option", null, "Sort: as listed"));
    sortSelect.firstChild.value = "";
    for (const c of sortable) {
      const o = el("option", null, "Sort: " + c.label);
      o.value = c.key;
      sortSelect.append(o);
    }
    sortSelect.addEventListener("change", () => { sortKey = sortSelect.value || null; sortDir = 1; draw(); });
    flip.addEventListener("click", () => {
      if (!sortKey) sortKey = sortable[0].key;
      sortDir = -sortDir;
      draw();
    });
    sortbar.append(sortSelect, flip);
    wrap.append(sortbar);
  }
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
      const canSort = col.sortable !== false;
      const active = col.key === sortKey;
      const arrow = active ? (sortDir > 0 ? " ▲" : " ▼") : "";
      const th = el("th", canSort ? "" : "nosort", col.label + arrow);
      th.scope = "col";
      if (canSort) {
        th.tabIndex = 0;
        th.setAttribute("aria-sort", active ? (sortDir > 0 ? "ascending" : "descending") : "none");
        const sortHere = () => {
          if (sortKey === col.key) sortDir = -sortDir; else { sortKey = col.key; sortDir = 1; }
          draw();
        };
        th.addEventListener("click", sortHere);
        th.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); sortHere(); } });
      }
      tr.append(th);
    }
    thead.append(tr);

    if (sortable.length) sortSelect.value = sortKey || "";
    tbody.replaceChildren();
    const list = sortKey ? data.slice().sort(compare) : data;
    for (const row of list) {
      const key = keyOf(row);
      const rowEl = el("tr", "item");
      for (const col of columns) {
        const td = el("td");
        td.dataset.label = col.label || "";
        const content = col.render ? col.render(row) : cell(col, row);
        if (content instanceof Node) td.append(content);
        else if (content !== undefined && content !== null) td.textContent = String(content);
        rowEl.append(td);
      }
      tbody.append(rowEl);
      if (opts.expand) {
        rowEl.tabIndex = 0;
        rowEl.setAttribute("aria-expanded", open.has(key) ? "true" : "false");
        const toggle = () => {
          if (open.has(key)) open.delete(key); else open.add(key);
          draw();
        };
        rowEl.addEventListener("click", (e) => { if (!e.target.closest("button, a, input")) toggle(); });
        rowEl.addEventListener("keydown", (e) => {
          if ((e.key === "Enter" || e.key === " ") && e.target === rowEl) { e.preventDefault(); toggle(); }
        });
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
  // Sorting three rows or fewer adds nothing but a control.
  return { node: wrap, setRows(next) { data = next || []; sortbar.hidden = data.length <= 3; draw(); } };
}

// Shows a hand-off the server built as an action button (the server's label, e.g. "Update SearXNG").
// The view never runs it: where the host allows, clicking posts the command into the chat as a message and
// Claude decides whether to run it, with commands that "ask first" still asking. The command itself stays
// behind "Show command". Without host support (or for templates that need the user's input, e.g. a reason),
// the command is shown with a Copy button instead, to paste into the chat.
function handoffBlock(h) {
  const box = el("div", "handoff");
  if (h.self) {
    box.append(el("span", "name", h.label), el("div", "note", "Update from the Arcane UI"));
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
  const chipEl = chip(h.approval, h.approval === "routine" ? "info" : "warn");
  if (h.reason) chipEl.title = h.reason;
  const head = el("div", "row");
  const note = el("div", "note");
  const canSend = bridge.canMessage() && !h.needs_input && h.approval !== "blocked";
  if (canSend) {
    const send = el("button", "primary", h.label);
    send.type = "button";
    send.addEventListener("click", async () => {
      send.disabled = true;
      try {
        await bridge.sendToChat("Please run this from the Arcane board: " + text
          + (h.approval === "routine" ? "" : " Check with me before you run it."));
        send.textContent = "Sent";
        note.textContent = h.approval === "routine"
          ? "Sent to the chat. Claude runs it there."
          : "Sent to the chat. Claude will ask you first.";
      } catch (err) {
        send.textContent = "Not sent";
        note.textContent = err.message + ". Use Show command and paste it into the chat instead.";
      }
      send.disabled = false;
      setTimeout(() => { send.textContent = h.label; }, 2500);
    });
    head.append(send, chipEl);
  } else {
    head.append(el("span", "name", h.label), chipEl);
  }
  box.append(head);
  if (h.reason) box.append(el("div", "sub", h.reason));
  if (h.warning) box.append(el("div", "error", h.warning));
  const cmd = el("div");
  cmd.append(code, copy);
  if (canSend) {
    box.append(expandable("Show command", cmd, false), note);
  } else {
    box.append(cmd, note);
    note.textContent = h.needs_input
      ? "Fill in the placeholders, then paste into chat; Claude will ask before running it."
      : "Paste into chat; Claude will ask before running it.";
  }
  return box;
}
