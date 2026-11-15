// Runs the shared view script (src/arcane_mcp/ui/_shared.js) against a tiny DOM stub and reports, as JSON, what the
// hand-off buttons do. Used by tests/test_view_handoff_js.py; needs node.
const vm = require("vm");
const fs = require("fs");

class Node {
  constructor(tag) { Object.assign(this, { tag, children: [], listeners: {}, className: "", textContent: "",
                                           disabled: false, hidden: false, dataset: {}, style: {} }); }
  append(...c) { this.children.push(...c); }
  addEventListener(type, fn) { this.listeners[type] = fn; }
  click() { return this.listeners.click && this.listeners.click(); }
  all() { return this.children.flatMap((c) => [c, ...(c.all ? c.all() : [])]); }
  button(text) { return this.all().find((n) => n.tag === "button" && n.textContent === text); }
  texts() { return this.all().map((n) => n.textContent).filter(Boolean); }
}

function makeEnv() {
  const posted = [];
  const listeners = [];
  const parent = { postMessage: (m) => posted.push(m) };
  const win = { parent, addEventListener: (_, f) => listeners.push(f), innerWidth: 800,
                getSelection: () => ({ removeAllRanges() {}, addRange() {} }) };
  const root = new Node("html");
  root.getBoundingClientRect = () => ({ height: 100 });
  const doc = { createElement: (t) => new Node(t), getElementById: () => null, documentElement: root,
                body: new Node("body"), createRange: () => ({ selectNodeContents() {} }) };
  const ctx = vm.createContext({ window: win, document: doc, navigator: { clipboard: { writeText: async () => {} } },
    ResizeObserver: class { observe() {} }, requestAnimationFrame: (f) => f(), setTimeout: () => 0,
    TOOL: "arcane_disk_board", APP: "test" });
  vm.runInContext(fs.readFileSync(process.argv[2], "utf8"), ctx);
  const deliver = (msg) => listeners.forEach((f) => f({ source: parent, data: { jsonrpc: "2.0", ...msg } }));
  const run = (code) => vm.runInContext(code, ctx);
  return { posted, deliver, run };
}

async function scenario(hostCapabilities, handoff, reply) {
  const env = makeEnv();
  env.run('bridge.start({ tool: "arcane_disk_board", onResult() {} })');
  const init = env.posted.find((m) => m.method === "ui/initialize");
  env.deliver({ id: init.id, result: { hostCapabilities, hostContext: {} } });
  await new Promise((r) => setImmediate(r));
  env.run("globalThis.__h = " + JSON.stringify(handoff));
  const block = env.run("handoffBlock(globalThis.__h)");
  const send = block.all().find((n) => n.tag === "button" && n.className === "primary");
  const out = { hasSend: !!send, sendLabel: send && send.textContent, hasCopy: !!block.button("Copy"), texts: block.texts(),
                commandHidden: block.all().some((n) => n.tag === "details" && !n.open && n.all().some((c) => c.tag === "code")) };
  if (send && reply) {
    const done = send.click();
    await new Promise((r) => setImmediate(r));
    const msg = env.posted.filter((m) => m.method === "ui/message").pop();
    out.message = msg ? msg.params : null;
    env.deliver({ id: msg.id, result: reply === "error" ? { isError: true } : {} });
    await done;
    out.buttonAfter = send.textContent;
    out.note = block.texts().filter((t) => /Sent to the chat|not accept|Show command and paste/.test(t));
  }
  out.messages = env.posted.filter((m) => m.method === "ui/message").length;
  return out;
}

const base = { label: "Update SearXNG", tool: "arcane_run", args: ["containers", "update", "SearXNG"], env_id: "0",
               approval: "routine", reason: null, self: false };
const msgCaps = { message: { text: {} }, serverTools: {} };

(async () => {
  const r = {};
  r.routine = await scenario(msgCaps, base, "ok");
  r.asksFirst = await scenario(msgCaps, { ...base, approval: "asks first", reason: "Deletes a volume." }, "ok");
  r.rejected = await scenario(msgCaps, base, "error");
  r.template = await scenario(msgCaps, { ...base, approval: "asks first", needs_input: true }, null);
  r.blocked = await scenario(msgCaps, { ...base, approval: "blocked", reason: "no" }, null);
  r.noHostSupport = await scenario({ serverTools: {} }, base, null);
  r.selfTarget = await scenario(msgCaps, { ...base, self: true }, null);
  console.log(JSON.stringify(r));
})();
