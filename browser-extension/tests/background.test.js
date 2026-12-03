// Dynamic tests of the background worker with a fake WebExtension API (node --test).
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const DIR = path.join(__dirname, "..", "src");
// The browser's i18n API over the real catalogue (named placeholders $P1$ <- substitutions, $$ -> $).
const MESSAGES = JSON.parse(fs.readFileSync(path.join(DIR, "_locales", "el", "messages.json"), "utf8"));
function getMessage(key, subs = []) {
  const entry = MESSAGES[key];
  if (!entry) return "";
  return entry.message.replace(/\$([A-Za-z0-9_]+)\$/g, (_, name) => {
    const ref = entry.placeholders?.[name.toLowerCase()]?.content || "";
    return subs[Number(ref.slice(1)) - 1] ?? "";
  }).replace(/\$\$/g, "$");
}
const EXT_ID = "ext-id-123";
const ORIGIN = `chrome-extension://${EXT_ID}/`;

function load({ identity = { credential: "ngx1.UUUUUUUUUUUUUUUUUUUUUUUU." + "s".repeat(43), team: "Finance" }, fetchImpl, onTab,
                settings, grantedOrigins = [] } = {}) {
  const store = { identity, settings };
  const session = {};
  let listener = null;
  const requests = [];
  const chrome = {
    runtime: {
      id: EXT_ID, getURL: p => ORIGIN + p, getManifest: () => ({ version: "2.0.0" }),
      onMessage: { addListener: fn => { listener = fn; } },
      onStartup: { addListener() {} }, onInstalled: { addListener() {} }
    },
    storage: {
      local: { get: async keys => Object.fromEntries((Array.isArray(keys) ? keys : [keys]).map(k => [k, store[k]])), set: async o => Object.assign(store, o) },
      session: { get: async k => ({ [k]: session[k] }), set: async o => Object.assign(session, o), setAccessLevel() {} },
      managed: { get: async () => ({}) }
    },
    i18n: { getMessage },
    permissions: { contains: async ({ origins }) => origins.every(o => grantedOrigins.includes(o)) },
    tabs: { onUpdated: { addListener() {} }, onActivated: { addListener() {} }, onRemoved: { addListener() {} }, query: async () => [], get: async () => ({}),
            create: async ({ url }) => { if (onTab) onTab(url); return { id: 9 }; } }
  };
  const fetch = fetchImpl || (async (url, opts) => { requests.push({ url, opts }); return { ok: true, status: 200, json: async () => ({ action: "ALLOW" }) }; });
  const ctx = { chrome, fetch, console, setTimeout, clearTimeout, AbortController, URL, Date, JSON, Promise, Object, Array, String, Number, Set, Map, Math, RegExp, Error,
                crypto: globalThis.crypto, TextEncoder, Uint8Array, atob, btoa };
  ctx.globalThis = ctx;
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(DIR, "ext-i18n.js"), "utf8"), ctx);
  vm.runInContext(fs.readFileSync(path.join(DIR, "pseudonym-core.js"), "utf8"), ctx);
  vm.runInContext(fs.readFileSync(path.join(DIR, "background.js"), "utf8"), ctx);
  const send = (message, sender) => new Promise(resolve => {
    const async = listener(message, sender, resolve);
    if (async !== true) resolve(undefined);
  });
  return { send, store, session, requests };
}
const contentScript = { id: EXT_ID, tab: { id: 5 }, url: "https://chatgpt.com/c/1" };
const extensionPage = { id: EXT_ID, url: ORIGIN + "restore.html" };
const otherExtension = { id: "evil", url: "chrome-extension://evil/x.html" };

test("content script receives pseudonymized text but never real values", async () => {
  const bg = load();
  const res = await bg.send({ type: "AI_SHIELD_PSEUDONYMIZE", prompt: "ΑΦΜ 094014201", entities: [{ type: "AFM", token_type: "AFM", start: 4, end: 13 }] }, contentScript);
  assert.strictEqual(res.text, "ΑΦΜ [AFM_001]");
  assert.ok(!JSON.stringify(res).includes("094014201"));
});

test("content script cannot read the vault or restore values (DOM exposure)", async () => {
  const bg = load();
  await bg.send({ type: "AI_SHIELD_PSEUDONYMIZE", prompt: "ΑΦΜ 094014201", entities: [{ type: "AFM", token_type: "AFM", start: 4, end: 13 }] }, contentScript);
  for (const type of ["AI_SHIELD_RESTORE", "AI_SHIELD_VAULT_SNAPSHOT", "AI_SHIELD_VAULT_CLEAR", "AI_SHIELD_ENROLL"]) {
    const res = await bg.send({ type, text: "[AFM_001]" }, contentScript);
    assert.ok(res && res.error, type);
  }
});

test("extension page can restore values locally", async () => {
  const bg = load();
  await bg.send({ type: "AI_SHIELD_PSEUDONYMIZE", prompt: "ΑΦΜ 094014201", entities: [{ type: "AFM", token_type: "AFM", start: 4, end: 13 }] }, contentScript);
  const res = await bg.send({ type: "AI_SHIELD_RESTORE", text: "Ο [AFM_001] είναι έγκυρος" }, extensionPage);
  assert.strictEqual(res.text, "Ο 094014201 είναι έγκυρος");
});

test("vault snapshot lists pseudonyms only", async () => {
  const bg = load();
  await bg.send({ type: "AI_SHIELD_PSEUDONYMIZE", prompt: "ΑΦΜ 094014201", entities: [{ type: "AFM", token_type: "AFM", start: 4, end: 13 }] }, contentScript);
  const res = await bg.send({ type: "AI_SHIELD_VAULT_SNAPSHOT" }, extensionPage);
  assert.deepStrictEqual([...res.tokens], ["[AFM_001]"]);
});

test("messages from another extension are ignored", async () => {
  const bg = load();
  const res = await bg.send({ type: "AI_SHIELD_SCAN_PROMPT", prompt: "x" }, otherExtension);
  assert.strictEqual(res, undefined);
});

test("NO SCAN - NO SEND: without enrolment the scan fails (content script must block)", async () => {
  const bg = load({ identity: null });
  const res = await bg.send({ type: "AI_SHIELD_SCAN_PROMPT", prompt: "hello", providerKey: "chatgpt" }, contentScript);
  assert.ok(res.error && /εγγεγραμμένο/.test(res.error));
});

test("scan requests carry the per-install credential, never a shared token", async () => {
  const bg = load();
  await bg.send({ type: "AI_SHIELD_SCAN_PROMPT", prompt: "hello", providerKey: "chatgpt" }, contentScript);
  const req = bg.requests.find(r => r.url.endsWith("/api/shadow/scan-prompt"));
  assert.match(req.opts.headers.Authorization, /^Bearer ngx1\./);
  assert.ok(!("X-Discovery-Token" in req.opts.headers));
});

test("a revoked credential (401) is forgotten so the extension cannot keep sending", async () => {
  const bg = load({ fetchImpl: async () => ({ ok: false, status: 401, json: async () => ({ detail: "revoked" }) }) });
  const res = await bg.send({ type: "AI_SHIELD_SCAN_PROMPT", prompt: "hello", providerKey: "chatgpt" }, contentScript);
  assert.ok(res.error);
  assert.strictEqual(bg.store.identity.credential, null);
});

test("file scans include the file name hint for real-type checking", async () => {
  const bg = load();
  await bg.send({ type: "AI_SHIELD_SCAN_FILE", contentBase64: "aGVsbG8=", filename: "a.txt", providerKey: "chatgpt" }, contentScript);
  const req = bg.requests.find(r => r.url.endsWith("/api/shadow/scan-file"));
  assert.strictEqual(JSON.parse(req.opts.body).filename, "a.txt");
});

test("Safe Redirect: the prompt goes only to the backend and the company chat opens with a one-time link", async () => {
  const opened = [];
  const calls = [];
  const bg = load({
    fetchImpl: async (url, opts) => {
      calls.push({ url, body: JSON.parse(opts.body || "{}") });
      return { ok: true, status: 200, json: async () => ({ url: "/app/#handoff=" + "t".repeat(32) }) };
    },
    onTab: u => opened.push(u)
  });
  const res = await bg.send({ type: "AI_SHIELD_HANDOFF", prompt: "Ανάλυσε τα έξοδα", providerKey: "deepseek" }, contentScript);
  assert.strictEqual(res.ok, true);
  assert.strictEqual(calls.length, 1);
  assert.ok(calls[0].url.endsWith("/api/shadow/handoff"));
  assert.strictEqual(calls[0].body.provider_key, "deepseek");
  assert.strictEqual(calls[0].body.prompt, "Ανάλυσε τα έξοδα");
  assert.deepStrictEqual(opened, ["http://localhost:8000/app/#handoff=" + "t".repeat(32)]);
});

test("Safe Redirect: a backend answer that is not a handoff link is refused (no open redirect)", async () => {
  const opened = [];
  for (const url of ["https://evil.example/", "/app/#handoff=x", "//evil.example/app/#handoff=" + "t".repeat(32), "/login/?next=https://evil"]) {
    const bg = load({ fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({ url }) }), onTab: u => opened.push(u) });
    const res = await bg.send({ type: "AI_SHIELD_HANDOFF", prompt: "x", providerKey: "deepseek" }, contentScript);
    assert.ok(res && res.error, url);
  }
  assert.deepStrictEqual(opened, []);
});

test("Safe Redirect for a file: the chat opens and the content script never sees the link", async () => {
  const opened = [];
  const calls = [];
  const bg = load({
    fetchImpl: async (url, opts) => {
      calls.push({ url, body: JSON.parse(opts.body || "{}") });
      return { ok: true, status: 200, json: async () => ({ action: "BLOCK", handoff_url: "/app/#handoff=" + "f".repeat(32) }) };
    },
    onTab: u => opened.push(u)
  });
  const res = await bg.send({ type: "AI_SHIELD_SCAN_FILE", contentBase64: "aGVsbG8=", filename: "a.txt", providerKey: "deepseek", handoff: true }, contentScript);
  assert.strictEqual(calls[0].body.handoff, true);
  assert.strictEqual(res.handoff_opened, true);
  assert.ok(!JSON.stringify(res).includes("handoff="));
  assert.strictEqual(opened.length, 1);
  assert.strictEqual(opened[0], "http://localhost:8000/app/#handoff=" + "f".repeat(32));
});

test("Safe Redirect for a file: no link or a bad link opens nothing", async () => {
  const opened = [];
  for (const handoff_url of [null, "https://evil.example/"]) {
    const bg = load({ fetchImpl: async () => ({ ok: true, status: 200, json: async () => ({ action: "BLOCK", handoff_url }) }), onTab: u => opened.push(u) });
    const res = await bg.send({ type: "AI_SHIELD_SCAN_FILE", contentBase64: "aGVsbG8=", filename: "a.txt", providerKey: "deepseek", handoff: true }, contentScript);
    assert.ok(res.error || res.handoff_opened === false, String(handoff_url));
  }
  assert.strictEqual(opened.length, 0);
});

test("a normal file scan never asks for a handoff", async () => {
  const bg = load();
  await bg.send({ type: "AI_SHIELD_SCAN_FILE", contentBase64: "aGVsbG8=", filename: "a.txt", providerKey: "chatgpt" }, contentScript);
  const req = bg.requests.find(r => r.url.endsWith("/api/shadow/scan-file"));
  assert.strictEqual(JSON.parse(req.opts.body).handoff, false);
});

test("a company HTTPS server is used only after the user granted the browser permission", async () => {
  const settings = { apiBase: "https://nexguard.company.example" };
  const denied = load({ settings });
  const res = await denied.send({ type: "AI_SHIELD_SCAN_PROMPT", prompt: "γεια", providerKey: "chatgpt" }, contentScript);
  assert.ok(res && /άδεια/.test(res.error));
  assert.strictEqual(denied.requests.filter(r => r.url.includes("/api/")).length, 0);   // nothing left the browser
  const allowed = load({ settings, grantedOrigins: ["https://nexguard.company.example/*"] });
  await allowed.send({ type: "AI_SHIELD_SCAN_PROMPT", prompt: "γεια", providerKey: "chatgpt" }, contentScript);
  assert.deepStrictEqual(allowed.requests.filter(r => r.url.includes("/api/")).map(r => r.url),
    ["https://nexguard.company.example/api/shadow/scan-prompt"]);
});

test("localhost needs no extra permission", async () => {
  const bg = load();
  await bg.send({ type: "AI_SHIELD_SCAN_PROMPT", prompt: "γεια", providerKey: "chatgpt" }, contentScript);
  assert.ok(bg.requests.find(r => r.url.includes("/api/")).url.startsWith("http://localhost:8000/"));
});

test("a build downloaded from a company server uses that server by default", async () => {
  const bg = load({
    grantedOrigins: ["https://nexguard.company.example/*"],
    fetchImpl: async (url, opts) => {
      if (url.endsWith("nexguard-server.json")) return { ok: true, status: 200, json: async () => ({ apiBase: "https://nexguard.company.example" }) };
      bg.requests.push({ url, opts });
      return { ok: true, status: 200, json: async () => ({ action: "ALLOW" }) };
    }
  });
  await bg.send({ type: "AI_SHIELD_SCAN_PROMPT", prompt: "γεια", providerKey: "chatgpt" }, contentScript);
  assert.strictEqual(bg.requests[0].url, "https://nexguard.company.example/api/shadow/scan-prompt");
});

// ------------------------------------------------------------------ signed verdicts (backend/identity/signing.py)
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`;
  return JSON.stringify(value);
}
async function signer() {
  const keys = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const raw = Buffer.from(await crypto.subtle.exportKey("raw", keys.publicKey)).toString("base64");
  const sign = async (domain, payload) =>
    Buffer.from(await crypto.subtle.sign({ name: "Ed25519" }, keys.privateKey, new TextEncoder().encode(`${domain}\n${canonical(payload)}`))).toString("base64");
  return { raw, sign };
}
const sha = text => require("node:crypto").createHash("sha256").update(text, "utf8").digest("hex");
const UID = "UUUUUUUUUUUUUUUUUUUUUUUU";

/** A fake server that answers the scan with a verdict built by `make(body)` (signed unless told otherwise). */
function verdictServer(s, make) {
  return async (url, opts) => {
    if (!String(url).includes("/api/")) return { ok: false, status: 404, json: async () => ({}) };
    const body = JSON.parse(opts.body);
    const { payload, response, signWith } = await make(body);
    const signature = signWith === null ? "AAAA" : await s.sign("nexguard-verdict-v1", payload);
    return { ok: true, status: 200, json: async () => ({ ...response, verdict: { payload, signature } }) };
  };
}
const identityWith = key => ({ credential: `ngx1.${UID}.` + "s".repeat(43), team: "Finance", installUid: UID, signingKey: key });
const allow = (body, extra = {}) => ({
  payload: { v: 1, install: UID, nonce: body.nonce, text_sha256: sha(body.prompt), action: "ALLOW", allowed: true,
             policy_version: "v1-x", exp: Math.floor(Date.now() / 1000) + 60, ...extra },
  response: { action: "ALLOW", forward_allowed: true, safe_prompt: body.prompt }
});
const scan = (bg, prompt = "καλημέρα") => bg.send({ type: "AI_SHIELD_SCAN_PROMPT", prompt, providerKey: "chatgpt" }, contentScript);

test("a valid signed verdict lets the prompt through", async () => {
  const s = await signer();
  const bg = load({ identity: identityWith(s.raw), fetchImpl: verdictServer(s, async body => allow(body)) });
  const res = await scan(bg);
  assert.strictEqual(res.forward_allowed, true);
  assert.ok(!res.verdict_invalid);
});

for (const [name, change] of [
  ["a forged signature", body => ({ ...allow(body), signWith: null })],
  ["a verdict for another text", body => allow(body, { text_sha256: sha("άλλο κείμενο") })],
  ["a replayed verdict (other nonce)", body => allow(body, { nonce: "replayed-nonce-0123456789" })],
  ["an expired verdict", body => allow(body, { exp: Math.floor(Date.now() / 1000) - 1 })],
  ["a verdict for another install", body => allow(body, { install: "OTHERINSTALLOTHERINSTALL" })],
  ["a BLOCK verdict sent with ALLOW in the response", body => ({ ...allow(body, { action: "BLOCK", allowed: false }) })]
]) {
  test(`fail closed on ${name}`, async () => {
    const s = await signer();
    const bg = load({ identity: identityWith(s.raw), fetchImpl: verdictServer(s, async body => change(body)) });
    const res = await scan(bg);
    assert.strictEqual(res.forward_allowed, false);
    assert.strictEqual(res.action, "BLOCK");
    assert.strictEqual(res.verdict_invalid, true);
  });
}

test("a server that does not sign works as before (no pinned key)", async () => {
  const bg = load({ identity: { ...identityWith(null) }, fetchImpl: async url => String(url).includes("/api/")
    ? { ok: true, status: 200, json: async () => ({ action: "ALLOW", forward_allowed: true }) } : { ok: false, status: 404, json: async () => ({}) } });
  const res = await scan(bg);
  assert.strictEqual(res.forward_allowed, true);
});

test("an older or unsigned policy is refused (anti-rollback); a newer signed one is kept", async () => {
  const s = await signer();
  const signedPolicy = async seq => {
    const payload = { prompt_guard_required: true, fail_closed: true, policy_seq: seq, policy_version: `v${seq}-x`, install: UID, team_label: "Finance" };
    return { ...payload, signature: await s.sign("nexguard-policy-v1", payload), credential_rotate: false };
  };
  let next = null;
  const bg = load({ identity: identityWith(s.raw), fetchImpl: async url => {
    if (String(url).endsWith("/health")) return { ok: true, status: 200, json: async () => ({ status: "ok" }) };
    if (String(url).includes("/api/extension/policy")) return { ok: true, status: 200, json: async () => next };
    return { ok: false, status: 404, json: async () => ({}) };
  } });
  next = await signedPolicy(5);
  assert.strictEqual((await bg.send({ type: "AI_SHIELD_STATUS" }, extensionPage)).integrity, "signed");
  assert.strictEqual(bg.store.policySeq, 5);
  next = await signedPolicy(3);                                     // rolled back by an attacker
  const status = await bg.send({ type: "AI_SHIELD_STATUS" }, extensionPage);
  assert.strictEqual(status.integrity, "invalid");
  assert.strictEqual(bg.store.serverPolicy.policy_seq, 5);           // the newer policy stays
  next = { ...(await signedPolicy(6)), fail_closed: false };        // tampered after signing
  await bg.send({ type: "AI_SHIELD_STATUS" }, extensionPage);
  assert.strictEqual(bg.store.serverPolicy.policy_seq, 5);
});
