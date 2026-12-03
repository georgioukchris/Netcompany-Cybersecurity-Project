// The Prompt Guard's decisions (guard-core.js), without a page: which site, which button, and whether a
// server verdict lets the prompt leave. Fail closed everywhere (node --test).
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const ctx = { Object, String, Array, RegExp };
ctx.globalThis = ctx;
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(__dirname, "..", "src", "guard-core.js"), "utf8"), ctx);
const core = ctx.NexGuardGuard;

test("every guarded AI site maps to its provider key; anything else is unknown", () => {
  const cases = { "chatgpt.com": "chatgpt", "chat.openai.com": "chatgpt", "claude.ai": "claude", "eu.claude.ai": "claude",
    "gemini.google.com": "gemini", "copilot.microsoft.com": "copilot", "www.perplexity.ai": "perplexity",
    "perplexity.ai": "perplexity", "chat.deepseek.com": "deepseek", "chat.mistral.ai": "mistral",
    "CHATGPT.COM": "chatgpt", "claude.ai.evil.example": "unknown-ai", "notclaude.ai": "unknown-ai", "": "unknown-ai" };
  for (const [host, key] of Object.entries(cases)) assert.strictEqual(core.providerFor(host), key, host);
  const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "src", "manifest.json"), "utf8"));
  for (const url of manifest.content_scripts[0].matches) {
    assert.notStrictEqual(core.providerFor(new URL(url.replace("/*", "/")).hostname), "unknown-ai", url);
  }
});

test("send buttons are recognised in English and Greek; others are not", () => {
  for (const label of ["Send prompt", "send-button", "composer_send", "submit", "Αποστολή μηνύματος"]) assert.ok(core.isSendLabel(label), label);
  for (const label of ["Attach file", "Stop generating", "resend-later-menu", "", null]) assert.ok(!core.isSendLabel(label), String(label));
});

test("the server verdict decides; anything incomplete or unknown stops the send", () => {
  const cases = [
    [{ action: "ALLOW", forward_allowed: true }, "send"],
    [{ action: "ALLOW" }, "stop"],                                                   // no explicit permission
    [{ action: "REDACT", forward_allowed: true, entities: [{ type: "IBAN" }] }, "send"],
    [{ action: "REDACT", forward_allowed: true }, "stop"],                           // no positions to pseudonymise
    [{ action: "WARN", reason: "health" }, "confirm"],
    [{ action: "BLOCK", reason: "card number" }, "rewrite"],
    [{ forward_allowed: true }, "rewrite"],                                         // no action -> BLOCK
    [{ action: "MAYBE", forward_allowed: true }, "stop"],
    [{ error: "timeout" }, "stop"],
    [null, "stop"],
  ];
  for (const [result, next] of cases) assert.strictEqual(core.gate(result).next, next, JSON.stringify(result));
});

test("a confirmed WARN goes out only if the second answer allows it with positions", () => {
  assert.strictEqual(core.confirmedGate({ forward_allowed: true, entities: [] }).next, "send");
  assert.strictEqual(core.confirmedGate({ forward_allowed: false, entities: [] }).next, "stop");
  assert.strictEqual(core.confirmedGate({ forward_allowed: true }).next, "stop");
  assert.strictEqual(core.confirmedGate(undefined).next, "stop");
});

test("whitespace differences do not count as a changed prompt; real edits do", () => {
  assert.strictEqual(core.normalize("  Γεια\n\nσου  "), core.normalize("Γεια σου"));
  assert.notStrictEqual(core.normalize("IBAN GR16"), core.normalize("IBAN [IBAN_001]"));
});
