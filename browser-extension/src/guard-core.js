/* NexGuard Prompt Guard — the decisions, without the page (loaded before prompt-guard.js; tested in node:
 * browser-extension/tests/guard-core.test.js). Fail closed: anything unexpected means "do not send". */
(() => {
  const PROVIDERS = [
    [h => h.includes("chatgpt.com") || h === "chat.openai.com", "chatgpt"],
    [h => h === "claude.ai" || h.endsWith(".claude.ai"), "claude"],
    [h => h === "gemini.google.com", "gemini"],
    [h => h === "copilot.microsoft.com", "copilot"],
    [h => h === "perplexity.ai" || h === "www.perplexity.ai", "perplexity"],
    [h => h === "chat.deepseek.com", "deepseek"],
    [h => h === "chat.mistral.ai", "mistral"],
  ];
  /** Provider key of a guarded AI site (the server's catalogue uses the same keys). */
  function providerFor(hostname) {
    const host = String(hostname || "").toLowerCase();
    return (PROVIDERS.find(([match]) => match(host)) || [null, "unknown-ai"])[1];
  }
  /** A button whose label / title / test id / class says "send" (English or Greek). */
  const isSendLabel = label => /(^|[\s_-])send|submit|αποστολ/.test(String(label || "").toLowerCase());
  const normalize = text => String(text || "").replace(/\s+/g, " ").trim();

  /** What the server's verdict allows, before any text is touched.
   *  stop:    do not send (reason = message key);  confirm: ask the user, then ask the server again;
   *  rewrite: BLOCK, offer the safe rewrite;       send:    go on (pseudonymise result.entities). */
  function gate(result) {
    if (!result || result.error) return { next: "stop", reason: "scan_failed" };
    const action = String(result.action || "BLOCK").toUpperCase();
    if (action === "BLOCK") return { next: "rewrite", action };
    if (action === "WARN") return { next: "confirm", action };
    if (action === "REDACT") {
      return result.forward_allowed === true && Array.isArray(result.entities)
        ? { next: "send", action } : { next: "stop", action, reason: "no_entities" };
    }
    if (action === "ALLOW") {
      return result.forward_allowed === true ? { next: "send", action } : { next: "stop", action, reason: "not_allowed" };
    }
    return { next: "stop", action, reason: "unknown_action" };
  }
  /** After the user confirmed a WARN: the second answer must allow forwarding explicitly. */
  const confirmedGate = result => result && !result.error && result.forward_allowed === true && Array.isArray(result.entities)
    ? { next: "send", action: "WARN" } : { next: "stop", action: "WARN", reason: "not_allowed" };

  globalThis.NexGuardGuard = Object.freeze({ providerFor, isSendLabel, normalize, gate, confirmedGate });
})();
