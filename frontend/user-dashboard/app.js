/* User dashboard entry point: Secure AI Chat and extension download.
 * Every call goes to this origin with the session cookie (NG.api); every text comes from the
 * i18n catalog (t). Messages and AI replies are always inserted as text, never as HTML. */
import { $, NG, t, num, initI18n } from "/assets/app.js";
import { mountAccountPanel } from "/assets/account-panel.js";

const MAX_CHARS = 12000;
const ACTION_LABEL = { BLOCK: "🛑 BLOCK", WARN: "⚠️ WARN", REDACT: "✂️ REDACT", ALLOW: "✅ ALLOW", PSEUDONYMIZE: "✂️ PSEUDONYMIZE" };
const STAT_ID = { messages: "statMessages", hidden: "statHidden", blocked: "statBlocked" };

let conversation = [];   // chat turns sent to the API (not window.history)
let busy = false;
let pendingWarning = false;
let warnIncidentId = null;
const stats = { messages: 0, hidden: 0, blocked: 0 };

function bump(key, n = 1) { stats[key] += n; $(STAT_ID[key]).textContent = stats[key]; }
function setStatus(text, kind = "") { const el = $("securityStatus"); el.textContent = text; el.className = `security-status ${kind}`; }
const showError = message => setStatus(`⚠ ${message}`, "error");
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };
const updateCount = () => { $("charCount").textContent = t("app.chat.count", { n: num($("messageInput").value.length), max: num(MAX_CHARS) }); };

// ------------------------------------------------------------------ chat
function newChat() {
  conversation = []; pendingWarning = false;
  for (const k of Object.keys(stats)) { stats[k] = 0; bump(k, 0); }
  const empty = el("div", "chat-empty");
  empty.append(el("div", "empty-orb"), el("h4", "", t("app.chat.new_title")), el("p", "", t("app.chat.new_text")));
  $("chatMessages").replaceChildren(empty);
  $("decisionPanel").hidden = true; $("decisionEmpty").hidden = false;
  setStatus(t("app.status.new_chat"));
}

function addMessage(role, content) {
  $("chatMessages").querySelector(".chat-empty")?.remove();
  const wrap = el("div", `message ${role}`);
  wrap.append(el("div", "message-label", t(role === "user" ? "app.chat.you" : "app.chat.assistant")), el("div", "message-body", content));
  $("chatMessages").append(wrap);
  $("chatMessages").scrollTop = $("chatMessages").scrollHeight;
}

function markLastUser(cls, text) {
  const last = [...$("chatMessages").querySelectorAll(".message.user")].at(-1); if (!last) return;
  last.classList.add(cls);
  const label = last.querySelector(".message-label"); if (label) label.textContent = `${t("app.chat.you")} · ${text}`;
}

function showDecision(data) {
  const panel = $("decisionPanel"); panel.hidden = false; panel.replaceChildren(); $("decisionEmpty").hidden = true;
  const action = String(data.action || "UNKNOWN").toUpperCase(), risk = String(data.risk || "").toUpperCase();
  const head = el("div", "verdict");
  head.append(el("span", `tag ${action}`, ACTION_LABEL[action] || action));
  if (risk) head.append(el("span", `tag ${risk}`, t("app.decision.risk", { risk })));
  const chips = el("div", "finding-chips");
  const findings = data.findings || [];
  if (findings.length) findings.forEach(f => chips.append(el("span", "", `${f.type} × ${f.count}`)));
  else chips.append(el("span", "", t("app.decision.no_findings")));
  panel.append(head, el("p", "", data.reason || ""), chips);
}

async function sendMessage(confirmWarning = false) {
  if (busy) return;
  const typed = $("messageInput").value.trim();
  if (!confirmWarning && !typed) { $("messageInput").focus(); return; }
  if (!confirmWarning) {
    conversation.push({ role: "user", content: typed });
    addMessage("user", typed); bump("messages");
    $("messageInput").value = ""; updateCount();
  }
  busy = true; $("sendBtn").disabled = true; $("sendBtn").textContent = t("app.chat.checking");
  setStatus(t("app.status.checking"));
  try {
    // NG.api: session cookie, JSON, a 401 goes to the login page, errors become Error(detail).
    const data = await NG.api("/api/chat", { json: {
      provider: $("provider").value, model: $("model").value,
      messages: conversation.slice(-20),
      confirm_warning: confirmWarning,
      warn_incident_id: confirmWarning ? warnIncidentId : null,
    } });
    showDecision(data);
    if (data.status === "blocked") {
      setStatus(t("app.status.blocked", { reason: data.reason || t("app.status.blocked_default") }), "error"); bump("blocked");
      markLastUser("blocked", t("app.chat.not_sent"));
      conversation.pop();
      offerSafeRewrite(data.safe_rewrite);
      return;
    }
    if (data.status === "confirmation_required") {
      pendingWarning = true; warnIncidentId = data.incident_id ?? null;
      setStatus(t("app.status.warn", { reason: data.reason || t("app.status.warn_default") }), "warn");
      const btn = el("button", "btn btn-primary", t("app.decision.send_anyway"));
      btn.addEventListener("click", () => { if (pendingWarning) { pendingWarning = false; sendMessage(true); } });
      $("decisionPanel").append(btn);
      return;
    }
    pendingWarning = false;
    if (data.reply) {
      conversation.push({ role: "assistant", content: data.reply });
      addMessage("assistant", data.reply);
    }
    // pseudonymized_count = unique values hidden across the whole conversation context.
    const hidden = data.pseudonymized_count || 0;
    if (hidden > stats.hidden) bump("hidden", hidden - stats.hidden);
    setStatus(hidden ? t("app.status.pseudonymized", { action: data.action, n: hidden }) : t("app.status.ok"), "success");
  } catch (error) {
    showError(t("app.status.error", { error: error.message }));
    if (!confirmWarning && conversation.at(-1)?.role === "user") conversation.pop();
  } finally {
    busy = false; $("sendBtn").disabled = false; $("sendBtn").textContent = t("app.chat.send");
  }
}

// Smart BLOCK: the same message without the forbidden values is put back in the input box
// (never sent automatically); sending it runs the full server check again.
function offerSafeRewrite(rw) {
  if (!rw || typeof rw.text !== "string" || !rw.text.trim()) return;
  const removed = (rw.removed || []).map(r => `${r.label || r.type}${r.count > 1 ? " ×" + r.count : ""}`).join(", ");
  const box = el("div", "safe-rewrite");
  const btn = el("button", "btn btn-primary", t("app.rewrite.use"));
  btn.type = "button";
  btn.addEventListener("click", () => {
    $("messageInput").value = rw.text;
    $("messageInput").dispatchEvent(new Event("input"));
    $("messageInput").focus();
    setStatus(t("app.status.rewrite_ready"), "warn");
    box.remove();
  });
  box.append(el("b", "", t("app.rewrite.title")),
             el("p", "", t("app.rewrite.removed", { list: removed }) + (rw.action_after === "REDACT" ? t("app.rewrite.rest_pseudonymized") : "")),
             el("pre", "", rw.text), btn);
  $("decisionPanel").append(box);
}

// ------------------------------------------------------------------ extension download
async function loadExtensionInfo() {
  $("extApiUrl").textContent = location.origin;
  try {
    const info = await NG.api("/api/extension/info", { cache: "no-store" });
    const byBrowser = Object.fromEntries((info.builds || []).map(b => [b.browser, b]));
    document.querySelectorAll(".dl[data-browser]").forEach(a => {
      const b = byBrowser[a.dataset.browser];
      const meta = a.querySelector("[data-meta]");
      if (!b) { a.classList.add("off"); a.removeAttribute("href"); a.setAttribute("aria-disabled", "true"); meta.textContent = t("app.ext.unavailable"); return; }
      a.href = b.url; a.setAttribute("download", "");
      meta.textContent = t("app.ext.meta", { version: b.version, size: b.size_kb });
    });
  } catch {
    document.querySelectorAll(".dl[data-browser] [data-meta]").forEach(m => { m.textContent = t("app.ext.backend_down"); });
  }
}

function initPage() {
  $("messageInput").addEventListener("input", updateCount);
  $("messageInput").addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); sendMessage(false); } });
  $("sendBtn").addEventListener("click", () => sendMessage(false));
  $("newChatBtn").addEventListener("click", newChat);
  document.querySelectorAll(".seg [data-tab]").forEach(btn => btn.addEventListener("click", () => {
    document.querySelectorAll(".seg [data-tab]").forEach(b => { const on = b === btn; b.classList.toggle("on", on); b.setAttribute("aria-selected", String(on)); });
    document.querySelectorAll(".steps[data-steps]").forEach(ol => { ol.hidden = ol.dataset.steps !== btn.dataset.tab; });
  }));
  document.querySelectorAll(".copy[data-copy]").forEach(btn => btn.addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($(btn.dataset.copy).textContent); btn.textContent = "✓"; setTimeout(() => { btn.textContent = "⧉"; }, 1200); }
    catch { NG.toast(t("common.copy_blocked"), "warn"); }
  }));
  // Highlight the tab of the section in view.
  const tabs = [...document.querySelectorAll('.tab[href^="#"]')];
  addEventListener("scroll", () => {
    const ext = $("extension").getBoundingClientRect().top < innerHeight * 0.5;
    tabs.forEach(tab => tab.classList.toggle("active", (tab.getAttribute("href") === "#extension") === ext));
  }, { passive: true });
  // Pre-select the visitor's browser.
  if (!/Firefox\//.test(navigator.userAgent)) document.querySelector('.seg [data-tab="chrome"]').click();
}

// ------------------------------------------------------------------ server-driven panels
/** Provider and model choices come from /api/providers (the gateway's own list), so adding a
 *  model or provider on the server needs no change here. The static option stays as fallback. */
async function loadProviders() {
  let providers;
  try { providers = (await NG.api("/api/providers")).providers; } catch { return; }
  const keys = Object.keys(providers || {});
  if (!keys.length) return;
  const fill = (select, items) => select.replaceChildren(...items.map(([value, label]) => {
    const o = document.createElement("option"); o.value = value; o.textContent = label; return o;
  }));
  const fillModels = () => fill($("model"), (providers[$("provider").value]?.models || []).map(m => [m, m]));
  fill($("provider"), keys.map(k => [k, providers[k].name || k]));
  $("provider").onchange = fillModels;
  fillModels();
}

/** The DLP matrix in force (GET /api/policy): one line per category with its action and data
 *  types. If it cannot be loaded the static summary in the page stays. */
async function loadPolicy() {
  let rows;
  try { rows = (await NG.api("/api/policy")).rows; } catch { return; }
  if (!Array.isArray(rows) || !rows.length) return;
  $("policyLegend").replaceChildren(...rows.map(r => {
    const li = el("li");
    const actions = r.action === "WARN_REDACT" ? ["WARN", "REDACT"] : [r.action];
    for (const a of actions) li.append(el("span", `tag ${a}`, ACTION_LABEL[a] || a), " ");
    li.append(el("b", "", r.category));
    const types = el("p", "", (r.type_labels || []).join(" · "));
    types.title = `${r.why || ""}\n${types.textContent}`.trim();
    li.append(types);
    return li;
  }));
}

/** Safe Redirect: /app/#handoff=<one-time token> from the extension. The token leaves the address
 *  bar at once; the prompt is put in the input box and is NOT sent until the user presses Send. */
async function redeemHandoff() {
  const m = /^#handoff=([A-Za-z0-9_-]{20,64})$/.exec(location.hash);
  if (!m) return;
  window.history.replaceState(null, "", location.pathname + location.search);
  try {
    const data = await NG.api("/api/handoff/redeem", { json: { token: m[1] } });
    $("messageInput").value = data.prompt;
    updateCount();
    $("messageInput").focus();
    setStatus(t("app.handoff.ready", { provider: data.provider_name }), "warn");
  } catch (err) {
    setStatus(t("app.handoff.failed", { error: err.message }), "error");
  }
}

await initI18n();
initPage();
loadExtensionInfo();
const user = await NG.initSession();
if (user && new URLSearchParams(location.search).get("denied") === "admin") setStatus(t("app.status.admin_only"), "warn");
if (user) { loadProviders(); loadPolicy(); mountAccountPanel($("myAccount")); await redeemHandoff(); }
