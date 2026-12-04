/* NexGuard — extension settings page.
 * Prompt Guard is mandatory (server policy) and has no switch here. The only user settings
 * are the backend URL and the one-time enrolment code. All API calls go through the
 * background worker, which holds this install's credential. */
const api = globalThis.browser || globalThis.chrome;
const $ = id => document.getElementById(id);
const { msg, translatePage } = globalThis.NexGuardI18n;   // ext-i18n.js
translatePage();
const ACTION_LABEL = { BLOCK: "🛑 BLOCK", WARN: "⚠️ WARN", REDACT: "✂️ REDACT", ALLOW: "✅ ALLOW" };
let saved = {};

// DOM only: server values are always text (no innerHTML anywhere in the extension).
function el(tag, cls, text, attrs = {}) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  return e;
}
const tags = action => action === "WARN_REDACT"
  ? [el("span", "tag WARN", ACTION_LABEL.WARN), el("span", "tag REDACT", ACTION_LABEL.REDACT)]
  : [el("span", `tag ${action}`, ACTION_LABEL[action] || action)];

function toast(text, kind = "ok") {
  const t = $("toast"); t.textContent = text; t.className = `toast ${kind}`; t.hidden = false;
  clearTimeout(toast.timer); toast.timer = setTimeout(() => { t.hidden = true; }, 5000);
}
async function bg(message) {
  const res = await api.runtime.sendMessage(message);
  if (!res || res.error) throw new Error(res?.error || msg("settings_extension_no_answer"));
  return res;
}

// ------------------------------ settings (backend URL only) ------------------------------
function current() { return { apiBase: $("apiBase").value.trim().replace(/\/+$/, "") }; }
function dirty() { return current().apiBase !== (saved.apiBase || "http://localhost:8000"); }
function updateSavebar() { $("savebar").hidden = !dirty(); }

async function load() {
  try { $("version").textContent = `v${api.runtime.getManifest().version}`; } catch { /* ignore */ }
  const data = await api.storage.local.get(["settings"]);
  // Default: the company server this build was downloaded from (nexguard-server.json), else local.
  let packaged = null;
  try { const r = await fetch(api.runtime.getURL("nexguard-server.json")); if (r.ok) packaged = (await r.json()).apiBase || null; } catch { /* local build */ }
  saved = { apiBase: packaged || "http://localhost:8000", ...(data.settings || {}) };
  $("apiBase").value = saved.apiBase;
  updateSavebar();
  refreshVault();
  await refreshStatus();
}
$("settingsForm").addEventListener("input", updateSavebar);
$("revertBtn").onclick = () => { $("apiBase").value = saved.apiBase; updateSavebar(); };
$("settingsForm").addEventListener("submit", async e => {
  e.preventDefault();
  const s = current();
  if (!/^https?:\/\/[^\s/]+/.test(s.apiBase)) return toast(msg("settings_api_base_invalid"), "bad");
  if (!s.apiBase.startsWith("https://") && !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(s.apiBase)) {
    return toast(msg("settings_https_required"), "bad");
  }
  // A company server (https) needs the browser's permission for that address. It must be asked
  // first, while the click still counts as the user's own action (browsers require that).
  if (s.apiBase.startsWith("https://")) {
    const origins = [`${new URL(s.apiBase).origin}/*`];
    let granted = false;
    try { granted = await api.permissions.request({ origins }); } catch { granted = false; }
    if (!granted) return toast(msg("settings_permission_needed"), "bad");
  }
  await api.storage.local.set({ settings: { apiBase: s.apiBase } });
  try { await api.runtime.sendMessage({ type: "AI_SHIELD_SETTINGS_UPDATED" }); } catch { /* worker wakes later */ }
  saved = { apiBase: s.apiBase }; updateSavebar();
  toast(msg("settings_saved"));
  await refreshStatus();
});

// ------------------------------ enrolment ------------------------------
$("enrollBtn").onclick = async () => {
  const code = $("enrollCode").value.trim();
  if (!/^[A-Za-z0-9]{4}(-?[A-Za-z0-9]{4}){3}$/.test(code)) return toast(msg("settings_enrol_code_format"), "bad");
  $("enrollBtn").disabled = true;
  try {
    const r = await bg({ type: "AI_SHIELD_ENROLL", code });
    $("enrollCode").value = "";
    toast(msg("settings_enrolled_ok", r.team));
    await refreshStatus();
  } catch (e) { toast(msg("settings_enrol_failed", e.message), "bad"); }
  finally { $("enrollBtn").disabled = false; }
};

// ------------------------------ status ------------------------------
function tile(id, state, value, sub) {
  const t = $(id); t.classList.remove("ok", "bad", "warn"); if (state) t.classList.add(state);
  t.querySelector("b").textContent = value; t.querySelector("em").textContent = sub || "";
}
async function refreshStatus() {
  let st;
  try { st = await bg({ type: "AI_SHIELD_STATUS" }); } catch (e) { st = { backend: false, enrolled: false, error: e.message }; }
  tile("stBackend", st.backend ? "ok" : "bad", st.backend ? "Online" : "Offline", st.backend ? (st.apiBase || "").replace(/^https?:\/\//, "") : (st.error || ""));
  if (st.enrolled) tile("stToken", "ok", msg("settings_enrolled"), msg("settings_team_line", st.team || "—", st.expiresAt ? msg("settings_expiry_note", new Date(st.expiresAt).toLocaleDateString("el-GR")) : ""));
  else tile("stToken", "bad", msg("settings_not_enrolled"), st.invalidReason || msg("settings_enrol_hint"));
  const signed = { signed: msg("settings_signed_decisions"), invalid: msg("settings_signature_invalid"), unsigned: msg("settings_server_unsigned") };
  tile("stGuard", st.enrolled ? (st.integrity === "invalid" ? "bad" : "ok") : "warn", msg("settings_mandatory"),
       st.enrolled ? msg("settings_checked_every_send", signed[st.integrity] || "") : msg("settings_nothing_without_enrol"));
  $("identityNote").textContent = st.enrolled
    ? msg("settings_install_line", st.installUid || "", st.team || "—")
    : msg("settings_identity_note");
  const o = $("overall"); o.className = "overall";
  let summary;
  if (!st.backend) { o.classList.add("bad"); summary = msg("settings_status_backend_down"); }
  else if (!st.enrolled) { o.classList.add("bad"); summary = msg("settings_status_needs_enrol"); }
  else { o.classList.add("ok"); summary = msg("settings_status_protected", st.team || "—"); }
  o.querySelector("span").textContent = summary;
  if (st.backend && st.enrolled) {
    try { renderPolicy((await bg({ type: "AI_SHIELD_POLICY_ROWS" })).rows || []); } catch { /* shown as empty */ }
  }
}
$("testBtn").onclick = async () => {
  const out = $("testOut"); out.hidden = false; out.textContent = msg("settings_checking");
  await refreshStatus();
  out.textContent = $("overall").querySelector("span").textContent;
};

// ------------------------------ policy ------------------------------
function renderPolicy(rows) {
  $("policyRows").replaceChildren(...(rows.length ? rows.map(r => {
    const row = el("div", "prow"), head = el("div", "prow-head"), chips = el("span"), types = el("div", "prow-types");
    chips.append(...tags(r.action));
    head.append(el("b", "", r.category), chips);
    types.append(...(r.type_labels || r.types).map(t => el("span", "", t)));
    row.append(head, types, el("p", "", r.why));
    return row;
  }) : [el("p", "muted", msg("settings_no_policy"))]));
}

// ------------------------------ preview ------------------------------
$("previewText").addEventListener("input", () => {
  $("previewCount").textContent = `${$("previewText").value.length.toLocaleString("el-GR")} / 5.000`;
});
$("samples").addEventListener("click", e => {
  const b = e.target.closest("button[data-s]"); if (!b) return;
  $("previewText").value = b.dataset.s; $("previewText").dispatchEvent(new Event("input")); $("previewBtn").click();
});
$("previewBtn").onclick = async () => {
  const text = $("previewText").value.trim();
  if (!text) return toast(msg("settings_test_needs_text"), "bad");
  $("previewBtn").disabled = true;
  try {
    const d = await bg({ type: "AI_SHIELD_POLICY_PREVIEW", prompt: text });
    $("previewOut").hidden = false;
    const v = $("pvVerdict"); v.className = `verdict ${d.action}`; v.textContent = ACTION_LABEL[d.action] || d.action;
    $("pvReason").textContent = d.reason;
    $("pvRules").replaceChildren(...(d.rules || []).map(x => el("span", `tag ${x.action === "WARN_REDACT" ? "WARN" : x.action}`,
      `${x.label} · ${x.action === "WARN_REDACT" ? "WARN + REDACT" : x.action}`, { title: x.type })));
    const pre = $("pvSent"); pre.classList.toggle("blocked", d.action === "BLOCK");
    if (d.action === "BLOCK") {
      $("pvSentLabel").textContent = msg("settings_ai_would_receive");
      const rw = d.safe_rewrite;
      pre.textContent = msg("settings_test_blocked")
        + (rw && rw.text ? msg("settings_test_safe_version", (rw.removed || []).map(r => r.label).join(", "), rw.text) : "");
    } else {
      // Same engine as the real send, on a throwaway vault (nothing is stored).
      const p = globalThis.AIShieldPseudo.pseudonymize(globalThis.AIShieldPseudo.newVault(), text, d.entities || []);
      $("pvSentLabel").textContent = d.action === "WARN" ? msg("settings_ai_would_receive_after_confirm") : msg("settings_ai_would_receive");
      // Pseudonyms highlighted: text pieces and <mark> elements, never markup from the text.
      pre.replaceChildren(...p.text.split(/(\[[A-Z_]+_\d{3}\])/).map((piece, i) => i % 2 ? el("mark", "", piece) : document.createTextNode(piece)));
    }
  } catch (err) { toast(msg("settings_test_failed", err.message), "bad"); }
  finally { $("previewBtn").disabled = false; }
};

// ------------------------------ vault ------------------------------
async function refreshVault() {
  try {
    const tokens = (await bg({ type: "AI_SHIELD_VAULT_SNAPSHOT" })).tokens || [];
    tile("stVault", tokens.length ? "ok" : "", String(tokens.length), tokens.length ? msg("settings_vault_count") : msg("settings_vault_empty_lower"));
    // Only the pseudonyms are listed here, never the real values.
    $("vaultTokens").replaceChildren(...(tokens.length
      ? [...tokens.slice(0, 40).map(t => el("code", "", t)), ...(tokens.length > 40 ? [el("span", "muted", `+${tokens.length - 40}`)] : [])]
      : [el("span", "muted", msg("list_empty"))]));
  } catch { tile("stVault", "warn", "—", msg("settings_unavailable")); }
}
$("clearVaultBtn").onclick = async () => {
  if (!confirm(msg("settings_vault_clear_confirm"))) return;
  try { await bg({ type: "AI_SHIELD_VAULT_CLEAR" }); toast(msg("settings_vault_cleared")); }
  catch (e) { toast(msg("failed_with_reason", e.message), "bad"); }
  refreshVault();
};

window.addEventListener("beforeunload", e => { if (dirty()) { e.preventDefault(); e.returnValue = ""; } });
load();
