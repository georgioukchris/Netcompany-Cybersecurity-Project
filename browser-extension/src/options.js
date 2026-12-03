/* NexGuard — extension settings page.
 * Prompt Guard is mandatory (server policy) and has no switch here. The only user settings
 * are the backend URL and the one-time enrolment code. All API calls go through the
 * background worker, which holds this install's credential. */
const api = globalThis.browser || globalThis.chrome;
const $ = id => document.getElementById(id);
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
  if (!res || res.error) throw new Error(res?.error || "Το extension δεν απάντησε.");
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
  if (!/^https?:\/\/[^\s/]+/.test(s.apiBase)) return toast("Το API Base URL δεν είναι έγκυρο (π.χ. http://localhost:8000).", "bad");
  if (!s.apiBase.startsWith("https://") && !/^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(s.apiBase)) {
    return toast("Για απομακρυσμένο server απαιτείται HTTPS.", "bad");
  }
  // A company server (https) needs the browser's permission for that address. It must be asked
  // first, while the click still counts as the user's own action (browsers require that).
  if (s.apiBase.startsWith("https://")) {
    const origins = [`${new URL(s.apiBase).origin}/*`];
    let granted = false;
    try { granted = await api.permissions.request({ origins }); } catch { granted = false; }
    if (!granted) return toast("Χωρίς άδεια πρόσβασης στον server το extension δεν μπορεί να ελέγχει. Πάτησε ξανά Αποθήκευση και επίτρεψέ την.", "bad");
  }
  await api.storage.local.set({ settings: { apiBase: s.apiBase } });
  try { await api.runtime.sendMessage({ type: "AI_SHIELD_SETTINGS_UPDATED" }); } catch { /* worker wakes later */ }
  saved = { apiBase: s.apiBase }; updateSavebar();
  toast("Αποθηκεύτηκε. Αν άλλαξε server, χρειάζεται νέα εγγραφή.");
  await refreshStatus();
});

// ------------------------------ enrolment ------------------------------
$("enrollBtn").onclick = async () => {
  const code = $("enrollCode").value.trim();
  if (!/^[A-Za-z0-9]{4}(-?[A-Za-z0-9]{4}){3}$/.test(code)) return toast("Ο κωδικός εγγραφής έχει μορφή XXXX-XXXX-XXXX-XXXX.", "bad");
  $("enrollBtn").disabled = true;
  try {
    const r = await bg({ type: "AI_SHIELD_ENROLL", code });
    $("enrollCode").value = "";
    toast(`Εγγραφή ολοκληρώθηκε · ομάδα ${r.team}. Ανανέωσε (F5) τις ανοιχτές σελίδες AI.`);
    await refreshStatus();
  } catch (e) { toast(`Η εγγραφή απέτυχε: ${e.message}`, "bad"); }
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
  if (st.enrolled) tile("stToken", "ok", "Εγγεγραμμένο", `ομάδα ${st.team || "—"}${st.expiresAt ? ` · λήγει ${new Date(st.expiresAt).toLocaleDateString("el-GR")} (αυτόματη ανανέωση)` : ""}`);
  else tile("stToken", "bad", "Χωρίς εγγραφή", st.invalidReason || "Βάλε τον κωδικό εγγραφής από τον διαχειριστή");
  const signed = { signed: "υπογεγραμμένες αποφάσεις", invalid: "ΠΡΟΣΟΧΗ: μη έγκυρη υπογραφή πολιτικής", unsigned: "ο server δεν υπογράφει" };
  tile("stGuard", st.enrolled ? (st.integrity === "invalid" ? "bad" : "ok") : "warn", "Υποχρεωτικό",
       st.enrolled ? `Έλεγχος σε κάθε αποστολή · ${signed[st.integrity] || ""}` : "Χωρίς εγγραφή δεν στέλνεται τίποτα");
  $("identityNote").textContent = st.enrolled
    ? `Install ${st.installUid || ""} · ομάδα ${st.team || "—"} (ορίζεται από τον διαχειριστή).`
    : "Κάθε extension έχει δική του, ανακλήσιμη ταυτότητα. Η ομάδα ορίζεται από τον διαχειριστή.";
  const o = $("overall"); o.className = "overall";
  let msg;
  if (!st.backend) { o.classList.add("bad"); msg = "Το backend δεν είναι διαθέσιμο · τίποτα δεν στέλνεται"; }
  else if (!st.enrolled) { o.classList.add("bad"); msg = "Χρειάζεται εγγραφή · τίποτα δεν στέλνεται"; }
  else { o.classList.add("ok"); msg = `Προστατεύεται · ομάδα ${st.team || "—"}`; }
  o.querySelector("span").textContent = msg;
  if (st.backend && st.enrolled) {
    try { renderPolicy((await bg({ type: "AI_SHIELD_POLICY_ROWS" })).rows || []); } catch { /* shown as empty */ }
  }
}
$("testBtn").onclick = async () => {
  const out = $("testOut"); out.hidden = false; out.textContent = "Έλεγχος…";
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
  }) : [el("p", "muted", "Καμία πολιτική.")]));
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
  if (!text) return toast("Γράψε πρώτα ένα κείμενο.", "bad");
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
      $("pvSentLabel").textContent = "Το AI θα λάμβανε";
      const rw = d.safe_rewrite;
      pre.textContent = "Τίποτα — η αποστολή μπλοκάρεται."
        + (rw && rw.text ? `\n\n💡 Ασφαλής εκδοχή που θα προταθεί (αφαιρέθηκαν: ${(rw.removed || []).map(r => r.label).join(", ")}):\n${rw.text}` : "");
    } else {
      // Same engine as the real send, on a throwaway vault (nothing is stored).
      const p = globalThis.AIShieldPseudo.pseudonymize(globalThis.AIShieldPseudo.newVault(), text, d.entities || []);
      $("pvSentLabel").textContent = d.action === "WARN" ? "Το AI θα λάμβανε μετά την επιβεβαίωσή σου" : "Το AI θα λάμβανε";
      // Pseudonyms highlighted: text pieces and <mark> elements, never markup from the text.
      pre.replaceChildren(...p.text.split(/(\[[A-Z_]+_\d{3}\])/).map((piece, i) => i % 2 ? el("mark", "", piece) : document.createTextNode(piece)));
    }
  } catch (err) { toast(`Η δοκιμή απέτυχε: ${err.message}`, "bad"); }
  finally { $("previewBtn").disabled = false; }
};

// ------------------------------ vault ------------------------------
async function refreshVault() {
  try {
    const tokens = (await bg({ type: "AI_SHIELD_VAULT_SNAPSHOT" })).tokens || [];
    tile("stVault", tokens.length ? "ok" : "", String(tokens.length), tokens.length ? "ψευδώνυμα σε αυτή τη συνεδρία" : "κενό");
    // Only the pseudonyms are listed here, never the real values.
    $("vaultTokens").replaceChildren(...(tokens.length
      ? [...tokens.slice(0, 40).map(t => el("code", "", t)), ...(tokens.length > 40 ? [el("span", "muted", `+${tokens.length - 40}`)] : [])]
      : [el("span", "muted", "Κενό")]));
  } catch { tile("stVault", "warn", "—", "μη διαθέσιμο"); }
}
$("clearVaultBtn").onclick = async () => {
  if (!confirm("Να διαγραφεί το vault; Δεν θα γίνεται πια επαναφορά παλιών απαντήσεων.")) return;
  try { await bg({ type: "AI_SHIELD_VAULT_CLEAR" }); toast("Το vault διαγράφηκε."); }
  catch (e) { toast(`Αποτυχία: ${e.message}`, "bad"); }
  refreshVault();
};

window.addEventListener("beforeunload", e => { if (dirty()) { e.preventDefault(); e.returnValue = ""; } });
load();
