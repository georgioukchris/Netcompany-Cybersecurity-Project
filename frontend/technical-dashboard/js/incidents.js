/* Admin Console: Incident Investigation Center and case view.
 * Loaded after /assets/app.js ($, esc, formatDate, shortDate, NG) and js/core.js. */
"use strict";

// =================== 6. Incident Investigation Center ===================
$("refreshBtn").onclick = loadIncidents;
const PAGE = 15;
let shown = PAGE;
const SEV = { CRITICAL: 3, HIGH: 2, MEDIUM: 1, LOW: 0 };
$("moreBtn").onclick = () => { shown += PAGE; renderIncidentRows(); };
const resetAndRender = () => { shown = PAGE; renderIncidentRows(); };
$("searchInput").addEventListener("input", resetAndRender);
["statusFilter", "riskFilter", "categoryFilter", "providerFilter"].forEach(id => $(id).onchange = resetAndRender);
document.querySelectorAll(".kpi").forEach(k => k.onclick = () => { $("statusFilter").value = k.dataset.status; resetAndRender(); });
$("categoryFilter").innerHTML = '<option value="">Όλες οι κατηγορίες</option>' +
  [...CAT_ORDER, "THREAT"].map(k => `<option value="${k}">${CATS[k].label}</option>`).join("");

async function loadIncidents() {
  $("refreshBtn").disabled = true; $("refreshBtn").textContent = "Φόρτωση…";
  let failed = false;
  try {
    const data = await api("/api/admin/incidents?limit=500");
    incidents = Array.isArray(data.incidents) ? data.incidents : [];
    lastSeenIncidentId = Math.max(0, ...incidents.map(x => Number(x.id) || 0));
    resolutionCategories = data.resolution_categories || {};
    $("resolveCategory").innerHTML = '<option value="">— Επίλεξε —</option>' +
      Object.entries(resolutionCategories).map(([k, v]) => `<option value="${esc(k)}">${esc(v)}</option>`).join("");
    const providers = [...new Set(incidents.map(x => x.tool_name))].sort();
    const current = $("providerFilter").value;
    $("providerFilter").innerHTML = '<option value="">Όλοι οι providers</option>' + providers.map(p => `<option ${p === current ? "selected" : ""}>${esc(p)}</option>`).join("");
    setConnection("Συνδεδεμένο", true);
  } catch (err) {
    setConnection(err.message); incidents = []; failed = true;
    $("incidentRows").innerHTML = `<tr><td colspan="8" class="empty">${esc(err.message)} — έλεγξε τη σύνδεση με τον server.</td></tr>`;
  } finally {
    $("refreshBtn").disabled = false; $("refreshBtn").textContent = "↻ Ανανέωση";
    renderKpis(); if (!failed) renderIncidentRows(); updateHeroStats();
  }
}
// Live view: new incidents appear without a manual refresh (polled while the tab is visible).
let lastSeenIncidentId = null;
async function pollIncidents() {
  try {
    const data = await api("/api/admin/incidents?limit=500");
    const fresh = Array.isArray(data.incidents) ? data.incidents : [];
    const maxId = Math.max(0, ...fresh.map(x => Number(x.id) || 0));
    const added = lastSeenIncidentId === null ? 0 : fresh.filter(x => Number(x.id) > lastSeenIncidentId).length;
    lastSeenIncidentId = maxId;
    incidents = fresh;
    renderKpis(); renderIncidentRows(); updateHeroStats();
    setConnection("Συνδεδεμένο", true);
    if (added) {
      NG.toast(`${added} ${added === 1 ? "νέο περιστατικό" : "νέα περιστατικά"}`, "warn");
      loadIntelligence();
    }
  } catch (err) { setConnection(err.message); }
}
function renderKpis() {
  const count = s => incidents.filter(x => x.status === s).length;
  $("kpiOpen").textContent = count("OPEN");
  $("kpiAck").textContent = count("ACKNOWLEDGED");
  $("kpiInv").textContent = count("INVESTIGATING");
  $("kpiRes").textContent = count("RESOLVED");
  const times = incidents.filter(x => x.status === "RESOLVED" && x.status_updated_at)
    .map(x => new Date(x.status_updated_at) - new Date(x.created_at)).filter(n => n >= 0);
  $("kpiMttr").textContent = `Μέσος χρόνος επίλυσης ${times.length ? duration(times.reduce((a, b) => a + b, 0) / times.length) : "—"}`;
  document.querySelectorAll(".kpi").forEach(k => k.classList.toggle("on", k.dataset.status === $("statusFilter").value));
}
function rowActions(x) {
  const b = (a, label, cls = "btn-outline") => `<button class="btn btn-sm ${cls}" data-act="${a}" data-id="${esc(x.id)}">${label}</button>`;
  switch (x.status) {
    case "OPEN": return b("ACKNOWLEDGE", "Acknowledge") + b("INVESTIGATE", "Investigate") + b("RESOLVE", "Resolve");
    case "ACKNOWLEDGED": return b("INVESTIGATE", "Investigate", "btn-primary") + b("RESOLVE", "Resolve");
    case "INVESTIGATING": return b("VIEW", "Ανάλυση", "btn-primary") + b("RESOLVE", "Resolve");
    default: return b("VIEW", "Προβολή");
  }
}
function renderIncidentRows() {
  const q = $("searchInput").value.toLowerCase().trim(), st = $("statusFilter").value, risk = $("riskFilter").value,
        cat = $("categoryFilter").value, prov = $("providerFilter").value;
  const rows = incidents.filter(x =>
    (st === "ACTIVE" ? ["OPEN", "ACKNOWLEDGED", "INVESTIGATING"].includes(x.status) : !st || x.status === st) &&
    (!risk || String(x.risk).toUpperCase() === risk) &&
    (!cat || (x.categories || []).includes(cat)) &&
    (!prov || x.tool_name === prov) &&
    (!q || [x.id, x.tool_name, x.user_id, x.assigned_to].some(v => String(v ?? "").toLowerCase().includes(q))));
  // Triage order for active work: highest severity first, then oldest waiting first.
  // Resolved / all: newest first.
  const activeView = st === "ACTIVE" || ["OPEN", "ACKNOWLEDGED", "INVESTIGATING"].includes(st);
  rows.sort((a, b) => activeView
    ? (SEV[b.risk] ?? 0) - (SEV[a.risk] ?? 0) || new Date(a.created_at) - new Date(b.created_at)
    : new Date(b.created_at) - new Date(a.created_at));
  const total = rows.length;
  rows.splice(shown);
  $("rowCount").textContent = `${total} ${total === 1 ? "περιστατικό" : "περιστατικά"}${total > rows.length ? ` · εμφανίζονται ${rows.length}` : ""}`;
  $("moreRow").hidden = total <= rows.length;
  document.querySelectorAll(".kpi").forEach(k => k.classList.toggle("on", k.dataset.status === st));
  $("incidentRows").innerHTML = rows.length ? rows.map(x => {
    const more = (x.categories || []).filter(c => c !== x.primary_category).length;
    const src = String(x.user_id || "").startsWith("team:") ? `Extension · ${esc(String(x.user_id).slice(5))}` : `Gateway · ${esc(x.user_id)}`;
    return `<tr data-id="${esc(x.id)}">
      <td><b>#${esc(x.id)}</b><small class="sub">${src}</small></td>
      <td><span class="tag ${esc(String(x.risk).toUpperCase())}">${esc(x.risk)}</span></td>
      <td>${esc(x.tool_name)}${x.content_type === "pdf" ? ' <span class="tag file" title="Ο έλεγχος αφορά συνημμένο PDF">PDF</span>' : ""}</td>
      <td>${catChip(x.primary_category)}${more ? `<small class="sub">+${more} ακόμη</small>` : ""}</td>
      <td><span class="tag ${esc(String(x.action).toUpperCase())}">${esc(x.action)}</span>${x.action === "WARN" ? `<small class="sub">${x.user_confirmed_at ? "✓ στάλθηκε μετά από επιβεβαίωση" : "δεν επιβεβαιώθηκε"}</small>` : ""}</td>
      <td title="${esc(formatDate(x.created_at))}">${esc(shortDate(x.created_at))}</td>
      <td><span class="tag st-${esc(x.status)}">${esc(STATUS_EL[x.status] || x.status)}</span>${x.assigned_to ? `<small class="sub">${esc(x.assigned_to)}</small>` : ""}</td>
      <td class="right actions">${rowActions(x)}</td></tr>`;
  }).join("") : `<tr><td colspan="8" class="empty">${incidents.length ? "Κανένα περιστατικό με αυτά τα φίλτρα." : "Δεν υπάρχουν ακόμη περιστατικά."}</td></tr>`;
  document.querySelectorAll("#incidentRows tr[data-id]").forEach(tr => tr.onclick = e => {
    const btn = e.target.closest("button[data-act]");
    if (btn) { e.stopPropagation(); handleAction(btn.dataset.act, Number(btn.dataset.id), btn); }
    else openCase(Number(tr.dataset.id));
  });
}
async function postAction(id, action, extra = {}) {
  return api(`/api/admin/incidents/${encodeURIComponent(id)}/actions`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action, analyst: analyst(), ...extra })
  });
}
async function handleAction(act, id, btn) {
  if (act === "VIEW") return openCase(id);
  if (act === "RESOLVE") { openCase(id, true); return; }
  if (btn) btn.disabled = true;
  try {
    await postAction(id, act);
    await loadIncidents();
    if (act === "INVESTIGATE") await openCase(id);
  } catch (err) { NG.toast(`${ACTION_EL[act]}: ${err.message}`, "error"); if (btn) btn.disabled = false; }
}

// ------------------------------ Case view ------------------------------
let currentCase = null;
$("closeCase").onclick = () => $("caseDialog").close();
$("cancelResolve").onclick = () => { $("resolveForm").hidden = true; renderCaseActions(); };
$("resolveForm").onsubmit = async e => {
  e.preventDefault();
  const note = $("resolveNote").value.trim(), category = $("resolveCategory").value;
  if (!category || note.length < 10) { NG.toast("Επίλεξε κατηγορία και γράψε αιτιολογία τουλάχιστον 10 χαρακτήρων.", "warn"); (category ? $("resolveNote") : $("resolveCategory")).focus(); return; }
  try {
    await postAction(currentCase, "RESOLVE", { note, resolution_category: category });
    $("resolveNote").value = ""; $("resolveForm").hidden = true;
    await loadIncidents(); await Promise.allSettled([openCase(currentCase), loadIntelligence()]);
    NG.toast(`Το περιστατικό #${currentCase} επιλύθηκε.`, "ok");
  } catch (err) { NG.toast(`Επίλυση: ${err.message}`, "error"); }
};
async function openCase(id, resolve = false) {
  currentCase = id;
  $("caseTitle").textContent = `Incident #${id}`; $("caseTags").innerHTML = "";
  $("caseBody").innerHTML = '<p class="muted">Φόρτωση ανάλυσης…</p>'; $("caseActions").innerHTML = "";
  $("resolveForm").hidden = true;
  if (!$("caseDialog").open) $("caseDialog").showModal();
  try {
    const data = await api(`/api/admin/incidents/${encodeURIComponent(id)}`);
    renderCase(data);
    if (resolve && data.incident.status !== "RESOLVED") { $("resolveForm").hidden = false; $("caseActions").innerHTML = ""; $("resolveCategory").focus(); }
  } catch (err) { $("caseBody").innerHTML = `<p class="empty">${esc(err.message)}</p>`; }
}
let caseData = null;
function renderCaseActions() {
  const x = caseData?.incident; if (!x) return;
  $("caseActions").innerHTML = rowActions(x);
  $("caseActions").querySelectorAll("button[data-act]").forEach(b => {
    if (b.dataset.act === "VIEW") { b.remove(); return; }
    b.onclick = async () => {
      if (b.dataset.act === "RESOLVE") { $("resolveForm").hidden = false; $("caseActions").innerHTML = ""; $("resolveCategory").focus(); return; }
      await handleAction(b.dataset.act, x.id, b);
      if (b.dataset.act === "ACKNOWLEDGE") await openCase(x.id);
    };
  });
}
function renderCase(data) {
  caseData = data;
  const x = data.incident, a = data.analysis;
  $("caseEyebrow").textContent = `INCIDENT · ${a.source.toUpperCase()}`;
  $("caseTags").innerHTML = `<span class="tag ${esc(x.risk)}">${esc(x.risk)}</span> <span class="tag ${esc(x.action)}">${esc(x.action)}</span> <span class="tag st-${esc(x.status)}">${esc(STATUS_EL[x.status] || x.status)}</span>`;
  const policyTag = a.provider_policy_status ? `<span class="tag pol-${esc(a.provider_policy_status)}">${esc(a.provider_policy_status)}</span>` : '<span class="muted">εκτός inventory</span>';
  const fx = a.findings.length ? a.findings.map(f => `<tr class="static"><td><code>${esc(f.type)}</code></td><td>${catChip(f.category)}</td><td><span class="tag ${esc(String(f.severity).toUpperCase())}">${esc(f.severity)}</span></td><td>${f.policy_action ? policyTags(f.policy_action) : "—"}</td><td>${esc(f.count)}</td><td>${esc(f.detected_by)}</td></tr>`).join("")
    : '<tr class="static"><td colspan="6" class="empty">Χωρίς ευρήματα</td></tr>';
  const tl = [{ action: "DETECTED", analyst: "AI Shield", to_status: "OPEN", note: `${x.action} · ${x.risk}`, created_at: x.created_at }, ...data.activity];
  $("caseBody").innerHTML = `
    <div class="kv">
      <div><span>AI provider</span><b>${esc(x.tool_name)}</b></div>
      <div><span>Provider policy (Shadow AI)</span>${policyTag}</div>
      <div><span>Πηγή</span><b>${esc(a.source)}</b>${x.content_type === "pdf" ? '<small class="sub">Ελέγχθηκε το κείμενο του αρχείου· όνομα και περιεχόμενο δεν αποθηκεύονται.</small>' : ""}</div>
      <div><span>Ομάδα / χρήστης</span><b>${esc(a.team_or_user)}</b></div>
      <div><span>Detection category</span>${catChip(a.primary_category)}</div>
      <div><span>Timestamp</span><b>${esc(formatDate(x.created_at))}</b></div>
      <div><span>Analyst</span><b>${esc(x.assigned_to || "—")}</b></div>
      <div><span>${x.action === "WARN" ? "Επιβεβαίωση χρήστη" : "Τελευταία αλλαγή"}</span><b>${x.action === "WARN" ? (x.user_confirmed_at ? "Ναι · " + esc(formatDate(x.user_confirmed_at)) : "Όχι") : esc(formatDate(x.status_updated_at))}</b></div>
    </div>
    <div class="callout ${["PSEUDONYMIZE", "REDACT", "BLOCK", "ALLOW"].includes(x.action) || (x.action === "WARN" && !x.user_confirmed_at) ? "ok" : "warn"}"><b>Έκθεση δεδομένων</b>${esc(a.data_exposure)}</div>
    <h4>Ευρήματα</h4>
    <div class="table-wrap"><table class="mini"><thead><tr><th>ΤΥΠΟΣ</th><th>ΚΑΤΗΓΟΡΙΑ</th><th>SEVERITY</th><th>ΕΝΕΡΓΕΙΑ DLP</th><th>ΠΛΗΘΟΣ</th><th>ΕΝΤΟΠΙΣΤΗΚΕ ΑΠΟ</th></tr></thead><tbody>${fx}</tbody></table></div>
    <h4>Συσχέτιση (±24 ώρες)</h4>
    <div class="kv three">
      <div><span>Ίδιος provider</span><b>${a.related.same_provider_24h}</b></div>
      <div><span>Ίδια ομάδα / χρήστης</span><b>${a.related.same_source_24h}</b></div>
      <div><span>Ανοιχτά της ίδιας πηγής</span><b>${a.related.same_source_open}</b></div>
    </div>
    <h4>Προτεινόμενες ενέργειες</h4>
    <ul class="recs">${a.recommendations.map(r => `<li>${esc(r)}</li>`).join("") || "<li>—</li>"}</ul>
    ${x.status === "RESOLVED" ? `<div class="callout ok"><b>Επίλυση · ${esc(resolutionCategories[x.resolution_category] || x.resolution_category || "")}</b>${esc(x.resolution_note || "")}</div>` : ""}
    <h4>Χρονολόγιο</h4>
    <ol class="timeline">${tl.map(t => `<li><b>${esc(t.action === "DETECTED" ? "Εντοπισμός" : ACTION_EL[t.action] || t.action)}</b> → ${esc(STATUS_EL[t.to_status] || t.to_status)} <span class="muted">· ${esc(t.analyst)} · ${esc(formatDate(t.created_at))}</span>${t.note && t.action !== "DETECTED" ? `<p>${esc(t.note)}</p>` : ""}</li>`).join("")}</ol>
    <p class="privacy-line">${esc(a.privacy_note)}</p>`;
  renderCaseActions();
}
