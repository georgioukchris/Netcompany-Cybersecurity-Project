/* Admin Console section: Incident Investigation Center (list, filters, live updates) and case view. */
import { $, esc, NG, t, tn, formatDate, shortDate } from "/assets/app.js";
import {
  api, state, CAT_ORDER, catLabel, catChip, policyTags, statusLabel, actionLabel,
  setConnection, updateHeroStats, duration, analyst,
} from "./core.js";
import { load as loadIntelligence } from "./intelligence.js";

const PAGE = 15;
const SEV = { CRITICAL: 3, HIGH: 2, MEDIUM: 1, LOW: 0 };
const ACTIVE = ["OPEN", "ACKNOWLEDGED", "INVESTIGATING"];
let shown = PAGE;
let lastSeenIncidentId = null;
let currentCase = null;
let caseData = null;

const resetAndRender = () => { shown = PAGE; renderIncidentRows(); };
const maxId = rows => Math.max(0, ...rows.map(x => Number(x.id) || 0));

export function init() {
  $("refreshBtn").onclick = load;
  $("moreBtn").onclick = () => { shown += PAGE; renderIncidentRows(); };
  $("searchInput").addEventListener("input", resetAndRender);
  ["statusFilter", "riskFilter", "categoryFilter", "providerFilter"].forEach(id => $(id).onchange = resetAndRender);
  document.querySelectorAll(".kpi").forEach(k => k.onclick = () => { $("statusFilter").value = k.dataset.status; resetAndRender(); });
  $("categoryFilter").innerHTML = `<option value="">${esc(t("admin.incidents.all_categories"))}</option>` +
    [...CAT_ORDER, "THREAT"].map(k => `<option value="${k}">${esc(catLabel(k))}</option>`).join("");

  $("closeCase").onclick = () => $("caseDialog").close();
  $("cancelResolve").onclick = () => { $("resolveForm").hidden = true; renderCaseActions(); };
  $("resolveForm").onsubmit = async e => {
    e.preventDefault();
    const note = $("resolveNote").value.trim(), category = $("resolveCategory").value;
    if (!category || note.length < 10) {
      NG.toast(t("admin.case.resolve_incomplete"), "warn");
      (category ? $("resolveNote") : $("resolveCategory")).focus();
      return;
    }
    try {
      await postAction(currentCase, "RESOLVE", { note, resolution_category: category });
      $("resolveNote").value = ""; $("resolveForm").hidden = true;
      await load(); await Promise.allSettled([openCase(currentCase), loadIntelligence()]);
      NG.toast(t("admin.case.resolved", { id: currentCase }), "ok");
    } catch (err) { NG.toast(t("admin.case.action_failed", { action: actionLabel("RESOLVE"), error: err.message }), "error"); }
  };
}

export async function load() {
  $("refreshBtn").disabled = true; $("refreshBtn").textContent = t("common.loading");
  let failed = false;
  try {
    const data = await api("/api/admin/incidents?limit=500");
    state.incidents = Array.isArray(data.incidents) ? data.incidents : [];
    lastSeenIncidentId = maxId(state.incidents);
    state.resolutionCategories = data.resolution_categories || {};
    $("resolveCategory").innerHTML = `<option value="">${esc(t("admin.case.choose"))}</option>` +
      Object.entries(state.resolutionCategories).map(([k, v]) => `<option value="${esc(k)}">${esc(v)}</option>`).join("");
    const providers = [...new Set(state.incidents.map(x => x.tool_name))].sort();
    const current = $("providerFilter").value;
    $("providerFilter").innerHTML = `<option value="">${esc(t("admin.incidents.all_providers"))}</option>` +
      providers.map(p => `<option ${p === current ? "selected" : ""}>${esc(p)}</option>`).join("");
    setConnection(t("admin.connected"), true);
  } catch (err) {
    setConnection(err.message); state.incidents = []; failed = true;
    $("incidentRows").innerHTML = `<tr><td colspan="8" class="empty">${esc(t("admin.incidents.load_failed", { error: err.message }))}</td></tr>`;
  } finally {
    $("refreshBtn").disabled = false; $("refreshBtn").textContent = t("common.refresh");
    renderKpis(); if (!failed) renderIncidentRows(); updateHeroStats();
  }
}

/** Live view: new incidents appear without a manual refresh (main.js polls this while the tab is visible). */
export async function poll() {
  try {
    const data = await api("/api/admin/incidents?limit=500");
    const fresh = Array.isArray(data.incidents) ? data.incidents : [];
    const added = lastSeenIncidentId === null ? 0 : fresh.filter(x => Number(x.id) > lastSeenIncidentId).length;
    lastSeenIncidentId = maxId(fresh);
    state.incidents = fresh;
    renderKpis(); renderIncidentRows(); updateHeroStats();
    setConnection(t("admin.connected"), true);
    if (added) {
      NG.toast(tn("admin.incidents.new", added), "warn");
      loadIntelligence();
    }
  } catch (err) { setConnection(err.message); }
}

function renderKpis() {
  const { incidents } = state;
  const count = s => incidents.filter(x => x.status === s).length;
  $("kpiOpen").textContent = count("OPEN");
  $("kpiAck").textContent = count("ACKNOWLEDGED");
  $("kpiInv").textContent = count("INVESTIGATING");
  $("kpiRes").textContent = count("RESOLVED");
  const times = incidents.filter(x => x.status === "RESOLVED" && x.status_updated_at)
    .map(x => new Date(x.status_updated_at) - new Date(x.created_at)).filter(n => n >= 0);
  $("kpiMttr").textContent = t("admin.incidents.mttr", { value: times.length ? duration(times.reduce((a, b) => a + b, 0) / times.length) : "—" });
  document.querySelectorAll(".kpi").forEach(k => k.classList.toggle("on", k.dataset.status === $("statusFilter").value));
}

function rowActions(x) {
  const b = (a, key, cls = "btn-outline") => `<button class="btn btn-sm ${cls}" data-act="${a}" data-id="${esc(x.id)}">${esc(t(key))}</button>`;
  switch (x.status) {
    case "OPEN": return b("ACKNOWLEDGE", "admin.btn.acknowledge") + b("INVESTIGATE", "admin.btn.investigate") + b("RESOLVE", "admin.btn.resolve");
    case "ACKNOWLEDGED": return b("INVESTIGATE", "admin.btn.investigate", "btn-primary") + b("RESOLVE", "admin.btn.resolve");
    case "INVESTIGATING": return b("VIEW", "admin.btn.analysis", "btn-primary") + b("RESOLVE", "admin.btn.resolve");
    default: return b("VIEW", "admin.btn.view");
  }
}

function renderIncidentRows() {
  const { incidents } = state;
  const q = $("searchInput").value.toLowerCase().trim(), st = $("statusFilter").value, risk = $("riskFilter").value,
        cat = $("categoryFilter").value, prov = $("providerFilter").value;
  const rows = incidents.filter(x =>
    (st === "ACTIVE" ? ACTIVE.includes(x.status) : !st || x.status === st) &&
    (!risk || String(x.risk).toUpperCase() === risk) &&
    (!cat || (x.categories || []).includes(cat)) &&
    (!prov || x.tool_name === prov) &&
    (!q || [x.id, x.tool_name, x.user_id, x.assigned_to].some(v => String(v ?? "").toLowerCase().includes(q))));
  // Triage order for active work: highest severity first, then oldest waiting first. Others: newest first.
  const activeView = st === "ACTIVE" || ACTIVE.includes(st);
  rows.sort((a, b) => activeView
    ? (SEV[b.risk] ?? 0) - (SEV[a.risk] ?? 0) || new Date(a.created_at) - new Date(b.created_at)
    : new Date(b.created_at) - new Date(a.created_at));
  const total = rows.length;
  rows.splice(shown);
  $("rowCount").textContent = tn("admin.incidents.count", total) + (total > rows.length ? t("admin.incidents.showing", { n: rows.length }) : "");
  $("moreRow").hidden = total <= rows.length;
  document.querySelectorAll(".kpi").forEach(k => k.classList.toggle("on", k.dataset.status === st));
  $("incidentRows").innerHTML = rows.length ? rows.map(x => {
    const more = (x.categories || []).filter(c => c !== x.primary_category).length;
    const fromExtension = String(x.user_id || "").startsWith("team:");
    const src = t(fromExtension ? "admin.incidents.src_extension" : "admin.incidents.src_gateway",
                  { who: fromExtension ? String(x.user_id).slice(5) : x.user_id });
    return `<tr data-id="${esc(x.id)}">
      <td><b>#${esc(x.id)}</b><small class="sub">${esc(src)}</small></td>
      <td><span class="tag ${esc(String(x.risk).toUpperCase())}">${esc(x.risk)}</span></td>
      <td>${esc(x.tool_name)}${x.content_type === "pdf" ? ` <span class="tag file" title="${esc(t("admin.incidents.pdf_title"))}">PDF</span>` : ""}</td>
      <td>${catChip(x.primary_category)}${more ? `<small class="sub">${esc(t("admin.incidents.more", { n: more }))}</small>` : ""}</td>
      <td><span class="tag ${esc(String(x.action).toUpperCase())}">${esc(x.action)}</span>${x.action === "WARN" ? `<small class="sub">${esc(t(x.user_confirmed_at ? "admin.incidents.warn_confirmed" : "admin.incidents.warn_not_confirmed"))}</small>` : ""}</td>
      <td title="${esc(formatDate(x.created_at))}">${esc(shortDate(x.created_at))}</td>
      <td><span class="tag st-${esc(x.status)}">${esc(statusLabel(x.status))}</span>${x.assigned_to ? `<small class="sub">${esc(x.assigned_to)}</small>` : ""}</td>
      <td class="right actions">${rowActions(x)}</td></tr>`;
  }).join("") : `<tr><td colspan="8" class="empty">${esc(t(incidents.length ? "admin.incidents.none_filtered" : "admin.incidents.none"))}</td></tr>`;
  document.querySelectorAll("#incidentRows tr[data-id]").forEach(tr => tr.onclick = e => {
    const btn = e.target.closest("button[data-act]");
    if (btn) { e.stopPropagation(); handleAction(btn.dataset.act, Number(btn.dataset.id), btn); }
    else openCase(Number(tr.dataset.id));
  });
}

async function postAction(id, action, extra = {}) {
  return api(`/api/admin/incidents/${encodeURIComponent(id)}/actions`, { json: { action, analyst: analyst(), ...extra } });
}

async function handleAction(act, id, btn) {
  if (act === "VIEW") return openCase(id);
  if (act === "RESOLVE") { openCase(id, true); return; }
  if (btn) btn.disabled = true;
  try {
    await postAction(id, act);
    await load();
    if (act === "INVESTIGATE") await openCase(id);
  } catch (err) {
    NG.toast(t("admin.case.action_failed", { action: actionLabel(act), error: err.message }), "error");
    if (btn) btn.disabled = false;
  }
}

// ------------------------------ Case view ------------------------------
export async function openCase(id, resolve = false) {
  currentCase = id;
  $("caseTitle").textContent = t("admin.case.title", { id }); $("caseTags").innerHTML = "";
  $("caseBody").innerHTML = `<p class="muted">${esc(t("admin.case.loading"))}</p>`; $("caseActions").innerHTML = "";
  $("resolveForm").hidden = true;
  if (!$("caseDialog").open) $("caseDialog").showModal();
  try {
    const data = await api(`/api/admin/incidents/${encodeURIComponent(id)}`);
    renderCase(data);
    if (resolve && data.incident.status !== "RESOLVED") { $("resolveForm").hidden = false; $("caseActions").innerHTML = ""; $("resolveCategory").focus(); }
  } catch (err) { $("caseBody").innerHTML = `<p class="empty">${esc(err.message)}</p>`; }
}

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
  const L = key => esc(t(`admin.case.${key}`));
  $("caseEyebrow").textContent = t("admin.case.eyebrow", { source: a.source.toUpperCase() });
  $("caseTags").innerHTML = `<span class="tag ${esc(x.risk)}">${esc(x.risk)}</span> <span class="tag ${esc(x.action)}">${esc(x.action)}</span> <span class="tag st-${esc(x.status)}">${esc(statusLabel(x.status))}</span>`;
  const policyTag = a.provider_policy_status ? `<span class="tag pol-${esc(a.provider_policy_status)}">${esc(a.provider_policy_status)}</span>` : `<span class="muted">${L("not_in_inventory")}</span>`;
  const fx = a.findings.length ? a.findings.map(f => `<tr class="static"><td><code>${esc(f.type)}</code></td><td>${catChip(f.category)}</td><td><span class="tag ${esc(String(f.severity).toUpperCase())}">${esc(f.severity)}</span></td><td>${f.policy_action ? policyTags(f.policy_action) : "—"}</td><td>${esc(f.count)}</td><td>${esc(f.detected_by)}</td></tr>`).join("")
    : `<tr class="static"><td colspan="6" class="empty">${L("no_findings")}</td></tr>`;
  const tl = [{ action: "DETECTED", analyst: "AI Shield", to_status: "OPEN", note: `${x.action} · ${x.risk}`, created_at: x.created_at }, ...data.activity];
  const warnConfirm = x.user_confirmed_at ? t("admin.case.yes_at", { when: formatDate(x.user_confirmed_at) }) : t("admin.case.no");
  const exposureOk = ["PSEUDONYMIZE", "REDACT", "BLOCK", "ALLOW"].includes(x.action) || (x.action === "WARN" && !x.user_confirmed_at);
  $("caseBody").innerHTML = `
    <div class="kv">
      <div><span>${L("provider")}</span><b>${esc(x.tool_name)}</b></div>
      <div><span>${L("provider_policy")}</span>${policyTag}</div>
      <div><span>${L("source")}</span><b>${esc(a.source)}</b>${x.content_type === "pdf" ? `<small class="sub">${L("pdf_note")}</small>` : ""}</div>
      <div><span>${L("team_or_user")}</span><b>${esc(a.team_or_user)}</b></div>
      <div><span>${L("category")}</span>${catChip(a.primary_category)}</div>
      <div><span>${L("timestamp")}</span><b>${esc(formatDate(x.created_at))}</b></div>
      <div><span>${L("analyst")}</span><b>${esc(x.assigned_to || "—")}</b></div>
      <div><span>${L(x.action === "WARN" ? "user_confirmation" : "last_change")}</span><b>${esc(x.action === "WARN" ? warnConfirm : formatDate(x.status_updated_at))}</b></div>
    </div>
    ${(data.leak_sources || []).length ? `<div class="callout warn"><b>${esc(t("admin.case.leak", { docs: data.leak_sources.map(d => d.label).join(", ") }))}</b></div>` : ""}
    <div class="callout ${exposureOk ? "ok" : "warn"}"><b>${L("exposure")}</b>${esc(a.data_exposure)}</div>
    <h4>${L("findings")}</h4>
    <div class="table-wrap"><table class="mini"><thead><tr>${["th_type", "th_category", "th_severity", "th_action", "th_count", "th_detected_by"].map(k => `<th>${L(k)}</th>`).join("")}</tr></thead><tbody>${fx}</tbody></table></div>
    <h4>${L("correlation")}</h4>
    <div class="kv three">
      <div><span>${L("same_provider")}</span><b>${a.related.same_provider_24h}</b></div>
      <div><span>${L("same_source")}</span><b>${a.related.same_source_24h}</b></div>
      <div><span>${L("same_source_open")}</span><b>${a.related.same_source_open}</b></div>
    </div>
    <h4>${L("recommendations")}</h4>
    <ul class="recs">${a.recommendations.map(r => `<li>${esc(r)}</li>`).join("") || "<li>—</li>"}</ul>
    ${x.status === "RESOLVED" ? `<div class="callout ok"><b>${esc(t("admin.case.resolution", { category: state.resolutionCategories[x.resolution_category] || x.resolution_category || "" }))}</b>${esc(x.resolution_note || "")}</div>` : ""}
    <h4>${L("timeline")}</h4>
    <ol class="timeline">${tl.map(e => `<li><b>${esc(e.action === "DETECTED" ? t("admin.case.detected") : actionLabel(e.action))}</b> → ${esc(statusLabel(e.to_status))} <span class="muted">· ${esc(e.analyst)} · ${esc(formatDate(e.created_at))}</span>${e.note && e.action !== "DETECTED" ? `<p>${esc(e.note)}</p>` : ""}</li>`).join("")}</ol>
    <p class="privacy-line">${esc(a.privacy_note)}</p>`;
  renderCaseActions();
}

export default { id: "investigations", init, load };
