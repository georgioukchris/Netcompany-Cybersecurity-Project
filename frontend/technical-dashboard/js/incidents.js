/* Admin Console section: Incident Investigation Center (list, filters, live updates) and case view. */
import { $, esc, NG, t, tn, has, formatDate, shortDate, html, setHtml, htmlJoin } from "/assets/app.js";
import {
  api, state, CAT_ORDER, catLabel, catChip, policyTags, statusLabel, actionLabel,
  setConnection, updateHeroStats, duration, analyst,
} from "./core.js";
import { load as loadIntelligence } from "./intelligence.js";

const PAGE = 25;
let shown = PAGE;          // rows requested so far (the server pages; "more" asks for the next page)
let total = 0;
let lastSeenIncidentId = null;
let currentCase = null;
let caseData = null;
let searchTimer = null;

/** Filters as the server understands them (/api/admin/incidents and the CSV export). */
function filterParams() {
  const p = new URLSearchParams();
  const add = (k, v) => { if (v) p.set(k, v); };
  add("status", $("statusFilter").value); add("risk", $("riskFilter").value);
  add("category", $("categoryFilter").value); add("provider", $("providerFilter").value);
  add("q", $("searchInput").value.trim());
  add("person", $("personInput").value.trim());   // needs an authorised investigation (server answers 403 otherwise)
  return p;
}
async function fetchPage(offset, limit) {
  const p = filterParams(); p.set("offset", offset); p.set("limit", limit);
  return api(`/api/admin/incidents?${p}`);
}
const resetAndLoad = () => { shown = PAGE; load(); };

export function init() {
  $("refreshBtn").onclick = load;
  $("moreBtn").onclick = loadMore;
  $("searchInput").addEventListener("input", () => { clearTimeout(searchTimer); searchTimer = setTimeout(resetAndLoad, 300); });
  $("personInput").addEventListener("change", resetAndLoad);
  ["statusFilter", "riskFilter", "categoryFilter", "providerFilter"].forEach(id => $(id).onchange = resetAndLoad);
  document.querySelectorAll(".kpi").forEach(k => k.onclick = () => { $("statusFilter").value = k.dataset.status; resetAndLoad(); });
  setHtml($("categoryFilter"), html`<option value="">${t("admin.incidents.all_categories")}</option>${
    [...CAT_ORDER, "THREAT"].map(k => html`<option value="${k}">${catLabel(k)}</option>`)}`);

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

function applyData(data) {
  state.incidents = Array.isArray(data.incidents) ? data.incidents : [];
  state.incidentStats = data.stats || null;
  total = Number(data.total) || 0;
  state.resolutionCategories = data.resolution_categories || {};
  setHtml($("resolveCategory"), html`<option value="">${t("admin.case.choose")}</option>${
    Object.entries(state.resolutionCategories).map(([k, v]) => html`<option value="${k}">${v}</option>`)}`);
  const current = $("providerFilter").value;
  const providers = [...new Set([...(state.incidentStats?.providers || []), ...(current ? [current] : [])])].sort();
  setHtml($("providerFilter"), html`<option value="">${t("admin.incidents.all_providers")}</option>${
    providers.map(p => html`<option ${p === current ? "selected" : ""}>${p}</option>`)}`);
  $("exportCsv").href = `/api/admin/incidents.csv?${filterParams()}`;
}

export async function load() {
  $("refreshBtn").disabled = true; $("refreshBtn").textContent = t("common.loading");
  let failed = false;
  try {
    const data = await fetchPage(0, shown);
    applyData(data);
    lastSeenIncidentId = Number(state.incidentStats?.latest_id) || 0;
    setConnection(t("admin.connected"), true);
  } catch (err) {
    setConnection(err.message); state.incidents = []; failed = true;
    setHtml($("incidentRows"), html`<tr><td colspan="8" class="empty">${esc(t("admin.incidents.load_failed", { error: err.message }))}</td></tr>`);
  } finally {
    $("refreshBtn").disabled = false; $("refreshBtn").textContent = t("common.refresh");
    renderKpis(); if (!failed) renderIncidentRows(); updateHeroStats();
  }
}

async function loadMore() {
  $("moreBtn").disabled = true;
  try {
    const data = await fetchPage(state.incidents.length, PAGE);
    const known = new Set(state.incidents.map(x => x.id));
    state.incidents.push(...(data.incidents || []).filter(x => !known.has(x.id)));
    total = Number(data.total) || total;
    shown = state.incidents.length;
    renderIncidentRows();
  } catch (err) { NG.toast(err.message, "error"); }
  finally { $("moreBtn").disabled = false; }
}

/** Live view: new incidents appear without a manual refresh (main.js polls this while the tab is visible). */
export async function poll() {
  try {
    const data = await fetchPage(0, Math.max(shown, PAGE));
    const latest = Number(data.stats?.latest_id) || 0;
    const added = lastSeenIncidentId === null ? 0 : Math.max(0, latest - lastSeenIncidentId);
    lastSeenIncidentId = latest;
    applyData(data);
    renderKpis(); renderIncidentRows(); updateHeroStats();
    setConnection(t("admin.connected"), true);
    if (added) {
      NG.toast(tn("admin.incidents.new", added), "warn");
      loadIntelligence();
    }
  } catch (err) { setConnection(err.message); }
}

function renderKpis() {
  const s = state.incidentStats || {};
  $("kpiOpen").textContent = s.open ?? "—";
  $("kpiAck").textContent = s.acknowledged ?? "—";
  $("kpiInv").textContent = s.investigating ?? "—";
  $("kpiRes").textContent = s.resolved ?? "—";
  $("kpiMttr").textContent = t("admin.incidents.mttr", { value: s.mttr_seconds ? duration(s.mttr_seconds * 1000) : "—" });
  document.querySelectorAll(".kpi").forEach(k => k.classList.toggle("on", k.dataset.status === $("statusFilter").value));
}

function rowActions(x) {
  const b = (a, key, cls = "btn-outline") => html`<button class="btn btn-sm ${cls}" data-act="${a}" data-id="${esc(x.id)}">${esc(t(key))}</button>`;
  switch (x.status) {
    case "OPEN": return html`${b("ACKNOWLEDGE", "admin.btn.acknowledge")}${b("INVESTIGATE", "admin.btn.investigate")}${b("RESOLVE", "admin.btn.resolve")}`;
    case "ACKNOWLEDGED": return html`${b("INVESTIGATE", "admin.btn.investigate", "btn-primary")}${b("RESOLVE", "admin.btn.resolve")}`;
    case "INVESTIGATING": return html`${b("VIEW", "admin.btn.analysis", "btn-primary")}${b("RESOLVE", "admin.btn.resolve")}`;
    default: return b("VIEW", "admin.btn.view");
  }
}

function renderIncidentRows() {
  // Filtering, order (triage for open work) and paging are done by the server.
  const rows = state.incidents;
  const st = $("statusFilter").value;
  $("rowCount").textContent = tn("admin.incidents.count", total) + (total > rows.length ? t("admin.incidents.showing", { n: rows.length }) : "");
  $("moreRow").hidden = total <= rows.length;
  document.querySelectorAll(".kpi").forEach(k => k.classList.toggle("on", k.dataset.status === st));
  setHtml($("incidentRows"), rows.length ? rows.map(x => {
    const more = (x.categories || []).filter(c => c !== x.primary_category).length;
    const fromExtension = String(x.user_id || "").startsWith("team:");
    const src = t(fromExtension ? "admin.incidents.src_extension" : "admin.incidents.src_gateway",
                  { who: fromExtension ? String(x.user_id).slice(5) : x.user_id });
    return html`<tr data-id="${esc(x.id)}">
      <td><b>#${esc(x.id)}</b><small class="sub">${esc(src)}</small></td>
      <td><span class="tag ${esc(String(x.risk).toUpperCase())}">${esc(x.risk)}</span></td>
      <td>${esc(x.tool_name)}${x.content_type === "pdf" ? html` <span class="tag file" title="${esc(t("admin.incidents.pdf_title"))}">PDF</span>` : ""}</td>
      <td>${catChip(x.primary_category)}${more ? html`<small class="sub">${esc(t("admin.incidents.more", { n: more }))}</small>` : ""}</td>
      <td><span class="tag ${esc(String(x.action).toUpperCase())}">${esc(x.action)}</span>${x.action === "WARN" ? html`<small class="sub">${esc(t(x.user_confirmed_at ? "admin.incidents.warn_confirmed" : "admin.incidents.warn_not_confirmed"))}</small>` : ""}</td>
      <td title="${esc(formatDate(x.created_at))}">${esc(shortDate(x.created_at))}</td>
      <td><span class="tag st-${esc(x.status)}">${esc(statusLabel(x.status))}</span>${x.assigned_to ? html`<small class="sub">${esc(x.assigned_to)}</small>` : ""}</td>
      <td class="right actions">${rowActions(x)}</td></tr>`;
  }) : html`<tr><td colspan="8" class="empty">${esc(t(filterParams().toString() !== "status=ACTIVE" && filterParams().toString() ? "admin.incidents.none_filtered" : "admin.incidents.none"))}</td></tr>`);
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
  $("caseTitle").textContent = t("admin.case.title", { id }); $("caseTags").replaceChildren();
  setHtml($("caseBody"), html`<p class="muted">${esc(t("admin.case.loading"))}</p>`); $("caseActions").replaceChildren();
  $("resolveForm").hidden = true;
  if (!$("caseDialog").open) $("caseDialog").showModal();
  try {
    const data = await api(`/api/admin/incidents/${encodeURIComponent(id)}`);
    renderCase(data);
    if (resolve && data.incident.status !== "RESOLVED") { $("resolveForm").hidden = false; $("caseActions").replaceChildren(); $("resolveCategory").focus(); }
  } catch (err) { setHtml($("caseBody"), html`<p class="empty">${esc(err.message)}</p>`); }
}

function renderCaseActions() {
  const x = caseData?.incident; if (!x) return;
  setHtml($("caseActions"), rowActions(x));
  $("caseActions").querySelectorAll("button[data-act]").forEach(b => {
    if (b.dataset.act === "VIEW") { b.remove(); return; }
    b.onclick = async () => {
      if (b.dataset.act === "RESOLVE") { $("resolveForm").hidden = false; $("caseActions").replaceChildren(); $("resolveCategory").focus(); return; }
      await handleAction(b.dataset.act, x.id, b);
      if (b.dataset.act === "ACKNOWLEDGE") await openCase(x.id);
    };
  });
}

/** "Why was this decided?": the decision receipt (pipeline stages, finding types, rules; never values). */
function receiptHtml(receipt) {
  if (!Array.isArray(receipt) || !receipt.length) return html``;
  const line = r => {
    const facts = Object.entries(r).filter(([k]) => k !== "stage")
      .map(([k, v]) => html`${k}: <code>${Array.isArray(v) ? v.join(", ") || "—" : v}</code>`);
    const key = `admin.case.stage.${r.stage}`;
    return html`<li><b>${has(key) ? t(key) : r.stage}</b> ${htmlJoin(facts, " · ")}</li>`;
  };
  return html`<h4>${esc(t("admin.case.receipt"))}</h4><ol class="receipt">${receipt.map(line)}</ol>`;
}

function renderCase(data) {
  caseData = data;
  const x = data.incident, a = data.analysis;
  const L = key => esc(t(`admin.case.${key}`));
  $("caseEyebrow").textContent = t("admin.case.eyebrow", { source: a.source.toUpperCase() });
  setHtml($("caseTags"), html`<span class="tag ${esc(x.risk)}">${esc(x.risk)}</span> <span class="tag ${esc(x.action)}">${esc(x.action)}</span> <span class="tag st-${esc(x.status)}">${esc(statusLabel(x.status))}</span>`);
  const policyTag = a.provider_policy_status ? html`<span class="tag pol-${esc(a.provider_policy_status)}">${esc(a.provider_policy_status)}</span>` : html`<span class="muted">${L("not_in_inventory")}</span>`;
  const fx = a.findings.length ? a.findings.map(f => html`<tr class="static"><td><code>${esc(f.type)}</code></td><td>${catChip(f.category)}</td><td><span class="tag ${esc(String(f.severity).toUpperCase())}">${esc(f.severity)}</span></td><td>${f.policy_action ? policyTags(f.policy_action) : "—"}</td><td>${esc(f.count)}</td><td>${esc(f.detected_by)}</td></tr>`)
    : html`<tr class="static"><td colspan="6" class="empty">${L("no_findings")}</td></tr>`;
  const tl = [{ action: "DETECTED", analyst: "NexGuard", to_status: "OPEN", note: `${x.action} · ${x.risk}`, created_at: x.created_at }, ...data.activity];
  const warnConfirm = x.user_confirmed_at ? t("admin.case.yes_at", { when: formatDate(x.user_confirmed_at) }) : t("admin.case.no");
  const exposureOk = ["PSEUDONYMIZE", "REDACT", "BLOCK", "ALLOW"].includes(x.action) || (x.action === "WARN" && !x.user_confirmed_at);
  setHtml($("caseBody"), html`
    <div class="kv">
      <div><span>${L("provider")}</span><b>${esc(x.tool_name)}</b></div>
      <div><span>${L("provider_policy")}</span>${policyTag}</div>
      <div><span>${L("source")}</span><b>${esc(a.source)}</b>${x.content_type === "pdf" ? html`<small class="sub">${L("pdf_note")}</small>` : ""}</div>
      <div><span>${L("team_or_user")}</span><b>${esc(a.team_or_user)}</b></div>
      <div><span>${L("category")}</span>${catChip(a.primary_category)}</div>
      <div><span>${L("timestamp")}</span><b>${esc(formatDate(x.created_at))}</b></div>
      <div><span>${L("analyst")}</span><b>${esc(x.assigned_to || "—")}</b></div>
      <div><span>${L(x.action === "WARN" ? "user_confirmation" : "last_change")}</span><b>${esc(x.action === "WARN" ? warnConfirm : formatDate(x.status_updated_at))}</b></div>
    </div>
    ${(data.leak_sources || []).length ? html`<div class="callout warn"><b>${esc(t("admin.case.leak", { docs: data.leak_sources.map(d => d.label).join(", ") }))}</b></div>` : ""}
    ${data.install ? html`<div class="callout install-line"><span><b>${esc(t("admin.case.install", { uid: data.install.install_uid, team: data.install.team_label, version: data.install.extension_version || "—" }))}</b>
      ${data.install.revoked_at ? html`<small class="sub">${esc(t("admin.case.install_revoked", { when: formatDate(data.install.revoked_at) }))}</small>` : ""}</span>
      ${data.install.revoked_at ? "" : html`<button class="btn btn-sm btn-danger" id="caseRevokeInstall" type="button">${esc(t("admin.case.install_revoke"))}</button>`}</div>` : ""}
    <div class="callout ${exposureOk ? "ok" : "warn"}"><b>${L("exposure")}</b>${esc(a.data_exposure)}</div>
    <h4>${L("findings")}</h4>
    <div class="table-wrap"><table class="mini"><thead><tr>${["th_type", "th_category", "th_severity", "th_action", "th_count", "th_detected_by"].map(k => html`<th>${L(k)}</th>`)}</tr></thead><tbody>${fx}</tbody></table></div>
    ${receiptHtml(x.decision)}
    <h4>${L("correlation")}</h4>
    <div class="kv three">
      <div><span>${L("same_provider")}</span><b>${a.related.same_provider_24h}</b></div>
      ${data.investigation_id ? html`<div><span>${L("same_source")}</span><b>${a.related.same_source_24h}</b></div>
      <div><span>${L("same_source_open")}</span><b>${a.related.same_source_open}</b></div>` : ""}
    </div>
    <p class="muted">${data.investigation_id ? esc(t("admin.case.person_unlocked", { id: data.investigation_id })) : L("person_locked")}</p>
    <h4>${L("recommendations")}</h4>
    <ul class="recs">${a.recommendations.length ? a.recommendations.map(r => html`<li>${esc(r)}</li>`) : html`<li>—</li>`}</ul>
    ${x.status === "RESOLVED" ? html`<div class="callout ok"><b>${esc(t("admin.case.resolution", { category: state.resolutionCategories[x.resolution_category] || x.resolution_category || "" }))}</b>${esc(x.resolution_note || "")}</div>` : ""}
    <h4>${L("timeline")}</h4>
    <ol class="timeline">${tl.map(e => html`<li><b>${esc(e.action === "DETECTED" ? t("admin.case.detected") : actionLabel(e.action))}</b> → ${esc(statusLabel(e.to_status))} <span class="muted">· ${esc(e.analyst)} · ${esc(formatDate(e.created_at))}</span>${e.note && e.action !== "DETECTED" ? html`<p>${esc(e.note)}</p>` : ""}</li>`)}</ol>
    <p class="privacy-line">${esc(a.privacy_note)}</p>`);
  renderCaseActions();
  const revoke = document.getElementById("caseRevokeInstall");
  if (revoke) revoke.onclick = () => revokeInstall(data.install, x.id);
}

/** Revoke the extension install that reported this incident (e.g. a stolen or misused browser). */
async function revokeInstall(install, incidentId) {
  const ok = await NG.confirmDialog(t("admin.case.install_confirm", { uid: install.install_uid, team: install.team_label }),
    { title: t("admin.case.install_confirm_title"), ok: t("admin.case.install_revoke"), danger: true });
  if (!ok) return;
  try {
    await api(`/api/admin/installs/${encodeURIComponent(install.id)}/revoke`,
      { json: { reason: t("admin.case.install_reason", { id: incidentId }) } });
    NG.toast(t("admin.case.install_done"), "ok");
    await openCase(incidentId);
  } catch (err) { NG.toast(err.message, "error"); }
}

export default { id: "investigations", init, load };
