/* Admin Console section: the DLP policy in force + policy versions (draft, what-if, canary, activate, rollback). */
import { $, esc, NG, t } from "/assets/app.js";
import { api, policyTags } from "./core.js";

const ACTIONS = ["BLOCK", "WARN", "WARN_REDACT", "REDACT", "ALLOW"];
const STRICT = { ALLOW: 0, REDACT: 1, WARN_REDACT: 2, WARN: 3, BLOCK: 4 };
let current = null;

function host() {
  let el = document.getElementById("policyVersions");
  if (!el) {
    el = document.createElement("div");
    el.id = "policyVersions";
    el.className = "policy-versions";
    $("policyRows").closest("section").append(el);
  }
  return el;
}

export async function load() {
  try {
    current = await api("/api/admin/policy");
    $("policyRows").innerHTML = current.rows.map(r => `<tr class="static">
      <td>${esc(r.category)}</td>
      <td><div class="chips">${r.type_labels.map(l => `<span>${esc(l)}</span>`).join("")}</div></td>
      <td class="act">${policyTags(r.action)}</td>
      <td>${esc(r.why)}</td></tr>`).join("");
    await loadVersions();
  } catch (err) { $("policyRows").innerHTML = `<tr class="static"><td colspan="4" class="empty">${esc(err.message)}</td></tr>`; }
}

async function loadVersions() {
  const data = await api("/api/admin/policy/versions");
  const rows = data.versions.map(v => `<tr class="static">
      <td>v${esc(v.id)}</td><td><span class="tag st-${esc(v.state)}">${esc(t(`admin.pv.state.${v.state}`))}</span>
        ${v.state === "canary" ? `<small class="sub">${esc((v.canary_teams || []).join(", "))}</small>` : ""}</td>
      <td>${esc(v.note || "—")}</td><td><code>${esc(v.fingerprint)}</code></td>
      <td class="pv-actions">${buttons(v)}</td></tr>`).join("")
    || `<tr class="static"><td colspan="5" class="empty">${esc(t("admin.pv.none"))}</td></tr>`;
  host().innerHTML = `
    <h4>${esc(t("admin.pv.title"))} <small class="sub">${esc(t("admin.pv.in_force", { version: data.in_force }))}</small></h4>
    <div class="table-wrap"><table class="mini"><thead><tr>
      <th>#</th><th>${esc(t("admin.pv.th_state"))}</th><th>${esc(t("admin.pv.th_note"))}</th>
      <th>${esc(t("admin.pv.th_fingerprint"))}</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>
    <div id="pvSim" class="callout" hidden></div>
    <details class="pv-editor"><summary>${esc(t("admin.pv.new_draft"))}</summary>${editor()}</details>`;
  host().querySelectorAll("[data-pv]").forEach(b => { b.onclick = () => act(b.dataset.pv, Number(b.dataset.id)); });
  const save = document.getElementById("pvSave");
  if (save) save.onclick = saveDraft;
}

function buttons(v) {
  const b = (action, key, cls = "") => `<button type="button" class="btn btn-sm ${cls}" data-pv="${action}" data-id="${esc(v.id)}">${esc(t(key))}</button>`;
  if (v.state === "draft") return b("simulate", "admin.pv.simulate") + b("canary", "admin.pv.canary") + b("activate", "admin.pv.activate", "btn-primary");
  if (v.state === "canary") return b("simulate", "admin.pv.simulate") + b("activate", "admin.pv.activate", "btn-primary");
  if (v.state === "retired") return b("rollback", "admin.pv.rollback");
  return "";
}

function editor() {
  const floors = current.floors || {};
  const lines = Object.entries(current.rules).map(([type, action]) => {
    const allowed = ACTIONS.filter(a => !floors[type] || STRICT[a] >= STRICT[floors[type]]);
    return `<label class="pv-rule"><span>${esc(current.labels[type] || type)} <code>${esc(type)}</code></span>
      <select data-type="${esc(type)}" data-was="${esc(action)}">${allowed.map(a => `<option ${a === action ? "selected" : ""}>${a}</option>`).join("")}</select></label>`;
  }).join("");
  return `<div class="pv-rules">${lines}</div>
    <label class="pv-note">${esc(t("admin.pv.th_note"))} <input id="pvNote" maxlength="300"></label>
    <button type="button" class="btn btn-primary" id="pvSave">${esc(t("admin.pv.save_draft"))}</button>`;
}

async function saveDraft() {
  const changes = {};
  host().querySelectorAll("select[data-type]").forEach(s => { if (s.value !== s.dataset.was) changes[s.dataset.type] = s.value; });
  try {
    await api("/api/admin/policy/versions", { method: "POST", body: { changes, note: document.getElementById("pvNote").value || null } });
    NG.toast(t("admin.pv.saved"), "ok");
    await loadVersions();
  } catch (err) { NG.toast(err.message, "error"); }
}

async function act(action, id) {
  try {
    if (action === "simulate") {
      const r = await api(`/api/admin/policy/versions/${id}/simulate?days=30`);
      const box = document.getElementById("pvSim");
      box.hidden = false;
      box.innerHTML = `<b>${esc(t("admin.pv.sim_result", { id, changed: r.changed, incidents: r.incidents, stricter: r.stricter, looser: r.looser }))}</b>
        ${Object.entries(r.transitions).map(([k, n]) => `<span class="tag">${esc(k)} · ${esc(n)}</span>`).join(" ")}`;
      return;
    }
    if (action === "canary") {
      const teams = (window.prompt(t("admin.pv.canary_teams")) || "").split(",").map(s => s.trim()).filter(Boolean);
      if (!teams.length) return;
      await api(`/api/admin/policy/versions/${id}/canary`, { method: "POST", body: { teams } });
    } else {
      if (!await NG.confirmDialog(t(`admin.pv.confirm_${action}`, { id }))) return;
      await api(`/api/admin/policy/versions/${id}/${action}`, { method: "POST", body: {} });
    }
    NG.toast(t("admin.pv.done"), "ok");
    await load();
  } catch (err) { NG.toast(err.message, "error"); }
}

export default { id: "dlp-policy", load };
