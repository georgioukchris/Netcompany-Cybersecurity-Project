/* Admin Console section: honeytokens (decoy values in confidential documents) and their hits. */
import { $, esc, NG, t, has, formatDate, shortDate, num, html, setHtml } from "/assets/app.js";
import { api } from "./core.js";
import { openCase } from "./incidents.js";

let tokens = [];
const typeLabel = type => t(`admin.honey.type.${type}`);

export function init() {
  $("refreshHoneyBtn").onclick = load;
  $("honeyForm").addEventListener("submit", create);
  $("alertTestBtn").onclick = testAlert;
}

/** Alert channels: names only (the server never returns addresses or URLs). A new channel in
 *  alerts.py shows up here by itself; its label comes from admin.alerts.channel.<name> if present. */
async function loadAlerts() {
  try {
    const data = await api("/api/admin/alerts");
    const label = name => (has(`admin.alerts.channel.${name}`) ? t(`admin.alerts.channel.${name}`) : name);
    const any = data.channels.some(c => c.configured);
    setHtml($("alertChannels"), any
      ? data.channels.map(c => html`<span class="${c.configured ? "on" : ""}">${esc(t(c.configured ? "admin.alerts.on" : "admin.alerts.off", { name: label(c.name) }))}</span>`)
      : html`<span>${esc(t("admin.alerts.none"))}</span>`);
    $("alertTestBtn").hidden = !any;
  } catch (err) { $("alertChannels").textContent = err.message; }
}

async function testAlert() {
  try {
    await api("/api/admin/alerts/test", { method: "POST" });
    NG.toast(t("admin.alerts.sent"), "success");
  } catch (err) { NG.toast(err.message, "warn"); }
}

export async function load() {
  loadAlerts();
  try {
    const data = await api("/api/admin/honeytokens");
    tokens = data.honeytokens || [];
    renderMetrics(data.hits || []);
    renderHits(data.hits || []);
    renderTokens();
  } catch (err) {
    setHtml($("honeyRows"), html`<tr class="static"><td colspan="7" class="empty">${esc(err.message)}</td></tr>`);
  }
}

function renderMetrics(hits) {
  $("honeyActive").textContent = num(tokens.filter(x => !x.revoked_at).length);
  $("honeyLeaked").textContent = num(tokens.filter(x => x.hits > 0).length);
  $("honeyHitsTotal").textContent = num(tokens.reduce((n, x) => n + x.hits, 0));
  $("honeyLast").textContent = hits.length ? shortDate(hits[0].observed_at) : t("admin.honey.never");
}

function renderHits(hits) {
  setHtml($("honeyHits"), hits.length ? hits.map(h => html`<li class="hit" data-incident="${esc(h.incident_id ?? "")}">
      <span class="act">${esc(typeLabel(h.token_type))}</span>
      <span><b>${esc(t("admin.honey.hit_line", { label: h.label, provider: h.provider }))}</b>
        <span class="muted">${esc(t("admin.honey.hit_source", { source: String(h.source || "").replace(/^team:/, ""), incident: h.incident_id ?? "—" }))}</span></span>
      <time>${esc(formatDate(h.observed_at))}</time></li>`)
    : html`<li class="muted">${esc(t("admin.honey.no_hits"))}</li>`);
  $("honeyHits").querySelectorAll("li[data-incident]").forEach(li => {
    const id = Number(li.dataset.incident);
    if (id) { li.tabIndex = 0; li.onclick = () => openCase(id); li.onkeydown = e => { if (e.key === "Enter") openCase(id); }; }
  });
}

function renderTokens() {
  setHtml($("honeyRows"), tokens.length ? tokens.map(x => html`<tr class="static${x.hits ? " leaked" : ""}">
      <td><b>${esc(x.label)}</b><small class="sub">${esc(t("admin.by", { who: x.created_by }))}</small></td>
      <td>${esc(typeLabel(x.token_type))}</td>
      <td><code>${esc(x.value_hint)}</code></td>
      <td>${x.hits ? html`<span class="tag BLOCK">${num(x.hits)}</span>` : "0"}</td>
      <td>${esc(x.last_hit_at ? shortDate(x.last_hit_at) : t("admin.honey.never"))}</td>
      <td><span class="tag ${x.revoked_at ? "st-RESOLVED" : "ALLOW"}">${esc(t(x.revoked_at ? "admin.honey.revoked" : "admin.honey.active"))}</span></td>
      <td class="right">${x.revoked_at ? "" : html`<button class="btn btn-sm btn-outline" data-revoke="${esc(x.id)}">${esc(t("admin.honey.revoke"))}</button>`}</td></tr>`)
    : html`<tr class="static"><td colspan="7" class="empty">${esc(t("admin.honey.none"))}</td></tr>`);
  $("honeyRows").querySelectorAll("button[data-revoke]").forEach(b => b.onclick = () => revoke(Number(b.dataset.revoke), b));
}

function showResult(markup, kind) {
  const el = $("honeyResult");
  el.className = `invite-result ${kind}`; setHtml(el, markup); el.hidden = false;
  const copy = el.querySelector("[data-copyvalue]");
  if (copy) copy.onclick = async () => {
    const input = el.querySelector("input"); input.select();
    try { await navigator.clipboard.writeText(input.value); copy.textContent = t("admin.users.copied"); }
    catch { NG.toast(t("common.copy_blocked"), "warn"); }
  };
}

async function create(e) {
  e.preventDefault();
  const label = $("honeyLabel").value.trim(), type = $("honeyType").value;
  $("honeyLabel").setAttribute("aria-invalid", String(label.length < 3));
  if (label.length < 3) { showResult(esc(t("admin.honey.bad_label")), "err"); $("honeyLabel").focus(); return; }
  $("honeyBtn").disabled = true;
  try {
    const d = await api("/api/admin/honeytokens", { json: { token_type: type, label } });
    // The value exists only in this answer: shown once, never stored by the page.
    showResult(html`${esc(t("admin.honey.created", { label: d.honeytoken.label }))}
      <div class="link-row"><input readonly value="${esc(d.value)}" aria-label="${esc(t("admin.honey.value_label"))}"><button type="button" class="btn btn-sm btn-primary" data-copyvalue>${esc(t("admin.users.copy"))}</button></div>`, "warn");
    $("honeyForm").reset();
    await load();
  } catch (err) {
    showResult(esc(err.message), "err");
  } finally { $("honeyBtn").disabled = false; }
}

async function revoke(id, btn) {
  const x = tokens.find(token => token.id === id);
  const ok = await NG.confirmDialog(t("admin.honey.confirm_revoke", { label: x.label, type: typeLabel(x.token_type) }),
    { title: t("admin.honey.confirm_revoke_title"), ok: t("admin.honey.revoke"), danger: true });
  if (!ok) return;
  btn.disabled = true;
  try { await api(`/api/admin/honeytokens/${encodeURIComponent(id)}/revoke`, { method: "POST" }); }
  catch (err) { NG.toast(err.message, "error"); }
  await load();
}

export default { id: "honeytokens", init, load };
