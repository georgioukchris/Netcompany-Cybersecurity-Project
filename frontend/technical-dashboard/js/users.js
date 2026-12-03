/* Admin Console section: user accounts, invitations and the account activity log. */
import { $, esc, NG, t, has, formatDate, shortDate, html, setHtml } from "/assets/app.js";
import { api } from "./core.js";
import { mountAccountPanel } from "/assets/account-panel.js";

let users = [], meId = null;
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]{2,}$/;

/** Catalog text with {email} shown in bold; every part is escaped. */
function withEmail(key, email, params = {}) {
  const [before, after = ""] = t(key, params).split("{email}");
  return html`${esc(before)}<b>${esc(email)}</b>${esc(after)}`;
}

export function init() {
  ["userSearch", "userStatusFilter", "userRoleFilter"].forEach(id => $(id).addEventListener("input", render));
  $("refreshUsersBtn").onclick = load;
  $("inviteForm").addEventListener("submit", invite);
}

export async function load() {
  mountAccountPanel($("myAccount"));
  try {
    const data = await api("/api/admin/users");
    users = data.users; meId = data.me;
    $("inviteHint").textContent = t(data.mail_configured ? "admin.users.hint_mail" : "admin.users.hint_no_mail", { hours: data.invite_hours });
    render();
    setHtml($("acctLog"), data.activity.length ? data.activity.map(a => html`<li><span class="act">${esc(has(`admin.users.act.${a.action}`) ? t(`admin.users.act.${a.action}`) : a.action)}</span>
      <span><b>${esc(a.target_email)}</b>${a.detail ? html` · ${esc(a.detail)}` : ""} <span class="muted">${esc(t("admin.by", { who: a.actor }))}</span></span>
      <time>${esc(formatDate(a.created_at))}</time></li>`) : html`<li class="muted">${esc(t("admin.users.no_activity"))}</li>`);
  } catch (err) {
    setHtml($("userRows"), html`<tr class="static"><td colspan="6" class="empty">${esc(err.message)}</td></tr>`);
  }
}

function render() {
  const q = $("userSearch").value.trim().toLowerCase(), st = $("userStatusFilter").value, role = $("userRoleFilter").value;
  const rows = users.filter(u => (!st || u.status === st) && (!role || u.role === role) &&
    (!q || `${u.name} ${u.email}`.toLowerCase().includes(q)));
  $("usersTotal").textContent = users.length;
  $("usersAdmins").textContent = users.filter(u => u.role === "admin" && u.status !== "disabled").length;
  $("usersInvited").textContent = users.filter(u => u.status === "invited").length;
  $("usersDisabled").textContent = users.filter(u => u.status === "disabled").length;
  $("userCount").textContent = t("admin.users.count", { shown: rows.length, total: users.length });
  const L = key => esc(t(`admin.users.${key}`));
  setHtml($("userRows"), rows.length ? rows.map(u => {
    const me = u.id === meId;
    const invite = u.status === "invited" && u.invite_expires_at
      ? html`<small class="sub">${new Date(u.invite_expires_at) < new Date() ? L("invite_expired") : esc(t("admin.users.invite_expires", { when: shortDate(u.invite_expires_at) }))}</small>` : "";
    const actions = me ? html`<span class="muted">—</span>` : [
      u.status === "invited" ? html`<button class="btn btn-sm btn-outline" data-uact="invite" data-id="${u.id}">${L("btn_reinvite")}</button>` : "",
      u.status === "disabled" ? html`<button class="btn btn-sm btn-outline" data-uact="enable" data-id="${u.id}">${L("btn_enable")}</button>`
                              : html`<button class="btn btn-sm btn-outline" data-uact="disable" data-id="${u.id}">${L("btn_disable")}</button>`,
      u.mfa ? html`<button class="btn btn-sm btn-outline" data-uact="mfa" data-id="${u.id}">${L("btn_mfa_reset")}</button>` : "",
      html`<a class="btn btn-sm btn-outline" download href="/api/admin/users/${u.id}/export" title="${L("export_title")}">${L("btn_export")}</a>`,
      html`<button class="btn btn-sm btn-danger" data-uact="delete" data-id="${u.id}" aria-label="${esc(t("admin.users.delete_label", { email: u.email }))}">${L("btn_delete")}</button>`,
    ];
    return html`<tr class="static" data-user="${u.id}">
      <td class="u-who"><b>${esc(u.name)}${me ? html`<span class="me">${L("me")}</span>` : ""}</b><small>${esc(u.email)}</small></td>
      <td><select data-role="${u.id}" ${me ? html`disabled title="${L("own_role")}"` : ""} aria-label="${esc(t("admin.users.role_label", { email: u.email }))}">
        <option value="user" ${u.role === "user" ? "selected" : ""}>${esc(t("common.role_user"))}</option>
        <option value="admin" ${u.role === "admin" ? "selected" : ""}>${esc(t("common.role_admin"))}</option></select></td>
      <td><span class="tag u-${esc(u.status)}">${esc(has(`admin.users.status.${u.status}`) ? t(`admin.users.status.${u.status}`) : u.status)}</span>${invite}</td>
      <td class="methods">${u.password ? html`<span>${L("method_password")}</span>` : html`<span class="muted">—</span>`}${u.mfa ? html`<span class="mfa-on">${L("method_mfa")}</span>` : ""}</td>
      <td>${u.last_login_at ? esc(shortDate(u.last_login_at)) : html`<span class="muted">${L("never")}</span>`}</td>
      <td class="right actions">${actions}</td></tr>`;
  }) : html`<tr class="static"><td colspan="6" class="empty">${L("none_filtered")}</td></tr>`);
  document.querySelectorAll("#userRows select[data-role]").forEach(sel => sel.onchange = () => changeRole(sel));
  document.querySelectorAll("#userRows button[data-uact]").forEach(b => b.onclick = () => userAction(b.dataset.uact, Number(b.dataset.id), b));
}

function inviteResult(markup, kind) {
  const el = $("inviteResult");
  el.className = `invite-result ${kind}`; setHtml(el, markup); el.hidden = false;
  const copy = el.querySelector("[data-copylink]");
  if (copy) copy.onclick = async () => {
    const input = el.querySelector("input"); input.select();
    try { await navigator.clipboard.writeText(input.value); copy.textContent = t("admin.users.copied"); }
    catch { NG.toast(t("common.copy_blocked"), "warn"); }
  };
}

function inviteOutcome(email, data) {
  if (data.invite_sent) return inviteResult(withEmail("admin.users.invite_sent", email, { hours: data.invite_hours }), "ok");
  inviteResult(html`${withEmail("admin.users.invite_link", email, { hours: data.invite_hours })}
    <div class="link-row"><input readonly value="${esc(data.invite_link)}" aria-label="${esc(t("admin.users.invite_link_label"))}"><button type="button" class="btn btn-sm btn-primary" data-copylink>${esc(t("admin.users.copy"))}</button></div>`, "warn");
}

async function invite(e) {
  e.preventDefault();
  const email = $("inviteEmail").value.trim(), name = $("inviteName").value.trim(), role = $("inviteRole").value;
  const bad = !EMAIL_RE.test(email);
  $("inviteEmail").setAttribute("aria-invalid", String(bad));
  if (bad) { inviteResult(esc(t("admin.users.bad_email")), "err"); $("inviteEmail").focus(); return; }
  if (role === "admin" && !await NG.confirmDialog(t("admin.users.confirm_new_admin", { email }), { title: t("admin.users.confirm_new_admin_title"), ok: t("admin.users.confirm_new_admin_ok") })) return;
  const btn = $("inviteBtn"); btn.disabled = true;
  try {
    const data = await api("/api/admin/users", { json: { email, name, role } });
    inviteOutcome(data.user.email, data);
    $("inviteForm").reset();
    await load();
  } catch (err) {
    inviteResult(esc(err.message), "err");
  } finally { btn.disabled = false; }
}

async function changeRole(sel) {
  const u = users.find(x => x.id === Number(sel.dataset.role));
  const to = sel.value;
  if (to === "admin" && !await NG.confirmDialog(t("admin.users.confirm_role", { email: u.email }), { title: t("admin.users.confirm_role_title"), ok: t("admin.users.confirm_role_ok") })) { sel.value = u.role; return; }
  sel.disabled = true;
  try { await api(`/api/admin/users/${u.id}`, { method: "PATCH", json: { role: to } }); }
  catch (err) { NG.toast(err.message, "error"); }
  await load();
}

async function userAction(act, id, btn) {
  const u = users.find(x => x.id === id);
  if (act === "disable" || act === "delete" || act === "mfa") {
    const ok = await NG.confirmDialog(t(`admin.users.confirm_${act}`, { email: u.email }),
      { title: t(`admin.users.confirm_${act}_title`), ok: t(`admin.users.btn_${act}`), danger: true });
    if (!ok) return;
  }
  btn.disabled = true;
  try {
    if (act === "invite") {
      inviteOutcome(u.email, await api(`/api/admin/users/${id}/invite`, { method: "POST" }));
      $("inviteResult").scrollIntoView({ behavior: "smooth", block: "center" });
    } else if (act === "mfa") {
      await api(`/api/admin/users/${id}/mfa-reset`, { method: "POST" });
    } else if (act === "delete") {
      await api(`/api/admin/users/${id}`, { method: "DELETE" });
    } else {
      await api(`/api/admin/users/${id}`, { method: "PATCH", json: { disabled: act === "disable" } });
    }
  } catch (err) { NG.toast(err.message, "error"); }
  await load();
}

export default { id: "users", init, load };
