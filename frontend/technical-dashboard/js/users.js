/* Admin Console: user accounts and invitations.
 * Loaded after /assets/app.js ($, esc, formatDate, shortDate, NG) and js/core.js. */
"use strict";

// ===================== Users: registration by email & access =====================
let users = [], meId = null;
const USER_STATUS = { active: "Ενεργός", invited: "Εκκρεμεί πρόσκληση", disabled: "Απενεργοποιημένος" };
const ACCOUNT_ACT = { CREATE: "ΕΓΓΡΑΦΗ", INVITE: "ΠΡΟΣΚΛΗΣΗ", ACTIVATE: "ΕΝΕΡΓΟΠΟΙΗΣΗ", ROLE: "ΡΟΛΟΣ",
  DISABLE: "ΑΠΕΝΕΡΓΟΠΟΙΗΣΗ", ENABLE: "ΕΠΑΝΕΝΕΡΓΟΠΟΙΗΣΗ", DELETE: "ΔΙΑΓΡΑΦΗ", RENAME: "ΟΝΟΜΑ" };

async function loadUsers() {
  try {
    const data = await api("/api/admin/users");
    users = data.users; meId = data.me;
    $("inviteHint").textContent = data.mail_configured
      ? `Θα σταλεί email πρόσκλησης που ισχύει ${data.invite_hours} ώρες.`
      : `Δεν έχει ρυθμιστεί αποστολή email (SMTP): θα πάρεις σύνδεσμο πρόσκλησης (${data.invite_hours} ώρες) να τον στείλεις εσύ.`;
    renderUsers();
    $("acctLog").innerHTML = data.activity.length ? data.activity.map(a => `<li><span class="act">${esc(ACCOUNT_ACT[a.action] || a.action)}</span>
      <span><b>${esc(a.target_email)}</b>${a.detail ? ` · ${esc(a.detail)}` : ""} <span class="muted">από ${esc(a.actor)}</span></span>
      <time>${esc(formatDate(a.created_at))}</time></li>`).join("") : '<li class="muted">Δεν υπάρχουν ακόμα ενέργειες.</li>';
  } catch (err) {
    $("userRows").innerHTML = `<tr class="static"><td colspan="6" class="empty">${esc(err.message)}</td></tr>`;
  }
}
function renderUsers() {
  const q = $("userSearch").value.trim().toLowerCase(), st = $("userStatusFilter").value, role = $("userRoleFilter").value;
  const rows = users.filter(u => (!st || u.status === st) && (!role || u.role === role) &&
    (!q || `${u.name} ${u.email}`.toLowerCase().includes(q)));
  $("usersTotal").textContent = users.length;
  $("usersAdmins").textContent = users.filter(u => u.role === "admin" && u.status !== "disabled").length;
  $("usersInvited").textContent = users.filter(u => u.status === "invited").length;
  $("usersDisabled").textContent = users.filter(u => u.status === "disabled").length;
  $("userCount").textContent = `${rows.length} από ${users.length} χρήστες`;
  $("userRows").innerHTML = rows.length ? rows.map(u => {
    const me = u.id === meId;
    const methods = u.password ? ["Κωδικός"] : [];
    const invite = u.status === "invited" && u.invite_expires_at
      ? `<small class="sub">${new Date(u.invite_expires_at) < new Date() ? "η πρόσκληση έληξε" : `λήγει ${esc(shortDate(u.invite_expires_at))}`}</small>` : "";
    const actions = me ? '<span class="muted">—</span>' : [
      u.status === "invited" ? `<button class="btn btn-sm btn-outline" data-uact="invite" data-id="${u.id}">✉ Νέα πρόσκληση</button>` : "",
      u.status === "disabled" ? `<button class="btn btn-sm btn-outline" data-uact="enable" data-id="${u.id}">Ενεργοποίηση</button>`
                              : `<button class="btn btn-sm btn-outline" data-uact="disable" data-id="${u.id}">Απενεργοποίηση</button>`,
      `<button class="btn btn-sm btn-danger" data-uact="delete" data-id="${u.id}" aria-label="Διαγραφή ${esc(u.email)}">Διαγραφή</button>`
    ].join("");
    return `<tr class="static" data-user="${u.id}">
      <td class="u-who"><b>${esc(u.name)}${me ? '<span class="me">ΕΣΥ</span>' : ""}</b><small>${esc(u.email)}</small></td>
      <td><select data-role="${u.id}" ${me ? "disabled title=\"Δεν αλλάζεις τον δικό σου ρόλο\"" : ""} aria-label="Ρόλος ${esc(u.email)}">
        <option value="user" ${u.role === "user" ? "selected" : ""}>Χρήστης</option>
        <option value="admin" ${u.role === "admin" ? "selected" : ""}>Διαχειριστής</option></select></td>
      <td><span class="tag u-${esc(u.status)}">${esc(USER_STATUS[u.status] || u.status)}</span>${invite}</td>
      <td class="methods">${methods.length ? methods.map(m => `<span>${m}</span>`).join("") : '<span class="muted">—</span>'}</td>
      <td>${u.last_login_at ? esc(shortDate(u.last_login_at)) : '<span class="muted">ποτέ</span>'}</td>
      <td class="right actions">${actions}</td></tr>`;
  }).join("") : '<tr class="static"><td colspan="6" class="empty">Κανένας χρήστης με αυτά τα φίλτρα.</td></tr>';
  document.querySelectorAll("#userRows select[data-role]").forEach(sel => sel.onchange = () => changeRole(sel));
  document.querySelectorAll("#userRows button[data-uact]").forEach(b => b.onclick = () => userAction(b.dataset.uact, Number(b.dataset.id), b));
}
["userSearch", "userStatusFilter", "userRoleFilter"].forEach(id => $(id).addEventListener("input", renderUsers));
$("refreshUsersBtn").onclick = loadUsers;

function inviteResult(html, kind) {
  const el = $("inviteResult");
  el.className = `invite-result ${kind}`; el.innerHTML = html; el.hidden = false;
  const copy = el.querySelector("[data-copylink]");
  if (copy) copy.onclick = async () => {
    const input = el.querySelector("input"); input.select();
    try { await navigator.clipboard.writeText(input.value); copy.textContent = "✓ Αντιγράφηκε"; } catch { NG.toast("Η αντιγραφή δεν επιτρέπεται: επίλεξε τον σύνδεσμο και πάτα Ctrl+C.", "warn"); }
  };
}
function inviteOutcome(email, data) {
  if (data.invite_sent) return inviteResult(`✉ Στάλθηκε email πρόσκλησης στο <b>${esc(email)}</b>. Ισχύει ${data.invite_hours} ώρες.`, "ok");
  inviteResult(`Ο λογαριασμός <b>${esc(email)}</b> είναι έτοιμος, αλλά δεν έχει ρυθμιστεί αποστολή email (SMTP).
    Στείλε του αυτόν τον σύνδεσμο (ισχύει ${data.invite_hours} ώρες, μία χρήση). Δίνει πρόσβαση στον λογαριασμό, οπότε στείλ' τον μόνο στον ίδιο:
    <div class="link-row"><input readonly value="${esc(data.invite_link)}" aria-label="Σύνδεσμος πρόσκλησης"><button type="button" class="btn btn-sm btn-primary" data-copylink>Αντιγραφή</button></div>`, "warn");
}

$("inviteForm").addEventListener("submit", async e => {
  e.preventDefault();
  const email = $("inviteEmail").value.trim(), name = $("inviteName").value.trim(), role = $("inviteRole").value;
  const bad = !/^[^@\s]+@[^@\s]+\.[^@\s]{2,}$/.test(email);
  $("inviteEmail").setAttribute("aria-invalid", String(bad));
  if (bad) { inviteResult("Γράψε ένα έγκυρο email.", "err"); $("inviteEmail").focus(); return; }
  if (role === "admin" && !await NG.confirmDialog(`Ο/Η ${email} θα έχει πλήρη πρόσβαση στο Admin Console.`, { title: "Νέος διαχειριστής", ok: "Πρόσκληση ως διαχειριστής" })) return;
  const btn = $("inviteBtn"); btn.disabled = true;
  try {
    const data = await api("/api/admin/users", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ email, name, role }) });
    inviteOutcome(data.user.email, data);
    $("inviteForm").reset();
    await loadUsers();
  } catch (err) {
    inviteResult(esc(err.message), "err");
  } finally { btn.disabled = false; }
});

async function changeRole(sel) {
  const u = users.find(x => x.id === Number(sel.dataset.role));
  const to = sel.value;
  if (to === "admin" && !await NG.confirmDialog(`Ο/Η ${u.email} θα γίνει διαχειριστής με πλήρη πρόσβαση.`, { title: "Αλλαγή ρόλου", ok: "Ορισμός ως διαχειριστής" })) { sel.value = u.role; return; }
  sel.disabled = true;
  try {
    await api(`/api/admin/users/${u.id}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ role: to }) });
  } catch (err) { NG.toast(err.message, "error"); }
  await loadUsers();
}
async function userAction(act, id, btn) {
  const u = users.find(x => x.id === id);
  const ask = { disable: { title: "Απενεργοποίηση", text: `Ο/Η ${u.email} θα αποσυνδεθεί αμέσως από κάθε συσκευή.`, ok: "Απενεργοποίηση" },
                delete: { title: "Οριστική διαγραφή", text: `Ο λογαριασμός ${u.email} θα διαγραφεί. Τα περιστατικά του παραμένουν στο ιστορικό.`, ok: "Διαγραφή" } }[act];
  if (ask && !await NG.confirmDialog(ask.text, { title: ask.title, ok: ask.ok, danger: true })) return;
  btn.disabled = true;
  try {
    if (act === "invite") {
      const data = await api(`/api/admin/users/${id}/invite`, { method: "POST" });
      inviteOutcome(u.email, data);
      $("inviteResult").scrollIntoView({ behavior: "smooth", block: "center" });
    } else if (act === "delete") {
      await api(`/api/admin/users/${id}`, { method: "DELETE" });
    } else {
      await api(`/api/admin/users/${id}`, { method: "PATCH", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ disabled: act === "disable" }) });
    }
  } catch (err) { NG.toast(err.message, "error"); }
  await loadUsers();
}
