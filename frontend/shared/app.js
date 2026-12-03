/* NexGuard shared front-end helpers (ES module, served at /assets/app.js).
 *
 *   import { $, html, setHtml, NG } from "/assets/app.js";
 *
 * What every page used to copy: DOM / escaping / date helpers, the API client (session cookie,
 * 401 -> login), the signed-in session, logout, toasts, the confirm dialog and polling.
 * Texts come from the i18n catalog (/assets/i18n.js). Nothing here is page-specific.
 */
import { t, locale } from "/assets/i18n.js";

export { t, tn, has, locale, initI18n, translate } from "/assets/i18n.js";

export const $ = id => document.getElementById(id);

// ---------------------------------------------------------------- safe HTML
// Markup is built only with the html`...` tag: every interpolated value is escaped unless it is itself
// html`...` (or esc()); arrays are joined. The result can be put into the page only with setHtml(), the
// single place that writes innerHTML, through the "nexguard-html" Trusted Types policy. The CSP
// (require-trusted-types-for 'script') makes the browser refuse any other string-to-HTML assignment, so a
// forgotten escape cannot become script.
const RAW = Symbol("safe-html");
class SafeHtml {
  constructor(s) { this[RAW] = s; }
  toString() { return this[RAW]; }
}
const escText = value => String(value ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const part = v => v instanceof SafeHtml ? v[RAW] : Array.isArray(v) ? v.map(part).join("")
  : v === null || v === undefined || v === false ? "" : escText(v);
/** Escaped text, usable inside html`...` (kept for readability; html`` escapes plain values anyway). */
export const esc = value => value instanceof SafeHtml ? value : new SafeHtml(escText(value));
/** Tagged template: markup from the literal, every ${value} escaped (html`` / esc() values and arrays of them kept). */
export function html(strings, ...values) {
  let out = strings[0];
  values.forEach((v, i) => { out += part(v) + strings[i + 1]; });
  return new SafeHtml(out);
}
/** Join html`` pieces with a separator. */
export const htmlJoin = (items, sep = "") => new SafeHtml(items.map(part).join(escText(sep)));
const policy = globalThis.trustedTypes?.createPolicy("nexguard-html", { createHTML: s => s });
/** The only innerHTML write in the dashboards: accepts html`` results (or arrays of them), nothing else. */
export function setHtml(el, content) {
  if (!(content instanceof SafeHtml) && !Array.isArray(content)) throw new TypeError("setHtml() takes html`...` markup");
  const markup = part(content);             // arrays: html`` items kept, anything else escaped
  el.innerHTML = policy ? policy.createHTML(markup) : markup;
}
export function formatDate(value) {
  if (!value) return "—";
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleString(locale());
}
export function shortDate(value) {
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString(locale(), { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
}
/** Number in the page locale (1.234,5 in Greek). */
export const num = n => Number(n || 0).toLocaleString(locale());

export const NG = (() => {
  const JSON_HEADERS = { "Content-Type": "application/json" };
  let session = null;

  const loginUrl = () => `/login/?next=${encodeURIComponent(location.pathname)}`;

  /** fetch() on this origin with the session cookie. JSON in, JSON out; errors become Error(detail).
   *  A 401 sends the browser to the login page (the session expired or never existed). */
  async function api(path, { json, ...options } = {}) {
    if (json !== undefined) {
      options.method = options.method || "POST";
      options.headers = { ...JSON_HEADERS, ...(options.headers || {}) };
      options.body = JSON.stringify(json);
    }
    const response = await fetch(path, { credentials: "same-origin", ...options });
    if (response.status === 401) { location.assign(loginUrl()); throw new Error(t("common.session_expired")); }
    const data = await response.json().catch(() => ({ detail: t("common.bad_response") }));
    if (!response.ok) {
      const detail = Array.isArray(data.detail) ? data.detail.map(d => d.msg).join("; ") : data.detail;
      const error = new Error(detail || `HTTP ${response.status}`);
      error.status = response.status; error.data = data;
      throw error;
    }
    return data;
  }

  /** Loads the signed-in user, fills the standard header chip and wires the logout button.
   *  Returns the user, or null when not signed in. */
  async function initSession({ roleLabel } = {}) {
    try {
      const res = await fetch("/api/auth/me", { credentials: "same-origin" });
      session = res.ok ? (await res.json()).user : null;
    } catch { session = null; }
    if (!session) return null;
    if ($("userName")) $("userName").textContent = session.name;
    if ($("userRole")) $("userRole").textContent = roleLabel ? roleLabel(session) : t(session.role === "admin" ? "common.role_admin" : "common.role_user");
    if ($("userChip")) $("userChip").hidden = false;
    if ($("logoutBtn")) { $("logoutBtn").hidden = false; $("logoutBtn").onclick = logout; }
    return session;
  }

  async function logout() {
    try { await fetch("/api/auth/logout", { method: "POST", credentials: "same-origin", headers: JSON_HEADERS, body: "{}" }); } catch { /* signed out locally anyway */ }
    location.assign("/login/");
  }

  // ---------------------------------------------------------------- toasts
  function toastHost() {
    let host = document.querySelector(".toasts");
    if (!host) {
      host = document.createElement("div");
      host.className = "toasts";
      host.setAttribute("role", "status");
      host.setAttribute("aria-live", "polite");
      document.body.append(host);
    }
    return host;
  }
  /** Non-blocking message. kind: "ok" | "warn" | "error" | "info". Errors stay until closed. */
  function toast(message, kind = "info", { timeout } = {}) {
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    if (kind === "error") el.setAttribute("role", "alert");
    const text = document.createElement("span"); text.textContent = message;
    const close = document.createElement("button");
    close.type = "button"; close.className = "toast-close"; close.textContent = "✕"; close.setAttribute("aria-label", t("common.close"));
    close.onclick = () => el.remove();
    el.append(text, close);
    toastHost().append(el);
    const ms = timeout ?? (kind === "error" ? 0 : 5000);
    if (ms) setTimeout(() => el.remove(), ms);
    return el;
  }

  // ---------------------------------------------------------------- confirm dialog
  /** In-page replacement for window.confirm(). Resolves true (OK) or false (cancel / Esc). */
  function confirmDialog(message, { title = t("common.confirm_title"), ok = t("common.continue"), cancel = t("common.cancel"), danger = false } = {}) {
    return new Promise(resolve => {
      const dlg = document.createElement("dialog");
      dlg.className = "confirm-dialog";
      const h = document.createElement("h3"); h.textContent = title;
      const p = document.createElement("p"); p.textContent = message;
      const row = document.createElement("div"); row.className = "confirm-actions";
      const no = document.createElement("button"); no.type = "button"; no.className = "btn btn-outline"; no.textContent = cancel;
      const yes = document.createElement("button"); yes.type = "button"; yes.className = `btn ${danger ? "btn-danger" : "btn-primary"}`; yes.textContent = ok;
      row.append(no, yes); dlg.append(h, p, row);
      let answer = false;
      no.onclick = () => dlg.close();
      yes.onclick = () => { answer = true; dlg.close(); };
      dlg.addEventListener("close", () => { dlg.remove(); resolve(answer); });
      document.body.append(dlg);
      dlg.showModal();
      (danger ? no : yes).focus();          // a destructive action never gets the default focus
    });
  }

  // ---------------------------------------------------------------- polling
  /** Runs fn every `seconds` while the tab is visible (and once when it becomes visible again). */
  function every(seconds, fn) {
    let timer = null;
    const start = () => { if (!timer) timer = setInterval(fn, seconds * 1000); };
    const stop = () => { clearInterval(timer); timer = null; };
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) stop(); else { fn(); start(); }
    });
    if (!document.hidden) start();
    return stop;
  }

  return { api, initSession, logout, toast, confirmDialog, every, get session() { return session; } };
})();
