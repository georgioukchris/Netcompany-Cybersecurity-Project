/* "Two-step sign-in" card for the signed-in user's own account (GET/POST /api/auth/mfa*).
 * Used by the Admin Console and the User Dashboard: mountMfaPanel(element). Texts from the i18n
 * catalog (account.mfa.*); the secret and recovery codes are inserted as text, never as HTML. */
import { NG, t } from "/assets/app.js";

const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };

function codeForm(label, onSubmit) {
  const form = el("form", "mfa-form");
  const input = el("input"); input.autocomplete = "one-time-code"; input.maxLength = 20; input.required = true;
  input.setAttribute("aria-label", t("account.mfa.code"));
  input.placeholder = t("account.mfa.code");
  const btn = el("button", "btn btn-primary", label); btn.type = "submit";
  form.append(input, btn);
  form.addEventListener("submit", async e => {
    e.preventDefault();
    btn.disabled = true;
    try { await onSubmit(input.value.trim()); }
    catch (err) { NG.toast(err.message, "error"); input.value = ""; input.focus(); }
    finally { btn.disabled = false; }
  });
  return form;
}

export async function mountMfaPanel(root) {
  let status;
  try { status = await NG.api("/api/auth/mfa"); } catch (err) { root.replaceChildren(el("p", "muted", err.message)); return; }
  const head = el("div", "mfa-head");
  head.append(el("b", "", t("account.mfa.title")),
    el("span", `tag ${status.enabled ? "ALLOW" : "WARN"}`, t(status.enabled ? "account.mfa.on" : "account.mfa.off")));
  const body = el("div", "mfa-body");
  root.replaceChildren(head, body);

  if (status.enabled) {
    body.append(el("p", "muted", t("account.mfa.on_text", { n: status.recovery_codes_left })));
    if (status.required) body.append(el("p", "muted", t("account.mfa.required")));
    else body.append(codeForm(t("account.mfa.disable"), async code => {
      await NG.api("/api/auth/mfa/disable", { json: { code } });
      NG.toast(t("account.mfa.disabled"), "success");
      mountMfaPanel(root);
    }));
    return;
  }
  body.append(el("p", "muted", t("account.mfa.off_text")));
  const start = el("button", "btn btn-outline", t("account.mfa.start")); start.type = "button";
  body.append(start);
  start.onclick = async () => {
    try {
      const setup = await NG.api("/api/auth/mfa/setup", { method: "POST" });
      const key = el("code", "mfa-key", setup.secret.replace(/(.{4})/g, "$1 ").trim());
      const link = el("a", "", t("account.mfa.open_app")); link.href = setup.otpauth_uri;
      body.replaceChildren(el("p", "muted", t("account.mfa.setup_text")), key, link,
        codeForm(t("account.mfa.enable"), async code => {
          const out = await NG.api("/api/auth/mfa/enable", { json: { code } });
          const list = el("ol", "mfa-codes");
          list.append(...out.recovery_codes.map(c => el("li", "", c)));
          const done = el("button", "btn btn-primary", t("account.mfa.saved_codes")); done.type = "button";
          done.onclick = () => mountMfaPanel(root);
          body.replaceChildren(el("p", "", t("account.mfa.codes_text")), list, done);
        }));
    } catch (err) { NG.toast(err.message, "error"); }
  };
}
