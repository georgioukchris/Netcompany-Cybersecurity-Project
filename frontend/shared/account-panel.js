/* "My account" card for the signed-in user: two-step sign-in (GET/POST /api/auth/mfa*) and password
 * change (POST /api/auth/password). Used by the Admin Console and the User Dashboard:
 * mountAccountPanel(element). Texts from the i18n catalog (account.*); the secret and recovery
 * codes are inserted as text, never as HTML. A new account block = one more mount* function here. */
import { NG, t } from "/assets/app.js";

const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined) e.textContent = text; return e; };

function input(label, type = "text", autocomplete = "off") {
  const i = el("input"); i.type = type; i.autocomplete = autocomplete; i.maxLength = 200; i.required = true;
  i.placeholder = label; i.setAttribute("aria-label", label);
  return i;
}

function codeForm(label, onSubmit) {
  const form = el("form", "mfa-form");
  const code = input(t("account.mfa.code"), "text", "one-time-code"); code.maxLength = 20;
  const btn = el("button", "btn btn-primary", label); btn.type = "submit";
  form.append(code, btn);
  form.addEventListener("submit", async e => {
    e.preventDefault();
    btn.disabled = true;
    try { await onSubmit(code.value.trim()); }
    catch (err) { NG.toast(err.message, "error"); code.value = ""; code.focus(); }
    finally { btn.disabled = false; }
  });
  return form;
}

async function mountMfa(root) {
  let status;
  try { status = await NG.api("/api/auth/mfa"); } catch (err) { root.replaceChildren(el("p", "muted", err.message)); return null; }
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
      mountMfa(root);
    }));
    return status;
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
          done.onclick = () => mountMfa(root);
          body.replaceChildren(el("p", "", t("account.mfa.codes_text")), list, done);
        }));
    } catch (err) { NG.toast(err.message, "error"); }
  };
  return status;
}

function mountPassword(root, needsCode) {
  const open = el("button", "btn btn-outline", t("account.password.open")); open.type = "button";
  root.replaceChildren(el("b", "", t("account.password.title")), open);
  open.onclick = () => {
    const form = el("form", "pw-form");
    const current = input(t("account.password.current"), "password", "current-password");
    const next = input(t("account.password.new"), "password", "new-password");
    const again = input(t("account.password.again"), "password", "new-password");
    const code = needsCode ? input(t("account.mfa.code"), "text", "one-time-code") : null;
    const save = el("button", "btn btn-primary", t("account.password.save")); save.type = "submit";
    form.append(current, next, again, ...(code ? [code] : []), save);
    form.addEventListener("submit", async e => {
      e.preventDefault();
      if (next.value !== again.value) { NG.toast(t("account.password.mismatch"), "warn"); again.focus(); return; }
      save.disabled = true;
      try {
        await NG.api("/api/auth/password", { json: { current_password: current.value, new_password: next.value,
                                                     code: code ? code.value.trim() : null } });
        NG.toast(t("account.password.changed"), "success");
        mountPassword(root, needsCode);
      } catch (err) { NG.toast(err.message, "error"); }
      finally { save.disabled = false; }
    });
    root.replaceChildren(el("b", "", t("account.password.title")), el("p", "muted", t("account.password.hint")), form);
    current.focus();
  };
}

function mountMyData(root) {
  const link = el("a", "btn btn-outline", t("account.data.download"));
  link.href = "/api/auth/my-data"; link.setAttribute("download", "");
  root.replaceChildren(el("b", "", t("account.data.title")), link, el("p", "muted", t("account.data.hint")));
}

export async function mountAccountPanel(root) {
  const mfaBox = el("div", "account-block"), pwBox = el("div", "account-block"), dataBox = el("div", "account-block");
  root.replaceChildren(mfaBox, pwBox, dataBox);
  mountMyData(dataBox);
  const status = await mountMfa(mfaBox);
  mountPassword(pwBox, !!status?.enabled);
}
