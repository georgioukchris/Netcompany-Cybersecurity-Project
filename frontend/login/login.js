/* NexGuard · login page: sign in, password reset and account invitation activation. */
import { t, initI18n } from "/assets/i18n.js";

await initI18n();
{
  const $ = id => document.getElementById(id);
  const views = { signed: $("vSigned"), signin: $("vSignin"), reset: $("vReset"), mfa: $("vMfa"), recovery: $("vRecovery"), forgot: $("vForgot") };
  const params = new URLSearchParams(location.search);
  const next = params.get("next") || "";
  // Safe Redirect: a one-time #handoff=<token> link survives the sign-in (fragments never reach the server).
  const handoff = /^#handoff=[A-Za-z0-9_-]{20,64}$/.test(location.hash) ? location.hash : "";
  const withHandoff = target => (handoff && target.startsWith("/app") ? target.split("#")[0] + handoff : target);
  let minLen = 10;
  let resetToken = "";
  let mfaToken = "";          // pending sign-in between password and code (server memory, 5 minutes)
  let afterRecovery = "";

  const ERRORS = { account_disabled: "login.error.account_disabled" };

  function show(name) {
    for (const [k, el] of Object.entries(views)) el.hidden = k !== name;
    const first = views[name].querySelector("input:not([type=checkbox])");
    if (first) setTimeout(() => first.focus(), 30);
  }
  function alertBox(text, kind = "error") {
    const el = $("alert");
    if (!text) { el.hidden = true; return; }
    el.className = `alert ${kind}`;
    el.textContent = text;
    el.hidden = false;
  }
  async function post(url, body) {
    const res = await fetch(url, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json" }, body: JSON.stringify(body)
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const detail = Array.isArray(data.detail) ? t("login.error.check_fields") : data.detail;
      throw new Error(detail || t("login.error.http", { status: res.status }));
    }
    return data;
  }
  function busy(btn, on, label) {
    btn.disabled = on;
    if (on) { btn.dataset.label = btn.textContent; btn.textContent = label; }
    else if (btn.dataset.label) btn.textContent = btn.dataset.label;
  }
  const validEmail = v => /^[^@\s]+@[^@\s]+\.[^@\s]{2,}$/.test(v);
  const rules = pw => ({ len: pw.length >= minLen, case: pw.toLowerCase() !== pw && pw.toUpperCase() !== pw, num: /\d/.test(pw) });

  // ------------------------------------------------------------ show / hide password
  document.querySelectorAll(".eye").forEach(btn => btn.addEventListener("click", () => {
    const input = $(btn.dataset.toggle);
    const hidden = input.type === "password";
    input.type = hidden ? "text" : "password";
    btn.setAttribute("aria-label", t(hidden ? "login.hide_password" : "login.show_password"));
  }));

  // ------------------------------------------------------------ sign in
  $("signinForm").addEventListener("submit", async e => {
    e.preventDefault();
    const email = $("email").value.trim(), password = $("password").value;
    $("email").setAttribute("aria-invalid", String(!validEmail(email)));
    $("password").setAttribute("aria-invalid", String(!password));
    if (!validEmail(email) || !password) { alertBox(t("login.error.email_password")); return; }
    const btn = $("signinBtn");
    busy(btn, true, t("login.signing_in"));
    try {
      const data = await post("/api/auth/login", { email, password, remember: $("remember").checked, next });
      $("password").value = "";
      if (data.mfa) { startMfa(data); busy(btn, false); return; }
      location.assign(withHandoff(data.redirect || "/app/"));
    } catch (err) {
      alertBox(err.message);
      $("password").value = "";
      $("password").focus();
      busy(btn, false);
    }
  });

  // "Back" links: <a data-view="signin"> switches view in place (no navigation).
  document.querySelectorAll("a[data-view]").forEach(a => a.addEventListener("click", e => {
    e.preventDefault();
    mfaToken = "";
    alertBox("");
    show(a.dataset.view);
  }));

  // ------------------------------------------------------------ forgot password (needs SMTP)
  $("forgotForm").addEventListener("submit", async e => {
    e.preventDefault();
    const email = $("forgotEmail").value.trim();
    if (!validEmail(email)) { $("forgotEmail").setAttribute("aria-invalid", "true"); alertBox(t("login.error.email_password")); return; }
    const btn = $("forgotBtn");
    busy(btn, true, t("login.forgot.sending"));
    try {
      const data = await post("/api/auth/forgot", { email });
      show("signin");
      alertBox(data.message, "success");
    } catch (err) { alertBox(err.message); }
    finally { busy(btn, false); }
  });

  // ------------------------------------------------------------ second step (authenticator code)
  function startMfa(data) {
    mfaToken = data.mfa_token;
    const setup = data.mfa === "setup";
    $("mfaTitle").textContent = t(setup ? "login.mfa.title_setup" : "login.mfa.title");
    $("mfaIntro").textContent = t(setup ? "login.mfa.setup_intro" : "login.mfa.verify_intro");
    $("mfaSetup").hidden = !setup;
    $("mfaRecoveryHint").hidden = setup;
    if (setup) {
      $("mfaSecret").textContent = data.secret.replace(/(.{4})/g, "$1 ").trim();
      $("mfaLink").href = data.otpauth_uri;
      $("mfaLink").hidden = false;
    }
    $("mfaCode").value = "";
    alertBox("");
    show("mfa");
  }
  $("mfaCopy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText($("mfaSecret").textContent.replace(/\s/g, "")); $("mfaCopy").textContent = t("login.mfa.copied"); }
    catch { /* the key stays visible to type it */ }
  });
  $("mfaForm").addEventListener("submit", async e => {
    e.preventDefault();
    const code = $("mfaCode").value.trim();
    if (code.replace(/[\s-]/g, "").length < 6) { alertBox(t("login.mfa.need_code")); return; }
    const btn = $("mfaBtn");
    busy(btn, true, t("login.mfa.checking"));
    try {
      const data = await post("/api/auth/mfa", { mfa_token: mfaToken, code });
      mfaToken = "";
      const target = withHandoff(data.redirect || "/app/");
      if (Array.isArray(data.recovery_codes) && data.recovery_codes.length) {
        afterRecovery = target;
        $("recoveryCodes").replaceChildren(...data.recovery_codes.map(c => { const li = document.createElement("li"); li.textContent = c; return li; }));
        alertBox("");
        show("recovery");
      } else {
        location.assign(target);
      }
    } catch (err) {
      alertBox(err.message);
      $("mfaCode").value = "";
      $("mfaCode").focus();
    } finally {
      busy(btn, false);
    }
  });
  $("recoveryCopy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText([...$("recoveryCodes").children].map(li => li.textContent).join("\n")); $("recoveryCopy").textContent = t("login.mfa.copied"); }
    catch { /* codes stay on screen */ }
  });
  $("recoveryContinue").addEventListener("click", () => location.assign(afterRecovery || "/app/"));

  // ------------------------------------------------------------ reset password
  function paintRules() {
    const r = rules($("newPassword").value);
    document.querySelectorAll("#rules li").forEach(li => li.classList.toggle("ok", !!r[li.dataset.rule]));
  }
  $("newPassword").addEventListener("input", paintRules);
  $("resetForm").addEventListener("submit", async e => {
    e.preventDefault();
    const pw = $("newPassword").value, pw2 = $("newPassword2").value, r = rules(pw);
    if (!r.len || !r.case || !r.num) { alertBox(t("login.error.rules")); return; }
    if (pw !== pw2) { $("newPassword2").setAttribute("aria-invalid", "true"); alertBox(t("login.error.mismatch")); return; }
    const btn = $("resetBtn");
    busy(btn, true, t("login.saving"));
    try {
      const data = await post("/api/auth/reset", { token: resetToken, password: pw });
      resetToken = "";
      history.replaceState(null, "", location.pathname);
      $("resetForm").reset(); paintRules();
      show("signin");
      alertBox(data.message, "success");
    } catch (err) {
      alertBox(err.message);
    } finally {
      busy(btn, false);
    }
  });

  // ------------------------------------------------------------ logout (when already signed in)
  $("logoutBtn").addEventListener("click", async () => {
    try { await post("/api/auth/logout", {}); } catch { /* ignore */ }
    show("signin");
    alertBox(t("login.signed_out"), "info");
  });

  // ------------------------------------------------------------ start
  (async () => {
    const hash = new URLSearchParams(location.hash.slice(1));
    let invite = false;
    if (hash.get("reset") || hash.get("invite")) {
      invite = !!hash.get("invite");
      resetToken = hash.get("invite") || hash.get("reset");
      history.replaceState(null, "", location.pathname);   // remove the token from the address bar
    }
    if (invite) {                                           // invitation from the Admin Console
      $("resetEyebrow").textContent = t("login.invite.eyebrow");
      $("resetTitle").textContent = t("login.invite.title");
      $("resetIntro").hidden = false;
      $("resetBtn").textContent = t("login.invite.button");
      document.title = t("login.invite.page_title");
    }
    try {
      const cfg = await (await fetch("/api/auth/config", { credentials: "same-origin" })).json();
      minLen = cfg.password_min || minLen;
      $("forgotLink").hidden = !cfg.password_reset_email;
      $("minLen").textContent = minLen;
    } catch { /* keep defaults */ }

    if (resetToken) { show("reset"); return; }
    const err = params.get("error");
    if (err) alertBox(t(ERRORS[err] || "login.error.failed"));
    try {
      const res = await fetch("/api/auth/me", { credentials: "same-origin" });
      const user = res.ok ? (await res.json()).user : null;
      if (user) {
        $("signedName").textContent = user.name;
        $("signedEmail").textContent = `${user.email} · ${t(user.role === "admin" ? "common.role_admin" : "common.role_user")}`;
        $("continueBtn").href = withHandoff(user.role === "admin" && !handoff ? (next.startsWith("/app") ? next : "/admin/") : "/app/");
        show("signed");
        return;
      }
    } catch { /* not signed in */ }
    show("signin");
  })();
}
