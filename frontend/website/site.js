/* NexGuard · public website: mobile menu, footer year, sign-in link becomes "open platform" when signed in. */
import { t, initI18n } from "/assets/i18n.js";

await initI18n();
{
  const burger = document.getElementById("burger"), menu = document.getElementById("menu");
  burger.addEventListener("click", () => {
    const open = menu.classList.toggle("open");
    burger.setAttribute("aria-expanded", String(open));
  });
  menu.querySelectorAll("a").forEach(a => a.addEventListener("click", () => {
    menu.classList.remove("open"); burger.setAttribute("aria-expanded", "false");
  }));
  document.getElementById("year").textContent = new Date().getFullYear();

  // The contact address is set per deployment (CONTACT_EMAIL); without one the button is hidden.
  fetch("/api/public/config").then(r => r.ok ? r.json() : {}).then(cfg => {
    const btn = document.getElementById("contactBtn");
    if (cfg.contact_email) {
      btn.href = `mailto:${cfg.contact_email}?subject=${encodeURIComponent("NexGuard demo")}`;
      btn.hidden = false;
    } else btn.hidden = true;
  }).catch(() => { document.getElementById("contactBtn").hidden = true; });

  fetch("/api/auth/me", { credentials: "same-origin" }).then(r => r.ok ? r.json() : null).then(data => {
    if (!data || !data.user) return;
    const target = data.user.role === "admin" ? "/admin/" : "/app/";
    document.querySelectorAll('a[href="/login/"]').forEach(a => { a.href = target; a.textContent = t("site.open_platform"); });
  }).catch(() => {});
}
