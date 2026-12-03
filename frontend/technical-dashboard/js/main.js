/* Admin Console entry point (the only <script type="module"> of the page).
 *
 * Every section is a module that exports { id, init(), load() }:
 *   id    the id of its <section> in index.html (highlights the tab while in view),
 *   init  wires its buttons/forms once, after the page is translated,
 *   load  (re)loads its data; "Ανανέωση" in the hero card reloads every section.
 * Add a section: write js/<name>.js with that shape and add it to SECTIONS.
 */
import { $, NG, t, initI18n } from "/assets/app.js";
import { showAnalyst, updateHeroStats } from "./core.js";
import intelligence from "./intelligence.js";
import incidents, { poll as pollIncidents } from "./incidents.js";
import policy from "./policy.js";
import shadow from "./shadow.js";
import users from "./users.js";
import installs from "./installs.js";
import redirects from "./redirects.js";
import honeytokens from "./honeytokens.js";

const SECTIONS = [intelligence, incidents, policy, shadow, redirects, honeytokens, users, installs];
const POLL_SECONDS = 30;

async function loadAll() {
  showAnalyst();
  const results = await Promise.allSettled(SECTIONS.map(s => s.load()));
  // A section that fails must not hide the others, but it must not fail silently either.
  results.forEach((r, i) => r.status === "rejected" && console.error(`section ${SECTIONS[i].id}:`, r.reason));
  updateHeroStats();
}

function highlightTabs() {
  const tabs = [...document.querySelectorAll('.tab[href^="#"]')];
  const spy = new IntersectionObserver(entries => entries.forEach(e => {
    if (e.isIntersecting) tabs.forEach(tab => tab.classList.toggle("active", tab.getAttribute("href") === `#${e.target.id}`));
  }), { rootMargin: "-40% 0px -55% 0px" });
  SECTIONS.forEach(s => $(s.id) && spy.observe($(s.id)));
}

await initI18n();
// The backend only serves /admin/ to signed-in admins; without a session we go to the login page.
const user = await NG.initSession({ roleLabel: () => t("common.role_admin") });
if (!user) {
  location.assign("/login/?next=/admin/");
} else {
  SECTIONS.forEach(s => s.init?.());
  highlightTabs();
  $("refreshAllBtn").onclick = async () => {
    $("refreshAllBtn").disabled = true;
    await loadAll();
    $("refreshAllBtn").disabled = false;
  };
  await loadAll();
  NG.every(POLL_SECONDS, pollIncidents);
}
