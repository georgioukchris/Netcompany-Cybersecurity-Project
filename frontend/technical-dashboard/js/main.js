/* Admin Console: start-up (loaded last).
 * Loaded after /assets/app.js ($, esc, formatDate, shortDate, NG) and js/core.js. */
"use strict";

(async () => {
  // The backend only serves /admin/ to signed-in admins; without a session we go to the login page.
  const user = await NG.initSession({ roleLabel: () => "Διαχειριστής" });
  if (!user) { location.assign("/login/?next=/admin/"); return; }
  await loadDashboard();
  NG.every(30, pollIncidents);
})();
