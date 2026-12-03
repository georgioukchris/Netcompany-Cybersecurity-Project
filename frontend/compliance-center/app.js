/* Compliance Center. Every call goes through NG.api to /api/v1/compliance (session cookie; the server
 * checks tenant membership and the role permission on every request: the buttons shown here are only a
 * convenience, never the security boundary). Server values are always inserted as text. */
import { $, NG, t, has, initI18n, formatDate, shortDate } from "/assets/app.js";

const API = "/api/v1/compliance";
const state = { meta: null, tenant: null, overview: null, tab: "overview", perms: new Set(), me: null };

// ------------------------------------------------------------------ DOM helpers (text only)
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}
function button(key, onClick, cls = "btn btn-sm btn-outline") {
  const b = el("button", cls, t(key)); b.type = "button"; b.addEventListener("click", onClick); return b;
}
function card(titleKey, ...children) {
  const c = el("section", "glass cc-card");
  if (titleKey) c.append(el("h2", "", t(titleKey)));
  c.append(...children.filter(Boolean));
  return c;
}
function table(headKeys, rows) {
  if (!rows.length) return el("p", "muted", t("compliance.none"));
  const tb = el("table", "cc-table");
  const tr = el("tr");
  for (const k of headKeys) tr.append(el("th", "", k ? t(k) : ""));
  const thead = el("thead"); thead.append(tr);
  const tbody = el("tbody");
  for (const cells of rows) {
    const r = el("tr");
    for (const c of cells) { const td = el("td"); if (c instanceof Node) td.append(c); else td.textContent = c ?? "—"; r.append(td); }
    tbody.append(r);
  }
  tb.append(thead, tbody);
  return tb;
}
const statusChip = s => el("span", `cc-status s-${String(s).toLowerCase()}`, has(`compliance.status.${s}`) ? t(`compliance.status.${s}`) : s);
const riskChip = r => r ? el("span", `cc-risk r-${String(r).toLowerCase()}`, has(`compliance.risk.${r}`) ? t(`compliance.risk.${r}`) : r) : el("span", "muted", "—");
const can = p => state.perms.has(p);
const fwName = id => (state.meta.frameworks.find(f => f.id === id) || { short: id }).short;
const tpath = path => `${API}/t/${encodeURIComponent(state.tenant)}${path}`;
const ok = key => NG.toast(t(key), "ok");
const fail = e => NG.toast(e.message || String(e), "error");
async function act(fn, okKey = "compliance.saved") {
  try { await fn(); ok(okKey); await refresh(); } catch (e) { fail(e); }
}
function field(labelText, input) {
  const wrap = el("label", "cc-field"); wrap.append(el("span", "", labelText), input); return wrap;
}
function input(type = "text", value = "") {
  const i = el(type === "longtext" ? "textarea" : "input"); if (type !== "longtext") i.type = type; i.value = value ?? ""; return i;
}
function select(options, value, empty = true) {
  const s = el("select");
  if (empty) s.append(el("option", "", "—"));
  for (const [v, label] of options) { const o = el("option", "", label); o.value = v; if (String(v) === String(value)) o.selected = true; s.append(o); }
  if (empty && (value === null || value === undefined || value === "")) s.firstChild.selected = true;
  if (empty) s.firstChild.value = "";
  return s;
}
const memberOptions = () => (state.overview?.members || []).map(m => [m.id, m.name]);

// ------------------------------------------------------------------ dynamic form from a register spec
function specForm(spec, data = {}) {
  const form = el("div", "cc-form"); const inputs = {};
  for (const f of spec.fields) {
    let control;
    if (f.type === "enum") control = select(f.options, data[f.id]);
    else if (f.type === "bool") control = select([["true", t("compliance.yes")], ["false", t("compliance.no")]],
      data[f.id] === true ? "true" : data[f.id] === false ? "false" : "");
    else if (f.type === "date") control = input("date", data[f.id]);
    else if (f.type === "datetime") control = input("datetime-local", data[f.id] ? String(data[f.id]).slice(0, 16) : "");
    else if (f.type === "int") control = input("number", data[f.id]);
    else if (f.type === "url") control = input("url", data[f.id]);
    else control = input(f.type === "longtext" ? "longtext" : "text", data[f.id]);
    if (f.personal && data[f.id] === "•••") { control.disabled = true; }
    inputs[f.id] = { f, control };
    form.append(field(`${f.label}${f.required ? " *" : ""}${f.personal ? " 🔒" : ""}`, control));
  }
  const read = () => {
    const out = {};
    for (const [id, { f, control }] of Object.entries(inputs)) {
      if (control.disabled) continue;
      const v = control.value;
      if (v === "") { if (data[id] !== undefined && data[id] !== null) out[id] = null; continue; }
      if (f.type === "bool") out[id] = v === "true";
      else if (f.type === "int") out[id] = Number.parseInt(v, 10);
      else if (f.type === "datetime") out[id] = new Date(v).toISOString();
      else out[id] = v;
    }
    return out;
  };
  return { form, read };
}

// ------------------------------------------------------------------ overview
function viewOverview() {
  const o = state.overview; const s = o.summary;
  const kpi = (key, value) => { const d = el("div", "cc-kpi"); d.append(el("b", "", value), el("small", "", t(key))); return d; };
  const kpis = el("div", "cc-kpis");
  kpis.append(kpi("compliance.kpi.applicable", s.applicable), kpi("compliance.kpi.done", s.implemented_or_verified),
    kpi("compliance.kpi.verified", s.verified), kpi("compliance.kpi.gaps", s.gaps), kpi("compliance.kpi.progress", `${s.progress_pct}%`));
  const fwRows = o.frameworks.map(f => {
    const proposal = f.proposal.result === true ? t("compliance.applies") : f.proposal.result === false ? t("compliance.not_applies") : t("compliance.undetermined");
    const decision = f.decision ? `${f.decision.applicable ? t("compliance.applies") : t("compliance.not_applies")} · ${t(`compliance.decision.${f.decision.state}`)}` : t("compliance.no_decision");
    const cat = f.catalog.reviewed ? t("compliance.catalog.reviewed") : f.catalog.change_pending ? t("compliance.catalog.changed") : t("compliance.catalog.unreviewed");
    return [`${f.short}${f.optional ? " ⁽ᵒᵖᵗ⁾" : ""}`, proposal, decision, `${f.summary.implemented_or_verified}/${f.summary.applicable}`, String(f.summary.gaps), `${cat} (${f.catalog.version})`];
  });
  const fwTable = table(["compliance.th.framework", "compliance.th.proposal", "compliance.th.decision", "compliance.th.done", "compliance.th.gaps", "compliance.th.catalog"], fwRows);
  const pending = table(["compliance.th.kind", "compliance.th.what"], o.pending.map(p => [t(`compliance.pending.${p.kind}`),
    p.kind === "record" ? `${p.register_label} #${p.id} · ${p.state}` : `${fwName(p.framework)}${p.version ? ` ${p.version}` : ""}${p.decided_by ? ` · ${p.decided_by}` : ""}`]));
  const deadlines = table(["compliance.th.case", "compliance.th.deadline", "compliance.th.due", "compliance.th.source"],
    o.deadlines.map(d => [`${d.register_label} #${d.record_id}`, d.label + (d.configured ? " ⚙" : ""),
      el("span", d.overdue ? "cc-overdue" : "", `${formatDate(d.due_at)} (${d.overdue ? t("compliance.overdue") : `${d.hours_left}h`})`), d.source]));
  const gaps = table(["compliance.th.requirement", "compliance.th.title", "compliance.th.status", "compliance.th.risk", "compliance.th.due"],
    o.gaps.slice(0, 15).map(g => [g.id, g.title, statusChip(g.status), riskChip(g.risk), g.due_date ? shortDate(g.due_date) : "—"]));
  const rem = table(["compliance.th.action", "compliance.th.requirement", "compliance.th.owner", "compliance.th.due"],
    o.remediations.map(r => [r.title, r.requirement_id, r.owner || "—", r.due_date ? shortDate(r.due_date) : "—"]));
  const hist = table(["compliance.th.date", "compliance.th.scope", "compliance.th.progress"],
    o.history.map(h => [formatDate(h.created_at), h.scope, `${h.summary.progress_pct}% · ${h.summary.gaps} ${t("compliance.kpi.gaps")}`]));
  const snap = can("edit") ? button("compliance.snapshot", () => act(() => NG.api(tpath("/assessments"), { json: {} }), "compliance.snapshot_done")) : null;
  return [card(null, kpis), card("compliance.h.frameworks", fwTable), card("compliance.h.pending", pending),
    card("compliance.h.deadlines", deadlines), card("compliance.h.gaps", gaps), card("compliance.h.remediation", rem),
    card("compliance.h.history", hist, snap)];
}

// ------------------------------------------------------------------ profile & applicability
async function viewProfile() {
  const data = await NG.api(tpath("/profile"));
  const facts = (data.profile && data.profile.facts) || {};
  const form = el("div", "cc-form cc-grid"); const inputs = {};
  for (const f of state.meta.facts) {
    let control;
    if (f.type === "bool") control = select([["true", t("compliance.yes")], ["false", t("compliance.no")]], facts[f.id] === true ? "true" : facts[f.id] === false ? "false" : "");
    else if (f.type === "enum") control = select(f.options, facts[f.id]);
    else control = input("number", facts[f.id]);
    inputs[f.id] = { f, control }; form.append(field(f.label, control));
  }
  const save = can("edit") ? button("compliance.profile.save", () => act(async () => {
    const out = {};
    for (const [id, { f, control }] of Object.entries(inputs)) {
      if (control.value === "") continue;
      out[id] = f.type === "bool" ? control.value === "true" : f.type === "int" ? Number.parseInt(control.value, 10) : control.value;
    }
    await NG.api(tpath("/profile"), { method: "PUT", json: { facts: out } });
  }), "btn btn-primary") : null;
  const version = el("p", "muted", data.profile ? t("compliance.profile.version", { v: data.profile.version, at: formatDate(data.profile.created_at) }) : t("compliance.profile.none"));
  const blocks = state.meta.frameworks.map(fw => {
    const p = data.proposals[fw.id]; const d = data.decisions[fw.id];
    const box = el("div", "cc-fw");
    box.append(el("h3", "", `${fw.short} — ${fw.name}`), el("p", "muted", `${fw.instrument} · ${fw.applicability_note}`));
    if (fw.roles_note) box.append(el("p", "cc-note", fw.roles_note));
    const proposal = p.result === true ? t("compliance.applies") : p.result === false ? t("compliance.not_applies") : t("compliance.undetermined");
    box.append(el("p", "", `${t("compliance.th.proposal")}: ${proposal}`));
    const ul = el("ul", "cc-reasons"); for (const r of p.reasons) ul.append(el("li", "", r)); box.append(ul);
    const tl = el("ul", "cc-timeline"); for (const [d0, what] of fw.timeline) tl.append(el("li", "", `${d0} — ${what}`)); box.append(tl);
    if (d) {
      box.append(el("p", "", `${t("compliance.th.decision")}: ${d.applicable ? t("compliance.applies") : t("compliance.not_applies")} · ${t(`compliance.decision.${d.state}`)}`), el("p", "cc-quote", d.reasoning));
      if (d.state === "proposed" && can("legal_decide") && d.decided_by !== state.me.user_id) {
        box.append(button("compliance.approve", () => act(() => NG.api(tpath(`/applicability/decisions/${d.id}/review`), { json: { approve: true } }))),
          button("compliance.reject", () => act(() => NG.api(tpath(`/applicability/decisions/${d.id}/review`), { json: { approve: false } }))));
      }
    }
    if (can("legal_decide")) {
      const reason = input("longtext"); const yes = select([["true", t("compliance.applies")], ["false", t("compliance.not_applies")]], "", false);
      box.append(field(t("compliance.decide.reasoning"), reason), field(t("compliance.decide.result"), yes),
        button("compliance.decide.submit", () => act(() => NG.api(tpath(`/applicability/${fw.id}`), { json: { applicable: yes.value === "true", reasoning: reason.value } }))));
      box.append(el("p", "muted", `${t("compliance.catalog.label")} ${fw.catalog.version} · ${fw.catalog.note}`),
        button("compliance.catalog.approve", () => act(() => NG.api(tpath(`/catalogs/${fw.id}/review`), { json: { approve: true, note: "" } }))));
    }
    return box;
  });
  return [card("compliance.h.profile", version, form, save), card("compliance.h.applicability", ...blocks)];
}

// ------------------------------------------------------------------ requirements
async function viewRequirements() {
  const filter = select(state.meta.frameworks.map(f => [f.id, f.short]), state.reqFilter || "");
  filter.addEventListener("change", () => { state.reqFilter = filter.value; render(); });
  const q = state.reqFilter ? `?framework=${encodeURIComponent(state.reqFilter)}` : "";
  const data = await NG.api(tpath(`/requirements${q}`));
  const rows = data.requirements.map(r => {
    const open = button("compliance.open", () => showRequirement(r.id), "btn btn-sm btn-outline");
    return [`${r.id}`, r.article, r.title, r.applies === false ? t("compliance.no") : r.applies === null ? "?" : t("compliance.yes"),
      statusChip(r.status), riskChip(r.risk), r.owner || "—", String(r.verified_evidence), open];
  });
  const panel = el("div", "", ""); panel.id = "reqDetail";
  return [card("compliance.h.requirements", field(t("compliance.th.framework"), filter),
    table(["compliance.th.requirement", "compliance.th.article", "compliance.th.title", "compliance.th.applies", "compliance.th.status",
      "compliance.th.risk", "compliance.th.owner", "compliance.th.evidence", ""], rows)), panel];
}

async function showRequirement(id) {
  let d;
  try { d = await NG.api(tpath(`/requirements/${encodeURIComponent(id)}`)); } catch (e) { fail(e); return; }
  const r = d.requirement; const box = $("reqDetail"); box.replaceChildren();
  const info = el("div", "cc-req");
  info.append(el("h3", "", `${r.id} · ${r.article} — ${r.title}`), el("p", "", r.description));
  const src = el("a", "", r.source_ref || r.source); src.href = r.source; src.rel = "noopener noreferrer"; src.target = "_blank";
  info.append(field(t("compliance.req.source"), src),
    el("p", "muted", t("compliance.req.dates", { pub: r.publication_date || "—", eff: r.effective_date, app: r.application_date, v: r.version })));
  for (const a of r.amendments || []) info.append(el("p", "cc-note", `${a.by}: ${a.note}`));
  if (r.applies_reasons?.length) { const ul = el("ul", "cc-reasons"); for (const x of r.applies_reasons) ul.append(el("li", "", x)); info.append(ul); }
  info.append(el("h4", "", t("compliance.req.controls")), table(["compliance.th.control", "compliance.th.title", "compliance.th.kind"],
    d.controls.map(c => [c.id, c.title, c.type])));
  // status
  const st = select(state.meta.statuses.filter(s => !["EXPIRED", "REQUIRES_REVIEW"].includes(s)).map(s => [s, t(`compliance.status.${s}`)]), r.stored_status || "NOT_ASSESSED", false);
  const risk = select(state.meta.risk_levels.map(x => [x, t(`compliance.risk.${x}`)]), r.risk);
  const owner = select(memberOptions(), r.owner_id); const due = input("date", r.due_date || ""); const note = input("longtext", r.note || "");
  const statusForm = el("div", "cc-form");
  statusForm.append(el("p", "", `${t("compliance.th.status")}: `), statusChip(r.status), field(t("compliance.th.status"), st), field(t("compliance.th.risk"), risk),
    field(t("compliance.th.owner"), owner), field(t("compliance.th.due"), due), field(t("compliance.req.note"), note),
    button("compliance.req.set_status", () => act(() => NG.api(tpath(`/requirements/${encodeURIComponent(r.id)}/status`), { method: "PUT",
      json: { status: st.value, risk: risk.value || null, owner_id: owner.value ? Number(owner.value) : null, due_date: due.value || null, note: note.value } })), "btn btn-primary"));
  // evidence
  const evTable = table(["compliance.th.evidence", "compliance.th.kind", "compliance.th.version", "compliance.th.verification", "compliance.th.author", ""],
    d.evidence.map(e => [e.title, state.meta.evidence_types[e.evidence_type] || e.evidence_type, String(e.current_version),
      t(`compliance.verification.${e.verification}`), e.author || "—", button("compliance.open", () => showEvidence(e.id))]));
  const evType = select(Object.entries(state.meta.evidence_types), "configuration", false); const evTitle = input(); const evSummary = input("longtext");
  const evRef = input(); const evHash = input(); const evExp = input("date"); const evCtl = select(r.controls.map(c => [c, c]), "");
  const addEv = el("div", "cc-form");
  addEv.append(field(t("compliance.ev.type"), evType), field(t("compliance.ev.title"), evTitle), field(t("compliance.ev.summary"), evSummary),
    field(t("compliance.ev.reference"), evRef), field(t("compliance.ev.sha256"), evHash), field(t("compliance.ev.expires"), evExp), field(t("compliance.th.control"), evCtl),
    button("compliance.ev.add", () => act(() => NG.api(tpath("/evidence"), { json: { requirement_id: r.id, control_id: evCtl.value || null, evidence_type: evType.value,
      title: evTitle.value, expires_at: evExp.value || null, body: { summary: evSummary.value, reference: evRef.value || null, file_sha256: evHash.value || null } } }))));
  const collectorsFor = d.controls.filter(c => c.collector);
  const collect = el("div", "cc-row");
  for (const c of collectorsFor) collect.append(button("compliance.ev.collect", () => act(() => NG.api(tpath("/evidence/collect"),
    { json: { collector: c.collector, requirement_id: r.id, control_id: c.id } })), "btn btn-sm btn-outline"), el("small", "muted", c.collector));
  // remediation
  const remTitle = input(); const remDue = input("date"); const remOwner = select(memberOptions(), "");
  const rem = el("div", "cc-form");
  rem.append(field(t("compliance.th.action"), remTitle), field(t("compliance.th.owner"), remOwner), field(t("compliance.th.due"), remDue),
    button("compliance.rem.add", () => act(() => NG.api(tpath("/remediations"), { json: { requirement_id: r.id, title: remTitle.value,
      owner_id: remOwner.value ? Number(remOwner.value) : null, due_date: remDue.value || null, risk: r.risk || null } }))));
  const hist = table(["compliance.th.date", "compliance.th.from", "compliance.th.to", "compliance.th.who", "compliance.req.note"],
    d.history.map(h => [formatDate(h.at), h.from_status || "—", h.to_status, h.actor || "—", h.note || ""]));
  box.append(card(null, info), card("compliance.h.status", statusForm), card("compliance.h.evidence", evTable,
    can("evidence_add") ? addEv : null, can("evidence_add") && collectorsFor.length ? collect : null),
  can("edit") ? card("compliance.h.remediation", rem) : null, card("compliance.h.history", hist));
  box.scrollIntoView({ behavior: "smooth" });
}

// ------------------------------------------------------------------ registers
async function viewRegisters() {
  const regs = Object.values(state.meta.registers);
  const pick = select(regs.map(r => [r.id, `${fwName(r.framework)} — ${r.label}${r.sensitive ? " 🔒" : ""}`]), state.register || regs[0].id, false);
  pick.addEventListener("change", () => { state.register = pick.value; render(); });
  const spec = state.meta.registers[pick.value];
  const out = [card("compliance.h.registers", field(t("compliance.reg.pick"), pick), spec.description ? el("p", "cc-note", spec.description) : null)];
  let data;
  try { data = await NG.api(tpath(`/registers/${spec.id}`)); } catch (e) { out.push(card(null, el("p", "muted", e.message))); return out; }
  const titleOf = rec => rec.data[spec.title_field || "title"] || rec.data.title || `#${rec.id}`;
  const rows = data.records.map(rec => [`#${rec.id}`, titleOf(rec), spec.workflow ? spec.workflow.states[rec.state] || rec.state : rec.state,
    rec.deadlines.length ? el("span", rec.deadlines.some(d => d.overdue) ? "cc-overdue" : "", rec.deadlines.map(d => `${d.label}: ${formatDate(d.due_at)}`).join("; ")) : "—",
    rec.updated_by || "—", button("compliance.open", () => showRecord(spec, rec.id))]);
  out.push(card(null, table(["compliance.th.id", "compliance.th.title", "compliance.th.state", "compliance.th.deadline", "compliance.th.who", ""], rows)));
  const writable = spec.sensitive ? can("sensitive") : can("edit");
  if (writable) {
    const { form, read } = specForm(spec);
    out.push(card("compliance.reg.new", form, button("compliance.reg.create", () => act(() => NG.api(tpath(`/registers/${spec.id}`), { json: { data: read() } })), "btn btn-primary")));
  }
  const detail = el("div"); detail.id = "recDetail"; out.push(detail);
  return out;
}

async function showRecord(spec, id) {
  let d;
  try { d = await NG.api(tpath(`/records/${id}`)); } catch (e) { fail(e); return; }
  const rec = d.record; const box = $("recDetail"); box.replaceChildren();
  const { form, read } = specForm(spec, rec.data);
  const wf = spec.workflow; const moves = el("div", "cc-row");
  for (const tr of (wf && wf.transitions[rec.state]) || []) {
    const b = el("button", "btn btn-sm btn-outline", `${tr.label}${tr.four_eyes ? " 👥" : ""}`);
    b.type = "button"; b.addEventListener("click", () => act(() => NG.api(tpath(`/records/${id}/transition`), { json: { to: tr.to } })));
    moves.append(b);
  }
  const save = button("compliance.save", () => act(() => NG.api(tpath(`/records/${id}`), { method: "PATCH", json: { version: rec.version, data: read() } })), "btn btn-primary");
  const events = table(["compliance.th.date", "compliance.th.kind", "compliance.th.from", "compliance.th.to", "compliance.th.who"],
    d.events.map(e => [formatDate(e.at), e.action, e.from_state || "—", e.to_state || "—", e.actor || "—"]));
  box.append(card(null, el("h3", "", `${spec.label} #${rec.id} · ${wf ? wf.states[rec.state] || rec.state : rec.state}`),
    el("p", "muted", t("compliance.reg.meta", { by: rec.created_by || "—", at: formatDate(rec.created_at), until: rec.retention_until || "—" })),
    form, save, moves), card("compliance.h.history", events));
  box.scrollIntoView({ behavior: "smooth" });
}

// ------------------------------------------------------------------ evidence
async function viewEvidence() {
  const data = await NG.api(tpath("/evidence"));
  const rows = data.evidence.map(e => [`#${e.id}`, e.title, e.requirement_id, state.meta.evidence_types[e.evidence_type] || e.evidence_type,
    String(e.current_version), t(`compliance.verification.${e.verification}`) + (e.expired ? ` · ${t("compliance.expired")}` : ""),
    e.author || "—", e.reviewer || "—", button("compliance.open", () => showEvidence(e.id))]);
  const detail = el("div"); detail.id = "evDetail";
  return [card("compliance.h.evidence", table(["compliance.th.id", "compliance.th.title", "compliance.th.requirement", "compliance.th.kind",
    "compliance.th.version", "compliance.th.verification", "compliance.th.author", "compliance.th.reviewer", ""], rows)), detail];
}

async function showEvidence(id) {
  if (state.tab !== "evidence") { state.tab = "evidence"; await render(); }
  let d;
  try { d = await NG.api(tpath(`/evidence/${id}`)); } catch (e) { fail(e); return; }
  const e = d.evidence; const box = $("evDetail"); box.replaceChildren();
  const integrity = el("p", d.integrity.ok ? "cc-ok" : "cc-overdue",
    d.integrity.ok ? t("compliance.ev.integrity_ok", { n: d.integrity.count }) : t("compliance.ev.integrity_bad", { problem: d.integrity.problem }));
  const versions = table(["compliance.th.version", "compliance.th.date", "compliance.th.who", "compliance.ev.summary", "compliance.ev.reference", "compliance.ev.hash"],
    e.versions.map(v => [String(v.version), formatDate(v.created_at), v.created_by || "—", v.body.summary,
      v.body.reference || (v.body.snapshot ? t("compliance.ev.snapshot") : "—"), v.chain_hash.slice(0, 16)]));
  const snap = e.versions.length && e.versions[e.versions.length - 1].body.snapshot
    ? el("pre", "cc-pre", JSON.stringify(e.versions[e.versions.length - 1].body.snapshot, null, 2)) : null;
  const actions = el("div", "cc-row");
  if (can("verify") && e.author_id !== state.me.user_id && e.verification !== "verified") {
    actions.append(button("compliance.ev.verify", () => act(() => NG.api(tpath(`/evidence/${id}/review`), { json: { decision: "verified" } })), "btn btn-sm btn-primary"),
      button("compliance.reject", () => act(() => NG.api(tpath(`/evidence/${id}/review`), { json: { decision: "rejected" } }))));
  }
  let addV = null;
  if (can("evidence_add")) {
    const s = input("longtext"); const ref = input();
    addV = el("div", "cc-form");
    addV.append(field(t("compliance.ev.summary"), s), field(t("compliance.ev.reference"), ref),
      button("compliance.ev.new_version", () => act(() => NG.api(tpath(`/evidence/${id}/versions`), { json: { body: { summary: s.value, reference: ref.value || null } } }))));
  }
  box.append(card(null, el("h3", "", `#${e.id} ${e.title}`), el("p", "muted", t("compliance.ev.meta", {
    req: e.requirement_id, ver: t(`compliance.verification.${e.verification}`), reviewer: e.reviewer || "—", until: e.retention_until })),
  integrity, actions, versions, snap, addV));
  box.scrollIntoView({ behavior: "smooth" });
}

// ------------------------------------------------------------------ reports
function viewReports() {
  const list = el("div", "cc-reports");
  for (const [kind, label] of Object.entries(state.meta.report_kinds)) {
    const row = el("div", "cc-row"); row.append(el("b", "", label));
    for (const fmt of ["html", "csv"]) {
      const a = el("a", "btn btn-sm btn-outline", fmt === "html" ? t("compliance.report.html") : "CSV");
      a.href = tpath(`/reports/${kind}.${fmt}`); a.setAttribute("download", ""); row.append(a);
    }
    list.append(row);
  }
  return [card("compliance.h.reports", el("p", "muted", t("compliance.report.note")), list)];
}

// ------------------------------------------------------------------ members & settings
async function viewAdmin() {
  if (!can("members")) return [card("compliance.h.admin", el("p", "muted", t("compliance.admin.only")))];
  const data = await NG.api(tpath("/members"));
  const rows = [];
  for (const m of data.members) for (const role of m.roles) rows.push([m.display_name, m.email, state.meta.roles.find(r => r.id === role)?.label || role,
    button("compliance.admin.revoke", async () => {
      if (await NG.confirmDialog(t("compliance.admin.revoke_confirm"), { danger: true }))
        act(() => NG.api(tpath(`/members/${m.user_id}/${role}`), { method: "DELETE" }));
    })]);
  const email = input("email"); const role = select(state.meta.roles.map(r => [r.id, r.label]), "executive_readonly", false);
  const grant = el("div", "cc-form");
  grant.append(field(t("compliance.admin.email"), email), field(t("compliance.admin.role"), role),
    button("compliance.admin.grant", () => act(() => NG.api(tpath("/members"), { json: { email: email.value, role: role.value } })), "btn btn-primary"));
  const optional = state.meta.frameworks.filter(f => f.optional);
  const settings = el("div", "cc-form"); const checks = {};
  for (const f of optional) { const c = input("checkbox"); checks[f.id] = c; settings.append(field(`${f.short} — ${t("compliance.admin.enable")}`, c)); }
  const deadlineInputs = {};
  for (const spec of Object.values(state.meta.registers)) for (const d of spec.workflow?.deadlines || []) {
    const i = input("number", ""); i.placeholder = String(d.hours); deadlineInputs[d.key] = i;
    settings.append(field(`${d.label} (${d.source}) — ${t("compliance.admin.hours")}`, i));
  }
  settings.append(button("compliance.save", () => act(() => {
    const deadlines = {};
    for (const [k, i] of Object.entries(deadlineInputs)) if (i.value) deadlines[k] = Number.parseInt(i.value, 10);
    return NG.api(tpath("/settings"), { method: "PUT", json: { deadlines, retention: {}, enabled_optional: optional.filter(f => checks[f.id].checked).map(f => f.id) } });
  }), "btn btn-primary"));
  return [card("compliance.h.members", table(["compliance.th.who", "compliance.admin.email", "compliance.admin.role", ""], rows), grant),
    card("compliance.h.settings", el("p", "muted", t("compliance.admin.settings_note")), settings)];
}

// ------------------------------------------------------------------ shell
const VIEWS = { overview: viewOverview, profile: viewProfile, requirements: viewRequirements, registers: viewRegisters,
  evidence: viewEvidence, reports: viewReports, admin: viewAdmin };

async function refresh() {
  state.overview = await NG.api(tpath("/overview"));
  state.perms = new Set(state.overview.me.permissions);
  state.me = state.overview.me;
  await render();
}

async function render() {
  for (const b of document.querySelectorAll("#tabs .tab")) b.classList.toggle("active", b.dataset.tab === state.tab);
  try {
    const parts = await VIEWS[state.tab]();
    $("view").replaceChildren(...parts.filter(Boolean));
  } catch (e) { $("view").replaceChildren(card(null, el("p", "cc-overdue", e.message))); }
}

async function chooseTenant(slug) {
  state.tenant = slug;
  try { await refresh(); } catch (e) { $("view").replaceChildren(card(null, el("p", "cc-overdue", e.message))); }
}

async function init() {
  await initI18n();
  const user = await NG.initSession();
  if (!user) return;
  state.meta = await NG.api(`${API}/meta`);
  const mine = await NG.api(`${API}/tenants`);
  const sel = $("tenantSelect");
  for (const tn of mine.tenants) { const o = el("option", "", tn.name); o.value = tn.slug; sel.append(o); }
  sel.addEventListener("change", () => chooseTenant(sel.value));
  if (mine.can_create) {
    $("newTenantBtn").hidden = false;
    $("newTenantBtn").addEventListener("click", () => newTenantForm());
  }
  for (const b of document.querySelectorAll("#tabs .tab")) b.addEventListener("click", () => { state.tab = b.dataset.tab; render(); });
  if (!mine.tenants.length) { $("noTenant").hidden = false; $("tabs").hidden = true; return; }
  await chooseTenant(mine.tenants[0].slug);
}

function newTenantForm() {
  const slug = input(); const name = input();
  slug.placeholder = "acme-gr";
  $("view").replaceChildren(card("compliance.h.new_tenant", field(t("compliance.tenant.slug"), slug), field(t("compliance.tenant.name"), name),
    button("compliance.tenant.create", async () => {
      try { await NG.api(`${API}/tenants`, { json: { slug: slug.value, name: name.value } }); location.reload(); } catch (e) { fail(e); }
    }, "btn btn-primary")));
  $("noTenant").hidden = true; $("tabs").hidden = false;
}

init();
