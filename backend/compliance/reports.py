"""Exportable reports: CSV (spreadsheets) and a self-contained, printable HTML document (Print → Save as PDF).

Every report separates, in this order: technical implementation, verified evidence, unverified claims,
legal assessment (applicability decisions and their approval), remaining risks (gaps) and remediation
actions. It always says that it is not a certification or a statement of legal compliance.
Values are escaped (html.escape) and CSV cells that start with = + - @ are neutralised (CSV injection).
"""
from __future__ import annotations

import csv
import html
import io
from typing import Any

DISCLAIMER = ("Η αναφορά αυτή οργανώνει πληροφορίες για τη συμμόρφωση. ΔΕΝ αποτελεί πιστοποίηση, νομική γνώμη ή "
              "δήλωση πλήρους συμμόρφωσης. Οι νομικές εκτιμήσεις ισχύουν μόνο όπου αναφέρεται έγκριση από αρμόδιο πρόσωπο.")
REPORT_KINDS = {
    "unified": ("Ενιαία αναφορά συμμόρφωσης", None),
    "gdpr": ("Αξιολόγηση GDPR", ("gdpr", "gr_employee_privacy", "eprivacy")),
    "dpia": ("Αναφορά ΕΑΠΔ", ("gdpr",)),
    "nis2": ("Ανάλυση κενών NIS2", ("nis2",)),
    "ai_act": ("Αξιολόγηση AI Act", ("ai_act",)),
    "cra": ("Αναφορά ασφάλειας προϊόντος CRA", ("cra",)),
    "dora": ("Αναφορά κινδύνων ΤΠΕ DORA", ("dora",)),
    "evidence": ("Πακέτο τεκμηρίων", None),
    "legal_review": ("Πακέτο νομικού ελέγχου καταλόγων", None),
}


def safe_cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def to_csv(columns: list[str], rows: list[dict[str, Any]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(columns)
    for r in rows:
        writer.writerow([safe_cell(r.get(c)) for c in columns])
    return "﻿" + buf.getvalue()           # BOM: Excel opens Greek text correctly


def _e(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _table(columns: list[tuple[str, str]], rows: list[dict[str, Any]]) -> str:
    if not rows:
        return '<p class="empty">— Καμία εγγραφή —</p>'
    head = "".join(f"<th>{_e(label)}</th>" for _, label in columns)
    body = "".join("<tr>" + "".join(f"<td>{_e(r.get(key))}</td>" for key, _ in columns) + "</tr>" for r in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


CSS = """body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;margin:2rem;color:#111;font-size:12px}
h1{font-size:20px;margin:0 0 .25rem}h2{font-size:15px;margin:1.6rem 0 .4rem;border-bottom:1px solid #999}
.meta,.empty{color:#555}.disclaimer{border:1px solid #b45309;background:#fff7ed;padding:.6rem;margin:1rem 0}
table{border-collapse:collapse;width:100%;margin:.4rem 0}th,td{border:1px solid #bbb;padding:3px 5px;text-align:left;vertical-align:top}
th{background:#eee}@media print{body{margin:0}h2{break-after:avoid}tr{break-inside:avoid}}"""


def to_html(title: str, tenant: str, generated_at: str, sections: dict[str, Any]) -> str:
    """sections: technical, verified, unverified, legal, risks, remediation (lists of dicts)."""
    parts = [
        ("1. Τεχνική υλοποίηση (έλεγχοι NexGuard)", [("id", "Έλεγχος"), ("title", "Περιγραφή"), ("type", "Είδος"),
                                                    ("requirements", "Απαιτήσεις")], sections.get("technical", [])),
        ("2. Επαληθευμένα τεκμήρια", [("id", "Id"), ("title", "Τεκμήριο"), ("requirement_id", "Απαίτηση"),
                                      ("evidence_type", "Είδος"), ("version", "Έκδοση"), ("reviewed_at", "Επαλήθευση"),
                                      ("chain_head", "Hash")], sections.get("verified", [])),
        ("3. Μη επαληθευμένοι ισχυρισμοί (υλοποιήθηκαν χωρίς επαληθευμένο τεκμήριο)",
         [("id", "Απαίτηση"), ("title", "Τίτλος"), ("status", "Κατάσταση"), ("owner", "Υπεύθυνος")],
         sections.get("unverified", [])),
        ("4. Νομική εκτίμηση (εφαρμοστέο πλαίσιο)", [("framework", "Πλαίσιο"), ("decision", "Απόφαση"),
                                                    ("reasoning", "Αιτιολόγηση"), ("approved", "Έγκριση")],
         sections.get("legal", [])),
        ("5. Υπολειπόμενοι κίνδυνοι (κενά)", [("id", "Απαίτηση"), ("title", "Τίτλος"), ("status", "Κατάσταση"),
                                              ("risk", "Κίνδυνος"), ("due_date", "Προθεσμία")], sections.get("risks", [])),
        ("6. Ενέργειες αποκατάστασης", [("id", "Id"), ("title", "Ενέργεια"), ("requirement_id", "Απαίτηση"),
                                         ("state", "Κατάσταση"), ("owner", "Υπεύθυνος"), ("due_date", "Προθεσμία")],
         sections.get("remediation", [])),
    ]
    body = "".join(f"<h2>{_e(h)}</h2>{_table(cols, rows)}" for h, cols, rows in parts)
    return ("<!DOCTYPE html><html lang=\"el\"><head><meta charset=\"utf-8\">"
            f"<title>{_e(title)}</title><style>{CSS}</style></head><body>"
            f"<h1>{_e(title)}</h1><p class=\"meta\">{_e(tenant)} · {_e(generated_at)}</p>"
            f"<p class=\"disclaimer\">{_e(DISCLAIMER)}</p>{body}</body></html>")


# ------------------------------------------------------------------------------------------ legal review pack
# For the lawyer / DPO who reviews the requirement catalogues (compliance/catalog/*.json) outside the app.
# It lists exactly what the catalogue says, with its sources, and leaves the verdict columns EMPTY: the pack
# never states that a requirement is correct, and the binding decision is still recorded in the app
# (Έλεγχος καταλόγου), against the catalogue checksum printed here.
LEGAL_REVIEW_NOTE = ("Πακέτο για νομικό έλεγχο. Οι κατάλογοι απαιτήσεων είναι ΠΡΟΧΕΙΡΗ τεχνική αποτύπωση (AI-assisted) "
                     "και όχι νομική ερμηνεία. Ελέγξτε κάθε γραμμή με την επίσημη πηγή· οι στήλες «Ορθό;» και «Διόρθωση» "
                     "συμπληρώνονται από τον ελεγκτή. Η έγκριση καταγράφεται στο Κέντρο Συμμόρφωσης → Έλεγχος καταλόγου "
                     "και ισχύει μόνο για την έκδοση και το checksum που αναγράφονται.")
LEGAL_REVIEW_COLUMNS = ["framework", "catalog_version", "catalog_checksum", "id", "article", "title", "description",
                        "source", "publication_date", "effective_date", "application_date", "version", "amendments",
                        "reviewer_verdict", "reviewer_correction"]


def legal_review_frameworks(reg, reviews: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """One entry per framework: the catalogue's own metadata, the last in-app review and its requirements."""
    out = []
    for fw_id, cat in reg.catalogs.items():
        review = reviews.get(fw_id)
        if review is None:
            state = "Δεν έχει ελεγχθεί"
        elif review["checksum"] != cat.checksum:
            state = f"Ελέγχθηκε παλαιότερη έκδοση ({review['catalog_version']}): χρειάζεται νέος έλεγχος"
        else:
            state = ("Εγκρίθηκε " if review["decision"] == "approved" else "Απορρίφθηκε ") + str(review["reviewed_at"])[:10]
        out.append({"framework": fw_id, "name": reg.frameworks[fw_id].name, "instrument": reg.frameworks[fw_id].instrument,
                    "version": cat.version, "checksum": cat.checksum, "published": cat.published,
                    "review_status": cat.review_status, "prepared_by": cat.prepared_by, "sources": cat.sources,
                    "in_app_review": state,
                    "requirements": [{**r, "amendments": "; ".join(str(a) for a in r.get("amendments") or [])}
                                     for r in cat.requirements]})
    return out


def legal_review_csv(frameworks: list[dict[str, Any]]) -> str:
    rows = [{**r, "framework": f["framework"], "catalog_version": f["version"], "catalog_checksum": f["checksum"]}
            for f in frameworks for r in f["requirements"]]
    return to_csv(LEGAL_REVIEW_COLUMNS, rows)


def legal_review_html(title: str, tenant: str, generated_at: str, frameworks: list[dict[str, Any]]) -> str:
    cols = [("id", "Id"), ("article", "Διάταξη"), ("title", "Τίτλος"), ("description", "Περιγραφή στον κατάλογο"),
            ("source", "Πηγή"), ("application_date", "Εφαρμογή από"), ("amendments", "Τροποποιήσεις"),
            ("_verdict", "Ορθό; (Ν/Ο)"), ("_correction", "Διόρθωση / σχόλιο")]
    body = []
    for f in frameworks:
        meta = [("Νομοθέτημα", f["instrument"]), ("Έκδοση καταλόγου", f["version"]), ("Checksum", f["checksum"]),
                ("Δημοσίευση καταλόγου", f["published"]), ("Κατάσταση καταλόγου", f["review_status"]),
                ("Συντάχθηκε από", f["prepared_by"]), ("Έλεγχος στην εφαρμογή", f["in_app_review"]),
                ("Πηγές", " · ".join(f"{k}: {v}" for k, v in f["sources"].items()))]
        body.append(f"<h2>{_e(f['name'])}</h2>" + _table([("k", ""), ("v", "")], [{"k": k, "v": v} for k, v in meta])
                    + _table(cols, f["requirements"])
                    + '<table class="sign"><tr><th>Ελέγχθηκε από</th><th>Ιδιότητα</th><th>Ημερομηνία</th>'
                      "<th>Υπογραφή</th></tr><tr><td></td><td></td><td></td><td></td></tr></table>")
    return ("<!DOCTYPE html><html lang=\"el\"><head><meta charset=\"utf-8\">"
            f"<title>{_e(title)}</title><style>{CSS}.sign td{{height:2.2rem}}</style></head><body>"
            f"<h1>{_e(title)}</h1><p class=\"meta\">{_e(tenant)} · {_e(generated_at)}</p>"
            f"<p class=\"disclaimer\">{_e(LEGAL_REVIEW_NOTE)}</p><p class=\"disclaimer\">{_e(DISCLAIMER)}</p>"
            + "".join(body) + "</body></html>")


# The HTML report is downloaded (attachment), never rendered by the app; still, it runs no script at all.
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
