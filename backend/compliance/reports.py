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


# The HTML report is downloaded (attachment), never rendered by the app; still, it runs no script at all.
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
