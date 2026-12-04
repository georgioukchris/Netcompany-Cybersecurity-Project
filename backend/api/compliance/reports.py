"""Reports: CSV and HTML (print to PDF), every one with the no-certification disclaimer."""
from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import Response

from observability import security_log
from api.compliance.common import P, catalogue, ctx, requirement_rows
from compliance import assessment, records, reports, store
from compliance.model import EXPORT

router = APIRouter()


@router.get(P + "/t/{tenant}/reports/{kind}.{fmt}")
def report(tenant: str, kind: str, fmt: str, request: Request):
    c = ctx(request, tenant, EXPORT)
    if kind not in reports.REPORT_KINDS or fmt not in ("csv", "html"):
        raise HTTPException(status_code=404, detail="Δεν βρέθηκε.")
    reg = catalogue()
    title, scope = reports.REPORT_KINDS[kind]
    rows = [r for r in requirement_rows(c) if scope is None or r["framework"] in scope]
    names = store.member_names(c.tid)
    stamp = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    evidence_rows = [e for e in store.list_evidence(c.tid) if scope is None or e["framework"] in scope]
    filename = f"nexguard-{c.tenant['slug']}-{kind}-{datetime.now(UTC):%Y%m%d}"
    security_log.event("compliance_report", kind=kind, fmt=fmt, user=c.user["email"], tenant=c.tenant["slug"])
    if kind == "legal_review":
        frameworks = reports.legal_review_frameworks(reg, store.catalog_reviews(c.tid))
        if fmt == "csv":
            return _download(reports.legal_review_csv(frameworks), filename + ".csv", "text/csv; charset=utf-8")
        return _download(reports.legal_review_html(title, c.tenant["name"], stamp, frameworks), filename + ".html",
                         "text/html; charset=utf-8")
    if kind == "dpia":
        rows_dpia = store.list_records(c.tid, "gdpr_dpia") if records.can_read(reg.registers["gdpr_dpia"], c.perms) else []
        if fmt == "csv":
            cols = ["id", "state", "title", "residual_risk", "description", "necessity", "risks", "measures", "dpo_opinion"]
            return _download(reports.to_csv(cols, [{"id": r["id"], "state": r["state"], **r["data"]} for r in rows_dpia]),
                             filename + ".csv", "text/csv; charset=utf-8")
    if fmt == "csv":
        if kind == "evidence":
            cols = ["id", "framework", "requirement_id", "control_id", "evidence_type", "title", "current_version",
                    "verification", "author", "reviewer", "reviewed_at", "expires_at", "retention_until", "chain_head"]
            data = [{**e, "author": names.get(e["author_id"]), "reviewer": names.get(e["reviewer_id"])} for e in evidence_rows]
        else:
            cols = ["framework", "id", "article", "title", "applies", "status", "risk", "owner", "due_date", "verified_evidence",
                    "version", "application_date", "source"]
            data = rows
        return _download(reports.to_csv(cols, data), filename + ".csv", "text/csv; charset=utf-8")
    verified = [{**e, "chain_head": (e["chain_head"] or "")[:16]} for e in evidence_rows if e["verification"] == "verified"]
    verified_req = {e["requirement_id"] for e in verified}
    decisions = store.applicability(c.tid)
    sections = {
        "technical": [{**ctl, "requirements": ", ".join(ctl["requirements"])} for ctl in reg.controls.values()
                      if ctl["type"] == "technical" and (scope is None or any(
                          reg.requirements[r]["framework"] in scope for r in ctl["requirements"]))],
        "verified": verified,
        "unverified": [r for r in rows if r["status"] in ("IMPLEMENTED",) and r["id"] not in verified_req],
        "legal": [{"framework": reg.frameworks[f].short,
                   "decision": ("Εφαρμόζεται" if d["applicable"] else "Δεν εφαρμόζεται"),
                   "reasoning": d["reasoning"],
                   "approved": ("Εγκρίθηκε " + str(d["approved_at"])[:10]) if d["state"] == "approved" else
                               ("Απορρίφθηκε" if d["state"] == "rejected" else "ΕΚΚΡΕΜΕΙ έγκριση")}
                  for f, d in decisions.items() if scope is None or f in scope],
        "risks": assessment.gap_analysis(rows),
        "remediation": [{**r, "owner": names.get(r["owner_id"])} for r in store.list_remediations(c.tid)
                        if scope is None or reg.requirements.get(r["requirement_id"], {}).get("framework") in scope],
    }
    return _download(reports.to_html(title, c.tenant["name"], stamp, sections), filename + ".html", "text/html; charset=utf-8")


def _download(content: str, filename: str, media_type: str) -> Response:
    return Response(content=content, media_type=media_type, headers={
        "Content-Disposition": f'attachment; filename="{filename}"', "Content-Security-Policy": reports.REPORT_CSP,
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})
