"""Admin Console: honeytokens (decoy values in confidential documents, see honeytokens.py)."""
import logging

from fastapi import APIRouter, Depends, HTTPException, Request

from dlp import honeytokens
from observability import security_log
from api.deps import admin_actor, check_same_origin, require_admin
from api.schemas import HoneytokenCreateRequest

logger = logging.getLogger("ai_shield")
router = APIRouter()


@router.get("/api/admin/honeytokens", dependencies=[Depends(require_admin)])
def list_honeytokens():
    return {"honeytokens": honeytokens.list_tokens(), "hits": honeytokens.recent_hits(50),
            "types": list(honeytokens.TYPES)}


@router.post("/api/admin/honeytokens", dependencies=[Depends(require_admin)])
def create_honeytoken(request: HoneytokenCreateRequest, http_request: Request):
    """The value is returned ONCE: only a keyed digest and a short hint are stored."""
    check_same_origin(http_request)
    actor, _ = admin_actor(http_request)
    row, value = honeytokens.create(request.token_type, request.label, actor)
    security_log.event("honeytoken_created", actor=actor, honeytoken=row["id"], kind=row["token_type"])
    return {"honeytoken": row, "value": value}


@router.post("/api/admin/honeytokens/{token_id}/revoke", dependencies=[Depends(require_admin)])
def revoke_honeytoken(token_id: int, http_request: Request):
    check_same_origin(http_request)
    actor, _ = admin_actor(http_request)
    row = honeytokens.revoke(token_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Το honeytoken δεν βρέθηκε ή είναι ήδη ανενεργό.")
    security_log.event("honeytoken_revoked", actor=actor, honeytoken=token_id)
    return {"honeytoken": row}
