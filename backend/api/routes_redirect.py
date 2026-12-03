"""Safe Redirect: unapproved AI service -> company Secure AI Chat (see handoffs.py)."""
import logging

from fastapi import APIRouter, Depends, HTTPException, Request

from identity import access
from dlp import handoffs
from core import limits
from observability import security_log
from api.deps import (
    enforce_rate,
    require_admin,
    require_extension,
    require_user,
    session_user_from,
)
from api.schemas import HandoffCreateRequest, HandoffRedeemRequest
from api.settings import UNAPPROVED_AI_MODE

logger = logging.getLogger("ai_shield")
router = APIRouter()


@router.post("/api/shadow/handoff")
def create_handoff(request: HandoffCreateRequest, http_request: Request,
                   client: access.InstallClient = Depends(require_extension)):
    """One-time link that opens the prompt in the Secure AI Chat. The prompt stays in memory only."""
    enforce_rate(limits.scan_rate, client, http_request)
    if UNAPPROVED_AI_MODE == "off":
        raise HTTPException(status_code=409, detail="Η ασφαλής μεταφορά είναι απενεργοποιημένη από την πολιτική.")
    try:
        token = handoffs.create(request.prompt, request.provider_key, client.team, client.install_id)
    except Exception as exc:  # fail closed: 503, nothing forwarded; details in the log
        logger.exception("Could not create handoff")
        raise HTTPException(status_code=503, detail="Η ασφαλής μεταφορά δεν είναι διαθέσιμη αυτή τη στιγμή.") from exc
    security_log.event("handoff_created", client=client.audit_id, provider=request.provider_key, chars=len(request.prompt))
    return {"url": f"/app/#handoff={token}", "expires_in": handoffs.HANDOFF_TTL_SECONDS}


@router.post("/api/handoff/redeem", dependencies=[Depends(require_user)])
def redeem_handoff(request: HandoffRedeemRequest, http_request: Request):
    """Signed-in user: the prompt of a valid one-time link (then it is gone)."""
    user = session_user_from(http_request)
    if user is None:                       # session ended between the dependency and here
        raise HTTPException(status_code=401, detail="Απαιτείται σύνδεση.")
    result = handoffs.redeem(request.token, user["id"])
    if result is None:
        raise HTTPException(status_code=404, detail="Ο σύνδεσμος μεταφοράς έληξε ή χρησιμοποιήθηκε ήδη.")
    security_log.event("handoff_redeemed", client=user["email"], provider=result["provider_key"])
    return result


@router.get("/api/admin/safe-redirect", dependencies=[Depends(require_admin)])
def safe_redirect_summary(days: int = 7):
    days = min(max(days, 1), 90)
    return {"mode": UNAPPROVED_AI_MODE, "days": days, "ttl_seconds": handoffs.HANDOFF_TTL_SECONDS,
            **handoffs.summary(days)}
