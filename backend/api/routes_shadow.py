"""Browser-extension DLP endpoints: Shadow AI events, prompt / file scanning, policy preview."""
import base64
import binascii
import logging

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from identity import access
from dlp import file_scan
from dlp import handoffs
from core import limits
from dlp import policy_versions
from dlp import safe_rewrite
from observability import security_log
from identity import signing
from api.deps import enforce_rate, require_extension
from api.schemas import (
    HANDOFF_MAX_CHARS,
    POLICY_RULES_REDACTABLE,
    ShadowEventRequest,
    ShadowFileScanRequest,
    ShadowPromptScanRequest,
)
from api.services import guarded_scan, policy_check, record_event, redact_entities
from api.settings import UNAPPROVED_AI_MODE
from core.database import (
    confirm_warning_incident,
    get_shadow_catalog,
    record_shadow_event,
)
from dlp.policy import CATEGORY_LABELS, evaluate_policy, policy_rows
from dlp.detectors import TOKEN_PREFIX

logger = logging.getLogger("ai_shield")
router = APIRouter()


# --------------------------- AI Shadow Radar ---------------------------

@router.get("/api/shadow/catalog")
def shadow_catalog():
    """Minimal domain catalog consumed by the opt-in browser extension."""
    try:
        return {"tools": get_shadow_catalog()}
    except Exception as exc:  # fail closed: 503; details in the log
        logger.exception("Could not load Shadow AI catalog")
        raise HTTPException(status_code=503, detail="Shadow AI catalog unavailable") from exc


@router.post("/api/shadow/events")
def ingest_shadow_event(request: ShadowEventRequest, http_request: Request,
                        client: access.InstallClient = Depends(require_extension)):
    enforce_rate(limits.scan_rate, client, http_request)
    try:
        result = record_shadow_event(request.domain, f"install-{client.install_id}", client.team)
        if result is None:
            return {"recorded": False, "recognized": False, "message": "Domain is not in the AI tool catalog"}
        return {"recognized": True, **result}
    except Exception as exc:  # logged; the answer below says it was not recorded
        logger.exception("Could not record Shadow AI event")
        raise HTTPException(status_code=503, detail="Shadow AI event could not be recorded") from exc


def safe_redirect(provider_key: str) -> tuple[dict | None, bool]:
    """(redirect offer for the extension, whether the policy blocks this provider).
    An inventory lookup failure offers nothing extra; the content policy still applies."""
    if UNAPPROVED_AI_MODE == "off":
        return None, False
    try:
        status = handoffs.provider_status(provider_key)
    except Exception:  # no redirect offer; the content policy still applies
        logger.exception("Could not read provider status")
        return None, False
    if status != "UNAPPROVED":
        return None, False
    return {"provider_status": status, "mode": UNAPPROVED_AI_MODE}, UNAPPROVED_AI_MODE == "require"


def _redact_token_types() -> list[str]:
    return sorted({TOKEN_PREFIX.get(t, t) for t in POLICY_RULES_REDACTABLE})


@router.post("/api/shadow/scan-prompt")
def shadow_scan_prompt(request: ShadowPromptScanRequest, http_request: Request,
                       client: access.InstallClient = Depends(require_extension)):
    """Inspect a prompt before an AI website sends it to its provider.

    The raw prompt is processed in memory only. The incident audit stores provider,
    team (bound to the install server-side), policy action/risk and finding types/counts,
    never prompt text or matches.
    """
    enforce_rate(limits.scan_rate, client, http_request)
    redirect, blocked_provider = safe_redirect(request.provider_key)
    scan_result, policy, allowed, safe_prompt, incident = policy_check(
        request.prompt,
        user_id=client.audit_id,
        provider=request.provider_key,
        confirm_warning=request.confirm_warning,
        vault_matches=request.vault_matches,
        warn_incident_id=request.warn_incident_id,
        offer_rewrite=True,
        team=client.team,
        install_id=client.install_id,
        unapproved_tool=blocked_provider,
    )
    return with_verdict({
        "incident_id": incident["id"],
        "provider": request.provider_key,
        "team_label": client.team,
        "policy_version": scan_result.get("policy_version"),
        "action": policy["action"],
        "risk": policy["risk"],
        "reason": policy["reason"],
        "rules": policy["rules"],
        "block_types": policy["block_types"], "warn_types": policy["warn_types"],
        "redact_types": policy["redact_types"],
        # Pseudonym prefixes the extension may apply from its vault (e.g. AFM, IBAN).
        "redact_token_types": _redact_token_types(),
        "findings": scan_result["findings"],
        "forward_allowed": allowed,
        "safe_prompt": safe_prompt if allowed else None,
        # Positions only (code-point offsets + token type) of values whose DLP rule is
        # REDACT / WARN_REDACT. The extension replaces them with [AFM_001]-style tokens.
        "entities": scan_result["entities"] if allowed else [],
        # BLOCK only: the same prompt without the forbidden values (re-scanned, never sent automatically).
        "safe_rewrite": scan_result["safe_rewrite"],
        # UNAPPROVED AI service: offer to continue in the company Secure AI Chat (POST /api/shadow/handoff).
        "redirect": redirect,
        "credential_rotate": client.rotate,
    }, client, request.nonce, request.prompt)


def incident_content_type(kind: str) -> str:
    if kind == "pdf":
        return "pdf"
    if kind in file_scan.IMAGE_KINDS:
        return "image"
    if kind in file_scan.OOXML_KINDS or kind in {"xls", "doc"}:
        return "office"
    if kind in file_scan.TEXT_KINDS:
        return "data"
    return "file"


def file_handoff(text: str, kind: str, provider_key: str, client: access.Client, redirect: dict | None) -> dict:
    """Safe Redirect for an attached file: its extracted text (never the file) is kept for a
    one-time link to the Secure AI Chat, where it is scanned again before anything is sent.
    Nothing is attached on the AI site in any case."""
    refused = {"action": "BLOCK", "risk": "HIGH", "forward_allowed": False, "upload_original": False,
               "handoff_url": None, "redirect": redirect}
    if redirect is None:
        raise HTTPException(status_code=409, detail="Η ασφαλής μεταφορά δεν ισχύει για αυτό το εργαλείο AI.")
    if len(text) > HANDOFF_MAX_CHARS:
        limit = f"{HANDOFF_MAX_CHARS:,}".replace(",", ".")
        return {**refused, "reason": f"Το κείμενο του αρχείου ξεπερνά τους {limit} χαρακτήρες και δεν μεταφέρεται. "
                                     "Χρησιμοποίησε απευθείας το εταιρικό Secure AI Chat."}
    try:
        token = handoffs.create(text, provider_key, client.team, client.install_id)
    except Exception as exc:  # fail closed: 503, nothing forwarded; details in the log
        logger.exception("Could not create file handoff")
        raise HTTPException(status_code=503, detail="Η ασφαλής μεταφορά δεν είναι διαθέσιμη αυτή τη στιγμή.") from exc
    security_log.event("handoff_created", client=client.audit_id, provider=provider_key, chars=len(text), kind=kind)
    return {**refused, "reason": "Το αρχείο δεν επισυνάφθηκε εδώ· το κείμενό του μεταφέρθηκε στο εταιρικό Secure AI Chat.",
            "handoff_url": f"/app/#handoff={token}", "expires_in": handoffs.HANDOFF_TTL_SECONDS}


def with_verdict(result: dict, client: access.InstallClient, nonce: str | None, scanned: str) -> dict:
    """Add the signed verdict (signing.py) the extension checks before it lets anything leave the page."""
    _, version = policy_versions.effective(client.team)
    result["verdict"] = signing.verdict(client.install_uid, nonce, scanned, result.get("action", "BLOCK"),
                                        bool(result.get("forward_allowed")), result.get("policy_version") or version)
    return result


@router.post("/api/shadow/scan-file")
def shadow_scan_file(request: ShadowFileScanRequest, http_request: Request,
                     client: access.InstallClient = Depends(require_extension)):
    """The file scan below, with its signed verdict (bound to the exact base64 content sent)."""
    return with_verdict(_scan_file(request, http_request, client), client, request.nonce, request.content_base64)


def _uninspectable(exc: file_scan.FileInspectionError, size: int, request: ShadowFileScanRequest,
                   client: access.InstallClient) -> dict:
    """A file that cannot be inspected completely: BLOCK, an incident, a security event (NO SCAN - NO SEND)."""
    findings = [{"type": "UNINSPECTABLE_FILE", "severity": "high", "count": 1}]
    incident = record_event(client.audit_id, request.provider_key, "BLOCK", "HIGH", findings, "file", client.install_id)
    security_log.event("file_blocked", client=client.audit_id, provider=request.provider_key,
                       reason=exc.code, size=size, incident=incident["id"])
    return {"inspection": exc.code, "action": "BLOCK", "risk": "HIGH", "findings": findings,
            "incident_id": incident["id"], "reason": f"{exc.message} Για ασφάλεια δεν αποστέλλεται.",
            "forward_allowed": False, "upload_original": False}


def _without_text(request: ShadowFileScanRequest, client: access.InstallClient, content_type: str) -> dict:
    """Inspected, but no text at all (a photo, or a scan where OCR found nothing): WARN, needs confirmation."""
    findings = [{"type": "NO_TEXT_CONTENT", "severity": "medium", "count": 1}]
    incident = None
    if request.confirm_warning and request.warn_incident_id:
        incident = confirm_warning_incident(request.warn_incident_id, client.audit_id, request.provider_key)
    if incident is None:
        incident = record_event(client.audit_id, request.provider_key, "WARN", "MEDIUM", findings, content_type,
                                client.install_id)
        if request.confirm_warning:
            incident = confirm_warning_incident(incident["id"], client.audit_id, request.provider_key) or incident
    return {"inspection": "no_text", "action": "WARN", "risk": "MEDIUM", "findings": findings,
            "incident_id": incident["id"],
            "reason": "Το αρχείο δεν περιέχει αναγνώσιμο κείμενο, οπότε το περιεχόμενό του (π.χ. φωτογραφία) "
                      "δεν μπορεί να ελεγχθεί πλήρως. Χρειάζεται επιβεβαίωση.",
            "forward_allowed": request.confirm_warning, "upload_original": request.confirm_warning}


def _too_large() -> HTTPException:
    return HTTPException(status_code=413, detail=f"Το αρχείο ξεπερνά τα {file_scan.MAX_FILE_BYTES // (1024 * 1024)} MB.")


def _inspect_upload(request: ShadowFileScanRequest, client: access.InstallClient) -> dict:
    """Decode and inspect the upload: the extracted content, or the BLOCK answer for a file that cannot be
    inspected. Size checked on the encoded length first (no allocation); decoded only while holding a file
    slot, so concurrent large uploads cannot multiply memory use; the bytes are dropped right after."""
    if len(request.content_base64) > (file_scan.MAX_FILE_BYTES * 4) // 3 + 4:
        raise _too_large()
    data = b""
    try:
        with limits.file_gate.slot():
            try:
                data = base64.b64decode(request.content_base64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise HTTPException(status_code=400, detail="Μη έγκυρο περιεχόμενο αρχείου (base64).") from exc
            if len(data) > file_scan.MAX_FILE_BYTES:
                raise _too_large()
            return file_scan.inspect_file(data, request.filename)
    except limits.Busy as exc:
        raise HTTPException(status_code=503, detail="Ο έλεγχος αρχείων είναι απασχολημένος. Δοκίμασε ξανά σε λίγο.") from exc
    except file_scan.FileInspectionError as exc:
        return _uninspectable(exc, len(data), request, client)
    finally:
        del data


def _scan_file(request: ShadowFileScanRequest, http_request: Request, client: access.InstallClient) -> dict:
    """DLP for ANY file attached on ChatGPT / Gemini / Claude, with the same rules as prompts.

    The REAL type is detected from the content (not the name). Supported: PDF, DOCX, XLSX,
    PPTX, XLS, CSV, TXT, JSON, XML, PNG, JPEG, WEBP (images via local OCR).
    upload_original=True  -> the original file may be attached (ALLOW, or WARN confirmed with
                             nothing to pseudonymize).
    text + entities       -> REDACT-type data inside: the file must NOT be attached; the extension
                             pseudonymizes this text locally and puts it in the message instead.
    Anything that cannot be inspected completely is blocked and logged (NO SCAN - NO SEND).
    """
    enforce_rate(limits.file_rate, client, http_request)
    base = {"provider": request.provider_key, "team_label": client.team, "incident_id": None,
            "findings": [], "entities": [], "text": None, "rules": [], "block_types": [],
            "warn_types": [], "redact_types": [], "redact_token_types": [], "pages": None, "kind": None,
            "redirect": None}
    extracted = _inspect_upload(request, client)
    if "action" in extracted:                                 # could not be inspected: already BLOCKed
        return {**base, **extracted}
    kind, text = extracted["kind"], extracted.get("text") or ""
    content_type = incident_content_type(kind)
    if not text.strip():
        return {**base, "kind": kind, "pages": extracted.get("pages"), **_without_text(request, client, content_type)}
    is_image = kind in file_scan.IMAGE_KINDS
    redirect, blocked_provider = safe_redirect(request.provider_key)
    if request.handoff:
        return {**base, **file_handoff(text, kind, request.provider_key, client, redirect)}
    scan_result, policy, allowed, _, incident = policy_check(
        text, user_id=client.audit_id, provider=request.provider_key,
        confirm_warning=request.confirm_warning, warn_incident_id=request.warn_incident_id,
        content_type=content_type, max_chars=file_scan.MAX_TEXT_CHARS, image=is_image, install_id=client.install_id,
        unapproved_tool=blocked_provider, team=client.team)
    entities = scan_result["entities"] if allowed else []
    return {
        **base,
        "kind": kind,
        "inspection": "ocr" if extracted.get("ocr") else "ok",
        "pages": extracted.get("pages"),
        "chars": len(text),
        "incident_id": incident["id"],
        "action": policy["action"], "risk": policy["risk"], "reason": policy["reason"],
        "rules": policy["rules"], "block_types": policy["block_types"],
        "warn_types": policy["warn_types"], "redact_types": policy["redact_types"],
        "redact_token_types": _redact_token_types(),
        "findings": scan_result["findings"],
        "redirect": redirect,
        "forward_allowed": allowed,
        "upload_original": allowed and not entities,
        # Only when values must be pseudonymized: the text goes back to the user's own browser.
        "text": text if (entities and not is_image) else None,
        "entities": entities if not is_image else [],
    }


class PolicyPreviewRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=5000)


@router.get("/api/shadow/policy")
def shadow_policy(client: access.InstallClient = Depends(require_extension)):
    """DLP matrix for the extension's settings page (the policy in force for this install's team)."""
    rules, version = policy_versions.effective(client.team if client else None)
    return {"rows": policy_rows(rules), "version": version}


@router.post("/api/shadow/policy-preview")
def shadow_policy_preview(request: PolicyPreviewRequest, http_request: Request,
                          client: access.InstallClient = Depends(require_extension)):
    """Dry run from the extension's settings page: what would the DLP policy do with this text?
    Nothing is stored (no incident) and nothing is sent to any AI provider."""
    enforce_rate(limits.scan_rate, client, http_request)
    scan = guarded_scan(request.prompt)
    rules, version = policy_versions.effective(client.team)
    policy = evaluate_policy(scan["findings"], rules)
    entities = redact_entities(scan["entities"], rules) if policy["action"] != "BLOCK" else []
    rewrite = (safe_rewrite.build_safe_rewrite(request.prompt, scan["entities"], guarded_scan)
               if policy["action"] == "BLOCK" else None)
    return {
        "safe_rewrite": rewrite,
        "action": policy["action"], "risk": policy["risk"], "reason": policy["reason"],
        "rules": [{**r, "label": CATEGORY_LABELS.get(r["type"], r["type"])} for r in policy["rules"]],
        "findings": scan["findings"], "entities": entities, "stored": False, "policy_version": version,
    }
