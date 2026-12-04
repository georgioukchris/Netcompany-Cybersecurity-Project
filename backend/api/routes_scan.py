"""Health, providers, /api/scan and the Secure AI Chat."""
import logging

from fastapi import APIRouter, Depends, HTTPException, Request

from identity import access
from core import limits
from dlp import safe_rewrite
from observability import security_log
from ai import gateway
from ai.gateway import chat as ai_chat
from api.deps import enforce_rate, require_scan_client, require_user, session_user_from
from api.schemas import ChatRequest, ScanRequest
from api.services import guarded_scan, mask_text, policy_check, redact_entities
from api.settings import DEBUG as _DEBUG
from core.database import get_connection
from version import __version__
from dlp import policy_versions
from dlp.policy import evaluate_policy, policy_rows
from dlp.pseudonymizer import CHAT_SEPARATOR, Vault, pseudonymize, restore, split_entities

logger = logging.getLogger("ai_shield")
router = APIRouter()


@router.get("/health")
def health():
    return {"status": "ok", "service": "NexGuard", "version": __version__}

@router.get("/health/ready")
def health_ready():
    """Readiness: the API can reach PostgreSQL. 503 otherwise (used by the container healthcheck).
    No details in the answer; the reason goes to the log."""
    try:
        with get_connection() as conn:
            conn.execute("SELECT 1")
    except Exception as exc:  # readiness says not ready; no details to the caller
        logger.warning("Readiness check failed: %s", type(exc).__name__)
        raise HTTPException(status_code=503, detail="Database unavailable") from exc
    return {"status": "ready", "service": "NexGuard", "version": __version__}


@router.get("/api/providers")
def providers():
    return {"providers": gateway.supported()}

@router.get("/api/policy", dependencies=[Depends(require_user)])
def user_policy():
    """The DLP matrix in force, for the User Dashboard's "how it protects you" panel."""
    rules, version = policy_versions.effective(None)
    return {"rows": policy_rows(rules), "version": version}


@router.post("/api/scan")
def scan(request: ScanRequest, http_request: Request, client: access.Client = Depends(require_scan_client)):
    """Authenticated scan (signed-in user or enrolled extension). The audit identity comes
    from the session / credential; a user_id in the body is ignored."""
    enforce_rate(limits.scan_rate, client, http_request)
    scan_result, policy, allowed, safe_prompt, incident = policy_check(
        request.prompt, client.audit_id, request.tool_name,
        request.confirm_warning, warn_incident_id=request.warn_incident_id, offer_rewrite=True,
        install_id=client.install_id, team=client.team)
    return {
        "incident_id": incident["id"], "action": policy["action"],
        "risk": policy["risk"], "reason": policy["reason"],
        "rules": policy["rules"], "redact_types": policy["redact_types"],
        "findings": scan_result["findings"], "forward_allowed": allowed,
        "safe_prompt": safe_prompt if allowed else None,
        "entities": scan_result["entities"] if allowed else [],
        "safe_rewrite": scan_result["safe_rewrite"],
    }


def chat_safe_rewrite(messages: list, all_entities: list[dict], rules: dict | None = None) -> dict | None:
    """Safe version of the LAST message only (the one the user can still edit). Offered only if
    no earlier message contains a blocked value; the re-scan covers the whole context.
    rules: the DLP rules of the policy version in force (the same ones that decided the request)."""
    per = split_entities(all_entities, [len(m.content) for m in messages])
    if any(evaluate_policy([{"type": e["type"]} for e in local], rules)["action"] == "BLOCK" for local in per[:-1]):
        return None
    prefix = "".join(m.content + CHAT_SEPARATOR for m in messages[:-1])

    def scan_in_context(last_text: str) -> dict:
        result = guarded_scan(prefix + last_text)
        shift = len(prefix)
        return {**result, "entities": [{**e, "start": e["start"] - shift, "end": e["end"] - shift}
                                       for e in result["entities"] if e["start"] >= shift]}

    return safe_rewrite.build_safe_rewrite(messages[-1].content, per[-1], scan_in_context)


def _pseudonymize_context(messages, entities: list[dict], vault: Vault) -> tuple[list[dict], dict | None]:
    """(outgoing messages, first value that is still visible). One vault for the whole request, so the same
    person / AFM / account gets the same token in every message of the context."""
    per_message = split_entities(entities, [len(m.content) for m in messages])
    outgoing = [{"role": m.role, "content": pseudonymize(m.content, local, vault) if local else m.content}
                for m, local in zip(messages, per_message, strict=True)]
    # NO SCAN - NO SEND: no value that had to be hidden may still be in the outgoing text.
    for message, local, out in zip(messages, per_message, outgoing, strict=True):
        for e in local:
            value = message.content[e["start"]:e["end"]].strip()
            if len(value) >= 4 and value in out["content"]:
                return outgoing, e
    return outgoing, None


def _ask_provider(provider: str, model: str | None, outgoing: list[dict]) -> str:
    try:
        return ai_chat(provider, model, outgoing)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except limits.Busy as exc:
        raise HTTPException(status_code=503, detail="Το AI είναι απασχολημένο αυτή τη στιγμή. Δοκίμασε ξανά σε λίγο.") from exc
    except Exception as exc:  # any provider SDK error: 502 with a safe message
        logger.exception("AI provider request failed")
        message = str(exc)[:300] if _DEBUG else "Ο AI provider δεν ήταν διαθέσιμος. Έλεγξε το API key, τα όρια χρήσης και τη σύνδεση."
        raise HTTPException(status_code=502, detail=message) from exc


def _guard_answer(answer: str, rules: dict, vault: Vault) -> tuple[str, dict]:
    """Scan the provider's answer (still with tokens) for NEW sensitive data the model produced itself and
    mask it irreversibly (or withhold a BLOCK-level answer); then restore the user's own values (this is the
    gateway's own page, not a third-party AI site). Returns (answer for the user, scan of the answer)."""
    response_scan = guarded_scan(answer[:limits.MAX_SCAN_REQUEST_CHARS])
    if evaluate_policy(response_scan["findings"], rules)["action"] == "BLOCK":
        answer = "Η απάντηση αποκλείστηκε από το NexGuard επειδή περιείχε ευαίσθητα δεδομένα."
    else:
        answer = mask_text(answer[:limits.MAX_SCAN_REQUEST_CHARS], redact_entities(response_scan["entities"], rules))
    return restore(answer, vault), response_scan


@router.post("/api/chat", dependencies=[Depends(require_user)])
def chat(request: ChatRequest, http_request: Request):
    """Secure AI Chat: scan the whole context -> policy -> pseudonymise -> provider -> guard the answer."""
    client = access.client_from_session(session_user_from(http_request))
    if client is None:
        raise HTTPException(status_code=401, detail="Απαιτείται σύνδεση.")
    enforce_rate(limits.scan_rate, client, http_request)
    provider = request.provider.lower().strip()
    if provider not in gateway.PROVIDERS:
        raise HTTPException(status_code=400, detail="Μη υποστηριζόμενος AI provider.")
    # Scan the entire context that will be forwarded, not only the latest turn.
    combined = CHAT_SEPARATOR.join(m.content for m in request.messages)
    scan_result, policy, allowed, _, incident = policy_check(
        combined, client.audit_id, provider, request.confirm_warning,
        warn_incident_id=request.warn_incident_id, team=client.team)
    action = policy["action"]
    # The policy version in force decides everything below too (the answer of the model, the safe
    # version): never the built-in defaults, which an admin may have made stricter.
    rules, _ = policy_versions.effective(client.team)
    if not allowed:
        return {
            "status": "blocked" if action == "BLOCK" else "confirmation_required",
            "incident_id": incident["id"], "action": action,
            "risk": policy["risk"], "reason": policy["reason"],
            "findings": scan_result["findings"], "reply": None,
            "safe_rewrite": chat_safe_rewrite(request.messages, scan_result["all_entities"], rules) if action == "BLOCK" else None,
        }
    vault = Vault()
    outgoing, leaked = _pseudonymize_context(request.messages, scan_result["entities"], vault)
    if leaked is not None:
        security_log.event("pseudonymization_failed", client=client.audit_id, type=leaked["type"])
        return {"status": "blocked", "incident_id": incident["id"], "action": "BLOCK", "risk": "HIGH",
                "reason": "Η ψευδωνυμοποίηση δεν ολοκληρώθηκε με ασφάλεια. Το μήνυμα δεν στάλθηκε.",
                "findings": scan_result["findings"], "reply": None}
    answer, response_scan = _guard_answer(_ask_provider(provider, request.model, outgoing), rules, vault)
    return {
        "status": "ok", "incident_id": incident["id"],
        "action": action, "risk": policy["risk"],
        "reason": policy["reason"], "findings": scan_result["findings"],
        "rules": policy["rules"],
        "reply": answer,
        "pseudonymized_count": len(vault),
        "response_findings": response_scan["findings"],
    }
