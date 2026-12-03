"""Request bodies (pydantic) and the constants their validators use.

Reusable field types (ProviderKey, TeamLabel) keep one rule in one place: a new model just
declares `provider_key: ProviderKey` instead of copying a validator.

Unknown body fields are ignored (pydantic default), so an old extension that still sends a
removed field (e.g. team_label) keeps working; the server never reads it.
"""
import re
from typing import Annotated

from pydantic import AfterValidator, BaseModel, Field, field_validator

from dlp import file_scan
from dlp.intelligence import (
    RESOLUTION_CATEGORIES,
    TRANSITIONS,
)
from dlp.policy import CATEGORY_LABELS, REDACT_RULES, rule_for
from dlp.detectors import TOKEN_PREFIX

# The only AI services NexGuard supports (catalog, extension and Prompt Guard).
# Single list: config/providers.json (test_provider_registry.py keeps this in sync).
SUPPORTED_AI_PROVIDERS = {"chatgpt", "gemini", "claude", "copilot", "perplexity", "deepseek", "mistral"}
TEAM_LABEL_RE = re.compile(r"[\w .-]{1,40}")


def _provider_key(value: str) -> str:
    value = value.lower().strip()
    if value not in SUPPORTED_AI_PROVIDERS:
        raise ValueError("Μη υποστηριζόμενος AI provider. Υποστηρίζονται: " + ", ".join(sorted(SUPPORTED_AI_PROVIDERS)) + ".")
    return value


def _team_label(value: str) -> str:
    value = value.strip() or "Unassigned"
    if not TEAM_LABEL_RE.fullmatch(value):
        raise ValueError("Use a team code/name only; do not enter an employee name")
    return value


ProviderKey = Annotated[str, Field(min_length=2, max_length=80), AfterValidator(_provider_key)]
TeamLabel = Annotated[str, Field(max_length=40), AfterValidator(_team_label)]


class ScanRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=20000)
    # The caller's identity comes from its session / extension credential, never from the body.
    tool_name: str = Field(default="unknown", max_length=40, pattern=r"^[A-Za-z0-9 ._-]{1,40}$")
    confirm_warning: bool = False
    warn_incident_id: int | None = None

class ChatMessage(BaseModel):
    role: str
    content: str = Field(min_length=1, max_length=20000)
    @field_validator("role")
    @classmethod
    def valid_role(cls, value):
        if value not in {"user", "assistant"}:
            raise ValueError("role must be user or assistant")
        return value

class ShadowEventRequest(BaseModel):
    # The install and its team come from the extension credential, never from the body
    # (install_id / team_label were removed in 2.2.0; old extensions that still send them are fine).
    domain: str = Field(min_length=3, max_length=255)

    @field_validator("domain")
    @classmethod
    def valid_domain(cls, value):
        value = value.strip().lower().rstrip(".")
        if not re.fullmatch(r"[a-z0-9.-]+", value) or ".." in value or value.startswith("."):
            raise ValueError("domain must be a hostname only; URL paths and schemes are not accepted")
        return value


class VaultMatch(BaseModel):
    """A value already in the extension's local vault was found again in the prompt.
    Only the pseudonym TYPE and a count are sent, never the value or the token."""
    token_type: str = Field(min_length=2, max_length=30)
    count: int = Field(ge=1, le=1000)

    @field_validator("token_type")
    @classmethod
    def valid_token_type(cls, value):
        value = value.upper().strip()
        if not re.fullmatch(r"[A-Z_]{2,30}", value):
            raise ValueError("Invalid token type")
        return value


TOKEN_TYPE_TO_FINDING = {prefix: ftype for ftype, prefix in TOKEN_PREFIX.items()}
# Finding types the DLP matrix hides as pseudonyms (REDACT / WARN_REDACT).
POLICY_RULES_REDACTABLE = {t for t in CATEGORY_LABELS if rule_for(t) in REDACT_RULES}
SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}



class ShadowPromptScanRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=20000)
    provider_key: ProviderKey
    confirm_warning: bool = False
    # When confirming a WARN, the id returned by the first scan: that incident is marked
    # "confirmed by the user" instead of logging a second incident.
    warn_incident_id: int | None = None
    vault_matches: list[VaultMatch] = Field(default_factory=list, max_length=50)
    # One-time value from the extension: the signed verdict is bound to it (no replay).
    nonce: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{16,64}$")


class ShadowFileScanRequest(BaseModel):
    """A file the user is attaching on an AI website. Sent base64-encoded by the extension
    to this backend; processed in memory (isolated worker), never stored or logged."""
    content_base64: str = Field(min_length=4, max_length=(file_scan.MAX_FILE_BYTES * 4) // 3 + 4096)
    # Used only to detect a disguised file (extension vs real content). Never stored or logged.
    filename: str | None = Field(default=None, max_length=255)
    provider_key: ProviderKey
    confirm_warning: bool = False
    warn_incident_id: int | None = None
    # Safe Redirect: the user chose to continue in the company Secure AI Chat. The extracted text
    # (not the file) is kept for a one-time handoff link; nothing is attached on the AI site.
    handoff: bool = False
    nonce: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{16,64}$")


class EnrollCodeRequest(BaseModel):
    team_label: TeamLabel = "Unassigned"


class ShadowToolStatusRequest(BaseModel):
    status: str
    @field_validator("status")
    @classmethod
    def valid_status(cls, value):
        value = value.upper().strip()
        if value not in {"APPROVED", "UNAPPROVED", "REVIEW"}:
            raise ValueError("status must be APPROVED, UNAPPROVED or REVIEW")
        return value


class IncidentActionRequest(BaseModel):
    action: str
    analyst: str = Field(min_length=2, max_length=254)   # replaced by the signed-in admin's e-mail
    note: str | None = Field(default=None, max_length=1000)
    resolution_category: str | None = None

    @field_validator("action")
    @classmethod
    def valid_action(cls, value):
        value = value.upper().strip()
        if value not in TRANSITIONS:
            raise ValueError("action must be ACKNOWLEDGE, INVESTIGATE or RESOLVE")
        return value

    @field_validator("analyst")
    @classmethod
    def valid_analyst(cls, value):
        value = value.strip()
        if not re.fullmatch(r"[\w .@-]{2,60}", value):
            raise ValueError("Analyst: γράμματα, αριθμοί, κενό, . @ - (2-60 χαρακτήρες)")
        return value

    @field_validator("note")
    @classmethod
    def clean_note(cls, value):
        value = (value or "").strip()
        return value or None

    @field_validator("resolution_category")
    @classmethod
    def valid_resolution(cls, value):
        if value is None or value == "":
            return None
        value = value.upper().strip()
        if value not in RESOLUTION_CATEGORIES:
            raise ValueError("Unknown resolution category")
        return value


class ChatRequest(BaseModel):
    provider: str = Field(default="gemini", max_length=30)
    model: str | None = None
    messages: list[ChatMessage] = Field(min_length=1, max_length=20)
    confirm_warning: bool = False
    warn_incident_id: int | None = None


# ---------------------------------------------------------------- Safe Redirect (handoffs.py)
HANDOFF_MAX_CHARS = 12000


class HandoffCreateRequest(BaseModel):
    """Extension -> backend: the prompt the user chose to continue in the company AI."""
    prompt: str = Field(min_length=1, max_length=HANDOFF_MAX_CHARS)   # same limit as the chat input box
    provider_key: ProviderKey


class HandoffRedeemRequest(BaseModel):
    token: str = Field(min_length=20, max_length=64, pattern=r"^[A-Za-z0-9_-]+$")


# ---------------------------------------------------------------- Honeytokens (honeytokens.py)
HONEYTOKEN_TYPES = ("AFM", "IBAN", "CREDIT_CARD", "EMAIL", "API_SECRET")


class HoneytokenCreateRequest(BaseModel):
    token_type: str
    # Name of the document the value is planted in (shown to admins only).
    label: str = Field(min_length=3, max_length=120)

    @field_validator("token_type")
    @classmethod
    def known_type(cls, value: str) -> str:
        if value not in HONEYTOKEN_TYPES:
            raise ValueError("token_type: " + ", ".join(HONEYTOKEN_TYPES))
        return value

    @field_validator("label")
    @classmethod
    def clean_label(cls, value: str) -> str:
        value = re.sub(r"[\x00-\x1f\x7f]", " ", value).strip()
        if len(value) < 3:
            raise ValueError("label too short")
        return value
