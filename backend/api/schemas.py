"""Request bodies (pydantic) and the constants their validators use."""
import re

from pydantic import BaseModel, Field, field_validator

from intelligence import (
    RESOLUTION_CATEGORIES,
    TRANSITIONS,
)
from policy import CATEGORY_LABELS, REDACT_RULES, rule_for
from scanner import TOKEN_PREFIX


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
    domain: str = Field(min_length=3, max_length=255)
    # Legacy fields, ignored: the install and its team come from the extension credential.
    install_id: str | None = Field(default=None, max_length=80)
    team_label: str = Field(default="Unassigned", max_length=40)

    @field_validator("domain")
    @classmethod
    def valid_domain(cls, value):
        value = value.strip().lower().rstrip(".")
        if not re.fullmatch(r"[a-z0-9.-]+", value) or ".." in value or value.startswith("."):
            raise ValueError("domain must be a hostname only; URL paths and schemes are not accepted")
        return value

    @field_validator("install_id")
    @classmethod
    def valid_install_id(cls, value):
        if value is not None and not re.fullmatch(r"[A-Za-z0-9_-]{8,80}", value):
            raise ValueError("invalid extension installation identifier")
        return value

    @field_validator("team_label")
    @classmethod
    def valid_team_label(cls, value):
        value = value.strip() or "Unassigned"
        if not re.fullmatch(r"[\w .-]{1,40}", value):
            raise ValueError("Use a team code/name only; do not enter an employee name")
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


# The only AI services AI Shield supports (catalog, extension and Prompt Guard).
# Guarded AI sites. The last four are protected by the extension's generic composer/send
# detection (best effort) and are catalogued as UNAPPROVED so Shadow Radar reports their use.
SUPPORTED_AI_PROVIDERS = {"chatgpt", "gemini", "claude", "copilot", "perplexity", "deepseek", "mistral"}


class ShadowPromptScanRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=20000)
    provider_key: str = Field(min_length=2, max_length=80)
    team_label: str = Field(default="Unassigned", max_length=40)
    confirm_warning: bool = False
    # When confirming a WARN, the id returned by the first scan: that incident is marked
    # "confirmed by the user" instead of logging a second incident.
    warn_incident_id: int | None = None
    vault_matches: list[VaultMatch] = Field(default_factory=list, max_length=50)

    @field_validator("provider_key")
    @classmethod
    def valid_prompt_provider(cls, value):
        value = value.lower().strip()
        if value not in SUPPORTED_AI_PROVIDERS:
            raise ValueError("provider_key must be chatgpt, gemini or claude")
        return value

    @field_validator("team_label")
    @classmethod
    def valid_prompt_team_label(cls, value):
        value = value.strip() or "Unassigned"
        if not re.fullmatch(r"[\w .-]{1,40}", value):
            raise ValueError("Use a team code/name only; do not enter an employee name")
        return value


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
    analyst: str = Field(min_length=2, max_length=60)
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
