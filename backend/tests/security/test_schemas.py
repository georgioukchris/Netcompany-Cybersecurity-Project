"""Request validation shared by several endpoints (ProviderKey, TeamLabel) and backward
compatibility with old extensions that still send removed fields."""
import pytest
from pydantic import ValidationError

from security import fastapi_shim

fastapi_shim.install()
from api import schemas  # noqa: E402
from security.helpers import each  # noqa: E402

PROVIDER_MODELS = [
    lambda key: schemas.ShadowPromptScanRequest(prompt="γεια", provider_key=key),
    lambda key: schemas.ShadowFileScanRequest(content_base64="QUJDRA==", provider_key=key),
]


@pytest.mark.parametrize("make", PROVIDER_MODELS)
@pytest.mark.parametrize("key", sorted(schemas.SUPPORTED_AI_PROVIDERS))
def test_every_supported_provider_is_accepted_and_normalised(make, key):
    assert make(f"  {key.upper()} ").provider_key == key


def test_unknown_provider_error_lists_all_supported_ones():
    def check(make):
        with pytest.raises(ValidationError) as err:
            make("unknown-ai")
        message = str(err.value)
        assert "Μη υποστηριζόμενος AI provider" in message
        assert all(key in message for key in schemas.SUPPORTED_AI_PROVIDERS)
    each(PROVIDER_MODELS, check)


def test_removed_fields_from_old_extensions_are_ignored():
    def check(payload, model):
        body = model(**payload)
        assert not hasattr(body, "team_label") and not hasattr(body, "install_id")
    each([
        ({"prompt": "γεια", "provider_key": "chatgpt", "team_label": "HR"}, schemas.ShadowPromptScanRequest),
        ({"content_base64": "QUJDRA==", "provider_key": "claude", "team_label": "HR"}, schemas.ShadowFileScanRequest),
        ({"domain": "chatgpt.com", "install_id": "abcdefgh1234", "team_label": "Finance"}, schemas.ShadowEventRequest),
    ], check)


def test_team_label_rules():
    assert schemas.EnrollCodeRequest(team_label="  ").team_label == "Unassigned"
    assert schemas.EnrollCodeRequest(team_label="HR-2 Ops").team_label == "HR-2 Ops"
    with pytest.raises(ValidationError):
        schemas.EnrollCodeRequest(team_label="<script>")


def test_user_status_is_based_on_password_only():
    from api.routes_users import user_view
    base = {"id": 1, "email": "a@example.com", "name": "A", "role": "user", "disabled": False,
            "created_at": None, "last_login_at": None, "invite_expires_at": None, "active_sessions": 0}
    assert user_view({**base, "has_password": True})["status"] == "active"
    assert user_view({**base, "has_password": False})["status"] == "invited"
    assert user_view({**base, "has_password": True, "disabled": True})["status"] == "disabled"
    assert "google" not in user_view({**base, "has_password": True})
