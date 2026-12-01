"""Small helpers shared by the integration tests (fixtures are in conftest.py)."""
import uuid

STRONG_PASSWORD = "Integration-Test-Passw0rd!"


def unique_email(prefix: str = "it") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:10]}@example.com"
