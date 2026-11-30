"""Process-wide settings read once from the environment."""
import os

DEBUG = os.getenv("DEBUG", "false").lower() == "true"

# What happens on an AI service marked UNAPPROVED in the Shadow AI inventory (handoffs.py):
#   offer   - the extension offers "continue safely in the company AI" (Safe Redirect); the user may stay
#   require - prompts and files to it are blocked (UNAPPROVED_AI_TOOL); Safe Redirect is the way forward
#   off     - no difference from approved services
UNAPPROVED_AI_MODE = os.getenv("UNAPPROVED_AI_MODE", "offer").strip().lower()
if UNAPPROVED_AI_MODE not in {"offer", "require", "off"}:
    UNAPPROVED_AI_MODE = "offer"

# HTTPS deployment (behind TLS): HSTS header and Secure cookies.
HTTPS = (os.getenv("COOKIE_SECURE", "").lower() == "true"
         or os.getenv("PUBLIC_BASE_URL", "").lower().startswith("https://"))
HSTS_VALUE = "max-age=31536000; includeSubDomains"
