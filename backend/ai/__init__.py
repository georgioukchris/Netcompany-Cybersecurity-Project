"""AI provider gateway for the Secure AI Chat (gateway.py) and one adapter module per provider (gemini.py).
Only content that passed the DLP pipeline reaches a provider; the extension never calls one."""
