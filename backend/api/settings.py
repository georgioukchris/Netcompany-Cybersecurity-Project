"""Process-wide settings read once from the environment."""
import os

DEBUG = os.getenv("DEBUG", "false").lower() == "true"
