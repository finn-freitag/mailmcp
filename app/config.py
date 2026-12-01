"""Static configuration from environment variables.

Everything else (accounts, channels, API keys, ...) lives in the database and is
managed through the web UI.
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path


def _bool(name: str, default: bool) -> bool:
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() in ("1", "true", "yes", "on")


DATA_DIR = Path(os.environ.get("MAILMCP_DATA_DIR", "./data")).resolve()
DATA_DIR.mkdir(parents=True, exist_ok=True)

# Public URL under which this instance is reachable (used in approval links).
# Can also be changed in the web UI; the env var is the initial default.
BASE_URL = os.environ.get("MAILMCP_BASE_URL", "http://localhost:8000").rstrip("/")

# Optional: set the admin password via env (otherwise a first-run setup page asks for it).
ADMIN_PASSWORD = os.environ.get("MAILMCP_ADMIN_PASSWORD") or None

# Maximum total attachment size per mail in MB.
MAX_ATTACHMENT_MB = int(os.environ.get("MAILMCP_MAX_ATTACHMENT_MB", "25"))

# Set to true when served via HTTPS (marks the session cookie as Secure).
SECURE_COOKIES = _bool("MAILMCP_SECURE_COOKIES", BASE_URL.startswith("https://"))

# Allow passing the API key as ?api_key=... query parameter (for MCP clients that
# cannot send custom headers). Header auth is always available.
ALLOW_QUERY_API_KEY = _bool("MAILMCP_ALLOW_QUERY_API_KEY", True)


def _load_secret() -> str:
    env = os.environ.get("MAILMCP_SECRET_KEY")
    if env:
        return env
    f = DATA_DIR / "secret.key"
    if f.exists():
        return f.read_text().strip()
    s = secrets.token_urlsafe(48)
    f.write_text(s)
    try:
        f.chmod(0o600)
    except OSError:
        pass
    return s


SECRET_KEY = _load_secret()
DATABASE_URL = os.environ.get("MAILMCP_DATABASE_URL", f"sqlite:///{DATA_DIR / 'mailmcp.db'}")
