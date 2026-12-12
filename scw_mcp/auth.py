"""Bearer-Token-Auth (timing-sicher) und Token-Laden aus Env. stdlib only."""

from __future__ import annotations

import hmac
import json
import logging
import os

from .validate import env

_log = logging.getLogger(__name__)

MIN_TOKEN_LENGTH = (
    32  # Mindestlaenge fuer MCP-Bearer-Tokens (Warnung darunter, PR #124)
)


def load_token(primary: str, fallback: str = "MCP_TOKEN") -> str:
    """Bearer-Token aus Env laden (primary mit Fallback). Warnt bei
    Nicht-ASCII-Zeichen: die sind im Authorization-Header nicht darstellbar
    und wuerden den Vergleich je nach Client-Kodierung nie matchen lassen."""
    token = env(primary) or env(fallback)
    if token and len(token) < MIN_TOKEN_LENGTH:
        _log.warning(
            "%s ist nur %d Zeichen (< %d) - bitte ein Token mit mind. %d Byte "
            "Zufall setzen (openssl rand -hex 32)",
            primary if os.environ.get(primary) else fallback,
            len(token),
            MIN_TOKEN_LENGTH,
            MIN_TOKEN_LENGTH,
        )
    if token and not token.isascii():
        name = primary if os.environ.get(primary) else fallback
        _log.warning(
            "%s enthaelt Nicht-ASCII-Zeichen - Token auf ASCII begrenzen (a-z A-Z 0-9)",
            name,
        )
    return token


def check_auth(event: dict, token: str) -> bool:
    """Prueft den Authorization: Bearer <token> Header (timing-sicher).
    Das Scheme ist case-insensitiv (RFC 9110); das Token wird exakt verglichen."""
    if not token:
        return False  # kein Token konfiguriert -> sicherheitshalber ablehnen
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    auth = headers.get("authorization", "")
    if auth[:7].lower() != "bearer ":
        return False
    presented = auth[7:].strip()
    return hmac.compare_digest(presented.encode(), token.encode())


def unauthorized() -> dict:
    return {
        "statusCode": 401,
        "headers": {
            "Content-Type": "application/json",
            "WWW-Authenticate": 'Bearer realm="mcp"',
        },
        "body": json.dumps(
            {"jsonrpc": "2.0", "error": {"code": -32000, "message": "Unauthorized"}}
        ),
    }
