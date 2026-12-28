"""Bearer token auth (timing-safe) and token loading from env. stdlib only."""

from __future__ import annotations

import hmac
import json
import logging
import os

from .validate import env, json_headers

_log = logging.getLogger(__name__)

MIN_TOKEN_LENGTH = (
    32  # minimum length for MCP bearer tokens (warning below this, PR #124)
)


def load_token(primary: str, fallback: str = "MCP_TOKEN") -> str:
    """Load bearer token from env (primary with fallback). Warns on
    non-ASCII characters: they are not representable in the Authorization
    header and would never match depending on client encoding."""
    token = env(primary) or env(fallback)
    if token and len(token) < MIN_TOKEN_LENGTH:
        _log.warning(
            "%s is only %d chars (< %d) - please set a token with at least %d bytes "
            "of randomness (openssl rand -hex 32)",
            primary if os.environ.get(primary) else fallback,
            len(token),
            MIN_TOKEN_LENGTH,
            MIN_TOKEN_LENGTH,
        )
    if token and not token.isascii():
        name = primary if os.environ.get(primary) else fallback
        _log.warning(
            "%s contains non-ASCII characters - restrict the token to ASCII (a-z A-Z 0-9)",
            name,
        )
    return token


def check_auth(event: dict, token: str) -> bool:
    """Check the Authorization: Bearer <token> header (timing-safe).
    The scheme is case-insensitive (RFC 9110); the token is compared exactly."""
    if not token:
        return False  # no token configured -> reject to be safe
    headers = {
        k.lower(): v
        for k, v in (event.get("headers") or {}).items()
        if isinstance(v, str)
    }
    auth = headers.get("authorization", "")
    # split on any whitespace run (RFC 9110 optional whitespace): tolerates
    # "Bearer  <token>" and never crashes on a non-string header value.
    parts = auth.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return False
    presented = parts[1].strip()
    return hmac.compare_digest(presented.encode(), token.encode())


def unauthorized(resource_metadata: str | None = None) -> dict:
    """401 with WWW-Authenticate. If resource_metadata is given, the challenge
    carries `resource_metadata="<url>"` per RFC 9728 so OAuth-capable clients
    can discover the protected-resource metadata document. Quotes and
    backslashes are stripped before embedding (issue #50): the value can
    originate from the client-controlled Host header, and structural
    characters would break the quoted-string of the challenge."""
    challenge = 'Bearer realm="mcp"'
    if resource_metadata:
        # structural characters (quotes, backslash - issue #50) AND control
        # characters (CR/LF, security review round 2) are stripped: the value
        # can originate from the client-controlled Host header, and a CR/LF
        # would forge additional header lines in the challenge.
        safe = str(resource_metadata).replace('"', "").replace("\\", "")
        safe = "".join(c for c in safe if ord(c) >= 32 and ord(c) != 127)
        challenge += f', resource_metadata="{safe}"'
    return {
        "statusCode": 401,
        "headers": json_headers({"WWW-Authenticate": challenge}),
        "body": json.dumps(
            {"jsonrpc": "2.0", "error": {"code": -32000, "message": "Unauthorized"}}
        ),
    }
