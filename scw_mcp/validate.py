"""Validation helpers: env parsing, paging/cap clamps, CVE normalization, and
the shared JSON-RPC / response-payload builders. stdlib only."""

from __future__ import annotations

import json
import logging
import os
import re
from datetime import date

_log = logging.getLogger(__name__)

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")


def env(name: str, default: str = "") -> str:
    """Read an env var and strip surrounding whitespace/newlines.
    Secrets from the console often carry a trailing newline; that would
    silently break the token comparison."""
    return (os.environ.get(name) or default).strip()


def env_int(name: str, default: int) -> int:
    """Read an env var as int. On a broken value (e.g. typo in the secret),
    fall back to default + log a WARNING instead of an import crash with a
    bare ValueError (the function must boot and the error must be
    identifiable in the log)."""
    raw = env(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        _log.warning(
            "%s='%s' is not an integer - falling back to %s", name, raw, default
        )
        return default


def parse_limit(raw: object, default: int) -> int:
    """Invalid input raises ValueError like validate_limit_offset /
    validate_cap (security review round 2: it was the only RuntimeError in
    this error category — consumers catching ValueError now cover it too)."""
    if raw is None or raw == "":
        return default
    try:
        limit = int(raw)
    except (TypeError, ValueError):
        raise ValueError("limit must be an integer.") from None
    return limit if limit > 0 else default


def validate_limit_offset(limit, offset, default, maximum):
    """Client-controlled paging: limit defaults and is clamped to `maximum`
    (returns clamped flag); offset must be >= 0."""
    if limit is None:
        limit = default
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise ValueError("limit must be a positive integer")
    clamped = limit > maximum
    limit = min(limit, maximum)
    if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    return limit, clamped, offset


def validate_cap(value, default, hard_limit, name):
    """Client-controlled output cap: default when None, must be an int within 1..hard_limit."""
    if value is None:
        return default
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not 1 <= value <= hard_limit
    ):
        raise ValueError(f"{name} must be an integer between 1 and {hard_limit}")
    return value


def normalize_cve(value):
    """Normalize a CVE id: uppercase, strict CVE-YYYY-NNNN shape, plausible year."""
    if not isinstance(value, str):
        return None
    cve = value.strip().upper()
    if not CVE_PATTERN.match(cve):
        return None
    year = int(cve[4:8])
    if not 1999 <= year <= date.today().year + 1:
        return None
    return cve


def wrap_result(
    result: list,
    limit: int,
    warnings: list | None = None,
    meta: dict | None = None,
    offset: int | None = None,
    total: int | None = None,
) -> str:
    """Uniform response envelope: {total, [offset], truncated, results,
    [filters], [warnings]}. offset=None -> no offset field (DAV reader);
    imap-read always passes offset (pagination). Compact JSON (no indent,
    security review round 2): the envelope travels as MCP text content to
    LLM clients — newlines and indentation were pure token overhead."""
    off = offset or 0
    if total is None:
        total = len(result)
    out = {"total": total}
    if offset is not None:
        out["offset"] = offset
    out["truncated"] = total > off + limit
    out["results"] = result[off : off + limit]
    if meta:
        out["filters"] = meta
    if warnings:
        out["warnings"] = warnings
    return json.dumps(out, ensure_ascii=False)


def json_headers(extra: dict | None = None) -> dict:
    """JSON response headers incl. X-Content-Type-Options: nosniff (security
    baseline on every JSON response). Fresh dict per call - never mutate."""
    headers = {"Content-Type": "application/json", "X-Content-Type-Options": "nosniff"}
    if extra:
        headers.update(extra)
    return headers


def jsonrpc_error(req_id: object, code: int, message: str, status: int = 200) -> dict:
    return {
        "statusCode": status,
        "headers": json_headers(),
        "body": json.dumps(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": code, "message": message},
            }
        ),
    }


def cors_preflight() -> dict:
    # deliberately WITHOUT auth check: browsers send no Authorization header
    # on OPTIONS. Issue #154 (SAS-5): Access-Control-Allow-Origin is NEVER set
    # (not even '*') — MCP clients are server-side; the browser blocks
    # cross-origin without ACAO anyway.
    return {
        "statusCode": 200,
        "headers": {
            "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
            "Access-Control-Allow-Headers": "Content-Type, Authorization",
        },
        "body": "",
    }
