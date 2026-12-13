"""Audit log for tools/call and resources/read — no credential reference."""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import logging

_log = logging.getLogger(__name__)


def hash_args(args) -> str:
    """Truncated SHA-256 of the canonical JSON of tool arguments — the log
    records the fingerprint, never the arguments themselves."""
    blob = json.dumps(args, sort_keys=True, default=str).encode()
    return hashlib.sha256(blob).hexdigest()[:16]


def audit_log(
    tool_name: str,
    ok: bool,
    error: str = "",
    request_id=None,
    duration_ms: int | None = None,
    args_hash: str | None = None,
) -> None:
    """Audit log per tools/call / resources/read: timestamp, request id, tool,
    ok/error, duration, argument fingerprint. Never the token (not even a
    fingerprint) and never the arguments (only their hash) — Cockpit logs must
    not contain credential traces, not even derived ones (PR #123 decision)."""
    fields = [f"tool={tool_name}", f"ok={ok}"]
    if request_id is not None:
        fields.append(f"id={request_id}")
    if duration_ms is not None:
        fields.append(f"dur_ms={duration_ms}")
    if args_hash:
        fields.append(f"args_sha256={args_hash}")
    if error:
        fields.append(f"error={error[:120]}")
    _log.info(
        "AUDIT %s %s",
        _dt.datetime.now(_dt.UTC).isoformat(timespec="seconds"),
        " ".join(fields),
    )
