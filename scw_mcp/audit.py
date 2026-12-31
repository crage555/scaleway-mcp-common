"""Audit log for tools/call and resources/read — no credential reference."""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import logging
import re

# Issue #73: INFO records were silently dropped whenever the host function
# configures no logging — the root logger defaults to WARNING and its
# lastResort handler only emits WARNING+, so hosts without an explicit
# logging.basicConfig(level=INFO) saw zero AUDIT lines. The audit logger now
# carries its own stream handler at INFO with propagate=False: exactly one
# AUDIT line per call regardless of host configuration, and none of the
# duplicates a root-level INFO handler would produce on configured hosts
# (e.g. consumers that call logging.basicConfig in their handler). Trade-off:
# hosts cannot reroute
# AUDIT records through their own root handlers anymore — attach a handler to
# this logger directly if that is ever needed.
_log = logging.getLogger(__name__)
_log.setLevel(logging.INFO)
_audit_handler = logging.StreamHandler()
# sentinel-based double-registration guard (security review round 3):
# importlib.reload re-executes this module; without the check every reload
# attached another handler and each AUDIT line appeared twice in Cockpit.
# Identity via attribute, NOT via isinstance(StreamHandler) — hosts and
# test frameworks (pytest's LogCaptureHandler) attach their own stream
# handlers to this logger, which would suppress the real one.
_audit_handler.scw_mcp_audit = True  # type: ignore[attr-defined]
if not any(getattr(h, "scw_mcp_audit", False) for h in _log.handlers):
    _log.addHandler(_audit_handler)
_log.propagate = False


def _stable_default(o):
    """json.dumps default: sets are unordered — sorting them keeps the
    fingerprint stable across calls (security review round 2)."""
    if isinstance(o, (set, frozenset)):
        return sorted(o, key=repr)
    return str(o)


def hash_args(args) -> str:
    """Truncated SHA-256 of the canonical JSON of tool arguments — the log
    records the fingerprint, never the arguments themselves."""
    blob = json.dumps(args, sort_keys=True, default=_stable_default).encode()
    return hashlib.sha256(blob).hexdigest()[:16]


_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")  # C0 controls + DEL
_TOOL_NAME_MAX_LEN = 120


def _sanitize_log_field(value: str) -> str:
    """Single-line guarantee for the audit log (security review follow-up):
    CR/LF in client-controlled fields (e.g. a resources/read uri reaching
    the tool label, backend error messages) could forge additional AUDIT or
    gateway log lines in Cockpit — one crafted call produced three fake
    lines in the proof of concept. Control characters are escaped literally,
    preserving the forensic content while keeping one record one line."""
    value = value.replace("\r", "\\r").replace("\n", "\\n").replace("\t", "\\t")
    return _CTRL_RE.sub(lambda m: f"\\x{ord(m.group()):02x}", value)


def _sanitize_kv_log_field(value: str) -> str:
    """Neutralize key/value delimiters for space-delimited key=value logs."""
    value = _sanitize_log_field(value)
    value = value.replace(" ", "\\x20").replace("=", "\\x3d")
    return _CTRL_RE.sub(lambda m: f"\\x{ord(m.group()):02x}", value)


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
    fields = [
        f"tool={_sanitize_kv_log_field(str(tool_name))[:_TOOL_NAME_MAX_LEN]}",
        f"ok={ok}",
    ]
    if request_id is not None:
        # security review round 2: the id is the third client-controlled
        # channel (after tool label and error field) — sanitize it too and
        # cap it, a non-scalar id would stringify to unbounded length.
        fields.append(f"id={_sanitize_kv_log_field(str(request_id))[:64]}")
    if duration_ms is not None:
        fields.append(f"dur_ms={duration_ms}")
    if args_hash:
        fields.append(f"args_sha256={args_hash}")
    if error:
        fields.append(f"error={_sanitize_kv_log_field(error)[:120]}")
    _log.info(
        "AUDIT %s %s",
        _dt.datetime.now(_dt.UTC).isoformat(timespec="seconds"),
        " ".join(fields),
    )
