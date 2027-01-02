"""Shared MCP gateway (JSON-RPC over HTTP POST) for Scaleway
Serverless Functions: mcp_handle()/make_handle(). stdlib only.

Behavior:
- HEAD dispatches like GET (uptime monitors), OPTIONS -> CORS preflight
  (never ACAO '*'), payload limit 413, pre-auth
  rate limit 429 per client IP (before auth), Bearer auth 401, rate limit 429
  per token (only after auth), POST: initialize/ping/tools/list/tools/call/
  resources/*, prompts/*, logging/setLevel, notifications/* (incl. initialized)
  -> 202 — a notification method WITH an id is deliberately treated as a
  notification too (no response), a conscious deviation from JSON-RPC 2.0
  made for real-world MCP clients that send ids on notifications,
  JSON-RPC batch (list, max MAX_BATCH_ITEMS,
  no initialize in batch), base64 bodies.
- GET /health is public (no token) and reports readiness: status "healthy"/
  "degraded" + "ready" flag + extra fields from the optional `readiness`
  callback (e.g. {"blob_loaded": true}); not ready -> 503. Other GET traffic
  requires a valid Bearer like POST (401 challenge without one); an
  authenticated GET returns the same health status.
- auth optional: token=None -> public, token="" -> fail-closed 401,
  token set -> timing-safe Bearer + rate limit.
- unavailable_exceptions (e.g. SourceUnavailable) -> 503 + Retry-After.
- tool_error_classes -> readable JSON-RPC error -32000; ValueError only with
  value_error_as_result=True as isError result, else generic 500.
- undeclared exceptions -> generic HTTP 500 (never internal details).
- initialize negotiates protocolVersion: echoes the client version only if
  supported (SUPPORTED_PROTOCOL_VERSIONS), else answers with the newest
  supported one (default 2025-11-25).
- POST requests with an MCP-Protocol-Version header are checked: unsupported
  version -> 400 / JSON-RPC -32020 (header absent stays allowed).
- POST bodies are structurally pre-scanned on the RAW TEXT before parsing:
  nesting > MAX_JSON_DEPTH (200) or > MAX_JSON_NODES (100_000) containers ->
  400 / -32700 — bounds parse-time memory (a small body of millions of empty
  objects cannot blow up the instance, CWE-400).
- POST cross-origin browser requests are rejected (403, CWE-346): every
  POST must carry a JSON Content-Type (application/json or */*+json — the
  MCP Streamable HTTP convention), and a present Origin header must match
  the MCP_ALLOWED_ORIGINS allowlist (empty -> reject all) — browsers send
  cross-site "simple" requests (text/plain, form types, none via no-cors)
  without preflight, which CORS cannot block.
- RFC 9728: GET /.well-known/oauth-protected-resource is served only with an
  MCP_AUTHORIZATION_SERVER configured (404 otherwise — see the issue #60
  note in mcp_handle); public (no token, behind the pre-auth per-IP rate
  limit) and serves the resource metadata (base URL from
  MCP_PUBLIC_BASE_URL or the Host header). The 401 WWW-Authenticate
  challenge carries resource_metadata only under the same condition —
  static-token deployments ship a plain Bearer challenge (issue #60).
- MCP Server Card (SEP-2127, Final): GET /server-card serves the static
  discovery card (identity + remotes + supportedProtocolVersions; no
  primitives, no credentials); the legacy paths /.well-known/mcp/server-card
  and /.well-known/mcp/server-card.json answer with the same body — platform
  probes (e.g. Mistral connector setup) still fetch the legacy homes (issue
  #60). Public, behind the pre-auth rate limit like the other .well-known
  endpoints. Name defaults to "scw-mcp/<server-info-name>" (the schema
  demands reverse-DNS); override with MCP_SERVER_CARD_NAME, description with
  MCP_SERVER_DESCRIPTION.
- RFC 8414: GET /.well-known/oauth-authorization-server answers 404 in every
  mode — a static-token deployment has no authorization server, and a
  "minimal" pseudo-AS document derails platform authenticators into a failed
  OAuth flow (issue #60; supersedes the issue #30 minimal document). With an
  external MCP_AUTHORIZATION_SERVER the referenced AS owns its own discovery
  documents.
- /health is subject to the pre-auth per-IP rate limit and, when valid
  credentials are supplied, the post-auth per-token limit. Its readiness callback
  is also throttled separately (HEALTH_PROBE_MIN_INTERVAL_S,
  default 10s, cached between probes) so a /health flood cannot hammer the
  backend the callback probes (CWE-770).
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import threading
import time
import weakref
from collections.abc import Callable

from .audit import audit_log
from .auth import check_auth, unauthorized
from .ratelimit import (
    DEFAULT_PREAUTH_RATE_LIMIT_PER_MINUTE,
    RATE_WINDOW_SECONDS,
    preauth_rate_limit_hit,
    rate_limit_hit,
)
from .validate import cors_preflight, env, env_int, json_headers, jsonrpc_error

_log = logging.getLogger(__name__)

MAX_BODY_BYTES = 5_500_000  # Scaleway payload limit 6 MiB -> early 413
MAX_BATCH_ITEMS = 100  # JSON-RPC batch cap against CPU DoS (jonfairbanks/mcp-gateway)
MAX_JSON_DEPTH = 200  # nesting cap, enforced by the RAW-TEXT pre-scan
# (Python 3.14 removed the C-stack recursion limit for json.loads, so the
# RecursionError -> 400 path no longer triggers there; the explicit cap makes
# deeply nested JSON a 400 on every supported version).
MAX_JSON_NODES = 100_000  # container (array+object) cap per body, see
# _json_raw_structure_rejected — checked on the RAW TEXT before parsing:
# a 5.5 MB body of empty objects ({} = 2 bytes) holds ~2.75M dicts, and
# json.loads would allocate ~180 MB BEFORE any post-parse check could
# reject it (CWE-400, code scanning). Legitimate MCP bodies stay far
# below this: batches cap at MAX_BATCH_ITEMS, list results at
# MAX_PAGE_LIMIT.
MAX_PAGE_LIMIT = 10_000  # pagination cap: params.limit is clamped to this
# (security review round 3): a limit of 10**9 forced the full list; the cap
# matches the validate_cap treatment of client-controlled output sizes.
DEFAULT_PROTOCOL_VERSION = "2025-11-25"
# versions this gateway actually implements (newest first); initialize echoes
# the client version only if listed here, else answers with the newest.
# 2025-11-25 (issue #51): method surface identical to 2025-06-18 — the
# revision's changes are optional server capabilities (icons, elicitation)
# or AS-side (OIDC discovery); see the issue's MUST-by-MUST analysis.
SUPPORTED_PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18")
RETRY_AFTER_S = 30  # 503 Retry-After for unavailable_exceptions


def _public_error(e: BaseException) -> str:
    """SAS-10: public error message for backend exceptions — only the class
    name, no hosts/paths/server banners (str(e) may contain internal details).
    RuntimeError messages are author-clean and passed through by the caller."""
    return f"Backend error ({type(e).__name__}) - see function log for details."


def _audit_error(e: BaseException) -> str:
    """Audit-log error text (CWE-532): never include exception text, which
    may quote rejected client arguments or expose backend details."""
    return _public_error(e)


def _audit_unhandled_tool_call(body: dict, e: BaseException) -> None:
    """Best-effort audit fallback for undeclared exceptions.

    If tools/call raises outside the configured handled classes, the outer
    handler still records a failure line with the same core forensic fields
    (tool name, request id, duration-free core fields)."""
    if not isinstance(body, dict) or body.get("method") != "tools/call":
        return
    params = body.get("params")
    if not isinstance(params, dict):
        return
    tool_name = params.get("name")
    if not isinstance(tool_name, str) or not tool_name:
        return
    audit_log(
        str(tool_name),
        ok=False,
        error=_audit_error(e),
        request_id=body.get("id"),
    )


def _client_ip(event: dict) -> str:
    """Client IP for the pre-auth rate limit (issue #40): X-Real-IP header
    (Scaleway overwrites it even if the client sent it — trustworthy),
    else requestContext.http.sourceIp, else 'unknown' (shared bucket -
    withholding the IP does not open a hole). X-Forwarded-For is CLIENT-
    CONTROLLABLE on Scaleway (the edge does not sanitize it) and is only
    honored behind TRUST_X_FORWARDED_FOR=1 for deployments behind an own
    trusted reverse proxy."""
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    if env("TRUST_X_FORWARDED_FOR", "") == "1":
        xff = headers.get("x-forwarded-for", "")
        if xff:
            return xff.split(",")[0].strip() or "unknown"
    real_ip = headers.get("x-real-ip", "").strip()
    if real_ip:
        return real_ip
    rc = event.get("requestContext") or {}
    source = (rc.get("http") or {}).get("sourceIp") or event.get("sourceIp")
    return source if isinstance(source, str) and source else "unknown"


def _paginate(items: list, params: dict, request_id, key: str):
    """MCP pagination (opt-in, non-breaking): params.cursor is an opaque
    offset string, params.limit an optional page size. Without params the full
    list is returned and no nextCursor is present (backwards compatible).
    Returns (result_fragment, error_response_or_None)."""
    cursor = params.get("cursor")
    offset = 0
    if cursor is not None:
        try:
            offset = int(cursor)
        except TypeError, ValueError:
            offset = -1
        if offset < 0:
            return None, {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32602, "message": "invalid cursor"},
            }
    limit = params.get("limit")
    if limit is not None:
        try:
            limit = int(limit)
        except TypeError, ValueError:
            limit = 0
        if limit < 1:
            return None, {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {
                    "code": -32602,
                    "message": "limit must be a positive integer",
                },
            }
        limit = min(limit, MAX_PAGE_LIMIT)
    page = items[offset:] if limit is None else items[offset : offset + limit]
    result = {key: page}
    nxt = offset + len(page)
    if nxt < len(items):
        result["nextCursor"] = str(nxt)
    return result, None


_JSON_SAFE_TYPES = (bool, int, float, str, type(None))


def _json_raw_structure_rejected(text: str) -> bool:
    """Reject structurally hostile JSON on the RAW TEXT, before json.loads
    allocates the object graph (CWE-400): nesting deeper than
    MAX_JSON_DEPTH or more than MAX_JSON_NODES containers (arrays +
    objects) both return True. One pass, no parsing — the container cap is
    what bounds parse-time memory: without it a body below the byte limit
    could expand to millions of empty dicts before any post-parse check
    (batch cap, depth walk) gets a chance to reject it."""
    depth = 0
    max_depth = 0
    nodes = 0
    in_string = False
    escaped = False

    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            continue
        if char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            max_depth = max(max_depth, depth)
            nodes += 1
            if max_depth > MAX_JSON_DEPTH or nodes > MAX_JSON_NODES:
                return True
        elif char in "]}":
            depth = max(depth - 1, 0)

    return False


def _json_safe(value):
    """Recursively reduce a readiness payload to JSON-serializable
    primitives. Non-JSON types (datetime, Decimal, sets from a backend
    ping) are stringified, non-string dict keys too — /health is the
    monitoring endpoint and must answer JSON, never crash with a raw
    platform 500 (issue #48 + security review round 3: json.dumps on an
    unserializable value raised TypeError OUTSIDE the try block)."""
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, _JSON_SAFE_TYPES):
        return value
    return str(value)


# Per-callback readiness cache for the /health throttle (CWE-770): maps the
# readiness callable to (probe timestamp, ready flag, extra fields). Weak
# keys keep the table bounded — entries die with the deployment's callback.
_READINESS_STATE: "weakref.WeakKeyDictionary[Callable, tuple]" = (
    weakref.WeakKeyDictionary()
)
_READINESS_LOCK = threading.RLock()


def _health_response(health_info: dict, readiness: Callable[[], dict] | None) -> dict:
    """GET /health: status stays "healthy"/"degraded" (backwards compatible),
    plus a "ready" flag and any extra fields from the optional readiness
    callback (e.g. {"blob_loaded": True}). Not ready -> HTTP 503.
    A raising readiness callback (backend ping down, consumer bug) degrades
    to ready=False — and a non-JSON-serializable callback value (datetime,
    Decimal) is stringified instead of crashing json.dumps — /health is the
    monitoring endpoint and must answer JSON, never crash with a raw
    platform 500 (issue #48).
    CWE-770 (code scanning review): /health passes the pre-auth per-IP limit
    and, for valid credentials, the per-token limit before this callback
    runs. The callback also runs at most once per
    HEALTH_PROBE_MIN_INTERVAL_S per instance and callback (default 10s,
    0 = probe every call); between probes the last result is served from
    the per-callback cache."""
    extra: dict = {}
    ready = True
    if readiness is not None:
        min_interval = env_int("HEALTH_PROBE_MIN_INTERVAL_S", 10)
        served_from_cache = False
        with _READINESS_LOCK:
            if min_interval > 0:
                cached = _READINESS_STATE.get(readiness)
                if cached is not None and time.monotonic() - cached[0] < min_interval:
                    ready, extra = cached[1], dict(cached[2])
                    served_from_cache = True
            if not served_from_cache:
                try:
                    extra = _json_safe(dict(readiness()))
                    ready = bool(extra.pop("ready", True))
                except Exception as exc:
                    _log.warning(
                        "readiness callback raised %s - /health reports degraded",
                        type(exc).__name__,
                    )
                    ready = False
                    extra = {}
                if min_interval > 0:
                    _READINESS_STATE[readiness] = (
                        time.monotonic(),
                        ready,
                        dict(extra),
                    )
    body = {
        "status": "healthy" if ready else "degraded",
        "ready": ready,
        "info": health_info,
        **extra,
    }
    return {
        "statusCode": 200 if ready else 503,
        "headers": json_headers(),
        "body": json.dumps(body),
    }


def _server_card(server_info: dict, event: dict) -> dict:
    """SEP-2127 (Final) MCP Server Card: static identity + connection
    metadata for pre-connection discovery. Identity-only by design — no
    primitives, no credentials (schema: required $schema, name in
    reverse-DNS form, description 1-100 chars, version). Platform connector
    setups (e.g. Mistral Work) abort auth auto-detection when the card is
    not publicly fetchable (issue #60)."""
    raw_name = str(server_info.get("name") or "mcp")
    safe = "".join(c if (c.isalnum() or c in "._-") else "-" for c in raw_name)
    card_name = env("MCP_SERVER_CARD_NAME", "") or f"scw-mcp/{safe or 'mcp'}"
    description = env("MCP_SERVER_DESCRIPTION", "") or f"MCP server {raw_name}"
    card = {
        "$schema": "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json",
        "name": card_name,
        "version": str(server_info.get("version") or "0.0.0"),
        "description": description[:100],
        "title": raw_name[:100],
    }
    base = _public_base_url(event)
    if base:
        card["remotes"] = [
            {
                "type": "streamable-http",
                "url": base,
                "supportedProtocolVersions": list(SUPPORTED_PROTOCOL_VERSIONS),
            }
        ]
    return card


_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789.-:[]_")


def _cross_origin_blocked(event: dict) -> bool:
    """CWE-346 (code scanning alert #5): browsers attach an Origin header to
    every cross-site POST and can send "simple" requests (Content-Type
    text/plain, form types, or none via no-cors) without a CORS preflight —
    CORS only blocks reading the response, not sending the request. A page
    could thus fire JSON-RPC at a gateway reachable from the victim's
    browser (dangerous with token=None behind a network access boundary).
    Mitigation (MCP Streamable HTTP convention — clients POST JSON):
    EVERY POST must carry a JSON Content-Type (application/json or
    */*+json); a present Origin header must additionally match the
    MCP_ALLOWED_ORIGINS allowlist (comma-separated, case-insensitive;
    empty -> every Origin is rejected). Server-side MCP clients send
    application/json and no Origin, so they are unaffected; every browser
    simple-request shape is rejected deterministically."""
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    origin = (headers.get("origin") or "").strip()
    if origin:
        allowed = {
            o.strip().lower()
            for o in env("MCP_ALLOWED_ORIGINS", "").split(",")
            if o.strip()
        }
        if origin.lower() not in allowed:
            return True
    content_type = (headers.get("content-type") or "").split(";")[0].strip().lower()
    if content_type != "application/json" and not content_type.endswith("+json"):
        return True
    return False


def _valid_host(host: str) -> bool:
    """Host-header charset check (security review round 3): the value is
    client-controlled and lands in PUBLICLY FETCHABLE documents — the PRM
    `resource` and the server card `remotes.url`. Anything outside the
    hostname grammar (letters, digits, `-`, `.`, `:`, IPv6 `[]`, `_`)
    makes the base URL empty instead of shipping attacker text verbatim;
    a broken-charset Host then behaves like a missing one (PRM 404, card
    without remotes, challenge without resource_metadata)."""
    return bool(host) and all(c in _HOST_CHARS for c in host.lower())


def _public_base_url(event: dict) -> str:
    """Public base URL of this function: MCP_PUBLIC_BASE_URL env wins,
    else https://<Host header>. Empty string if neither is available or
    the Host header fails the hostname charset check."""
    base = env("MCP_PUBLIC_BASE_URL", "").rstrip("/")
    if base:
        return base
    # case-insensitive lookup like everywhere else in the package: a
    # lowercase "host" header left the base URL empty (card without remotes,
    # PRM 404, challenge without resource_metadata).
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    host = headers.get("host") or ""
    return f"https://{host}" if _valid_host(host) else ""


def _decode_body(event: dict) -> str:
    raw = event.get("body") or ""
    if event.get("isBase64Encoded"):
        try:
            raw = base64.b64decode(raw, validate=True).decode("utf-8")
        except binascii.Error, UnicodeDecodeError:
            raise ValueError("base64 body is not valid") from None
    return raw


def _dispatch(
    body: dict,
    event: dict,
    *,
    tools: list,
    server_info: dict,
    call_tool: Callable[..., str | dict | None],
    tool_error_classes: tuple,
    unavailable_exceptions: tuple,
    value_error_as_result: bool,
    retry_after_s: int,
    list_resources: Callable[[], list] | None,
    read_resource: Callable[[str], dict] | None,
    list_resource_templates: Callable[[], list] | None,
    list_prompts: Callable[[], list] | None,
    get_prompt: Callable[[str, dict], dict] | None,
) -> dict:
    """One JSON-RPC request -> JSON-RPC response object (not yet wrapped in
    an HTTP envelope)."""
    mcp_method = body.get("method")
    # JSON-RPC: if the request lacks an id, it is null in the response (not 1)
    request_id = body.get("id")

    def _audit(tool_label, ok, error="", started=None):
        audit_log(
            tool_label,
            ok=ok,
            error=error,
            request_id=request_id,
            duration_ms=(
                round((time.monotonic() - started) * 1000)
                if started is not None
                else None
            ),
        )

    def _run_list(label, fn):
        """List callbacks get the same failure discipline as tools/call
        (security review round 2): unavailable -> 503 + Retry-After +
        audit, backend errors -> -32000 with the SAS-10 public message +
        audit — a backend outage must not surface as a generic 500
        without an audit entry. Successes are audited too, with duration
        (security review round 3): the audit trail covers the cheapest
        endpoints uniformly, not only their failures."""
        started = time.monotonic()
        try:
            items = fn() if fn else []
        except unavailable_exceptions as e:
            _audit(label, ok=False, error=_audit_error(e), started=started)
            msg = str(e) if isinstance(e, RuntimeError) else _public_error(e)
            return None, {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32000, "message": msg},
                "__unavailable__": retry_after_s,
            }
        except tool_error_classes as e:
            _audit(label, ok=False, error=_audit_error(e), started=started)
            msg = str(e) if isinstance(e, RuntimeError) else _public_error(e)
            return None, {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32000, "message": msg},
            }
        _audit(label, ok=True, started=started)
        return items, None

    if isinstance(mcp_method, str) and mcp_method.startswith("notifications/"):
        return {"__notification__": True, "id": request_id}
    allowed = ["initialize", "ping", "tools/list", "tools/call", "logging/setLevel"]
    if (
        list_resources is not None
        or read_resource is not None
        or list_resource_templates is not None
    ):
        allowed += [
            "resources/list",
            "resources/read",
            "resources/templates/list",
        ]
    if list_prompts is not None or get_prompt is not None:
        allowed += ["prompts/list", "prompts/get"]
    if mcp_method not in allowed:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32601, "message": f"Method not found: {mcp_method}"},
        }

    if mcp_method == "initialize":
        params = body.get("params") or {}
        requested = params.get("protocolVersion")
        # negotiate: echo the client version only if supported, else answer
        # with the newest supported version (MCP spec: server MUST reply with
        # a version it supports, never a blind echo)
        negotiated = (
            requested
            if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS
            else DEFAULT_PROTOCOL_VERSION
        )
        caps: dict = {"tools": {}, "logging": {}}
        if (
            list_resources is not None
            or read_resource is not None
            or list_resource_templates is not None
        ):
            caps["resources"] = {}
        if list_prompts is not None or get_prompt is not None:
            caps["prompts"] = {}
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": caps,
                "serverInfo": server_info,
            },
        }
    if mcp_method == "ping":
        return {"jsonrpc": "2.0", "id": request_id, "result": {}}
    if mcp_method == "logging/setLevel":
        # MCP spec: validate the RFC 5424 severity, but do not let a request
        # change process-wide logging configuration on a warm server instance.
        level = (body.get("params") or {}).get("level")
        valid_levels = {
            "debug",
            "info",
            "notice",
            "warning",
            "error",
            "critical",
            "alert",
            "emergency",
        }
        # isinstance first: an unhashable level (dict/list from malformed
        # JSON) would raise TypeError on the set lookup -> generic 500,
        # but a bad level is a -32602 client error per this method's contract
        if not isinstance(level, str) or level not in valid_levels:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32602, "message": f"Invalid log level: {level!r}"},
            }
        return {"jsonrpc": "2.0", "id": request_id, "result": {}}
    if mcp_method == "tools/list":
        page, err = _paginate(tools, body.get("params") or {}, request_id, "tools")
        if err:
            return err
        return {"jsonrpc": "2.0", "id": request_id, "result": page}
    if mcp_method == "prompts/list":
        items, err = _run_list("prompts/list", list_prompts)
        if err:
            return err
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {"prompts": items},
        }
    if mcp_method == "prompts/get":
        params = body.get("params") or {}
        name = params.get("name")
        if not isinstance(name, str) or not name:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32602, "message": "params.name is missing."},
            }
        args = params.get("arguments") or {}
        started = time.monotonic()
        try:
            res = get_prompt(name, args) if get_prompt else None
        except unavailable_exceptions as e:
            _audit(
                f"prompts/get {name[:60]}",
                ok=False,
                error=_audit_error(e),
                started=started,
            )
            # SAS-10 applies to the 503 path as well: RuntimeError subclasses
            # (e.g. BackendUnavailable) carry author-clean messages, anything
            # else (OSError, ConnectionError) leaks hosts/paths via str(e).
            msg = str(e) if isinstance(e, RuntimeError) else _public_error(e)
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32000, "message": msg},
                "__unavailable__": retry_after_s,
            }
        except tool_error_classes as e:
            _audit(
                f"prompts/get {name[:60]}",
                ok=False,
                error=_audit_error(e),
                started=started,
            )
            msg = str(e) if isinstance(e, RuntimeError) else _public_error(e)
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32000, "message": msg},
            }
        if res is None:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32601, "message": f"Prompt not found: {name[:120]}"},
            }
        _audit(f"prompts/get {name[:60]}", ok=True, started=started)
        return {"jsonrpc": "2.0", "id": request_id, "result": res}
    if mcp_method == "resources/list":
        items, err = _run_list("resources/list", list_resources)
        if err:
            return err
        page, perr = _paginate(items, body.get("params") or {}, request_id, "resources")
        if perr:
            return perr
        return {"jsonrpc": "2.0", "id": request_id, "result": page}
    if mcp_method == "resources/templates/list":
        items, err = _run_list("resources/templates/list", list_resource_templates)
        if err:
            return err
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {"resourceTemplates": items},
        }
    if mcp_method == "resources/read":
        uri = (body.get("params") or {}).get("uri")
        if not isinstance(uri, str) or not uri:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32602, "message": "params.uri is missing."},
            }
        started = time.monotonic()
        try:
            res = read_resource(uri) if read_resource else None
        except unavailable_exceptions as e:
            _audit(
                "resources/read",
                ok=False,
                error=_audit_error(e),
                started=started,
            )
            msg = str(e) if isinstance(e, RuntimeError) else _public_error(e)
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32000, "message": msg},
                "__unavailable__": retry_after_s,
            }
        except tool_error_classes as e:
            _audit(
                "resources/read",
                ok=False,
                error=_audit_error(e),
                started=started,
            )
            msg = str(e) if isinstance(e, RuntimeError) else _public_error(e)
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32000, "message": msg},
            }
        if res is None:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {
                    "code": -32601,
                    "message": f"Resource not found: {uri[:120]}",
                },
            }
        _audit("resources/read", ok=True, started=started)
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {"contents": [res]},
        }
    # tools/call
    # `or {}` like every other method: an explicit "params": null must be a
    # JSON-RPC error, not an AttributeError -> HTTP 500.
    params = body.get("params") or {}
    tool_name = params.get("name")
    if not isinstance(tool_name, str) or not tool_name:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32602, "message": "params.name is missing."},
        }
    tool_args = params.get("arguments") or {}
    started = time.monotonic()
    try:
        text = call_tool(tool_name, tool_args, event)
    except unavailable_exceptions as e:
        _audit(
            str(tool_name),
            ok=False,
            error=_audit_error(e),
            started=started,
        )
        msg = str(e) if isinstance(e, RuntimeError) else _public_error(e)
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32000, "message": msg},
            "__unavailable__": retry_after_s,
        }
    except tool_error_classes as e:
        _audit(
            str(tool_name),
            ok=False,
            error=_audit_error(e),
            started=started,
        )
        # SAS-10 (Issue #154): backend details (hosts, paths, server banners)
        # not sent to the client — RuntimeError is author-clean and may pass;
        # everything else is truncated. CWE-532: audit errors never include
        # exception text, which may quote rejected argument values.
        msg = str(e) if isinstance(e, RuntimeError) else _public_error(e)
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32000, "message": msg},
        }
    except ValueError as e:
        if not value_error_as_result:
            raise  # undeclared -> generic 500 (see outer handler)
        _audit(
            str(tool_name),
            ok=False,
            error=_audit_error(e),
            started=started,
        )
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "content": [{"type": "text", "text": str(e)}],
                "isError": True,
            },
        }
    if text is None:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32601, "message": f"Tool {tool_name} not found."},
        }
    _audit(str(tool_name), ok=True, started=started)
    # call_tool may return a plain str or a dict {"text": str, "isError"?: bool,
    # "structuredContent"?: dict} for MCP structured output (2025-06-18).
    result = {"content": [{"type": "text", "text": text}], "isError": False}
    if isinstance(text, dict):
        result["content"] = [{"type": "text", "text": text.get("text", "")}]
        result["isError"] = bool(text.get("isError", False))
        if text.get("structuredContent") is not None:
            result["structuredContent"] = text["structuredContent"]
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _http_wrap(result_data: dict) -> dict:
    headers = json_headers()
    retry_after = result_data.pop("__unavailable__", None)
    if retry_after is not None:
        headers["Retry-After"] = str(retry_after)
        status = 503
    else:
        status = 200
    result_data.pop("__notification__", None)
    return {
        "statusCode": status,
        "headers": headers,
        "body": json.dumps(result_data),
    }


def _rate_limited(limit: int, scope: str) -> dict:
    """429 response, one shape for both sliding windows (pre-auth per client
    IP, per token after auth): Retry-After header plus the machine-readable
    error.data.retry_after; the message names the limit and its scope."""
    return {
        "statusCode": 429,
        "headers": json_headers({"Retry-After": str(RATE_WINDOW_SECONDS)}),
        "body": json.dumps(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {
                    "code": -32000,
                    "message": f"Rate limit reached (max {limit} requests/"
                    f"{RATE_WINDOW_SECONDS}s {scope}) - please retry later.",
                    "data": {"retry_after": RATE_WINDOW_SECONDS},
                },
            }
        ),
    }


def mcp_handle(
    event: dict,
    context: object,
    *,
    token: str | None,
    tools: list,
    server_info: dict,
    call_tool: Callable[..., str | dict | None],
    health_info: dict,
    tool_error_classes: tuple = (RuntimeError,),
    list_resources: Callable[[], list] | None = None,
    read_resource: Callable[[str], dict] | None = None,
    list_resource_templates: Callable[[], list] | None = None,
    list_prompts: Callable[[], list] | None = None,
    get_prompt: Callable[[str, dict], dict] | None = None,
    readiness: Callable[[], dict] | None = None,
    unavailable_exceptions: tuple = (),
    value_error_as_result: bool = False,
    retry_after_s: int = RETRY_AFTER_S,
    _skip_rate_limits: bool = False,
) -> dict:
    """Shared MCP gateway (JSON-RPC over HTTP POST).

    Flow: OPTIONS preflight -> payload limit (413) -> GET /health public ->
    pre-auth rate limit (429 per IP) -> .well-known metadata (public) ->
    Bearer auth (401; token=None -> public,
    token="" -> fail-closed) -> rate limit (429, only after auth) -> POST (single
    or batch).
    """
    method = event.get("httpMethod", "GET")
    if method == "HEAD":
        method = "GET"  # HEAD dispatches like GET (uptime monitors probe per
        # HEAD); the platform edge strips the response body.
    path = event.get("path") or ""

    if method == "OPTIONS":
        return cors_preflight()

    _body_raw = event.get("body") or ""
    if len(_body_raw.encode("utf-8")) > MAX_BODY_BYTES:
        return jsonrpc_error(
            None, -32602, "Payload too large (max ~5.5 MiB)", status=413
        )

    # Pre-auth rate limit per client IP BEFORE auth (blowhorn pattern):
    # protects fail-closed/public mode and public endpoints from 401 floods;
    # JSON-RPC batch items are charged separately before dispatch.
    if not _skip_rate_limits and preauth_rate_limit_hit(_client_ip(event)):
        limit = env_int(
            "PREAUTH_RATE_LIMIT_PER_MINUTE", DEFAULT_PREAUTH_RATE_LIMIT_PER_MINUTE
        )
        return _rate_limited(limit, "per IP, pre-auth")

    # GET /health is public (monitoring without token); other GET traffic
    # needs a valid Bearer like POST.
    if method == "GET" and path.rstrip("/").endswith("/health"):
        if (
            token is not None
            and check_auth(event, token)
            and not _skip_rate_limits
            and rate_limit_hit(token)
        ):
            limit = env_int("RATE_LIMIT_PER_MINUTE", 60)
            return _rate_limited(limit, "per token")
        return _health_response(health_info, readiness)

    # RFC 9728: protected resource metadata document, public (no token), but
    # served AFTER the pre-auth rate limit. Only served when an authorization server is
    # configured (issue #60, final step): the MCP spec requires a PRM to list
    # >= 1 authorization_servers — a static-token deployment has none, and a
    # PRM without the field makes platform authenticators assume an
    # undiscoverable AS and abort. With no AS the path answers 404, so the
    # client stays on the 401-challenge path and classifies static Bearer.
    if method == "GET" and path.rstrip("/").endswith(
        "/.well-known/oauth-protected-resource"
    ):
        if not env("MCP_AUTHORIZATION_SERVER", ""):
            return jsonrpc_error(
                None,
                -32601,
                "protected resource metadata not served here",
                status=404,
            )
        base = _public_base_url(event)
        if not base:
            return jsonrpc_error(
                None, -32601, "protected resource metadata unavailable", status=404
            )
        metadata: dict = {
            "resource": base,
            "bearer_methods_supported": ["header"],
        }
        auth_server = env("MCP_AUTHORIZATION_SERVER", "")
        if auth_server:
            metadata["authorization_servers"] = [auth_server]
        return {
            "statusCode": 200,
            "headers": json_headers(),
            "body": json.dumps(metadata),
        }

    # RFC 8414: minimal authorization-server metadata, public (no token),
    # served after the pre-auth rate limit (issue #33).
    # RFC 8414: always 404 (issue #60, supersedes issue #30). A static-token
    # deployment has no authorization server — a minimal "pseudo-AS" document
    # here makes platform authenticators enter the OAuth branch and fail on
    # the deliberately empty grant/token endpoints. A clean 404 lets them fall
    # back to the static-Bearer classification; with an external AS configured
    # the referenced AS owns its own discovery documents.
    if method == "GET" and path.rstrip("/").endswith(
        "/.well-known/oauth-authorization-server"
    ):
        return jsonrpc_error(
            None,
            -32601,
            "authorization server metadata not served here",
            status=404,
        )

    # SEP-2127 MCP Server Card — public, behind the pre-auth rate limit like
    # the other .well-known endpoints. Canonical home /server-card plus the
    # legacy well-known homes (one generator, one body, several homes):
    # platform probes still fetch the legacy paths (issue #60).
    if method == "GET":
        p = path.rstrip("/")
        if (
            p == "/server-card"
            or p.endswith("/.well-known/mcp/server-card")
            or p.endswith("/.well-known/mcp/server-card.json")
        ):
            return {
                "statusCode": 200,
                "headers": json_headers(),
                "body": json.dumps(_server_card(server_info, event)),
            }

    # Unknown .well-known discovery paths answer 404, not the 401 challenge
    # (issue #60): platform authenticators probe every AS-discovery variant
    # the MCP spec lists — e.g. /.well-known/openid-configuration (OpenID
    # Connect Discovery 1.0) — and a 401 there reads as "metadata exists but
    # is locked", aborting auth auto-detection. "Not found" lets the client
    # conclude there is no AS and fall back to static Bearer.
    if method == "GET" and "/.well-known/" in path:
        return jsonrpc_error(
            None,
            -32601,
            "unknown .well-known resource",
            status=404,
        )

    if token is not None and not check_auth(event, token):
        # RFC 9728 discovery link only when an AS is configured (issue #60):
        # with a static token there is nothing to discover, and the link can
        # derail auth auto-detection into "no recognizable auth method".
        base = _public_base_url(event) if env("MCP_AUTHORIZATION_SERVER", "") else None
        return unauthorized(
            resource_metadata=(
                f"{base}/.well-known/oauth-protected-resource" if base else None
            )
        )

    if token is not None and not _skip_rate_limits and rate_limit_hit(token):
        limit = env_int("RATE_LIMIT_PER_MINUTE", 60)
        return _rate_limited(limit, "per token")

    if method == "POST":
        if _cross_origin_blocked(event):
            return jsonrpc_error(
                None,
                -32600,
                "cross-origin browser requests are not allowed",
                status=403,
            )
        # MCP spec 2025-06-18: clients SHOULD send MCP-Protocol-Version on
        # requests after initialize; a present-but-unsupported version is a
        # 400 (JSON-RPC -32020). Absent header stays allowed (backwards compat).
        # Pattern: darrshangovender/mcp-gateway negotiation.py, serverless-mcp-aws.
        pv = {k.lower(): v for k, v in (event.get("headers") or {}).items()}.get(
            "mcp-protocol-version"
        )
        if pv is not None and pv not in SUPPORTED_PROTOCOL_VERSIONS:
            return jsonrpc_error(
                None,
                -32020,
                f"Unsupported MCP-Protocol-Version: {pv} (supported: {', '.join(SUPPORTED_PROTOCOL_VERSIONS)})",
                status=400,
            )
        body = None
        try:
            try:
                # Scaleway usually delivers the body as a string; with
                # isBase64Encoded it is base64-encoded.
                raw_body = _decode_body(event)
                if _json_raw_structure_rejected(raw_body):
                    return jsonrpc_error(None, -32700, "Parse error", status=400)
                body = json.loads(raw_body)
            except ValueError, RecursionError:
                # RecursionError on deeply nested JSON is also a client
                # error (400), not a 500. Secondary net on < 3.14 — the raw
                # pre-scan above already rejects depth/breadth before parsing
                # (CWE-400: no post-parse traversal of client bodies at all).
                return jsonrpc_error(None, -32700, "Parse error", status=400)
            if isinstance(body, list):
                if not body:
                    return jsonrpc_error(None, -32600, "Invalid request", status=400)
                if len(body) > MAX_BATCH_ITEMS:
                    return jsonrpc_error(
                        None,
                        -32600,
                        f"Batch too large (max {MAX_BATCH_ITEMS} items)",
                        status=400,
                    )
            if isinstance(body, list):
                # A batch consumes one rate-limit slot per JSON-RPC item,
                # rather than one slot for the whole HTTP request. The outer
                # request already consumed the first slot above; charge the
                # remaining items once, atomically, before dispatch.
                batch_extra = len(body) - 1
                if batch_extra > 0:
                    if preauth_rate_limit_hit(_client_ip(event), cost=batch_extra):
                        limit = env_int(
                            "PREAUTH_RATE_LIMIT_PER_MINUTE",
                            DEFAULT_PREAUTH_RATE_LIMIT_PER_MINUTE,
                        )
                        return _rate_limited(limit, "per IP, pre-auth")
                    if token is not None and rate_limit_hit(token, cost=batch_extra):
                        limit = env_int("RATE_LIMIT_PER_MINUTE", 60)
                        return _rate_limited(limit, "per token")
                # JSON-RPC batch: notifications (without id) are omitted from
                # the response (RFC 8259/JSON-RPC)
                responses = []
                for item in body:
                    if isinstance(item, dict) and item.get("method") == "initialize":
                        # initialize is a single-request handshake, never valid in a batch
                        responses.append(
                            {
                                "jsonrpc": "2.0",
                                "id": item.get("id"),
                                "error": {
                                    "code": -32600,
                                    "message": "initialize must not be sent in a batch",
                                },
                            }
                        )
                        continue
                    if not isinstance(item, dict):
                        responses.append(
                            json.loads(
                                jsonrpc_error(
                                    None, -32600, "Invalid request", status=400
                                )["body"]
                            )
                        )
                        continue
                    single = event.copy()
                    single["body"] = json.dumps(item)
                    single.pop("isBase64Encoded", None)
                    resp = mcp_handle(
                        single,
                        context,
                        token=token,
                        tools=tools,
                        server_info=server_info,
                        call_tool=call_tool,
                        health_info=health_info,
                        tool_error_classes=tool_error_classes,
                        list_resources=list_resources,
                        read_resource=read_resource,
                        list_resource_templates=list_resource_templates,
                        list_prompts=list_prompts,
                        get_prompt=get_prompt,
                        readiness=readiness,
                        unavailable_exceptions=unavailable_exceptions,
                        value_error_as_result=value_error_as_result,
                        retry_after_s=retry_after_s,
                        _skip_rate_limits=True,
                    )
                    if resp["statusCode"] == 202:
                        continue  # notification in batch -> omitted from the response
                    responses.append(json.loads(resp["body"]))
                if not responses:
                    # JSON-RPC 2.0: the server MUST NOT return an empty array
                    # — a batch of pure notifications is acknowledged like a
                    # single notification: 202 with an empty body.
                    return {
                        "statusCode": 202,
                        "headers": json_headers(),
                        "body": "",
                    }
                return {
                    "statusCode": 200,
                    "headers": json_headers(),
                    "body": json.dumps(responses),
                }
            if not isinstance(body, dict):
                return jsonrpc_error(None, -32600, "Invalid request", status=400)

            result_data = _dispatch(
                body,
                event,
                tools=tools,
                server_info=server_info,
                call_tool=call_tool,
                tool_error_classes=tool_error_classes,
                unavailable_exceptions=unavailable_exceptions,
                value_error_as_result=value_error_as_result,
                retry_after_s=retry_after_s,
                list_resources=list_resources,
                read_resource=read_resource,
                list_resource_templates=list_resource_templates,
                list_prompts=list_prompts,
                get_prompt=get_prompt,
            )
            if result_data.pop("__notification__", False):
                return {
                    "statusCode": 202,
                    "headers": json_headers(),
                    "body": "",
                }
            return _http_wrap(result_data)

        except Exception as e:
            _audit_unhandled_tool_call(body if isinstance(body, dict) else {}, e)
            # CWE-532: exception messages and chained traceback frames can
            # contain rejected client values. Log only the exception class.
            _log.error(
                "Unhandled exception in mcp_handle (type=%s)",
                type(e).__name__,
            )
            return {
                "statusCode": 500,
                "headers": json_headers(),
                "body": json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "error": {"code": -32603, "message": "Internal error"},
                    }
                ),
            }

    # Other methods (PUT/DELETE/PATCH/...): 405 with Allow — never a silent
    # 200 health fallback (serverless-mcp-aws pattern: explicit 405 path).
    if method != "GET":
        return {
            "statusCode": 405,
            "headers": json_headers({"Allow": "GET, HEAD, POST, OPTIONS"}),
            "body": json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32600,
                        "message": f"Method {method} not allowed (use GET, HEAD, POST, OPTIONS)",
                    },
                }
            ),
        }

    # Standard GET fallback (with a token the health status is returned)
    return _health_response(health_info, readiness)


def make_handle(
    *,
    token: str | None,
    tools: list,
    server_info: dict,
    call_tool: Callable[..., str | dict | None],
    health_info: dict,
    tool_error_classes: tuple = (RuntimeError,),
    list_resources: Callable[[], list] | None = None,
    read_resource: Callable[[str], dict] | None = None,
    list_resource_templates: Callable[[], list] | None = None,
    list_prompts: Callable[[], list] | None = None,
    get_prompt: Callable[[str, dict], dict] | None = None,
    readiness: Callable[[], dict] | None = None,
    unavailable_exceptions: tuple = (),
    value_error_as_result: bool = False,
    retry_after_s: int = RETRY_AFTER_S,
):
    """Factory for the Scaleway entrypoint handle(event, context) - saves the
    identical mcp_handle wiring in every handler (incl. PR #150 regression)."""

    def handle(event, context):
        return mcp_handle(
            event,
            context,
            token=token,
            tools=tools,
            server_info=server_info,
            call_tool=call_tool,
            health_info=health_info,
            tool_error_classes=tool_error_classes,
            list_resources=list_resources,
            read_resource=read_resource,
            list_resource_templates=list_resource_templates,
            list_prompts=list_prompts,
            get_prompt=get_prompt,
            readiness=readiness,
            unavailable_exceptions=unavailable_exceptions,
            value_error_as_result=value_error_as_result,
            retry_after_s=retry_after_s,
        )

    return handle


# Live lazy_handle() cache cells (issue #133): one per closure, weakly
# tracked so the registry cannot outlive a consumer module that was
# reloaded (importlib.reload drops the old closure, the WeakSet entry dies
# with it). reset_gateway_cache() is the explicit test hook over them.
_GATEWAY_CACHES: "weakref.WeakSet" = weakref.WeakSet()
_GATEWAY_CACHES_LOCK = threading.Lock()


class _LazyCell:
    """Weakref-able cache cell for one lazy_handle() closure (a plain dict
    cannot take a weak reference, and the WeakSet registry needs one)."""

    __slots__ = ("__weakref__", "handler")

    def __init__(self):
        self.handler = None


def reset_gateway_cache() -> None:
    """Drop the built gateway of every live lazy_handle() closure (issue
    #133). Test hook — the same precedent as reset_readiness_cache(): the
    bundle owns the per-process cache, so consumer tests get an explicit
    reset instead of relying on importlib.reload resetting a module
    global. After a reset the next handle() call rebuilds the gateway
    with the SAME frozen kwargs (no re-evaluation, see lazy_handle)."""
    with _GATEWAY_CACHES_LOCK:
        for cell in list(_GATEWAY_CACHES):
            cell.handler = None


def lazy_handle(**make_handle_kwargs):
    """handle(event, context) with the gateway built ONCE per closure and
    process (issue #133) — the bundle-side replacement for the lock-guarded
    lazy singletons both consumers had grown around make_handle.

    Behavior:
    - The FIRST handle() call builds the gateway via make_handle(**kwargs)
      under a threading.Lock, double-checked (the issue #49 check-then-act
      lesson: the platform may serve concurrent invocations on one warm
      process); every later call goes straight through.
    - The kwargs are captured HERE, at lazy_handle() call time — the
      closure freezes VALUES (the token string), it is not a token factory.
      load_token() therefore runs exactly once per process, when the
      consumer calls lazy_handle().
    - Documented assumption — process-frozen env: all env reads (token,
      limits) happen once per process. Correct for Scaleway Serverless
      (namespace env applies to new processes only); a non-serverless
      consumer must NOT expect per-request env freshness.
    - The cache is PER CLOSURE, not a module global: two lazy_handle()
      calls (e.g. a test suite wiring different tools, or two handlers
      in one process) stay isolated, and importlib.reload of a consumer
      module naturally starts a fresh empty closure — no stale handler
      built from pre-reload code. reset_gateway_cache() clears the live
      closures explicitly when a test needs a rebuild without a reload.

    No breaking change: make_handle() keeps its signature; lazy_handle()
    accepts exactly its keyword arguments.
    """
    cell = _LazyCell()
    with _GATEWAY_CACHES_LOCK:
        _GATEWAY_CACHES.add(cell)
    lock = threading.Lock()

    def handle(event, context):
        handler = cell.handler
        if handler is None:  # first check without the lock (hot path)
            with lock:
                handler = cell.handler
                if handler is None:  # double-checked (issue #49 lesson)
                    handler = make_handle(**make_handle_kwargs)
                    cell.handler = handler
        return handler(event, context)

    return handle
