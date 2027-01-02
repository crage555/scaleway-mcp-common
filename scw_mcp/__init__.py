"""scw_mcp — shared stdlib-only building blocks for MCP servers on Scaleway
Serverless Functions: JSON-RPC gateway, Bearer-Auth, rate limit, hardened
HTTP, validation helpers, audit log, TTL cache / blob sources.

Module layout:
- gateway:   mcp_handle/make_handle (initialize/ping/tools/resources/prompts, batch,
             base64, 413, 503+Retry-After, GET /health public, optional auth)
- auth:      load_token/check_auth/unauthorized (timing-safe, fail-closed)
- ratelimit: rate_limit_hit (sliding window per token, only after auth),
             preauth_rate_limit_hit (sliding window per client IP, before auth)
- http_client: TLS 1.2+ opener, SameOriginRedirectHandler, http_open, fetch_urls,
             fetch_many (keep-alive session, one handshake for N requests),
             get_with_retry (bounded retry for idempotent GETs),
             install_hardened_opener (explicit global opt-in),
             request (generic request core with pluggable retry policies,
             issue #97) + retry_after_pacing / idempotent_retry policies,
             request_json (GET + params + Bearer + JSON decode over the core)
- validate:  env/env_int/parse_limit/validate_limit_offset/validate_cap/
             wrap_result/jsonrpc_error/cors_preflight/normalize_cve
- audit:     audit_log (no token reference)
- cache:     TTLCache/LoadingGuard/BlobSource/SourceUnavailable
"""

from __future__ import annotations

from .audit import audit_log, hash_args
from .auth import MIN_TOKEN_LENGTH, check_auth, load_token, unauthorized
from .cache import (
    BackendUnavailable,
    BlobSource,
    LoadingGuard,
    SourceUnavailable,
    TTLCache,
    health_sources,
    cached_readiness,
    register_blob_source,
    reset_readiness_cache,
    unavailable_exceptions,
)
from .gateway import (
    DEFAULT_PROTOCOL_VERSION,
    MAX_BODY_BYTES,
    RETRY_AFTER_S,
    SUPPORTED_PROTOCOL_VERSIONS,
    lazy_handle,
    make_handle,
    mcp_handle,
    reset_gateway_cache,
)
from .http_client import (
    MAX_RESPONSE_BYTES,
    OPENER,
    RETRYABLE_STATUSES,
    TLS_CONTEXT,
    USER_AGENT,
    RetryDecision,
    SameOriginRedirectHandler,
    fetch_many,
    fetch_urls,
    get_with_retry,
    http_open,
    idempotent_retry,
    install_hardened_opener,
    request,
    request_json,
    retry_after_pacing,
)
from .ratelimit import (
    RATE_WINDOW_SECONDS,
    preauth_rate_limit_hit,
    rate_limit_hit,
)
from .validate import (
    cors_preflight,
    env,
    env_int,
    json_headers,
    jsonrpc_error,
    normalize_cve,
    parse_limit,
    validate_cap,
    validate_limit_offset,
    wrap_result,
)

__all__ = [
    "DEFAULT_PROTOCOL_VERSION",
    "MAX_BODY_BYTES",
    "MAX_RESPONSE_BYTES",
    "MIN_TOKEN_LENGTH",
    "OPENER",
    "RATE_WINDOW_SECONDS",
    "RETRYABLE_STATUSES",
    "RETRY_AFTER_S",
    "SUPPORTED_PROTOCOL_VERSIONS",
    "TLS_CONTEXT",
    "USER_AGENT",
    "BackendUnavailable",
    "BlobSource",
    "LoadingGuard",
    "RetryDecision",
    "SameOriginRedirectHandler",
    "SourceUnavailable",
    "TTLCache",
    "audit_log",
    "cached_readiness",
    "check_auth",
    "cors_preflight",
    "env",
    "env_int",
    "fetch_many",
    "fetch_urls",
    "get_with_retry",
    "hash_args",
    "health_sources",
    "http_open",
    "idempotent_retry",
    "install_hardened_opener",
    "json_headers",
    "jsonrpc_error",
    "lazy_handle",
    "load_token",
    "make_handle",
    "mcp_handle",
    "normalize_cve",
    "parse_limit",
    "preauth_rate_limit_hit",
    "rate_limit_hit",
    "register_blob_source",
    "request",
    "request_json",
    "reset_gateway_cache",
    "reset_readiness_cache",
    "retry_after_pacing",
    "unauthorized",
    "unavailable_exceptions",
    "validate_cap",
    "validate_limit_offset",
    "wrap_result",
]
