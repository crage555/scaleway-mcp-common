# scaleway-mcp-common

Shared **stdlib-only** building blocks for MCP servers on Scaleway Serverless
Functions — the `scw_mcp` package. No runtime dependencies (Python ≥ 3.11,
stdlib only), so the package lands directly in the function zip and keeps the
SAS-6 stdlib-only gate intact.

## Modules

| Module | Contents |
| --- | --- |
| `scw_mcp.gateway` | `mcp_handle` / `make_handle` — JSON-RPC over HTTP POST: `initialize`, `ping`, `tools/list`, `tools/call`, `resources/list|read|templates/list`, `prompts/list|get`, `notifications/*` → 202, JSON-RPC batch (capped at 100 items, no `initialize` in batch), base64 bodies, 413 payload limit, 503 + `Retry-After` via `unavailable_exceptions`, 405 + `Allow` for non GET/POST/OPTIONS, public `GET /health` (the only endpoint exempt from the pre-auth rate limit) + public RFC 9728 `GET /.well-known/oauth-protected-resource` + RFC 8414 `GET /.well-known/oauth-authorization-server` (minimal "static Bearer only" AS document for static-token deployments, **404** when `MCP_AUTHORIZATION_SERVER` is configured; both `.well-known` endpoints sit behind the pre-auth per-IP rate limit — issue #33), optional auth (`token=None` → public, `token=""` → fail-closed 401 with `WWW-Authenticate` incl. `resource_metadata`, token set → timing-safe Bearer + rate limit 429), pre-auth per-IP rate limit 429 before auth, 429 with `error.data.retry_after`, `MCP-Protocol-Version` header check on POST (400/-32020 if unsupported), `X-Content-Type-Options: nosniff` on all JSON responses, undeclared exceptions → generic 500, `ValueError` only as `isError` result with `value_error_as_result=True`, `protocolVersion` negotiation via `SUPPORTED_PROTOCOL_VERSIONS` (default `2025-06-18`), `tools/call` structured output (`call_tool` may return `{text, isError?, structuredContent?}`), opt-in pagination on `tools/list`/`resources/list` (`params.cursor`/`params.limit` → `nextCursor` only when more items remain; without params the full list, non-breaking), deeply nested JSON → 400 |
| `scw_mcp.auth` | `load_token` (warns on short / non-ASCII tokens), `check_auth` (`hmac.compare_digest`, timing-safe, scheme case-insensitive), `unauthorized` (401 + `WWW-Authenticate`), `MIN_TOKEN_LENGTH` |
| `scw_mcp.ratelimit` | `rate_limit_hit` — in-memory sliding window per token, only after auth; `preauth_rate_limit_hit` — sliding window per client IP, before auth (401-flood protection); `RATE_LIMIT_PER_MINUTE=0` / `PREAUTH_RATE_LIMIT_PER_MINUTE=0` disable |
| `scw_mcp.http` | hardened opener (TLS 1.2+, cert verification, `SameOriginRedirectHandler` against cross-origin redirect credential leaks), `http_open`, `fetch_urls`, `fetch_many` (keep-alive session: one TCP+TLS handshake for N sequential GETs, stale-connection retry built in), `get_with_retry` (bounded retry for idempotent GETs: connection errors/timeouts and HTTP 500/502/503/504, max `attempts` total, jittered backoff; 4xx incl. 429 never retried — issue #41). Scaleway API auth: use `X-Auth-Token: <secret-key>` for IAM application keys — `Authorization: Bearer` is rejected with 401 `denied_authentication` for the same key (see `scw_mcp/http.py` docstring) |
| `scw_mcp.validate` | `env`, `env_int`, `parse_limit`, `validate_limit_offset`, `validate_cap`, `wrap_result`, `jsonrpc_error`, `cors_preflight`, `normalize_cve` |
| `scw_mcp.audit` | `audit_log`, `hash_args` — timestamp + request id + tool + ok/error + duration_ms + args sha256 fingerprint; never token or plaintext arguments |
| `scw_mcp.cache` | `TTLCache`, `LoadingGuard`, `BlobSource`, `SourceUnavailable` — lazy blob loading with stale fallback |

## Security & hardening highlights

Compared to the official MCP SDK (47-package dependency tree) and to reference
servers (no auth, no limits), `scw_mcp` ships the production wrapper in ~1k
lines of stdlib — it lands directly in the function zip:

- **Auth**: timing-safe Bearer comparison, fail-closed on empty token, public
  only when explicitly `token=None`, 401 with `WWW-Authenticate`, token-length
  and non-ASCII hygiene warnings at load time.
- **Rate limiting**: pre-auth per client IP (401-flood / brute-force protection,
  `PREAUTH_RATE_LIMIT_PER_MINUTE`, default 120/60s) *plus* per-token sliding
  window after auth (`RATE_LIMIT_PER_MINUTE`, default 60/60s); both keyed by
  SHA-256 hash, never plaintext; 429 always with HTTP `Retry-After` **and**
  machine-readable `error.data.retry_after`; JSON-RPC batches capped at 100
  items with no `initialize` in a batch (CPU-DoS protection), and both limits
  count once per HTTP request, not per batch item (issue #38); bucket tables
  capped at `RATE_LIMIT_MAX_BUCKETS` (default 10k). **Client-IP trust model**
  (issue #40): the pre-auth limit is keyed on the `X-Real-IP` header, which the
  Scaleway edge overwrites on every request (unspoofable), falling back to
  `requestContext.http.sourceIp` and then a shared bucket. `X-Forwarded-For`
  is client-controllable on Scaleway (the edge does not sanitize it) and is
  only honored behind `TRUST_X_FORWARDED_FOR=1`, for deployments behind an
  own trusted reverse proxy.
- **Error hygiene**: undeclared exceptions → generic 500 (never internal
  details), backend error classes → readable `-32000` (RuntimeError passed
  through, others reduced to the class name), `ValueError` optionally as
  `isError` tool result, malformed/deeply-nested JSON → 400, oversized
  payloads → 413 aligned to Scaleway's 6 MiB function limit, unavailable
  backends → 503 + `Retry-After`.
- **Audit & privacy**: audit log records timestamp + request id + tool +
  ok/error + duration + SHA-256 fingerprint of the arguments (forensics) —
  never the token (not even a fingerprint) and never arguments in plaintext;
  CORS preflight never sets `Access-Control-Allow-Origin`; every JSON response
  carries `X-Content-Type-Options: nosniff`; non GET/POST/OPTIONS methods get
  an explicit 405 + `Allow`.
- **SSRF-hardened HTTP client**: TLS 1.2+ with certificate verification,
  redirects to foreign origins rejected (no credential leak via redirect).
  Multi-request flows get a keep-alive session (`fetch_many`, issue #35: one
  TCP+TLS handshake for N sequential GETs with stale-connection retry) and
  bounded retry for idempotent GETs (`get_with_retry`, issue #41: only
  connection errors/timeouts and HTTP 500/502/503/504, never 4xx incl. 429).
- **Serverless-fit**: public `GET /health` for monitoring without a token,
  base64 request bodies, lazy blob loading (`BlobSource`) with TTL cache and
  stale fallback for cold starts, batch support, structured tool output
  (`structuredContent`), `protocolVersion` negotiation (`SUPPORTED_PROTOCOL_VERSIONS`,
  default `2025-06-18`), opt-in `nextCursor` pagination on `tools/list`/`resources/list`,
  `prompts/list|get` via `list_prompts`/`get_prompt` callbacks
  (`capabilities.prompts` advertised when set), RFC 9728 protected-resource
  metadata (`/.well-known/oauth-protected-resource` public + `resource_metadata`
  in the 401 challenge), RFC 8414 AS metadata
  (`/.well-known/oauth-authorization-server`, public, minimal "static Bearer
  only" document, 404 with an external `MCP_AUTHORIZATION_SERVER`), both
  `.well-known` endpoints behind the pre-auth per-IP rate limit — only
  `GET /health` is exempt (issue #33), `MCP-Protocol-Version` header enforcement (400/-32020).

## Usage

```python
from scw_mcp import load_token, make_handle

handle = make_handle(
    token=load_token("MCP_TOKEN_MYTOOL"),
    tools=TOOLS,
    server_info={"name": "my-tool", "version": "1.0"},
    call_tool=call_tool,          # (name, arguments, event) -> str | None
    health_info={"function": "my-tool"},
    tool_error_classes=(RuntimeError, OSError),  # -> JSON-RPC -32000, readable
)
```

Deploy it into a function zip either by vendoring the package or via the
`bundle:` input of
[crage555/scaleway-functions-deploy](https://github.com/crage555/scaleway-functions-deploy)
(SHA-pinned `owner/repo@<sha>`). If the consumer repo ships its own LICENSE
(or any other file also present here), scope the bundle to the package subdir —
the deploy merges bundles into the zip root and fails fast on collisions:

```
bundle: "crage555/scaleway-mcp-common@<40-char-commit-sha>:scw_mcp"
```

## Verifying a consumer

[docs/client-checklist.md](docs/client-checklist.md) — probe checklist to verify
that a deployed function using `scw_mcp` actually exercises all features
(auth challenge + RFC 9728, health/readiness, rate limits, batch cap, 405/413/400,
nosniff, prompts, logging/setLevel, audit).

## Development

```
pip install --require-hashes --only-binary=:all: -r requirements-test.txt
ruff check scw_mcp tests && ruff format --check scw_mcp tests
python3 -m pytest tests/ -q
```

## License

Apache-2.0 — see [LICENSE](LICENSE). Security policy: [SECURITY.md](SECURITY.md).


## Trademarks

Scaleway is a trademark of Scaleway SAS. This project is not affiliated with,
endorsed, or sponsored by Scaleway. "Scaleway" is used descriptively to indicate
that this project targets the Scaleway API and Scaleway Serverless Functions.
