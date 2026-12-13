# scaleway-mcp-common

Shared **stdlib-only** building blocks for MCP servers on Scaleway Serverless
Functions — the `scw_mcp` package. No runtime dependencies (Python ≥ 3.11,
stdlib only), so the package lands directly in the function zip and keeps the
SAS-6 stdlib-only gate intact.

## Modules

| Module | Contents |
| --- | --- |
| `scw_mcp.gateway` | `mcp_handle` / `make_handle` — JSON-RPC over HTTP POST: `initialize`, `ping`, `tools/list`, `tools/call`, `resources/list|read|templates/list`, `notifications/*` → 202, JSON-RPC batch (capped at 100 items, no `initialize` in batch), base64 bodies, 413 payload limit, 503 + `Retry-After` via `unavailable_exceptions`, public `GET /health`, optional auth (`token=None` → public, `token=""` → fail-closed 401, token set → timing-safe Bearer + rate limit 429), pre-auth per-IP rate limit 429 before auth, undeclared exceptions → generic 500, `ValueError` only as `isError` result with `value_error_as_result=True`, `protocolVersion` echo (default `2025-06-18`), `tools/call` structured output (`call_tool` may return `{text, isError?, structuredContent?}`), deeply nested JSON → 400 |
| `scw_mcp.auth` | `load_token`, `check_auth` (`hmac.compare_digest`, scheme case-insensitive), `unauthorized`, `MIN_TOKEN_LENGTH` |
| `scw_mcp.ratelimit` | `rate_limit_hit` — in-memory sliding window per token, only after auth; `preauth_rate_limit_hit` — sliding window per client IP, before auth (401-flood protection); `RATE_LIMIT_PER_MINUTE=0` / `PREAUTH_RATE_LIMIT_PER_MINUTE=0` disable |
| `scw_mcp.http` | hardened opener (TLS 1.2+, cert verification, `SameOriginRedirectHandler` against cross-origin redirect credential leaks), `http_open`, `fetch_urls` |
| `scw_mcp.validate` | `env`, `env_int`, `parse_limit`, `validate_limit_offset`, `validate_cap`, `wrap_result`, `jsonrpc_error`, `cors_preflight`, `normalize_cve` |
| `scw_mcp.audit` | `audit_log` — timestamp + tool + ok/error, never token or arguments |
| `scw_mcp.cache` | `TTLCache`, `LoadingGuard`, `BlobSource`, `SourceUnavailable` — lazy blob loading with stale fallback |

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
(SHA-pinned `owner/repo@<sha>`).

## Development

```
pip install --require-hashes --only-binary=:all: -r requirements-test.txt
ruff check scw_mcp tests && ruff format --check scw_mcp tests
python3 -m pytest tests/ -q
```

## License

Apache-2.0 — see [LICENSE](LICENSE). Security policy: [SECURITY.md](SECURITY.md).
