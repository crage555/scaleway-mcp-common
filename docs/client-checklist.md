# Client checklist — verify a consumer (Scaleway function using `scw_mcp`) uses all features

Run against the deployed function URL. All checks are read-only probes;
use a throwaway token for the authed ones. Everything below is non-breaking
and active with the v1.4 defaults once the function bundles
`scw_mcp` at the pinned SHA.

## Discovery & protocol
- [ ] `initialize` with your client `protocolVersion` → response echoes it
  only if supported (`SUPPORTED_PROTOCOL_VERSIONS`), otherwise the newest
  supported version (default `2025-06-18`) — never a blind echo
- [ ] Follow-up POST with header `MCP-Protocol-Version: 2025-06-18` → 200;
  with a made-up version → **400** with JSON-RPC `-32020`
- [ ] `GET /.well-known/oauth-protected-resource` (no token) → 200, body has
  `resource` (public base URL) and `bearer_methods_supported: ["header"]`
- [ ] POST without/with wrong token → **401** and `WWW-Authenticate` contains
  `resource_metadata=".../.well-known/oauth-protected-resource"`

## Health & readiness
- [ ] `GET /health` (no token) → 200 with `{"status": "healthy", "ready": true, ...}`;
  if the consumer wired the `readiness` callback (e.g. `blob_loaded`), the extra
  fields are present; not ready → **503** with `status: "degraded"`

## Limits & error handling
- [ ] >120 unauthenticated requests within 60s from one IP → **429** with HTTP
  `Retry-After` **and** `error.data.retry_after` in the JSON-RPC body
- [ ] >60 requests within 60s with a valid token → **429** (same fields)
- [ ] JSON-RPC batch with >100 items → **400** `-32600`; `initialize` inside a
  batch → per-item `-32600`
- [ ] Body > 5.5 MiB → **413**; malformed JSON → **400**; `PUT`/`DELETE` →
  **405** with `Allow: GET, POST, OPTIONS`
- [ ] Every JSON response carries `X-Content-Type-Options: nosniff`

## Capabilities
- [ ] `tools/list` without params → full list, no `nextCursor`; with
  `params.limit`/`params.cursor` → paged result, `nextCursor` only when more
  items remain; invalid cursor/limit → -32602. Same for `resources/list`
- [ ] `initialize` result advertises `capabilities.prompts` / `capabilities.logging`
  (prompts only if the consumer passed `list_prompts`/`get_prompt`)
- [ ] `prompts/list` → 200 with `prompts` array; `prompts/get` with a listed
  name → 200; unknown name → `-32601`; missing `params.name` → `-32602`
- [ ] `logging/setLevel` with `{"level": "debug"}` → 200 `{}`; invalid level →
  `-32602`
- [ ] `notifications/initialized` after `initialize` → **202**, empty body

## Audit
- [ ] Function logs contain `AUDIT ... id=... dur_ms=... args_sha256=...` per
  `tools/call` / `resources/read` / `prompts/get` — and never the token or
  arguments in plaintext

## Wiring reference (consumer side)

```python
handle = make_handle(
    token=load_token("MCP_TOKEN_X"),
    tools=TOOLS,
    server_info={"name": "x", "version": "1.0"},
    call_tool=call_tool,
    health_info={"function": "x"},
    list_prompts=list_prompts,          # optional: enables prompts/list|get
    get_prompt=get_prompt,              # optional
    readiness=lambda: {"ready": src.is_loaded(), "blob_loaded": src.is_loaded()},  # optional: /health readiness
)
```

Optional env knobs: `PREAUTH_RATE_LIMIT_PER_MINUTE` (default 120, 0=off),
`RATE_LIMIT_PER_MINUTE` (default 60, 0=off), `MCP_PUBLIC_BASE_URL` (RFC 9728
resource URL if the Host header is not the public URL),
`MCP_AUTHORIZATION_SERVER` (optional, appears in the metadata document).
