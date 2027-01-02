# Client checklist — verify a consumer (Scaleway function using `scw_mcp`) uses all features

Run against the deployed function URL. All checks are read-only probes;
use a throwaway token for the authed ones. Everything below is non-breaking
and active with the current defaults (v2.4.0) once the function bundles
`scw_mcp` at the pinned SHA.

## Discovery & protocol
- [ ] `initialize` with your client `protocolVersion` → response echoes it
  only if supported (`SUPPORTED_PROTOCOL_VERSIONS`: `2025-11-25`, `2025-06-18`),
  otherwise the newest supported version (`2025-11-25`) — never a blind echo
- [ ] Follow-up POST with header `MCP-Protocol-Version: 2025-11-25` (or
  `2025-06-18`) → 200; with a made-up version → **400** with JSON-RPC
  `-32020` and both supported versions in the message
- [ ] `GET /.well-known/oauth-protected-resource` (no token) → **404** in
  static-token deployments (issue #60); with `MCP_AUTHORIZATION_SERVER`
  configured → 200 with `resource`, `authorization_servers` and
  `bearer_methods_supported: ["header"]`
- [ ] `GET /.well-known/oauth-authorization-server` (no token) → **404**
  in every mode (issue #60): a static-token deployment has no AS — a
  pseudo-AS document here derails platform authenticators
- [ ] `GET /server-card` (and `/.well-known/mcp/server-card`, `/.well-known/mcp/server-card.json`)
  → 200 with the SEP-2127 card: `$schema`, reverse-DNS `name`, `description`,
  `version`, `remotes[0].supportedProtocolVersions` = the supported set (issue #60)
- [ ] Unknown `.well-known` discovery paths (e.g. `/.well-known/openid-configuration`,
  which AS discovery per the MCP spec probes) answer **404**, never the 401
  challenge — a 401 there aborts platform auth auto-detection (issue #60)
- [ ] `.well-known` endpoints and `/health` count against the pre-auth per-IP rate
  limit: >120 requests within 60s from
  one IP → **429** with `Retry-After`
- [ ] POST with a Host header outside the hostname grammar (quotes, CR/LF,
  spaces) → the challenge carries **no `resource_metadata` at all** (charset
  validation: an invalid Host behaves like a missing one — PRM 404, card
  without remotes); with a valid Host and configured AS the challenge
  carries it, with quotes/backslashes/CR/LF stripped (issue #50 layers)
- [ ] POST without/with wrong token → **401** with `WWW-Authenticate`;
  `resource_metadata` appears **only when `MCP_AUTHORIZATION_SERVER` is
  configured** (static-token deployments omit the discovery link — issue #60);
  with an AS set the link points at the metadata document

## Health & readiness
- [ ] `GET /health` (no token) → 200 with `{"status": "healthy", "ready": true, ...}`;
  if the consumer wired the `readiness` callback (e.g. `blob_loaded`), the extra
  fields are present; not ready → **503** with `status: "degraded"`
- [ ] Degrade-safety of the readiness callback (issue #48): temporarily make the
  callback raise (e.g. point its backend check at a closed port, redeploy) →
  `GET /health` still answers **503 JSON** with `ready: false` — never a raw
  platform 500; the log shows a `readiness callback raised <Class>` WARNING

## Limits & error handling
- [ ] >120 unauthenticated requests within 60s from one IP → **429** with HTTP
  `Retry-After` **and** `error.data.retry_after` in the JSON-RPC body
- [ ] >60 requests within 60s with a valid token → **429** (same fields)
- [ ] JSON-RPC batch with >100 items → **400** `-32600`; `initialize` inside a
  batch → per-item `-32600`
- [ ] Body > 5.5 MiB → **413**; malformed JSON → **400**; deeply nested JSON
  (recursion bomb) → **400**, not 500; `PUT`/`DELETE` → **405** with
  `Allow: GET, HEAD, POST, OPTIONS`
- [ ] `HEAD /health` (no token) → **200** (HEAD dispatches like GET — the
  uptime-monitor scenario; the edge strips the body)
- [ ] `tools/call` with `"params": null` → **-32602** (`params.name is
  missing`), not a 500
- [ ] base64 body (`isBase64Encoded: true`) → processed like a plain body;
  invalid base64 → **400**
- [ ] Backend unavailable (`unavailable_exceptions`) → **503** with
  `Retry-After` header — on `tools/call`, `resources/*`, `prompts/get` AND
  the list callbacks (`resources/list`, `resources/templates/list`,
  `prompts/list`), each with an `AUDIT` line in the function log
- [ ] Every JSON response carries `X-Content-Type-Options: nosniff`

## Tools, resources, structured output
- [ ] `tools/list` → 200 with the `tools` array
- [ ] `tools/call` happy path → 200; tool returning a dict
  (`{text, isError?, structuredContent?}`) → `structuredContent` in the result
- [ ] `resources/list` / `resources/read` → 200 when the consumer wired the
  resource callbacks (otherwise -32601); unknown uri → -32601
- [ ] Backend raising a declared `tool_error_classes` error → readable -32000
  (RuntimeError message passed through); undeclared exception → **generic 500**
  with no internal details (hosts/paths/banners)
- [ ] `ValueError` from a tool with `value_error_as_result=True` → `isError: true`
  result; without the flag → generic 500

## Capabilities
- [ ] `tools/list` without params → full list, no `nextCursor`; with
  `params.limit`/`params.cursor` → paged result, `nextCursor` only when more
  items remain; a limit above 10,000 is capped to one page (not the full
  list); invalid cursor/limit → -32602. Same for `resources/list`
- [ ] `initialize` result advertises `capabilities.prompts` / `capabilities.logging`
  (prompts only if the consumer passed `list_prompts`/`get_prompt`)
- [ ] `prompts/list` → 200 with `prompts` array; `prompts/get` with a listed
  name → 200; unknown name → `-32601`; missing `params.name` → `-32602`
- [ ] `logging/setLevel` with `{"level": "debug"}` → 200 `{}`; invalid level →
  `-32602`. Supported levels are acknowledged without changing the
  process-wide root or gateway logger
- [ ] `notifications/initialized` after `initialize` → **202**, empty body;
  a JSON-RPC batch of only notifications → **202** with an empty body too
  (never `200 []` — JSON-RPC 2.0 forbids an empty response array)

## Audit
- [ ] Function logs contain `AUDIT ... id=... dur_ms=...` per
  `tools/call` / `resources/read` / `prompts/get` — the list endpoints
  (`resources/list`, `resources/templates/list`, `prompts/list`) audit
  successes and failures with `dur_ms` too — and never the token or
  arguments in plaintext
- [ ] Log-forging probe: a `tools/call` with a CR/LF in the JSON-RPC `id`
  produces exactly ONE `AUDIT` line (the id is escaped, capped at 64 chars,
  never a second forged line)

## Bundle / deploy packaging
- [ ] Consumer bundles this repo at the **repo root** (`bundle: "crage555/scaleway-mcp-common@<sha>"`) — the zip then contains `scw_mcp/` as a package
- [ ] Never use the `:subdir` form (e.g. `:scw_mcp`): the deploy flattens bundle contents into the zip root, `http.py` would shadow the stdlib `http` module and the runtime dies at boot (issue #29). Core module renamed to `http_client.py` (issue #82), but the deprecation shim still ships until v3.0 — the rule stays mandatory
- [ ] Consumer's own metadata (`LICENSE`, `README.md`, …) excluded via `package.patterns` (`!LICENSE`, …) — patterns also apply to bundle files, so no zip-root collision (issue #26)

## Wiring reference (consumer side)

Per-process singleton (issue #133): wire with `lazy_handle` — the kwargs
(including the token VALUE) are captured at call time, the gateway is
built once per process on the first request, and `importlib.reload` of
the consumer module naturally yields a fresh empty closure. Consumer
tests that need an explicit rebuild call `reset_gateway_cache()`.

```python
from scw_mcp import lazy_handle

handle = lazy_handle(
    token=load_token("MCP_TOKEN_X"),
    tools=TOOLS,
    server_info={"name": "x", "version": "1.0"},
    call_tool=call_tool,
    health_info={"function": "x"},
)
```

The underlying per-request form (`make_handle`) stays unchanged:

```python
handle = make_handle(
    token=load_token("MCP_TOKEN_X"),
    tools=TOOLS,
    server_info={"name": "x", "version": "1.0"},
    call_tool=call_tool,
    health_info={"function": "x"},
    list_prompts=list_prompts,  # optional: enables prompts/list|get
    get_prompt=get_prompt,  # optional
    readiness=lambda: {  # optional: /health readiness
        "ready": src.peek()[0] is not None,
        "blob_loaded": src.peek()[0] is not None,
    },
)
```

Optional env knobs: `PREAUTH_RATE_LIMIT_PER_MINUTE` (default 120, 0=off),
`RATE_LIMIT_PER_MINUTE` (default 60, 0=off), `RATE_LIMIT_MAX_BUCKETS`
(default 10k, caps the in-memory bucket tables), `TRUST_X_FORWARDED_FOR`
(off by default; `1` only behind an own trusted reverse proxy — the
pre-auth limit otherwise keys on the Scaleway-overwritten `X-Real-IP`),
`MCP_PUBLIC_BASE_URL` (public base URL for the server card's `remotes` and,
with a configured AS, the OAuth metadata documents — set it when the Host
header is not the public URL), `MCP_AUTHORIZATION_SERVER` (optional; turns
on the whole OAuth discovery surface: PRM document, `authorization_servers`,
`resource_metadata` in the 401 challenge). See the README configuration table for the full reference.
