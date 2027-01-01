# scaleway-mcp-common

A production-ready MCP server on Scaleway Serverless Functions in ~15 lines of
your own code — with hardened auth, rate limiting, error hygiene and audit
logging built in. Zero runtime dependencies (Python ≥ 3.14, stdlib only), so
the package lands directly in your function zip.

Compared to the official MCP SDK (47-package dependency tree) and to reference
servers (no auth, no limits), `scw_mcp` ships the complete production wrapper
in ~1k lines of stdlib.

Pin to the latest release tag (e.g. `v2.4.0`) or a 40-char commit SHA — see
[Deploying into a function zip](#deploying-into-a-function-zip).

## Contents

- [Quickstart](#quickstart)
- [Extended example (readiness, blob loading)](#extended-example-readiness-blob-loading)
- [Modules](#modules)
- [Gateway features in detail](#gateway-features-in-detail)
- [Configuration (environment variables)](#configuration-environment-variables)
- [Security & hardening highlights](#security--hardening-highlights)
- [Deploying into a function zip](#deploying-into-a-function-zip)
- [Verifying a consumer](#verifying-a-consumer)
- [Migration notes (security review round 2)](#migration-notes-security-review-round-2)
- [Development](#development)
- [License](#license)

## Quickstart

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

That is the whole function handler: JSON-RPC over HTTP POST, Bearer auth,
per-IP and per-token rate limits, batch support, pagination, structured tool
output, SEP-2127 server card discovery — all active out of the box (OAuth
discovery additionally with a configured authorization server).

- `token=None` → public deployment; `token=""` → fail-closed 401 (e.g. while
  the secret is missing); token set → timing-safe Bearer.
- `call_tool` returns a plain string, or `{"text": ..., "isError"?: bool,
  "structuredContent"?: dict}` for MCP structured output.
- Recommended: `value_error_as_result=True` — input validation errors then
  come back as `isError` tool results instead of a generic 500, as the MCP
  spec recommends for self-correcting clients (SEP-1303).

## Extended example (readiness, blob loading)

```python
from scw_mcp import BlobSource, SourceUnavailable, load_token, make_handle

src = BlobSource(
    ttl_s=3600,
    key="index",
    fetch_fn=lambda: fetch_index(),   # e.g. get_with_retry(...)
    parse_fn=lambda raw: json.loads(raw),
)

handle = make_handle(
    token=load_token("MCP_TOKEN_MYTOOL"),
    tools=TOOLS,
    server_info={"name": "my-tool", "version": "1.0"},
    call_tool=call_tool,
    health_info={"function": "my-tool"},
    unavailable_exceptions=(SourceUnavailable,),  # -> 503 + Retry-After
    readiness=lambda: {
        "ready": src.peek()[0] is not None,
        "blob_loaded": src.peek()[0] is not None,
    },
)
```

`BlobSource` fetches and parses once, serves from a TTL cache, falls back to
stale data if a refresh fails, and raises `SourceUnavailable` on a cold start
failure — which the gateway turns into a 503 + `Retry-After` instead of a 500.
`GET /health` reports the `readiness` fields and flips to 503/degraded when
not ready. A `readiness` callback that raises (backend ping down, consumer
bug) degrades to the same JSON 503, and a non-JSON-serializable value
(datetime, Decimal from a backend ping) is stringified instead of crashing
the response — `/health` is the monitoring endpoint and never answers a raw
platform 500. `/health` passes the pre-auth per-IP limit and, for valid
credentials, the per-token limit before its readiness callback runs.
The callback also gets its own throttle: it probes at most once per
`HEALTH_PROBE_MIN_INTERVAL_S` (default 10 s, `0` = probe on every call) and
serves the cached last result in between — a `/health` flood cannot hammer
a backend the callback pings (CWE-770).

## Modules

| Module | Contents |
| --- | --- |
| `scw_mcp.gateway` | `mcp_handle` / `make_handle` — the shared JSON-RPC gateway (details below); `SUPPORTED_PROTOCOL_VERSIONS` exported for consumer-side version checks |
| `scw_mcp.auth` | `load_token` (warns on short / non-ASCII tokens), `check_auth` (`hmac.compare_digest`, timing-safe, scheme case-insensitive), `unauthorized` (401 + `WWW-Authenticate`), `MIN_TOKEN_LENGTH` |
| `scw_mcp.ratelimit` | `rate_limit_hit` — sliding window per token, only after auth; `preauth_rate_limit_hit` — sliding window per client IP, before auth (401-flood protection); both disable with `=0` |
| `scw_mcp.http_client` | hardened opener (TLS 1.2+, cert verification, same-origin **and same-scheme** redirects only), `http_open` (scheme choke point: http/https only), `fetch_urls`, `fetch_many`, `get_with_retry`, `install_hardened_opener`, `request` (generic request core with pluggable retry policies: `retry_after_pacing`, `idempotent_retry`; issue #97), `request_json` (GET + params + Bearer + JSON decode over the core; `bearer_token` is never logged) (details below). The module was renamed from `scw_mcp.http` (issue #82, stdlib-name collision); the old import path works via a deprecation shim until v3.0 |
| `scw_mcp.validate` | `env`, `env_int`, `parse_limit` (raises `ValueError` on bad input, like the other validators), `validate_limit_offset`, `validate_cap`, `wrap_result` (compact JSON — no token overhead in LLM content), `jsonrpc_error`, `cors_preflight`, `normalize_cve` |
| `scw_mcp.audit` | `audit_log`, `hash_args` — timestamp + request id + tool + ok/error + duration_ms + args SHA-256 fingerprint; never token or plaintext arguments |
| `scw_mcp.cache` | `TTLCache`, `LoadingGuard`, `BlobSource`, `SourceUnavailable`, `BackendUnavailable`, source registry (`register_blob_source`, `unavailable_exceptions()`, `health_sources()`) — lazy blob loading with stale fallback, transient-failure base (503 + Retry-After via `unavailable_exceptions`), a registry that keeps `/health` shape and 503 wiring identical across consumers, and `cached_readiness` (TTL-cached, fail-safe readiness probing) |

## Gateway features in detail

**Protocol & batch**
- `initialize` (with `protocolVersion` negotiation, never a blind echo;
  supported: `2025-11-25` and `2025-06-18` — unknown/missing versions get
  answered with the newest supported, `2025-11-25`), `ping`,
  `tools/list`, `tools/call`, `resources/list|read|templates/list`,
  `prompts/list|get` (advertised via `capabilities` only when wired),
  `logging/setLevel` (configures the process-wide root logger — on a warm
  instance the level applies to all clients), `notifications/*` → 202
- JSON-RPC batch: capped at 100 items, no `initialize` in a batch; a batch
  of only notifications → 202 with an empty body (JSON-RPC 2.0: the server
  MUST NOT return an empty array)
- `MCP-Protocol-Version` header on POST: unsupported → 400 / -32020
  (absent header stays allowed, backwards compatible)
- Opt-in pagination on `tools/list`/`resources/list`: `params.cursor` /
  `params.limit` → `nextCursor` only when more items remain; without params
  the full list (non-breaking); `params.limit` is clamped to 10,000

**Auth & rate limits**
- Optional auth: `token=None` → public, `token=""` → fail-closed 401 with
  `WWW-Authenticate` (plus `resource_metadata` only when an authorization
  server is configured), token set → timing-safe Bearer + per-token rate
  limit
- Pre-auth per-IP rate limit *before* auth (401-flood protection); both limits
  count once per JSON-RPC batch item
- 429 always carries HTTP `Retry-After` **and** machine-readable
  `error.data.retry_after`

**Discovery (SEP-2127 / RFC 8414 / RFC 9728)**
- **MCP Server Card (SEP-2127, Final)**: public `GET /server-card` — plus the
  legacy homes `/.well-known/mcp/server-card` and `/.well-known/mcp/server-card.json`
  with the identical body, because platform probes (e.g. the Mistral connector
  setup) still fetch the legacy paths; a card that is not publicly fetchable
  aborts their auth auto-detection (issue #60). Identity-only: `name` (reverse
  DNS, default `scw-mcp/<server-info-name>`, override `MCP_SERVER_CARD_NAME`),
  `description` (1-100 chars, override `MCP_SERVER_DESCRIPTION`), `version`,
  `remotes` (transport, base URL, supported protocol versions). No tools, no
  credentials — public by design per the SEP security posture, behind the
  pre-auth per-IP rate limit like the other `.well-known` endpoints.
- `GET /.well-known/oauth-protected-resource` is served **only when an
  authorization server is configured** (then 200 with `authorization_servers`
  and `bearer_methods_supported`); static-token deployments answer **404** —
  the MCP spec requires a PRM to list ≥ 1 authorization server, and one
  without the field derails auth auto-detection into a doomed AS lookup
  (issue #60). 401 challenges carry `resource_metadata` under the same
  condition
- `GET /.well-known/oauth-authorization-server` answers **404** — a
  static-token deployment has no authorization server, and a minimal
  "pseudo-AS" document makes platform authenticators enter the OAuth branch
  and fail on it (issue #60; supersedes the issue #30 minimal document)
- Unknown `.well-known` paths (e.g. `/.well-known/openid-configuration`,
  probed by the AS discovery the MCP spec mandates) answer **404**, never the
  401 challenge — "locked metadata" aborts auth auto-detection (issue #60)
- Both discovery endpoints and `GET /health` sit behind the pre-auth per-IP
  rate limit

**Error handling**
- Undeclared exceptions → generic 500 (never internal details); backend
  error classes → readable -32000 (RuntimeError passed through, others
  reduced to the class name); `ValueError` optionally as `isError` tool
  result (`value_error_as_result=True`)
- Malformed / deeply nested JSON → 400; oversized payloads → 413 (rejected
  at ~5.5 MB, ahead of Scaleway's 6 MiB function limit); unavailable backends
  (`unavailable_exceptions`) → 503 + `Retry-After`; HEAD dispatches like GET
  (uptime monitors; the platform edge strips the body); non
  GET/HEAD/POST/OPTIONS → explicit 405 + `Allow`

**HTTP response hygiene**
- `X-Content-Type-Options: nosniff` on every JSON response
- CORS preflight never sets `Access-Control-Allow-Origin` (MCP clients are
  server-side)
- POSTs require a JSON `Content-Type` (`application/json` or `*/*+json`), and
  an `Origin` header must match `MCP_ALLOWED_ORIGINS` (empty -> reject all)
  — browser cross-site "simple" requests (`text/plain`, form types, none)
  are rejected 403 (CWE-346), regardless of CORS
- base64 request bodies supported

## Configuration (environment variables)

| Variable | Default | Purpose |
| --- | --- | --- |
| `MCP_TOKEN_*` (any name passed to `load_token`; fallback `MCP_TOKEN`) | — | Bearer token; empty → fail-closed 401 |
| `RATE_LIMIT_PER_MINUTE` | 60 | Per-token sliding window (after auth); `0` disables |
| `PREAUTH_RATE_LIMIT_PER_MINUTE` | 120 | Per-client-IP sliding window (before auth); `0` disables |
| `RATE_LIMIT_MAX_BUCKETS` | 10000 | Cap for the in-memory bucket tables (sweep + oldest-first eviction) |
| `MAX_RESPONSE_BYTES` | 5500000 | Cap for upstream response bodies read via `request`/`request_json`/`get_with_retry`/`fetch_urls`/`fetch_many` — bigger responses raise `ValueError` instead of exhausting instance memory (CWE-770); raise only for consumers with legitimately larger upstream payloads |
| `TRUST_X_FORWARDED_FOR` | off | `1` = honor `X-Forwarded-For` for the client IP (only behind an own trusted reverse proxy; see [trust model](#security--hardening-highlights)) |
| `MCP_PUBLIC_BASE_URL` | Host header | Public base URL for the SEP-2127 server card `remotes` and — with a configured AS — the OAuth metadata documents and `resource_metadata` |
| `MCP_SERVER_CARD_NAME` | `scw-mcp/<name>` | SEP-2127 card name (reverse-DNS, e.g. `com.example/billing`) |
| `MCP_SERVER_DESCRIPTION` | `MCP server <name>` | SEP-2127 card description (1-100 chars) |
| `MCP_AUTHORIZATION_SERVER` | — | External authorization server; turns on the whole OAuth discovery surface (PRM document, `authorization_servers`, `resource_metadata` in the 401 challenge). Without it every OAuth path answers 404 (issue #60); the referenced AS owns its own discovery documents |
| `RATE_WINDOW_SECONDS` | 60 (constant) | Sliding window length; compile-time constant, not configurable via env |

## Security & hardening highlights

- **Auth**: timing-safe Bearer comparison, fail-closed on empty token, public
  only when explicitly `token=None`, 401 with `WWW-Authenticate`, token-length
  and non-ASCII hygiene warnings at load time. `resource_metadata` can derive
  from the client-controlled Host header — the Host passes a hostname-charset
  check first (security review round 3): invalid values behave like a missing
  Host, no attacker text ships at all; escaping in the challenge (quotes,
  backslashes, CR/LF — issue #50 + round 2) remains as defense in depth.
- **Rate limiting**: pre-auth per client IP *plus* per-token sliding window;
  bucket keys are SHA-256 hashes, never plaintext; JSON-RPC batches capped at
  100 items; both limits count once per HTTP request; bucket tables capped
  (issues #38, #39). **Client-IP trust model** (issue #40): the pre-auth limit
  is keyed on the `X-Real-IP` header, which the Scaleway edge overwrites on
  every request (unspoofable), falling back to `requestContext.http.sourceIp`
  and then a shared bucket. `X-Forwarded-For` is client-controllable on
  Scaleway and is only honored behind `TRUST_X_FORWARDED_FOR=1`.
- **Error hygiene**: generic 500 without internal details, readable -32000
  for declared backend errors (also on the 503 path and for the list
  callbacks — only RuntimeError messages pass through, everything else is
  reduced to the class name), malformed JSON → 400 (deeply nested bodies via an explicit depth cap —
  interpreter-independent, Python 3.14 parses arbitrarily deep; high-breadth
  bodies via a raw-text container cap checked BEFORE parsing, so a 5.5 MB
  body of millions of empty objects cannot exhaust instance memory),
  oversized payloads →
  413, unavailable backends → 503 + `Retry-After` (with audit entry).
- **Audit & privacy**: audit log records timestamp, request id, tool,
  ok/error, duration and a SHA-256 fingerprint of the arguments (forensics) —
  never the token (not even a fingerprint) and never arguments in plaintext.
  Exception texts in the audit error follow the same SAS-10 policy as the
  client message: only `RuntimeError` messages pass, everything else is
  reduced to the class name — `str(e)` of e.g. a `ValueError` from `int()`
  quotes the rejected argument value.
  All client-controlled fields (tool label, error text, JSON-RPC id) are
  sanitized to a single line — CR/LF cannot forge additional log lines.
- **SSRF-hardened HTTP client**: TLS 1.2+ with certificate verification,
  redirects to a foreign origin **or a plaintext downgrade** (https→http on
  the same host) rejected (no credential leak via redirect), and only
  absolute `http(s)://` URLs accepted — `file://`, `ftp://` etc. are
  rejected at the `http_open` choke point. Upstream responses are read
  through a size cap (`MAX_RESPONSE_BYTES`, default 5.5 MB): a compromised
  or attacker-controlled upstream returning an arbitrarily large or
  streaming body gets a `ValueError` instead of exhausting the instance
  (CWE-770). The hardened opener is used
  **explicitly** by the helpers; importing the package no longer installs
  it globally — code calling `urllib.request.urlopen()` directly gets the
  stdlib default opener unless the consumer opts in with
  `install_hardened_opener()` (see
  [Migration notes](#migration-notes)).
  Multi-request flows get a keep-alive session (`fetch_many`, issue #35: one
  TCP+TLS handshake for N sequential GETs with stale-connection retry) and
  bounded retry for idempotent GETs (`get_with_retry`, issue #41: only
  connection errors/timeouts and HTTP 500/502/503/504, never 4xx incl. 429).
- **MCP spec posture** (issue #51): supported revisions `2025-11-25` and
  `2025-06-18`; the 2025-11-25 additions are optional capabilities that pass
  through untouched (tool/resource/prompt `icon`, `serverInfo.description`).
  The SEP-2127 server card is served publicly at the canonical and legacy
  homes for pre-connection discovery. Static-token deployments deliberately
  serve no Protected Resource Metadata at all, omit `resource_metadata` from
  the 401 challenge, and answer the RFC 8414 and OIDC discovery paths with 404
  — no OAuth signal exists without a configured AS, and clients fall back to
  the static-Bearer classification (issue #60). The 2026-07-28 generation change is tracked in
  issue #51 (hold until consumer pull).
- **Serverless-fit**: public `GET /health` for monitoring without a token,
  base64 request bodies, lazy blob loading with stale fallback for cold
  starts, batch support, structured tool output, protocolVersion
  negotiation, opt-in `nextCursor` pagination, SEP-2127 server card
  discovery (OAuth discovery documents only with a configured authorization
  server).

## Deploying into a function zip

Deploy the package into your function zip either by vendoring it or via the
`bundle:` input of
[crage555/scaleway-functions-deploy](https://github.com/crage555/scaleway-functions-deploy)
(SHA-pinned `owner/repo@<sha>`). Bundle at the **repo root** so the zip gets
`scw_mcp/` as a package — never use the `:subdir` form (`:scw_mcp`): the deploy
flattens bundle contents into the zip root, `http.py` would shadow the stdlib
`http` module and the function dies at boot (issue #29). The core module is
renamed to `http_client.py` (issue #82), but the deprecation shim
`scw_mcp/http.py` still ships until v3.0 — the bundle-at-the-root rule stays
mandatory until then. If your repo ships its
own LICENSE or another file also present here, exclude it via
`package.patterns` (`!LICENSE`, …) so the merge never collides (issue #26):

```
bundle: "crage555/scaleway-mcp-common@<40-char-commit-sha>"
```

## Migration notes (security review round 2)

Consumer-visible behavior changes of the review-round-2 hardening:

- **`urllib.request.urlopen()` no longer uses the hardened opener.**
  Importing `scw_mcp` previously installed the TLS-1.2+/same-origin opener
  process-wide; it now uses it explicitly in `http_open`/`fetch_urls`/
  `fetch_many`/`get_with_retry`. Code calling `urllib.request.urlopen()`
  directly gets the stdlib default opener (cert verification stays on, but
  no TLS-1.2 floor and no redirect protection). Use the helpers — or restore
  the global hardened behavior with one explicit call:
  `scw_mcp.install_hardened_opener()` (no import-time side effect, opt-in in
  the consumer handler).
- **`parse_limit` raises `ValueError`** on invalid input (was `RuntimeError`),
  matching `validate_limit_offset`/`validate_cap`. `except ValueError` now
  covers all three.
- **`wrap_result` emits compact JSON** (no `indent=2`): semantically
  identical, fewer tokens in LLM content. Code diffing the raw string against
  pretty-printed fixtures must re-generate them.
- **HEAD dispatches like GET** (was 405). Uptime monitors probing per HEAD
  now work; nobody who relied on 405-for-HEAD is known.
- **A batch of only notifications answers 202 with an empty body** (was
  200 with `[]`) per JSON-RPC 2.0.
- **`logging/setLevel` configures the process-wide root logger** (unchanged,
  now documented): on a warm instance the level applies to all clients, and
  the RFC 5424 severities are monotonically mapped (`alert`/`emergency`
  above `CRITICAL`).

### Security review round 3

- **Host header charset validation**: a Host outside the hostname grammar
  no longer produces a base URL — the PRM answers 404, the server card
  ships without `remotes`, the 401 challenge without `resource_metadata`.
  Deployments that relied on unusual Host values should set
  `MCP_PUBLIC_BASE_URL` (recommended anyway).
- **`params.limit` is clamped to 10,000**: a limit above the cap returns
  one full page plus `nextCursor` instead of the whole list.
- **`GET /health` stringifies non-JSON readiness values** (datetime,
  Decimal) instead of crashing — no client-visible change.
- **List endpoints audit successes too** (with `dur_ms`): slightly more
  `AUDIT` volume in Cockpit for `resources/list` etc.

## Verifying a consumer

[docs/client-checklist.md](docs/client-checklist.md) — probe checklist to verify
that a deployed function using `scw_mcp` actually exercises all features
(auth challenge, server card + discovery 404s, health/readiness, rate
limits, batch cap, 405/413/400, nosniff, prompts, logging/setLevel, audit).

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
