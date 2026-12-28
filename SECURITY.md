# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately — do not open a public issue.
Use GitHub's private vulnerability reporting ("Report a vulnerability" on the
Security tab) or contact the maintainer via the profile on
[github.com/crage555](https://github.com/crage555).

## Scope

`scw_mcp` is a library: it contains the MCP JSON-RPC gateway, Bearer-token
auth, rate limiting, hardened HTTP helpers, validation, audit logging and
caching. Security-relevant properties:

- **Auth**: Bearer tokens are compared timing-safe (`hmac.compare_digest`);
  an empty configured token fails closed (401). `token=None` explicitly
  opts into a public endpoint. 401 carries `WWW-Authenticate: Bearer`. Token
  hygiene (min length, ASCII-only) is warned about at load time.
- **Rate limit**: two in-memory sliding windows — pre-auth per client IP
  (`PREAUTH_RATE_LIMIT_PER_MINUTE`, default 120/60s, protects against
  401-floods before auth) and per token after successful auth
  (`RATE_LIMIT_PER_MINUTE`, default 60/60s). Scope: per-instance burst
  protection, not a global quota — with `maxScale > 1` or across cold
  starts the windows do not share state, so the effective ceiling scales
  with the number of active instances (deliberate trade-off: a shared
  store would break the zero-runtime-dependency guarantee). Buckets are
  keyed by SHA-256 hash, never plaintext. 429 responses carry both the HTTP `Retry-After`
  header and a machine-readable `error.data.retry_after`. JSON-RPC batches
  are capped at 100 items and `initialize` is rejected inside a batch
  (CPU-DoS protection).
- **HTTP**: TLS 1.2+ enforced, certificate verification on, redirects to a
  different origin or a plaintext downgrade (https→http on the same host)
  are rejected (no credential leak via redirect), and only absolute
  `http(s)://` URLs are accepted — `file://`, `ftp://` etc. are rejected at
  the `http_open` choke point. The hardened opener is used explicitly by
  the helpers, not installed globally at import.
- **Error handling**: undeclared exceptions return a generic HTTP 500 —
  internal details (hosts, paths, banners) never reach the client.
  `RuntimeError` messages are treated as author-clean and passed through —
  on every error path (tools/call, resources, prompts, the list callbacks
  and the 503 path alike), everything else is reduced to the class name.
  Method handling is explicit: HEAD dispatches like GET (platform edge
  strips the body), 405 + `Allow` for the remaining non
  GET/HEAD/POST/OPTIONS methods,
  413 for oversized payloads, 400 for malformed/deeply-nested JSON,
  503 + `Retry-After` for unavailable backends. Every JSON response carries
  `X-Content-Type-Options: nosniff`.
- **Audit log**: contains timestamp, request id, tool name, ok/error,
  duration and a truncated SHA-256 fingerprint of the arguments — never
  tokens and never arguments in plaintext. Every client-controlled field
  (tool label, error text, JSON-RPC id) is sanitized to a single line and
  the id is capped, so CR/LF or oversized ids cannot forge or bloat log
  lines (log-forging resistance).
- **CORS**: `Access-Control-Allow-Origin` is never set (not even `*`).
- **Discovery metadata**: the SEP-2127 server card (`GET /server-card` and
  the legacy `.well-known/mcp/server-card*` homes) is public and serves only
  static identity metadata — no tools, no credentials. The RFC 9728
  protected-resource document is served only when an authorization server is
  configured (404 otherwise), and the 401 `WWW-Authenticate` challenge
  carries `resource_metadata` under the same condition — without a
  configured AS no OAuth signal exists at all (issue #60). All other
  `.well-known` paths answer 404, never the 401 challenge.
- **Protocol version enforcement**: `initialize` negotiates `protocolVersion`
  against `SUPPORTED_PROTOCOL_VERSIONS` (no blind echo), and POST requests
  with an unsupported `MCP-Protocol-Version` header get 400 / -32020.
- **Dependencies**: none at runtime (stdlib only); test tooling is
  hash-pinned in `requirements-test.txt`.

## Supported versions

Only the latest release tag (v2.x) receives security fixes.
