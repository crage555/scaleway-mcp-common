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
  opts into a public endpoint.
- **Rate limit**: sliding window per token, counted only after successful
  auth (401 requests do not count).
- **HTTP**: TLS 1.2+ enforced, certificate verification on, redirects to a
  different origin are rejected (no credential leak via redirect).
- **Error handling**: undeclared exceptions return a generic HTTP 500 —
  internal details (hosts, paths, banners) never reach the client.
  `RuntimeError` messages are treated as author-clean and passed through.
- **Audit log**: contains timestamp, tool name and ok/error only — never
  tokens, fingerprints or arguments.
- **CORS**: `Access-Control-Allow-Origin` is never set (not even `*`).
- **Dependencies**: none at runtime (stdlib only); test tooling is
  hash-pinned in `requirements-test.txt`.

## Supported versions

Only the latest release tag (v1.x) receives security fixes.
