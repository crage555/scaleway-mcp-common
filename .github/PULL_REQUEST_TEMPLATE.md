## Summary
- What changes and why (bullets, max 5)

## Changes
- `path/file.py` — one bullet per file

## Verification
- Commands + results (e.g. `python -m pytest tests/ -q`, `ruff check .`, `ruff format --check .`; gates such as `tests/test_security_upstream.py`, anti-duplication gates)
- Workflow status (Test / Deploy to Scaleway)

## Checks
- [ ] Locally green: tests, `ruff check .`, `ruff format --check .`
- [ ] **Privacy:** no real names, contacts, calendar entries, mail contents, tokens/secrets or internal IDs in diff, description or comments — placeholders only (`jane.doe@example.org`, `test-token-123`, `ns-…`)
- [ ] **Secret hygiene:** status codes may travel, token values never
- [ ] Docs updated if behavior, env vars, secrets or CI changed
- [ ] Change stays in scope; files staged by path

Closes #<issue>
