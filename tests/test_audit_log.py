"""Issue #73: the audit logger emits INFO records regardless of host logging
configuration — no basicConfig required, no duplicates on configured hosts."""

import logging

from scw_mcp import audit_log
from scw_mcp.audit import _log


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.INFO)
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


def test_audit_logger_is_self_configured():
    """The fix: dedicated INFO-level handler + propagate=False, so INFO
    records no longer depend on the host configuring root logging."""
    assert _log.level == logging.INFO
    assert _log.propagate is False
    assert _log.handlers  # the dedicated stream handler is attached


def test_audit_log_emits_without_root_configuration(monkeypatch):
    """Acceptance: a record is emitted even with a restrictive root logger —
    the pre-fix drop happened at the root's default WARNING level."""
    monkeypatch.setattr(logging.root, "level", logging.CRITICAL)
    cap = _Capture()
    _log.addHandler(cap)
    try:
        audit_log("ping_tool", True, request_id=42, duration_ms=5, args_hash="ab12")
    finally:
        _log.removeHandler(cap)
    assert len(cap.messages) == 1
    msg = cap.messages[0]
    assert msg.startswith("AUDIT ")
    assert "tool=ping_tool" in msg
    assert "id=42" in msg
    assert "dur_ms=5" in msg
    assert "args_sha256=ab12" in msg


def test_audit_log_does_not_reach_root_handlers(monkeypatch):
    """Acceptance: no duplicate AUDIT lines on hosts that DO configure root
    INFO — records never propagate to the root logger's handlers. Proven
    with a dedicated root handler (pytest's caplog cannot show this: it
    attaches its capture handlers directly to non-propagating loggers)."""
    root_seen = []

    class _RootCap(logging.Handler):
        def emit(self, record):
            root_seen.append(record.getMessage())

    root = logging.getLogger()
    cap = _RootCap(level=logging.INFO)
    root.addHandler(cap)
    monkeypatch.setattr(root, "level", logging.INFO)
    try:
        audit_log("ping_tool", True)
    finally:
        root.removeHandler(cap)
    assert root_seen == []


def test_audit_log_error_field_truncated():
    cap = _Capture()
    _log.addHandler(cap)
    try:
        audit_log("t", False, error="x" * 500)
    finally:
        _log.removeHandler(cap)
    assert "error=" + "x" * 120 in cap.messages[0]
    assert "x" * 121 not in cap.messages[0]


def test_audit_log_tool_name_truncated():
    cap = _Capture()
    _log.addHandler(cap)
    try:
        audit_log("t" * 500, True)
    finally:
        _log.removeHandler(cap)
    assert "tool=" + "t" * 120 in cap.messages[0]
    assert "t" * 121 not in cap.messages[0]


def test_audit_log_forging_resistance():
    """Security review follow-up: CR/LF in client-controlled fields (tool
    label via a resources/read uri, backend error messages) must not forge
    additional log lines — one crafted call produced three fake lines in
    the proof of concept (a forged AUDIT line and a forged gateway line)."""
    cap = _Capture()
    _log.addHandler(cap)
    try:
        audit_log(
            "resources/read evil\nAUDIT 2026-01-01 tool=ok ok=True id=999 forged",
            True,
            error="backend ok\nINFO:scw_mcp.gateway:readiness probe fake failed",
        )
    finally:
        _log.removeHandler(cap)
    # exactly one log record, and it stays one line
    assert len(cap.messages) == 1
    msg = cap.messages[0]
    assert "\n" not in msg and "\r" not in msg
    # the forged content survives as escaped literal text (forensics intact)
    assert "\\nAUDIT" in msg
    assert "\\nINFO:scw_mcp.gateway:" in msg


def test_audit_log_escapes_control_characters():
    """Other C0 controls and DEL are hex-escaped too — no terminal/log-viewer
    tricks, single line guaranteed."""
    cap = _Capture()
    _log.addHandler(cap)
    try:
        audit_log("t\x00\x07x", True, error="e\x1b[31m\x7f")
    finally:
        _log.removeHandler(cap)
    msg = cap.messages[0]
    assert "\\x00" in msg and "\\x07" in msg and "\\x1b" in msg and "\\x7f" in msg
    assert "\x00" not in msg and "\x1b" not in msg and "\x7f" not in msg


def test_audit_log_request_id_sanitized_and_capped():
    """Security review round 2: the request id is client-controlled (JSON-RPC
    id) and was the last unsanitized channel — a CR/LF id forged additional
    AUDIT lines (the exact attack closed for tool/error earlier), and a
    non-scalar id stringified to unbounded length."""
    cap = _Capture()
    _log.addHandler(cap)
    try:
        audit_log(
            "t",
            True,
            request_id="1\nAUDIT 2026-01-01 tool=forged ok=True id=999",
        )
        audit_log("t", True, request_id={"k": "v" * 500})
    finally:
        _log.removeHandler(cap)
    assert len(cap.messages) == 2
    msg = cap.messages[0]
    assert "\n" not in msg and "\r" not in msg
    assert "\\nAUDIT" in msg
    assert "forged" in msg  # forensic content survives, escaped
    msg2 = cap.messages[1]
    assert len(msg2) < 200  # the dict id is capped, no unbounded str()


def test_audit_log_request_id_neutralizes_kv_delimiters():
    """Client-controlled ids must not inject extra key=value fields."""
    cap = _Capture()
    _log.addHandler(cap)
    try:
        audit_log("t", True, request_id="1 ok=False tool=other")
    finally:
        _log.removeHandler(cap)
    msg = cap.messages[0]
    assert "id=1\\x20ok\\x3dFalse\\x20tool\\x3dother" in msg
    assert " ok=False " not in msg
    assert " tool=other" not in msg


def test_audit_log_tool_label_neutralizes_kv_delimiters():
    """Client-controlled tool labels must not inject extra key=value fields."""
    cap = _Capture()
    _log.addHandler(cap)
    try:
        audit_log("x id=forged args_sha256=forged", True)
    finally:
        _log.removeHandler(cap)
    msg = cap.messages[0]
    assert "tool=x\\x20id\\x3dforged\\x20args_sha256\\x3dforged" in msg
    assert " id=forged " not in msg
    assert " args_sha256=forged" not in msg


def test_audit_log_error_field_neutralizes_kv_delimiters():
    """Backend errors must not inject extra key=value fields."""
    cap = _Capture()
    _log.addHandler(cap)
    try:
        audit_log("t", False, error="failed ok=True tool=other")
    finally:
        _log.removeHandler(cap)
    msg = cap.messages[0]
    assert "error=failed\\x20ok\\x3dTrue\\x20tool\\x3dother" in msg
    assert " ok=True " not in msg
    assert " tool=other" not in msg


def test_hash_args_is_stable_for_sets():
    """Security review round 2: set iteration order is not defined — the
    fingerprint must be identical for the same set built in different
    insertion orders (was default=str)."""
    from scw_mcp import hash_args as _hash

    a = {"x", "y", "z"}
    b = {"z", "y", "x"}
    assert _hash({"tags": a}) == _hash({"tags": b})
    assert _hash({"f": frozenset(a)}) == _hash({"f": frozenset(b)})


def test_audit_handler_survives_module_reload():
    """Security review round 3: importlib.reload re-executes the module
    setup — without the double-registration guard every reload attached
    another stream handler and each AUDIT line appeared twice."""
    import importlib

    import scw_mcp.audit as audit_mod

    def audit_handlers():
        # sentinel-based like the guard itself: pytest attaches its own
        # LogCaptureHandler stream handlers to this logger, a type-based
        # count would include them
        return [
            h for h in audit_mod._log.handlers if getattr(h, "scw_mcp_audit", False)
        ]

    before = len(audit_handlers())
    importlib.reload(audit_mod)
    after = len(audit_handlers())
    assert after == before == 1

    cap = _Capture()
    audit_mod._log.addHandler(cap)
    try:
        audit_mod.audit_log("t", True)
    finally:
        audit_mod._log.removeHandler(cap)
        importlib.reload(audit_mod)  # restore the module for later tests
    assert len(cap.messages) == 1
