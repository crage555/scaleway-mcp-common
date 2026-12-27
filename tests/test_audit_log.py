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
