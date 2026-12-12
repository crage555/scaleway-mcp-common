"""Audit-Log fuer tools/call und resources/read — ohne Credential-Bezug."""

from __future__ import annotations

import datetime as _dt
import logging

_log = logging.getLogger(__name__)


def audit_log(tool_name: str, ok: bool, error: str = "") -> None:
    """Audit-Log fuer jeden tools/call: Zeitstempel, Tool-Name, Erfolg/Fehler.
    Bewusst OHNE Token-Bezug (auch keinen Fingerprint) und ohne Argumente -
    Cockpit-Logs sollen keine Credential-Spuren, auch keine abgeleiteten,
    enthalten (Review-Entscheidung zu PR #123)."""
    _log.info(
        "AUDIT %s tool=%s ok=%s%s",
        _dt.datetime.now(_dt.UTC).isoformat(timespec="seconds"),
        tool_name,
        ok,
        f" error={error[:120]}" if error else "",
    )
