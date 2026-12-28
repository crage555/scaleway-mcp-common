"""DEPRECATED compatibility shim: the module was renamed to
`scw_mcp.http_client` (issue #82 — the file name collided with the stdlib
`http` module; a flattened `:subdir` bundle shadowed it and killed the
function at boot, issue #29). Import from `scw_mcp.http_client` (or use the
package-level re-exports) — this shim is removed in v3.0."""

from __future__ import annotations

import warnings

from .http_client import *  # noqa: F403
from .http_client import (  # noqa: F401
    OPENER,
    RETRYABLE_STATUSES,
    TLS_CONTEXT,
    USER_AGENT,
    SameOriginRedirectHandler,
    fetch_many,
    fetch_urls,
    get_with_retry,
    http_open,
    install_hardened_opener,
)

warnings.warn(
    "scw_mcp.http is deprecated, import scw_mcp.http_client instead"
    " (shim removed in v3.0)",
    DeprecationWarning,
    stacklevel=2,
)
