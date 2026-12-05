"""Safe read-only telemetry tools, validation schemas, and audit logging."""
from sleuthsoc.tools.audit import AuditEntry, AuditLogger
from sleuthsoc.tools.backend import (
    BackendError,
    InMemoryBackend,
    QueryBackend,
    SQLiteBackend,
)
from sleuthsoc.tools.db import (
    MAX_ROWS,
    execute_readonly_query,
    get_auth_events,
    open_readonly,
)
from sleuthsoc.tools.registry import (
    RegisteredTool,
    ToolRegistry,
    build_default_registry,
)
from sleuthsoc.tools.schemas import ToolResult
from sleuthsoc.tools.telemetry import TelemetryToolbox

__all__ = [
    "MAX_ROWS",
    "AuditEntry",
    "AuditLogger",
    "BackendError",
    "InMemoryBackend",
    "QueryBackend",
    "SQLiteBackend",
    "RegisteredTool",
    "TelemetryToolbox",
    "ToolRegistry",
    "ToolResult",
    "build_default_registry",
    "execute_readonly_query",
    "get_auth_events",
    "open_readonly",
]
