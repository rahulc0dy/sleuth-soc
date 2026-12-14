"""Validated tool registry exposing schemas, cost/permission metadata, and audit logging."""
from __future__ import annotations

import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ValidationError

from sleuthsoc.llm.models import ToolSpec

if TYPE_CHECKING:
    from sleuthsoc.context.tools import ContextToolbox
from sleuthsoc.tools.audit import AuditEntry, AuditLogger
from sleuthsoc.tools.enrich import enrich_row
from sleuthsoc.tools.redact import redact_row
from sleuthsoc.tools.schemas import (
    FindRelatedEntitiesArgs,
    GetEventsInWindowArgs,
    GetProcessTreeArgs,
    InspectSchemaArgs,
    SearchAuthArgs,
    SearchDnsArgs,
    SearchNetworkArgs,
    SearchProcessArgs,
    ToolResult,
)
from sleuthsoc.tools.telemetry import TelemetryToolbox

ToolHandler = Callable[..., tuple[list[dict[str, Any]], bool]]


@dataclass(frozen=True)
class RegisteredTool:
    """Definition of a single validated, read-only tool with cost & permission metadata."""

    name: str
    description: str
    args_model: type[BaseModel]
    handler: ToolHandler
    cost: float = 0.30
    permission: Literal["read_only"] = "read_only"
    scope: str = "telemetry"

    def to_spec(self) -> ToolSpec:
        """Export JSON Schema parameters for LLM tool calling."""
        return ToolSpec(
            name=self.name,
            description=self.description,
            parameters=self.args_model.model_json_schema(),
        )


class ToolRegistry:
    """Central gatekeeper: validates, clamps, executes, and logs all tool calls."""

    def __init__(self, audit_logger: AuditLogger | None = None, *, redact_secrets: bool = True) -> None:
        self._tools: dict[str, RegisteredTool] = {}
        self.audit_logger = audit_logger or AuditLogger()
        self.redact_secrets = redact_secrets

    def register(self, tool: RegisteredTool) -> None:
        """Register a tool under its unique name."""
        if tool.name in self._tools:
            raise ValueError(f"Duplicate tool registration: {tool.name}")
        self._tools[tool.name] = tool

    def specs(self) -> list[ToolSpec]:
        """Return ToolSpec definitions for all registered tools."""
        return [t.to_spec() for t in self._tools.values()]

    def tool_names(self) -> list[str]:
        """Return registered tool names in registration order."""
        return list(self._tools.keys())

    def get_tool_cost(self, name: str) -> float:
        """Return the registered cost estimate for `name` (default 0.40 if unknown)."""
        tool = self._tools.get(name)
        return tool.cost if tool is not None else 0.40

    def execute(
        self,
        name: str,
        raw_arguments: dict[str, Any],
        *,
        max_rows_override: int | None = None,
    ) -> ToolResult:
        """Validate arguments, clamp row limits, run the tool safely, and audit log."""
        query_id = self.audit_logger.next_query_id()
        t0 = time.perf_counter()

        if name not in self._tools:
            err = f"Unknown tool '{name}'. Available tools: {', '.join(self._tools)}."
            self.audit_logger.record(
                AuditEntry(
                    query_id=query_id,
                    tool_name=name,
                    arguments=raw_arguments,
                    validation_ok=False,
                    error=err,
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )
            )
            return ToolResult(query_id=query_id, tool_name=name, ok=False, error=err)

        tool = self._tools[name]
        try:
            validated_args = tool.args_model(**raw_arguments)
        except ValidationError as exc:
            err = f"Invalid arguments for '{name}': {exc}"
            self.audit_logger.record(
                AuditEntry(
                    query_id=query_id,
                    tool_name=name,
                    arguments=raw_arguments,
                    validation_ok=False,
                    error=err,
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )
            )
            return ToolResult(query_id=query_id, tool_name=name, ok=False, error=err)

        try:
            rows, truncated = tool.handler(validated_args, max_rows_override=max_rows_override)
        except (sqlite3.Error, ValueError, TimeoutError, FileNotFoundError, OSError) as exc:
            duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            err = f"Tool execution error in '{name}': {exc}"
            self.audit_logger.record(
                AuditEntry(
                    query_id=query_id,
                    tool_name=name,
                    arguments=validated_args.model_dump(mode="json"),
                    validation_ok=True,
                    error=err,
                    duration_ms=duration_ms,
                )
            )
            return ToolResult(
                query_id=query_id,
                tool_name=name,
                ok=False,
                duration_ms=duration_ms,
                error=err,
            )

        duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        # Derive fields in code before redaction, so secrets inside decoded scripts are redacted too.
        rows = [enrich_row(r) for r in rows]
        if self.redact_secrets:
            rows = [redact_row(r) for r in rows]
        returned_ids = [
            str(r.get("source_record_id") or r.get("event_id") or "")
            for r in rows
            if r.get("source_record_id") or r.get("event_id")
        ]
        self.audit_logger.record(
            AuditEntry(
                query_id=query_id,
                tool_name=name,
                arguments=validated_args.model_dump(mode="json"),
                validation_ok=True,
                duration_ms=duration_ms,
                row_count=len(rows),
                returned_ids=returned_ids,
                truncated=truncated,
            )
        )
        return ToolResult(
            query_id=query_id,
            tool_name=name,
            ok=True,
            rows=rows,
            row_count=len(rows),
            truncated=truncated,
            duration_ms=duration_ms,
        )


def build_default_registry(
    toolbox: TelemetryToolbox,
    *,
    audit_logger: AuditLogger | None = None,
    include_extended: bool = True,
    context: ContextToolbox | None = None,
) -> ToolRegistry:
    """Build the standard read-only telemetry ToolRegistry, plus context tools when given."""
    registry = ToolRegistry(audit_logger=audit_logger)

    core_tools = [
        RegisteredTool(
            name="inspect_schema",
            description="Inspect allow-listed telemetry tables, column names, types, and indexed fields.",
            args_model=InspectSchemaArgs,
            handler=toolbox.inspect_schema,
            cost=0.10,
            scope="schema",
        ),
        RegisteredTool(
            name="search_auth_events",
            description="Search authentication events by user_id, host_id, event_type, src_ip, and UTC time window.",
            args_model=SearchAuthArgs,
            handler=toolbox.search_auth_events,
            cost=0.25,
            scope="auth_events",
        ),
        RegisteredTool(
            name="search_process_events",
            description="Search process creation events by host_id, user_id, process_name, process_guid, or parent_process_guid.",
            args_model=SearchProcessArgs,
            handler=toolbox.search_process_events,
            cost=0.30,
            scope="process_events",
        ),
        RegisteredTool(
            name="search_network_events",
            description="Search network connection events by host_id, src_ip, dst_ip, dst_port, direction, or process_guid.",
            args_model=SearchNetworkArgs,
            handler=toolbox.search_network_events,
            cost=0.30,
            scope="network_events",
        ),
        RegisteredTool(
            name="get_events_in_window",
            description="Retrieve a cross-source chronological timeline slice across auth, process, network, and DNS tables.",
            args_model=GetEventsInWindowArgs,
            handler=toolbox.get_events_in_window,
            cost=0.55,
            scope="cross_source",
        ),
    ]
    extended_tools = [
        RegisteredTool(
            name="search_dns_events",
            description="Search DNS query events by host_id, domain, resolved_ip, or process_guid.",
            args_model=SearchDnsArgs,
            handler=toolbox.search_dns_events,
            cost=0.25,
            scope="dns_events",
        ),
        RegisteredTool(
            name="get_process_tree",
            description="Trace ancestor and descendant processes around a process_guid on a host.",
            args_model=GetProcessTreeArgs,
            handler=toolbox.get_process_tree,
            cost=0.35,
            scope="process_events",
        ),
        RegisteredTool(
            name="find_related_entities",
            description="Find telemetry records linking a seed user, host, process, ip, or domain to related entities.",
            args_model=FindRelatedEntitiesArgs,
            handler=toolbox.find_related_entities,
            cost=0.45,
            scope="cross_source",
        ),
    ]

    for tool in core_tools:
        registry.register(tool)
    if include_extended:
        for tool in extended_tools:
            registry.register(tool)
    if context is not None:
        register_context_tools(registry, context)
    return registry


def register_context_tools(registry: ToolRegistry, context: ContextToolbox) -> None:
    """Add the read-only enrichment tools (assets, identities, allowlist, runbooks, cases, intel)."""
    from sleuthsoc.context.tools import CONTEXT_TOOL_SPECS

    for name, description, args_model, method, cost in CONTEXT_TOOL_SPECS:
        registry.register(
            RegisteredTool(
                name=name,
                description=description,
                args_model=args_model,
                handler=getattr(context, method),
                cost=cost,
                scope="context",
            )
        )
