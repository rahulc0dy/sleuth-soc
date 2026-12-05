"""Typed log-event and ground-truth models. Bad data is rejected at the door."""
from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, field_validator


def _ensure_utc(v: datetime) -> datetime:
    """Validate that a datetime is timezone-aware and normalise it to UTC."""
    if v.tzinfo is None:
        raise ValueError("timestamp has no timezone; refusing to guess")
    return v.astimezone(timezone.utc)


class AuthEvent(BaseModel):
    """Normalised authentication telemetry record (Windows / Sysmon style)."""

    model_config = ConfigDict(frozen=True, extra="forbid")  # immutable; unknown fields = error

    event_id: str = Field(min_length=1)
    timestamp_utc: datetime
    user_id: str | None = Field(default=None, min_length=1)
    host_id: str = Field(min_length=1)
    event_type: Literal["logon_success", "logon_failure"]
    logon_type: int = Field(ge=2, le=11)  # Windows logon types run from 2 to 11
    src_ip: IPvAnyAddress | None = None
    scenario_id: str = "default"
    environment_id: str = "default"

    @field_validator("timestamp_utc")
    @classmethod
    def must_be_timezone_aware_utc(cls, v: datetime) -> datetime:
        return _ensure_utc(v)


class ProcessEvent(BaseModel):
    """Normalised process-creation telemetry record (Sysmon Event ID 1 style)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str = Field(min_length=1)
    timestamp_utc: datetime
    host_id: str = Field(min_length=1)
    user_id: str | None = Field(default=None, min_length=1)
    process_guid: str = Field(min_length=1)
    parent_process_guid: str | None = None
    process_name: str = Field(min_length=1)
    command_line: str = ""
    scenario_id: str = "default"
    environment_id: str = "default"

    @field_validator("timestamp_utc")
    @classmethod
    def must_be_timezone_aware_utc(cls, v: datetime) -> datetime:
        return _ensure_utc(v)


class NetworkEvent(BaseModel):
    """Normalised network connection telemetry record (Sysmon Event ID 3 style)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str = Field(min_length=1)
    timestamp_utc: datetime
    host_id: str = Field(min_length=1)
    process_guid: str | None = None
    src_ip: IPvAnyAddress
    dst_ip: IPvAnyAddress
    dst_port: int = Field(ge=1, le=65535)
    protocol: Literal["tcp", "udp"] = "tcp"
    direction: Literal["inbound", "outbound"] = "outbound"
    scenario_id: str = "default"
    environment_id: str = "default"

    @field_validator("timestamp_utc")
    @classmethod
    def must_be_timezone_aware_utc(cls, v: datetime) -> datetime:
        return _ensure_utc(v)


class DnsEvent(BaseModel):
    """Normalised DNS query telemetry record (Sysmon Event ID 22 style)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str = Field(min_length=1)
    timestamp_utc: datetime
    host_id: str = Field(min_length=1)
    process_guid: str | None = None
    domain: str = Field(min_length=1)
    record_type: Literal["A", "AAAA", "CNAME", "TXT", "MX", "PTR"] = "A"
    resolved_ip: IPvAnyAddress | None = None
    scenario_id: str = "default"
    environment_id: str = "default"

    @field_validator("timestamp_utc")
    @classmethod
    def must_be_timezone_aware_utc(cls, v: datetime) -> datetime:
        return _ensure_utc(v)


class NormalisedEvent(BaseModel):
    """Cross-source canonical representation returned by timeline queries."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_record_id: str = Field(min_length=1)
    source_table: Literal["auth_events", "process_events", "network_events", "dns_events"]
    timestamp_utc: datetime
    event_type: str = Field(min_length=1)
    user_id: str | None = None
    host_id: str | None = None
    process_guid: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    domain: str | None = None
    summary: str = ""
    raw_payload: dict[str, Any] = Field(default_factory=dict)
    scenario_id: str = "default"
    environment_id: str = "default"

    @field_validator("timestamp_utc")
    @classmethod
    def must_be_timezone_aware_utc(cls, v: datetime) -> datetime:
        return _ensure_utc(v)


class ExpectedEdge(BaseModel):
    """A documented ground-truth relationship in an incident chain."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    src: str = Field(min_length=1)
    relation: str = Field(min_length=1)
    dst: str = Field(min_length=1)
    supporting_event_ids: list[str] = Field(default_factory=list)


class GroundTruthScenario(BaseModel):
    """Scenario ground truth and provenance metadata."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    scenario_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    split: Literal["dev", "test", "curated"] = "dev"
    task_type: Literal["seeded", "open_ended", "benign"]
    campaign_id: str | None = None
    # Where the data came from: synthetic | public | lab | pilot | unknown
    provenance: str = "unknown"
    # How labels were produced, e.g. "hand-authored", "emulation-run-log", "sigma-derived"
    label_source: str = "unknown"
    source: str = Field(min_length=1)
    license: str = Field(min_length=1)
    seed_alert: str = Field(min_length=1)
    time_window_utc: tuple[str, str]
    malicious_event_ids: list[str] = Field(default_factory=list)
    key_entities: list[str] = Field(default_factory=list)
    expected_edges: list[ExpectedEdge] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    unscored_notes: list[str] = Field(default_factory=list)
