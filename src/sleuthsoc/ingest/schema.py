"""Canonical SQLite telemetry schema for offline defensive investigations."""

SCHEMA = """
CREATE TABLE users (
    user_id         TEXT PRIMARY KEY,
    full_name       TEXT NOT NULL,
    department      TEXT NOT NULL,
    environment_id  TEXT NOT NULL DEFAULT 'default'
);
CREATE TABLE auth_events (
    event_id        TEXT PRIMARY KEY,
    timestamp_utc   TEXT NOT NULL,      -- ISO-8601 UTC, e.g. 2026-11-21T03:00:05Z
    user_id         TEXT,               -- nullable for unattributed/system logons
    host_id         TEXT NOT NULL,
    event_type      TEXT NOT NULL,      -- logon_success | logon_failure
    logon_type      INTEGER NOT NULL,   -- Windows logon type: 2 interactive, 3 network, 10 remote
    src_ip          TEXT,
    scenario_id     TEXT NOT NULL DEFAULT 'default',
    environment_id  TEXT NOT NULL DEFAULT 'default',
    raw_payload     TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE process_events (
    event_id             TEXT PRIMARY KEY,
    timestamp_utc        TEXT NOT NULL,
    host_id              TEXT NOT NULL,
    user_id              TEXT,          -- nullable for service/unknown accounts
    process_guid         TEXT NOT NULL,
    parent_process_guid  TEXT,
    process_name         TEXT NOT NULL,
    command_line         TEXT NOT NULL DEFAULT '',
    scenario_id          TEXT NOT NULL DEFAULT 'default',
    environment_id       TEXT NOT NULL DEFAULT 'default',
    raw_payload          TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE network_events (
    event_id        TEXT PRIMARY KEY,
    timestamp_utc   TEXT NOT NULL,
    host_id         TEXT NOT NULL,
    process_guid    TEXT,
    src_ip          TEXT NOT NULL,
    dst_ip          TEXT NOT NULL,
    dst_port        INTEGER NOT NULL,
    protocol        TEXT NOT NULL,
    direction       TEXT NOT NULL,
    scenario_id     TEXT NOT NULL DEFAULT 'default',
    environment_id  TEXT NOT NULL DEFAULT 'default',
    raw_payload     TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE dns_events (
    event_id        TEXT PRIMARY KEY,
    timestamp_utc   TEXT NOT NULL,
    host_id         TEXT NOT NULL,
    process_guid    TEXT,
    domain          TEXT NOT NULL,
    record_type     TEXT NOT NULL,
    resolved_ip     TEXT,
    scenario_id     TEXT NOT NULL DEFAULT 'default',
    environment_id  TEXT NOT NULL DEFAULT 'default',
    raw_payload     TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX idx_auth_user_time ON auth_events(user_id, timestamp_utc);
CREATE INDEX idx_auth_host_time ON auth_events(host_id, timestamp_utc);
CREATE INDEX idx_proc_host_time ON process_events(host_id, timestamp_utc);
CREATE INDEX idx_proc_user_time ON process_events(user_id, timestamp_utc);
CREATE INDEX idx_proc_guid ON process_events(process_guid);
CREATE INDEX idx_proc_parent_guid ON process_events(parent_process_guid);
CREATE INDEX idx_net_host_time ON network_events(host_id, timestamp_utc);
CREATE INDEX idx_net_dst_ip ON network_events(dst_ip, timestamp_utc);
CREATE INDEX idx_net_proc_guid ON network_events(process_guid);
CREATE INDEX idx_dns_host_time ON dns_events(host_id, timestamp_utc);
CREATE INDEX idx_dns_domain ON dns_events(domain, timestamp_utc);
CREATE INDEX idx_dns_proc_guid ON dns_events(process_guid);
"""
