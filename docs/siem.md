# Connecting a SIEM

SleuthSOC reads alerts and raw events from a SIEM's search API. It never
writes to the SIEM: the client (`src/sleuthsoc/siem/client.py`) can only send
`POST /<index>/_search`, and index names are checked against a strict
pattern.

**Wazuh is the default and the platform the lab is standardised on.** It is
fully open source, its indexer is OpenSearch (so the same client works), and
it suits small teams that keep their data in-house. Elastic Security is
supported as a second profile through the same code path.

## How triage uses the SIEM

For each alert:

1. **Poll.** `SiemAlertSource` queries the alert index for alerts after the
   last one it saw, at or above `min_rule_level`, oldest first.
2. **Snapshot.** `SiemEventFetcher` fetches the raw events for the alert's
   hosts, users and IPs in its investigation window (30 minutes before to 60
   minutes after), paging with `search_after`, up to `max_events_per_case`.
   A second, smaller round then fetches events for the new hosts, users and
   IPs the first round revealed (the `second_hop_entities` most frequent ones,
   skipping SYSTEM, service and machine accounts and loopback addresses), up
   to `second_hop_max_events`. This makes one hop of lateral movement
   visible; set `second_hop_entities` to 0 to turn it off. Both rounds are
   stored unchanged in `cases/<alert_id>/raw/` and loaded into
   `cases/<alert_id>/telemetry.db`; `manifest.json` records both queries.
3. **Investigate.** The agent queries only that snapshot.
4. **Record.** The verdict, report and snapshot manifest go to
   `cases/<alert_id>/`. If the snapshot hit the cap, the verdict records a gap
   and escalates.

Snapshotting instead of querying the SIEM on every tool call keeps each case
reproducible (re-run the agent on the same rows), keeps every citation
pointing at a stored row, and bounds the load on the SIEM.

## Wazuh

Tested against the Wazuh 4.x document layout. The live connection has been
exercised only against the Docker demo, an OpenSearch node seeded with
Wazuh-shaped documents (see [deploy.md](deploy.md)).

### 1. Collect the right Windows events

On each Windows agent, collect Sysmon as well as the default Security channel
(`ossec.conf` on the agent, or a centralised `agent.conf`):

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

SleuthSOC uses Sysmon events 1, 3 and 22 and Security events 4624, 4625 and
4688. See [`lab/README.md`](../lab/README.md) for the audit policy.

### 2. Index every event, not only alerts

Alerts alone are not enough to investigate. The agent needs the surrounding
events. Wazuh only indexes them when archiving is on:

1. On the manager, set `<logall_json>yes</logall_json>` in the `<global>`
   section of `/var/ossec/etc/ossec.conf`, then restart `wazuh-manager`.
2. In `/etc/filebeat/filebeat.yml`, set `archives: enabled: true` under the
   Wazuh module, then restart `filebeat`.
3. Check that `wazuh-archives-4.x-*` indices appear.

Archives index everything, so storage grows quickly. Set an index lifecycle
policy (for example 14-30 days) before you turn this on.

### 3. Create a read-only user

In the Wazuh indexer security plugin, create a role, for example
`sleuthsoc_read`, with:

- cluster permissions: `cluster_composite_ops_ro`
- index permissions: `read` on `wazuh-alerts-4.x-*` and `wazuh-archives-4.x-*`

Map a dedicated internal user to that role. Do not reuse `admin`.

### 4. Configure SleuthSOC

In `config.json`:

```json
"siem": {
  "kind": "wazuh",
  "url": "https://wazuh-indexer.example.internal:9200",
  "username_env": "SIEM_USERNAME",
  "password_env": "SIEM_PASSWORD",
  "ca_cert": "/etc/sleuthsoc/wazuh-root-ca.pem",
  "min_rule_level": 7,
  "max_events_per_case": 20000,
  "second_hop_entities": 10,
  "second_hop_max_events": 5000
}
```

```bash
export SIEM_USERNAME=sleuthsoc SIEM_PASSWORD='...'
uv run sleuthsoc-triage --siem --since 2027-01-10T00:00:00Z --limit 3   # one batch
uv run sleuthsoc-poll --siem --interval 60                              # keep polling
```

- TLS certificates are always verified. For the indexer's self-signed
  certificate, point `ca_cert` at its root CA (`root-ca.pem` from the Wazuh
  install). There is no option to turn verification off.
- `http://` URLs are accepted for the local demo only. Use `https://` for a
  real indexer.
- Credentials come from environment variables, never from the config file.
- `alert_index` and `event_index` default to the Wazuh patterns. Override
  them if your indices are named differently.

Wazuh documents are flattened into the same Sysmon/Security shape as the
other loaders (`src/sleuthsoc/ingest/adapters/wazuh.py`), so the rest of the
pipeline does not change.

## Elastic Security

Set `"kind": "elastic"`. Defaults:

| Setting | Default |
| --- | --- |
| Alert index | `.alerts-security.alerts-default` (only alerts whose workflow status is `open`) |
| Event index | `logs-windows.sysmon_operational-*,logs-system.security-*,winlogbeat-*` |
| Auth | `api_key_env` (recommended) or username and password |

Create an API key whose role has only `read` on those index patterns.

## Poller behaviour

`sleuthsoc-poll` keeps its state in `cases/.poller_state.json`:

- **Overlap.** Each poll re-reads the last 120 seconds, to catch alerts
  indexed late, and skips IDs it has already handled.
- **Batch cap.** At most `--max-per-poll` alerts per poll (default 10), which
  bounds model cost when an alert storm starts.
- **Circuit breaker.** After 3 failed polls in a row (SIEM unreachable, auth
  error), it pauses for 10 minutes instead of hammering the SIEM.
- **Fail closed.** If an investigation fails, the case is still written with
  status `not_investigated` and `escalate: true`, so the alert is not silently
  dropped.

The first time it runs, it starts from `--start`, or from now if that is not
given. It does not backfill history unless asked to.

## Sending cases on

Cases are always written to `cases/<alert_id>/`. Optionally also:

- `--webhook https://...`: POSTs the verdict as JSON. If
  `SLEUTHSOC_WEBHOOK_SECRET` is set, the body is signed with
  `X-SleuthSOC-Signature: sha256=<HMAC>`.
- `--thehive https://...`: creates a TheHive 5 alert (`/api/v1/alert`) with
  the report as its description and the scope as observables. The key comes
  from `THEHIVE_API_KEY`.

Both refuse plain `http://` except to `localhost`.
