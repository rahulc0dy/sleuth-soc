"""Environment-scoped entity graph distinguishing direct observations from correlations."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel

from sleuthsoc.state.models import EntityRef

EvidenceStrength = Literal["observed_direct", "inferred_correlation"]


class GraphEdge(BaseModel):
    """Directed relationship between two environment-scoped entities with provenance."""

    src: str
    relation: str
    dst: str
    source_record_id: str
    source_table: str
    timestamp_utc: str
    query_id: str
    environment_id: str = "default"
    evidence_strength: EvidenceStrength = "observed_direct"


class InvestigationGraph:
    """In-memory directed entity graph handling nullable fields and environment isolation."""

    def __init__(self, *, default_environment_id: str = "default") -> None:
        self.default_environment_id = default_environment_id
        self.nodes: dict[str, EntityRef] = {}
        self.edges: list[GraphEdge] = []
        self._edge_keys: set[tuple[str, str, str, str]] = set()

    def _add_node(
        self,
        entity_type: str,
        entity_id: str,
        *,
        environment_id: str,
        label: str | None = None,
    ) -> str:
        # Scope internal keys by environment_id to prevent cross-environment collisions.
        key = f"{environment_id}:{entity_type}:{entity_id}"
        if key not in self.nodes:
            self.nodes[key] = EntityRef(
                entity_type=entity_type,  # type: ignore[arg-type]
                entity_id=entity_id,
                environment_id=environment_id,
                label=label,
            )
        elif label and not self.nodes[key].label:
            self.nodes[key].label = label
        return key

    def _add_edge(
        self,
        src: str,
        relation: str,
        dst: str,
        *,
        source_record_id: str,
        source_table: str,
        timestamp_utc: str,
        query_id: str,
        environment_id: str,
        evidence_strength: EvidenceStrength = "observed_direct",
    ) -> None:
        dedup_key = (src, relation, dst, source_record_id)
        if dedup_key in self._edge_keys:
            return
        self._edge_keys.add(dedup_key)
        self.edges.append(
            GraphEdge(
                src=src,
                relation=relation,
                dst=dst,
                source_record_id=source_record_id,
                source_table=source_table,
                timestamp_utc=timestamp_utc,
                query_id=query_id,
                environment_id=environment_id,
                evidence_strength=evidence_strength,
            )
        )

    def add_inferred_correlation(
        self,
        *,
        src_key: str,
        relation: str,
        dst_key: str,
        source_record_id: str,
        timestamp_utc: str,
        query_id: str = "correlation",
        environment_id: str = "default",
    ) -> None:
        """Record an inferred cross-event link explicitly marked as non-causal correlation."""
        self._add_edge(
            src_key,
            relation,
            dst_key,
            source_record_id=source_record_id,
            source_table="correlation",
            timestamp_utc=timestamp_utc,
            query_id=query_id,
            environment_id=environment_id,
            evidence_strength="inferred_correlation",
        )

    def ingest_rows(self, rows: list[dict[str, Any]], *, query_id: str) -> int:
        """Add nodes and provenance-tagged direct edges from telemetry rows safely."""
        before = len(self.edges)
        for row in rows:
            src_id = str(row.get("source_record_id") or row.get("event_id") or "")
            table = str(row.get("source_table") or "")
            ts = str(row.get("timestamp_utc") or "")
            if not src_id or src_id.startswith("schema:") or not ts:
                continue

            env = str(row.get("environment_id") or row.get("scenario_id") or self.default_environment_id)
            if table == "auth_events":
                self._ingest_auth(row, src_id, table, ts, query_id, env)
            elif table == "process_events":
                self._ingest_process(row, src_id, table, ts, query_id, env)
            elif table == "dns_events":
                self._ingest_dns(row, src_id, table, ts, query_id, env)
            elif table == "network_events":
                self._ingest_network(row, src_id, table, ts, query_id, env)
        return len(self.edges) - before

    def _ingest_auth(
        self, row: dict[str, Any], src_id: str, table: str, ts: str, query_id: str, env: str
    ) -> None:
        host_val = row.get("host_id")
        if not host_val:
            return
        h = self._add_node("host", str(host_val), environment_id=env)
        rel = str(row.get("event_type") or "auth_event")
        if row.get("user_id"):
            u = self._add_node("user", str(row["user_id"]), environment_id=env)
            self._add_edge(
                u, rel, h, source_record_id=src_id, source_table=table, timestamp_utc=ts,
                query_id=query_id, environment_id=env,
            )
        if row.get("src_ip"):
            ip = self._add_node("ip", str(row["src_ip"]), environment_id=env)
            self._add_edge(
                ip, "auth_source_for", h, source_record_id=src_id, source_table=table, timestamp_utc=ts,
                query_id=query_id, environment_id=env,
            )

    def _ingest_process(
        self, row: dict[str, Any], src_id: str, table: str, ts: str, query_id: str, env: str
    ) -> None:
        proc_guid = row.get("process_guid")
        host_val = row.get("host_id")
        if not proc_guid or not host_val:
            return
        p = self._add_node(
            "process", str(proc_guid), environment_id=env, label=row.get("process_name")
        )
        h = self._add_node("host", str(host_val), environment_id=env)
        self._add_edge(
            p, "ran_on", h, source_record_id=src_id, source_table=table, timestamp_utc=ts,
            query_id=query_id, environment_id=env,
        )
        if row.get("user_id"):
            u = self._add_node("user", str(row["user_id"]), environment_id=env)
            self._add_edge(
                u, "executed", p, source_record_id=src_id, source_table=table, timestamp_utc=ts,
                query_id=query_id, environment_id=env,
            )
        if row.get("parent_process_guid"):
            parent = self._add_node("process", str(row["parent_process_guid"]), environment_id=env)
            self._add_edge(
                parent, "spawned", p, source_record_id=src_id, source_table=table, timestamp_utc=ts,
                query_id=query_id, environment_id=env,
            )

    def _ingest_dns(
        self, row: dict[str, Any], src_id: str, table: str, ts: str, query_id: str, env: str
    ) -> None:
        domain_val = row.get("domain")
        host_val = row.get("host_id")
        if not domain_val or not host_val:
            return
        h = self._add_node("host", str(host_val), environment_id=env)
        d = self._add_node("domain", str(domain_val), environment_id=env)
        if row.get("process_guid"):
            p = self._add_node("process", str(row["process_guid"]), environment_id=env)
            self._add_edge(
                p, "queried_dns", d, source_record_id=src_id, source_table=table, timestamp_utc=ts,
                query_id=query_id, environment_id=env,
            )
        else:
            self._add_edge(
                h, "queried_dns", d, source_record_id=src_id, source_table=table, timestamp_utc=ts,
                query_id=query_id, environment_id=env,
            )
        if row.get("resolved_ip"):
            ip = self._add_node("ip", str(row["resolved_ip"]), environment_id=env)
            self._add_edge(
                d, "resolved_to", ip, source_record_id=src_id, source_table=table, timestamp_utc=ts,
                query_id=query_id, environment_id=env,
            )

    def _ingest_network(
        self, row: dict[str, Any], src_id: str, table: str, ts: str, query_id: str, env: str
    ) -> None:
        if not row.get("src_ip") or not row.get("dst_ip"):
            return
        src_ip = self._add_node("ip", str(row["src_ip"]), environment_id=env)
        dst_ip = self._add_node("ip", str(row["dst_ip"]), environment_id=env)
        if row.get("host_id"):
            h = self._add_node("host", str(row["host_id"]), environment_id=env)
            self._add_edge(
                h, "generated_flow", dst_ip, source_record_id=src_id, source_table=table,
                timestamp_utc=ts, query_id=query_id, environment_id=env,
            )
        if row.get("process_guid"):
            p = self._add_node("process", str(row["process_guid"]), environment_id=env)
            self._add_edge(
                p, "connected_to", dst_ip, source_record_id=src_id, source_table=table,
                timestamp_utc=ts, query_id=query_id, environment_id=env,
            )
        self._add_edge(
            src_ip, "network_flow", dst_ip, source_record_id=src_id, source_table=table,
            timestamp_utc=ts, query_id=query_id, environment_id=env,
        )

    def unscoped_edges(self) -> set[tuple[str, str, str]]:
        """Return `(type:id, relation, type:id)` tuples stripping environment prefix."""
        out: set[tuple[str, str, str]] = set()
        for e in self.edges:
            s_ref = self.nodes.get(e.src)
            d_ref = self.nodes.get(e.dst)
            s_str = f"{s_ref.entity_type}:{s_ref.entity_id}" if s_ref else e.src
            d_str = f"{d_ref.entity_type}:{d_ref.entity_id}" if d_ref else e.dst
            out.add((s_str, e.relation, d_str))
        return out

    def neighbors(self, node_key: str) -> list[GraphEdge]:
        """Return all incident edges touching `node_key`."""
        return [e for e in self.edges if e.src == node_key or e.dst == node_key]

    def to_dict(self) -> dict[str, Any]:
        """Serialize nodes and provenance-tagged edges to plain JSON-safe dicts."""
        return {
            "nodes": {k: v.model_dump(mode="json") for k, v in sorted(self.nodes.items())},
            "edges": [e.model_dump(mode="json") for e in self.edges],
        }

    def to_mermaid(self) -> str:
        """Render the investigation graph as a Mermaid flowchart."""
        lines = ["flowchart LR"]
        id_map = {k: f"n{i}" for i, k in enumerate(sorted(self.nodes))}
        for key, nid in id_map.items():
            ref = self.nodes[key]
            base = f"{ref.entity_type}:{ref.entity_id}"
            label = f"{base} ({ref.label})" if ref.label else base
            safe_label = label.replace('"', "'")
            lines.append(f'    {nid}["{safe_label}"]')
        for edge in self.edges:
            if edge.src in id_map and edge.dst in id_map:
                lines.append(
                    f"    {id_map[edge.src]} -->|{edge.relation} [{edge.source_record_id}]| {id_map[edge.dst]}"
                )
        return "\n".join(lines)
