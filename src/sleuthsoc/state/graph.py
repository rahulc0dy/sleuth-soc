"""Entity-relationship investigation graph with edge-level provenance."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel

from sleuthsoc.state.models import EntityRef


class GraphEdge(BaseModel):
    """Directed relationship between two entities backed by a specific log row."""

    src: str
    relation: str
    dst: str
    source_record_id: str
    source_table: str
    timestamp_utc: str
    query_id: str


class InvestigationGraph:
    """In-memory directed entity graph maintaining full telemetry provenance."""

    def __init__(self) -> None:
        self.nodes: dict[str, EntityRef] = {}
        self.edges: list[GraphEdge] = []
        self._edge_keys: set[tuple[str, str, str, str]] = set()

    def _add_node(self, entity_type: str, entity_id: str, label: str | None = None) -> str:
        key = f"{entity_type}:{entity_id}"
        if key not in self.nodes:
            self.nodes[key] = EntityRef(
                entity_type=entity_type,  # type: ignore[arg-type]
                entity_id=entity_id,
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
            )
        )

    def ingest_rows(self, rows: list[dict[str, Any]], *, query_id: str) -> int:
        """Add nodes and provenance-tagged edges from returned telemetry rows."""
        before = len(self.edges)
        for row in rows:
            src_id = str(row.get("source_record_id") or row.get("event_id") or "")
            table = str(row.get("source_table") or "")
            ts = str(row.get("timestamp_utc") or "")
            if not src_id or src_id.startswith("schema:") or not ts:
                continue

            if table == "auth_events":
                self._ingest_auth(row, src_id, table, ts, query_id)
            elif table == "process_events":
                self._ingest_process(row, src_id, table, ts, query_id)
            elif table == "dns_events":
                self._ingest_dns(row, src_id, table, ts, query_id)
            elif table == "network_events":
                self._ingest_network(row, src_id, table, ts, query_id)
        return len(self.edges) - before

    def _ingest_auth(
        self, row: dict[str, Any], src_id: str, table: str, ts: str, query_id: str
    ) -> None:
        u = self._add_node("user", str(row["user_id"]))
        h = self._add_node("host", str(row["host_id"]))
        rel = str(row.get("event_type") or "auth_event")
        self._add_edge(u, rel, h, source_record_id=src_id, source_table=table, timestamp_utc=ts, query_id=query_id)
        if row.get("src_ip"):
            ip = self._add_node("ip", str(row["src_ip"]))
            self._add_edge(ip, "auth_source_for", h, source_record_id=src_id, source_table=table, timestamp_utc=ts, query_id=query_id)

    def _ingest_process(
        self, row: dict[str, Any], src_id: str, table: str, ts: str, query_id: str
    ) -> None:
        p = self._add_node("process", str(row["process_guid"]), label=row.get("process_name"))
        h = self._add_node("host", str(row["host_id"]))
        u = self._add_node("user", str(row["user_id"]))
        self._add_edge(u, "executed", p, source_record_id=src_id, source_table=table, timestamp_utc=ts, query_id=query_id)
        self._add_edge(p, "ran_on", h, source_record_id=src_id, source_table=table, timestamp_utc=ts, query_id=query_id)
        if row.get("parent_process_guid"):
            parent = self._add_node("process", str(row["parent_process_guid"]))
            self._add_edge(parent, "spawned", p, source_record_id=src_id, source_table=table, timestamp_utc=ts, query_id=query_id)

    def _ingest_dns(
        self, row: dict[str, Any], src_id: str, table: str, ts: str, query_id: str
    ) -> None:
        h = self._add_node("host", str(row["host_id"]))
        d = self._add_node("domain", str(row["domain"]))
        if row.get("process_guid"):
            p = self._add_node("process", str(row["process_guid"]))
            self._add_edge(p, "queried_dns", d, source_record_id=src_id, source_table=table, timestamp_utc=ts, query_id=query_id)
        else:
            self._add_edge(h, "queried_dns", d, source_record_id=src_id, source_table=table, timestamp_utc=ts, query_id=query_id)
        if row.get("resolved_ip"):
            ip = self._add_node("ip", str(row["resolved_ip"]))
            self._add_edge(d, "resolved_to", ip, source_record_id=src_id, source_table=table, timestamp_utc=ts, query_id=query_id)

    def _ingest_network(
        self, row: dict[str, Any], src_id: str, table: str, ts: str, query_id: str
    ) -> None:
        src_ip = self._add_node("ip", str(row["src_ip"]))
        dst_ip = self._add_node("ip", str(row["dst_ip"]))
        if row.get("process_guid"):
            p = self._add_node("process", str(row["process_guid"]))
            self._add_edge(p, "connected_to", dst_ip, source_record_id=src_id, source_table=table, timestamp_utc=ts, query_id=query_id)
        self._add_edge(src_ip, "network_flow", dst_ip, source_record_id=src_id, source_table=table, timestamp_utc=ts, query_id=query_id)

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
            label = f"{key} ({ref.label})" if ref.label else key
            safe_label = label.replace('"', "'")
            lines.append(f'    {nid}["{safe_label}"]')
        for edge in self.edges:
            if edge.src in id_map and edge.dst in id_map:
                lines.append(
                    f"    {id_map[edge.src]} -->|{edge.relation} [{edge.source_record_id}]| {id_map[edge.dst]}"
                )
        return "\n".join(lines)
