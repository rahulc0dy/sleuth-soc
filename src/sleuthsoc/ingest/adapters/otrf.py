"""OTRF Security-Datasets / Mordor JSONL ingestion adapter."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from sleuthsoc.ingest.adapters.sysmon import SysmonAdapter


class OtrfAdapter:
    """Loads OTRF Security-Datasets JSON/JSONL files into canonical telemetry buckets."""

    def __init__(
        self,
        *,
        scenario_id: str,
        environment_id: str | None = None,
    ) -> None:
        self.scenario_id = scenario_id
        self.environment_id = environment_id or scenario_id
        self._sysmon = SysmonAdapter(
            scenario_id=self.scenario_id,
            environment_id=self.environment_id,
        )

    def load_file(self, path: str | Path) -> dict[str, list[dict[str, Any]]]:
        """Parse an OTRF Security-Datasets JSON or JSONL export file."""
        return self._sysmon.parse_jsonl(path)
