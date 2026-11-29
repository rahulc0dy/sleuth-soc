"""Real-world telemetry adapters for Sysmon, Windows Security, and OTRF datasets."""
from sleuthsoc.ingest.adapters.otrf import OtrfAdapter
from sleuthsoc.ingest.adapters.sysmon import SysmonAdapter

__all__ = ["OtrfAdapter", "SysmonAdapter"]
