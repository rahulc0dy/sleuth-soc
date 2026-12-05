"""Detection layer: a Sigma rule subset and alert generation over canonical telemetry."""
from sleuthsoc.detection.alerts import (
    Alert,
    EventViewBuilder,
    generate_alerts,
    read_alerts_jsonl,
    write_alerts_jsonl,
)
from sleuthsoc.detection.sigma import (
    SigmaRule,
    UnsupportedSigmaRule,
    compile_rule,
    load_rule,
    load_rules,
)

__all__ = [
    "Alert",
    "EventViewBuilder",
    "SigmaRule",
    "UnsupportedSigmaRule",
    "compile_rule",
    "generate_alerts",
    "load_rule",
    "load_rules",
    "read_alerts_jsonl",
    "write_alerts_jsonl",
]
