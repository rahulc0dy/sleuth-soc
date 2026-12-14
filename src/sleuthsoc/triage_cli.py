"""``sleuthsoc-triage`` and ``sleuthsoc-poll``: investigate alerts from a file or a SIEM.

Examples::

    # every alert in data/alerts.jsonl after a time, against data/telemetry.db
    sleuthsoc-triage --alerts data/alerts.jsonl --since 2027-01-10T00:00:00Z --limit 5

    # one poll of the Wazuh alert index configured under "siem" in config.json
    sleuthsoc-triage --siem --since 2027-01-10T00:00:00Z --limit 5

    # keep polling every 60 seconds (shadow mode); state in cases/.poller_state.json
    sleuthsoc-poll --siem --interval 60
"""
from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from sleuthsoc.cases.sinks import CaseSink, FileCaseSink, TheHiveCaseSink, WebhookCaseSink
from sleuthsoc.config import Config, load_config, validate_live_config
from sleuthsoc.context.store import ContextStore
from sleuthsoc.siem.client import SearchClient
from sleuthsoc.siem.poller import AlertPoller
from sleuthsoc.siem.profiles import PROFILES
from sleuthsoc.siem.snapshot import SiemEventFetcher
from sleuthsoc.siem.sources import AlertSource, JsonlAlertSource, SiemAlertSource
from sleuthsoc.triage import AGENT_NAMES, TriageEngine, verdict_summary_line


def _parser(prog: str) -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=prog, description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--config", default="config.json")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--alerts", help="Alerts JSONL file (from make alerts / make lab-data).")
    src.add_argument("--siem", action="store_true", help="Read alerts and telemetry from the configured SIEM.")
    p.add_argument("--db", default=None, help="Telemetry DB when reading alerts from a file.")
    p.add_argument("--agent", choices=AGENT_NAMES, default="evidence_grounded")
    p.add_argument("--context-dir", default=None)
    p.add_argument("--no-context", action="store_true")
    p.add_argument("--cases-dir", default=None)
    p.add_argument("--webhook", default=None, help="Also POST each case to this https URL.")
    p.add_argument("--thehive", default=None, help="Also create a TheHive alert at this base URL.")
    p.add_argument("--min-level", type=int, default=None, help="Wazuh rule.level floor (default: config).")
    p.add_argument("--max-per-poll", type=int, default=10)
    p.add_argument("--verbose", action="store_true")
    return p


def _source(args: argparse.Namespace, cfg: Config) -> tuple[AlertSource, SiemEventFetcher | None]:
    if not args.siem:
        return JsonlAlertSource(args.alerts), None
    if cfg.siem is None:
        raise SystemExit('Add a "siem" section to config.json (see docs/siem.md).')
    profile = PROFILES[cfg.siem.kind]
    client = SearchClient.from_config(cfg.siem)
    source = SiemAlertSource(
        client,
        profile,
        index=cfg.siem.alert_index,
        min_level=args.min_level if args.min_level is not None else cfg.siem.min_rule_level,
    )
    fetcher = SiemEventFetcher(
        client,
        profile,
        index=cfg.siem.event_index,
        max_events=cfg.siem.max_events_per_case,
        second_hop_entities=cfg.siem.second_hop_entities,
        second_hop_max_events=cfg.siem.second_hop_max_events,
    )
    return source, fetcher


def _engine(args: argparse.Namespace, cfg: Config, fetcher: SiemEventFetcher | None) -> TriageEngine:
    context = None
    context_dir = args.context_dir or cfg.context_dir
    if not args.no_context and context_dir and Path(context_dir).is_dir():
        context = ContextStore.from_dir(context_dir)
    cases_dir = args.cases_dir or cfg.cases_dir
    sinks: list[CaseSink] = [FileCaseSink(cases_dir)]
    if args.webhook:
        sinks.append(WebhookCaseSink(args.webhook))
    if args.thehive:
        sinks.append(TheHiveCaseSink(args.thehive))
    return TriageEngine(
        cfg,
        context=context,
        sinks=sinks,
        fetcher=fetcher,
        db_path=args.db,
        agent=args.agent,
        use_context=not args.no_context and cfg.prefetch_context,
        cases_dir=cases_dir,
    )


def triage_main(argv: list[str] | None = None) -> None:
    p = _parser("sleuthsoc-triage")
    p.add_argument("--since", required=True, help="Only alerts after this UTC time.")
    p.add_argument("--until", default=None)
    p.add_argument("--limit", type=int, default=5, help="At most this many alerts (cost control).")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    cfg = load_config(args.config)
    validate_live_config(cfg)
    source, fetcher = _source(args, cfg)
    engine = _engine(args, cfg, fetcher)
    alerts = source.fetch(args.since, args.until, limit=args.limit)
    if not alerts:
        print("No alerts in that range.")
        return
    failures = 0
    for alert in alerts:
        result = engine.triage(alert)
        failures += result.verdict.status == "not_investigated"
        print(verdict_summary_line(result))
        for ref in result.case_refs:
            print(f"    -> {ref}")
    if failures:
        print(f"{failures} alert(s) not investigated; triage them manually.", file=sys.stderr)


def poll_main(argv: list[str] | None = None) -> None:
    p = _parser("sleuthsoc-poll")
    p.add_argument("--interval", type=float, default=60.0, help="Seconds between polls.")
    p.add_argument("--start", default=None, help="First run only: poll alerts after this UTC time (default: now).")
    p.add_argument("--state", default=None, help="Poller state file (default: <cases_dir>/.poller_state.json).")
    p.add_argument("--once", action="store_true", help="Poll once and exit.")
    args = p.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = load_config(args.config)
    validate_live_config(cfg)
    source, fetcher = _source(args, cfg)
    engine = _engine(args, cfg, fetcher)

    def handle(alert):
        result = engine.triage(alert)
        print(verdict_summary_line(result), flush=True)
        if result.verdict.status == "not_investigated":
            raise RuntimeError(result.verdict.error or "not investigated")
        return result

    poller = AlertPoller(
        source,
        handle,
        state_path=args.state or Path(engine.cases_dir) / ".poller_state.json",
        start_utc=args.start,
        max_per_poll=args.max_per_poll,
    )
    if args.once:
        poller.poll_once()
        return
    try:
        poller.run_forever(args.interval)
    except KeyboardInterrupt:
        print("Stopped.")


if __name__ == "__main__":
    triage_main()
