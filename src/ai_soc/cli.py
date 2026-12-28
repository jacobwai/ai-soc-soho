# SPDX-License-Identifier: AGPL-3.0-only
"""Python front end: `python3 -m ai_soc <command>`.

Commands: run, status, incidents, events, watch, rules, config,
doctor, verify, digest, replay.  Stdlib only, no network listener,
monitor-only (enforce NO-GO).  Every command supports --json where a
machine-readable form makes sense.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from ai_soc import config as config_mod
from ai_soc.detect.ruleset import RulesetError, load_ruleset
from ai_soc.ingest.file_tail import replay_file
from ai_soc.incidents import set_incident_status
from ai_soc.query import digest as digest_query
from ai_soc.query import list_events, list_incidents, status_summary
from ai_soc.service import MonitorService, Settings, doctor, utcnow
from ai_soc.soho.alerts import clean_text
from ai_soc.storage import Store


def _settings(args) -> Settings:
    settings = Settings.from_config(
        getattr(args, "config", None),
        db_path=getattr(args, "db", None),
        rules_path=getattr(args, "rules", None))
    if getattr(args, "alert_file", None):
        settings.alert_file = Path(args.alert_file)
    if getattr(args, "no_console_alerts", False):
        settings.console_alerts = False
    if getattr(args, "no_journal", False):
        settings.journal = False
    files = getattr(args, "file", None) or []
    if files:
        settings.files = tuple(Path(f) for f in files)
    if getattr(args, "poll_seconds", None):
        settings.poll_seconds = args.poll_seconds
    return settings


def _store(settings: Settings) -> Store:
    settings.db_path.parent.mkdir(parents=True, exist_ok=True)
    return Store(settings.db_path)


def _emit(args, data, human: str) -> int:
    if getattr(args, "json", False):
        print(json.dumps(data, indent=2, sort_keys=True, default=str))
    else:
        print(human)
    return 0


def _table(rows: list[dict], cols: list[str]) -> str:
    if not rows:
        return "(none)"
    widths = {c: max(len(c), *(len(clean_text(str(r.get(c, "")))) for r in rows))
              for c in cols}
    head = "  ".join(c.ljust(widths[c]) for c in cols)
    body = ["  ".join(clean_text(str(r.get(c, ""))).ljust(widths[c])
                      for c in cols) for r in rows]
    return "\n".join([head, "-" * len(head), *body])


# -- commands -----------------------------------------------------------
def cmd_run(args) -> int:
    settings = _settings(args)
    service = MonitorService(settings, console_stream=sys.stderr)
    if args.once:
        result = service.run_once()
    else:
        result = service.run_forever(iterations=args.iterations)
    return _emit(args, result, json.dumps(result, indent=2, default=str))


def cmd_status(args) -> int:
    settings = _settings(args)
    data = status_summary(_store(settings))
    human = "\n".join([
        "ai-soc Linux monitor (monitor-only, enforce NO-GO)",
        f"events={data['events']} incidents_open={data['incidents_open']} "
        f"incidents_total={data['incidents_total']} "
        f"deliveries={data['deliveries']} quarantined={data['quarantined']}",
        f"audit_entries={data['audit_entries']} "
        f"audit_chain_valid={data['audit_chain_valid']} "
        f"schema=v{data['schema_version']}",
        "sources:",
        _table(data["sources"],
               ["source_id", "state", "loss_code", "last_probe_utc"]),
    ])
    return _emit(args, data, human)


def cmd_incidents(args) -> int:
    settings = _settings(args)
    store = _store(settings)
    if args.ack or args.close:
        target = args.ack or args.close
        status = "acknowledged" if args.ack else "closed"
        ok = set_incident_status(store, target, status, now_utc=utcnow())
        return _emit(args, {"incident_id": target, "status": status,
                            "updated": ok},
                     f"{target}: {status} updated={ok}")
    rows = list_incidents(store, status=args.status, limit=args.limit)
    human = _table(rows, ["incident_id", "severity", "lane", "status",
                          "rule_id", "event_count", "last_seen_utc"])
    return _emit(args, rows, human)


def cmd_events(args) -> int:
    settings = _settings(args)
    rows = list_events(_store(settings), event_type=args.type,
                       since_utc=args.since, limit=args.limit)
    human = _table(rows, ["observed_at_utc", "event_type", "outcome",
                          "peer_ip", "target_user", "peer_trust_class"])
    return _emit(args, rows, human)


def cmd_watch(args) -> int:
    """Text dashboard front end; refreshes without opening a listener."""
    settings = _settings(args)
    service = MonitorService(settings, console_stream=sys.stderr) \
        if args.ingest else None
    store = service.store if service else _store(settings)
    for tick in range(args.iterations):
        if service is not None:
            service.run_once()
        data = status_summary(store)
        rows = list_incidents(store, status="open", limit=10)
        print("\033[2J\033[H" if args.clear else "", end="")
        print("=== ai-soc watch (monitor-only, enforce NO-GO) ===")
        print(f"events={data['events']} open_incidents="
              f"{data['incidents_open']} quarantined={data['quarantined']} "
              f"audit_valid={data['audit_chain_valid']}")
        print(_table(rows, ["incident_id", "severity", "lane", "rule_id",
                            "event_count", "last_seen_utc"]))
        if tick + 1 < args.iterations:
            time.sleep(max(0.1, args.interval))
    return 0


def cmd_rules(args) -> int:
    settings = _settings(args)
    try:
        ruleset = load_ruleset(settings.rules_path)
    except RulesetError as exc:
        print(f"ruleset invalid: {exc}", file=sys.stderr)
        return 2
    rows = [{"id": r.rule_id, "enabled": r.enabled, "lane": r.lane,
             "severity": r.severity, "threshold": r.threshold,
             "window_seconds": r.window_seconds,
             "event_types": ",".join(r.event_types)}
            for r in ruleset.rules]
    human = (f"ruleset OK: {len(ruleset.enabled_rules)}/{len(rows)} enabled "
             f"from {settings.rules_path}\n" +
             _table(rows, ["id", "enabled", "lane", "severity", "threshold",
                           "window_seconds", "event_types"]))
    return _emit(args, {"source": str(settings.rules_path), "rules": rows},
                 human)


def cmd_config(args) -> int:
    settings = _settings(args)
    data = {"db_path": str(settings.db_path),
            "rules_path": str(settings.rules_path),
            "config_path": str(settings.config_path) if settings.config_path else None,
            "host_id": settings.host_id, "journal": settings.journal,
            "files": [str(f) for f in settings.files],
            "alert_file": str(settings.alert_file) if settings.alert_file else None,
            "mode": "monitor_only", "enforce": "NO-GO"}
    if settings.config_path:
        cfg = config_mod.parse(
            Path(settings.config_path).read_text(encoding="utf-8"))
        data["config_mode"] = cfg.mode
        data["auto_block_enabled"] = cfg.auto_block_enabled
        data["ai_enabled"] = cfg.ai_enabled
    return _emit(args, data, json.dumps(data, indent=2, sort_keys=True))


def cmd_doctor(args) -> int:
    data = doctor(_settings(args))
    human = "\n".join(
        f"{'OK ' if c['ok'] else 'FAIL'} {c['check']}: {c['detail']}"
        for c in data["checks"])
    code = _emit(args, data, human)
    return code if data["ok"] else 1


def cmd_verify(args) -> int:
    settings = _settings(args)
    store = _store(settings)
    integrity = store.conn.execute("PRAGMA integrity_check").fetchone()[0]
    data = {"database": str(settings.db_path), "integrity": integrity,
            "audit_chain_valid": store.verify_audit(),
            "schema_version": store.schema_version(),
            "enforce": "NO-GO"}
    try:
        ruleset = load_ruleset(settings.rules_path)
        data["ruleset"] = f"ok:{len(ruleset.enabled_rules)} enabled"
    except RulesetError as exc:
        data["ruleset"] = f"invalid:{exc}"
    ok = integrity == "ok" and data["audit_chain_valid"] \
        and data["ruleset"].startswith("ok:")
    data["ok"] = ok
    _emit(args, data, json.dumps(data, indent=2, sort_keys=True))
    return 0 if ok else 1


def cmd_digest(args) -> int:
    data = digest_query(_store(_settings(args)), hours=args.hours)
    human = "\n".join([
        f"digest since {data['since_utc']} ({data['hours']}h)",
        f"events={data['event_count']} incidents={data['incident_count']}",
        f"types={data['event_type_counts']}",
        f"outcomes={data['outcome_counts']}",
    ])
    return _emit(args, data, human)


def cmd_replay(args) -> int:
    settings = _settings(args)
    service = MonitorService(settings, console_stream=sys.stderr)
    envelopes, quarantined = replay_file(service.context(), args.path)
    result = service.pipeline.process(
        envelopes, quarantined_lines=["<replay-unparseable>"] * quarantined,
        source_id=f"replay:{args.path}")
    data = {"file": str(args.path), "parsed": len(envelopes),
            **result.summary()}
    return _emit(args, data, json.dumps(data, indent=2, default=str))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai_soc",
        description="AI-powered SOC Linux monitor MVP "
                    "(monitor-only, enforce NO-GO, no listener)")
    parser.add_argument("--config", help="soc JSON config path")
    parser.add_argument("--db", help="SQLite database path")
    parser.add_argument("--rules", help="detection ruleset JSON path")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable output")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p):
        p.add_argument("--config", default=argparse.SUPPRESS)
        p.add_argument("--db", default=argparse.SUPPRESS)
        p.add_argument("--rules", default=argparse.SUPPRESS)
        p.add_argument("--json", action="store_true",
                       default=argparse.SUPPRESS)
        return p

    p = common(sub.add_parser("run", help="ingest + detect + notify"))
    p.add_argument("--once", action="store_true", help="single pass")
    p.add_argument("--iterations", type=int, default=None)
    p.add_argument("--file", action="append", default=[],
                   help="plain log file to tail (repeatable)")
    p.add_argument("--no-journal", action="store_true")
    p.add_argument("--alert-file")
    p.add_argument("--no-console-alerts", action="store_true")
    p.add_argument("--poll-seconds", type=float)
    p.set_defaults(func=cmd_run)

    p = common(sub.add_parser("status", help="counts, sources, audit"))
    p.set_defaults(func=cmd_status)

    p = common(sub.add_parser("incidents", help="list/ack/close incidents"))
    p.add_argument("--status", choices=["open", "acknowledged", "closed"])
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--ack", metavar="INCIDENT_ID")
    p.add_argument("--close", metavar="INCIDENT_ID")
    p.set_defaults(func=cmd_incidents)

    p = common(sub.add_parser("events", help="list stored events"))
    p.add_argument("--type", dest="type")
    p.add_argument("--since")
    p.add_argument("--limit", type=int, default=50)
    p.set_defaults(func=cmd_events)

    p = common(sub.add_parser("watch", help="refreshing text dashboard"))
    p.add_argument("--interval", type=float, default=5.0)
    p.add_argument("--iterations", type=int, default=1)
    p.add_argument("--ingest", action="store_true",
                   help="run an ingest pass before each refresh")
    p.add_argument("--file", action="append", default=[])
    p.add_argument("--no-journal", action="store_true")
    p.add_argument("--alert-file")
    p.add_argument("--no-console-alerts", action="store_true")
    p.add_argument("--clear", action="store_true")
    p.set_defaults(func=cmd_watch)

    p = common(sub.add_parser("rules", help="validate/list ruleset"))
    p.set_defaults(func=cmd_rules)

    p = common(sub.add_parser("config", help="show effective settings"))
    p.set_defaults(func=cmd_config)

    p = common(sub.add_parser("doctor", help="environment checks"))
    p.add_argument("--file", action="append", default=[])
    p.set_defaults(func=cmd_doctor)

    p = common(sub.add_parser("verify", help="DB/audit/ruleset verification"))
    p.set_defaults(func=cmd_verify)

    p = common(sub.add_parser("digest", help="recent activity summary"))
    p.add_argument("--hours", type=int, default=24)
    p.set_defaults(func=cmd_digest)

    p = common(sub.add_parser("replay", help="replay a log file"))
    p.add_argument("path")
    p.add_argument("--alert-file")
    p.add_argument("--no-console-alerts", action="store_true")
    p.set_defaults(func=cmd_replay)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # Subparser --json/--config etc. override globals when present.
    try:
        return int(args.func(args))
    except (RulesetError, config_mod.ConfigError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
