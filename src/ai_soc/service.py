# SPDX-License-Identifier: AGPL-3.0-only
"""Linux monitor service: settings, one-shot/continuous runs, doctor.

Stdlib only.  No network listener is opened anywhere in this module.
Sources are journald (preferred) and/or plain files (auth.log,
audit.log).  Cursors persist in source_state and advance only after a
batch has been processed, so a crash replays rather than skips.
"""
from __future__ import annotations

import os
import platform
import signal
import socket
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from ai_soc import config as config_mod
from ai_soc.collectors.common import CollectorContext
from ai_soc.detect.ruleset import Ruleset, load_ruleset
from ai_soc.ingest.file_tail import FileCursor, FileTailer, parse_lines
from ai_soc.ingest.journal_reader import JournalReader
from ai_soc.notify import ConsoleNotifier, DisabledNotifier, FileNotifier, MultiNotifier
from ai_soc.pipeline import DisabledActuator, Pipeline, PipelineResult
from ai_soc.storage import Store

DEFAULT_RULES = "config/rules.linux-mvp.json"
DEFAULT_DB = "data/soc.db"
DEFAULT_ALERT_FILE = "data/alerts.log"


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def boot_id() -> str:
    try:
        value = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        if value:
            return value
    except OSError:
        pass
    return "unknown-boot"


@dataclass
class Settings:
    db_path: Path = Path(DEFAULT_DB)
    rules_path: Path = Path(DEFAULT_RULES)
    config_path: Path | None = None
    host_id: str = field(default_factory=lambda: socket.gethostname() or "linux-host")
    alert_file: Path | None = Path(DEFAULT_ALERT_FILE)
    console_alerts: bool = True
    journal: bool = True
    files: tuple[Path, ...] = ()
    poll_seconds: float = 5.0

    @classmethod
    def from_config(cls, config_path: str | Path | None, *,
                    db_path: str | None = None,
                    rules_path: str | None = None) -> "Settings":
        settings = cls()
        if config_path:
            settings.config_path = Path(config_path)
            cfg = config_mod.parse(
                Path(config_path).read_text(encoding="utf-8"))
            raw = cfg.raw
            storage = raw.get("storage") or {}
            detection = raw.get("detection") or {}
            host = raw.get("host") or {}
            if storage.get("database_path"):
                settings.db_path = Path(storage["database_path"])
            # D2: rules_path from config is honoured -- but the old
            # example name now ships in the new schema too, and an
            # explicit --rules always wins.
            if detection.get("rules_path"):
                settings.rules_path = Path(detection["rules_path"])
            if host.get("host_id") and \
                    host["host_id"] != "replace-with-stable-host-id":
                settings.host_id = host["host_id"]
            if cfg.mode != "dry_run" or cfg.auto_block_enabled:
                raise ValueError(
                    "enforce_no_go: MVP refuses enforce/auto-block config")
        if db_path:
            settings.db_path = Path(db_path)
        if rules_path:
            settings.rules_path = Path(rules_path)
        return settings


class MonitorService:
    def __init__(self, settings: Settings, *, store: Store | None = None,
                 ruleset: Ruleset | None = None, console_stream=None) -> None:
        self.settings = settings
        if store is None:
            settings.db_path.parent.mkdir(parents=True, exist_ok=True)
            store = Store(settings.db_path)
        self.store = store
        self.ruleset = ruleset or load_ruleset(settings.rules_path)
        notifiers = []
        if settings.console_alerts:
            notifiers.append(ConsoleNotifier(stream=console_stream))
        if settings.alert_file is not None:
            notifiers.append(FileNotifier(Path(settings.alert_file)))
        notifiers.append(DisabledNotifier("webhook", "disabled"))
        self.pipeline = Pipeline(store, self.ruleset,
                                 notifier=MultiNotifier(tuple(notifiers)),
                                 actuator=DisabledActuator())
        self._stop = False

    def context(self) -> CollectorContext:
        return CollectorContext(host_id=self.settings.host_id,
                                boot_id=boot_id(), ingested_at_utc=utcnow(),
                                source_epoch="linux-mvp-1")

    # -- one pass over every configured source -------------------------
    def run_once(self) -> dict:
        totals = PipelineResult()
        sources: dict[str, dict] = {}
        ctx = self.context()
        if self.settings.journal:
            sources["linux.journal"] = self._run_journal(ctx, totals)
        for path in self.settings.files:
            sources[f"file:{path}"] = self._run_file(ctx, Path(path), totals)
        if not self.settings.journal and not self.settings.files:
            sources["none"] = {"state": "degraded",
                               "loss_code": "no_sources_configured"}
        self.store.audit(utcnow(), "service", "run_once", totals.summary())
        return {"sources": sources, **totals.summary()}

    def _merge(self, totals: PipelineResult, part: PipelineResult) -> None:
        totals.ingested += part.ingested
        totals.duplicates += part.duplicates
        totals.quarantined += part.quarantined
        totals.detections += part.detections
        totals.incidents.extend(part.incidents)
        totals.deliveries.extend(part.deliveries)

    def _run_journal(self, ctx: CollectorContext,
                     totals: PipelineResult) -> dict:
        source_id = "linux.journal"
        reader = JournalReader(ctx)
        if not reader.available():
            self.store.set_source_state(
                source_id, state="degraded", loss_code="journalctl_missing",
                last_probe_utc=utcnow())
            return {"state": "degraded", "loss_code": "journalctl_missing"}
        cursor = self.store.get_cursor(source_id)
        try:
            batch = reader.read_batch(cursor=cursor)
        except (OSError, ValueError) as exc:
            self.store.set_source_state(
                source_id, state="degraded", loss_code=str(exc)[:120],
                last_probe_utc=utcnow())
            return {"state": "degraded", "loss_code": str(exc)[:120]}
        part = self.pipeline.process(
            batch.envelopes, quarantined_lines=batch.quarantined,
            source_id=source_id)
        self._merge(totals, part)
        # Cursor advances only after successful processing.
        self.store.set_source_state(
            source_id, state="ok", cursor=batch.cursor,
            loss_code=None, last_probe_utc=utcnow())
        return {"state": "ok", "records_seen": batch.records_seen,
                "ingested": part.ingested, "cursor": batch.cursor}

    def _run_file(self, ctx: CollectorContext, path: Path,
                  totals: PipelineResult) -> dict:
        source_id = f"file:{path}"
        cursor = FileCursor.decode(self.store.get_cursor(source_id))
        tailer = FileTailer(path, cursor)
        try:
            batch = tailer.read_new()
        except OSError as exc:
            self.store.set_source_state(
                source_id, state="degraded",
                loss_code=f"file_unreadable:{exc.strerror or exc}",
                last_probe_utc=utcnow())
            return {"state": "degraded",
                    "loss_code": f"file_unreadable:{exc.strerror or exc}"}
        envelopes, bad = parse_lines(ctx, batch.lines,
                                     source_name=path.name)
        # Stable record ids for file lines: offset-based ids would be
        # ideal; replay ids dedupe within a batch and event digest
        # dedupe is via source record id, so re-reads after rotation
        # are counted as duplicates only when ids collide.  Documented
        # MVP limit; journald cursors are the precise path.
        part = self.pipeline.process(envelopes, quarantined_lines=bad,
                                     source_id=source_id)
        self._merge(totals, part)
        self.store.set_source_state(
            source_id, state="ok", cursor=batch.cursor.encode(),
            loss_code="rotated" if batch.rotated else None,
            last_probe_utc=utcnow())
        return {"state": "ok", "lines": len(batch.lines),
                "ingested": part.ingested, "rotated": batch.rotated}

    # -- continuous -----------------------------------------------------
    def run_forever(self, *, iterations: int | None = None) -> dict:
        def _stop(signum, frame):  # noqa: ARG001
            self._stop = True
        old = {}
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                old[sig] = signal.signal(sig, _stop)
            except (ValueError, OSError):
                pass
        runs = 0
        last: dict = {}
        try:
            while not self._stop:
                last = self.run_once()
                runs += 1
                if iterations is not None and runs >= iterations:
                    break
                time.sleep(max(0.1, self.settings.poll_seconds))
        finally:
            for sig, handler in old.items():
                try:
                    signal.signal(sig, handler)
                except (ValueError, OSError):
                    pass
        return {"runs": runs, "last": last}


def doctor(settings: Settings) -> dict:
    """Environment checks; every failure is explicit, nothing is fixed
    silently and nothing is installed."""
    checks: list[dict] = []

    def check(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    check("platform_linux", platform.system() == "Linux", platform.system())
    check("python", True, platform.python_version())
    import shutil
    check("journalctl", shutil.which("journalctl") is not None,
          shutil.which("journalctl") or "missing (file tail still works)")
    try:
        ruleset = load_ruleset(settings.rules_path)
        check("ruleset", True,
              f"{len(ruleset.enabled_rules)} enabled rules from "
              f"{settings.rules_path}")
    except Exception as exc:
        check("ruleset", False, str(exc))
    if settings.config_path:
        try:
            cfg = config_mod.parse(
                Path(settings.config_path).read_text(encoding="utf-8"))
            check("config", cfg.mode == "dry_run" and not cfg.auto_block_enabled,
                  f"mode={cfg.mode} auto_block={cfg.auto_block_enabled}")
        except Exception as exc:
            check("config", False, str(exc))
    try:
        settings.db_path.parent.mkdir(parents=True, exist_ok=True)
        store = Store(settings.db_path)
        check("database", store.verify_audit(),
              f"{settings.db_path} schema v{store.schema_version()}")
    except Exception as exc:
        check("database", False, str(exc))
    for path in settings.files:
        check(f"file:{path}", Path(path).is_file(),
              "readable" if Path(path).is_file() else "missing")
    check("enforce", True, "NO-GO (actuator stub raises; no listener)")
    return {"ok": all(c["ok"] for c in checks
                      if c["check"] not in ("journalctl",)),
            "checks": checks, "enforce": "NO-GO",
            "host_id": settings.host_id, "boot_id": boot_id()}
