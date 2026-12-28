# SPDX-License-Identifier: AGPL-3.0-only
"""Linux monitor MVP tests: D1-D6, pipeline, CLI, storage migration."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ai_soc.cli import main as cli_main
from ai_soc.collectors.audit import parse_audit_line
from ai_soc.collectors.common import CollectorContext
from ai_soc.collectors.journal import parse_journal_record
from ai_soc.detect.engine import evaluate_ruleset
from ai_soc.detect.ruleset import RulesetError, load_ruleset, parse_ruleset
from ai_soc.envelope import validate
from ai_soc.ingest.file_tail import FileTailer, parse_linux_line, replay_file
from ai_soc.ingest.journal_reader import journalctl_command
from ai_soc.notify import FileNotifier, MultiNotifier
from ai_soc.pipeline import DisabledActuator, EnforcementDisabled, Pipeline
from ai_soc.query import list_incidents, status_summary
from ai_soc.rules import Rule, evaluate
from ai_soc.service import MonitorService, Settings, doctor
from ai_soc.storage import Store

ROOT = Path(__file__).resolve().parents[1]
CTX = CollectorContext("h1", "boot-1", "2026-01-01T01:00:00Z")
BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def ssh_record(i, *, comm="sshd-session", user="admin",
               peer="203.0.113.10", seconds=None):
    ts = BASE + timedelta(seconds=i * 5 if seconds is None else seconds)
    return {"__CURSOR": f"s=1;i={i}",
            "__REALTIME_TIMESTAMP": str(int(ts.timestamp() * 1_000_000)),
            "_COMM": comm, "_PID": "1234",
            "MESSAGE": f"Failed password for invalid user {user} "
                       f"from {peer} port {51000 + i} ssh2"}


def env(i, *, age_s, trust="unforgeable"):
    ts = (BASE + timedelta(seconds=600 - age_s)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return validate({
        "schema_version": "1", "event_id": f"ev-{i}", "host_id": "h1",
        "platform": "linux", "source_id": "linux.journal.sshd",
        "source_record_id": f"rec-{i}", "source_epoch": "e1",
        "boot_id": "boot-1", "observed_at_utc": ts, "ingested_at_utc": ts,
        "event_type": "ssh_auth_failed", "outcome": "failure",
        "target_user": "root",
        "network": {"peer_ip": "203.0.113.10", "peer_port": 51000,
                    "local_port": 22, "protocol": "tcp",
                    "direction": "inbound", "action": "denied"},
        "peer_trust_class": trust, "raw_ref": None, "tags": []})


class D1D2D3Tests(unittest.TestCase):
    def test_50_forgeable_ssh_one_incident_no_block(self):
        ruleset = load_ruleset(ROOT / "config/rules.linux-mvp.json")
        store = Store()
        with tempfile.TemporaryDirectory() as tmp:
            alert = Path(tmp) / "alerts.log"
            pipe = Pipeline(store, ruleset,
                            notifier=MultiNotifier((FileNotifier(alert),)))
            envs = [parse_journal_record(CTX, ssh_record(i))
                    for i in range(50)]
            result = pipe.process(envs, now_utc="2026-01-01T01:00:00Z")
            self.assertEqual(result.ingested, 50)
            self.assertEqual(len(result.incidents), 1)
            inc = result.incidents[0]
            self.assertEqual(inc.lane, "alert")
            self.assertEqual(inc.lane_reason,
                             "downgraded_evidence_not_block_eligible")
            self.assertFalse(inc.block_eligible)
            self.assertEqual(inc.event_count, 50)
            self.assertIn("no block was applied", alert.read_text())
            self.assertEqual(status_summary(store)["incidents_open"], 1)
            # Replay is deduped and does not create a second incident.
            again = pipe.process(envs, now_utc="2026-01-01T01:05:00Z")
            self.assertEqual(again.duplicates, 50)
            self.assertEqual(len(list_incidents(store)), 1)

    def test_d2_shipped_rulesets_load_and_bad_rules_fail_loudly(self):
        for name in ("rules.linux-mvp.json", "rules.example.json"):
            ruleset = load_ruleset(ROOT / "config" / name)
            self.assertTrue(ruleset.enabled_rules)
        with self.assertRaises(RulesetError):
            load_ruleset(ROOT / "config/does-not-exist.json")
        with self.assertRaises(RulesetError):  # unknown field
            parse_ruleset({"schema_version": "1", "rules": [{
                "id": "x", "event_types": ["ssh_auth_failed"],
                "threshold": 1, "window_seconds": 60, "bogus": 1}]})
        with self.assertRaises(RulesetError):  # duplicate id
            rule = {"id": "x", "event_types": ["ssh_auth_failed"],
                    "threshold": 1, "window_seconds": 60}
            parse_ruleset({"schema_version": "1", "rules": [rule, rule]})

    def test_d3_event_time_window_not_freshness(self):
        # 10 failures spread over 600s: legacy evaluator and new engine
        # both count the full window (freshness is apply-time only).
        evs = [env(i, age_s=600 - i * 60) for i in range(10)]
        now = BASE + timedelta(seconds=600)
        rule = Rule("burst", frozenset({"ssh_auth_failed"}), 10, 600)
        self.assertEqual(len(evaluate(rule, evs, now, "boot-1")), 1)
        ruleset = parse_ruleset({"schema_version": "1", "rules": [{
            "id": "burst", "event_types": ["ssh_auth_failed"],
            "threshold": 10, "window_seconds": 600,
            "group_by": ["peer_ip"], "lane": "block_candidate"}]})
        [det] = evaluate_ruleset(ruleset, evs)
        self.assertEqual(det.event_count, 10)
        self.assertEqual(det.lane, "block_candidate")  # unforgeable here
        self.assertTrue(det.block_eligible)


class D4D5D6Tests(unittest.TestCase):
    def test_d4_sshd_session_comm(self):
        for comm in ("sshd", "sshd-session", "sshd-session: admin [priv]"):
            e = parse_journal_record(CTX, ssh_record(1, comm=comm))
            self.assertIsNotNone(e, comm)
            self.assertEqual(e.event_type, "ssh_auth_failed")
        self.assertIsNone(parse_journal_record(
            CTX, ssh_record(1, comm="cron")))

    def test_d5_fake_ip_username_cannot_become_peer(self):
        e = parse_journal_record(CTX, ssh_record(1, user="198.51.100.99"))
        self.assertEqual(e.peer_ip, "203.0.113.10")
        self.assertEqual(e.data["target_user"], "198.51.100.99")
        # Crafted username containing a fake from/port tail: last real
        # peer wins; non-IP peer quarantines.
        rec = ssh_record(2)
        rec["MESSAGE"] = ("Failed password for invalid user "
                          "x from 198.51.100.1 port 22 "
                          "from 203.0.113.10 port 51002 ssh2")
        e = parse_journal_record(CTX, rec)
        self.assertEqual(e.peer_ip, "203.0.113.10")
        self.assertIsNone(parse_journal_record(
            CTX, ssh_record(3, peer="not-an-ip")))

    def test_d6_audit_res_spellings_and_nested_msg(self):
        lines = [
            'type=USER_LOGIN msg=audit(1767225600.000:101): pid=1 uid=0 '
            'msg=\'op=login acct="root" addr=203.0.113.10 res=failed\'',
            'type=USER_LOGIN msg=audit(1767225601.000:102): pid=1 uid=0 '
            'acct="alice" addr=203.0.113.11 success=yes',
            'type=USER_AUTH msg=audit(1767225602.000:103): pid=1 uid=0 '
            'acct="bob" addr=203.0.113.12 res=0',
            'type=USER_LOGIN msg=audit(1767225603.000:104): pid=1 uid=0 '
            'acct="carol" hostname=evil.example res=failed',
        ]
        evs = [parse_audit_line(CTX, line) for line in lines]
        self.assertEqual([e.event_type for e in evs],
                         ["login_failed", "login_succeeded",
                          "auth_attempt", "login_failed"])
        self.assertEqual([e.data["outcome"] for e in evs],
                         ["failure", "success", "failure", "failure"])
        self.assertEqual(evs[0].peer_ip, "203.0.113.10")
        self.assertIsNone(evs[3].peer_ip)  # hostname is not a peer IP


class IngestServiceCliTests(unittest.TestCase):
    def test_file_tail_cursor_rotation_and_auth_log(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "auth.log"
            path.write_text(
                "Jan  1 00:00:01 host sshd[9]: Failed password for root "
                "from 203.0.113.10 port 51000 ssh2\n")
            tailer = FileTailer(path)
            batch = tailer.read_new()
            self.assertEqual(len(batch.lines), 1)
            e = parse_linux_line(CTX, batch.lines[0])
            self.assertEqual(e.event_type, "ssh_auth_failed")
            self.assertEqual(tailer.read_new().lines, [])
            path.write_text("Jan  1 00:01:01 host sudo: alice : TTY=pts/0 ; "
                            "USER=root ; COMMAND=/bin/id\n")
            batch = tailer.read_new()  # truncated/rotated: re-read
            self.assertTrue(batch.rotated)
            self.assertEqual(len(batch.lines), 1)

    def test_journalctl_command_argv_no_shell(self):
        cmd = journalctl_command(cursor="s=1;i=2", lines=10)
        self.assertEqual(cmd[0], "journalctl")
        self.assertIn("--output=json", cmd)
        self.assertIn("--after-cursor=s=1;i=2", cmd)
        self.assertIn("SYSLOG_IDENTIFIER=sshd-session", cmd)

    def test_storage_migration_incidents_cursor_delivery(self):
        store = Store()
        self.assertEqual(store.schema_version(), 2)
        store.set_source_state("linux.journal", state="ok", cursor="c1",
                               last_probe_utc="2026-01-01T00:00:00Z")
        self.assertEqual(store.get_cursor("linux.journal"), "c1")
        store.record_delivery("dlv-1", None, "file", "/tmp/a", "delivered",
                              "ok", "2026-01-01T00:00:00Z")
        self.assertEqual(status_summary(store)["deliveries"], 1)

    def test_actuator_stub_raises(self):
        with self.assertRaises(EnforcementDisabled):
            DisabledActuator().apply_block("203.0.113.10")

    def test_cli_replay_status_incidents_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "ssh.jsonl"
            log.write_text("\n".join(
                json.dumps(ssh_record(i)) for i in range(50)) + "\n")
            db = str(Path(tmp) / "soc.db")
            base = ["--db", db, "--rules",
                    str(ROOT / "config/rules.linux-mvp.json")]
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(cli_main(
                    base + ["replay", str(log), "--no-console-alerts",
                            "--alert-file", str(Path(tmp) / "a.log")]), 0)
                self.assertEqual(cli_main(base + ["status"]), 0)
                self.assertEqual(cli_main(base + ["incidents"]), 0)
                self.assertEqual(cli_main(base + ["events", "--limit", "5"]), 0)
                self.assertEqual(cli_main(base + ["rules"]), 0)
                self.assertEqual(cli_main(base + ["config"]), 0)
                self.assertEqual(cli_main(base + ["verify"]), 0)
                self.assertEqual(cli_main(base + ["digest"]), 0)
                self.assertEqual(cli_main(base + ["watch"]), 0)
                self.assertEqual(cli_main(
                    base + ["run", "--once", "--no-journal",
                            "--file", str(log), "--no-console-alerts",
                            "--alert-file", str(Path(tmp) / "a.log")]), 0)
            text = out.getvalue()
            self.assertIn("incidents_open=1", text)
            self.assertIn("enforce NO-GO", text)

    def test_service_run_once_file_and_doctor(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "auth.log"
            log.write_text("\n".join(
                f"Jan  1 00:00:{i:02d} host sshd[9]: Failed password for "
                f"root from 203.0.113.10 port {51000 + i} ssh2"
                for i in range(6)) + "\n")
            settings = Settings(
                db_path=Path(tmp) / "soc.db",
                rules_path=ROOT / "config/rules.linux-mvp.json",
                alert_file=Path(tmp) / "alerts.log",
                console_alerts=False, journal=False, files=(log,))
            service = MonitorService(settings)
            result = service.run_once()
            self.assertEqual(result["ingested"], 6)
            self.assertEqual(result["incidents_created"], 1)
            # Second pass: cursor at EOF, nothing new, no new incident.
            self.assertEqual(service.run_once()["ingested"], 0)
            report = doctor(settings)
            self.assertTrue(any(c["check"] == "ruleset" and c["ok"]
                                for c in report["checks"]))

    def test_replay_file_quarantine_count(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "mixed.log"
            path.write_text(json.dumps(ssh_record(1)) + "\ngarbage line\n")
            envs, bad = replay_file(CTX, path)
            self.assertEqual((len(envs), bad), (1, 1))


if __name__ == "__main__":
    unittest.main()
