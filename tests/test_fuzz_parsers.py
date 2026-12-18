# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic parser/IPC fuzzing (FINAL_QA P0.5, partial).

Seeded mutations of valid fixtures fed to every pure parser and the
IPC decoder. Contract: parsers quarantine (return None / skip the
line) and the IPC decoder raises only IpcError — no other exception
may escape on attacker-controlled log/frame bytes, and no fuzzed
forgeable/inferred input may become block-eligible.
"""
import json
import random
import unittest

from ai_soc.collectors.audit import parse_audit_lines
from ai_soc.collectors.common import CollectorContext
from ai_soc.collectors.journal import parse_journal_lines
from ai_soc.collectors.listeners import parse_lsof, parse_ss
from ai_soc.collectors.macos import parse_macos_lines
from ai_soc.collectors.windows_events import parse_windows_events
from ai_soc.hardening.ipc import IpcError, decode_frame, encode_frame
from ai_soc.rules import is_block_eligible

CTX = CollectorContext("h1", "boot-1", "2026-12-18T12:00:05Z")
SEEDS = [
    json.dumps({"__CURSOR": "s=1;i=1", "_COMM": "sshd",
                "MESSAGE": "Failed password for root from 203.0.113.10 port 51000 ssh2"}),
    'type=USER_LOGIN msg=audit(1766059200.000:101): pid=1 uid=0 acct="root" addr=203.0.113.10 res=failed',
    json.dumps({"timestamp": "2026-12-18T12:00:00Z", "traceID": 7,
                "eventMessage": "Failed password for root from <private> port 51000 ssh2"}),
    "tcp LISTEN 0 4096 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=1,fd=3))",
    "nc 2 alice 3u IPv4 0x1 0t0 TCP *:4444 (LISTEN)",
    "<Event><System><EventID>4625</EventID><Channel>Security</Channel></System>"
    "<EventData><Data Name='IpAddress'>203.0.113.10</Data>"
    "<Data Name='LogonType'>10</Data></EventData></Event>",
]
LINE_PARSERS = [
    lambda lines: parse_journal_lines(CTX, lines),
    lambda lines: parse_audit_lines(CTX, lines),
    lambda lines: parse_macos_lines(CTX, lines),
    lambda lines: parse_macos_lines(CTX, lines, kind="eslogger"),
    lambda lines: parse_windows_events(CTX, lines),
    parse_ss,
    parse_lsof,
]


def mutations(rng, text, count):
    for _ in range(count):
        s = list(text)
        for _ in range(rng.randint(1, 8)):
            if not s:
                break
            op, i = rng.randint(0, 3), rng.randrange(len(s))
            if op == 0:
                s[i] = rng.choice("{}[]<>=:\"'\\/ \x00\x1b\xff0123456789abcdef.:-")
            elif op == 1:
                del s[i]
            elif op == 2:
                s.insert(i, rng.choice("{}[]<>=:\"'0123456789"))
            else:
                s = s[:i]  # truncate
        yield "".join(s)


class ParserFuzzTests(unittest.TestCase):
    def test_parsers_quarantine_never_crash_never_block_eligible(self):
        rng = random.Random(20261218)
        checked = 0
        for seed in SEEDS:
            batch = list(mutations(rng, seed, 300)) + ["", "\x00" * 64, "x" * 100_000]
            for parse in LINE_PARSERS:
                result = parse(batch)  # any exception here fails the test
                checked += len(batch)
                if isinstance(result, list):
                    for env in result:
                        # A mutation that stays a structurally valid
                        # unforgeable Windows 4625 may be eligible-type;
                        # forgeable/inferred evidence never may.
                        if env.data.get("peer_trust_class") != "unforgeable":
                            self.assertFalse(
                                is_block_eligible(env),
                                f"fuzzed input block-eligible: {env!r}")
        self.assertGreater(checked, 10_000)

    def test_ipc_decoder_only_raises_ipc_error(self):
        rng = random.Random(20261218)
        valid = encode_frame({"op": "STATUS", "request_id": "r1"})
        frames = [b"", b"\x00", b"\xff" * 8, valid[:5],
                  (16 * 1024 + 1).to_bytes(4, "big") + b"{}"]
        for _ in range(2000):
            frame = bytearray(valid)
            for _ in range(rng.randint(1, 6)):
                frame[rng.randrange(len(frame))] = rng.randrange(256)
            frames.append(bytes(frame))
        for frame in frames:
            try:
                obj = decode_frame(frame)
            except IpcError:
                continue
            # Anything that survives must still satisfy the contract.
            self.assertIn(obj["op"], {"STATUS", "APPLY_CANDIDATE",
                                      "REMOVE_BLOCK", "DISABLE_AND_DRAIN"})
            self.assertIsInstance(obj["request_id"], str)
            self.assertTrue(obj["request_id"])


if __name__ == "__main__":
    unittest.main()
