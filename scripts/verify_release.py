#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Release-integrity check (VERIFY V2/V12), stdlib only, no network.

Checks, against a repository checkout:
  1. release/licence-manifest.json parses and validates
     (hardening.manifest.load_manifest); unverified entries never ship.
  2. LICENSE is the AGPL-3.0 text and NOTICE carries the copyright +
     AGPL-3.0-only statement.
  3. README's "N automated tests passing" claim equals the number of
     tests unittest discovery finds (counted, not run).
  4. No secret-shaped strings in tracked text files (private keys,
     cloud/GitHub tokens, password assignments). Heuristic, not proof.
  5. Capability flags are all off in the registry defaults, so a
     release cannot silently claim a VERIFY capability.

Default mode is a draft check: a draft-unsigned manifest passes with
warnings. ``--release`` additionally requires a final manifest (no
pending-tag/unverified shipped entries, status not draft) — it must
fail today, because no signed tag exists (V12).
Exit 0 = pass (warnings allowed in draft mode), 1 = failure.
"""
from __future__ import annotations
import argparse
import re
import subprocess
import sys
import unittest
from pathlib import Path

SECRET_PATTERNS = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("github-pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b")),
    ("password-assignment", re.compile(
        r"(?i)\b(?:password|passwd|secret|api[_-]?key)\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
]
SKIP_SUFFIXES = {".pyc", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".db"}


def tracked_files(root: Path):
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files"],
            capture_output=True, text=True, timeout=30, check=True)
        names = [n for n in out.stdout.splitlines() if n]
        if names:
            return [root / n for n in names]
    except (OSError, subprocess.SubprocessError):
        pass
    return [p for p in root.rglob("*")
            if p.is_file() and ".git" not in p.parts
            and "__pycache__" not in p.parts]


def check(root: Path, release: bool):
    failures, warnings = [], []
    sys.path.insert(0, str(root / "src"))
    try:
        from ai_soc.hardening.manifest import load_manifest, ManifestError
    except ImportError as exc:  # pragma: no cover
        return [f"cannot import manifest validator: {exc}"], warnings

    # 1. Manifest
    manifest_path = root / "release" / "licence-manifest.json"
    doc = entries = None
    if not manifest_path.is_file():
        failures.append("release/licence-manifest.json missing")
    else:
        try:
            doc, entries = load_manifest(
                manifest_path.read_text(encoding="utf-8"))
        except (ManifestError, OSError, UnicodeDecodeError) as exc:
            failures.append(f"licence manifest invalid: {exc}")
    if entries is not None:
        unverified = [e.name for e in entries if e.status == "unverified"]
        pending = [e.name for e in entries if e.status == "pending-tag"]
        if unverified:
            warnings.append(
                f"{len(unverified)} unverified external/excluded entries "
                f"(not shipped): {', '.join(unverified)}")
        if pending:
            warnings.append(f"pending-tag entries: {', '.join(pending)}")
        if release:
            if "draft" in str(doc.get("status", "")):
                failures.append("manifest status is draft; not a release")
            if pending:
                failures.append("pending-tag entries remain; sign the tag first")
            shipped_unverified = [e.name for e in entries
                                  if e.redistribution == "ship"
                                  and e.status != "verified"]
            if shipped_unverified:
                failures.append(
                    f"shipped entries not verified: {shipped_unverified}")

    # 2. LICENSE / NOTICE
    licence = root / "LICENSE"
    if not licence.is_file():
        failures.append("LICENSE missing")
    else:
        text = licence.read_text(encoding="utf-8", errors="replace")
        if "GNU AFFERO GENERAL PUBLIC LICENSE" not in text \
                or "Version 3" not in text:
            failures.append("LICENSE is not the AGPL-3.0 text")
    notice = root / "NOTICE"
    if not notice.is_file():
        failures.append("NOTICE missing")
    else:
        text = notice.read_text(encoding="utf-8", errors="replace")
        if "Copyright (C) 2026 Jacob Wai" not in text \
                or "AGPL-3.0-only" not in text:
            failures.append("NOTICE lacks copyright / AGPL-3.0-only statement")

    # 3. README test-count claim vs discovery count
    readme = root / "README.md"
    claim = None
    if readme.is_file():
        m = re.search(r"(\d+)\s+automated tests passing",
                      readme.read_text(encoding="utf-8", errors="replace"))
        if m:
            claim = int(m.group(1))
    if claim is None:
        failures.append("README has no 'N automated tests passing' claim")
    else:
        suite = unittest.TestLoader().discover(str(root / "tests"))
        found = suite.countTestCases()
        if found != claim:
            failures.append(
                f"README claims {claim} tests, discovery finds {found}")

    # 4. Secret-shaped strings in tracked text files
    for path in tracked_files(root):
        if path.suffix.lower() in SKIP_SUFFIXES or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for label, pattern in SECRET_PATTERNS:
            if pattern.search(text):
                failures.append(
                    f"possible secret ({label}) in {path.relative_to(root)}")

    # 5. Capability flags default off
    try:
        from ai_soc.collectors.registry import CAPABILITY_FLAGS
        on = [k for k, v in CAPABILITY_FLAGS.items() if v]
        if on:
            failures.append(f"capability flags default on: {on}")
        if len(CAPABILITY_FLAGS) != 12:
            failures.append(
                f"expected 12 VERIFY flags, found {len(CAPABILITY_FLAGS)}")
    except Exception as exc:
        failures.append(f"capability-flag check failed: {exc}")

    return failures, warnings


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--release", action="store_true",
                    help="require a final, signed-tag-ready manifest")
    args = ap.parse_args(argv)
    failures, warnings = check(Path(args.root), args.release)
    for w in warnings:
        print(f"WARN: {w}")
    for f in failures:
        print(f"FAIL: {f}")
    if failures:
        print(f"verify_release: {len(failures)} failure(s)")
        return 1
    print("verify_release: OK" + (" (release)" if args.release else " (draft)"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
