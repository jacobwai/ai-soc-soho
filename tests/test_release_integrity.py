# SPDX-License-Identifier: AGPL-3.0-only
"""VERIFY V2/V12 release-integrity tests: manifest + verify script."""
import importlib.util
import json
import pathlib
import unittest

from ai_soc.hardening.manifest import (
    ManifestEntry, ManifestError, load_manifest, validate_manifest)

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _verify_module():
    spec = importlib.util.spec_from_file_location(
        "verify_release", ROOT / "scripts" / "verify_release.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ManifestTests(unittest.TestCase):
    def test_populated_manifest_loads_and_is_honest(self):
        doc, entries = load_manifest(
            (ROOT / "release" / "licence-manifest.json").read_text())
        self.assertEqual(doc["status"], "draft-unsigned-unverified")
        by_name = {e.name: e for e in entries}
        project = by_name["ai-soc-soho"]
        self.assertEqual(project.licence, "AGPL-3.0-only")
        self.assertEqual(project.status, "pending-tag")
        # Nothing optional ships; everything optional is unverified.
        for e in entries:
            if e.name != "ai-soc-soho":
                self.assertIn(e.redistribution, ("external", "exclude"), e.name)
                self.assertEqual(e.status, "unverified", e.name)
        # Excluded-unless-cleared entries stay excluded.
        self.assertEqual(by_name["thehive-cortex"].redistribution, "exclude")
        self.assertFalse(by_name["thehive-cortex"].cleared)
        self.assertEqual(by_name["sysmon"].redistribution, "exclude")

    def test_unverified_must_not_ship(self):
        bad = ManifestEntry("suricata", "unpinned", "unpinned", "eve.json",
                            "GPL-2.0-only", "ship", status="unverified")
        with self.assertRaises(ManifestError):
            validate_manifest([bad], release_tag="v0.4.0")

    def test_verified_needs_exact_tag_and_digest(self):
        for tag, digest in (("unpinned", "a" * 64), ("latest", "a" * 64),
                            ("7.0.0", "unpinned"), ("7.0.0", "xyz")):
            e = ManifestEntry("suricata", tag, digest, "eve.json",
                              "GPL-2.0-only", "external", status="verified")
            with self.assertRaises(ManifestError, msg=f"{tag}/{digest}"):
                validate_manifest([e], release_tag="v0.4.0")

    def test_unverified_licence_only_when_unverified(self):
        ok = ManifestEntry("wazuh", "unpinned", "unpinned", "api",
                           "LicenseRef-Unverified", "external",
                           status="unverified")
        self.assertTrue(validate_manifest([ok], release_tag="v0.4.0"))
        bad = ManifestEntry("wazuh", "5.0.0", "b" * 64, "api",
                            "LicenseRef-Unverified", "external",
                            status="verified")
        with self.assertRaises(ManifestError):
            validate_manifest([bad], release_tag="v0.4.0")

    def test_or_later_spdx_accepted(self):
        e = ManifestEntry("fail2ban", "1.1.0", "c" * 64, "adapter",
                          "GPL-2.0-or-later", "external", status="verified")
        self.assertTrue(validate_manifest([e], release_tag="v0.4.0"))

    def test_load_manifest_rejects_duplicates_and_unknown_keys(self):
        doc = {"schema": "ai-soc-licence-manifest/1",
               "release_tag": "v0.4.0", "entries": [
                   {"name": "x", "tag": "1", "digest": "d" * 64,
                    "interface": "api", "licence": "MIT",
                    "redistribution": "external", "status": "verified",
                    "surprise": True}]}
        with self.assertRaises(ManifestError):
            load_manifest(json.dumps(doc))
        with self.assertRaises(ManifestError):
            load_manifest('{"schema": "ai-soc-licence-manifest/1",'
                          ' "schema": "ai-soc-licence-manifest/1",'
                          ' "release_tag": "v1", "entries": []}')


class VerifyReleaseTests(unittest.TestCase):
    def test_draft_check_passes_with_warnings(self):
        failures, warnings = _verify_module().check(ROOT, release=False)
        self.assertEqual(failures, [])
        self.assertTrue(any("unverified" in w for w in warnings))

    def test_release_check_fails_until_signed_tag(self):
        # V12 not started: no tag, no key — --release must refuse.
        failures, _ = _verify_module().check(ROOT, release=True)
        self.assertTrue(failures)

    def test_secret_patterns_catch_planted_shapes(self):
        mod = _verify_module()
        samples = [
            "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
            "AKIA" + "A" * 16,
            "ghp_" + "a" * 36,
            "pass" + 'word = "hunter2hunter2"',
        ]
        for s in samples:
            self.assertTrue(
                any(p.search(s) for _, p in mod.SECRET_PATTERNS), s)


if __name__ == "__main__":
    unittest.main()
