# SPDX-License-Identifier: AGPL-3.0-only
"""Per-tag dependency/licence manifest (Contract 11, VERIFY V2).

Optional GNU components keep their own licences — the manifest is NOT
AGPL-only for everything; project code is AGPL-3.0-only. Entries key on
exact tag+digest, not product. TheHive excluded unless cleared.

An entry whose exact version/digest/licence has not been pinned against
the shipped bytes is ``status="unverified"``: it may be recorded as
``external`` (owner-installed, not redistributed) or ``exclude``, but it
may never be ``ship``. The project itself is ``pending-tag`` until a
signed release tag exists (V12); its digest is the git tree at that tag,
recorded in the tag annotation, not self-referentially in this file.
"""
from __future__ import annotations
import json
import re
from dataclasses import dataclass

ALLOWED = frozenset({
    "AGPL-3.0-only", "AGPL-3.0-or-later",
    "GPL-2.0-only", "GPL-2.0-or-later",
    "GPL-3.0-only", "GPL-3.0-or-later",
    "LGPL-2.1-only", "LGPL-2.1-or-later",
    "LGPL-3.0-only", "LGPL-3.0-or-later",
    "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "MIT", "MPL-2.0",
    "PSF-2.0",
})
# Permitted only on unverified, non-shipped entries: exact SPDX
# expression not yet pinned (only/or-later, dual, per-tag, proprietary).
UNVERIFIED_LICENCES = frozenset({"LicenseRef-Unverified"})
STATUSES = frozenset({"verified", "unverified", "pending-tag"})
_DIGEST = re.compile(r"^[0-9a-f]{64}$")


class ManifestError(ValueError):
    pass


@dataclass(frozen=True)
class ManifestEntry:
    name: str
    tag: str
    digest: str
    interface: str
    licence: str
    redistribution: str
    edition: str = ""
    cleared: bool = False
    status: str = "verified"
    notes: str = ""


def validate_manifest(entries, *, release_tag):
    if not isinstance(release_tag, str) or not release_tag:
        raise ManifestError("missing_release_tag")
    if not isinstance(entries, (list, tuple)) or not entries:
        raise ManifestError("manifest_empty_or_not_list")
    seen = set()
    for e in entries:
        if not isinstance(e, ManifestEntry) or not all(
            isinstance(x, str)
            for x in (e.name, e.tag, e.digest, e.interface, e.licence,
                      e.redistribution, e.edition, e.status, e.notes)
        ) or not isinstance(e.cleared, bool):
            raise ManifestError("bad_manifest_entry_type")
        if e.status not in STATUSES:
            raise ManifestError(f"bad_status:{e.name}:{e.status}")
        if e.redistribution not in ("ship", "external", "exclude"):
            raise ManifestError(f"bad_redistribution:{e.name}")
        if not e.name or not e.tag or not e.interface:
            raise ManifestError(f"incomplete_entry:{e.name}")
        if "thehive" in e.name.lower() and not e.cleared \
                and e.redistribution != "exclude":
            raise ManifestError("thehive_excluded_unless_cleared")
        if e.status == "verified":
            if e.licence not in ALLOWED:
                raise ManifestError(f"licence_not_allowed:{e.name}:{e.licence}")
            if not _DIGEST.match(e.digest):
                raise ManifestError(f"verified_entry_needs_sha256_digest:{e.name}")
            if e.tag in ("unpinned", "latest"):
                raise ManifestError(f"verified_entry_needs_exact_tag:{e.name}")
        elif e.status == "pending-tag":
            if e.redistribution != "ship" or e.digest != "self-git-tree-at-tag":
                raise ManifestError(f"pending_tag_only_for_project:{e.name}")
            if e.licence not in ALLOWED:
                raise ManifestError(f"licence_not_allowed:{e.name}:{e.licence}")
        else:  # unverified
            if e.redistribution == "ship":
                raise ManifestError(f"unverified_entry_must_not_ship:{e.name}")
            if e.licence not in ALLOWED | UNVERIFIED_LICENCES:
                raise ManifestError(f"licence_not_allowed:{e.name}:{e.licence}")
            if e.digest != "unpinned" and not _DIGEST.match(e.digest):
                raise ManifestError(f"bad_digest:{e.name}")
        if e.name in seen:
            raise ManifestError(f"duplicate:{e.name}")
        seen.add(e.name)
    return True


_ENTRY_KEYS = frozenset({
    "name", "tag", "digest", "interface", "licence", "redistribution",
    "edition", "cleared", "status", "notes",
})
_REQUIRED_KEYS = frozenset({
    "name", "tag", "digest", "interface", "licence", "redistribution",
    "status",
})


def _no_duplicates(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ManifestError(f"duplicate_json_key:{k}")
        obj[k] = v
    return obj


def load_manifest(text):
    """Parse manifest JSON strictly. Returns (document, entries)."""
    if not isinstance(text, str):
        raise ManifestError("manifest_not_text")
    try:
        doc = json.loads(text, object_pairs_hook=_no_duplicates)
    except ManifestError:
        raise
    except (ValueError, TypeError) as exc:
        raise ManifestError("manifest_invalid_json") from exc
    if not isinstance(doc, dict):
        raise ManifestError("manifest_not_object")
    if doc.get("schema") != "ai-soc-licence-manifest/1":
        raise ManifestError("manifest_bad_schema")
    raw = doc.get("entries")
    if not isinstance(raw, list):
        raise ManifestError("manifest_entries_not_list")
    entries = []
    for item in raw:
        if not isinstance(item, dict):
            raise ManifestError("manifest_entry_not_object")
        keys = frozenset(item)
        if not _REQUIRED_KEYS <= keys or not keys <= _ENTRY_KEYS:
            raise ManifestError(f"manifest_entry_keys:{sorted(keys)}")
        entries.append(ManifestEntry(**item))
    validate_manifest(entries, release_tag=doc.get("release_tag"))
    return doc, entries
