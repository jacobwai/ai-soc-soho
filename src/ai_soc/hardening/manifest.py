# SPDX-License-Identifier: AGPL-3.0-only
"""Per-tag dependency/licence manifest (Contract 11). Optional GNU
components keep their own licences (GPL/LGPL/AGPL records) — the
manifest is NOT AGPL-only for everything; project code is AGPL-3.0-only.
Keys on exact tag+digest, not product. TheHive excluded unless cleared."""
from __future__ import annotations
from dataclasses import dataclass
ALLOWED=frozenset({"AGPL-3.0-only","AGPL-3.0-or-later","GPL-2.0-only","GPL-3.0-only","LGPL-2.1-only","LGPL-3.0-only","Apache-2.0","BSD-3-Clause","MIT","MPL-2.0"})
class ManifestError(ValueError): pass
@dataclass(frozen=True)
class ManifestEntry:
    name:str; tag:str; digest:str; interface:str; licence:str; redistribution:str; edition:str=""; cleared:bool=False
def validate_manifest(entries,*,release_tag):
    if not isinstance(release_tag,str) or not release_tag: raise ManifestError("missing_release_tag")
    if not isinstance(entries,(list,tuple)) or not entries: raise ManifestError("manifest_empty_or_not_list")
    seen=set()
    for e in entries:
        if not isinstance(e,ManifestEntry) or not all(isinstance(x,str) for x in (e.name,e.tag,e.digest,e.interface,e.licence,e.redistribution,e.edition)) or not isinstance(e.cleared,bool):
            raise ManifestError("bad_manifest_entry_type")
        if e.licence not in ALLOWED: raise ManifestError(f"licence_not_allowed:{e.name}:{e.licence}")
        if not e.tag or len(e.digest)!=64 or not e.interface or e.redistribution not in ("ship","external","exclude"):
            raise ManifestError(f"incomplete_entry:{e.name}")
        if "thehive" in e.name.lower() and not e.cleared: raise ManifestError("thehive_excluded_unless_cleared")
        if e.name in seen: raise ManifestError(f"duplicate:{e.name}")
        seen.add(e.name)
    return True
