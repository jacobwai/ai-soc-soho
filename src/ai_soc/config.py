# SPDX-License-Identifier: AGPL-3.0-only
"""Strict JSON config loader/validator (Contracts 0, 5).

Closed objects, duplicate-key rejection, invariant ceilings that editable
JSON may only tighten: TTL <= 300s, max_active_blocks <= 32, defaults
dry_run / auto-block off / AI off / send_raw_logs false.
"""
from __future__ import annotations

import ipaddress
import json
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAX_TTL_SECONDS = 300
MAX_ACTIVE_BLOCKS = 32

# Contract 5 explicit protected exclusions (never derive from is_private).
PROTECTED_CIDRS: tuple[str, ...] = (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4",
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
    "64:ff9b::/96", "2002::/16", "::ffff:0:0/96",
)
PROTECTED_NETWORKS = tuple(ipaddress.ip_network(c) for c in PROTECTED_CIDRS)

_TOP_KEYS = {"schema_version", "host", "response", "ai_triage", "storage",
             "detection", "collectors", "collector", "alerting", "privacy"}
_RESPONSE_KEYS = {"mode", "linux_firewall_adapter", "windows_firewall_rule_group",
                  "auto_block"}
_AUTO_BLOCK_KEYS = {"enabled", "block_minutes", "ttl_seconds",
                    "max_active_blocks", "max_new_blocks_per_hour",
                    "external_inbound_only", "allowlist_cidrs",
                    "protected_cidrs", "require_human_approval_for"}
_AI_KEYS = {"enabled", "mode", "provider", "api_key_reference",
            "redact_before_send", "send_raw_logs", "daily_summary"}


class ConfigError(ValueError):
    """Config rejected; reason code in args[0] prefix."""


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ConfigError(f"duplicate_key:{k}")
        out[k] = v
    return out


def _closed(obj: Any, allowed: set[str], where: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise ConfigError(f"not_object:{where}")
    unknown = set(obj) - allowed
    if unknown:
        raise ConfigError(f"unknown_key:{where}.{sorted(unknown)[0]}")
    return obj


def _cidrs(values: Any, where: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    if not isinstance(values, list):
        raise ConfigError(f"not_list:{where}")
    nets = []
    for v in values:
        try:
            nets.append(ipaddress.ip_network(v, strict=True))
        except (ValueError, TypeError):
            raise ConfigError(f"bad_cidr:{where}:{v!r}") from None
    return tuple(nets)


@dataclass(frozen=True)
class Config:
    raw: dict[str, Any]
    mode: str = "dry_run"
    auto_block_enabled: bool = False
    ttl_seconds: int = MAX_TTL_SECONDS
    max_active_blocks: int = MAX_ACTIVE_BLOCKS
    allowlist: tuple = ()
    protected_extra: tuple = ()
    ai_enabled: bool = False
    generation: int = 0

    @property
    def protected_networks(self) -> tuple:
        return PROTECTED_NETWORKS + self.protected_extra


def validate(data: Any, generation: int = 0) -> Config:
    """Validate parsed JSON against invariants (Contract 5)."""
    root = _closed(data, _TOP_KEYS, "$")
    resp = _closed(root.get("response", {}), _RESPONSE_KEYS, "response")
    mode = resp.get("mode", "dry_run")
    if mode not in ("dry_run", "enforce"):
        raise ConfigError(f"bad_mode:{mode!r}")
    ab = _closed(resp.get("auto_block", {}), _AUTO_BLOCK_KEYS, "response.auto_block")
    ttl = ab.get("ttl_seconds", int(ab.get("block_minutes", 5)) * 60)
    if not isinstance(ttl, int) or isinstance(ttl, bool) or not 1 <= ttl <= MAX_TTL_SECONDS:
        raise ConfigError(f"invariant_ttl:{ttl!r}")
    max_active = ab.get("max_active_blocks", MAX_ACTIVE_BLOCKS)
    if not isinstance(max_active, int) or isinstance(max_active, bool) \
            or not 0 <= max_active <= MAX_ACTIVE_BLOCKS:
        raise ConfigError(f"invariant_max_active:{max_active!r}")
    ai = _closed(root.get("ai_triage", {}), _AI_KEYS, "ai_triage")
    if ai.get("send_raw_logs", False):
        raise ConfigError("invariant_send_raw_logs")
    return Config(
        raw=root, mode=mode,
        auto_block_enabled=bool(ab.get("enabled", False)),
        ttl_seconds=ttl, max_active_blocks=max_active,
        allowlist=_cidrs(ab.get("allowlist_cidrs", []), "allowlist_cidrs"),
        protected_extra=_cidrs(ab.get("protected_cidrs", []), "protected_cidrs"),
        ai_enabled=bool(ai.get("enabled", False)), generation=generation,
    )


def parse(text: str, generation: int = 0) -> Config:
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicates)
    except json.JSONDecodeError as e:
        raise ConfigError(f"bad_json:{e.msg}") from None
    return validate(data, generation)


@dataclass
class ConfigStore:
    """Atomic reload with last-known-good retention (Contract 5)."""
    path: Path
    current: Config | None = None
    last_error: str | None = None
    _generation: int = field(default=0)

    def reload(self) -> Config:
        try:
            cfg = parse(self.path.read_text(encoding="utf-8"), self._generation + 1)
        except (OSError, ConfigError) as e:
            self.last_error = str(e)
            if self.current is None:
                raise
            return self.current  # last-known-good, no partial apply
        self._generation += 1
        self.current = cfg
        self.last_error = None
        return cfg


def atomic_write(path: Path, text: str) -> None:
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".cfg-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
