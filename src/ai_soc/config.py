# SPDX-License-Identifier: AGPL-3.0-only
"""Strict JSON config loader/validator (Contracts 0, 5).

Closed objects, duplicate-key rejection, invariant ceilings that editable
JSON may only tighten: TTL <= 300s, max_active_blocks <= 32, defaults
dry_run / auto-block off / AI off / send_raw_logs false.
"""
from __future__ import annotations

import ipaddress
import json
import math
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


def _bool(value: Any, where: str, default: bool = False) -> bool:
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ConfigError(f"not_bool:{where}")
    return value


def _json_like(v: Any, where: str, depth: int = 0) -> None:
    """Untrusted JSON must be plain JSON values: no objects, cycles,
    non-string keys or non-finite floats reaching downstream code."""
    if depth > 32:
        raise ConfigError(f"too_deep:{where}")
    if v is None or isinstance(v, (bool, str)):
        return
    if isinstance(v, int):
        return
    if isinstance(v, float):
        if not math.isfinite(v):
            raise ConfigError(f"non_finite:{where}")
        return
    if isinstance(v, list):
        for i, x in enumerate(v):
            _json_like(x, f"{where}[{i}]", depth + 1)
        return
    if isinstance(v, dict):
        for k, x in v.items():
            if not isinstance(k, str):
                raise ConfigError(f"non_string_key:{where}")
            _json_like(x, f"{where}.{k}", depth + 1)
        return
    raise ConfigError(f"not_json_value:{where}:{type(v).__name__}")


def _section(root: dict, name: str) -> dict:
    sec = root.get(name, {})
    if not isinstance(sec, dict):
        raise ConfigError(f"not_object:{name}")
    return sec


def _str(value: Any, where: str, default: str = "") -> str:
    if value is None:
        return default
    if not isinstance(value, str):
        raise ConfigError(f"not_string:{where}")
    return value


def validate(data: Any, generation: int = 0, *, protected: bool = False) -> Config:
    """Validate parsed JSON against invariants (Contract 5).

    Editable JSON (protected=False, the default) may only tighten: it
    cannot set mode=enforce, enable auto-block, widen the allowlist,
    name an AI provider/collector/webhook URL, enable raw retention,
    or weaken privacy/redaction constants. Those live in protected-tier
    config (protected=True, admin/approver-owned; Contract 1/5/10)."""
    if not isinstance(generation, int) or isinstance(generation, bool) \
            or generation < 0:
        raise ConfigError("bad_generation")
    if not isinstance(protected, bool):
        raise ConfigError("bad_protected_flag")
    _json_like(data, "$")
    root = _closed(data, _TOP_KEYS, "$")
    for _name in _TOP_KEYS - {"schema_version"}:
        _section(root, _name)
    if root.get("schema_version") is not None and \
            not isinstance(root["schema_version"], str):
        raise ConfigError("not_string:schema_version")
    resp = _closed(root.get("response", {}), _RESPONSE_KEYS, "response")
    _str(resp.get("linux_firewall_adapter"), "response.linux_firewall_adapter")
    _str(resp.get("windows_firewall_rule_group"),
         "response.windows_firewall_rule_group")
    mode = resp.get("mode", "dry_run")
    if mode not in ("dry_run", "enforce"):
        raise ConfigError(f"bad_mode:{mode!r}")
    if mode == "enforce" and not protected:
        raise ConfigError("invariant_enforce_flag_in_editable_json")
    ab = _closed(resp.get("auto_block", {}), _AUTO_BLOCK_KEYS, "response.auto_block")
    block_minutes = ab.get("block_minutes", 5)
    if not isinstance(block_minutes, int) or isinstance(block_minutes, bool) \
            or not 1 <= block_minutes <= 5:
        raise ConfigError(f"invariant_block_minutes:{block_minutes!r}")
    ttl = ab.get("ttl_seconds", block_minutes * 60)
    if not isinstance(ttl, int) or isinstance(ttl, bool) or not 1 <= ttl <= MAX_TTL_SECONDS:
        raise ConfigError(f"invariant_ttl:{ttl!r}")
    max_active = ab.get("max_active_blocks", MAX_ACTIVE_BLOCKS)
    if not isinstance(max_active, int) or isinstance(max_active, bool) \
            or not 0 <= max_active <= MAX_ACTIVE_BLOCKS:
        raise ConfigError(f"invariant_max_active:{max_active!r}")
    auto_enabled = _bool(ab.get("enabled"), "response.auto_block.enabled")
    if auto_enabled and not protected:
        raise ConfigError("invariant_auto_block_in_editable_json")
    if ab.get("external_inbound_only", True) is not True:
        raise ConfigError("invariant_external_inbound_only")
    max_new = ab.get("max_new_blocks_per_hour", 20)
    if not isinstance(max_new, int) or isinstance(max_new, bool) or not 1 <= max_new <= 20:
        raise ConfigError(f"invariant_max_new_blocks_per_hour:{max_new!r}")
    _required_approval = {"outbound_block", "subnet_block", "process_kill",
                          "account_disable", "host_isolation",
                          "file_quarantine"}
    _approval_for = ab.get("require_human_approval_for",
                           sorted(_required_approval))
    if not isinstance(_approval_for, list) or \
            any(not isinstance(x, str) for x in _approval_for) or \
            not _required_approval <= set(_approval_for):
        raise ConfigError("invariant_require_human_approval_for")
    allowlist = _cidrs(ab.get("allowlist_cidrs", []), "allowlist_cidrs")
    if allowlist and not protected:
        raise ConfigError("invariant_allowlist_in_editable_json")
    ai = _closed(root.get("ai_triage", {}), _AI_KEYS, "ai_triage")
    if ai.get("send_raw_logs", False) is not False:
        raise ConfigError("invariant_send_raw_logs")
    if ai.get("redact_before_send", True) is not True:
        raise ConfigError("invariant_redact_before_send")
    _provider = ai.get("provider")
    if _provider is not None and not isinstance(_provider, str):
        raise ConfigError("not_string:ai_triage.provider")
    if _provider not in (None, "", "local") and not protected:
        raise ConfigError("invariant_ai_provider_in_editable_json")
    _ai_mode = ai.get("mode", "off")
    if _ai_mode not in ("off", "local", "cloud_summary_only"):
        raise ConfigError(f"bad_ai_mode:{_ai_mode!r}")
    if _ai_mode == "cloud_summary_only" and not protected:
        raise ConfigError("invariant_ai_cloud_in_editable_json")
    _str(ai.get("api_key_reference"), "ai_triage.api_key_reference")
    _bool(ai.get("daily_summary"), "ai_triage.daily_summary", True)
    # URL-bearing sections are protected-tier pins, never editable JSON.
    # Wrong types fail closed: "false"/[]/"https://..." as a section or
    # a string bool is rejected, never treated as absent/off.
    collector = _section(root, "collector")
    _bool(collector.get("enabled"), "collector.enabled")
    _bool(collector.get("store_and_forward"), "collector.store_and_forward", True)
    _str(collector.get("enrolment_secret_reference"),
         "collector.enrolment_secret_reference")
    _collector_url = _str(collector.get("url"), "collector.url")
    if _collector_url and not protected:
        raise ConfigError("invariant_url_in_editable_json:collector.url")
    alerting = _section(root, "alerting")
    _bool(alerting.get("local_notification"), "alerting.local_notification", True)
    _str(alerting.get("daily_digest_time"), "alerting.daily_digest_time")
    for _sub in ("webhook", "email"):
        _sec = alerting.get(_sub, {})
        if not isinstance(_sec, dict):
            raise ConfigError(f"not_object:alerting.{_sub}")
        _bool(_sec.get("enabled"), f"alerting.{_sub}.enabled")
        for _k in ("url", "secret_reference", "from", "smtp_host"):
            if _k in _sec:
                _str(_sec.get(_k), f"alerting.{_sub}.{_k}")
        if _sub == "webhook" and _sec.get("url") and not protected:
            raise ConfigError("invariant_url_in_editable_json:alerting.webhook")
        if _sub == "email" and "to" in _sec and (
                not isinstance(_sec["to"], list)
                or any(not isinstance(x, str) for x in _sec["to"])):
            raise ConfigError("not_string_list:alerting.email.to")
    storage = _section(root, "storage")
    _raw = _bool(storage.get("raw_retention_enabled"),
                 "storage.raw_retention_enabled")
    if _raw and not protected:
        raise ConfigError("invariant_raw_retention_in_editable_json")
    for _k, _lo, _hi in (("hot_retention_days", 30, 90),
                         ("incident_retention_days", 1, 365),
                         ("raw_retention_days", 0, 90),
                         ("max_database_mb", 1, 1048576)):
        if _k in storage:
            _v = storage[_k]
            if not isinstance(_v, int) or isinstance(_v, bool) \
                    or not _lo <= _v <= _hi:
                raise ConfigError(f"invariant_{_k}:{_v!r}")
    _str(storage.get("database_path"), "storage.database_path")
    _str(storage.get("evidence_path"), "storage.evidence_path")
    privacy = _section(root, "privacy")
    if privacy.get("collect_message_content", False) is not False or \
            privacy.get("collect_screen_or_keystrokes", False) is not False or \
            privacy.get("redact_secrets", True) is not True:
        raise ConfigError("invariant_privacy_constants")
    _str(privacy.get("redaction_patterns_path"),
         "privacy.redaction_patterns_path")
    host = _section(root, "host")
    for _k in ("display_name", "host_id", "timezone"):
        _str(host.get(_k), f"host.{_k}")
    if host.get("platform", "auto") not in ("auto", "linux", "macos", "windows"):
        raise ConfigError("bad_host_platform")
    if host.get("tier", "single_host") not in \
            ("single_host", "soho_agent", "soho_collector"):
        raise ConfigError("bad_host_tier")
    detection = _section(root, "detection")
    _str(detection.get("rules_path"), "detection.rules_path")
    for _k in ("baseline_days", "incident_score", "minimum_alert_score"):
        if _k in detection and (not isinstance(detection[_k], int)
                                or isinstance(detection[_k], bool)
                                or detection[_k] < 0):
            raise ConfigError(f"bad_detection_{_k}")
    collectors = _section(root, "collectors")
    for _name, _sec in collectors.items():
        if not isinstance(_sec, dict):
            raise ConfigError(f"not_object:collectors.{_name}")
        _bool(_sec.get("enabled"), f"collectors.{_name}.enabled", True)
    _exec = collectors.get("execution", {})
    if _exec.get("capture_command_line", "redacted") not in \
            ("redacted", "off", "none"):
        raise ConfigError("invariant_capture_command_line")
    return Config(
        raw=root, mode=mode,
        auto_block_enabled=auto_enabled,
        ttl_seconds=ttl, max_active_blocks=max_active,
        allowlist=allowlist,
        protected_extra=_cidrs(ab.get("protected_cidrs", []), "protected_cidrs"),
        ai_enabled=_bool(ai.get("enabled"), "ai_triage.enabled"),
        generation=generation,
    )


def parse(text: str, generation: int = 0) -> Config:
    if not isinstance(text, str):
        raise ConfigError("config_not_text")
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicates)
    except json.JSONDecodeError as e:
        raise ConfigError(f"bad_json:{e.msg}") from None
    except (TypeError, ValueError, RecursionError):
        raise ConfigError("bad_json") from None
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
