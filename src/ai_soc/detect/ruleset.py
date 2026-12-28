# SPDX-License-Identifier: AGPL-3.0-only
"""Strict, versioned detection-ruleset loader (fixes D2).

The shipped example is actually opened and validated.  Unknown fields,
unknown lanes/groupings, duplicate ids and malformed bounds fail loudly
at startup instead of being silently ignored.  A rule may ask for the
``block_candidate`` lane, but the engine downgrades it to ``alert``
unless every evidence event is independently block-eligible; loading a
rule never enables enforcement.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1"
LANES = frozenset({"alert", "block_candidate"})
SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})
GROUP_FIELDS = frozenset({"peer_ip", "target_user", "actor_user",
                          "local_port", "event_type", "source_id", "host_id"})
OUTCOMES = frozenset({"success", "failure", "denied", "unknown"})
_TOP = {"schema_version", "rules"}
_RULE = {"id", "title", "description", "enabled", "severity", "score",
         "event_types", "outcomes", "threshold", "window_seconds",
         "group_by", "lane", "cooldown_seconds", "mitre_attack"}
_ID = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,79}$")
_EVENT = re.compile(r"^[a-z][a-z0-9_]{0,79}$")


class RulesetError(ValueError):
    """Ruleset rejected; message is a stable reason code."""


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    title: str
    event_types: tuple[str, ...]
    threshold: int
    window_seconds: int
    severity: str = "medium"
    score: int = 50
    outcomes: tuple[str, ...] = ()
    group_by: tuple[str, ...] = ("peer_ip", "local_port")
    lane: str = "alert"
    cooldown_seconds: int = 900
    enabled: bool = True
    description: str = ""
    mitre_attack: tuple[str, ...] = ()


@dataclass(frozen=True)
class Ruleset:
    rules: tuple[DetectionRule, ...]
    schema_version: str = SCHEMA_VERSION
    source: str = "<memory>"

    @property
    def enabled_rules(self) -> tuple[DetectionRule, ...]:
        return tuple(r for r in self.rules if r.enabled)

    @property
    def max_window_seconds(self) -> int:
        return max((r.window_seconds for r in self.enabled_rules), default=0)


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise RulesetError(f"duplicate_key:{key}")
        out[key] = value
    return out


def _closed(obj: Any, allowed: set[str], where: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise RulesetError(f"not_object:{where}")
    unknown = set(obj) - allowed
    if unknown:
        raise RulesetError(f"unknown_key:{where}.{sorted(unknown)[0]}")
    return obj


def _str_list(value: Any, where: str, *, pattern: re.Pattern | None = None,
              allowed: frozenset[str] | None = None,
              allow_empty: bool = False) -> tuple[str, ...]:
    if not isinstance(value, list) or (not value and not allow_empty):
        raise RulesetError(f"not_nonempty_list:{where}")
    if any(not isinstance(x, str) or not x for x in value):
        raise RulesetError(f"not_string_list:{where}")
    if len(set(value)) != len(value):
        raise RulesetError(f"duplicate_value:{where}")
    for item in value:
        if pattern is not None and not pattern.match(item):
            raise RulesetError(f"bad_value:{where}:{item}")
        if allowed is not None and item not in allowed:
            raise RulesetError(f"unknown_value:{where}:{item}")
    return tuple(value)


def _int(value: Any, where: str, lo: int, hi: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) \
            or not lo <= value <= hi:
        raise RulesetError(f"bad_int:{where}")
    return value


def _str(value: Any, where: str, default: str = "", *, required: bool = False) -> str:
    if value is None:
        if required:
            raise RulesetError(f"missing:{where}")
        return default
    if not isinstance(value, str) or (required and not value.strip()):
        raise RulesetError(f"not_string:{where}")
    if len(value) > 2000:
        raise RulesetError(f"too_long:{where}")
    return value


def parse_ruleset(data: Any, *, source: str = "<memory>") -> Ruleset:
    root = _closed(data, _TOP, "$")
    if root.get("schema_version") != SCHEMA_VERSION:
        raise RulesetError("bad_schema_version")
    raw_rules = root.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise RulesetError("rules_not_nonempty_list")
    if len(raw_rules) > 500:
        raise RulesetError("too_many_rules")
    rules: list[DetectionRule] = []
    seen: set[str] = set()
    for index, raw in enumerate(raw_rules):
        where = f"rules[{index}]"
        obj = _closed(raw, _RULE, where)
        rule_id = _str(obj.get("id"), f"{where}.id", required=True)
        if not _ID.match(rule_id):
            raise RulesetError(f"bad_rule_id:{rule_id}")
        if rule_id in seen:
            raise RulesetError(f"duplicate_rule_id:{rule_id}")
        seen.add(rule_id)
        severity = _str(obj.get("severity"), f"{where}.severity", "medium")
        if severity not in SEVERITIES:
            raise RulesetError(f"bad_severity:{severity}")
        lane = _str(obj.get("lane"), f"{where}.lane", "alert")
        if lane not in LANES:
            raise RulesetError(f"bad_lane:{lane}")
        enabled = obj.get("enabled", True)
        if not isinstance(enabled, bool):
            raise RulesetError(f"not_bool:{where}.enabled")
        rules.append(DetectionRule(
            rule_id=rule_id,
            title=_str(obj.get("title"), f"{where}.title", rule_id),
            description=_str(obj.get("description"), f"{where}.description"),
            enabled=enabled,
            severity=severity,
            score=_int(obj.get("score", 50), f"{where}.score", 0, 100),
            event_types=_str_list(obj.get("event_types"),
                                  f"{where}.event_types", pattern=_EVENT),
            outcomes=_str_list(obj.get("outcomes", []), f"{where}.outcomes",
                               allowed=OUTCOMES, allow_empty=True),
            threshold=_int(obj.get("threshold"), f"{where}.threshold", 1, 100000),
            window_seconds=_int(obj.get("window_seconds"),
                                f"{where}.window_seconds", 1, 7 * 86400),
            group_by=_str_list(obj.get("group_by", ["peer_ip", "local_port"]),
                               f"{where}.group_by", allowed=GROUP_FIELDS),
            lane=lane,
            cooldown_seconds=_int(obj.get("cooldown_seconds", 900),
                                  f"{where}.cooldown_seconds", 0, 30 * 86400),
            mitre_attack=_str_list(obj.get("mitre_attack", []),
                                   f"{where}.mitre_attack", allow_empty=True),
        ))
    return Ruleset(tuple(rules), source=source)


def load_ruleset(path: str | Path) -> Ruleset:
    """Open and validate a ruleset file.  Missing/bad files fail loudly."""
    p = Path(path)
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise RulesetError(f"ruleset_unreadable:{p}:{exc.strerror or exc}") from None
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicates)
    except RulesetError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise RulesetError(f"ruleset_bad_json:{p}") from exc
    return parse_ruleset(data, source=str(p))
