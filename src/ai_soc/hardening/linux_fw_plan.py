# SPDX-License-Identifier: AGPL-3.0-only
"""V9 shared plan type for firewalld/UFW builders: argv data only.

Neither backend module executes anything.  A plan is an argv tuple for a
future, separately authorised executor (never a shell string).  Peer/TTL/
port validation is reused from the V8 nftables planner so protected,
mapped, zone-id, CIDR, multicast/broadcast and leading-dash inputs are
refused identically on every Linux backend.

Forbidden in every plan (constructor-enforced): permanent/persistent
writes, reload/reset/disable/flush/panic operations that could wipe or
resurrect rules outside the agent's own single-peer rules.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .nftables_plan import NftPlanError, validate_peer, validate_port, validate_ttl

__all__ = ["FwPlanError", "FwCommandPlan", "peer", "ttl", "port", "gate",
           "MAX_TTL"]

MAX_TTL = 300
FLAG = "cap.linux.firewalld_ufw_enforce"

_BACKEND_BINARIES = {"firewalld": "firewall-cmd", "ufw": "ufw"}
# Tokens that must never appear in any V9 plan argv (exact token match).
_FORBIDDEN = frozenset({
    "--permanent", "--reload", "--complete-reload",
    "--runtime-to-permanent", "--panic-on", "--panic-off",
    "reset", "disable", "enable", "flush", "allow", "route", "reload",
    "--force", "default", "app",
})


class FwPlanError(ValueError):
    pass


@dataclass(frozen=True)
class FwCommandPlan:
    """One non-executing argv plan for exactly one backend.

    ``supervised_expiry_seconds``/``requires_supervised_expiry`` mark
    backends with no native TTL (UFW): the executor/actuator must persist
    and supervise removal by that deadline (incl. boot cleanup) before
    any apply; the planner itself schedules and executes nothing.
    """

    backend: str
    purpose: str
    argv: tuple
    dry_run: bool = True
    executes: bool = False
    on_error: str = "fail"
    supervised_expiry_seconds: Optional[int] = None
    requires_supervised_expiry: bool = False

    def __post_init__(self):
        if self.backend not in _BACKEND_BINARIES:
            raise FwPlanError("bad_backend")
        if not isinstance(self.argv, tuple) or not self.argv:
            raise FwPlanError("bad_argv")
        if not all(isinstance(a, str) and a for a in self.argv):
            raise FwPlanError("bad_argv")
        if self.argv[0] != _BACKEND_BINARIES[self.backend]:
            raise FwPlanError("bad_argv")
        if any(a in _FORBIDDEN for a in self.argv):
            raise FwPlanError("forbidden_operation")
        if self.executes:
            raise FwPlanError("planner_never_executes")
        if self.dry_run is not True:
            # Every V9 plan is dry-run data (executes=False) even when
            # mode="enforce" was requested and refused/qualified: only a
            # future separately authorised executor may act on it.
            raise FwPlanError("planner_dry_run_only")
        if self.on_error not in ("fail", "noop_if_enoent"):
            raise FwPlanError("bad_on_error")
        if self.requires_supervised_expiry:
            if (not isinstance(self.supervised_expiry_seconds, int)
                    or isinstance(self.supervised_expiry_seconds, bool)
                    or not 1 <= self.supervised_expiry_seconds <= MAX_TTL):
                raise FwPlanError("bad_supervised_expiry")
        elif self.supervised_expiry_seconds is not None:
            raise FwPlanError("bad_supervised_expiry")


def peer(value, extra_protected=()):
    """V8 strict single-peer validation, re-raised as FwPlanError."""
    try:
        return validate_peer(value, extra_protected)
    except NftPlanError as exc:
        raise FwPlanError(str(exc)) from None


def ttl(value):
    try:
        return validate_ttl(value)
    except NftPlanError as exc:
        raise FwPlanError(str(exc)) from None


def port(value):
    try:
        return validate_port(value)
    except NftPlanError as exc:
        raise FwPlanError(str(exc)) from None


def gate(mode):
    """Enforce plans refused while the V9 flag is off (each backend
    separately; one backend passing never qualifies the other)."""
    if mode not in ("dry_run", "enforce"):
        raise FwPlanError("bad_mode")
    if mode == "enforce":
        from ai_soc.collectors.registry import capability_enabled

        if not capability_enabled(FLAG):
            raise FwPlanError("refused_backend_unqualified")
