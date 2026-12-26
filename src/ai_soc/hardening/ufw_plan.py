# SPDX-License-Identifier: AGPL-3.0-only
"""V9 UFW command-plan builder: argv data only, no execution.

UFW has **no native TTL/expiry** and its rules **persist across
reboot**.  Every apply plan therefore carries
``requires_supervised_expiry=True`` with the deadline in seconds: a
future actuator must persist the removal intent and guarantee
supervised expiry (watchdog + boot cleanup before the block can
outlive its deadline, incl. agent death) *before* applying, or this
backend stays NO-GO.  The planner schedules and executes nothing.

Persist-before-apply contract for the future actuator: build a
:class:`LeaseRecord`, durably persist it (fsync / committed
transaction) *before* executing the apply plan, and only then apply.
On boot/startup and on every watchdog tick, run
:func:`reconcile_plan` over the persisted leases *before* accepting
new applies, so an overdue lease left by a crash/reboot is removed
first.  A lease whose apply may or may not have happened is safe:
removal is delete-by-exact-specification with ENOENT as a no-op.

Rules are single-peer, inserted at position 1 so an earlier broad
allow cannot shadow the deny, tagged with a deterministic unique
comment that includes the peer (and service port, or ``any``):
``ai-soc-owned:<peer>:<port|any>``.  Delete/refresh/rollback plans
carry the exact rule specification *and* that exact comment, so an
operator's own identical deny rule (no/different comment) is never
the one deleted.  ``reset``/``disable``/``reload``/``allow``/
``--force`` are forbidden in every plan; removal deletes by exact
rule specification (never by shifting rule number).

Removal is **never capability-gated** (Contract 7): a Gemini QA
suggestion to gate removal behind the enforce flag was rejected --
expiry/rollback/break-glass must keep working with the flag off,
the agent degraded, or the backend disqualified.  IPv6 peers
additionally require UFW IPv6 enabled on the exact build (verify
step), else NO-GO for v6.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Optional

from .linux_fw_plan import FwCommandPlan, FwPlanError, gate
from .linux_fw_plan import peer as _peer, port as _port, ttl as _ttl

__all__ = ["FwPlanError", "setup_plan", "apply_plan", "refresh_plan",
           "remove_plan", "verify_plan", "rollback_plan", "COMMENT",
           "comment_for", "LeaseRecord", "reconcile_plan"]

COMMENT = "ai-soc-owned"


def comment_for(peer_value, port=None) -> str:
    """Deterministic unique own-rule comment including the peer."""
    ip = _peer(peer_value)
    svc_port = _port(port)
    return f"{COMMENT}:{ip}:{svc_port if svc_port is not None else 'any'}"


def _rule_args(ip, svc_port=None):
    args = ["deny", "in", "from", str(ip), "to", "any"]
    if svc_port is not None:
        args += ["port", str(svc_port), "proto", "tcp"]
    # Exact spec + exact unique comment, for apply and delete alike.
    args += ["comment", comment_for(str(ip), svc_port)]
    return args


def _plan(purpose, *args, on_error="fail", supervised=None):
    return FwCommandPlan(
        "ufw", purpose, ("ufw",) + args, on_error=on_error,
        supervised_expiry_seconds=supervised,
        requires_supervised_expiry=supervised is not None)


def setup_plan(*, mode="dry_run"):
    """Read-only preconditions only; never enable/disable/reset UFW."""
    gate(mode)
    return [_plan("status_verbose", "status", "verbose"),
            _plan("status_numbered", "status", "numbered")]


def apply_plan(peer_value, ttl_value, *, port=None, mode="dry_run",
               extra_protected=()):
    gate(mode)
    ip = _peer(peer_value, extra_protected)
    seconds = _ttl(ttl_value)
    svc_port = _port(port)
    return _plan("apply_deny_in_supervised_expiry",
                 "insert", "1", *_rule_args(ip, svc_port),
                 supervised=seconds)


def refresh_plan(peer_value, ttl_value, *, port=None, mode="dry_run",
                 extra_protected=()):
    """Refresh = delete-then-insert with a new supervised deadline.
    Planner does not authorise renewal (lifecycle/policy re-derives).
    The replacement lease must be persisted before the insert runs."""
    gate(mode)
    ip = _peer(peer_value, extra_protected)
    seconds = _ttl(ttl_value)
    svc_port = _port(port)
    return [
        _plan("refresh_delete_first", "delete", *_rule_args(ip, svc_port),
              on_error="noop_if_enoent"),
        _plan("refresh_insert_deny_supervised_expiry",
              "insert", "1", *_rule_args(ip, svc_port),
              supervised=seconds),
    ]


def remove_plan(peer_value, *, port=None, mode="dry_run", extra_protected=()):
    # Removal never capability-gated (Contract 7); exact own rule
    # specification + unique comment only, ENOENT is a no-op.
    if mode not in ("dry_run", "enforce"):
        raise FwPlanError("bad_mode")
    ip = _peer(peer_value, extra_protected)
    svc_port = _port(port)
    return _plan("remove_deny_rule", "delete", *_rule_args(ip, svc_port),
                 on_error="noop_if_enoent")


def verify_plan():
    return setup_plan()


def rollback_plan(peers=(), *, port=None):
    """Delete each named own deny rule; never reset/disable/reload.

    ``peers`` comes from the actuator's trusted records (or rules
    carrying an ``ai-soc-owned:<peer>:<port>`` comment), never from
    log text.  Empty means nothing of ours is recorded: no plans,
    no broad wipe.  Duplicate peers are de-duplicated.
    """
    svc_port = _port(port)
    plans, seen = [], set()
    for peer_value in peers or ():
        ip = _peer(peer_value)
        if str(ip) in seen:
            continue
        seen.add(str(ip))
        plans.append(_plan("rollback_delete_deny_rule",
                           "delete", *_rule_args(ip, svc_port),
                           on_error="noop_if_enoent"))
    return plans


@dataclass(frozen=True)
class LeaseRecord:
    """Persisted supervised-expiry lease for one UFW deny rule.

    Pure data: the future actuator persists this record durably
    *before* executing the apply plan (persist-before-apply), so a
    crash between firewall write and result recording still leaves
    an overdue lease that boot/watchdog reconciliation removes.
    ``expires_at`` is wall-clock epoch seconds (the deadline that
    must survive reboot); the actuator additionally tracks a
    monotonic deadline in-process and removes on whichever fires
    first.  Construction validates peer/port/comment consistency,
    so a tampered or mismatched record fails closed instead of
    deleting some other rule.
    """

    peer: str
    expires_at: float
    port: Optional[int] = None
    comment: str = ""

    def __post_init__(self):
        ip = _peer(self.peer)
        if str(ip) != self.peer:
            raise FwPlanError("bad_lease_peer")
        svc_port = _port(self.port)
        expected = comment_for(self.peer, svc_port)
        if self.comment and self.comment != expected:
            raise FwPlanError("bad_lease_comment")
        object.__setattr__(self, "comment", expected)
        if (isinstance(self.expires_at, bool)
                or not isinstance(self.expires_at, (int, float))
                or not math.isfinite(self.expires_at)
                or self.expires_at <= 0):
            raise FwPlanError("bad_lease_expiry")

    @classmethod
    def from_apply(cls, peer_value, ttl_value, *, now, port=None,
                   extra_protected=()):
        """Lease for an apply plan: deadline = ``now`` + TTL seconds."""
        ip = _peer(peer_value, extra_protected)
        seconds = _ttl(ttl_value)
        if (isinstance(now, bool) or not isinstance(now, (int, float))
                or not math.isfinite(now) or now <= 0):
            raise FwPlanError("bad_lease_now")
        return cls(peer=str(ip), expires_at=float(now) + seconds,
                   port=_port(port))

    @property
    def key(self):
        """De-duplication identity: one lease per peer+port rule."""
        return (self.peer, self.port, self.comment)


def reconcile_plan(leases, *, now):
    """Pure reconcile planner over persisted leases.

    Returns delete-by-exact-spec+comment plans for every *overdue*
    lease (``expires_at <= now``), de-duplicated by peer+port
    keeping the earliest deadline.  Live leases produce no plans
    (never silently re-applied).  Removal planning is never
    capability-gated, and every returned plan is dry-run data
    (``executes=False``) for the actuator/watchdog to run first on
    boot and on each tick.  Malformed lease entries fail closed.
    """
    if (isinstance(now, bool) or not isinstance(now, (int, float))
            or not math.isfinite(now)):
        raise FwPlanError("bad_reconcile_now")
    earliest = {}
    for lease in leases or ():
        if not isinstance(lease, LeaseRecord):
            raise FwPlanError("bad_lease_record")
        # Re-validate: a record reconstructed from storage must still
        # match its deterministic comment before it can name a rule.
        LeaseRecord(peer=lease.peer, expires_at=lease.expires_at,
                    port=lease.port, comment=lease.comment)
        if lease.key not in earliest or \
                lease.expires_at < earliest[lease.key].expires_at:
            earliest[lease.key] = lease
    plans = []
    for lease in sorted(earliest.values(),
                        key=lambda item: (item.expires_at, item.peer,
                                          item.port or 0)):
        if lease.expires_at <= now:
            plans.append(_plan(
                "reconcile_remove_overdue_lease", "delete",
                *_rule_args(_peer(lease.peer), lease.port),
                on_error="noop_if_enoent"))
    return plans
