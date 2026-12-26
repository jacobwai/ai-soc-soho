# SPDX-License-Identifier: AGPL-3.0-only
"""V9 firewalld command-plan builder: argv data only, no execution.

Runtime-only by construction: ``--permanent`` is forbidden in every
plan, so agent rules never persist across reboot and a firewalld reload
drops (never resurrects) them -- the executor must detect that loss via
the query/reconcile plans, not silently re-apply.  One single-peer
rich rule in the default zone with a native ``--timeout`` (1-300s),
exact argv ``firewall-cmd --add-rich-rule=<rule> --timeout=<seconds>``
(no ``--zone`` token: the default zone is implicit, never caller
input).

Default-zone gate (executor/VM VERIFY, documented here because the
pure planner cannot observe host state): before any apply the
executor must run the setup queries (``--state``,
``--get-default-zone``, ``--get-active-zones``,
``--list-rich-rules``) and prove the default zone is an active zone
carrying the protected service's interface/source traffic.  If the
default zone is not active, the service sits in another zone, or
that cannot be proven, the executor must refuse and this backend
stays NO-GO -- it must never guess a ``--zone``.  Re-check after
reload/interface/zone changes; a changed default zone invalidates
prior qualification until re-proven.

Enforce plans are refused while ``cap.linux.firewalld_ufw_enforce``
is off (VERIFY V9, firewalld separately from UFW).  Removal/rollback
planning is never capability-gated (Contract 7; a Gemini QA
suggestion to gate removal was rejected), but executes nothing here.
Every plan is dry-run data (``executes=False``).
"""
from __future__ import annotations

from .linux_fw_plan import FwCommandPlan, FwPlanError, gate
from .linux_fw_plan import peer as _peer, port as _port, ttl as _ttl

__all__ = ["FwPlanError", "setup_plan", "apply_plan", "refresh_plan",
           "remove_plan", "verify_plan", "rollback_plan", "query_plan",
           "reconcile_plan"]


def _rich_rule(ip, svc_port=None) -> str:
    family = "ipv4" if ip.version == 4 else "ipv6"
    rule = f'rule family="{family}" source address="{ip}"'
    if svc_port is not None:
        rule += f' port port="{svc_port}" protocol="tcp"'
    return rule + " drop"


def _plan(purpose, *args, on_error="fail"):
    return FwCommandPlan("firewalld", purpose,
                         ("firewall-cmd",) + args, on_error=on_error)


def setup_plan(*, mode="dry_run"):
    """Read-only preconditions only; firewalld needs no agent setup."""
    gate(mode)
    return [_plan("state", "--state"),
            _plan("get_default_zone", "--get-default-zone"),
            _plan("get_active_zones", "--get-active-zones"),
            _plan("list_rich_rules", "--list-rich-rules")]


def apply_plan(peer_value, ttl_value, *, port=None, mode="dry_run",
               extra_protected=()):
    gate(mode)
    ip = _peer(peer_value, extra_protected)
    seconds = _ttl(ttl_value)
    svc_port = _port(port)
    return _plan("apply_runtime_rich_rule_timeout",
                 f"--add-rich-rule={_rich_rule(ip, svc_port)}",
                 f"--timeout={seconds}")


def refresh_plan(peer_value, ttl_value, *, port=None, mode="dry_run",
                 extra_protected=()):
    """Refresh = remove-then-add; re-adding may not extend the timeout.
    Planner does not authorise renewal (lifecycle/policy re-derives)."""
    gate(mode)
    ip = _peer(peer_value, extra_protected)
    seconds = _ttl(ttl_value)
    svc_port = _port(port)
    rule = _rich_rule(ip, svc_port)
    return [
        _plan("refresh_remove_first", f"--remove-rich-rule={rule}",
              on_error="noop_if_enoent"),
        _plan("refresh_add_runtime_rich_rule_timeout",
              f"--add-rich-rule={rule}", f"--timeout={seconds}"),
    ]


def remove_plan(peer_value, *, port=None, mode="dry_run", extra_protected=()):
    # Removal never capability-gated; exact own rich rule only.
    if mode not in ("dry_run", "enforce"):
        raise FwPlanError("bad_mode")
    ip = _peer(peer_value, extra_protected)
    svc_port = _port(port)
    return _plan("remove_rich_rule",
                 f"--remove-rich-rule={_rich_rule(ip, svc_port)}",
                 on_error="noop_if_enoent")


def verify_plan():
    return setup_plan()


def query_plan(peer_value, *, port=None, extra_protected=()):
    """Exact read-only query for one own rich rule (default zone).

    ``firewall-cmd --query-rich-rule=<exact rule>`` -- no timeout, no
    zone token.  The executor uses the exit status to reconcile
    recorded blocks against live runtime state (e.g. after a reload
    dropped them); a missing rule is reported, never silently
    re-applied.  Query planning is never capability-gated.
    """
    ip = _peer(peer_value, extra_protected)
    svc_port = _port(port)
    return _plan("query_rich_rule",
                 f"--query-rich-rule={_rich_rule(ip, svc_port)}")


def reconcile_plan(peers=(), *, port=None):
    """Pure query-reconcile plans for recorded peers, de-duplicated.

    One exact :func:`query_plan` per distinct recorded peer, for the
    executor to compare trusted records with live runtime rules
    after reload/reboot/zone change.  Produces no apply/remove
    plans: loss detection must surface to lifecycle/policy, which
    re-derives evidence before any re-apply.  Empty record = no
    plans.  Never capability-gated; executes nothing.
    """
    svc_port = _port(port)
    plans, seen = [], set()
    for peer_value in peers or ():
        ip = _peer(peer_value)
        if str(ip) in seen:
            continue
        seen.add(str(ip))
        plans.append(query_plan(str(ip), port=svc_port))
    return plans


def rollback_plan(peers=(), *, port=None):
    """Remove each named own rich rule; never reload/permanent/wipe.

    ``peers`` comes from the actuator's trusted records (or exact-form
    matching of ``--list-rich-rules`` output), never from log text.
    Empty means nothing of ours is recorded: no plans, no broad wipe.
    """
    svc_port = _port(port)
    plans, seen = [], set()
    for peer_value in peers or ():
        ip = _peer(peer_value)
        if str(ip) in seen:
            continue
        seen.add(str(ip))
        plans.append(_plan("rollback_remove_rich_rule",
                           f"--remove-rich-rule={_rich_rule(ip, svc_port)}",
                           on_error="noop_if_enoent"))
    return plans
