# SPDX-License-Identifier: AGPL-3.0-only
"""V8 nftables command-plan builder: argv/payload data only, no execution.

The planner never imports subprocess/os execution helpers and never runs
nft.  Mutating setup/apply/remove/refresh operations are represented as a
single atomic ``nft -f -`` transaction plan: argv is a tuple and the nft
syntax is carried separately as ``stdin_payload`` for a future, separately
authorised executor to feed on stdin (never through a shell).

Table/set/chain names are hard-coded constants, never caller input.
``flush ruleset`` (and any ``flush`` token) is forbidden in every plan.
Enforce plans are refused while ``cap.linux.nftables_enforce`` is off
(VERIFY V8); removal/rollback planning is never capability-gated (G5),
but this module still executes nothing.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Iterable, Optional

# Hard-coded object names: deliberately not parameters anywhere.
FAMILY = "inet"
TABLE = "ai_soc"
SET4 = "blocked4"
SET6 = "blocked6"
CHAIN = "input_guard"
MAX_TTL = 300

__all__ = [
    "FAMILY", "TABLE", "SET4", "SET6", "CHAIN", "MAX_TTL",
    "CommandPlan", "NftPlanError", "setup_plan", "apply_plan",
    "refresh_plan", "remove_plan", "verify_plan", "rollback_plan",
    "check_plan", "validate_peer", "validate_ttl", "validate_port",
]


class NftPlanError(ValueError):
    pass


@dataclass(frozen=True)
class CommandPlan:
    """One non-executing plan: argv tuple plus optional stdin payload.

    ``executes`` is always False; there is intentionally no render-to-shell
    helper.  ``on_error`` is executor metadata (e.g. ENOENT is a no-op for
    the delete half of a TTL refresh), not something this module acts on.
    """

    purpose: str
    argv: tuple
    stdin_payload: Optional[str] = None
    dry_run: bool = True
    executes: bool = False
    on_error: str = "fail"

    def __post_init__(self):
        if not isinstance(self.argv, tuple) or not self.argv:
            raise NftPlanError("bad_argv")
        if not all(isinstance(a, str) and a for a in self.argv):
            raise NftPlanError("bad_argv")
        if self.argv[0] != "nft":
            raise NftPlanError("bad_argv")
        if "flush" in self.argv:
            raise NftPlanError("flush_forbidden")
        if self.stdin_payload is not None:
            if not isinstance(self.stdin_payload, str):
                raise NftPlanError("bad_payload")
            if "flush" in self.stdin_payload.split():
                raise NftPlanError("flush_forbidden")
            # Payloads may only reference the hard-coded own table.
            if TABLE not in self.stdin_payload:
                raise NftPlanError("bad_payload")
        if self.executes:
            raise NftPlanError("planner_never_executes")
        if self.on_error not in ("fail", "noop_if_enoent"):
            raise NftPlanError("bad_on_error")


def _parse_ip(value, *, what="peer"):
    """Strict single-address parse: no zone, prefix, dash or whitespace."""
    if not isinstance(value, str) or not value:
        raise NftPlanError(f"bad_{what}")
    if value != value.strip() or any(c.isspace() for c in value):
        raise NftPlanError(f"bad_{what}")
    if value.startswith("-"):
        raise NftPlanError(f"bad_{what}_leading_dash")
    if "%" in value:  # IPv6 zone id: interface-scoped, never a peer identity
        raise NftPlanError(f"bad_{what}_zone")
    if "/" in value:  # CIDR/prefix (incl. /0) is not a single peer
        raise NftPlanError(f"bad_{what}_prefix")
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        # Includes IPv4 leading-zero forms (e.g. 203.000.113.009),
        # which some parsers historically read as octal.
        raise NftPlanError(f"bad_{what}") from None
    if value != str(ip):
        # Non-canonical spellings (expanded/upper-case IPv6, etc.) are
        # refused so one peer has exactly one textual identity in
        # plans, comments, lease records and audit logs.
        raise NftPlanError(f"bad_{what}_noncanonical")
    return ip


def _is_protected(ip) -> bool:
    from ai_soc.config import PROTECTED_NETWORKS

    # IPv4-mapped IPv6 is refused outright (mapped form must not smuggle a
    # protected -- or any -- IPv4 peer past the v6 set / trust checks).
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return True
    if ip.is_unspecified or ip.is_multicast or ip.is_loopback:
        return True
    if isinstance(ip, ipaddress.IPv4Address) and str(ip) == "255.255.255.255":
        return True  # limited broadcast
    if any(ip.version == n.version and ip in n for n in PROTECTED_NETWORKS):
        return True
    if isinstance(ip, ipaddress.IPv6Address):
        net = ipaddress.ip_network(f"{ip}/64", strict=False)
        if any(n.version == 6 and net.overlaps(n) for n in PROTECTED_NETWORKS):
            return True
    return False


def _peer(peer, extra_protected: Iterable = ()):
    """Validate peer plus caller-supplied local gateway/DNS/local addrs.

    ``extra_protected`` is how the (future) actuator passes the host's own
    addresses, default gateway(s) and DNS resolver(s): a peer equal to any
    of them is refused.  Entries are validated with the same strict parser
    (mapped entries compare by their embedded IPv4 as well).
    """
    ip = _parse_ip(peer)
    if _is_protected(ip):
        raise NftPlanError("refused_protected")
    for entry in extra_protected or ():
        other = _parse_ip(entry, what="protected_input")
        candidates = {other}
        if isinstance(other, ipaddress.IPv6Address) and other.ipv4_mapped:
            candidates.add(other.ipv4_mapped)
        if ip in candidates:
            raise NftPlanError("refused_protected_local")
    return ip


def _ttl(ttl):
    if not isinstance(ttl, int) or isinstance(ttl, bool) or not 1 <= ttl <= MAX_TTL:
        raise NftPlanError("bad_ttl")
    return ttl


def _port(port):
    if port is None:
        return None
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise NftPlanError("bad_port")
    return port


# Public aliases so V9 firewalld/UFW planners reuse identical validation.
validate_peer = _peer
validate_ttl = _ttl
validate_port = _port


def _gate(mode):
    if mode not in ("dry_run", "enforce"):
        raise NftPlanError("bad_mode")
    if mode == "enforce":
        from ai_soc.collectors.registry import capability_enabled

        if not capability_enabled("cap.linux.nftables_enforce"):
            raise NftPlanError("refused_backend_unqualified")


def _atomic(purpose: str, payload: str, *, on_error: str = "fail") -> CommandPlan:
    """Single atomic transaction: nft -f - with payload on stdin."""
    return CommandPlan(purpose, ("nft", "-f", "-"),
                       stdin_payload=payload, on_error=on_error)


_SETUP_PAYLOAD = f"""\
add table {FAMILY} {TABLE}
add set {FAMILY} {TABLE} {SET4} {{ type ipv4_addr; flags interval, timeout; }}
add set {FAMILY} {TABLE} {SET6} {{ type ipv6_addr; flags interval, timeout; }}
add chain {FAMILY} {TABLE} {CHAIN} {{ type filter hook input priority -10; policy accept; }}
add rule {FAMILY} {TABLE} {CHAIN} ip saddr @{SET4} counter drop comment "ai-soc-owned"
add rule {FAMILY} {TABLE} {CHAIN} ip6 saddr @{SET6} counter drop comment "ai-soc-owned"
"""


def setup_plan(*, mode="dry_run"):
    """One atomic setup transaction (separate v4/v6 interval+timeout sets)."""
    _gate(mode)
    return [_atomic("setup_atomic", _SETUP_PAYLOAD)]


def _set_for(ip) -> str:
    return SET4 if ip.version == 4 else SET6


def apply_plan(peer, ttl, *, port=None, mode="dry_run", extra_protected=()):
    _gate(mode)
    ip = _peer(peer, extra_protected)
    ttl = _ttl(ttl)
    _port(port)  # validated; service scoping is not in the element plan
    payload = (f"add element {FAMILY} {TABLE} {_set_for(ip)} "
               f"{{ {ip} timeout {ttl}s }}\n")
    return _atomic("apply_timed_element", payload)


def refresh_plan(peer, ttl, *, port=None, mode="dry_run", extra_protected=()):
    """TTL refresh = delete-then-add, delete ENOENT is a no-op.

    nftables does not reliably extend an existing timed element in place,
    so refresh is planned as two atomic transactions.  This planner does
    not authorise renewal: budget/cooldown/evidence re-derivation remains
    the lifecycle/policy layer's job before any executor runs these.
    """
    _gate(mode)
    ip = _peer(peer, extra_protected)
    ttl = _ttl(ttl)
    _port(port)
    s = _set_for(ip)
    return [
        _atomic("refresh_delete_first",
                f"delete element {FAMILY} {TABLE} {s} {{ {ip} }}\n",
                on_error="noop_if_enoent"),
        _atomic("refresh_add_timed_element",
                f"add element {FAMILY} {TABLE} {s} {{ {ip} timeout {ttl}s }}\n"),
    ]


def remove_plan(peer, *, mode="dry_run", extra_protected=()):
    # Removal planning never gated by capability/mode (G5); still no
    # execution here, and protected peers are still refused as inputs.
    if mode not in ("dry_run", "enforce"):
        raise NftPlanError("bad_mode")
    ip = _peer(peer, extra_protected)
    return _atomic("remove_element",
                   f"delete element {FAMILY} {TABLE} {_set_for(ip)} {{ {ip} }}\n",
                   on_error="noop_if_enoent")


def verify_plan():
    return [
        CommandPlan("list_table", ("nft", "-j", "list", "table", FAMILY, TABLE)),
        CommandPlan("list_set4", ("nft", "-j", "list", "set", FAMILY, TABLE, SET4)),
        CommandPlan("list_set6", ("nft", "-j", "list", "set", FAMILY, TABLE, SET6)),
    ]


def rollback_plan():
    """Destroy agent-owned table only; never flush ruleset.

    ``destroy`` is the idempotent teardown (no error if the table is
    already absent on nftables versions that support it -- VM VERIFY must
    confirm for the exact build).
    """
    return [_atomic("rollback_destroy_own_table",
                    f"destroy table {FAMILY} {TABLE}\n",
                    on_error="noop_if_enoent")]


def check_plan(*, mode="dry_run"):
    """Syntax-check the setup payload without applying it (nft -c -f -)."""
    _gate(mode)
    return CommandPlan("check_syntax_only", ("nft", "-c", "-f", "-"),
                       stdin_payload=_SETUP_PAYLOAD)
