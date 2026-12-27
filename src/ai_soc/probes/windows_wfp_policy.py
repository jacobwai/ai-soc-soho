# SPDX-License-Identifier: AGPL-3.0-only
"""V4+V11 Windows WFP expiry + effective-policy analysis (pure).

cap.windows.wfp_expiry and cap.windows.effective_policy stay OFF;
Windows is monitor-only. Explicit block generally beats allow, and
authenticated bypass can beat block, so allowlisting is subtractive
pre-apply -- an allow rule is never a rescue, and no explicit-block
override exists. WFP dynamic-session death is not a per-filter
deadline: independent hard expiry must be proven per exact build.
No execution, no firewall writes, no blocking.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
from dataclasses import dataclass
from typing import Any, Iterable

FLAGS = ("cap.windows.wfp_expiry", "cap.windows.effective_policy")
INERTNESS = {"pure_analysis": True, "executes": False, "blocking": False,
             "firewall_writes": False, "enforce": False}
WARNINGS = (
    "explicit_block_beats_allow: allow rules are not a rescue",
    "authenticated_bypass_can_beat_block: block may be nullified",
    "merge_policy_can_ignore_local_rules: read back effective policy",
    "profile_change_can_change_effective_policy: re-verify per profile",
    "dynamic_session_death_is_not_a_deadline: prove hard expiry",
)
FAULTS = ("kill_agent", "sleep_resume", "clock_rollback",
          "clock_forward", "reboot")
MECHANISMS = ("wfp_dynamic_session", "rule_expiry_boot_cleanup",
              "supervised_lease_only")
EXPIRY_REQUIRED = ("edition", "build", "ubr", "mechanism",
                   "deadline_seconds", "deadline_proven",
                   "faults_tested", "intended_blocked",
                   "unrelated_reachable", "existing_session_preserved",
                   "management_intact", "effective_readback",
                   "persisted_intent_proven", "deterministic_keys_proven",
                   "dynamic_only_proven", "reaper_reconcile_proven",
                   "rollback_record")
POLICY_CASES = ("allow_vs_block", "authenticated_bypass_vs_block",
                "gpo_merge_on", "gpo_merge_off", "profile_domain",
                "profile_private", "profile_public",
                "protected_subtracted", "admin_lockout_subtracted",
                "effective_readback")
PROFILES = ("domain", "private", "public")


def _problems_base(ev, required):
    if not isinstance(ev, dict):
        return ["evidence_not_object"]
    return [f"missing:{k}" for k in required if k not in ev]


def validate_expiry_evidence(ev: Any) -> dict[str, Any]:
    """V4: complete = human-review-ready for exact edition/build/UBR."""
    problems = _problems_base(ev, EXPIRY_REQUIRED)
    if problems:
        return _verdict("V4", problems)
    if ev["mechanism"] not in MECHANISMS:
        problems.append("unknown_mechanism")
    if ev["mechanism"] == "supervised_lease_only":
        problems.append("supervised_lease_not_independent_hard_expiry")
    if ev.get("session_death_only"):
        problems.append("dynamic_session_death_is_not_a_deadline")
    d = ev["deadline_seconds"]
    if not isinstance(d, int) or isinstance(d, bool) or not 1 <= d <= 300:
        problems.append("deadline_out_of_bounds_1_300")
    if ev["deadline_proven"] is not True:
        problems.append("deadline_not_proven")
    faults = ev["faults_tested"]
    if not isinstance(faults, (list, tuple, set)) or \
            not set(FAULTS) <= set(faults):
        problems.append("fault_matrix_incomplete")
    if ev.get("session_type", "dynamic") != "dynamic" or \
            ev.get("persistent") is True or ev.get("boottime") is True:
        problems.append("persistent_or_boottime_filter_rejected_dynamic_only")
    for k in ("intended_blocked", "unrelated_reachable",
              "existing_session_preserved", "management_intact",
              "effective_readback", "persisted_intent_proven",
              "deterministic_keys_proven", "dynamic_only_proven",
              "reaper_reconcile_proven"):
        if ev[k] is not True:
            problems.append(f"not_proven:{k}")
    if not isinstance(ev["ubr"], int) or isinstance(ev["ubr"], bool) \
            or ev["ubr"] < 0:
        problems.append("ubr_invalid")
    return _verdict("V4", problems, ev)


def validate_policy_evidence(ev: Any) -> dict[str, Any]:
    """V11: conflicting-rule/GPO/profile matrix, read back, exact build."""
    req = ("edition", "build", "ubr", "cases_tested",
           "allowlist_subtractive", "explicit_block_override_absent",
           "bypass_nullification_detected", "merge_accounted",
           "wfp_arbitration_proven", "protected_subtract_last_proven",
           "nla_profile_proven", "enforce_recheck_proven",
           "plan_hash_deterministic_proven", "rollback_record")
    problems = _problems_base(ev, req)
    if problems:
        return _verdict("V11", problems)
    cases = ev["cases_tested"]
    if not isinstance(cases, (list, tuple, set)) or \
            not set(POLICY_CASES) <= set(cases):
        problems.append("policy_matrix_incomplete")
    for k in ("allowlist_subtractive", "explicit_block_override_absent",
              "bypass_nullification_detected", "merge_accounted",
              "wfp_arbitration_proven", "protected_subtract_last_proven",
              "nla_profile_proven", "enforce_recheck_proven",
              "plan_hash_deterministic_proven"):
        if ev[k] is not True:
            problems.append(f"not_proven:{k}")
    return _verdict("V11", problems, ev)


def _verdict(stage, problems, ev=None):
    complete = not problems
    return {"stage": stage, "complete": complete,
            "human_review_ready": complete, "flags_off": True,
            "enforce": False, "state": "monitor_only",
            "scope": ({k: ev.get(k) for k in ("edition", "build", "ubr")}
                      if isinstance(ev, dict) else None),
            "problems": sorted(set(problems)), "warnings": list(WARNINGS)}


def validate_v4_v11(expiry_ev: Any, policy_ev: Any) -> dict[str, Any]:
    """Both together or neither: enforce stays False regardless."""
    v4, v11 = validate_expiry_evidence(expiry_ev), \
        validate_policy_evidence(policy_ev)
    both = v4["complete"] and v11["complete"]
    same = v4["scope"] == v11["scope"] and v4["scope"] is not None
    return {"complete": both and same, "human_review_ready": both and same,
            "same_exact_build": same, "flags_off": True, "enforce": False,
            "state": "monitor_only", "v4": v4, "v11": v11,
            "problems": ([] if same else ["scope_mismatch_v4_v11"])}


def analyze_effective_policy(rules: Iterable[dict], *,
                             profile: str = "private",
                             allow_local_merge: bool = True,
                             allow_local_ipsec_merge: bool = True
                             ) -> dict[str, Any]:
    """Precedence bypass > explicit block > allow, after merge/profile.

    Pure analysis of supplied rule dicts {action, source, profile,
    enabled, authenticated_bypass}. Detects silent nullification.
    """
    if profile not in PROFILES:
        return {"winner": None, "problems": ["unknown_profile"],
                "warnings": list(WARNINGS), "enforce": False}
    active, ignored = [], []
    for r in rules or []:
        if not isinstance(r, dict) or r.get("action") not in (
                "allow", "block", "bypass"):
            ignored.append("malformed_rule"); continue
        if r.get("enabled", True) is not True:
            ignored.append("disabled"); continue
        rp = r.get("profile", "any")
        if rp not in ("any", profile):
            ignored.append("profile_mismatch"); continue
        src = r.get("source", "local")
        if src == "local" and not allow_local_merge:
            ignored.append("local_merge_off"); continue
        if r["action"] == "bypass" and src == "local" and \
                not allow_local_ipsec_merge:
            ignored.append("local_ipsec_merge_off"); continue
        if r["action"] == "bypass" and \
                r.get("authenticated_bypass") is not True:
            ignored.append("bypass_not_authenticated"); continue
        active.append(r["action"])
    winner = ("bypass" if "bypass" in active else
              "block" if "block" in active else
              "allow" if "allow" in active else "default")
    return {"winner": winner, "active": active, "ignored": ignored,
            "block_nullified": winner == "bypass" and "block" in active,
            "allow_overridden": winner == "block" and "allow" in active,
            "warnings": list(WARNINGS), "enforce": False,
            "problems": []}



def _canonical_value(value):
    """Canonical form for plan hashing: sorted keys/sets, normalised
    IP/network strings, finite numbers only, -0.0 folded to 0.0."""
    if isinstance(value, dict):
        return {str(k): _canonical_value(value[k]) for k in sorted(value, key=str)}
    if isinstance(value, (list, tuple, set, frozenset)):
        items = [_canonical_value(v) for v in value]
        return sorted(items, key=lambda v: json.dumps(v, sort_keys=True))
    if isinstance(value, bool) or value is None or isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non_finite_in_plan_hash")
        return 0.0 if value == 0 else value
    if isinstance(value, str):
        text = value.strip()
        try:
            return str(ipaddress.ip_network(text, strict=True)) \
                if "/" in text else str(_addr(text))
        except (ValueError, TypeError):
            return text
    raise ValueError(f"uncanonicalisable:{type(value).__name__}")


def canonical_plan_hash(inputs) -> str:
    """Deterministic SHA-256 over canonical inputs (order-free)."""
    blob = json.dumps(_canonical_value(inputs), sort_keys=True,
                      separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(blob).hexdigest()


def _addr(text):
    ip = ipaddress.ip_address(text)  # strict; raises on zone/CIDR/junk
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip


def _try_addr(text):
    try:
        _addr(text); return True
    except (ValueError, TypeError):
        return False


def protected_subtract_plan(candidates, *, protected=(), allowlist=(),
                            admin_lockout=(), own=(), gateway_dns=()
                            ) -> dict[str, Any]:
    """Subtract protected sets LAST, immediately before any apply.

    A candidate (single peer or CIDR) that merely intersects a
    protected/allowlist/admin/own/gateway-DNS network is rejected
    wholly -- never partially carved, so no remainder can slip past
    an intersecting protected range. IPv6 single peers are checked
    at /64 granularity. Returns a plan only (executes=False) with a
    deterministic plan_hash over canonical inputs.
    """
    nets, problems = [], []
    groups = (("protected", protected), ("allowlist", allowlist),
              ("admin_lockout", admin_lockout), ("own", own),
              ("gateway_dns", gateway_dns))
    for label, items in groups:
        for item in items or ():
            try:
                nets.append((label, ipaddress.ip_network(item, strict=False)))
            except (ValueError, TypeError):
                problems.append(f"malformed_{label}:{item!r}")
    special = [ipaddress.ip_network(n) for n in (
        "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "0.0.0.0/32",
        "::1/128", "fe80::/10", "ff00::/8", "::/128")]
    kept, refused = [], []
    for cand in candidates or ():
        try:
            if isinstance(cand, str) and "/" in cand:
                cand_net = ipaddress.ip_network(cand.strip(), strict=True)
                peer = str(cand_net)
                if isinstance(cand_net, ipaddress.IPv6Network) and \
                        cand_net.network_address.ipv4_mapped:
                    raise ValueError("mapped_network")
            else:
                ip = _addr(cand)
                peer = str(ip)
                cand_net = ipaddress.ip_network(
                    f"{ip}/64" if ip.version == 6 else f"{ip}/32",
                    strict=False)
        except (ValueError, TypeError):
            refused.append({"peer": repr(cand), "reason": "malformed_peer"})
            continue
        reason = None
        for label, net in nets:
            if cand_net.version == net.version and cand_net.overlaps(net):
                reason = f"subtracted_{label}_intersecting_rejected_wholly"
                break
        if reason is None and any(
                cand_net.version == n.version and cand_net.overlaps(n)
                for n in special):
            reason = "subtracted_special_range"
        (refused if reason else kept).append(
            {"peer": peer, "reason": reason or "monitor_recommend"})
    kept.sort(key=lambda r: r["peer"]); refused.sort(key=lambda r: r["peer"])
    problems = sorted(set(problems))
    def _canon_net(item):
        try:
            return str(ipaddress.ip_network(item, strict=False))
        except (ValueError, TypeError):
            return repr(item)
    hash_inputs = {"candidates": [_canon_net(c) if isinstance(c, str)
                                  and "/" in c else
                                  (str(_addr(c)) if _try_addr(c) else repr(c))
                                  for c in candidates or ()],
                   **{label: [_canon_net(i) for i in items or ()]
                      for label, items in groups},
                   "kept": kept, "refused": refused}
    return {"kept": kept, "refused": refused, "problems": problems,
            "subtract_stage": "last_before_apply",
            "intersecting_candidates_rejected_wholly": True,
            "plan_hash": canonical_plan_hash(hash_inputs),
            "plan_hash_inputs": _canonical_value(hash_inputs),
            "executes": False, "enforce": False, "warnings": list(WARNINGS)}


@dataclass(frozen=True)
class SupervisedLease:
    """Persist-before-apply lease; watchdog/boot cleanup removes it.

    Supervised expiry alone never satisfies V4 hard expiry.
    """
    peer: str
    port: int | None
    expires_at: float
    rule_group: str = "ai-soc-owned"

    def __post_init__(self):
        _addr(self.peer)
        if self.port is not None and not 1 <= self.port <= 65535:
            raise ValueError("port_out_of_range")
        if self.rule_group != "ai-soc-owned":
            raise ValueError("rule_group_must_be_ai_soc_owned")


def reconcile_leases(leases, *, now: float) -> dict[str, Any]:
    """Overdue leases -> removal plans (never gated); live kept as-is."""
    removals, live, seen = [], [], set()
    for lease in leases or ():
        key = (lease.peer, lease.port)
        if key in seen:
            continue
        seen.add(key)
        if lease.expires_at <= now:
            removals.append({"action": "remove_own_rule",
                             "peer": lease.peer, "port": lease.port,
                             "rule_group": lease.rule_group,
                             "executes": False})
        else:
            live.append({"peer": lease.peer, "port": lease.port,
                         "expires_at": lease.expires_at})
    return {"removals": removals, "live": live, "executes": False,
            "enforce": False, "removal_never_gated": True}


def _finite_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) \
        and math.isfinite(value)


@dataclass(frozen=True)
class PersistedIntent:
    """Intent persisted BEFORE apply; deterministic keys, dual clock.

    Wall + monotonic deadlines and boot_id are all recorded: expiry
    is due when either clock passes its deadline, and a boot change
    makes every prior-boot intent due (monotonic readings are not
    comparable across boots). Dynamic session only -- persistent or
    boottime filters are rejected outright, since they would survive
    the deadline/reboot the intent promises.
    """
    peer: str
    port: int | None
    profile_category: str
    nla_profile_id: str
    created_wall: float
    deadline_wall: float
    created_monotonic: float
    deadline_monotonic: float
    boot_id: str
    session_type: str = "dynamic"
    persistent: bool = False
    boottime: bool = False

    def __post_init__(self):
        ip = _addr(self.peer)
        object.__setattr__(self, "peer", str(ip))
        if ip.is_loopback or ip.is_multicast or ip.is_unspecified \
                or ip.is_link_local:
            raise ValueError("peer_special_range")
        if self.port is not None and (not isinstance(self.port, int)
                                      or isinstance(self.port, bool)
                                      or not 1 <= self.port <= 65535):
            raise ValueError("port_out_of_range")
        if self.profile_category not in PROFILES:
            raise ValueError("unknown_profile_category")
        for name in ("nla_profile_id", "boot_id"):
            v = getattr(self, name)
            if not isinstance(v, str) or not v.strip() or len(v) > 128 \
                    or any(ord(c) < 32 for c in v):
                raise ValueError(f"{name}_invalid")
        for name in ("created_wall", "deadline_wall",
                     "created_monotonic", "deadline_monotonic"):
            if not _finite_number(getattr(self, name)):
                raise ValueError(f"{name}_not_finite")
        wall_ttl = self.deadline_wall - self.created_wall
        mono_ttl = self.deadline_monotonic - self.created_monotonic
        if not 0 < wall_ttl <= 300 or not 0 < mono_ttl <= 300:
            raise ValueError("ttl_out_of_bounds_1_300")
        if abs(wall_ttl - mono_ttl) > 1.0:
            raise ValueError("wall_monotonic_ttl_mismatch")
        if self.session_type != "dynamic" or self.persistent is not False \
                or self.boottime is not False:
            raise ValueError(
                "persistent_or_boottime_filter_rejected_dynamic_only")

    @property
    def intent_key(self) -> str:
        """Deterministic: same peer/port/NLA profile/boot, same key,
        regardless of retry wall-clock -- crash-retry dedupes."""
        return canonical_plan_hash({
            "peer": self.peer, "port": self.port,
            "profile_category": self.profile_category,
            "nla_profile_id": self.nla_profile_id,
            "boot_id": self.boot_id, "session_type": "dynamic"})

    @property
    def filter_key(self) -> str:
        return f"ai-soc:{self.intent_key}"

    def to_record(self) -> dict[str, Any]:
        return {"peer": self.peer, "port": self.port,
                "profile_category": self.profile_category,
                "nla_profile_id": self.nla_profile_id,
                "created_wall": self.created_wall,
                "deadline_wall": self.deadline_wall,
                "created_monotonic": self.created_monotonic,
                "deadline_monotonic": self.deadline_monotonic,
                "boot_id": self.boot_id, "session_type": "dynamic",
                "persistent": False, "boottime": False,
                "intent_key": self.intent_key,
                "filter_key": self.filter_key}

    @classmethod
    def from_record(cls, record) -> "PersistedIntent":
        if not isinstance(record, dict):
            raise ValueError("intent_record_not_object")
        fields = ("peer", "port", "profile_category", "nla_profile_id",
                  "created_wall", "deadline_wall", "created_monotonic",
                  "deadline_monotonic", "boot_id", "session_type",
                  "persistent", "boottime")
        unknown = set(record) - set(fields) - {"intent_key", "filter_key"}
        if unknown or any(k not in record for k in fields):
            raise ValueError("intent_record_fields_invalid")
        intent = cls(**{k: record[k] for k in fields})
        if record.get("intent_key", intent.intent_key) != intent.intent_key \
                or record.get("filter_key", intent.filter_key) \
                != intent.filter_key:
            raise ValueError("intent_key_mismatch_tampered_record")
        return intent

    def due_reasons(self, *, now_wall, now_monotonic, boot_id):
        reasons = []
        if boot_id != self.boot_id:
            reasons.append("boot_changed")
        if _finite_number(now_wall) and now_wall >= self.deadline_wall:
            reasons.append("wall_deadline")
        if boot_id == self.boot_id and _finite_number(now_monotonic) \
                and now_monotonic >= self.deadline_monotonic:
            reasons.append("monotonic_deadline")
        return reasons


def reconcile_intents(intents, *, now_wall, now_monotonic, boot_id,
                      observed_present=None) -> dict[str, Any]:
    """Reaper: missed deadlines removed, early expiry flagged.

    observed_present maps intent_key -> bool (read-back). Due +
    present/unknown -> removal plan (never gated). Due + absent ->
    expired_confirmed. Not due + absent -> expiry_early anomaly:
    alert, never silently re-apply (the block vanishing early is a
    policy/tamper signal, not a reason to re-block blindly).
    """
    present = dict(observed_present or {})
    by_key: dict[str, PersistedIntent] = {}
    problems = []
    for intent in intents or ():
        if not isinstance(intent, PersistedIntent):
            problems.append("malformed_intent"); continue
        prior = by_key.get(intent.intent_key)
        if prior is None or intent.deadline_wall < prior.deadline_wall:
            if prior is not None:
                problems.append(f"duplicate_intent_key:{intent.intent_key}")
            by_key[intent.intent_key] = intent
    removals, live, expired, early = [], [], [], []
    for key in sorted(by_key):
        intent = by_key[key]
        due = intent.due_reasons(now_wall=now_wall,
                                 now_monotonic=now_monotonic,
                                 boot_id=boot_id)
        seen = present.get(key)
        entry = {"intent_key": key, "filter_key": intent.filter_key,
                 "peer": intent.peer, "port": intent.port}
        if due and seen is not False:
            removals.append({**entry, "action": "remove_own_filter",
                             "reason": "missed_deadline", "due": due,
                             "verify_absent": seen is None,
                             "executes": False})
        elif due:
            expired.append({**entry, "reason": "expired_confirmed",
                            "due": due})
        elif seen is False:
            early.append({**entry, "reason": "expiry_early",
                          "alert": True, "reapply": False})
        else:
            live.append({**entry, "deadline_wall": intent.deadline_wall})
    return {"removals": removals, "live": live, "expired": expired,
            "expiry_early": early, "problems": sorted(set(problems)),
            "executes": False, "enforce": False,
            "removal_never_gated": True}


def analyze_wfp_arbitration(filters) -> dict[str, Any]:
    """WFP arbitration: sublayer weight, then filter weight.

    The highest terminating filter decides -- unless a
    non-terminating callout sits at or above it (a callout can veto
    or modify, so the outcome is indeterminate and must not be
    claimed as block/permit), or equal-weight terminating filters
    conflict. Malformed filters make the result indeterminate.
    """
    parsed, problems = [], []
    for f in filters or ():
        if not isinstance(f, dict) or f.get("action") not in (
                "permit", "block", "callout"):
            problems.append("malformed_filter"); continue
        sw, fw = f.get("sublayer_weight"), f.get("filter_weight")
        if not isinstance(sw, int) or isinstance(sw, bool) \
                or not 0 <= sw <= 65535 \
                or not isinstance(fw, int) or isinstance(fw, bool) \
                or not 0 <= fw <= 2**64 - 1 \
                or not isinstance(f.get("terminating"), bool):
            problems.append("malformed_filter_weights"); continue
        callout = f.get("callout") is True or f["action"] == "callout"
        parsed.append({"name": str(f.get("name", "")),
                       "sublayer_weight": sw, "filter_weight": fw,
                       "action": f["action"], "callout": callout,
                       "terminating": f["terminating"]})
    if problems or not parsed:
        return {"winner": "indeterminate", "indeterminate": True,
                "deciding": [], "problems": sorted(set(problems))
                or ["no_filters"], "enforce": False}
    parsed.sort(key=lambda f: (-f["sublayer_weight"], -f["filter_weight"],
                               f["name"]))
    i = 0
    while i < len(parsed):
        j = i
        while j < len(parsed) and (parsed[j]["sublayer_weight"],
                                   parsed[j]["filter_weight"]) == \
                (parsed[i]["sublayer_weight"], parsed[i]["filter_weight"]):
            j += 1
        group = parsed[i:j]
        if any(f["callout"] and not f["terminating"] for f in group):
            return {"winner": "indeterminate", "indeterminate": True,
                    "reason": "non_terminating_callout_at_or_above_decision",
                    "deciding": [f["name"] for f in group],
                    "problems": [], "enforce": False}
        terminating = [f for f in group if f["terminating"]
                       and f["action"] in ("permit", "block")]
        actions = {f["action"] for f in terminating}
        if len(actions) > 1:
            return {"winner": "indeterminate", "indeterminate": True,
                    "reason": "equal_weight_terminating_conflict",
                    "deciding": [f["name"] for f in terminating],
                    "problems": [], "enforce": False}
        if actions:
            return {"winner": actions.pop(), "indeterminate": False,
                    "deciding": [f["name"] for f in terminating],
                    "problems": [], "enforce": False}
        i = j  # non-terminating permit/block: arbitration continues
    return {"winner": "indeterminate", "indeterminate": True,
            "reason": "no_terminating_filter", "deciding": [],
            "problems": [], "enforce": False}


def enforce_allowed(*, flags, expiry_evidence, policy_evidence, mode,
                    intent, current_scope, current_nla_profile_id,
                    current_profile_category, arbitration,
                    protected_plan, now_wall, now_monotonic,
                    boot_id) -> dict[str, Any]:
    """Enforce gate, rechecked at apply time -- never cached.

    Allowed only when BOTH capability flags are on, V4+V11 evidence
    validates complete for the current exact edition/build/UBR,
    mode is enforce, the persisted intent is live on this boot and
    still bound to the current NLA profile (category alone is not
    identity: a new network can reuse a category), WFP arbitration
    deterministically decides block, and protected subtraction
    (last) kept the peer with a verifiable plan_hash.
    """
    reasons = []
    if not isinstance(flags, dict) or any(
            flags.get(f) is not True for f in FLAGS):
        reasons.append("both_capability_flags_required")
    verdict = validate_v4_v11(expiry_evidence, policy_evidence)
    if not verdict["complete"]:
        reasons.append("v4_v11_evidence_not_validated_complete")
    scope = verdict["v4"]["scope"]
    if not isinstance(current_scope, dict) or scope is None or any(
            current_scope.get(k) != scope.get(k)
            for k in ("edition", "build", "ubr")):
        reasons.append("current_build_scope_mismatch")
    if mode != "enforce":
        reasons.append("mode_not_enforce")
    if not isinstance(intent, PersistedIntent):
        reasons.append("persisted_intent_required")
    else:
        if intent.due_reasons(now_wall=now_wall,
                              now_monotonic=now_monotonic,
                              boot_id=boot_id):
            reasons.append("intent_due_or_boot_changed")
        if current_nla_profile_id != intent.nla_profile_id:
            reasons.append("nla_profile_changed")
        if current_profile_category != intent.profile_category:
            reasons.append("profile_category_changed")
    if not isinstance(arbitration, dict) \
            or arbitration.get("winner") != "block" \
            or arbitration.get("indeterminate") is not False:
        reasons.append("wfp_arbitration_not_deterministic_block")
    if not isinstance(protected_plan, dict) \
            or protected_plan.get("problems") \
            or protected_plan.get("subtract_stage") != "last_before_apply":
        reasons.append("protected_subtract_last_not_proven")
    elif isinstance(intent, PersistedIntent):
        kept = {r.get("peer") for r in protected_plan.get("kept", [])
                if isinstance(r, dict)}
        if intent.peer not in kept:
            reasons.append("peer_not_kept_after_protected_subtraction")
        try:
            if protected_plan.get("plan_hash") != canonical_plan_hash(
                    protected_plan.get("plan_hash_inputs")):
                reasons.append("plan_hash_mismatch")
        except (ValueError, TypeError):
            reasons.append("plan_hash_mismatch")
    return {"allowed": not reasons, "reasons": sorted(set(reasons)),
            "rechecked_at_apply": True, "executes": False}
