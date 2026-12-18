# SPDX-License-Identifier: AGPL-3.0-only
"""Windows event XML pure parser (Contracts 2, 3, 4). Monitor-only.

Parses caller-supplied Windows Event XML (Security / WFP / PowerShell /
Defender / Sysmon channels). No I/O, no subprocess, no firewall access.
DOCTYPE/ENTITY declarations are rejected (XXE); unknown event IDs are
quarantined by returning None. Command lines / script-block text are
never captured into the envelope (Contract 3: raw_ref only, default off).

Trust: the canonicalised Security-log ``IpAddress`` field is the
Contract 4 example of an unforgeable peer field; the attempted username
in 4625 is attacker-controlled and tagged as such. WFP/Sysmon peer
fields stay ``inferred`` until their VERIFY capability flags pass
(``cap.windows.effective_policy`` / ``cap.windows.sysmon_builtin``),
and WFP deny/permit events are banned block evidence regardless.
"""
from __future__ import annotations

import ipaddress
import re
import xml.etree.ElementTree as ET

from ai_soc.envelope import Envelope

from .common import CollectorContext, make_envelope

# event_id -> (event_type, outcome, source_id)
_SECURITY = {
    4624: ("login_success", "success", "windows.security.logon"),
    4625: ("login_failed", "failure", "windows.security.logon"),
    4672: ("privilege_elevation", "success", "windows.security.logon"),
    4688: ("process_created", "unknown", "windows.security.process"),
    4697: ("service_installed", "unknown", "windows.security.persistence"),
    4698: ("scheduled_task_created", "unknown", "windows.security.persistence"),
    4699: ("scheduled_task_deleted", "unknown", "windows.security.persistence"),
    4700: ("scheduled_task_enabled", "unknown", "windows.security.persistence"),
    4701: ("scheduled_task_disabled", "unknown", "windows.security.persistence"),
    4702: ("scheduled_task_updated", "unknown", "windows.security.persistence"),
    4719: ("audit_policy_change", "unknown", "windows.security.audit"),
    4720: ("account_created", "unknown", "windows.security.account"),
    4722: ("account_enabled", "unknown", "windows.security.account"),
    4725: ("account_disabled", "unknown", "windows.security.account"),
    4726: ("account_deleted", "unknown", "windows.security.account"),
    4732: ("group_member_added", "unknown", "windows.security.account"),
    4735: ("group_changed", "unknown", "windows.security.account"),
    4740: ("account_locked_out", "failure", "windows.security.account"),
    1100: ("event_log_service_stopped", "unknown", "windows.security.audit"),
    1101: ("event_log_service_error", "unknown", "windows.security.audit"),
    1102: ("audit_log_cleared", "unknown", "windows.security.audit"),
    1104: ("event_log_full", "unknown", "windows.security.audit"),
    5156: ("connection_permitted", "success", "windows.wfp"),
    5157: ("connection_denied", "denied", "windows.wfp"),
}
_SYSMON = {
    1: ("process_created", "unknown"),
    3: ("outbound_connection", "unknown"),
    11: ("file_created", "unknown"),
    12: ("registry_change", "unknown"),
    13: ("registry_change", "unknown"),
}
_DEFENDER = {1116: ("malware_detected", "denied"),
             1117: ("malware_action", "denied")}
_PROTOCOLS = {"6": "tcp", "17": "udp", "1": "icmp", "58": "icmpv6"}


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _fields(root: ET.Element) -> tuple[dict[str, str], dict[str, str]]:
    system: dict[str, str] = {}
    data: dict[str, str] = {}
    for el in root.iter():
        name = _local(el.tag)
        if name == "TimeCreated":
            system["TimeCreated"] = el.get("SystemTime", "")
        elif name == "Provider":
            system["Provider"] = el.get("Name", "")
        elif name in ("EventID", "EventRecordID", "Channel", "Computer"):
            system[name] = (el.text or "").strip()
        elif name == "Data" and el.get("Name"):
            if el.get("Name") in data:
                data["__duplicate__"] = el.get("Name", "")  # framing: refuse
            data[el.get("Name", "")] = (el.text or "").strip()
    return system, data


def _peer_ip(value: str | None) -> str | None:
    if not value or value in ("-", "::", "0.0.0.0"):
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _port(value: str | None) -> int | None:
    try:
        port = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


def _pid(value: str | None) -> int | None:
    if not value:
        return None
    try:
        return int(value, 16) if value.lower().startswith("0x") else int(value)
    except ValueError:
        return None


def _observed(system_time: str, fallback: str) -> str:
    # 2026-12-18T12:00:00.1234567Z -> 2026-12-18T12:00:00Z
    m = re.match(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})", system_time or "")
    return f"{m.group(1)}Z" if m else fallback


def parse_windows_event_xml(ctx: CollectorContext,
                            xml_text: str) -> Envelope | None:
    """One Event XML document -> envelope, or None to quarantine."""
    if "<!DOCTYPE" in xml_text or "<!ENTITY" in xml_text:
        return None  # XXE / entity expansion: never parse
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    system, data = _fields(root)
    if "__duplicate__" in data:
        return None  # duplicate field: ambiguous/framing, quarantine
    try:
        event_id = int(system.get("EventID", ""))
    except ValueError:
        return None
    channel = system.get("Channel", "")
    tags: list[str] = ["windows", "monitor_only"]
    network = None
    peer_trust = None
    process = None
    actor = data.get("SubjectUserName") or None
    target = data.get("TargetUserName") or None

    if channel == "Microsoft-Windows-Sysmon/Operational":
        mapped = _SYSMON.get(event_id)
        if mapped is None:
            return None
        event_type, outcome = mapped
        source_id = "windows.sysmon"
        tags += ["sysmon_unverified_capability"]  # cap.windows.sysmon_builtin off
        if event_id == 3:
            peer = _peer_ip(data.get("DestinationIp"))
            if peer:
                network = {"peer_ip": peer,
                           "peer_port": _port(data.get("DestinationPort")),
                           "local_port": _port(data.get("SourcePort")),
                           "protocol": (data.get("Protocol") or "tcp").lower(),
                           "direction": "outbound", "action": "permitted"}
                peer_trust = "inferred"
        if data.get("Image"):
            process = {"name": data["Image"], "pid": _pid(data.get("ProcessId"))}
    elif channel == "Microsoft-Windows-Windows Defender/Operational":
        mapped = _DEFENDER.get(event_id)
        if mapped is None:
            return None
        event_type, outcome = mapped
        source_id = "windows.defender"
        tags.append("security_control")
    elif event_id == 4104 and channel == "Microsoft-Windows-PowerShell/Operational":
        event_type, outcome = "powershell_script_block", "unknown"
        source_id = "windows.powershell"
        tags += ["policy_dependent", "script_text_not_captured"]
    elif event_id in _SECURITY and channel == "Security":
        event_type, outcome, source_id = _SECURITY[event_id]
        if event_id in (4624, 4625):
            peer = _peer_ip(data.get("IpAddress"))
            if data.get("LogonType") == "10":  # RemoteInteractive (RDP)
                tags.append("rdp")
                if event_id == 4625:
                    event_type = "rdp_logon_failed"
            if event_id == 4625:
                tags.append("target_user_untrusted")  # attacker-controlled
            if peer:
                network = {"peer_ip": peer,
                           "peer_port": _port(data.get("IpPort")),
                           "local_port": 3389 if data.get("LogonType") == "10" else None,
                           "protocol": "tcp", "direction": "inbound",
                           "action": "denied" if event_id == 4625 else "permitted"}
                peer_trust = "unforgeable"  # canonical event XML field (C4)
        elif event_id in (5156, 5157):
            # WFP: 5157 failure-only by default; 5156 high-volume opt-in.
            tags.append("wfp_banned_block_evidence")
            if event_id == 5156:
                tags.append("high_volume_opt_in_required")
            inbound = data.get("Direction") in ("%%14592", "Inbound", "inbound")
            peer = _peer_ip(data.get("SourceAddress") if inbound
                            else data.get("DestAddress"))
            if peer:
                network = {"peer_ip": peer,
                           "peer_port": _port(data.get("SourcePort") if inbound
                                              else data.get("DestPort")),
                           "local_port": _port(data.get("DestPort") if inbound
                                               else data.get("SourcePort")),
                           "protocol": _PROTOCOLS.get(data.get("Protocol", ""), "unknown"),
                           "direction": "inbound" if inbound else "outbound",
                           "action": "denied" if event_id == 5157 else "permitted"}
                peer_trust = "inferred"  # until cap.windows.effective_policy
            if data.get("Application"):
                process = {"name": data["Application"], "pid": _pid(data.get("ProcessID"))}
        elif event_id == 4688:
            tags.append("command_line_not_captured")  # proven separately (C4)
            if data.get("NewProcessName"):
                process = {"name": data["NewProcessName"],
                           "pid": _pid(data.get("NewProcessId"))}
        elif event_id in (1100, 1101, 1102, 1104):
            tags.append("loss_signal")
        elif event_id in (4697, 4698, 4699, 4700, 4701, 4702):
            tags.append("persistence")
    else:
        return None  # unknown ID: quarantine, never guess a mapping

    return make_envelope(
        ctx, platform="windows", source_id=source_id,
        source_record_id=system.get("EventRecordID") or None,
        observed_at_utc=_observed(system.get("TimeCreated", ""),
                                  ctx.ingested_at_utc),
        event_type=event_type, outcome=outcome,
        actor_user=actor, target_user=target, process=process,
        network=network, peer_trust_class=peer_trust,
        severity="high" if event_type in ("audit_log_cleared",
                                          "malware_detected") else "medium",
        tags=tuple(tags))


def parse_windows_events(ctx: CollectorContext,
                         xml_texts: list[str]) -> list[Envelope]:
    """Batch parse; quarantined documents are skipped, never fatal."""
    out = []
    for text in xml_texts:
        env = parse_windows_event_xml(ctx, text)
        if env is not None:
            out.append(env)
    return out
