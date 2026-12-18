# SPDX-License-Identifier: AGPL-3.0-only
"""Source registry + VERIFY capability flags (Contracts 2, 4).

Every flag defaults off; no source claims "enforce" (Modules 2-3).
macOS entries are partial/unsupported (G7/B4); Windows is monitor-only
in v1 (D4), Sysmon unsupported until cap.windows.sysmon_builtin.
The linux.audit entry
is a single SourceEntry call (Gemini draft had duplicate kwargs here).
"""
from __future__ import annotations

from ai_soc.health import SourceEntry

CAPABILITY_FLAGS: dict[str, bool] = {
    "cap.linux.journal_unforgeable": False,
    "cap.linux.auditd_coverage": False,
    "cap.linux.nftables_enforce": False,
    "cap.linux.firewalld_ufw_enforce": False,
    "cap.macos.endpoint_security": False,
    "cap.macos.monitor_coverage": False,
    "cap.windows.sysmon_builtin": False,
    "cap.windows.wfp_expiry": False,
    "cap.windows.effective_policy": False,
    "cap.release.licence_manifest": False,
    "cap.ipc.peer_auth": False,
    "cap.release.signed_tags": False,
}


def capability_enabled(flag: str, overrides: dict[str, bool] | None = None) -> bool:
    """Default off; unknown flags are off, never assumed (G8).

    Overrides may only tighten (force off); they can never enable a
    flag -- enabling requires exact-build VERIFY evidence recorded in
    protected-tier config, not a caller-supplied dict."""
    enabled = CAPABILITY_FLAGS.get(flag, False)
    if overrides and flag in overrides:
        return enabled and bool(overrides[flag])
    return enabled


REGISTRY: tuple[SourceEntry, ...] = (
    SourceEntry(
        source_id="linux.journal.sshd", platform="linux",
        producer="journald sshd records (trusted _COMM/_PID; peer in MESSAGE)",
        prerequisites=("journal read access for reader tier",),
        install_changes=(),
        fields=("target_user", "peer_ip", "outcome"),
        peer_trust_class="forgeable",
        probe="benign failed ssh logon appears end-to-end <=60s",
        loss_signal="cursor gap, journal rotation/suppression, reboot gap",
        state="monitor"),
    SourceEntry(
        source_id="linux.journal.sudo", platform="linux",
        producer="journald sudo records",
        prerequisites=("journal read access for reader tier",),
        install_changes=(),
        fields=("actor_user", "target_user"),
        peer_trust_class="forgeable",
        probe="benign sudo command appears end-to-end <=60s",
        loss_signal="cursor gap, journal suppression",
        state="monitor"),
    SourceEntry(
        source_id="linux.audit", platform="linux",
        producer="auditd explicit rules (USER_LOGIN/USER_AUTH/EXECVE/"
                 "CONFIG_CHANGE/DAEMON_*)",
        prerequisites=("audit rules installed with consent+rollback",
                       "reader tier granted audit log read"),
        install_changes=("install explicit audit rules; consent + rollback recorded",),
        fields=("target_user", "peer_ip", "outcome"),
        peer_trust_class="inferred",
        probe="benign failed logon + exec fixtures appear <=60s; lost counter read",
        loss_signal="lost-record counter increase, DAEMON_END, cursor gap",
        state="monitor"),
    SourceEntry(
        source_id="macos.unified.sshd", platform="macos",
        producer="Unified Log sshd subsystem (peer/user may be redacted)",
        prerequisites=("log read access",),
        install_changes=(),
        fields=("target_user", "peer_ip", "outcome"),
        peer_trust_class="forgeable",
        probe="benign failed ssh logon visible or redaction honestly reported",
        loss_signal="redaction of peer/user, log store gap",
        state="partial"),
    SourceEntry(
        source_id="macos.eslogger.exec", platform="macos",
        producer="eslogger (root + Full Disk Access; not an app proof source, B4)",
        prerequisites=("root", "Full Disk Access consent"),
        install_changes=(),
        fields=("process",),
        peer_trust_class="inferred",
        probe="none claimed until cap.macos.endpoint_security",
        loss_signal="eslogger exit, schema change on OS update",
        state="unsupported"),
    SourceEntry(
        source_id="linux.persistence", platform="linux",
        producer="snapshot diff cron/systemd/authorized_keys/sudoers.d",
        prerequisites=("read access to watched paths",),
        install_changes=(),
        fields=("path", "change"),
        peer_trust_class="inferred",
        probe="benign temp cron file add detected in fixture",
        loss_signal="snapshot failure, watched path inaccessible",
        state="monitor"),
    SourceEntry(
        source_id="macos.persistence", platform="macos",
        producer="snapshot diff LaunchAgents/Daemons/authorized_keys",
        prerequisites=("read access; FDA may be required",),
        install_changes=(),
        fields=("path", "change"),
        peer_trust_class="inferred",
        probe="benign temp LaunchAgent add detected in fixture",
        loss_signal="snapshot failure, FDA revoked",
        state="partial"),
    SourceEntry(
        source_id="linux.listeners", platform="linux",
        producer="ss -tulnp snapshot diff",
        prerequisites=("ss available; process names need privilege",),
        install_changes=(),
        fields=("local_port", "protocol", "process"),
        peer_trust_class="inferred",
        probe="benign temp listener appears in diff fixture",
        loss_signal="snapshot failure",
        state="monitor"),
    SourceEntry(
        source_id="macos.listeners", platform="macos",
        producer="lsof -i -P -n snapshot diff (partial without privilege)",
        prerequisites=("lsof available",),
        install_changes=(),
        fields=("local_port", "protocol", "process"),
        peer_trust_class="inferred",
        probe="benign temp listener appears in diff fixture",
        loss_signal="snapshot failure, privilege limits hide processes",
        state="partial"),
    # --- Module 3: Windows, monitor-only in v1 (D4) ---
    SourceEntry(
        source_id="windows.security.logon", platform="windows",
        producer="Security event log 4624/4625/4672 (audit subcategory by GUID)",
        prerequisites=("audit policy enabled", "reader tier granted Security log read"),
        install_changes=("enable subcategory; consent + rollback recorded",),
        fields=("peer_ip", "target_user", "outcome"),
        peer_trust_class="unforgeable",
        probe="benign failed logon fixture appears end-to-end <=60s",
        loss_signal="1100/1101/1104, cursor gap, channel disabled",
        state="monitor"),
    SourceEntry(
        source_id="windows.security.process", platform="windows",
        producer="Security 4688 process creation (command line proven separately)",
        prerequisites=("process-creation auditing enabled",),
        install_changes=("enable subcategory; consent + rollback recorded",),
        fields=("process", "actor_user"),
        peer_trust_class="inferred",
        probe="benign process fixture appears <=60s",
        loss_signal="1100/1101/1104, cursor gap",
        state="partial"),
    SourceEntry(
        source_id="windows.security.account", platform="windows",
        producer="Security 4720-series/4732/4735/4740 account & group changes",
        prerequisites=("account-management auditing enabled",),
        install_changes=("enable subcategory; consent + rollback recorded",),
        fields=("actor_user", "target_user", "outcome"),
        peer_trust_class="inferred",
        probe="benign account-change fixture appears <=60s",
        loss_signal="1100/1101/1104, cursor gap",
        state="monitor"),
    SourceEntry(
        source_id="windows.security.persistence", platform="windows",
        producer="Security 4697 service install, 4698-4702 scheduled tasks",
        prerequisites=("relevant audit subcategories enabled",),
        install_changes=("enable subcategories; consent + rollback recorded",),
        fields=("process", "actor_user"),
        peer_trust_class="inferred",
        probe="benign service/task fixture appears <=60s",
        loss_signal="1100/1101/1104, Task Scheduler Operational off by default",
        state="partial"),
    SourceEntry(
        source_id="windows.security.audit", platform="windows",
        producer="Security 4719 audit-policy change, 1100/1101/1102/1104",
        prerequisites=("reader tier granted Security log read",),
        install_changes=(),
        fields=("outcome",),
        peer_trust_class="inferred",
        probe="audit-log-cleared fixture detected as loss signal",
        loss_signal="1102 itself, channel disabled, cursor gap",
        state="monitor"),
    SourceEntry(
        source_id="windows.wfp", platform="windows",
        producer="WFP 5157 failure-only default; 5156 opt-in w/ volume budget",
        prerequisites=("Filtering Platform auditing; raised log size for 5156",),
        install_changes=("enable subcategory; consent + rollback recorded",),
        fields=("peer_ip", "local_port", "protocol", "outcome"),
        peer_trust_class="inferred",
        probe="benign denied-connection fixture appears <=60s",
        loss_signal="log eviction at volume, cursor gap, channel disabled",
        state="partial"),
    SourceEntry(
        source_id="windows.powershell", platform="windows",
        producer="PowerShell 4104 script block (policy-dependent)",
        prerequisites=("script-block logging policy enabled",),
        install_changes=("enable policy; consent + rollback recorded",),
        fields=("actor_user",),
        peer_trust_class="inferred",
        probe="benign script-block fixture appears <=60s",
        loss_signal="policy disabled, channel disabled",
        state="partial"),
    SourceEntry(
        source_id="windows.defender", platform="windows",
        producer="Microsoft Defender 1116/1117 detections/actions",
        prerequisites=("Defender enabled",),
        install_changes=(),
        fields=("process", "outcome"),
        peer_trust_class="inferred",
        probe="benign detection fixture appears <=60s",
        loss_signal="Defender disabled/tampered, channel disabled",
        state="monitor"),
    SourceEntry(
        source_id="windows.sysmon", platform="windows",
        producer="Sysmon (built-in availability by edition unverified, V1)",
        prerequisites=("cap.windows.sysmon_builtin probe per exact edition/build",),
        install_changes=("enable/install Sysmon; consent + rollback recorded",),
        fields=("process", "peer_ip", "outcome"),
        peer_trust_class="inferred",
        probe="none claimed until cap.windows.sysmon_builtin",
        loss_signal="Sysmon service stopped, channel disabled",
        state="unsupported"),
    SourceEntry(
        source_id="windows.persistence", platform="windows",
        producer="snapshot diff services/tasks/Run keys/WMI/startup items",
        prerequisites=("read access to registry/tasks/WMI via reader tier",),
        install_changes=(),
        fields=("path", "change"),
        peer_trust_class="inferred",
        probe="benign temp Run-key fixture detected in diff",
        loss_signal="snapshot failure, access denied",
        state="monitor"),
)
