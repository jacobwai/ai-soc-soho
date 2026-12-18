# SPDX-License-Identifier: AGPL-3.0-only
"""Module 2 source registry + VERIFY capability flags (Contracts 2, 4).

Every flag defaults off; no source claims "enforce" in Module 2.
macOS entries are partial/unsupported (G7/B4). The linux.audit entry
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
}


def capability_enabled(flag: str, overrides: dict[str, bool] | None = None) -> bool:
    """Default off; unknown flags are off, never assumed (G8)."""
    if overrides and flag in overrides:
        return bool(overrides[flag]) and flag in CAPABILITY_FLAGS
    return CAPABILITY_FLAGS.get(flag, False)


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
)
