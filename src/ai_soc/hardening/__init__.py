# SPDX-License-Identifier: AGPL-3.0-only
"""Module 5 hardening: IPC, lifecycle, approval, manifest, simulator.
Dry-run only: zero firewall writes (Contract 6/7/8/11)."""
from .ipc import encode_frame, decode_frame, IpcGate, IpcError
from .lifecycle import Lifecycle, Block, LifecycleError
from .approval import Approval, ApprovalError, ApprovalGate, mint_approval, canonical_action, action_hash
from .manifest import ManifestEntry, validate_manifest, load_manifest, ManifestError
from .simulator import DryRunSimulator
from .nftables_plan import CommandPlan, NftPlanError, setup_plan, apply_plan, refresh_plan, remove_plan, verify_plan, rollback_plan, check_plan
from .peer_auth import PeerIdentity, AllowlistEntry, PeerAuthPolicy, PeerSession, PeerDecision, PeerRateLimiter, PeerAuthError, UnverifiedPlatformError
from .linux_fw_plan import FwCommandPlan, FwPlanError
from . import firewalld_plan, ufw_plan
__all__=["encode_frame","decode_frame","IpcGate","IpcError","Lifecycle","Block","LifecycleError","Approval","ApprovalError","ApprovalGate","mint_approval","canonical_action","action_hash","ManifestEntry","validate_manifest","load_manifest","ManifestError","DryRunSimulator","PeerIdentity","AllowlistEntry","PeerAuthPolicy","PeerSession","PeerDecision","PeerRateLimiter","PeerAuthError","UnverifiedPlatformError","CommandPlan","NftPlanError","setup_plan","apply_plan","refresh_plan","remove_plan","verify_plan","rollback_plan","check_plan","FwCommandPlan","FwPlanError","firewalld_plan","ufw_plan"]
