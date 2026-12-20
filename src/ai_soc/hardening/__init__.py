# SPDX-License-Identifier: AGPL-3.0-only
"""Module 5 hardening: IPC, lifecycle, approval, manifest, simulator.
Dry-run only: zero firewall writes (Contract 6/7/8/11)."""
from .ipc import encode_frame, decode_frame, IpcGate, IpcError
from .lifecycle import Lifecycle, Block, LifecycleError
from .approval import Approval, ApprovalError, ApprovalGate, mint_approval, canonical_action, action_hash
from .manifest import ManifestEntry, validate_manifest, load_manifest, ManifestError
from .simulator import DryRunSimulator
from .peer_auth import PeerIdentity, AllowlistEntry, PeerAuthPolicy, PeerSession, PeerDecision, PeerRateLimiter, PeerAuthError, UnverifiedPlatformError
__all__=["encode_frame","decode_frame","IpcGate","IpcError","Lifecycle","Block","LifecycleError","Approval","ApprovalError","ApprovalGate","mint_approval","canonical_action","action_hash","ManifestEntry","validate_manifest","load_manifest","ManifestError","DryRunSimulator","PeerIdentity","AllowlistEntry","PeerAuthPolicy","PeerSession","PeerDecision","PeerRateLimiter","PeerAuthError","UnverifiedPlatformError"]
