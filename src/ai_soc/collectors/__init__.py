# SPDX-License-Identifier: AGPL-3.0-only
"""Collectors (Modules 2-3): pure parsers, no I/O, no enforcement.

macOS is partial-monitor only and Windows monitor-only in v1
(Contract 2/G7/D4); every VERIFY capability flag defaults off (G8).
"""
from .registry import CAPABILITY_FLAGS, REGISTRY, capability_enabled

__all__ = ["CAPABILITY_FLAGS", "REGISTRY", "capability_enabled"]
