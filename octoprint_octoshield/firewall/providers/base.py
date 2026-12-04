# SPDX-License-Identifier: AGPL-3.0-or-later
"""Firewall provider interface.

A provider turns OctoShield's provider-neutral policy document (see
``firewall/policy.py``) into real enforcement on some firewall, and reports
back what it can actually observe. Every provider advertises its real
capabilities; the UI hides what a provider cannot do and the status logic
never claims more than a provider can verify.
"""

from typing import Any, Dict, List, Optional

# Capability values: True / False, or a short string where a yes/no would lie
# (for example "octoprint" for maintenance expiry that needs OctoPrint running).
CAPABILITY_KEYS = (
    "device_discovery", "rule_create", "rule_inspect", "rule_remove", "rule_persistence",
    "traffic_monitoring", "connection_logging", "dns_logging", "ipv4", "ipv6", "lan_isolation",
    "allow_block_lists", "domain_blocking", "policy_verification", "policy_rollback",
    "maintenance_expiry", "modes",
)


class ProviderError(RuntimeError):
    """A provider could not do what was asked (connection, permission, API)."""


class ProviderUnavailable(ProviderError):
    """The provider cannot be reached or is not installed."""


class Provider:
    key = "base"
    name = "Base"
    implemented = True
    simulated = False
    description = ""
    docs = ""

    def __init__(self, config: Dict[str, Any], logger=None):
        self.config = config or {}
        self.logger = logger

    # ------------------------------------------------------------------ description
    @classmethod
    def capabilities(cls) -> Dict[str, Any]:
        return {k: False for k in CAPABILITY_KEYS}

    @classmethod
    def describe(cls) -> Dict[str, Any]:
        return {"key": cls.key, "name": cls.name, "implemented": cls.implemented,
                "simulated": cls.simulated, "description": cls.description, "docs": cls.docs,
                "capabilities": cls.capabilities()}

    # ------------------------------------------------------------------ operations
    def test_connection(self) -> Dict[str, Any]:
        raise NotImplementedError

    def discover_devices(self) -> List[Dict[str, Any]]:
        return []

    def preview(self, desired: "Desired") -> Dict[str, Any]:  # noqa: F821
        """What apply would change, without changing anything."""
        raise NotImplementedError

    def apply(self, desired, confirm_timeout: Optional[int] = None) -> Dict[str, Any]:
        raise NotImplementedError

    def confirm(self) -> Dict[str, Any]:
        return {"ok": True}

    def rollback(self, snapshot: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        raise NotImplementedError

    def inspect(self) -> Dict[str, Any]:
        raise NotImplementedError

    def verify(self, desired) -> Dict[str, Dict[str, Any]]:
        """Per printer: {"policy_match": True|False|None, "path_observed": True|False|None,
        "ipv6": "covered"|"listed"|"not_covered"|"unknown", "details": [...]}.
        None means the provider cannot tell; it never means "fine"."""
        raise NotImplementedError

    def remove_all(self) -> Dict[str, Any]:
        raise NotImplementedError

    def collect(self, since: float, desired) -> Dict[str, Any]:
        """Observations since a time: {"observations": [...], "counters": {pid: {...}},
        "sources": [...], "limitations": [...]}."""
        return {"observations": [], "counters": {}, "sources": [], "limitations": []}

    def start_maintenance(self, printer_id: str, seconds: int, destinations: List[str], desired) -> Dict[str, Any]:
        raise NotImplementedError

    def end_maintenance(self, printer_id: str, desired) -> Dict[str, Any]:
        raise NotImplementedError

    def diagnostics(self) -> Dict[str, Any]:
        return {}


class PlannedProvider(Provider):
    """A provider that is on the roadmap but not implemented. Listed so the UI
    can say so; it can never be selected or applied."""

    implemented = False

    def _refuse(self, *_a, **_k):
        raise ProviderUnavailable(f"{self.name} is planned, not implemented")

    test_connection = preview = apply = rollback = inspect = verify = remove_all = _refuse
    start_maintenance = end_maintenance = _refuse
