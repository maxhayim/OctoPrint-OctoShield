# SPDX-License-Identifier: AGPL-3.0-or-later
"""Provider registry."""

from .base import PlannedProvider, Provider, ProviderError, ProviderUnavailable  # noqa: F401
from .manual import ManualProvider
from .nftables import NftablesProvider
from .simulated import SimulatedProvider
from .unifi import UniFiProvider


def _planned(key, name, note):
    return type(f"{key.title()}Planned", (PlannedProvider,), {"key": key, "name": name, "description": note})


PLANNED = [
    _planned("openwrt", "OpenWrt (ubus/rpcd)", "Planned for 0.3.0. Use Manual → OpenWrt for now."),
    _planned("mikrotik", "MikroTik RouterOS (REST API)", "Planned for 0.3.0."),
    _planned("opnsense", "OPNsense (API)", "Planned."),
    _planned("pfsense", "pfSense", "Planned; pfSense has no official REST API in the base system."),
    _planned("firewalla", "Firewalla", "Planned, if a documented local API becomes available."),
    _planned("iptables", "Linux iptables", "Planned. Use Manual → iptables for now."),
]

PROVIDERS = {cls.key: cls for cls in (NftablesProvider, UniFiProvider, ManualProvider, SimulatedProvider)}


def describe_all():
    return [cls.describe() for cls in list(PROVIDERS.values()) + PLANNED]


def create(key, config, logger=None, **kwargs):
    if key not in PROVIDERS:
        raise ProviderUnavailable(f"Provider {key!r} is not available")
    cls = PROVIDERS[key]
    if key == "unifi":
        return cls(config, logger, allowed_hosts=kwargs.get("allowed_hosts", ()))
    return cls(config, logger)
