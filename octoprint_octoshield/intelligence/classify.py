# SPDX-License-Identifier: AGPL-3.0-or-later
"""Local versus external classification of addresses."""

import ipaddress
from typing import Iterable, List, Optional

# Special-purpose ranges that are never "the internet" even when not listed
# as a local network (link-local, multicast, loopback, CGNAT is NOT included:
# 100.64.0.0/10 is carrier NAT and usually means the far side of an ISP).
NON_ROUTABLE = [ipaddress.ip_network(n) for n in (
    "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "0.0.0.0/8",
    "::1/128", "fe80::/10", "ff00::/8", "::/128")]
PRIVATE_DEFAULTS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]


class Classifier:
    def __init__(self, lan_networks: Iterable[str] = ()):
        nets = [ipaddress.ip_network(n, strict=False) for n in lan_networks if n]
        self.lan: List = nets

    def scope(self, ip: Optional[str]) -> str:
        """'local', 'external' or 'unknown'."""
        if not ip:
            return "unknown"
        try:
            addr = ipaddress.ip_address(ip.split("%")[0])
        except ValueError:
            return "unknown"
        if any(addr.version == n.version and addr in n for n in NON_ROUTABLE):
            return "local"
        if any(addr.version == n.version and addr in n for n in self.lan):
            return "local"
        return "external"


def suggest_lan_networks(host_networks: Iterable[str]) -> List[str]:
    """From this host's interface networks, keep the private ones (a proposal
    the administrator confirms; never applied silently)."""
    out = []
    for n in host_networks:
        try:
            net = ipaddress.ip_network(n, strict=False)
        except ValueError:
            continue
        if net.is_private and not net.is_loopback and not net.is_link_local and net.prefixlen > 0:
            if str(net) not in out:
                out.append(str(net))
    return out
