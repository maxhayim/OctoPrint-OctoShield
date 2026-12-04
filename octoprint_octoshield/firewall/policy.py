# SPDX-License-Identifier: AGPL-3.0-or-later
"""Build the provider-neutral policy document from settings.

The document uses exactly the JSON format the nftables helper validates, so
the same validation (``validate_policy``) protects every provider. Domain
block lists ride alongside it in ``Desired.domains``: UniFi can block domains
natively, the nftables provider resolves them to addresses at build time.
"""

import copy
import ipaddress
import socket
from typing import Any, Callable, Dict, List, Optional

from .helper import octoshield_helper as helper


class Desired:
    def __init__(self, doc: Dict[str, Any], domains: Dict[str, List[str]], resolved: Dict[str, List[str]],
                 printers: Dict[str, Dict[str, Any]], warnings: List[str]):
        self.doc = doc
        self.domains = domains          # printer id -> domains to block (privacy mode)
        self.resolved = resolved        # domain -> addresses used for this build
        self.printers = printers        # printer id -> settings record
        self.warnings = warnings
        self.validated = helper.validate_policy(doc)
        self.hash = helper.policy_hash(self.validated)

    def printer_ids(self):
        return [p["id"] for p in self.doc["printers"]]

    def entry(self, pid):
        for p in self.doc["printers"]:
            if p["id"] == pid:
                return p
        return None

    def as_dict(self):
        return {"doc": self.doc, "domains": self.domains, "resolved": self.resolved, "hash": self.hash,
                "warnings": self.warnings}


def default_resolver(name: str) -> List[str]:
    try:
        infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        return []
    return sorted({i[4][0].split("%")[0] for i in infos})


def build(settings: Dict[str, Any], install_id: str, generation: int,
          resolver: Optional[Callable[[str], List[str]]] = None,
          resolve_domains: bool = True, mode_override: Optional[Dict[str, str]] = None) -> Desired:
    """Turn settings into a Desired policy. Raises helper.PolicyError on bad input."""
    resolver = resolver or default_resolver
    net = settings.get("network") or {}
    lists = settings.get("lists") or {}
    lan = list(net.get("lan_networks") or [])
    protected = list(net.get("protected_addresses") or [])
    warnings: List[str] = []
    printers, domains, resolved, records = [], {}, {}, {}
    global_allow = lists.get("global_allow_external") or []
    global_block = lists.get("global_block_external") or []
    global_domains = lists.get("block_domains") or []
    for p in settings.get("printers") or []:
        if p.get("connection") == "usb":
            continue  # a USB printer has no network traffic of its own
        mode = (mode_override or {}).get(p["id"], p.get("mode", "monitor"))
        entry = {
            "id": p["id"], "mode": mode,
            "ipv4": list(p.get("ipv4") or []), "ipv6": list(p.get("ipv6") or []),
            "mac": p.get("mac") or None, "iface": p.get("iface") or None,
            "restrict_lan": bool(p.get("restrict_lan")),
            "dns_servers": list(p.get("dns_servers") or []),
            "allow_local": [_ep(e) for e in p.get("allow_local") or []],
            "allow_external": [_ep(e) for e in (p.get("allow_external") or []) + global_allow],
            "block_external": sorted(set((p.get("block_external") or []) + global_block)),
            "log": bool(p.get("log", True)),
        }
        if entry["mac"] is None:
            entry.pop("mac")
        if entry["iface"] is None:
            entry.pop("iface")
        pdomains = sorted(set((p.get("block_domains") or []) + global_domains))
        if mode == "privacy" and pdomains:
            domains[p["id"]] = pdomains
            if resolve_domains:
                extra = []
                for d in pdomains:
                    if d.startswith("*."):
                        warnings.append(f"{d}: wildcard domains cannot be resolved to addresses; "
                                        f"only providers with native domain blocking enforce them")
                        continue
                    addrs = resolved.get(d)
                    if addrs is None:
                        addrs = resolved[d] = resolver(d)
                    if not addrs:
                        warnings.append(f"{d}: did not resolve; not blocked by address")
                    extra += [a for a in addrs if _is_external(a, lan)]
                entry["block_external"] = sorted(set(entry["block_external"]) | set(extra))
        if mode == "strict" and not entry.get("mac") and not entry["ipv6"]:
            warnings.append(f"{p.get('name') or p['id']}: no MAC address and no IPv6 address, so IPv6 "
                            f"traffic from this printer cannot be matched")
        if mode == "strict" and entry["dns_servers"] == []:
            warnings.append(f"{p.get('name') or p['id']}: no approved DNS server; in Strict Mode DNS only "
                            f"works to local resolvers")
        printers.append(entry)
        records[p["id"]] = copy.deepcopy(p)
    doc = {"version": 1, "owner": install_id, "generation": int(generation), "lan_networks": lan,
           "protected_addresses": protected, "printers": printers,
           "log_rate": int(((settings.get("provider") or {}).get("nftables") or {}).get("log_rate", 10))}
    return Desired(doc, domains, resolved, records, warnings)


def _ep(e):
    out = {"addr": e["addr"], "proto": e.get("proto") or "any"}
    if e.get("ports"):
        out["ports"] = list(e["ports"])
    return out


def _is_external(addr: str, lan: List[str]) -> bool:
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return False
    for n in lan:
        net = ipaddress.ip_network(n, strict=False)
        if a.version == net.version and a in net:
            return False
    return not (a.is_loopback or a.is_link_local or a.is_multicast)
