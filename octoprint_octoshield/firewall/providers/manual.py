# SPDX-License-Identifier: AGPL-3.0-or-later
"""Manual provider: generated instructions for firewalls OctoShield cannot drive.

OctoShield shows the administrator what to configure and records that they
say it was done. It can never verify that, so a printer protected this way is
at best "Protected — Unverified".
"""

import time

from ..helper import octoshield_helper as helper
from .base import Provider, ProviderError

PLATFORMS = {
    "nftables": "Linux nftables (another Linux router)",
    "iptables": "Linux iptables (legacy)",
    "openwrt": "OpenWrt (fw4 / UCI)",
    "generic": "Any firewall (plain-language rules)",
}


class ManualProvider(Provider):
    key = "manual"
    name = "Manual (generated instructions)"
    description = ("Generates rules and step-by-step instructions for a router OctoShield cannot control. "
                   "Nothing is applied automatically and nothing can be verified independently.")
    docs = "docs/providers/manual.md"

    @classmethod
    def capabilities(cls):
        return {"device_discovery": False, "rule_create": "instructions", "rule_inspect": False,
                "rule_remove": "instructions", "rule_persistence": "router-dependent",
                "traffic_monitoring": False, "connection_logging": False, "dns_logging": False,
                "ipv4": True, "ipv6": "instructions", "lan_isolation": "instructions",
                "allow_block_lists": True, "domain_blocking": "router-dependent",
                "policy_verification": False, "policy_rollback": False, "maintenance_expiry": False,
                "modes": ["privacy", "strict"]}

    def test_connection(self):
        return {"ok": True, "problems": [], "note": "Nothing to connect to: rules are applied by hand."}

    def preview(self, desired):
        platform = self.config.get("platform") or "nftables"
        if platform not in PLATFORMS:
            raise ProviderError(f"Unknown platform {platform}")
        text = {"nftables": self._nft, "iptables": self._iptables, "openwrt": self._openwrt,
                "generic": self._generic}[platform](desired)
        return {"format": platform, "text": text, "hash": desired.hash,
                "note": "Put these rules into your firewall yourself, then approve and apply here to record it. "
                        "OctoShield cannot check that they are in effect."}

    def apply(self, desired, confirm_timeout=None):
        return {"ok": True, "hash": desired.hash, "recorded_at": time.time(), "verified": False,
                "note": "Recorded as applied by the administrator; not independently verifiable."}

    def rollback(self, snapshot=None):
        return {"ok": True, "note": "Remove the rules from your router by hand (see the previous preview)."}

    def inspect(self):
        return {"note": "Manual rules cannot be inspected."}

    def verify(self, desired):
        return {p["id"]: {"policy_match": None, "path_observed": None, "ipv6": "unknown",
                          "details": ["Manual rules cannot be verified by OctoShield"]}
                for p in desired.doc["printers"]}

    def remove_all(self):
        return {"ok": True, "note": "Remove the OctoShield rules from your router by hand."}

    def start_maintenance(self, printer_id, seconds, destinations, desired):
        raise ProviderError("Maintenance windows need a provider OctoShield controls")

    end_maintenance = start_maintenance

    # ------------------------------------------------------------------ generators
    @staticmethod
    def _nft(desired):
        return ("# Load on the router that routes the printer's traffic:\n"
                "#   nft -f octoshield.nft\n"
                "# Only table inet octoshield is created or replaced.\n\n" + helper.render(desired.validated))

    @staticmethod
    def _iptables(desired):
        out = ["# iptables/ip6tables rules in a dedicated OCTOSHIELD chain (remove with: iptables -D FORWARD "
               "-j OCTOSHIELD; iptables -F OCTOSHIELD; iptables -X OCTOSHIELD)",
               "iptables -N OCTOSHIELD 2>/dev/null || iptables -F OCTOSHIELD",
               "ip6tables -N OCTOSHIELD 2>/dev/null || ip6tables -F OCTOSHIELD",
               "iptables -C FORWARD -j OCTOSHIELD 2>/dev/null || iptables -I FORWARD 1 -j OCTOSHIELD",
               "ip6tables -C FORWARD -j OCTOSHIELD 2>/dev/null || ip6tables -I FORWARD 1 -j OCTOSHIELD"]
        lan4 = [n for n in desired.doc["lan_networks"] if ":" not in n]
        lan6 = [n for n in desired.doc["lan_networks"] if ":" in n]
        for p in desired.doc["printers"]:
            if p["mode"] == "monitor":
                continue
            srcs4 = [f"-s {a}" for a in p.get("ipv4", [])] or ([f"-m mac --mac-source {p['mac']}"] if p.get("mac") else [])
            srcs6 = [f"-s {a}" for a in p.get("ipv6", [])] or ([f"-m mac --mac-source {p['mac']}"] if p.get("mac") else [])
            for tool, srcs, lan in (("iptables", srcs4, lan4), ("ip6tables", srcs6, lan6)):
                for s in srcs:
                    out.append(f"# {p['id']} ({p['mode']})")
                    for n in lan:
                        out.append(f"{tool} -A OCTOSHIELD {s} -d {n} -j RETURN")
                    for e in p.get("allow_external", []):
                        if (":" in e["addr"]) == (tool == "ip6tables"):
                            out.append(f"{tool} -A OCTOSHIELD {s} -d {e['addr']} -j ACCEPT")
                    if p["mode"] == "strict":
                        out.append(f"{tool} -A OCTOSHIELD {s} -j DROP")
                    else:
                        for n in p.get("block_external", []):
                            if (":" in n) == (tool == "ip6tables"):
                                out.append(f"{tool} -A OCTOSHIELD {s} -d {n} -j DROP")
        out.append("# Persist with your distribution's tool, e.g. netfilter-persistent save")
        return "\n".join(out) + "\n"

    @staticmethod
    def _openwrt(desired):
        out = ["# OpenWrt (fw4). Run on the router, then: uci commit firewall && /etc/init.d/firewall reload",
               "# Assumes the printer is in zone 'lan' and the internet is zone 'wan'."]
        for p in desired.doc["printers"]:
            if p["mode"] == "monitor":
                continue
            src = []
            if p.get("mac"):
                src.append(f"uci add_list firewall.@rule[-1].src_mac='{p['mac']}'")
            for a in p.get("ipv4", []) + p.get("ipv6", []):
                src.append(f"uci add_list firewall.@rule[-1].src_ip='{a}'")
            for i, e in enumerate(p.get("allow_external", [])):
                out += ["uci add firewall rule", f"uci set firewall.@rule[-1].name='OctoShield {p['id']} allow {i}'",
                        "uci set firewall.@rule[-1].src='lan'", "uci set firewall.@rule[-1].dest='wan'",
                        f"uci set firewall.@rule[-1].dest_ip='{e['addr']}'", "uci set firewall.@rule[-1].target='ACCEPT'"] + src
            if p["mode"] == "strict":
                out += ["uci add firewall rule", f"uci set firewall.@rule[-1].name='OctoShield {p['id']} block wan'",
                        "uci set firewall.@rule[-1].src='lan'", "uci set firewall.@rule[-1].dest='wan'",
                        "uci set firewall.@rule[-1].proto='all'", "uci set firewall.@rule[-1].family='any'",
                        "uci set firewall.@rule[-1].target='REJECT'"] + src
            else:
                for n in p.get("block_external", []):
                    out += ["uci add firewall rule", f"uci set firewall.@rule[-1].name='OctoShield {p['id']} block {n}'",
                            "uci set firewall.@rule[-1].src='lan'", "uci set firewall.@rule[-1].dest='wan'",
                            f"uci set firewall.@rule[-1].dest_ip='{n}'", "uci set firewall.@rule[-1].proto='all'",
                            "uci set firewall.@rule[-1].target='REJECT'"] + src
        return "\n".join(out) + "\n"

    @staticmethod
    def _generic(desired):
        out = ["Create these rules on the firewall that routes the printer's traffic to the internet.",
               "Put any 'allow' rule above the matching 'block' rule. Apply them to IPv4 AND IPv6.", ""]
        for p in desired.doc["printers"]:
            who = ", ".join(filter(None, [p.get("mac") and f"MAC {p['mac']}"] + p.get("ipv4", []) + p.get("ipv6", [])))
            out.append(f"Printer {p['id']} ({who}) — {p['mode'].title()} Mode")
            for e in p.get("allow_external", []):
                out.append(f"  • ALLOW from the printer to {e['addr']} {e.get('proto', 'any')} "
                           f"{','.join(map(str, e.get('ports', []))) or 'all ports'}")
            if p["mode"] == "strict":
                out.append("  • BLOCK from the printer to the internet (WAN), all protocols, IPv4 and IPv6")
            elif p["mode"] == "privacy":
                for n in p.get("block_external", []):
                    out.append(f"  • BLOCK from the printer to {n}")
                for d in desired.domains.get(p["id"], []):
                    out.append(f"  • BLOCK from the printer to domain {d} (if your firewall supports domains)")
            else:
                out.append("  • Monitor Mode: no blocking rules")
            if p.get("restrict_lan"):
                for e in p.get("allow_local", []):
                    out.append(f"  • ALLOW from the printer to local {e['addr']}")
                out.append("  • BLOCK from the printer to other local networks/VLANs")
            out.append("")
        return "\n".join(out)
