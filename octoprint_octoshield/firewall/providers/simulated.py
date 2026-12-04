# SPDX-License-Identifier: AGPL-3.0-or-later
"""Simulated provider for automated tests and UI demonstrations.

It keeps the "applied" policy in memory and, if enabled, invents traffic
from documentation-only address ranges (RFC 5737 / RFC 3849) and
example.com names. Everything it produces is labelled as simulated; a
printer using it is always shown in "Simulation Mode", never as protected.
"""

import random
import time

from ..helper import octoshield_helper as helper
from .base import Provider, ProviderError

SIM_DESTINATIONS = [
    ("198.51.100.10", 443, "tcp", "telemetry.example.com"),
    ("198.51.100.23", 8883, "tcp", "mqtt.example.net"),
    ("203.0.113.7", 123, "udp", "time.example.org"),
    ("2001:db8::10", 443, "tcp", "cloud.example.com"),
]


class SimulatedProvider(Provider):
    key = "simulated"
    name = "Simulation (no real firewall)"
    simulated = True
    description = ("For tests and demonstrations only. Nothing is enforced and all traffic shown is invented "
                   "from documentation address ranges.")
    docs = "docs/providers/simulated.md"

    # shared across instances so a re-created provider keeps its state, like a real firewall would
    STATE = {"applied": None, "previous": None, "maintenance": {}, "fail_next_apply": False}

    @classmethod
    def capabilities(cls):
        return {"device_discovery": True, "rule_create": "simulated", "rule_inspect": "simulated",
                "rule_remove": "simulated", "rule_persistence": False, "traffic_monitoring": "simulated",
                "connection_logging": "simulated", "dns_logging": "simulated", "ipv4": "simulated",
                "ipv6": "simulated", "lan_isolation": "simulated", "allow_block_lists": True,
                "domain_blocking": "simulated", "policy_verification": "simulated",
                "policy_rollback": True, "maintenance_expiry": "simulated",
                "modes": ["monitor", "privacy", "strict"]}

    @classmethod
    def reset(cls):
        cls.STATE.update(applied=None, previous=None, maintenance={}, fail_next_apply=False)

    def test_connection(self):
        return {"ok": True, "problems": [], "simulated": True}

    def discover_devices(self):
        return [{"mac": "02:00:5e:00:53:01", "ipv4": "192.0.2.50", "hostname": "sim-printer",
                 "name": "Simulated printer", "manufacturer": "Simulation", "sources": ["simulated"],
                 "confidence": "simulated"}]

    def preview(self, desired):
        return {"format": "nft", "text": "# SIMULATION — nothing will be enforced\n" + helper.render(desired.validated),
                "hash": desired.hash}

    def apply(self, desired, confirm_timeout=None):
        if self.STATE["fail_next_apply"]:
            self.STATE["fail_next_apply"] = False
            raise ProviderError("Simulated apply failure")
        self.STATE["previous"] = self.STATE["applied"]
        self.STATE["applied"] = {"hash": desired.hash, "doc": desired.doc}
        return {"ok": True, "hash": desired.hash, "simulated": True}

    def rollback(self, snapshot=None):
        self.STATE["applied"] = self.STATE["previous"]
        return {"ok": True, "simulated": True}

    def inspect(self):
        return {"simulated": True, "applied": self.STATE["applied"]}

    def verify(self, desired):
        applied = self.STATE["applied"] or {}
        return {p["id"]: {"policy_match": applied.get("hash") == desired.hash, "path_observed": True,
                          "ipv6": "covered", "details": ["Simulated verification"], "simulated": True}
                for p in desired.doc["printers"]}

    def remove_all(self):
        self.STATE["applied"] = None
        return {"ok": True, "simulated": True}

    def start_maintenance(self, printer_id, seconds, destinations, desired):
        until = time.time() + seconds
        self.STATE["maintenance"][printer_id] = until
        return {"ok": True, "until": until, "enforced_by": "simulated"}

    def end_maintenance(self, printer_id, desired):
        self.STATE["maintenance"].pop(printer_id, None)
        return {"ok": True}

    def collect(self, since, desired, addr_map=None, bucket=60):
        if not self.config.get("generate_traffic", True):
            return {"observations": [], "counters": {}, "sources": ["simulated"], "limitations": []}
        ts = int(time.time()) // bucket * bucket
        rows = []
        for p in desired.doc["printers"]:
            for ip, port, proto, _name in random.sample(SIM_DESTINATIONS, 2):  # nosec B311
                blocked = p["mode"] == "strict" and time.time() >= self.STATE["maintenance"].get(p["id"], 0)
                rows.append({"ts": ts, "printer_id": p["id"], "direction": "out", "proto": proto,
                             "remote_ip": ip, "remote_port": port,
                             "action": "blocked" if blocked else "observed",
                             "bytes_out": None if blocked else random.randint(200, 5000),  # nosec B311
                             "bytes_in": None if blocked else random.randint(200, 20000),  # nosec B311
                             "packets": random.randint(1, 20), "count": 1, "source": "simulated"})  # nosec B311
        return {"observations": rows, "counters": {}, "sources": ["simulated"], "limitations": []}

    @staticmethod
    def dns_names():
        return {ip: name for ip, _p, _proto, name in SIM_DESTINATIONS}
