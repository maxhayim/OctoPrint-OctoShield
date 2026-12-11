# SPDX-License-Identifier: AGPL-3.0-or-later
"""OctoShield service: wires storage, the firewall manager, monitoring,
discovery and alerts together. Independent of OctoPrint so it can be tested
directly; ``plugin.py`` is a thin adapter around it.
"""

import ipaddress
import os
import platform
import socket
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from .database import Database
from .devices import discovery
from .firewall.manager import FirewallManager, ManagerError
from .firewall.providers import ProviderError, describe_all
from .firewall.providers.nftables import bundled_helper_sha256, install_commands
from .firewall.providers.simulated import SimulatedProvider
from .intelligence.classify import Classifier, suggest_lan_networks
from .intelligence.geoip import GeoIP
from .monitoring import collector
from .monitoring.dns import DnsLogReader
from .monitoring.syslog import SyslogReceiver
from .notifications.alerts import Alerts
from .reports import export
from .security import collect_secrets, redact, strip_secrets


class OctoShieldService:
    def __init__(self, data_folder: str, get_settings: Callable[[], Dict[str, Any]], install_id: str,
                 is_printing: Callable[[], bool] = lambda: False, push: Optional[Callable] = None,
                 logger=None, connector_info: Optional[Callable[[], Dict[str, Any]]] = None, resolver=None,
                 version: str = "unknown"):
        self.data_folder = data_folder
        self.version = version
        self.get_settings = get_settings
        self.install_id = install_id
        self.logger = logger
        self.push = push or (lambda *_a, **_k: None)
        self.connector_info = connector_info or (lambda: {})
        self.db = Database(os.path.join(data_folder, "octoshield.db"))
        self.alerts = Alerts(self.db, get_settings, push=lambda a: self.push("alert", a), logger=logger)
        self.manager = FirewallManager(self.db, get_settings, install_id, is_printing=is_printing,
                                       alert=self.alerts, logger=logger, resolver=resolver,
                                       notify=lambda kind, data: self.push(kind, data))
        self._geoip = None
        self._geoip_sig = None
        self._syslog = None
        self._syslog_sig = None
        self._dns = None
        self._stop = threading.Event()
        self._thread = None
        self._last_collect = None
        self._last_verify = 0.0
        self._last_cleanup = 0.0
        self.last_collect_info: Dict[str, Any] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ lifecycle
    def start(self):
        self.manager.tick()  # restart recovery: expire maintenance, settle confirmations
        self._apply_monitoring_settings()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="octoshield-worker")
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._syslog:
            self._syslog.stop()
        if self._geoip:
            self._geoip.close()

    def settings_changed(self):
        self._apply_monitoring_settings()
        # what the last collection could not see may no longer hold: drop it and collect at the next tick
        self.last_collect_info = {}
        self._last_collect = None

    def _apply_monitoring_settings(self):
        s = self.get_settings()
        g = s.get("geoip") or {}
        sig = (g.get("enabled"), g.get("country_db"), g.get("asn_db"))
        if sig != self._geoip_sig:
            if self._geoip:
                self._geoip.close()
            self._geoip = GeoIP(g.get("country_db"), g.get("asn_db")) if g.get("enabled") else None
            self._geoip_sig = sig
        sl = ((s.get("monitoring") or {}).get("syslog")) or {}
        ssig = (sl.get("enabled"), sl.get("bind"), sl.get("port"), tuple(sl.get("allowed_sources") or []))
        if ssig != self._syslog_sig:
            if self._syslog:
                self._syslog.stop()
                self._syslog = None
            if sl.get("enabled"):
                self._syslog = SyslogReceiver(sl.get("bind"), sl.get("port", 5514), sl.get("allowed_sources"),
                                              self.logger)
                self._syslog.start()
            self._syslog_sig = ssig
        d = s.get("dns") or {}
        if d.get("enabled") and d.get("log_path"):
            if not self._dns or self._dns.path != d["log_path"]:
                self._dns = DnsLogReader(d["log_path"])
        else:
            self._dns = None

    def _loop(self):
        if self.manager.applied():
            try:
                self.manager.verify()   # re-establish verified state after a restart
            except ManagerError:
                pass
            self._last_verify = time.time()
        while not self._stop.wait(5):
            s = self.get_settings()
            mon = s.get("monitoring") or {}
            interval = max(10, int(mon.get("interval", 30)))
            try:
                self.manager.tick()
                if mon.get("enabled", True) and (self._last_collect is None or
                                                 time.time() - self._last_collect >= interval):
                    self.collect_once()
                verify_every = max(60, int((s.get("protection") or {}).get("verify_interval", 300)))
                if time.time() - self._last_verify >= verify_every and self.manager.applied():
                    self._last_verify = time.time()
                    try:
                        self.manager.verify()
                    except ManagerError:
                        pass
                    self.push("status", None)
                if time.time() - self._last_cleanup >= 3600:
                    self._last_cleanup = time.time()
                    r = s.get("retention") or {}
                    self.db.cleanup(int(r.get("days", 30)), int(r.get("max_db_mb", 200)) * 1024 * 1024)
            except Exception:  # noqa: BLE001 - the worker must keep running
                if self.logger:
                    self.logger.exception("OctoShield worker iteration failed")

    # ------------------------------------------------------------------ monitoring
    def classifier(self) -> Classifier:
        return Classifier((self.get_settings().get("network") or {}).get("lan_networks") or [])

    def learned_addresses(self) -> Dict[str, List[str]]:
        """Current IPs of managed printers learned from the device table by MAC."""
        by_mac = {}
        for d in self.db.devices(include_dismissed=True):
            if d.get("mac"):
                by_mac[d["mac"]] = [a for a in (d.get("ipv4"), d.get("ipv6")) if a]
        out = {}
        for p in self.get_settings().get("printers") or []:
            if p.get("mac") and p["mac"] in by_mac:
                out[p["id"]] = by_mac[p["mac"]]
        return out

    def collect_once(self) -> Dict[str, Any]:
        with self._lock:
            s = self.get_settings()
            interval = max(10, int((s.get("monitoring") or {}).get("interval", 30)))
            since = self._last_collect or (time.time() - interval)
            self._last_collect = time.time()
            desired = self.manager._applied_desired()
            info = {"ts": self._last_collect, "sources": [], "limitations": [], "stored": 0}
            if desired is None:
                try:
                    desired = self.manager.build(resolve=False)
                except ManagerError as exc:
                    info["limitations"].append(str(exc))
                    self.last_collect_info = info
                    return info
            addr_map = collector.printer_addresses(desired, self.learned_addresses())
            rows: List[Dict[str, Any]] = []
            prov = self.manager.provider()
            if prov is None:
                info["limitations"].append("No firewall provider: OctoShield cannot observe printer traffic")
            else:
                try:
                    res = prov.collect(since, desired, addr_map=addr_map, bucket=interval)
                    rows += res.get("observations") or []
                    info["sources"] += res.get("sources") or []
                    info["limitations"] += res.get("limitations") or []
                    self._store_counters(res.get("counters") or {})
                except ProviderError as exc:
                    info["limitations"].append(f"Provider data unavailable: {exc}")
            if self._syslog:
                lines = self._syslog.drain()
                if lines:
                    rows += collector.from_netfilter_log(lines, addr_map, desired.printer_ids(), "syslog", interval)
                info["sources"].append("gateway syslog")
            names = {}
            if self._dns:
                names = self._dns.poll(set(addr_map))
                info["sources"].append("DNS log")
                if self._dns.error:
                    info["limitations"].append(self._dns.error)
            if self.manager.provider_key() == "simulated":
                names = dict(SimulatedProvider.dns_names(), **names)
            collector.enrich(rows, self.classifier(), self._geoip, names)
            self._alert_on(rows)
            info["stored"] = self.db.add_observations(rows)
            self.last_collect_info = info
            if rows:
                self.push("activity", {"count": len(rows)})
            return info

    def _store_counters(self, counters):
        if not counters:
            return
        ts = int(time.time())
        for pid, kinds in collector.split_counters(counters).items():
            self.db.add_counters(ts, pid, kinds)

    def _alert_on(self, rows):
        applied_modes = (self.manager.applied() or {}).get("modes") or {}
        for r in rows:
            if r.get("scope") != "external" or not r.get("remote_ip"):
                continue
            new = self.db.touch_destination(r["printer_id"], r["remote_ip"], int(r["ts"]), r.get("domain"), "external")
            where = r.get("domain") or r["remote_ip"]
            if new:
                self.alerts("new_destination", "info", f"{r['printer_id']}: new external destination {where}",
                            f"{r.get('proto') or ''} port {r.get('remote_port') or '?'} "
                            f"({r.get('country') or 'country unknown'})", r["printer_id"],
                            dedupe=f"newdst:{r['printer_id']}:{r['remote_ip']}")
            if r["action"] == "blocked":
                self.alerts("blocked_attempt", "warning", f"{r['printer_id']}: blocked connection to {where}",
                            None, r["printer_id"], dedupe=f"blocked:{r['printer_id']}:{r['remote_ip']}")
            elif applied_modes.get(r["printer_id"]) == "strict" and r["action"] in ("observed", "allowed") \
                    and r.get("direction") == "out":
                maint = (self.db.get_state("maintenance") or {}).get(r["printer_id"])
                if not maint:
                    self.alerts("unexpected_external", "error",
                                f"{r['printer_id']}: external traffic in Strict Mode to {where}",
                                "Traffic reached an external address while Strict Mode is applied. Check for an "
                                "alternate gateway, an allow exception or a policy drift.", r["printer_id"],
                                dedupe=f"unexpected:{r['printer_id']}:{r['remote_ip']}")

    # ------------------------------------------------------------------ discovery
    def discover(self, sources: Optional[List[str]] = None) -> Dict[str, Any]:
        s = self.get_settings().get("discovery") or {}
        timeout = float(s.get("timeout", 3))
        sources = sources or ["neighbors", "dhcp", "mdns", "ssdp", "provider", "octoprint"]
        records, errors = [], []
        if "neighbors" in sources and s.get("neighbors", True):
            records += discovery.neighbors()
        if "dhcp" in sources and s.get("dhcp_lease_files"):
            records += discovery.dhcp_leases(s["dhcp_lease_files"])
        if "mdns" in sources and s.get("mdns", True):
            records += discovery.mdns(timeout)
        if "ssdp" in sources and s.get("ssdp", True):
            records += discovery.ssdp(timeout)
        if "provider" in sources and s.get("provider_inventory", True):
            prov = self.manager.provider()
            if prov is not None and prov.capabilities().get("device_discovery"):
                try:
                    records += prov.discover_devices()
                except ProviderError as exc:
                    errors.append(f"Provider inventory: {exc}")
        if "octoprint" in sources:
            info = self.connector_info() or {}
            if info.get("host"):
                records.append({"ipv4": info["host"] if discovery.valid_ip(info["host"]) else None,
                                "hostname": None if discovery.valid_ip(info["host"]) else info["host"],
                                "name": info.get("name") or info.get("connector"),
                                "ecosystem": info.get("ecosystem"), "sources": ["octoprint"],
                                "confidence": "reported"})
        merged = discovery.merge(records)
        new = []
        managed_macs = {p.get("mac") for p in self.get_settings().get("printers") or [] if p.get("mac")}
        for d in merged:
            if self.db.upsert_device(d) and d.get("likely_printer") and d.get("mac") not in managed_macs:
                new.append(d)
                self.alerts("new_printer", "info", f"New device that looks like a printer: "
                            f"{d.get('name') or d.get('hostname') or d.get('ipv4')}",
                            "Not protected until you add it and apply a policy.",
                            dedupe=f"newprinter:{d.get('mac') or d.get('ipv4')}")
        self._check_ip_changes()
        return {"devices": self.db.devices(), "new": new, "errors": errors}

    def _check_ip_changes(self):
        by_mac = {d["mac"]: d for d in self.db.devices(include_dismissed=True) if d.get("mac")}
        for p in self.get_settings().get("printers") or []:
            d = by_mac.get(p.get("mac") or "")
            if d and d.get("ipv4") and p.get("ipv4") and d["ipv4"] not in p["ipv4"]:
                self.alerts("ip_change", "warning", f"{p['name']}: address changed to {d['ipv4']}",
                            f"Configured: {', '.join(p['ipv4'])}. Rules matched by MAC still apply; rules "
                            f"and monitoring matched by IP do not. Use a DHCP reservation.", p["id"],
                            dedupe=f"ipchange:{p['id']}:{d['ipv4']}")

    # ------------------------------------------------------------------ overview & reports
    def overview(self, hours: int = 24) -> Dict[str, Any]:
        since = int(time.time()) - hours * 3600
        st = self.manager.statuses()
        summary = self.db.summary(since)
        monitoring_ok = bool(self.last_collect_info.get("sources"))
        unverified_devices = len([d for d in self.db.devices() if d.get("likely_printer") or
                                  d.get("confidence") == "inferred"])
        maint = st.get("maintenance") or {}
        return {"version": self.version, "status": st, "summary": summary, "monitoring": self.last_collect_info,
                "monitoring_available": monitoring_ok,
                "simulation": self.manager.provider_key() == "simulated",
                "unverified_devices": unverified_devices,
                "maintenance_active": len([1 for v in maint.values() if v.get("until", 0) > time.time()]),
                "alerts": self.db.alerts(10, unacknowledged=True), "hours": hours}

    def report(self, since: int, limit: int = 5000) -> Dict[str, Any]:
        obs = self.db.query_observations(since=since, limit=min(limit, 1000))["rows"]
        if limit > 1000:
            off = 1000
            while off < limit:
                more = self.db.query_observations(since=since, limit=1000, offset=off)["rows"]
                if not more:
                    break
                obs += more
                off += 1000
        return {"generated": int(time.time()), "since": since, "version": self.version,
                "provider": self.manager.provider_key(), "status": self.manager.statuses(),
                "summary": self.db.summary(since), "by_country": self.db.by_country(since),
                "timeseries": self.db.timeseries(since), "observations": obs,
                "policy_history": [dict(h, policy=None) for h in self.db.policy_history(200) if h["ts"] >= since],
                "alerts": [a for a in self.db.alerts(500) if a["ts"] >= since],
                "audit": self.db.audit_log(500, since)}

    def export(self, fmt: str, since: int) -> str:
        rep = self.report(since)
        if fmt == "csv":
            return export.to_csv(rep["observations"])
        if fmt == "html":
            return export.to_html(rep)
        return export.to_json(rep)

    # ------------------------------------------------------------------ diagnostics
    def host_networks(self) -> List[str]:
        nets = []
        try:
            import json
            import subprocess

            res = subprocess.run(["ip", "-j", "addr"], capture_output=True, text=True, timeout=5)
            for iface in json.loads(res.stdout or "[]"):
                for a in iface.get("addr_info", []):
                    nets.append(f"{a['local']}/{a['prefixlen']}")
        except Exception:  # noqa: BLE001
            try:
                for info in socket.getaddrinfo(socket.gethostname(), None):
                    ip = info[4][0]
                    nets.append(f"{ip}/24" if ":" not in ip else f"{ip}/64")
            except OSError:
                pass
        return nets

    def host_addresses(self) -> List[str]:
        out = []
        for n in self.host_networks():
            ip = n.split("/")[0]
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not (a.is_loopback or a.is_link_local):
                out.append(str(a))
        return sorted(set(out))

    def suggestions(self) -> Dict[str, Any]:
        return {"lan_networks": suggest_lan_networks(self.host_networks()),
                "protected_addresses": self.host_addresses()}

    def diagnostics(self, user_name: str = "pi") -> Dict[str, Any]:
        s = self.get_settings()
        prov_diag = {}
        prov = self.manager.provider()
        if prov is not None:
            try:
                prov_diag = prov.diagnostics()
            except Exception as exc:  # noqa: BLE001
                prov_diag = {"ok": False, "problems": [redact(str(exc))]}
        helper_path = ((s.get("provider") or {}).get("nftables") or {}).get("helper_path") or ""
        st = self.manager.statuses()
        v6 = {p["printer_id"]: ((self.db.get_state("verification") or {}).get("results") or {}).get(
            p["printer_id"], {}).get("ipv6", "unknown") for p in st["printers"]}
        out = {
            "version": self.version, "python": platform.python_version(), "platform": platform.platform(),
            "provider": self.manager.provider_key(), "providers": describe_all(),
            "provider_diagnostics": prov_diag, "config_problems": self.manager.config_problems(),
            "applied": {k: v for k, v in (self.manager.applied() or {}).items() if k in ("hash", "generation", "ts",
                                                                                          "user", "provider", "modes")},
            "verification": self.db.get_state("verification"),
            "ipv6_coverage": v6,
            "monitoring": self.last_collect_info,
            "syslog": self._syslog.status() if self._syslog else None,
            "geoip": self._geoip.status() if self._geoip else {"available": False, "library": GeoIP.library_available()},
            "dns": {"enabled": bool(self._dns), "error": self._dns.error if self._dns else None},
            "database": {"path": self.db.path, "size_bytes": self.db.size_bytes(),
                         "schema_version": self.db.schema_version(),
                         "restored_from_backup": self.db.restored_from_backup},
            "nftables_helper": {"bundled_sha256": bundled_helper_sha256(), "path": helper_path,
                                "install_commands": install_commands(helper_path or "/usr/local/sbin/octoshield-helper",
                                                                     user_name)},
            "suggestions": self.suggestions(),
        }
        secrets = collect_secrets(s)
        return _redact_tree(out, secrets)

    def diagnostics_report(self, user_name="pi") -> str:
        import json

        diag = self.diagnostics(user_name)
        diag["settings"] = strip_secrets(self.get_settings())
        text = json.dumps(diag, indent=2, default=str)
        return redact(text, collect_secrets(self.get_settings()))


def _redact_tree(obj, secrets):
    if isinstance(obj, dict):
        return {k: _redact_tree(v, secrets) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact_tree(v, secrets) for v in obj]
    if isinstance(obj, str):
        return redact(obj, secrets)
    return obj
