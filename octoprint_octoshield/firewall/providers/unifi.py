# SPDX-License-Identifier: AGPL-3.0-or-later
"""UniFi provider using the official local UniFi Network Integration API.

Endpoints (Integration API, Network 10.x; base ``https://<console>/proxy/network/integration/v1``,
``X-API-KEY`` header, key created locally under Settings → Control Plane → Integrations):

  GET  /sites                                   site list (id, internalReference, name)
  GET  /sites/{site}/firewall/zones             zone-based firewall zones (id, name, networkIds)
  GET  /sites/{site}/clients                    connected clients (macAddress, ipAddress, ...)
  GET  /sites/{site}/firewall/policies          policies (filter supported)
  POST /sites/{site}/firewall/policies          create
  PUT  /sites/{site}/firewall/policies/{id}     replace
  DELETE /sites/{site}/firewall/policies/{id}   delete
  GET/PUT /sites/{site}/firewall/policies/ordering?sourceFirewallZoneId=&destinationFirewallZoneId=

Requires the zone-based firewall (UniFi Network 9.0 or newer). No Ubiquiti
cloud account is needed. Every OctoShield policy has a name starting with
``OctoShield`` and a description carrying an ownership marker; policies
without that marker are never changed or deleted.

Not verified on hardware yet: see docs/providers/unifi.md.
"""

import json
import re
import time
from typing import Any, Dict, List

from ...security import ValidationError, validate_provider_url
from .base import Provider, ProviderError, ProviderUnavailable

BLOCK_KINDS = ("block-ext", "block-domains", "block-ips")
MARK_RE = re.compile(r"octoshield owner=(?P<owner>[A-Za-z0-9\-]+) printer=(?P<pid>[a-z0-9_]+) "
                     r"kind=(?P<kind>[a-z0-9\-]+)")


class UniFiProvider(Provider):
    key = "unifi"
    name = "UniFi (Integration API)"
    description = ("Creates zone-based firewall policies on a UniFi gateway (for example a Cloud Gateway "
                   "Ultra) through the official local Integration API. Needs UniFi Network 9.0+ with the "
                   "zone-based firewall and a local API key.")
    docs = "docs/providers/unifi.md"

    def __init__(self, config, logger=None, session=None, allowed_hosts=()):
        super().__init__(config, logger)
        self.allowed_hosts = list(allowed_hosts or [])
        self._session = session
        self._site_id = None
        self._zones = None

    @classmethod
    def capabilities(cls):
        return {"device_discovery": True, "rule_create": True, "rule_inspect": True, "rule_remove": True,
                "rule_persistence": True, "traffic_monitoring": "firewall syslog only",
                "connection_logging": "firewall syslog", "dns_logging": False, "ipv4": True, "ipv6": True,
                "lan_isolation": "between networks/zones", "allow_block_lists": True,
                "domain_blocking": True, "policy_verification": True,
                "policy_rollback": True, "maintenance_expiry": "octoprint",
                "modes": ["monitor", "privacy", "strict"]}

    # ------------------------------------------------------------------ HTTP
    def _http(self):
        if self._session is None:
            import requests

            self._session = requests.Session()
        return self._session

    def _base(self):
        url = (self.config.get("url") or "").rstrip("/")
        try:
            validate_provider_url(url, self.allowed_hosts)
        except ValidationError as exc:
            raise ProviderError(f"UniFi URL: {exc}") from None
        base_path = "/" + (self.config.get("base_path") or "/proxy/network/integration").strip("/")
        return f"{url}{base_path}/v1"

    def _verify(self):
        if self.config.get("ca_cert_path"):
            return self.config["ca_cert_path"]  # explicit trust of the console's own certificate
        return bool(self.config.get("verify_tls", True))

    def _req(self, method, path, body=None, params=None):
        if not self.config.get("api_key"):
            raise ProviderUnavailable("No UniFi API key configured")
        import requests

        try:
            res = self._http().request(method, self._base() + path, params=params,
                                       data=json.dumps(body) if body is not None else None,
                                       headers={"X-API-KEY": self.config["api_key"], "Accept": "application/json",
                                                "Content-Type": "application/json"},
                                       verify=self._verify(), timeout=float(self.config.get("timeout") or 10),
                                       allow_redirects=False)
        except requests.exceptions.SSLError as exc:
            raise ProviderUnavailable("TLS verification failed. Download the console's certificate and set it "
                                      f"under Firewall Providers → UniFi → Trusted certificate ({_short(exc)})") from None
        except requests.RequestException as exc:
            raise ProviderUnavailable(f"Cannot reach the UniFi console: {_short(exc)}") from None
        if res.status_code in (401, 403):
            raise ProviderUnavailable("The UniFi console refused the API key")
        if res.status_code == 404 and path.startswith("/sites/") and "firewall" in path:
            raise ProviderError("This UniFi Network version has no zone-based firewall policy API "
                                "(needs UniFi Network 9.0 or newer with zone-based firewall enabled)")
        if res.status_code >= 400:
            raise ProviderError(f"UniFi API {method} {path}: HTTP {res.status_code} {_short(res.text)}")
        if not res.content:
            return None
        try:
            return res.json()
        except ValueError:
            raise ProviderError("UniFi API returned something that is not JSON") from None

    def _pages(self, path, params=None):
        out, offset = [], 0
        while True:
            q = dict(params or {}, offset=offset, limit=200)
            page = self._req("GET", path, params=q) or {}
            data = page.get("data") or []
            out += data
            offset += len(data)
            if not data or offset >= int(page.get("totalCount") or 0) or offset > 20000:
                return out

    # ------------------------------------------------------------------ site / zones
    def site_id(self):
        if self._site_id:
            return self._site_id
        wanted = (self.config.get("site_id") or "").strip()
        sites = self._pages("/sites")
        if not sites:
            raise ProviderError("The console reports no sites")
        for s in sites:
            if wanted and wanted in (s.get("id"), s.get("internalReference"), s.get("name")):
                self._site_id = s["id"]
                return self._site_id
        if wanted:
            raise ProviderError(f"Site {wanted!r} not found; available: "
                                f"{', '.join(s.get('name', '?') for s in sites)}")
        if len(sites) > 1:
            raise ProviderError("Several sites exist; choose one under Firewall Providers → UniFi")
        self._site_id = sites[0]["id"]
        return self._site_id

    def zones(self):
        if self._zones is None:
            self._zones = self._pages(f"/sites/{self.site_id()}/firewall/zones")
        return self._zones

    def zone_id(self, name):
        for z in self.zones():
            if (z.get("name") or "").lower() == name.lower():
                return z["id"]
        raise ProviderError(f"Firewall zone {name!r} not found; zones: "
                            f"{', '.join(z.get('name', '?') for z in self.zones())}")

    # ------------------------------------------------------------------ operations
    def test_connection(self):
        sid = self.site_id()
        zones = [z.get("name") for z in self.zones()]
        problems = []
        for wanted in (self.config.get("internal_zone") or "Internal", self.config.get("external_zone") or "External"):
            if wanted not in zones:
                problems.append(f"Zone {wanted!r} not found")
        policies = self._pages(f"/sites/{sid}/firewall/policies")
        return {"ok": not problems, "site_id": sid, "zones": zones, "policies_total": len(policies),
                "octoshield_policies": len([p for p in policies if self._owned(p)]), "problems": problems}

    def discover_devices(self):
        out = []
        for c in self._pages(f"/sites/{self.site_id()}/clients"):
            if not c.get("macAddress"):
                continue
            out.append({"mac": c["macAddress"].lower(), "ipv4": c.get("ipAddress") if ":" not in
                        (c.get("ipAddress") or "") else None, "name": c.get("name"),
                        "hostname": c.get("name"), "sources": ["unifi"], "confidence": "reported",
                        "connection_type": c.get("type")})
        return out

    def _owned(self, policy, owner=None):
        m = MARK_RE.search(policy.get("description") or "")
        return bool(m) and (owner is None or m.group("owner") == owner)

    def desired_policies(self, desired) -> List[Dict[str, Any]]:
        internal = self.zone_id(self.config.get("internal_zone") or "Internal")
        external = self.zone_id(self.config.get("external_zone") or "External")
        owner = desired.doc["owner"]
        log = bool(self.config.get("logging", True))
        out = []

        def mk(pid, kind, name, action, dst_zone, dst_filter, mac, description=""):
            src = {"firewallZoneId": internal,
                   "trafficFilter": {"type": "MAC_ADDRESS", "macAddressFilter": {"macAddresses": [mac]}}}
            dst = {"firewallZoneId": dst_zone}
            if dst_filter:
                dst["trafficFilter"] = dst_filter
            act = {"type": action} if action != "ALLOW" else {"type": "ALLOW", "allowReturnTraffic": True}
            return {"name": f"OctoShield {name}"[:64], "enabled": True, "action": act,
                    "source": src, "destination": dst, "ipProtocolScope": {"ipVersion": "IPV4_AND_IPV6"},
                    "loggingEnabled": log,
                    "description": f"octoshield owner={owner} printer={pid} kind={kind} {description}".strip()}

        def ip_filter(eps):
            items = []
            for e in eps:
                a = e["addr"] if isinstance(e, dict) else e
                items.append({"type": "SUBNET", "value": a} if "/" in a and not a.endswith(("/32", "/128"))
                             else {"type": "IP_ADDRESS", "value": a.split("/")[0]})
            return {"type": "IP_ADDRESS", "ipAddressFilter": {"type": "IP_ADDRESSES", "items": items,
                                                               "matchOpposite": False}}

        for p in desired.doc["printers"]:
            pid, mode, mac = p["id"], p["mode"], p.get("mac")
            if not mac:
                raise ProviderError(f"Printer {pid}: UniFi policies match the printer by MAC address; add it")
            label = desired.printers.get(pid, {}).get("name") or pid
            if mode == "strict":
                for i, e in enumerate(p.get("allow_external") or []):
                    out.append(mk(pid, f"allow-ext-{i}", f"{label} allow {e['addr']}", "ALLOW", external,
                                  ip_filter([e]), mac))
                out.append(mk(pid, "block-ext", f"{label} block internet", "BLOCK", external, None, mac))
            elif mode == "privacy":
                if desired.domains.get(pid):
                    out.append(mk(pid, "block-domains", f"{label} block domains", "BLOCK", external,
                                  {"type": "DOMAIN", "domainFilter": {"type": "DOMAINS",
                                                                      "domains": desired.domains[pid][:100]}}, mac))
                listed = [n for n in p.get("block_external") or []]
                if listed:
                    out.append(mk(pid, "block-ips", f"{label} block listed", "BLOCK", external,
                                  ip_filter(listed), mac))
            if p.get("restrict_lan"):
                for i, e in enumerate(p.get("allow_local") or []):
                    out.append(mk(pid, f"allow-lan-{i}", f"{label} allow {e['addr']}", "ALLOW", internal,
                                  ip_filter([e]), mac))
                out.append(mk(pid, "block-lan", f"{label} block LAN", "BLOCK", internal, None, mac))
        return out

    def _current(self, owner):
        pols = self._pages(f"/sites/{self.site_id()}/firewall/policies")
        return [p for p in pols if self._owned(p, owner)]

    @staticmethod
    def _key(policy):
        m = MARK_RE.search(policy.get("description") or "")
        return (m.group("pid"), m.group("kind")) if m else None

    @staticmethod
    def _essence(policy, with_enabled=True):
        keep = ("name", "enabled", "action", "source", "destination", "ipProtocolScope", "loggingEnabled")
        return json.dumps({k: policy.get(k) for k in keep if with_enabled or k != "enabled"}, sort_keys=True)

    def plan(self, desired):
        current = {self._key(p): p for p in self._current(desired.doc["owner"])}
        wanted = {self._key(p): p for p in self.desired_policies(desired)}
        create = [wanted[k] for k in wanted if k not in current]
        update = [(current[k]["id"], wanted[k]) for k in wanted
                  if k in current and self._essence(current[k]) != self._essence(wanted[k])]
        delete = [current[k] for k in current if k not in wanted]
        return {"create": create, "update": update, "delete": delete, "current": list(current.values()),
                "wanted": list(wanted.values())}

    def preview(self, desired):
        plan = self.plan(desired)
        lines = [f"+ create  {p['name']}  ({p['action']['type']})" for p in plan["create"]]
        lines += [f"~ update  {p['name']}" for _id, p in plan["update"]]
        lines += [f"- delete  {p['name']}" for p in plan["delete"]]
        return {"format": "unifi", "text": "\n".join(lines) or "No changes", "hash": desired.hash,
                "changes": {k: len(v) for k, v in plan.items() if k in ("create", "update", "delete")},
                "policies": plan["wanted"]}

    def apply(self, desired, confirm_timeout=None):
        sid = self.site_id()
        plan = self.plan(desired)
        snapshot = {"policies": plan["current"]}
        done = []
        try:
            for p in plan["create"]:
                created = self._req("POST", f"/sites/{sid}/firewall/policies", p)
                done.append(("create", (created or {}).get("id"), None))
            by_id = {c["id"]: c for c in plan["current"]}
            for pid, p in plan["update"]:
                self._req("PUT", f"/sites/{sid}/firewall/policies/{pid}", p)
                done.append(("update", pid, by_id.get(pid)))
            for p in plan["delete"]:
                self._req("DELETE", f"/sites/{sid}/firewall/policies/{p['id']}")
                done.append(("delete", p["id"], p))
            self._order_allows_first(desired)
        except ProviderError:
            self._undo(sid, done)
            raise
        return {"ok": True, "hash": desired.hash, "changes": [d[0] for d in done], "snapshot": snapshot,
                "enforced_rollback": "octoprint" if confirm_timeout else None}

    @staticmethod
    def _body(p):
        return {k: v for k, v in p.items() if k not in ("id", "index", "metadata")}

    def _undo(self, sid, done):
        """Reverse exactly the steps a failed apply completed, newest first. Policies the apply never
        touched are left alone, so a console that rejects writes cannot leave the printer with less
        protection than before."""
        for kind, pid, original in reversed(done):
            try:
                if kind == "create" and pid:
                    self._req("DELETE", f"/sites/{sid}/firewall/policies/{pid}")
                elif kind == "update" and original:
                    self._req("PUT", f"/sites/{sid}/firewall/policies/{pid}", self._body(original))
                elif kind == "delete" and original:
                    self._req("POST", f"/sites/{sid}/firewall/policies", self._body(original))
            except ProviderError as exc:
                if self.logger:
                    self.logger.error("UniFi undo of %s %s after a failed apply failed: %s", kind, pid, exc)

    def _order_allows_first(self, desired):
        """Our ALLOW exceptions must come before our BLOCK policies for the same zone pair.
        Other policies keep their relative order."""
        sid = self.site_id()
        ours = self._current(desired.doc["owner"])
        pairs = {(p["source"]["firewallZoneId"], p["destination"]["firewallZoneId"]) for p in ours}
        for src, dst in pairs:
            q = {"sourceFirewallZoneId": src, "destinationFirewallZoneId": dst}
            order = self._req("GET", f"/sites/{sid}/firewall/policies/ordering", params=q) or {}
            ids = (order.get("orderedFirewallPolicyIds") or order).get("beforeSystemDefined") or []
            after = (order.get("orderedFirewallPolicyIds") or order).get("afterSystemDefined") or []
            allow_ids = [p["id"] for p in ours if p["action"]["type"] == "ALLOW"
                         and (p["source"]["firewallZoneId"], p["destination"]["firewallZoneId"]) == (src, dst)]
            if not allow_ids:
                continue
            rest = [i for i in ids if i not in allow_ids]
            block_positions = [rest.index(p["id"]) for p in ours if p["id"] in rest and p["action"]["type"] != "ALLOW"]
            at = min(block_positions) if block_positions else len(rest)
            new = rest[:at] + allow_ids + rest[at:]
            if new != ids:
                self._req("PUT", f"/sites/{sid}/firewall/policies/ordering",
                          {"orderedFirewallPolicyIds": {"beforeSystemDefined": new, "afterSystemDefined": after}},
                          params=q)

    def rollback(self, snapshot=None):
        """Restore the owned policies recorded in ``snapshot`` (by the manager)."""
        if snapshot is None:
            raise ProviderError("No UniFi snapshot to roll back to")
        sid = self.site_id()
        owners = {MARK_RE.search(p.get("description", "")).group("owner") for p in snapshot.get("policies", [])
                  if MARK_RE.search(p.get("description", ""))}
        owner = next(iter(owners), None) or snapshot.get("owner")
        for p in self._current(owner) if owner else []:
            self._req("DELETE", f"/sites/{sid}/firewall/policies/{p['id']}")
        for p in snapshot.get("policies", []):
            self._req("POST", f"/sites/{sid}/firewall/policies", self._body(p))
        return {"ok": True, "restored": len(snapshot.get("policies", []))}

    def inspect(self):
        return {"policies": self._pages(f"/sites/{self.site_id()}/firewall/policies")}

    def verify(self, desired):
        wanted = {self._key(p): p for p in self.desired_policies(desired)}
        current = {self._key(p): p for p in self._current(desired.doc["owner"])}
        online = {(c.get("macAddress") or "").lower(): c for c in self._pages(f"/sites/{self.site_id()}/clients")}
        out = {}
        for p in desired.doc["printers"]:
            pid, details = p["id"], []
            mine = {k: v for k, v in wanted.items() if k[0] == pid}
            missing = [w["name"] for k, w in mine.items() if k not in current]
            drift = [w["name"] for k, w in mine.items() if k in current and
                     self._essence(current[k], False) != self._essence(w, False)]
            disabled = [current[k]["name"] for k in mine if k in current and not current[k].get("enabled")]
            if missing:
                details.append("Missing on the gateway: " + ", ".join(missing))
            if drift:
                details.append("Changed outside OctoShield: " + ", ".join(drift))
            client = online.get((p.get("mac") or "").lower())
            if client:
                details.append(f"Seen by the gateway as a {client.get('type', 'connected').lower()} client "
                               f"({client.get('ipAddress') or 'no address'})")
            else:
                details.append("The printer is not in the gateway's connected-client list right now")
            out[pid] = {"policy_match": not (missing or drift) and not disabled and (bool(mine) or p["mode"] == "monitor"),
                        "path_observed": bool(client), "ipv6": "covered" if p.get("mac") else "not_covered",
                        "details": details, "maintenance_disabled": disabled}
        return out

    def remove_all(self):
        sid = self.site_id()
        removed = 0
        for p in self._pages(f"/sites/{sid}/firewall/policies"):
            if self._owned(p):
                self._req("DELETE", f"/sites/{sid}/firewall/policies/{p['id']}")
                removed += 1
        return {"ok": True, "removed": removed}

    def _set_enabled(self, desired, printer_id, enabled):
        sid = self.site_id()
        changed = 0
        for p in self._current(desired.doc["owner"]):
            key = self._key(p)
            if key and key[0] == printer_id and key[1] in BLOCK_KINDS:
                if bool(p.get("enabled")) != enabled:
                    body = {k: v for k, v in p.items() if k not in ("id", "index", "metadata")}
                    body["enabled"] = enabled
                    self._req("PUT", f"/sites/{sid}/firewall/policies/{p['id']}", body)
                    changed += 1
        return changed

    def start_maintenance(self, printer_id, seconds, destinations, desired):
        if destinations:
            raise ProviderError("UniFi maintenance opens all external access for the printer; "
                                "destination lists are only supported by the nftables provider")
        changed = self._set_enabled(desired, printer_id, False)
        return {"ok": True, "until": time.time() + seconds, "changed": changed, "enforced_by": "octoprint"}

    def end_maintenance(self, printer_id, desired):
        return {"ok": True, "changed": self._set_enabled(desired, printer_id, True)}

    def collect(self, since, desired, addr_map=None, bucket=60):
        return {"observations": [], "counters": {}, "sources": [],
                "limitations": ["The UniFi Integration API has no per-client traffic counters or flow logs. "
                                "Enable the syslog receiver (Settings → OctoShield → Network Discovery) and "
                                "point the gateway's firewall syslog at it to see blocked attempts."]}

    def diagnostics(self):
        try:
            return self.test_connection()
        except ProviderError as exc:
            return {"ok": False, "problems": [str(exc)]}


def _short(value: Any, n: int = 200) -> str:
    text = str(value)
    return text if len(text) <= n else text[:n] + "…"
