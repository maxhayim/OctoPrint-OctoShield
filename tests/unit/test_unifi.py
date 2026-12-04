"""UniFi provider against a mocked Integration API."""
import json
import uuid

import pytest

from octoprint_octoshield.firewall import policy as policy_mod
from octoprint_octoshield.firewall.providers.base import ProviderError, ProviderUnavailable
from octoprint_octoshield.firewall.providers.unifi import UniFiProvider
from test_manager import make_settings

SITE = str(uuid.uuid4())
INTERNAL, EXTERNAL = str(uuid.uuid4()), str(uuid.uuid4())


class Resp:
    def __init__(self, status, body=None):
        self.status_code = status
        self._body = body
        self.content = b"" if body is None else json.dumps(body).encode()
        self.text = self.content.decode()

    def json(self):
        return self._body


def page(items):
    return {"offset": 0, "limit": 200, "count": len(items), "totalCount": len(items), "data": items}


class FakeConsole:
    """Just enough of /proxy/network/integration/v1 to exercise the provider."""

    def __init__(self):
        self.policies = {"sys-1": {"id": "sys-1", "name": "Allow all", "description": "user rule", "enabled": True,
                                   "action": {"type": "ALLOW"}, "source": {"firewallZoneId": INTERNAL},
                                   "destination": {"firewallZoneId": EXTERNAL}}}
        self.ordering = {"beforeSystemDefined": ["sys-1"], "afterSystemDefined": []}
        self.clients = [{"type": "WIRED", "id": "c1", "name": "P1", "macAddress": "02:00:00:00:00:50",
                         "ipAddress": "192.168.1.50", "access": {"type": "DEFAULT"}}]
        self.calls = []
        self.key_ok = True
        self.fail_post = False

    def request(self, method, url, params=None, data=None, headers=None, verify=None, timeout=None,
                allow_redirects=None):
        self.calls.append((method, url, headers.get("X-API-KEY"), verify))
        assert allow_redirects is False
        if not self.key_ok:
            return Resp(401, {"error": "nope"})
        path = url.split("/integration/v1", 1)[1]
        if path == "/sites":
            return Resp(200, page([{"id": SITE, "internalReference": "default", "name": "Default"}]))
        if path == f"/sites/{SITE}/firewall/zones":
            return Resp(200, page([{"id": INTERNAL, "name": "Internal", "networkIds": []},
                                   {"id": EXTERNAL, "name": "External", "networkIds": []}]))
        if path == f"/sites/{SITE}/clients":
            return Resp(200, page(self.clients))
        if path == f"/sites/{SITE}/firewall/policies/ordering":
            if method == "GET":
                return Resp(200, {"orderedFirewallPolicyIds": self.ordering})
            self.ordering = json.loads(data)["orderedFirewallPolicyIds"]
            return Resp(200, {})
        if path == f"/sites/{SITE}/firewall/policies":
            if method == "GET":
                return Resp(200, page(list(self.policies.values())))
            if self.fail_post:
                return Resp(400, {"message": "bad request"})
            body = json.loads(data)
            body["id"] = str(uuid.uuid4())
            self.policies[body["id"]] = body
            self.ordering["beforeSystemDefined"].append(body["id"])
            return Resp(201, body)
        if path.startswith(f"/sites/{SITE}/firewall/policies/"):
            pid = path.rsplit("/", 1)[1]
            if method == "DELETE":
                self.policies.pop(pid)
                self.ordering["beforeSystemDefined"].remove(pid)
                return Resp(200)
            if method == "PUT":
                body = json.loads(data)
                body["id"] = pid
                self.policies[pid] = body
                return Resp(200, body)
        return Resp(404, {})

    def ours(self):
        return [p for p in self.policies.values() if "octoshield owner=" in p.get("description", "")]


@pytest.fixture
def console():
    return FakeConsole()


def prov(console, **cfg):
    base = {"url": "https://192.168.1.1", "api_key": "test-key", "verify_tls": True,
            "base_path": "/proxy/network/integration", "internal_zone": "Internal", "external_zone": "External"}
    base.update(cfg)
    return UniFiProvider(base, session=console)


def desired(mode="strict", **printer):
    s = make_settings(mode)
    s["printers"][0].update(printer)
    return policy_mod.build(s, "owner-1", 1, resolver=lambda n: [])


def test_test_connection(console):
    res = prov(console).test_connection()
    assert res["ok"] and res["site_id"] == SITE and res["octoshield_policies"] == 0
    assert console.calls[0][2] == "test-key" and console.calls[0][3] is True


def test_strict_creates_mac_based_dual_stack_block(console):
    p = prov(console)
    assert p.apply(desired())["ok"]
    ours = console.ours()
    assert len(ours) == 1
    pol = ours[0]
    assert pol["action"] == {"type": "BLOCK"}
    assert pol["source"]["trafficFilter"]["macAddressFilter"]["macAddresses"] == ["02:00:00:00:00:50"]
    assert pol["destination"]["firewallZoneId"] == EXTERNAL
    assert pol["ipProtocolScope"] == {"ipVersion": "IPV4_AND_IPV6"}
    v = p.verify(desired())["p1"]
    assert v["policy_match"] and v["path_observed"] and v["ipv6"] == "covered"


def test_apply_is_idempotent_and_never_touches_foreign_policies(console):
    p = prov(console)
    p.apply(desired())
    n = len(console.calls)
    assert p.preview(desired())["changes"] == {"create": 0, "update": 0, "delete": 0}
    p.apply(desired())
    assert not [c for c in console.calls[n:] if c[0] in ("POST", "PUT", "DELETE") and "ordering" not in c[1]]
    p.remove_all()
    assert list(console.policies) == ["sys-1"]


def test_allow_exceptions_are_ordered_before_block(console):
    p = prov(console)
    p.apply(desired(allow_external=[{"addr": "203.0.113.5/32", "proto": "tcp", "ports": [443]}]))
    order = console.ordering["beforeSystemDefined"]
    allow = [x["id"] for x in console.ours() if x["action"]["type"] == "ALLOW"][0]
    block = [x["id"] for x in console.ours() if x["action"]["type"] == "BLOCK"][0]
    assert order.index(allow) < order.index(block)
    assert order[0] == "sys-1"   # the foreign policy keeps its place


def test_drift_detected(console):
    p = prov(console)
    p.apply(desired())
    pol = console.ours()[0]
    pol["destination"]["firewallZoneId"] = INTERNAL      # someone edits it in the console
    v = p.verify(desired())["p1"]
    assert v["policy_match"] is False and any("Changed outside" in d for d in v["details"])
    console.policies.pop(pol["id"])
    assert p.verify(desired())["p1"]["policy_match"] is False


def test_privacy_mode_blocks_domains_natively(console):
    s = make_settings("privacy")
    s["printers"][0]["block_domains"] = ["telemetry.example.com"]
    d = policy_mod.build(s, "owner-1", 1, resolver=lambda n: [])
    prov(console).apply(d)
    dom = [x for x in console.ours() if x["destination"].get("trafficFilter", {}).get("type") == "DOMAIN"]
    assert dom and dom[0]["destination"]["trafficFilter"]["domainFilter"]["domains"] == ["telemetry.example.com"]


def test_failed_apply_rolls_back(console):
    p = prov(console)
    p.apply(desired())
    before = {x["id"] for x in console.ours()}
    console.fail_post = True
    with pytest.raises(ProviderError):
        p.apply(desired(restrict_lan=True))
    console.fail_post = False
    assert len(console.ours()) == len(before)


def test_maintenance_disables_and_restores(console):
    p = prov(console)
    d = desired()
    p.apply(d)
    p.start_maintenance("p1", 600, [], d)
    assert console.ours()[0]["enabled"] is False
    p.end_maintenance("p1", d)
    assert console.ours()[0]["enabled"] is True
    with pytest.raises(ProviderError):
        p.start_maintenance("p1", 600, ["198.51.100.1"], d)


def test_mac_required(console):
    with pytest.raises(ProviderError, match="MAC"):
        prov(console).apply(desired(mac=None))


def test_bad_key_and_ssrf(console):
    console.key_ok = False
    with pytest.raises(ProviderUnavailable):
        prov(console).test_connection()
    with pytest.raises(ProviderError):
        prov(console, url="http://169.254.169.254").test_connection()


def test_explicit_ca_trust(console):
    prov(console, ca_cert_path="/home/pi/console.pem").test_connection()
    assert console.calls[-1][3] == "/home/pi/console.pem"
