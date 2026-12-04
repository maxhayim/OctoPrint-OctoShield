"""Real enforcement in Linux network namespaces with real nftables and the real helper.

Topology (all private to the test; nothing touches the host's own networking):

    printer (10.77.0.2, fd77::2) ── gw ── inet (203.0.113.2, 2001:db8:1::2)
                                     └── lan (10.66.0.2)

The helper runs inside the ``gw`` namespace, exactly as it would on a Linux router. Needs root, ``ip``
and ``nft``:  sudo -E .venv/bin/pytest -m netns tests/integration
"""
import json
import os
import shutil
import subprocess
import sys
import time
import uuid

import pytest

pytestmark = pytest.mark.netns

if sys.platform != "linux" or os.geteuid() != 0 or not shutil.which("nft") or not shutil.which("ip"):
    pytest.skip("needs Linux, root, nft and ip", allow_module_level=True)

HELPER = os.path.join(os.path.dirname(__file__), "..", "..", "octoprint_octoshield", "firewall", "helper",
                      "octoshield_helper.py")
TAG = uuid.uuid4().hex[:6]
NS = {k: f"os{k}{TAG}" for k in ("printer", "gw", "inet", "lan")}


def sh(*args, ns=None, check=True, inp=None, timeout=30):
    cmd = (["ip", "netns", "exec", NS[ns]] if ns else []) + list(args)
    res = subprocess.run(cmd, input=inp, capture_output=True, text=True, timeout=timeout)
    if check and res.returncode:
        raise AssertionError(f"{' '.join(cmd)} exited {res.returncode}: {res.stderr.strip() or res.stdout.strip()}")
    return res


def helper(cmd, doc=None, state=None):
    env = dict(os.environ, OCTOSHIELD_STATE_DIR=state)
    res = subprocess.run(["ip", "netns", "exec", NS["gw"], sys.executable, HELPER, cmd],
                         input=json.dumps(doc) if doc is not None else "", capture_output=True, text=True,
                         env=env, timeout=60)
    out = json.loads(res.stdout.strip().splitlines()[-1]) if res.stdout.strip() else {}
    return res.returncode, out


def can_connect(src, addr, port, timeout=2.0):
    code = (f"import socket,sys\ns=socket.socket(socket.AF_INET6 if ':' in {addr!r} else socket.AF_INET)\n"
            f"s.settimeout({timeout})\ntry:\n s.connect(({addr!r},{port}));print('OK')\nexcept Exception as e:\n print('NO',e)")
    return sh(sys.executable, "-c", code, ns=src, check=False, timeout=timeout + 10).stdout.startswith("OK")


@pytest.fixture(scope="module")
def net(tmp_path_factory):
    for n in NS.values():
        sh("ip", "netns", "add", n)
    try:
        links = [("printer", "eth0", "10.77.0.2/24", "fd77::2/64", "gw", "p0", "10.77.0.1/24", "fd77::1/64"),
                 ("inet", "eth0", "203.0.113.2/24", "2001:db8:1::2/64", "gw", "i0", "203.0.113.1/24", "2001:db8:1::1/64"),
                 ("lan", "eth0", "10.66.0.2/24", None, "gw", "l0", "10.66.0.1/24", None)]
        for a, ai, a4, a6, b, bi, b4, b6 in links:
            tmp = f"v{TAG}{bi}"
            sh("ip", "link", "add", tmp, "type", "veth", "peer", "name", tmp + "x")
            sh("ip", "link", "set", tmp, "netns", NS[a])
            sh("ip", "link", "set", tmp + "x", "netns", NS[b])
            sh("ip", "link", "set", tmp, "name", ai, ns=a)
            sh("ip", "link", "set", tmp + "x", "name", bi, ns=b)
            for ns, iface, v4, v6 in ((a, ai, a4, a6), (b, bi, b4, b6)):
                sh("ip", "link", "set", "lo", "up", ns=ns)
                sh("ip", "addr", "add", v4, "dev", iface, ns=ns)
                if v6:
                    sh("sysctl", "-qw", f"net.ipv6.conf.{iface}.accept_dad=0", ns=ns)
                    sh("ip", "-6", "addr", "add", v6, "dev", iface, "nodad", ns=ns)
                sh("ip", "link", "set", iface, "up", ns=ns)
        sh("ip", "route", "add", "default", "via", "10.77.0.1", ns="printer")
        sh("ip", "-6", "route", "add", "default", "via", "fd77::1", ns="printer")
        sh("ip", "route", "add", "default", "via", "203.0.113.1", ns="inet")
        sh("ip", "-6", "route", "add", "default", "via", "2001:db8:1::1", ns="inet")
        sh("ip", "route", "add", "default", "via", "10.66.0.1", ns="lan")
        sh("sysctl", "-qw", "net.ipv4.ip_forward=1", ns="gw")
        sh("sysctl", "-qw", "net.ipv6.conf.all.forwarding=1", ns="gw")
        # listeners
        servers = []
        for ns, port, fam in (("inet", 443, "0.0.0.0"), ("inet", 443, "::"), ("lan", 8883, "0.0.0.0"),
                              ("lan", 22, "0.0.0.0")):
            code = (f"import socket\ns=socket.socket(socket.AF_INET6 if ':' in {fam!r} else socket.AF_INET)\n"
                    f"s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
                    + ("s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)\n" if ":" in fam else "")
                    + f"s.bind(({fam!r},{port}));s.listen(50)\nwhile True:\n c,_=s.accept();c.close()")
            servers.append(subprocess.Popen(["ip", "netns", "exec", NS[ns], sys.executable, "-c", code]))
        time.sleep(1)
        mac = sh("cat", "/sys/class/net/eth0/address", ns="printer").stdout.strip()
        # an unrelated table owned by someone else; must survive everything OctoShield does
        sh("nft", "-f", "-", ns="gw", inp="table inet other {\n chain c {\n  type filter hook forward priority 10;\n }\n}\n")
        yield {"mac": mac, "state": str(tmp_path_factory.mktemp("etc-octoshield"))}
    finally:
        for p in locals().get("servers", []):
            p.kill()
        for n in NS.values():
            subprocess.run(["ip", "netns", "del", n], capture_output=True)


def policy(net, **printer):
    p = {"id": "p1", "mode": "strict", "ipv4": ["10.77.0.2"], "ipv6": ["fd77::2"], "mac": net["mac"],
         "allow_local": [{"addr": "10.66.0.2", "proto": "tcp", "ports": [8883]}], "restrict_lan": True,
         "dns_servers": ["10.77.0.1"]}
    p.update(printer)
    return {"version": 1, "owner": "netns-test", "generation": 1,
            "lan_networks": ["10.77.0.0/24", "10.66.0.0/24", "fd77::/64"],
            "protected_addresses": ["10.77.0.1"], "printers": [p]}


def test_baseline_everything_reachable(net):
    helper("remove", {"confirm": "remove octoshield"}, net["state"])
    assert can_connect("printer", "203.0.113.2", 443)
    assert can_connect("printer", "2001:db8:1::2", 443)
    assert can_connect("printer", "10.66.0.2", 22)


def test_strict_blocks_external_ipv4_and_ipv6_but_allows_listed_lan(net):
    code, out = helper("apply", policy(net), net["state"])
    assert code == 0, out
    assert not can_connect("printer", "203.0.113.2", 443)
    assert not can_connect("printer", "2001:db8:1::2", 443)       # IPv6 too, matched by MAC
    assert can_connect("printer", "10.66.0.2", 8883)               # allowlisted LAN service
    assert not can_connect("printer", "10.66.0.2", 22)             # restrict_lan
    _, c = helper("counters", None, net["state"])
    assert c["counters"]["p1:ext-drop"]["packets"] > 0
    assert "table inet other" in sh("nft", "list", "tables", ns="gw").stdout


def test_ipv6_slaac_style_address_still_blocked_by_mac(net):
    helper("apply", policy(net), net["state"])
    sh("ip", "-6", "addr", "add", "fd77::abcd/64", "dev", "eth0", "nodad", ns="printer")
    try:
        code = ("import socket\ns=socket.socket(socket.AF_INET6)\ns.bind(('fd77::abcd',0))\ns.settimeout(2)\n"
                "try:\n s.connect(('2001:db8:1::2',443));print('OK')\nexcept Exception:\n print('NO')")
        assert sh(sys.executable, "-c", code, ns="printer", check=False).stdout.startswith("NO")
    finally:
        sh("ip", "-6", "addr", "del", "fd77::abcd/64", "dev", "eth0", ns="printer", check=False)


def test_monitor_mode_blocks_nothing(net):
    helper("apply", policy(net, mode="monitor", restrict_lan=False), net["state"])
    assert can_connect("printer", "203.0.113.2", 443)
    assert can_connect("printer", "10.66.0.2", 22)


def test_privacy_blocks_listed_only(net):
    helper("apply", policy(net, mode="privacy", restrict_lan=False, block_external=["203.0.113.2/32"]), net["state"])
    assert not can_connect("printer", "203.0.113.2", 443)
    assert can_connect("printer", "2001:db8:1::2", 443)


def test_maintenance_window_expires_in_the_kernel(net):
    helper("apply", policy(net), net["state"])
    assert not can_connect("printer", "203.0.113.2", 443)
    code, out = helper("maintenance", {"printer": "p1", "seconds": 10, "destinations": []}, net["state"])
    assert code == 0, out
    assert can_connect("printer", "203.0.113.2", 443)
    assert can_connect("printer", "2001:db8:1::2", 443)
    time.sleep(12)     # no OctoPrint, no helper: the element timeout alone closes it
    assert not can_connect("printer", "203.0.113.2", 443)


def test_rollback_restores_previous(net):
    helper("apply", policy(net, mode="monitor", restrict_lan=False), net["state"])
    helper("apply", policy(net), net["state"])
    assert not can_connect("printer", "203.0.113.2", 443)
    code, out = helper("rollback", None, net["state"])
    assert code == 0, out
    assert can_connect("printer", "203.0.113.2", 443)


def test_confirm_window_auto_rollback(net):
    helper("apply", policy(net, mode="monitor", restrict_lan=False), net["state"])
    doc = policy(net)
    doc["confirm_timeout"] = 10
    code, out = helper("apply", doc, net["state"])
    assert code == 0 and out["rollback_armed"]
    assert not can_connect("printer", "203.0.113.2", 443)
    time.sleep(14)      # the detached watcher restores the previous ruleset
    assert can_connect("printer", "203.0.113.2", 443)


def test_rules_persist_without_any_octoshield_process(net):
    helper("apply", policy(net), net["state"])
    # nothing of OctoShield is running now; the kernel keeps enforcing
    assert not subprocess.run(["pgrep", "-f", "octoprint"], capture_output=True).stdout
    assert not can_connect("printer", "203.0.113.2", 443)


def test_remove_cleans_up_only_our_table(net):
    helper("apply", policy(net), net["state"])
    code, out = helper("remove", {"confirm": "remove octoshield"}, net["state"])
    assert code == 0 and out["table_removed"]
    tables = sh("nft", "list", "tables", ns="gw").stdout
    assert "octoshield" not in tables and "table inet other" in tables
    assert can_connect("printer", "203.0.113.2", 443)


def test_reboot_restores_rules(net):
    helper("apply", policy(net), net["state"])
    sh("nft", "delete", "table", "inet", "octoshield", ns="gw")       # what a reboot does to the kernel
    assert can_connect("printer", "203.0.113.2", 443)
    code, out = helper("boot", None, net["state"])
    assert code == 0 and out["loaded"], out
    assert not can_connect("printer", "203.0.113.2", 443)
