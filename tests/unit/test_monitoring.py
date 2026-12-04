from octoprint_octoshield.intelligence.classify import Classifier, suggest_lan_networks
from octoprint_octoshield.monitoring import collector
from octoprint_octoshield.monitoring.parsers import parse_conntrack_line, parse_dnsmasq, parse_netfilter_line

LOG = ("1733200000.123 krpi1 kernel: OCTOSHIELD DROP p1 IN=eth1 OUT=eth0 MAC=aa:bb SRC=10.77.0.2 "
       "DST=198.51.100.7 LEN=60 TOS=0x00 PREC=0x00 TTL=63 ID=1 DF PROTO=TCP SPT=40000 DPT=443 WINDOW=1 SYN")
CT = ("ipv4     2 tcp      6 431999 ESTABLISHED src=10.77.0.2 dst=198.51.100.7 sport=40000 dport=443 "
      "packets=10 bytes=1200 src=198.51.100.7 dst=10.77.0.2 sport=443 dport=40000 packets=8 bytes=5000 [ASSURED] mark=0 use=1")
CT_NOACCT = ("ipv4     2 udp      17 20 src=10.77.0.2 dst=203.0.113.4 sport=5000 dport=123 [UNREPLIED] "
             "src=203.0.113.4 dst=10.77.0.2 sport=123 dport=5000 mark=0 use=1")


def test_netfilter_line():
    e = parse_netfilter_line(LOG)
    assert e["printer_id"] == "p1" and e["action"] == "blocked" and e["dport"] == 443 and e["proto"] == "tcp"
    assert int(e["ts"]) == 1733200000
    assert parse_netfilter_line("kernel: something else") is None


def test_conntrack_line():
    e = parse_conntrack_line(CT)
    assert e["orig_bytes"] == 1200 and e["reply_bytes"] == 5000 and e["measured"]
    n = parse_conntrack_line(CT_NOACCT)
    assert n["measured"] is False and n["orig_bytes"] is None and n["unreplied"]


def test_conntrack_deltas_do_not_double_count():
    tr = collector.ConntrackTracker()
    amap = {"10.77.0.2": "p1"}
    first = collector.from_conntrack([CT], amap, tr, 0, True)
    assert first[0]["bytes_out"] == 1200 and first[0]["bytes_in"] == 5000
    again = collector.from_conntrack([CT], amap, tr, 60, True)
    assert again[0]["bytes_out"] == 0 and again[0]["bytes_in"] == 0
    grown = CT.replace("bytes=1200", "bytes=1500")
    assert collector.from_conntrack([grown], amap, tr, 120, True)[0]["bytes_out"] == 300


def test_conntrack_unmeasured_is_none_and_attempted():
    rows = collector.from_conntrack([CT_NOACCT], {"10.77.0.2": "p1"}, collector.ConntrackTracker(), 0, False)
    assert rows[0]["bytes_out"] is None and rows[0]["action"] == "attempted"


def test_log_rows_and_generic_gateway_lines():
    rows = collector.from_netfilter_log([LOG], {}, ["p1"], "nftlog", 60)
    assert rows[0]["remote_ip"] == "198.51.100.7" and rows[0]["ts"] % 60 == 0
    unifi = "Dec  3 10:00:00 UCG [WAN_OUT-B-2147483647] DESCR=\"x\" IN=br0 OUT=eth4 SRC=10.77.0.2 DST=198.51.100.9 PROTO=UDP SPT=1 DPT=53"
    rows = collector.from_netfilter_log([unifi], {"10.77.0.2": "p1"}, ["p1"], "syslog", 60)
    assert rows[0]["printer_id"] == "p1" and rows[0]["action"] in ("blocked", "attempted")


def test_counter_deltas_and_split():
    d = collector.counter_deltas({"p1:ext-drop": {"packets": 5, "bytes": 300}},
                                 {"p1:ext-drop": {"packets": 2, "bytes": 100}})
    assert d["p1:ext-drop"] == {"packets": 3, "bytes": 200}
    reset = collector.counter_deltas({"p1:ext-drop": {"packets": 1, "bytes": 60}},
                                     {"p1:ext-drop": {"packets": 9, "bytes": 900}})
    assert reset["p1:ext-drop"] == {"packets": 1, "bytes": 60}
    assert collector.split_counters({"p1:a": {}, "meta": {}}) == {"p1": {"a": {}}}


def test_classifier():
    c = Classifier(["192.168.1.0/24", "fd00::/8"])
    assert c.scope("192.168.1.9") == "local"
    assert c.scope("10.0.0.1") == "external"       # private but not listed: not trusted as local
    assert c.scope("fe80::1") == "local" and c.scope("224.0.0.251") == "local"
    assert c.scope("2001:db8::1") == "external" and c.scope("junk") == "unknown"
    assert suggest_lan_networks(["192.168.1.20/24", "127.0.0.1/8", "8.8.8.8/32", "fe80::1/64"]) == ["192.168.1.0/24"]


def test_dnsmasq():
    lines = ["Dec  3 10:00:00 dnsmasq[1]: query[A] telemetry.example.com from 10.77.0.2",
             "Dec  3 10:00:00 dnsmasq[1]: reply telemetry.example.com is 198.51.100.7",
             "Dec  3 10:00:00 dnsmasq[1]: reply other.example.com is <CNAME>"]
    items = list(parse_dnsmasq(lines))
    assert {"kind": "query", "name": "telemetry.example.com", "client": "10.77.0.2"} in items
    assert {"kind": "answer", "name": "telemetry.example.com", "ip": "198.51.100.7"} in items


def test_dns_reader_keeps_only_printer_queries(tmp_path):
    from octoprint_octoshield.monitoring.dns import DnsLogReader
    p = tmp_path / "dns.log"
    p.write_text("dnsmasq[1]: query[A] a.example.com from 10.77.0.2\ndnsmasq[1]: reply a.example.com is 198.51.100.1\n"
                 "dnsmasq[1]: query[A] b.example.com from 10.0.0.99\ndnsmasq[1]: reply b.example.com is 198.51.100.2\n")
    r = DnsLogReader(str(p))
    assert r.poll({"10.77.0.2"}) == {"198.51.100.1": "a.example.com"}
