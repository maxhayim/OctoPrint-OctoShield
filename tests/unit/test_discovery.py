import struct

from octoprint_octoshield.devices import discovery
from octoprint_octoshield.devices.identify import identify


def test_dhcp_leases(tmp_path):
    d = tmp_path / "dnsmasq.leases"
    d.write_text("1733300000 02:aa:bb:cc:dd:01 192.168.1.50 bambu-x1c 01:02\n1733300000 02:aa:bb:cc:dd:02 192.168.1.51 * *\n")
    isc = tmp_path / "dhcpd.leases"
    isc.write_text('lease 192.168.1.60 {\n  hardware ethernet 02:aa:bb:cc:dd:03;\n  client-hostname "prusa-mk4";\n}\n')
    out = discovery.dhcp_leases([str(d), str(isc), str(tmp_path / "missing")])
    assert {"mac": "02:aa:bb:cc:dd:01", "ipv4": "192.168.1.50", "hostname": "bambu-x1c", "sources": ["dhcp"]} in out
    assert any(r["hostname"] is None for r in out)
    assert any(r["hostname"] == "prusa-mk4" for r in out)


def _name(n):
    return b"".join(bytes([len(p)]) + p.encode() for p in n.split(".")) + b"\x00"


def test_parse_mdns():
    pkt = struct.pack("!HHHHHH", 0, 0x8400, 0, 2, 0, 0)
    ptr_target = _name("Voron._moonraker._tcp.local")
    pkt += _name("_moonraker._tcp.local") + struct.pack("!HHIH", 12, 1, 120, len(ptr_target)) + ptr_target
    srv = struct.pack("!HHH", 0, 0, 7125) + _name("voron.local")
    pkt += _name("Voron._moonraker._tcp.local") + struct.pack("!HHIH", 33, 1, 120, len(srv)) + srv
    info = discovery.parse_mdns(pkt, "192.168.1.70")
    assert info["hostname"] == "voron.local" and info["names"][0].startswith("Voron")
    assert discovery.parse_mdns(b"\x00\x01garbage", "1.2.3.4")["names"] == []


def test_parse_ssdp_bambu():
    text = ("NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1990\r\nNT: urn:bambulab-com:device:3dprinter:1\r\n"
            "USN: 01P00A000000000\r\nDevModel.bambu.com: C11\r\nDevName.bambu.com: Workshop P1P\r\n\r\n")
    rec = discovery.parse_ssdp(text, "192.168.1.80")
    assert rec["name"] == "Workshop P1P" and rec["model"] == "C11"
    ident = identify(rec)
    assert ident["ecosystem"] == "bambu" and ident["confidence"] == "announced"


def test_identify_is_inference_only():
    assert identify({"hostname": "ender3-octopi"})["confidence"] == "inferred"
    assert identify({"hostname": "laptop"})["likely_printer"] is False


def test_merge_by_mac_and_ip():
    merged = discovery.merge([
        {"mac": "02:aa:bb:cc:dd:01", "ipv4": "192.168.1.50", "sources": ["neighbors"]},
        {"ipv4": "192.168.1.50", "name": "Workshop P1P", "st": "urn:bambulab-com:device:3dprinter:1",
         "sources": ["ssdp"]},
        {"mac": "02:aa:bb:cc:dd:09", "ipv4": "192.168.1.9", "sources": ["neighbors"]},
    ])
    assert len(merged) == 2
    p = [m for m in merged if m["mac"] == "02:aa:bb:cc:dd:01"][0]
    assert p["name"] == "Workshop P1P" and set(p["sources"]) == {"neighbors", "ssdp"} and p["ecosystem"] == "bambu"
