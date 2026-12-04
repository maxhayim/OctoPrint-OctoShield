# SPDX-License-Identifier: AGPL-3.0-or-later
"""Authorised, low-impact local device discovery.

Sources: this host's neighbour (ARP/NDP) table, DHCP lease files the
administrator points at, one mDNS query and one SSDP M-SEARCH on the local
segment, the firewall provider's client inventory, and OctoPrint connector
information. No port scanning and no address sweeps.
"""

import ipaddress
import re
import socket
import struct
import subprocess
import time
from typing import Dict, List, Optional

from .identify import identify

MDNS_SERVICES = ["_octoprint._tcp.local", "_moonraker._tcp.local", "_http._tcp.local",
                 "_printer._tcp.local", "_ipp._tcp.local"]


def neighbors() -> List[Dict]:
    """IPv4 and IPv6 neighbours from `ip neigh` (Linux) or `arp -an` (macOS/BSD)."""
    out = []
    try:
        res = subprocess.run(["ip", "-j", "neigh", "show"], capture_output=True, text=True, timeout=5)
        if res.returncode == 0 and res.stdout.strip():
            import json

            for n in json.loads(res.stdout):
                mac = (n.get("lladdr") or "").lower()
                state = n.get("state") or []
                if not mac or "FAILED" in state or "INCOMPLETE" in state:
                    continue
                key = "ipv6" if ":" in n.get("dst", "") else "ipv4"
                if key == "ipv6" and n["dst"].startswith("fe80"):
                    continue
                out.append({"mac": mac, key: n.get("dst"), "iface": n.get("dev"), "sources": ["neighbors"]})
            return out
    except (OSError, subprocess.SubprocessError, ValueError):
        pass
    try:
        res = subprocess.run(["arp", "-an"], capture_output=True, text=True, timeout=5)
        for m in re.finditer(r"\(([\d.]+)\) at ([0-9a-fA-F:]+) on (\S+)", res.stdout):
            mac = ":".join(f"{int(x, 16):02x}" for x in m.group(2).split(":"))
            out.append({"mac": mac, "ipv4": m.group(1), "iface": m.group(3), "sources": ["neighbors"]})
    except (OSError, subprocess.SubprocessError):
        pass
    return out


LEASE_DNSMASQ_RE = re.compile(r"^(\d+)\s+([0-9a-fA-F:]{17})\s+(\S+)\s+(\S+)")
LEASE_ISC_RE = re.compile(r"lease\s+([\d.]+)\s*\{(.*?)\}", re.S)


def dhcp_leases(paths: List[str]) -> List[Dict]:
    """dnsmasq (`/var/lib/misc/dnsmasq.leases`) and ISC dhcpd lease files."""
    out = []
    for path in paths or []:
        try:
            with open(path, errors="replace") as fh:
                text = fh.read(2 * 1024 * 1024)
        except OSError:
            continue
        for line in text.splitlines():
            m = LEASE_DNSMASQ_RE.match(line)
            if m:
                host = None if m.group(4) == "*" else m.group(4)
                out.append({"mac": m.group(2).lower(), "ipv4": m.group(3), "hostname": host,
                            "sources": ["dhcp"]})
        for m in LEASE_ISC_RE.finditer(text):
            body = m.group(2)
            mac = re.search(r"hardware ethernet ([0-9a-fA-F:]{17})", body)
            host = re.search(r'client-hostname "([^"]+)"', body)
            if mac:
                out.append({"mac": mac.group(1).lower(), "ipv4": m.group(1),
                            "hostname": host.group(1) if host else None, "sources": ["dhcp"]})
    return out


def _dns_query(name: str, qtype: int = 12) -> bytes:
    header = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\x00"
    return header + q + struct.pack("!HH", qtype, 1)


def _read_name(data: bytes, off: int, depth=0):
    labels = []
    while True:
        if off >= len(data) or depth > 10:
            return ".".join(labels), off + 1
        n = data[off]
        if n == 0:
            return ".".join(labels), off + 1
        if n & 0xC0 == 0xC0:
            ptr = ((n & 0x3F) << 8) | data[off + 1]
            name, _ = _read_name(data, ptr, depth + 1)
            labels.append(name)
            return ".".join(x for x in labels if x), off + 2
        labels.append(data[off + 1: off + 1 + n].decode(errors="replace"))
        off += 1 + n


def parse_mdns(data: bytes, src: str) -> Dict:
    """Minimal mDNS answer parser: instance names, host names and addresses."""
    info = {"ipv4": src if ":" not in src else None, "names": [], "hostname": None, "services": []}
    try:
        _id, _flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
        off = 12
        for _ in range(qd):
            _n, off = _read_name(data, off)
            off += 4
        for _ in range(an + ns + ar):
            name, off = _read_name(data, off)
            rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
            off += 10
            rdata = data[off:off + rdlen]
            if rtype == 12:  # PTR
                target, _ = _read_name(data, off)
                info["names"].append(target)
                info["services"].append(name)
            elif rtype == 33:  # SRV
                host, _ = _read_name(data, off + 6)
                info["hostname"] = host.rstrip(".")
            elif rtype == 1 and rdlen == 4:
                info["ipv4"] = socket.inet_ntoa(rdata)
            off += rdlen
    except (struct.error, IndexError):
        pass
    return info


def mdns(timeout: float = 2.0, services: Optional[List[str]] = None) -> List[Dict]:
    out = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        sock.settimeout(0.3)
        for svc in services or MDNS_SERVICES:
            sock.sendto(_dns_query(svc), ("224.0.0.251", 5353))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, (src, _port) = sock.recvfrom(9000)
            except socket.timeout:
                continue
            info = parse_mdns(data, src)
            if info["names"]:
                out.append({"ipv4": info["ipv4"], "hostname": info["hostname"],
                            "name": info["names"][0].split("._")[0], "services": info["services"],
                            "sources": ["mdns"]})
    except OSError:
        pass
    finally:
        sock.close()
    return out


def parse_ssdp(text: str, src: str) -> Dict:
    headers = {}
    for line in text.splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return {"ipv4": src, "server": headers.get("server"), "st": headers.get("st") or headers.get("nt"),
            "usn": headers.get("usn"), "location": headers.get("location"),
            "name": headers.get("devname.bambu.com"), "model": headers.get("devmodel.bambu.com"),
            "sources": ["ssdp"]}


def ssdp(timeout: float = 2.0) -> List[Dict]:
    """One SSDP M-SEARCH, plus a short passive listen on UDP 2021 where
    Bambu Lab printers announce themselves on the LAN."""
    out = []
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n"
           "ST: ssdp:all\r\n\r\n").encode()
    socks = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        s.settimeout(0.3)
        s.sendto(msg, ("239.255.255.250", 1900))
        socks.append(s)
        try:
            b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            b.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            b.bind(("", 2021))
            b.settimeout(0.3)
            socks.append(b)
        except OSError:
            pass
        end = time.time() + timeout
        while time.time() < end:
            for sk in socks:
                try:
                    data, (src, _p) = sk.recvfrom(4096)
                except socket.timeout:
                    continue
                out.append(parse_ssdp(data.decode(errors="replace"), src))
    except OSError:
        pass
    finally:
        for sk in socks:
            sk.close()
    return out


def merge(records: List[Dict]) -> List[Dict]:
    """Merge records from all sources by MAC, falling back to IPv4."""
    by_key: Dict[str, Dict] = {}
    ip_to_key: Dict[str, str] = {}
    for r in records:
        mac = (r.get("mac") or "").lower() or None
        ip = r.get("ipv4")
        key = mac or (ip_to_key.get(ip) if ip else None) or (f"ip:{ip}" if ip else None)
        if key is None:
            continue
        cur = by_key.setdefault(key, {"mac": mac, "sources": []})
        for k, v in r.items():
            if k == "sources":
                cur["sources"] = sorted(set(cur["sources"]) | set(v))
            elif v not in (None, "", []) and not cur.get(k):
                cur[k] = v
        if ip:
            ip_to_key[ip] = key
    # promote ip:-keyed records into MAC records when a neighbour entry ties them together
    for key in [k for k in by_key if k.startswith("ip:")]:
        ip = key[3:]
        owner = next((k for k, v in by_key.items() if not k.startswith("ip:") and v.get("ipv4") == ip), None)
        if owner:
            rec = by_key.pop(key)
            for k, v in rec.items():
                if k == "sources":
                    by_key[owner]["sources"] = sorted(set(by_key[owner]["sources"]) | set(v))
                elif v and not by_key[owner].get(k):
                    by_key[owner][k] = v
    out = []
    for rec in by_key.values():
        rec.update(identify(rec))
        out.append(rec)
    return out


def valid_ip(text) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except (ValueError, TypeError):
        return False
