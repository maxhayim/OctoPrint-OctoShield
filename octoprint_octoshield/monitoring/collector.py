# SPDX-License-Identifier: AGPL-3.0-or-later
"""Turns raw provider data into stored observations.

Separates three things the UI must never blur together:
  * observed  - traffic that was seen flowing (conntrack, flow records)
  * attempted - connection attempts seen in logs whose outcome is unknown
  * blocked   - packets a firewall rule dropped (seen in that rule's log or counter)
"""

import ipaddress
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ..intelligence.classify import Classifier
from .parsers import parse_conntrack_line, parse_netfilter_line


class ConntrackTracker:
    """Converts cumulative per-connection byte counters into per-interval deltas,
    so a long-lived connection is not counted again in every bucket."""

    def __init__(self, max_entries: int = 20000):
        self._last: Dict[Tuple, Tuple[Optional[int], Optional[int]]] = {}
        self.max_entries = max_entries

    def deltas(self, entries: Iterable[Dict[str, Any]]):
        seen = {}
        for e in entries:
            key = (e["proto"], e["src"], e["sport"], e["dst"], e["dport"])
            o, r = e.get("orig_bytes"), e.get("reply_bytes")
            po, pr = self._last.get(key, (0, 0))
            d_o = None if o is None else max(0, o - (po or 0)) if o >= (po or 0) else o
            d_r = None if r is None else max(0, r - (pr or 0)) if r >= (pr or 0) else r
            seen[key] = (o, r)
            yield e, d_o, d_r, key not in self._last
        # forget connections that ended
        self._last = seen if len(seen) <= self.max_entries else {}


def printer_addresses(desired, learned: Optional[Dict[str, List[str]]] = None) -> Dict[str, str]:
    """address -> printer id, from the policy plus addresses learned for MACs."""
    out = {}
    for p in desired.doc["printers"]:
        for a in p.get("ipv4", []) + p.get("ipv6", []):
            out[str(ipaddress.ip_address(a))] = p["id"]
        for a in (learned or {}).get(p["id"], []):
            out[str(ipaddress.ip_address(a))] = p["id"]
    return out


def from_conntrack(lines: List[str], addr_map: Dict[str, str], tracker: ConntrackTracker,
                   ts: int, measured_hint: Optional[bool]) -> List[Dict[str, Any]]:
    parsed = [e for e in (parse_conntrack_line(ln) for ln in lines) if e]
    out = []
    for e, d_o, d_r, _new in tracker.deltas(parsed):
        if e["src"] in addr_map:
            pid, direction, remote, rport = addr_map[e["src"]], "out", e["dst"], e["dport"]
            b_out, b_in = d_o, d_r
        elif e["dst"] in addr_map:
            pid, direction, remote, rport = addr_map[e["dst"]], "in", e["src"], e["dport"]
            b_out, b_in = d_r, d_o
        else:
            continue
        measured = e["measured"] and measured_hint is not False
        out.append({"ts": ts, "printer_id": pid, "direction": direction, "proto": e["proto"],
                    "remote_ip": remote, "remote_port": rport,
                    "action": "attempted" if e["unreplied"] else "observed",
                    "bytes_out": b_out if measured else None, "bytes_in": b_in if measured else None,
                    "packets": None, "count": 1, "source": "conntrack"})
    return out


def from_netfilter_log(lines: List[str], addr_map: Dict[str, str], known_ids: Iterable[str],
                       source: str, bucket: int) -> List[Dict[str, Any]]:
    known = set(known_ids)
    out = []
    for line in lines:
        e = parse_netfilter_line(line)
        if not e:
            continue
        pid = e["printer_id"] if e["printer_id"] in known else None
        direction = "in" if e["kind"] == "INDROP" else "out"
        if pid is None:
            # UniFi syslog and other gateways: no OctoShield prefix; match by address
            if e["src"] in addr_map:
                pid, direction = addr_map[e["src"]], "out"
            elif e["dst"] in addr_map:
                pid, direction = addr_map[e["dst"]], "in"
            else:
                continue
        remote = e["dst"] if direction == "out" else e["src"]
        action = e["action"]
        if pid and e["kind"] is None:
            # A generic firewall log line says a rule matched, not what it did.
            action = "blocked" if any(w in line.upper() for w in ("DROP", "REJECT", "BLOCK")) else "attempted"
        out.append({"ts": int(e["ts"]) // bucket * bucket, "printer_id": pid, "direction": direction,
                    "proto": e["proto"], "remote_ip": remote,
                    "remote_port": e["dport"] if direction == "out" else e["sport"],
                    "action": action, "bytes_out": None, "bytes_in": None, "packets": 1, "count": 1,
                    "source": source})
    return out


def counter_deltas(current: Dict[str, Dict[str, int]], previous: Dict[str, Dict[str, int]]):
    """Per-comment deltas; a counter that went backwards was reset (re-apply)."""
    out = {}
    for name, cur in current.items():
        prev = previous.get(name) or {"packets": 0, "bytes": 0}
        dp = cur["packets"] - (prev.get("packets") or 0)
        db = cur["bytes"] - (prev.get("bytes") or 0)
        if dp < 0 or db < 0:
            dp, db = cur["packets"], cur["bytes"]
        out[name] = {"packets": dp, "bytes": db}
    return out


def split_counters(counters: Dict[str, Dict[str, int]]) -> Dict[str, Dict[str, Dict[str, int]]]:
    """'pid:kind' comments -> {pid: {kind: {...}}}."""
    out: Dict[str, Dict[str, Dict[str, int]]] = {}
    for name, val in counters.items():
        if ":" not in name:
            continue
        pid, kind = name.split(":", 1)
        out.setdefault(pid, {})[kind] = val
    return out


def enrich(rows: List[Dict[str, Any]], classifier: Classifier, geoip=None,
           dns_names: Optional[Dict[str, str]] = None) -> List[Dict[str, Any]]:
    for r in rows:
        r["scope"] = classifier.scope(r.get("remote_ip"))
        if dns_names and r.get("remote_ip") in dns_names and not r.get("domain"):
            r["domain"] = dns_names[r["remote_ip"]]
        if geoip is not None and r["scope"] == "external" and r.get("remote_ip"):
            info = geoip.lookup(r["remote_ip"])
            r["country"], r["asn"], r["as_org"] = info["country"], info["asn"], info["as_org"]
    return rows


def now_bucket(interval: int) -> int:
    interval = max(10, int(interval))
    return int(time.time()) // interval * interval
