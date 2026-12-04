# SPDX-License-Identifier: AGPL-3.0-or-later
"""Parsers for the authorised monitoring sources.

* netfilter LOG lines (from nftables ``log prefix`` rules via the kernel log,
  or UniFi gateway firewall syslog). Only headers are logged; never payloads.
* conntrack entries (``conntrack -L -o extended`` or /proc/net/nf_conntrack).
* dnsmasq / Pi-hole query logs (name -> address mapping for a printer).
"""

import re
import time
from typing import Dict, Iterator, List, Optional

KV_RE = re.compile(r"\b([A-Z]+)=(\S*)")
PREFIX_RE = re.compile(r"OCTOSHIELD (?P<kind>[A-Z]+) (?P<printer>[a-z0-9_]+)\s")
UNIX_TS_RE = re.compile(r"^(?P<ts>\d{9,11}(?:\.\d+)?)\s")

LOG_ACTIONS = {"DROP": "blocked", "BLOCK": "blocked", "INDROP": "blocked", "LANDROP": "blocked",
               "HOSTDROP": "blocked", "DNS": "blocked", "ALLOW": "observed"}


def parse_netfilter_line(line: str, default_ts: Optional[float] = None) -> Optional[Dict]:
    """Parse one kernel LOG line. Returns None for lines without SRC/DST."""
    fields = dict(KV_RE.findall(line))
    if "SRC" not in fields or "DST" not in fields:
        return None
    m = PREFIX_RE.search(line)
    ts_m = UNIX_TS_RE.match(line)
    ts = float(ts_m.group("ts")) if ts_m else (default_ts if default_ts is not None else time.time())
    proto = (fields.get("PROTO") or "").lower() or None
    if proto in ("icmpv6",):
        proto = "icmpv6"
    out = {
        "ts": ts,
        "kind": m.group("kind") if m else None,
        "printer_id": m.group("printer") if m else None,
        "src": fields["SRC"], "dst": fields["DST"],
        "proto": proto,
        "sport": _int(fields.get("SPT")), "dport": _int(fields.get("DPT")),
        "in": fields.get("IN") or None, "out": fields.get("OUT") or None,
        "mac": fields.get("MAC") or None,
        "length": _int(fields.get("LEN")),
    }
    out["action"] = LOG_ACTIONS.get(out["kind"] or "", "observed")
    return out


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


CT_TUPLE_RE = re.compile(r"src=(\S+) dst=(\S+)(?: sport=(\d+) dport=(\d+))?(?: packets=(\d+) bytes=(\d+))?")
CT_PROTO_RE = re.compile(r"\b(tcp|udp|icmp|icmpv6|sctp|udplite|gre)\b")


def parse_conntrack_line(line: str) -> Optional[Dict]:
    """One conntrack entry -> original and reply tuples with optional counters.

    Byte counters only appear when net.netfilter.nf_conntrack_acct=1; when
    they are absent the result says so instead of reporting zero.
    """
    tuples = CT_TUPLE_RE.findall(line)
    if not tuples:
        return None
    pm = CT_PROTO_RE.search(line)
    orig = tuples[0]
    reply = tuples[1] if len(tuples) > 1 else None
    state = None
    for s in ("ESTABLISHED", "SYN_SENT", "SYN_RECV", "TIME_WAIT", "CLOSE", "FIN_WAIT", "CLOSE_WAIT",
              "LAST_ACK", "UNREPLIED"):
        if s in line:
            state = s
            break

    def counters(t):
        return (int(t[4]), int(t[5])) if t and t[4] else (None, None)

    o_pk, o_by = counters(orig)
    r_pk, r_by = counters(reply)
    return {
        "proto": pm.group(1) if pm else None,
        "src": orig[0], "dst": orig[1],
        "sport": _int(orig[2]), "dport": _int(orig[3]),
        "orig_packets": o_pk, "orig_bytes": o_by, "reply_packets": r_pk, "reply_bytes": r_by,
        "measured": o_by is not None,
        "unreplied": "[UNREPLIED]" in line,
        "assured": "[ASSURED]" in line,
        "state": state,
    }


DNSMASQ_REPLY_RE = re.compile(
    r"(?:(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d+)\s+(?P<time>[\d:]+)\s+)?\S*dnsmasq\[\d+\]:\s+(?:\d+\s+)?"
    r"(?:(?P<client>[0-9a-fA-F.:]+)/\d+\s+)?"
    r"(?P<what>query\[[A-Z]+\]|reply|cached|forwarded|config|/etc/hosts)\s+(?P<name>\S+)\s+"
    r"(?P<rel>from|is|to)\s+(?P<value>\S+)")


def parse_dnsmasq(lines: List[str]) -> Iterator[Dict]:
    """Yield {'kind': 'query', 'client', 'name'} and {'kind': 'answer', 'name', 'ip'}.

    dnsmasq logs the query with the client address and the reply without it;
    the caller joins them on the name."""
    for line in lines:
        m = DNSMASQ_REPLY_RE.search(line)
        if not m:
            continue
        what, rel, name, value = m.group("what"), m.group("rel"), m.group("name"), m.group("value")
        if what.startswith("query") and rel == "from":
            yield {"kind": "query", "name": name.lower(), "client": value}
        elif what in ("reply", "cached") and rel == "is" and _looks_ip(value):
            yield {"kind": "answer", "name": name.lower(), "ip": value}


def _looks_ip(value: str) -> bool:
    return bool(re.match(r"^[0-9.]+$", value) or (":" in value and re.match(r"^[0-9a-fA-F:]+$", value)))
