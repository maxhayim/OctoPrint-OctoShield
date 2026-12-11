#!/usr/bin/python3 -I
# SPDX-License-Identifier: AGPL-3.0-or-later
"""OctoShield privileged nftables helper.

This file is deliberately self-contained (Python standard library only) so an
administrator can copy it to a root-owned location and allow it through sudo
without root ever importing code from OctoPrint's user-writable virtualenv:

    sudo install -o root -g root -m 0755 octoshield_helper.py /usr/local/sbin/octoshield-helper

OctoPrint, running as an unprivileged user, calls
``sudo -n /usr/local/sbin/octoshield-helper <command>`` with JSON on stdin.
The helper never accepts nft syntax from its caller. It validates a small
JSON policy and renders the ruleset itself.

Scope: the helper only ever touches ``table inet octoshield``. It never
flushes the ruleset and never changes any other table. Because nftables
evaluates every base chain, a drop in this table is final, and a drop or
accept in another table is unaffected. Maintenance exceptions are kernel set
elements with a timeout, so they lapse even if OctoPrint is not running.

Commands (JSON in on stdin where noted, JSON out on stdout):
  version                             helper version and source hash
  render      <policy>                print the nft ruleset (changes nothing)
  check       <policy>                nft -c: syntax + kernel check (changes nothing)
  apply       <policy>                atomically replace table inet octoshield;
                                      "confirm_timeout": s arms an automatic rollback
  confirm                             keep the last applied ruleset (cancel rollback)
  rollback                            restore the ruleset that was active before the last apply
  show                                the table as nft JSON, or {"present": false}
  counters                            per-rule counters keyed by rule comment
  conntrack   {"addresses": [...]}    conntrack entries involving the given addresses
  log         {"since": epoch}        OCTOSHIELD kernel log lines
  maintenance {"printer": id, "seconds": n, "destinations": [...]}
  end-maintenance {"printer": id}
  remove      {"confirm": "remove octoshield"}   delete the managed table (deliberate cleanup)
  boot                                reload the persisted ruleset at boot (octoshield-restore.service);
                                      a change still awaiting confirmation is NOT kept
"""

import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time

HELPER_VERSION = "0.1.1"
TABLE = "octoshield"
LOG_PREFIX = "OCTOSHIELD"
ID_RE = re.compile(r"^[a-z0-9][a-z0-9_]{0,23}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,15}$")
MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
OWNER_RE = re.compile(r"^[A-Za-z0-9\-]{1,64}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9]{8,64}$")
MODES = ("monitor", "privacy", "strict")
PROTOS = ("tcp", "udp", "any")
MAX_PRINTERS = 64
MAX_ITEMS = 1024
MAX_MAINTENANCE = 7 * 24 * 3600
REMOVE_PHRASE = "remove octoshield"
POLICY_KEYS = {"version", "owner", "generation", "lan_networks", "protected_addresses",
               "printers", "confirm_timeout", "log_rate"}
PRINTER_KEYS = {"id", "mode", "ipv4", "ipv6", "mac", "iface", "allow_local", "restrict_lan",
                "dns_servers", "allow_external", "block_external", "log"}


class PolicyError(ValueError):
    pass


def _dev_overrides_allowed():
    """Test/development overrides (OCTOSHIELD_STATE_DIR, OCTOSHIELD_NFT) are honoured only when this file
    is NOT owned by root. The installed copy (/usr/local/sbin/octoshield-helper, root-owned) ignores
    them, so nothing in the caller's environment can redirect root to another program or directory,
    even with a sudoers entry that keeps the environment."""
    try:
        return os.stat(os.path.abspath(__file__)).st_uid != 0
    except OSError:
        return False


def state_dir():
    if _dev_overrides_allowed() and os.environ.get("OCTOSHIELD_STATE_DIR"):
        return os.environ["OCTOSHIELD_STATE_DIR"]
    return "/etc/octoshield"


# =========================================================================== validation
def _net(value, what):
    if not isinstance(value, str) or not value or len(value) > 64:
        raise PolicyError(f"{what}: expected an address or CIDR string")
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        raise PolicyError(f"{what}: invalid address {value!r}") from None


def _addr(value, what):
    if not isinstance(value, str) or not value or len(value) > 45:
        raise PolicyError(f"{what}: expected an IP address string")
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        raise PolicyError(f"{what}: invalid IP address {value!r}") from None


def _list(value, what, limit=MAX_ITEMS):
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > limit:
        raise PolicyError(f"{what}: expected a list of at most {limit} items")
    return value


def _int(value, what, lo, hi):
    if isinstance(value, bool) or not isinstance(value, int) or not lo <= value <= hi:
        raise PolicyError(f"{what}: expected an integer {lo}-{hi}")
    return value


def _ports(value, what):
    return sorted({_int(p, what, 1, 65535) for p in _list(value, what, 64)})


def _endpoints(value, what):
    out = []
    for i, ep in enumerate(_list(value, what, 256)):
        w = f"{what}[{i}]"
        if not isinstance(ep, dict):
            raise PolicyError(f"{w}: expected an object")
        unknown = set(ep) - {"addr", "proto", "ports"}
        if unknown:
            raise PolicyError(f"{w}: unknown keys {sorted(unknown)}")
        proto = ep.get("proto", "any")
        if proto not in PROTOS:
            raise PolicyError(f"{w}: proto must be one of {', '.join(PROTOS)}")
        ports = _ports(ep.get("ports"), f"{w}.ports")
        if ports and proto == "any":
            raise PolicyError(f"{w}: ports need proto tcp or udp")
        out.append({"addr": _net(ep.get("addr"), f"{w}.addr"), "proto": proto, "ports": ports})
    return out


def validate_policy(doc):
    """Return a normalised policy or raise PolicyError. Pure function."""
    if not isinstance(doc, dict):
        raise PolicyError("policy must be a JSON object")
    unknown = set(doc) - POLICY_KEYS
    if unknown:
        raise PolicyError(f"unknown policy keys {sorted(unknown)}")
    if doc.get("version") != 1:
        raise PolicyError("unsupported policy version")
    owner = doc.get("owner")
    if not isinstance(owner, str) or not OWNER_RE.fullmatch(owner):
        raise PolicyError("owner must be 1-64 letters, digits or dashes")
    gen = _int(doc.get("generation", 0), "generation", 0, 2 ** 62)
    lan = [_net(n, "lan_networks") for n in _list(doc.get("lan_networks"), "lan_networks", 64)]
    if not lan:
        raise PolicyError("lan_networks must list at least one local network")
    for n in lan:
        if n.prefixlen == 0:
            raise PolicyError("lan_networks cannot contain a default route (everything would count as local)")
    protected = [_addr(a, "protected_addresses")
                 for a in _list(doc.get("protected_addresses"), "protected_addresses", 64)]
    log_rate = _int(doc.get("log_rate", 10), "log_rate", 1, 1000)
    timeout = doc.get("confirm_timeout")
    if timeout is not None:
        _int(timeout, "confirm_timeout", 10, 3600)
    printers, seen = [], set()
    for i, p in enumerate(_list(doc.get("printers"), "printers", MAX_PRINTERS)):
        printers.append(_validate_printer(p, i, seen, protected))
    return {"version": 1, "owner": owner, "generation": gen, "lan_networks": lan,
            "protected_addresses": protected, "printers": printers, "log_rate": log_rate,
            "confirm_timeout": timeout}


def _validate_printer(p, i, seen, protected):
    what = f"printers[{i}]"
    if not isinstance(p, dict):
        raise PolicyError(f"{what}: expected an object")
    unknown = set(p) - PRINTER_KEYS
    if unknown:
        raise PolicyError(f"{what}: unknown keys {sorted(unknown)}")
    pid = p.get("id")
    if not isinstance(pid, str) or not ID_RE.fullmatch(pid):
        raise PolicyError(f"{what}.id must be 1-24 lowercase letters, digits or _")
    if pid in seen:
        raise PolicyError(f"{what}: duplicate id {pid}")
    seen.add(pid)
    mode = p.get("mode")
    if mode not in MODES:
        raise PolicyError(f"{what}.mode must be one of {', '.join(MODES)}")
    v4 = [_addr(a, f"{what}.ipv4") for a in _list(p.get("ipv4"), f"{what}.ipv4", 8)]
    v6 = [_addr(a, f"{what}.ipv6") for a in _list(p.get("ipv6"), f"{what}.ipv6", 16)]
    if any(a.version != 4 for a in v4) or any(a.version != 6 for a in v6):
        raise PolicyError(f"{what}: ipv4/ipv6 lists contain the wrong address family")
    for a in v4 + v6:
        if a.is_unspecified or a.is_multicast or a.is_loopback:
            raise PolicyError(f"{what}: {a} cannot identify a printer")
        if a in protected:
            raise PolicyError(f"{what}: {a} is a protected address (this host, the gateway or the "
                              f"administrator) and cannot be managed as a printer")
    mac = p.get("mac")
    if mac is not None:
        if not isinstance(mac, str) or not MAC_RE.fullmatch(mac.lower()):
            raise PolicyError(f"{what}.mac must look like aa:bb:cc:dd:ee:ff")
        mac = mac.lower()
        if int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":
            raise PolicyError(f"{what}.mac is not a unicast address")
    if not (v4 or v6 or mac):
        raise PolicyError(f"{what}: needs at least one of ipv4, ipv6 or mac")
    iface = p.get("iface")
    if iface is not None and (not isinstance(iface, str) or not IFACE_RE.fullmatch(iface)):
        raise PolicyError(f"{what}.iface is not a valid interface name")
    restrict = p.get("restrict_lan", False)
    log = p.get("log", True)
    if not isinstance(restrict, bool) or not isinstance(log, bool):
        raise PolicyError(f"{what}: restrict_lan and log must be true or false")
    dns = [_addr(a, f"{what}.dns_servers") for a in _list(p.get("dns_servers"), f"{what}.dns_servers", 8)]
    block = [_net(n, f"{what}.block_external") for n in _list(p.get("block_external"), f"{what}.block_external")]
    return {"id": pid, "mode": mode, "ipv4": v4, "ipv6": v6, "mac": mac, "iface": iface,
            "allow_local": _endpoints(p.get("allow_local"), f"{what}.allow_local"),
            "allow_external": _endpoints(p.get("allow_external"), f"{what}.allow_external"),
            "restrict_lan": restrict, "dns_servers": dns, "block_external": block, "log": log}


def _jsonable(obj):
    if isinstance(obj, dict):
        return {k: _jsonable(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_jsonable(v) for v in obj]
    if isinstance(obj, (ipaddress.IPv4Address, ipaddress.IPv6Address,
                        ipaddress.IPv4Network, ipaddress.IPv6Network)):
        return str(obj)
    return obj


def policy_hash(policy):
    """Stable short hash of a validated policy (what verification compares)."""
    doc = _jsonable({k: v for k, v in policy.items() if k != "confirm_timeout"})
    blob = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(blob).hexdigest()[:16]


# =========================================================================== rendering
def _elems(items):
    return ", ".join(str(n) for n in items)


def _fam(net):
    return "ip" if net.version == 4 else "ip6"


def _match_endpoint(ep):
    match = f"{_fam(ep['addr'])} daddr {ep['addr']}"
    if ep["proto"] != "any":
        match += f" meta l4proto {ep['proto']}"
        if ep["ports"]:
            match += " th dport { " + ", ".join(str(x) for x in ep["ports"]) + " }"
    return match


def _log(p, rate, kind):
    """A log rule with no verdict. Kept separate from the verdict rule on
    purpose: a rate limit on a drop rule would let packets over the limit fall
    through and be accepted."""
    if not p["log"]:
        return []
    return [f"\t\tlimit rate {rate}/minute burst 5 packets log prefix \"{LOG_PREFIX} {kind} {p['id']} \" level info"]


def render(policy):
    """Render a validated policy as one atomic nft transaction (a string)."""
    rate = policy["log_rate"]
    lan4 = [n for n in policy["lan_networks"] if n.version == 4]
    lan6 = [n for n in policy["lan_networks"] if n.version == 6]
    out = [
        "# Generated by OctoShield. This transaction only touches table inet octoshield.",
        f"table inet {TABLE} {{}}",
        f"delete table inet {TABLE}",
        f"table inet {TABLE} {{",
        "\tset lan4 { type ipv4_addr; flags interval; " + (f"elements = {{ {_elems(lan4)} }}; " if lan4 else "") + "}",
        "\tset lan6 { type ipv6_addr; flags interval; " + (f"elements = {{ {_elems(lan6)} }}; " if lan6 else "") + "}",
        "\t# Maintenance exceptions. Elements carry a kernel timeout and disappear on their own.",
        "\tset maint_src4 { type ipv4_addr; flags timeout; }",
        "\tset maint_src6 { type ipv6_addr; flags timeout; }",
        "\tset maint_mac { type ether_addr; flags timeout; }",
        "\tset maint_dst4 { type ipv4_addr . ipv4_addr; flags timeout; }",
        "\tset maint_dst6 { type ipv6_addr . ipv6_addr; flags timeout; }",
        "\tset maint_macdst4 { type ether_addr . ipv4_addr; flags timeout; }",
        "\tset maint_macdst6 { type ether_addr . ipv6_addr; flags timeout; }",
        "\tchain marker {",
        f"\t\tcounter comment \"octoshield owner={policy['owner']} gen={policy['generation']} "
        f"hash={policy_hash(policy)}\"",
        "\t}",
    ]
    fwd = ["\tchain forward {", "\t\ttype filter hook forward priority -5; policy accept;"]
    inp = ["\tchain input {", "\t\ttype filter hook input priority -5; policy accept;"]
    chains = []
    for p in policy["printers"]:
        pid = p["id"]
        # Outbound is matched by MAC when known: that covers every IPv4 and IPv6
        # address the printer uses, including SLAAC privacy addresses.
        if p["mac"]:
            fwd.append(f"\t\tether saddr {p['mac']} jump out_{pid}")
            inp.append(f"\t\tether saddr {p['mac']} jump host_{pid}")
        for a in p["ipv4"]:
            fwd.append(f"\t\tip saddr {a} jump out_{pid}")
            inp.append(f"\t\tip saddr {a} jump host_{pid}")
        for a in p["ipv6"]:
            fwd.append(f"\t\tip6 saddr {a} jump out_{pid}")
            inp.append(f"\t\tip6 saddr {a} jump host_{pid}")
        for a in p["ipv4"]:
            fwd.append(f"\t\tip daddr {a} jump in_{pid}")
        for a in p["ipv6"]:
            fwd.append(f"\t\tip6 daddr {a} jump in_{pid}")
        if p["iface"]:
            fwd.append(f"\t\toifname \"{p['iface']}\" jump in_{pid}")
        chains += _printer_chains(p, rate)
    fwd.append("\t}")
    inp.append("\t}")
    out += fwd + inp + chains + ["}"]
    return "\n".join(out) + "\n"


def _maint_rules(p):
    pid = p["id"]
    rules = [f"\t\tip saddr @maint_src4 counter accept comment \"{pid}:maint\"",
             f"\t\tip6 saddr @maint_src6 counter accept comment \"{pid}:maint\"",
             f"\t\tip saddr . ip daddr @maint_dst4 counter accept comment \"{pid}:maint\"",
             f"\t\tip6 saddr . ip6 daddr @maint_dst6 counter accept comment \"{pid}:maint\""]
    if p["mac"]:
        rules += [f"\t\tether saddr @maint_mac counter accept comment \"{pid}:maint\"",
                  f"\t\tether saddr . ip daddr @maint_macdst4 counter accept comment \"{pid}:maint\"",
                  f"\t\tether saddr . ip6 daddr @maint_macdst6 counter accept comment \"{pid}:maint\""]
    return rules


def _printer_chains(p, rate):
    pid, mode, strict = p["id"], p["mode"], p["mode"] == "strict"
    out = [f"\tchain out_{pid} {{"]
    # DNS: approved resolvers only (strict mode, or whenever LAN restrictions are on)
    for d in p["dns_servers"]:
        out.append(f"\t\t{_fam(d)} daddr {d} meta l4proto {{ tcp, udp }} th dport 53 counter accept "
                   f"comment \"{pid}:dns\"")
    if p["dns_servers"] and (strict or p["restrict_lan"]):
        out += _log(p, rate, "DNS")
        out.append(f"\t\tmeta l4proto {{ tcp, udp }} th dport {{ 53, 853 }} counter drop comment \"{pid}:dns-drop\"")
    out += [f"\t\tip daddr @lan4 jump local_{pid}",
            f"\t\tip6 daddr @lan6 jump local_{pid}",
            f"\t\tip6 daddr fe80::/10 jump local_{pid}"]
    # Everything below is external (not in lan_networks).
    for ep in p["allow_external"]:
        out.append(f"\t\t{_match_endpoint(ep)} counter accept comment \"{pid}:ext-allow\"")
    out += _maint_rules(p)
    if mode == "privacy":
        b4 = [n for n in p["block_external"] if n.version == 4]
        b6 = [n for n in p["block_external"] if n.version == 6]
        for fam, items in (("ip", b4), ("ip6", b6)):
            if items:
                out += [f"\t\t{fam} daddr {{ {_elems(items)} }} " + x.strip()
                        for x in _log(p, rate, "BLOCK")]
                out.append(f"\t\t{fam} daddr {{ {_elems(items)} }} counter drop comment \"{pid}:ext-block\"")
        out += [f"\t\tct state new {x.strip()}" for x in _log(p, rate, "ALLOW")]
        out.append(f"\t\tcounter accept comment \"{pid}:ext-out\"")
    elif strict:
        out += _log(p, rate, "DROP")
        out.append(f"\t\tcounter drop comment \"{pid}:ext-drop\"")
    else:  # monitor
        out += [f"\t\tct state new {x.strip()}" for x in _log(p, rate, "ALLOW")]
        out.append(f"\t\tcounter accept comment \"{pid}:ext-out\"")
    out.append("\t}")

    local = [f"\tchain local_{pid} {{",
             f"\t\tct state established,related counter accept comment \"{pid}:local\""]
    for ep in p["allow_local"]:
        local.append(f"\t\t{_match_endpoint(ep)} counter accept comment \"{pid}:local-allow\"")
    if p["restrict_lan"]:
        local += _log(p, rate, "LANDROP")
        local.append(f"\t\tcounter drop comment \"{pid}:local-drop\"")
    else:
        local.append(f"\t\tcounter accept comment \"{pid}:local\"")
    local.append("\t}")

    inbound = [f"\tchain in_{pid} {{",
               f"\t\tip saddr @lan4 counter accept comment \"{pid}:local-in\"",
               f"\t\tip6 saddr @lan6 counter accept comment \"{pid}:local-in\"",
               f"\t\tct state established,related counter accept comment \"{pid}:ext-in\""]
    if strict:
        inbound += _log(p, rate, "INDROP")
        inbound.append(f"\t\tcounter drop comment \"{pid}:ext-in-drop\"")
    else:
        inbound.append(f"\t\tcounter accept comment \"{pid}:ext-in\"")
    inbound.append("\t}")

    # Traffic from the printer to this host (OctoPrint, a local broker, DHCP, DNS).
    host = [f"\tchain host_{pid} {{"]
    if p["restrict_lan"]:
        host += [f"\t\tct state established,related counter accept comment \"{pid}:host\"",
                 f"\t\tudp dport 67 counter accept comment \"{pid}:host-dhcp\"",
                 f"\t\tmeta l4proto {{ icmp, ipv6-icmp }} counter accept comment \"{pid}:host-icmp\""]
        for d in p["dns_servers"]:
            host.append(f"\t\t{_fam(d)} daddr {d} meta l4proto {{ tcp, udp }} th dport 53 counter accept "
                        f"comment \"{pid}:host-dns\"")
        for ep in p["allow_local"]:
            host.append(f"\t\t{_match_endpoint(ep)} counter accept comment \"{pid}:host-allow\"")
        host += _log(p, rate, "HOSTDROP")
        host.append(f"\t\tcounter drop comment \"{pid}:host-drop\"")
    else:
        host.append(f"\t\tcounter accept comment \"{pid}:host\"")
    host.append("\t}")
    return out + local + inbound + host


# =========================================================================== nft runner
def _system_binary(name):
    """A system tool from fixed root-owned locations only (never PATH)."""
    for d in ("/usr/sbin", "/sbin", "/usr/bin", "/bin"):
        cand = os.path.join(d, name)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def nft_binary():
    override = os.environ.get("OCTOSHIELD_NFT") if _dev_overrides_allowed() else None
    found = override if override and os.path.isfile(override) and os.access(override, os.X_OK) \
        else _system_binary("nft")
    if not found:
        raise RuntimeError("nft not found (install the nftables package)")
    return found


def _run(args, stdin=None, timeout=30):
    res = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout,
                         env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    return res.returncode, res.stdout, res.stderr


def nft(args, stdin=None):
    code, out, err = _run([nft_binary()] + args, stdin)
    if code != 0:
        raise RuntimeError((err or out).strip()[-2000:] or f"nft exited with {code}")
    return out


def _path(name):
    return os.path.join(state_dir(), name)


def _write_private(name, text):
    os.makedirs(state_dir(), mode=0o700, exist_ok=True)
    tmp = _path(name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(text)
    os.replace(tmp, _path(name))


def _read(name):
    try:
        with open(_path(name)) as fh:
            return fh.read()
    except FileNotFoundError:
        return None


def table_present():
    code, _out, _err = _run([nft_binary(), "list", "table", "inet", TABLE])
    return code == 0


def cmd_apply(doc):
    pol = validate_policy(doc)
    text = render(pol)
    nft(["-c", "-f", "-"], text)          # kernel-side check first; nothing changes on failure
    previous = _read("octoshield.nft") if table_present() else None
    _write_private("octoshield.previous.nft", previous or "")
    _write_private("policy.previous.json", (_read("policy.json") or "") if previous else "")
    nft(["-f", "-"], text)                # one atomic transaction
    _write_private("octoshield.nft", text)
    clean = {k: v for k, v in doc.items() if k != "confirm_timeout"}
    _write_private("policy.json", json.dumps(clean, sort_keys=True))
    restored = _restore_maintenance()
    result = {"ok": True, "hash": policy_hash(pol), "generation": pol["generation"],
              "maintenance_restored": restored, "persisted": _path("octoshield.nft")}
    if pol["confirm_timeout"]:
        token = hashlib.sha256(os.urandom(32)).hexdigest()[:24]
        deadline = time.time() + pol["confirm_timeout"]
        _write_private("pending-confirm.json", json.dumps({"token": token, "deadline": deadline}))
        subprocess.Popen([sys.executable, "-I", os.path.abspath(__file__), "_rollback-watch", token],
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True, close_fds=True)
        result.update(confirm_deadline=deadline, rollback_armed=True)
    return result


def cmd_confirm(_doc=None):
    existed = _read("pending-confirm.json") is not None
    try:
        os.unlink(_path("pending-confirm.json"))
    except FileNotFoundError:
        pass
    return {"ok": True, "was_pending": existed}


def cmd_rollback(_doc=None):
    previous = _read("octoshield.previous.nft")
    try:
        os.unlink(_path("pending-confirm.json"))
    except FileNotFoundError:
        pass
    if previous:
        nft(["-f", "-"], previous)
        _write_private("octoshield.nft", previous)
        _write_private("policy.json", _read("policy.previous.json") or "")
        _restore_maintenance()
        return {"ok": True, "restored": "previous"}
    # There was no OctoShield table before the last apply: remove ours only.
    if table_present():
        nft(["delete", "table", "inet", TABLE])
    for name in ("octoshield.nft", "policy.json"):
        try:
            os.unlink(_path(name))
        except FileNotFoundError:
            pass
    return {"ok": True, "restored": "none (table removed; no previous OctoShield ruleset existed)"}


def _rollback_watch(token):
    while True:
        raw = _read("pending-confirm.json")
        if not raw:
            return
        try:
            pending = json.loads(raw)
        except ValueError:
            return
        if pending.get("token") != token:
            return  # a newer apply owns the pending state
        if time.time() >= float(pending.get("deadline", 0)):
            cmd_rollback()
            return
        time.sleep(1)


def cmd_show(_doc=None):
    if not table_present():
        return {"present": False}
    return {"present": True, "nft": json.loads(nft(["-j", "list", "table", "inet", TABLE]))}


def parse_counters(nft_json):
    """{comment: {"packets": n, "bytes": n}} summed over rules sharing a comment,
    plus the ownership marker from chain marker."""
    counters, marker = {}, None
    for item in (nft_json or {}).get("nftables", []):
        rule = item.get("rule")
        if not rule:
            continue
        comment = rule.get("comment")
        if not comment:
            continue
        pk = by = 0
        for ex in rule.get("expr", []):
            if isinstance(ex, dict) and "counter" in ex and isinstance(ex["counter"], dict):
                pk += int(ex["counter"].get("packets", 0))
                by += int(ex["counter"].get("bytes", 0))
        if comment.startswith("octoshield owner="):
            marker = comment
            continue
        slot = counters.setdefault(comment, {"packets": 0, "bytes": 0})
        slot["packets"] += pk
        slot["bytes"] += by
    return {"counters": counters, "marker": marker}


def cmd_counters(_doc=None):
    shown = cmd_show()
    if not shown["present"]:
        return {"present": False, "counters": {}, "marker": None}
    return dict(present=True, **parse_counters(shown["nft"]))


def cmd_conntrack(doc):
    addrs = [str(_addr(a, "addresses")) for a in _list((doc or {}).get("addresses"), "addresses", 128)]
    if not addrs:
        return {"source": None, "lines": []}
    acct = None
    try:
        with open("/proc/sys/net/netfilter/nf_conntrack_acct") as fh:
            acct = fh.read().strip() == "1"
    except OSError:
        pass
    lines, source = [], None
    conntrack = _system_binary("conntrack")
    if conntrack:
        code, out, _err = _run([conntrack, "-L", "-o", "extended"], timeout=20)
        if code == 0:
            source, lines = "conntrack", out.splitlines()
    if source is None and os.path.exists("/proc/net/nf_conntrack"):
        with open("/proc/net/nf_conntrack") as fh:
            source, lines = "procfs", fh.read().splitlines()
    wanted = [f"src={a} " for a in addrs] + [f"dst={a} " for a in addrs]
    picked = [ln for ln in lines if any(w in ln + " " for w in wanted)][:5000]
    return {"source": source, "accounting": acct, "lines": picked}


def cmd_log(doc):
    since = (doc or {}).get("since", time.time() - 300)
    if isinstance(since, bool) or not isinstance(since, (int, float)):
        raise PolicyError("since must be a unix timestamp")
    since = max(0, int(since))
    journalctl = _system_binary("journalctl")
    lines, source = [], None
    if journalctl:
        code, out, _err = _run([journalctl, "-k", "-o", "short-unix", "--no-pager", "--since", f"@{since}"],
                               timeout=30)
        if code == 0:
            source = "journal"
            lines = [ln for ln in out.splitlines() if LOG_PREFIX in ln]
    if source is None:
        for path in ("/var/log/kern.log", "/var/log/messages"):
            if os.path.exists(path):
                source = path
                with open(path, errors="replace") as fh:
                    lines = [ln for ln in fh.read().splitlines()[-20000:] if LOG_PREFIX in ln]
                break
    return {"source": source, "lines": lines[-5000:]}


# ---------------------------------------------------------------- maintenance
def _load_grants():
    raw = _read("maintenance.json")
    try:
        grants = json.loads(raw) if raw else []
    except ValueError:
        grants = []
    now = time.time()
    return [g for g in grants if isinstance(g, dict) and float(g.get("until", 0)) > now]


def _current_printers():
    """Printer identities from the last applied ruleset's policy file."""
    raw = _read("policy.json")
    if not raw:
        return {}
    try:
        pol = validate_policy(json.loads(raw))
    except (ValueError, PolicyError):
        return {}
    return {p["id"]: p for p in pol["printers"]}


def _grant_elements(printer, grant):
    """nft 'add element' commands for one grant, with the remaining timeout."""
    remaining = int(float(grant["until"]) - time.time())
    if remaining <= 0:
        return []
    t = f"timeout {remaining}s"
    dests = [ipaddress.ip_address(d) for d in grant.get("destinations") or []]
    cmds = []
    if not dests:
        for a in printer["ipv4"]:
            cmds.append(f"add element inet {TABLE} maint_src4 {{ {a} {t} }}")
        for a in printer["ipv6"]:
            cmds.append(f"add element inet {TABLE} maint_src6 {{ {a} {t} }}")
        if printer["mac"]:
            cmds.append(f"add element inet {TABLE} maint_mac {{ {printer['mac']} {t} }}")
        return cmds
    for d in dests:
        fam = 4 if d.version == 4 else 6
        for a in printer["ipv4" if fam == 4 else "ipv6"]:
            cmds.append(f"add element inet {TABLE} maint_dst{fam} {{ {a} . {d} {t} }}")
        if printer["mac"]:
            cmds.append(f"add element inet {TABLE} maint_macdst{fam} {{ {printer['mac']} . {d} {t} }}")
    return cmds


def _restore_maintenance():
    printers = _current_printers()
    cmds = []
    for g in _load_grants():
        if g.get("printer") in printers:
            cmds += _grant_elements(printers[g["printer"]], g)
    if cmds and table_present():
        nft(["-f", "-"], "\n".join(cmds) + "\n")
    return len(cmds)


def cmd_maintenance(doc):
    doc = doc or {}
    pid = doc.get("printer")
    if not isinstance(pid, str) or not ID_RE.fullmatch(pid):
        raise PolicyError("printer id is invalid")
    seconds = _int(doc.get("seconds"), "seconds", 10, MAX_MAINTENANCE)
    dests = [str(_addr(d, "destinations")) for d in _list(doc.get("destinations"), "destinations", 64)]
    printers = _current_printers()
    if pid not in printers:
        raise PolicyError(f"printer {pid} is not in the applied policy")
    grant = {"printer": pid, "until": time.time() + seconds, "destinations": dests}
    cmds = _grant_elements(printers[pid], grant)
    if not cmds:
        raise PolicyError("printer has no addresses to grant")
    nft(["-f", "-"], "\n".join(cmds) + "\n")
    grants = [g for g in _load_grants() if g.get("printer") != pid] + [grant]
    _write_private("maintenance.json", json.dumps(grants))
    return {"ok": True, "until": grant["until"], "elements": len(cmds)}


def cmd_end_maintenance(doc):
    pid = (doc or {}).get("printer")
    if not isinstance(pid, str) or not ID_RE.fullmatch(pid):
        raise PolicyError("printer id is invalid")
    grants = _load_grants()
    _write_private("maintenance.json", json.dumps([g for g in grants if g.get("printer") != pid]))
    printers = _current_printers()
    if pid in printers and table_present():
        for s in ("maint_src4", "maint_src6", "maint_mac", "maint_dst4", "maint_dst6",
                  "maint_macdst4", "maint_macdst6"):
            nft(["flush", "set", "inet", TABLE, s])
        _restore_maintenance()  # put back other printers' grants
    return {"ok": True}


def cmd_remove(doc):
    if (doc or {}).get("confirm") != REMOVE_PHRASE:
        raise PolicyError(f'removal needs {{"confirm": "{REMOVE_PHRASE}"}}')
    removed = False
    if table_present():
        nft(["delete", "table", "inet", TABLE])
        removed = True
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for name in ("octoshield.nft", "policy.json", "maintenance.json", "pending-confirm.json"):
        if os.path.exists(_path(name)):
            os.replace(_path(name), _path(f"{name}.removed-{stamp}"))
    return {"ok": True, "table_removed": removed}


def cmd_boot(_doc=None):
    """Reload the last confirmed ruleset after a reboot. Run by octoshield-restore.service, ordered after
    nftables.service (whose 'flush ruleset' would otherwise remove our table)."""
    rolled_back = False
    if _read("pending-confirm.json") is not None:
        # The machine restarted inside a confirmation window: the change was never confirmed.
        previous = _read("octoshield.previous.nft")
        if previous:
            _write_private("octoshield.nft", previous)
            _write_private("policy.json", _read("policy.previous.json") or "")
        else:
            for name in ("octoshield.nft", "policy.json"):
                try:
                    os.unlink(_path(name))
                except FileNotFoundError:
                    pass
        os.unlink(_path("pending-confirm.json"))
        rolled_back = True
    text = _read("octoshield.nft")
    if not text:
        return {"ok": True, "loaded": False, "unconfirmed_change_dropped": rolled_back}
    nft(["-c", "-f", "-"], text)
    nft(["-f", "-"], text)
    restored = _restore_maintenance()      # unexpired grants only, with their remaining time
    return {"ok": True, "loaded": True, "maintenance_restored": restored,
            "unconfirmed_change_dropped": rolled_back}


def cmd_version(_doc=None):
    with open(os.path.abspath(__file__), "rb") as fh:
        digest = hashlib.sha256(fh.read()).hexdigest()
    try:
        nft_version = nft(["--version"]).strip()
    except Exception as exc:  # noqa: BLE001
        nft_version = f"unavailable: {exc}"
    return {"helper_version": HELPER_VERSION, "sha256": digest, "nft": nft_version,
            "uid": os.geteuid() if hasattr(os, "geteuid") else None, "state_dir": state_dir()}


COMMANDS = {
    "version": cmd_version,
    "render": lambda doc: {"ruleset": render(validate_policy(doc)),
                           "hash": policy_hash(validate_policy(doc))},
    "check": lambda doc: (nft(["-c", "-f", "-"], render(validate_policy(doc))), {"ok": True})[1],
    "apply": cmd_apply,
    "confirm": cmd_confirm,
    "rollback": cmd_rollback,
    "show": cmd_show,
    "counters": cmd_counters,
    "conntrack": cmd_conntrack,
    "log": cmd_log,
    "maintenance": cmd_maintenance,
    "end-maintenance": cmd_end_maintenance,
    "remove": cmd_remove,
    "boot": cmd_boot,
}
NEEDS_INPUT = {"render", "check", "apply", "conntrack", "log", "maintenance", "end-maintenance", "remove"}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) == 2 and argv[0] == "_rollback-watch" and TOKEN_RE.fullmatch(argv[1]):
        _rollback_watch(argv[1])
        return 0
    if len(argv) != 1 or argv[0] not in COMMANDS:
        sys.stderr.write("usage: octoshield-helper {" + "|".join(sorted(COMMANDS)) + "}\n")
        return 2
    cmd = argv[0]
    doc = None
    if cmd in NEEDS_INPUT:
        raw = sys.stdin.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            sys.stdout.write(json.dumps({"ok": False, "error": "input too large"}) + "\n")
            return 1
        try:
            doc = json.loads(raw) if raw.strip() else {}
        except ValueError:
            sys.stdout.write(json.dumps({"ok": False, "error": "input is not valid JSON"}) + "\n")
            return 1
    try:
        result = COMMANDS[cmd](doc)
    except PolicyError as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc), "kind": "policy"}) + "\n")
        return 1
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        sys.stdout.write(json.dumps({"ok": False, "error": str(exc)[-2000:], "kind": "system"}) + "\n")
        return 1
    sys.stdout.write(json.dumps(result) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
