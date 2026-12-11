# SPDX-License-Identifier: AGPL-3.0-or-later
"""Settings defaults and printer record normalisation."""

import copy

from .security import (ValidationError, clean_text, normalise_mac, validate_domain, validate_iface,
                       validate_id, validate_ip, validate_network, validate_port)

SETTINGS_VERSION = 1
MODES = ("monitor", "privacy", "strict")
ECOSYSTEMS = ("bambu", "creality", "prusa", "anycubic", "elegoo", "qidi", "snapmaker", "flashforge",
              "klipper", "moonraker", "generic", "usb")
PROVIDERS = ("none", "nftables", "unifi", "manual", "simulated")
ALERT_KINDS = ("new_destination", "blocked_attempt", "provider_disconnect", "policy_drift",
               "ip_change", "unexpected_external", "maintenance_expired", "verification_failed",
               "new_printer", "ipv6_gap")

DEFAULTS = {
    "install_id": "",
    "network": {
        "lan_networks": [],            # empty: OctoShield proposes RFC 1918/ULA networks of this host
        "protected_addresses": [],     # this host, the gateway and admin workstations; never treated as printers
        "topology": "unknown",         # unknown | gateway | router | isolated | manual
    },
    "provider": {
        "type": "none",
        "nftables": {"helper_path": "/usr/local/sbin/octoshield-helper", "use_sudo": True,
                     "confirm_timeout": 90, "log_rate": 10},
        "unifi": {"url": "", "api_key": "", "site_id": "", "verify_tls": True, "ca_cert_path": "",
                  "base_path": "/proxy/network/integration", "internal_zone": "Internal",
                  "external_zone": "External", "logging": True, "timeout": 10},
        "manual": {"platform": "nftables"},
        "simulated": {"generate_traffic": True},
    },
    "printers": [],
    "protection": {"defer_while_printing": True, "stale_minutes": 15, "verify_interval": 300},
    "lists": {"global_allow_external": [], "global_block_external": [], "block_domains": []},
    "dns": {"enabled": False, "log_path": ""},
    "geoip": {"enabled": False, "country_db": "", "asn_db": ""},
    "maintenance": {"default_minutes": 30, "max_minutes": 240},
    "monitoring": {"enabled": True, "interval": 30,
                   "syslog": {"enabled": False, "bind": "0.0.0.0", "port": 5514, "allowed_sources": []}},  # nosec B104
    "discovery": {"neighbors": True, "dhcp_lease_files": [], "mdns": True, "ssdp": True,
                  "provider_inventory": True, "timeout": 3},
    "alerts": {
        "enabled": True,
        "kinds": {k: True for k in ALERT_KINDS},
        "max_per_hour": 20,
        "dedupe_minutes": 60,
        "webhook": {"enabled": False, "url": "", "secret": ""},  # nosec B105
        "mqtt": {"enabled": False, "host": "", "port": 1883, "username": "", "password": "",  # nosec B105
                 "topic": "octoshield", "tls": False, "home_assistant_discovery": False},
        "smtp": {"enabled": False, "host": "", "port": 587, "username": "", "password": "",  # nosec B105
                 "sender": "", "recipient": "", "starttls": True},
    },
    "retention": {"days": 30, "max_db_mb": 200},
    "security": {"approved_destinations": [], "api_per_second": 5, "api_burst": 30},
    "logging": {"level": "INFO"},
    "wizard": {"completed": False},
}

PRINTER_TEMPLATE = {
    "id": "", "name": "", "ecosystem": "generic", "manufacturer": "", "model": "",
    "identity_confirmed": False, "connection": "network",
    "ipv4": [], "ipv6": [], "mac": None, "hostname": "", "iface": None, "vlan": "",
    "mode": "monitor", "restrict_lan": False, "allow_local": [], "allow_external": [],
    "block_external": [], "block_domains": [], "dns_servers": [], "log": True,
    "notes": "",
}


def _endpoint(ep, what):
    if isinstance(ep, str):
        ep = {"addr": ep}
    if not isinstance(ep, dict):
        raise ValidationError(f"{what}: expected an address entry")
    proto = ep.get("proto") or "any"
    if proto not in ("tcp", "udp", "any"):
        raise ValidationError(f"{what}: protocol must be tcp, udp or any")
    ports = sorted({validate_port(p) for p in (ep.get("ports") or [])})
    if ports and proto == "any":
        raise ValidationError(f"{what}: choose tcp or udp when listing ports")
    out = {"addr": validate_network(ep.get("addr")), "proto": proto, "ports": ports}
    if ep.get("note"):
        out["note"] = clean_text(ep["note"], 80)
    return out


def normalise_printer(raw):
    """Validate one printer record from the UI/API; returns a clean copy."""
    if not isinstance(raw, dict):
        raise ValidationError("Printer must be an object")
    p = copy.deepcopy(PRINTER_TEMPLATE)
    p.update({k: v for k, v in raw.items() if k in PRINTER_TEMPLATE})
    p["id"] = validate_id(p["id"])
    p["name"] = clean_text(p["name"], 60) or p["id"]
    if p["ecosystem"] not in ECOSYSTEMS:
        raise ValidationError(f"Unknown printer ecosystem {p['ecosystem']!r}")
    if p["mode"] not in MODES:
        raise ValidationError(f"Unknown protection mode {p['mode']!r}")
    if p["connection"] not in ("network", "usb"):
        raise ValidationError("Connection must be network or usb")
    for key in ("manufacturer", "model", "hostname", "vlan", "notes"):
        p[key] = clean_text(p[key], 200 if key == "notes" else 60)
    p["ipv4"] = sorted({validate_ip(a, 4) for a in _as_list(p["ipv4"])})
    p["ipv6"] = sorted({validate_ip(a, 6) for a in _as_list(p["ipv6"])})
    p["mac"] = normalise_mac(p["mac"])
    p["iface"] = validate_iface(p["iface"])
    p["dns_servers"] = [validate_ip(a) for a in _as_list(p["dns_servers"])][:8]
    p["allow_local"] = [_endpoint(e, "allow_local") for e in _as_list(p["allow_local"])]
    p["allow_external"] = [_endpoint(e, "allow_external") for e in _as_list(p["allow_external"])]
    p["block_external"] = sorted({validate_network(n) for n in _as_list(p["block_external"])})
    p["block_domains"] = sorted({validate_domain(d) for d in _as_list(p["block_domains"])})
    for flag in ("restrict_lan", "log", "identity_confirmed"):
        p[flag] = bool(p[flag])
    if p["connection"] == "network" and not (p["ipv4"] or p["ipv6"] or p["mac"]):
        raise ValidationError(f"Printer {p['name']}: give an IP address or a MAC address")
    return p


def _as_list(value):
    if value in (None, ""):
        return []
    if isinstance(value, str):
        return [v.strip() for v in value.replace(",", "\n").splitlines() if v.strip()]
    if isinstance(value, list):
        return value
    raise ValidationError("Expected a list")


# Printer fields that change the firewall policy (editing them needs the Edit policies permission).
POLICY_FIELDS = ("mode", "restrict_lan", "allow_local", "allow_external", "block_external", "block_domains",
                 "dns_servers")
