# SPDX-License-Identifier: AGPL-3.0-or-later
"""Input validation, credential masking, SSRF guards, redaction and rate limiting.

Nothing in this module imports OctoPrint, so it is unit-testable on its own.
"""

import copy
import ipaddress
import re
import socket
import threading
import time
import urllib.parse
from typing import Any, Dict, Iterable, List, Optional

MASK = "__octoshield_secret__"
SECRET_KEYS = {"password", "api_key", "secret", "token", "ca_cert_pem"}

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_]{0,23}$")
MAC_RE = re.compile(r"^[0-9a-f]{2}([:\-][0-9a-f]{2}){5}$", re.I)
IFACE_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,15}$")
HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_\-]{0,61}[A-Za-z0-9])?)"
                     r"(\.[A-Za-z0-9_](?:[A-Za-z0-9_\-]{0,61}[A-Za-z0-9])?)*\.?$")
DOMAIN_RE = re.compile(r"^(\*\.)?(?=.{1,253}$)([A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)"
                       r"(\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)+\.?$")


class ValidationError(ValueError):
    pass


# ---------------------------------------------------------------- simple validators
def validate_id(value: Any) -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise ValidationError("Ids use 1-24 lowercase letters, digits and _")
    return value


def normalise_mac(value: Any) -> Optional[str]:
    if value in (None, ""):
        return None
    if not isinstance(value, str) or not MAC_RE.fullmatch(value.strip()):
        raise ValidationError(f"Invalid MAC address {value!r}")
    mac = value.strip().lower().replace("-", ":")
    if int(mac[:2], 16) & 1 or mac == "00:00:00:00:00:00":
        raise ValidationError(f"{mac} is not a unicast MAC address")
    return mac


def validate_ip(value: Any, version: Optional[int] = None) -> str:
    if not isinstance(value, str) or len(value) > 45:
        raise ValidationError(f"Invalid IP address {value!r}")
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        raise ValidationError(f"Invalid IP address {value!r}") from None
    if version and addr.version != version:
        raise ValidationError(f"{addr} is not an IPv{version} address")
    if addr.is_unspecified or addr.is_multicast or addr.is_loopback:
        raise ValidationError(f"{addr} cannot be used here")
    return str(addr)


def validate_network(value: Any) -> str:
    if not isinstance(value, str) or len(value) > 64:
        raise ValidationError(f"Invalid network {value!r}")
    try:
        return str(ipaddress.ip_network(value.strip(), strict=False))
    except ValueError:
        raise ValidationError(f"Invalid network {value!r}") from None


def validate_lan_network(value: Any) -> str:
    """A network treated as local. A default route would make the whole internet 'local'."""
    net = validate_network(value)
    if ipaddress.ip_network(net).prefixlen == 0:
        raise ValidationError(f"{net} is a default route, not a local network")
    return net


def validate_domain(value: Any) -> str:
    if not isinstance(value, str) or not DOMAIN_RE.fullmatch(value.strip()):
        raise ValidationError(f"Invalid domain {value!r}")
    return value.strip().lower().rstrip(".")


def validate_iface(value: Any) -> Optional[str]:
    if value in (None, ""):
        return None
    if not isinstance(value, str) or not IFACE_RE.fullmatch(value):
        raise ValidationError(f"Invalid interface name {value!r}")
    return value


def validate_helper_path(value: Any) -> str:
    """Absolute path of the root helper; no whitespace or shell metacharacters."""
    if not isinstance(value, str) or not value.startswith("/") or any(c in value for c in " \t\n;|&$`'\"\\"):
        raise ValidationError("Helper path must be an absolute path without spaces or shell characters")
    return value


def validate_port(value: Any) -> int:
    if isinstance(value, bool):
        raise ValidationError("Invalid port")
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise ValidationError(f"Invalid port {value!r}") from None
    if not 1 <= port <= 65535:
        raise ValidationError(f"Port {port} is out of range")
    return port


def clean_text(value: Any, limit: int = 120) -> str:
    """Free text for names/notes: no control characters, bounded length."""
    text = "" if value is None else str(value)
    text = "".join(c for c in text if c >= " " or c == "\t").strip()
    return text[:limit]


# ---------------------------------------------------------------- secrets
def is_secret_key(key: str) -> bool:
    k = str(key).lower()
    return k in SECRET_KEYS or k.endswith(("_password", "_token", "_secret", "_api_key"))


def mask_secrets(data: Any) -> Any:
    if isinstance(data, dict):
        return {k: (MASK if is_secret_key(k) and v else mask_secrets(v)) for k, v in data.items()}
    if isinstance(data, list):
        return [mask_secrets(v) for v in data]
    return data


def strip_secrets(data: Any) -> Any:
    if isinstance(data, dict):
        return {k: strip_secrets(v) for k, v in data.items() if not is_secret_key(k)}
    if isinstance(data, list):
        return [strip_secrets(v) for v in data]
    return data


DESTINATION_KEYS = ("url", "host", "base_path")


def restore_secrets(new: Any, old: Any) -> Any:
    """Put stored secrets back where the client sent the mask placeholder.

    A secret is only restored while its destination is unchanged. If the same settings block now points
    somewhere else (url, host or base_path differs), the placeholder is dropped and the secret must be
    entered again: otherwise anyone able to edit the URL could have the stored key sent to a host of
    their choice without ever seeing it."""
    if isinstance(new, dict):
        old = old if isinstance(old, dict) else {}
        moved = any(k in new and new[k] != old.get(k) for k in DESTINATION_KEYS if k in old)
        out = {}
        for k, v in new.items():
            if v == MASK:
                if k in old and not moved:
                    out[k] = old[k]
            else:
                out[k] = restore_secrets(v, old.get(k))
        return out
    if isinstance(new, list):
        old_list = old if isinstance(old, list) else []
        by_id = {o.get("id"): o for o in old_list if isinstance(o, dict) and o.get("id")}
        out = []
        for i, item in enumerate(new):
            if isinstance(item, dict) and item.get("id"):
                ref = by_id.get(item["id"])
            else:
                ref = old_list[i] if i < len(old_list) else None
            out.append(restore_secrets(item, ref))
        return out
    return new


def collect_secrets(data: Any) -> List[str]:
    found = []
    if isinstance(data, dict):
        for k, v in data.items():
            if is_secret_key(k) and isinstance(v, str) and v and v != MASK:
                found.append(v)
            else:
                found.extend(collect_secrets(v))
    elif isinstance(data, list):
        for v in data:
            found.extend(collect_secrets(v))
    return found


URL_CREDENTIALS_RE = re.compile(r"(?P<scheme>[a-z][a-z0-9+.\-]*://)[^/@\s]+@", re.I)
KV_SECRET_RE = re.compile(r"(?i)\b(password|passwd|pwd|token|api[_-]?key|x-api-key|secret|authorization)"
                          r"(\"?\s*[:=]\s*\"?)([^&\s\"',}]+)")


def redact(text: Any, extra: Iterable[str] = ()) -> str:
    if text is None:
        return ""
    text = URL_CREDENTIALS_RE.sub(r"\g<scheme>***@", str(text))
    text = KV_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}***", text)
    for secret in extra:
        if secret and len(str(secret)) >= 4:
            text = text.replace(str(secret), "***")
    return text


# ---------------------------------------------------------------- SSRF guard
ALWAYS_BLOCKED = [
    ipaddress.ip_network("169.254.0.0/16"),   # link-local, includes cloud metadata 169.254.169.254
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fd00:ec2::254/128"),
]


def _resolve(host: str) -> List[ipaddress._BaseAddress]:
    try:
        return [ipaddress.ip_address(info[4][0].split("%")[0]) for info in socket.getaddrinfo(host, None)]
    except (socket.gaierror, UnicodeError, ValueError):
        return []


def validate_provider_url(url: Any, allowed_hosts: Iterable[str] = (), resolve: bool = True,
                          allow_public: bool = False, resolver=_resolve) -> str:
    """Validate an administrator-entered firewall/notification URL.

    Only http(s). No credentials in the URL. Loopback, link-local, metadata
    and multicast addresses are refused. By default the target must be a
    private (RFC 1918 / ULA) address, or a host the administrator listed in
    ``allowed_hosts``. Every resolved address must pass, so a hostname that
    resolves to both a LAN and a metadata address is refused.
    """
    if not isinstance(url, str) or not url.strip():
        raise ValidationError("URL is empty")
    url = url.strip()
    if len(url) > 2048 or any(ord(c) < 0x21 for c in url):
        raise ValidationError("URL contains invalid characters")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise ValidationError("URL must start with https:// (or http://)")
    if parts.username or parts.password:
        raise ValidationError("Put credentials in their own fields, not in the URL")
    host = (parts.hostname or "").strip("[]")
    if not host or not (HOST_RE.fullmatch(host) or _is_ip(host)):
        raise ValidationError("URL has no valid host")
    try:
        parts.port
    except ValueError:
        raise ValidationError("URL port is invalid") from None
    allowed = {h.lower().strip() for h in allowed_hosts if h}
    addrs = [ipaddress.ip_address(host)] if _is_ip(host) else (resolver(host) if resolve else [])
    if not addrs and not (host.lower() in allowed):
        if resolve:
            raise ValidationError(f"Cannot resolve {host}")
        return url
    for addr in addrs:
        if addr.is_loopback:
            raise ValidationError("Loopback addresses are not allowed")
        for net in ALWAYS_BLOCKED:
            if addr.version == net.version and addr in net:
                raise ValidationError(f"Address {addr} is not allowed")
        if not addr.is_private and not allow_public and host.lower() not in allowed:
            raise ValidationError(f"{host} is not a local address. Add it to Security → Approved "
                                  f"destinations if you really mean it")
    return url


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------- rate limiting
class RateLimiter:
    """Token bucket per key; ``allow`` never blocks."""

    def __init__(self, rate: float, burst: int, clock=time.monotonic):
        self.rate = float(rate)
        self.burst = int(burst)
        self._clock = clock
        self._buckets: Dict[Any, list] = {}
        self._lock = threading.Lock()

    def allow(self, key: Any, cost: float = 1.0) -> bool:
        now = self._clock()
        with self._lock:
            tokens, last = self._buckets.get(key, (self.burst, now))
            tokens = min(self.burst, tokens + (now - last) * self.rate)
            if tokens >= cost:
                self._buckets[key] = [tokens - cost, now]
                return True
            self._buckets[key] = [tokens, now]
            if len(self._buckets) > 10000:
                self._buckets.clear()
            return False


def deep_merge(base: Dict, override: Optional[Dict]) -> Dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out
