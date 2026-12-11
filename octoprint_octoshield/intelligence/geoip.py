# SPDX-License-Identifier: AGPL-3.0-or-later
"""Optional offline GeoIP / ASN lookups from local MaxMind-format (.mmdb) files.

Nothing is ever sent to a lookup service. OctoShield ships no database:
the administrator downloads one with a compatible licence (for example
DB-IP "IP to Country Lite" / "IP to ASN Lite", CC BY 4.0, or MaxMind
GeoLite2 under its own licence) and enters the file paths in Settings.

IP geolocation estimates where an address is registered or routed. It does
not prove where data is stored or processed.
"""

import functools
import ipaddress
import os
import threading
from typing import Any, Dict, Optional


class GeoIP:
    def __init__(self, country_db: str = "", asn_db: str = ""):
        self.country_path = country_db or ""
        self.asn_path = asn_db or ""
        self._lock = threading.Lock()
        self._country = None
        self._asn = None
        self.error: Optional[str] = None
        self.available = False
        self._open()

    @staticmethod
    def library_available() -> bool:
        try:
            import maxminddb  # noqa: F401
            return True
        except ImportError:
            return False

    def _open(self):
        if not (self.country_path or self.asn_path):
            return
        try:
            import maxminddb
        except ImportError:
            self.error = "The maxminddb package is not installed (in OctoPrint's virtualenv: pip install maxminddb)"
            return
        try:
            if self.country_path:
                if not os.path.isfile(self.country_path):
                    raise FileNotFoundError(self.country_path)
                self._country = maxminddb.open_database(self.country_path)
            if self.asn_path:
                if not os.path.isfile(self.asn_path):
                    raise FileNotFoundError(self.asn_path)
                self._asn = maxminddb.open_database(self.asn_path)
            self.available = True
        except Exception as exc:  # noqa: BLE001
            self.error = f"Cannot open GeoIP database: {exc}"

    def close(self):
        for db in (self._country, self._asn):
            try:
                if db:
                    db.close()
            except Exception:  # nosec B110  # noqa: BLE001
                pass

    @functools.lru_cache(maxsize=4096)  # noqa: B019 - bounded; one instance per settings change
    def lookup(self, ip: str) -> Dict[str, Any]:
        out: Dict[str, Any] = {"country": None, "country_name": None, "asn": None, "as_org": None,
                               "confidence": "none"}
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return out
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast:
            out["confidence"] = "local"
            return out
        with self._lock:
            c = self._country.get(ip) if self._country else None
            a = self._asn.get(ip) if self._asn else None
        if isinstance(c, dict):
            country = c.get("country") or c.get("registered_country") or {}
            out["country"] = country.get("iso_code")
            names = country.get("names") or {}
            out["country_name"] = names.get("en")
        if isinstance(a, dict):
            out["asn"] = a.get("autonomous_system_number")
            out["as_org"] = a.get("autonomous_system_organization")
        if out["country"] or out["asn"]:
            out["confidence"] = "estimated"
        return out

    def status(self) -> Dict[str, Any]:
        meta = {}
        for name, db in (("country", self._country), ("asn", self._asn)):
            if db is not None:
                m = db.metadata()
                meta[name] = {"type": m.database_type, "built": m.build_epoch}
        return {"available": self.available, "error": self.error, "library": self.library_available(),
                "databases": meta}
