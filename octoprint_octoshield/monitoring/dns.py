# SPDX-License-Identifier: AGPL-3.0-or-later
"""Domain names for destinations, from a local dnsmasq/Pi-hole query log.

Reads only new lines since the last read (bounded), and keeps only the
answers to queries made by managed printers.
"""

import os
from typing import Dict, Set

from .parsers import parse_dnsmasq


class DnsLogReader:
    def __init__(self, path: str, max_read: int = 4 * 1024 * 1024):
        self.path = path
        self.max_read = max_read
        self._pos = None
        self._inode = None
        self.names: Dict[str, str] = {}      # ip -> name
        self.error = None

    def poll(self, printer_ips: Set[str]) -> Dict[str, str]:
        try:
            st = os.stat(self.path)
        except OSError as exc:
            self.error = f"Cannot read {self.path}: {exc.strerror}"
            return self.names
        if self._inode != st.st_ino or (self._pos or 0) > st.st_size:
            self._inode, self._pos = st.st_ino, max(0, st.st_size - self.max_read)
        try:
            with open(self.path, "rb") as fh:
                fh.seek(self._pos)
                data = fh.read(self.max_read)
                self._pos = fh.tell()
        except OSError as exc:
            self.error = str(exc)
            return self.names
        self.error = None
        asked: Set[str] = set()
        for item in parse_dnsmasq(data.decode(errors="replace").splitlines()):
            if item["kind"] == "query" and item["client"] in printer_ips:
                asked.add(item["name"])
            elif item["kind"] == "answer" and item["name"] in asked:
                self.names[item["ip"]] = item["name"]
        if len(self.names) > 50000:
            self.names = dict(list(self.names.items())[-20000:])
        return self.names
