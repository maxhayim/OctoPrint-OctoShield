# SPDX-License-Identifier: AGPL-3.0-or-later
"""Optional UDP syslog receiver for gateway firewall logs (for example UniFi).

Off by default. Binds an unprivileged port, accepts datagrams only from
the source addresses the administrator listed, keeps only lines that look
like netfilter LOG records (header fields, never payload), and buffers a
bounded number of them for the collector.
"""

import collections
import socket
import threading
from typing import List


class SyslogReceiver:
    def __init__(self, bind: str, port: int, allowed_sources: List[str], logger=None, max_lines=20000):
        self.bind, self.port = bind or "0.0.0.0", int(port)  # nosec B104
        self.allowed = set(allowed_sources or [])
        self.logger = logger
        self.lines = collections.deque(maxlen=max_lines)
        self.received = 0
        self.rejected = 0
        self._sock = None
        self._thread = None
        self._stop = threading.Event()
        self.error = None

    def start(self):
        if not 1024 <= self.port <= 65535:
            self.error = "Port must be 1024-65535 (OctoPrint does not run as root)"
            return False
        if not self.allowed:
            self.error = "List the gateway's address under Allowed sources first"
            return False
        fam = socket.AF_INET6 if ":" in self.bind else socket.AF_INET
        try:
            self._sock = socket.socket(fam, socket.SOCK_DGRAM)
            self._sock.bind((self.bind, self.port))
            self._sock.settimeout(1.0)
        except OSError as exc:
            self.error = f"Cannot listen on {self.bind}:{self.port}: {exc}"
            return False
        self._thread = threading.Thread(target=self._run, daemon=True, name="octoshield-syslog")
        self._thread.start()
        return True

    def _run(self):
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(8192)
            except socket.timeout:
                continue
            except OSError:
                break
            if addr[0] not in self.allowed:
                self.rejected += 1
                continue
            text = data.decode(errors="replace")
            if "SRC=" in text and "DST=" in text:
                self.received += 1
                self.lines.append(text.strip())

    def drain(self) -> List[str]:
        out = []
        while self.lines:
            out.append(self.lines.popleft())
        return out

    def stop(self):
        self._stop.set()
        if self._sock:
            self._sock.close()

    def status(self):
        return {"listening": bool(self._thread and self._thread.is_alive()), "bind": self.bind, "port": self.port,
                "received": self.received, "rejected": self.rejected, "error": self.error}
