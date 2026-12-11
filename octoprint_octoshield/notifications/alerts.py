# SPDX-License-Identifier: AGPL-3.0-or-later
"""Alerts: stored locally, deduplicated, rate limited, optionally forwarded.

Every outbound channel (webhook, MQTT/Home Assistant, SMTP) is off by
default and only sends to a destination the administrator configured.
Alert text never contains credentials.
"""

import hashlib
import hmac
import json
import smtplib
import ssl
import threading
import time
from email.message import EmailMessage
from typing import Any, Callable, Dict, Optional

from ..security import ValidationError, redact, validate_provider_url

SEVERITIES = ("info", "warning", "error")


class Alerts:
    def __init__(self, db, get_settings: Callable[[], Dict[str, Any]], push: Optional[Callable] = None,
                 logger=None):
        self.db = db
        self.get_settings = get_settings
        self.push = push or (lambda *_a, **_k: None)
        self.logger = logger
        self._lock = threading.Lock()

    def __call__(self, kind, severity, title, detail=None, printer_id=None, dedupe=None):
        return self.raise_alert(kind, severity, title, detail, printer_id, dedupe)

    def raise_alert(self, kind, severity, title, detail=None, printer_id=None, dedupe=None) -> Optional[int]:
        cfg = self.get_settings().get("alerts") or {}
        if not cfg.get("enabled", True) or not (cfg.get("kinds") or {}).get(kind, True):
            return None
        severity = severity if severity in SEVERITIES else "info"
        detail = redact(detail) if detail else detail
        key = dedupe or f"{kind}:{printer_id}:{title}"
        now = int(time.time())
        with self._lock:
            if self.db.recent_alert(key, now - int(cfg.get("dedupe_minutes", 60)) * 60):
                return None
            if self.db.alerts_since(now - 3600) >= int(cfg.get("max_per_hour", 20)):
                return None
            aid = self.db.add_alert(kind, severity, title, detail, printer_id, key)
        payload = {"id": aid, "kind": kind, "severity": severity, "title": title, "detail": detail,
                   "printer_id": printer_id, "ts": now}
        self.push(payload)
        threading.Thread(target=self._forward, args=(payload, cfg), daemon=True,
                         name="octoshield-alert").start()
        return aid

    # ------------------------------------------------------------------ channels
    def _forward(self, payload, cfg):
        for name, fn in (("webhook", self._webhook), ("mqtt", self._mqtt), ("smtp", self._smtp)):
            ch = cfg.get(name) or {}
            if not ch.get("enabled"):
                continue
            try:
                fn(payload, ch)
            except Exception as exc:  # noqa: BLE001 - a failing channel must not break others
                if self.logger:
                    self.logger.warning("Alert channel %s failed: %s", name, redact(str(exc)))

    def _approved(self):
        return (self.get_settings().get("security") or {}).get("approved_destinations") or []

    def _webhook(self, payload, ch):
        import requests

        url = validate_provider_url(ch.get("url"), self._approved())
        body = json.dumps(payload).encode()
        headers = {"Content-Type": "application/json"}
        if ch.get("secret"):
            headers["X-OctoShield-Signature"] = "sha256=" + hmac.new(ch["secret"].encode(), body,
                                                                     hashlib.sha256).hexdigest()
        requests.post(url, data=body, headers=headers, timeout=10, allow_redirects=False)

    def _mqtt(self, payload, ch):
        try:
            import paho.mqtt.publish as publish
        except ImportError:
            raise RuntimeError("paho-mqtt is not installed (in OctoPrint's virtualenv: pip install paho-mqtt)") from None
        host = (ch.get("host") or "").strip()
        if not host:
            raise ValidationError("MQTT host is empty")
        validate_provider_url(f"http://{host}", self._approved())
        auth = {"username": ch["username"], "password": ch.get("password") or ""} if ch.get("username") else None
        topic = (ch.get("topic") or "octoshield").strip("/")
        msgs = [{"topic": f"{topic}/alert", "payload": json.dumps(payload), "qos": 1}]
        if ch.get("home_assistant_discovery"):
            msgs.insert(0, {"topic": "homeassistant/sensor/octoshield_last_alert/config", "retain": True,
                            "payload": json.dumps({"name": "OctoShield last alert", "unique_id": "octoshield_last_alert",
                                                   "state_topic": f"{topic}/alert",
                                                   "value_template": "{{ value_json.title }}",
                                                   "json_attributes_topic": f"{topic}/alert"})})
        publish.multiple(msgs, hostname=host, port=int(ch.get("port") or 1883), auth=auth,
                         tls={} if ch.get("tls") else None)

    def _smtp(self, payload, ch):
        host = (ch.get("host") or "").strip()
        if not host or not ch.get("recipient") or not ch.get("sender"):
            raise ValidationError("SMTP host, sender and recipient are required")
        validate_provider_url(f"http://{host}", self._approved(), allow_public=True)
        msg = EmailMessage()
        msg["Subject"] = f"[OctoShield] {payload['title']}"
        msg["From"] = ch["sender"]
        msg["To"] = ch["recipient"]
        msg.set_content(f"{payload['title']}\n\n{payload.get('detail') or ''}\n\nSeverity: {payload['severity']}\n"
                        f"Printer: {payload.get('printer_id') or '-'}\nTime: {time.ctime(payload['ts'])}\n")
        port = int(ch.get("port") or 587)
        context = ssl.create_default_context()  # verifies the server certificate and host name
        if port == 465:
            server = smtplib.SMTP_SSL(host, port, timeout=15, context=context)
        else:
            server = smtplib.SMTP(host, port, timeout=15)
        with server as s:
            encrypted = port == 465
            if not encrypted and ch.get("starttls", True):
                s.starttls(context=context)
                encrypted = True
            if ch.get("username"):
                if not encrypted:
                    raise ValidationError("Refusing to send the SMTP password without TLS (enable STARTTLS or use port 465)")
                s.login(ch["username"], ch.get("password") or "")
            s.send_message(msg)
