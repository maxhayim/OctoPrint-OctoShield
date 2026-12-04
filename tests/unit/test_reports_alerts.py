import time

import pytest

from octoprint_octoshield.database import Database
from octoprint_octoshield.notifications.alerts import Alerts
from octoprint_octoshield.reports import export
from octoprint_octoshield.settings import DEFAULTS
from octoprint_octoshield.security import deep_merge


def test_csv_neutralises_formulas_and_marks_unknown_bytes():
    out = export.to_csv([{"ts": 0, "printer_id": "p1", "domain": "=cmd|' /C calc'!A0", "bytes_out": None,
                          "remote_ip": "+1"}])
    assert "'=cmd" in out and "'+1" in out and "unknown" in out


def test_html_escapes_everything():
    html = export.to_html({"generated": time.time(), "since": 0, "provider": "<b>x</b>",
                           "summary": {"external": {}, "local": {}},
                           "observations": [{"ts": 0, "domain": "<script>alert(1)</script>", "printer_id": "p1",
                                             "action": "blocked", "bytes_out": None}],
                           "policy_history": [], "status": {"printers": [{"printer_id": "<i>", "label": "x",
                                                                         "reasons": ["<img src=x>"]}]}})
    assert "<script>" not in html and "&lt;script&gt;" in html and "<img src=x>" not in html
    assert "unknown" in html


@pytest.fixture
def alerts(tmp_path):
    settings = deep_merge(DEFAULTS, {"alerts": {"max_per_hour": 3, "dedupe_minutes": 60}})
    pushed = []
    a = Alerts(Database(str(tmp_path / "a.db")), lambda: settings, push=pushed.append)
    a.pushed = pushed
    a.settings = settings
    return a


def test_alert_dedupe_and_rate_limit(alerts):
    assert alerts("blocked_attempt", "warning", "same")
    assert alerts("blocked_attempt", "warning", "same") is None          # deduplicated
    assert alerts("blocked_attempt", "warning", "b") and alerts("blocked_attempt", "warning", "c")
    assert alerts("blocked_attempt", "warning", "d") is None             # over 3/hour
    assert len(alerts.pushed) == 3


def test_alert_kinds_can_be_disabled_and_text_redacted(alerts):
    alerts.settings["alerts"]["kinds"]["new_destination"] = False
    assert alerts("new_destination", "info", "x") is None
    aid = alerts("policy_drift", "error", "y", detail="api_key=abcdef123")
    assert "abcdef123" not in alerts.db.alerts()[0]["detail"] and aid


def test_outbound_channels_disabled_by_default():
    for ch in ("webhook", "mqtt", "smtp"):
        assert DEFAULTS["alerts"][ch]["enabled"] is False


def test_webhook_refuses_metadata_address(alerts):
    from octoprint_octoshield.security import ValidationError
    with pytest.raises(ValidationError):
        alerts._webhook({"x": 1}, {"url": "http://169.254.169.254/latest", "secret": ""})
