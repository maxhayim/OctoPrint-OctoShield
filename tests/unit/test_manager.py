"""Preview → approve → apply → verify, rollback, deferral, maintenance and restart recovery."""
import time

import pytest

from octoprint_octoshield.database import Database
from octoprint_octoshield.firewall.manager import FirewallManager, ManagerError
from octoprint_octoshield.firewall.providers.simulated import SimulatedProvider
from octoprint_octoshield.security import deep_merge
from octoprint_octoshield.settings import DEFAULTS, normalise_printer


def make_settings(mode="strict", provider="simulated"):
    s = deep_merge(DEFAULTS, {})
    s["provider"]["type"] = provider
    s["network"]["lan_networks"] = ["192.168.1.0/24", "fd00::/64"]
    s["network"]["protected_addresses"] = ["192.168.1.1", "192.168.1.10"]
    s["printers"] = [normalise_printer({"id": "p1", "name": "P1", "ipv4": ["192.168.1.50"],
                                        "mac": "02:00:00:00:00:50", "mode": mode,
                                        "dns_servers": ["192.168.1.1"]})]
    return s


@pytest.fixture
def env(tmp_path):
    SimulatedProvider.reset()
    state = {"settings": make_settings(), "printing": False, "alerts": []}
    db = Database(str(tmp_path / "m.db"))

    def mk():
        return FirewallManager(db, lambda: state["settings"], "owner-1",
                               is_printing=lambda: state["printing"],
                               alert=lambda *a, **k: state["alerts"].append(a), resolver=lambda n: [])
    state["db"], state["mk"] = db, mk
    state["m"] = mk()
    return state


def preview_apply(m, **kw):
    pv = m.preview("admin")
    return pv, m.apply("admin", pv["token"], **kw)


def test_apply_needs_a_fresh_preview(env):
    m = env["m"]
    with pytest.raises(ManagerError):
        m.apply("admin", "made-up-token")
    pv = m.preview("admin")
    env["settings"]["printers"][0]["mode"] = "monitor"   # policy changes after the preview
    with pytest.raises(ManagerError, match="changed since"):
        m.apply("admin", pv["token"])


def test_preview_token_is_single_use(env):
    m = env["m"]
    pv, res = preview_apply(m)
    assert res["ok"]
    with pytest.raises(ManagerError):
        m.apply("admin", pv["token"])


def test_apply_records_history_and_audit(env):
    m, db = env["m"], env["db"]
    _pv, res = preview_apply(m)
    assert res["ok"] and res["history_id"]
    h = db.policy_history()
    assert h[0]["action"] == "apply" and h[0]["ok"] == 1 and h[0]["user"] == "admin"
    assert any(a["action"] == "policy.applied" for a in db.audit_log())
    st = m.statuses()["printers"][0]
    assert st["state"] == "simulation"           # never "protected" with the simulator


def test_dry_run_changes_nothing(env):
    m = env["m"]
    pv = m.preview("admin")
    res = m.apply("admin", pv["token"], dry_run=True)
    assert res["dry_run"] and m.applied() is None
    assert SimulatedProvider.STATE["applied"] is None


def test_deferred_while_printing_then_applied(env):
    m = env["m"]
    env["printing"] = True
    _pv, res = preview_apply(m)
    assert res["deferred"] and m.applied() is None
    assert SimulatedProvider.STATE["applied"] is None
    env["printing"] = False
    done = m.apply_pending()
    assert done["ok"] and m.applied()["modes"]["p1"] == "strict"


def test_deferred_change_discarded_if_policy_changed(env):
    m = env["m"]
    env["printing"] = True
    preview_apply(m)
    env["settings"]["printers"][0]["mode"] = "monitor"
    env["printing"] = False
    assert m.apply_pending()["discarded"]
    assert m.applied() is None


def test_explicit_override_while_printing(env):
    env["printing"] = True
    _pv, res = preview_apply(env["m"], allow_while_printing=True)
    assert res["ok"] and not res.get("deferred")


def test_failed_apply_changes_nothing_and_is_recorded(env):
    m = env["m"]
    preview_apply(m)
    before = m.applied()["hash"]
    SimulatedProvider.STATE["fail_next_apply"] = True
    env["settings"]["printers"][0]["mode"] = "monitor"
    with pytest.raises(ManagerError, match="nothing was changed"):
        preview_apply(m)
    assert m.applied()["hash"] == before
    assert env["db"].policy_history()[0]["ok"] == 0
    assert env["alerts"]


def test_rollback_and_restore_from_history(env):
    m = env["m"]
    _pv, first = preview_apply(m)
    env["settings"]["printers"][0]["mode"] = "monitor"
    preview_apply(m)
    assert m.applied()["modes"]["p1"] == "monitor"
    m.rollback("admin")
    assert m.applied()["modes"]["p1"] == "strict"
    assert SimulatedProvider.STATE["applied"]["doc"]["printers"][0]["mode"] == "strict"
    m.rollback("admin", history_id=first["history_id"])
    assert m.applied()["modes"]["p1"] == "strict"


def test_confirmation_window_rolls_back_when_not_confirmed(env):
    m = env["m"]
    preview_apply(m)
    env["settings"]["printers"][0]["mode"] = "monitor"
    pv = m.preview("admin")
    m.apply("admin", pv["token"], confirm_timeout=30)
    pending = env["db"].get_state("pending_confirm")
    assert pending and pending["by"] is None       # simulator: OctoPrint-side timer
    env["db"].set_state("pending_confirm", dict(pending, deadline=time.time() - 1))
    m.tick()
    assert m.applied()["modes"]["p1"] == "strict"
    assert env["db"].get_state("pending_confirm") is None


def test_confirm_keeps_policy(env):
    m = env["m"]
    pv = m.preview("admin")
    m.apply("admin", pv["token"], confirm_timeout=30)
    assert m.confirm("admin")["was_pending"]
    m.tick()
    assert m.applied()["modes"]["p1"] == "strict"


def test_maintenance_expires_and_survives_restart(env):
    m = env["m"]
    preview_apply(m)
    res = m.start_maintenance("admin", "p1", 5)
    assert res["ok"] and m.statuses()["maintenance"]["p1"]["until"] > time.time()
    with pytest.raises(ManagerError):
        m.start_maintenance("admin", "p1", 10_000)          # over the configured maximum
    # simulate OctoPrint being down past the expiry, then a fresh start
    maint = env["db"].get_state("maintenance")
    maint["p1"]["until"] = time.time() - 5
    env["db"].set_state("maintenance", maint)
    m2 = env["mk"]()
    m2.tick()
    assert env["db"].get_state("maintenance") == {}
    assert "p1" not in SimulatedProvider.STATE["maintenance"]
    assert any(a[0] == "maintenance_expired" for a in env["alerts"])


def test_maintenance_needs_an_applied_policy(env):
    with pytest.raises(ManagerError, match="Apply a policy"):
        env["m"].start_maintenance("admin", "p1", 5)


def test_unapplied_settings_change_is_reported(env):
    m = env["m"]
    preview_apply(m)
    env["settings"]["printers"][0]["restrict_lan"] = True
    st = m.statuses()["printers"][0]
    assert any("differ from the applied policy" in r for r in st["reasons"])


def test_remove_needs_phrase(env):
    m = env["m"]
    preview_apply(m)
    with pytest.raises(ManagerError):
        m.remove_all("admin", "yes")
    assert m.remove_all("admin", "remove octoshield")["ok"] and m.applied() is None


def test_no_provider_is_unprotected(env):
    env["settings"]["provider"]["type"] = "none"
    st = env["m"].statuses()["printers"][0]
    assert st["state"] == "unprotected"
    with pytest.raises(ManagerError):
        env["m"].preview("admin")
