"""The privileged helper: strict validation, safe rendering, atomic apply, rollback."""
import json
import re

import pytest

from conftest import base_policy
from octoprint_octoshield.firewall.helper import octoshield_helper as h


def render(**printer):
    return h.render(h.validate_policy(base_policy(**printer)))


# ------------------------------------------------------------------ validation / injection
@pytest.mark.parametrize("bad_id", ["P1", "p1; flush ruleset", 'p1"', "a" * 25, "", "-x", "p 1", "p1\n"])
def test_printer_id_rejects_injection(bad_id):
    with pytest.raises(h.PolicyError):
        h.validate_policy(base_policy(id=bad_id))


@pytest.mark.parametrize("field,value", [
    ("ipv4", ["10.0.0.1; flush ruleset"]), ("ipv4", ["fd77::2"]), ("ipv6", ["10.0.0.1"]),
    ("ipv4", ["127.0.0.1"]), ("ipv4", ["224.0.0.1"]), ("ipv4", ["0.0.0.0"]),
    ("mac", "01:00:5e:00:00:01"), ("mac", "02:00:00:00:00:02 } ; flush ruleset"), ("mac", "zz:zz:zz:zz:zz:zz"),
    ("iface", 'eth0" accept'), ("iface", "a" * 16), ("mode", "allow-all"),
    ("allow_local", [{"addr": "10.0.0.1", "proto": "tcp; drop", "ports": [1]}]),
    ("allow_local", [{"addr": "10.0.0.1", "proto": "tcp", "ports": [0]}]),
    ("allow_local", [{"addr": "10.0.0.1", "proto": "any", "ports": [22]}]),
    ("allow_local", [{"addr": "10.0.0.1", "evil": 1}]),
    ("block_external", ["1.2.3.4/33"]), ("restrict_lan", "yes"), ("dns_servers", ["dns.example.com"]),
])
def test_field_validation(field, value):
    with pytest.raises(h.PolicyError):
        h.validate_policy(base_policy(**{field: value}))


def test_protected_address_cannot_be_a_printer():
    with pytest.raises(h.PolicyError, match="protected"):
        h.validate_policy(base_policy(ipv4=["10.77.0.1"]))


def test_unknown_keys_and_default_route_refused():
    doc = base_policy()
    doc["extra"] = 1
    with pytest.raises(h.PolicyError):
        h.validate_policy(doc)
    doc = base_policy()
    doc["lan_networks"] = ["0.0.0.0/0"]
    with pytest.raises(h.PolicyError, match="default route"):
        h.validate_policy(doc)


def test_owner_must_be_simple():
    doc = base_policy()
    doc["owner"] = 'x" ; flush ruleset'
    with pytest.raises(h.PolicyError):
        h.validate_policy(doc)


# ------------------------------------------------------------------ rendering invariants
def test_only_touches_own_table():
    text = render()
    assert "flush ruleset" not in text
    tables = set(re.findall(r"table (\w+) (\w+)", text))
    assert tables == {("inet", "octoshield")}
    assert text.count("delete table inet octoshield") == 1
    # create-then-delete-then-define: one atomic transaction that works whether or not the table exists
    assert text.index("table inet octoshield {}") < text.index("delete table") < text.index("table inet octoshield {\n")


def test_rate_limited_log_never_carries_a_verdict():
    """A 'limit' on a drop rule would let packets over the limit fall through to accept."""
    for mode in ("strict", "privacy", "monitor"):
        for line in render(mode=mode, block_external=["198.51.100.0/24"]).splitlines():
            if "limit rate" in line:
                assert " drop" not in line and " accept" not in line, line


def test_strict_ends_in_drop_and_matches_mac_for_ipv6():
    text = render()
    out = text[text.index("chain out_p1"):text.index("chain local_p1")]
    assert out.strip().splitlines()[-2].strip().startswith("counter drop")
    assert "ether saddr 02:00:00:00:00:02 jump out_p1" in text
    assert "ip6 saddr fd77::2 jump out_p1" in text


def test_dns_restricted_to_approved_servers_in_both_families():
    text = render()
    assert 'ip daddr 10.77.0.1 meta l4proto { tcp, udp } th dport 53 counter accept' in text
    drop = [ln for ln in text.splitlines() if "dns-drop" in ln][0]
    assert "ip daddr" not in drop and "ip6 daddr" not in drop  # family-independent


def test_monitor_never_drops_external():
    text = render(mode="monitor", restrict_lan=False)
    out = text[text.index("chain out_p1"):text.index("chain local_p1")]
    assert "drop" not in out
    assert 'counter accept comment "p1:ext-out"' in out


def test_privacy_blocks_only_listed():
    text = render(mode="privacy", block_external=["198.51.100.0/24", "2001:db8::/32"], restrict_lan=False)
    assert 'ip daddr { 198.51.100.0/24 } counter drop' in text
    assert 'ip6 daddr { 2001:db8::/32 } counter drop' in text
    assert 'counter accept comment "p1:ext-out"' in text


def test_restrict_lan_allows_established_and_listed_only():
    text = render()
    local = text[text.index("chain local_p1"):text.index("chain in_p1")]
    assert "ct state established,related counter accept" in local
    assert "ip daddr 10.66.0.2/32 meta l4proto tcp th dport { 8883 } counter accept" in local
    assert local.strip().splitlines()[-2].strip().startswith("counter drop")
    host = text[text.index("chain host_p1"):]
    assert "ct state established,related" in host and "udp dport 67" in host


def test_hash_stable_and_sensitive():
    a = h.policy_hash(h.validate_policy(base_policy()))
    assert a == h.policy_hash(h.validate_policy(base_policy()))
    assert a != h.policy_hash(h.validate_policy(base_policy(mode="monitor")))
    assert f"hash={a}" in render()


# ------------------------------------------------------------------ apply / rollback with a fake nft
def run(cmd, doc=None, capsys=None):
    import io
    import sys
    old = sys.stdin
    sys.stdin = io.StringIO(json.dumps(doc) if doc is not None else "")
    try:
        code = h.main([cmd])
    finally:
        sys.stdin = old
    out = capsys.readouterr().out.strip().splitlines()[-1]
    return code, json.loads(out)


def test_apply_checks_before_changing(fake_nft, capsys):
    fake_nft.fail("check")
    code, out = run("apply", base_policy(), capsys)
    assert code == 1 and out["ok"] is False
    assert not fake_nft.present()
    assert all(c["args"][:2] != ["-f", "-"] for c in fake_nft.calls())


def test_apply_persists_and_rollback_restores_previous(fake_nft, capsys):
    code, out = run("apply", base_policy(), capsys)
    assert code == 0 and out["ok"] and fake_nft.present()
    first = (fake_nft.state_dir / "octoshield.nft").read_text()
    assert oct((fake_nft.state_dir / "octoshield.nft").stat().st_mode & 0o777) == "0o600"
    code, _ = run("apply", base_policy(mode="monitor"), capsys)
    assert code == 0
    assert (fake_nft.state_dir / "octoshield.nft").read_text() != first
    code, out = run("rollback", None, capsys)
    assert code == 0 and out["restored"] == "previous"
    assert (fake_nft.state_dir / "octoshield.nft").read_text() == first
    assert json.loads((fake_nft.state_dir / "policy.json").read_text())["printers"][0]["mode"] == "strict"


def test_first_apply_rollback_removes_only_our_table(fake_nft, capsys):
    run("apply", base_policy(), capsys)
    code, out = run("rollback", None, capsys)
    assert code == 0 and "removed" in out["restored"]
    deletes = [c["args"] for c in fake_nft.calls() if c["args"][:1] == ["delete"]]
    assert deletes == [["delete", "table", "inet", "octoshield"]]


def test_failed_apply_keeps_previous_state(fake_nft, capsys):
    run("apply", base_policy(), capsys)
    before = (fake_nft.state_dir / "octoshield.nft").read_text()
    fake_nft.fail("apply")
    code, out = run("apply", base_policy(mode="monitor"), capsys)
    assert code == 1 and out["kind"] == "system"
    assert (fake_nft.state_dir / "octoshield.nft").read_text() == before


def test_confirm_window_rolls_back_without_confirmation(fake_nft, capsys):
    run("apply", base_policy(), capsys)
    doc = base_policy(mode="monitor")
    doc["confirm_timeout"] = 10
    code, out = run("apply", doc, capsys)
    assert out["rollback_armed"]
    pending = json.loads((fake_nft.state_dir / "pending-confirm.json").read_text())
    # simulate the deadline passing, then run the watcher synchronously
    pending["deadline"] = 0
    (fake_nft.state_dir / "pending-confirm.json").write_text(json.dumps(pending))
    h._rollback_watch(pending["token"])
    assert json.loads((fake_nft.state_dir / "policy.json").read_text())["printers"][0]["mode"] == "strict"


def test_confirm_cancels_rollback(fake_nft, capsys):
    doc = base_policy()
    doc["confirm_timeout"] = 10
    run("apply", doc, capsys)
    token = json.loads((fake_nft.state_dir / "pending-confirm.json").read_text())["token"]
    code, out = run("confirm", None, capsys)
    assert out["was_pending"]
    h._rollback_watch(token)  # returns immediately: nothing pending
    assert fake_nft.present()


def test_maintenance_elements_have_kernel_timeouts(fake_nft, capsys):
    run("apply", base_policy(), capsys)
    code, out = run("maintenance", {"printer": "p1", "seconds": 600, "destinations": []}, capsys)
    assert code == 0
    adds = [c["stdin"] for c in fake_nft.calls() if "add element" in c["stdin"]][-1]
    assert "maint_src4 { 10.77.0.2 timeout" in adds and "maint_mac { 02:00:00:00:00:02 timeout" in adds
    assert "maint_src6 { fd77::2 timeout" in adds
    # re-applying a policy restores the remaining grant instead of silently ending it
    run("apply", base_policy(), capsys)
    assert "add element" in fake_nft.calls()[-1]["stdin"]


def test_maintenance_destination_list_and_limits(fake_nft, capsys):
    run("apply", base_policy(), capsys)
    code, _ = run("maintenance", {"printer": "p1", "seconds": 60, "destinations": ["198.51.100.7"]}, capsys)
    assert "maint_dst4 { 10.77.0.2 . 198.51.100.7 timeout" in fake_nft.calls()[-1]["stdin"]
    code, out = run("maintenance", {"printer": "p1", "seconds": 999999999}, capsys)
    assert code == 1
    code, out = run("maintenance", {"printer": "nope", "seconds": 60}, capsys)
    assert code == 1 and "not in the applied policy" in out["error"]


def test_remove_requires_phrase(fake_nft, capsys):
    run("apply", base_policy(), capsys)
    code, out = run("remove", {"confirm": "yes"}, capsys)
    assert code == 1 and fake_nft.present()
    code, out = run("remove", {"confirm": h.REMOVE_PHRASE}, capsys)
    assert code == 0 and out["table_removed"] and not fake_nft.present()


def test_counters_parse(fake_nft, capsys):
    run("apply", base_policy(), capsys)
    code, out = run("counters", None, capsys)
    assert out["counters"]["p1:ext-drop"] == {"packets": 3, "bytes": 180}
    assert out["marker"].startswith("octoshield owner=")


def test_bad_input_is_rejected_without_traceback(fake_nft, capsys):
    import io
    import sys
    sys.stdin = io.StringIO("not json")
    try:
        assert h.main(["apply"]) == 1
    finally:
        sys.stdin = sys.__stdin__
    assert "not valid JSON" in capsys.readouterr().out
    assert h.main(["frobnicate"]) == 2
    assert h.main(["_rollback-watch", "../../etc"]) == 2


def test_boot_reloads_confirmed_ruleset_and_unexpired_grants(fake_nft, capsys):
    run("apply", base_policy(), capsys)
    run("maintenance", {"printer": "p1", "seconds": 600}, capsys)
    (fake_nft.dir / "present").unlink()                     # reboot: the kernel forgot everything
    code, out = run("boot", None, capsys)
    assert code == 0 and out["loaded"] and out["maintenance_restored"] > 0
    assert fake_nft.present()


def test_boot_drops_a_change_that_was_never_confirmed(fake_nft, capsys):
    run("apply", base_policy(), capsys)
    doc = base_policy(mode="monitor")
    doc["confirm_timeout"] = 600
    run("apply", doc, capsys)
    (fake_nft.dir / "present").unlink()
    code, out = run("boot", None, capsys)
    assert code == 0 and out["unconfirmed_change_dropped"]
    assert json.loads((fake_nft.state_dir / "policy.json").read_text())["printers"][0]["mode"] == "strict"
    assert not (fake_nft.state_dir / "pending-confirm.json").exists()


def test_boot_with_nothing_applied(fake_nft, capsys):
    code, out = run("boot", None, capsys)
    assert code == 0 and out["loaded"] is False and not fake_nft.present()


def test_restore_unit_ships_with_the_package():
    from octoprint_octoshield.firewall.providers.nftables import RESTORE_UNIT
    text = open(RESTORE_UNIT).read()
    assert "After=local-fs.target nftables.service" in text and "octoshield-helper boot" in text


def test_root_owned_helper_ignores_environment_overrides(monkeypatch, tmp_path):
    """The installed, root-owned copy must not let the caller's environment pick the nft binary or state dir."""
    import os as _os
    from octoprint_octoshield.firewall.helper import octoshield_helper as h

    fake = tmp_path / "evil"
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o755)
    monkeypatch.setenv("OCTOSHIELD_NFT", str(fake))
    monkeypatch.setenv("OCTOSHIELD_STATE_DIR", str(tmp_path))
    real_stat = _os.stat

    class RootOwned:
        st_uid = 0

    monkeypatch.setattr(h.os, "stat", lambda p, *a, **k: RootOwned() if p == _os.path.abspath(h.__file__)
                        else real_stat(p, *a, **k))
    assert h.state_dir() == "/etc/octoshield"
    try:
        assert h.nft_binary() != str(fake)
    except RuntimeError:
        pass  # no nft on this machine: still never the override
