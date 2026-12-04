"""The dashboard must never claim verified protection it cannot prove."""
import itertools

from octoprint_octoshield.firewall import verification as v

NOW = 1_000_000.0
GOOD = {"policy_match": True, "path_observed": True, "ipv6": "covered", "details": []}


def st(**kw):
    args = dict(provider_key="nftables", provider_ok=True, applied_mode="strict", applied_hash_matches=True,
                verification=dict(GOOD), verified_at=NOW - 60, stale_seconds=900, now=NOW)
    args.update(kw)
    printer = args.pop("printer", {"id": "p1", "mode": "strict", "connection": "network"})
    return v.printer_status(printer, **args)


def test_all_conditions_met_is_verified():
    assert st()["state"] == v.VERIFIED


def test_verified_needs_every_condition():
    breakers = [
        dict(verified_at=None), dict(verified_at=NOW - 10_000),
        dict(verification=dict(GOOD, path_observed=False)), dict(verification=dict(GOOD, path_observed=None)),
        dict(verification=dict(GOOD, ipv6="unknown")), dict(verification=dict(GOOD, ipv6="listed")),
        dict(verification=dict(GOOD, ipv6="not_covered")), dict(applied_hash_matches=None),
        dict(applied_hash_matches=False), dict(verification=dict(GOOD, policy_match=False)),
        dict(pending_change=True), dict(provider_ok=False), dict(provider_key="manual", manual_confirmed=True),
        dict(provider_key="simulated"), dict(provider_key="none"), dict(applied_mode="privacy"),
        dict(applied_mode="monitor"), dict(applied_mode=None), dict(maintenance_until=NOW + 60),
        dict(config_problems=["bad"]),
    ]
    for kw in breakers:
        assert st(**kw)["state"] != v.VERIFIED, kw


def test_exhaustive_combinations_never_falsely_verified():
    for ok, match, path, ipv6, age, prov, mode in itertools.product(
            (True, False, None), (True, False, None), (True, False, None),
            ("covered", "listed", "not_covered", "unknown"), (60, 5000, None),
            ("nftables", "unifi", "manual", "simulated", "none"), ("strict", "privacy", "monitor", None)):
        res = st(provider_ok=ok, applied_hash_matches=match,
                 verification=dict(policy_match=match, path_observed=path, ipv6=ipv6),
                 verified_at=None if age is None else NOW - age, provider_key=prov, applied_mode=mode,
                 manual_confirmed=True)
        if res["state"] == v.VERIFIED:
            assert (ok, match, path, ipv6, prov, mode) == (True, True, True, "covered", "nftables", "strict") or \
                   (ok, match, path, ipv6, prov, mode) == (True, True, True, "covered", "unifi", "strict")
            assert age == 60


def test_specific_states():
    assert st(provider_key="simulated")["label"] == "Simulation Mode"
    assert st(provider_ok=False)["state"] == v.UNAVAILABLE
    assert st(maintenance_until=NOW + 60)["state"] == v.MAINTENANCE
    assert st(maintenance_until=NOW - 60)["state"] == v.VERIFIED     # expired maintenance no longer counts
    assert st(applied_mode="monitor")["state"] == v.MONITORING
    assert st(applied_mode="privacy")["state"] == v.PARTIAL
    assert st(verification=dict(GOOD, ipv6="not_covered"))["state"] == v.PARTIAL
    assert st(verification=dict(GOOD, path_observed=False))["state"] == v.UNVERIFIED
    assert st(applied_hash_matches=False)["state"] == v.CONFIG_ERROR
    assert st(provider_key="manual", manual_confirmed=False)["state"] == v.UNPROTECTED
    assert st(provider_key="manual", manual_confirmed=True)["state"] == v.UNVERIFIED
    assert st(printer={"id": "u", "connection": "usb"})["state"] == v.NOT_APPLICABLE
    stale = st(verified_at=NOW - 10_000)
    assert stale["state"] == v.UNVERIFIED and stale["verification_stale"]


def test_overall_counts():
    out = v.overall([st(), st(applied_mode="monitor"), st(printer={"id": "u", "connection": "usb"})])
    assert out["protected"] == 1 and out["unprotected"] == 1 and out["total"] == 3
