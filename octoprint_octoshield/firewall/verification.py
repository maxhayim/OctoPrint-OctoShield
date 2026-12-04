# SPDX-License-Identifier: AGPL-3.0-or-later
"""Protection status: the single place that decides what OctoShield claims.

``Protected — Verified`` needs ALL of:
  * a real (not simulated, not manual) provider that is reachable,
  * Strict Mode applied with the exact expected policy (verified state matches),
  * the enforcement path observed (the printer's traffic actually crosses the rules),
  * IPv6 covered,
  * a verification no older than the stale limit, made since OctoPrint started,
    and no pending/failed change.
Anything less is reported as such, with the reasons.
"""

import time
from typing import Any, Dict, List, Optional

VERIFIED = "protected_verified"
UNVERIFIED = "protected_unverified"
MONITORING = "monitoring_only"
PARTIAL = "partially_protected"
MAINTENANCE = "maintenance"
UNPROTECTED = "unprotected"
UNAVAILABLE = "provider_unavailable"
CONFIG_ERROR = "configuration_error"
SIMULATION = "simulation"
NOT_APPLICABLE = "not_applicable"

LABELS = {
    VERIFIED: "Protected — Verified",
    UNVERIFIED: "Protected — Unverified",
    MONITORING: "Monitoring Only",
    PARTIAL: "Partially Protected",
    MAINTENANCE: "Maintenance Mode",
    UNPROTECTED: "Unprotected",
    UNAVAILABLE: "Provider Unavailable",
    CONFIG_ERROR: "Configuration Error",
    SIMULATION: "Simulation Mode",
    NOT_APPLICABLE: "Not applicable (USB printer)",
}
PROTECTED_STATES = (VERIFIED, UNVERIFIED, PARTIAL)


def printer_status(printer: Dict[str, Any], *, provider_key: str, provider_ok: Optional[bool],
                   applied_mode: Optional[str], applied_hash_matches: Optional[bool],
                   verification: Optional[Dict[str, Any]], verified_at: Optional[float],
                   stale_seconds: float, maintenance_until: Optional[float] = None,
                   config_problems: Optional[List[str]] = None, pending_change: bool = False,
                   manual_confirmed: bool = False, now: Optional[float] = None) -> Dict[str, Any]:
    now = now or time.time()
    reasons: List[str] = []

    def result(state):
        stale = verified_at is not None and now - verified_at > stale_seconds
        return {"state": state, "label": LABELS[state], "reasons": reasons,
                "verified_at": verified_at, "verification_stale": bool(stale),
                "maintenance_until": maintenance_until if maintenance_until and maintenance_until > now else None}

    if printer.get("connection") == "usb":
        reasons.append("USB/serial printers have no network traffic of their own. OctoPrint's own traffic is "
                       "the host's, not the printer's.")
        return result(NOT_APPLICABLE)
    if config_problems:
        reasons.extend(config_problems)
        return result(CONFIG_ERROR)
    if provider_key == "simulated":
        reasons.append("Simulation: nothing is enforced and traffic is invented")
        return result(SIMULATION)
    if provider_key in (None, "", "none"):
        reasons.append("No firewall provider is configured")
        return result(UNPROTECTED)
    if provider_ok is False:
        reasons.append("The firewall provider cannot be reached; rules already on it stay in force, but "
                       "OctoShield cannot see or change them")
        return result(UNAVAILABLE)
    if maintenance_until and maintenance_until > now:
        reasons.append("Temporary internet access is open for maintenance")
        return result(MAINTENANCE)
    if applied_mode is None:
        reasons.append("No policy has been applied for this printer yet")
        return result(UNPROTECTED if printer.get("mode") != "monitor" else MONITORING)
    if pending_change:
        reasons.append("A policy change is waiting (deferred while printing or awaiting approval)")
    if applied_mode == "monitor":
        reasons.append("Monitor Mode logs traffic and blocks nothing")
        return result(MONITORING)
    if provider_key == "manual":
        if not manual_confirmed:
            reasons.append("Manual rules have not been marked as applied")
            return result(UNPROTECTED)
        reasons.append("Rules were applied by hand on another firewall; OctoShield cannot verify them")
        return result(UNVERIFIED if applied_mode == "strict" else PARTIAL)

    v = verification or {}
    if applied_hash_matches is False or v.get("policy_match") is False:
        reasons.extend(v.get("details") or ["The firewall does not hold the expected policy"])
        return result(CONFIG_ERROR)
    if verified_at is None:
        reasons.append("Not verified yet")
        return result(UNVERIFIED if applied_mode == "strict" else PARTIAL)

    stale = now - verified_at > stale_seconds
    if stale:
        reasons.append(f"Last verification is older than {int(stale_seconds // 60)} minutes")
    if v.get("path_observed") is not True:
        reasons.append("The printer's traffic has not been seen crossing the enforcing firewall")
    ipv6 = v.get("ipv6", "unknown")
    if ipv6 == "not_covered":
        reasons.append("IPv6 traffic from this printer is not matched")
    elif ipv6 in ("unknown", "listed"):
        reasons.append("IPv6 coverage is limited or unknown")
    for d in v.get("details") or []:
        if d not in reasons:
            reasons.append(d)

    if applied_mode == "privacy":
        reasons.insert(0, "Privacy Mode blocks listed destinations only; anything not listed is allowed")
        return result(PARTIAL)
    # strict
    if ipv6 == "not_covered":
        return result(PARTIAL)
    if provider_ok is not True:
        reasons.append("The provider has not been contacted since OctoPrint started")
    if stale or pending_change or v.get("path_observed") is not True or ipv6 != "covered" \
            or applied_hash_matches is not True or provider_ok is not True:
        return result(UNVERIFIED)
    return result(VERIFIED)


def overall(statuses: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts: Dict[str, int] = {}
    for s in statuses:
        counts[s["state"]] = counts.get(s["state"], 0) + 1
    protected = sum(counts.get(k, 0) for k in PROTECTED_STATES)
    applicable = [s for s in statuses if s["state"] != NOT_APPLICABLE]
    return {"counts": counts, "protected": protected, "unprotected": len(applicable) - protected,
            "total": len(statuses)}
