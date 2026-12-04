# SPDX-License-Identifier: AGPL-3.0-or-later
"""Firewall manager: the preview → approve → apply → verify cycle.

Safety rules implemented here:
  * Nothing is applied without a preview token: the administrator approves
    exactly the policy hash they saw. A changed policy needs a new preview.
  * Changes that would alter enforcement are deferred while a print is
    running unless the administrator explicitly says otherwise.
  * Every apply is recorded (policy, result, user) and can be rolled back.
  * An optional confirmation window rolls back automatically unless the
    administrator confirms; on nftables the kernel-side helper does this, so
    it also happens if OctoPrint dies.
  * State lives in SQLite, so restarts resume maintenance expiry, pending
    confirmations and deferred changes.
"""

import secrets
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from . import policy as policy_mod
from . import verification as ver
from .helper import octoshield_helper as helper
from .providers import ProviderError, ProviderUnavailable, create

PREVIEW_TTL = 900


class ManagerError(RuntimeError):
    def __init__(self, message, status=400, **extra):
        super().__init__(message)
        self.status = status
        self.extra = extra


class FirewallManager:
    def __init__(self, db, get_settings: Callable[[], Dict[str, Any]], install_id: str,
                 is_printing: Callable[[], bool] = lambda: False, alert: Optional[Callable] = None,
                 logger=None, resolver=None, notify: Optional[Callable] = None):
        self.db = db
        self.get_settings = get_settings
        self.install_id = install_id
        self.is_printing = is_printing
        self.alert = alert or (lambda *a, **k: None)
        self.notify = notify or (lambda *a, **k: None)
        self.logger = logger
        self.resolver = resolver
        self.lock = threading.RLock()
        self._provider = None
        self._provider_sig = None
        self._previews: Dict[str, Dict[str, Any]] = {}
        self.provider_ok: Optional[bool] = None
        self.provider_error: Optional[str] = None
        self._confirm_timer: Optional[threading.Timer] = None

    # ------------------------------------------------------------------ provider
    def provider_key(self) -> str:
        return (self.get_settings().get("provider") or {}).get("type") or "none"

    def provider(self):
        settings = self.get_settings()
        key = self.provider_key()
        if key == "none":
            return None
        cfg = (settings.get("provider") or {}).get(key) or {}
        sig = (key, repr(sorted(cfg.items())), tuple((settings.get("security") or {}).get("approved_destinations") or []))
        if self._provider is None or sig != self._provider_sig:
            self._provider = create(key, cfg, self.logger,
                                    allowed_hosts=(settings.get("security") or {}).get("approved_destinations") or [])
            self._provider_sig = sig
        return self._provider

    def _require_provider(self):
        prov = self.provider()
        if prov is None:
            raise ManagerError("Choose a firewall provider first (Settings → OctoShield → Firewall Providers)", 409)
        return prov

    def test_provider(self) -> Dict[str, Any]:
        prov = self._require_provider()
        try:
            res = prov.test_connection()
            self.provider_ok, self.provider_error = bool(res.get("ok", True)), None
            return res
        except ProviderError as exc:
            self.provider_ok, self.provider_error = False, str(exc)
            raise ManagerError(str(exc), 502) from None

    # ------------------------------------------------------------------ state helpers
    def applied(self) -> Optional[Dict[str, Any]]:
        return self.db.get_state("applied")

    def _applied_desired(self) -> Optional[policy_mod.Desired]:
        a = self.applied()
        if not a or not a.get("doc"):
            return None
        return policy_mod.Desired(a["doc"], a.get("domains") or {}, a.get("resolved") or {},
                                  a.get("printers") or {}, [])

    def next_generation(self) -> int:
        gen = int(self.db.get_state("generation", 0)) + 1
        self.db.set_state("generation", gen)
        return gen

    def fingerprint(self) -> str:
        """Hash of the settings that shape the policy (no DNS lookups)."""
        import hashlib
        import json

        st = self.get_settings()
        keep = {k: st.get(k) for k in ("network", "printers", "lists")}
        return hashlib.sha256(json.dumps(keep, sort_keys=True, default=str).encode()).hexdigest()[:16]

    def build(self, generation: Optional[int] = None, mode_override=None, resolve=True) -> policy_mod.Desired:
        settings = self.get_settings()
        gen = generation if generation is not None else int(self.db.get_state("generation", 0)) + 1
        try:
            return policy_mod.build(settings, self.install_id, gen, resolver=self.resolver,
                                    mode_override=mode_override, resolve_domains=resolve)
        except helper.PolicyError as exc:
            raise ManagerError(f"Policy is invalid: {exc}") from None

    def config_problems(self) -> List[str]:
        settings = self.get_settings()
        problems = []
        if not (settings.get("network") or {}).get("lan_networks"):
            problems.append("Local networks are not set (Settings → OctoShield → General)")
        try:
            self.build(resolve=False)
        except ManagerError as exc:
            problems.append(str(exc))
        return problems

    # ------------------------------------------------------------------ preview / apply
    def preview(self, user: str) -> Dict[str, Any]:
        with self.lock:
            prov = self._require_provider()
            desired = self.build()
            try:
                result = prov.preview(desired)
            except ProviderError as exc:
                raise ManagerError(str(exc), 502) from None
            token = secrets.token_urlsafe(16)
            self._previews = {k: v for k, v in self._previews.items() if v["expires"] > time.time()}
            self._previews[token] = {"hash": desired.hash, "hash_nogen": _hash_without_generation(desired),
                                     "user": user, "expires": time.time() + PREVIEW_TTL,
                                     "provider": self.provider_key()}
            current = self.applied() or {}
            changes = []
            for p in desired.doc["printers"]:
                before = (current.get("modes") or {}).get(p["id"])
                if before != p["mode"]:
                    changes.append({"printer": p["id"], "from": before, "to": p["mode"]})
            return {"token": token, "hash": desired.hash, "provider": self.provider_key(),
                    "preview": result, "warnings": desired.warnings, "mode_changes": changes,
                    "printing": bool(self.is_printing()), "same_as_applied": current.get("hash") == desired.hash}

    def apply(self, user: str, token: str, *, allow_while_printing=False, confirm_timeout=None,
              dry_run=False) -> Dict[str, Any]:
        with self.lock:
            pv = self._previews.get(token or "")
            if not pv or pv["expires"] < time.time():
                raise ManagerError("Preview expired or missing; preview the policy again before applying", 409)
            if pv["provider"] != self.provider_key():
                raise ManagerError("The provider changed since the preview; preview again", 409)
            prov = self._require_provider()
            desired = self.build(generation=int(self.db.get_state("generation", 0)) + 1)
            if _hash_without_generation(desired) != pv["hash_nogen"]:
                raise ManagerError("The policy changed since it was previewed; preview again", 409)
            if dry_run:
                if hasattr(prov, "check"):
                    try:
                        prov.check(desired)
                    except ProviderError as exc:
                        raise ManagerError(f"Dry run failed: {exc}", 422) from None
                return {"ok": True, "dry_run": True, "hash": desired.hash}
            settings = self.get_settings()
            if self.is_printing() and (settings.get("protection") or {}).get("defer_while_printing", True) \
                    and not allow_while_printing:
                self.db.set_state("pending", {"token_hash_nogen": pv["hash_nogen"], "user": user, "ts": time.time(),
                                              "confirm_timeout": confirm_timeout})
                self.db.audit(user, "policy.deferred", {"hash": desired.hash})
                self._previews.pop(token, None)
                return {"ok": True, "deferred": True,
                        "message": "A print is running; the change will be applied when it finishes"}
            self._previews.pop(token, None)
            desired = self.build(generation=self.next_generation())
            return self._do_apply(user, desired, confirm_timeout)

    def _do_apply(self, user, desired, confirm_timeout=None) -> Dict[str, Any]:
        prov = self._require_provider()
        previous = self.applied()
        try:
            result = prov.apply(desired, confirm_timeout=confirm_timeout)
        except ProviderError as exc:
            self.db.add_policy_history(user, self.provider_key(), "apply", desired.doc["generation"], desired.hash,
                                       desired.as_dict(), {"error": str(exc)}, False)
            self.db.audit(user, "policy.apply_failed", {"error": str(exc)})
            self.alert("verification_failed", "error", "Firewall policy could not be applied", str(exc))
            raise ManagerError(f"Apply failed, nothing was changed: {exc}", 502) from None
        snapshot = result.pop("snapshot", None)
        applied = {"provider": self.provider_key(), "hash": desired.hash, "generation": desired.doc["generation"],
                   "doc": desired.doc, "domains": desired.domains, "resolved": desired.resolved,
                   "printers": desired.printers,
                   "modes": {p["id"]: p["mode"] for p in desired.doc["printers"]},
                   "ts": time.time(), "user": user, "snapshot": snapshot, "fingerprint": self.fingerprint(),
                   "previous": {k: previous.get(k) for k in ("hash", "generation", "doc", "domains", "resolved",
                                                              "printers", "modes", "provider")} if previous else None}
        self.db.set_state("applied", applied)
        self.db.set_state("pending", None)
        if self.provider_key() == "manual":
            self.db.set_state("manual_confirmed", True)
        hist = self.db.add_policy_history(user, self.provider_key(), "apply", desired.doc["generation"],
                                          desired.hash, desired.as_dict(), result, True)
        self.db.audit(user, "policy.applied", {"hash": desired.hash, "history_id": hist,
                                               "modes": applied["modes"]})
        if confirm_timeout:
            deadline = time.time() + int(confirm_timeout)
            self.db.set_state("pending_confirm", {"deadline": deadline, "by": result.get("enforced_rollback")})
            if result.get("enforced_rollback") != "kernel helper":
                self._arm_confirm_timer(deadline)
            result["confirm_deadline"] = deadline
        try:
            result["verification"] = self.verify()
        except ManagerError as exc:
            result["verification_error"] = str(exc)
        self.notify("policy", {"hash": desired.hash})
        return dict(result, ok=True, history_id=hist)

    def _arm_confirm_timer(self, deadline):
        if self._confirm_timer:
            self._confirm_timer.cancel()
        delay = max(0, deadline - time.time())
        self._confirm_timer = threading.Timer(delay, self._confirm_expired)
        self._confirm_timer.daemon = True
        self._confirm_timer.start()

    def _confirm_expired(self):
        pending = self.db.get_state("pending_confirm")
        if pending and pending["deadline"] <= time.time():
            try:
                self.rollback("system (confirmation timed out)")
            except ManagerError as exc:
                if self.logger:
                    self.logger.error("Automatic rollback failed: %s", exc)

    def confirm(self, user) -> Dict[str, Any]:
        with self.lock:
            pending = self.db.get_state("pending_confirm")
            if not pending:
                return {"ok": True, "was_pending": False}
            prov = self._require_provider()
            try:
                prov.confirm()
            except ProviderError as exc:
                raise ManagerError(str(exc), 502) from None
            if self._confirm_timer:
                self._confirm_timer.cancel()
            self.db.set_state("pending_confirm", None)
            self.db.audit(user, "policy.confirmed", None)
            return {"ok": True, "was_pending": True}

    def rollback(self, user, history_id: Optional[int] = None) -> Dict[str, Any]:
        """Restore the previously applied policy, or a specific history entry."""
        with self.lock:
            prov = self._require_provider()
            current = self.applied()
            if history_id is not None:
                entry = self.db.policy_version(int(history_id))
                if not entry or not entry.get("policy") or not entry["ok"]:
                    raise ManagerError("No successful policy with that id", 404)
                pol = entry["policy"]
                doc = dict(pol["doc"], generation=self.next_generation())
                desired = policy_mod.Desired(doc, pol.get("domains") or {}, pol.get("resolved") or {},
                                             (current or {}).get("printers") or {}, [])
                res = self._do_apply(user, desired)
                self.db.audit(user, "policy.restored", {"history_id": history_id})
                return res
            if not current:
                raise ManagerError("Nothing has been applied, so there is nothing to roll back", 409)
            try:
                res = prov.rollback(current.get("snapshot"))
            except ProviderError as exc:
                raise ManagerError(f"Rollback failed: {exc}", 502) from None
            prev = current.get("previous")
            if prev and prev.get("doc"):
                self.db.set_state("applied", dict(prev, ts=time.time(), user=user, previous=None, snapshot=None))
            else:
                self.db.set_state("applied", None)
            self.db.set_state("pending_confirm", None)
            self.db.add_policy_history(user, self.provider_key(), "rollback", None,
                                       prev.get("hash") if prev else None, None, res, True)
            self.db.audit(user, "policy.rolled_back", res)
            self.alert("policy_drift", "warning", "Firewall policy rolled back", f"by {user}")
            self.notify("policy", {"rolled_back": True})
            return dict(res, ok=True)

    def apply_pending(self) -> Optional[Dict[str, Any]]:
        """Called when a print ends: apply a deferred change if the policy is unchanged."""
        with self.lock:
            pending = self.db.get_state("pending")
            if not pending:
                return None
            gen = self.next_generation()
            desired = self.build(generation=gen)
            if _hash_without_generation(desired) != pending.get("token_hash_nogen"):
                self.db.set_state("pending", None)
                self.alert("verification_failed", "warning", "Deferred policy change discarded",
                           "The policy changed after it was approved; preview and apply it again.")
                return {"ok": False, "discarded": True}
            return self._do_apply(pending.get("user") or "system", desired, pending.get("confirm_timeout"))

    def remove_all(self, user, phrase: str) -> Dict[str, Any]:
        if phrase != helper.REMOVE_PHRASE:
            raise ManagerError(f'Type "{helper.REMOVE_PHRASE}" to confirm', 400)
        with self.lock:
            prov = self._require_provider()
            try:
                res = prov.remove_all()
            except ProviderError as exc:
                raise ManagerError(str(exc), 502) from None
            self.db.set_state("applied", None)
            self.db.set_state("maintenance", {})
            self.db.add_policy_history(user, self.provider_key(), "remove", None, None, None, res, True)
            self.db.audit(user, "policy.removed", res)
            return dict(res, ok=True)

    # ------------------------------------------------------------------ verification
    def verify(self) -> Dict[str, Any]:
        with self.lock:
            desired = self._applied_desired()
            prov = self.provider()
            if prov is None or desired is None:
                return {}
            previous = self.db.get_state("verification") or {}
            try:
                results = prov.verify(desired)
                self.provider_ok, self.provider_error = True, None
            except ProviderUnavailable as exc:
                was_ok = self.provider_ok
                self.provider_ok, self.provider_error = False, str(exc)
                if was_ok is not False:
                    self.alert("provider_disconnect", "error", "Firewall provider unreachable", str(exc))
                raise ManagerError(str(exc), 502) from None
            except ProviderError as exc:
                self.provider_error = str(exc)
                raise ManagerError(str(exc), 502) from None
            now = time.time()
            self.db.set_state("verification", {"ts": now, "results": results, "hash": desired.hash})
            for pid, r in results.items():
                was = (previous.get("results") or {}).get(pid) or {}
                if r.get("policy_match") is False and was.get("policy_match") is not False:
                    self.alert("policy_drift", "error", f"Firewall policy for {pid} changed or missing",
                               "; ".join(r.get("details") or []), printer_id=pid)
                if r.get("ipv6") == "not_covered" and was.get("ipv6") != "not_covered" and \
                        (self.applied() or {}).get("modes", {}).get(pid) == "strict":
                    self.alert("ipv6_gap", "warning", f"IPv6 not covered for {pid}",
                               "Add the printer's MAC address so IPv6 traffic is matched", printer_id=pid)
            return results

    def statuses(self) -> Dict[str, Any]:
        settings = self.get_settings()
        applied = self.applied() or {}
        verif = self.db.get_state("verification") or {}
        maint = self.db.get_state("maintenance") or {}
        stale = float((settings.get("protection") or {}).get("stale_minutes", 15)) * 60
        problems = self.config_problems()
        pending = bool(self.db.get_state("pending"))
        out = []
        for p in settings.get("printers") or []:
            pid = p["id"]
            applied_mode = (applied.get("modes") or {}).get(pid) if applied.get("provider") == self.provider_key() else None
            hash_ok = None
            if applied and verif.get("hash") == applied.get("hash"):
                hash_ok = (verif.get("results") or {}).get(pid, {}).get("policy_match")
            unapplied_change = bool(applied) and applied.get("fingerprint") != self.fingerprint()
            st = ver.printer_status(
                p, provider_key=self.provider_key(), provider_ok=self.provider_ok,
                applied_mode=applied_mode, applied_hash_matches=hash_ok,
                verification=(verif.get("results") or {}).get(pid) if verif.get("hash") == applied.get("hash") else None,
                verified_at=verif.get("ts") if verif.get("hash") == applied.get("hash") else None,
                stale_seconds=stale, maintenance_until=(maint.get(pid) or {}).get("until"),
                config_problems=[x for x in problems if pid in x or "Local networks" in x],
                pending_change=pending or unapplied_change,
                manual_confirmed=bool(self.db.get_state("manual_confirmed")))
            if unapplied_change:
                st["reasons"].append("Settings differ from the applied policy; preview and apply to update")
            st["printer_id"] = pid
            st["name"] = p.get("name") or pid
            st["mode"] = p.get("mode")
            st["applied_mode"] = applied_mode
            out.append(st)
        return {"printers": out, "overall": ver.overall(out), "provider": self.provider_key(),
                "provider_ok": self.provider_ok, "provider_error": self.provider_error,
                "applied_at": applied.get("ts"), "applied_by": applied.get("user"),
                "verified_at": verif.get("ts"), "pending": self.db.get_state("pending"),
                "pending_confirm": self.db.get_state("pending_confirm"), "maintenance": maint}

    # ------------------------------------------------------------------ maintenance
    def start_maintenance(self, user, printer_id, minutes, destinations=None) -> Dict[str, Any]:
        settings = self.get_settings()
        limit = int((settings.get("maintenance") or {}).get("max_minutes", 240))
        minutes = int(minutes)
        if not 1 <= minutes <= limit:
            raise ManagerError(f"Maintenance length must be 1-{limit} minutes")
        with self.lock:
            prov = self._require_provider()
            desired = self._applied_desired()
            if desired is None or printer_id not in desired.printer_ids():
                raise ManagerError("Apply a policy for this printer before opening maintenance access", 409)
            try:
                res = prov.start_maintenance(printer_id, minutes * 60, destinations or [], desired)
            except ProviderError as exc:
                raise ManagerError(str(exc), 502) from None
            maint = self.db.get_state("maintenance") or {}
            maint[printer_id] = {"until": res.get("until", time.time() + minutes * 60), "user": user,
                                 "destinations": destinations or [], "enforced_by": res.get("enforced_by"),
                                 "started": time.time()}
            self.db.set_state("maintenance", maint)
            self.db.audit(user, "maintenance.start", {"printer": printer_id, "minutes": minutes,
                                                      "destinations": destinations or []})
            self.notify("maintenance", maint)
            return dict(res, ok=True)

    def end_maintenance(self, user, printer_id, expired=False) -> Dict[str, Any]:
        with self.lock:
            maint = self.db.get_state("maintenance") or {}
            entry = maint.pop(printer_id, None)
            prov = self.provider()
            desired = self._applied_desired()
            res = {"ok": True}
            if prov is not None and desired is not None and entry is not None:
                try:
                    res = prov.end_maintenance(printer_id, desired)
                except ProviderError as exc:
                    maint[printer_id] = entry  # keep it so the next tick retries
                    self.db.set_state("maintenance", maint)
                    self.alert("maintenance_expired", "error", f"Could not close maintenance for {printer_id}",
                               str(exc), printer_id=printer_id)
                    raise ManagerError(str(exc), 502) from None
            self.db.set_state("maintenance", maint)
            self.db.audit(user, "maintenance.expired" if expired else "maintenance.end", {"printer": printer_id})
            if expired:
                self.alert("maintenance_expired", "info", f"Maintenance access for {printer_id} ended",
                           "Protection restored", printer_id=printer_id)
            self.notify("maintenance", maint)
            return res

    def tick(self):
        """Periodic housekeeping; also the restart-recovery path."""
        now = time.time()
        for pid, entry in list((self.db.get_state("maintenance") or {}).items()):
            if entry.get("until", 0) <= now:
                try:
                    self.end_maintenance("system", pid, expired=True)
                except ManagerError:
                    pass
        pending = self.db.get_state("pending_confirm")
        if pending and pending.get("deadline", 0) <= now:
            if pending.get("by") == "kernel helper":
                # the helper already rolled back by itself; record what happened
                self.db.set_state("pending_confirm", None)
                prev = (self.applied() or {}).get("previous")
                self.db.set_state("applied", dict(prev, ts=now, previous=None) if prev and prev.get("doc") else None)
                self.db.audit("system", "policy.auto_rolled_back", {"by": "helper"})
                self.alert("policy_drift", "warning", "Unconfirmed policy was rolled back",
                           "The change was not confirmed in time")
            else:
                self._confirm_expired()
        elif pending and self._confirm_timer is None and pending.get("by") != "kernel helper":
            self._arm_confirm_timer(pending["deadline"])


def _hash_without_generation(desired) -> str:
    doc = dict(desired.doc, generation=0)
    return helper.policy_hash(helper.validate_policy(doc))
