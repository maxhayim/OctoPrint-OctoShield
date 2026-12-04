# SPDX-License-Identifier: AGPL-3.0-or-later
"""REST API, mixed into the plugin class.

Every route checks an OctoShield permission. The blueprint is CSRF
protected (OctoPrint's default for plugin blueprints), state-changing
routes are rate limited per user, and inputs are validated before they
reach the service. Error messages are passed through ``redact``.
"""

import os
import tempfile
import time

import flask
import octoprint.plugin
from octoprint.access.permissions import Permissions

from ..firewall.manager import ManagerError
from ..firewall.providers import ProviderError, describe_all
from ..security import ValidationError, clean_text, redact, validate_id, validate_ip
from ..settings import normalise_printer

route = octoprint.plugin.BlueprintPlugin.route


def _perm(key):
    return getattr(Permissions, f"PLUGIN_OCTOSHIELD_{key}")


def _error(message, status=400, **extra):
    return flask.make_response(flask.jsonify(error=redact(message), **extra), status)


def _int_arg(name, default, lo, hi):
    try:
        v = int(flask.request.args.get(name, default))
    except (TypeError, ValueError):
        flask.abort(400, description=f"{name} must be a number")
    return max(lo, min(hi, v))


class ApiMixin:
    # ------------------------------------------------------------------ helpers
    def is_blueprint_protected(self):
        return True   # login required for every route; permissions checked per route below

    def is_blueprint_csrf_protected(self):
        return True

    def _require(self, *keys):
        if not any(_perm(k).can() for k in keys):
            flask.abort(403)

    def _user_name(self):
        try:
            import flask_login

            u = flask_login.current_user
            return u.get_name() if u and not u.is_anonymous else "anonymous"
        except Exception:  # noqa: BLE001
            return "system"

    def _limit(self):
        if self._limiter and not self._limiter.allow(self._user_name() or flask.request.remote_addr):
            flask.abort(429)

    def _json(self):
        data = flask.request.get_json(silent=True)
        if not isinstance(data, dict):
            flask.abort(400, description="Expected a JSON object")
        return data

    def _svc(self):
        if not self.service:
            flask.abort(503, description="OctoShield is starting")
        return self.service

    def _run(self, fn):
        try:
            return fn()
        except ManagerError as exc:
            return _error(str(exc), exc.status, **exc.extra)
        except ValidationError as exc:
            return _error(str(exc), 400)
        except ProviderError as exc:
            return _error(str(exc), 502)

    # ------------------------------------------------------------------ status
    @route("/overview", methods=["GET"])
    def api_overview(self):
        self._require("VIEW")
        hours = _int_arg("hours", 24, 1, 24 * 90)
        data = self._svc().overview(hours)
        if not _perm("LOGS").can():
            data["alerts"] = []
        return flask.jsonify(data)

    @route("/providers", methods=["GET"])
    def api_providers(self):
        self._require("VIEW")
        return flask.jsonify(providers=describe_all(), selected=self._svc().manager.provider_key())

    @route("/provider/test", methods=["POST"])
    def api_provider_test(self):
        self._require("PROVIDERS")
        self._limit()
        svc = self._svc()
        res = self._run(svc.manager.test_provider)
        svc.db.audit(self._user_name(), "provider.test", {"provider": svc.manager.provider_key()})
        return res if isinstance(res, flask.Response) else flask.jsonify(res)

    @route("/suggestions", methods=["GET"])
    def api_suggestions(self):
        self._require("PROVIDERS", "DEVICES")
        return flask.jsonify(self._svc().suggestions())

    # ------------------------------------------------------------------ activity
    @route("/activity", methods=["GET"])
    def api_activity(self):
        self._require("LOGS")
        a = flask.request.args
        since = _int_arg("since", int(time.time()) - 86400, 0, 2 ** 40)
        printer = a.get("printer") or None
        if printer:
            validate_id(printer)
        scope = a.get("scope") if a.get("scope") in ("local", "external", "unknown") else None
        action = a.get("action") if a.get("action") in ("observed", "allowed", "attempted", "blocked") else None
        country = a.get("country") if (a.get("country") or "").isalpha() and len(a.get("country")) == 2 else None
        search = clean_text(a.get("search"), 64) or None
        return flask.jsonify(self._svc().db.query_observations(
            printer_id=printer, since=since, scope=scope, action=action, country=country, search=search,
            limit=_int_arg("limit", 100, 1, 1000), offset=_int_arg("offset", 0, 0, 10 ** 9)))

    @route("/stats", methods=["GET"])
    def api_stats(self):
        self._require("LOGS")
        since = int(time.time()) - _int_arg("hours", 24, 1, 24 * 90) * 3600
        bucket = 3600 if time.time() - since > 6 * 3600 else 300
        db = self._svc().db
        return flask.jsonify(countries=db.by_country(since), timeseries=db.timeseries(since, bucket), bucket=bucket)

    @route("/alerts", methods=["GET"])
    def api_alerts(self):
        self._require("LOGS")
        return flask.jsonify(alerts=self._svc().db.alerts(_int_arg("limit", 100, 1, 1000)))

    @route("/alerts/ack", methods=["POST"])
    def api_alerts_ack(self):
        self._require("LOGS")
        ids = self._json().get("ids")
        if ids is not None and (not isinstance(ids, list) or not all(isinstance(i, int) for i in ids)):
            return _error("ids must be a list of numbers")
        self._svc().db.acknowledge_alerts(ids)
        return flask.jsonify(ok=True)

    @route("/alerts/test", methods=["POST"])
    def api_alerts_test(self):
        self._require("SECURITY")
        self._limit()
        aid = self._svc().alerts.raise_alert("verification_failed", "info", "OctoShield test alert",
                                             f"Sent by {self._user_name()}", dedupe=f"test:{time.time()}")
        return flask.jsonify(ok=True, id=aid, note=None if aid else "Alerts are disabled or rate limited")

    # ------------------------------------------------------------------ devices & printers
    @route("/devices", methods=["GET"])
    def api_devices(self):
        self._require("DEVICES")
        return flask.jsonify(devices=self._svc().db.devices(flask.request.args.get("all") == "1"))

    @route("/discover", methods=["POST"])
    def api_discover(self):
        self._require("DEVICES")
        self._limit()
        sources = self._json().get("sources")
        if sources is not None and not (isinstance(sources, list) and all(isinstance(s, str) for s in sources)):
            return _error("sources must be a list")
        res = self._svc().discover(sources)
        self._svc().db.audit(self._user_name(), "devices.discover", {"found": len(res["devices"])})
        return flask.jsonify(res)

    @route("/devices/dismiss", methods=["POST"])
    def api_dismiss(self):
        self._require("DEVICES")
        data = self._json()
        key = clean_text(data.get("key"), 80)
        self._svc().db.dismiss_device(key, bool(data.get("dismissed", True)))
        return flask.jsonify(ok=True)

    @route("/printers", methods=["POST"])
    def api_printer_save(self):
        """Add or update one printer. Changing policy fields also needs the POLICIES permission.
        Saving never applies anything to the firewall."""
        self._require("DEVICES")
        self._limit()
        data = self._json()

        def do():
            p = normalise_printer(data)
            printers = list(self._settings.get(["printers"]) or [])
            old = next((x for x in printers if x.get("id") == p["id"]), None)
            policy_changed = (old is None and (p["mode"] != "monitor" or p["restrict_lan"])) or \
                (old is not None and any(old.get(f) != p.get(f) for f in
                                         ("mode", "restrict_lan", "allow_local", "allow_external",
                                          "block_external", "block_domains", "dns_servers")))
            if policy_changed and not _perm("POLICIES").can():
                flask.abort(403, description="Changing protection settings needs the Edit policies permission")
            for a in p["ipv4"] + p["ipv6"]:
                if a in (self._settings.get(["network", "protected_addresses"]) or []):
                    raise ValidationError(f"{a} is a protected address (this host, the gateway or an "
                                          f"administrator) and cannot be a printer")
            printers = [x for x in printers if x.get("id") != p["id"]] + [p]
            self._settings.set(["printers"], printers)
            self._settings.save()
            self._svc().settings_changed()
            self._svc().db.audit(self._user_name(), "printer.saved", {"id": p["id"], "mode": p["mode"],
                                                                      "new": old is None})
            return flask.jsonify(ok=True, printer=p,
                                 note="Saved. Nothing changes on the firewall until you preview and apply.")
        return self._run(do)

    @route("/printers/<printer_id>", methods=["DELETE"])
    def api_printer_delete(self, printer_id):
        self._require("DEVICES")
        self._require("POLICIES")
        try:
            validate_id(printer_id)
        except ValidationError:
            flask.abort(404)
        printers = [x for x in (self._settings.get(["printers"]) or []) if x.get("id") != printer_id]
        self._settings.set(["printers"], printers)
        self._settings.save()
        self._svc().db.audit(self._user_name(), "printer.removed", {"id": printer_id})
        return flask.jsonify(ok=True, note="Removed from OctoShield. Its firewall rules stay until you apply "
                                           "the updated policy.")

    # ------------------------------------------------------------------ policies
    @route("/policy/preview", methods=["POST"])
    def api_preview(self):
        self._require("POLICIES")
        self._limit()
        return self._run(lambda: flask.jsonify(self._svc().manager.preview(self._user_name())))

    @route("/policy/apply", methods=["POST"])
    def api_apply(self):
        self._require("APPLY")
        self._limit()
        data = self._json()
        timeout = data.get("confirm_timeout")
        if timeout not in (None, 0) and (not isinstance(timeout, int) or not 30 <= timeout <= 3600):
            return _error("confirm_timeout must be 30-3600 seconds")
        if data.get("acknowledged") is not True and not data.get("dry_run"):
            return _error("Explicit approval is required (acknowledged: true)")
        return self._run(lambda: flask.jsonify(self._svc().manager.apply(
            self._user_name(), str(data.get("token") or ""),
            allow_while_printing=data.get("allow_while_printing") is True,
            confirm_timeout=timeout or None, dry_run=data.get("dry_run") is True)))

    @route("/policy/confirm", methods=["POST"])
    def api_confirm(self):
        self._require("APPLY")
        return self._run(lambda: flask.jsonify(self._svc().manager.confirm(self._user_name())))

    @route("/policy/rollback", methods=["POST"])
    def api_rollback(self):
        self._require("APPLY")
        self._limit()
        hid = self._json().get("history_id")
        if hid is not None and not isinstance(hid, int):
            return _error("history_id must be a number")
        return self._run(lambda: flask.jsonify(self._svc().manager.rollback(self._user_name(), hid)))

    @route("/policy/verify", methods=["POST"])
    def api_verify(self):
        self._require("VIEW")
        self._limit()

        def do():
            res = self._svc().manager.verify()
            return flask.jsonify(results=res, status=self._svc().manager.statuses())
        return self._run(do)

    @route("/policy/history", methods=["GET"])
    def api_history(self):
        self._require("LOGS")
        rows = self._svc().db.policy_history(_int_arg("limit", 50, 1, 500))
        if not _perm("POLICIES").can():
            for r in rows:
                r["policy"] = None
        return flask.jsonify(history=rows)

    @route("/policy/remove", methods=["POST"])
    def api_remove(self):
        self._require("APPLY")
        self._require("SECURITY")
        self._limit()
        phrase = str(self._json().get("phrase") or "")
        return self._run(lambda: flask.jsonify(self._svc().manager.remove_all(self._user_name(), phrase)))

    # ------------------------------------------------------------------ maintenance
    @route("/maintenance/start", methods=["POST"])
    def api_maint_start(self):
        self._require("MAINTENANCE")
        self._limit()
        data = self._json()

        def do():
            pid = validate_id(data.get("printer"))
            minutes = data.get("minutes")
            if not isinstance(minutes, int):
                raise ValidationError("minutes must be a whole number")
            dests = [validate_ip(d) for d in (data.get("destinations") or [])][:64]
            return flask.jsonify(self._svc().manager.start_maintenance(self._user_name(), pid, minutes, dests))
        return self._run(do)

    @route("/maintenance/end", methods=["POST"])
    def api_maint_end(self):
        self._require("MAINTENANCE")
        data = self._json()
        return self._run(lambda: flask.jsonify(
            self._svc().manager.end_maintenance(self._user_name(), validate_id(data.get("printer")))))

    # ------------------------------------------------------------------ reports, backups, diagnostics
    @route("/export", methods=["GET"])
    def api_export(self):
        self._require("EXPORT")
        self._require("LOGS")
        fmt = flask.request.args.get("format", "json")
        if fmt not in ("json", "csv", "html"):
            return _error("format must be json, csv or html")
        days = _int_arg("days", 7, 1, 365)
        body = self._svc().export(fmt, int(time.time()) - days * 86400)
        self._svc().db.audit(self._user_name(), "report.export", {"format": fmt, "days": days})
        mime = {"json": "application/json", "csv": "text/csv", "html": "text/html"}[fmt]
        resp = flask.make_response(body)
        resp.headers["Content-Type"] = f"{mime}; charset=utf-8"
        resp.headers["Content-Disposition"] = (f"attachment; filename=octoshield-report-"
                                               f"{time.strftime('%Y%m%d-%H%M')}.{fmt}")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        if fmt == "html":
            resp.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'"
        return resp

    @route("/db/backup", methods=["GET"])
    def api_db_backup(self):
        self._require("EXPORT")
        self._require("SECURITY")
        fd, path = tempfile.mkstemp(suffix=".db", dir=self.get_plugin_data_folder())
        os.close(fd)
        self._svc().db.backup(path)
        self._svc().db.audit(self._user_name(), "database.backup", None)
        with open(path, "rb") as fh:
            data = fh.read()
        os.unlink(path)
        resp = flask.make_response(data)
        resp.headers["Content-Type"] = "application/vnd.sqlite3"
        resp.headers["Content-Disposition"] = f"attachment; filename=octoshield-{time.strftime('%Y%m%d')}.db"
        return resp

    @route("/db/restore", methods=["POST"])
    def api_db_restore(self):
        self._require("SECURITY")
        self._limit()
        upload = flask.request.files.get("file")
        if upload is None:
            return _error("Attach the backup as 'file'")
        fd, path = tempfile.mkstemp(suffix=".db", dir=self.get_plugin_data_folder())
        os.close(fd)
        try:
            upload.save(path)
            if os.path.getsize(path) > 512 * 1024 * 1024:
                return _error("Backup is too large")
            self._svc().db.stage_restore(path)
        except ValueError as exc:
            return _error(str(exc))
        finally:
            os.unlink(path)
        self._svc().db.audit(self._user_name(), "database.restore_staged", None)
        return flask.jsonify(ok=True, note="Restart OctoPrint to finish restoring the database.")

    @route("/diagnostics", methods=["GET"])
    def api_diagnostics(self):
        self._require("SECURITY", "PROVIDERS")
        return flask.jsonify(self._svc().diagnostics(_os_user()))

    @route("/diagnostics/report", methods=["GET"])
    def api_diagnostics_report(self):
        self._require("SECURITY")
        resp = flask.make_response(self._svc().diagnostics_report(_os_user()))
        resp.headers["Content-Type"] = "application/json"
        resp.headers["Content-Disposition"] = "attachment; filename=octoshield-diagnostics.json"
        return resp


def _os_user():
    try:
        import getpass

        return getpass.getuser()
    except Exception:  # noqa: BLE001
        return "pi"
