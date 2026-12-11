# SPDX-License-Identifier: AGPL-3.0-or-later
"""OctoShield OctoPrint plugin (thin adapter around ``service.OctoShieldService``)."""

import copy
import logging
import uuid

import octoprint.plugin
from flask_babel import gettext
from octoprint.access import ADMIN_GROUP, USER_GROUP
from octoprint.events import Events

from .api.routes import ApiMixin
from .security import (RateLimiter, ValidationError, deep_merge, mask_secrets, redact, restore_secrets,
                       validate_ip, validate_lan_network, validate_provider_url)
from .service import OctoShieldService
from .settings import DEFAULTS, SETTINGS_VERSION, normalise_printer

PERMS = [
    ("VIEW", "View network status", "See OctoShield protection status and the overview", [USER_GROUP]),
    ("LOGS", "View connection logs", "See network activity, alerts and policy history", [ADMIN_GROUP]),
    ("DEVICES", "Manage devices", "Discover, add, edit and remove printers", [ADMIN_GROUP]),
    ("PROVIDERS", "Manage firewall providers", "Configure and test firewall providers", [ADMIN_GROUP]),
    ("POLICIES", "Edit policies", "Change protection modes, allowlists and blocklists, preview policies",
     [ADMIN_GROUP]),
    ("APPLY", "Apply policies", "Apply, confirm, roll back and remove firewall policies", [ADMIN_GROUP]),
    ("MAINTENANCE", "Activate maintenance mode", "Open temporary internet access for a printer",
     [ADMIN_GROUP]),
    ("EXPORT", "Export reports", "Download reports and database backups", [ADMIN_GROUP]),
    ("SECURITY", "Manage security settings", "Diagnostics, restore, alert channels and security settings",
     [ADMIN_GROUP]),
]
POLICY_FIELDS = ("mode", "restrict_lan", "allow_local", "allow_external", "block_external", "block_domains",
                 "dns_servers")


class OctoShieldPlugin(
    ApiMixin,
    octoprint.plugin.StartupPlugin,
    octoprint.plugin.ShutdownPlugin,
    octoprint.plugin.SettingsPlugin,
    octoprint.plugin.AssetPlugin,
    octoprint.plugin.TemplatePlugin,
    octoprint.plugin.BlueprintPlugin,
    octoprint.plugin.EventHandlerPlugin,
    octoprint.plugin.WizardPlugin,
):
    def __init__(self):
        self.service = None
        self._limiter = None

    # ------------------------------------------------------------------ lifecycle
    def initialize(self):
        level = self._settings.get(["logging", "level"]) or "INFO"
        self._logger.setLevel(getattr(logging, str(level).upper(), logging.INFO))
        sec = self._settings.get(["security"]) or {}
        self._limiter = RateLimiter(sec.get("api_per_second", 5), sec.get("api_burst", 30))

    def on_after_startup(self):
        install_id = self._settings.get(["install_id"])
        if not install_id:
            install_id = uuid.uuid4().hex[:20]
            self._settings.set(["install_id"], install_id)
            self._settings.save()
        self.service = OctoShieldService(self.get_plugin_data_folder(), self._all_settings, install_id,
                                         is_printing=self._is_printing, push=self._push,
                                         logger=self._logger, connector_info=self._connector_info,
                                         version=self._plugin_version)
        self.service.start()
        self._logger.info("OctoShield %s started (provider: %s)", self._plugin_version,
                          self._settings.get(["provider", "type"]))

    def on_shutdown(self):
        # Firewall rules are deliberately left in place: protection must not
        # depend on OctoPrint running.
        if self.service:
            self.service.stop()

    def _all_settings(self):
        return deep_merge(DEFAULTS, self._settings.get([], merged=True, asdict=True) or {})

    def _is_printing(self):
        try:
            return bool(self._printer.is_printing() or self._printer.is_paused() or self._printer.is_pausing())
        except Exception:  # noqa: BLE001
            return False

    def _connector_info(self):
        """Printer connection details through public printer APIs (OctoPrint 1.10+ and 2.x)."""
        info = {}
        try:
            conn = self._printer.get_current_connection()
        except Exception:  # noqa: BLE001
            return info
        port = None
        if isinstance(conn, (tuple, list)) and len(conn) > 1:
            port = conn[1]
        elif isinstance(conn, dict):
            port = conn.get("port") or conn.get("host")
            info["connector"] = conn.get("connector")
        if isinstance(port, str) and port and not port.startswith(("/dev/", "VIRTUAL", "COM")):
            host = port.split("://")[-1].split("/")[0].rsplit(":", 1)[0].strip("[]")
            info["host"] = host
        name = (info.get("connector") or "").lower()
        if "bambu" in name:
            info["ecosystem"] = "bambu"
        elif "moonraker" in name:
            info["ecosystem"] = "moonraker"
        info["usb"] = isinstance(port, str) and port.startswith(("/dev/", "COM"))
        return info

    def _push(self, kind, data):
        try:
            self._plugin_manager.send_plugin_message(self._identifier, {"type": kind, "data": data})
        except Exception:  # nosec B110  # noqa: BLE001
            pass

    # ------------------------------------------------------------------ settings
    def get_settings_defaults(self):
        return copy.deepcopy(DEFAULTS)

    def get_settings_version(self):
        return SETTINGS_VERSION

    def get_settings_restricted_paths(self):
        return {"admin": [["provider"], ["printers"], ["network"], ["lists"], ["alerts"], ["security"],
                          ["dns"], ["geoip"], ["monitoring"], ["discovery"], ["retention"], ["install_id"],
                          ["protection"], ["maintenance"], ["logging"]]}

    def on_settings_load(self):
        data = octoprint.plugin.SettingsPlugin.on_settings_load(self)
        return mask_secrets(data)

    def on_settings_save(self, data):
        current = self._all_settings()
        data = restore_secrets(data, current)
        data.pop("install_id", None)  # never changed from the UI
        try:
            self._validate_settings(data, current)
        except ValidationError as exc:
            # refuse the whole save: nothing partial is stored
            self._logger.warning("Refused OctoShield settings: %s", redact(str(exc)))
            self._push("settings_error", {"message": redact(str(exc))})
            return {}
        diff = octoprint.plugin.SettingsPlugin.on_settings_save(self, data)
        if self.service:
            self.service.settings_changed()
            self.service.db.audit(self._user_name(), "settings.saved", {"sections": sorted(data.keys())})
        return diff

    def _validate_settings(self, data, current):
        if "printers" in data:
            seen, clean = set(), []
            for raw in data["printers"] or []:
                p = normalise_printer(raw)
                if p["id"] in seen:
                    raise ValidationError(f"Duplicate printer id {p['id']}")
                seen.add(p["id"])
                clean.append(p)
            data["printers"] = clean
        net = data.get("network")
        if isinstance(net, dict):
            if "lan_networks" in net:
                net["lan_networks"] = [validate_lan_network(n) for n in net.get("lan_networks") or []]
            if "protected_addresses" in net:
                net["protected_addresses"] = [validate_ip(a) for a in net.get("protected_addresses") or []]
        prov = data.get("provider") or {}
        unifi = prov.get("unifi") or {}
        if unifi.get("url"):
            approved = ((data.get("security") or {}).get("approved_destinations")
                        or (current.get("security") or {}).get("approved_destinations") or [])
            validate_provider_url(unifi["url"], approved, resolve=False)
        nft = prov.get("nftables") or {}
        hp = nft.get("helper_path")
        if hp and (not hp.startswith("/") or any(c in hp for c in " \t\n;|&$`'\"")):
            raise ValidationError("Helper path must be an absolute path without spaces or shell characters")

    # ------------------------------------------------------------------ permissions
    def get_additional_permissions(self, *args, **kwargs):
        return [{"key": key, "name": name, "description": gettext(desc), "default_groups": groups,
                 "roles": [key.lower()], "dangerous": key in ("APPLY", "SECURITY", "PROVIDERS")}
                for key, name, desc, groups in PERMS]

    # ------------------------------------------------------------------ assets, templates, wizard
    def get_assets(self):
        return {"js": ["js/octoshield_common.js", "js/octoshield.js", "js/octoshield_settings.js",
                       "js/octoshield_wizard.js"],
                "css": ["css/octoshield.css"]}

    def get_template_configs(self):
        return [
            {"type": "tab", "name": "OctoShield", "template": "octoshield_tab.jinja2", "custom_bindings": True},
            {"type": "settings", "name": "OctoShield", "template": "octoshield_settings.jinja2",
             "custom_bindings": True},
            {"type": "wizard", "name": "OctoShield", "template": "octoshield_wizard.jinja2",
             "custom_bindings": True},
        ]

    def is_template_autoescaped(self):
        return True

    def get_template_vars(self):
        return {"version": self._plugin_version}

    def is_wizard_required(self):
        return not self._settings.get_boolean(["wizard", "completed"])

    def get_wizard_version(self):
        return 1

    def on_wizard_finish(self, handled):
        self._settings.set_boolean(["wizard", "completed"], True)
        self._settings.save()

    # ------------------------------------------------------------------ events
    def on_event(self, event, payload):
        if not self.service:
            return
        if event in (Events.PRINT_DONE, Events.PRINT_FAILED, Events.PRINT_CANCELLED):
            try:
                res = self.service.manager.apply_pending()
                if res:
                    self._logger.info("Applied a policy change that was deferred during printing")
            except Exception as exc:  # noqa: BLE001
                self._logger.error("Deferred policy apply failed: %s", exc)

    # ------------------------------------------------------------------ software update
    def get_update_information(self):
        return {"octoshield": {
            "displayName": "OctoShield",
            "displayVersion": self._plugin_version,
            "type": "github_release",
            "user": "maxhayim",
            "repo": "OctoPrint-OctoShield",
            "current": self._plugin_version,
            "stable_branch": {"name": "Stable", "branch": "main", "commitish": ["main"]},
            "prerelease_branches": [{"name": "Pre-releases", "branch": "main", "commitish": ["main"]}],
            "pip": "https://github.com/maxhayim/OctoPrint-OctoShield/archive/{target_version}.zip",
        }}
