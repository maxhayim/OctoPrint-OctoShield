# SPDX-License-Identifier: AGPL-3.0-or-later
"""OctoShield — Monitor. Protect. Control.

Network security, firewall management and privacy auditing for 3D printers,
native to OctoPrint. The implementation is loaded in ``__plugin_load__`` so
importing this package (tests, the root helper) never pulls in OctoPrint.
"""

__version__ = "0.1.0"

__plugin_name__ = "OctoShield"
__plugin_version__ = __version__
__plugin_description__ = ("Monitor. Protect. Control. Network security, firewall management and privacy "
                          "auditing for network-connected 3D printers.")
__plugin_author__ = "Max Hayim"
__plugin_url__ = "https://github.com/maxhayim/OctoPrint-OctoShield"
__plugin_license__ = "AGPLv3"
__plugin_pythoncompat__ = ">=3.9,<4"


def __plugin_load__():
    from .plugin import OctoShieldPlugin

    global __plugin_implementation__
    global __plugin_hooks__

    plugin = OctoShieldPlugin()
    __plugin_implementation__ = plugin
    __plugin_hooks__ = {
        "octoprint.plugin.softwareupdate.check_config": plugin.get_update_information,
        "octoprint.access.permissions": plugin.get_additional_permissions,
    }
