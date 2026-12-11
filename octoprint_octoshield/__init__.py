# SPDX-License-Identifier: AGPL-3.0-or-later
"""OctoShield — Monitor. Protect. Control.

Version, description, author, homepage and license come from the package metadata
(pyproject.toml / setup.py), as in the OctoPrint plugin cookiecutter template.

The implementation is imported inside ``__plugin_load__`` so that importing a submodule
(tests, the standalone root helper) never pulls in OctoPrint.
"""

__plugin_name__ = "OctoShield"

__plugin_pythoncompat__ = ">=3.9,<4"


def __plugin_load__():
    from .plugin import OctoShieldPlugin

    global __plugin_implementation__
    __plugin_implementation__ = OctoShieldPlugin()

    global __plugin_hooks__
    __plugin_hooks__ = {
        "octoprint.plugin.softwareupdate.check_config": __plugin_implementation__.get_update_information,
        "octoprint.access.permissions": __plugin_implementation__.get_additional_permissions,
    }
