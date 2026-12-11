# Developer guide

* [Testing](testing.md): unit, e2e (real OctoPrint) and netns (real nftables) suites
* [Adding a provider](providers.md)
* [Release process](release.md)
* [Architecture](../ARCHITECTURE.md) and [decisions](../adr/)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[develop]"
octoprint serve --basedir /tmp/octoshield-dev --host 127.0.0.1   # plugin loads from the editable install
```

Select the **Simulated** provider to work on the interface without a firewall.

## Project layout

The repository follows the [OctoPrint plugin cookiecutter template](https://github.com/OctoPrint/cookiecutter-octoprint-plugin):
`pyproject.toml` + `setup.py` (license), `MANIFEST.in`, `babel.cfg`, `Taskfile.yml`, `translations/`, `extras/`
(the plugins.octoprint.org data file) and the plugin package `octoprint_octoshield/` with `templates/` and `static/`.
The version is defined only in `pyproject.toml`; OctoPrint reads it, the description, author and license from the
package metadata. The plugin class lives in `octoprint_octoshield/plugin.py` and is imported in `__plugin_load__`.

`task --list` shows the template's build and translation tasks (`task build`, `task babel-extract`, ...).
