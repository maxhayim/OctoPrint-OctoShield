# Contributing to OctoShield

Thank you for helping. Hardware test reports are the most valuable contribution right now. Use the
**Printer compatibility report** or **Firewall provider report** issue forms.

## Ground rules
- OctoShield only manages firewalls the administrator controls. Contributions must not add ARP spoofing,
  DNS poisoning, TLS interception, firmware modification, authentication bypass or any other technique that
  interferes with devices or traffic the user does not own.
- No cloud dependencies, telemetry, analytics, accounts or advertising.
- Never present simulated or estimated data as real. When a value is not measured, show "unknown".
- The root helper (`octoprint_octoshield/firewall/helper/octoshield_helper.py`) must stay standard-library
  only, must validate everything it receives, and must only touch `table inet octoshield`.

## Development
```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[develop]"
flake8 octoprint_octoshield tests
pytest -q tests/unit                 # fast
pytest -q -m e2e tests/e2e           # starts a real OctoPrint with the virtual printer
sudo -E .venv/bin/pytest -m netns tests/integration   # Linux + root: real nftables in network namespaces
```

See [docs/developer](docs/developer/) for the architecture, how to add a provider, and the release process.

## Pull requests
- One topic per pull request, with tests. State which tests you ran and on what.
- Describe any change to what the status engine reports. Over-claiming protection is treated as a bug.
- By contributing you agree your contribution is licensed under AGPL-3.0-or-later.
