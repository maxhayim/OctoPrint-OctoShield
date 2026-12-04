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
