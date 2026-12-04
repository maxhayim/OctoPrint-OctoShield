# Testing

| Suite | Command | Needs | What it proves |
|---|---|---|---|
| Unit | `pytest -q tests/unit` | nothing | helper validation/rendering/apply/rollback/boot (fake `nft`), security, status logic, database, monitoring parsers, discovery, reports, alerts, manager lifecycle, nftables provider, UniFi provider against a mocked Integration API |
| End-to-end | `pytest -q -m e2e tests/e2e` | OctoPrint installed | a real OctoPrint server with the virtual printer: plugin loads, UI assets, anonymous/viewer/admin permissions, CSRF, secret masking, settings validation, policy lifecycle with the simulator, deferral during a real (virtual) print, maintenance, exports, backup, no errors logged |
| Enforcement | `sudo -E .venv/bin/pytest -m netns tests/integration` | Linux, root, `nft`, `ip` | real packets in network namespaces: IPv4 and IPv6 blocking, SLAAC addresses caught by MAC, LAN allowlist, Monitor and Privacy modes, maintenance expiring in the kernel, rollback, confirmation-window rollback, persistence without OctoPrint, reboot reload, cleanup that leaves other tables intact |

The e2e suite binds to 127.0.0.1 only and disables OctoPrint's bundled plugins that reach the internet or
announce on the LAN. The netns suite creates and deletes its own namespaces and never touches the host's
network configuration.

CI (`.github/workflows/test.yml`) runs all three.
