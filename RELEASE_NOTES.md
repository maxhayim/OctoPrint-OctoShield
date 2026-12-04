# v0.1.0 — First Release

**Hardware status.** OctoShield 0.1.0 installs and runs on a Raspberry Pi 4 (OctoPi 1.1.0, Debian 12 arm64, Python 3.11.2, OctoPrint 2.0.2) with a USB printer and no firewall
provider. Enforcement is tested with real nftables in Linux network namespaces (CI). It has **not yet been
tested on real firewall hardware** (UniFi Cloud Gateway Ultra, an OctoPi acting as a printer's gateway) or
with network-connected printers. Start in Monitor
Mode and read the [recovery guide](https://github.com/maxhayim/OctoPrint-OctoShield/blob/main/docs/recovery.md)
before enabling Strict Mode.

## Highlights
- See which external services each printer contacts: destination, port, country/ASN (offline), DNS name
  where available.
- Block them with real firewall rules: Linux nftables on the OctoPrint host, or UniFi zone-based firewall
  policies.
- Preview, approve, apply, verify and roll back every change. Nothing changes during a print.
- Time-limited Maintenance Mode for firmware updates that closes on its own.
- No cloud, no accounts, no telemetry. Outbound alert channels are off by default.

## Install
Plugin Manager → Get More → from URL:
`https://github.com/maxhayim/OctoPrint-OctoShield/releases/download/v0.1.0/octoprint_octoshield-0.1.0-py3-none-any.whl`

Verify downloads against `SHA256SUMS.txt`.

## Tested
- Unit tests (helper validation and rendering, security, status logic, database, monitoring, manager,
  nftables provider, mocked UniFi API).
- End-to-end with OctoPrint 2.0.2 and the virtual printer (permissions, CSRF, credential masking, policy
  lifecycle, deferral while printing).
- nftables enforcement in Linux network namespaces (GitHub Actions).

## Known limitations
See [Compatibility](https://github.com/maxhayim/OctoPrint-OctoShield/blob/main/docs/compatibility.md).
