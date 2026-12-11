# Changelog

All notable changes to OctoShield are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.1] — Security fixes (pre-release) — 2026-12-11

Security and honesty fixes after the plugin was rejected from the OctoPrint Plugin Repository
(OctoPrint/plugins.octoprint.org#1532).

### Security
- Root helper: the installed (root-owned) helper no longer honours `OCTOSHIELD_NFT` or
  `OCTOSHIELD_STATE_DIR` from the environment, and runs `nft`, `conntrack` and `journalctl` only from fixed
  system directories, never from `PATH`. Before, a sudo configuration that kept the caller's environment
  would have let the OctoPrint user make root run any program.
- A stored secret (UniFi API key, SMTP/MQTT password, webhook secret) is no longer restored when the URL or
  host it belongs to changes. Before, someone able to edit the URL could have the stored key sent to a
  host of their choice.
- SMTP alerts verify the server certificate (STARTTLS and port 465) and refuse to send a password without
  TLS. Before, STARTTLS did not check the certificate.

### Fixed (false or overstated claims)
- nftables verification no longer treats traffic from the printer to this host (OctoPrint, DHCP, DNS on the
  Pi) as proof that the printer's internet traffic crosses the firewall. Before, a printer routed through
  another router could show as verified.
- Status labels say what is checked: "Blocking — Verified/Unverified" and "Partially Blocking" instead of
  "Protected". The README explains what "Verified" does not cover (other networks, spoofed addresses, DNS
  tunnelling).
- Removed claims that OctoShield "never over-claims" and "cannot lock you out".
- The syslog receiver is documented as unauthenticated (spoofable source addresses); its entries never
  count towards Verified.
- Install hints no longer refer to PyPI extras that do not exist.

### Changed
- Repository layout follows the OctoPrint plugin cookiecutter template; the version is defined only in
  `pyproject.toml`.
- UniFi or your own router (Manual) are the recommended setups. The nftables provider is marked advanced,
  with a warning against turning the printer's Pi into a router.
- Removed dead code (unused functions, an unused setting) and a duplicated field list and validator.

## [0.1.0] — First Release

First public version. Runs on a Raspberry Pi 4 with OctoPrint 2.0.2; not yet tested on real firewall hardware or network-connected printers.

### Added
- Monitor, Privacy and Strict protection modes per printer; Isolated network guidance; time-limited
  Maintenance Mode with kernel-side expiry (nftables) and restart recovery.
- Firewall providers: Linux nftables (dedicated `table inet octoshield`, root helper via `sudo -n`, boot
  persistence unit), UniFi (official Integration API, MAC-based dual-stack policies, native domain blocking),
  Manual (nftables / iptables / OpenWrt / text generators) and Simulated (always labelled).
- Planned (not implemented): OpenWrt, MikroTik, OPNsense, pfSense, Firewalla, iptables.
- Preview → explicit approval → atomic apply → verification; dry run; optional confirmation window with
  automatic rollback; rollback to any earlier applied policy; changes deferred while printing.
- Honest status engine: Blocking — Verified only with a reachable real provider, Strict Mode, matching
  policy, observed enforcement path, IPv6 coverage and a fresh check.
- Monitoring from nftables counters, conntrack, kernel log, gateway syslog and dnsmasq logs; offline
  GeoIP/ASN (MaxMind-format database you supply); unmeasured bytes shown as "unknown".
- Passive-first device discovery (neighbour table, DHCP leases, mDNS, SSDP, provider inventory). No port
  scanning, no automatic blocking.
- Dashboard tab (Overview, Network activity, Devices, Policies, Reports, Diagnostics), 18-section settings,
  13-step setup wizard.
- Alerts in OctoPrint; optional webhook (HMAC), MQTT (Home Assistant discovery) and e-mail, all off by
  default.
- SQLite storage with migrations, retention and size limits, backup and staged restore.
- Nine OctoPrint permissions, CSRF protection, SSRF guard for provider/alert URLs, credential masking and
  log redaction.
