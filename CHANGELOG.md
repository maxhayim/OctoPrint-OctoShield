# Changelog

All notable changes to OctoShield are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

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
- Honest status engine: Protected — Verified only with a reachable real provider, Strict Mode, matching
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
