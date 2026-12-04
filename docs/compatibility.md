# Compatibility

## Verified

| Component | Version | How |
|---|---|---|
| OctoPrint | 2.0.2 | End-to-end test: real server, virtual printer, simulated provider (macOS host, Python 3.12) |
| Raspberry Pi 4 | OctoPi 1.1.0, Debian 12 arm64, Python 3.11.2, OctoPrint 2.0.2 | Installed from the release wheel, loads and runs without errors, UI checked (provider None, USB printer). No enforcement on the Pi |
| Python | 3.11, 3.12 | Pi above; unit and e2e tests. CI runs unit tests on 3.9, 3.11, 3.12 and 3.13 |
| nftables | 1.1.6 (Ubuntu runner) | Enforcement tests in network namespaces (CI only, not yet on a Raspberry Pi gateway) |
| UniFi Integration API | — | **Mocked only.** Not yet run against a real Cloud Gateway Ultra |
| Printers | Creality Ender-3 (USB) | Connected to the Pi above. USB printers have no network traffic, so this does not test protection. No network-connected printer tested yet |

"Verified" here means exactly what the How column says. Everything else is expected to work by design
but is untested. Please send a [printer report](../.github/ISSUE_TEMPLATE/printer_report.yml).

## Requirements

* OctoPrint 2.0 or newer (built against 2.0's public plugin API. Older 1.x versions are not supported).
* Python 3.9 or newer.
* **nftables provider:** Linux with nftables (kernel 5.x+, `nft` 0.9.3+ for `th dport`), sudo, and the
  OctoPrint host must be on the printer's routed path (a second network interface or a USB/Ethernet adapter
  the printer connects to, with forwarding enabled). `conntrack` is optional (flows and bytes).
* **UniFi provider:** a gateway with the zone-based firewall and the Network application's Integration API
  (API key from *Settings → Control Plane → Integrations*). The printer needs a stable MAC address
  (turn off MAC randomisation on the printer if it has it).

## Known limitations

* **A firewall only filters what passes through it.** A printer on the same switch or Wi-Fi as OctoPrint
  does not route through the OctoPrint host. Use UniFi, or put the printer behind the OctoPrint host.
* **LAN restrictions with UniFi** apply between zones/networks only. Two devices on the same network and
  switch talk directly, and no gateway can block that.
* **Domain blocking with nftables** resolves names when the policy is applied. Addresses that change
  later are not covered until the next apply. Wildcards cannot be resolved (a warning is shown). UniFi
  blocks domains natively.
* **Byte counts** are shown only when measured (nftables counters, conntrack with accounting). UniFi's API
  has no per-client counters, so OctoShield shows connections from syslog and bytes as "unknown".
* **UniFi maintenance windows** cannot be limited to specific destinations, and they close when OctoPrint
  re-enables the policies (or at its next start if it was down).
* **USB printers** have no network traffic of their own. OctoPrint's own traffic is the host's.
* Planned providers (OpenWrt, MikroTik, OPNsense, pfSense, Firewalla, iptables) are not implemented. The
  Manual provider generates rules for nftables, iptables and OpenWrt meanwhile.
* The interface is English only (translation-ready).
