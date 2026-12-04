# Planned providers

These are **not implemented**. They appear in the interface marked "planned" and cannot be selected.

| Provider | Likely approach |
|---|---|
| OpenWrt | ubus/rpcd or SSH with `fw4` (nftables) includes |
| MikroTik | RouterOS REST API (v7) |
| OPNsense | Official REST API (aliases + rules) |
| pfSense | REST API package |
| Firewalla | Local MSP/box API, if available |
| iptables | A helper variant for hosts without nftables |

Until then, use the [Manual provider](manual.md), which already generates nftables, iptables and OpenWrt
rules. Contributions are welcome. See [developer/providers.md](../developer/providers.md).
