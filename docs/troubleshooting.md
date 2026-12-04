# Troubleshooting

Start with **OctoShield → Diagnostics**: it runs the provider test and lists configuration problems.

| Symptom | Likely cause | Fix |
|---|---|---|
| Status "Provider Unavailable" (nftables) | helper not installed, or the sudo rule is missing | Diagnostics shows the exact install commands. `sudo -n /usr/local/sbin/octoshield-helper version` must print JSON without asking for a password. |
| "installed helper differs from the bundled one" | OctoShield was updated | Re-run the `install` command from Diagnostics. |
| Status "Protected — Unverified", reason "traffic has not been seen crossing the firewall" | the printer does not route through this firewall, or has been idle | Check the printer's gateway. Print something or wait for its next cloud check-in. |
| "IPv6 traffic from this printer is not matched" | no MAC address entered | Add the printer's MAC address and apply again. |
| UniFi "401/403" | wrong or revoked API key | Create a new key under *Settings → Control Plane → Integrations*. |
| UniFi "certificate verify failed" | self-signed console certificate | Export the console's certificate and enter its path (preferred), rather than turning verification off. |
| UniFi "URL refused" | the console's address is not private, or resolves to a public address | Use its LAN IP, or add the host to Security → Approved destinations. |
| No activity shown | no monitoring source available | nftables: install `conntrack`. UniFi: enable the syslog receiver and point the gateway's remote syslog at it. |
| Bytes show "unknown" | the source cannot measure bytes | Expected for syslog and kernel-log sources. Enable `net.netfilter.nf_conntrack_acct=1` for conntrack bytes. |
| Change "deferred" | a print is running | It applies when the print ends. Cancel it by previewing a different policy. |
| Settings "not saved" notification | a value failed validation | The message names it (for example a default route as LAN network). |
| Locked out of something | Strict rules too tight | See [recovery](recovery.md). |

Logs: `~/.octoprint/logs/octoprint.log` (search for `octoshield`). Set Logging → level to DEBUG
temporarily. Secrets are redacted either way.
