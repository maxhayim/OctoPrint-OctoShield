# nftables provider

**Status: implemented.** Enforcement tests run in Linux network namespaces in CI. Not yet tested on a
Raspberry Pi acting as a printer gateway.

## When to use it

> [!WARNING]
> Advanced and not the recommended setup. A firewall belongs on a dedicated router; see
> [installation](../installation.md#3-nftables-one-time-privileged-setup) for the risks.
The OctoPrint host is on the printer's routed path: the printer plugs into a second Ethernet port or USB
adapter of the Pi, or joins a Wi-Fi access point the Pi provides, and the Pi forwards (and usually NATs)
its traffic. If the printer only shares a switch or Wi-Fi network with the Pi, its traffic never passes
through the Pi. Use your router's provider instead.

## How it works
* OctoPrint calls `sudo -n /usr/local/sbin/octoshield-helper <command>` with a JSON policy on stdin.
* The helper (standard library only, run with `python3 -I`) validates the policy, renders the ruleset,
  checks it with `nft -c`, and replaces `table inet octoshield` in a single atomic transaction.
* It never touches another table and never flushes the ruleset. Your own firewall (ufw, firewalld, an
  `/etc/nftables.conf`) keeps working, and a drop in OctoShield's table is final.
* The applied ruleset and policy are kept in `/etc/octoshield/` (mode 0700). `octoshield-restore.service`
  reloads them at boot.

## Capabilities

| | |
|---|---|
| IPv4 / IPv6 | yes / yes (IPv6 matched by MAC: enter the printer's MAC) |
| Strict / Privacy / Monitor | yes |
| LAN restriction | yes, for traffic routed through this host |
| Domain blocking | resolved to addresses at apply time |
| Verification | marker hash + rule counters (path observed) |
| Rollback | previous ruleset, any history entry, automatic confirmation window |
| Maintenance expiry | kernel set-element timeouts (closes without OctoPrint) |
| Monitoring | counters (bytes), conntrack (flows, bytes with accounting), kernel log |

## Setup
See [installation](../installation.md#3-nftables-one-time-privileged-setup). In short: install `nftables`
(and optionally `conntrack`), copy the helper to `/usr/local/sbin/octoshield-helper` as root, add a
one-line sudoers entry for that single path, optionally enable `octoshield-restore.service`.

For conntrack byte counts: `echo net.netfilter.nf_conntrack_acct=1 | sudo tee /etc/sysctl.d/90-octoshield-acct.conf && sudo sysctl --system`.

## Helper commands
`version`, `render`, `check`, `apply`, `confirm`, `rollback`, `show`, `counters`, `conntrack`, `log`,
`maintenance`, `end-maintenance`, `remove`, `boot`. See the docstring at the top of
`octoprint_octoshield/firewall/helper/octoshield_helper.py`.

## Ruleset preview
Policies → **Preview** shows the exact ruleset text before anything is applied.
