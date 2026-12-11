# Recovery

Firewall rules live in the firewall, not in OctoPrint. They keep working if OctoPrint stops, crashes or is
uninstalled, so recovering never depends on OctoPrint being up. **Before using Strict Mode, make sure you
can reach the firewall without going through a protected printer path**, for example SSH to the OctoPrint
host from a protected address, or the UniFi console from your admin machine.

Protected addresses (this host, the gateway, administrators) can never be printers, and rules only match
traffic from or to the printers you configured. That lowers the risk of locking yourself out, but a
mistyped address or a printer sharing an address with something else can still cut off access.

## Undo the last change

* **In OctoShield:** Policies → **Roll back** restores the previous applied policy. History lets you restore
  any earlier one.
* **Confirmation window:** if you applied with a confirmation window and did not confirm, the previous
  policy comes back on its own. nftables does this in a root process outside OctoPrint. An unconfirmed
  change is also dropped at the next boot.

## nftables, from a shell on the OctoPrint host

```bash
sudo /usr/local/sbin/octoshield-helper rollback                 # previous ruleset
sudo /usr/local/sbin/octoshield-helper show | head              # what is loaded
echo '{"printer":"myprinter","seconds":1800}' | sudo /usr/local/sbin/octoshield-helper maintenance
echo '{"confirm":"remove octoshield"}' | sudo /usr/local/sbin/octoshield-helper remove
```

Emergency, without the helper (removes only OctoShield's table, nothing else):

```bash
sudo nft delete table inet octoshield
```

State files live in `/etc/octoshield/` (root-only): the applied ruleset (`octoshield.nft`), the previous one,
the policy, maintenance windows. `remove` keeps timestamped copies.

### After a reboot
Without `octoshield-restore.service` the kernel starts with no OctoShield table, so **printers are
unprotected until you apply again**. OctoShield reports this as a Configuration Error with a policy-drift
alert. It does not re-apply silently. With the unit enabled
([installation](installation.md#3-nftables-one-time-privileged-setup)), the last *confirmed* ruleset and
unexpired maintenance windows are loaded at boot, after `nftables.service`.

## UniFi

All OctoShield policies are named `OctoShield …` and carry `octoshield owner=…` in their description.
In the console's zone-based firewall policy list, search for "OctoShield", then disable or delete those
policies. OctoShield changes nothing else on the console. When it places its own ALLOW exceptions ahead of
its BLOCK policies, other policies keep their relative order.

## Full cleanup

1. OctoShield → Policies → **Remove all OctoShield rules** (or the shell/console steps above).
2. Uninstall the plugin in the Plugin Manager.
3. nftables host:
   ```bash
   sudo systemctl disable --now octoshield-restore.service 2>/dev/null
   sudo rm -f /etc/systemd/system/octoshield-restore.service /usr/local/sbin/octoshield-helper
   sudo rm -f /etc/sudoers.d/octoshield /etc/sysctl.d/90-octoshield-forward.conf
   sudo rm -rf /etc/octoshield
   sudo systemctl daemon-reload
   ```
4. Data: `rm -rf ~/.octoprint/data/octoshield` (history, audit log).
5. Settings: remove the `octoshield:` block under `plugins:` in `~/.octoprint/config.yaml` (it contains the
   UniFi API key, if you set one). Revoke that key on the console too.
