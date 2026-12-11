# Installation

## 1. Install the plugin

OctoPrint → **Settings → Plugin Manager → Get More… → … from URL**:

```
https://github.com/maxhayim/OctoPrint-OctoShield/archive/main.zip
```

or, for a release, the wheel URL from the release page (check it against `SHA256SUMS.txt`). Restart
OctoPrint. The setup wizard opens on the next page load.

Optional libraries (in OctoPrint's virtualenv, OctoPi path shown):

```bash
~/oprint/bin/pip install maxminddb    # offline GeoIP / ASN
~/oprint/bin/pip install paho-mqtt    # MQTT / Home Assistant alerts
```

## 2. Choose where enforcement happens

| Your network | Provider | What you need |
|---|---|---|
| You have a **UniFi** gateway with the zone-based firewall (recommended) | **UniFi** | An API key (Settings → Control Plane → Integrations on the console). See [providers/unifi.md](providers/unifi.md) |
| Another firewall (OpenWrt, pfSense, …) (recommended) | **Manual** | Copy generated rules into it. See [providers/manual.md](providers/manual.md) |
| The Pi **already is** the only gateway of an isolated printer network (advanced) | **nftables** | Step 3 below. Not recommended otherwise |
| Just looking | **Simulated** or none | Nothing |

Monitor Mode works with any of them.

## 3. nftables: one-time privileged setup

> [!WARNING]
> This is an advanced setup. It gives the OctoPrint user permission to run one root program, and it only
> works if the Pi routes the printer's traffic. **Do not turn the Pi that runs your printer into a router
> just to use OctoShield**: a router exposed to your network needs its own hardening (input firewall,
> updates, no unneeded services), and a mistake affects both the printer and the network. Prefer a
> dedicated router or firewall (UniFi or Manual above). Every OctoPrint plugin runs in the same process as
> OctoShield, so any plugin could use the helper; install only plugins you trust.

OctoPrint runs unprivileged and must stay that way. OctoShield uses a small root helper that you install
yourself. The wizard and **Diagnostics** show these commands with your actual paths and user. OctoShield
never runs them for you.

```bash
# packages
sudo apt-get install -y nftables conntrack

# the helper: a root-owned copy of the file bundled with the plugin
sudo install -o root -g root -m 0755 \
  ~/oprint/lib/python3*/site-packages/octoprint_octoshield/firewall/helper/octoshield_helper.py \
  /usr/local/sbin/octoshield-helper

# allow exactly that one command, without a password, for the OctoPrint user (here: pi)
echo 'pi ALL=(root) NOPASSWD: /usr/local/sbin/octoshield-helper' | sudo tee /etc/sudoers.d/octoshield
sudo chmod 0440 /etc/sudoers.d/octoshield && sudo visudo -cf /etc/sudoers.d/octoshield

# optional: reload the rules after a reboot
sudo install -o root -g root -m 0644 \
  ~/oprint/lib/python3*/site-packages/octoprint_octoshield/data/octoshield-restore.service \
  /etc/systemd/system/octoshield-restore.service
sudo systemctl daemon-reload && sudo systemctl enable octoshield-restore.service
```

Check it: `sudo -n /usr/local/sbin/octoshield-helper version` prints JSON. Then **Settings → OctoShield →
Firewall Providers → Test**.

The OctoPrint host must forward the printer's traffic (it is the printer's gateway):

```bash
echo 'net.ipv4.ip_forward=1' | sudo tee /etc/sysctl.d/90-octoshield-forward.conf
echo 'net.ipv6.conf.all.forwarding=1' | sudo tee -a /etc/sysctl.d/90-octoshield-forward.conf
sudo sysctl --system
```

Plus addressing (DHCP) and NAT for the printer's network, which depend on your setup and are not managed
by OctoShield.

**After every OctoShield update**, run the `install … octoshield-helper` command again. Diagnostics warns
when the installed helper differs from the bundled one.

## 4. Run the wizard

The 13 steps: Introduction, Network topology, Firewall provider, Connect and test, Find printers, Confirm
identity, Protection mode, Local services, Policy preview, Approval, Apply and verify, Recovery, Done.
Start with **Monitor Mode**, watch the Network activity tab for a few days of normal use, then build a Strict
Mode allowlist from what you saw.

## Uninstall

Uninstalling the plugin **does not remove firewall rules**. That is deliberate: protection must not vanish
because OctoPrint was reinstalled. To remove everything, first use
**Policies → "Remove all OctoShield rules"** (type `remove octoshield`), then uninstall, then follow
[recovery → full cleanup](recovery.md#full-cleanup).
