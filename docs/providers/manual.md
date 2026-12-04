# Manual provider

**Status: implemented.** For firewalls OctoShield cannot manage (OpenWrt, pfSense, OPNsense, MikroTik,
iptables-based routers, anything else).

OctoShield generates the rules for your policy in one of these formats: **nftables**, **iptables**
(`iptables`/`ip6tables` commands), **OpenWrt** (`uci` firewall rules) or **plain text** (a human-readable
rule list to translate by hand). You copy them to your firewall yourself.

Because OctoShield cannot read your firewall:

* status stays **Unprotected** until you put the rules in place and then **Apply** in OctoShield, where the
  approval reads "I have put these rules into my firewall myself". After that it is at best
  **Protected — Unverified** (Strict) or **Partially Protected** (Privacy). It can never be Verified;
* drift, maintenance expiry and rollback are your firewall's job. Maintenance windows are reminders only.

Review generated rules before applying them. They assume the firewall sees the printer's real addresses
(no NAT between printer and firewall).
