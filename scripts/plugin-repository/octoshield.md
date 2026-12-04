---
# DRAFT for a pull request to https://github.com/OctoPrint/plugins.octoprint.org (_plugins/octoshield.md).
# Not submitted. Check every field against the repository's current template before submitting, and do not
# submit until you are happy with the hardware testing so far. Real screenshots from a Raspberry Pi 4 are in
# docs/screenshots/ (no provider configured, so counts are zero); add them per the template if wanted.
layout: plugin

id: octoshield
title: OctoShield
description: Monitor. Protect. Control. Network security, firewall management and privacy auditing for 3D printers.
authors:
- Max Hayim
license: AGPL-3.0-or-later

date: 2026-12-03

homepage: https://maxhayim.github.io/OctoPrint-OctoShield/
source: https://github.com/maxhayim/OctoPrint-OctoShield
archive: https://github.com/maxhayim/OctoPrint-OctoShield/archive/main.zip

tags:
- security
- network
- firewall
- privacy
- nftables
- unifi
- monitoring

compatibility:
  octoprint:
  - ">=2.0.0"
  os:
  - linux
  python: ">=3.9,<4"

# Disclosure: this plugin was developed with substantial help from an AI coding assistant.
# Use the repository's official attribute for this if one exists at submission time.
attributes:
- ai-developed

featuredimage: /assets/img/plugins/octoshield/logo.png
---

OctoShield shows which services each of your network-connected 3D printers contacts, and blocks what you do not
want them to contact, with real rules on a firewall you control: Linux nftables on the OctoPrint host (when it is
the printer's gateway) or a UniFi gateway through its local Integration API. Rules for other firewalls can be
generated for you to apply.

* Monitor, Privacy and Strict modes per printer, time-limited Maintenance Mode for firmware updates.
* Preview, explicit approval, atomic apply, verification and rollback. Nothing changes during a print.
* Status that never over-claims: "Protected — Verified" only when the firewall provably holds the policy.
* No cloud, accounts or telemetry. Outbound alert channels are off by default.

**Hardware status:** runs on a Raspberry Pi 4 with OctoPrint 2.0.2; not yet tested on real firewall hardware or with network-connected printers. Start in Monitor Mode.
