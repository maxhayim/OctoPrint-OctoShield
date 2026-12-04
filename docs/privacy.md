# Privacy

OctoShield is built to reduce what your printers share, so it does not share anything itself.

* **No telemetry, analytics, accounts, advertising or cloud services.** OctoShield makes no connection
  unless you configure one.
* **Connections it can make, all configured by you:** your firewall provider (UniFi console on your
  LAN), DNS lookups for domains you list, and the alert channels you enable (webhook, MQTT, e-mail are off
  by default).
* **Discovery is local and gentle:** the neighbour table, DHCP lease files, one mDNS query and one SSDP
  search on the local network, and passive listening for Bambu Lab announcements. No port scans, no probing
  of printers' services, no login attempts.
* **GeoIP is offline:** lookups use a database file on your disk. Addresses are never sent anywhere.
* **What is stored** (SQLite in OctoPrint's data folder): per-printer connection records (addresses, ports,
  names, countries, byte counts when measured), devices seen, alerts, policy history and an audit log of who
  changed what. Defaults: 30 days, 200 MB maximum.
* **Credentials** stay in OctoPrint's settings file, never reach the browser, logs, diagnostics or reports.
* **Diagnostics reports** are redacted. Review them before posting publicly anyway. They contain your
  private addresses and printer names.
* **Uninstalling** OctoShield leaves firewall rules in place on purpose (see [recovery](recovery.md)).
  Delete the data folder `~/.octoprint/data/octoshield/` to remove stored history.
