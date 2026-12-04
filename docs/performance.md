# Performance

OctoShield is designed for a Raspberry Pi running OctoPrint during prints.

* **One background thread** waking every 5 seconds. Real work only happens at the configured intervals:
  collection every 30 s, verification every 5 min, cleanup hourly.
* **Firewall cost:** a few rules per printer in a dedicated table, evaluated only for packets from or to
  printers (dispatch by MAC/address first). Logging is rate-limited (default 10 lines/minute per log rule, burst 5).
* **Database:** SQLite in WAL mode. Observations are aggregated per minute, per printer and destination
  (upserts), so a chatty printer does not create a row per packet. Retention and a size cap keep it bounded.
* **No printer impact:** firewall changes wait until the print finishes, and OctoShield never talks to the
  printer itself.
* **UI:** the overview refreshes every 30 s only while the tab is open. Activity is paginated server-side.

These are design properties, not benchmarks. Numbers from a Raspberry Pi 4 are still to be measured on real
hardware.
