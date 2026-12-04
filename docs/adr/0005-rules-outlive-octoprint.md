# ADR 0005: Rules outlive OctoPrint; removal is deliberate

**Status:** accepted (0.1.0)

## Decision
Rules live in the firewall and stay when OctoPrint stops, crashes, is disabled or uninstalled. A boot unit
can reload nftables rules after a reboot. Removing them requires typing `remove octoshield` (UI, API or
helper). Maintenance windows expire in the firewall (nftables timeouts) or at OctoPrint's next start
(UniFi).

## Consequences
Uninstalling does not silently drop protection. The recovery guide documents manual cleanup.
