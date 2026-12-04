# USB printers

A printer connected to OctoPrint over USB/serial has no network connection of its own. All network traffic is
OctoPrint's (or the host's), so there is nothing printer-specific to firewall. OctoShield lists USB printers
for completeness and shows **Not applicable (USB printer)**.

To restrict what *the OctoPrint host* reaches, use the host's own firewall. OctoShield's rules deliberately
never match the host, so you cannot lock yourself out of OctoPrint.
