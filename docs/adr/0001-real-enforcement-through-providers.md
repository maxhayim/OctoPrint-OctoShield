# ADR 0001: Real enforcement only, through firewall providers

**Status:** accepted (0.1.0)

## Context
A plugin on the OctoPrint host could try to control printer traffic by intercepting it (ARP spoofing, DNS
poisoning, TLS interception). Those techniques are unreliable, can break the network, interfere with devices
the user may not control, and would make security claims untrustworthy.

## Decision
OctoShield only enforces through firewalls the administrator controls, via providers: nftables on the
OctoPrint host when it is the printer's gateway, and UniFi through its official API. Anything else is
Manual (generated rules) or Planned. The Simulated provider exists for demonstration and is always labelled.

## Consequences
Users without a supported firewall get monitoring and generated rules, not enforcement. Every claim of
protection can be traced to a concrete rule on a concrete device.
