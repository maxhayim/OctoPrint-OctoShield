# ADR 0006: No shipped vendor endpoint lists

**Status:** accepted (0.1.0)

## Decision
OctoShield does not ship allow/block lists of printer vendor domains. Users build lists from observed traffic
in Monitor Mode. Ecosystem detection only labels devices ("inferred"/"announced").

## Consequences
More work up front, but no false confidence from stale lists and no broken printers after vendor changes.
