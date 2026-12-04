# ADR 0002: A narrow, self-contained root helper for nftables

**Status:** accepted (0.1.0)

## Context
nftables needs root. OctoPrint must stay unprivileged, and its virtualenv is user-writable.

## Decision
A single standard-library Python file, copied by the administrator to `/usr/local/sbin/octoshield-helper`
(root-owned) and allowed through one sudoers line. It accepts a JSON policy (never nft syntax), validates
every field with whole-string checks, renders the ruleset itself, touches only `table inet octoshield`, and
keeps its state in root-only `/etc/octoshield`. OctoShield prints the setup commands and never runs them.
The installed copy's hash is compared to the bundled one.

## Consequences
One manual setup step, and one more after each update. In exchange, a compromise of OctoPrint can at most
change OctoShield's own table within the validated policy language.
