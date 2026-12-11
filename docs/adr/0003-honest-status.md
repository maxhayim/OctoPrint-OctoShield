# ADR 0003: Status claims only what was checked

**Status:** accepted (0.1.0)

## Decision
One pure function decides status. "Blocking — Verified" needs a reachable real provider, Strict Mode, the
exact approved policy on the firewall, the printer's traffic observed crossing the rules, IPv6 covered and a
fresh check. Anything missing downgrades the status and lists the reason. Unmeasured bytes are "unknown",
never zero. Simulation is always "Simulation Mode".

## Consequences
Users will often see "Unverified" at first (for example before the printer has sent any traffic). That is
correct and is explained in the interface. An exhaustive test enumerates input combinations to prove that
Verified is unreachable otherwise.
