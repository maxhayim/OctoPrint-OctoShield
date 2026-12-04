# ADR 0004: Preview, explicit approval, deferral while printing

**Status:** accepted (0.1.0)

## Decision
Nothing reaches a firewall without a preview token bound to the policy hash plus explicit approval. Changes
requested during a print wait for the print to end and are discarded if the policy changed meanwhile. An
optional confirmation window rolls back automatically, enforced by a root process for nftables. Every apply
is recorded with its full policy for rollback.

## Consequences
Slightly more clicks. No surprise changes mid-print. Scripts must call preview then apply.
