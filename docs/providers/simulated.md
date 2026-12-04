# Simulated provider

**For trying the interface only. It enforces nothing.**

* Every printer shows **Simulation Mode**, never "protected", and the dashboard shows a banner.
* Network activity is **invented**: destinations use the reserved documentation ranges (`198.51.100.0/24`,
  `203.0.113.0/24`, `2001:db8::/32`) and `example.com` names, so it cannot be mistaken for real traffic.
* Preview, apply, rollback, maintenance and history behave like a real provider, which makes it useful for
  learning the workflow and for automated tests.

Switch to a real provider before relying on OctoShield.
