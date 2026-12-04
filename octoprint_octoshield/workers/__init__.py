"""Background work runs in a single daemon thread owned by ``service.OctoShieldService`` (see ``_loop``):
expiry and restart recovery (``FirewallManager.tick``), traffic collection, periodic verification and
hourly database cleanup. No separate worker processes are used."""
