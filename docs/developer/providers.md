# Adding a provider

1. Subclass `firewall/providers/base.Provider` in `firewall/providers/<name>.py`. Set `key`, `name`,
   `description` and `capabilities()` (keys in `CAPABILITY_KEYS`: be honest, use strings like
   "resolved to addresses" when support is partial).
2. Implement `test_connection`, `preview(desired)`, `apply(desired, confirm_timeout)`, `rollback(snapshot)`,
   `verify(desired)` → `{printer_id: {"policy_match", "path_observed", "ipv6", "details"}}`, `remove_all`,
   `start_maintenance` / `end_maintenance`, and optionally `discover_devices` and `collect`.
3. Rules:
   * Only touch objects you created, and mark them with the owner (`desired.doc["owner"]`).
   * Apply atomically, or undo completed steps on failure.
   * `verify` returns `None`/`False` when you cannot know. Never guess `True`.
   * Validate every URL with `security.validate_provider_url`. Never follow redirects. Never log secrets.
4. Register it in `firewall/providers/__init__.py` (move it out of `PLANNED`).
5. Add unit tests with a mocked API (see `tests/unit/test_unifi.py`) and document it in `docs/providers/`.
