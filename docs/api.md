# HTTP API

All routes live under `/plugin/octoshield/` and need a logged-in OctoPrint user (session or API key).
Requests that change state and use a browser session must send OctoPrint's CSRF token in the
`X-CSRF-Token` header. Requests made with an API key are exempt, as everywhere in OctoPrint.

Each route checks one or more OctoShield permissions (Settings → Access Control). "A ; B" means both are
needed. "A, B" means either is enough.

| Permission | Default group | Purpose |
|---|---|---|
| `VIEW` | Users | Overview and status |
| `LOGS` | Admins | Network activity, alerts, policy history |
| `DEVICES` | Admins | Discovery and printer list |
| `PROVIDERS` | Admins | Provider configuration and tests |
| `POLICIES` | Admins | Preview policies, change protection fields |
| `APPLY` | Admins | Apply, confirm, roll back, remove (dangerous) |
| `MAINTENANCE` | Admins | Start and end maintenance windows |
| `EXPORT` | Admins | Reports and database backups |
| `SECURITY` | Admins | Diagnostics, restore, alert tests, removal (dangerous) |

## Routes

| Method | Path | Permission | Body / query |
|---|---|---|---|
| GET | `/overview` | VIEW | `hours` |
| GET | `/providers` | VIEW | — |
| POST | `/provider/test` | PROVIDERS | — (tests the saved provider) |
| GET | `/suggestions` | PROVIDERS, DEVICES | — (LAN networks and protected addresses suggested from this host) |
| GET | `/activity` | LOGS | `since`, `printer`, `scope` (local/external/unknown), `action` (observed/allowed/attempted/blocked), `country`, `search`, `limit` ≤ 1000, `offset` |
| GET | `/stats` | LOGS | `hours` |
| GET | `/alerts` | LOGS | `limit`, `all` |
| POST | `/alerts/ack` | LOGS | — |
| POST | `/alerts/test` | SECURITY | — |
| GET | `/devices` | DEVICES | — |
| POST | `/discover` | DEVICES | — (passive sources plus one mDNS query and one SSDP search) |
| POST | `/devices/dismiss` | DEVICES | `{"key", "dismissed"}` |
| POST | `/printers` | DEVICES (+ POLICIES to change protection fields) | printer object |
| DELETE | `/printers/<id>` | DEVICES ; POLICIES | — |
| POST | `/policy/preview` | POLICIES | — → `{"token", "hash", "preview", "warnings", ...}` |
| POST | `/policy/apply` | APPLY | `{"token", "acknowledged": true, "dry_run", "confirm_timeout" (30–3600), "allow_while_printing"}` |
| POST | `/policy/confirm` | APPLY | — |
| POST | `/policy/rollback` | APPLY | `{"history_id"}` (omit for the previous policy) |
| POST | `/policy/verify` | VIEW | — |
| GET | `/policy/history` | LOGS | `limit` |
| POST | `/policy/remove` | APPLY ; SECURITY | `{"phrase": "remove octoshield"}` |
| POST | `/maintenance/start` | MAINTENANCE | `{"printer", "minutes", "destinations": [ip, ...]}` |
| POST | `/maintenance/end` | MAINTENANCE | `{"printer"}` |
| GET | `/export` | EXPORT ; LOGS | `format` (json/csv/html), `days` ≤ 365 |
| GET | `/db/backup` | EXPORT ; SECURITY | — (SQLite file) |
| POST | `/db/restore` | SECURITY | multipart `file` (staged; applied at next start) |
| GET | `/diagnostics` | SECURITY, PROVIDERS | — |
| GET | `/diagnostics/report` | SECURITY | — (redacted JSON) |

Errors are JSON: `{"error": "..."}` with 400 (invalid input), 403 (permission), 409 (conflict, such as a
stale preview), 429 (rate limit) or 502 (provider error).

## Applying a policy from a script

```bash
H="X-Api-Key: $OCTOPRINT_API_KEY"
TOKEN=$(curl -s -X POST -H "$H" http://octoprint.local/plugin/octoshield/policy/preview | jq -r .token)
curl -s -X POST -H "$H" -H 'Content-Type: application/json' \
  -d "{\"token\":\"$TOKEN\",\"acknowledged\":true,\"confirm_timeout\":120}" \
  http://octoprint.local/plugin/octoshield/policy/apply
curl -s -X POST -H "$H" http://octoprint.local/plugin/octoshield/policy/confirm
```

## Plugin messages (socket)

`{"type": "alert" | "status" | "activity" | "policy" | "maintenance" | "settings_error", "data": {...}}`
