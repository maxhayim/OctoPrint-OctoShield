# UniFi provider

**Status: implemented, tested against a mocked API only.** Not yet run against a real UniFi Cloud Gateway
Ultra. Please report results with the [provider report](../../.github/ISSUE_TEMPLATE/firewall_provider_report.yml) form.

## Requirements
* A UniFi gateway with the **zone-based firewall** (Cloud Gateway Ultra, Cloud Gateway Max, Dream Machine
  family, …) on a Network application version that offers the **Integration API**.
* An API key created **locally** on the console: *Settings → Control Plane → Integrations*. No Ubiquiti
  cloud account is involved, and OctoShield talks only to the console on your LAN.
* The printer's **MAC address** (OctoShield matches printers by MAC, which covers IPv4 and IPv6 and survives
  address changes).

## Connection settings
* **URL**: `https://<console LAN IP>`. Must be a private address (SSRF guard). Redirects are not followed.
* **Base path**: `/proxy/network/integration` (default).
* **Site**: `default` unless you use several.
* **Zones**: names of the internal and external zones (default `Internal` / `External`).
* **TLS**: certificates are verified. Consoles use self-signed certificates. Save the console's certificate
  to a file on the OctoPrint host and enter its path. Turning verification off is possible and shows a
  warning.

## What OctoShield creates
Policies named `OctoShield <printer> <purpose>` with `octoshield owner=<install id> …` in the description:

| Mode | Policies |
|---|---|
| Strict | `ALLOW` per external exception (ordered first), then `BLOCK` printer MAC → External zone, IPv4+IPv6 |
| Privacy | `BLOCK` printer MAC → listed domains (native domain filter) and/or listed addresses |
| Restrict LAN | `ALLOW` to listed local services, then `BLOCK` printer → Internal zone |

Only policies carrying OctoShield's owner marker are ever updated or deleted. Applies are diffs: unchanged
policies are left alone. If any step fails, the steps already done are undone in reverse.

## Verification
Each check confirms the expected policies exist and match (fields that matter: action, source, destination,
IP version), flags any edited in the console ("Changed outside OctoShield"), and that the printer is a
known, online client. The path counts as observed when the client is seen behind the gateway.

## Maintenance
OctoShield disables the printer's BLOCK policies and re-enables them when the window ends. UniFi has no
timed rules, so expiry depends on OctoPrint: if OctoPrint is down at the deadline, the policies are
re-enabled at its next start. Destination-limited windows are not supported on UniFi.

## Monitoring
The Integration API has no per-client traffic counters. Enable *Settings → OctoShield → Network
Discovery → Gateway syslog receiver*, allow the gateway's address, and set the console's remote syslog
(SIEM) server to the OctoPrint host on that port. Enable logging on OctoShield policies to see blocked
attempts. Bytes are shown as "unknown".

Syslog over UDP is unauthenticated. OctoShield only accepts datagrams from the listed source addresses,
but a device on your network can fake a source address, so syslog entries are informative only and never
count towards a Verified status.
