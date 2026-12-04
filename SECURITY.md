# Security Policy

## Reporting a vulnerability

Please report security problems **privately** through
[GitHub security advisories](https://github.com/maxhayim/OctoPrint-OctoShield/security/advisories/new),
not as a public issue. Include the OctoShield version, the provider you use and steps to reproduce.
Do not include real credentials or public addresses.

You can expect an acknowledgement within 7 days. Fixes for confirmed issues are released as soon as
practical, with credit unless you prefer otherwise.

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Security design

### Privilege separation
OctoPrint and OctoShield run as an unprivileged user. Only the nftables provider needs root, and only
through a small, self-contained helper:

* The administrator copies it to a root-owned path (`/usr/local/sbin/octoshield-helper`, mode 0755) and
  allows exactly that file with a sudoers rule (`NOPASSWD` for that single command). OctoShield prints these
  commands and never runs them, never edits sudoers and never installs services.
* The helper uses only the Python standard library and runs with `python3 -I`, so root never imports code
  from OctoPrint's user-writable virtualenv.
* The helper accepts a small JSON policy, never nft syntax. It validates every field (identifiers, IP
  addresses, MAC addresses, networks, ports, interface names) with strict whole-string checks, and renders
  the ruleset itself.
* It touches only `table inet octoshield`. It never flushes the ruleset or changes another table. Protected
  addresses (this host, the gateway, administrators) cannot be declared as printers, and a default route
  cannot be declared as a "local network".
* OctoShield checks that the installed helper's SHA-256 matches the bundled copy and warns if not.

### Web interface and API
* Every API route needs a logged-in user plus one of nine OctoShield permissions. Applying, removing and
  security settings are admin-only by default.
* All state-changing requests are CSRF-protected (OctoPrint's double-submit token).
* Firewall changes need a fresh preview token bound to the exact policy hash, plus explicit approval.
  Per-user rate limits apply to sensitive actions.

### Credentials
* API keys, passwords and webhook secrets are stored only in OctoPrint's settings file. The browser gets a
  placeholder. Saving the placeholder keeps the stored value.
* Secrets are removed from diagnostics, ordinary exports and logs (with pattern-based redaction as a second
  line of defence).
* UniFi TLS certificates are verified by default. For a self-signed console you can supply its CA
  certificate. Disabling verification is possible but is flagged in the interface.

### Outbound connections
* Provider and alert URLs pass an SSRF guard: http/https only, no embedded credentials, no loopback,
  link-local, cloud-metadata or multicast addresses. Provider URLs must resolve only to private addresses
  unless you approve the host. Redirects are not followed.
* Webhook, MQTT and e-mail alert channels are off by default.

### What OctoShield will never do
ARP spoofing, DNS poisoning, TLS interception, certificate manipulation, printer firmware modification,
bypassing printer authentication, port scanning, or blocking a device automatically.

### Limits worth knowing
* A firewall can only filter traffic that passes through it. If a printer can reach the internet another
  way (a second Wi-Fi network, a cellular module, a direct route), OctoShield cannot stop it. The status
  engine reports "path not observed" when it cannot see the printer's traffic crossing the rules.
* Domain blocking with nftables resolves names to addresses when the policy is applied. CDNs change
  addresses, so prefer Strict Mode allowlists over Privacy Mode blocklists for strong guarantees.
