# Configuration

Settings → OctoShield has 18 sections: General, Printers, Network Discovery, Firewall Providers, Protection
Modes, Firewall Policies, Allowlist, Blocklist, DNS Monitoring, GeoIP, Maintenance, Alerts, Logging, Data
Retention, Security, Diagnostics, Advanced and About. The setup wizard fills in the important ones.

## Network
* **LAN networks**: what counts as "local". Suggested from this host's interfaces. A default route
  (`0.0.0.0/0`, `::/0`) is refused.
* **Protected addresses**: this host, the gateway and administrator machines. They can never be declared as
  printers, so a typo cannot cut you off.

## Printers
Each printer has a name, ecosystem (a hint only), connection (network or USB), IPv4 and IPv6 addresses,
**MAC address** (strongly recommended: it is how IPv6 and changing addresses are matched), mode, and:

* **Restrict LAN**: the printer may only reach the local services you list (plus DHCP, approved DNS and
  replies to connections made *to* it).
* **Local services**: `address [tcp|udp] [ports]`, for example `192.168.1.20 tcp 8883` for a local MQTT broker.
* **External exceptions** (Strict): destinations still allowed, for example a firmware server you trust.
* **Blocked destinations / domains** (Privacy).
* **DNS servers**: in Strict Mode with Restrict LAN, DNS only to these (blocks DNS-over-TLS on 853 elsewhere).

Global allowlist/blocklist entries are merged into every printer.

## Protection modes
See the README table. Changing a mode never takes effect until you preview and apply.

## Isolated network mode

If the printer sits on a VLAN or network with **no route to the internet**, there is nothing for OctoShield
to block. Choose topology "It has no internet route" in the wizard and keep the printer in Monitor Mode:

* OctoShield will report **Monitoring Only**, which is accurate: the isolation comes from your network
  design, not from OctoShield.
* Check the isolation yourself: from a machine on that VLAN, `ping 1.1.1.1` and `curl https://example.com`
  must fail. Check IPv6 too (`ping -6 2606:4700:4700::1111`). IPv6 router advertisements often give
  "isolated" networks a route anyway.
* If OctoPrint itself is on the isolated network, OctoShield's own features keep working. Nothing in
  OctoShield needs the internet.

## Maintenance
Default 30 minutes, maximum 240. Optionally restrict the window to listed destination addresses. With
nftables the window is a kernel timeout and closes even if OctoPrint is stopped. With UniFi, OctoPrint
re-enables the policies when the window ends (or at its next start, if it was down).

## Monitoring
* **Interval**: how often counters/conntrack/logs are read (default 30 s).
* **Gateway syslog receiver**: off by default. When enabled it listens on an unprivileged UDP port
  (default 5514) and accepts lines **only** from the listed source addresses. Point your gateway's remote
  syslog there.
* **DNS log**: path to a dnsmasq query log (`log-queries` enabled) to name destinations.
* **GeoIP**: path to MaxMind-format `.mmdb` files you downloaded. Lookups are local. No database is shipped.

## Alerts
New destination, blocked attempt, unexpected external connection in Strict Mode, policy drift, provider
unreachable, IPv6 not covered, address change, maintenance started/expired. Deduplicated (default 60 min)
and rate-limited (default 20/hour). Outbound channels (webhook with HMAC signature, MQTT with optional
Home Assistant discovery, e-mail) are off by default and their URLs pass the SSRF guard.

## Data retention
Observations are kept 30 days by default, the database is capped at 200 MB (oldest data removed first),
and the audit log is kept longer. Backups can be downloaded. A restore is staged and applied at the next
OctoPrint start.

## Security
* **Approved destinations**: hosts outside the private ranges that provider or alert URLs may use.
* **API rate limit**: 5 requests/second per user with a burst of 30, for actions that change things.
* Whether changes wait for the end of a print (Protection: default yes) and the default confirmation
  window for nftables applies (Firewall Providers: 90 seconds).
