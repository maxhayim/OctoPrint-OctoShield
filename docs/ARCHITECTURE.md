# Architecture

```
octoprint_octoshield/
├── plugin.py              OctoPrint mixins, permissions, settings masking/validation, events
├── api/routes.py          Blueprint API (permission + CSRF + rate limit on every change)
├── service.py             Owns the database, alerts and manager; one background thread
├── settings.py            Defaults, printer normalisation and validation
├── security.py            Validators, secret masking/redaction, SSRF guard, rate limiter
├── database.py            SQLite (WAL), migrations, retention, backup/staged restore
├── firewall/
│   ├── manager.py         preview → approve → apply → verify; rollback, deferral, maintenance, recovery
│   ├── policy.py          Settings → provider-neutral policy document (+ hash)
│   ├── verification.py    The only place that decides what status is claimed
│   ├── helper/octoshield_helper.py   Root helper (stdlib only): validate, render, apply nftables
│   └── providers/         nftables, unifi, manual, simulated (+ planned placeholders)
├── monitoring/            Parsers (kernel log, conntrack, dnsmasq), collector, syslog receiver
├── intelligence/          Local/external classification, offline GeoIP/ASN
├── devices/               Passive-first discovery, ecosystem hints
├── notifications/         Alert dedupe/rate limit; webhook, MQTT, e-mail channels
├── reports/               CSV (formula-safe), JSON, printable HTML
├── workers/               (documentation only: the background loop lives in service.py)
├── static/, templates/    Tab, settings (18 sections), wizard (13 steps)
└── data/                  octoshield-restore.service (boot persistence unit)
```

## The policy pipeline

1. **Build.** `policy.build()` turns settings into a provider-neutral document: printers (IPv4, IPv6, MAC,
   mode), LAN networks, protected addresses, allow/block lists. Privacy-mode domains are resolved to
   *external* addresses only (a DNS answer can never cause a LAN address to be blocked). The document gets a
   SHA-256 hash, and a generation-independent hash used for approvals.
2. **Preview.** The provider renders what it would do (nftables ruleset text, or the UniFi policy
   create/update/delete plan). The manager returns a single-use token bound to the hash, valid for 15
   minutes.
3. **Approve and apply.** `apply` needs the token *and* `acknowledged: true`. If the policy changed since the
   preview, it is refused. While a print is running the change is stored and applied when the print ends
   (`PRINT_DONE`, `PRINT_FAILED`, `PRINT_CANCELLED`), but only if the policy still has the approved hash.
   Otherwise it is discarded and the user is told.
4. **Provider apply.** nftables: the helper runs `nft -c` first, then replaces `table inet octoshield` in
   one atomic transaction and persists it to `/etc/octoshield`. UniFi: create/update/delete only the
   policies OctoShield owns (marked in their description), order ALLOW exceptions before BLOCK, and on any
   failure undo exactly the steps already done.
5. **Confirmation window (optional).** nftables arms a detached root watcher that restores the previous
   ruleset unless confirmed. Other providers use an OctoPrint-side timer, persisted in the database, so it
   also fires after a restart.
6. **Verify.** nftables: the table's marker hash, rule counters showing the printer's traffic hit the rules,
   MAC matching for IPv6. UniFi: our policies exist and match, the printer is a known client. Results feed
   the status engine.

## Status engine

`verification.printer_status()` is pure and exhaustively tested. "Protected — Verified" needs a real,
reachable provider (contacted since OctoPrint started), Strict Mode, a matching policy, an observed
enforcement path, IPv6 covered and a check younger than `protection.stale_minutes`. Simulation always
reports Simulation Mode. Manual is at best Unverified.

## nftables ruleset shape

```
table inet octoshield {
  chain meta     { comment "octoshield owner=<install id> gen=<n> hash=<sha256>" }
  set lan4/lan6, maint_* (timeout flag)
  chain forward  { type filter hook forward priority -5; ...dispatch by MAC, then by IPv4/IPv6 source... }
  chain input    { type filter hook input  priority -5; ...printer → this host... }
  chain out_<id> / local_<id> / in_<id> / host_<id>
}
```

* Dispatch by `ether saddr` catches every IPv6 address the printer invents (SLAAC, privacy addresses).
* Rate-limited `log` rules never carry a verdict (a rate-limited drop would let excess packets through).
* DNS is restricted to approved resolvers in both families with one family-neutral rule.
* Priority -5 runs before the default filter chains. A drop here is final, whatever other tables accept.

## Monitoring sources

| Source | What it gives | Bytes |
|---|---|---|
| nftables counters | per-rule packets/bytes (allowed, blocked) | measured |
| conntrack (`nf_conntrack_acct=1`) | flows with byte counts | measured |
| conntrack without accounting | flows only | **unknown** |
| kernel log (`OCTOSHIELD` prefix) | blocked/attempted connections | unknown |
| gateway syslog (UniFi etc.) | firewall log lines | unknown |
| dnsmasq log | names for addresses | — |

Unmeasured bytes are stored as `NULL` and shown as "unknown".

## Threads and state

One daemon thread (5-second tick): maintenance expiry and restart recovery, collection every
`monitoring.interval` seconds, verification every `protection.verify_interval`, hourly cleanup. Firewall
operations hold one lock. Persistent state (applied policy, pending change, confirmation deadline,
maintenance windows) lives in SQLite, so a restart resumes exactly where it stopped.
