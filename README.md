<p align="center">
  <img src="assets/logo.svg" alt="OctoShield logo" width="160">
</p>

<h1 align="center">OctoShield</h1>

<p align="center"><strong>Monitor. Protect. Control.</strong><br>
<em>Your printer. Your network. Your data.</em></p>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0-or-later" src="https://img.shields.io/badge/license-AGPL--3.0--or--later-13c100"></a>
  <img alt="OctoPrint 2.0+" src="https://img.shields.io/badge/OctoPrint-2.0%2B-13c100">
  <img alt="Python 3.9+" src="https://img.shields.io/badge/python-3.9%2B-13c100">
  <img alt="Version 0.1.1" src="https://img.shields.io/badge/version-0.1.1-0b3d00">
  <img alt="Runs on Raspberry Pi 4" src="https://img.shields.io/badge/Raspberry%20Pi%204-tested-13c100">
  <img alt="Firewall hardware: not yet tested" src="https://img.shields.io/badge/firewall%20hardware-not%20yet%20tested-orange">
</p>

**Website:** [maxhayim.github.io/OctoPrint-OctoShield](https://maxhayim.github.io/OctoPrint-OctoShield/)

OctoShield is network security, firewall management and privacy auditing for 3D printers, native to
OctoPrint. It shows you what your printers talk to, and blocks what you don't want them to talk to, with
real firewall rules on a firewall you control.

It is a companion to [OctoPTZ](https://github.com/maxhayim/OctoPrint-OctoPTZ) and OctoOptimizer, and works
on its own: neither is required.

> [!IMPORTANT]
> **Hardware testing notice.** OctoShield installs and runs on a Raspberry Pi 4 (OctoPi 1.1.0, Debian 12 arm64, Python 3.11.2, OctoPrint 2.0.2) driving a USB-connected
> Creality Ender-3, with no firewall provider configured. Firewall enforcement is tested with real nftables in
> Linux network namespaces (CI) and against a mocked UniFi Integration API. It has **not yet been tested on
> a real UniFi Cloud Gateway Ultra, an OctoPi acting as a printer's gateway, or a network-connected Bambu
> Lab, Prusa or Creality printer.** Start in
> **Monitor Mode**, keep a way to reach your firewall that does not depend on OctoPrint, and read
> [Recovery](docs/recovery.md) before using Strict Mode. Hardware reports are very welcome:
> [printer report](.github/ISSUE_TEMPLATE/printer_report.yml) ·
> [provider report](.github/ISSUE_TEMPLATE/firewall_provider_report.yml).

---

## Screenshots

Real screenshots from OctoShield 0.1.0 on a Raspberry Pi 4. No firewall provider is configured on that Pi and
its printer is connected by USB, so every count is zero and traffic shows as "unknown" (not measured).

| Overview | Devices | Firewall providers |
|---|---|---|
| ![Overview](docs/screenshots/overview.png) | ![Devices](docs/screenshots/devices.png) | ![Firewall providers](docs/screenshots/firewall-providers.png) |

## What it does

| | |
|---|---|
| **Monitor** | Per-printer connection history (local vs external, destination, port, country/ASN from an offline database, DNS names where your DNS server logs them), new-destination alerts, CSV/JSON/HTML reports. Bytes are shown only when they were actually measured, otherwise "unknown", never 0. |
| **Protect** | Real firewall rules through a **provider**: Linux nftables on the OctoPrint host, or UniFi zone-based firewall policies through the official Integration API. |
| **Control** | Preview every change, approve it explicitly, apply it atomically, verify it, roll it back. Changes wait until the current print ends. Time-limited **Maintenance Mode** for firmware updates. |

### Protection modes

| Mode | Effect |
|---|---|
| **Monitor** | Logs and reports. Blocks nothing. The default, and where everyone should start. |
| **Privacy** | Blocks listed destinations (domains, addresses, networks). Everything else is allowed. |
| **Strict** | Allows local traffic and the exceptions you list; blocks all other internet access, IPv4 and IPv6. |
| **Isolated** | Guidance for printers on a VLAN or network with no internet route (nothing for OctoShield to enforce). See [Isolated network mode](docs/configuration.md#isolated-network-mode). |
| **Maintenance** | Temporary internet access for one printer, for a set time (default 30 min, max 4 h), optionally only to listed destinations. Expires on its own, in the firewall, even if OctoPrint is not running. |

### Honest status

The dashboard reports what it actually checked, with the reasons:

`Blocking — Verified` · `Blocking — Unverified` · `Monitoring Only` · `Partially Blocking` ·
`Maintenance Mode` · `Unprotected` · `Provider Unavailable` · `Configuration Error` · `Simulation Mode`

**Blocking — Verified** requires all of: a real, reachable provider; Strict Mode; the firewall holding
exactly the approved policy; the printer's traffic observed crossing the rules; IPv6 covered; and a check
made within the last 15 minutes. Anything less is shown with the reasons. The simulated provider always
shows **Simulation Mode**.

**What "Verified" does not mean.** It means the firewall holds the approved rules and the printer's internet
traffic was seen crossing them. It does not prove the printer has no other way out: a second network
(Wi-Fi to another access point, a cellular module), a spoofed MAC or IP address, or data tunnelled through
an allowed DNS resolver all bypass these rules. Treat it as one layer, not a guarantee.

## Firewall providers

**Use the firewall you already have.** A firewall belongs on a dedicated router or gateway, not on the
computer that runs your printer. The recommended setups are a **UniFi** gateway, or the **Manual** provider
with rules applied on your own router. The **nftables** provider is for the narrow case where the Pi is
*already* the only gateway of an isolated printer network; OctoShield does not recommend turning the
printer's Pi into a router to use it.

| Provider | Status | Enforcement | Notes |
|---|---|---|---|
| **Linux nftables** | Implemented, **advanced** | This host, only if it already is the printer's gateway | Dedicated `table inet octoshield`; narrowly scoped root helper via `sudo -n`; kernel-timed maintenance; boot persistence unit. [Docs](docs/providers/nftables.md) |
| **UniFi** (Cloud Gateway Ultra and other zone-based gateways) | Implemented, **not yet hardware-verified** | Your UniFi gateway | Official Integration API (`X-API-KEY`), MAC-based policies covering IPv4+IPv6, native domain blocking. [Docs](docs/providers/unifi.md) |
| **Manual** | Implemented | Any firewall, by you | Generates nftables, iptables, OpenWrt or plain-text rules for you to apply; status stays "Unverified". [Docs](docs/providers/manual.md) |
| **Simulated** | Implemented | Nothing | For trying the interface. Invents example traffic on documentation addresses. Always labelled. [Docs](docs/providers/simulated.md) |
| OpenWrt, MikroTik, OPNsense, pfSense, Firewalla, iptables | **Planned** | — | Not implemented. Use **Manual** meanwhile. |

## Printers

OctoShield works per device, by IP and MAC address, so it does not depend on the brand. The wizard
*suggests* an ecosystem from hostnames and local announcements (labelled "inferred" or "announced",
never "confirmed"): Bambu Lab, Creality, Prusa, Anycubic, Elegoo, Qidi, Snapmaker, FlashForge,
Klipper/Moonraker, generic network printers, and USB printers (which have no network traffic of their
own, so firewall rules do not apply to them).

OctoShield **does not ship vendor endpoint lists**. Firmware and cloud endpoints change, and a wrong
list either breaks printing or gives false confidence. Build your allowlist from what Monitor Mode
actually observes. See [docs/printers](docs/printers/) (including [Bambu Lab LAN Only / Developer Mode](docs/printers/bambu-lab.md)).

## Architecture

```mermaid
flowchart LR
  subgraph OctoPrint["OctoPrint (unprivileged user)"]
    UI["Tab · Settings · Wizard<br/>(Knockout.js)"] -->|"CSRF-protected API,<br/>9 permissions"| API["Blueprint API"]
    API --> MGR["Firewall manager<br/>preview → approve → apply → verify<br/>rollback · deferral · maintenance"]
    MGR --> DB[("SQLite<br/>WAL, migrations,<br/>retention")]
    MON["Monitoring<br/>counters · conntrack · kernel log ·<br/>gateway syslog · DNS log"] --> DB
    MGR --> STATUS["Status engine"]
  end
  MGR -->|"sudo -n, JSON policy"| HELPER["octoshield-helper<br/>(root, stdlib-only,<br/>validates + renders)"]
  HELPER --> NFT["nftables<br/>table inet octoshield"]
  MGR -->|"HTTPS + X-API-KEY<br/>(SSRF-guarded)"| UNIFI["UniFi gateway<br/>Integration API"]
  MGR --> MANUAL["Manual rule text"]
  PRINTER(["Printer"]) -.->|"routed through"| NFT
  PRINTER -.->|"routed through"| UNIFI
```

More in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Install

In OctoPrint: **Settings → Plugin Manager → Get More… → … from URL**:

```
https://github.com/maxhayim/OctoPrint-OctoShield/archive/main.zip
```

Optional libraries for offline GeoIP and MQTT alerts, installed into OctoPrint's virtualenv
(OctoPi path shown):

```bash
~/oprint/bin/pip install maxminddb paho-mqtt
```

Restart OctoPrint and follow the 13-step setup wizard. Full instructions, including the one-time
privileged helper setup for nftables, are in [docs/installation.md](docs/installation.md).

OctoShield never installs privileged components or changes sudoers itself. It shows the exact commands
and you run them.

## Security and privacy

* No cloud services, accounts, telemetry, analytics or advertising. Nothing leaves your network unless you
  enable an outbound alert channel (webhook, MQTT, e-mail), and all of those are **off** by default.
* No ARP spoofing, DNS poisoning, TLS interception or any other man-in-the-middle technique. No printer
  firmware changes. OctoShield only manages firewalls you configure and are authorised to control.
* Credentials are never sent to the browser (masked), logged, included in diagnostics or in ordinary
  exports.
* Every change: preview → explicit approval → atomic apply → verification. Optional confirmation window
  with automatic rollback. Deferred while printing.
* Rules live in the firewall, not in OctoPrint: they stay in force if OctoPrint stops, crashes or is
  uninstalled. Removing them is a deliberate step ([Recovery](docs/recovery.md)).

See [SECURITY.md](SECURITY.md) and [docs/privacy.md](docs/privacy.md).

## Documentation

[Installation](docs/installation.md) · [Configuration](docs/configuration.md) ·
[Compatibility](docs/compatibility.md) · [Recovery](docs/recovery.md) ·
[Troubleshooting](docs/troubleshooting.md) · [Privacy](docs/privacy.md) ·
[Performance](docs/performance.md) · [API](docs/api.md) · [Architecture](docs/ARCHITECTURE.md) ·
[Decisions](docs/adr/) · [Developer guide](docs/developer/)

## License

[AGPL-3.0-or-later](LICENSE) © Max Hayim.

OctoShield is an independent community plugin. It is not affiliated with or endorsed by OctoPrint,
Ubiquiti, Bambu Lab or any printer manufacturer.
