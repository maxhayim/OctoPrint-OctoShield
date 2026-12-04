# Printers

OctoShield protects devices, not brands: rules match a printer's MAC and IP addresses, whatever it is.
The ecosystem you pick is a hint for the interface and reports. It never adds rules by itself.

**No vendor endpoint lists are shipped.** Cloud and firmware endpoints change without notice. A stale
allowlist breaks printing, and a stale blocklist gives false confidence. The reliable method is the same
for every printer:

1. Add the printer in **Monitor Mode** and use it normally for a few days: print from the slicer, use the
   app if you use it, let it check for updates.
2. Read **Network activity**: which destinations, which ports, how often.
3. Decide what it needs. Choose **Strict** with exceptions for what you keep, or **Privacy** to block named
   destinations only.
4. Use **Maintenance Mode** when you want a firmware update, instead of permanent exceptions.

| Ecosystem | Notes |
|---|---|
| [Bambu Lab](bambu-lab.md) | Cloud by default. LAN Only Mode and Developer Mode change what works locally |
| [Creality](creality.md) | Cloud app on Wi-Fi models. Klipper-based models expose Moonraker locally |
| [Prusa](prusa.md) | Prusa Connect is optional. PrusaLink works locally |
| [Klipper / Moonraker](klipper-moonraker.md) | Local by design. Updates come from GitHub/PyPI when you run them |
| [Others](others.md) | Anycubic, Elegoo, Qidi, Snapmaker, FlashForge, generic |
| [USB printers](usb.md) | Firewall rules do not apply |

Please share what you observe with the [printer report](../../.github/ISSUE_TEMPLATE/printer_report.yml)
form: observed destinations (no serial numbers or access codes) and what broke in which mode.
