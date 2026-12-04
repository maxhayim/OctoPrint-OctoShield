# Bambu Lab

> Not yet tested with a physical Bambu Lab printer. The following describes Bambu Lab's published modes.
> Confirm on your firmware version with Monitor Mode.

Bambu Lab printers (X1, P1, A1, H2 series) connect to Bambu's cloud by default. That is what makes Bambu
Handy and remote printing work. Locally they announce themselves over SSDP on UDP port 2021, which is how
OctoShield's discovery labels them "announced".

## Printer-side modes
* **LAN Only Mode** (printer screen → Network / WLAN): the printer stops using the cloud. Local printing
  from Bambu Studio / OrcaSlicer works with the printer's **access code**, and Bambu Handy remote features do
  not.
* **Developer Mode** (available inside LAN Only Mode on current firmware): restores full local MQTT and file
  access for third-party tools such as OctoPrint integrations and Home Assistant. Firmware from early 2025
  restricted third-party control without it.

These are features of the printer. OctoShield does not change printer settings and never uses the access
code.

## Suggested OctoShield setup
| Goal | Printer | OctoShield |
|---|---|---|
| Keep the cloud, see what it does | normal | Monitor |
| No cloud, local slicer printing | LAN Only Mode | Strict, Restrict LAN off (or allow the slicer's PC) |
| No cloud, third-party tools | LAN Only + Developer Mode | Strict, local services: your Home Assistant / tool host |
| Firmware update | — | Maintenance Mode for the update, then it closes |

Strict Mode without LAN Only Mode makes the printer retry the cloud constantly. That is harmless but shows up
as many blocked attempts, and Bambu Handy will show the printer offline.

## Local ports commonly used
MQTT over TLS (8883), FTPS (990), camera stream (322 on X1-series RTSPS, 6000 on P1/A1). Confirm with
Monitor Mode. If you restrict the LAN, allow these from the machines that need them (slicer PC, Home
Assistant), not from everything.
