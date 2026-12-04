# Creality

> Not yet tested with a physical Creality printer.

* **Wi-Fi models with Creality Cloud** (K1, K1 Max, K1C, K2, Ender-3 V3 series and others) contact Creality's
  cloud for the app, remote printing and updates. Strict Mode turns those off. Local printing from Creality
  Print / OrcaSlicer usually keeps working. Confirm with Monitor Mode first.
* **Klipper-based models** (K1 family, K2) run Moonraker locally (port 7125, web UI on 80/4408). See
  [Klipper / Moonraker](klipper-moonraker.md).
* **Classic USB models** (Ender-3, Ender-5, CR-10 …) attached to OctoPrint have no network traffic of their
  own. See [USB printers](usb.md).
