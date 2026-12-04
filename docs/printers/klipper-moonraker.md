# Klipper / Moonraker

> Not yet tested on hardware with OctoShield.

Klipper printers are usually local by design. Moonraker (port 7125) and its web UIs (Mainsail, Fluidd) serve
the LAN. Outbound traffic typically comes only from what you run: update manager checks (GitHub, PyPI,
package mirrors), optional notifiers, optional cloud bridges such as Obico or OctoEverywhere.

* Strict Mode with no exceptions is usually fine for printing. Use **Maintenance Mode** when you run updates.
* If the Klipper host also runs OctoPrint and OctoShield, it is "this host", not a printer, so you cannot put
  it under its own rules. Protect separate Klipper hosts only.
