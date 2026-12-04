# SPDX-License-Identifier: AGPL-3.0-or-later
"""Printer ecosystem hints from what a device announces about itself.

Every result is an inference unless the device named itself explicitly
(``confidence: "announced"``). OctoShield never treats an inference as
confirmed identity; the administrator confirms it.
"""

import re

HINTS = [
    ("bambu", "Bambu Lab", re.compile(r"bambu|urn:bambulab", re.I)),
    ("prusa", "Prusa Research", re.compile(r"prusa", re.I)),
    ("creality", "Creality", re.compile(r"creality|k1c?\b|ender|halot", re.I)),
    ("anycubic", "Anycubic", re.compile(r"anycubic|kobra|photon", re.I)),
    ("elegoo", "Elegoo", re.compile(r"elegoo|centauri|neptune|saturn|mars", re.I)),
    ("qidi", "QIDI", re.compile(r"qidi", re.I)),
    ("snapmaker", "Snapmaker", re.compile(r"snapmaker", re.I)),
    ("flashforge", "FlashForge", re.compile(r"flashforge|adventurer|creator ?pro", re.I)),
    ("moonraker", None, re.compile(r"_moonraker|moonraker", re.I)),
    ("klipper", None, re.compile(r"klipper|mainsail|fluidd", re.I)),
]


def identify(rec):
    text = " ".join(str(rec.get(k) or "") for k in ("name", "hostname", "server", "st", "usn", "model",
                                                    "services", "manufacturer"))
    for eco, maker, rx in HINTS:
        if rx.search(text):
            announced = eco == "bambu" and bool(rec.get("st") and "bambulab" in str(rec.get("st")).lower())
            return {"ecosystem": eco, "manufacturer": rec.get("manufacturer") or maker or "",
                    "confidence": "announced" if announced else "inferred", "likely_printer": True}
    return {"ecosystem": rec.get("ecosystem") or None,
            "confidence": rec.get("confidence") or "unknown", "likely_printer": False}
