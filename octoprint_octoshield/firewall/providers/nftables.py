# SPDX-License-Identifier: AGPL-3.0-or-later
"""Linux nftables provider (OctoPrint host as the printers' gateway).

All privileged work goes through the separately installed root helper
(``firewall/helper/octoshield_helper.py``). OctoPrint itself stays
unprivileged and never builds nft syntax for root: it sends the helper a
JSON policy, which the helper validates and renders.

Enforcement only covers traffic that is routed through this host. The
verification step therefore checks two things separately: that the kernel
holds exactly the expected ruleset (hash marker), and that the printer's
traffic has actually been seen crossing this host's rules.
"""

import hashlib
import json
import os
import shutil
import subprocess
import time
from typing import Any, Dict, List, Optional

from ...security import ValidationError, validate_helper_path
from ..helper import octoshield_helper as helper
from .base import Provider, ProviderError, ProviderUnavailable

BUNDLED_HELPER = os.path.join(os.path.dirname(os.path.dirname(__file__)), "helper", "octoshield_helper.py")
RESTORE_UNIT = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "data",
                            "octoshield-restore.service")


def bundled_helper_sha256() -> str:
    with open(BUNDLED_HELPER, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()


def install_commands(helper_path: str, user: str) -> List[str]:
    """Commands the administrator runs (OctoShield never runs them itself)."""
    return [
        "sudo apt-get install -y nftables conntrack",
        f"sudo install -o root -g root -m 0755 {BUNDLED_HELPER} {helper_path}",
        f"echo '{user} ALL=(root) NOPASSWD: {helper_path}' | sudo tee /etc/sudoers.d/octoshield",
        "sudo chmod 0440 /etc/sudoers.d/octoshield && sudo visudo -cf /etc/sudoers.d/octoshield",
        "# optional: reload the rules after a reboot",
        f"sudo install -o root -g root -m 0644 {RESTORE_UNIT} /etc/systemd/system/octoshield-restore.service",
        "sudo systemctl daemon-reload && sudo systemctl enable octoshield-restore.service",
    ]


class NftablesProvider(Provider):
    key = "nftables"
    name = "Linux nftables (this host as gateway)"
    description = ("Enforces policies with a dedicated nftables table on this Linux host. Works only when "
                   "the printer's traffic is routed through this host (for example a printer on a second "
                   "network interface of the Raspberry Pi).")
    docs = "docs/providers/nftables.md"

    def __init__(self, config, logger=None, runner=None):
        super().__init__(config, logger)
        self.helper_path = self.config.get("helper_path") or "/usr/local/sbin/octoshield-helper"
        self.use_sudo = bool(self.config.get("use_sudo", True))
        self._runner = runner or self._subprocess_runner
        self._tracker = None
        self._last_log_ts = time.time() - 120

    @classmethod
    def capabilities(cls):
        return {"device_discovery": False, "rule_create": True, "rule_inspect": True, "rule_remove": True,
                "rule_persistence": "with the octoshield-restore service", "traffic_monitoring": True,
                "connection_logging": True, "dns_logging": False, "ipv4": True, "ipv6": True,
                "lan_isolation": "routed traffic only", "allow_block_lists": True,
                "domain_blocking": "resolved to addresses", "policy_verification": True,
                "policy_rollback": True, "maintenance_expiry": "kernel",
                "modes": ["monitor", "privacy", "strict"]}

    # ------------------------------------------------------------------ helper plumbing
    def _subprocess_runner(self, cmd: str, payload: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        try:
            validate_helper_path(self.helper_path)
        except ValidationError as exc:
            raise ProviderError(str(exc)) from None
        if not os.path.exists(self.helper_path):
            raise ProviderUnavailable(f"Helper not installed at {self.helper_path} (see Diagnostics)")
        args = [self.helper_path, cmd]
        if self.use_sudo and os.geteuid() != 0:
            sudo = shutil.which("sudo") or "/usr/bin/sudo"
            args = [sudo, "-n", "--"] + args
        try:
            res = subprocess.run(args, input=json.dumps(payload) if payload is not None else "",
                                 capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ProviderUnavailable(f"Could not run the helper: {exc}") from None
        if "a password is required" in res.stderr or "not allowed to execute" in res.stderr \
                or "may not run sudo" in res.stderr:
            raise ProviderUnavailable("sudo refused to run the helper without a password; the sudoers "
                                      "entry from Diagnostics is missing")
        try:
            out = json.loads(res.stdout.strip().splitlines()[-1]) if res.stdout.strip() else {}
        except ValueError:
            raise ProviderError(f"Helper returned unexpected output: {res.stdout[-300:]} {res.stderr[-300:]}") from None
        if res.returncode != 0 or out.get("ok") is False:
            raise ProviderError(out.get("error") or res.stderr.strip()[-500:] or f"helper exit {res.returncode}")
        return out

    def _call(self, cmd, payload=None):
        return self._runner(cmd, payload)

    # ------------------------------------------------------------------ operations
    def test_connection(self):
        info = self._call("version")
        same = info.get("sha256") == bundled_helper_sha256()
        problems = []
        if not same:
            problems.append("The installed helper differs from the one bundled with this OctoShield version. "
                            "Reinstall it with the command in Diagnostics.")
        if info.get("uid") not in (0, None):
            problems.append("The helper is not running as root.")
        if str(info.get("nft", "")).startswith("unavailable"):
            problems.append("nft is not installed (sudo apt-get install nftables).")
        return {"ok": not problems, "helper": info, "helper_matches_bundle": same, "problems": problems}

    def preview(self, desired):
        ruleset = helper.render(desired.validated)
        current = None
        try:
            shown = self._call("show")
            current = shown.get("present")
        except ProviderError as exc:
            current = f"unknown ({exc})"
        return {"format": "nft", "text": ruleset, "hash": desired.hash, "table_present": current,
                "summary": _summary(desired)}

    def check(self, desired):
        return self._call("check", desired.doc)

    def apply(self, desired, confirm_timeout=None):
        doc = dict(desired.doc)
        if confirm_timeout:
            doc["confirm_timeout"] = int(confirm_timeout)
        result = self._call("apply", doc)
        result["enforced_rollback"] = "kernel helper" if confirm_timeout else None
        return result

    def confirm(self):
        return self._call("confirm")

    def rollback(self, snapshot=None):
        return self._call("rollback")

    def inspect(self):
        shown = self._call("counters")
        return {"present": shown.get("present"), "marker": shown.get("marker"),
                "counters": shown.get("counters", {})}

    def verify(self, desired):
        state = self.inspect()
        marker = state.get("marker") or ""
        expected = f"owner={desired.doc['owner']} gen={desired.doc['generation']} hash={desired.hash}"
        match = bool(state.get("present")) and expected in marker
        # Only rules on the printer's internet path count as proof that its traffic crosses this firewall.
        # Traffic from the printer to this host (host_* chain: OctoPrint, DHCP, DNS on the Pi) and LAN
        # traffic prove nothing about where its internet traffic goes.
        by_pid = {}
        for name, val in (state.get("counters") or {}).items():
            pid, _, kind = name.partition(":")
            if kind.startswith("ext-") or kind == "maint":
                by_pid[pid] = by_pid.get(pid, 0) + int(val.get("packets") or 0)
        lan6 = any(":" in n for n in desired.doc["lan_networks"])
        out = {}
        for p in desired.doc["printers"]:
            details = []
            if not state.get("present"):
                details.append("The OctoShield nftables table is not loaded")
            elif not match:
                details.append("The loaded ruleset does not match the expected policy (changed outside "
                               "OctoShield, or an older version is loaded)")
            seen = by_pid.get(p["id"], 0) > 0
            if not seen:
                details.append("None of this printer's internet traffic has crossed this host's rules yet, so "
                               "it is unconfirmed that this host is on its internet path (is it the printer's "
                               "gateway?)")
            if p.get("mac"):
                v6 = "covered"
            elif p.get("ipv6"):
                v6 = "listed"
                details.append("IPv6 is matched by the listed addresses only; add the MAC address to cover "
                               "changing (SLAAC) addresses")
            else:
                v6 = "not_covered" if lan6 else "unknown"
                details.append("Without a MAC address, IPv6 traffic from this printer is not matched")
            out[p["id"]] = {"policy_match": match, "path_observed": seen, "ipv6": v6, "details": details}
        return out

    def remove_all(self):
        return self._call("remove", {"confirm": helper.REMOVE_PHRASE})

    def start_maintenance(self, printer_id, seconds, destinations, desired):
        res = self._call("maintenance", {"printer": printer_id, "seconds": int(seconds),
                                         "destinations": list(destinations or [])})
        res["enforced_by"] = "kernel"
        return res

    def end_maintenance(self, printer_id, desired):
        return self._call("end-maintenance", {"printer": printer_id})

    def collect(self, since, desired, addr_map=None, bucket=60):
        from ...monitoring.collector import ConntrackTracker, from_conntrack, from_netfilter_log
        out = {"observations": [], "counters": {}, "sources": [], "limitations": []}
        try:
            out["counters"] = self.inspect().get("counters") or {}
            out["sources"].append("nft counters")
        except ProviderError as exc:
            out["limitations"].append(f"Counters unavailable: {exc}")
        try:
            log = self._call("log", {"since": int(self._last_log_ts)})
            self._last_log_ts = time.time()
            if log.get("source"):
                out["observations"] += from_netfilter_log(log.get("lines") or [], addr_map or {},
                                                          desired.printer_ids(), "nftlog", bucket)
                out["sources"].append(f"kernel log ({log['source']})")
            else:
                out["limitations"].append("No kernel log source found (journalctl or /var/log/kern.log)")
        except ProviderError as exc:
            out["limitations"].append(f"Firewall log unavailable: {exc}")
        if addr_map:
            try:
                ct = self._call("conntrack", {"addresses": sorted(addr_map)})
                if ct.get("source"):
                    self._tracker = self._tracker or ConntrackTracker()
                    out["observations"] += from_conntrack(ct.get("lines") or [], addr_map, self._tracker,
                                                          int(time.time()) // bucket * bucket,
                                                          ct.get("accounting"))
                    out["sources"].append(f"connection tracking ({ct['source']})")
                    if ct.get("accounting") is False:
                        out["limitations"].append("Per-connection byte counts are off "
                                                  "(net.netfilter.nf_conntrack_acct=0); bytes show as unknown")
                else:
                    out["limitations"].append("conntrack is not available (sudo apt-get install conntrack)")
            except ProviderError as exc:
                out["limitations"].append(f"Connection tracking unavailable: {exc}")
        return out

    def diagnostics(self):
        try:
            return self.test_connection()
        except ProviderError as exc:
            return {"ok": False, "problems": [str(exc)]}


def _summary(desired):
    lines = []
    for p in desired.doc["printers"]:
        what = {"monitor": "log external connections, block nothing",
                "privacy": f"block {len(p.get('block_external', []))} listed external networks",
                "strict": "block all external traffic"}[p["mode"]]
        extra = []
        if p.get("restrict_lan"):
            extra.append(f"LAN limited to {len(p.get('allow_local', []))} allowed destinations")
        if p.get("allow_external"):
            extra.append(f"{len(p['allow_external'])} external exceptions")
        lines.append(f"{p['id']}: {what}" + (f" ({'; '.join(extra)})" if extra else ""))
    return lines
