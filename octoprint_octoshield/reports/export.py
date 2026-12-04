# SPDX-License-Identifier: AGPL-3.0-or-later
"""Local report exports: CSV, JSON and a printable HTML page."""

import csv
import html
import io
import json
import time
from typing import Any, Dict, List

COLUMNS = ["ts", "printer_id", "direction", "scope", "proto", "remote_ip", "remote_port", "domain",
           "country", "asn", "as_org", "action", "bytes_out", "bytes_in", "packets", "count", "source"]


def _iso(ts):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(ts))) if ts else ""


def to_csv(rows: List[Dict[str, Any]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(COLUMNS)
    for r in rows:
        vals = []
        for c in COLUMNS:
            v = r.get(c)
            if c == "ts":
                v = _iso(v)
            elif v is None and c.startswith("bytes"):
                v = "unknown"
            v = "" if v is None else str(v)
            if v[:1] in ("=", "+", "-", "@"):   # spreadsheet formula injection
                v = "'" + v
            vals.append(v)
        w.writerow(vals)
    return buf.getvalue()


def to_json(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2, default=str)


def _fmt_bytes(v):
    if v is None:
        return "unknown"
    for unit in ("B", "KB", "MB", "GB"):
        if abs(v) < 1024:
            return f"{v:.0f} {unit}" if unit == "B" else f"{v:.1f} {unit}"
        v /= 1024
    return f"{v:.1f} TB"


def to_html(report: Dict[str, Any]) -> str:
    e = html.escape
    s = report.get("summary") or {}
    ext, loc = s.get("external") or {}, s.get("local") or {}
    rows = "".join(
        "<tr>" + "".join(f"<td>{e(str(x))}</td>" for x in (
            _iso(r.get("ts")), r.get("printer_id"), r.get("direction"), r.get("scope"),
            f"{r.get('remote_ip') or ''}:{r.get('remote_port') or ''}", r.get("domain") or "",
            r.get("country") or "", r.get("action"), _fmt_bytes(r.get("bytes_out")),
            _fmt_bytes(r.get("bytes_in")), r.get("source"))) + "</tr>"
        for r in report.get("observations") or [])
    hist = "".join(f"<tr><td>{e(_iso(h['ts']))}</td><td>{e(str(h.get('user') or ''))}</td>"
                   f"<td>{e(h['action'])}</td><td>{e(str(h.get('policy_hash') or ''))}</td>"
                   f"<td>{'ok' if h['ok'] else 'failed'}</td></tr>" for h in report.get("policy_history") or [])
    status = "".join(f"<tr><td>{e(p['printer_id'])}</td><td>{e(p['label'])}</td>"
                     f"<td>{e('; '.join(p.get('reasons') or []))}</td></tr>"
                     for p in (report.get("status") or {}).get("printers", []))
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>OctoShield report</title>
<style>body{{font:13px/1.4 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;margin:24px;color:#111}}
h1{{color:#0b3d00}} table{{border-collapse:collapse;width:100%;margin:8px 0 20px}}
td,th{{border:1px solid #ccc;padding:3px 6px;text-align:left;font-size:12px}} th{{background:#e8f7e5}}
.note{{color:#555}} @media print{{body{{margin:0}}}}</style></head><body>
<h1>OctoShield network report</h1>
<p class="note">Generated {e(_iso(report.get('generated')))} for {e(_iso(report.get('since')))} onwards.
Provider: {e(str(report.get('provider')))}. All data is local to this OctoPrint host.
Byte counts marked "unknown" were not measured by the monitoring source.
IP-based country estimates do not show where data is stored or processed.</p>
<h2>Protection status</h2><table><tr><th>Printer</th><th>Status</th><th>Why</th></tr>{status}</table>
<h2>Summary</h2><table><tr><th></th><th>Connections seen</th><th>Blocked</th><th>Attempted</th>
<th>Bytes out</th><th>Bytes in</th></tr>
<tr><td>External</td><td>{ext.get('connections', 0)}</td><td>{ext.get('blocked', 0)}</td><td>{ext.get('attempted', 0)}</td>
<td>{_fmt_bytes(ext.get('bytes_out'))}</td><td>{_fmt_bytes(ext.get('bytes_in'))}</td></tr>
<tr><td>Local</td><td>{loc.get('connections', 0)}</td><td>{loc.get('blocked', 0)}</td><td>{loc.get('attempted', 0)}</td>
<td>{_fmt_bytes(loc.get('bytes_out'))}</td><td>{_fmt_bytes(loc.get('bytes_in'))}</td></tr></table>
<h2>Policy changes</h2><table><tr><th>Time</th><th>User</th><th>Action</th><th>Policy</th><th>Result</th></tr>{hist}</table>
<h2>Connections</h2><table><tr><th>Time</th><th>Printer</th><th>Dir</th><th>Scope</th><th>Remote</th><th>Domain</th>
<th>Country</th><th>Action</th><th>Out</th><th>In</th><th>Source</th></tr>{rows}</table>
</body></html>"""
