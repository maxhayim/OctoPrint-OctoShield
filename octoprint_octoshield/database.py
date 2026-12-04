# SPDX-License-Identifier: AGPL-3.0-or-later
"""Local SQLite storage: observations, devices, policy history, alerts and audit.

One connection per thread, WAL mode, small transactions: written for a
Raspberry Pi SD card. Nothing in here ever leaves the machine.
"""

import json
import os
import shutil
import sqlite3
import threading
import time
from typing import Any, Dict, Iterable, List, Optional

MIGRATIONS = [
    # 1: initial schema
    """
    CREATE TABLE observations (
        id INTEGER PRIMARY KEY,
        ts INTEGER NOT NULL,              -- unix seconds, bucketed to the collection interval
        printer_id TEXT NOT NULL,
        direction TEXT NOT NULL,          -- out | in
        scope TEXT NOT NULL,              -- local | external | unknown
        proto TEXT,                       -- tcp | udp | icmp | ...
        remote_ip TEXT,
        remote_port INTEGER,
        domain TEXT,
        action TEXT NOT NULL,             -- observed | allowed | attempted | blocked
        bytes_out INTEGER,                -- NULL means "not measured", never 0
        bytes_in INTEGER,
        packets INTEGER,
        count INTEGER NOT NULL DEFAULT 1,
        source TEXT NOT NULL,             -- conntrack | nftlog | syslog | counters | unifi | simulated
        country TEXT, asn INTEGER, as_org TEXT
    );
    CREATE INDEX obs_ts ON observations(ts);
    CREATE INDEX obs_printer_ts ON observations(printer_id, ts);
    CREATE INDEX obs_remote ON observations(remote_ip);
    CREATE UNIQUE INDEX obs_bucket ON observations(ts, printer_id, direction, action, proto,
                                                   remote_ip, remote_port, source);

    CREATE TABLE destinations (
        printer_id TEXT NOT NULL, remote_ip TEXT NOT NULL, first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL, domain TEXT, scope TEXT,
        PRIMARY KEY (printer_id, remote_ip)
    );

    CREATE TABLE devices (
        key TEXT PRIMARY KEY,              -- mac, or ip: for devices without a known MAC
        mac TEXT, ipv4 TEXT, ipv6 TEXT, hostname TEXT, name TEXT, manufacturer TEXT, model TEXT,
        ecosystem TEXT, confidence TEXT, iface TEXT, vlan TEXT, sources TEXT,
        first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, dismissed INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE policy_history (
        id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, user TEXT, provider TEXT, action TEXT NOT NULL,
        generation INTEGER, policy_hash TEXT, policy TEXT, result TEXT, ok INTEGER NOT NULL
    );

    CREATE TABLE counters (
        ts INTEGER NOT NULL, printer_id TEXT NOT NULL, name TEXT NOT NULL,
        packets INTEGER, bytes INTEGER, PRIMARY KEY (ts, printer_id, name)
    );

    CREATE TABLE alerts (
        id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL, printer_id TEXT,
        severity TEXT NOT NULL, title TEXT NOT NULL, detail TEXT, dedupe_key TEXT,
        acknowledged INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX alerts_ts ON alerts(ts);
    CREATE INDEX alerts_key ON alerts(dedupe_key, ts);

    CREATE TABLE audit (
        id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, user TEXT, action TEXT NOT NULL, detail TEXT
    );
    CREATE INDEX audit_ts ON audit(ts);

    CREATE TABLE state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    """,
]


class Database:
    def __init__(self, path: str):
        self.path = path
        self._local = threading.local()
        self._write_lock = threading.Lock()
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self.restored_from_backup = False
        try:
            self.restored_from_backup = self.apply_staged_restore(path)
        except ValueError:
            os.replace(path + ".restore", path + ".restore.rejected")
        self.migrate()

    # ------------------------------------------------------------------ plumbing
    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=15, isolation_level=None, check_same_thread=False)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
            c.execute("PRAGMA foreign_keys=ON")
            self._local.conn = c
        return c

    def close(self):
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None

    def schema_version(self) -> int:
        return int(self.conn().execute("PRAGMA user_version").fetchone()[0])

    def migrate(self) -> int:
        c = self.conn()
        with self._write_lock:
            version = self.schema_version()
            for i, script in enumerate(MIGRATIONS[version:], start=version + 1):
                c.execute("BEGIN IMMEDIATE")
                try:
                    for stmt in [s for s in script.split(";") if s.strip()]:
                        c.execute(stmt)
                    c.execute(f"PRAGMA user_version={i}")
                    c.execute("COMMIT")
                except Exception:
                    c.execute("ROLLBACK")
                    raise
        return self.schema_version()

    def _write(self, sql: str, args: Iterable = ()) -> sqlite3.Cursor:
        with self._write_lock:
            return self.conn().execute(sql, tuple(args))

    def _many(self, sql: str, rows: List[tuple]):
        if not rows:
            return
        with self._write_lock:
            c = self.conn()
            c.execute("BEGIN")
            try:
                c.executemany(sql, rows)
                c.execute("COMMIT")
            except Exception:
                c.execute("ROLLBACK")
                raise

    def _rows(self, sql: str, args: Iterable = ()) -> List[Dict[str, Any]]:
        return [dict(r) for r in self.conn().execute(sql, tuple(args)).fetchall()]

    # ------------------------------------------------------------------ state
    def get_state(self, key: str, default=None):
        row = self.conn().execute("SELECT value FROM state WHERE key=?", (key,)).fetchone()
        return json.loads(row[0]) if row else default

    def set_state(self, key: str, value):
        self._write("INSERT INTO state(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (key, json.dumps(value)))

    # ------------------------------------------------------------------ observations
    def add_observations(self, rows: List[Dict[str, Any]]) -> int:
        """Upsert aggregated observations. Byte counts stay NULL when unknown."""
        out, new = [], 0
        for r in rows:
            out.append((int(r["ts"]), r["printer_id"], r["direction"], r.get("scope") or "unknown",
                        r.get("proto"), r.get("remote_ip"), r.get("remote_port"), r.get("domain"),
                        r["action"], r.get("bytes_out"), r.get("bytes_in"), r.get("packets"),
                        int(r.get("count") or 1), r["source"], r.get("country"), r.get("asn"),
                        r.get("as_org")))
        self._many(
            """INSERT INTO observations(ts, printer_id, direction, scope, proto, remote_ip, remote_port,
                   domain, action, bytes_out, bytes_in, packets, count, source, country, asn, as_org)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(ts, printer_id, direction, action, proto, remote_ip, remote_port, source)
               DO UPDATE SET count = count + excluded.count,
                   bytes_out = CASE WHEN excluded.bytes_out IS NULL THEN bytes_out
                                    ELSE MAX(COALESCE(bytes_out, 0), excluded.bytes_out) END,
                   bytes_in = CASE WHEN excluded.bytes_in IS NULL THEN bytes_in
                                   ELSE MAX(COALESCE(bytes_in, 0), excluded.bytes_in) END,
                   packets = CASE WHEN excluded.packets IS NULL THEN packets
                                  ELSE MAX(COALESCE(packets, 0), excluded.packets) END,
                   domain = COALESCE(excluded.domain, domain)""", out)
        return len(out) + new

    def touch_destination(self, printer_id: str, ip: str, ts: int, domain: Optional[str], scope: str) -> bool:
        """Record a destination; returns True when it is new for this printer."""
        with self._write_lock:
            c = self.conn()
            row = c.execute("SELECT 1 FROM destinations WHERE printer_id=? AND remote_ip=?",
                            (printer_id, ip)).fetchone()
            if row:
                c.execute("UPDATE destinations SET last_seen=?, domain=COALESCE(?, domain) "
                          "WHERE printer_id=? AND remote_ip=?", (ts, domain, printer_id, ip))
                return False
            c.execute("INSERT INTO destinations(printer_id, remote_ip, first_seen, last_seen, domain, scope) "
                      "VALUES(?,?,?,?,?,?)", (printer_id, ip, ts, ts, domain, scope))
            return True

    def query_observations(self, printer_id=None, since=None, until=None, scope=None, action=None,
                           country=None, search=None, limit=100, offset=0) -> Dict[str, Any]:
        where, args = [], []
        for col, val in (("printer_id", printer_id), ("scope", scope), ("action", action),
                         ("country", country)):
            if val:
                where.append(f"{col} = ?")
                args.append(val)
        if since:
            where.append("ts >= ?")
            args.append(int(since))
        if until:
            where.append("ts <= ?")
            args.append(int(until))
        if search:
            where.append("(remote_ip LIKE ? OR domain LIKE ? OR as_org LIKE ?)")
            like = f"%{search}%"
            args += [like, like, like]
        clause = ("WHERE " + " AND ".join(where)) if where else ""
        limit = max(1, min(int(limit), 1000))
        offset = max(0, int(offset))
        total = self.conn().execute(f"SELECT COUNT(*) FROM observations {clause}", args).fetchone()[0]  # nosec B608
        rows = self._rows(f"SELECT * FROM observations {clause} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",  # nosec B608
                          args + [limit, offset])
        return {"total": total, "rows": rows, "limit": limit, "offset": offset}

    def summary(self, since: int) -> Dict[str, Any]:
        """Totals since a time. Byte sums are None when nothing measured them."""
        out = {}
        for scope in ("external", "local"):
            row = self.conn().execute(
                """SELECT COUNT(*) AS n,
                          SUM(CASE WHEN action IN ('observed','allowed') THEN count ELSE 0 END) AS seen,
                          SUM(CASE WHEN action = 'blocked' THEN count ELSE 0 END) AS blocked,
                          SUM(CASE WHEN action = 'attempted' THEN count ELSE 0 END) AS attempted,
                          SUM(bytes_out) AS bytes_out, SUM(bytes_in) AS bytes_in,
                          SUM(CASE WHEN bytes_out IS NOT NULL OR bytes_in IS NOT NULL THEN 1 ELSE 0 END)
                              AS measured
                   FROM observations WHERE ts >= ? AND scope = ?""", (since, scope)).fetchone()
            measured = bool(row["measured"])
            out[scope] = {"records": row["n"], "connections": row["seen"] or 0,
                          "blocked": row["blocked"] or 0, "attempted": row["attempted"] or 0,
                          "bytes_out": row["bytes_out"] if measured else None,
                          "bytes_in": row["bytes_in"] if measured else None,
                          "bytes_measured": measured}
        return out

    def by_country(self, since: int) -> List[Dict[str, Any]]:
        return self._rows("""SELECT COALESCE(country, '??') AS country, COUNT(DISTINCT remote_ip) AS destinations,
                                    SUM(count) AS connections,
                                    SUM(CASE WHEN action='blocked' THEN count ELSE 0 END) AS blocked
                             FROM observations WHERE ts >= ? AND scope = 'external'
                             GROUP BY 1 ORDER BY connections DESC""", (since,))

    def timeseries(self, since: int, bucket: int = 3600) -> List[Dict[str, Any]]:
        bucket = max(60, int(bucket))
        return self._rows("""SELECT (ts / ?) * ? AS t, scope, action, SUM(count) AS n,
                                    SUM(bytes_out) AS bytes_out, SUM(bytes_in) AS bytes_in
                             FROM observations WHERE ts >= ? GROUP BY 1, 2, 3 ORDER BY 1""", (bucket, bucket, since))

    # ------------------------------------------------------------------ counters
    def add_counters(self, ts: int, printer_id: str, counters: Dict[str, Dict[str, int]]):
        self._many("INSERT OR REPLACE INTO counters(ts, printer_id, name, packets, bytes) VALUES(?,?,?,?,?)",
                   [(ts, printer_id, k, v.get("packets"), v.get("bytes")) for k, v in counters.items()])

    def last_counters(self, printer_id: str, before: Optional[int] = None) -> Dict[str, Dict[str, int]]:
        args = [printer_id]
        cond = ""
        if before:
            cond = " AND ts < ?"
            args.append(before)
        row = self.conn().execute(f"SELECT MAX(ts) FROM counters WHERE printer_id=?{cond}", args).fetchone()  # nosec B608
        if not row or row[0] is None:
            return {}
        rows = self._rows("SELECT name, packets, bytes FROM counters WHERE printer_id=? AND ts=?",
                          (printer_id, row[0]))
        return {r["name"]: {"packets": r["packets"], "bytes": r["bytes"]} for r in rows}

    # ------------------------------------------------------------------ devices
    def upsert_device(self, dev: Dict[str, Any], ts: Optional[int] = None) -> bool:
        ts = int(ts or time.time())
        key = dev.get("mac") or f"ip:{dev.get('ipv4') or dev.get('ipv6')}"
        with self._write_lock:
            c = self.conn()
            row = c.execute("SELECT * FROM devices WHERE key=?", (key,)).fetchone()
            sources = set(json.loads(row["sources"])) if row and row["sources"] else set()
            sources.update(dev.get("sources") or [])
            fields = {k: dev.get(k) for k in ("mac", "ipv4", "ipv6", "hostname", "name", "manufacturer",
                                               "model", "ecosystem", "confidence", "iface", "vlan")}
            if row:
                merged = {k: (fields[k] if fields[k] not in (None, "") else row[k]) for k in fields}
                c.execute("""UPDATE devices SET mac=?, ipv4=?, ipv6=?, hostname=?, name=?, manufacturer=?, model=?,
                                 ecosystem=?, confidence=?, iface=?, vlan=?, sources=?, last_seen=? WHERE key=?""",
                          tuple(merged.values()) + (json.dumps(sorted(sources)), ts, key))
                return False
            c.execute("""INSERT INTO devices(key, mac, ipv4, ipv6, hostname, name, manufacturer, model, ecosystem,
                             confidence, iface, vlan, sources, first_seen, last_seen)
                         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                      (key,) + tuple(fields.values()) + (json.dumps(sorted(sources)), ts, ts))
            return True

    def devices(self, include_dismissed=False) -> List[Dict[str, Any]]:
        rows = self._rows("SELECT * FROM devices " + ("" if include_dismissed else "WHERE dismissed = 0 ") +  # nosec B608
                          "ORDER BY last_seen DESC")
        for r in rows:
            r["sources"] = json.loads(r["sources"] or "[]")
        return rows

    def dismiss_device(self, key: str, dismissed=True):
        self._write("UPDATE devices SET dismissed=? WHERE key=?", (1 if dismissed else 0, key))

    # ------------------------------------------------------------------ history, alerts, audit
    def add_policy_history(self, user, provider, action, generation, policy_hash, policy, result, ok) -> int:
        cur = self._write("""INSERT INTO policy_history(ts, user, provider, action, generation, policy_hash, policy,
                                                         result, ok) VALUES(?,?,?,?,?,?,?,?,?)""",
                          (int(time.time()), user, provider, action, generation, policy_hash,
                           json.dumps(policy) if policy is not None else None,
                           json.dumps(result) if result is not None else None, 1 if ok else 0))
        return cur.lastrowid

    def policy_history(self, limit=100) -> List[Dict[str, Any]]:
        rows = self._rows("SELECT * FROM policy_history ORDER BY id DESC LIMIT ?", (max(1, min(limit, 1000)),))
        for r in rows:
            for k in ("policy", "result"):
                r[k] = json.loads(r[k]) if r[k] else None
        return rows

    def policy_version(self, history_id: int) -> Optional[Dict[str, Any]]:
        rows = self._rows("SELECT * FROM policy_history WHERE id=?", (history_id,))
        if not rows:
            return None
        r = rows[0]
        r["policy"] = json.loads(r["policy"]) if r["policy"] else None
        return r

    def add_alert(self, kind, severity, title, detail=None, printer_id=None, dedupe_key=None) -> int:
        cur = self._write("""INSERT INTO alerts(ts, kind, printer_id, severity, title, detail, dedupe_key)
                             VALUES(?,?,?,?,?,?,?)""",
                          (int(time.time()), kind, printer_id, severity, title, detail, dedupe_key))
        return cur.lastrowid

    def recent_alert(self, dedupe_key: str, since: int) -> bool:
        return self.conn().execute("SELECT 1 FROM alerts WHERE dedupe_key=? AND ts>=? LIMIT 1",
                                   (dedupe_key, since)).fetchone() is not None

    def alerts_since(self, since: int) -> int:
        return self.conn().execute("SELECT COUNT(*) FROM alerts WHERE ts >= ?", (since,)).fetchone()[0]

    def alerts(self, limit=100, unacknowledged=False) -> List[Dict[str, Any]]:
        cond = "WHERE acknowledged = 0" if unacknowledged else ""
        return self._rows(f"SELECT * FROM alerts {cond} ORDER BY id DESC LIMIT ?", (max(1, min(limit, 1000)),))  # nosec B608

    def acknowledge_alerts(self, ids: Optional[List[int]] = None):
        if ids:
            self._many("UPDATE alerts SET acknowledged=1 WHERE id=?", [(int(i),) for i in ids])
        else:
            self._write("UPDATE alerts SET acknowledged=1")

    def audit(self, user, action, detail=None):
        self._write("INSERT INTO audit(ts, user, action, detail) VALUES(?,?,?,?)",
                    (int(time.time()), user, action,
                     json.dumps(detail) if isinstance(detail, (dict, list)) else detail))

    def audit_log(self, limit=200, since=None) -> List[Dict[str, Any]]:
        if since:
            return self._rows("SELECT * FROM audit WHERE ts >= ? ORDER BY id DESC LIMIT ?", (since, limit))
        return self._rows("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (max(1, min(limit, 5000)),))

    # ------------------------------------------------------------------ maintenance of the DB itself
    def size_bytes(self) -> int:
        total = 0
        for suffix in ("", "-wal", "-shm"):
            try:
                total += os.path.getsize(self.path + suffix)
            except OSError:
                pass
        return total

    def cleanup(self, retention_days: int, max_bytes: int, now: Optional[int] = None) -> Dict[str, int]:
        now = int(now or time.time())
        cutoff = now - max(1, int(retention_days)) * 86400
        deleted = {}
        for table in ("observations", "counters", "alerts"):
            deleted[table] = self._write(f"DELETE FROM {table} WHERE ts < ?", (cutoff,)).rowcount  # nosec B608
        deleted["destinations"] = self._write("DELETE FROM destinations WHERE last_seen < ?", (cutoff,)).rowcount
        # Audit and policy history are kept longer (a year) because they explain what changed.
        deleted["audit"] = self._write("DELETE FROM audit WHERE ts < ?", (now - 365 * 86400,)).rowcount
        # Size limit: drop the oldest observations in chunks until under the limit.
        guard = 0
        while max_bytes and self.size_bytes() > max_bytes and guard < 50:
            guard += 1
            n = self._write("DELETE FROM observations WHERE id IN (SELECT id FROM observations ORDER BY ts LIMIT 5000)"
                            ).rowcount
            self._write("DELETE FROM counters WHERE ts IN (SELECT DISTINCT ts FROM counters ORDER BY ts LIMIT 50)")
            self.conn().execute("PRAGMA wal_checkpoint(TRUNCATE)")
            self.conn().execute("VACUUM")
            deleted["observations"] += n
            if n == 0:
                break
        return deleted

    def backup(self, dest_path: str) -> str:
        """Consistent online copy using SQLite's backup API."""
        dest = sqlite3.connect(dest_path)
        try:
            self.conn().backup(dest)
        finally:
            dest.close()
        return dest_path

    @staticmethod
    def validate_backup(src_path: str):
        test = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True)
        try:
            version = test.execute("PRAGMA user_version").fetchone()[0]
            ok = test.execute("PRAGMA integrity_check").fetchone()[0]
            tables = {r[0] for r in test.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        except sqlite3.DatabaseError:
            raise ValueError("Not an OctoShield database backup") from None
        finally:
            test.close()
        if ok != "ok" or not {"observations", "audit", "state"} <= tables or version > len(MIGRATIONS):
            raise ValueError("Not an OctoShield database backup")

    def stage_restore(self, src_path: str):
        """Validate a backup and stage it; it replaces the database at the next start,
        when no connection is open (replacing a live WAL database is unsafe)."""
        self.validate_backup(src_path)
        shutil.copyfile(src_path, self.path + ".restore")

    @staticmethod
    def apply_staged_restore(path: str) -> bool:
        staged = path + ".restore"
        if not os.path.exists(staged):
            return False
        Database.validate_backup(staged)
        for suffix in ("-wal", "-shm"):
            try:
                os.unlink(path + suffix)
            except OSError:
                pass
        os.replace(staged, path)
        return True
