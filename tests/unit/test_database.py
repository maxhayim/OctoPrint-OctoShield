import os
import sqlite3
import time

import pytest

from octoprint_octoshield.database import MIGRATIONS, Database


@pytest.fixture
def db(tmp_path):
    return Database(str(tmp_path / "o.db"))


def obs(**kw):
    r = {"ts": int(time.time()) // 60 * 60, "printer_id": "p1", "direction": "out", "scope": "external",
         "proto": "tcp", "remote_ip": "198.51.100.1", "remote_port": 443, "action": "observed",
         "bytes_out": None, "bytes_in": None, "packets": None, "count": 1, "source": "conntrack"}
    r.update(kw)
    return r


def test_migrations_idempotent(tmp_path):
    db = Database(str(tmp_path / "m.db"))
    assert db.schema_version() == len(MIGRATIONS)
    db.close()
    db2 = Database(str(tmp_path / "m.db"))
    assert db2.migrate() == len(MIGRATIONS)


def test_unmeasured_bytes_stay_unknown(db):
    db.add_observations([obs()])
    s = db.summary(0)
    assert s["external"]["bytes_out"] is None and s["external"]["bytes_measured"] is False
    assert s["external"]["connections"] == 1
    db.add_observations([obs(remote_ip="198.51.100.2", bytes_out=100, bytes_in=50)])
    s = db.summary(0)
    assert s["external"]["bytes_out"] == 100 and s["external"]["bytes_measured"]


def test_upsert_aggregates_bucket(db):
    db.add_observations([obs(), obs()])
    rows = db.query_observations()["rows"]
    assert len(rows) == 1 and rows[0]["count"] == 2


def test_query_filters_and_pagination(db):
    db.add_observations([obs(remote_ip=f"198.51.100.{i}", country="US" if i % 2 else "DE") for i in range(30)])
    db.add_observations([obs(remote_ip="10.0.0.5", scope="local", action="blocked")])
    assert db.query_observations(scope="local")["total"] == 1
    assert db.query_observations(action="blocked")["total"] == 1
    assert db.query_observations(country="DE")["total"] == 15
    page = db.query_observations(limit=10, offset=10)
    assert page["total"] == 31 and len(page["rows"]) == 10
    assert db.query_observations(search="198.51.100.1")["total"] >= 1
    # LIKE wildcards in user input are just text
    assert db.query_observations(search="%' OR 1=1 --")["total"] == 0


def test_retention_and_size_limit(db):
    old = int(time.time()) - 40 * 86400
    db.add_observations([obs(ts=old, remote_ip="198.51.100.9")])
    db.add_observations([obs()])
    db.audit("u", "x")
    deleted = db.cleanup(30, 0)
    assert deleted["observations"] == 1
    assert db.query_observations()["total"] == 1
    assert len(db.audit_log()) == 1  # audit is kept longer
    db.add_observations([obs(remote_ip=f"203.0.113.{i % 250}", remote_port=i) for i in range(3000)])
    db.cleanup(30, 64 * 1024)
    assert db.query_observations()["total"] < 3001


def test_destination_novelty(db):
    assert db.touch_destination("p1", "198.51.100.1", 1, None, "external") is True
    assert db.touch_destination("p1", "198.51.100.1", 2, "x.example", "external") is False


def test_backup_and_staged_restore(tmp_path, db):
    db.audit("u", "before")
    bk = str(tmp_path / "bk.db")
    db.backup(bk)
    db.audit("u", "after")
    db.stage_restore(bk)
    db.close()
    db2 = Database(db.path)
    assert db2.restored_from_backup
    assert [a["action"] for a in db2.audit_log()] == ["before"]


def test_restore_rejects_non_backups(tmp_path, db):
    bad = tmp_path / "bad.db"
    bad.write_bytes(b"not sqlite at all" * 100)
    with pytest.raises(ValueError):
        db.stage_restore(str(bad))
    other = tmp_path / "other.db"
    sqlite3.connect(str(other)).execute("CREATE TABLE x(a)").connection.commit()
    with pytest.raises(ValueError):
        db.stage_restore(str(other))
    assert not os.path.exists(db.path + ".restore")


def test_state_and_alerts(db):
    db.set_state("k", {"a": 1})
    assert db.get_state("k") == {"a": 1}
    db.add_alert("blocked_attempt", "warning", "t", dedupe_key="d")
    assert db.recent_alert("d", 0) and db.alerts_since(0) == 1
    db.acknowledge_alerts()
    assert db.alerts(unacknowledged=True) == []


def test_timeseries_buckets(tmp_path):
    from octoprint_octoshield.database import Database
    d = Database(str(tmp_path / "ts.db"))
    rows = [{"ts": t, "printer_id": "p1", "direction": "out", "proto": "tcp", "remote_ip": "203.0.113.5",
             "remote_port": 443, "action": "observed", "bytes_out": 10, "bytes_in": 20, "packets": 1,
             "count": 1, "source": "test"} for t in (7200, 7300, 10900)]
    d.add_observations(rows)
    series = d.timeseries(0, 3600)
    assert [(s["t"], s["n"]) for s in series] == [(7200, 2), (10800, 1)]
