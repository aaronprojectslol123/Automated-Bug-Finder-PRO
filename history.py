import json
import sqlite3
from contextlib import closing
from pathlib import Path

DB_PATH = Path(__file__).parent / "reports" / "history.db"


def _connect():
    DB_PATH.parent.mkdir(exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, target TEXT, created TEXT, report TEXT)")
    return db


def save_scan(report):
    with closing(_connect()) as db, db:
        return db.execute("INSERT INTO scans(target, created, report) VALUES(?,?,?)",
                          (report["target"], report["generated_at"], json.dumps(report))).lastrowid


def list_scans():
    with closing(_connect()) as db:
        rows = db.execute("SELECT id, created, target, report FROM scans ORDER BY id DESC").fetchall()
    return [(i, c, t, len(json.loads(r)["findings"])) for i, c, t, r in rows]


def get_scan(scan_id=None):
    with closing(_connect()) as db:
        row = db.execute("SELECT id, report FROM scans WHERE id = COALESCE(?, id) ORDER BY id DESC LIMIT 1",
                         (scan_id,)).fetchone()
    return {**json.loads(row[1]), "scan_id": row[0]} if row else None


def compare(old_id, new_id):
    old, new = get_scan(old_id), get_scan(new_id)
    if not old or not new:
        raise ValueError("Scan ID not found. Run: python cli.py history")
    a = {(f["title"], f["detail"]) for f in old["findings"]}
    b = {(f["title"], f["detail"]) for f in new["findings"]}
    return {"new": sorted(b - a), "resolved": sorted(a - b), "unchanged": sorted(a & b)}


def _marks(db):
    db.execute("CREATE TABLE IF NOT EXISTS marks(target TEXT, title TEXT, detail TEXT, status TEXT, "
               "PRIMARY KEY(target, title, detail))")
    return db


def set_status(target, finding, status):
    """status: Open, Resolved or False positive."""
    with closing(_marks(_connect())) as db, db:
        db.execute("INSERT OR REPLACE INTO marks VALUES(?,?,?,?)",
                   (target, finding["title"], finding["detail"], status))


def get_statuses(target):
    with closing(_marks(_connect())) as db:
        rows = db.execute("SELECT title, detail, status FROM marks WHERE target=?", (target,)).fetchall()
    return {(t, d): s for t, d, s in rows}
