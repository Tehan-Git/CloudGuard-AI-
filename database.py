import sqlite3, json, os
from pathlib import Path
DB_PATH = os.getenv("CLOUDGUARD_DB", "cloudguard.db")

def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with connect() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT NOT NULL,
            mode TEXT, region TEXT, account TEXT, resources TEXT, findings TEXT)""")

def save_scan(mode, region, account, resources, findings):
    from datetime import datetime, timezone
    with connect() as c:
        cur = c.execute("INSERT INTO scans(created_at,mode,region,account,resources,findings) VALUES(?,?,?,?,?,?)",
            (datetime.now(timezone.utc).isoformat(), mode, region, account,
             json.dumps(resources), json.dumps(findings)))
        return cur.lastrowid

def _decode(row):
    if not row: return None
    d = dict(row); d["resources"] = json.loads(d["resources"]); d["findings"] = json.loads(d["findings"])
    d["counts"] = {s: sum(1 for f in d["findings"] if f["severity"] == s)
                   for s in ("Critical","High","Medium","Low")}
    return d

def list_scans(limit=50):
    with connect() as c:
        rows = c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [_decode(r) for r in rows]

def get_scan(scan_id):
    with connect() as c:
        row = c.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    return _decode(row)
