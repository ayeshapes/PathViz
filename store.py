import sqlite3, json, time

DB = "pathviz.db"

def _c():
    c = sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, target TEXT, ts REAL, hops TEXT)")
    return c

def _row(r):
    return {"id": r[0], "target": r[1], "ts": r[2], "hops": json.loads(r[3])}

def save(target, hops):
    with _c() as c:
        return c.execute("INSERT INTO runs(target,ts,hops) VALUES(?,?,?)",
                         (target, time.time(), json.dumps(hops))).lastrowid

def history(target, limit=200):
    with _c() as c:
        rows = c.execute("SELECT * FROM runs WHERE target=? ORDER BY ts DESC LIMIT ?", (target, limit)).fetchall()
    return [_row(r) for r in reversed(rows)]

def get(run_id):
    with _c() as c:
        r = c.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
    return _row(r) if r else None

def prev(target, run_id):
    with _c() as c:
        r = c.execute("SELECT * FROM runs WHERE target=? AND id<? ORDER BY id DESC LIMIT 1", (target, run_id)).fetchone()
    return _row(r) if r else None

def targets():
    with _c() as c:
        return [r[0] for r in c.execute("SELECT DISTINCT target FROM runs ORDER BY target")]