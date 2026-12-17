import json, sqlite3, uuid

SCHEMA = """
CREATE TABLE IF NOT EXISTS engagements(
  id TEXT PRIMARY KEY, policy TEXT NOT NULL, created_ts TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS identities(
  id INTEGER PRIMARY KEY AUTOINCREMENT, engagement_id TEXT NOT NULL,
  ts TEXT NOT NULL, strategy TEXT NOT NULL, public_ip TEXT NOT NULL,
  node_id TEXT, node_private_ip TEXT, observed_ip TEXT, observed_mismatch INTEGER,
  asn INTEGER, geo TEXT, tor_circuit TEXT, degraded INTEGER DEFAULT 0);
"""

class Store:
    def __init__(self, db_path: str):
        self.db_path = db_path

    def _conn(self):
        c = sqlite3.connect(self.db_path)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        return c

    def init_schema(self) -> None:
        with self._conn() as c:
            c.executescript(SCHEMA)

    def create_engagement(self, policy: dict) -> str:
        eid = uuid.uuid4().hex
        with self._conn() as c:
            c.execute("INSERT INTO engagements(id, policy, created_ts) VALUES(?,?,datetime('now'))",
                      (eid, json.dumps(policy)))
        return eid

    def get_engagement(self, engagement_id: str) -> dict | None:
        with self._conn() as c:
            r = c.execute("SELECT * FROM engagements WHERE id=?", (engagement_id,)).fetchone()
        if not r:
            return None
        d = dict(r); d["policy"] = json.loads(d["policy"]); return d

    def record_identity(self, row: dict) -> None:
        with self._conn() as c:
            c.execute("""INSERT INTO identities(engagement_id,ts,strategy,public_ip,
                node_id,node_private_ip,asn,geo,tor_circuit,degraded) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                (row["engagement_id"], row["ts"], row["strategy"], row["public_ip"],
                 row.get("node_id"), row.get("node_private_ip"), row.get("asn"), row.get("geo"),
                 row.get("tor_circuit"), row.get("degraded", 0)))

    def current_identity(self, engagement_id: str) -> dict | None:
        with self._conn() as c:
            r = c.execute("SELECT * FROM identities WHERE engagement_id=? ORDER BY id DESC LIMIT 1",
                          (engagement_id,)).fetchone()
        return dict(r) if r else None

    def record_observation(self, engagement_id: str, observed_ip: str) -> dict:
        cur = self.current_identity(engagement_id)
        if not cur:
            raise ValueError("no current identity")
        mismatch = 1 if observed_ip != cur["public_ip"] else 0
        with self._conn() as c:
            c.execute("UPDATE identities SET observed_ip=?, observed_mismatch=? WHERE id=?",
                      (observed_ip, mismatch, cur["id"]))
        return {"observed_ip": observed_ip, "effected_ip": cur["public_ip"], "mismatch": bool(mismatch)}

    def identity_history(self, engagement_id: str) -> list[dict]:
        with self._conn() as c:
            rs = c.execute("SELECT * FROM identities WHERE engagement_id=? ORDER BY id ASC",
                           (engagement_id,)).fetchall()
        return [dict(r) for r in rs]
