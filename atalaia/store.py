"""SQLite history, so each run can be compared with the earlier ones."""
import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, program TEXT, started TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS assets(run_id INTEGER, host TEXT, ip TEXT, cname TEXT, status INTEGER,
                                  title TEXT DEFAULT '', tech TEXT DEFAULT '', score INTEGER DEFAULT 0,
                                  UNIQUE(run_id, host));
CREATE TABLE IF NOT EXISTS findings(run_id INTEGER, host TEXT, check_name TEXT, severity TEXT, evidence TEXT);
"""
SEVERITY_ORDER = "CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END"


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.executescript(SCHEMA)
        # migrate databases created by v1
        cols = {row[1] for row in self.db.execute("PRAGMA table_info(assets)")}
        for col, ddl in (("title", "TEXT DEFAULT ''"), ("tech", "TEXT DEFAULT ''"),
                         ("score", "INTEGER DEFAULT 0")):
            if col not in cols:
                self.db.execute(f"ALTER TABLE assets ADD COLUMN {col} {ddl}")
        self.db.commit()

    def new_run(self, program):
        with self.db:
            return self.db.execute("INSERT INTO runs(program) VALUES (?)", (program,)).lastrowid

    def add_asset(self, run, host, ip, cname, status, title="", tech="", score=0):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO assets VALUES (?,?,?,?,?,?,?,?)",
                            (run, host, ip, cname, status, title, tech, score))

    def add_finding(self, run, f):
        with self.db:
            exists = self.db.execute(
                "SELECT 1 FROM findings WHERE run_id=? AND host=? AND check_name=? AND evidence=?",
                (run, f.host, f.check, f.evidence)).fetchone()
            if not exists:
                self.db.execute("INSERT INTO findings VALUES (?,?,?,?,?)",
                                (run, f.host, f.check, f.severity, f.evidence))

    def assets(self, run):
        """Priority queue: highest score first."""
        return self.db.execute(
            "SELECT host, ip, cname, status, title, tech, score FROM assets "
            "WHERE run_id=? ORDER BY score DESC, host", (run,)).fetchall()

    def findings(self, run):
        return self.db.execute(
            f"""SELECT severity, host, check_name, evidence FROM findings WHERE run_id=?
               ORDER BY {SEVERITY_ORDER}, host""", (run,)).fetchall()

    def _program_and_previous(self, run):
        program = self.db.execute("SELECT program FROM runs WHERE id=?", (run,)).fetchone()[0]
        previous = "SELECT id FROM runs WHERE program=? AND id<?"
        has_previous = bool(self.db.execute(previous, (program, run)).fetchone())
        return program, previous, has_previous

    def new_hosts(self, run):
        """Hosts never seen in earlier runs of the same program; empty on the baseline run."""
        program, previous, has_previous = self._program_and_previous(run)
        if not has_previous:
            return []
        rows = self.db.execute(
            f"SELECT host FROM assets WHERE run_id=? AND host NOT IN "
            f"(SELECT host FROM assets WHERE run_id IN ({previous})) ORDER BY host",
            (run, program, run))
        return [r[0] for r in rows]

    def _finding_diff(self, run, current):
        program, previous, has_previous = self._program_and_previous(run)
        if not has_previous:
            return []
        mine, theirs = ("run_id=?", f"run_id IN ({previous})") if current else \
                       (f"run_id IN ({previous})", "run_id=?")
        params = (run, program, run) if current else (program, run, run)
        rows = self.db.execute(
            f"""SELECT severity, host, check_name, evidence FROM findings WHERE {mine}
                AND (host, check_name) NOT IN
                (SELECT host, check_name FROM findings WHERE {theirs})
                GROUP BY host, check_name ORDER BY {SEVERITY_ORDER}, host""", params)
        return rows.fetchall()

    def new_findings(self, run):
        """Findings (host+check) that appeared since earlier runs; empty on baseline."""
        return self._finding_diff(run, current=True)

    def resolved_findings(self, run):
        """Findings seen before that no longer appear; empty on baseline."""
        return self._finding_diff(run, current=False)
