"""Database: SQLite with full-text search (FTS5). The original files are never touched."""
import json
import os
import re
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS files (
    id          INTEGER PRIMARY KEY,
    path        TEXT UNIQUE NOT NULL,
    name        TEXT,
    ext         TEXT,
    folder      TEXT,
    size        INTEGER,
    ctime       REAL,
    mtime       REAL,
    fingerprint TEXT,
    signature   TEXT,
    category    TEXT,
    product     TEXT,
    vendor      TEXT,
    version     TEXT,
    kind        TEXT,
    keywords    TEXT,
    status      TEXT,
    confidence  REAL,
    reason      TEXT,
    auto        TEXT,
    meta        TEXT,
    ignored     INTEGER DEFAULT 0,
    missing     INTEGER DEFAULT 0,
    error       TEXT,
    indexed_at  REAL,
    last_seen   REAL
);
CREATE INDEX IF NOT EXISTS ix_files_status   ON files(status);
CREATE INDEX IF NOT EXISTS ix_files_category ON files(category);
CREATE INDEX IF NOT EXISTS ix_files_fp       ON files(fingerprint);
CREATE INDEX IF NOT EXISTS ix_files_sig      ON files(signature);
CREATE INDEX IF NOT EXISTS ix_files_folder   ON files(folder);

CREATE TABLE IF NOT EXISTS overrides (
    id          INTEGER PRIMARY KEY,
    fingerprint TEXT,
    path        TEXT,
    category    TEXT,
    product     TEXT,
    vendor      TEXT,
    version     TEXT,
    kind        TEXT,
    keywords    TEXT,
    ignored     INTEGER,
    created     REAL
);
CREATE INDEX IF NOT EXISTS ix_ov_fp   ON overrides(fingerprint);
CREATE INDEX IF NOT EXISTS ix_ov_path ON overrides(path);

CREATE TABLE IF NOT EXISTS scans (
    id        INTEGER PRIMARY KEY,
    started   REAL,
    finished  REAL,
    seen      INTEGER,
    analyzed  INTEGER,
    missing   INTEGER,
    errors    INTEGER,
    note      TEXT
);

CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(
    name, path, category, product, vendor, kind, keywords, extra,
    tokenize = 'unicode61 remove_diacritics 2'
);
"""

FIELDS = ("category", "product", "vendor", "version", "kind", "keywords")


def connect(path):
    con = sqlite3.connect(path, timeout=30, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.executescript(SCHEMA)
    cols = {r[1] for r in con.execute("PRAGMA table_info(files)")}
    if "analyzer" not in cols:  # upgrade from the first version
        con.execute("ALTER TABLE files ADD COLUMN analyzer TEXT")
        con.commit()
    return con


def split_tokens(text):
    """agv668installer -> 'agv 668 installer' so parts of names become searchable."""
    if not text:
        return ""
    parts = re.findall(r"[^\W\d_]+|\d+", text)
    return " ".join(parts)


def update_fts(con, file_id):
    row = con.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
    con.execute("DELETE FROM files_fts WHERE rowid=?", (file_id,))
    if row is None:
        return
    extra = " ".join([split_tokens(row["name"]), split_tokens(row["folder"])])
    con.execute(
        "INSERT INTO files_fts(rowid, name, path, category, product, vendor, kind, keywords, extra)"
        " VALUES (?,?,?,?,?,?,?,?,?)",
        (file_id, row["name"], row["path"], (row["category"] or "").replace("/", " "),
         row["product"], row["vendor"], row["kind"], row["keywords"], extra),
    )


def find_override(con, fingerprint, path):
    """Manual choices are tied to the file's fingerprint, so they survive moves and renames."""
    if fingerprint:
        ov = con.execute(
            "SELECT * FROM overrides WHERE fingerprint=? ORDER BY id DESC LIMIT 1", (fingerprint,)
        ).fetchone()
        if ov:
            return ov
    return con.execute(
        "SELECT * FROM overrides WHERE path=? ORDER BY id DESC LIMIT 1", (path,)
    ).fetchone()


def apply_override(result, ov):
    """Manual classification always takes priority."""
    if ov is None:
        return result
    result = dict(result)
    changed = False
    for f in FIELDS:
        if ov[f] is not None:
            result[f] = ov[f]
            changed = True
    if ov["ignored"] is not None:
        result["ignored"] = int(ov["ignored"])
    if changed:
        result["status"] = "manual"
        result["confidence"] = 1.0
        result["reason"] = "Manually identified"
    return result


def save_override(con, file_id, values=None, ignored=None):
    row = con.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
    if row is None:
        return
    old = find_override(con, row["fingerprint"], row["path"])
    data = {f: (old[f] if old else None) for f in FIELDS}
    old_ignored = old["ignored"] if old else None
    if values:
        for f in FIELDS:
            if f in values:
                v = values[f]
                data[f] = v.strip() if isinstance(v, str) else v
    if ignored is not None:
        old_ignored = 1 if ignored else 0
    if old:
        con.execute("DELETE FROM overrides WHERE id=?", (old["id"],))
    con.execute(
        "INSERT INTO overrides(fingerprint, path, category, product, vendor, version, kind, keywords, ignored, created)"
        " VALUES (?,?,?,?,?,?,?,?,?,?)",
        (row["fingerprint"], row["path"], data["category"], data["product"], data["vendor"],
         data["version"], data["kind"], data["keywords"], old_ignored, time.time()),
    )
    refresh_effective(con, file_id)


def clear_override(con, file_id):
    row = con.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
    if row is None:
        return
    if row["fingerprint"]:
        con.execute("DELETE FROM overrides WHERE fingerprint=?", (row["fingerprint"],))
    con.execute("DELETE FROM overrides WHERE path=?", (row["path"],))
    refresh_effective(con, file_id)


def refresh_effective(con, file_id):
    """Compute the effective values from the automatic suggestion + any manual override."""
    row = con.execute("SELECT * FROM files WHERE id=?", (file_id,)).fetchone()
    auto = json.loads(row["auto"] or "{}")
    result = {f: auto.get(f) for f in FIELDS}
    result.update(status=auto.get("status", "unknown"), confidence=auto.get("confidence", 0),
                  reason=auto.get("reason"), ignored=0)
    result = apply_override(result, find_override(con, row["fingerprint"], row["path"]))
    con.execute(
        "UPDATE files SET category=?, product=?, vendor=?, version=?, kind=?, keywords=?,"
        " status=?, confidence=?, reason=?, ignored=? WHERE id=?",
        (result["category"], result["product"], result["vendor"], result["version"], result["kind"],
         result["keywords"], result["status"], result["confidence"], result["reason"],
         result.get("ignored", 0), file_id),
    )
    update_fts(con, file_id)
