"""NAS Indexer – local web server. Start:  python server.py   and open http://127.0.0.1:8765"""
import json
import os
import re
import subprocess
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import db
from indexer import HERE, Scanner, load_config

CFG = load_config()
SCANNER = Scanner(CFG)
CON = db.connect(CFG["database"])
CON_LOCK = threading.Lock()

LIST_COLS = ("id, path, name, ext, folder, size, mtime, category, product, vendor, version, kind,"
             " keywords, status, confidence, reason, ignored, missing")
STATUSES = ("identified", "probable", "unknown", "manual")


def rows(cur):
    return [dict(r) for r in cur.fetchall()]


def fts_query(q):
    terms = re.findall(r"\w+", q, re.UNICODE)
    return " ".join(f'"{t}"*' for t in terms) if terms else None


def like_escape(s):
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# --- API functions --------------------------------------------------------------------------

def api_stats(_q):
    with CON_LOCK:
        by_status = {s: 0 for s in STATUSES}
        for r in CON.execute("SELECT status, count(*) n FROM files WHERE ignored=0 AND missing=0 GROUP BY status"):
            by_status[r["status"]] = r["n"]
        cats = {}
        for r in CON.execute("SELECT category, count(*) n FROM files WHERE ignored=0 AND missing=0 GROUP BY category"):
            top = (r["category"] or "Uncategorized").split("/")[0]
            cats[top] = cats.get(top, 0) + r["n"]
        ignored = CON.execute("SELECT count(*) FROM files WHERE ignored=1 AND missing=0").fetchone()[0]
        missing = CON.execute("SELECT count(*) FROM files WHERE missing=1").fetchone()[0]
        last = CON.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    return {
        "total": sum(by_status.values()), "status": by_status, "ignored": ignored, "missing": missing,
        "categories": sorted(cats.items(), key=lambda x: -x[1]),
        "last_scan": dict(last) if last else None, "roots": CFG["roots"],
    }


def api_search(q):
    text = (q.get("q") or "").strip()
    where, args = [], []
    order = "f.name COLLATE NOCASE"
    select_rank = "0 AS r"
    if text:
        fq = fts_query(text)
        like = f"%{like_escape(text)}%"
        if fq:
            select_rank = "CASE WHEN f.id IN (SELECT rowid FROM files_fts WHERE files_fts MATCH ?) THEN 0 ELSE 1 END AS r"
            where.append("(f.id IN (SELECT rowid FROM files_fts WHERE files_fts MATCH ?) OR f.path LIKE ? ESCAPE '\\')")
            args_rank = [fq]
            args += [fq, like]
        else:
            args_rank = []
            where.append("f.path LIKE ? ESCAPE '\\'")
            args.append(like)
        order = "r, " + order
    else:
        args_rank = []
    status = [s for s in (q.get("status") or "").split(",") if s in STATUSES]
    if status:
        where.append(f"f.status IN ({','.join('?' * len(status))})")
        args += status
    if q.get("ext") is not None and q.get("ext") != "":
        where.append("f.ext = ?")
        args.append("" if q["ext"] == "(none)" else q["ext"].lower())
    if q.get("category"):
        where.append("(f.category = ? OR f.category LIKE ? ESCAPE '\\')")
        args += [q["category"], like_escape(q["category"]) + "/%"]
    if q.get("ignored") != "1":
        where.append("f.ignored = 0")
    if q.get("missing") != "1":
        where.append("f.missing = 0")
    if q.get("review") == "1":
        where.append("f.status IN ('unknown','probable')")
        order = "CASE f.status WHEN 'unknown' THEN 0 ELSE 1 END, f.folder, f.name COLLATE NOCASE"
    limit = min(int(q.get("limit") or 200), 1000)
    offset = int(q.get("offset") or 0)
    w = " WHERE " + " AND ".join(where) if where else ""
    with CON_LOCK:
        total = CON.execute(f"SELECT count(*) FROM files f{w}", args).fetchone()[0]
        items = rows(CON.execute(
            f"SELECT {LIST_COLS}, {select_rank} FROM files f{w} ORDER BY {order} LIMIT ? OFFSET ?",
            args_rank + args + [limit, offset]))
    return {"total": total, "items": items}


def api_extstats(q):
    """Which file types exist among unknown/uncertain files (or all files)."""
    where = "ignored = 0 AND missing = 0"
    if q.get("review") == "1":
        where += " AND status IN ('unknown','probable')"
    with CON_LOCK:
        items = [{"ext": r[0] or "(none)", "n": r[1]} for r in CON.execute(
            f"SELECT ext, count(*) n FROM files WHERE {where} GROUP BY ext ORDER BY n DESC LIMIT 40")]
    return {"items": items}


def api_file(q):
    with CON_LOCK:
        r = CON.execute("SELECT * FROM files WHERE id=?", (int(q["id"]),)).fetchone()
        if not r:
            return {"error": "File not found"}
        d = dict(r)
        ov = db.find_override(CON, r["fingerprint"], r["path"])
    d["meta"] = json.loads(d["meta"] or "{}")
    d["auto"] = json.loads(d["auto"] or "{}")
    d["override"] = dict(ov) if ov else None
    return d


def api_similar(q):
    fid = int(q["id"])
    with CON_LOCK:
        r = CON.execute("SELECT * FROM files WHERE id=?", (fid,)).fetchone()
        if not r:
            return {"items": []}
        items = rows(CON.execute(
            f"SELECT {LIST_COLS} FROM files WHERE id != ? AND missing = 0 AND ignored = 0"
            " AND status != 'manual' AND (signature = ? OR (folder = ? AND ext = ? AND status = 'unknown'))"
            " ORDER BY name LIMIT 500",
            (fid, r["signature"], r["folder"], r["ext"])))
    return {"items": items}


def api_categories(_q):
    with CON_LOCK:
        cats = [r[0] for r in CON.execute(
            "SELECT DISTINCT category FROM files WHERE category IS NOT NULL ORDER BY category")]
    base = ["Software", "Games", "Movies", "TV", "Music", "Pictures", "Documents",
            "Backup", "Drivers", "Archives", "Misc"]
    return {"categories": sorted(set(cats) | set(base))}


def _ids(body):
    return [int(i) for i in body.get("ids", [])][:5000]


def api_identify(body):
    values = {k: (body.get(k) or None) for k in db.FIELDS if k in body}
    add = (body.get("add_keywords") or "").split()
    with CON_LOCK:
        for i in _ids(body):
            v = dict(values)
            if add:
                cur = CON.execute("SELECT keywords FROM files WHERE id=?", (i,)).fetchone()
                words = ((cur[0] if cur else "") or "").split()
                v["keywords"] = " ".join(words + [w for w in add if w not in words])
            db.save_override(CON, i, values=v)
        CON.commit()
    return {"ok": True}


def api_approve(body):
    with CON_LOCK:
        for i in _ids(body):
            r = CON.execute("SELECT * FROM files WHERE id=?", (i,)).fetchone()
            if r:
                db.save_override(CON, i, values={f: r[f] for f in db.FIELDS})
        CON.commit()
    return {"ok": True}


def api_ignore(body):
    with CON_LOCK:
        for i in _ids(body):
            db.save_override(CON, i, ignored=bool(body.get("ignored", True)))
        CON.commit()
    return {"ok": True}


def api_reset(body):
    with CON_LOCK:
        for i in _ids(body):
            db.clear_override(CON, i)
        CON.commit()
    return {"ok": True}


def api_scan_start(_body):
    return {"started": SCANNER.start_background()}


def api_scan_stop(_body):
    SCANNER.stop()
    return {"ok": True}


def api_scan_state(_q):
    return SCANNER.state


def api_open(body, client_ip):
    with CON_LOCK:
        r = CON.execute("SELECT path FROM files WHERE id=?", (int(body["id"]),)).fetchone()
    if not r:
        return {"ok": False, "error": "File not found"}
    if os.name != "nt" or client_ip not in ("127.0.0.1", "::1"):
        return {"ok": False, "path": r["path"],
                "error": "Explorer can only be opened when the program runs on the same Windows PC"}
    subprocess.Popen(f'explorer /select,"{r["path"]}"')
    return {"ok": True}


GET = {"/api/stats": api_stats, "/api/extstats": api_extstats, "/api/search": api_search, "/api/file": api_file,
       "/api/similar": api_similar, "/api/categories": api_categories, "/api/scan": api_scan_state}
POST = {"/api/identify": api_identify, "/api/approve": api_approve, "/api/ignore": api_ignore,
        "/api/reset": api_reset, "/api/scan": api_scan_start, "/api/scan/stop": api_scan_stop}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, data, ctype="application/json; charset=utf-8"):
        body = data if isinstance(data, bytes) else json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "static", "index.html"), "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        fn = GET.get(u.path)
        if not fn:
            return self._send(404, {"error": "Unknown address"})
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        try:
            self._send(200, fn(q))
        except Exception as e:  # noqa: BLE001
            self._send(500, {"error": str(e)})

    def do_POST(self):
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
            if u.path == "/api/open":
                return self._send(200, api_open(body, self.client_address[0]))
            fn = POST.get(u.path)
            if not fn:
                return self._send(404, {"error": "Unknown address"})
            self._send(200, fn(body))
        except Exception as e:  # noqa: BLE001
            self._send(500, {"error": str(e)})


def periodic():
    minutes = float(CFG.get("scan_interval_minutes") or 0)
    if CFG.get("scan_on_start"):
        SCANNER.start_background()
    if minutes <= 0:
        return
    while True:
        time.sleep(minutes * 60)
        SCANNER.start_background()


def main():
    threading.Thread(target=periodic, daemon=True).start()
    url = f"http://{CFG['host']}:{CFG['port']}"
    srv = ThreadingHTTPServer((CFG["host"], int(CFG["port"])), Handler)
    print(f"NAS Indexer is running at {url}  (Ctrl+C to stop)")
    if os.environ.get("NAS_INDEXER_NO_BROWSER") != "1":
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
