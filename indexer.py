"""Scans the NAS and updates the database.

- Original files are only opened for reading and are never changed.
- Only new or changed files (different size or modification time) are analyzed again.
- Files that no longer exist are marked as missing, but are not deleted from the database,
  so manual choices are not lost.

Can also be run on its own:  python indexer.py
"""
import collections
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time

import db
import metadata
from classify import Classifier

HERE = os.path.dirname(os.path.abspath(__file__))

# Bump the number for a file type when its metadata reading improves. Those files are then read again.
META_VERSION = {"msi": 2, "doc": 2, "xls": 2, "ppt": 2, "mp3": 2, "flac": 2}
CLASSIFIER_VERSION = "5"


def classifier_key():
    """Changes when the rules or the classifier change. Everything is then reclassified
    from stored metadata, without reading the files again."""
    with open(os.path.join(HERE, "rules.json"), "rb") as f:
        return CLASSIFIER_VERSION + ":" + hashlib.sha1(f.read()).hexdigest()[:10]


def analyzer_tag(ext, ckey):
    return f"m{META_VERSION.get(ext, 1)}|{ckey}"


def load_config():
    with open(os.path.join(HERE, "config.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    if not os.path.isabs(cfg["database"]):
        cfg["database"] = os.path.join(HERE, cfg["database"])
    return cfg


def list_shares(server):
    """Finds shared folders on a server/NAS with "net view \\\\server" (Windows)."""
    if os.name != "nt":
        return []
    try:
        p = subprocess.run(["net", "view", server], capture_output=True, timeout=30,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired):
        return []
    text = p.stdout.decode("cp850", "ignore")
    shares, started = [], False
    for line in text.splitlines():
        if line.startswith("---"):
            started = True
            continue
        if not started or not line.strip():
            continue
        parts = re.split(r"\s{2,}", line.strip())
        if len(parts) >= 2 and parts[1].lower() == "disk":
            shares.append(server.rstrip("\\") + "\\" + parts[0])
    return shares


def expand_roots(roots):
    r"""\\NAS or \\NAS\ is just the server name. Then all shared folders on it are indexed."""
    out = []
    for r in roots:
        if re.fullmatch(r"\\\\[^\\/]+[\\/]?", r.strip()):
            server = r.strip().rstrip("\\/")
            found = list_shares(server)
            out.extend(found if found else [r])
        else:
            out.append(r)
    return out


def fingerprint(path, size, n):
    """Size + hash of the beginning and the end. Fast even over the network, and
    recognizes the file after it is moved or renamed."""
    if n <= 0:
        return None
    h = hashlib.sha1(str(size).encode())
    with open(path, "rb") as f:
        if size <= 2 * n:
            h.update(f.read())
        else:
            h.update(f.read(n))
            f.seek(size - n)
            h.update(f.read(n))
    return h.hexdigest()


def signature(name):
    """Name pattern for finding similar files: avg_free_2015.exe -> avg_free_#.exe"""
    stem, ext = os.path.splitext(name.lower())
    return re.sub(r"\d+", "#", stem) + ext


class FileStat:
    """What we need from stat(), without holding on to the whole object."""
    __slots__ = ("st_size", "st_mtime", "st_ctime", "st_birthtime")

    def __init__(self, st):
        self.st_size = st.st_size
        self.st_mtime = st.st_mtime
        self.st_ctime = st.st_ctime
        self.st_birthtime = getattr(st, "st_birthtime", None)


class Scanner:
    def __init__(self, cfg):
        self.cfg = cfg
        self.classifier = Classifier(os.path.join(HERE, "rules.json"))
        self.lock = threading.Lock()
        self.state = {"running": False, "phase": None, "total": 0, "eta": None, "seen": 0, "analyzed": 0, "reclassified": 0, "errors": 0, "missing": 0,
                      "current": "", "started": None, "finished": None, "message": ""}
        self._stop = False

    # -- public ------------------------------------------------------------------------------
    def start_background(self):
        with self.lock:
            if self.state["running"]:
                return False
            self.state.update(running=True)
        threading.Thread(target=self.run, daemon=True).start()
        return True

    def stop(self):
        self._stop = True

    def run(self):
        self._stop = False
        con = db.connect(self.cfg["database"])
        start = time.time()
        self.state.update(running=True, phase="list", total=0, eta=None, seen=0, analyzed=0, reclassified=0, errors=0, missing=0,
                          started=start, finished=None, message="Scanning …")
        try:
            ckey = classifier_key()
            known = {r["path"]: (r["size"], r["mtime"], r["id"], r["analyzer"], r["ext"])
                     for r in con.execute("SELECT id, path, size, mtime, analyzer, ext FROM files")}
            unchanged = []
            reachable = []
            missing_roots = []
            # Phase 1: read the directory listings (fast, opens no files) to know how many files there are
            entries = []
            self.state.update(phase="list", total=0, eta=None)
            for root in expand_roots(self.cfg["roots"]):
                if not os.path.isdir(root):
                    self.state["message"] = f"Cannot find {root}"
                    missing_roots.append(root)
                    continue
                reachable.append(root)
                for path, st in self.walk(root):
                    if self._stop:
                        break
                    entries.append((path, FileStat(st)))
                    self.state["total"] = len(entries)
            # Phase 2: analyze new and changed files
            self.state["phase"] = "scan"
            samples = collections.deque()
            for path, st in entries:
                if self._stop:
                    break
                self.state["seen"] += 1
                if self.state["seen"] % 100 == 0:
                    now_t = time.time()
                    samples.append((now_t, self.state["seen"]))
                    while samples and now_t - samples[0][0] > 180:
                        samples.popleft()
                    if len(samples) > 1 and samples[-1][1] > samples[0][1]:
                        rate = (samples[-1][1] - samples[0][1]) / max(samples[-1][0] - samples[0][0], 0.001)
                        self.state["eta"] = (len(entries) - self.state["seen"]) / rate
                k = known.get(path)
                if k and k[0] == st.st_size and abs((k[1] or 0) - st.st_mtime) < 1:
                    tag = analyzer_tag(k[4], ckey)
                    stored = k[3] or "m1|"
                    if stored == tag:
                        unchanged.append(k[2])
                        if len(unchanged) >= 2000:
                            self._touch(con, unchanged, start)
                            unchanged = []
                        continue
                    if stored.split("|")[0] == tag.split("|")[0]:
                        # Only the rules changed: reclassify without reading the file
                        self.reclassify(con, k[2], tag, start)
                        self.state["reclassified"] += 1
                        if self.state["reclassified"] % 500 == 0:
                            con.commit()
                        continue
                self.state["current"] = path
                self.analyze(con, path, st, start, ckey)
                self.state["analyzed"] += 1
                if self.state["analyzed"] % 200 == 0:
                    con.commit()
            self._touch(con, unchanged, start)
            con.commit()
            if not self._stop:
                for root in reachable:
                    prefix = root.rstrip("\\/") + os.sep
                    cur = con.execute(
                        "UPDATE files SET missing=1 WHERE missing=0 AND last_seen < ?"
                        " AND substr(path, 1, ?) = ?",
                        (start, len(prefix), prefix))
                    self.state["missing"] += cur.rowcount
            con.execute(
                "INSERT INTO scans(started, finished, seen, analyzed, missing, errors, note)"
                " VALUES (?,?,?,?,?,?,?)",
                (start, time.time(), self.state["seen"], self.state["analyzed"],
                 self.state["missing"], self.state["errors"],
                 "cancelled" if self._stop else ", ".join(reachable) or "no folders found"))
            con.commit()
            if not reachable:
                self.state["message"] = ("Not found: " + ", ".join(missing_roots) +
                                         ". Use a shared folder, e.g. \\\\NAS\\Share")
            elif missing_roots:
                self.state["message"] = "Done, but could not find: " + ", ".join(missing_roots)
            else:
                self.state["message"] = "Done"
        except Exception as e:  # noqa: BLE001
            self.state["message"] = f"Error: {e}"
        finally:
            self.state.update(running=False, finished=time.time(), current="", phase=None, eta=None)
            con.close()

    # -- internal ----------------------------------------------------------------------------
    def walk(self, root):
        ex_dirs = {d.lower() for d in self.cfg.get("exclude_dirs", [])}
        ex_files = [p.lower() for p in self.cfg.get("exclude_files", [])]
        stack = [root]
        while stack:
            d = stack.pop()
            try:
                with os.scandir(d) as it:
                    entries = list(it)
            except OSError:
                self.state["errors"] += 1
                continue
            for e in entries:
                try:
                    if e.is_dir(follow_symlinks=False):
                        if e.name.lower() not in ex_dirs:
                            stack.append(e.path)
                    elif e.is_file(follow_symlinks=False):
                        low = e.name.lower()
                        if any(fnmatch.fnmatch(low, p) for p in ex_files):
                            continue
                        # On Windows, stat() from scandir is cached, so this is fast over SMB
                        yield e.path, e.stat(follow_symlinks=False)
                except OSError:
                    self.state["errors"] += 1

    def _touch(self, con, ids, now):
        if ids:
            con.executemany("UPDATE files SET last_seen=?, missing=0 WHERE id=?",
                            [(now, i) for i in ids])

    def reclassify(self, con, file_id, tag, now):
        r = con.execute("SELECT name, ext, folder, meta FROM files WHERE id=?", (file_id,)).fetchone()
        auto = self.classifier.classify(r["name"], r["ext"], r["folder"], json.loads(r["meta"] or "{}"))
        con.execute("UPDATE files SET auto=?, analyzer=?, last_seen=?, missing=0 WHERE id=?",
                    (json.dumps(auto, ensure_ascii=False), tag, now, file_id))
        db.refresh_effective(con, file_id)

    def analyze(self, con, path, st, now, ckey=None):
        name = os.path.basename(path)
        folder = os.path.dirname(path)
        ext = os.path.splitext(name)[1].lower().lstrip(".")
        error = None
        try:
            fp = fingerprint(path, st.st_size, int(self.cfg.get("fingerprint_bytes", 4096)))
        except OSError as e:
            fp, error = None, f"Could not read the file: {e}"
        meta = {}
        if error is None:
            meta = metadata.extract(path, ext, self.cfg.get("use_ffprobe", True))
            if "_error" in meta:
                error = meta.pop("_error")
                self.state["errors"] += 1

        auto = self.classifier.classify(name, ext, folder, meta)
        ov = db.find_override(con, fp, path)
        eff = db.apply_override(dict(auto, ignored=0), ov)
        ctime = getattr(st, "st_birthtime", None) or st.st_ctime

        values = dict(
            path=path, name=name, ext=ext, folder=folder, size=st.st_size, ctime=ctime,
            mtime=st.st_mtime, fingerprint=fp, signature=signature(name),
            category=eff["category"], product=eff["product"], vendor=eff["vendor"],
            version=eff["version"], kind=eff["kind"], keywords=eff["keywords"],
            status=eff["status"], confidence=eff["confidence"], reason=eff["reason"],
            auto=json.dumps(auto, ensure_ascii=False), meta=json.dumps(meta, ensure_ascii=False),
            ignored=eff.get("ignored", 0), missing=0, error=error, indexed_at=now, last_seen=now,
            analyzer=analyzer_tag(ext, ckey or classifier_key()),
        )
        cols = ", ".join(values)
        marks = ", ".join("?" for _ in values)
        updates = ", ".join(f"{c}=excluded.{c}" for c in values if c != "path")
        con.execute(f"INSERT INTO files({cols}) VALUES ({marks}) ON CONFLICT(path) DO UPDATE SET {updates}",
                    list(values.values()))
        file_id = con.execute("SELECT id FROM files WHERE path=?", (path,)).fetchone()[0]
        db.update_fts(con, file_id)


if __name__ == "__main__":
    cfg = load_config()
    if len(sys.argv) > 1:
        cfg["roots"] = sys.argv[1:]
    s = Scanner(cfg)
    t = threading.Thread(target=s.run)
    t.start()
    while t.is_alive():
        time.sleep(2)
        print(f"\rFound {s.state['total']:>8}  seen {s.state['seen']:>8}  analyzed {s.state['analyzed']:>8}  "
              f"reclassified {s.state['reclassified']:>8}  errors {s.state['errors']:>5}",
              end="", flush=True)
    print(f"\n{s.state['message']}")
